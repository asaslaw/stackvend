"""Concurrency harness for the Express run claim (NOT collected by pytest; run in a clean subprocess by
the Express in-flight tests with ``--concurrency``).

The child process runs this file as ``__main__``. Nothing is imported at module level except the hermetic guard and
the standard library, so the first import of ``shared`` / ``main`` happens inside the Control Center prefix of
tests/cc_identity_harness.py (sockets/DNS refused, no ADC, the Control Center first on sys.path). A test module that
imported other test helpers first would bind ``shared`` to another service's copy.

The workload document is a real ``google.cloud.firestore_v1.DocumentReference`` subclass, so
``routes.workloads._claim_workload_for_run`` takes its production path (``isinstance`` check +
``firestore_v1.transactional``) and the real library retry loop runs against a transaction fake with Firestore's
optimistic-concurrency semantics: a commit whose read set changed since it was read raises ``Aborted``.

Prints a single JSON object {scenario: result} as the last stdout line.
"""
import hermetic_guard  # noqa: F401,E402  (must stay the first import: tests/hermetic_guard.py)

import copy
import json
import os
import threading
from unittest.mock import MagicMock, patch

HERE = os.path.dirname(os.path.abspath(__file__))
EXPRESS_INSTANCES = [{"module_id": "compute-cloudrun", "instance_name": "api", "parameters": {}}]
# A stored PUBLIC_APP access record in the shape the create route writes.
STORED_PUBLIC_ACCESS = {
    "mode": "PUBLIC_APP", "invoker_principals": [], "app_admin_emails": [],
    "public_api_routes": ["GET /api/config"],
    "sign_in": {"google": "SHARED_PLATFORM_CLIENT", "email_password": False, "additional_authorized_domains": []},
    "tenant_isolation_required": False, "source": "intake",
}


def _load_cc_prefix():
    marker = "# ================================================================ public mode"
    src_path = os.path.join(HERE, "cc_identity_harness.py")
    with open(src_path, encoding="utf-8") as fh:
        src = fh.read()
    assert marker in src, "cc_identity_harness prefix changed"
    ns = {"__file__": src_path, "__name__": "express_claim_concurrency_harness_prefix"}
    exec(compile(src.split(marker, 1)[0], src_path, "exec"), ns)
    return ns


class _TxnStore:
    def __init__(self):
        self.docs, self.versions, self.lock = {}, {}, threading.Lock()

    def write(self, key, data, merge):
        with self.lock:
            cur = self.docs.get(key) if merge else None
            self.docs[key] = {**(cur or {}), **data}
            self.versions[key] = self.versions.get(key, 0) + 1


class _ContendedTransaction:
    """The slice of firestore_v1.Transaction that firestore_v1.transactional drives. ``commit_error``: "abort"
    (every commit raises Aborted, so the library runs out of attempts) or "value_error" (a commit raises a plain
    ValueError that is not the library's exhaustion error)."""
    _read_only = False
    _max_attempts = 5

    def __init__(self, gexc, store, barrier, log, *, commit_error=None, winner_event=None,
                 delay_for_winner=False, begins=None):
        self.gexc = gexc
        self.store = store
        self.barrier = barrier
        self.log = log
        self.commit_error = commit_error
        self.winner_event = winner_event
        self.delay_for_winner = delay_for_winner
        self.begins = begins if begins is not None else []
        self._id = None
        self.attempts = 0
        self.reads = {}
        self.writes = []

    def _clean_up(self):
        self.reads, self.writes, self._id = {}, [], None

    def _begin(self, retry_id=None):
        self.attempts += 1
        self.begins.append(self.attempts)
        self._id = f"txn-{id(self)}-{self.attempts}".encode()

    def _rollback(self):
        self._clean_up()

    def set(self, ref, data, merge=False):
        self.writes.append((ref._path, copy.deepcopy(data), merge))

    def _apply_writes(self):
        for key, data, merge in self.writes:
            cur = self.store.docs.get(key) if merge else None
            self.store.docs[key] = {**(cur or {}), **data}
            self.store.versions[key] = self.store.versions.get(key, 0) + 1

    def _forced_error(self):
        self.log.append("aborted" if self.commit_error == "abort" else "value_error")
        self._clean_up()
        if self.commit_error == "abort":
            return self.gexc.Aborted("forced contention")
        return ValueError("a commit error that is not contention")

    def _commit(self):
        if self.commit_error is not None:
            raise self._forced_error()
        if self.attempts == 1 and self.barrier is not None:
            self.barrier.wait(timeout=10)
        if self.attempts == 1 and self.delay_for_winner and self.winner_event is not None:
            self.winner_event.wait(timeout=10)
        with self.store.lock:
            stale = any(self.store.versions.get(k, 0) != v for k, v in self.reads.items())
            if not stale:
                self._apply_writes()
                if self.winner_event is not None and not self.delay_for_winner:
                    self.winner_event.set()
        self.log.append("aborted" if stale else "committed")
        self._clean_up()
        if stale:
            raise self.gexc.Aborted("concurrent modification")
        return []


def _build_txn_world(DocumentReference, gexc, barrier, *, commit_error=None, winner_first_mode=None):
    store, log, begins = _TxnStore(), [], []
    winner_event = threading.Event() if winner_first_mode is not None else None
    thread_roles = threading.local()

    class Client:
        def transaction(self):
            delay = bool(winner_first_mode and getattr(thread_roles, "role", None) == winner_first_mode)
            return _ContendedTransaction(
                gexc, store, barrier, log,
                commit_error=commit_error,
                winner_event=winner_event,
                delay_for_winner=delay,
                begins=begins,
            )

    client = Client()

    class Snap:
        def __init__(self, doc_id, data):
            self.id, self._d, self.exists = doc_id, data, data is not None

        def to_dict(self):
            return copy.deepcopy(self._d) if self._d is not None else None

    class Ref(DocumentReference):
        def get(self, field_paths=None, transaction=None, **kw):
            with store.lock:
                data, ver = copy.deepcopy(store.docs.get(self._path)), store.versions.get(self._path, 0)
            if transaction is not None:
                transaction.reads[self._path] = ver
            return Snap(self.id, data)

        def set(self, data, merge=False):
            store.write(self._path, data, merge)

        def create(self, data):
            with store.lock:
                if self._path in store.docs:
                    raise gexc.AlreadyExists(f"{self._path} already exists")
                store.docs[self._path] = copy.deepcopy(data)
                store.versions[self._path] = store.versions.get(self._path, 0) + 1

    class Coll:
        def __init__(self, name):
            self.name = name

        def document(self, doc_id):
            return Ref(self.name, doc_id, client=client)

    class DB:
        def collection(self, name):
            return Coll(name)

    store.write(("workloads", "shop-app"), {
        "product_id": "shop-app",
        "status": "FAILED",
        "access": STORED_PUBLIC_ACCESS,
    }, False)
    return store, log, begins, DB(), thread_roles


def _run_concurrent_creates(wl, CreateWorkloadRequest, DocumentReference, gexc, roles, *, delay_role=None,
                            commit_error=None):
    from shared import settings as S

    barrier = threading.Barrier(len(roles)) if len(roles) > 1 and commit_error is None else None
    store, log, begins, db, thread_roles = _build_txn_world(
        DocumentReference, gexc, barrier, commit_error=commit_error, winner_first_mode=delay_role,
    )
    outcomes = []
    express_calls = []
    lock = threading.Lock()
    publisher = MagicMock()
    publisher.publish.return_value.result.return_value = "msg-1"

    def _submit(role):
        thread_roles.role = role
        req = MagicMock()
        req.state.user_email, req.state.user_role = "operator", wl.UserRole.ADMIN
        body = CreateWorkloadRequest(
            product_id="shop-app",
            spec_content="a shop",
            creation_mode="EXPRESS" if role.startswith("EXPRESS") else "AGENT",
            module_instances=EXPRESS_INSTANCES if role.startswith("EXPRESS") else None,
        )
        try:
            wl.create_workload(body, req)
            with lock:
                outcomes.append((role, 200, None))
        except Exception as exc:  # noqa: BLE001
            detail = getattr(exc, "detail", None)
            err_cls = detail.get("error_class") if isinstance(detail, dict) else None
            with lock:
                outcomes.append((role, getattr(exc, "status_code", repr(exc)), err_cls))

    def _record_express(**k):
        with lock:
            express_calls.append(k)

    with patch.dict(os.environ, {"GITHUB_OWNER": "example-org", "MANAGED_WORKLOADS_FOLDER_ID": "111111111111"}), \
         patch.object(wl, "db", db), \
         patch.object(wl, "get_platform_settings", return_value=S.PlatformSettings()), \
         patch.object(wl, "get_pubsub_publisher", return_value=publisher), \
         patch.object(wl, "execute_express_provisioning", _record_express):
        threads = [threading.Thread(target=_submit, args=(role,)) for role in roles]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)

    wdoc = store.docs[("workloads", "shop-app")]
    return {
        "outcomes": sorted(outcomes),
        "express_calls": len(express_calls),
        "express_trace": express_calls[0]["trace_id"] if express_calls else None,
        "stored_trace": wdoc.get("express_run_trace_id"),
        "commit_log": log,
        "max_attempts": max(begins) if begins else 0,
    }


def main():
    ns = _load_cc_prefix()
    from google.api_core import exceptions as gexc
    from google.cloud.firestore_v1.document import DocumentReference
    import routes.workloads as wl
    from schemas import CreateWorkloadRequest

    def run(roles, **kw):
        return _run_concurrent_creates(wl, CreateWorkloadRequest, DocumentReference, gexc, roles, **kw)

    out = {
        "two_express": run(("EXPRESS_1", "EXPRESS_2")),
        "express_wins_over_agent": run(("EXPRESS", "AGENT"), delay_role="AGENT"),
        "agent_wins_then_express": run(("EXPRESS", "AGENT"), delay_role="EXPRESS"),
        "contended_503": run(("EXPRESS_ONLY",), commit_error="abort"),
        "plain_value_error": run(("EXPRESS_ONLY",), commit_error="value_error"),
        "network_attempts": ns["NETWORK_ATTEMPTS"],
    }
    print(json.dumps(out))


if __name__ == "__main__":
    main()
