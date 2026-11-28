"""
Code red-team F7 (wave1-lane4-code-red-team-fable.md): exactly-once merge under two CONCURRENT HITL decisions.

Runs in a clean subprocess (hermetic_guard.child_env) on the FD-4E hermetic harness prefix (sockets/DNS refused, no ADC), because
tests/test_approvals.py replaces fastapi/google.* in sys.modules and the real google.cloud.firestore_v1 cannot be
imported there. The approval document is a real `google.cloud.firestore_v1.DocumentReference` subclass, so
`routes.approvals._cas_claim` takes its PRODUCTION path (isinstance check + `firestore_v1.transactional`), and the
REAL library retry loop runs against a transaction fake with Firestore's optimistic-concurrency semantics:
a commit whose read set changed since it was read raises `Aborted`, and the library re-runs the function.
"""

import hermetic_guard  # noqa: F401,E402  (lane 2: must stay the first import; tests/hermetic_guard.py)

import copy
import json
import os
import subprocess
import sys
import threading

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
OWN_CALLBACK = ("https://workflowexecutions.googleapis.com/v1/projects/mock-stackvend-project/locations/us-central1/"
                "workflows/castor-main/executions/e1/callbacks/c1")


def _harness():  # noqa: C901 - one linear scenario script
    import copy
    import inspect
    import threading
    from unittest.mock import MagicMock, patch

    marker = "# ================================================================ public mode"
    src_path = os.path.join(HERE, "cc_identity_harness.py")
    with open(src_path, encoding="utf-8") as f:
        src = f.read()
    assert marker in src, "FD-4E harness prefix changed"
    ns = {"__file__": src_path, "__name__": "cc_approval_concurrency_harness"}
    exec(compile(src.split(marker, 1)[0], src_path, "exec"), ns)

    from google.api_core import exceptions as gexc
    from google.cloud.firestore_v1.document import DocumentReference
    import routes.approvals as appr
    from schemas import ApprovalDecisionRequest, ApprovalStatus

    out = {}

    class Store:
        def __init__(self):
            self.docs, self.versions, self.lock = {}, {}, threading.Lock()

        def write(self, key, data, merge):
            with self.lock:
                cur = self.docs.get(key) if merge else None
                self.docs[key] = {**(cur or {}), **data}
                self.versions[key] = self.versions.get(key, 0) + 1

    class ContendedTransaction:
        """The slice of firestore_v1.Transaction that firestore_v1.transactional drives. The first commit of every
        transaction waits until both decisions have read the record (maximal contention)."""
        _read_only = False
        _max_attempts = 5

        def __init__(self, store, barrier, log):
            self.store, self.barrier, self.log, self._id, self.attempts = store, barrier, log, None, 0
            self.reads, self.writes = {}, []

        def _clean_up(self):
            self.reads, self.writes, self._id = {}, [], None

        def _begin(self, retry_id=None):
            self.attempts += 1
            self._id = f"txn-{id(self)}-{self.attempts}".encode()

        def _rollback(self):
            self._clean_up()

        def update(self, ref, fields):
            self.writes.append((ref._path, dict(fields)))

        def _commit(self):
            if self.attempts == 1 and self.barrier is not None:
                self.barrier.wait(timeout=10)
            with self.store.lock:
                stale = any(self.store.versions.get(k, 0) != v for k, v in self.reads.items())
                if not stale:
                    for key, fields in self.writes:
                        cur = self.store.docs.get(key) or {}
                        self.store.docs[key] = {**cur, **fields}
                        self.store.versions[key] = self.store.versions.get(key, 0) + 1
            self.log.append("aborted" if stale else "committed")
            self._clean_up()
            if stale:
                raise gexc.Aborted("concurrent modification")
            return []

    def build(barrier):
        store, log = Store(), []

        class Client:
            def transaction(self):
                return ContendedTransaction(store, barrier, log)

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

        class Coll:
            def __init__(self, name):
                self.name = name

            def document(self, doc_id):
                return Ref(self.name, doc_id, client=client)

        class DB:
            def collection(self, name):
                return Coll(name)

        store.write(("workloads", "tenant-a"), {"github_repo": "example-org/tenant-a", "vcs_provider": "GITHUB"}, False)
        # FD-4P: the PR ledger entry the gateway wrote when it created PR #7 (the CC merges only ledger entries).
        from shared import vcs_ledger
        lid = vcs_ledger.ledger_id("GITHUB", "example-org/tenant-a", "feature-x")
        store.write(("vcs_ledger", lid), {
            "schema_version": 1, "ledger_id": lid, "provider": "GITHUB", "repo_full_name": "example-org/tenant-a",
            "repo_key": "example-org/tenant-a", "repo_id": 100, "product_id": "tenant-a", "trace_id": None,
            "origin": "DEVELOPER", "branch": "feature-x", "base_branch": "main", "head_sha": "e" * 40, "pr_number": 7,
            "pr_url": "https://github.com/example-org/tenant-a/pull/7", "state": "OPEN"}, False)
        store.write(("approval_requests", "appr-1"), {
            "approval_type": "PULL_REQUEST", "product_id": "tenant-a", "branch_name": "feature-x", "pr_number": 7,
            "status": "PENDING", "callback_url": OWN_CALLBACK, "ledger_id": lid}, False)
        return store, log, DB()

    def vcs_factory():
        vcs = MagicMock()
        repo = MagicMock()
        repo.full_name = "example-org/tenant-a"
        pr = MagicMock()
        pr.head.repo.full_name = pr.base.repo.full_name = "example-org/tenant-a"
        pr.head.ref = "feature-x"
        repo.get_pull.return_value = pr
        vcs._get_repo.return_value = repo
        vcs.merge_pull_request.return_value = {"status": "MERGED", "merged": True}
        factory = MagicMock()
        factory.get_provider.return_value = vcs
        return vcs, factory

    def run(n_threads, barrier):
        store, log, db = build(barrier)
        vcs, factory = vcs_factory()
        outcomes = []

        def decide(who):
            req = MagicMock()
            req.state.user_email, req.state.user_role = who, appr.UserRole.ADMIN
            try:
                appr.decide_approval_request("appr-1", ApprovalDecisionRequest(decision=ApprovalStatus.APPROVED), req)
                outcomes.append(200)
            except Exception as e:  # noqa: BLE001
                outcomes.append(getattr(e, "status_code", repr(e)))

        with patch.object(appr, "db", db), patch.object(appr, "VCSProviderFactory", factory), \
                patch.object(appr, "_deliver_workflow_callback", MagicMock(return_value=(True, ""))):
            threads = [threading.Thread(target=decide, args=(f"admin{i}@example.com",)) for i in range(n_threads)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=30)
        rec = store.docs[("approval_requests", "appr-1")]
        return {"outcomes": sorted(outcomes, key=str), "merge_calls": vcs.merge_pull_request.call_count,
                "status": rec.get("status"), "merge_status": rec.get("merge_status"), "commit_log": log}

    out["concurrent"] = run(2, threading.Barrier(2))
    out["sequential_control"] = run(1, None)
    out["dispatch_src_ok"] = ("isinstance(doc_ref, _FirestoreDocRef)" in inspect.getsource(appr._cas_claim)
                              and "__module__" not in inspect.getsource(appr._cas_claim))
    out["network_attempts"] = ns["NETWORK_ATTEMPTS"]
    print(json.dumps(out))


# ---------------------------------------------------------------------------------------------- PRC-07 revoke race
# PRC-07 M4 (plan docs/implemented/prc07-reject-revokes-approval-plan.md §4.5): the CC's reject-revoke and vending's
# consume race on ONE approval. Both REAL transaction paths run on one optimistic-concurrency fake of the guard
# database: vending's FirestoreGuardStore.consume_approval_checked (real `gcf.transactional`, i.e.
# google.cloud.firestore.transactional, which IS firestore_v1.transactional) and the CC's destructive_actions._void_one
# (a real DocumentReference subclass -> real `firestore_v1.transactional`). Two threads behind a barrier both read the
# APPROVED record before either commits; the forced first commit wins, the other is aborted and retried by the
# library. Everything below runs only in the --revoke-race subprocess (split into helpers for the C901 ratchet).
RACE_PID, RACE_CHILD, RACE_ADMIN, RACE_CARD, RACE_AID = "claims", "claims-child-123", "owner@example.com", \
    "mcp-card-b", "ap-x"
RACE_BINDING = {"cluster": "claims-gke", "location": "us-east4-b", "namespace": "claims", "release": "claims-api"}
RACE_CONSUMER = "sa-castor-developer@mock-stackvend-project.iam.gserviceaccount.com"


def _race_imports():
    """The harness prefix (stubs, hermetic), the CC modules and vending's destructive_guard + mcp_approvals."""
    import importlib.util
    from types import SimpleNamespace

    import google.cloud.firestore as real_gcf            # before the harness prefix stubs google.cloud.firestore
    from google.cloud import firestore_v1
    gcf_is_v1 = real_gcf.transactional is firestore_v1.transactional

    marker = "# ================================================================ public mode"
    src_path = os.path.join(HERE, "cc_identity_harness.py")
    with open(src_path, encoding="utf-8") as f:
        src = f.read()
    assert marker in src, "FD-4E harness prefix changed"
    ns = {"__file__": src_path, "__name__": "cc_revoke_race_harness"}
    exec(compile(src.split(marker, 1)[0], src_path, "exec"), ns)
    sys.modules["google.cloud.firestore"].transactional = firestore_v1.transactional   # what vending imports

    from google.api_core import exceptions as gexc
    from google.cloud.firestore_v1.document import DocumentReference
    import destructive_actions as da
    import routes.approvals as appr
    import schemas

    vending_dir = os.path.join(os.path.dirname(HERE), "apps", "project-vending")

    def load(name, filename):
        spec = importlib.util.spec_from_file_location(name, os.path.join(vending_dir, filename))
        mod = importlib.util.module_from_spec(spec)
        sys.modules[name] = mod
        spec.loader.exec_module(mod)
        return mod

    dg = load("destructive_guard", "destructive_guard.py")   # mcp_approvals does `import destructive_guard as dg`
    mcp_approvals = load("vending_mcp_approvals", "mcp_approvals.py")
    return SimpleNamespace(ns=ns, gcf_is_v1=gcf_is_v1, gexc=gexc, DocumentReference=DocumentReference, da=da,
                           appr=appr, schemas=schemas, dg=dg, mcp_approvals=mcp_approvals,
                           Txn=_race_txn_class(gexc), digest=da.binding_digest(RACE_BINDING))


class _RaceStore:
    def __init__(self):
        self.docs, self.versions, self.lock = {}, {}, threading.Lock()


class _RaceSnap:
    def __init__(self, doc_id, data):
        self.id, self._d, self.exists = doc_id, data, data is not None

    def to_dict(self):
        return copy.deepcopy(self._d) if self._d is not None else None


def _race_txn_class(gexc):
    class Txn:
        """The slice of firestore_v1.Transaction that firestore_v1.transactional drives, with optimistic concurrency:
        a commit whose read set changed since it was read raises Aborted (the library then re-runs the body)."""
        _read_only = False
        _max_attempts = 5

        def __init__(self, store, role, race):
            self.store, self.role, self.race, self._id, self.attempts = store, role, race, None, 0
            self.reads, self.writes = {}, []

        def _clean_up(self):
            self.reads, self.writes, self._id = {}, [], None

        def _begin(self, retry_id=None):
            self.attempts += 1
            self._id = f"txn-{self.role}-{self.attempts}".encode()

        def _rollback(self):
            self._clean_up()

        def update(self, ref, fields):
            self.writes.append((ref._path, dict(fields)))

        def _commit(self):
            race = self.race
            if race.get("commit_error") == self.role:
                race["log"].append(f"{self.role}:error")
                raise gexc.ServiceUnavailable("commit failed")
            if self.attempts == 1 and race.get("barrier") is not None:
                race["barrier"].wait(timeout=10)                 # both have read the APPROVED record
                if self.role != race["first"]:
                    race["first_done"].wait(timeout=10)          # forced order: the other commits first
            try:
                with self.store.lock:
                    stale = any(self.store.versions.get(k, 0) != v for k, v in self.reads.items())
                    if not stale:
                        for key, fields in self.writes:
                            self.store.docs[key] = {**(self.store.docs.get(key) or {}), **fields}
                            self.store.versions[key] = self.store.versions.get(key, 0) + 1
                race["log"].append(f"{self.role}:{'aborted' if stale else 'committed'}")
            finally:
                if self.role == race.get("first"):
                    race["first_done"].set()
            self._clean_up()
            if stale:
                raise gexc.Aborted("concurrent modification")
            return []

    return Txn


def _race_guard_db(env, store, role, race):
    Txn = env.Txn

    class Client:
        def transaction(self):
            return Txn(store, role, race)

    client = Client()

    class Ref(env.DocumentReference):
        def get(self, field_paths=None, transaction=None, **kw):
            with store.lock:
                data, ver = copy.deepcopy(store.docs.get(self._path)), store.versions.get(self._path, 0)
            if transaction is not None:
                transaction.reads[self._path] = ver
            return _RaceSnap(self.id, data)

    class Query:
        def __init__(self, name, field, value):
            self.name, self.field, self.value = name, field, value

        def stream(self):
            with store.lock:
                rows = [_RaceSnap(k[1], copy.deepcopy(v)) for k, v in sorted(store.docs.items())
                        if k[0] == self.name and v.get(self.field) == self.value]
            return iter(rows)

    class Coll:
        def __init__(self, name):
            self.name = name

        def document(self, doc_id):
            return Ref(self.name, doc_id, client=client)

        def where(self, field, op, value):
            assert op == "=="
            return Query(self.name, field, value)

    class DB:
        def collection(self, name):
            return Coll(name)

        def transaction(self):
            return client.transaction()

    return DB()


class _RacePlainDoc:   # the default database (approval cards): a plain fake, so _cas_claim takes its non-txn path
    def __init__(self, docs, path):
        self.docs, self.path, self.id = docs, path, path.rsplit("/", 1)[-1]

    def get(self, transaction=None):
        return _RaceSnap(self.id, copy.deepcopy(self.docs.get(self.path)))

    def set(self, data, merge=False):
        self.docs[self.path] = {**((self.docs.get(self.path) or {}) if merge else {}), **copy.deepcopy(data)}


class _RacePlainDB:
    def __init__(self):
        self.docs = {}

    def collection(self, name):
        return _RaceSimpleColl(self, name)


class _RaceSimpleColl:
    def __init__(self, db, name):
        self.db, self.name = db, name

    def document(self, doc_id):
        return _RacePlainDoc(self.db.docs, f"{self.name}/{doc_id}")


def _race_seed(env, store, default):
    from datetime import datetime, timedelta, timezone
    t = datetime.now(timezone.utc)
    store.docs[("destructive_approvals", RACE_AID)] = {
        "status": "APPROVED", "action": "HELM_UNINSTALL", "product_id": RACE_PID, "project_id": RACE_CHILD,
        "project_number": "123456789012", "resource_name": None, "principal_type": "USER", "approved_by": RACE_ADMIN,
        "approved_by_role": "ADMIN", "approved_at": (t - timedelta(minutes=1)).isoformat(),
        "expires_at": (t + timedelta(minutes=14)).isoformat(), "binding": dict(RACE_BINDING),
        "binding_digest": env.digest, "request_id": "mcp-card-a"}
    default.docs[f"approval_requests/{RACE_CARD}"] = {
        "approval_type": "MCP_ACTION", "status": "PENDING", "product_id": RACE_PID, "mcp_action": "HELM_UNINSTALL",
        "mcp_project_id": RACE_CHILD, "mcp_binding": dict(RACE_BINDING), "mcp_binding_digest": env.digest}


def _race_reject(env, view, out):
    from unittest.mock import MagicMock
    s, appr = env.schemas, env.appr
    req = MagicMock()
    req.state.user_email, req.state.user_role, req.state.auth_method = RACE_ADMIN, appr.UserRole.ADMIN, "session"
    try:
        res = appr.decide_approval_request(RACE_CARD, s.ApprovalDecisionRequest(
            decision=s.ApprovalStatus.REJECTED, mcp_action=view["mcp_action"],
            mcp_binding_digest=view["mcp_binding_digest"], mcp_product_id=RACE_PID), req)
        out["reject"] = [200, res.mcp_revoked_count, res.mcp_consumed_before_reject]
    except Exception as e:  # noqa: BLE001
        out["reject"] = [getattr(e, "status_code", repr(e)), str(getattr(e, "detail", ""))[:60]]


def _race_consume(env, vending_guard, out):
    from datetime import datetime, timezone
    mcp = env.mcp_approvals
    try:
        res = mcp.consume(env.dg.FirestoreGuardStore(None, vending_guard), RACE_AID, action="HELM_UNINSTALL",
                          product_id=RACE_PID, project_id=RACE_CHILD, binding=dict(RACE_BINDING),
                          caller_email=RACE_CONSUMER, now=datetime.now(timezone.utc))
        out["consume"] = res["status"]
    except mcp.ConsumeRefused as e:
        out["consume"] = e.code
    except Exception as e:  # noqa: BLE001
        out["consume"] = repr(e)


def _race_scenario(env, first=None, commit_error=None):
    from unittest.mock import MagicMock, patch
    store, default = _RaceStore(), _RacePlainDB()
    _race_seed(env, store, default)
    race = {"log": [], "first": first, "first_done": threading.Event(), "commit_error": commit_error,
            "barrier": threading.Barrier(2) if first else None}
    cc_guard, vending_guard = _race_guard_db(env, store, "revoke", race), _race_guard_db(env, store, "consume", race)
    view = env.appr._mcp_action_view(default.docs[f"approval_requests/{RACE_CARD}"],
                                     env.schemas.ApprovalType.MCP_ACTION)
    out = {}
    with patch.object(env.appr, "db", default), patch.object(env.da, "get_guard_db", lambda: cc_guard), \
            patch.object(env.appr, "verify_workload_access", MagicMock(return_value=True)):
        threads = [threading.Thread(target=_race_reject, args=(env, view, out))]
        if first:
            threads.append(threading.Thread(target=_race_consume, args=(env, vending_guard, out)))
        for th in threads:
            th.start()
        for th in threads:
            th.join(timeout=30)
    rec = store.docs[("destructive_approvals", RACE_AID)]
    out.update(status=rec.get("status"), void_fields=sorted(k for k in rec if k.startswith("void")),
               consumed_fields=sorted(k for k in rec if k.startswith("consumed")),
               card_status=default.docs[f"approval_requests/{RACE_CARD}"].get("status"), log=race["log"])
    return out


def _revoke_race_harness():
    """The --revoke-race subprocess: three scenarios (revoke commits first, consume commits first, revoke commit
    error) and the facts the tests check about the real transaction paths."""
    import inspect
    env = _race_imports()
    result = {"revoke_first": _race_scenario(env, first="revoke"),
              "consume_first": _race_scenario(env, first="consume"),
              "commit_error": _race_scenario(env, commit_error="revoke"), "gcf_is_v1": env.gcf_is_v1,
              "dispatch_src_ok": "isinstance(ref, _FirestoreDocRef)" in inspect.getsource(env.da._run_record_txn),
              "network_attempts": env.ns["NETWORK_ATTEMPTS"]}
    print(json.dumps(result))


@pytest.fixture(scope="module")
def revoke_race():
    env = hermetic_guard.child_env(drop=("TEST_MODE", "K_SERVICE", "SESSION_SECRET", "ADMIN_EMAIL"),
                                   extra={"PROJECT_ID": "mock-stackvend-project", "GOOGLE_CLOUD_PROJECT": "mock-stackvend-project"})
    out = subprocess.run([sys.executable, os.path.abspath(__file__), "--revoke-race"],
                         capture_output=True, text=True, timeout=300, env=env)
    assert out.returncode == 0, out.stderr[-4000:]
    return json.loads(out.stdout.strip().splitlines()[-1])


def test_revoke_race_is_hermetic_and_uses_the_real_transaction_paths(revoke_race):
    assert revoke_race["network_attempts"] == []
    assert revoke_race["gcf_is_v1"] is True   # vending's gcf.transactional is the real firestore_v1.transactional
    assert revoke_race["dispatch_src_ok"] is True   # the CC's production path is a DocumentReference type check


def test_revoke_committed_first_wins_and_vending_refuses(revoke_race):
    r = revoke_race["revoke_first"]
    assert r["reject"] == [200, 1, 0] and r["consume"] == "APPROVAL_NOT_APPROVED", r
    assert (r["status"], r["consumed_fields"], r["card_status"]) == ("VOID", [], "REJECTED"), r
    assert r["void_fields"] == ["void_reason", "voided_at", "voided_by", "voided_by_card"], r
    assert r["log"].count("consume:aborted") == 1 and r["log"][0] == "revoke:committed", r


def test_consume_committed_first_is_kept_and_counted(revoke_race):
    r = revoke_race["consume_first"]
    assert r["consume"] == "CONSUMED" and r["reject"] == [200, 0, 1], r
    assert (r["status"], r["void_fields"], r["card_status"]) == ("CONSUMED", [], "REJECTED"), r
    assert r["consumed_fields"] == ["consumed_at", "consumed_by", "consumed_via"], r
    assert r["log"].count("revoke:aborted") == 1 and r["log"][0] == "consume:committed", r


def test_revoke_commit_error_fails_closed_and_the_card_stays_pending(revoke_race):
    r = revoke_race["commit_error"]
    assert r["reject"][0] == 503 and r["reject"][1].startswith("APPROVAL_REVOKE_FAILED"), r
    assert (r["status"], r["void_fields"], r["card_status"]) == ("APPROVED", [], "PENDING"), r


@pytest.fixture(scope="module")
def result():
    # hermetic_guard.child_env: Layer-0 env (ADC -> non-existent file, NO_GCE_CHECK, loopback proxy, guard shim)
    env = hermetic_guard.child_env(drop=("TEST_MODE", "K_SERVICE", "SESSION_SECRET", "ADMIN_EMAIL"),
                                   extra={"PROJECT_ID": "mock-stackvend-project", "GOOGLE_CLOUD_PROJECT": "mock-stackvend-project"})
    out = subprocess.run([sys.executable, os.path.abspath(__file__), "--harness"],
                         capture_output=True, text=True, timeout=300, env=env)
    assert out.returncode == 0, out.stderr[-4000:]
    return json.loads(out.stdout.strip().splitlines()[-1])


def test_hermetic(result):
    assert result["network_attempts"] == []


def test_two_concurrent_approvals_merge_exactly_once(result):
    r = result["concurrent"]
    assert r["outcomes"] == [200, 409], r
    assert r["merge_calls"] == 1, r
    assert (r["status"], r["merge_status"]) == ("APPROVED", "MERGED"), r
    # Contention really happened: one claim committed, the other was aborted by the transaction and retried.
    assert r["commit_log"].count("aborted") == 1 and r["commit_log"].count("committed") == 1, r


def test_single_decision_control(result):
    r = result["sequential_control"]
    assert (r["outcomes"], r["merge_calls"], r["status"]) == ([200], 1, "APPROVED"), r


def test_production_dispatch_is_a_type_check(result):
    assert result["dispatch_src_ok"] is True


if __name__ == "__main__" and "--harness" in sys.argv:
    _harness()
if __name__ == "__main__" and "--revoke-race" in sys.argv:
    _revoke_race_harness()
