"""Express create refuses concurrent in-flight runs and fences superseded runs.

Submitting a workload in the Control Center while its latest Express run is still in progress is refused
with HTTP 409 `EXPRESS_RUN_IN_FLIGHT` (nothing written). A run still marked non-terminal past
`EXPRESS_RUN_STALE_AFTER_SECONDS` is marked `FAILED` (`EXPRESS_RUN_LOST`) by the next create. A post-claim
create failure writes `pipeline_executions/{trace}` via `create()` as `EXPRESS_RUN_NOT_STARTED`, and running
Express tasks fence before VCS seed and before `/deploy` (`EXPRESS_RUN_SUPERSEDED` / `EXPRESS_RUN_FENCE_UNREADABLE`).

Hermetic: dict-backed Firestore fakes for route/fencing tests, and a clean subprocess with real
`google.cloud.firestore_v1.DocumentReference` subclasses + `firestore_v1.transactional` for concurrency
(the subprocess runs `tests/express_claim_concurrency_harness.py`, which imports nothing before the Control Center).
"""
import hermetic_guard  # noqa: F401,E402  (must stay the first import)

import ast
import inspect
import json
import logging
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from test_exp7_express_destroy_approval import _route, _run  # noqa: E402
from test_l19_11_access_intake import ADMIN_H, OLD_PUBLIC, FakeDB as CreateFakeDB, _client, cc  # noqa: E402,F401

EXPRESS_INSTANCES = [{"module_id": "compute-cloudrun", "instance_name": "api", "parameters": {}}]
# A stored PUBLIC_APP access record in the shape the create route writes (access_record of an intake answer).
PUBLIC_ACCESS = OLD_PUBLIC
# The request's PUBLIC_APP answer (AccessIntake: mode + the A8 answer, nothing else).
PUBLIC_BODY = {"mode": "PUBLIC_APP", "tenant_isolation_required": False}
CONCURRENCY_HARNESS = os.path.join(HERE, "express_claim_concurrency_harness.py")


def _now():
    return datetime.now(timezone.utc)


def _create_call(wl_routes, monkeypatch, body, initial=None, fake_db=None):
    from shared import settings as S

    store = fake_db if fake_db is not None else CreateFakeDB(initial)
    client = _client(wl_routes, monkeypatch, store)
    publisher = MagicMock()
    publisher.publish.return_value.result.return_value = "msg-1"
    express_calls = []
    monkeypatch.setattr(wl_routes, "execute_express_provisioning", lambda **k: express_calls.append(k))
    plat = S.PlatformSettings()
    with patch.dict(os.environ, {"GITHUB_OWNER": "example-org", "MANAGED_WORKLOADS_FOLDER_ID": "111111111111"}), \
         patch.object(wl_routes, "get_pubsub_publisher", return_value=publisher), \
         patch.object(wl_routes, "get_platform_settings", return_value=plat):
        resp = client.post(
            "/api/workloads",
            json={"product_id": "shop-app", "spec_content": "a shop", **body},
            headers=ADMIN_H,
        )
    return resp, store, publisher, express_calls


def _express_body(**extra):
    return {"creation_mode": "EXPRESS", "module_instances": EXPRESS_INSTANCES, **extra}


# ------------------------------------------------------------------------------------------- 1. negatives (do no harm)
@pytest.mark.parametrize("case,initial,body", [
    ("new_create_path", None, _express_body()),
    ("new_set_path", None, _express_body(access=dict(PUBLIC_BODY))),
    ("completed_express", {
        "workloads/shop-app": {"product_id": "shop-app", "status": "ACTIVE", "access": PUBLIC_ACCESS,
                               "express_run_trace_id": "express-shop-app-done",
                               "express_run_started_at": (_now() - timedelta(minutes=5)).isoformat()},
        "pipeline_executions/express-shop-app-done": {"status": "COMPLETED", "created_at": _now().isoformat()},
    }, _express_body()),
    ("failed_express", {
        "workloads/shop-app": {"product_id": "shop-app", "status": "FAILED", "access": PUBLIC_ACCESS,
                               "express_run_trace_id": "express-shop-app-fail",
                               "express_run_started_at": (_now() - timedelta(minutes=5)).isoformat()},
        "pipeline_executions/express-shop-app-fail": {"status": "FAILED", "created_at": _now().isoformat()},
    }, _express_body()),
    ("aborted_express", {
        "workloads/shop-app": {"product_id": "shop-app", "status": "DECOMMISSIONED", "access": PUBLIC_ACCESS,
                               "express_run_trace_id": "express-shop-app-abt",
                               "express_run_started_at": (_now() - timedelta(minutes=5)).isoformat()},
        "pipeline_executions/express-shop-app-abt": {"status": "ABORTED", "created_at": _now().isoformat()},
    }, _express_body()),
    ("no_express_trace", {
        "workloads/shop-app": {"product_id": "shop-app", "status": "ACTIVE", "access": PUBLIC_ACCESS},
    }, _express_body()),
    ("existing_agent_only", {
        "workloads/shop-app": {"product_id": "shop-app", "status": "ACTIVE", "creation_mode": "AGENT",
                               "express_run_trace_id": None, "express_run_started_at": None, "access": PUBLIC_ACCESS},
    }, {"creation_mode": "AGENT"}),
])
def test_negative_clear_cases_create_and_dispatch_as_before(cc, monkeypatch, case, initial, body):
    schemas, wl = cc
    resp, store, publisher, express_calls = _create_call(wl, monkeypatch, body, initial=initial)
    assert resp.status_code == 200, (case, resp.text)
    wdoc = store["workloads/shop-app"]
    if "access" in body:
        # the explicit answer is stored as the create route builds it (the claim path's merge write)
        assert wdoc["access"] == schemas.access_record(schemas.AccessIntake(**body["access"]).to_policy("intake"))
    if body.get("creation_mode") == "EXPRESS":
        assert len(express_calls) == 1
        assert wdoc["express_run_trace_id"] == express_calls[0]["trace_id"]
        assert isinstance(wdoc["express_run_started_at"], str) and wdoc["express_run_started_at"]
    else:
        assert publisher.publish.call_count == 1
        assert wdoc["express_run_trace_id"] is None
        assert wdoc["express_run_started_at"] is None


# ------------------------------------------------------------------------------------------- 2-4. in-flight 409
@pytest.mark.parametrize("mode", ["EXPRESS", "AGENT"])
def test_in_flight_express_run_refuses_resubmit_for_express_and_agent(cc, monkeypatch, mode):
    _, wl = cc
    started = (_now() - timedelta(minutes=10)).isoformat()
    initial = {
        "workloads/shop-app": {
            "product_id": "shop-app",
            "status": "PROVISIONING",
            "access": PUBLIC_ACCESS,
            "express_run_trace_id": "express-shop-app-live01",
            "express_run_started_at": started,
        },
        "pipeline_executions/express-shop-app-live01": {
            "trace_id": "express-shop-app-live01",
            "status": "IN_PROGRESS",
            "created_at": started,
        },
    }
    body = _express_body() if mode == "EXPRESS" else {"creation_mode": "AGENT"}
    resp, store, publisher, express_calls = _create_call(wl, monkeypatch, body, initial=initial)
    assert resp.status_code == 409, resp.text
    detail = resp.json()["detail"]
    assert detail["error_class"] == "EXPRESS_RUN_IN_FLIGHT"
    assert detail["product_id"] == "shop-app"
    assert detail["trace_id"] == "express-shop-app-live01"
    assert detail["started_at"] == started
    assert detail["retry_after"]
    assert int(resp.headers["Retry-After"]) > 0
    assert express_calls == []
    assert publisher.publish.call_count == 0
    assert store.writes == []
    assert store["workloads/shop-app"] == initial["workloads/shop-app"]


def test_in_flight_before_task_starts_is_refused(cc, monkeypatch):
    _, wl = cc
    started = (_now() - timedelta(minutes=1)).isoformat()
    initial = {
        "workloads/shop-app": {
            "product_id": "shop-app",
            "status": "PROVISIONING",
            "access": PUBLIC_ACCESS,
            "express_run_trace_id": "express-shop-app-queued",
            "express_run_started_at": started,
        },
    }
    resp, store, _, express_calls = _create_call(wl, monkeypatch, _express_body(), initial=initial)
    assert resp.status_code == 409
    assert resp.json()["detail"]["error_class"] == "EXPRESS_RUN_IN_FLIGHT"
    assert store.writes == [] and express_calls == []


# ------------------------------------------------------------------------------------------- 5. first create() -> 409
def test_first_create_without_access_then_immediate_resubmit_refuses_with_409(cc, monkeypatch):
    _, wl = cc
    store = CreateFakeDB()
    resp1, _, _, express_calls1 = _create_call(wl, monkeypatch, _express_body(), fake_db=store)
    assert resp1.status_code == 200, resp1.text
    trace1 = express_calls1[0]["trace_id"]
    wdoc = store["workloads/shop-app"]
    assert wdoc["express_run_trace_id"] == trace1
    assert isinstance(wdoc["express_run_started_at"], str) and wdoc["express_run_started_at"]

    writes_before = len(store.writes)
    resp2, _, _, express_calls2 = _create_call(wl, monkeypatch, _express_body(), fake_db=store)
    assert resp2.status_code == 409
    assert resp2.json()["detail"]["error_class"] == "EXPRESS_RUN_IN_FLIGHT"
    assert resp2.json()["detail"]["trace_id"] == trace1
    assert len(store.writes) == writes_before
    assert express_calls2 == []


# ------------------------------------------------------------------------------------------- 6-8. lost & start sources
def test_lost_run_marks_old_pipeline_failed_and_proceeds(cc, monkeypatch):
    _, wl = cc
    started = (_now() - timedelta(seconds=wl.EXPRESS_RUN_STALE_AFTER_SECONDS + 60)).isoformat()
    initial = {
        "workloads/shop-app": {
            "product_id": "shop-app",
            "status": "PROVISIONING",
            "access": PUBLIC_ACCESS,
            "express_run_trace_id": "express-shop-app-old01",
            "express_run_started_at": started,
        },
        "pipeline_executions/express-shop-app-old01": {
            "trace_id": "express-shop-app-old01",
            "status": "IN_PROGRESS",
            "current_stage": "TERRAFORM",
            "created_at": started,
            "stages": {
                "vending": {"status": "SUCCESS", "summary": "vended"},
                "hcl_synthesis": {"status": "SUCCESS", "summary": "synthesized"},
                "vcs_seed": {"status": "SUCCESS", "summary": "committed"},
                "terraform": {"status": "IN_FLIGHT", "summary": "applying"},
            },
        },
    }
    resp, store, _, express_calls = _create_call(wl, monkeypatch, _express_body(), initial=initial)
    assert resp.status_code == 200, resp.text
    old_pe = store["pipeline_executions/express-shop-app-old01"]
    assert old_pe["status"] == "FAILED"
    assert old_pe["current_stage"] == "FAILED"
    assert old_pe["error_class"] == "EXPRESS_RUN_LOST"
    assert started in old_pe["error_message"]
    assert str(int(wl.EXPRESS_RUN_STALE_AFTER_SECONDS)) in old_pe["error_message"]
    assert old_pe["stages"]["vending"]["status"] == "SUCCESS"
    assert old_pe["stages"]["terraform"]["status"] == "FAILED"
    assert old_pe["stages"]["terraform"]["error_class"] == "EXPRESS_RUN_LOST"
    wdoc = store["workloads/shop-app"]
    assert wdoc["express_run_trace_id"] == express_calls[0]["trace_id"] != "express-shop-app-old01"
    assert wdoc["previous_run_lost"]["trace_id"] == "express-shop-app-old01"
    assert wdoc["previous_run_lost"]["started_at"] == started


def test_lost_before_task_started_proceeds_with_no_old_pipeline_doc(cc, monkeypatch):
    _, wl = cc
    started = (_now() - timedelta(seconds=wl.EXPRESS_RUN_STALE_AFTER_SECONDS + 60)).isoformat()
    initial = {
        "workloads/shop-app": {
            "product_id": "shop-app",
            "status": "PROVISIONING",
            "access": PUBLIC_ACCESS,
            "express_run_trace_id": "express-shop-app-old02",
            "express_run_started_at": started,
        },
    }
    resp, store, _, express_calls = _create_call(wl, monkeypatch, _express_body(), initial=initial)
    assert resp.status_code == 200
    assert "pipeline_executions/express-shop-app-old02" not in store
    assert store["workloads/shop-app"]["express_run_trace_id"] == express_calls[0]["trace_id"]
    assert store["workloads/shop-app"]["previous_run_lost"]["trace_id"] == "express-shop-app-old02"


def test_start_sources_queued_task_uses_pipeline_created_at(cc, monkeypatch):
    _, wl = cc
    rec_started = (_now() - timedelta(seconds=wl.EXPRESS_RUN_STALE_AFTER_SECONDS + 60)).isoformat()
    task_started = (_now() - timedelta(minutes=10)).isoformat()
    initial = {
        "workloads/shop-app": {
            "product_id": "shop-app",
            "status": "PROVISIONING",
            "access": PUBLIC_ACCESS,
            "express_run_trace_id": "express-shop-app-q",
            "express_run_started_at": rec_started,
        },
        "pipeline_executions/express-shop-app-q": {"status": "IN_PROGRESS", "created_at": task_started},
    }
    resp, _, _, _ = _create_call(wl, monkeypatch, _express_body(), initial=initial)
    assert resp.status_code == 409
    assert resp.json()["detail"]["started_at"] == task_started


@pytest.mark.parametrize("bad_record_start", [None, "not-a-timestamp"])
def test_start_sources_missing_or_bad_record_start_falls_back_to_created_at(cc, monkeypatch, bad_record_start):
    _, wl = cc
    task_started = (_now() - timedelta(minutes=10)).isoformat()
    initial = {
        "workloads/shop-app": {
            "product_id": "shop-app",
            "status": "PROVISIONING",
            "access": PUBLIC_ACCESS,
            "express_run_trace_id": "express-shop-app-legacy",
            "express_run_started_at": bad_record_start,
        },
        "pipeline_executions/express-shop-app-legacy": {"status": "IN_PROGRESS", "created_at": task_started},
    }
    resp, _, _, _ = _create_call(wl, monkeypatch, _express_body(), initial=initial)
    assert resp.status_code == 409
    assert resp.json()["detail"]["error_class"] == "EXPRESS_RUN_IN_FLIGHT"


def test_start_sources_both_unknown_treated_as_lost_with_log(cc, monkeypatch, caplog):
    _, wl = cc
    initial = {
        "workloads/shop-app": {
            "product_id": "shop-app",
            "status": "PROVISIONING",
            "access": PUBLIC_ACCESS,
            "express_run_trace_id": "express-shop-app-unk",
            "express_run_started_at": "bad",
        },
        "pipeline_executions/express-shop-app-unk": {"status": "IN_PROGRESS", "created_at": "bad"},
    }
    with caplog.at_level(logging.WARNING):
        resp, store, _, _ = _create_call(wl, monkeypatch, _express_body(), initial=initial)
    assert resp.status_code == 200
    assert "EXPRESS_RUN_START_UNKNOWN" in store["pipeline_executions/express-shop-app-unk"]["error_message"]
    assert any("EXPRESS_RUN_START_UNKNOWN" in r.message for r in caplog.records)


def test_start_sources_missing_doc_and_missing_start_treated_as_lost(cc, monkeypatch):
    _, wl = cc
    initial = {
        "workloads/shop-app": {
            "product_id": "shop-app",
            "status": "PROVISIONING",
            "access": PUBLIC_ACCESS,
            "express_run_trace_id": "express-shop-app-nodoc",
        },
    }
    resp, store, _, express_calls = _create_call(wl, monkeypatch, _express_body(), initial=initial)
    assert resp.status_code == 200
    assert store["workloads/shop-app"]["express_run_trace_id"] == express_calls[0]["trace_id"]


# ------------------------------------------------------------------------------------------- 10-13. bound, writes, status
def test_boundary_at_bound_is_in_flight_and_one_second_past_is_lost(monkeypatch):
    cc_dir = os.path.join(REPO, "apps", "control-center")
    if cc_dir not in sys.path:
        monkeypatch.syspath_prepend(cc_dir)
    from routes import workloads as wl

    now = _now()
    bound = wl.EXPRESS_RUN_STALE_AFTER_SECONDS
    at_bound = (now - timedelta(seconds=bound)).isoformat()
    past_bound = (now - timedelta(seconds=bound + 1)).isoformat()
    assert wl._express_run_verdict(
        {"express_run_trace_id": "tr-1", "express_run_started_at": at_bound},
        {"status": "IN_PROGRESS", "created_at": at_bound},
        now,
    )[0] == "IN_FLIGHT"
    assert wl._express_run_verdict(
        {"express_run_trace_id": "tr-1", "express_run_started_at": past_bound},
        {"status": "IN_PROGRESS", "created_at": past_bound},
        now,
    )[0] == "LOST"


def test_bound_derivation(monkeypatch):
    cc_dir = os.path.join(REPO, "apps", "control-center")
    if cc_dir not in sys.path:
        monkeypatch.syspath_prepend(cc_dir)
    from routes import workloads as wl

    assert wl.EXPRESS_RUN_STALE_AFTER_SECONDS == (
        wl.EXPRESS_VEND_TIMEOUT_SECONDS + wl.EXPRESS_DEPLOY_TIMEOUT_SECONDS + 900.0
    )


def test_no_writes_before_claim_runtime_and_ast(cc, monkeypatch):
    _, wl = cc
    started = (_now() - timedelta(minutes=5)).isoformat()

    class _NoWriteDB(CreateFakeDB):
        def collection(self, name):
            col = super().collection(name)

            class _GuardedDoc:
                def __init__(self, inner):
                    self._inner = inner

                def get(self):
                    return self._inner.get()

                def set(self, *a, **k):
                    raise AssertionError(f"unexpected set on {self._inner.path}")

                def create(self, *a, **k):
                    raise AssertionError(f"unexpected create on {self._inner.path}")

                def update(self, *a, **k):
                    raise AssertionError(f"unexpected update on {self._inner.path}")

            class _GuardedCol:
                def document(self, doc_id=None):
                    return _GuardedDoc(col.document(doc_id))

            return _GuardedCol()

    initial = {
        "workloads/shop-app": {
            "product_id": "shop-app",
            "status": "PROVISIONING",
            "access": PUBLIC_ACCESS,
            "express_run_trace_id": "express-shop-app-nw",
            "express_run_started_at": started,
        },
        "pipeline_executions/express-shop-app-nw": {"status": "IN_PROGRESS", "created_at": started},
    }
    resp, _, publisher, express_calls = _create_call(wl, monkeypatch, _express_body(), fake_db=_NoWriteDB(initial))
    assert resp.status_code == 409
    assert express_calls == [] and publisher.publish.call_count == 0

    # AST half: in create_workload, every Firestore write (a set / create / update / delete on a `.document(...)` or
    # `.collection(...)` chain) and every publish sits inside the `try` that holds the claim, and the only one before
    # the claim call is the new-workload create() (the claim of a document that does not exist yet). Dict updates of
    # the record being built (`workload_record.update(...)`) are not writes and are not counted.
    fn = _function_def(wl, "create_workload")
    claim_calls = [n for n in ast.walk(fn) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                   and n.func.id == "_claim_workload_for_run"]
    assert len(claim_calls) == 1
    claim_call = claim_calls[0]
    claim_try = min((t for t in ast.walk(fn) if isinstance(t, ast.Try)
                     and any(n is claim_call for n in ast.walk(t))), key=lambda t: t.lineno)
    writes = [(n.lineno, n.func.attr) for n in ast.walk(fn) if _is_store_write(n)]
    assert writes
    assert all(line > claim_try.lineno for line, _ in writes), (claim_try.lineno, writes)
    before_claim = [(line, attr) for line, attr in writes if line < claim_call.lineno]
    assert [attr for _, attr in before_claim] == ["create"], before_claim


def _function_def(module, name):
    """The FunctionDef of `name` parsed from the module's file (top-level source, so no dedent is needed)."""
    with open(inspect.getsourcefile(module), encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
    return next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name)


def _receiver_is_store_ref(node):
    """True when `node` is a `<...>.document(...)` or `<...>.collection(...)` call (a Firestore reference)."""
    return (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr in ("document", "collection"))


def _is_store_write(node):
    if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
        return False
    if node.func.attr == "publish":
        return True
    return node.func.attr in ("set", "create", "update", "delete") and _receiver_is_store_ref(node.func.value)


@pytest.mark.parametrize("pipeline_doc,expected", [
    ({"created_at": (_now() - timedelta(minutes=10)).isoformat()}, "IN_FLIGHT"),
    ({"status": "IN_PROGRESS", "created_at": (_now() - timedelta(minutes=10)).isoformat()}, "IN_FLIGHT"),
    ({"status": "RUNNING", "created_at": (_now() - timedelta(minutes=10)).isoformat()}, "IN_FLIGHT"),
    ({"status": "COMPLETED", "created_at": (_now() - timedelta(minutes=10)).isoformat()}, "CLEAR"),
    ({"status": "FAILED", "created_at": (_now() - timedelta(minutes=10)).isoformat()}, "CLEAR"),
    ({"status": "ABORTED", "created_at": (_now() - timedelta(minutes=10)).isoformat()}, "CLEAR"),
])
def test_status_states_in_flight_vs_terminal(monkeypatch, pipeline_doc, expected):
    cc_dir = os.path.join(REPO, "apps", "control-center")
    if cc_dir not in sys.path:
        monkeypatch.syspath_prepend(cc_dir)
    from routes import workloads as wl

    verdict, _, _ = wl._express_run_verdict(
        {"express_run_trace_id": "tr-s", "express_run_started_at": _now().isoformat()},
        pipeline_doc,
        _now(),
    )
    assert verdict == expected


# ------------------------------------------------------------------------------------------- 14-16. failures, decomm, post-claim
@pytest.mark.parametrize("fail_path", ["workloads/shop-app", "pipeline_executions/express-shop-app-r"])
def test_claim_read_failure_returns_503_with_no_writes(cc, monkeypatch, fail_path):
    _, wl = cc
    started = (_now() - timedelta(minutes=5)).isoformat()

    class _ClaimReadFailDB(CreateFakeDB):
        """Only a read of `fail_path` made by the claim itself fails: every read before the claim (the rename guard,
        the access read, the stored-document read) succeeds, so the 503 can only come from the claim."""

        in_claim_read = False

        def collection(self, name):
            col = super().collection(name)
            orig_document = col.document
            db_self = self

            def _document(doc_id=None):
                doc = orig_document(doc_id)
                orig_get = doc.get

                def _get():
                    if db_self.in_claim_read and doc.path == fail_path:
                        raise RuntimeError("firestore down")
                    return orig_get()

                doc.get = _get
                return doc

            col.document = _document
            return col

    initial = {
        "workloads/shop-app": {
            "product_id": "shop-app",
            "status": "PROVISIONING",
            "access": PUBLIC_ACCESS,
            "express_run_trace_id": "express-shop-app-r",
            "express_run_started_at": started,
        },
        "pipeline_executions/express-shop-app-r": {"status": "IN_PROGRESS", "created_at": started},
    }
    store = _ClaimReadFailDB(initial)
    real_read_claim_doc = wl._read_claim_doc
    claim_reads = []

    def _spy_read_claim_doc(read_fn, label):
        claim_reads.append(label)
        store.in_claim_read = True
        try:
            return real_read_claim_doc(read_fn, label)
        finally:
            store.in_claim_read = False

    monkeypatch.setattr(wl, "_read_claim_doc", _spy_read_claim_doc)
    resp, _, _, express_calls = _create_call(wl, monkeypatch, _express_body(), fake_db=store)
    assert resp.status_code == 503, resp.text
    assert resp.json()["detail"] == f"{fail_path} unreadable (RuntimeError)"
    # the claim ran and stopped at exactly the read that failed
    assert claim_reads[-1] == fail_path
    assert claim_reads == ["workloads/shop-app", "pipeline_executions/express-shop-app-r"][:len(claim_reads)]
    assert store.writes == [] and express_calls == []


def test_claim_checks_document_reference_not_db(monkeypatch):
    cc_dir = os.path.join(REPO, "apps", "control-center")
    if cc_dir not in sys.path:
        monkeypatch.syspath_prepend(cc_dir)
    from routes import workloads as wl

    src = inspect.getsource(wl._claim_workload_for_run)
    assert "isinstance(workload_ref, DocumentReference)" in src
    assert "isinstance(db" not in src


def test_decommissioned_workload_with_in_flight_express_pipeline_still_refused(cc, monkeypatch):
    _, wl = cc
    started = (_now() - timedelta(minutes=5)).isoformat()
    initial = {
        "workloads/shop-app": {
            "product_id": "shop-app",
            "status": "DECOMMISSIONED",
            "access": PUBLIC_ACCESS,
            "express_run_trace_id": "express-shop-app-dec",
            "express_run_started_at": started,
        },
        "pipeline_executions/express-shop-app-dec": {"status": "IN_PROGRESS", "created_at": started},
    }
    resp, store, _, express_calls = _create_call(wl, monkeypatch, _express_body(), initial=initial)
    assert resp.status_code == 409
    assert resp.json()["detail"]["error_class"] == "EXPRESS_RUN_IN_FLIGHT"
    assert store.writes == [] and express_calls == []


def test_post_claim_feature_request_failure_marks_not_started_and_allows_retry(cc, monkeypatch):
    _, wl = cc

    class _FailFeatureRequestDB(CreateFakeDB):
        def __init__(self):
            super().__init__()
            self.fail_fr = True

        def collection(self, name):
            col = super().collection(name)
            db_ref = self

            class _Doc:
                def __init__(self, inner):
                    self._inner = inner

                def get(self):
                    return self._inner.get()

                def set(self, data, merge=False):
                    if name == "feature_requests" and db_ref.fail_fr:
                        raise RuntimeError("feature_requests write failed")
                    return self._inner.set(data, merge=merge)

                def create(self, data):
                    return self._inner.create(data)

            class _Col:
                def document(self, doc_id=None):
                    return _Doc(col.document(doc_id))

            return _Col()

    store = _FailFeatureRequestDB()
    resp1, _, _, express_calls1 = _create_call(wl, monkeypatch, _express_body(), fake_db=store)
    assert resp1.status_code == 500
    assert express_calls1 == []
    trace1 = store["workloads/shop-app"]["express_run_trace_id"]
    pe1 = store[f"pipeline_executions/{trace1}"]
    assert pe1["status"] == "FAILED"
    assert pe1["current_stage"] == "FAILED"
    assert pe1["error_class"] == "EXPRESS_RUN_NOT_STARTED"

    store.fail_fr = False
    resp2, _, _, express_calls2 = _create_call(wl, monkeypatch, _express_body(), fake_db=store)
    assert resp2.status_code == 200, resp2.text
    assert len(express_calls2) == 1
    assert store["workloads/shop-app"]["express_run_trace_id"] == express_calls2[0]["trace_id"] != trace1


def test_post_claim_failure_when_pipeline_create_also_raises_logs_error(cc, monkeypatch, caplog):
    _, wl = cc

    class _FailFRAndPECreateDB(CreateFakeDB):
        def collection(self, name):
            col = super().collection(name)

            class _Doc:
                def __init__(self, inner):
                    self._inner = inner

                def get(self):
                    return self._inner.get()

                def set(self, data, merge=False):
                    if name == "feature_requests":
                        raise RuntimeError("fr down")
                    return self._inner.set(data, merge=merge)

                def create(self, data):
                    if name == "pipeline_executions":
                        raise RuntimeError("pe create down")
                    return self._inner.create(data)

            class _Col:
                def document(self, doc_id=None):
                    return _Doc(col.document(doc_id))

            return _Col()

    store = _FailFRAndPECreateDB()
    with caplog.at_level(logging.ERROR):
        resp, _, _, _ = _create_call(wl, monkeypatch, _express_body(), fake_db=store)
    assert resp.status_code == 500
    assert any("EXPRESS_RUN_NOT_STARTED" in r.message and r.levelno == logging.ERROR for r in caplog.records)


# ------------------------------------------------------------------------------------------- 17. fencing
def test_fence_before_vcs_seed_stops_superseded_run(monkeypatch):
    wl, store, tfm = _route(monkeypatch)
    store.docs["workloads/exp-app"] = {"product_id": "exp-app", "status": "PROVISIONING", "express_run_trace_id": "tr-exp7"}

    real_synth_cls = wl.ExpressHCLSynthesizer

    class _SupersedingSynthesizer(real_synth_cls):
        def synthesize_workload(self, *a, **k):
            out = super().synthesize_workload(*a, **k)
            store.docs["workloads/exp-app"]["express_run_trace_id"] = "express-exp-app-newer"
            return out

    monkeypatch.setattr(wl, "ExpressHCLSynthesizer", _SupersedingSynthesizer)
    _run(wl)
    pe = store.docs["pipeline_executions/tr-exp7"]
    assert pe["status"] == "FAILED"
    assert pe["error_class"] == "EXPRESS_RUN_SUPERSEDED"
    assert pe["stages"]["vcs_seed"]["status"] == "FAILED"
    assert pe["stages"]["vcs_seed"]["error_class"] == "EXPRESS_RUN_SUPERSEDED"
    assert pe["stages"]["terraform"]["status"] == "SKIPPED"
    assert store.docs["workloads/exp-app"]["status"] == "PROVISIONING"
    wl.VCSProviderFactory.get_provider.assert_not_called()
    tfm.assert_not_called()


def test_fence_before_deploy_stops_superseded_run(monkeypatch):
    wl, store, tfm = _route(monkeypatch)
    store.docs["workloads/exp-app"] = {"product_id": "exp-app", "status": "PROVISIONING", "express_run_trace_id": "tr-exp7"}

    provider = MagicMock()

    def _commit_and_supersede(**kw):
        store.docs["workloads/exp-app"]["express_run_trace_id"] = None
        return "deadbeef"

    provider.commit_files.side_effect = _commit_and_supersede
    wl.VCSProviderFactory.get_provider.return_value = provider
    _run(wl)
    pe = store.docs["pipeline_executions/tr-exp7"]
    assert pe["status"] == "FAILED"
    assert pe["error_class"] == "EXPRESS_RUN_SUPERSEDED"
    provider.commit_files.assert_called_once()
    # the fake merges top-level keys only, so the vcs_seed stage is read from its last write
    assert _last_stage_write(store, "pipeline_executions/tr-exp7", "vcs_seed")["status"] == "SUCCESS"
    assert pe["stages"]["terraform"]["status"] == "FAILED"
    assert pe["stages"]["terraform"]["error_class"] == "EXPRESS_RUN_SUPERSEDED"
    assert store.docs["workloads/exp-app"]["status"] == "PROVISIONING"
    tfm.assert_not_called()


def test_fence_read_failure_stops_run_fail_closed(monkeypatch):
    wl, store, tfm = _route(monkeypatch)
    store.docs["workloads/exp-app"] = {"product_id": "exp-app", "status": "PROVISIONING", "express_run_trace_id": "tr-exp7"}

    real_collection = store.collection

    class _FenceFailCol:
        def __init__(self, inner, name):
            self._inner = inner
            self._name = name

        def document(self, doc_id):
            d = self._inner.document(doc_id)
            if self._name == "workloads" and doc_id == "exp-app":
                orig_get = d.get

                def _fail_get():
                    if "hcl_synthesis" in (store.docs.get("pipeline_executions/tr-exp7", {}).get("stages") or {}) \
                            and store.docs["pipeline_executions/tr-exp7"]["stages"]["hcl_synthesis"].get("status") == "SUCCESS":
                        raise RuntimeError("fence read failed")
                    return orig_get()

                d.get = _fail_get
            return d

    store.collection = lambda name: _FenceFailCol(real_collection(name), name)
    _run(wl)
    pe = store.docs["pipeline_executions/tr-exp7"]
    assert pe["status"] == "FAILED"
    assert pe["error_class"] == "EXPRESS_RUN_FENCE_UNREADABLE"
    assert pe["stages"]["vcs_seed"]["status"] == "FAILED"
    wl.VCSProviderFactory.get_provider.assert_not_called()
    tfm.assert_not_called()


def test_fence_negative_unchanged_trace_completes_active(monkeypatch):
    wl, store, tfm = _route(monkeypatch)
    store.docs["workloads/exp-app"] = {"product_id": "exp-app", "status": "PROVISIONING", "express_run_trace_id": "tr-exp7"}
    _run(wl)
    assert store.docs["workloads/exp-app"]["status"] == "ACTIVE"
    assert store.docs["pipeline_executions/tr-exp7"]["status"] == "COMPLETED"
    assert tfm.call_args.kwargs["path"] == "/deploy"


def test_fence_negative_non_dict_record_passes_like_a_record_without_the_field(monkeypatch):
    """Do no harm: a workload record whose to_dict() is not a mapping names no run owner, so the fence passes (as a
    record without `express_run_trace_id` does); only a read that raises is EXPRESS_RUN_FENCE_UNREADABLE."""
    wl, store, tfm = _route(monkeypatch)
    store.docs["workloads/exp-app"] = {"product_id": "exp-app", "status": "PROVISIONING", "express_run_trace_id": "tr-exp7"}

    class _NonDictSnap:
        exists = True

        def to_dict(self):
            return ["not", "a", "mapping"]

    state = {"in_fence": False}
    real_collection = store.collection

    class _FenceCol:
        def __init__(self, inner, name):
            self._inner, self._name = inner, name

        def __getattr__(self, attr):   # every other collection call goes to the fake unchanged
            return getattr(self._inner, attr)

        def document(self, doc_id=None):
            d = self._inner.document(doc_id)
            if self._name == "workloads" and doc_id == "exp-app":
                orig_get = d.get
                d.get = lambda *a, **k: _NonDictSnap() if state["in_fence"] else orig_get(*a, **k)
            return d

    store.collection = lambda name: _FenceCol(real_collection(name), name)
    real_fence = wl._check_express_run_fence
    fence_results = []

    def _spy_fence(product_id, trace_id):
        state["in_fence"] = True
        try:
            result = real_fence(product_id, trace_id)
        finally:
            state["in_fence"] = False
        fence_results.append(result)
        return result

    monkeypatch.setattr(wl, "_check_express_run_fence", _spy_fence)
    _run(wl)
    assert fence_results == [None, None]   # both fences ran on the non-dict record and passed
    wl.VCSProviderFactory.get_provider.return_value.commit_files.assert_called_once()
    assert tfm.call_args.kwargs["path"] == "/deploy"
    assert store.docs["pipeline_executions/tr-exp7"]["status"] == "COMPLETED"
    assert store.docs["workloads/exp-app"]["status"] == "ACTIVE"


def _last_stage_write(store, path, stage):
    """The last value written for `stage` on `path`. The fake store merges top-level keys only (a later stage write
    replaces the whole `stages` map; Firestore merges nested maps), so earlier stages are read from the writes."""
    for wpath, data, _merge in reversed(store.writes):
        stages = data.get("stages") if wpath == path else None
        if isinstance(stages, dict) and stage in stages:
            return stages[stage]
    raise AssertionError(f"no write of stage {stage!r} on {path}")


# ------------------------------------------------------------------------------------------- 18. pure verdict table
def test_pure_verdict_table(monkeypatch):
    cc_dir = os.path.join(REPO, "apps", "control-center")
    if cc_dir not in sys.path:
        monkeypatch.syspath_prepend(cc_dir)
    from routes import workloads as wl

    now = _now()
    fresh = (now - timedelta(minutes=5)).isoformat()
    stale = (now - timedelta(seconds=wl.EXPRESS_RUN_STALE_AFTER_SECONDS + 10)).isoformat()

    assert wl._express_run_verdict(None, None, now)[0] == "CLEAR"
    assert wl._express_run_verdict({}, None, now)[0] == "CLEAR"
    assert wl._express_run_verdict({"express_run_trace_id": None}, None, now)[0] == "CLEAR"
    assert wl._express_run_verdict({"express_run_trace_id": "t", "express_run_started_at": fresh}, None, now)[0] == "IN_FLIGHT"
    assert wl._express_run_verdict({"express_run_trace_id": "t", "express_run_started_at": stale}, None, now)[0] == "LOST"
    assert wl._express_run_verdict({"express_run_trace_id": "t"}, None, now) == ("LOST", None, None)
    assert wl._express_run_verdict(
        {"express_run_trace_id": "t", "express_run_started_at": stale},
        {"status": "IN_PROGRESS", "created_at": fresh},
        now,
    )[0] == "IN_FLIGHT"
    assert wl._express_run_verdict(
        {"express_run_trace_id": "t", "express_run_started_at": fresh},
        {"status": "COMPLETED", "created_at": fresh},
        now,
    )[0] == "CLEAR"


# ------------------------------------------------------------------------------------------- 9. concurrency subprocess
@pytest.fixture(scope="module")
def concurrency_result():
    # The harness runs as its own __main__ in a clean child, so `shared` is first imported inside the Control Center
    # prefix (this module's helper imports would bind it to another service's copy).
    env = hermetic_guard.child_env(
        drop=("TEST_MODE", "K_SERVICE", "SESSION_SECRET", "ADMIN_EMAIL"),
        extra={"PROJECT_ID": "mock-stackvend-project", "GOOGLE_CLOUD_PROJECT": "mock-stackvend-project"},
    )
    proc = subprocess.run(
        [sys.executable, CONCURRENCY_HARNESS, "--concurrency"],
        capture_output=True,
        text=True,
        timeout=300,
        env=env,
    )
    assert proc.returncode == 0, proc.stderr[-4000:]
    return json.loads(proc.stdout.strip().splitlines()[-1])


def test_concurrency_hermetic(concurrency_result):
    assert concurrency_result["network_attempts"] == []


def test_concurrency_two_express_creates_claim_exactly_once(concurrency_result):
    r = concurrency_result["two_express"]
    codes = sorted(o[1] for o in r["outcomes"])
    assert codes == [200, 409], r
    loser = [o for o in r["outcomes"] if o[1] == 409][0]
    assert loser[2] == "EXPRESS_RUN_IN_FLIGHT", r
    assert r["express_calls"] == 1, r
    assert r["stored_trace"] == r["express_trace"] and r["stored_trace"], r
    assert r["max_attempts"] >= 2, r
    assert r["commit_log"].count("aborted") == 1 and r["commit_log"].count("committed") == 1, r


def test_concurrency_agent_and_express_never_clobber_express_trace(concurrency_result):
    exp_first = concurrency_result["express_wins_over_agent"]
    assert dict((o[0], (o[1], o[2])) for o in exp_first["outcomes"]) == {
        "EXPRESS": (200, None),
        "AGENT": (409, "EXPRESS_RUN_IN_FLIGHT"),
    }, exp_first
    assert exp_first["stored_trace"] == exp_first["express_trace"] and exp_first["stored_trace"], exp_first
    assert exp_first["commit_log"].count("aborted") == 1, exp_first

    agent_first = concurrency_result["agent_wins_then_express"]
    assert dict((o[0], (o[1], o[2])) for o in agent_first["outcomes"]) == {
        "AGENT": (200, None),
        "EXPRESS": (200, None),
    }, agent_first
    assert agent_first["stored_trace"] == agent_first["express_trace"] and agent_first["stored_trace"], agent_first
    assert agent_first["commit_log"].count("aborted") == 1 and agent_first["commit_log"].count("committed") == 2, agent_first


def test_concurrency_exhausted_attempts_returns_503_claim_contended(concurrency_result):
    r = concurrency_result["contended_503"]
    # outcomes come back through JSON: each outcome is a list
    assert r["outcomes"] == [["EXPRESS_ONLY", 503, "EXPRESS_RUN_CLAIM_CONTENDED"]], r
    assert r["express_calls"] == 0, r
    assert r["stored_trace"] is None, r
    # the library retried until its attempts ran out (the exhaustion ValueError chained from Aborted)
    assert r["commit_log"] == ["aborted"] * 5 and r["max_attempts"] == 5, r


def test_concurrency_negative_other_value_error_is_not_a_claim_contention(concurrency_result):
    """Do no harm: only the library's exhaustion error (a ValueError chained from Aborted) is the typed 503; any other
    ValueError from the transaction keeps the route's generic failure and nothing is recorded as claimed."""
    r = concurrency_result["plain_value_error"]
    assert r["outcomes"] == [["EXPRESS_ONLY", 500, None]], r
    assert r["express_calls"] == 0, r
    assert r["stored_trace"] is None, r
    assert r["commit_log"] == ["value_error"] and r["max_attempts"] == 1, r
