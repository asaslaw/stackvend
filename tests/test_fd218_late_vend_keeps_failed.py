"""A synchronous vend that finishes after the Control Center stopped waiting keeps the workload FAILED.

When the Control Center stops waiting for `/vend-all`, it records `express_vend_abandoned` (with trace and class)
and the current run owner `express_run_trace_id`. A vend carrying that abandoned trace never overwrites `status`
in `vend_gcp_project`, and leaves a typed `VENDING.LATE_VEND_COMPLETED` note if that run still owns a `FAILED`
record. The Control Center exposes `failure_reason`, `late_vend_completion`, and `abandon_check_unread` on the
details response and renders them on the workload panel only when `status == 'FAILED'`.

Hermetic: dict-backed Firestore fakes, mocked Resource Manager / VCS / terraform calls.
"""
import hermetic_guard  # noqa: F401,E402  (must stay the first import)

import ast
import copy
import inspect
import json
import logging
import os
import sys
from unittest.mock import MagicMock, patch

import httpx
import pytest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

import destructive_guard_fakes as f  # noqa: E402
from test_destructive_guard_vending import (  # noqa: E402,F401
    _freeze_setting_without_firestore,
    _vend_crm,
    _vend_engine,
    vmain,
)
from test_l19_11_access_intake import (  # noqa: E402,F401
    ADMIN_H,
    FakeDB as CreateFakeDB,
    _client,
    cc,
)

VENDING_MAIN = f.load_vending_main()
VENDING_MOD = sys.modules[VENDING_MAIN.ProjectRepoVendingEngine.__module__]
PID = "fresh-svc"
PROJ = "fresh-svc-123abc"
ABANDONED_TIME = "2026-12-16T00:00:00+00:00"


def _abandoned(trace_id="tr-a", error_class="EXPRESS_VENDING_OUTCOME_UNKNOWN"):
    return {"trace_id": trace_id, "error_class": error_class, "recorded_at": ABANDONED_TIME}


def _setup_vending_env(monkeypatch):
    monkeypatch.setenv("STACKVEND_MANAGED_TAG_VALUE", f.TAG)
    monkeypatch.delenv("STACKVEND_GUARD_FIRESTORE_DATABASE", raising=False)


def _engine(monkeypatch, db, *, runner_mode="PLATFORM", github_repo="acme/fresh-svc"):
    _setup_vending_env(monkeypatch)
    eng = _vend_engine(VENDING_MAIN, db, _vend_crm(project_id=PROJ))
    eng.github_owner = "acme"
    monkeypatch.setattr(eng, "runner_identity_mode", lambda: runner_mode)
    repo_calls = []

    def _fake_repo(product_id, **kw):
        repo_calls.append((product_id, kw))
        return {
            "full_name": github_repo,
            "repo_name": github_repo.split("/", 1)[-1],
            "repository_id": 4242,
            "reused_existing": False,
        }

    monkeypatch.setattr(eng, "vend_github_repo", _fake_repo)
    pin_calls = []
    monkeypatch.setattr(eng, "_pin_runner_repository", lambda *a, **k: pin_calls.append((a, k)))
    monkeypatch.setattr(eng, "_ensure_runner_identity", lambda *a, **k: {"status": "READY"})
    return eng, repo_calls, pin_calls


def _capture_callbacks(monkeypatch):
    cbmod = sys.modules[VENDING_MAIN.guaranteed_callback_scope.__module__]
    sent = []

    def _send(callback_url, payload, timeout=15, max_attempts=5):
        json.dumps(payload)
        sent.append(copy.deepcopy(payload))
        return {}

    monkeypatch.setattr(cbmod.CallbackDeliveryClient, "send_callback", staticmethod(_send))
    return sent


class _ReadThresholdDB(f.FakeDB):
    """Fails reads of `path` after `allow_reads` successful reads; optional write failure on `fail_set_after`."""

    def __init__(self, path, allow_reads=1, fail_set_after=None):
        super().__init__()
        self._target_path = path
        self._allow_reads = allow_reads
        self._read_count = 0
        self._fail_set_after = fail_set_after
        self._set_count = 0

    def _maybe_fail(self, path):
        if path == self._target_path:
            self._read_count += 1
            if self._read_count > self._allow_reads:
                raise RuntimeError(f"503 Service Unavailable reading {path}")
        super()._maybe_fail(path)

    def _maybe_fail_write(self, path):
        if path == self._target_path and self._fail_set_after is not None:
            self._set_count += 1
            if self._set_count > self._allow_reads_writes_threshold():
                raise RuntimeError(f"503 Service Unavailable writing {path}")
        super()._maybe_fail_write(path)

    def _allow_reads_writes_threshold(self):
        return self._fail_set_after


# ------------------------------------------------------------------------------------------- 1. negatives (do no harm)
@pytest.mark.parametrize("case,extra_doc,trace_id", [
    ("no_marker", {"status": "PROVISIONING"}, "tr-1"),
    ("other_trace_marker", {"status": "PROVISIONING", "express_vend_abandoned": _abandoned("tr-old")}, "tr-new"),
    ("non_dict_marker", {"status": "PROVISIONING", "express_vend_abandoned": "tr-1"}, "tr-1"),
])
def test_negative_normal_and_non_matching_vends_write_provisioned_as_before(monkeypatch, case, extra_doc, trace_id):
    db = f.FakeDB()
    db.docs[f"workloads/{PID}"] = {"product_id": PID, **extra_doc}
    eng, _, _ = _engine(monkeypatch, db)
    res = eng.vend_all(PID, trace_id, folder_id=f.ROOT, force_new_project_id=PROJ, vcs_provider="GITHUB")
    assert res["status"] == "WORKLOAD_VENDED"
    wdoc = db.doc(f"workloads/{PID}")
    assert wdoc["status"] == "PROVISIONED"
    assert "late_vend_completion" not in wdoc
    assert "abandon_check_unread" not in wdoc
    gcp_writes = [w[2] for w in db.writes if w[0] == "set" and w[1] == f"workloads/{PID}" and "project_id" in w[2]]
    assert gcp_writes[-1]["status"] == "PROVISIONED"
    assert "abandon_check_unread" not in gcp_writes[-1]


def test_negative_agent_async_vend_with_express_marker_writes_provisioned(monkeypatch):
    sent = _capture_callbacks(monkeypatch)
    db = f.FakeDB()
    db.docs[f"workloads/{PID}"] = {
        "product_id": PID,
        "status": "FAILED",
        "express_vend_abandoned": _abandoned("express-fresh-svc-111111"),
        "express_run_trace_id": "express-fresh-svc-111111",
        "failure_reason": "EXPRESS_VENDING_OUTCOME_UNKNOWN: timed out",
    }
    eng, _, _ = _engine(monkeypatch, db)
    # the async request names no project id: the engine generates one; pin it to the project the CRM fake reports
    monkeypatch.setattr(eng, "generate_project_id", lambda product_id: PROJ)
    monkeypatch.setattr(VENDING_MAIN, "vending_engine", eng)
    req = VENDING_MAIN.AsyncVendingRequest(
        product_id=PID,
        trace_id="tr-async",
        callback_url="http://127.0.0.1:9/cb",
        folder_id=f.ROOT,   # the async request has no project-id field: the project id comes from the product id
        vcs_provider="GITHUB",
    )
    VENDING_MAIN.run_vending_in_background(req)
    assert sent[0]["status"] == "SUCCESS"
    wdoc = db.doc(f"workloads/{PID}")
    assert wdoc["status"] == "PROVISIONED"
    assert "late_vend_completion" not in wdoc


# ------------------------------------------------------------------------------------------- 2. status guard
@pytest.mark.parametrize("initial_status", ["FAILED", "PROVISIONING", "ACTIVE", "DECOMMISSIONED"])
def test_status_guard_never_writes_status_for_abandoned_trace(monkeypatch, caplog, initial_status):
    db = f.FakeDB()
    db.docs[f"workloads/{PID}"] = {
        "product_id": PID,
        "status": initial_status,
        "express_vend_abandoned": _abandoned("tr-abandoned"),
    }
    eng, _, _ = _engine(monkeypatch, db)
    with caplog.at_level(logging.WARNING):
        res = eng.vend_gcp_project(PID, "tr-abandoned", folder_id=f.ROOT, force_new_project_id=PROJ)
    assert res["status"] == "PROJECT_VENDED"
    wdoc = db.doc(f"workloads/{PID}")
    assert wdoc["status"] == initial_status
    assert wdoc["project_id"] == PROJ
    assert wdoc["project_number"] == f.NUMBER
    gcp_writes = [w[2] for w in db.writes if w[0] == "set" and w[1] == f"workloads/{PID}" and "project_id" in w[2]]
    assert "status" not in gcp_writes[-1]
    assert any("VENDING.LATE_VEND_AFTER_ABANDON" in r.message and r.levelno == logging.WARNING for r in caplog.records)


# ------------------------------------------------------------------------------------------- 3-5. completion note
def test_completion_note_written_when_abandoned_run_still_owns_failed_record(monkeypatch):
    db = f.FakeDB()
    prev_reason = "EXPRESS_VENDING_OUTCOME_UNKNOWN: timed out"
    db.docs[f"workloads/{PID}"] = {
        "product_id": PID,
        "status": "FAILED",
        "express_vend_abandoned": _abandoned("tr-a", "EXPRESS_VENDING_OUTCOME_UNKNOWN"),
        "express_run_trace_id": "tr-a",
        "failure_reason": prev_reason,
    }
    eng, repo_calls, pin_calls = _engine(monkeypatch, db, runner_mode="PER_WORKLOAD")
    res = eng.vend_all(PID, "tr-a", folder_id=f.ROOT, force_new_project_id=PROJ, vcs_provider="GITHUB")
    assert res["status"] == "WORKLOAD_VENDED"
    assert len(repo_calls) == 1
    assert len(pin_calls) == 1
    wdoc = db.doc(f"workloads/{PID}")
    assert wdoc["status"] == "FAILED"
    assert wdoc["failure_reason"].startswith("VENDING.LATE_VEND_COMPLETED: ")
    assert "tr-a" in wdoc["failure_reason"]
    assert PROJ in wdoc["failure_reason"]
    assert "EXPRESS_VENDING_OUTCOME_UNKNOWN" in wdoc["failure_reason"]
    note = wdoc["late_vend_completion"]
    assert note["trace_id"] == "tr-a"
    assert note["project_id"] == PROJ
    assert note["abandoned_class"] == "EXPRESS_VENDING_OUTCOME_UNKNOWN"
    assert note["previous_failure_reason"] == prev_reason
    assert note["completed_at"]


def test_completion_note_skipped_when_later_run_owns_record(monkeypatch):
    db = f.FakeDB()
    b_reason = "EXPRESS_SYNTHESIS_ERROR: boom"
    db.docs[f"workloads/{PID}"] = {
        "product_id": PID,
        "status": "FAILED",
        "express_vend_abandoned": _abandoned("tr-a", "EXPRESS_VENDING_OUTCOME_UNKNOWN"),
        "express_run_trace_id": "tr-b",
        "failure_reason": b_reason,
    }
    eng, _, _ = _engine(monkeypatch, db)
    eng.vend_all(PID, "tr-a", folder_id=f.ROOT, force_new_project_id=PROJ, vcs_provider="GITHUB")
    wdoc = db.doc(f"workloads/{PID}")
    assert wdoc["status"] == "FAILED"
    assert wdoc["failure_reason"] == b_reason
    assert "late_vend_completion" not in wdoc


@pytest.mark.parametrize("stored_reason", [None, 12345])
def test_edge_non_string_previous_failure_reason_is_copied_verbatim(monkeypatch, stored_reason):
    db = f.FakeDB()
    db.docs[f"workloads/{PID}"] = {
        "product_id": PID,
        "status": "FAILED",
        "express_vend_abandoned": _abandoned("tr-a"),
        "express_run_trace_id": "tr-a",
        "failure_reason": stored_reason,
    }
    eng, _, _ = _engine(monkeypatch, db)
    eng.vend_all(PID, "tr-a", folder_id=f.ROOT, force_new_project_id=PROJ, vcs_provider="GITHUB")
    wdoc = db.doc(f"workloads/{PID}")
    assert wdoc["late_vend_completion"]["previous_failure_reason"] == stored_reason


def test_edge_absent_express_run_trace_id_writes_no_note(monkeypatch):
    db = f.FakeDB()
    db.docs[f"workloads/{PID}"] = {
        "product_id": PID,
        "status": "FAILED",
        "express_vend_abandoned": _abandoned("tr-a"),
        "failure_reason": "EXPRESS_VENDING_OUTCOME_UNKNOWN: timed out",
    }
    eng, _, _ = _engine(monkeypatch, db)
    eng.vend_all(PID, "tr-a", folder_id=f.ROOT, force_new_project_id=PROJ, vcs_provider="GITHUB")
    wdoc = db.doc(f"workloads/{PID}")
    assert wdoc["status"] == "FAILED"
    assert wdoc["failure_reason"] == "EXPRESS_VENDING_OUTCOME_UNKNOWN: timed out"
    assert "late_vend_completion" not in wdoc


# ------------------------------------------------------------------------------------------- 6-9. races & failures
def _cc_abandons(db, trace_id="tr-a"):
    db.docs[f"workloads/{PID}"].update({
        "status": "FAILED",
        "failure_reason": f"EXPRESS_VENDING_OUTCOME_UNKNOWN: check project '{PROJ}'",
        "express_vend_abandoned": _abandoned(trace_id, "EXPRESS_VENDING_OUTCOME_UNKNOWN"),
    })


def test_race_ordering_1_cc_before_guard_keeps_failed_and_writes_note(monkeypatch):
    db = f.FakeDB()
    db.docs[f"workloads/{PID}"] = {"product_id": PID, "status": "PROVISIONING", "express_run_trace_id": "tr-a"}
    _cc_abandons(db, "tr-a")
    eng, _, _ = _engine(monkeypatch, db)
    eng.vend_all(PID, "tr-a", folder_id=f.ROOT, force_new_project_id=PROJ, vcs_provider="GITHUB")
    wdoc = db.doc(f"workloads/{PID}")
    assert wdoc["status"] == "FAILED"
    assert wdoc["failure_reason"].startswith("VENDING.LATE_VEND_COMPLETED: ")
    assert wdoc["late_vend_completion"]["trace_id"] == "tr-a"


def test_race_ordering_2_cc_after_write_before_end_check_writes_note(monkeypatch):
    db = f.FakeDB()
    db.docs[f"workloads/{PID}"] = {"product_id": PID, "status": "PROVISIONING", "express_run_trace_id": "tr-a"}
    eng, _, _ = _engine(monkeypatch, db)

    def _repo_while_cc_abandons(product_id, **kw):
        assert db.doc(f"workloads/{PID}")["status"] == "PROVISIONED"
        _cc_abandons(db, "tr-a")
        return {"full_name": "acme/fresh-svc", "repo_name": "fresh-svc", "repository_id": 4242,
                "reused_existing": False}

    monkeypatch.setattr(eng, "vend_github_repo", _repo_while_cc_abandons)
    eng.vend_all(PID, "tr-a", folder_id=f.ROOT, force_new_project_id=PROJ, vcs_provider="GITHUB")
    wdoc = db.doc(f"workloads/{PID}")
    assert wdoc["status"] == "FAILED"
    assert wdoc["failure_reason"].startswith("VENDING.LATE_VEND_COMPLETED: ")
    assert wdoc["late_vend_completion"]["trace_id"] == "tr-a"


def test_race_ordering_3_cc_between_guard_and_write_leaves_provisioned_no_note(monkeypatch):
    db = f.FakeDB()
    db.docs[f"workloads/{PID}"] = {"product_id": PID, "status": "PROVISIONING", "express_run_trace_id": "tr-a"}
    eng, _, _ = _engine(monkeypatch, db)

    def _inject_cc_between_g_and_w(platform_project_id):
        _cc_abandons(db, "tr-a")
        return True

    monkeypatch.setattr(VENDING_MOD, "_freeze_new_workloads_default", _inject_cc_between_g_and_w)
    eng.vend_all(PID, "tr-a", folder_id=f.ROOT, force_new_project_id=PROJ, vcs_provider="GITHUB")
    wdoc = db.doc(f"workloads/{PID}")
    assert wdoc["status"] == "PROVISIONED"
    assert "late_vend_completion" not in wdoc


def test_race_ordering_4_cc_after_end_check_leaves_cc_outcome_unknown(monkeypatch):
    db = f.FakeDB()
    db.docs[f"workloads/{PID}"] = {"product_id": PID, "status": "PROVISIONING", "express_run_trace_id": "tr-a"}
    eng, _, _ = _engine(monkeypatch, db)
    eng.vend_all(PID, "tr-a", folder_id=f.ROOT, force_new_project_id=PROJ, vcs_provider="GITHUB")
    assert db.doc(f"workloads/{PID}")["status"] == "PROVISIONED"
    assert "late_vend_completion" not in db.doc(f"workloads/{PID}")
    _cc_abandons(db, "tr-a")
    wdoc = db.doc(f"workloads/{PID}")
    assert wdoc["status"] == "FAILED"
    assert wdoc["failure_reason"].startswith("EXPRESS_VENDING_OUTCOME_UNKNOWN: ")
    assert "late_vend_completion" not in wdoc


def test_late_vend_with_typed_later_failure_records_failure_without_note(monkeypatch):
    db = f.FakeDB()
    db.docs[f"workloads/{PID}"] = {
        "product_id": PID,
        "status": "FAILED",
        "express_vend_abandoned": _abandoned("tr-a"),
        "express_run_trace_id": "tr-a",
        "failure_reason": "EXPRESS_VENDING_OUTCOME_UNKNOWN: timed out",
    }
    eng, _, _ = _engine(monkeypatch, db)
    err_cls = VENDING_MOD.GitHubRepositoryCreateError

    def _fail_repo(*a, **k):
        raise err_cls("acme", "acme/fresh-svc", 500, "boom")   # (owner, full_name, status, reason)

    monkeypatch.setattr(eng, "vend_github_repo", _fail_repo)
    with pytest.raises(VENDING_MAIN.VendingFailure) as exc:
        eng.vend_all(PID, "tr-a", folder_id=f.ROOT, force_new_project_id=PROJ, vcs_provider="GITHUB")
    assert exc.value.error_class == err_cls.error_class
    wdoc = db.doc(f"workloads/{PID}")
    assert wdoc["status"] == "FAILED"   # the abandoned run's vend wrote no status
    assert wdoc["project_id"] == PROJ
    assert wdoc["vending_error_class"] == err_cls.error_class
    assert "late_vend_completion" not in wdoc


def test_note_read_failure_logs_warning_and_returns_vended(monkeypatch, caplog):
    # vend_all reads workloads/{pid} at: (1) start of vend_all, (2) start of vend_gcp_project, (3) guard read in
    # vend_gcp_project; read (4) is _record_late_vend_completion's own get(). A failed read knows nothing about an
    # abandoned run (most vends have none), so it is a WARNING; ERROR is kept for a matched note that was not written.
    db = _ReadThresholdDB(f"workloads/{PID}", allow_reads=3)
    db.docs[f"workloads/{PID}"] = {
        "product_id": PID,
        "status": "FAILED",
        "express_vend_abandoned": _abandoned("tr-a"),
        "express_run_trace_id": "tr-a",
        "failure_reason": "EXPRESS_VENDING_OUTCOME_UNKNOWN: timed out",
    }
    eng, _, _ = _engine(monkeypatch, db)
    with caplog.at_level(logging.WARNING):
        res = eng.vend_all(PID, "tr-a", folder_id=f.ROOT, force_new_project_id=PROJ, vcs_provider="GITHUB")
    assert res["status"] == "WORKLOAD_VENDED"
    assert db._read_count == 4   # the note's own read was the one that failed
    assert db.doc(f"workloads/{PID}")["github_repo"] == "acme/fresh-svc"
    assert db.doc(f"workloads/{PID}")["status"] == "FAILED"
    assert "late_vend_completion" not in db.doc(f"workloads/{PID}")
    note_logs = [r for r in caplog.records if "VENDING.LATE_VEND_NOTE_UNWRITTEN" in r.message]
    assert note_logs and all(r.levelno == logging.WARNING for r in note_logs)


def test_note_write_failure_logs_error_and_returns_vended(monkeypatch, caplog):
    # vend_all sets workloads/{pid} at: (1) target marker, (2) gcp record, (3) repo update; set (4) is the note.
    db = _ReadThresholdDB(f"workloads/{PID}", allow_reads=10, fail_set_after=3)
    db.docs[f"workloads/{PID}"] = {
        "product_id": PID,
        "status": "FAILED",
        "express_vend_abandoned": _abandoned("tr-a"),
        "express_run_trace_id": "tr-a",
        "failure_reason": "EXPRESS_VENDING_OUTCOME_UNKNOWN: timed out",
    }
    eng, _, _ = _engine(monkeypatch, db)
    with caplog.at_level(logging.ERROR):
        res = eng.vend_all(PID, "tr-a", folder_id=f.ROOT, force_new_project_id=PROJ, vcs_provider="GITHUB")
    assert res["status"] == "WORKLOAD_VENDED"
    assert db.doc(f"workloads/{PID}")["github_repo"] == "acme/fresh-svc"
    assert db.doc(f"workloads/{PID}")["status"] == "FAILED"
    assert "late_vend_completion" not in db.doc(f"workloads/{PID}")
    assert any("VENDING.LATE_VEND_NOTE_UNWRITTEN" in r.message and r.levelno == logging.ERROR for r in caplog.records)


def test_guard_read_failure_logs_abandon_check_unread_and_writes_record(monkeypatch, caplog):
    # In vend_gcp_project directly: read (1) is start-of-vend, read (2) is the guard/settings read.
    db = _ReadThresholdDB(f"workloads/{PID}", allow_reads=1)
    db.docs[f"workloads/{PID}"] = {"product_id": PID, "status": "PROVISIONING"}
    eng, _, _ = _engine(monkeypatch, db)
    with caplog.at_level(logging.WARNING):
        res = eng.vend_gcp_project(PID, "tr-unread", folder_id=f.ROOT, force_new_project_id=PROJ)
    assert res["status"] == "PROJECT_VENDED"
    wdoc = db.doc(f"workloads/{PID}")
    assert wdoc["status"] == "PROVISIONED"
    assert wdoc["abandon_check_unread"]["trace_id"] == "tr-unread"
    assert wdoc["abandon_check_unread"]["at"]
    assert any("VENDING.ABANDON_CHECK_UNREAD" in r.message and r.levelno == logging.WARNING for r in caplog.records)


# ------------------------------------------------------------------------------------------- 10-15. Control Center
@pytest.mark.parametrize("kind,expected_class", [
    ("timeout", "EXPRESS_VENDING_OUTCOME_UNKNOWN"),
    ("504", "EXPRESS_VENDING_OUTCOME_UNKNOWN"),
    ("500", "EXPRESS_VENDING_FAILED"),
    ("402", "BILLING_NOT_LINKED"),
])
def test_cc_every_express_vending_failure_writes_abandoned_marker(monkeypatch, kind, expected_class):
    from test_exp7_express_destroy_approval import _route, _run

    wl, store, _ = _route(monkeypatch)
    if kind == "timeout":
        wl.make_vending_request.side_effect = httpx.ReadTimeout("timed out")
    elif kind == "504":
        wl.make_vending_request.return_value.status_code = 504
        wl.make_vending_request.return_value.json.side_effect = ValueError("html")
    elif kind == "500":
        wl.make_vending_request.return_value.status_code = 500
        wl.make_vending_request.return_value.json.return_value = {"detail": "boom"}
    else:
        wl.make_vending_request.return_value.status_code = 402
        wl.make_vending_request.return_value.json.return_value = {
            "detail": {"error_class": "BILLING_NOT_LINKED", "detail": "no billing"}
        }
    _run(wl)
    wdoc = store.docs["workloads/exp-app"]
    marker = wdoc["express_vend_abandoned"]
    assert marker["trace_id"] == "tr-exp7"
    assert marker["error_class"] == expected_class
    assert marker["recorded_at"]
    if expected_class == "EXPRESS_VENDING_OUTCOME_UNKNOWN":
        assert "VENDING.LATE_VEND_COMPLETED" in wdoc["failure_reason"]
        assert "castor-exp-1" in wdoc["failure_reason"]
        assert "and the workload's status" not in wdoc["failure_reason"]


def _create_workload_call(wl_routes, monkeypatch, body, initial=None):
    from shared import settings as S

    fake_db = CreateFakeDB(initial)
    client = _client(wl_routes, monkeypatch, fake_db)
    publisher = MagicMock()
    publisher.publish.return_value.result.return_value = "msg-1"
    express_calls = []
    monkeypatch.setattr(wl_routes, "execute_express_provisioning", lambda **k: express_calls.append(k))
    plat = S.PlatformSettings()
    with patch.dict(os.environ, {"GITHUB_OWNER": "example-org", "MANAGED_WORKLOADS_FOLDER_ID": "111111111111"}), \
         patch.object(wl_routes, "get_pubsub_publisher", return_value=publisher), \
         patch.object(wl_routes, "get_platform_settings", return_value=plat):
        resp = client.post("/api/workloads", json={"product_id": "shop-app", "spec_content": "a shop", **body},
                           headers=ADMIN_H)
    return resp, fake_db, express_calls


def test_cc_create_records_express_run_trace_id_and_none_for_agent(cc, monkeypatch):
    from shared import settings as S

    _, wl_routes = cc
    # _create_workload_call replaces the module's execute_express_provisioning with a recorder: keep the real one
    real_execute = wl_routes.execute_express_provisioning
    resp_exp, db_exp, express_calls = _create_workload_call(
        wl_routes,
        monkeypatch,
        {
            "creation_mode": "EXPRESS",
            "module_instances": [{"module_id": "compute-cloudrun", "instance_name": "api", "parameters": {}}],
        },
    )
    assert resp_exp.status_code == 200, resp_exp.text
    assert len(express_calls) == 1
    dispatched_trace = express_calls[0]["trace_id"]
    assert dispatched_trace.startswith("express-shop-app-")
    assert db_exp["workloads/shop-app"]["express_run_trace_id"] == dispatched_trace
    with patch.object(wl_routes, "get_platform_settings", return_value=S.PlatformSettings()), \
         patch.object(wl_routes, "make_vending_request", return_value=None):
        real_execute(**express_calls[0])
    assert f"pipeline_executions/{dispatched_trace}" in db_exp
    assert db_exp[f"pipeline_executions/{dispatched_trace}"]["trace_id"] == dispatched_trace
    assert db_exp[f"pipeline_executions/{dispatched_trace}"]["status"] == "FAILED"   # no vending service: stopped

    resp_agent, db_agent, _ = _create_workload_call(wl_routes, monkeypatch, {"creation_mode": "AGENT"})
    assert resp_agent.status_code == 200, resp_agent.text
    assert db_agent["workloads/shop-app"]["express_run_trace_id"] is None


def test_cc_create_resubmit_does_not_clear_abandoned_marker(cc, monkeypatch):
    _, wl_routes = cc
    old_marker = _abandoned("express-shop-app-old001")
    initial = {
        "workloads/shop-app": {
            "product_id": "shop-app",
            "status": "FAILED",
            "express_vend_abandoned": old_marker,
            "express_run_trace_id": "express-shop-app-old001",
            "access": {"mode": "PUBLIC_APP", "members": [], "source": "operator_selected"},
        }
    }
    resp, fake_db, express_calls = _create_workload_call(
        wl_routes,
        monkeypatch,
        {
            "creation_mode": "EXPRESS",
            "module_instances": [{"module_id": "compute-cloudrun", "instance_name": "api", "parameters": {}}],
        },
        initial=initial,
    )
    assert resp.status_code == 200, resp.text
    wdoc = fake_db["workloads/shop-app"]
    assert wdoc["express_vend_abandoned"] == old_marker
    assert wdoc["express_run_trace_id"] == express_calls[0]["trace_id"] != "express-shop-app-old001"


def test_cc_details_response_carries_failure_note_fields(monkeypatch):
    from test_exp7_express_destroy_approval import _route
    from test_workload_repo_name import _admin

    wl, store, _ = _route(monkeypatch)
    note = {
        "trace_id": "tr-a",
        "project_id": "castor-exp-1",
        "completed_at": ABANDONED_TIME,
        "abandoned_class": "EXPRESS_VENDING_OUTCOME_UNKNOWN",
        "previous_failure_reason": "EXPRESS_VENDING_OUTCOME_UNKNOWN: timed out",
    }
    unread = {"trace_id": "tr-a", "at": ABANDONED_TIME}
    store.docs["workloads/exp-app"] = {
        "product_id": "exp-app",
        "project_id": "castor-exp-1",
        "github_repo": "org/exp-repo",
        "status": "FAILED",
        "failure_reason": "VENDING.LATE_VEND_COMPLETED: finished",
        "late_vend_completion": note,
        "abandon_check_unread": unread,
    }
    with patch.object(wl, "verify_workload_access", lambda *a, **k: None), \
         patch.object(wl, "fetch_workload_state_from_gcs", return_value=None):
        details = wl.get_workload_details("exp-app", _admin())
    assert details.failure_reason == "VENDING.LATE_VEND_COMPLETED: finished"
    assert details.late_vend_completion == note
    assert details.abandon_check_unread == unread


def test_cc_final_doc_clears_note_and_unread_fields_but_keeps_marker(monkeypatch):
    from test_exp7_express_destroy_approval import _route, _run

    wl, store, _ = _route(monkeypatch)
    marker = _abandoned("tr-old")
    store.docs["workloads/exp-app"] = {
        "product_id": "exp-app",
        "status": "FAILED",
        "failure_reason": "VENDING.LATE_VEND_COMPLETED: old",
        "late_vend_completion": {"trace_id": "tr-old", "project_id": "castor-exp-1", "completed_at": ABANDONED_TIME},
        "abandon_check_unread": {"trace_id": "tr-old", "at": ABANDONED_TIME},
        "express_vend_abandoned": marker,
    }
    _run(wl)
    wdoc = store.docs["workloads/exp-app"]
    assert wdoc["status"] == "ACTIVE"
    assert wdoc["failure_reason"] is None
    assert wdoc["late_vend_completion"] is None
    assert wdoc["abandon_check_unread"] is None
    assert wdoc["express_vend_abandoned"] == marker


def test_dashboard_panel_renders_failure_card_only_for_failed():
    html_path = os.path.join(REPO, "apps", "control-center", "templates", "dashboard.html")
    with open(html_path, encoding="utf-8") as fh:
        html = fh.read()
    assert 'data-testid="workload-failure-reason-card"' in html
    card_idx = html.index('data-testid="workload-failure-reason-card"')
    template_header = html[max(0, card_idx - 300):card_idx]
    assert "workloadDetails?.status === 'FAILED'" in template_header
    card_section = html[card_idx:card_idx + 1200]
    assert "workloadDetails.failure_reason" in card_section
    assert "workloadDetails.late_vend_completion" in card_section
    assert "The vend finished at " in card_section
    assert "workloadDetails.abandon_check_unread" in card_section


# ------------------------------------------------------------------------------------------- 16. AST source guard
def test_vending_guard_and_note_helper_never_parse_failure_reason():
    src = inspect.getsource(VENDING_MOD.ProjectRepoVendingEngine._record_late_vend_completion)
    dedented = "\n".join(line[4:] if line.startswith("    ") else line for line in src.splitlines())
    tree = ast.parse(dedented)
    for node in ast.walk(tree):
        if isinstance(node, ast.Compare):
            assert not any(isinstance(op, (ast.In, ast.NotIn)) for op in node.ops), f"unexpected `in` at {node.lineno}"
        if isinstance(node, ast.Name):
            assert node.id != "re", f"regex use at {node.lineno}"
        if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name):
            assert node.value.id not in ("prev_reason", "failure_reason"), f"slice on reason at {node.lineno}"
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name) and node.func.value.id in ("prev_reason", "failure_reason"):
                raise AssertionError(f"string method on reason at {node.lineno}")

    guard_src = inspect.getsource(VENDING_MOD.ProjectRepoVendingEngine.vend_gcp_project)
    guard_lines = [ln for ln in guard_src.splitlines() if "express_vend_abandoned" in ln or "abandoned_here" in ln]
    assert guard_lines
    for ln in guard_lines:
        assert "failure_reason" not in ln
        assert "re." not in ln
