"""P11-FD294 (plan `docs/planning/fd294-workload-logs-plan.md`): the Control Center's log reads and After-Action Reports.

- The sort order is the `google.cloud.logging_v2` package constant: `Client` has no `DESCENDING`, so the workload log
  panel answered 502 for every workload (`'Client' object has no attribute 'DESCENDING'`).
- Every CC log read states its 24-hour window (`timestamp>=...`), the window the library otherwise adds silently.
- A new report is built from the run's own record only (owner "run record only"), only for a finished run (409
  `AAR_RUN_NOT_FINISHED`, owner 2026-12-24), and counts an Express run's `COMPLETED` as success (owner 2026-12-24).

Hermetic: real route functions on in-memory fakes and an autospec of the real logging client; no network, no GCP.
"""
import hermetic_guard  # noqa: F401,E402  (must stay the first import: tests/hermetic_guard.py)

import os
import sys
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock, create_autospec

import pytest
from fastapi import HTTPException
from google.cloud import logging_v2
from google.cloud.logging_v2 import _helpers as logging_helpers
from google.cloud.logging_v2.entries import LogEntry, ProtobufEntry, StructEntry, TextEntry
from google.cloud.logging_v2.resource import Resource

from test_rt14_cc_authz import HOST, CC_DIR, _Entry, _Logging, _request, _telemetry

FIXED_NOW = datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc)
WINDOW_TERM = 'timestamp>="2026-12-23T12:00:00.000000Z"'


def _fixed_window(t, monkeypatch):
    real, calls = t._log_window_start, []

    def fixed(now=None):
        calls.append(now)
        return real(FIXED_NOW)
    monkeypatch.setattr(t, "_log_window_start", fixed)
    return calls


def _strict_client(entries_by_call=None):
    client = create_autospec(logging_v2.Client, instance=True)
    client.list_entries.return_value = list(entries_by_call or [])
    return client


# ------------------------------------------------------------------------------------------- 1. the fake is the real one
def test_the_fake_client_offers_only_what_the_real_client_has():
    public = [n for n in vars(_Logging) if not n.startswith("_")]
    assert public == ["list_entries"]
    assert all(hasattr(logging_v2.Client, n) for n in public)
    assert not hasattr(logging_v2.Client, "DESCENDING")      # the defect: it was read from the client


def test_the_sort_constant_is_the_package_one():
    assert logging_v2.DESCENDING == "timestamp desc"


# ----------------------------------------------------------------------------------------------- 2-4. the workload panel
def test_workload_logs_sort_newest_first_and_state_the_window(monkeypatch):
    client = _strict_client()
    t = _telemetry(monkeypatch, client, {"project_id": "app-proj"})
    seam_calls = _fixed_window(t, monkeypatch)
    logs, filters, failures = t.collect_workload_logs("app", "app-proj", severity="WARNING")
    assert failures == [] and logs == []
    assert len(seam_calls) == 1                                            # one window for both sources
    calls = client.list_entries.call_args_list
    assert len(calls) == 2
    for call in calls:
        assert call.kwargs["order_by"] == "timestamp desc"
        f = call.kwargs["filter_"]
        assert f.count(WINDOW_TERM) == 1
        assert f.endswith(f" AND {WINDOW_TERM} AND severity>=WARNING")    # after the source term, before severity
        assert logging_helpers._add_defaults_to_filter(f) == f             # the library adds nothing
    assert filters.count(WINDOW_TERM) == 2


def test_without_a_severity_the_window_ends_the_filter(monkeypatch):
    client = _strict_client()
    t = _telemetry(monkeypatch, client, {"project_id": "app-proj"})
    _fixed_window(t, monkeypatch)
    t.collect_workload_logs("app", "app-proj")
    assert [c.kwargs["filter_"].endswith(f" AND {WINDOW_TERM}") for c in client.list_entries.call_args_list] == [
        True, True]


def test_the_panel_route_answers_200_for_a_workload_and_for_the_platform(monkeypatch):
    client = _strict_client([_Entry("2026-12-24T10:00:00", "hello")])
    t = _telemetry(monkeypatch, client, {"project_id": "app-proj"})
    _fixed_window(t, monkeypatch)
    resp = t.get_workload_logs("app", _request("VIEWER", ["app"]))
    assert resp.source_errors == [] and WINDOW_TERM in resp.log_filter
    assert [r.message for r in resp.logs] == ["hello", "hello"]
    resp = t.get_workload_logs("project-castor", _request("ADMIN"))
    assert resp.source_errors == [] and WINDOW_TERM in resp.log_filter


def test_newest_entry_comes_first(monkeypatch):
    client = _Logging({"app-proj": [_Entry("2026-12-24T10:00:01", "older"), _Entry("2026-12-24T10:00:09", "newer")]})
    t = _telemetry(monkeypatch, client, {"project_id": "app-proj"})
    resp = t.get_workload_logs("app", _request("VIEWER", ["app"]))
    assert [r.message for r in resp.logs] == ["newer", "older"]
    assert {c["order_by"] for c in client.calls} == {"timestamp desc"}


def test_the_window_seam_needs_an_aware_time(monkeypatch):
    if CC_DIR not in sys.path:
        monkeypatch.syspath_prepend(CC_DIR)
    from routes import telemetry as t
    assert t._log_window_start(FIXED_NOW) == FIXED_NOW - timedelta(hours=24)
    est = timezone(timedelta(hours=-5))
    assert t._log_window_start(FIXED_NOW.astimezone(est)).tzinfo == timezone.utc
    with pytest.raises(ValueError):
        t._log_window_start(datetime(2026, 12, 24, 12, 0, 0))
    assert t._log_window_term(FIXED_NOW - timedelta(hours=24)) == WINDOW_TERM


# ------------------------------------------------------------------------------------------------------ 5. trace reader
def test_trace_reader_uses_the_constant_and_the_window(monkeypatch):
    entry = _Entry("2026-12-24T10:00:01", "synthesizing", service="developer-agent")
    entry.payload = "synthesizing"
    client = _strict_client([entry])
    t = _telemetry(monkeypatch, client)
    monkeypatch.setattr(t, "get_caller_main_module", lambda: SimpleNamespace(project_id=HOST, cloud_logging=None))
    _fixed_window(t, monkeypatch)
    out = t.fetch_trace_logs_from_cloud_logging("tr-1")
    assert [l["message"] for l in out] == ["synthesizing"]
    call = client.list_entries.call_args
    assert call.kwargs["order_by"] == "timestamp desc"
    assert call.kwargs["filter_"].endswith(f" AND {WINDOW_TERM}")


# ------------------------------------------------------------------------------------------- 6. real library entries
def _real_entries():
    ts = datetime(2026, 12, 24, 10, 0, 0, tzinfo=timezone.utc)
    res = Resource(type="cloud_run_revision", labels={"service_name": "api"})
    return [
        TextEntry(payload="plain text", timestamp=ts, severity="INFO", resource=res, insert_id="t1"),
        StructEntry(payload={"message": "structured", "k": 1}, timestamp=ts, severity="WARNING", resource=res,
                    insert_id="s1"),
        ProtobufEntry(payload={"@type": "type.googleapis.com/google.cloud.audit.AuditLog", "methodName": "m"},
                      timestamp=ts, severity="NOTICE", resource=res, insert_id="p1"),
        LogEntry(payload=None, timestamp=ts, severity="INFO", resource=res, insert_id="h1",
                 http_request={"requestMethod": "GET", "requestUrl": "/x", "status": 200}),
    ]


def test_real_library_entries_become_records(monkeypatch):
    if CC_DIR not in sys.path:
        monkeypatch.syspath_prepend(CC_DIR)
    from routes import telemetry as t
    records = [t._log_entry_record(e, "app", t.LOG_SOURCE_WORKLOAD) for e in _real_entries()]
    assert all(r is not None and isinstance(r.message, str) and r.message for r in records)
    assert records[0].message == "plain text" and records[1].message == "structured"
    assert records[3].message == "GET /x -> 200"
    assert {r.service_name for r in records} == {"api"}


def test_real_library_entries_through_the_route(monkeypatch):
    client = _strict_client(_real_entries())
    t = _telemetry(monkeypatch, client, {"project_id": "app-proj"})
    resp = t.get_workload_logs("app", _request("VIEWER", ["app"]))
    assert resp.source_errors == [] and len(resp.logs) == 8


# ------------------------------------------------------------------------------------------------------------ 7. reports
@pytest.fixture
def cc_env(monkeypatch):
    """Copy of tests/test_aar_fallback_stage.py's fixture; also: any logging access fails the test."""
    if CC_DIR not in sys.path:
        monkeypatch.syspath_prepend(CC_DIR)
    monkeypatch.setenv("GOOGLE_OAUTH_CLIENT_ID", "test-client-id.apps.example.com")
    import db as cc_db
    monkeypatch.setattr(cc_db, "_db_client", False)
    monkeypatch.setitem(sys.modules, "shared.agent_evaluator",
                        SimpleNamespace(_call_gemini_inference=lambda *a, **k: None))
    from routes import telemetry

    def no_model(*a, **k):
        raise telemetry.AARModelFailure(telemetry.AAR_MODEL_CALL_FAILED, [])

    def no_logging(*a, **k):
        raise AssertionError("a report must not read Cloud Logging (P11-FD294)")
    monkeypatch.setattr(telemetry, "aar_model_report", no_model)
    monkeypatch.setattr(telemetry, "get_cloud_logging", no_logging)
    monkeypatch.setattr(telemetry, "collect_workload_logs", no_logging)
    return telemetry


def _run(t, monkeypatch, record):
    doc = MagicMock(exists=True)
    doc.to_dict.return_value = record
    db = MagicMock()
    doc_ref = db.collection.return_value.document.return_value
    doc_ref.get.return_value = doc
    monkeypatch.setattr(t, "db", db)
    return doc_ref


CONSENSUS = {"architect": {"details": {"architect_consensus": {"remediation_performed": True,
                                                               "remediation_diff_summary": "patched the DAG"}}}}
FINISHED = ["FAILED", "SUCCEEDED", "ABORTED", "CANCELLED", "REJECTED", "COMPLETED"]


@pytest.mark.parametrize("status", FINISHED)
def test_every_finished_status_builds_a_report_without_reading_logs(cc_env, monkeypatch, status):
    doc_ref = _run(cc_env, monkeypatch, {"status": status, "product_id": "shop", "stages": dict(CONSENSUS),
                                         "started_at": "2025-01-01T00:00:00Z"})    # any age
    aar = cc_env.generate_execution_aar(trace_id="t1", request=None).aar
    assert aar.status == status
    assert [i.category for i in aar.self_healing_interventions] == ["CONSENSUS_AUDIT"]
    doc_ref.set.assert_called_once()


def test_a_marker_looking_log_line_has_no_effect(cc_env, monkeypatch):
    """Negative: a host log line carrying an old marker (and this workload's id) cannot reach a report."""
    marker = _Entry("2026-12-24T10:00:00", "Universal 409 Resource Adoption Engine intercepted x", product_id="shop")
    client = _Logging({HOST: [marker]})
    monkeypatch.setattr(cc_env, "get_cloud_logging", lambda: client)
    _run(cc_env, monkeypatch, {"status": "SUCCEEDED", "product_id": "shop", "stages": {}})
    aar = cc_env.generate_execution_aar(trace_id="t1", request=None).aar
    assert aar.self_healing_interventions == [] and aar.outcome_type.value == "SUCCESS_CLEAN"
    assert client.calls == []


UNFINISHED = [("QUEUED", None), ("ACTIVE", None), ("RUNNING", None), ("IN_PROGRESS", None),
              ("PAUSED_RATE_LIMIT_COOLDOWN", None), ("SUCCESS", None), ("succeeded", None), ("", None),
              (["SUCCEEDED"], None), (None, None), ("completed", None), ("FAILED", "DEPLOY_DISPATCH_OUTCOME_UNKNOWN")]


@pytest.mark.parametrize("status,error_class", UNFINISHED)
def test_an_unfinished_run_gets_409_with_no_model_call_and_no_write(cc_env, monkeypatch, status, error_class):
    record = {"product_id": "shop", "stages": {}}
    if status is not None:
        record["status"] = status
    if error_class:
        record["error_class"] = error_class
    doc_ref = _run(cc_env, monkeypatch, record)

    def model_must_not_run(*a, **k):
        raise AssertionError("no model call for an unfinished run")
    monkeypatch.setattr(cc_env, "aar_model_report", model_must_not_run)
    with pytest.raises(HTTPException) as ei:
        cc_env.generate_execution_aar(trace_id="t1", request=None)
    assert ei.value.status_code == 409
    d = ei.value.detail
    assert (d["error_class"], d["stage"], d["trace_id"]) == ("AAR_RUN_NOT_FINISHED", "aar", "t1")
    assert isinstance(d["detail"], str) and d["detail"]
    assert d["status"] == (status if isinstance(status, str) else None)
    doc_ref.set.assert_not_called()


def test_the_409_status_is_capped(cc_env, monkeypatch):
    _run(cc_env, monkeypatch, {"status": "X" * 500, "product_id": "shop"})
    with pytest.raises(HTTPException) as ei:
        cc_env.generate_execution_aar(trace_id="t1", request=None)
    assert ei.value.detail["status"] == "X" * 64


def test_every_success_status_is_a_finished_status(cc_env):
    from shared.cooldown_manager import RUN_ENDED_STATUSES
    from routes.workloads import EXPRESS_RUN_TERMINAL_STATUSES
    assert cc_env.AAR_SUCCEEDED_STATUSES <= (RUN_ENDED_STATUSES | EXPRESS_RUN_TERMINAL_STATUSES)
    assert all(cc_env._aar_run_finished(s, None) for s in cc_env.AAR_SUCCEEDED_STATUSES)


def test_a_cached_report_is_returned_whatever_the_run_status(cc_env, monkeypatch):
    cached = {"trace_id": "t1", "product_id": "shop", "status": "SUCCEEDED", "outcome_type": "SUCCESS_CLEAN",
              "executive_summary": "done", "generated_at": "2026-01-01T00:00:00Z",
              "model_used": "m"}
    doc_ref = _run(cc_env, monkeypatch, {"status": "RUNNING", "product_id": "shop", "after_action_report": cached})
    aar = cc_env.generate_execution_aar(trace_id="t1", request=None).aar
    assert aar.executive_summary == "done"
    doc_ref.set.assert_not_called()


def test_a_corrupt_cached_report_is_refused_when_unfinished_and_rebuilt_when_finished(cc_env, monkeypatch):
    _run(cc_env, monkeypatch, {"status": "RUNNING", "product_id": "shop", "after_action_report": {"bad": 1}})
    with pytest.raises(HTTPException) as ei:
        cc_env.generate_execution_aar(trace_id="t1", request=None)
    assert ei.value.status_code == 409
    doc_ref = _run(cc_env, monkeypatch, {"status": "FAILED", "product_id": "shop", "after_action_report": {"bad": 1}})
    assert cc_env.generate_execution_aar(trace_id="t1", request=None).aar.status == "FAILED"
    doc_ref.set.assert_called_once()


@pytest.mark.parametrize("record", [
    {"stages": {"architect": "x"}}, {"stages": {"architect": {"details": "x"}}},
    {"stages": {"architect": {"details": {"architect_consensus": ["x"]}}}},
    {"stages": ["x"]}, {"outputs": "x"}, {"error_class": ["X"]},
])
def test_a_malformed_record_does_not_raise(cc_env, monkeypatch, record):
    _run(cc_env, monkeypatch, {"status": "FAILED", "product_id": "shop", **record})
    aar = cc_env.generate_execution_aar(trace_id="t1", request=None).aar
    assert aar.status == "FAILED" and aar.self_healing_interventions == []


def test_latest_aar_passes_the_409_through(cc_env, monkeypatch):
    doc = MagicMock(id="t9")
    doc.to_dict.return_value = {"status": "RUNNING", "product_id": "shop", "started_at": "2026-12-24"}
    db = MagicMock()
    db.collection.return_value.where.return_value.order_by.return_value.limit.return_value.stream.return_value = [doc]
    doc_ref = db.collection.return_value.document.return_value
    doc_ref.get.return_value = MagicMock(exists=True, to_dict=MagicMock(return_value=doc.to_dict.return_value))
    monkeypatch.setattr(cc_env, "db", db)
    with pytest.raises(HTTPException) as ei:
        cc_env.generate_workload_latest_aar("shop", request=None)
    assert ei.value.status_code == 409 and ei.value.detail["trace_id"] == "t9"


# --------------------------------------------------------------------- decision 4: COMPLETED is a success, both paths
def _synth(t, status, error_class=None):
    return t.synthesize_after_action_report(
        trace_id="t1", product_id="shop", status=status, harvested_interventions=[], error_message="boom",
        stages_dict={}, outputs_dict={"service_url": "https://shop.run.app"}, error_class=error_class)


def _model_answer(t, monkeypatch):
    report = {"executive_summary": "summary", "root_cause": t.RootCauseAnalysis(failure_class="X"),
              "blast_radius": t.BlastRadius(failed_resource="r"),
              "remediation": t.RemediationPlan(recommended_mode="AUTO")}
    monkeypatch.setattr(t, "aar_model_report", lambda prompt: (report, "model-x"))


@pytest.mark.parametrize("model_path", [False, True])
@pytest.mark.parametrize("status", ["SUCCEEDED", "COMPLETED"])
def test_a_completed_express_run_is_a_success(cc_env, monkeypatch, model_path, status):
    if model_path:
        _model_answer(cc_env, monkeypatch)
    aar = _synth(cc_env, status)
    assert aar.status == status and aar.outcome_type.value == "SUCCESS_CLEAN"
    assert aar.root_cause is None and aar.blast_radius is None and aar.remediation is None
    assert aar.live_service_urls == ["https://shop.run.app"]
    if not model_path:
        assert "successfully provisioned" in aar.executive_summary


@pytest.mark.parametrize("model_path", [False, True])
@pytest.mark.parametrize("status", ["FAILED", "ABORTED", "CANCELLED", "REJECTED"])
def test_negative_failure_statuses_stay_failures(cc_env, monkeypatch, model_path, status):
    if model_path:
        _model_answer(cc_env, monkeypatch)
    aar = _synth(cc_env, status)
    assert aar.outcome_type.value == "FAILURE_RECOVERABLE" and aar.root_cause is not None


@pytest.mark.parametrize("model_path", [False, True])
def test_a_list_error_class_does_not_raise(cc_env, monkeypatch, model_path):
    """Reaches both frozenset membership tests (model path; deterministic terraform path), where a list would raise."""
    if model_path:
        _model_answer(cc_env, monkeypatch)
    aar = cc_env.synthesize_after_action_report(
        trace_id="t1", product_id="shop", status="FAILED", harvested_interventions=[], error_message="boom",
        stages_dict={}, outputs_dict={}, failed_stage="terraform", error_class=["PLATFORM_DEFECT"])
    assert aar.outcome_type.value == "FAILURE_RECOVERABLE"
    assert aar.root_cause.failure_class == ("X" if model_path else "INFRASTRUCTURE_FAILURE")
