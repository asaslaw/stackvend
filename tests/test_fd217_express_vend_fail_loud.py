"""Express provisioning fails loudly on every non-success synchronous `/vend-all` outcome.

Only an HTTP 200 carrying a JSON object counts as vended. Every other outcome (no vending URL, a transport error,
a non-httpx exception, an untyped non-200 response, or a 200 without a dict payload) marks the vending stage, the
pipeline and the workload FAILED with a typed error class and stops before synthesis, VCS commit, or `/deploy`.

Hermetic: dict-backed Firestore, vending and terraform calls mocked (harness shared with the Express deploy tests).
"""
import hermetic_guard  # noqa: F401,E402  (must stay the first import)

import ast
import inspect
import os
import sys
import textwrap
from unittest.mock import MagicMock

import httpx
import pytest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from test_exp7_express_destroy_approval import _route, _run  # noqa: E402

PE = "pipeline_executions/tr-exp7"
WL = "workloads/exp-app"


def _assert_vending_failed(store, wl, synth_cls, tfm, error_class, http_status):
    pe, wdoc = store.docs[PE], store.docs[WL]
    stage = pe["stages"]["vending"]
    assert stage["status"] == "FAILED"
    assert stage["error_class"] == error_class
    assert stage["http_status"] == http_status
    assert stage["summary"]
    assert pe["status"] == "FAILED"
    assert pe["current_stage"] == "FAILED"
    assert pe["error_class"] == error_class
    assert pe["error_message"] == stage["summary"]
    assert all(pe["stages"][s]["status"] == "SKIPPED" for s in ("hcl_synthesis", "vcs_seed", "terraform"))
    assert wdoc["status"] == "FAILED"
    assert wdoc["failure_reason"].startswith(f"{error_class}: ")
    assert "project_id" not in wdoc
    synth_cls.assert_not_called()
    wl.VCSProviderFactory.get_provider.assert_not_called()
    tfm.assert_not_called()


def _mock_no_downstream(monkeypatch, wl):
    synth_cls = MagicMock()
    monkeypatch.setattr(wl, "ExpressHCLSynthesizer", synth_cls)
    return synth_cls


def _last_stage_write(store, stage):
    """The last value written for `stage` on the pipeline document. The fake store merges top-level keys only (a
    later stage write replaces the whole `stages` map; Firestore merges nested maps), so earlier stages are read from
    the recorded writes, not from the merged document."""
    for path, data, _merge in reversed(store.writes):
        stages = data.get("stages") if path == PE else None
        if isinstance(stages, dict) and stage in stages:
            return stages[stage]
    raise AssertionError(f"no write of stage {stage!r} on {PE}")


# ------------------------------------------------------------------------------------------- negative (do no harm)
def test_negative_200_with_dict_runs_as_before(monkeypatch):
    wl, store, tfm = _route(monkeypatch)
    wl.make_vending_request.return_value.status_code = 200
    wl.make_vending_request.return_value.json.return_value = {"project_id": "p-x", "github_repo": "o/r"}
    _run(wl)
    pe, wdoc = store.docs[PE], store.docs[WL]
    assert pe["status"] == "COMPLETED"
    assert _last_stage_write(store, "vending")["status"] == "SUCCESS"
    assert _last_stage_write(store, "vending")["summary"] == "Vended project p-x"
    assert _last_stage_write(store, "hcl_synthesis")["status"] == "SUCCESS"
    assert _last_stage_write(store, "vcs_seed")["status"] == "SUCCESS"
    assert _last_stage_write(store, "terraform")["status"] == "SUCCESS"
    assert wdoc["project_id"] == "p-x"
    assert wdoc["github_repo"] == "o/r"
    assert wdoc["status"] == "ACTIVE"
    assert tfm.call_args.kwargs["path"] == "/deploy"


def test_negative_200_with_empty_dict_falls_back_to_planned_id(monkeypatch):
    wl, store, tfm = _route(monkeypatch)
    wl.make_vending_request.return_value.status_code = 200
    wl.make_vending_request.return_value.json.return_value = {}
    _run(wl)
    pe, wdoc = store.docs[PE], store.docs[WL]
    assert pe["status"] == "COMPLETED"
    assert _last_stage_write(store, "vending")["status"] == "SUCCESS"
    assert _last_stage_write(store, "vending")["summary"] == "Vended project castor-exp-1"
    assert wdoc["project_id"] == "castor-exp-1"
    assert wdoc["github_repo"] == "org/exp-repo"
    assert wdoc["status"] == "ACTIVE"
    assert tfm.call_args.kwargs["path"] == "/deploy"


# ------------------------------------------------------------------------------------------- transport & no-URL rows
@pytest.mark.parametrize("exc", [
    httpx.ReadTimeout("read timed out"),
    httpx.WriteTimeout("write timed out"),
    httpx.ReadError("connection reset"),
    httpx.WriteError("broken pipe"),
    httpx.RemoteProtocolError("peer closed"),
    httpx.CloseError("close failed"),
])
def test_sent_transport_errors_are_outcome_unknown(monkeypatch, exc):
    wl, store, tfm = _route(monkeypatch)
    synth_cls = _mock_no_downstream(monkeypatch, wl)
    wl.make_vending_request.side_effect = exc
    _run(wl)
    _assert_vending_failed(store, wl, synth_cls, tfm, wl.EXPRESS_VENDING_OUTCOME_UNKNOWN, None)
    msg = store.docs[PE]["error_message"]
    assert type(exc).__name__ in msg
    assert "castor-exp-1" in msg


@pytest.mark.parametrize("exc", [
    httpx.ConnectTimeout("connect timed out"),
    httpx.PoolTimeout("pool timed out"),
    httpx.ConnectError("connection refused"),
    httpx.UnsupportedProtocol("bad scheme"),
    httpx.LocalProtocolError("invalid request"),
    httpx.ProxyError("proxy refused"),
])
def test_unsent_transport_errors_fail_with_unreachable_message(monkeypatch, exc):
    wl, store, tfm = _route(monkeypatch)
    synth_cls = _mock_no_downstream(monkeypatch, wl)
    wl.make_vending_request.side_effect = exc
    _run(wl)
    _assert_vending_failed(store, wl, synth_cls, tfm, wl.EXPRESS_VENDING_FAILED, None)
    msg = store.docs[PE]["error_message"]
    assert "could not be reached" in msg
    assert type(exc).__name__ in msg


def test_non_httpx_exception_fails_and_names_planned_project(monkeypatch):
    wl, store, tfm = _route(monkeypatch)
    synth_cls = _mock_no_downstream(monkeypatch, wl)
    wl.make_vending_request.side_effect = RuntimeError("unexpected failure")
    _run(wl)
    _assert_vending_failed(store, wl, synth_cls, tfm, wl.EXPRESS_VENDING_FAILED, None)
    msg = store.docs[PE]["error_message"]
    assert "raised" in msg
    assert "RuntimeError" in msg
    assert "castor-exp-1" in msg


def test_no_vending_url_fails_loudly(monkeypatch):
    wl, store, tfm = _route(monkeypatch)
    synth_cls = _mock_no_downstream(monkeypatch, wl)
    wl.make_vending_request.return_value = None
    _run(wl)
    _assert_vending_failed(store, wl, synth_cls, tfm, wl.EXPRESS_VENDING_FAILED, None)
    assert "not configured" in store.docs[PE]["error_message"]


# ------------------------------------------------------------------------------------------- HTTP response rows
def test_untyped_504_html_is_outcome_unknown(monkeypatch):
    wl, store, tfm = _route(monkeypatch)
    synth_cls = _mock_no_downstream(monkeypatch, wl)
    wl.make_vending_request.return_value.status_code = 504
    wl.make_vending_request.return_value.json.side_effect = ValueError("<html>504 Gateway Timeout</html>")
    _run(wl)
    _assert_vending_failed(store, wl, synth_cls, tfm, wl.EXPRESS_VENDING_OUTCOME_UNKNOWN, 504)
    assert "castor-exp-1" in store.docs[PE]["error_message"]


def test_untyped_504_json_string_detail_is_outcome_unknown(monkeypatch):
    wl, store, tfm = _route(monkeypatch)
    synth_cls = _mock_no_downstream(monkeypatch, wl)
    wl.make_vending_request.return_value.status_code = 504
    wl.make_vending_request.return_value.json.return_value = {"detail": "x"}
    _run(wl)
    _assert_vending_failed(store, wl, synth_cls, tfm, wl.EXPRESS_VENDING_OUTCOME_UNKNOWN, 504)
    assert "castor-exp-1" in store.docs[PE]["error_message"]


def test_503_html_is_failed_with_status(monkeypatch):
    wl, store, tfm = _route(monkeypatch)
    synth_cls = _mock_no_downstream(monkeypatch, wl)
    wl.make_vending_request.return_value.status_code = 503
    wl.make_vending_request.return_value.json.side_effect = ValueError("<html>503 Service Unavailable</html>")
    _run(wl)
    _assert_vending_failed(store, wl, synth_cls, tfm, wl.EXPRESS_VENDING_FAILED, 503)


def test_500_string_detail_preserves_error_text(monkeypatch):
    wl, store, tfm = _route(monkeypatch)
    synth_cls = _mock_no_downstream(monkeypatch, wl)
    wl.make_vending_request.return_value.status_code = 500
    wl.make_vending_request.return_value.json.return_value = {"detail": "boom"}
    _run(wl)
    _assert_vending_failed(store, wl, synth_cls, tfm, wl.EXPRESS_VENDING_FAILED, 500)
    assert store.docs[PE]["error_message"] == "boom"


def test_403_untyped_is_failed_with_status(monkeypatch):
    wl, store, tfm = _route(monkeypatch)
    synth_cls = _mock_no_downstream(monkeypatch, wl)
    wl.make_vending_request.return_value.status_code = 403
    wl.make_vending_request.return_value.json.return_value = {"detail": "Forbidden"}
    _run(wl)
    _assert_vending_failed(store, wl, synth_cls, tfm, wl.EXPRESS_VENDING_FAILED, 403)
    assert store.docs[PE]["error_message"] == "Forbidden"


def test_502_malformed_class_is_failed(monkeypatch):
    wl, store, tfm = _route(monkeypatch)
    synth_cls = _mock_no_downstream(monkeypatch, wl)
    wl.make_vending_request.return_value.status_code = 502
    wl.make_vending_request.return_value.json.return_value = {"detail": {"error_class": "A B", "detail": "bad"}}
    _run(wl)
    _assert_vending_failed(store, wl, synth_cls, tfm, wl.EXPRESS_VENDING_FAILED, 502)


@pytest.mark.parametrize("body,non_json", [
    (["unexpected"], False),
    (None, True),
])
def test_200_without_json_object_fails_loudly(monkeypatch, body, non_json):
    wl, store, tfm = _route(monkeypatch)
    synth_cls = _mock_no_downstream(monkeypatch, wl)
    wl.make_vending_request.return_value.status_code = 200
    if non_json:
        wl.make_vending_request.return_value.json.side_effect = ValueError("not json")
    else:
        wl.make_vending_request.return_value.json.return_value = body
    _run(wl)
    _assert_vending_failed(store, wl, synth_cls, tfm, wl.EXPRESS_VENDING_FAILED, 200)


# ------------------------------------------------------------------------------------------- typed failures kept
@pytest.mark.parametrize("status,error_class,detail", [
    (402, "BILLING_NOT_LINKED", "d"),
    (503, "VENDING.PARENT_FOLDER_UNCONFIGURED", "no folder"),
    (504, "VENDING.TIMED_OUT", "vending timed out"),
])
def test_typed_vending_failures_keep_class_and_message(monkeypatch, status, error_class, detail):
    wl, store, tfm = _route(monkeypatch)
    synth_cls = _mock_no_downstream(monkeypatch, wl)
    wl.make_vending_request.return_value.status_code = status
    wl.make_vending_request.return_value.json.return_value = {"detail": {"error_class": error_class, "detail": detail}}
    _run(wl)
    _assert_vending_failed(store, wl, synth_cls, tfm, error_class, status)
    assert store.docs[PE]["error_message"] == detail
    assert store.docs[WL]["failure_reason"] == f"{error_class}: {detail}"


# ------------------------------------------------------------------------------------------- wait & timeout parity
def test_express_vend_passes_split_timeout(monkeypatch):
    wl, _, _ = _route(monkeypatch)
    _run(wl)
    timeout = wl.make_vending_request.call_args.kwargs["timeout"]
    assert isinstance(timeout, httpx.Timeout)
    assert wl.EXPRESS_VEND_TIMEOUT_SECONDS == 1860.0
    assert wl.EXPRESS_VEND_CONNECT_TIMEOUT_SECONDS == 30.0
    assert wl.EXPRESS_VEND_TIMEOUT_SECONDS > 1800.0
    assert timeout.read == wl.EXPRESS_VEND_TIMEOUT_SECONDS
    assert timeout.connect == wl.EXPRESS_VEND_CONNECT_TIMEOUT_SECONDS


def test_make_vending_request_passes_httpx_timeout_to_client(monkeypatch):
    cc_dir = os.path.join(REPO, "apps", "control-center")
    if cc_dir not in sys.path:
        monkeypatch.syspath_prepend(cc_dir)
    from routes import settings as settings_routes

    seen = {}

    class _FakeClient:
        def __init__(self, timeout=None):
            seen["timeout"] = timeout

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def request(self, **kwargs):
            seen["request"] = kwargs
            return MagicMock(status_code=200)

    monkeypatch.setattr(settings_routes, "get_caller_main_module", lambda: None)
    monkeypatch.setattr(settings_routes, "get_vending_service_url", lambda req=None: "https://vending.example")
    monkeypatch.setattr(settings_routes, "get_google_id_token", lambda aud: "tok")
    monkeypatch.setattr(httpx, "Client", _FakeClient)

    timeout = httpx.Timeout(1860.0, connect=30.0)
    resp = settings_routes.make_vending_request("POST", "/vend-all", json_body={"a": 1}, timeout=timeout)
    assert resp.status_code == 200
    assert seen["timeout"] is timeout


def test_timeout_exceeds_vending_cloud_run_request_timeout(monkeypatch):
    import hcl2

    wl, _, _ = _route(monkeypatch)
    with open(os.path.join(REPO, "infra", "platform", "main.tf"), encoding="utf-8") as fh:
        doc = hcl2.load(fh)
    services = [
        r["google_cloud_run_v2_service"]["services"]
        for r in doc["resource"]
        if "services" in r.get("google_cloud_run_v2_service", {})
    ]
    assert len(services) == 1
    assert services[0]["for_each"] == "${local.cloud_run_services}"
    service_keys = [name for loc in doc["locals"] for name in (loc.get("cloud_run_services") or {})]
    assert "project-repo-vending-service" in service_keys
    template = services[0]["template"]
    template = template[0] if isinstance(template, list) else template
    assert template["timeout"] == "1800s"
    assert wl.EXPRESS_VEND_TIMEOUT_SECONDS > int(template["timeout"][:-1])


# ------------------------------------------------------------------------------------------- source guards (AST)
def test_old_express_vending_notice_is_removed():
    workloads_path = os.path.join(REPO, "apps", "control-center", "routes", "workloads.py")
    with open(workloads_path, encoding="utf-8") as fh:
        source = fh.read()
    assert "Express vending service call notice" not in source


def test_express_vending_failure_has_no_return_none(monkeypatch):
    wl, _, _ = _route(monkeypatch)
    tree = ast.parse(textwrap.dedent(inspect.getsource(wl._express_vending_failure)))
    fn_def = tree.body[0]
    assert isinstance(fn_def, ast.FunctionDef)
    assert isinstance(fn_def.body[-1], ast.Return)
    for node in ast.walk(fn_def):
        if isinstance(node, ast.Return):
            assert node.value is not None
            assert not (isinstance(node.value, ast.Constant) and node.value.value is None)
