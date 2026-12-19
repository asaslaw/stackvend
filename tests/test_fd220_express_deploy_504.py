"""Express `/deploy`: an untyped HTTP 504, or a call that ended without an answer after it was sent, is
EXPRESS_DEPLOY_OUTCOME_UNKNOWN (the apply may still finish); a call that never reached the terraform service is
EXPRESS_DEPLOY_FAILED ("nothing was deployed").

The class comes from the exception type and the HTTP status only, never from message text. A typed
`detail.error_class` is kept on any status (including the typed 504 RUNNER_RESULT_TIMEOUT). A 5xx other than 504
without a JSON `detail` (an answer the terraform service did not send itself) stays EXPRESS_DEPLOY_FAILED with a
message saying whether the apply ran is unknown; every answer the service sends itself keeps today's message. The
Control Center waits 60 s past the terraform service's request limit, and connecting times out after 30 s.

Hermetic: dict-backed Firestore, terraform/vending calls mocked (harness shared with the Express deploy tests).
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
from test_exp8_express_deploy_failed import PE, WL, _assert_failed, _assert_no_text_matching  # noqa: E402

VENDED = "p-vended-504"
NOT_JSON = ValueError("not json")


def _setup(monkeypatch, status=200, body=None):
    """The shared Express harness; vending answers a project id distinct from the planned one, so a message that
    names the project is checked against the vended id."""
    wl, store, tfm = _route(monkeypatch, tf_status=status)
    wl.make_vending_request.return_value.json.return_value = {"project_id": VENDED, "github_repo": "org/exp-repo"}
    if isinstance(body, Exception):
        tfm.return_value.json.side_effect = body
    elif body is not None:
        tfm.return_value.json.return_value = body
    return wl, store, tfm


def _resp(status, body):
    r = MagicMock(status_code=status)
    if isinstance(body, Exception):
        r.json.side_effect = body
    else:
        r.json.return_value = body
    return r


def _message(store):
    return store.docs[PE]["error_message"]


def _assert_unknown_text(message):
    assert VENDED in message
    assert "DEPLOYED" in message
    assert "force-unlock" in message


# ------------------------------------------------------------------------------------------- 1. untyped 504
@pytest.mark.parametrize("body", [NOT_JSON, {"detail": "Gateway Timeout"}, {"detail": {"error_class": "A B"}}],
                         ids=["not-json", "string-detail", "malformed-class"])
def test_an_untyped_504_is_outcome_unknown(monkeypatch, body):
    wl, store, tfm = _setup(monkeypatch, 504, body)
    _run(wl)
    _assert_failed(store, "EXPRESS_DEPLOY_OUTCOME_UNKNOWN", 504)
    message = _message(store)
    _assert_unknown_text(message)
    assert "HTTP 504" in message
    assert store.docs[WL]["failure_reason"] == f"EXPRESS_DEPLOY_OUTCOME_UNKNOWN: {message}"


# ------------------------------------------------------------------------------------------- 2. typed 504
def test_a_typed_504_keeps_its_class(monkeypatch):
    body = {"detail": {"error_class": "RUNNER_RESULT_TIMEOUT", "error": "the execution may still be running"}}
    wl, store, tfm = _setup(monkeypatch, 504, body)
    _run(wl)
    _assert_failed(store, "RUNNER_RESULT_TIMEOUT", 504)
    assert _message(store) == "the execution may still be running"


# ------------------------------------------------------------------------------------------- 3. other untyped 5xx
@pytest.mark.parametrize("status", [500, 502, 503])
@pytest.mark.parametrize("body", [NOT_JSON, {"unexpected": True}, ["not", "a", "dict"]],
                         ids=["not-json", "json-without-detail", "json-list"])
def test_an_untyped_5xx_without_a_json_detail_is_failed_with_a_neutral_message(monkeypatch, status, body):
    wl, store, tfm = _setup(monkeypatch, status, body)
    _run(wl)
    _assert_failed(store, "EXPRESS_DEPLOY_FAILED", status)
    message = _message(store)
    assert f"HTTP {status}" in message
    assert VENDED in message
    assert "DEPLOYED" in message
    assert "force-unlock" in message


@pytest.mark.parametrize("status,body,expected", [
    # an ordinary failed apply: the service answered itself (no class in the result)
    (500, {"detail": {"error_class": None, "error": "Terraform deployment failed: x"}},
     "Terraform deployment failed: x"),
    (500, {"detail": "boom"}, "boom"),
    # the caller check's refusal: `detail.code`, not `error_class`
    (503, {"detail": {"code": "CALLER_REFUSED", "stage": "caller", "detail": "not allowed"}},
     "The terraform service /deploy returned HTTP 503."),
    # a JSON `detail` that is null still counts as an answer of the service
    (502, {"detail": None}, "The terraform service /deploy returned HTTP 502."),
])
def test_negative_a_5xx_the_service_answered_itself_keeps_todays_text(monkeypatch, status, body, expected):
    wl, store, tfm = _setup(monkeypatch, status, body)
    _run(wl)
    _assert_failed(store, "EXPRESS_DEPLOY_FAILED", status)
    assert _message(store) == expected
    assert wl._express_deploy_failure(_resp(status, body), target_project_id=VENDED) == {
        "error_class": "EXPRESS_DEPLOY_FAILED", "http_status": status, "error": expected}


# ------------------------------------------------------------------------------------------- 4. negatives
@pytest.mark.parametrize("status,body,expected", [
    (422, {"detail": "field required"}, "field required"),
    (404, NOT_JSON, "The terraform service /deploy returned HTTP 404."),
    (400, {"unexpected": True}, "The terraform service /deploy returned HTTP 400."),
])
def test_negative_a_4xx_without_a_class_keeps_todays_text(monkeypatch, status, body, expected):
    wl, store, tfm = _setup(monkeypatch, status, body)
    _run(wl)
    _assert_failed(store, "EXPRESS_DEPLOY_FAILED", status)
    assert _message(store) == expected


def test_negative_a_typed_500_keeps_its_class_and_text(monkeypatch):
    wl, store, tfm = _setup(monkeypatch, 500, {"detail": {"error_class": "STATE_LOCKED", "error": "STATE_LOCKED: held"}})
    _run(wl)
    _assert_failed(store, "STATE_LOCKED", 500)
    assert _message(store) == "STATE_LOCKED: held"


def test_negative_a_200_after_an_untyped_504_reaches_active_and_clears_the_reason(monkeypatch):
    wl, store, tfm = _setup(monkeypatch, 504, NOT_JSON)
    _run(wl)
    assert store.docs[WL]["failure_reason"].startswith("EXPRESS_DEPLOY_OUTCOME_UNKNOWN: ")
    tfm.return_value.status_code = 200
    tfm.return_value.json.side_effect = None
    tfm.return_value.json.return_value = {"status": "SUCCESS", "service_url": "https://x.run.app"}
    _run(wl)
    assert store.docs[WL]["status"] == "ACTIVE" and store.docs[WL]["failure_reason"] is None
    assert store.docs[PE]["status"] == "COMPLETED"


def test_negative_the_destroy_refusal_is_unchanged(monkeypatch):
    detail = {"error_class": "DESTROY_REQUIRES_APPROVAL", "error": "x", "removal_addresses": ["a.x"],
              "approved_removals": []}
    wl, store, tfm = _setup(monkeypatch, 409, {"detail": detail})
    _run(wl)
    _assert_failed(store, "DESTROY_REQUIRES_APPROVAL", None)
    assert store.docs[WL]["destroy_requires_approval"]["removal_addresses"] == ["a.x"]


def test_negative_no_terraform_url_keeps_todays_text(monkeypatch):
    wl, store, tfm = _setup(monkeypatch)
    tfm.return_value = None
    _run(wl)
    _assert_failed(store, "EXPRESS_DEPLOY_FAILED", None)
    assert _message(store) == ("The terraform service URL is not configured or could not be discovered; "
                               "nothing was deployed.")


# ------------------------------------------------------------------------------------------- 5. transport split
@pytest.mark.parametrize("exc", [httpx.ConnectError("refused"), httpx.ConnectTimeout("t"), httpx.PoolTimeout("t"),
                                 httpx.UnsupportedProtocol("x"), httpx.LocalProtocolError("x"),
                                 httpx.ProxyError("x")])
def test_an_unsent_transport_error_is_failed_nothing_deployed(monkeypatch, exc):
    wl, store, tfm = _setup(monkeypatch)
    tfm.side_effect = exc
    _run(wl)
    _assert_failed(store, "EXPRESS_DEPLOY_FAILED", None)
    assert _message(store) == (f"The terraform service could not be reached ({type(exc).__name__}); "
                               "nothing was deployed.")


@pytest.mark.parametrize("exc", [httpx.ReadTimeout("t"), httpx.WriteTimeout("t"), httpx.ReadError("reset"),
                                 httpx.WriteError("pipe"), httpx.RemoteProtocolError("eof"),
                                 httpx.CloseError("close")])
def test_a_sent_transport_error_is_outcome_unknown(monkeypatch, exc):
    wl, store, tfm = _setup(monkeypatch)
    tfm.side_effect = exc
    _run(wl)
    _assert_failed(store, "EXPRESS_DEPLOY_OUTCOME_UNKNOWN", None)
    message = _message(store)
    _assert_unknown_text(message)
    assert f"ended without an answer ({type(exc).__name__})" in message


def test_negative_a_timeout_text_on_a_non_httpx_error_is_failed(monkeypatch):
    wl, store, tfm = _setup(monkeypatch)
    tfm.side_effect = RuntimeError("Read timed out")
    _run(wl)
    _assert_failed(store, "EXPRESS_DEPLOY_FAILED", None)
    assert _message(store) == ("The terraform service /deploy call raised RuntimeError: Read timed out. "
                               "Whether the apply ran is unknown; check the workload before re-submitting.")


# ------------------------------------------------------------------------------------------- 6. the wait
def test_the_express_deploy_waits_past_the_terraform_services_request_limit(monkeypatch):
    import hcl2

    wl, store, tfm = _setup(monkeypatch)
    _run(wl)
    timeout = tfm.call_args.kwargs["timeout"]
    assert isinstance(timeout, httpx.Timeout)
    assert timeout.read == wl.EXPRESS_DEPLOY_TIMEOUT_SECONDS == 1860.0
    assert timeout.connect == wl.EXPRESS_DEPLOY_CONNECT_TIMEOUT_SECONDS == 30.0
    with open(os.path.join(REPO, "infra", "platform", "main.tf"), encoding="utf-8") as fh:
        doc = hcl2.load(fh)
    services = [r["google_cloud_run_v2_service"]["services"] for r in doc["resource"]
                if "services" in r.get("google_cloud_run_v2_service", {})]
    assert len(services) == 1
    assert services[0]["for_each"] == "${local.cloud_run_services}"
    names = [n for loc in doc["locals"] for n in (loc.get("cloud_run_services") or {})]
    assert "mcp-terraform-server" in names
    template = services[0]["template"]
    template = template[0] if isinstance(template, list) else template
    assert template["timeout"] == "1800s"
    assert wl.EXPRESS_DEPLOY_TIMEOUT_SECONDS > int(template["timeout"][:-1])


# ------------------------------------------------------------------------------------------- 7. other callers
@pytest.mark.parametrize("kwargs,expected", [({"timeout": 30.0}, 30.0), ({}, 120.0)])
def test_negative_make_terraform_request_with_a_float_is_unchanged(monkeypatch, kwargs, expected):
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

        def request(self, **request_kwargs):
            seen["request"] = request_kwargs
            return MagicMock(status_code=200)

    monkeypatch.setattr(settings_routes, "get_caller_main_module", lambda: None)
    monkeypatch.setattr(settings_routes, "get_terraform_service_url", lambda req=None: "https://terraform.example")
    monkeypatch.setattr(settings_routes, "get_google_id_token", lambda aud: "tok")
    monkeypatch.setattr(httpx, "Client", _FakeClient)

    # the Control Center's /validate/ready probe passes a float, as every caller other than the Express deploy does
    resp = settings_routes.make_terraform_request("GET", "/validate/ready", **kwargs)
    assert resp.status_code == 200
    assert seen["timeout"] == expected and isinstance(seen["timeout"], float)
    assert seen["request"]["url"] == "https://terraform.example/validate/ready"


# ------------------------------------------------------------------------------------------- 8. typed reads only
def test_the_classification_reads_typed_fields_only(monkeypatch):
    wl, _, _ = _route(monkeypatch)
    for fn in (wl._express_deploy_failure, wl._express_deploy_no_response_failure, wl._express_deploy_unknown_text):
        _assert_no_text_matching(fn)


def test_the_transport_split_reuses_the_shared_helpers(monkeypatch):
    """One sent/unsent rule for the vend and the deploy: the deploy classifier calls the shared helpers and the old
    timeout-only helper is gone."""
    wl, _, _ = _route(monkeypatch)
    assert not hasattr(wl, "_is_transport_timeout")
    tree = ast.parse(textwrap.dedent(inspect.getsource(wl._express_deploy_no_response_failure)))
    calls = {n.func.id for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
    assert {"_is_unsent_transport_error", "_is_sent_transport_error"} <= calls
