"""A re-submit of an existing workload keeps the project id its record names.

`POST /api/workloads` for a workload whose record exists, is not decommissioned or archived, and names a well-formed
project id keeps that id: the record's `project_id` is not written (the merge leaves the stored value), and the Express
vend, the Agent intake event and the response all carry the kept id. A new, decommissioned or archived workload, or a
record without a well-formed id, gets the id computed as before (written). A record that is the platform's own (it
names the host project, or is marked as the platform record) is refused with HTTP 400 `PLATFORM_WORKLOAD_RUN_REFUSED`
before anything is written. An unreadable record is still refused with 503.

Hermetic: the dict-backed Firestore fake of the access-intake tests (with a spy on the written data), the Pub/Sub
publisher and the Express background task mocked.
"""
import hermetic_guard  # noqa: F401,E402  (must stay the first import)

import ast
import copy
import inspect
import json
import logging
import os
import sys
import textwrap
from unittest.mock import MagicMock, patch

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from test_l19_11_access_intake import (  # noqa: E402,F401  (cc is a pytest fixture reused by name)
    ADMIN_H, OLD_PUBLIC, FakeDB, _Col, _Doc, _client, cc)

HOST = "mock-stackvend-project"   # the cc fixture's platform project
CLOUDRUN = {"module_id": "compute-cloudrun", "instance_name": "api", "parameters": {}}
# The request's PUBLIC_APP answer that equals the stored intake record OLD_PUBLIC (a re-create with the same record).
PUBLIC_BODY = {"mode": "PUBLIC_APP", "tenant_isolation_required": False}
WARNING_TEXT = "names no valid project id"
_MISSING = object()   # a record without a `project_id` key


# ------------------------------------------------------------------------------------------- harness
class _NonDictSnap:
    exists = True
    update_time = 0

    def to_dict(self):
        return ["not", "a", "dict"]


class _SpyDoc(_Doc):
    """Records every payload written (the base fake records only the path)."""

    def get(self):
        if self.path in self.store.fail_get_paths:
            raise RuntimeError("firestore unavailable")
        if self.path in self.store.non_dict_paths:
            return _NonDictSnap()
        return super().get()

    def set(self, data, merge=False):
        self.store.payloads.append((self.path, copy.deepcopy(data)))
        super().set(data, merge=merge)


class _SpyCol(_Col):
    def document(self, doc_id=None):
        doc = super().document(doc_id)
        return _SpyDoc(doc.store, doc.path)


class SpyDB(FakeDB):
    def __init__(self, initial=None, fail_get_paths=(), non_dict_paths=()):
        super().__init__(initial)
        self.payloads = []
        self.fail_get_paths = set(fail_get_paths)
        self.non_dict_paths = set(non_dict_paths)

    def collection(self, name):
        return _SpyCol(self, name)


def _post(wl, monkeypatch, pid, mode, access=False, initial=None, store=None):
    """POST /api/workloads for `pid` in `mode` ("AGENT" / "EXPRESS"); `access` True sends the PUBLIC_APP answer that
    equals the stored OLD_PUBLIC record. Returns (response, store, Agent intake event or None, Express kwargs list)."""
    from shared import settings as S

    store = store if store is not None else SpyDB(initial)
    client = _client(wl, monkeypatch, store)
    publisher = MagicMock()
    publisher.publish.return_value.result.return_value = "msg-1"
    express_calls = []
    monkeypatch.setattr(wl, "execute_express_provisioning", lambda **k: express_calls.append(k))
    body = {"product_id": pid, "spec_content": "a spec"}
    if mode == "EXPRESS":
        body.update(creation_mode="EXPRESS", module_instances=[dict(CLOUDRUN)])
    if access:
        body["access"] = dict(PUBLIC_BODY)
    with patch.dict(os.environ, {"GITHUB_OWNER": "example-org", "MANAGED_WORKLOADS_FOLDER_ID": "111111111111"}), \
         patch.object(wl, "get_pubsub_publisher", return_value=publisher), \
         patch.object(wl, "get_platform_settings", return_value=S.PlatformSettings()):
        resp = client.post("/api/workloads", json=body, headers=ADMIN_H)
    event = (json.loads(publisher.publish.call_args[0][1].decode("utf-8"))
             if publisher.publish.call_args else None)
    return resp, store, event, express_calls


def _record(pid, project_id, status="ACTIVE", **extra):
    """An existing intake-sourced workload record (its access is the OLD_PUBLIC record)."""
    doc = {"product_id": pid, "status": status, "access": copy.deepcopy(OLD_PUBLIC), **extra}
    if project_id is not _MISSING:
        doc["project_id"] = project_id
    return {f"workloads/{pid}": doc}


def _dispatched_id(mode, event, express_calls):
    if mode == "EXPRESS":
        assert len(express_calls) == 1 and event is None
        return express_calls[0]["target_project_id"]
    assert express_calls == [] and event is not None
    return event["project_id"]


def _workload_writes(store, pid):
    writes = [data for path, data in store.payloads if path == f"workloads/{pid}"]
    assert writes, "the create wrote nothing to the workload record"
    return writes


def _assert_kept(resp, store, event, express_calls, mode, pid, kept):
    assert resp.status_code == 200, resp.text
    assert resp.json()["project_id"] == kept
    assert _dispatched_id(mode, event, express_calls) == kept
    assert all("project_id" not in data for data in _workload_writes(store, pid))
    assert store[f"workloads/{pid}"]["project_id"] == kept


def _assert_computed(resp, store, event, express_calls, mode, pid, expected=None):
    """Today's computed id: written by the create, dispatched and answered. `expected` None = a random-suffix id."""
    assert resp.status_code == 200, resp.text
    answered = resp.json()["project_id"]
    if expected is not None:
        assert answered == expected
    assert _dispatched_id(mode, event, express_calls) == answered
    assert any(data.get("project_id") == answered for data in _workload_writes(store, pid))
    assert store[f"workloads/{pid}"]["project_id"] == answered
    return answered


MODES = ["AGENT", "EXPRESS"]
ACCESS = [False, True]


# ------------------------------------------------------------------------------------------- 1. random-suffix id
@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("access", ACCESS, ids=["no-access", "same-access"])
def test_a_random_suffix_id_is_kept_and_not_written(cc, monkeypatch, mode, access):
    _, wl = cc
    resp, store, event, express_calls = _post(wl, monkeypatch, "ab1", mode, access,
                                              initial=_record("ab1", "p-ab1-1a2b3c"))
    _assert_kept(resp, store, event, express_calls, mode, "ab1", "p-ab1-1a2b3c")


# ------------------------------------------------------------------------------------------- 2. 409 fallback id
@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("access", ACCESS, ids=["no-access", "same-access"])
def test_a_fallback_id_is_kept_not_reset_to_the_base_id(cc, monkeypatch, mode, access):
    _, wl = cc
    resp, store, event, express_calls = _post(wl, monkeypatch, "orders-svc", mode, access,
                                              initial=_record("orders-svc", "orders-svc-9f8e7d", status="FAILED"))
    _assert_kept(resp, store, event, express_calls, mode, "orders-svc", "orders-svc-9f8e7d")


# ------------------------------------------------------------------------------------------- 3. negatives
@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("access", ACCESS, ids=["no-access", "with-access"])
def test_negative_a_new_workload_gets_the_deterministic_id_written(cc, monkeypatch, mode, access):
    _, wl = cc
    resp, store, event, express_calls = _post(wl, monkeypatch, "orders-api", mode, access)
    _assert_computed(resp, store, event, express_calls, mode, "orders-api", "orders-api")


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("access", ACCESS, ids=["no-access", "with-access"])
def test_negative_a_new_workload_gets_a_random_suffix_id_written(cc, monkeypatch, mode, access):
    _, wl = cc
    resp, store, event, express_calls = _post(wl, monkeypatch, "ab1", mode, access)
    answered = _assert_computed(resp, store, event, express_calls, mode, "ab1")
    assert answered.startswith("ab1-") and len(answered) == len("ab1-") + 6


@pytest.mark.parametrize("mode", MODES)
def test_negative_a_deterministic_id_the_record_names_is_the_same_and_not_written(cc, monkeypatch, mode):
    _, wl = cc
    resp, store, event, express_calls = _post(wl, monkeypatch, "orders-api", mode,
                                              initial=_record("orders-api", "orders-api"))
    _assert_kept(resp, store, event, express_calls, mode, "orders-api", "orders-api")


# ------------------------------------------------------------------------------------------- 4. gone
@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("status", ["DECOMMISSIONED", "ARCHIVED"])
def test_a_gone_workload_gets_the_computed_id_written(cc, monkeypatch, mode, status):
    _, wl = cc
    resp, store, event, express_calls = _post(wl, monkeypatch, "orders-api", mode,
                                              initial=_record("orders-api", "old-proj-123456", status=status))
    _assert_computed(resp, store, event, express_calls, mode, "orders-api", "orders-api")


# ------------------------------------------------------------------------------------------- 5. malformed stored id
@pytest.mark.parametrize("stored,warns", [
    (_MISSING, False), (None, False), ("", True), (123, True), ("Bad_ID", True), ("abcdef\n", True),
    ("a" * 31, True),
], ids=["missing", "none", "empty", "int", "upper-underscore", "trailing-newline", "31-chars"])
def test_a_malformed_stored_id_gets_the_computed_id_written(cc, monkeypatch, caplog, stored, warns):
    _, wl = cc
    with caplog.at_level(logging.WARNING):
        resp, store, event, express_calls = _post(wl, monkeypatch, "orders-api", "AGENT",
                                                  initial=_record("orders-api", stored))
    _assert_computed(resp, store, event, express_calls, "AGENT", "orders-api", "orders-api")
    warnings = [r for r in caplog.records if WARNING_TEXT in r.getMessage()]
    assert len(warnings) == (1 if warns else 0)
    assert all("orders-api" in r.getMessage() for r in warnings)


# ------------------------------------------------------------------------------------------- 6. other statuses
@pytest.mark.parametrize("status", ["PROVISIONING", "PROVISIONED", "DEPLOYED", "ACTIVE", "FAILED", "QUARANTINED",
                                    "BILLING_UNLINKED", "DECOMMISSION_REQUESTED", "DECOMMISSION_FAILED"])
@pytest.mark.parametrize("mode", MODES)
def test_every_other_status_keeps_the_id(cc, monkeypatch, mode, status):
    _, wl = cc
    resp, store, event, express_calls = _post(wl, monkeypatch, "ab1", mode,
                                              initial=_record("ab1", "p-ab1-1a2b3c", status=status))
    _assert_kept(resp, store, event, express_calls, mode, "ab1", "p-ab1-1a2b3c")


# ------------------------------------------------------------------------------------------- 7. platform record
@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("extra", [{"project_id": HOST}, {"project_id": "child-engine-1", "is_castor": True}],
                         ids=["names-the-host-project", "marked-as-the-platform"])
def test_a_record_that_is_the_platform_is_refused_before_any_write(cc, monkeypatch, mode, extra):
    _, wl = cc
    initial = {"workloads/engine-app": {"product_id": "engine-app", "status": "ACTIVE", **extra}}
    resp, store, event, express_calls = _post(wl, monkeypatch, "engine-app", mode, initial=initial)
    assert resp.status_code == 400, resp.text
    assert resp.json()["detail"]["code"] == wl.PLATFORM_WORKLOAD_RUN_REFUSED
    assert store.writes == [] and store.payloads == [] and dict(store) == initial
    assert not any(path.startswith("feature_requests/") for path in store)
    assert event is None and express_calls == []


# ------------------------------------------------------------------------------------------- 8. non-dict snapshot
def test_a_non_dict_record_counts_as_no_record(cc, monkeypatch):
    _, wl = cc
    store = SpyDB(non_dict_paths={"workloads/orders-api"})
    resp, store, event, express_calls = _post(wl, monkeypatch, "orders-api", "AGENT", store=store)
    _assert_computed(resp, store, event, express_calls, "AGENT", "orders-api", "orders-api")


# ------------------------------------------------------------------------------------------- 9. unreadable record
@pytest.mark.parametrize("access", ACCESS, ids=["no-access", "same-access"])
def test_an_unreadable_record_is_still_503_and_nothing_is_written(cc, monkeypatch, access):
    _, wl = cc
    store = SpyDB(_record("ab1", "p-ab1-1a2b3c"), fail_get_paths={"workloads/ab1"})
    resp, store, event, express_calls = _post(wl, monkeypatch, "ab1", "AGENT", access, store=store)
    assert resp.status_code == 503, resp.text
    assert store.writes == [] and store.payloads == []
    assert event is None and express_calls == []


# ------------------------------------------------------------------------------------------- the helper itself
@pytest.mark.parametrize("stored,kept", [
    ("abcdef", True), ("a" * 30, True), ("ab-cd-ef", True), ("p-ab1-1a2b3c", True), ("mock-child-1", True),
    ("abcde", False), ("a" * 31, False), ("abcdef-", False), ("1abcdef", False), ("ABCDEF", False),
    ("abc_def", False), ("abcdef\n", False), (" abcdef", False),
])
def test_the_format_check_is_a_full_match_of_a_project_id(cc, stored, kept):
    _, wl = cc
    got = wl._resubmit_project_id("app-x", {"status": "ACTIVE", "project_id": stored}, HOST)
    assert got == (stored if kept else None)


def test_negative_no_record_and_an_untypical_status_never_raise(cc):
    _, wl = cc
    assert wl._resubmit_project_id("app-x", {}, HOST) is None
    # a status that is not a string is not a gone status (and an unhashable one never raises)
    assert wl._resubmit_project_id("app-x", {"status": ["DECOMMISSIONED"], "project_id": "abcdef"}, HOST) == "abcdef"
    assert wl._resubmit_project_id("app-x", {"status": None, "project_id": "abcdef"}, HOST) == "abcdef"
    # no host configured: only the platform marker refuses
    assert wl._resubmit_project_id("app-x", {"status": "ACTIVE", "project_id": "abcdef"}, "") == "abcdef"


def test_the_decision_runs_before_the_claim_and_the_record_write(cc):
    """The kept-id decision sits in create_workload before the run claim (the only merge write of an existing
    record), so the popped `project_id` never reaches the write."""
    _, wl = cc
    with open(inspect.getsourcefile(wl), encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "create_workload")
    calls = {n.func.id: n.lineno for n in ast.walk(fn) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
             and n.func.id in ("_resubmit_project_id", "_claim_workload_for_run")}
    assert set(calls) == {"_resubmit_project_id", "_claim_workload_for_run"}
    assert calls["_resubmit_project_id"] < calls["_claim_workload_for_run"]


# ------------------------------------------------------------------------------------------- 10. typed reads only
def _assert_typed_reads_only(func):
    """One `in` against WORKLOAD_GONE_STATUSES, one `fullmatch` of the stored value against the project id format; no
    other `in`, string method or regex use."""
    tree = ast.parse(textwrap.dedent(inspect.getsource(func)))
    memberships = [n for n in ast.walk(tree) if isinstance(n, ast.Compare)
                   and any(isinstance(op, (ast.In, ast.NotIn)) for op in n.ops)]
    assert len(memberships) == 1
    (membership,) = memberships
    assert len(membership.ops) == 1 and isinstance(membership.ops[0], ast.In)
    target = membership.comparators[0]
    assert isinstance(target, ast.Attribute) and target.attr == "WORKLOAD_GONE_STATUSES"
    assert isinstance(target.value, ast.Name) and target.value.id == "_build_admission"
    methods = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)]
    assert {n.func.attr for n in methods} <= {"get", "fullmatch", "warning"}
    fullmatches = [n for n in methods if n.func.attr == "fullmatch"]
    assert len(fullmatches) == 1
    (fullmatch,) = fullmatches
    assert isinstance(fullmatch.func.value, ast.Name) and fullmatch.func.value.id == "_PROJECT_ID_FORMAT"
    assert len(fullmatch.args) == 1 and isinstance(fullmatch.args[0], ast.Name)
    assert all(not (isinstance(n, ast.Name) and n.id == "re") for n in ast.walk(tree))
    gets = [n for n in methods if n.func.attr == "get"]
    assert all(isinstance(n.func.value, ast.Name) and n.func.value.id == "existing_doc" for n in gets)


def test_the_helper_reads_typed_fields_only(cc):
    _, wl = cc
    _assert_typed_reads_only(wl._resubmit_project_id)


def test_the_typed_read_check_catches_a_substring_test():
    """Negative for the check above: a helper that searches the status text fails it."""
    def mutant(existing_doc):
        status = existing_doc.get("status")
        if "DECOMMISSION" in status:
            return None
        return existing_doc.get("project_id")

    with pytest.raises(AssertionError):
        _assert_typed_reads_only(mutant)
