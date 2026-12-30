"""P11-FD297 (plan `docs/planning/fd297-workload-details-not-found-plan.md`): workload details never invent a workload.

`GET /api/workloads/{id}/details` answered 200 for any id: with no record, or when the record could not be read, it
filled `status` ACTIVE, the host project, an invented repo and a $40 budget. Now: no record (or an id Firestore cannot
hold) -> 404 WORKLOAD_NOT_FOUND; unreadable record -> 503 WORKLOAD_RECORD_UNREADABLE; an existing record's page is
unchanged; a non-administrator still gets 403 (route policy and handler) before anything is read.

Hermetic: the real route function and route policy on in-memory fakes; no network, no GCP.
"""
import hermetic_guard  # noqa: F401,E402  (must stay the first import: tests/hermetic_guard.py)

import os
import sys
from unittest.mock import MagicMock, patch

import pytest
from fastapi import HTTPException

from fd4f_support import FakeDB

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CC_DIR = os.path.join(REPO, "apps", "control-center")


def _routes(monkeypatch, store):
    if CC_DIR not in sys.path:
        monkeypatch.syspath_prepend(CC_DIR)
    monkeypatch.setenv("GOOGLE_OAUTH_CLIENT_ID", "test-client-id.apps.example.com")
    import db as cc_db
    from routes import workloads as wl

    monkeypatch.setattr(cc_db, "_db_client", False)
    monkeypatch.setattr(wl, "db", store)
    return wl


def _request(role="ADMIN", assigned=()):
    from schemas import UserRole

    request = MagicMock()
    request.state.user_email = "someone@example.com"
    request.state.auth_method = "iap"
    request.state.user_role = UserRole(role)
    request.state.assigned_workloads = list(assigned)
    return request


def _details(wl, pid, request=None):
    with patch.object(wl, "fetch_workload_state_from_gcs", return_value=None):
        return wl.get_workload_details(pid, request if request is not None else _request())


def _refusal(wl, pid, request=None):
    with pytest.raises(HTTPException) as caught:
        _details(wl, pid, request)
    return caught.value


class _ReadFails(FakeDB):
    """A store whose workload reads raise `exc` (and that records any attempt)."""

    def __init__(self, exc):
        super().__init__()
        self.exc, self.reads = exc, []

    def collection(self, name):
        store, col = self, super().collection(name)

        class _Col:
            def document(self, doc_id=None):
                store.reads.append(f"{name}/{doc_id}")

                class _Doc:
                    def get(self, timeout=None):
                        raise store.exc
                return _Doc()

            def __getattr__(self, attr):
                return getattr(col, attr)
        return _Col()


# ---------------------------------------------------------------------------------------------- the typed refusals
def test_a_missing_record_is_a_typed_404_and_nothing_is_written(monkeypatch):
    store = FakeDB()
    wl = _routes(monkeypatch, store)
    err = _refusal(wl, "no-such-workload")
    assert err.status_code == 404
    assert err.detail == {"error_class": "WORKLOAD_NOT_FOUND", "stage": "workload_details",
                          "product_id": "no-such-workload", "detail": "No workload with this id exists."}
    assert store.writes == []


@pytest.mark.parametrize("pid", ["project-castor", "castor", "platform"])
def test_the_platform_ids_without_a_record_are_not_found_too(monkeypatch, pid):
    """Owner 2026-12-26, option A: the platform page needs its record (written by POST /api/workloads/bootstrap-castor)."""
    wl = _routes(monkeypatch, FakeDB())
    err = _refusal(wl, pid)
    assert err.status_code == 404 and err.detail["error_class"] == "WORKLOAD_NOT_FOUND"


def test_a_failed_read_is_a_typed_503_naming_only_the_exception_class(monkeypatch):
    wl = _routes(monkeypatch, _ReadFails(RuntimeError("projects/secret-path/databases/x")))
    err = _refusal(wl, "shop")
    assert err.status_code == 503
    assert err.detail["error_class"] == "WORKLOAD_RECORD_UNREADABLE" and err.detail["stage"] == "workload_details"
    assert "RuntimeError" in err.detail["detail"] and "secret-path" not in str(err.detail)


def test_the_fake_stores_own_read_failure_is_a_503(monkeypatch):
    store = FakeDB()
    store.docs["workloads/shop"] = {"product_id": "shop", "status": "ACTIVE"}
    store.fail_reads = True
    wl = _routes(monkeypatch, store)
    assert _refusal(wl, "shop").detail["error_class"] == "WORKLOAD_RECORD_UNREADABLE"


def test_a_read_firestore_refuses_is_unreadable_not_missing(monkeypatch):
    """An InvalidArgument can be an id no workload can have, or a fault on our side (fail loudly): not "not found"."""
    from google.api_core import exceptions as gexc

    wl = _routes(monkeypatch, _ReadFails(gexc.InvalidArgument("Document id '..' is invalid")))
    err = _refusal(wl, "..")
    assert err.status_code == 503 and err.detail["error_class"] == "WORKLOAD_RECORD_UNREADABLE"
    assert "InvalidArgument" in err.detail["detail"] and "Document id" not in str(err.detail)


def test_no_database_is_a_typed_503(monkeypatch):
    wl = _routes(monkeypatch, None)
    err = _refusal(wl, "shop")
    assert err.status_code == 503 and err.detail["error_class"] == "WORKLOAD_RECORD_UNREADABLE"


def test_the_echoed_id_is_capped(monkeypatch):
    wl = _routes(monkeypatch, FakeDB())
    err = _refusal(wl, "a" * 400)
    assert err.detail["product_id"] == "a" * 128


# ------------------------------------------------------------------------- Do No Harm: existing records unchanged
SHAPES = {
    "active": {"product_id": "shop", "project_id": "shop-1a2b", "status": "ACTIVE", "github_repo": "o/shop",
               "budget_ceiling_monthly_usd": 65.0, "region": "us-east1"},
    "decommissioned": {"product_id": "shop", "project_id": "shop-1a2b", "status": "DECOMMISSIONED",
                       "github_repo": "o/shop"},
    "archived": {"product_id": "shop", "project_id": "shop-1a2b", "status": "ARCHIVED", "github_repo": "o/shop"},
    # the gateway's first record for an intake workload (_seed_platform_default_access): no status / project / budget
    "intake-seeded": {"product_id": "shop", "access": {"mode": "PRIVATE"}, "code_freeze": False,
                      "default_branch": "main"},
}


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_negative_an_existing_records_page_is_unchanged(monkeypatch, shape):
    store = FakeDB()
    store.docs["workloads/shop"] = dict(SHAPES[shape])
    wl = _routes(monkeypatch, store)
    new = _details(wl, "shop").model_dump()

    def old_read(pid):   # the read before P11-FD297, for a record that exists
        snap = store.collection("workloads").document(pid).get()
        return (snap.to_dict() or {}) if snap.exists else {}
    with patch.object(wl, "_read_workload_record", old_read):
        old = _details(wl, "shop").model_dump()
    assert new == old
    assert store.docs["workloads/shop"] == SHAPES[shape] and store.writes == []


def test_negative_the_intake_seeded_record_keeps_todays_defaults(monkeypatch):
    """Pinned so FD-302 (which will change them) starts from a known state."""
    store = FakeDB()
    store.docs["workloads/shop"] = dict(SHAPES["intake-seeded"])
    wl = _routes(monkeypatch, store)
    got = _details(wl, "shop")
    assert got.status == "ACTIVE" and got.project_id == wl.project_id and got.budget_ceiling_monthly_usd == 40.0


# ------------------------------------------------------------------------------- authorization: no existence oracle
# The route policy (authz._check_workload) and the handler's verify_workload_access are called directly here; that the
# route carries require(WORKLOAD()) is pinned by tests/test_cc_authz_inventory.py, and tests/test_cc_authz_matrix.py
# drives every route through the real app for every low-privilege principal.
def _policy(pid, request):
    import authz

    authz._check_workload(request, pid, manager=False)


@pytest.mark.parametrize("stored", [False, True])
def test_a_non_admin_not_assigned_gets_403_before_anything_is_read(monkeypatch, stored):
    store = _ReadFails(AssertionError("the record must not be read"))
    if stored:
        store.docs["workloads/shop"] = dict(SHAPES["active"])
    wl = _routes(monkeypatch, store)
    request = _request("VIEWER", ["other"])
    with pytest.raises(HTTPException) as policy:
        _policy("shop", request)
    assert policy.value.status_code == 403
    assert _refusal(wl, "shop", request).status_code == 403
    assert store.reads == []


def test_an_assigned_viewer_whose_record_is_missing_gets_404(monkeypatch):
    wl = _routes(monkeypatch, FakeDB())
    request = _request("VIEWER", ["shop"])
    _policy("shop", request)                                  # the route policy lets the assignee through
    err = _refusal(wl, "shop", request)
    assert err.status_code == 404 and err.detail["error_class"] == "WORKLOAD_NOT_FOUND"


@pytest.mark.parametrize("stored", [False, True])
def test_a_non_admin_on_the_platform_workload_gets_403(monkeypatch, stored):
    store = FakeDB()
    if stored:
        store.docs["workloads/project-castor"] = {"product_id": "project-castor", "status": "ACTIVE"}
    wl = _routes(monkeypatch, store)
    request = _request("WORKLOAD_MANAGER", ["project-castor"])
    with pytest.raises(HTTPException) as policy:
        _policy("project-castor", request)
    assert policy.value.status_code == 403
    assert _refusal(wl, "project-castor", request).status_code == 403


def test_a_mixed_case_id_is_refused_by_the_route_policy(monkeypatch):
    _routes(monkeypatch, FakeDB())
    with pytest.raises(HTTPException) as policy:
        _policy("Shop", _request("WORKLOAD_MANAGER", ["shop"]))
    assert policy.value.status_code == 403


def test_an_administrator_reaches_an_existing_record(monkeypatch):
    store = FakeDB()
    store.docs["workloads/shop"] = dict(SHAPES["active"])
    wl = _routes(monkeypatch, store)
    _policy("shop", _request())
    got = _details(wl, "shop")
    assert got.product_id == "shop" and got.status == "ACTIVE" and got.budget_ceiling_monthly_usd == 65.0
    assert got.project_id == "shop-1a2b" and got.github_repo == "o/shop" and got.default_branch == "main"
    assert got.is_castor is False and got.code_freeze is False and got.current_spend_usd == 0.0
