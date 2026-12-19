"""Force-unlock binds the request's lock ID to the lock object read from the state bucket.

Tests:
  1. Matching lock ID proceeds to the engine's force-unlock command unchanged.
  2. Mismatched request lock ID refuses with STATE_LOCK_ID_MISMATCH before any workspace or engine run.
  3. Absent lock object refuses with STATE_NOT_LOCKED before any workspace or engine run, cutting echoed IDs.
  4. Negative (Do No Harm): unreadable lock, migration tombstone/lock, empty bucket, and missing runner identity
     keep their existing typed refusals (even with a matching request ID).
  5. Per-workload execution path and both HTTP routes return the same typed refusals (500 on routes).
  5b. Input sanitization & lock-info edge cases (newlines, 10,000-char IDs, None/non-str IDs, missing created/lock_id).
  6. Engine failure after a matching lock ID returns FAILED with the engine's message unchanged.
  7. AST check: no force_unlock() call in main.py or applier.py passes workspace_dir.
"""
import hermetic_guard  # noqa: F401,E402  (must stay the first import: tests/hermetic_guard.py)
from platform_settings_defaults import default_platform_settings  # noqa: F401,E402

import ast
import hashlib
import os
import sys

import pytest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TF_DIR = os.path.join(REPO_ROOT, "mcp-servers", "terraform")
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import fd7l_fakes as fk  # noqa: E402
from test_fd4g_terraform_workspace import (  # noqa: F401  (pytest fixtures reused by name)
    _isolated_tf_service, _load_tf_module, base, sent_callbacks)
from test_fd7l_2a_runner_service import (  # noqa: F401
    JOB_ENV, SESSION_KEY, FakeBroker, _DB, _dispatch, _signed as _signed_2a, ri)
from test_fd7l_2b_runner_state import (  # noqa: F401
    PID, PLATFORM_BUCKET, _guard, _info, _migration_lock, _per_workload, _svc, _tombstone, signed_record, tf)
from test_fd7l_5a_dispatch import (  # noqa: F401
    CHILD, EXECUTION, PRODUCT, _post, per_workload, tf_main)
from test_fd7l_5b_sync_runs import (  # noqa: F401
    STAGING, T0, FakeResultStore, FakeSession, _result_doc, pw)


def _ordinary_lock(lock_id="77", who="cnb@localhost", created="2026-10-31T12:00:00+00:00",
                   operation="OperationTypeApply"):
    body = {"ID": lock_id, "Operation": operation, "Who": who}
    info = {
        "lock_id": lock_id,
        "who": who,
        "created": created,
        "path": f"gs://{PLATFORM_BUCKET}/workloads/{PID}/default.tflock",
        "operation": operation,
    }
    return info, body


def _forbid_subprocess(svc, monkeypatch):
    monkeypatch.setattr(svc, "_run_subprocess", lambda *a, **kw: pytest.fail("tofu must not run"))


# ------------------------------------------------------------------------------------------------ 1. Matching ID
def test_matching_lock_id_runs_force_unlock(tf, tmp_path, monkeypatch):
    """Test 1: when the request lock ID equals the read lock's generation, force-unlock runs as before."""
    svc = _svc(tf, tmp_path)
    monkeypatch.setattr(svc, "_read_state_lock_object", lambda *a, **kw: _ordinary_lock("77"))
    calls = []

    def fake_run(cmd, cwd, env=None, iac_engine=None):
        calls.append((cmd, cwd))
        return {"success": True, "exit_code": 0, "stdout": "unlocked", "stderr": ""}

    monkeypatch.setattr(svc, "_run_subprocess", fake_run)
    res = svc.force_unlock(product_id=PID, lock_id="77", trace_id="t1")
    assert res == {"status": "UNLOCKED", "product_id": PID, "lock_id": "77", "stdout": "unlocked"}
    assert [c[0][1] for c in calls] == ["get", "init", "force-unlock"]
    assert calls[2][0] == ["terraform", "force-unlock", "-force", "77"]


# ------------------------------------------------------------------------------------------------ 2. Mismatched ID
@pytest.mark.parametrize("bad_id", ["78", "unknown", "77 ", " 77", "", pytest.param("x" * 10000, id="x10k")])
def test_mismatched_lock_id_refuses_without_workspace_or_engine(tf, tmp_path, monkeypatch, bad_id):
    """Test 2: a differing lock ID (including whitespace, empty, or oversized) stops before workspace or engine."""
    svc = _svc(tf, tmp_path)
    info, body = _ordinary_lock("77")
    monkeypatch.setattr(svc, "_read_state_lock_object", lambda *a, **kw: (info, body))
    _forbid_subprocess(svc, monkeypatch)

    res = svc.force_unlock(product_id=PID, lock_id=bad_id, trace_id="t1")
    assert res["status"] == "FAILED"
    assert res["error_class"] == "STATE_LOCK_ID_MISMATCH"
    assert res["operator_required"] is True
    assert res["product_id"] == PID
    assert res["lock_id"] == bad_id[:40]
    assert res["lock_info"] == info
    assert repr(bad_id[:40]) in res["error"]
    assert "held by lock ID 77" in res["error"]
    assert "'cnb@localhost'" in res["error"]
    assert "'2026-10-31T12:00:00+00:00'" in res["error"]
    assert "'OperationTypeApply'" in res["error"]
    assert "This lock may belong to an apply that is still running" in res["error"]
    assert res["error"].endswith(". Nothing was unlocked.")
    assert res["error"].lower().count("nothing was unlocked") == 1
    assert not os.path.exists(os.path.join(str(tmp_path), "t1"))


# ------------------------------------------------------------------------------------------------ 3. Absent lock
def test_absent_lock_refuses_and_cuts_echoed_id(tf, tmp_path, monkeypatch):
    """Test 3: no lock object stops with STATE_NOT_LOCKED, writes no workspace, and cuts echoed lock_id to 40."""
    svc = _svc(tf, tmp_path)
    monkeypatch.setattr(svc, "_read_state_lock_object", lambda *a, **kw: None)
    _forbid_subprocess(svc, monkeypatch)

    long_id = "y" * 10000
    res = svc.force_unlock(product_id=PID, lock_id=long_id, trace_id="t1")
    assert res == {
        "status": "FAILED",
        "error_class": "STATE_NOT_LOCKED",
        "error": f"STATE_NOT_LOCKED: no lock object exists at gs://{PLATFORM_BUCKET}/workloads/{PID}/default.tflock. "
                 "Nothing was unlocked.",
        "product_id": PID,
        "lock_id": "y" * 40,
        "operator_required": True,
    }
    assert not os.path.exists(os.path.join(str(tmp_path), "t1"))

    res_none = svc.force_unlock(product_id=PID, lock_id=None, trace_id="t2")
    assert res_none["error_class"] == "STATE_NOT_LOCKED"
    assert res_none["lock_id"] is None


# ------------------------------------------------------------------------------------------------ 4. Negative / unchanged
def test_existing_refusals_keep_precedence_even_with_matching_id(tf, tmp_path, monkeypatch):
    """Test 4 (Do No Harm): unreadable lock, tombstone/migration lock, missing bucket, and runner identity stay first."""
    # Unreadable (exception)
    svc = _svc(tf, tmp_path / "err")
    _forbid_subprocess(svc, monkeypatch)
    monkeypatch.setattr(svc, "_read_state_lock_object", lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("403")))
    res = svc.force_unlock(product_id=PID, lock_id="77", trace_id="t1")
    assert (res["status"], res["error_class"]) == ("FAILED", "STATE_LOCK_UNREADABLE")

    # Unreadable (body None)
    monkeypatch.setattr(svc, "_read_state_lock_object", lambda *a, **kw: ({"lock_id": "77"}, None))
    res = svc.force_unlock(product_id=PID, lock_id="77", trace_id="t2")
    assert (res["status"], res["error_class"]) == ("FAILED", "STATE_LOCK_UNREADABLE")

    # Tombstone and migration lock even when lock_id matches "77"
    for body, kind in ((_tombstone(), "tombstone"), (_migration_lock(), "migration")):
        monkeypatch.setattr(svc, "_read_state_lock_object", lambda *a, _b=body, **kw: (_info(_b), _b))
        res = svc.force_unlock(product_id=PID, lock_id="77", trace_id="t3")
        assert (res["status"], res["error_class"], res["state_move_lock"]) == (
            "FAILED", "STATE_MOVED_DO_NOT_UNLOCK", kind)

    # No state bucket configured (TFSTATE_BUCKET cleared, so the empty bucket cannot fall back to the environment)
    monkeypatch.delenv("TFSTATE_BUCKET", raising=False)
    svc_no_bucket = tf.TerraformService(project_id=fk.HOST, state_bucket="", workspace_base_dir=str(tmp_path / "nb"),
                                        firestore_client=object())
    svc_no_bucket.guard_db = _guard(signed_record())
    svc_no_bucket.runner_certs = fk.certs_for()
    _forbid_subprocess(svc_no_bucket, monkeypatch)
    monkeypatch.setattr(svc_no_bucket, "_read_state_lock_object",
                        lambda *a, **kw: pytest.fail("no bucket: the lock object must not be read"))
    res = svc_no_bucket.force_unlock(product_id=PID, lock_id="77", trace_id="t4")
    assert (res["status"], res["error_class"]) == ("FAILED", "STATE_LOCK_UNREADABLE")
    assert "no state bucket is configured" in res["error"]

    # Per-workload without brokered deployer
    _per_workload(monkeypatch)
    svc_pw = _svc(tf, tmp_path / "pw", _guard(signed_record()))
    _forbid_subprocess(svc_pw, monkeypatch)
    res = svc_pw.force_unlock(product_id=PID, lock_id="77", trace_id="t5")
    assert (res["status"], res["error_class"]) == ("FAILED", "RUNNER_IDENTITY_NOT_REGISTERED")


# ------------------------------------------------------------------------------------------------ 5. Per-workload & routes
def _run_applier_unlock(monkeypatch, base, ri, *, options, lock_result):
    applier = _load_tf_module(monkeypatch, base, "applier.py", "force_unlock_applier")
    rr_mod = applier.rr
    data = rr_mod.build_payload(mode="force_unlock", product_id=PRODUCT, trace_id="t-brokered", options=options)
    rec = _dispatch(mode="force_unlock", callback_url=None, payload_ref=f"gs://{STAGING}/runs/{PRODUCT}/t/a.json",
                    payload_sha256=hashlib.sha256(data).hexdigest(), execution=EXECUTION)

    real_cls = applier.TerraformService
    guard = _DB({("workload_provenance", PRODUCT): {"project_id": CHILD, "runner_identity": _signed_2a(ri)}})

    def factory(*a, **k):
        inst = real_cls(*a, **k)
        inst.db = _DB({("workloads", PRODUCT): {"project_id": CHILD}})
        inst.guard_db = guard
        inst.runner_certs = fk.certs_for()
        monkeypatch.setattr(inst, "_read_state_lock_object", lambda *args, **kwargs: lock_result)
        monkeypatch.setattr(inst, "_run_subprocess", lambda *args, **kwargs: pytest.fail("tofu must not run"))
        return inst

    monkeypatch.setattr(applier, "TerraformService", factory)
    monkeypatch.setattr(applier.runner_creds, "check_state_bucket_owner", lambda *a: None)
    for k_env, v_env in JOB_ENV.items():
        monkeypatch.setenv(k_env, v_env)
    monkeypatch.setenv("STACKVEND_RUNNER_STAGING_BUCKET", STAGING)
    broker = FakeBroker(ri)
    broker.redeem = lambda nonce, execution: (broker.redeemed.append((nonce, execution)) or rec, SESSION_KEY)
    broker.signed = []
    broker.sign_result = lambda session_key, sha: broker.signed.append(sha)
    store = FakeResultStore(signed=broker.signed)
    ok = applier.run_brokered_job(broker=broker, region_lookup=lambda: "us-central1", guard_db_factory=lambda: guard,
                                  certs=fk.certs_for(), tick_s=3600, payload_session=FakeSession(content=data),
                                  result_store=store, clock=lambda: T0)
    return ok, broker, store


def test_per_workload_applier_returns_typed_lock_refusals(monkeypatch, base, sent_callbacks, ri):
    """Test 5 (Per-workload job): wrong id -> STATE_LOCK_ID_MISMATCH, absent -> STATE_NOT_LOCKED, empty -> RUNNER_PAYLOAD_MISMATCH."""
    ok, broker, store = _run_applier_unlock(
        monkeypatch, base, ri,
        options={"lock_id": "99", "iac_engine": None},
        lock_result=_ordinary_lock("77"),
    )
    assert ok is False and broker.calls >= 1
    res = next(iter(store.docs.values()))["result"]
    assert (res["status"], res["error_class"], res["operator_required"]) == ("FAILED", "STATE_LOCK_ID_MISMATCH", True)

    ok_none, _b2, store_none = _run_applier_unlock(
        monkeypatch, base, ri,
        options={"lock_id": "77", "iac_engine": None},
        lock_result=None,
    )
    assert ok_none is False
    res_none = next(iter(store_none.docs.values()))["result"]
    assert (res_none["status"], res_none["error_class"], res_none["operator_required"]) == (
        "FAILED", "STATE_NOT_LOCKED", True)

    ok_empty, broker_empty, store_empty = _run_applier_unlock(
        monkeypatch, base, ri,
        options={"lock_id": "", "iac_engine": None},
        lock_result=_ordinary_lock("77"),
    )
    assert ok_empty is False and broker_empty.calls == 0
    assert next(iter(store_empty.docs.values()))["result"]["error_class"] == "RUNNER_PAYLOAD_MISMATCH"
    assert not sent_callbacks                                        # the sync path answers by result document


@pytest.mark.parametrize("path", ["/force-unlock", f"/api/workloads/{PRODUCT}/force-unlock"])
@pytest.mark.parametrize("lock_result,expected_code", [
    (_ordinary_lock("77"), "STATE_LOCK_ID_MISMATCH"),
    (None, "STATE_NOT_LOCKED"),
])
def test_shared_routes_return_500_with_typed_error_text(monkeypatch, tf_main, path, lock_result, expected_code):
    """Test 5 (Shared routes): both force-unlock endpoints return 500 with the typed refusal message."""
    monkeypatch.setattr(tf_main.service, "force_unlock",
                        type(tf_main.service).force_unlock.__get__(tf_main.service))
    monkeypatch.setattr(tf_main.service, "state_bucket", PLATFORM_BUCKET)
    monkeypatch.setattr(tf_main.service, "_read_state_lock_object", lambda *a, **kw: lock_result)
    _forbid_subprocess(tf_main.service, monkeypatch)

    r = _post(tf_main, path, {"product_id": PRODUCT, "lock_id": "99", "trace_id": "t1"}, token=None)
    assert r.status_code == 500
    assert r.json()["detail"].startswith(f"{expected_code}: ")
    assert r.json()["detail"].endswith(". Nothing was unlocked.")


@pytest.mark.parametrize("path", ["/force-unlock", f"/api/workloads/{PRODUCT}/force-unlock"])
@pytest.mark.parametrize("code,msg", [
    ("STATE_LOCK_ID_MISMATCH", "STATE_LOCK_ID_MISMATCH: the request names lock ID '99'"),
    ("STATE_NOT_LOCKED", "STATE_NOT_LOCKED: no lock object exists"),
])
def test_per_workload_routes_return_500_with_typed_error_text(pw, path, code, msg):
    """Test 5 (Per-workload routes, route shape only): both endpoints return 500 with the execution's typed error text.

    The result document is hand-written, so this pins how the routes map the two new codes; the new check itself is
    proven in the job by test_per_workload_applier_returns_typed_lock_refusals."""
    tf_mod, _v, _g, _s, results, _c = pw
    results.doc = _result_doc({"status": "FAILED", "error_class": code, "error": msg}, mode="force_unlock")
    r = _post(tf_mod, path, {"product_id": PRODUCT, "lock_id": "99", "trace_id": "t1"})
    assert r.status_code == 500 and r.json()["detail"] == msg


# ------------------------------------------------------------------------------------------------ 5b. Edge cases
def test_mismatch_sanitizes_newlines_and_cuts_long_values(tf, tmp_path, monkeypatch):
    """Test 5b: request newline/length, non-str lock_id, Who newline, missing created, and missing read lock_id."""
    svc = _svc(tf, tmp_path)
    _forbid_subprocess(svc, monkeypatch)

    # Newline in request lock_id -> escaped via repr in error, plain cut value in result["lock_id"]
    monkeypatch.setattr(svc, "_read_state_lock_object", lambda *a, **kw: _ordinary_lock("77"))
    newline_id = "17\nFAKE: log"
    res = svc.force_unlock(product_id=PID, lock_id=newline_id, trace_id="t1")
    assert res["error_class"] == "STATE_LOCK_ID_MISMATCH"
    assert "\n" not in res["error"]
    assert repr(newline_id[:40]) in res["error"]
    assert res["lock_id"] == newline_id

    # 10,000-character request id with newline inside first 40 chars
    long_nl = "a" * 20 + "\n" + "b" * 9979
    res_long = svc.force_unlock(product_id=PID, lock_id=long_nl, trace_id="t2")
    assert res_long["lock_id"] == long_nl[:40]
    assert len(res_long["lock_id"]) == 40
    assert "\n" not in res_long["error"]
    assert repr(long_nl[:40]) in res_long["error"]

    # Non-string lock_id (None / int) -> STATE_LOCK_ID_MISMATCH with <type>, no TypeError
    res_none = svc.force_unlock(product_id=PID, lock_id=None, trace_id="t3")
    assert res_none["error_class"] == "STATE_LOCK_ID_MISMATCH"
    assert "<NoneType>" in res_none["error"]
    assert res_none["lock_id"] is None

    res_int = svc.force_unlock(product_id=PID, lock_id=123, trace_id="t3b")
    assert res_int["error_class"] == "STATE_LOCK_ID_MISMATCH"
    assert "<int>" in res_int["error"]
    assert res_int["lock_id"] == 123

    # Who holding a newline and missing created -> escaped Who and 'unknown' created
    no_created_info = {"lock_id": "77", "who": "cnb@host\nforged", "operation": "OperationTypeApply"}
    monkeypatch.setattr(svc, "_read_state_lock_object", lambda *a, **kw: (no_created_info, {"ID": "77"}))
    res_who = svc.force_unlock(product_id=PID, lock_id="99", trace_id="t4")
    assert res_who["error_class"] == "STATE_LOCK_ID_MISMATCH"
    assert "\n" not in res_who["error"]
    assert "'cnb@host\\nforged'" in res_who["error"]
    assert "since 'unknown'" in res_who["error"]

    # Missing or empty lock_id in read lock_info -> STATE_LOCK_UNREADABLE
    for bad_current in (None, ""):
        info_bad = {"who": "cnb@localhost", "operation": "OperationTypeApply"}
        if bad_current is not None:
            info_bad["lock_id"] = bad_current
        monkeypatch.setattr(svc, "_read_state_lock_object", lambda *a, _i=info_bad, **kw: (_i, {"ID": "x"}))
        res_unreadable = svc.force_unlock(product_id=PID, lock_id="77", trace_id="t5")
        assert (res_unreadable["status"], res_unreadable["error_class"]) == ("FAILED", "STATE_LOCK_UNREADABLE")


# ------------------------------------------------------------------------------------------------ 6. Engine failure
def test_engine_failure_after_matching_id_keeps_engine_error(tf, tmp_path, monkeypatch):
    """Test 6: if the lock changes between read and engine unlock, the engine's failure is returned unchanged."""
    svc = _svc(tf, tmp_path)
    monkeypatch.setattr(svc, "_read_state_lock_object", lambda *a, **kw: _ordinary_lock("77"))

    def fake_run(cmd, cwd, env=None, iac_engine=None):
        if cmd[1] == "force-unlock":
            return {"success": False, "exit_code": 1, "stdout": "",
                    "stderr": "Failed to unlock state: lock ID does not match"}
        return {"success": True, "exit_code": 0, "stdout": "", "stderr": ""}

    monkeypatch.setattr(svc, "_run_subprocess", fake_run)
    res = svc.force_unlock(product_id=PID, lock_id="77", trace_id="t1")
    assert res == {
        "status": "FAILED",
        "product_id": PID,
        "lock_id": "77",
        "error": "Failed to unlock state: lock ID does not match",
    }


# ------------------------------------------------------------------------------------------------ 7. AST workspace_dir guard
def test_no_force_unlock_caller_passes_workspace_dir():
    """Test 7: neither main.py nor applier.py passes workspace_dir (4th positional or keyword) to force_unlock."""
    checked = 0
    for rel in ("main.py", "applier.py"):
        path = os.path.join(TF_DIR, rel)
        with open(path, encoding="utf-8") as fh:
            tree = ast.parse(fh.read(), filename=rel)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            fn = node.func
            name = fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", None)
            if name != "force_unlock":
                continue
            checked += 1
            assert len(node.args) <= 3, (rel, node.lineno)
            assert not any(kw.arg in ("workspace_dir", None) for kw in node.keywords), (rel, node.lineno)
    assert checked >= 3
