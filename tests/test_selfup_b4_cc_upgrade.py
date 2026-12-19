"""SELFUP P3b, Control Center side (builder B4): the "Update StackVend" button routes in
apps/control-center/routes/platform_upgrade.py.

FastAPI TestClient on the real routers with in-memory doubles for both Firestore databases (preconditioned batch
commits, create-if-absent), the Pub/Sub publisher seam, the update check, the Workflows executions count and the
maintenance-mode store. No network.

What it proves:
- every refusal: UPGRADER_NOT_INSTALLED (env unset / blank / not a topic name -> button hidden), UPDATE_CHECK_OFF
  (hidden), RELEASE_SOURCE_INVALID, NO_TARGET with each reason, TARGET_CHANGED, SOURCE_SETTING_CHANGED,
  UPGRADE_IN_PROGRESS, WORKLOAD_RUNS_ACTIVE / EXECUTIONS_UNKNOWN, CONFIRMATION_MISMATCH, HUMAN_ADMIN_REQUIRED;
- the request and lease documents pass scripts/upgrade/guard.py's own validate_request / check_lease (B2 contract);
- one message, request id as the `request_id` attribute; idempotent start; the lease race (create-if-absent);
- failures after the commit undo themselves (PUBLISH_FAILED -> NOT_SENT, lease released, maintenance restored);
- progress, finished-lease release and the maintenance restore / keep rules; retry, rollback, clear stale lease,
  maintenance restore; release source changes refused while a lease is held;
- the Control Center never calls Cloud Build or a Cloud Run write API (static + call recording).
"""
import hermetic_guard  # noqa: F401  (must stay the first import: tests/hermetic_guard.py)

import ast
import copy
import importlib.util
import json
import os
import re
import sys
import urllib.parse
from datetime import datetime, timezone
from html.parser import HTMLParser

import pytest
from fastapi import FastAPI, Request
from google.api_core import exceptions as gexc
from fastapi.testclient import TestClient

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CC_DIR = os.path.join(BASE_DIR, "apps", "control-center")
for _p in (BASE_DIR, CC_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

_saved_client_id = os.environ.get("GOOGLE_OAUTH_CLIENT_ID")
os.environ["GOOGLE_OAUTH_CLIENT_ID"] = "selfup-b4-test.apps.googleusercontent.com"
try:
    import release_source as rsrc  # noqa: E402
    from routes import platform_release as pr  # noqa: E402
    from routes import platform_upgrade as pu  # noqa: E402
    from shared import release_manifest as rm  # noqa: E402
finally:
    if _saved_client_id is None:
        os.environ.pop("GOOGLE_OAUTH_CLIENT_ID", None)
    else:
        os.environ["GOOGLE_OAUTH_CLIENT_ID"] = _saved_client_id

_spec = importlib.util.spec_from_file_location("selfup_b4_guard", os.path.join(BASE_DIR, "scripts", "upgrade",
                                                                              "guard.py"))
guard = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(guard)

PROJ = "mock-stackvend-project"
REGION = "us-central1"
ADMIN_EMAIL = "owner@example.com"
NOW = 2_000_000_000
COMMIT = "c" * 40
TOPIC = f"projects/{PROJ}/topics/stackvend-platform-upgrade"
FP = rsrc.default_source().fingerprint


# ------------------------------------------------------------------------------------------------ Firestore double
class Snap:
    def __init__(self, data, update_time, doc_id=""):
        self._d, self.exists, self.update_time, self.id = data, data is not None, update_time, doc_id

    def to_dict(self):
        return copy.deepcopy(self._d) if self._d is not None else None


class Ref:
    def __init__(self, db, path):
        self.db, self.path, self.id = db, path, path[-1]

    def collection(self, name):
        return Col(self.db, self.path + (name,))

    def get(self):
        if self.db.fail_reads:
            raise RuntimeError("unavailable")
        self.db.reads.append(self.path)
        hook = self.db.after_read.pop(self.path, None)
        snap = Snap(self.db.docs.get(self.path), self.db.times.get(self.path), self.id)
        if hook:
            hook()
        return snap

    def update(self, data, option=None):
        b = Batch(self.db)
        b.update(self, data, option)
        b.commit()


class Col:
    def __init__(self, db, path, order=None, limit=None):
        self.db, self.path, self._order, self._limit = db, path, order, limit

    def document(self, doc_id):
        return Ref(self.db, self.path + (doc_id,))

    def order_by(self, field, direction="ASCENDING"):
        return Col(self.db, self.path, (field, direction), self._limit)

    def limit(self, n):
        return Col(self.db, self.path, self._order, n)

    def stream(self):
        items = [(p, d) for p, d in self.db.docs.items() if p[:-1] == self.path]
        if self._order:
            field, direction = self._order
            items = [x for x in items if field in x[1]]
            items.sort(key=lambda x: x[1][field], reverse=direction == "DESCENDING")
        if self._limit is not None:
            items = items[:self._limit]
        return [Snap(copy.deepcopy(d), self.db.times.get(p), p[-1]) for p, d in items]


class Batch:
    def __init__(self, db):
        self.db, self.ops = db, []

    def set(self, ref, data):
        self.ops.append(("set", ref.path, data, None))

    def create(self, ref, data):
        self.ops.append(("create", ref.path, data, None))

    def update(self, ref, data, option=None):
        self.ops.append(("update", ref.path, data, option))

    def delete(self, ref, option=None):
        self.ops.append(("delete", ref.path, None, option))

    def commit(self):
        if self.db.fail_commit:
            raise RuntimeError("commit refused")
        for op, path, data, option in self.ops:  # all or nothing
            if op == "create" and path in self.db.docs:
                raise gexc.AlreadyExists("already exists")
            if op == "update" and path not in self.db.docs:
                raise RuntimeError("not found")
            if op in ("update", "delete") and option is not None and option != self.db.times.get(path):
                raise RuntimeError("precondition failed")
        for op, path, data, _ in self.ops:
            self.db.commits.append((op, path))
            if op == "delete":
                self.db.docs.pop(path, None)
                self.db.times.pop(path, None)
            elif op == "update":
                self.db._write(path, {**self.db.docs[path], **copy.deepcopy(data)})
            else:
                self.db._write(path, copy.deepcopy(data))


class FakeDb:
    def __init__(self):
        self.docs, self.times, self.tick = {}, {}, 0
        self.fail_commit = self.fail_reads = False
        self.reads, self.commits, self.after_read = [], [], {}

    def _write(self, path, data):
        self.tick += 1
        self.docs[path] = data
        self.times[path] = self.tick

    def put(self, path, data):
        self._write(tuple(path.split("/")), copy.deepcopy(data))

    def doc(self, path):
        return self.docs.get(tuple(path.split("/")))

    def collection(self, name):
        return Col(self, (name,))

    def batch(self):
        return Batch(self)

    def write_option(self, last_update_time=None):
        return last_update_time


# ------------------------------------------------------------------------------------------------ other doubles
class FakePublisher:
    def __init__(self, fail=False):
        self.fail, self.messages = fail, []

    def publish(self, topic, data, **attrs):
        if self.fail:
            raise RuntimeError("PERMISSION_DENIED")
        self.messages.append((topic, data, attrs))

        class F:
            def result(self_inner, timeout=None):
                return f"m-{len(self.messages)}"
        return F()


def ok_updates(tag="v0.9.3", update_available=True, decision="ALLOW", manifest=True, status="OK"):
    out = {"status": status, "update_available": update_available,
           "latest": {"tag": tag, "release": tag[1:], "prerelease": False}}
    if manifest:
        out["manifest"] = {"release": tag[1:], "requires_apply_sh": decision == "NEEDS_APPLY_SH",
                           "min_platform_release": "0.9.0"}
    if decision:
        out["guard"] = {"decision": decision, "platform_release": "0.9.0", "assumed": False, "warnings": []}
    return out


@pytest.fixture
def env(monkeypatch):
    st = {"db": FakeDb(), "guard": FakeDb(), "pub": FakePublisher(), "updates": ok_updates(), "updates_calls": 0,
          "executions": 0, "maintenance": False, "maint_writes": [], "gh": [], "run_calls": [],
          "maint_fail": False}

    def updates(_request):
        st["updates_calls"] += 1
        if isinstance(st["updates"], Exception):
            raise st["updates"]
        return copy.deepcopy(st["updates"])

    def executions():
        if isinstance(st["executions"], Exception):
            raise st["executions"]
        return st["executions"]

    def write_maint(value, by, reason):
        if st["maint_fail"]:
            raise RuntimeError("settings store refused")
        st["maint_writes"].append((value, by, reason))
        st["maintenance"] = value

    def github(method, path, token="", body=None, accept=""):
        st["gh"].append((method, path))
        if path == "/repos/asaslaw/stackvend/commits/refs/tags/v0.9.3":
            return 200, {"sha": COMMIT}
        return 404, None

    def run_get(url):
        st["run_calls"].append(url)
        raise AssertionError("no Cloud Run read expected in these tests: " + url)

    monkeypatch.setattr(pr, "PROJECT_ID", PROJ)
    monkeypatch.setattr(pr, "region_provider", lambda: REGION)
    monkeypatch.setattr(pr, "guard_db_provider", lambda: st["guard"])
    monkeypatch.setattr(pr, "get_db", lambda: st["db"])
    monkeypatch.setattr(pr, "github_request", github)
    monkeypatch.setattr(pr, "cloud_run_get_json", run_get)
    monkeypatch.setattr(pu, "progress_db_provider", lambda: st["db"])
    monkeypatch.setattr(pu, "publisher_provider", lambda: st["pub"])
    monkeypatch.setattr(pu, "updates_provider", updates)
    monkeypatch.setattr(pu, "active_executions_provider", executions)
    monkeypatch.setattr(pu, "maintenance_reader", lambda: st["maintenance"])
    monkeypatch.setattr(pu, "maintenance_writer", write_maint)
    monkeypatch.setattr(pu, "clock", lambda: NOW)
    monkeypatch.setattr(pr, "clock", lambda: NOW)
    st["tf_ready"], st["tf_ready_calls"] = (200, {"ready": True}), 0

    def tf_ready():   # UPGRADER-READY-INGRESS F2: the CC's own /validate/ready probe (never a real request here)
        st["tf_ready_calls"] += 1
        if isinstance(st["tf_ready"], Exception):
            raise st["tf_ready"]
        return st["tf_ready"]
    monkeypatch.setattr(pu, "terraform_ready_probe", tf_ready)
    monkeypatch.setattr(pu, "_cc_ready_cache", {})
    monkeypatch.setenv(pu.TOPIC_ENV, TOPIC)
    monkeypatch.delenv(pu.APPROVAL_ENV, raising=False)
    return st


def client(role="ADMIN", method="session", email=ADMIN_EMAIL):
    app = FastAPI()

    @app.middleware("http")
    async def _auth(request: Request, call_next):
        request.state.user_email, request.state.user_role, request.state.auth_method = email, role, method
        request.state.session_issued_at = NOW - 60
        return await call_next(request)
    app.include_router(pr.router)
    app.include_router(pu.router)
    return TestClient(app)


KEY = "0123456789abcdef0123"


def start(c=None, **kw):
    body = {"target_tag": "v0.9.3", "expected_source_fingerprint": FP, "confirm_project": PROJ,
            "idempotency_key": KEY, **kw}
    return (c or client()).post("/api/settings/platform-upgrade", json=body)


def follow(path, c=None, key="fedcba9876543210fedc", **kw):
    body = {"expected_source_fingerprint": FP, "confirm_project": PROJ, "idempotency_key": key, **kw}
    return (c or client()).post(path, json=body)


def iso(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def code(resp):
    d = resp.json().get("detail")
    return d.get("code") if isinstance(d, dict) else d


def no_side_effects(env):
    assert env["pub"].messages == []
    assert not any(p[0] == pu.REQUESTS for p in env["guard"].docs)
    assert env["maint_writes"] == []


# ================================================================================================ topic env (inert)
@pytest.mark.parametrize("value", [None, "", "   ", "projects/x/topics", "a/b", "projects/Bad_Proj/topics/t",
                                   "projects/mock-stackvend-project/topics/goog-x", "1topic"])
def test_unset_or_invalid_topic_hides_button_and_refuses_start(env, monkeypatch, value):
    if value is None:
        monkeypatch.delenv(pu.TOPIC_ENV, raising=False)
    else:
        monkeypatch.setenv(pu.TOPIC_ENV, value)
    body = client().get("/api/settings/platform-upgrade").json()
    assert body["installed"] is False
    assert body["button"]["visible"] is False and body["button"]["enabled"] is False
    assert body["button"]["reason"] == "UPGRADER_NOT_INSTALLED"
    assert env["updates_calls"] == 0  # no update check for a button that is not there
    r = start()
    assert r.status_code == 409 and code(r) == "UPGRADER_NOT_INSTALLED"
    no_side_effects(env)


def test_topic_forms(monkeypatch):
    monkeypatch.setattr(pr, "PROJECT_ID", PROJ)
    monkeypatch.setenv(pu.TOPIC_ENV, "stackvend-platform-upgrade")
    assert pu.upgrade_topic() == (TOPIC, "")
    monkeypatch.setenv(pu.TOPIC_ENV, f" {TOPIC} ")
    assert pu.upgrade_topic() == (TOPIC, "")


def test_runner_identity_mode_does_not_show_the_button(env, monkeypatch):
    """Shared (PLATFORM) or Per-workload runner mode has nothing to do with the upgrader: only the topic env does."""
    monkeypatch.delenv(pu.TOPIC_ENV, raising=False)
    for mode in ("PLATFORM", "PER_WORKLOAD", ""):
        monkeypatch.setenv("STACKVEND_TF_RUNNER_IDENTITY", mode)
        assert client().get("/api/settings/platform-upgrade").json()["button"]["visible"] is False


# ================================================================================================ refusals
def test_update_check_off_hides_button_and_refuses(env):
    src = rsrc.default_source()
    plan = rsrc.plan_change(rsrc.update_check_request(src, False), None, None, 0, ADMIN_EMAIL, "t", "", [],
                            rsrc.VIA_CONTROL_CENTER)
    env["guard"].put("platform_release_source/current", plan.stored)
    body = client().get("/api/settings/platform-upgrade").json()
    assert body["button"]["reason"] == "UPDATE_CHECK_OFF" and body["button"]["visible"] is False
    assert env["updates_calls"] == 0 and env["gh"] == []  # no GitHub call under OFF
    r = start()
    assert r.status_code == 409 and code(r) == "UPDATE_CHECK_OFF"
    no_side_effects(env)


def test_invalid_release_source_refuses(env):
    env["guard"].put("platform_release_source/current", {"repository": "x", "bogus": 1})
    body = client().get("/api/settings/platform-upgrade").json()
    assert body["button"]["reason"] == "RELEASE_SOURCE_INVALID"
    r = start()
    assert r.status_code == 409 and code(r) == "RELEASE_SOURCE_INVALID"
    no_side_effects(env)


@pytest.mark.parametrize("updates,reason", [
    ({"status": "REPOSITORY_NOT_FOUND", "update_available": False}, "REPOSITORY_NOT_FOUND"),
    ({"status": "NO_RELEASES", "update_available": False}, "NO_RELEASES"),
    ({"status": "COULD_NOT_CHECK", "error_code": "GITHUB_RATE_LIMITED"}, "COULD_NOT_CHECK"),
    (ok_updates(update_available=False), "UP_TO_DATE"),
    (ok_updates(decision="NEEDS_APPLY_SH"), "NEEDS_APPLY_SH"),
    (ok_updates(decision="PLATFORM_STAMP_UNKNOWN"), "PLATFORM_STAMP_UNKNOWN"),
    (ok_updates(decision=None), "PLATFORM_STAMP_UNKNOWN"),
    (ok_updates(manifest=False, decision=None), "MANIFEST_UNAVAILABLE"),
])
def test_no_target_reasons(env, updates, reason):
    env["updates"] = updates
    body = client().get("/api/settings/platform-upgrade").json()
    assert body["button"] == {**body["button"], "visible": True, "enabled": False, "reason": reason}
    assert body["button"]["text"] == pu.REASONS[reason]
    # CC-APPLY-WHERE: only the apply.sh reason says where to run it (with this install's project id)
    assert (f"gs://castor-tfstate-{PROJ}/platform/" in body["button"]["apply_where"]) == (reason == "NEEDS_APPLY_SH")
    r = start()
    assert r.status_code == 409 and code(r) == "NO_TARGET" and r.json()["detail"]["reason"] == reason
    no_side_effects(env)


def test_target_changed_and_source_changed_and_confirmation(env):
    r = start(target_tag="v0.9.2")
    assert r.status_code == 409 and code(r) == "TARGET_CHANGED"
    r = start(expected_source_fingerprint="sha256:" + "0" * 64)
    assert r.status_code == 409 and code(r) == "SOURCE_SETTING_CHANGED"
    r = start(confirm_project="wrong-project")
    assert r.status_code == 422 and code(r) == "CONFIRMATION_MISMATCH"
    r = start(idempotency_key="short")
    assert r.status_code == 422 and code(r) == "BAD_IDEMPOTENCY_KEY"
    no_side_effects(env)


@pytest.mark.parametrize("role,method,status,expected", [
    ("ADMIN", "bearer", 403, None),  # require(ADMIN) refuses service credentials before the handler
    ("MANAGER", "session", 403, None),
    ("VIEWER", "session", 403, None),
])
def test_authz_writes_need_a_human_admin(env, role, method, status, expected):
    c = client(role=role, method=method)
    for r in (start(c), follow("/api/settings/platform-upgrade/" + "a" * 32 + "/retry", c),
              follow("/api/settings/platform-upgrade/" + "a" * 32 + "/rollback", c),
              c.post("/api/settings/platform-upgrade/lease/clear",
                     json={"expected_request_id": "a" * 32, "confirm_project": PROJ}),
              c.post("/api/settings/platform-upgrade/" + "a" * 32 + "/maintenance/restore",
                     json={"confirm_project": PROJ})):
        assert r.status_code in (401, status)
        if expected:
            assert code(r) == expected
    if role != "ADMIN":
        assert c.get("/api/settings/platform-upgrade").status_code in (401, 403)
    no_side_effects(env)


def test_active_workload_runs_refuse_unless_upgrade_anyway(env):
    env["executions"] = 2
    r = start()
    assert r.status_code == 409 and code(r) == "WORKLOAD_RUNS_ACTIVE"
    no_side_effects(env)
    env["executions"] = RuntimeError("workflows api down")
    r = start()
    assert r.status_code == 503 and code(r) == "EXECUTIONS_UNKNOWN"
    no_side_effects(env)
    r = start(upgrade_anyway=True)
    assert r.status_code == 202
    assert env["guard"].doc("platform_upgrades/" + r.json()["request_id"])["upgrade_anyway"] is True


# ================================================================================================ start
def test_start_writes_b2_contract_documents_and_publishes_once(env):
    r = start()
    assert r.status_code == 202, r.text
    body = r.json()
    rid = body["request_id"]
    assert rid == pu.request_id_for(ADMIN_EMAIL, KEY) and len(rid) == 32
    req = env["guard"].doc(f"platform_upgrades/{rid}")
    lease = env["guard"].doc("platform_upgrades/_lease")
    # the upgrader's own step 0 accepts both documents (B2 contract, scripts/upgrade/guard.py)
    v = guard.validate_request(rid, req)
    assert v == {"request_id": rid, "kind": "UPGRADE", "target_tag": "v0.9.3", "expected_commit": COMMIT,
                 "source_fingerprint": FP, "requested_by": ADMIN_EMAIL, "rollback_of": ""}
    guard.check_lease(rid, lease, datetime.fromtimestamp(NOW + 60, timezone.utc))
    with pytest.raises(guard.Refusal):  # expires after the build timeout
        guard.check_lease(rid, lease, datetime.fromtimestamp(NOW + pu.LEASE_SECONDS, timezone.utc))
    # exactly one message, the request id as the attribute the trigger maps to a substitution
    assert len(env["pub"].messages) == 1
    topic, data, attrs = env["pub"].messages[0]
    assert topic == TOPIC and attrs == {"request_id": rid}
    assert json.loads(data) == {"request_id": rid, "kind": "UPGRADE"}
    assert req["message_id"] == "m-1"
    # maintenance on, previous value recorded
    assert env["maint_writes"][0][0] is True and env["maintenance"] is True
    assert req["maintenance"] == {"before": False, "set": True, "restored_at": None, "kept_on": False}
    assert body["status"] == "WAITING_FOR_BUILD"
    assert "approve this build in the Google Cloud console (Cloud Build ▸ History)" in body["waiting_text"]
    # the only GitHub call of the start is resolving the tag; no Cloud Run call at all
    assert env["gh"] == [("GET", "/repos/asaslaw/stackvend/commits/refs/tags/v0.9.3")]
    assert env["run_calls"] == []


# ================================================================================================ FD-148 tag resolve
def _github_answer(env, monkeypatch, answer):
    """Replace the GitHub double: every call is recorded, then answered by `answer(path)` (or raises it)."""
    def github(method, path, token="", body=None, accept=""):
        env["gh"].append((method, path))
        if isinstance(answer, Exception):
            raise answer
        return answer(path)
    monkeypatch.setattr(pr, "github_request", github)


def _nothing_started(env):
    """No request document (for this or any id), no lease, no message, maintenance untouched."""
    rid = pu.request_id_for(ADMIN_EMAIL, KEY)
    assert env["guard"].doc(f"platform_upgrades/{rid}") is None
    assert env["guard"].doc("platform_upgrades/_lease") is None
    assert not [p for p in env["guard"].docs if p[0] == pu.REQUESTS]
    no_side_effects(env)


def test_fd148_missing_tag_is_tag_unresolved_and_starts_nothing(env, monkeypatch):
    """GitHub answers 422 "No commit found for SHA: refs/tags/<tag>" for a tag that does not exist (checked live
    2026-11-20). No earlier request is seeded, so nothing can be answered from an idempotent replay."""
    assert not [p for p in env["guard"].docs if p[0] == pu.REQUESTS]
    _github_answer(env, monkeypatch, lambda path: (422, {"message": "No commit found for SHA: refs/tags/v0.9.3"}))
    r = start()
    assert r.status_code == 502 and code(r) == "TAG_UNRESOLVED", r.text
    assert "HTTP 422" in r.json()["detail"]["message"]
    assert env["gh"] == [("GET", "/repos/asaslaw/stackvend/commits/refs/tags/v0.9.3")]
    _nothing_started(env)


@pytest.mark.parametrize("status", [403, 429])
def test_fd148_rate_limit_is_typed_and_starts_nothing(env, monkeypatch, status):
    _github_answer(env, monkeypatch, lambda path: (status, {"message": "API rate limit exceeded"}))
    r = start()
    assert r.status_code == 502 and code(r) == "GITHUB_RATE_LIMITED", r.text
    message = r.json()["detail"]["message"]
    assert f"HTTP {status}" in message
    # 429 is always the rate limit; a 403 cannot be told apart from a refusal without headers, so it says both
    assert ("rate-limited or refused" in message) is (status == 403)
    _nothing_started(env)


@pytest.mark.parametrize("answer", [
    lambda path: (200, {"sha": "not-a-sha"}),
    lambda path: (200, None),
    lambda path: (404, None),
    lambda path: (500, {"message": "x"}),
    OSError("network down"),
])
def test_fd148_negative_other_failures_stay_tag_unresolved(env, monkeypatch, answer):
    """Only 403 / 429 are renamed: every other failure (bad sha, no body, 404, 5xx, no network) is TAG_UNRESOLVED."""
    _github_answer(env, monkeypatch, answer)
    r = start()
    assert r.status_code == 502 and code(r) == "TAG_UNRESOLVED", r.text
    _nothing_started(env)


def test_fd148_tag_is_resolved_only_through_the_qualified_ref(env):
    """Recorded: a start asks GitHub only for `commits/refs/tags/<quoted tag>`. Static: neither CC route module holds
    a GitHub `commits/...` path in any other form (a bare `commits/<tag>`, the 422 `commits/tags/` or a branch's
    `commits/heads/`), so a branch named like the tag can never be resolved instead."""
    assert start().status_code == 202
    gh_paths = [p for _m, p in env["gh"]]
    assert gh_paths == ["/repos/asaslaw/stackvend/commits/refs/tags/v0.9.3"]
    for name in ("platform_upgrade.py", "platform_release.py"):
        tree = ast.parse(open(os.path.join(CC_DIR, "routes", name), encoding="utf-8").read())
        parts = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)
                 and "/commits/" in n.value]
        for s in parts:
            assert s.endswith("/commits/refs/tags/"), (name, s)
            assert "/commits/tags/" not in s and "/commits/heads/" not in s and "/refs/heads/" not in s, (name, s)
        if name == "platform_upgrade.py":
            assert parts == ["/commits/refs/tags/"]  # the one resolve; a second commits path would be reviewed


def test_fd148_tag_is_quoted_into_one_path_segment(env, monkeypatch):
    """The tag is percent-encoded with safe="" (a `/` or `?` in a tag can never change the path GitHub resolves)."""
    seen = []
    monkeypatch.setattr(pr, "_github", lambda method, path, **kw: (seen.append(path), (200, {"sha": COMMIT}))[1])
    assert pu._resolve_commit("acme/sv", "v1.0.0/../heads?x") == COMMIT
    assert seen == ["/repos/acme/sv/commits/refs/tags/v1.0.0%2F..%2Fheads%3Fx"]


def test_start_is_idempotent(env):
    r1, r2 = start(), start()
    assert r1.status_code == 202 and r2.status_code == 202
    assert r1.json()["request_id"] == r2.json()["request_id"] and r2.json()["idempotent"] is True
    assert len(env["pub"].messages) == 1 and len(env["maint_writes"]) == 1


def test_idempotent_start_republishes_a_request_that_never_reached_pubsub(env):
    r = start()
    rid = r.json()["request_id"]
    env["guard"].docs[("platform_upgrades", rid)].pop("message_id")
    r2 = start()
    assert r2.status_code == 202 and len(env["pub"].messages) == 2


def test_same_key_other_target_is_refused(env):
    start()
    env["updates"] = ok_updates(tag="v0.9.4")
    r = start(target_tag="v0.9.4")
    assert r.status_code == 409 and code(r) == "REQUEST_ID_IN_USE"


def test_second_start_while_lease_held(env):
    assert start().status_code == 202
    r = start(idempotency_key="another-key-0000000001")
    assert r.status_code == 409 and code(r) == "UPGRADE_IN_PROGRESS"
    assert len(env["pub"].messages) == 1
    body = client().get("/api/settings/platform-upgrade").json()
    assert body["button"]["reason"] == "UPGRADE_IN_PROGRESS" and body["lease"]["state"] == "ACTIVE"


def test_lease_race_create_if_absent(env):
    """Another start takes the lease between our check and our commit: our commit fails as a whole (no request, no
    message, maintenance untouched)."""
    def other_start():
        env["guard"].put("platform_upgrades/_lease", {"request_id": "b" * 32, "expires_at": iso(NOW + 7200)})
    env["guard"].after_read[("platform_upgrades", "_lease")] = other_start
    r = start()
    assert r.status_code == 409 and code(r) == "UPGRADE_IN_PROGRESS"
    assert env["guard"].doc("platform_upgrades/_lease")["request_id"] == "b" * 32
    assert env["pub"].messages == [] and env["maint_writes"] == []
    assert not [p for p in env["guard"].docs if p[0] == "platform_upgrades" and p[1] != "_lease"]


def test_publish_failure_undoes_everything(env):
    env["pub"].fail = True
    r = start()
    assert r.status_code == 502 and code(r) == "PUBLISH_FAILED"
    rid = pu.request_id_for(ADMIN_EMAIL, KEY)
    assert env["guard"].doc(f"platform_upgrades/{rid}")["status"] == "NOT_SENT"  # a late message cannot run it
    with pytest.raises(guard.Refusal) as e:
        guard.validate_request(rid, env["guard"].doc(f"platform_upgrades/{rid}"))
    assert e.value.code == "REQUEST_NOT_PENDING"
    assert env["guard"].doc("platform_upgrades/_lease") is None
    assert [w[0] for w in env["maint_writes"]] == [True, False] and env["maintenance"] is False


def test_maintenance_failure_refuses_before_publishing(env):
    env["maint_fail"] = True
    r = start()
    assert r.status_code == 503 and code(r) == "MAINTENANCE_UNAVAILABLE"
    rid = pu.request_id_for(ADMIN_EMAIL, KEY)
    assert env["guard"].doc(f"platform_upgrades/{rid}")["status"] == "CANCELLED"
    assert env["guard"].doc("platform_upgrades/_lease") is None and env["pub"].messages == []


def test_maintenance_already_on_is_left_on(env):
    env["maintenance"] = True
    rid = start().json()["request_id"]
    assert env["maint_writes"] == []
    assert env["guard"].doc(f"platform_upgrades/{rid}")["maintenance"]["before"] is True


# ================================================================================================ progress + finish
def progress(rid, status="RUNNING", stage="BUILDING", **extra):
    return {"schema_version": 1, "request_id": rid, "kind": "UPGRADE", "status": status, "stage": stage, "code": "",
            "message": "", "steps": [], "build_id": "0b1c2d3e-aaaa-bbbb-cccc-0123456789ab", "started_at": iso(NOW),
            "updated_at": iso(NOW), **extra}


ALL = [n for n, _, _ in rm.COMPONENTS]


def started(env):
    rid = start().json()["request_id"]
    env["maint_writes"].clear()
    return rid


def test_progress_view_running(env):
    rid = started(env)
    env["db"].put(f"platform_upgrades_progress/{rid}", progress(
        rid, stage="DEPLOYING", built={n: f"img@sha256:{'1' * 64}" for n in ALL},
        deployed={"mcp-gcloud-server": {"kind": "service", "image": "x"}},
        previous={"mcp-gcloud-server": {"kind": "service", "revision": "mcp-gcloud-server-00007"}}))
    body = client().get("/api/settings/platform-upgrade").json()
    cur = body["current"]
    assert cur["request_id"] == rid and cur["status"] == "RUNNING" and cur["stage"] == "DEPLOYING"
    rows = {c["name"]: c for c in cur["components"]}
    assert rows["mcp-gcloud-server"]["result"] == "DEPLOYED"
    assert rows["mcp-gcloud-server"]["previous_revision"] == "mcp-gcloud-server-00007"
    assert rows["product-control-center-ui"]["result"] == "BUILT"
    assert cur["build_url"].startswith("https://console.cloud.google.com/cloud-build/builds;region=us-central1/")
    assert body["lease"]["state"] == "ACTIVE" and env["maint_writes"] == []


def test_progress_build_id_becomes_the_build_log_link(env):
    # FD-148: step0-verify passes Cloud Build's $BUILD_ID; guard.py records it; the card links that exact build.
    rid = started(env)
    bid = "0b1c2d3e-aaaa-bbbb-cccc-0123456789ab"
    env["db"].put(f"platform_upgrades_progress/{rid}", progress(rid, stage="VERIFYING"))
    cur = client().get("/api/settings/platform-upgrade").json()["current"]
    assert cur["build_id"] == bid
    assert cur["build_url"] == (f"https://console.cloud.google.com/cloud-build/builds;region=us-central1/{bid}"
                                f"?project={PROJ}")
    # no build id (the pre-FD-148 trigger) or a malformed one: no link, never a guessed one
    # (FD-148 attacker review: an exact canonical UUID only; the id itself is never echoed unless it is one)
    for bad in ("", "../x", "ABC", "-" * 36, "0" * 36, bid.upper(), "{" + bid + "}", bid.replace("-", ""),
                bid + "\n", " " + bid[1:], "urn:uuid:" + bid, 12345, None, ["x"]):
        env["db"].put(f"platform_upgrades_progress/{rid}", progress(rid, stage="VERIFYING", build_id=bad))
        cur = client().get("/api/settings/platform-upgrade").json()["current"]
        assert cur["build_url"] == "" and cur["build_id"] == "", bad


def test_malformed_build_id_is_logged_without_its_value(env, caplog):
    rid = started(env)
    planted = "evil-" + "x" * 31
    env["db"].put(f"platform_upgrades_progress/{rid}", progress(rid, stage="VERIFYING", build_id=planted))
    with caplog.at_level("WARNING", logger="control-center-platform-upgrade"):
        assert client().get("/api/settings/platform-upgrade").json()["current"]["build_url"] == ""
    hits = [r.getMessage() for r in caplog.records if "build_id rejected" in r.getMessage()]
    assert hits and "length=36" in hits[0] and planted not in caplog.text
    # an absent id (a pre-FD-148 trigger) and a valid one stay silent
    caplog.clear()
    for quiet in ("", "0b1c2d3e-aaaa-bbbb-cccc-0123456789ab"):
        env["db"].put(f"platform_upgrades_progress/{rid}", progress(rid, stage="VERIFYING", build_id=quiet))
        with caplog.at_level("WARNING", logger="control-center-platform-upgrade"):
            client().get("/api/settings/platform-upgrade")
    assert "build_id rejected" not in caplog.text


def test_succeeded_releases_lease_and_restores_maintenance(env):
    rid = started(env)
    env["db"].put(f"platform_upgrades_progress/{rid}", progress(
        rid, "SUCCEEDED", "DONE", deployed={n: {"kind": "service", "image": "x"} for n in ALL},
        check={n: {"ok": True} for n in ALL}))
    body = client().get("/api/settings/platform-upgrade").json()
    assert body["lease"] is None and env["guard"].doc("platform_upgrades/_lease") is None
    req = env["guard"].doc(f"platform_upgrades/{rid}")
    assert req["status"] == "DONE" and req["result"] == "SUCCEEDED"
    assert env["maint_writes"] == [(False, ADMIN_EMAIL, f"platform upgrade {rid} ended")]
    assert req["maintenance"]["restored_at"]
    assert all(c["result"] == "OK" for c in body["current"]["components"])
    # a second look does not restore again
    client().get("/api/settings/platform-upgrade")
    assert len(env["maint_writes"]) == 1


@pytest.mark.parametrize("status,extra,restored", [
    ("REFUSED_SIGNATURE_INVALID", {}, True),
    ("REFUSED_NEEDS_APPLY_SH", {}, True),
    ("FAILED_BUILDING", {}, True),
    ("FAILED_PREFLIGHT", {}, True),
    ("PARTIAL", {"deployed": {"mcp-gcloud-server": {"kind": "service", "image": "x"}}}, False),
    ("FAILED_CHECKING", {"deployed": {"mcp-gcloud-server": {"kind": "service", "image": "x"}}}, False),
])
def test_maintenance_rules(env, status, extra, restored):
    rid = started(env)
    env["db"].put(f"platform_upgrades_progress/{rid}", progress(rid, status, "DONE", **extra))
    body = client().get("/api/settings/platform-upgrade").json()
    assert body["lease"] is None  # every terminal state releases the lease
    req = env["guard"].doc(f"platform_upgrades/{rid}")
    if restored:
        assert env["maintenance"] is False and req["maintenance"]["restored_at"]
        assert body["maintenance_kept_on"] is None
    else:  # fail closed: stays on, banner + restore button
        assert env["maintenance"] is True and env["maint_writes"] == []
        assert req["maintenance"]["kept_on"] is True
        assert body["maintenance_kept_on"]["request_id"] == rid
    assert body["button"]["enabled"] is True  # the lease is free again


def test_partial_offers_rollback_and_retry(env):
    rid = started(env)
    env["db"].put(f"platform_upgrades_progress/{rid}", progress(
        rid, "PARTIAL", "CHECKING", deployed={"mcp-gcloud-server": {"kind": "service", "image": "x"}},
        previous={"mcp-gcloud-server": {"kind": "service", "revision": "r7"}}))
    cur = client().get("/api/settings/platform-upgrade").json()["current"]
    assert cur["rollback_offered"] is True and cur["retry_offered"] is True


# ================================================================================================ rollback
def finished_partial(env):
    rid = started(env)
    env["db"].put(f"platform_upgrades_progress/{rid}", progress(
        rid, "PARTIAL", "CHECKING", deployed={"mcp-gcloud-server": {"kind": "service", "image": "x"}},
        previous={"mcp-gcloud-server": {"kind": "service", "revision": "r7"}}))
    client().get("/api/settings/platform-upgrade")  # releases the lease, keeps maintenance on
    return rid


def test_rollback_request_through_the_same_trigger(env):
    up = finished_partial(env)
    r = follow(f"/api/settings/platform-upgrade/{up}/rollback")
    assert r.status_code == 202, r.text
    rb = r.json()["request_id"]
    doc = env["guard"].doc(f"platform_upgrades/{rb}")
    v = guard.validate_request(rb, doc)
    assert v["kind"] == "ROLLBACK" and v["rollback_of"] == up and v["target_tag"] == "v0.9.3"
    assert v["expected_commit"] == COMMIT
    assert env["pub"].messages[-1][2] == {"request_id": rb}
    # maintenance: inherited "before" (off), already on -> no write; restored when the rollback succeeds
    assert doc["maintenance"]["before"] is False and env["maint_writes"] == []
    env["db"].put(f"platform_upgrades_progress/{rb}", {**progress(rb, "ROLLED_BACK", "DONE"), "kind": "ROLLBACK",
                                                        "rolled_back": {"mcp-gcloud-server": {"revision": "r7"}}})
    client().get("/api/settings/platform-upgrade")
    assert env["maintenance"] is False


def test_rollback_not_offered(env):
    rid = started(env)
    env["db"].put(f"platform_upgrades_progress/{rid}", progress(rid, "SUCCEEDED", "DONE"))
    r = follow(f"/api/settings/platform-upgrade/{rid}/rollback")
    assert r.status_code == 409 and code(r) == "ROLLBACK_NOT_OFFERED"
    rid2 = pu.request_id_for(ADMIN_EMAIL, "x" * 20)
    env["guard"].put(f"platform_upgrades/{rid2}", {**env["guard"].doc(f"platform_upgrades/{rid}"), "status": "DONE"})
    env["db"].put(f"platform_upgrades_progress/{rid2}", progress(rid2, "PARTIAL", "CHECKING"))  # no previous
    r = follow(f"/api/settings/platform-upgrade/{rid2}/rollback")
    assert r.status_code == 409 and code(r) == "ROLLBACK_NOT_OFFERED"
    r = follow("/api/settings/platform-upgrade/" + "e" * 32 + "/rollback")
    assert r.status_code == 404
    r = follow("/api/settings/platform-upgrade/not-an-id/rollback")
    assert r.status_code == 404


def test_rollback_refused_while_another_lease_is_held(env):
    up = finished_partial(env)
    env["guard"].put("platform_upgrades/_lease", {"request_id": "b" * 32, "expires_at": iso(NOW + 100)})
    env["guard"].put("platform_upgrades/" + "b" * 32, {"status": "REQUESTED", "kind": "UPGRADE"})
    r = follow(f"/api/settings/platform-upgrade/{up}/rollback")
    assert r.status_code == 409 and code(r) == "UPGRADE_IN_PROGRESS"


# ================================================================================================ retry
def test_retry_of_partial_reuses_the_verified_tag(env):
    up = finished_partial(env)
    checks = env["updates_calls"]
    r = follow(f"/api/settings/platform-upgrade/{up}/retry")
    assert r.status_code == 202, r.text
    new = r.json()["request_id"]
    doc = env["guard"].doc(f"platform_upgrades/{new}")
    assert guard.validate_request(new, doc)["kind"] == "UPGRADE"
    assert doc["retry_of"] == up and doc["expected_commit"] == COMMIT and doc["target_tag"] == "v0.9.3"
    assert doc["maintenance"]["before"] is False  # inherited from the failed upgrade
    assert env["updates_calls"] == checks  # the retry makes no new update check (the target is pinned)
    # a retry that is refused again changes nothing, but follows a failure: maintenance stays on
    env["db"].put(f"platform_upgrades_progress/{new}", progress(new, "REFUSED_FETCH_FAILED", "VERIFYING"))
    client().get("/api/settings/platform-upgrade")
    assert env["maintenance"] is True


def test_retry_refusals(env):
    rid = started(env)
    env["db"].put(f"platform_upgrades_progress/{rid}", progress(rid, "SUCCEEDED", "DONE"))
    client().get("/api/settings/platform-upgrade")
    r = follow(f"/api/settings/platform-upgrade/{rid}/retry")
    assert r.status_code == 409 and code(r) == "NOT_RETRYABLE"
    up = pu.request_id_for(ADMIN_EMAIL, "y" * 20)
    env["guard"].put(f"platform_upgrades/{up}", {**env["guard"].doc(f"platform_upgrades/{rid}"),
                                                 "source_fingerprint": "sha256:" + "9" * 64})
    env["db"].put(f"platform_upgrades_progress/{up}", progress(up, "FAILED_BUILDING", "BUILDING"))
    r = follow(f"/api/settings/platform-upgrade/{up}/retry")
    assert r.status_code == 409 and code(r) == "SOURCE_SETTING_CHANGED"


def test_retry_of_a_rollback_keeps_rollback_of(env):
    up = finished_partial(env)
    rb = follow(f"/api/settings/platform-upgrade/{up}/rollback").json()["request_id"]
    env["db"].put(f"platform_upgrades_progress/{rb}", {**progress(rb, "FAILED_ROLLING_BACK", "ROLLING_BACK"),
                                                        "kind": "ROLLBACK"})
    client().get("/api/settings/platform-upgrade")
    r = follow(f"/api/settings/platform-upgrade/{rb}/retry", key="retry-rollback-0000001")
    assert r.status_code == 202, r.text
    doc = env["guard"].doc(f"platform_upgrades/{r.json()['request_id']}")
    assert doc["kind"] == "ROLLBACK" and doc["rollback_of"] == up and doc["retry_of"] == rb


# ================================================================================================ clear lease
def clear(rid, c=None, confirm=PROJ):
    return (c or client()).post("/api/settings/platform-upgrade/lease/clear",
                                json={"expected_request_id": rid, "confirm_project": confirm})


def test_clear_lease_only_when_finished_or_expired(env, monkeypatch):
    rid = started(env)
    r = clear(rid)
    assert r.status_code == 409 and code(r) == "LEASE_ACTIVE"  # waiting for approval: maybe still to run
    r = clear("f" * 32)
    assert r.status_code == 409 and code(r) == "LEASE_CHANGED"
    assert clear(rid, confirm="nope").status_code == 422
    monkeypatch.setattr(pu, "clock", lambda: NOW + pu.LEASE_SECONDS + 1)
    body = client().get("/api/settings/platform-upgrade").json()
    assert body["lease"]["state"] == "STALE" and body["current"]["status"] == "STALE"
    assert body["button"]["reason"] == "UPGRADE_IN_PROGRESS"
    r = clear(rid)
    assert r.status_code == 200 and r.json()["cleared"] is True
    req = env["guard"].doc(f"platform_upgrades/{rid}")
    assert req["status"] == "CANCELLED"  # a build approved later refuses it
    with pytest.raises(guard.Refusal):
        guard.validate_request(rid, req)
    assert env["maintenance"] is False  # never started: nothing changed -> restored


def test_clear_lease_of_a_running_build(env, monkeypatch):
    rid = started(env)
    start_at = NOW + pu.APPROVAL_WINDOW_SECONDS + 400  # approved late, started within the start margin
    env["db"].put(f"platform_upgrades_progress/{rid}", {**progress(rid, stage="DEPLOYING"),
                                                         "started_at": iso(start_at)})
    monkeypatch.setattr(pu, "clock", lambda: NOW + pu.LEASE_SECONDS + 10)  # lease expired, build within its timeout
    r = clear(rid)
    assert r.status_code == 409 and code(r) == "LEASE_ACTIVE"
    monkeypatch.setattr(pu, "clock", lambda: start_at + pu.BUILD_TIMEOUT_SECONDS + pu.RUNNING_SLACK_SECONDS + 1)
    r = clear(rid)
    assert r.status_code == 200 and r.json()["state"] == "STALE"
    assert env["maintenance"] is True  # timed out mid-deploy: unknown state, fail closed
    assert env["guard"].doc(f"platform_upgrades/{rid}")["maintenance"]["kept_on"] is True


def test_clear_without_lease(env):
    r = clear("a" * 32)
    assert r.status_code == 200 and r.json()["cleared"] is False


# ================================================================================================ maintenance restore
def test_restore_maintenance_after_failure(env):
    up = finished_partial(env)
    assert env["maintenance"] is True
    r = client().post(f"/api/settings/platform-upgrade/{up}/maintenance/restore", json={"confirm_project": PROJ})
    assert r.status_code == 200 and r.json() == {"restored": True, "maintenance_mode": False}
    assert env["maintenance"] is False
    r = client().post(f"/api/settings/platform-upgrade/{up}/maintenance/restore", json={"confirm_project": PROJ})
    assert r.json()["restored"] is False
    assert client().get("/api/settings/platform-upgrade").json()["maintenance_kept_on"] is None


def test_restore_maintenance_refused_during_an_upgrade(env):
    up = finished_partial(env)
    follow(f"/api/settings/platform-upgrade/{up}/retry")
    r = client().post(f"/api/settings/platform-upgrade/{up}/maintenance/restore", json={"confirm_project": PROJ})
    assert r.status_code == 409 and code(r) == "UPGRADE_IN_PROGRESS"


def test_default_maintenance_writer_uses_the_one_field_settings_pattern(env, monkeypatch):
    from routes import settings as sr
    from shared.settings import PlatformSettings
    stored = PlatformSettings()
    stored.version = 4
    calls = []
    monkeypatch.setattr(pu, "maintenance_writer", None)
    monkeypatch.setattr(pu, "maintenance_reader", None)
    monkeypatch.setattr(sr, "_read_current_settings_for_write", lambda: (stored, None))
    monkeypatch.setattr(sr, "store_settings_document", lambda doc, version: calls.append((doc, version)))
    monkeypatch.setattr(sr, "_invalidate_current_settings_cache", lambda *a, **k: None)
    monkeypatch.setattr(sr, "db", object())
    assert pu._read_maintenance() is False
    pu._write_maintenance(True, ADMIN_EMAIL, "platform upgrade x")
    doc, version = calls[0]
    assert version == 4 and doc["version"] == 5 and doc["governance"]["maintenance_mode"] is True
    assert doc["audit_log"][0]["action"] == "PLATFORM_UPGRADE_MAINTENANCE"
    assert doc["audit_log"][0]["changed_fields"]["governance.maintenance_mode"] == {"from": False, "to": True}
    stored.governance.maintenance_mode = True
    pu._write_maintenance(True, ADMIN_EMAIL, "again")  # already so: nothing written
    assert len(calls) == 1
    monkeypatch.setattr(sr, "db", None)
    with pytest.raises(Exception) as e:  # never a silent no-op without Firestore
        pu._write_maintenance(False, ADMIN_EMAIL, "x")
    assert e.value.detail["code"] == "MAINTENANCE_UNAVAILABLE"


# ================================================================================================ release source
def test_release_source_change_refused_while_lease_held(env):
    started(env)
    key, _blob = "ssh-ed25519 " + "A" * 4, None
    r = client().put("/api/settings/release-source", json={
        "repository": "acme/fork", "signers": [{"kind": "OFFICIAL"}], "expected_version": 0,
        "confirm_repository": "acme/fork"})
    assert r.status_code == 409 and code(r) == "UPGRADE_IN_PROGRESS"
    assert ("platform_release_source", "current") not in env["guard"].docs


# ================================================================================================ no deploy power
def test_control_center_never_calls_cloud_build_or_cloud_run_writes():
    """Static: the upgrade routes import no Cloud Build / Cloud Run / IAM client, name no such API, and publish in
    exactly one place. (The Control Center's Cloud Run access stays the read-only run.viewer display path in
    platform_release.py, whose seam is GET-only.)"""
    path = os.path.join(CC_DIR, "routes", "platform_upgrade.py")
    src = open(path, encoding="utf-8").read()
    tree = ast.parse(src)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add(node.module or "")
    for mod in imported:
        assert "cloudbuild" not in mod and "run_v2" not in mod and "iam" not in mod.split("."), mod
    strings = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
    for s in strings:
        assert "cloudbuild.googleapis.com" not in s and "run.googleapis.com" not in s, s
        assert "builds:" not in s and "triggers" not in s.lower(), s
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)]
    assert [c.func.attr for c in calls].count("publish") == 1
    for name in ("AuthorizedSession", "requests", "urlopen"):
        assert name not in {getattr(c.func, "attr", "") for c in calls} | imported


def test_request_ids_are_per_caller(env):
    a, b = pu.request_id_for("a@example.com", KEY), pu.request_id_for("b@example.com", KEY)
    assert a != b and all(len(x) == 32 and set(x) <= set("0123456789abcdef") for x in (a, b))


def test_lease_state_table():
    lease = {"request_id": "a" * 32, "expires_at": iso(NOW + pu.LEASE_SECONDS), "created_at": iso(NOW)}
    req = {"status": "REQUESTED"}
    claim_end = NOW + pu.APPROVAL_WINDOW_SECONDS + pu.BUILD_START_MARGIN_SECONDS
    assert pu.lease_state(lease, req, None, NOW) == "ACTIVE"
    assert pu.lease_state(lease, req, None, claim_end) == "ACTIVE"  # a build may still claim (+ slack)
    assert pu.lease_state(lease, req, None, claim_end + pu.RUNNING_SLACK_SECONDS) == "STALE"
    assert pu.lease_state(lease, None, None, NOW) == "FINISHED"
    assert pu.lease_state(lease, {"status": "NOT_SENT"}, None, NOW) == "FINISHED"
    assert pu.lease_state(lease, {"status": "STARTED"}, None, NOW) == "ACTIVE"
    assert pu.lease_state(lease, req, {"status": "PARTIAL"}, NOW) == "FINISHED"
    assert pu.lease_state({"expires_at": "garbage"}, req, None, NOW) == "STALE"
    short = {"request_id": "a" * 32, "expires_at": iso(NOW + 10), "created_at": iso(NOW)}
    running = {"status": "RUNNING", "started_at": iso(NOW)}
    assert pu.lease_state(short, req, running, NOW + 5000) == "ACTIVE"
    assert pu.lease_state(short, req, running, NOW + 7200 + 901) == "STALE"
    # RT M-1: without created_at nothing from the progress record extends the lease
    no_created = {"request_id": "a" * 32, "expires_at": iso(NOW + 10)}
    assert pu.lease_state(no_created, req, running, NOW + 5000) == "STALE"
    assert pu.renewed_expiry(no_created, running) is None


def test_m1_forged_future_start_cannot_hold_the_lease(env, monkeypatch):
    """RT M-1 (SCN-D): a progress record with started_at years ahead (forgeable default database)."""
    rid = started(env)
    env["db"].put(f"platform_upgrades_progress/{rid}", {**progress(rid, stage="BUILDING"),
                                                         "started_at": iso(NOW + 10 * 365 * 86400)})
    cap = NOW + pu.LEASE_SECONDS + pu.RUNNING_SLACK_SECONDS
    monkeypatch.setattr(pu, "clock", lambda: NOW + 600)
    client().get("/api/settings/platform-upgrade")  # renewal is capped at the lease the CC issued
    assert env["guard"].doc("platform_upgrades/_lease")["expires_at"] == iso(cap)
    monkeypatch.setattr(pu, "clock", lambda: cap - 1)
    assert clear(rid).status_code == 409
    monkeypatch.setattr(pu, "clock", lambda: cap + 1)
    body = client().get("/api/settings/platform-upgrade").json()
    assert body["lease"]["state"] == "STALE"
    r = clear(rid)
    assert r.status_code == 200 and r.json()["cleared"] is True


def test_m1_honest_build_unchanged():
    lease = {"request_id": "a" * 32, "expires_at": iso(NOW + pu.LEASE_SECONDS), "created_at": iso(NOW)}
    latest_start = NOW + pu.APPROVAL_WINDOW_SECONDS + pu.BUILD_START_MARGIN_SECONDS  # the last claim step 0 allows
    running = {"status": "RUNNING", "started_at": iso(latest_start)}
    end = latest_start + pu.BUILD_TIMEOUT_SECONDS + pu.RUNNING_SLACK_SECONDS
    assert pu.lease_cap(lease) == end  # the cap is exactly the honest worst case
    assert pu.renewed_expiry(lease, running) == iso(end)
    assert pu.lease_state(lease, {"status": "STARTED"}, running, end - 1) == "ACTIVE"
    assert pu.lease_state(lease, {"status": "STARTED"}, running, end) == "STALE"


def test_m4_build_timeout_parity():
    """RT M-4: the CC's lease math, step 0's claim rule and the trigger's timeout use one number."""
    assert pu.BUILD_TIMEOUT_SECONDS == guard.BUILD_TIMEOUT_S == 7200
    tf = os.path.join(BASE_DIR, "infra", "platform", "platform_upgrader.tf")
    if os.path.exists(tf):  # B3's trigger (present on the integrated branch)
        text = open(tf, encoding="utf-8").read()
        timeouts = {line.split("=", 1)[1].strip().strip('"') for line in text.splitlines()
                    if line.strip().startswith("timeout") and "=" in line}
        assert timeouts == {f"{pu.BUILD_TIMEOUT_SECONDS}s"}, timeouts
    for copy_path in (os.path.join(BASE_DIR, "infra", "platform", "upgrade_step0", "guard.py"),):
        if os.path.exists(copy_path):  # the frozen copy embedded by Terraform
            assert f"BUILD_TIMEOUT_S = {pu.BUILD_TIMEOUT_SECONDS}\n" in open(copy_path, encoding="utf-8").read()


def m_a_claim_ok(lease, now):
    """Review A M-A, the frozen step 0 rule after the fix: the lease must still cover a whole build at claim."""
    return pu._parse_ts(lease["expires_at"]) >= now + pu.BUILD_TIMEOUT_SECONDS


def test_m_a_lease_covers_approval_window_plus_a_whole_build(env):
    rid = start().json()["request_id"]
    lease = env["guard"].doc("platform_upgrades/_lease")
    margin = pu.BUILD_START_MARGIN_SECONDS  # RT L-1: an approval at minute 60 still has time for the build to start
    assert margin == 600
    assert lease["expires_at"] == iso(NOW + pu.APPROVAL_WINDOW_SECONDS + margin + pu.BUILD_TIMEOUT_SECONDS)
    assert m_a_claim_ok(lease, NOW) and m_a_claim_ok(lease, NOW + pu.APPROVAL_WINDOW_SECONDS + margin)
    assert not m_a_claim_ok(lease, NOW + pu.APPROVAL_WINDOW_SECONDS + margin + 1)  # too late: LEASE_NOT_HELD
    guard.check_lease(rid, lease, datetime.fromtimestamp(NOW + pu.APPROVAL_WINDOW_SECONDS + margin, timezone.utc))
    with pytest.raises(guard.Refusal) as e:  # B2's frozen step 0 (M-A): approved after the window -> refused
        guard.check_lease(rid, lease, datetime.fromtimestamp(NOW + pu.APPROVAL_WINDOW_SECONDS + margin + 1,
                                                             timezone.utc))
    assert e.value.code == "LEASE_NOT_HELD"
    # the admin is told the window
    body = client().get("/api/settings/platform-upgrade").json()
    assert "within 60 minutes of the request" in body["current"]["waiting_text"]
    assert "within 60 minutes" in body["approval_text"]


def test_m_a_lease_renewed_while_the_build_runs(env, monkeypatch):
    rid = started(env)
    late_start = NOW + pu.APPROVAL_WINDOW_SECONDS  # approved at the end of the window
    env["db"].put(f"platform_upgrades_progress/{rid}", {**progress(rid, stage="BUILDING"),
                                                         "started_at": iso(late_start)})
    monkeypatch.setattr(pu, "clock", lambda: late_start + 60)
    client().get("/api/settings/platform-upgrade")
    lease = env["guard"].doc("platform_upgrades/_lease")
    assert lease["expires_at"] == iso(late_start + pu.BUILD_TIMEOUT_SECONDS + pu.RUNNING_SLACK_SECONDS)
    # bounded: a RUNNING record never holds it longer than one build from its start
    monkeypatch.setattr(pu, "clock", lambda: late_start + 5000)
    client().get("/api/settings/platform-upgrade")
    assert env["guard"].doc("platform_upgrades/_lease")["expires_at"] == lease["expires_at"]
    # a second request cannot start while it runs
    r = start(idempotency_key="another-key-0000000002")
    assert r.status_code == 409 and code(r) == "UPGRADE_IN_PROGRESS"


def test_m_b_request_moves_to_started_when_progress_appears(env):
    rid = started(env)
    assert guard.validate_request(rid, env["guard"].doc(f"platform_upgrades/{rid}"))  # still REQUESTED
    env["db"].put(f"platform_upgrades_progress/{rid}", progress(rid, stage="VERIFYING"))
    client().get("/api/settings/platform-upgrade")
    req = env["guard"].doc(f"platform_upgrades/{rid}")
    assert req["status"] == "STARTED"
    # a redelivered Pub/Sub message, even after the progress record was deleted, is refused by step 0
    env["db"].docs.pop(("platform_upgrades_progress", rid))
    with pytest.raises(guard.Refusal) as e:
        guard.validate_request(rid, req)
    assert e.value.code == "REQUEST_NOT_PENDING"
    # the lease is still held by the started request
    assert env["guard"].doc("platform_upgrades/_lease")["request_id"] == rid
    env["db"].put(f"platform_upgrades_progress/{rid}", progress(rid, "SUCCEEDED", "DONE"))
    client().get("/api/settings/platform-upgrade")
    assert env["guard"].doc(f"platform_upgrades/{rid}")["status"] == "DONE"


def test_publish_uses_the_full_topic_path(env, monkeypatch):
    monkeypatch.setenv(pu.TOPIC_ENV, "stackvend-platform-upgrade")  # a bare id becomes this project's full path
    rid = start().json()["request_id"]
    topic, _data, attrs = env["pub"].messages[0]
    assert topic == f"projects/{PROJ}/topics/stackvend-platform-upgrade" and attrs == {"request_id": rid}


# ================================================================================================ dashboard
def test_dashboard_card_wiring():
    with open(os.path.join(CC_DIR, "templates", "dashboard.html"), encoding="utf-8") as f:
        html = f.read()
    assert html.count("async loadPlatformUpgrade()") == 1 and "await this.loadPlatformUpgrade();" in html
    for path in ("'/api/settings/platform-upgrade'", "'/api/settings/platform-upgrade/lease/clear'",
                 "'/maintenance/restore'"):
        assert path in html, path
    # the reason line and the approval text come from the API (one source of truth), never rebuilt in the page
    assert 'x-text="upgrades.upgrade?.button?.text"' in html
    assert 'x-text="upgrades.upgrade.current.waiting_text"' in html
    assert "upgrades.upgrade?.button?.visible && upgrades.upgrade?.button?.enabled" in html
    # a repeated click reuses the same idempotency key; external links go through safeUrl
    assert "idempotency_key: this.upgrades.upgradeKey" in html
    assert 'safeUrl(upgrades.upgrade.current.build_url)' in html
    # polling is a setTimeout chain bound to the Upgrades tab, never a new setInterval
    start = html.index("async loadPlatformUpgrade()")
    body = html[start:html.index("_newIdempotencyKey()", start)]
    assert "setInterval" not in body and "setTimeout" in body and "settingsTab === 'upgrades'" in body
    assert "Roll back services" in html and "Clear the stale lease" in html and "Turn maintenance off" in html


def test_approval_text_is_plain():
    assert pu.APPROVAL_TEXT.startswith("An administrator must approve this build in the Google Cloud console "
                                       "(Cloud Build ▸ History)")


# ================================================================================================ fail-loudly §2 cases
def test_failed_restore_is_typed_shown_and_retried(env):
    rid = started(env)
    env["db"].put(f"platform_upgrades_progress/{rid}", progress(rid, "SUCCEEDED", "DONE"))
    env["maint_fail"] = True
    body = client().get("/api/settings/platform-upgrade").json()
    assert body["lease"] is None and env["maintenance"] is True
    assert env["guard"].doc(f"platform_upgrades/{rid}")["maintenance"]["restore_error"] == "RuntimeError"
    assert body["maintenance_kept_on"]["code"] == "MAINTENANCE_NOT_RESTORED"
    env["maint_fail"] = False
    body = client().get("/api/settings/platform-upgrade").json()  # the next look retries the restore
    assert env["maintenance"] is False and body["maintenance_kept_on"] is None
    assert "restore_error" not in env["guard"].doc(f"platform_upgrades/{rid}")["maintenance"]


def test_a_later_success_supersedes_the_kept_on_banner(env):
    up = finished_partial(env)
    assert client().get("/api/settings/platform-upgrade").json()["maintenance_kept_on"]["code"] == "MAINTENANCE_KEPT_ON"
    pu.clock = lambda: NOW + 100  # the retry is newer (monkeypatch restores the clock afterwards)
    new = follow(f"/api/settings/platform-upgrade/{up}/retry").json()["request_id"]
    assert client().get("/api/settings/platform-upgrade").json()["maintenance_kept_on"] is None  # during the retry
    env["db"].put(f"platform_upgrades_progress/{new}", progress(new, "SUCCEEDED", "DONE"))
    body = client().get("/api/settings/platform-upgrade").json()
    assert env["maintenance"] is False and body["maintenance_kept_on"] is None


def test_publish_failure_says_what_was_not_undone(env):
    env["pub"].fail = True

    def flaky(value, by, reason):
        if value is False:
            raise RuntimeError("settings store refused")
        env["maint_writes"].append((value, by, reason))
        env["maintenance"] = value
    pu.maintenance_writer = flaky
    try:
        r = start()
    finally:
        pu.maintenance_writer = None
    assert r.status_code == 502 and code(r) == "PUBLISH_FAILED"
    assert "Not undone: maintenance mode is still on" in r.json()["detail"]["message"]


def test_default_executions_reader_uses_a_read_only_rest_get(env, monkeypatch):
    """google-cloud-workflows is not in the Control Center image: the count is one authorized GET on the Workflows
    Executions API (the same read-only helper as the Cloud Run display). Any failure raises (-> EXECUTIONS_UNKNOWN)."""
    seen = []

    def get(url):
        seen.append(url)
        return 200, {"executions": [{"name": "e1", "state": "ACTIVE"}]}
    monkeypatch.setattr(pu, "active_executions_provider", None)
    monkeypatch.setattr(pr, "cloud_run_get_json", get)
    assert pu._active_executions() == 1
    assert seen == [f"https://workflowexecutions.googleapis.com/v1/projects/{PROJ}/locations/{REGION}/workflows/"
                    "castor-main-orchestrator/executions?pageSize=100&filter=state%3D%22ACTIVE%22"]
    # the API refuses an unquoted value (HTTP 400 "value must be a string in quotation marks"): pin the exact filter
    assert pu.ACTIVE_FILTER == 'state="ACTIVE"'
    assert urllib.parse.parse_qs(urllib.parse.urlsplit(seen[0]).query)["filter"] == ['state="ACTIVE"']
    monkeypatch.setattr(pr, "cloud_run_get_json", lambda url: (200, {}))
    assert pu._active_executions() == 0
    monkeypatch.setattr(pr, "cloud_run_get_json", lambda url: (403, None))
    with pytest.raises(RuntimeError):
        pu._active_executions()
    r = start()
    assert r.status_code == 503 and code(r) == "EXECUTIONS_UNKNOWN"


# ================================================================================================ final RT (selfup-int)
def test_h1_same_key_after_a_failed_start_is_refused_not_faked(env):
    env["pub"].fail = True
    assert start().status_code == 502
    env["pub"].fail = False
    r = start()  # the same idempotency key: the request exists as NOT_SENT
    assert r.status_code == 409 and code(r) == "REQUEST_NOT_SENT" and r.json()["detail"]["status"] == "NOT_SENT"
    assert env["pub"].messages == []
    r = start(idempotency_key="a-fresh-key-0000000001")  # the dashboard rotates the key after any server answer
    assert r.status_code == 202 and len(env["pub"].messages) == 1


def finished_partial_with_key(env, key):
    rid = start(idempotency_key=key).json()["request_id"]
    env["maint_writes"].clear()
    env["db"].put(f"platform_upgrades_progress/{rid}", progress(
        rid, "PARTIAL", "CHECKING", deployed={"mcp-gcloud-server": {"kind": "service", "image": "x"}},
        previous={"mcp-gcloud-server": {"kind": "service", "revision": "r7"}}))
    client().get("/api/settings/platform-upgrade")
    return rid


def test_h1_same_key_after_maintenance_failure_and_for_follow_ups(env):
    env["maint_fail"] = True
    assert start().status_code == 503
    env["maint_fail"] = False
    r = start()
    assert r.status_code == 409 and code(r) == "REQUEST_NOT_SENT" and r.json()["detail"]["status"] == "CANCELLED"
    up = finished_partial_with_key(env, "partial-upgrade-key-0001")
    for action in ("retry", "rollback"):
        key = f"{action}-follow-key-000001"
        env["pub"].fail = True
        assert follow(f"/api/settings/platform-upgrade/{up}/{action}", key=key).status_code == 502
        env["pub"].fail = False
        r = follow(f"/api/settings/platform-upgrade/{up}/{action}", key=key)
        assert r.status_code == 409 and code(r) == "REQUEST_NOT_SENT", action


def test_m2_fresh_update_after_kept_on_failure_restores_the_original_value(env):
    up = finished_partial(env)
    assert env["maintenance"] is True  # kept on after PARTIAL
    pu.clock = lambda: NOW + 100  # the new request is newer (monkeypatch restores the clock)
    r = start(idempotency_key="next-release-key-000001")
    assert r.status_code == 202, r.text
    new = r.json()["request_id"]
    maint = env["guard"].doc(f"platform_upgrades/{new}")["maintenance"]
    assert maint["before"] is False and maint["inherited_from"] == up
    env["db"].put(f"platform_upgrades_progress/{new}", progress(new, "SUCCEEDED", "DONE"))
    body = client().get("/api/settings/platform-upgrade").json()
    assert env["maintenance"] is False and body["maintenance_kept_on"] is None


def test_m2_no_inheritance_after_a_restored_request(env):
    rid = started(env)
    env["db"].put(f"platform_upgrades_progress/{rid}", progress(rid, "SUCCEEDED", "DONE"))
    client().get("/api/settings/platform-upgrade")
    env["maintenance"] = True  # an admin turned it on deliberately afterwards
    pu.clock = lambda: NOW + 100
    new = start(idempotency_key="later-upgrade-key-00001").json()["request_id"]
    maint = env["guard"].doc(f"platform_upgrades/{new}")["maintenance"]
    assert maint["before"] is True and "inherited_from" not in maint


def test_l3_upgrader_off_reads_nothing(env, monkeypatch):
    monkeypatch.delenv(pu.TOPIC_ENV, raising=False)
    env["guard"].reads.clear()
    env["db"].reads.clear()
    body = client().get("/api/settings/platform-upgrade").json()
    assert body["installed"] is False and body["history"] == [] and body["lease"] is None
    assert env["guard"].reads == [] and env["db"].reads == []
    client().put("/api/settings/update-check", json={"enabled": False, "expected_version": 0})
    assert ("platform_upgrades", "_lease") not in env["guard"].reads


def test_l4_rollback_superseded_by_a_newer_change(env):
    up = finished_partial(env)
    pu.clock = lambda: NOW + 100
    new = start(idempotency_key="next-release-key-000002").json()["request_id"]
    env["db"].put(f"platform_upgrades_progress/{new}", progress(new, "SUCCEEDED", "DONE"))
    client().get("/api/settings/platform-upgrade")
    r = follow(f"/api/settings/platform-upgrade/{up}/rollback")
    assert r.status_code == 409 and code(r) == "ROLLBACK_SUPERSEDED" and r.json()["detail"]["newer"] == new


def test_l4_a_newer_refused_request_does_not_supersede(env):
    up = finished_partial(env)
    pu.clock = lambda: NOW + 100
    new = follow(f"/api/settings/platform-upgrade/{up}/retry").json()["request_id"]
    env["db"].put(f"platform_upgrades_progress/{new}", progress(new, "REFUSED_FETCH_FAILED", "VERIFYING"))
    client().get("/api/settings/platform-upgrade")
    r = follow(f"/api/settings/platform-upgrade/{up}/rollback", key="rollback-after-refused-01")
    assert r.status_code == 202, r.text


def test_l5_update_check_refused_during_an_upgrade(env):
    started(env)
    r = client().put("/api/settings/update-check", json={"enabled": False, "expected_version": 0})
    assert r.status_code == 409 and code(r) == "UPGRADE_IN_PROGRESS"
    assert ("platform_release_source", "current") not in env["guard"].docs


def test_l6_unavailable_guard_database_is_503_not_in_progress(env):
    env["guard"].fail_commit = True
    r = start()
    assert r.status_code == 503 and code(r) == "GUARD_DATABASE_UNAVAILABLE"
    assert env["pub"].messages == [] and env["maint_writes"] == []


def test_dashboard_rotates_the_key_unless_the_answer_was_lost():
    with open(os.path.join(CC_DIR, "templates", "dashboard.html"), encoding="utf-8") as f:
        html = f.read()
    assert "if (result !== 'network') this.upgrades.upgradeKey = '';" in html
    assert "if (result !== 'network') this.upgrades.followKey = '';" in html
    assert "return 'network';" in html and "return 'failed';" in html
    assert 'x-show="upgrades.upgrade?.installed || upgrades.upgradeError"' in html  # L-3: hidden without the upgrader


# ================================================================================================ UPGRADER-READY-INGRESS F2
def _finished(env, ready="NOT_CHECKED: INGRESS_INTERNAL: the terraform server's ingress is INGRESS_TRAFFIC_INTERNAL_ONLY"):
    rid = started(env)
    env["db"].put(f"platform_upgrades_progress/{rid}", progress(
        rid, "SUCCEEDED", "DONE", deployed={n: {"kind": "service", "image": "x"} for n in ALL},
        check={n: {"ok": True} for n in ALL}, terraform_ready=ready))
    return rid


@pytest.mark.parametrize("answer,state,reason", [
    ((200, {"ready": True}), "READY", ""),
    ((200, {"ready": False, "reason": "provider mirror incomplete"}), "NOT_READY",
     "ready=False: provider mirror incomplete"),
    ((200, {}), "NOT_READY", "ready=None"),
    ((200, None), "NOT_READY", "ready=None"),
    ((503, None), "NOT_READY", "HTTP 503"),
    ((403, None), "NOT_CHECKED", "the terraform server refused the Control Center (HTTP 403)"),
    ((404, None), "NOT_CHECKED", "the terraform server was not reachable from the Control Center (HTTP 404: an "
                                 "ingress refusal, or the route is missing)"),
])
def test_cc_checks_validate_ready_when_the_upgrader_could_not(env, answer, state, reason):
    _finished(env)
    env["tf_ready"] = answer
    cur = client().get("/api/settings/platform-upgrade").json()["current"]
    assert cur["terraform_ready"].startswith("NOT_CHECKED")   # the upgrader's own answer is kept as it was
    cc = cur["terraform_ready_cc"]
    assert (cc["state"], cc["reason"]) == (state, reason) and cc["checked_at"]
    assert env["tf_ready_calls"] == 1


@pytest.mark.parametrize("exc,reason", [
    (LookupError("the terraform server's URL is unknown"), "the terraform server's URL is unknown"),
    (ConnectionError("down"), "the terraform server did not answer (ConnectionError)"),
])
def test_cc_check_that_cannot_ask_is_not_checked_never_ready(env, exc, reason):
    _finished(env)
    env["tf_ready"] = exc
    cc = client().get("/api/settings/platform-upgrade").json()["current"]["terraform_ready_cc"]
    assert cc["state"] == "NOT_CHECKED" and cc["reason"] == reason


def test_cc_check_is_cached_for_a_minute(env, monkeypatch):
    _finished(env)
    client().get("/api/settings/platform-upgrade")
    client().get("/api/settings/platform-upgrade")
    assert env["tf_ready_calls"] == 1
    monkeypatch.setattr(pu, "clock", lambda: NOW + pu.CC_READY_CACHE_SECONDS + 1)
    client().get("/api/settings/platform-upgrade")
    assert env["tf_ready_calls"] == 2


@pytest.mark.parametrize("ready", ["READY", ""])
def test_negative_no_cc_check_when_the_upgrader_checked_or_did_not_get_there(env, ready):
    _finished(env, ready=ready)
    cur = client().get("/api/settings/platform-upgrade").json()["current"]
    assert cur["terraform_ready_cc"] is None and env["tf_ready_calls"] == 0


def test_negative_no_cc_check_while_the_upgrade_runs(env):
    rid = started(env)
    env["db"].put(f"platform_upgrades_progress/{rid}", progress(rid, stage="CHECKING", terraform_ready="NOT_CHECKED: x"))
    cur = client().get("/api/settings/platform-upgrade").json()["current"]
    assert cur["terraform_ready_cc"] is None and env["tf_ready_calls"] == 0


def test_dashboard_shows_the_cc_check():
    with open(os.path.join(CC_DIR, "templates", "dashboard.html"), encoding="utf-8") as f:
        html = f.read()
    assert "upgrades.upgrade.current.terraform_ready_cc" in html
    assert "data-upgrade-cc-ready" in html


# ================================================================================================ pending build link
def test_pending_build_url_pinned_format(env):
    rid = "0123456789abcdef0123456789abcdef"
    expected = (f"https://console.cloud.google.com/cloud-build/builds;region={REGION}"
                f"?project={PROJ}&query=substitutions._REQUEST_ID%3D%22{rid}%22")
    got = pu._request_build_url(rid)
    assert got == expected
    assert "%22" in got and "%3D" in got and " " not in got and "+" not in got


@pytest.mark.parametrize("bad_id", [
    "", "A" * 32, "a" * 31, "a" * 33, '"' + "a" * 31, "&" + "a" * 31, "#" + "a" * 31, "a" * 31 + "\n", None, 123,
])
def test_pending_build_url_rejects_invalid_request_ids(env, bad_id):
    assert pu._request_build_url(bad_id) == ""


def test_pending_build_url_only_in_waiting_for_build(env, monkeypatch):
    r = start()
    rid = r.json()["request_id"]
    expected = pu._request_build_url(rid)
    assert expected and r.json()["cloud_build_pending_url"] == expected
    assert client().get("/api/settings/platform-upgrade").json()["current"]["cloud_build_pending_url"] == expected

    # Approval off still uses WAITING_FOR_BUILD until step 0 claims the request
    monkeypatch.setenv(pu.APPROVAL_ENV, "false")
    cur_off = client().get("/api/settings/platform-upgrade").json()["current"]
    assert cur_off["status"] == "WAITING_FOR_BUILD" and cur_off["cloud_build_pending_url"] == expected
    monkeypatch.delenv(pu.APPROVAL_ENV, raising=False)

    # Every progress status clears cloud_build_pending_url
    for status in ("RUNNING", "SUCCEEDED", "ROLLED_BACK", "PARTIAL", "FAILED_BUILDING", "FAILED_CHECKING",
                   "FAILED_DEPLOYING", "REFUSED_SIGNATURE_INVALID"):
        env["db"].put(f"platform_upgrades_progress/{rid}", progress(rid, status=status, stage="DONE"))
        view = pu.request_view(rid, env["guard"].doc(f"platform_upgrades/{rid}"),
                               env["db"].doc(f"platform_upgrades_progress/{rid}"), "ACTIVE", True)
        assert view["cloud_build_pending_url"] == "", status

    # Stale lease and terminal request states without progress have no pending URL
    assert pu.request_view(rid, {"status": "REQUESTED"}, None, "STALE", True)["cloud_build_pending_url"] == ""
    assert pu.request_view(rid, {"status": "REQUESTED"}, None, None, False)["cloud_build_pending_url"] == ""
    assert pu.request_view(rid, {"status": "NOT_SENT"}, None, None, False)["cloud_build_pending_url"] == ""
    assert pu.request_view(rid, {"status": "CANCELLED"}, None, None, False)["cloud_build_pending_url"] == ""

    # Retry and Roll back also emit cloud_build_pending_url while WAITING_FOR_BUILD
    up = finished_partial(env)
    monkeypatch.setattr(pu, "clock", lambda: NOW + 100)
    rb = follow(f"/api/settings/platform-upgrade/{up}/rollback", key="rb-pending-url-00001")
    assert rb.status_code == 202
    assert rb.json()["cloud_build_pending_url"] == pu._request_build_url(rb.json()["request_id"])
    env["db"].put(f"platform_upgrades_progress/{rb.json()['request_id']}",
                  {**progress(rb.json()["request_id"], "FAILED_ROLLING_BACK", "ROLLING_BACK"), "kind": "ROLLBACK"})
    client().get("/api/settings/platform-upgrade")
    rt = follow(f"/api/settings/platform-upgrade/{up}/retry", key="rt-pending-url-00001")
    assert rt.status_code == 202
    assert rt.json()["cloud_build_pending_url"] == pu._request_build_url(rt.json()["request_id"])


def test_pending_build_url_empty_when_upgrader_not_installed(env, monkeypatch):
    rid = started(env)
    monkeypatch.delenv(pu.TOPIC_ENV, raising=False)
    body = client().get("/api/settings/platform-upgrade").json()
    assert body["installed"] is False and body["current"] is None and body["cloud_build_history_url"] == ""
    assert pu.request_view(rid, {"status": "REQUESTED"}, None, "ACTIVE", True)["cloud_build_pending_url"] == ""


_VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}
CARD_SHOW = "upgrades.upgrade?.installed || upgrades.upgradeError"
WAITING_SHOW = "upgrades.upgrade.current.status === 'WAITING_FOR_BUILD'"
PENDING_SHOW = "upgrades.upgrade.current.cloud_build_pending_url"
PENDING_LABEL = "Open this request's build ↗"
PENDING_WRAPPER_START = f'<div x-show="{PENDING_SHOW}" data-testid="upgrade-pending-build"'
FALLBACK_TEXT = ("If the console shows this build as Awaiting approval, approve it only if you made this request "
                 "yourself and its _REQUEST_ID equals the request id below.")


class _Elements(HTMLParser):
    """Every element of the template in event order: its index, tag, attributes, the indexes of its open ancestors
    (outermost first) and the text directly inside it. A <template> is an ordinary parent here, as in the browser's
    source order."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.elements, self.stack = [], []

    def _add(self, tag, attrs):
        self.elements.append({"i": len(self.elements), "tag": tag, "attrs": dict(attrs),
                              "ancestors": list(self.stack), "text": ""})
        return len(self.elements) - 1

    def handle_starttag(self, tag, attrs):
        i = self._add(tag, attrs)
        if tag not in _VOID:
            self.stack.append(i)

    def handle_startendtag(self, tag, attrs):
        self._add(tag, attrs)

    def handle_endtag(self, tag):
        for k in range(len(self.stack) - 1, -1, -1):
            if self.elements[self.stack[k]]["tag"] == tag:
                del self.stack[k:]
                return

    def handle_data(self, data):
        if self.stack:
            self.elements[self.stack[-1]]["text"] += data


def _parse_dashboard(html):
    p = _Elements()
    p.feed(html)
    p.close()
    return p.elements


def _by_testid(els, testid):
    found = [e for e in els if e["attrs"].get("data-testid") == testid]
    assert len(found) == 1, (testid, len(found))
    return found[0]


def _hiding_chain(els, start_index, link):
    """The x-show / x-if values from element `start_index` down to `link` (both inclusive), in order."""
    path = [els[i] for i in link["ancestors"][link["ancestors"].index(start_index):]] + [link]
    assert not [e for e in path if e["tag"] == "details"]
    return [(k, e["attrs"][k]) for e in path for k in ("x-show", "x-if") if k in e["attrs"]]


def _check_pending_build_link(els):
    links = [e for e in els if "cloud_build_pending_url" in (e["attrs"].get(":href") or "")]
    link = _by_testid(els, "upgrade-pending-build-link")
    assert [e["i"] for e in links] == [link["i"]]
    a = link["attrs"]
    assert link["tag"] == "a" and a[":href"] == f"safeUrl({PENDING_SHOW})"
    assert a["target"] == "_blank" and a["rel"] == "noopener noreferrer"
    assert link["text"] == PENDING_LABEL and "x-show" not in a and "x-if" not in a
    wrapper = _by_testid(els, "upgrade-pending-build")
    assert link["ancestors"][-1] == wrapper["i"] and wrapper["attrs"]["x-show"] == PENDING_SHOW
    block = els[wrapper["ancestors"][-1]]
    assert block["attrs"].get("x-show") == WAITING_SHOW
    card = [i for i in link["ancestors"] if els[i]["attrs"].get("x-show") == CARD_SHOW]
    assert len(card) == 1
    assert _hiding_chain(els, card[0], link) == [("x-show", CARD_SHOW), ("x-if", "upgrades.upgrade?.current"),
                                                  ("x-show", WAITING_SHOW), ("x-show", PENDING_SHOW)]
    rid = _by_testid(els, "upgrade-pending-build-id")
    assert rid["attrs"]["x-text"] == "upgrades.upgrade.current.request_id" and wrapper["i"] in rid["ancestors"]
    return block, wrapper


def _check_waiting_block(els, block, wrapper, p1_plain, p2_plain):
    """Order and visibility: waiting text, the two approval rules, the approval-off line, then the button."""
    children = [e for e in els if e["ancestors"] and e["ancestors"][-1] == block["i"]]
    assert [e["i"] for e in children][-1] == wrapper["i"] and len(children) == 5, [e["tag"] for e in children]
    waiting, rule1, rule2, fallback = children[:4]
    assert all(e["tag"] == "p" for e in (waiting, rule1, rule2, fallback))
    assert waiting["attrs"] == {"class": "text-amber-300 font-semibold",
                                "x-text": "upgrades.upgrade.current.waiting_text"}
    for rule, text in ((rule1, p1_plain), (rule2, p2_plain)):
        assert rule["attrs"] == {"x-show": "upgrades.upgrade.approval_required", "class": "text-amber-200"}
        assert rule["text"] == text
    assert fallback["attrs"] == {"x-show": "!upgrades.upgrade.approval_required", "class": "text-amber-200"}
    assert fallback["text"] == FALLBACK_TEXT
    for e in (block, waiting, rule1, rule2, fallback):
        assert not {"hidden", "x-cloak", "style"} & set(e["attrs"]), e["attrs"]
    assert block["attrs"]["class"] == "space-y-1 upgrade-waiting"


def _check_corner_and_counts(els, html):
    history = [e for e in els if e["attrs"].get(":href") == "safeUrl(upgrades.upgrade?.cloud_build_history_url)"]
    assert len(history) == 1
    corner = history[0]["ancestors"][-1]
    for e in els:
        if corner in e["ancestors"]:
            assert not [v for v in e["attrs"].values() if v and "cloud_build_pending_url" in v], e["attrs"]
            assert e["text"].strip() != PENDING_LABEL
    assert html.count(PENDING_LABEL) == 1 and html.count("cloud_build_pending_url") == 2
    assert html.count(PENDING_WRAPPER_START) == 1
    start = html.index(PENDING_WRAPPER_START)
    end = html.index("</div>", start)
    assert start < html.index(PENDING_LABEL) < end
    assert all(start <= m.start() < end for m in re.finditer("cloud_build_pending_url", html))
    # light theme: the waiting message (its p only; the button and the id keep their own colours) is dark amber
    styles = "".join(e["text"] for e in els if e["tag"] == "style")
    rules = re.findall(r"html\.theme-light \.upgrade-waiting p \{([^}]*)\}", styles)
    assert [r.strip() for r in rules] == ["color: #92400e !important;"]
    assert html.count("upgrade-waiting") == 2


def test_dashboard_pending_build_link_and_approval_text():
    """The request's build button lives in the waiting message, after the approval rules, with the request id beside
    it; the card's corner keeps only Cloud Build ▸ History. (It used to be a small corner link above History; that
    order check is gone on purpose.) Positions come from the parser's event order, not from string offsets, except
    the raw-text counts and span."""
    with open(os.path.join(CC_DIR, "templates", "dashboard.html"), encoding="utf-8") as f:
        html = f.read()
    els = _parse_dashboard(html)
    block, wrapper = _check_pending_build_link(els)
    _check_corner_and_counts(els, html)

    p1_plain = ("Approve only a request you made yourself, or one whose requester (named on this card) confirms it "
                "to you outside StackVend, made in the last 60 minutes by pressing Update StackVend, Retry or "
                "Roll back services. The console cannot show what this build installs. If no one you trust started "
                "it, reject it and check Settings ▸ Upgrades ▸ Release source.")
    p2_plain = ("In the console, the build's trigger must be stackvend-platform-upgrade and its state Awaiting "
                "approval. The build's _REQUEST_ID substitution must equal the request id shown on this card. "
                "If more than one build shows, approve only one.")
    for plain in (p1_plain, p2_plain):
        matches = [line for line in html.splitlines() if plain in line]
        assert len(matches) == 1 and 'x-show="upgrades.upgrade.approval_required"' in matches[0], plain
    _check_waiting_block(els, block, wrapper, p1_plain, p2_plain)

    p1_md = ("Approve only a request you made yourself, or one whose requester (named on this card) confirms it "
             "to you outside StackVend, made in the last 60 minutes by pressing **Update StackVend**, **Retry** or "
             "**Roll back services**. The console cannot show what this build installs. If no one you trust started "
             "it, reject it and check Settings ▸ Upgrades ▸ Release source.")
    p2_md = ("In the console, the build's trigger must be `stackvend-platform-upgrade` and its state Awaiting "
             "approval. The build's `_REQUEST_ID` substitution must equal the request id shown on this card. "
             "If more than one build shows, approve only one.")
    for rel_path in ("documentation/settings-reference.md", "documentation/known-limitations.md", "README.md"):
        doc_text = open(os.path.join(BASE_DIR, rel_path), encoding="utf-8").read()
        assert "Open this request's build ↗" in doc_text, rel_path
        assert p1_md in doc_text and p2_md in doc_text, rel_path


# ================================================================================================ component results
def _rows(view):
    return {c["name"]: c for c in view["components"]}


def test_succeeded_upgrade_shows_skipped_component(env):
    rid = started(env)
    others = [n for n in ALL if n != "castor-git-server"]
    env["db"].put(f"platform_upgrades_progress/{rid}", progress(
        rid, "SUCCEEDED", "DONE",
        preflight={"ready": others, "skipped": ["castor-git-server"]},
        deployed={n: {"kind": rm.COMPONENT_KINDS[n], "image": "x"} for n in others},
        check={n: {"ok": True} for n in others},
        terraform_ready="READY"))
    cur = client().get("/api/settings/platform-upgrade").json()["current"]
    rows = _rows(cur)
    assert rows["castor-git-server"]["result"] == "SKIPPED"
    assert rows["castor-git-server"]["reason"] == "not on this install"
    assert all(rows[n]["result"] == "OK" for n in others)


def test_running_upgrade_shows_skipped_and_pending(env):
    rid = "a" * 32
    others = [n for n in ALL if n != "castor-git-server"]
    prog = progress(rid, "RUNNING", "BUILDING", preflight={"ready": others, "skipped": ["castor-git-server"]})
    view = pu.request_view(rid, {"kind": "UPGRADE", "status": "STARTED"}, prog, "ACTIVE", True)
    rows = _rows(view)
    assert rows["castor-git-server"]["result"] == "SKIPPED"
    assert rows["castor-git-server"]["reason"] == "not on this install"
    for n in others:
        assert rows[n]["result"] == "PENDING" and rows[n]["reason"] == ""


def test_upgrade_endings_not_updated_reasons(env):
    rid = "b" * 32
    req = {"kind": "UPGRADE", "status": "DONE"}
    others = [n for n in ALL if n != "castor-git-server"]

    failed_build = pu.request_view(rid, req, progress(
        rid, "FAILED_BUILDING", "BUILDING", preflight={"ready": others, "skipped": ["castor-git-server"]}),
        None, False)
    rows = _rows(failed_build)
    assert rows["castor-git-server"]["result"] == "SKIPPED"
    assert rows["castor-git-server"]["reason"] == "not on this install"
    assert all(rows[n]["result"] == "NOT_UPDATED"
               and rows[n]["reason"] == "not updated by this request (it stopped at BUILDING)" for n in others)

    refused = pu.request_view(rid, req, progress(rid, "REFUSED_SOURCE_CHANGED", "VERIFYING"), None, False)
    assert all(c["result"] == "NOT_UPDATED" and c["reason"] == "not updated by this request (it stopped at VERIFYING)"
               for c in refused["components"])

    for st in ("PARTIAL", "FAILED_CHECKING"):
        partial = pu.request_view(rid, req, progress(
            rid, st, "CHECKING",
            deployed={"mcp-gcloud-server": {"kind": "service", "image": "x"}},
            check={"mcp-gcloud-server": {"ok": True}}), None, False)
        prows = _rows(partial)
        assert prows["mcp-gcloud-server"]["result"] == "OK"
        for n in ALL:
            if n != "mcp-gcloud-server":
                assert prows[n]["result"] == "NOT_UPDATED"
                assert prows[n]["reason"] == "not updated by this request (see the build log)"
                assert "stopped at" not in prows[n]["reason"]


def test_old_succeeded_record_without_preflight_shows_not_updated(env):
    rid = "c" * 32
    others = [n for n in ALL if n != "castor-git-server"]
    prog = progress(rid, "SUCCEEDED", "DONE",
                    deployed={n: {"kind": rm.COMPONENT_KINDS[n], "image": "x"} for n in others},
                    check={n: {"ok": True} for n in others})
    rows = _rows(pu.request_view(rid, {"kind": "UPGRADE", "status": "DONE"}, prog, None, False))
    assert rows["castor-git-server"]["result"] == "NOT_UPDATED"
    assert rows["castor-git-server"]["reason"] == "not updated by this request"
    assert all(rows[n]["result"] == "OK" for n in others)


def test_terminal_request_never_shows_pending(env):
    rid = "d" * 32
    req = {"kind": "UPGRADE", "status": "DONE"}
    for status in ("SUCCEEDED", "ROLLED_BACK", "PARTIAL", "REFUSED_SIGNATURE_INVALID", "REFUSED_NEEDS_APPLY_SH",
                   "FAILED_PREFLIGHT", "FAILED_BUILDING", "FAILED_DEPLOYING", "FAILED_CHECKING",
                   "FAILED_ROLLING_BACK"):
        assert pu.is_terminal(status)
        view = pu.request_view(rid, req, progress(rid, status, "DONE"), None, False)
        assert all(c["result"] == "NOT_UPDATED" for c in view["components"]), status

    no_build = pu.request_view(rid, {"kind": "UPGRADE", "status": "REQUESTED"}, {}, None, False)
    assert no_build["status"] == "NO_BUILD" and no_build["terminal"] is True
    assert all(c["result"] == "NOT_UPDATED" and c["reason"] == "not updated by this request (see the build log)"
               for c in no_build["components"])

    stale = pu.request_view(rid, {"kind": "UPGRADE", "status": "REQUESTED"}, {}, "STALE", True)
    assert stale["status"] == "STALE" and stale["terminal"] is False
    assert all(c["result"] == "PENDING" for c in stale["components"])

    cancelled_late = pu.request_view(
        rid, {"kind": "UPGRADE", "status": "CANCELLED"},
        {"schema_version": 1, "request_id": rid, "status": "REFUSED_REQUEST_NOT_PENDING", "stage": "VERIFYING"},
        None, False)
    assert all(c["result"] == "NOT_UPDATED" and c["reason"] == "not updated by this request (it stopped at VERIFYING)"
               for c in cancelled_late["components"])


def test_rollback_not_updated_reasons_and_request_kind(env):
    rid = "e" * 32
    rb_req = {"kind": "ROLLBACK", "status": "DONE"}
    for status in ("ROLLED_BACK", "PARTIAL", "FAILED_ROLLING_BACK"):
        view = pu.request_view(rid, rb_req, {**progress(rid, status, "DONE"), "kind": "ROLLBACK"}, None, False)
        assert all(c["result"] == "NOT_UPDATED" and c["reason"] == "not rolled back by this request"
                   for c in view["components"]), status

    secret_reason = "tag xyz cannot be resolved on private repo"
    prog = {
        **progress(rid, "PARTIAL", "CHECKING"),
        "kind": "ROLLBACK",
        "rolled_back": {"mcp-gcloud-server": {"revision": "r7"}},
        "check": {"mcp-gcloud-server": {"ok": True}},
        "rollback_plan": {
            "targets": {"mcp-gcloud-server": {"kind": "service"}, "product-control-center-ui": {"kind": "service"}},
            "unavailable": {"infra-rollback-job": secret_reason},
        },
    }
    view = pu.request_view(rid, rb_req, prog, None, False)
    assert secret_reason not in json.dumps(view)
    rows = _rows(view)
    assert rows["mcp-gcloud-server"]["result"] == "ROLLED_BACK"
    assert rows["infra-rollback-job"]["result"] == "NOT_UPDATED"
    assert rows["infra-rollback-job"]["reason"] == "no valid rollback target"
    assert rows["castor-git-server"]["result"] == "NOT_UPDATED"
    assert rows["castor-git-server"]["reason"] == "not part of the update it rolls back"
    assert rows["product-control-center-ui"]["result"] == "NOT_UPDATED"
    assert rows["product-control-center-ui"]["reason"] == "not rolled back by this request"

    # Request kind from the guard database governs wording, never the progress record's own kind field
    forged_kind = pu.request_view(rid, {"kind": "UPGRADE", "status": "DONE"}, prog, None, False)
    assert _rows(forged_kind)["castor-git-server"]["reason"] == "not updated by this request (see the build log)"


def test_negative_preflight_precedence_and_malformed_inputs(env, caplog):
    rid = "f" * 32
    # Running without preflight -> all PENDING
    running = pu.request_view(rid, {"kind": "UPGRADE", "status": "STARTED"}, progress(rid, "RUNNING", "BUILDING"),
                              "ACTIVE", True)
    assert all(c["result"] == "PENDING" and c["reason"] == "" for c in running["components"])

    # Precedence: recorded states always win even if the same component appears in preflight.skipped
    prog = progress(
        rid, "PARTIAL", "CHECKING",
        preflight={"ready": [], "skipped": ["mcp-gcloud-server", "mcp-compliance-server", "mcp-infracost-server",
                                            "mcp-workspace-connector", "mcp-kubernetes-server"]},
        rolled_back={"mcp-gcloud-server": {"revision": "r7"}},
        deployed={"mcp-compliance-server": {"kind": "service", "image": "x"},
                  "mcp-infracost-server": {"kind": "service", "image": "x"},
                  "mcp-workspace-connector": {"kind": "service", "image": "x"}},
        check={"mcp-gcloud-server": {"ok": True},
               "mcp-compliance-server": {"ok": True},
               "mcp-infracost-server": {"ok": False, "reason": "unhealthy"}},
        built={"mcp-kubernetes-server": "img@sha256:" + "1" * 64})
    rows = _rows(pu.request_view(rid, {"kind": "UPGRADE", "status": "DONE"}, prog, None, False))
    assert rows["mcp-gcloud-server"]["result"] == "ROLLED_BACK"
    assert rows["mcp-compliance-server"]["result"] == "OK"
    assert rows["mcp-infracost-server"]["result"] == "CHECK_FAILED"
    assert rows["mcp-workspace-connector"]["result"] == "DEPLOYED"
    assert rows["mcp-kubernetes-server"]["result"] == "BUILT"

    # Stage outside STOP_STAGES -> reason without a stage
    for bad_stage in ("CHECKING", "DONE", "UNKNOWN_STAGE", "X" * 500, 123):
        refused = pu.request_view(rid, {"kind": "UPGRADE", "status": "DONE"},
                                  progress(rid, "REFUSED_SIGNATURE_INVALID", bad_stage), None, False)
        assert all(c["result"] == "NOT_UPDATED" and c["reason"] == "not updated by this request (see the build log)"
                   for c in refused["components"]), bad_stage

    # Malformed preflight -> ignored silently in UI, one warning logged per case without echoing the value
    long_val = "evil-" + "x" * 9995
    bad_preflights = [
        (["castor-git-server"], "castor-git-server"),
        ({"skipped": {"castor-git-server": True}}, "castor-git-server"),
        ({"skipped": "castor-git-server"}, "castor-git-server"),
        ({"skipped": ["castor-git-server "]}, "castor-git-server "),
        ({"skipped": ["CASTOR-GIT-SERVER"]}, "CASTOR-GIT-SERVER"),
        ({"skipped": [{"name": "castor-git-server"}]}, "castor-git-server"),
        ({"skipped": [long_val]}, long_val),
        ({"skipped": ["not-a-real-component"]}, "not-a-real-component"),
    ]
    for bad_pf, secret in bad_preflights:
        caplog.clear()
        with caplog.at_level("WARNING", logger="control-center-platform-upgrade"):
            view = pu.request_view(rid, {"kind": "UPGRADE", "status": "DONE"},
                                   progress(rid, "SUCCEEDED", "DONE", preflight=bad_pf), None, False)
        hits = [r.getMessage() for r in caplog.records if "preflight" in r.getMessage()]
        assert len(hits) == 1, bad_pf
        assert secret not in caplog.text
        assert all(c["result"] == "NOT_UPDATED" for c in view["components"])


def test_many_bad_items_log_one_warning_per_field(env, caplog):
    # The record is untrusted and the view is rebuilt for every history entry on every poll: several bad items in
    # one field give exactly one warning for that field (container type and count), never a value.
    rid = "9" * 32
    bad_items = ["bogus-a", "bogus-b", "CASTOR-GIT-SERVER", "castor-git-server ", 7, None, {"name": "bogus-c"}]
    prog = progress(rid, "SUCCEEDED", "DONE", preflight={"ready": [], "skipped": ["castor-git-server", *bad_items]})
    caplog.clear()
    with caplog.at_level("WARNING", logger="control-center-platform-upgrade"):
        view = pu.request_view(rid, {"kind": "UPGRADE", "status": "DONE"}, prog, None, False)
    hits = [r.getMessage() for r in caplog.records if "preflight" in r.getMessage()]
    assert hits == ["platform upgrade progress preflight.skipped items ignored: type=list count=7"]
    assert "bogus" not in caplog.text and "CASTOR-GIT-SERVER" not in caplog.text
    assert _rows(view)["castor-git-server"]["result"] == "SKIPPED"

    rb_req = {"kind": "ROLLBACK", "status": "DONE"}
    rb_prog = {**progress(rid, "PARTIAL", "CHECKING"), "kind": "ROLLBACK",
               "rollback_plan": {"targets": {},
                                 "unavailable": {"bogus-1": "r", "bogus-2": "r", "infra-rollback-job ": "r",
                                                 "infra-rollback-job": "secret reason"}}}
    caplog.clear()
    with caplog.at_level("WARNING", logger="control-center-platform-upgrade"):
        rb_view = pu.request_view(rid, rb_req, rb_prog, None, False)
    hits = [r.getMessage() for r in caplog.records if "rollback_plan" in r.getMessage()]
    assert hits == ["platform upgrade progress rollback_plan.unavailable keys ignored: type=dict count=3"]
    assert "bogus" not in caplog.text and "secret reason" not in caplog.text
    assert _rows(rb_view)["infra-rollback-job"]["reason"] == "no valid rollback target"

    # Negative: all items valid -> no warning at all for either field
    caplog.clear()
    with caplog.at_level("WARNING", logger="control-center-platform-upgrade"):
        pu.request_view(rid, {"kind": "UPGRADE", "status": "DONE"},
                        progress(rid, "SUCCEEDED", "DONE", preflight={"ready": [], "skipped": ["castor-git-server"]}),
                        None, False)
        pu.request_view(rid, rb_req, {**rb_prog, "rollback_plan": {"targets": {},
                                                                   "unavailable": {"infra-rollback-job": "r"}}},
                        None, False)
    assert not [r for r in caplog.records if "ignored" in r.getMessage()]


def test_build_that_never_reported_end_stays_pending(env):
    rid = "1" * 32
    view = pu.request_view(rid, {"kind": "UPGRADE", "status": "DONE"},
                           progress(rid, "RUNNING", "DEPLOYING"), None, False)
    assert view["terminal"] is False
    assert all(c["result"] == "PENDING" for c in view["components"])


def test_no_decision_reads_preflight_or_rollback_plan_unavailable(env):
    rid = "2" * 32
    req = {"kind": "UPGRADE", "status": "DONE"}
    base_prog = progress(rid, "PARTIAL", "CHECKING",
                         deployed={"mcp-gcloud-server": {"kind": "service", "image": "x"}},
                         previous={"mcp-gcloud-server": {"kind": "service", "revision": "r7"}})
    forged_prog = {**base_prog, "preflight": {"ready": [], "skipped": list(ALL)},
                   "rollback_plan": {"targets": {}, "unavailable": {n: "forged" for n in ALL}}}
    base_view = pu.request_view(rid, req, base_prog, None, False)
    forged_view = pu.request_view(rid, req, forged_prog, None, False)
    for key in ("rollback_offered", "retry_offered"):
        assert base_view[key] == forged_view[key]
    assert pu.maintenance_outcome(req, base_prog) == pu.maintenance_outcome(req, forged_prog)
    assert pu.changed_nothing(base_prog) == pu.changed_nothing(forged_prog)


def test_rollback_all_ok_shows_rolled_back_and_empty_reasons(env):
    rid = "3" * 32
    prog = {
        **progress(rid, "ROLLED_BACK", "DONE"),
        "kind": "ROLLBACK",
        "rolled_back": {n: {"kind": rm.COMPONENT_KINDS[n], "image": "x"} for n in ALL},
        "check": {n: {"ok": True, "reason": ""} for n in ALL},
    }
    view = pu.request_view(rid, {"kind": "ROLLBACK", "status": "DONE"}, prog, None, False)
    assert all(c["result"] == "ROLLED_BACK" and c["reason"] == "" for c in view["components"])


def test_rollback_failed_health_check_shows_check_failed_with_prefix(env):
    rid = "4" * 32
    others = [n for n in ALL if n not in ("orchestrator-gateway-service", "castor-git-server")]
    prog = {
        **progress(rid, "PARTIAL", "CHECKING"),
        "kind": "ROLLBACK",
        "rolled_back": {n: {"kind": rm.COMPONENT_KINDS[n], "image": "x"}
                        for n in ["orchestrator-gateway-service", *others]},
        "check": {
            **{n: {"ok": True, "reason": ""} for n in others},
            "orchestrator-gateway-service": {
                "ok": False,
                "reason": "the newest revision is not Ready with the deployed image",
            },
        },
    }
    rows = _rows(pu.request_view(rid, {"kind": "ROLLBACK", "status": "DONE"}, prog, None, False))
    assert rows["orchestrator-gateway-service"]["result"] == "CHECK_FAILED"
    assert rows["orchestrator-gateway-service"]["reason"] == (
        "rolled back, but the newest revision is not Ready with the deployed image")
    assert all(rows[n]["result"] == "ROLLED_BACK" and rows[n]["reason"] == "" for n in others)
    assert rows["castor-git-server"]["result"] == "NOT_UPDATED"
    assert rows["castor-git-server"]["reason"] == "not rolled back by this request"


def test_rollback_missing_check_shows_rolled_back_not_checked(env):
    rid = "5" * 32
    prog = {
        **progress(rid, "PARTIAL", "CHECKING"),
        "kind": "ROLLBACK",
        "rolled_back": {"mcp-gcloud-server": {"kind": "service", "image": "x"}},
    }
    rows = _rows(pu.request_view(rid, {"kind": "ROLLBACK", "status": "DONE"}, prog, None, False))
    assert rows["mcp-gcloud-server"]["result"] == "ROLLED_BACK_NOT_CHECKED"
    assert rows["mcp-gcloud-server"]["reason"] == "rolled back; its health was not checked (see the build log)"


def test_rollback_forged_running_without_check_is_not_checked_never_green(env):
    rid = "6" * 32
    prog = {
        **progress(rid, "RUNNING", "ROLLING_BACK"),
        "kind": "ROLLBACK",
        "rolled_back": {"mcp-gcloud-server": {"kind": "service", "image": "x"}},
    }
    rows = _rows(pu.request_view(rid, {"kind": "ROLLBACK", "status": "STARTED"}, prog, "ACTIVE", True))
    assert rows["mcp-gcloud-server"]["result"] == "ROLLED_BACK_NOT_CHECKED"
    assert rows["mcp-gcloud-server"]["result"] != "ROLLED_BACK"


def test_rollback_malformed_check_entries(env):
    rid = "7" * 32
    req = {"kind": "ROLLBACK", "status": "DONE"}
    for bad_entry in ({"ok": "true"}, {"ok": 1}, {}, {"ok": False, "reason": ""}, {"ok": False, "reason": 123}):
        prog = {
            **progress(rid, "PARTIAL", "CHECKING"),
            "kind": "ROLLBACK",
            "rolled_back": {"mcp-gcloud-server": {"kind": "service", "image": "x"}},
            "check": {"mcp-gcloud-server": bad_entry},
        }
        row = _rows(pu.request_view(rid, req, prog, None, False))["mcp-gcloud-server"]
        assert row["result"] == "CHECK_FAILED", bad_entry
        assert row["reason"] == "rolled back, but its health check failed", bad_entry

    for bad_check in ("ok", ["x"], {"mcp-gcloud-server": True}, {"mcp-gcloud-server": "ok"},
                      {"mcp-gcloud-server": None}):
        prog = {
            **progress(rid, "PARTIAL", "CHECKING"),
            "kind": "ROLLBACK",
            "rolled_back": {"mcp-gcloud-server": {"kind": "service", "image": "x"}},
            "check": bad_check,
        }
        row = _rows(pu.request_view(rid, req, prog, None, False))["mcp-gcloud-server"]
        assert row["result"] == "ROLLED_BACK_NOT_CHECKED", bad_check
        assert row["reason"] == "rolled back; its health was not checked (see the build log)", bad_check


def test_rollback_check_reason_cut_before_prefix(env):
    rid = "8" * 32
    prog = {
        **progress(rid, "PARTIAL", "CHECKING"),
        "kind": "ROLLBACK",
        "rolled_back": {"mcp-gcloud-server": {"kind": "service", "image": "x"}},
        "check": {"mcp-gcloud-server": {"ok": False, "reason": "z" * 1000}},
    }
    row = _rows(pu.request_view(rid, {"kind": "ROLLBACK", "status": "DONE"}, prog, None, False))["mcp-gcloud-server"]
    assert row["result"] == "CHECK_FAILED"
    assert row["reason"] == "rolled back, but " + ("z" * 300)
    assert len(row["reason"]) == 317


def test_rollback_check_result_does_not_change_decisions(env):
    up = finished_partial(env)
    pu.clock = lambda: NOW + 100
    rb = follow(f"/api/settings/platform-upgrade/{up}/rollback", key="rb-dec-000000001").json()["request_id"]
    req = env["guard"].doc(f"platform_upgrades/{rb}")
    ok_prog = {
        **progress(rb, "PARTIAL", "CHECKING"),
        "kind": "ROLLBACK",
        "rolled_back": {"mcp-gcloud-server": {"kind": "service", "image": "x"}},
        "check": {"mcp-gcloud-server": {"ok": True}},
    }
    bad_prog = {
        **ok_prog,
        "check": {"mcp-gcloud-server": {"ok": False, "reason": "not ready"}},
    }
    ok_view = pu.request_view(rb, req, ok_prog, None, False)
    bad_view = pu.request_view(rb, req, bad_prog, None, False)
    for key in ("rollback_offered", "retry_offered"):
        assert ok_view[key] == bad_view[key]
    assert pu.maintenance_outcome(req, ok_prog) == pu.maintenance_outcome(req, bad_prog)
    assert pu.changed_nothing(ok_prog) == pu.changed_nothing(bad_prog)

    orig_req = env["guard"].doc(f"platform_upgrades/{up}")
    env["db"].put(f"platform_upgrades_progress/{rb}", ok_prog)
    sup_ok = pu._superseded_by(env["guard"], env["db"], up, orig_req)
    env["db"].put(f"platform_upgrades_progress/{rb}", bad_prog)
    sup_bad = pu._superseded_by(env["guard"], env["db"], up, orig_req)
    assert sup_ok == sup_bad == rb


def test_rollback_applier_pairing_failure_shows_check_failed(env):
    rid = "9" * 32
    prog = {
        **progress(rid, "PARTIAL", "CHECKING"),
        "kind": "ROLLBACK",
        "rolled_back": {"tf-applier": {"kind": "job", "image": "x"}},
        "check": {"tf-applier": {"ok": False, "reason": "tf-applier does not run the mcp-terraform-server image"}},
    }
    row = _rows(pu.request_view(rid, {"kind": "ROLLBACK", "status": "DONE"}, prog, None, False))["tf-applier"]
    assert row["result"] == "CHECK_FAILED"
    assert row["reason"] == "rolled back, but tf-applier does not run the mcp-terraform-server image"


# ================================================================================================ terraform readiness row
def _tf_server_row(view):
    return _rows(view)["mcp-terraform-server"]


def test_terraform_readiness_ready_keeps_server_green(env):
    _finished(env, ready="READY")
    cur = client().get("/api/settings/platform-upgrade").json()["current"]
    row = _tf_server_row(cur)
    assert cur["terraform_ready_state"] == "READY"
    assert row["result"] == "OK" and row["reason"] == ""


def test_terraform_readiness_check_failed_turns_server_red(env):
    rid = "a1" * 16
    prog = progress(
        rid, "FAILED_CHECKING", "CHECKING",
        deployed={n: {"kind": rm.COMPONENT_KINDS[n], "image": "x"} for n in ALL},
        check={n: {"ok": True} for n in ALL},
        terraform_ready="CHECK_FAILED: /validate/ready never answered ready (HTTP 503, ready=False)")
    view = pu.request_view(rid, {"kind": "UPGRADE", "status": "DONE"}, prog, None, False)
    row = _tf_server_row(view)
    assert row["result"] == "CHECK_FAILED"
    assert row["reason"] == "readiness check failed: /validate/ready never answered ready (HTTP 503, ready=False)"


def test_terraform_readiness_empty_failed_to_run_turns_server_red(env):
    rid = "a2" * 16
    prog = progress(
        rid, "FAILED_CHECKING", "CHECKING",
        deployed={n: {"kind": rm.COMPONENT_KINDS[n], "image": "x"} for n in ALL},
        check={n: {"ok": True} for n in ALL},
        terraform_ready="")
    view = pu.request_view(rid, {"kind": "UPGRADE", "status": "DONE"}, prog, None, False)
    assert view["terraform_ready_state"] == "FAILED_TO_RUN"
    row = _tf_server_row(view)
    assert row["result"] == "CHECK_FAILED"
    assert row["reason"] == "the readiness check could not run (see the build log)"


def test_terraform_readiness_not_checked_folded_from_cc_probe(env):
    rid = started(env)
    env["db"].put(f"platform_upgrades_progress/{rid}", progress(
        rid, "SUCCEEDED", "DONE",
        deployed={n: {"kind": rm.COMPONENT_KINDS[n], "image": "x"} for n in ALL},
        check={n: {"ok": True} for n in ALL},
        previous={"mcp-terraform-server": {"kind": "service", "revision": "mcp-terraform-server-00004"}},
        terraform_ready="NOT_CHECKED: HTTP 403: no invoker"))

    env["tf_ready"] = (200, {"ready": True})
    cur = client().get("/api/settings/platform-upgrade").json()["current"]
    row = _tf_server_row(cur)
    assert row["result"] == "OK" and row["reason"] == ""
    assert row["previous_revision"] == "mcp-terraform-server-00004"

    pu._cc_ready_cache.clear()
    env["tf_ready"] = (200, {"ready": False, "reason": "provider mirror incomplete"})
    cur = client().get("/api/settings/platform-upgrade").json()["current"]
    row = _tf_server_row(cur)
    assert row["result"] == "CHECK_FAILED"
    assert row["reason"] == (
        f"readiness check failed (checked by the Control Center at {iso(NOW)}): "
        "ready=False: provider mirror incomplete"
    )

    pu._cc_ready_cache.clear()
    env["tf_ready"] = (403, None)
    cur = client().get("/api/settings/platform-upgrade").json()["current"]
    row = _tf_server_row(cur)
    assert row["result"] == "READINESS_NOT_CHECKED"
    assert row["reason"] == "its readiness was not checked"


def test_terraform_readiness_older_history_not_probed_and_no_in_place_mutation(env, monkeypatch):
    old_rid = _finished(env)
    client().get("/api/settings/platform-upgrade")  # releases lease of old_rid
    assert env["tf_ready_calls"] == 1
    env["tf_ready_calls"] = 0
    pu._cc_ready_cache.clear()

    monkeypatch.setattr(pu, "clock", lambda: NOW + 100)
    new_rid = start(idempotency_key="new-ready-0000001").json()["request_id"]
    env["db"].put(f"platform_upgrades_progress/{new_rid}", progress(
        new_rid, "SUCCEEDED", "DONE",
        deployed={n: {"kind": rm.COMPONENT_KINDS[n], "image": "x"} for n in ALL},
        check={n: {"ok": True} for n in ALL},
        terraform_ready="NOT_CHECKED: INGRESS_INTERNAL: internal"))
    env["tf_ready"] = (200, {"ready": True})
    body = client().get("/api/settings/platform-upgrade").json()
    assert env["tf_ready_calls"] == 1
    assert body["current"]["request_id"] == new_rid
    by_id = {h["request_id"]: h for h in body["history"]}
    assert by_id[new_rid]["components"] == body["current"]["components"]
    assert _tf_server_row(by_id[new_rid])["result"] == "OK"
    old_row = _tf_server_row(by_id[old_rid])
    assert old_row["result"] == "READINESS_NOT_CHECKED"
    assert old_row["reason"] == "its readiness was not checked (the Control Center checks the newest request only)"

    # _apply_cc_readiness never mutates original row dicts
    orig_view = pu.request_view(new_rid, env["guard"].doc(f"platform_upgrades/{new_rid}"),
                                env["db"].doc(f"platform_upgrades_progress/{new_rid}"), None, False)
    orig_server_row = _tf_server_row(orig_view)
    assert orig_server_row["result"] == "READINESS_NOT_CHECKED"
    snapshot = copy.deepcopy(orig_server_row)
    folded_cur, folded_hist = pu._apply_cc_readiness(
        orig_view, [orig_view])
    assert orig_server_row == snapshot
    assert _tf_server_row(folded_cur)["result"] == "OK"
    assert folded_hist[0]["components"] == folded_cur["components"]


def test_terraform_readiness_rollback_uses_rolled_back_prefix_and_preserves_rolled_back(env, monkeypatch):
    up = finished_partial(env)
    monkeypatch.setattr(pu, "clock", lambda: NOW + 100)
    rb = follow(f"/api/settings/platform-upgrade/{up}/rollback", key="rb-ready-00000001").json()["request_id"]
    req = env["guard"].doc(f"platform_upgrades/{rb}")
    base = {
        **progress(rb, "PARTIAL", "CHECKING"),
        "kind": "ROLLBACK",
        "rolled_back": {"mcp-terraform-server": {"kind": "service", "image": "x"}},
        "check": {"mcp-terraform-server": {"ok": True}},
    }

    row = _tf_server_row(pu.request_view(rb, req, {**base, "terraform_ready": "CHECK_FAILED: x"}, None, False))
    assert row["result"] == "CHECK_FAILED"
    assert row["reason"] == "rolled back, but readiness check failed: x"

    # With NOT_CHECKED and CC probe READY -> ROLLED_BACK (green)
    env["db"].put(f"platform_upgrades_progress/{rb}", {**base, "terraform_ready": "NOT_CHECKED: INGRESS_INTERNAL: x"})
    env["tf_ready"] = (200, {"ready": True})
    cur = client().get("/api/settings/platform-upgrade").json()["current"]
    assert _tf_server_row(cur)["result"] == "ROLLED_BACK" and _tf_server_row(cur)["reason"] == ""

    # With NOT_CHECKED and CC probe NOT_READY -> CHECK_FAILED with "rolled back, but ..."
    pu._cc_ready_cache.clear()
    env["tf_ready"] = (503, None)
    cur = client().get("/api/settings/platform-upgrade").json()["current"]
    row = _tf_server_row(cur)
    assert row["result"] == "CHECK_FAILED"
    assert row["reason"] == (
        f"rolled back, but readiness check failed (checked by the Control Center at {iso(NOW + 100)}): HTTP 503"
    )


def test_terraform_readiness_malformed_bare_and_truncation(env):
    rid = "a3" * 16
    req = {"kind": "UPGRADE", "status": "DONE"}
    base = progress(
        rid, "SUCCEEDED", "DONE",
        deployed={"mcp-terraform-server": {"kind": "service", "image": "x"}},
        check={"mcp-terraform-server": {"ok": True}})

    for bad in ("READY: x", "ready", "NOT_CHECKED:no-space", "NOT_CHECKED: ", "CHECK_FAILED: ", None, {"s": "READY"}, 1):
        view = pu.request_view(rid, req, {**base, "terraform_ready": bad}, None, False)
        assert view["terraform_ready_state"] == "UNKNOWN", bad
        row = _tf_server_row(view)
        assert row["result"] == "READINESS_NOT_CHECKED", bad
        assert row["reason"] == "its readiness result could not be read", bad

    bare = pu.request_view(rid, req, {**base, "terraform_ready": "CHECK_FAILED"}, None, False)
    assert _tf_server_row(bare)["result"] == "CHECK_FAILED"
    assert _tf_server_row(bare)["reason"] == "readiness check failed"

    long_ready = "CHECK_FAILED: " + ("x" * 10000)
    long_view = pu.request_view(rid, req, {**base, "terraform_ready": long_ready}, None, False)
    assert len(long_view["terraform_ready"]) == 2000
    assert _tf_server_row(long_view)["result"] == "CHECK_FAILED"
    assert _tf_server_row(long_view)["reason"] == "readiness check failed: " + ("x" * 300)


def test_negative_readiness_unchanged_cases_and_no_decision_changes(env, monkeypatch):
    rid = started(env)
    req = env["guard"].doc(f"platform_upgrades/{rid}")
    # Running request -> unchanged even with CHECK_FAILED / "" / NOT_CHECKED / bad
    for val in ("CHECK_FAILED: x", "", "NOT_CHECKED: x", "garbage"):
        running = pu.request_view(
            rid, req,
            progress(rid, "RUNNING", "CHECKING",
                     deployed={"mcp-terraform-server": {"kind": "service", "image": "x"}},
                     check={"mcp-terraform-server": {"ok": True}},
                     terraform_ready=val),
            "ACTIVE", True)
        assert _tf_server_row(running)["result"] == "OK", val

    # Absent terraform_ready -> unchanged
    absent = pu.request_view(
        rid, {"kind": "UPGRADE", "status": "DONE"},
        progress(rid, "SUCCEEDED", "DONE",
                 deployed={n: {"kind": rm.COMPONENT_KINDS[n], "image": "x"} for n in ALL},
                 check={n: {"ok": True} for n in ALL}),
        None, False)
    assert absent["terraform_ready_state"] == "ABSENT"
    assert all(c["result"] == "OK" for c in absent["components"])

    # Server already CHECK_FAILED from check -> keeps check's own reason
    already_failed = pu.request_view(
        rid, {"kind": "UPGRADE", "status": "DONE"},
        progress(rid, "FAILED_CHECKING", "CHECKING",
                 deployed={"mcp-terraform-server": {"kind": "service", "image": "x"},
                           "tf-applier": {"kind": "job", "image": "x"}},
                 check={"mcp-terraform-server": {"ok": False, "reason": "image mismatch"},
                        "tf-applier": {"ok": True}},
                 terraform_ready="CHECK_FAILED: down"),
        None, False)
    rows = _rows(already_failed)
    assert rows["mcp-terraform-server"]["result"] == "CHECK_FAILED"
    assert rows["mcp-terraform-server"]["reason"] == "image mismatch"
    assert rows["tf-applier"]["result"] == "OK" and rows["tf-applier"]["reason"] == ""

    # No decision depends on terraform_ready
    base_prog = progress(rid, "PARTIAL", "CHECKING",
                         deployed={"mcp-terraform-server": {"kind": "service", "image": "x"}},
                         check={"mcp-terraform-server": {"ok": True}},
                         previous={"mcp-terraform-server": {"kind": "service", "revision": "r7"}})
    base_view = pu.request_view(rid, req, base_prog, None, False)
    readiness_variants = ({}, {"terraform_ready": "READY"}, {"terraform_ready": "CHECK_FAILED: x"},
                          {"terraform_ready": ""}, {"terraform_ready": "NOT_CHECKED: x"}, {"terraform_ready": None})
    for extra in readiness_variants:
        p_var = {**base_prog, **extra}
        v_var = pu.request_view(rid, req, p_var, None, False)
        assert v_var["rollback_offered"] == base_view["rollback_offered"]
        assert v_var["retry_offered"] == base_view["retry_offered"]
        assert pu.maintenance_outcome(req, p_var) == pu.maintenance_outcome(req, base_prog)
        assert pu.changed_nothing(p_var) == pu.changed_nothing(base_prog)

    # _superseded_by is asked about this request while a second, newer request's record carries each readiness
    # value (as the rollback-check test does): a record that changed the install supersedes it whatever its
    # readiness, and one that changed nothing never does. Both answers can fail.
    env["db"].put(f"platform_upgrades_progress/{rid}", base_prog)
    client().get("/api/settings/platform-upgrade")  # releases the lease of rid, as finished_partial does
    monkeypatch.setattr(pu, "clock", lambda: NOW + 100)
    newer = start(idempotency_key="new-ready-0000002").json()["request_id"]
    assert newer != rid
    newer_changed = progress(newer, "PARTIAL", "CHECKING",
                             deployed={"mcp-terraform-server": {"kind": "service", "image": "x"}},
                             check={"mcp-terraform-server": {"ok": True}})
    newer_refused = progress(newer, "REFUSED_FETCH_FAILED", "VERIFYING")
    for extra in readiness_variants:
        env["db"].put(f"platform_upgrades_progress/{newer}", {**newer_changed, **extra})
        assert pu._superseded_by(env["guard"], env["db"], rid, req) == newer, extra
        env["db"].put(f"platform_upgrades_progress/{newer}", {**newer_refused, **extra})
        assert pu._superseded_by(env["guard"], env["db"], rid, req) == "", extra


def test_upgrader_readiness_format_pinned_to_stage_output():
    # Exact literals asserted in tests/test_selfup_b2_stages.py
    check_failed_line = "CHECK_FAILED: /validate/ready never answered ready (HTTP 200, ready=False)"
    not_checked_line = (
        "NOT_CHECKED: INGRESS_INTERNAL: the terraform server's ingress is INGRESS_TRAFFIC_INTERNAL_ONLY, "
        "which the upgrader cannot reach; the Control Center checks /validate/ready with its own identity when "
        "Settings ▸ Upgrades shows this finished upgrade"
    )
    assert pu._upgrader_readiness({"terraform_ready": check_failed_line}) == (
        "CHECK_FAILED", "/validate/ready never answered ready (HTTP 200, ready=False)")
    assert pu._upgrader_readiness({"terraform_ready": not_checked_line}) == (
        "NOT_CHECKED", not_checked_line[len("NOT_CHECKED: "):][:300])
    assert pu._upgrader_readiness({"terraform_ready": ""}) == ("FAILED_TO_RUN", "")


def test_terraform_readiness_no_check_entry_rows(env):
    rid = started(env)
    req_up = {"kind": "UPGRADE", "status": "DONE"}
    base_up = progress(rid, "PARTIAL", "CHECKING",
                       deployed={"mcp-terraform-server": {"kind": "service", "image": "x"}})

    r_fail = _tf_server_row(pu.request_view(rid, req_up, {**base_up, "terraform_ready": "CHECK_FAILED: x"}, None, False))
    assert r_fail["result"] == "CHECK_FAILED" and r_fail["reason"] == "readiness check failed: x"

    r_empty = _tf_server_row(pu.request_view(rid, req_up, {**base_up, "terraform_ready": ""}, None, False))
    assert r_empty["result"] == "CHECK_FAILED"
    assert r_empty["reason"] == "the readiness check could not run (see the build log)"

    for extra in ({"terraform_ready": "NOT_CHECKED: x"}, {"terraform_ready": "bogus"}, {}):
        r_keep = _tf_server_row(pu.request_view(rid, req_up, {**base_up, **extra}, None, False))
        assert r_keep["result"] == "DEPLOYED", extra

    # Even with CC probe in get_platform_upgrade, DEPLOYED (no check entry) stays DEPLOYED
    env["db"].put(f"platform_upgrades_progress/{rid}", {**base_up, "terraform_ready": "NOT_CHECKED: x"})
    env["tf_ready"] = (200, {"ready": True})
    cur = client().get("/api/settings/platform-upgrade").json()["current"]
    assert _tf_server_row(cur)["result"] == "DEPLOYED"

    req_rb = {"kind": "ROLLBACK", "status": "DONE"}
    base_rb = {**progress(rid, "PARTIAL", "CHECKING"), "kind": "ROLLBACK",
               "rolled_back": {"mcp-terraform-server": {"kind": "service", "image": "x"}}}
    r_rb = _tf_server_row(pu.request_view(rid, req_rb, {**base_rb, "terraform_ready": "CHECK_FAILED: x"}, None, False))
    assert r_rb["result"] == "CHECK_FAILED"
    assert r_rb["reason"] == "rolled back, but readiness check failed: x"
    for extra in ({"terraform_ready": "NOT_CHECKED: x"}, {"terraform_ready": "bogus"}, {}):
        r_rb_keep = _tf_server_row(pu.request_view(rid, req_rb, {**base_rb, **extra}, None, False))
        assert r_rb_keep["result"] == "ROLLED_BACK_NOT_CHECKED", extra


def test_cc_terraform_ready_for_uses_parsed_state(env):
    rid = started(env)
    env["db"].put(f"platform_upgrades_progress/{rid}", progress(
        rid, "SUCCEEDED", "DONE",
        deployed={n: {"kind": rm.COMPONENT_KINDS[n], "image": "x"} for n in ALL},
        check={n: {"ok": True} for n in ALL},
        terraform_ready="NOT_CHECKED:no-space"))
    cur = client().get("/api/settings/platform-upgrade").json()["current"]
    assert cur["terraform_ready_state"] == "UNKNOWN"
    assert cur["terraform_ready_cc"] is None and env["tf_ready_calls"] == 0

    pu._cc_ready_cache.clear()
    env["db"].put(f"platform_upgrades_progress/{rid}", progress(
        rid, "SUCCEEDED", "DONE",
        deployed={n: {"kind": rm.COMPONENT_KINDS[n], "image": "x"} for n in ALL},
        check={n: {"ok": True} for n in ALL},
        terraform_ready="NOT_CHECKED: x"))
    cur2 = client().get("/api/settings/platform-upgrade").json()["current"]
    assert cur2["terraform_ready_state"] == "NOT_CHECKED"
    assert cur2["terraform_ready_cc"]["state"] == "READY" and env["tf_ready_calls"] == 1


def test_dashboard_terraform_ready_line_uses_parsed_state():
    with open(os.path.join(CC_DIR, "templates", "dashboard.html"), encoding="utf-8") as f:
        html = f.read()
    line = next(ln for ln in html.splitlines() if "Terraform server /validate/ready:" in ln)
    assert "terraform_ready_state === 'FAILED_TO_RUN'" in line
    assert "the check could not run (see the build log)" in line


def test_request_view_alone_and_idempotent_post_never_green_on_not_checked(env):
    rid = started(env)
    env["db"].put(f"platform_upgrades_progress/{rid}", progress(
        rid, "SUCCEEDED", "DONE",
        deployed={n: {"kind": rm.COMPONENT_KINDS[n], "image": "x"} for n in ALL},
        check={n: {"ok": True} for n in ALL},
        terraform_ready="NOT_CHECKED: INGRESS_INTERNAL: internal"))
    pure_view = pu.request_view(rid, env["guard"].doc(f"platform_upgrades/{rid}"),
                                env["db"].doc(f"platform_upgrades_progress/{rid}"), None, False)
    pure_row = _tf_server_row(pure_view)
    assert pure_row["result"] == "READINESS_NOT_CHECKED"
    assert pure_row["reason"] == "its readiness was not checked (the Control Center checks the newest request only)"

    replay = start()
    assert replay.status_code == 202 and replay.json()["idempotent"] is True
    replay_row = _tf_server_row(replay.json())
    assert replay_row["result"] == "READINESS_NOT_CHECKED"
    assert replay_row["reason"] == "its readiness was not checked (the Control Center checks the newest request only)"
