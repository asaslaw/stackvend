"""Mixed-install update check and downgrade-floor refusal in Settings ▸ Upgrades.

Hermetic FastAPI TestClient coverage over the real `get_platform_updates`, `button_state`,
and `start_platform_upgrade` routes using in-memory doubles for Cloud Run, GitHub, and both
Firestore databases, plus parity checks against `scripts/upgrade/guard.py`'s `version_floor`.
"""
import hermetic_guard  # noqa: F401  (must stay the first import: tests/hermetic_guard.py)

import importlib.util
import os
import re
from datetime import datetime, timezone

import pytest

import test_sat11_settings_upgrades as sat11
import test_selfup_b4_cc_upgrade as b4
from test_sat11_settings_upgrades import env as sat_env  # noqa: F401
from test_selfup_b4_cc_upgrade import env as b4_env  # noqa: F401

BASE_DIR = sat11.BASE_DIR
CC_DIR = sat11.CC_DIR
PROJ = sat11.PROJ
REGION = sat11.REGION
C1 = sat11.C1
C2 = sat11.C2
C3 = "d" * 40
D1 = sat11.D1
D2 = sat11.D2

pr = sat11.pr
pu = b4.pu
rm = sat11.rm

_guard_spec = importlib.util.spec_from_file_location(
    "mixed_install_upgrade_guard", os.path.join(BASE_DIR, "scripts", "upgrade", "guard.py")
)
guard = importlib.util.module_from_spec(_guard_spec)
_guard_spec.loader.exec_module(guard)


@pytest.fixture
def up_env(b4_env, monkeypatch):
    """Combine b4's upgrade-route doubles with sat11's Cloud Run / GitHub doubles and the real update check."""
    b4_env["run"] = sat11.FakeRun()
    b4_env["gh_api"] = sat11.FakeGitHub(branch_sha=b4.COMMIT)
    b4_env["own_release"] = "0.9.2"
    monkeypatch.setattr(pu, "updates_provider", None)
    monkeypatch.setattr(pr, "cloud_run_get_json", lambda url: b4_env["run"](url))
    monkeypatch.setattr(pr, "github_request", lambda *a, **k: b4_env["gh_api"](*a, **k))
    monkeypatch.setattr(pr, "github_token_provider", lambda: "")
    monkeypatch.setattr(
        pr.release_info,
        "current_release",
        lambda: {
            "schema_version": 1,
            "release": b4_env["own_release"],
            "commit": C1,
            "dirty": False,
            "built_at": "t",
            "source_repo": "acme/stackvend",
            "builder": "deploy-services",
        },
    )
    monkeypatch.setenv(pr.GUARD_DB_ENV, "stackvend-guard")
    pr._updates_cache.clear()
    return b4_env


def _stamp_run(stamp_release, stamp_commit=C1, **kw):
    annotations = {rm.STAMP_RELEASE_ANNOTATION: stamp_release, rm.STAMP_COMMIT_ANNOTATION: stamp_commit}
    return sat11.FakeRun(annotations=annotations, **kw)


def _live_map(run):
    return {
        name: rm.read_component(run, PROJ, REGION, name, kind)
        if name not in run.missing and name not in run.unreadable
        else {"error": "NOT_DEPLOYED" if name in run.missing else "READ_FAILED"}
        for name, kind, _ in rm.COMPONENTS
    }


def _guard_http(run):
    def http(method, url, body=None):
        assert method == "GET" and body is None
        return run(url)
    return http


def _set_own_release(monkeypatch, rel_str):
    monkeypatch.setattr(
        pr.release_info,
        "current_release",
        lambda: {
            "schema_version": 1,
            "release": rel_str,
            "commit": C1,
            "dirty": False,
            "built_at": "t",
            "source_repo": "acme/stackvend",
            "builder": "deploy-services",
        },
    )


def test_case_a_control_center_newer_than_rest_offers_update(up_env):
    up_env["own_release"] = "0.9.1-preview.7"
    newer = ("product-control-center-ui", "orchestrator-gateway-service", "stage-runner")
    overrides = {name: {"release": "0.9.1-preview.7", "commit": C2} for name in newer}
    up_env["db"].put(
        "system_config/platform_release",
        sat11.record(release="0.9.1-preview.6", commit=C1, overrides=overrides),
    )
    up_env["run"] = _stamp_run("0.9.1-preview.6", C1)
    up_env["gh_api"] = sat11.FakeGitHub(
        releases=[sat11.rel("v0.9.1-preview.7", prerelease=True)],
        manifests={"v0.9.1-preview.7": sat11.manifest("0.9.1-preview.7", False, "0.9.1-preview.6")},
        branch_sha=b4.COMMIT,
    )

    c = b4.client()
    u = c.get("/api/settings/platform-updates").json()
    assert u["status"] == "OK"
    assert u["installed"] == "0.9.1-preview.6"
    assert u["update_available"] is True
    assert u["floor"] == "0.9.1-preview.7"
    assert u["older_than_install"] is False
    assert u["guard"]["decision"] == rm.ALLOW
    assert [g["release"] for g in u["installed_releases"]] == ["0.9.1-preview.6", "0.9.1-preview.7"]

    up = c.get("/api/settings/platform-upgrade").json()
    assert up["button"]["reason"] == "READY"
    assert up["button"]["enabled"] is True
    assert up["button"]["target"]["tag"] == "v0.9.1-preview.7"


def test_case_b_component_newer_than_newest_refuses_older_than_install(up_env):
    up_env["own_release"] = "0.9.1-preview.7"
    up_env["db"].put(
        "system_config/platform_release",
        sat11.record(
            release="0.9.1-preview.7",
            commit=C1,
            overrides={"orchestrator-gateway-service": {"release": "0.9.1-preview.9", "commit": C2}},
        ),
    )
    up_env["run"] = _stamp_run("0.9.1-preview.7", C1)
    up_env["gh_api"] = sat11.FakeGitHub(
        releases=[sat11.rel("v0.9.1-preview.8", prerelease=True)],
        manifests={"v0.9.1-preview.8": sat11.manifest("0.9.1-preview.8", False, "0.9.1-preview.7")},
        branch_sha=b4.COMMIT,
    )

    c = b4.client()
    u = c.get("/api/settings/platform-updates").json()
    assert u["status"] == "OK"
    assert u["installed"] == "0.9.1-preview.7"
    assert u["floor"] == "0.9.1-preview.9"
    assert u["update_available"] is True
    assert u["older_than_install"] is True

    up = c.get("/api/settings/platform-upgrade").json()
    assert up["button"]["visible"] is True
    assert up["button"]["enabled"] is False
    assert up["button"]["reason"] == "OLDER_THAN_INSTALL"
    assert up["button"]["text"] == pu.REASONS["OLDER_THAN_INSTALL"]

    r = b4.start(c, target_tag="v0.9.1-preview.8")
    assert r.status_code == 409
    assert b4.code(r) == "NO_TARGET"
    assert r.json()["detail"]["reason"] == "OLDER_THAN_INSTALL"
    assert r.json()["detail"]["message"] == pu.REASONS["OLDER_THAN_INSTALL"]
    b4.no_side_effects(up_env)
    assert up_env["maintenance"] is False


def test_case_c_stamp_newer_than_newest_refuses_older_than_install(up_env):
    up_env["own_release"] = "0.9.1-preview.7"
    up_env["db"].put("system_config/platform_release", sat11.record(release="0.9.1-preview.7", commit=C1))
    up_env["run"] = _stamp_run("0.9.1-preview.9", C2)
    up_env["gh_api"] = sat11.FakeGitHub(
        releases=[sat11.rel("v0.9.1-preview.8", prerelease=True)],
        manifests={"v0.9.1-preview.8": sat11.manifest("0.9.1-preview.8", False, "0.9.1-preview.7")},
        branch_sha=b4.COMMIT,
    )

    c = b4.client()
    u = c.get("/api/settings/platform-updates").json()
    assert u["installed"] == "0.9.1-preview.7"
    assert u["floor"] == "0.9.1-preview.9"
    assert u["older_than_install"] is True
    assert "installed_releases" not in u

    up = c.get("/api/settings/platform-upgrade").json()
    assert up["button"]["reason"] == "OLDER_THAN_INSTALL"

    r = b4.start(c, target_tag="v0.9.1-preview.8")
    assert r.status_code == 409
    assert b4.code(r) == "NO_TARGET"
    assert r.json()["detail"]["reason"] == "OLDER_THAN_INSTALL"
    b4.no_side_effects(up_env)


def test_newest_equal_to_floor_is_ready(up_env):
    up_env["own_release"] = "0.9.1-preview.7"
    up_env["db"].put(
        "system_config/platform_release",
        sat11.record(
            release="0.9.1-preview.7",
            commit=C1,
            overrides={"orchestrator-gateway-service": {"release": "0.9.1-preview.8", "commit": C2}},
        ),
    )
    up_env["run"] = _stamp_run("0.9.1-preview.7", C1)
    up_env["gh_api"] = sat11.FakeGitHub(
        releases=[sat11.rel("v0.9.1-preview.8", prerelease=True)],
        manifests={"v0.9.1-preview.8": sat11.manifest("0.9.1-preview.8", False, "0.9.1-preview.7")},
        branch_sha=b4.COMMIT,
    )

    c = b4.client()
    u = c.get("/api/settings/platform-updates").json()
    assert u["floor"] == "0.9.1-preview.8"
    assert u["older_than_install"] is False
    up = c.get("/api/settings/platform-upgrade").json()
    assert up["button"]["reason"] == "READY"
    assert up["button"]["target"]["tag"] == "v0.9.1-preview.8"


def test_every_component_at_or_above_newest_is_up_to_date(up_env):
    up_env["own_release"] = "0.9.1-preview.8"
    up_env["db"].put(
        "system_config/platform_release",
        sat11.record(
            release="0.9.1-preview.8",
            commit=C1,
            overrides={"orchestrator-gateway-service": {"release": "0.9.1-preview.9", "commit": C2}},
        ),
    )
    up_env["run"] = _stamp_run("0.9.1-preview.8", C1)
    up_env["gh_api"] = sat11.FakeGitHub(
        releases=[sat11.rel("v0.9.1-preview.8", prerelease=True)],
        manifests={"v0.9.1-preview.8": sat11.manifest("0.9.1-preview.8", False, "0.9.1-preview.7")},
    )

    c = b4.client()
    u = c.get("/api/settings/platform-updates").json()
    assert u["installed"] == "0.9.1-preview.8"
    assert u["update_available"] is False
    assert u["older_than_install"] is True
    assert c.get("/api/settings/platform-upgrade").json()["button"]["reason"] == "UP_TO_DATE"


def _expected_unchanged_payload(installed, stamp_release="0.9.1-preview.7"):
    return {
        "source": pr._source_view(None, None, None),
        "platform": {
            "state": "STAMPED",
            "release": stamp_release,
            "commit": C1,
            "assumed": False,
            "dirty": False,
            "text": f"{stamp_release} ({C1[:12]})",
        },
        "status": "OK",
        "latest": {
            "tag": "v0.9.1-preview.8",
            "release": "0.9.1-preview.8",
            "prerelease": True,
            "url": "https://github.com/acme/sv/releases/v0.9.1-preview.8",
            "published_at": "2026-11-01T00:00:00Z",
            "notes": "notes for v0.9.1-preview.8",
            "notes_truncated": False,
        },
        "installed": installed,
        "update_available": True,
        "manifest": {
            "release": "0.9.1-preview.8",
            "requires_apply_sh": False,
            "min_platform_release": "0.9.1-preview.7",
        },
        "guard": {
            "decision": rm.ALLOW,
            "platform_release": stamp_release,
            "assumed": False,
            "warnings": [],
        },
        "steps": ["PROJECT_ID=<project> bash scripts/upgrade.sh v0.9.1-preview.8"],
        "checked_at": datetime.fromtimestamp(sat11.NOW, timezone.utc).isoformat(),
    }


def _negative_scenarios():
    tag = "us-central1-docker.pkg.dev/p/r/infra-rollback-job:" + "a" * 40
    all_not_recorded_digests = {name: D2 for name, _, _ in rm.COMPONENTS}
    return [
        (
            "one_group",
            sat11.record(release="0.9.1-preview.7", commit=C1),
            _stamp_run("0.9.1-preview.7", C1),
            "0.9.1-preview.7",
            "0.9.1-preview.7",
        ),
        (
            "no_record",
            None,
            _stamp_run("0.9.1-preview.7", C1),
            "0.9.1-preview.7",
            "0.9.1-preview.7",
        ),
        (
            "no_recorded_components",
            sat11.record(release="0.9.1-preview.7", commit=C1),
            _stamp_run("0.9.1-preview.7", C1, digests=all_not_recorded_digests),
            "0.9.1-preview.7",
            "0.9.1-preview.7",
        ),
        (
            "one_unparseable_group",
            sat11.record(release="not-a-semver", commit=C1),
            _stamp_run("0.9.1-preview.7", C1),
            "0.9.1-preview.7",
            "not-a-semver",
        ),
        (
            "ignored_states_take_no_part",
            sat11.record(
                release="0.9.1-preview.7",
                commit=C1,
                overrides={
                    "mcp-infracost-server": {"release": "0.9.1-preview.5", "commit": C2},
                    "infra-rollback-job": {"release": "0.9.1-preview.9", "commit": C2, "image_digest": tag},
                    "mcp-gcloud-server": {"release": "0.9.1-preview.9", "commit": C2},
                },
            ),
            _stamp_run(
                "0.9.1-preview.7",
                C1,
                digests={"mcp-infracost-server": D2, "infra-rollback-job": tag},
                unreadable={"mcp-gcloud-server"},
            ),
            "0.9.1-preview.7",
            "0.9.1-preview.7",
        ),
    ]


@pytest.mark.parametrize("name,rec,run,own_rel,expected_installed", _negative_scenarios())
def test_negative_unchanged_responses_match_prior_fields(
    sat_env, monkeypatch, name, rec, run, own_rel, expected_installed
):
    _set_own_release(monkeypatch, own_rel)
    if rec is not None:
        sat_env["db"].collection("system_config").document("platform_release").set(rec)
    sat_env["run"] = run
    sat_env["gh"] = sat11.FakeGitHub(
        releases=[sat11.rel("v0.9.1-preview.8", prerelease=True)],
        manifests={"v0.9.1-preview.8": sat11.manifest("0.9.1-preview.8", False, "0.9.1-preview.7")},
    )

    u = sat11.client().get("/api/settings/platform-updates").json()
    assert "installed_releases" not in u, name
    assert u["floor"] == "0.9.1-preview.7", name
    assert u["older_than_install"] is False, name
    without_new = {k: v for k, v in u.items() if k not in ("floor", "older_than_install")}
    assert without_new == _expected_unchanged_payload(expected_installed), name


def test_case_d_one_release_multiple_commits_and_unparseable_plus_parsed(sat_env, monkeypatch):
    # Case D: one shared release across two commits uses the record even when CC release.json differs.
    _set_own_release(monkeypatch, "0.9.1-preview.9")
    sat_env["db"].collection("system_config").document("platform_release").set(
        sat11.record(
            release="0.9.1-preview.7",
            commit=C1,
            overrides={"mcp-gcloud-server": {"release": "0.9.1-preview.7", "commit": C2}},
        )
    )
    sat_env["run"] = _stamp_run("0.9.1-preview.7", C1)
    sat_env["gh"] = sat11.FakeGitHub(
        releases=[sat11.rel("v0.9.1-preview.8", prerelease=True)],
        manifests={"v0.9.1-preview.8": sat11.manifest("0.9.1-preview.8", False, "0.9.1-preview.7")},
    )
    u = sat11.client().get("/api/settings/platform-updates").json()
    assert u["installed"] == "0.9.1-preview.7"
    assert u["floor"] == "0.9.1-preview.7"
    assert u["older_than_install"] is False
    assert u["update_available"] is True
    assert "installed_releases" not in u

    # One unparseable group plus one parsed group: installed takes the parsed one.
    pr._updates_cache.clear()
    sat_env["db"].collection("system_config").document("platform_release").set(
        sat11.record(
            release="0.9.1-preview.7",
            commit=C1,
            overrides={"mcp-gcloud-server": {"release": "not-a-semver", "commit": C2}},
        )
    )
    u2 = sat11.client().get("/api/settings/platform-updates").json()
    assert u2["installed"] == "0.9.1-preview.7"
    assert u2["floor"] == "0.9.1-preview.7"
    assert u2["older_than_install"] is False
    assert len(u2["installed_releases"]) == 2


def test_no_record_with_newer_stamp_refuses_older_than_install(up_env):
    up_env["own_release"] = "0.9.1-preview.7"
    up_env["run"] = _stamp_run("0.9.1-preview.9", C2)
    up_env["gh_api"] = sat11.FakeGitHub(
        releases=[sat11.rel("v0.9.1-preview.8", prerelease=True)],
        manifests={"v0.9.1-preview.8": sat11.manifest("0.9.1-preview.8", False, "0.9.1-preview.7")},
    )

    c = b4.client()
    u = c.get("/api/settings/platform-updates").json()
    assert u["installed"] == "0.9.1-preview.7"
    assert u["floor"] == "0.9.1-preview.9"
    assert u["older_than_install"] is True
    assert "installed_releases" not in u
    assert c.get("/api/settings/platform-upgrade").json()["button"]["reason"] == "OLDER_THAN_INSTALL"


def test_cached_check_follows_live_floor_and_installed_releases(sat_env, monkeypatch):
    _set_own_release(monkeypatch, "0.9.1-preview.7")
    sat_env["db"].collection("system_config").document("platform_release").set(
        sat11.record(
            release="0.9.1-preview.7",
            commit=C1,
            overrides={"orchestrator-gateway-service": {"release": "0.9.1-preview.8", "commit": C2}},
        )
    )
    sat_env["run"] = _stamp_run("0.9.1-preview.7", C1)
    sat_env["gh"] = sat11.FakeGitHub(
        releases=[sat11.rel("v0.9.1-preview.8", prerelease=True)],
        manifests={"v0.9.1-preview.8": sat11.manifest("0.9.1-preview.8", False, "0.9.1-preview.7")},
    )

    c = sat11.client()
    u1 = c.get("/api/settings/platform-updates").json()
    assert u1["floor"] == "0.9.1-preview.8"
    assert u1["older_than_install"] is False
    assert [r["release"] for r in u1["installed_releases"]] == ["0.9.1-preview.7", "0.9.1-preview.8"]
    gh_calls = len(sat_env["gh"].calls)

    sat_env["db"].collection("system_config").document("platform_release").set(
        sat11.record(
            release="0.9.1-preview.7",
            commit=C1,
            overrides={"orchestrator-gateway-service": {"release": "0.9.1-preview.9", "commit": C3}},
        )
    )
    u2 = c.get("/api/settings/platform-updates").json()
    assert len(sat_env["gh"].calls) == gh_calls
    assert u2["floor"] == "0.9.1-preview.9"
    assert u2["older_than_install"] is True
    assert [r["release"] for r in u2["installed_releases"]] == ["0.9.1-preview.7", "0.9.1-preview.9"]


def _parity_cases():
    tag = "us-central1-docker.pkg.dev/p/r/infra-rollback-job:" + "a" * 40
    all_not_recorded = {name: D2 for name, _, _ in rm.COMPONENTS}
    return [
        (
            "case_a",
            sat11.record(
                release="0.9.1-preview.6",
                commit=C1,
                overrides={
                    name: {"release": "0.9.1-preview.7", "commit": C2}
                    for name in ("product-control-center-ui", "orchestrator-gateway-service", "stage-runner")
                },
            ),
            _stamp_run("0.9.1-preview.6", C1),
        ),
        (
            "case_b",
            sat11.record(
                release="0.9.1-preview.7",
                commit=C1,
                overrides={"orchestrator-gateway-service": {"release": "0.9.1-preview.9", "commit": C2}},
            ),
            _stamp_run("0.9.1-preview.7", C1),
        ),
        ("case_c", sat11.record(release="0.9.1-preview.7", commit=C1), _stamp_run("0.9.1-preview.9", C2)),
        (
            "equal_to_floor",
            sat11.record(
                release="0.9.1-preview.7",
                commit=C1,
                overrides={"orchestrator-gateway-service": {"release": "0.9.1-preview.8", "commit": C2}},
            ),
            _stamp_run("0.9.1-preview.7", C1),
        ),
        (
            "all_at_or_above",
            sat11.record(
                release="0.9.1-preview.8",
                commit=C1,
                overrides={"orchestrator-gateway-service": {"release": "0.9.1-preview.9", "commit": C2}},
            ),
            _stamp_run("0.9.1-preview.8", C1),
        ),
        ("one_group", sat11.record(release="0.9.1-preview.7", commit=C1), _stamp_run("0.9.1-preview.7", C1)),
        ("no_record", None, _stamp_run("0.9.1-preview.7", C1)),
        ("no_record_no_stamp", None, sat11.FakeRun()),
        (
            "no_recorded",
            sat11.record(release="0.9.1-preview.7", commit=C1),
            _stamp_run("0.9.1-preview.7", C1, digests=all_not_recorded),
        ),
        ("unparseable", sat11.record(release="not-a-semver", commit=C1), _stamp_run("0.9.1-preview.7", C1)),
        (
            "not_recorded_and_image_by_tag",
            sat11.record(
                release="0.9.1-preview.7",
                commit=C1,
                overrides={
                    "mcp-infracost-server": {"release": "0.9.1-preview.5", "commit": C2},
                    "infra-rollback-job": {"release": "0.9.1-preview.9", "commit": C2, "image_digest": tag},
                },
            ),
            _stamp_run("0.9.1-preview.7", C1, digests={"mcp-infracost-server": D2, "infra-rollback-job": tag}),
        ),
        (
            "case_d",
            sat11.record(
                release="0.9.1-preview.7",
                commit=C1,
                overrides={"mcp-gcloud-server": {"release": "0.9.1-preview.7", "commit": C2}},
            ),
            _stamp_run("0.9.1-preview.7", C1),
        ),
        (
            "unparseable_plus_parsed",
            sat11.record(
                release="0.9.1-preview.7",
                commit=C1,
                overrides={"mcp-gcloud-server": {"release": "not-a-semver", "commit": C2}},
            ),
            _stamp_run("0.9.1-preview.7", C1),
        ),
        ("no_record_newer_stamp", None, _stamp_run("0.9.1-preview.9", C2)),
    ]


@pytest.mark.parametrize("name,rec,run", _parity_cases())
def test_floor_parity_with_upgrade_guard(name, rec, run):
    own = {"schema_version": 1, "release": "0.9.1-preview.7", "commit": C1, "dirty": False}
    live = _live_map(run)
    view = pr.build_version_view(rec, "", live, own)
    cc_live = live.get(rm.CONTROL_CENTER_SERVICE) or {}
    stamp = rm.stamp_from_annotations(cc_live.get("annotations") or {})
    _, high = pr.installed_range(view, stamp)
    guard_stamp = guard.parse_semver(stamp.release) if stamp.present else None
    guard_floor, _ = guard.version_floor(_guard_http(run), PROJ, REGION, rec, guard_stamp)
    assert (str(high) if high is not None else None) == (
        guard.semver_str(guard_floor) if guard_floor is not None else None
    ), name


def test_stage_runner_alone_asymmetry(up_env):
    """By design (see test_component_list_parity), `installed_range` counts every RECORDED row including
    `stage-runner`, whereas `guard.version_floor` omits `stage-runner` until it joins step 0."""
    rec = sat11.record(
        release="0.9.1-preview.7",
        commit=C1,
        overrides={"stage-runner": {"release": "0.9.1-preview.9", "commit": C2}},
    )
    run = _stamp_run("0.9.1-preview.7", C1)
    up_env["own_release"] = "0.9.1-preview.7"
    up_env["db"].put("system_config/platform_release", rec)
    up_env["run"] = run
    up_env["gh_api"] = sat11.FakeGitHub(
        releases=[sat11.rel("v0.9.1-preview.8", prerelease=True)],
        manifests={"v0.9.1-preview.8": sat11.manifest("0.9.1-preview.8", False, "0.9.1-preview.7")},
    )

    assert set(rm.COMPONENT_KINDS) - set(guard.COMPONENT_KINDS) == {"stage-runner"}
    assert b4.client().get("/api/settings/platform-upgrade").json()["button"]["reason"] == "OLDER_THAN_INSTALL"
    guard_floor, _ = guard.version_floor(_guard_http(run), PROJ, REGION, rec, guard.parse_semver("0.9.1-preview.7"))
    assert guard.semver_str(guard_floor) == "0.9.1-preview.7"


@pytest.mark.parametrize(
    "low_rel,high_rel,newest_rel,stamp_rel,expected_reason,expected_older",
    [
        ("0.9.9", "0.9.10", "0.9.10", "0.9.9", "READY", False),
        ("0.9.1-preview.9", "0.9.1-preview.10", "0.9.1-preview.10", "0.9.1-preview.9", "READY", False),
        ("0.9.1-preview.8", "0.9.1-preview.10", "0.9.1-preview.9", "0.9.1-preview.8", "OLDER_THAN_INSTALL", True),
    ],
)
def test_semver_ordering_not_string_ordering(
    up_env, low_rel, high_rel, newest_rel, stamp_rel, expected_reason, expected_older
):
    pr._updates_cache.clear()
    up_env["own_release"] = low_rel
    up_env["db"].put(
        "system_config/platform_release",
        sat11.record(
            release=low_rel,
            commit=C1,
            overrides={"orchestrator-gateway-service": {"release": high_rel, "commit": C2}},
        ),
    )
    up_env["run"] = _stamp_run(stamp_rel, C1)
    up_env["gh_api"] = sat11.FakeGitHub(
        releases=[sat11.rel("v" + newest_rel, prerelease="-" in newest_rel)],
        manifests={"v" + newest_rel: sat11.manifest(newest_rel, False, stamp_rel)},
    )

    c = b4.client()
    u = c.get("/api/settings/platform-updates").json()
    assert u["installed"] == low_rel
    assert u["floor"] == high_rel
    assert u["older_than_install"] is expected_older
    assert c.get("/api/settings/platform-upgrade").json()["button"]["reason"] == expected_reason


def test_installed_releases_merges_same_release_across_commits(sat_env, monkeypatch):
    _set_own_release(monkeypatch, "0.9.1-preview.7")
    overrides = {
        "castor-git-server": {"release": "0.9.1-preview.6", "commit": C1},
        "mcp-gcloud-server": {"release": "0.9.1-preview.6", "commit": C1},
        "mcp-infracost-server": {"release": "0.9.1-preview.6", "commit": C2},
    }
    sat_env["db"].collection("system_config").document("platform_release").set(
        sat11.record(release="0.9.1-preview.7", commit=C3, overrides=overrides)
    )
    sat_env["run"] = _stamp_run("0.9.1-preview.6", C1)
    sat_env["gh"] = sat11.FakeGitHub(
        releases=[sat11.rel("v0.9.1-preview.7", prerelease=True)],
        manifests={"v0.9.1-preview.7": sat11.manifest("0.9.1-preview.7", False, "0.9.1-preview.6")},
    )

    c = sat11.client()
    version = c.get("/api/settings/platform-version").json()
    assert len(version["groups"]) == 3

    u = c.get("/api/settings/platform-updates").json()
    p6_expected = ["castor-git-server", "mcp-gcloud-server", "mcp-infracost-server"]
    p7_expected = sorted(name for name, _, _ in rm.COMPONENTS if name not in p6_expected)
    assert u["installed_releases"] == [
        {"release": "0.9.1-preview.6", "components": p6_expected},
        {"release": "0.9.1-preview.7", "components": p7_expected},
    ]


def test_dashboard_template_checks_older_than_install_without_string_compare():
    with open(os.path.join(CC_DIR, "templates", "dashboard.html"), encoding="utf-8") as f:
        html = f.read()

    expected_x_text = (
        "!upgrades.updates.update_available ? ' — this install is up to date' : "
        "(upgrades.updates.older_than_install ? ' — older than part of this install (it runs ' + "
        "(upgrades.updates.floor || 'a newer release') + ')' : "
        "(upgrades.updates.installed_releases ? ' — newer than part of this install (it runs several releases)' : "
        "' — newer than this install'))"
    )
    assert f'x-text="{expected_x_text}"' in html

    expected_box_show = (
        'x-show="upgrades.updates.update_available && upgrades.updates.steps && !upgrades.updates.older_than_install"'
    )
    assert expected_box_show in html

    start = html.index("<!-- Check for updates -->")
    end = html.index('<!-- SELFUP P3b: "Update StackVend"', start)
    card = html[start:end]
    assert not re.search(r"(floor|latest\?\.release|latest\?\.tag)\s*(?:<=|>=|<|>|localeCompare)", card)


@pytest.mark.parametrize(
    "payload,expected",
    [
        (None, False),
        ({}, False),
        ({"floor": None, "latest": {"release": "0.9.1"}}, False),
        ({"floor": "", "latest": {"release": "0.9.1"}}, False),
        ({"floor": False, "latest": {"release": "0.9.1"}}, True),
        ({"floor": "not-semver", "latest": {"release": "0.9.1"}}, True),
        ({"floor": "0.9.2", "latest": {"release": "not-semver"}}, True),
        ({"floor": "0.9.2", "latest": None}, True),
        ({"floor": "0.9.2", "latest": {}}, True),
        ({"floor": "0.9.1-preview.10", "latest": {"release": "0.9.1-preview.9"}}, True),
        ({"floor": "0.9.1-preview.10", "latest": {"release": "0.9.1-preview.10"}}, False),
        ({"floor": "0.9.1-preview.9", "latest": {"release": "0.9.1-preview.10"}}, False),
        # A failed check carries no newest release: with a floor set the helper still fails closed.
        ({"status": "COULD_NOT_CHECK", "floor": "0.9.2", "latest": None}, True),
        ({"status": "OK", "floor": "0.9.1", "latest": {"release": "0.9.2"}}, False),
        ({"status": "OK", "floor": "0.9.2", "latest": {"release": "0.9.1"}}, True),
        ({"status": "OK", "floor": "0.9.2", "latest": None}, True),
    ],
)
def test_newest_older_than_floor_fail_closed(payload, expected):
    assert pr.newest_older_than_floor(payload) is expected
