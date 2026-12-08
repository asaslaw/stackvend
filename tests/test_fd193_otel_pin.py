"""opentelemetry-api 1.46.0 breaks FastAPI's native telemetry from FastAPI 0.142.0 on (every request raises TypeError in
fastapi/telemetry/_asgi.py). Every deployed platform component whose requirements.txt names fastapi must also name
opentelemetry-api with a specifier that excludes 1.46.0, so a fresh install, Update StackVend, upgrade.sh or
deploy-services.sh cannot build broken services.

The component list is the one the deploy script and the upgrader build (scripts/common/components.sh, sourced by bash),
never a glob. Requirements are parsed with `packaging` (no substring matching).
"""
import hermetic_guard  # noqa: F401,E402  (must stay the first import: tests/hermetic_guard.py)

import os
import subprocess

import pytest
from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BROKEN = Version("1.46.0")


def _component_dirs():
    script = ('set -eu; . "$1"; for e in "${SERVICES[@]}"; do echo "${e#*:}"; done; '
              'for e in "${JOBS[@]}"; do echo "${e#*:}"; done')
    out = subprocess.run(["/bin/bash", "-c", script, "x", os.path.join(REPO, "scripts", "common", "components.sh")],
                         capture_output=True, text=True, check=True).stdout.split()
    return sorted(set(out))


def _requirements(path):
    reqs = []
    with open(path, encoding="utf-8") as fh:
        for line in fh.read().splitlines():
            cut = line
            for i, ch in enumerate(line):
                if ch == "#" and (i == 0 or line[i - 1] in " \t"):
                    cut = line[:i]
                    break
            cut = cut.strip()
            if not cut:
                continue
            # a component requirements file has no include/option lines: an included file could bring fastapi in
            # unseen by this check (slice 1 review, Low 2)
            assert not cut.startswith("-"), f"{path}: option line {cut!r}"
            try:
                reqs.append(Requirement(cut))
            except InvalidRequirement:
                continue
    return reqs


COMPONENT_DIRS = _component_dirs()


def test_component_list_is_not_empty_and_every_dir_exists():
    assert len(COMPONENT_DIRS) >= 20
    for d in COMPONENT_DIRS:
        assert os.path.isdir(os.path.join(REPO, d)), d


@pytest.mark.parametrize("component_dir", COMPONENT_DIRS)
def test_fastapi_components_exclude_the_broken_opentelemetry_release(component_dir):
    path = os.path.join(REPO, component_dir, "requirements.txt")
    if not os.path.isfile(path):
        pytest.skip("no requirements.txt")
    reqs = _requirements(path)
    names = {canonicalize_name(r.name) for r in reqs}
    if "fastapi" not in names:
        return
    otel = [r for r in reqs if canonicalize_name(r.name) == "opentelemetry-api"]
    assert otel, f"{component_dir}: names fastapi but not opentelemetry-api"
    for r in otel:
        assert r.marker is None, f"{component_dir}: {r} has an environment marker (pip may skip it)"
        assert not r.specifier.contains(BROKEN, prereleases=True), f"{component_dir}: {r} allows {BROKEN}"
        assert r.specifier.contains(Version("1.45.3")), f"{component_dir}: {r} excludes the known-good 1.45.3"
        assert r.specifier.contains(Version("1.46.1")), f"{component_dir}: {r} excludes the fixed 1.46.1"


def test_tripwire_nineteen_components_name_fastapi():
    """Tripwire: 19 deployed components name fastapi today (each is checked above). A change in the count means a
    component gained or lost FastAPI: look at it, then update the number. The exclusion stays (1.46.1 fixed
    the break; only 1.46.0 is excluded): a change to the pin lines updates this file's checks in the same commit."""
    fastapi_dirs = []
    for d in COMPONENT_DIRS:
        path = os.path.join(REPO, d, "requirements.txt")
        if os.path.isfile(path) and "fastapi" in {canonicalize_name(r.name) for r in _requirements(path)}:
            fastapi_dirs.append(d)
    assert len(fastapi_dirs) == 19, fastapi_dirs


# ------------------------------------------------------------------------------------------------ generated workloads
# The gateway's add-only requirements contract (KNOWN-BAD-UPSTREAM, fact 6) appends the bound to every generated
# service that declares or needs fastapi (whatever its own fastapi specifier: the build's Platform BOM rewrites that).
import fd4f_support  # noqa: F401  (puts the gateway on sys.path)
from gatekeeper_agent import pypi_catalog as CATALOG
from gatekeeper_agent import requirements_contract as RC

CONSTRAINT = "opentelemetry-api>=1.24.0,!=1.46.0"
MAIN = "from fastapi import FastAPI\n\napp = FastAPI()\n"
REQS = "apps/api/requirements.txt"


def _tree(reqs, main=MAIN):
    t = {"apps/api/main.py": main}
    if reqs is not None:
        t[REQS] = reqs
    return t


def test_table_row_is_exact():
    assert RC.KNOWN_BAD_UPSTREAM == {"fastapi": (CONSTRAINT,
                                                 "opentelemetry-api 1.46.0 breaks FastAPI >=0.142 native telemetry")}
    spec = Requirement(CONSTRAINT)
    assert not spec.specifier.contains(BROKEN) and spec.specifier.contains(Version("1.45.3"))
    assert spec.specifier.contains(Version("1.46.1"))   # only the broken release is excluded (upstream fixed it)
    # the floor is the catalog's, so a file pinning an older opentelemetry-sdk (which pins the api exactly) resolves
    assert spec.specifier.contains(Version("1.24.0"))
    # one row per constrained distribution, so no set-order choice between two lines for the same name
    names = [RC.requirement_name(c) for c, _reason in RC.KNOWN_BAD_UPSTREAM.values()]
    assert len(names) == len(set(names))


def test_catalog_row_is_unchanged():
    # a service without FastAPI that imports opentelemetry keeps today's catalog line (slice 2 red team F2)
    assert CATALOG.CANONICAL_PYPI_CATALOG["opentelemetry"] == "opentelemetry-api>=1.24.0"


@pytest.mark.parametrize("reqs", ["fastapi>=0.110.0\n", "fastapi\n", "FastAPI>=0.115.0,<1.0.0\n", "fastapi~=0.141\n",
                                  "fastapi>=0.142\n", "fastapi!=0.141.0\n", "fastapi[standard]>=0.110\n",
                                  "fastapi<0.141\nfastapi>=0.110\n",
                                  # capped below 0.142: still appended, the build's BOM rewrites the fastapi line
                                  "fastapi==0.99.1\n", "fastapi<0.142\n", "fastapi~=0.141.0\n", "fastapi==0.141.*\n"])
def test_fastapi_gets_the_constraint_appended(reqs):
    out, actions = RC.append_missing_requirements(_tree(reqs))
    assert out[REQS] == reqs + CONSTRAINT + "\n"
    assert actions == [f"appended ['{CONSTRAINT}'] to {REQS}"]


@pytest.mark.parametrize("otel", ["opentelemetry-api\n", "opentelemetry-api==1.46.0\n", "opentelemetry_api<1.40\n",
                                  "OpenTelemetry.API>=1.44\n"])
def test_negative_a_file_naming_opentelemetry_api_is_never_changed(otel):
    # add-only: the AI's own line is kept even when it allows the broken release (known limitation)
    tree = _tree("fastapi>=0.110.0\n" + otel)
    out, actions = RC.append_missing_requirements(tree)
    assert out == tree and actions == []


def test_negative_no_fastapi_is_byte_identical():
    tree = _tree("flask>=3.0\n", main="from flask import Flask\napp = Flask(__name__)\n")
    out, actions = RC.append_missing_requirements(tree)
    assert out == tree and actions == []


def test_negative_flask_with_opentelemetry_keeps_the_catalog_line():
    main = "from flask import Flask\nfrom opentelemetry import trace\napp = Flask(__name__)\n"
    out, _ = RC.append_missing_requirements(_tree("flask>=3.0\n", main=main))
    assert out[REQS] == "flask>=3.0\nopentelemetry-api>=1.24.0\n"


def test_an_old_pinned_sdk_stays_resolvable():
    # opentelemetry-sdk==1.24.0 requires opentelemetry-api==1.24.0: the appended bound must admit it
    out, _ = RC.append_missing_requirements(_tree("fastapi>=0.110.0\nopentelemetry-sdk==1.24.0\n"))
    assert out[REQS].endswith(CONSTRAINT + "\n")
    assert Requirement(CONSTRAINT).specifier.contains(Version("1.24.0"))


def test_a_created_file_carries_fastapi_and_the_constraint():
    out, actions = RC.append_missing_requirements(_tree(None))
    assert out[REQS] == "fastapi>=0.110.0\n" + CONSTRAINT + "\n"
    assert actions == [f"created {REQS} with 2 proven requirement(s): ['fastapi>=0.110.0', '{CONSTRAINT}']"]


def test_opentelemetry_import_and_fastapi_give_exactly_the_table_line():
    # the table wins by name over the catalog's `opentelemetry` row
    main = MAIN + "from opentelemetry import trace\n"
    tree = _tree("fastapi>=0.110.0\n", main=main)
    out, _ = RC.append_missing_requirements(tree)
    assert out[REQS] == "fastapi>=0.110.0\n" + CONSTRAINT + "\n"
    # seed-independent: the needs hold exactly one opentelemetry-api spec, the table's
    assert [s for s in RC.service_needs(tree, "api") if RC.requirement_name(s) == "opentelemetry-api"] == [CONSTRAINT]


def test_declared_fastapi_without_an_import_still_counts():
    out, _ = RC.append_missing_requirements(_tree("fastapi>=0.110.0\n", main="x = 1\n"))
    assert out[REQS] == "fastapi>=0.110.0\n" + CONSTRAINT + "\n"


def test_appending_is_idempotent():
    once, _ = RC.append_missing_requirements(_tree("fastapi>=0.110.0\n"))
    twice, actions = RC.append_missing_requirements(once)
    assert twice == once and actions == []


def test_the_verifier_appends_the_line():
    from gatekeeper_agent.verifier import SynthesisVerifierAgent
    cured = SynthesisVerifierAgent("fd193").reconcile_service_requirements(_tree("fastapi>=0.110.0\n"))
    assert cured[REQS] == "fastapi>=0.110.0\n" + CONSTRAINT + "\n"


def test_the_build_bom_keeps_the_line(monkeypatch):
    """The terraform server's build-time Platform BOM (default package_versions) rewrites the fastapi line but keeps
    the appended bound as written (slice 2 red team F1)."""
    from fd4g_support import load_tf_service
    from shared import settings as S
    tf = load_tf_service(monkeypatch)
    text = "fastapi==0.99.1\n" + CONSTRAINT + "\n"
    out = tf.sanitize_wheel_requirements(text, package_versions=S.RuntimeSettings().package_versions)
    assert CONSTRAINT in out.splitlines()
    assert "fastapi==0.99.1" not in out.splitlines()   # the BOM rewrote the fastapi line (the premise of F1)
