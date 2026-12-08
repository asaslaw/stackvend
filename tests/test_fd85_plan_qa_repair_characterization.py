"""FD-85 readability split of `plan_qa_repair` (docs/planning/code-readability-plan.md r2 §3 step 1): characterization
tests, written against the unchanged function before any extraction.

Every return path and early exit of developer_agent/qa_repair.py `plan_qa_repair` has one case here that asserts the
WHOLE returned QARepairPlan (every field, so seed order, seed text, guards and missing-module records are pinned),
plus: (a) one case per FINDING_INVALID site (the crash, setup-error, import-failure and plain seeds), each forced by a
monkeypatched raising `Diagnostic` and told apart by the seed it was building; (b) a never-raises sweep over malformed
values of every feedback field and every diagnostic field the function reads; (c) the input is never mutated (a deep
copy compare after every call). The missing-module records the plan returns are the dicts `missing_module_of` built
(their "requirements" key is written in place by the plan: pinned here as the plan's output, never the input's).

The QA block's delimiters are random per call (qa_auditor.judge.untrusted_block); the autouse fixture fixes the token
so the block is compared exactly too. Pure: no I/O, no network.
"""
import hermetic_guard  # noqa: F401,E402  (must stay the first import: tests/hermetic_guard.py)

import copy
import json
from types import SimpleNamespace

import pytest

import fd4f_support  # noqa: F401,E402  (puts the gateway on sys.path)
from developer_agent import qa_repair as QR  # noqa: E402
from developer_agent.runtime_pin import PLATFORM_PYTHON_VERSION_CONTENT  # noqa: E402
from gatekeeper_agent.pypi_catalog import CANONICAL_PYPI_CATALOG  # noqa: E402
from gatekeeper_agent.requirements_contract import append_missing_requirements  # noqa: E402
from qa_auditor import judge as J  # noqa: E402
from shared.diagnostics import Diagnostic, ErrorClass  # noqa: E402

SHA = "a" * 40
W = "infra/workload/"
MAIN = "apps/shop/main.py"
PROCFILE = "apps/shop/Procfile"
REQS = "apps/shop/requirements.txt"
SCHEMAS = "apps/shop/schemas/__init__.py"
CONFTEST = "apps/shop/tests/conftest.py"
TESTS_INIT = "apps/shop/tests/__init__.py"
TEST_API = "apps/shop/tests/test_api.py"
TEST_OTHER = "apps/shop/tests/test_other.py"
PYV = "apps/shop/.python-version"            # the platform's runtime pin (exact content)
LEGACY = "apps/shop/legacy.py"               # in the tested tree, not a draft path (no provenance record: UNKNOWN)
RENDERED = W + "main.tf"                     # a platform render
WF = ".github/workflows/deploy-shop.yml"
INTENT = W + "iac_intent.json"
CUSTOM = W + "custom.tf.json"                # rendered from the intent (artifact_ownership.REPAIR_THROUGH)
ASYNCPG = CANONICAL_PYPI_CATALOG["asyncpg"]
FASTAPI = CANONICAL_PYPI_CATALOG["fastapi"]
MOD = "module.daily_reconcile_cron"
RAW = "google_cloud_scheduler_job.daily_reconcile"
INTENT_TEXT = json.dumps({
    "schema": "iac_intent/v1",
    "modules": [{"module": "scheduling-cron", "name": "daily_reconcile_cron", "args": {"schedule": "0 2 * * *"}}],
    "resources": [{"type": "google_cloud_scheduler_job", "name": "daily_reconcile", "arguments": {}}],
    "outputs": [{"name": "job_id", "value": "x"}]}, indent=2)

MAIN_PY = "import os\n\nfrom fastapi import FastAPI\n\napp = FastAPI()\n"
APP_FILES = {MAIN: MAIN_PY, PROCFILE: "web: uvicorn main:app --host 0.0.0.0 --port $PORT\n",
             SCHEMAS: "class Other:\n    pass\n", CONFTEST: "import pytest\n", TESTS_INIT: "",
             TEST_API: "def test_a():\n    assert True\n", TEST_OTHER: "def test_b():\n    assert True\n",
             PYV: PLATFORM_PYTHON_VERSION_CONTENT}
BASE = dict(APP_FILES, **{REQS: "fastapi>=0.110.0\nopentelemetry-api>=1.24.0,!=1.46.0\nuvicorn>=0.28.0\n", LEGACY: "x = 1\n", RENDERED: "# platform\n",
                          WF: "on: push\n"})
BASE_DRAFT_PATHS = sorted(set(APP_FILES) | {REQS})
BASE_DRAFT = {p: BASE[p] for p in BASE_DRAFT_PATHS}               # repair_draft: no infra/, .github/ or LEGACY
INTENT_TREE = dict(BASE, **{INTENT: INTENT_TEXT, CUSTOM: "{}\n"})
INTENT_DRAFT = dict(BASE_DRAFT, **{INTENT: INTENT_TEXT})
# the gatekeeper's requirements contract wrote REQS (the developer wrote none): not a draft path
CONTRACT_TREE, _ACTIONS = append_missing_requirements(dict(APP_FILES))
CONTRACT_DRAFT_PATHS = sorted(APP_FILES)
CONTRACT_DRAFT = dict(APP_FILES)
TOKEN = "0" * 24


@pytest.fixture(autouse=True)
def _fixed_delimiters(monkeypatch):
    monkeypatch.setattr(J, "secrets", SimpleNamespace(token_hex=lambda n: TOKEN))


def test_fixtures_are_what_the_cases_assume():
    assert CONTRACT_TREE[REQS] == "fastapi>=0.110.0\nopentelemetry-api>=1.24.0,!=1.46.0\npytest>=8.0.0\nuvicorn[standard]>=0.28.0\n"
    assert set(CONTRACT_TREE) == set(APP_FILES) | {REQS}
    assert QR.REPAIR_THROUGH == {CUSTOM: INTENT}
    assert ASYNCPG == "asyncpg>=0.30.0,<1.0.0"


# ------------------------------------------------------------------------------------------------ builders
def _d(file=MAIN, code="PY.TEST_FAILED", *, tool="pytest", line=None, severity="error", message="QA says no",
       detail="out", **extra):
    d = {"tool": tool, "code": code, "severity": severity, "file": file, "line": line, "message": message,
         "detail": detail, "source": "qa", "iteration": 0, "fingerprint": "f" * 64}
    d.update(extra)
    return d


def _judge(file, code="JUDGE.ADHERENCE", **extra):
    return _d(file, code, tool="judge", **{QR.JUDGE_FINDING_FIELD: True}, **extra)


def _crash(file=REQS, code="PYTEST.INTERNAL_ERROR", **extra):
    return _d(file, code, **extra)


def _setup(file=TEST_API, missing=None, **extra):
    d = _d(file, "PY.TEST_SETUP_ERROR", **extra)
    if missing is not None:
        d[QR.MISSING_MODULE_FIELD] = missing
    return d


def _imp(file=MAIN, missing=None, **extra):
    d = _d(file, "PY.IMPORT_FAILED", tool="python", **extra)
    if missing is not None:
        d[QR.MISSING_MODULE_FIELD] = missing
    return d


def _fb(tree, *diags, attempt=1, sha=SHA, draft_paths=BASE_DRAFT_PATHS, reason=None):
    fb = {"trace_id": "t-qa", "attempt": attempt, "commit_sha": sha, "branch_name": "castor/shop-abc123",
          "diagnostics": list(diags), "files": dict(tree)}
    if draft_paths is not None:
        fb[QR.DRAFT_PATHS_FIELD] = list(draft_paths)
    if reason is not None:
        fb[QR.QA_REASON_FIELD] = reason
    return fb


def _plan(fb, stack_configured=True):
    """plan_qa_repair, checking (c): the input is exactly as it was."""
    before = copy.deepcopy(fb)
    plan = QR.plan_qa_repair(fb, stack_configured=stack_configured)
    assert fb == before
    return plan


def _seed(file, code, message, hint, *, symbol=None, line=None, block=None, iteration=1):
    return Diagnostic(tool="pytest", code=code, severity="error", error_class=ErrorClass.CODE_DEFECT, file=file,
                      line=line, block_address=block, symbol=symbol, message=message, hint=hint, source="qa",
                      iteration=iteration)


def _framed(errors):
    return J.untrusted_block(QR.UNTRUSTED_LABEL, QR.render_findings(errors))


def _repair(reason, seeds, seed_files, draft, tree, errors, *, guard=None, crash_guard=None, missing=(),
            platform=frozenset()):
    return QR.QARepairPlan(QR.QA_REPAIR, reason, 1, SHA, tuple(seeds), seed_files, draft, dict(tree), _framed(errors),
                           len(errors), guard or {}, crash_guard or {}, tuple(missing), frozenset(platform))


def _regen(reason, attempt=1, sha=SHA):
    return QR.QARepairPlan(QR.REGENERATE, reason, attempt, sha)


def _m_plain(n, code):
    return f"QA finding {n} ({code}) in this file: see QA TEST OUTPUT finding {n}"


def _m_render(n, code, path):
    return (f"QA finding {n} ({code}) names {path}, which the platform renders from this file and platform tables: "
            f"change this file if the finding is about what this file says: see QA TEST OUTPUT finding {n}")


def _m_crash(n, code):
    return (f"QA finding {n} ({code}): pytest crashed; this file is part of the test setup: see QA TEST OUTPUT "
            f"finding {n}")


def _m_setup(n, code="PY.TEST_SETUP_ERROR"):
    return (f"QA finding {n} ({code}): a test errored outside its own call (fixture setup or teardown, or "
            f"collection); this file is part of the test setup or is the test: see QA TEST OUTPUT finding {n}")


def _m_setup_catalog(n, requirement, code="PY.TEST_SETUP_ERROR"):
    return (f"QA finding {n} ({code}): a test errored outside its own call (fixture setup or teardown, or "
            f"collection) because a module it loads is not installed; the platform's package catalog maps that "
            f"module to the distribution `{requirement}`; this file is part of the test setup or is the test: see QA "
            f"TEST OUTPUT finding {n}")


def _m_import(n, code="PY.IMPORT_FAILED"):
    return (f"QA finding {n} ({code}): importing this service failed; this file may be the cause: see QA TEST "
            f"OUTPUT finding {n}")


def _m_import_catalog(n, requirement, code="PY.IMPORT_FAILED"):
    return (f"QA finding {n} ({code}): importing this service failed because a module it loads is not installed; "
            f"the platform's package catalog maps that module to the distribution `{requirement}`: see QA TEST "
            f"OUTPUT finding {n}")


def _test_guard(tree, extra=frozenset()):
    """The crash guard's names of apps/shop/requirements.txt (qa_requirements_guard: the tested code's imports plus
    QA's own test tools)."""
    return QR.imported_names(tree, "shop") | QR.QA_TEST_TOOL_NAMES | frozenset(extra)


# ------------------------------------------------------------------------------------------------ early exits
@pytest.mark.parametrize("feedback", [None, [], "x", 5, ("attempt", 1)])
def test_feedback_not_a_mapping(feedback):
    assert _plan(feedback) == QR.QARepairPlan(QR.REGENERATE, "FEEDBACK_INVALID")


@pytest.mark.parametrize("attempt,sha,want_attempt,want_sha", [
    (1, SHA, 1, SHA), (0, SHA, 0, SHA), (True, SHA, None, SHA), ("1", 5, None, None), (None, None, None, None),
    (1.0, b"x", None, None), (3, "abc", 3, "abc")])
def test_no_repair_loop_keeps_only_typed_attempt_and_sha(attempt, sha, want_attempt, want_sha):
    plan = _plan(_fb(BASE, _d(), attempt=attempt, sha=sha), stack_configured=False)
    assert plan == _regen("NO_REPAIR_LOOP", want_attempt, want_sha)


@pytest.mark.parametrize("files,diags", [
    (None, [_d()]), ({}, [_d()]), ([MAIN], [_d()]), ("x", [_d()]), (BASE, None), (BASE, {"0": _d()}),
    (BASE, (_d(),)), (BASE, "x")])
def test_unusable_tree_or_diagnostics(files, diags):
    fb = _fb(BASE)
    fb["files"], fb["diagnostics"] = files, diags
    for k in [k for k, v in (("files", files), ("diagnostics", diags)) if v is None]:
        del fb[k]
    assert _plan(fb) == _regen("FEEDBACK_INVALID")


@pytest.mark.parametrize("draft_paths", [None, [], "x", [MAIN, 5], ["p"] * (QR.DRAFT_PATHS_MAX + 1)])
def test_draft_paths_unavailable(draft_paths):
    fb = _fb(BASE, _d(), draft_paths=None)
    if draft_paths is not None:
        fb[QR.DRAFT_PATHS_FIELD] = draft_paths
    assert _plan(fb) == _regen(QR.DRAFT_PATHS_UNAVAILABLE)


def test_no_error_findings():
    fb = _fb(BASE, _d(severity="warning"), _d(severity="ERROR"), _d(severity=None))
    fb["diagnostics"] += ["error", 5, None, [("severity", "error")]]
    assert _plan(fb) == _regen("NO_ERROR_FINDINGS")


def test_crash_without_test_setup_files():
    plan = _plan(_fb(BASE, _crash(file=None), _d(), draft_paths=[MAIN, PROCFILE, SCHEMAS]))
    assert plan == _regen("CRASH_WITHOUT_TEST_SETUP_FILES")


# ------------------------------------------------------------------------------------------------ (a) FINDING_INVALID
class _Raising:
    calls = []

    def __init__(self, **kw):
        _Raising.calls.append(kw)
        raise ValueError("forced by the test")


@pytest.mark.parametrize("finding,site,first_file", [
    (_crash(), QR.CRASH_GROUP_PREFIX, REQS),         # the crash seeds (FINDING_INVALID site 1)
    (_setup(), QR.SETUP_GROUP_PREFIX, REQS),         # the setup-error seeds (site 2)
    (_imp(), QR.IMPORT_GROUP_PREFIX, MAIN),          # the import-failure seeds (site 3)
    (_d(), None, MAIN),                              # the plain seed (site 4)
])
def test_each_finding_invalid_site(monkeypatch, finding, site, first_file):
    _Raising.calls = []
    monkeypatch.setattr(QR, "Diagnostic", _Raising)
    assert _plan(_fb(BASE, finding)) == _regen("FINDING_INVALID")
    (kw,) = _Raising.calls                              # the first seed of that site raised; nothing ran after it
    assert kw["file"] == first_file
    assert kw.get("symbol") == (None if site is None else f"{site}1")


def test_finding_invalid_from_the_real_diagnostic_grammar():
    assert _plan(_fb(BASE, _d(code="not a code"))) == _regen("FINDING_INVALID")


# ------------------------------------------------------------------------------------------------ off the draft
def test_stop_on_a_platform_rendered_file_discards_earlier_seeds():
    errors = [_d(MAIN), _d(LEGACY), _d(RENDERED)]
    plan = _plan(_fb(BASE, *errors))
    assert plan == QR.QARepairPlan(QR.STOP, QR.PLATFORM_RENDERED_REASON, 1, SHA, findings=3, stop_files=(RENDERED,),
                                   stop_kinds={RENDERED: QR.STOP_TOPOLOGY_OR_PLATFORM_GAP})


def test_stop_keeps_only_typed_attempt_and_sha():
    plan = _plan(_fb(BASE, _d(RENDERED), attempt="1", sha=None))
    assert plan == QR.QARepairPlan(QR.STOP, QR.PLATFORM_RENDERED_REASON, None, None, findings=1,
                                   stop_files=(RENDERED,), stop_kinds={RENDERED: QR.STOP_TOPOLOGY_OR_PLATFORM_GAP})


def test_regenerate_not_on_a_draft_file_names_the_forced_files_and_codes():
    tree = dict(BASE, **{CUSTOM: "{}\n"})   # no intent: the render is the LLM document's, never routed
    errors = [_crash(), _d(LEGACY, "PY.TEST_FAILED"), _d(None, "PYTEST.REPORT_INVALID"), _d(CUSTOM, "TF.PLAN"),
              _imp(LEGACY), _d(LEGACY, 5), _d(MAIN)]
    plan = _plan(_fb(tree, *errors))
    assert plan == QR.QARepairPlan(QR.REGENERATE, QR.NOT_ON_A_DRAFT_FILE, 1, SHA, off_draft_files=(LEGACY,),
                                   off_draft_codes={LEGACY: ("PY.IMPORT_FAILED", "PY.TEST_FAILED")})


def test_a_judge_finding_on_a_platform_render_stops_beside_an_unrepairable_sandbox_finding():
    """Code review M7: with an unrepairable sandbox finding (text_only_ok False, any_seed True) a judge finding is
    forced, never riding along, so its rendered file decides the STOP."""
    errors = [_d(MAIN), _d(LEGACY), _judge(WF)]
    plan = _plan(_fb(BASE, *errors))
    assert plan == QR.QARepairPlan(QR.STOP, QR.PLATFORM_RENDERED_REASON, 1, SHA, findings=3, stop_files=(WF,),
                                   stop_kinds={WF: QR.STOP_TOPOLOGY_OR_PLATFORM_GAP})


def test_a_forced_judge_finding_adds_its_code_to_the_off_draft_codes():
    """Code review M7: the same split; the forced judge finding's code is one of the file's off-draft codes."""
    errors = [_d(MAIN), _d(LEGACY), _judge(LEGACY, "JUDGE.SECURITY")]
    plan = _plan(_fb(BASE, *errors))
    assert plan == QR.QARepairPlan(QR.REGENERATE, QR.NOT_ON_A_DRAFT_FILE, 1, SHA, off_draft_files=(LEGACY,),
                                   off_draft_codes={LEGACY: ("JUDGE.SECURITY", "PY.TEST_FAILED")})


def test_regenerate_on_a_judge_finding_without_a_seed():
    errors = [_judge(None, "JUDGE.SECURITY"), _judge(MAIN)]
    assert _plan(_fb(BASE, *errors)) == QR.QARepairPlan(QR.REGENERATE, QR.NOT_ON_A_DRAFT_FILE, 1, SHA)


# ------------------------------------------------------------------------------------------------ late exits
def test_unrenderable_record_is_feedback_invalid():
    errors = [_d(MAIN), _judge(None, code={"not", "json"})]   # rides along, then json.dumps refuses the set
    assert _plan(_fb(BASE, *errors)) == _regen("FEEDBACK_INVALID")


def test_framing_unavailable(monkeypatch):
    monkeypatch.setattr(QR, "_frame", lambda content: None)
    assert _plan(_fb(BASE, _d())) == _regen("UNTRUSTED_FRAMING_UNAVAILABLE")


# ------------------------------------------------------------------------------------------------ QA_REPAIR: plain
def test_plain_seed_keeps_a_positive_int_line():
    errors = [_d(MAIN, line=7)]
    plan = _plan(_fb(BASE, *errors))
    assert plan == _repair("CODE_DEFECT_ON_DRAFT_FILES",
                           [_seed(MAIN, "PY.TEST_FAILED", _m_plain(1, "PY.TEST_FAILED"), QR.SEED_HINT, line=7)],
                           {MAIN: MAIN_PY}, BASE_DRAFT, BASE, errors)


def test_plain_seeds_in_finding_order_deduplicated_and_untyped_lines_dropped():
    errors = [_d(SCHEMAS, line=True), _d(MAIN, line=0), _d(MAIN, line=4, message="again"), _d(TEST_API, line="7"),
              _d(TEST_OTHER, line=-2)]
    plan = _plan(_fb(BASE, *errors, attempt=0))
    seeds = [_seed(SCHEMAS, "PY.TEST_FAILED", _m_plain(1, "PY.TEST_FAILED"), QR.SEED_HINT, iteration=0),
             _seed(MAIN, "PY.TEST_FAILED", _m_plain(2, "PY.TEST_FAILED"), QR.SEED_HINT, iteration=0),
             _seed(TEST_API, "PY.TEST_FAILED", _m_plain(4, "PY.TEST_FAILED"), QR.SEED_HINT, iteration=0),
             _seed(TEST_OTHER, "PY.TEST_FAILED", _m_plain(5, "PY.TEST_FAILED"), QR.SEED_HINT, iteration=0)]
    assert plan == QR.QARepairPlan(QR.QA_REPAIR, "CODE_DEFECT_ON_DRAFT_FILES", 0, SHA, tuple(seeds),
                                   {SCHEMAS: BASE[SCHEMAS], MAIN: MAIN_PY, TEST_API: BASE[TEST_API],
                                    TEST_OTHER: BASE[TEST_OTHER]}, BASE_DRAFT, dict(BASE), _framed(errors), 5)


def test_render_finding_is_seeded_on_its_source_document_without_a_line():
    errors = [_judge(CUSTOM, line=3)]
    plan = _plan(_fb(INTENT_TREE, *errors))
    assert plan == _repair("CODE_DEFECT_ON_DRAFT_FILES",
                           [_seed(INTENT, "JUDGE.ADHERENCE", _m_render(1, "JUDGE.ADHERENCE", CUSTOM), QR.SEED_HINT)],
                           {INTENT: INTENT_TEXT}, INTENT_DRAFT, INTENT_TREE, errors)


def test_judge_named_intent_removals_are_one_seed_per_exact_entry():
    errors = [_judge(INTENT, line=2, **{QR.JUDGE_REMOVALS_FIELD: [MOD, RAW, "module.nope", 5]}),
              _judge(INTENT, "JUDGE.SECURITY", **{QR.JUDGE_REMOVALS_FIELD: [MOD]})]
    plan = _plan(_fb(INTENT_TREE, *errors))
    msg = _m_plain(1, "JUDGE.ADHERENCE")
    seeds = [_seed(INTENT, "JUDGE.ADHERENCE", msg, QR.JUDGE_REMOVAL_SEED_HINT, line=2, block=RAW),
             _seed(INTENT, "JUDGE.ADHERENCE", msg, QR.JUDGE_REMOVAL_SEED_HINT, line=2, block=MOD),
             _seed(INTENT, "JUDGE.SECURITY", _m_plain(2, "JUDGE.SECURITY"), QR.SEED_HINT)]
    assert plan == _repair("CODE_DEFECT_ON_DRAFT_FILES", seeds, {INTENT: INTENT_TEXT}, INTENT_DRAFT, INTENT_TREE,
                           errors)


def test_judge_findings_ride_along_beside_repairable_sandbox_findings():
    errors = [_d(MAIN), _judge(None, "JUDGE.SECURITY"), _judge(PYV), _judge(WF)]
    plan = _plan(_fb(BASE, *errors))
    assert plan == _repair("CODE_DEFECT_ON_DRAFT_FILES",
                           [_seed(MAIN, "PY.TEST_FAILED", _m_plain(1, "PY.TEST_FAILED"), QR.SEED_HINT)],
                           {MAIN: MAIN_PY}, BASE_DRAFT, BASE, errors)


def test_a_judge_finding_on_the_pin_rides_along_when_another_finding_is_seeded():
    errors = [_judge(PYV), _judge(MAIN)]
    plan = _plan(_fb(BASE, *errors))
    assert plan == _repair("CODE_DEFECT_ON_DRAFT_FILES",
                           [_seed(MAIN, "JUDGE.ADHERENCE", _m_plain(2, "JUDGE.ADHERENCE"), QR.SEED_HINT)],
                           {MAIN: MAIN_PY}, BASE_DRAFT, BASE, errors)


def test_stage2_only_failure_seeds_the_judge_finding_on_a_draft_file():
    errors = [_judge(None, "JUDGE.SECURITY"), _judge(MAIN)]
    plan = _plan(_fb(BASE, *errors, reason=QR.STAGE2_FAILED_REASON))
    assert plan == _repair("CODE_DEFECT_ON_DRAFT_FILES",
                           [_seed(MAIN, "JUDGE.ADHERENCE", _m_plain(2, "JUDGE.ADHERENCE"), QR.SEED_HINT)],
                           {MAIN: MAIN_PY}, BASE_DRAFT, BASE, errors)


# ------------------------------------------------------------------------------------------------ QA_REPAIR: crash
def test_crash_seeds_one_group_per_finding_over_the_service_test_setup():
    errors = [_crash(), _crash(file=None, code="PYTEST.SESSION_ERROR"), _d(MAIN)]
    plan = _plan(_fb(BASE, *errors))
    seeds = [_seed(t, "PYTEST.INTERNAL_ERROR", _m_crash(1, "PYTEST.INTERNAL_ERROR"), QR.CRASH_SEED_HINT,
                   symbol="qa_crash_finding_1") for t in (REQS, TESTS_INIT, CONFTEST)]
    seeds += [_seed(t, "PYTEST.SESSION_ERROR", _m_crash(2, "PYTEST.SESSION_ERROR"), QR.CRASH_SEED_HINT,
                    symbol="qa_crash_finding_2") for t in (REQS, TESTS_INIT, CONFTEST)]
    seeds += [_seed(MAIN, "PY.TEST_FAILED", _m_plain(3, "PY.TEST_FAILED"), QR.SEED_HINT)]
    assert plan == _repair("PYTEST_CRASH_ON_TEST_SETUP", seeds,
                           {REQS: BASE[REQS], TESTS_INIT: "", CONFTEST: BASE[CONFTEST], MAIN: MAIN_PY},
                           BASE_DRAFT, BASE, errors, crash_guard={REQS: _test_guard(BASE)})


# ----------------------------------------------------------------------------------------------- QA_REPAIR: setup error
def test_setup_errors_are_one_group_per_service():
    errors = [_setup(TEST_API), _setup(TEST_OTHER), _setup(TEST_API, message="again")]
    plan = _plan(_fb(BASE, *errors))
    seeds = [_seed(t, "PY.TEST_SETUP_ERROR", _m_setup(1), QR.SETUP_ERROR_SEED_HINT, symbol="qa_setup_error_1")
             for t in (REQS, TESTS_INIT, CONFTEST, TEST_API)]
    seeds += [_seed(TEST_OTHER, "PY.TEST_SETUP_ERROR", _m_setup(2), QR.SETUP_ERROR_SEED_HINT,
                    symbol="qa_setup_error_1")]
    assert plan == _repair("PYTEST_SETUP_ERROR_ON_TEST_SETUP", seeds,
                           {REQS: BASE[REQS], TESTS_INIT: "", CONFTEST: BASE[CONFTEST], TEST_API: BASE[TEST_API],
                            TEST_OTHER: BASE[TEST_OTHER]}, BASE_DRAFT, BASE, errors,
                           crash_guard={REQS: _test_guard(BASE)})


def test_a_setup_group_is_named_after_its_finding_number_in_this_dispatch_only():
    """Code review M8: the group's number is this dispatch's (finding 2 here), never one an earlier call recorded."""
    _plan(_fb(BASE, _setup(TEST_API)))                  # an earlier dispatch: its group is qa_setup_error_1
    errors = [_d(MAIN), _setup(TEST_API)]
    plan = _plan(_fb(BASE, *errors))
    seeds = [_seed(MAIN, "PY.TEST_FAILED", _m_plain(1, "PY.TEST_FAILED"), QR.SEED_HINT)]
    seeds += [_seed(t, "PY.TEST_SETUP_ERROR", _m_setup(2), QR.SETUP_ERROR_SEED_HINT, symbol="qa_setup_error_2")
              for t in (REQS, TESTS_INIT, CONFTEST, TEST_API)]
    assert plan == _repair("PYTEST_SETUP_ERROR_ON_TEST_SETUP", seeds,
                           {MAIN: MAIN_PY, REQS: BASE[REQS], TESTS_INIT: "", CONFTEST: BASE[CONFTEST],
                            TEST_API: BASE[TEST_API]}, BASE_DRAFT, BASE, errors,
                           crash_guard={REQS: _test_guard(BASE)})


def test_setup_error_missing_module_on_a_draft_requirements_file_and_conflicts():
    errors = [_setup(TEST_API, missing="asyncpg"), _setup(TEST_OTHER, missing="aiomysql"),
              _setup(TEST_API, missing="asyncpg"), _setup(TEST_OTHER, missing="not a module")]
    plan = _plan(_fb(BASE, *errors))
    seeds = [_seed(t, "PY.TEST_SETUP_ERROR", _m_setup_catalog(1, ASYNCPG), QR.MISSING_MODULE_SETUP_SEED_HINT,
                   symbol="qa_setup_error_1") for t in (REQS, TESTS_INIT, CONFTEST, TEST_API)]
    seeds += [_seed(TEST_OTHER, "PY.TEST_SETUP_ERROR", _m_setup(2), QR.SETUP_ERROR_SEED_HINT,
                    symbol="qa_setup_error_1")]
    missing = [{"file": TEST_API, "module": "asyncpg", "status": QR.MODULE_IN_CATALOG, "requirement": ASYNCPG,
                "requirements": REQS},
               {"file": TEST_OTHER, "module": "aiomysql", "status": QR.MODULE_CONFLICT, "requirement": None,
                "requirements": None},
               {"file": TEST_OTHER, "module": None, "status": QR.MODULE_CONFLICT, "requirement": None,
                "requirements": None}]
    assert plan == _repair("PYTEST_SETUP_ERROR_ON_TEST_SETUP", seeds,
                           {REQS: BASE[REQS], TESTS_INIT: "", CONFTEST: BASE[CONFTEST], TEST_API: BASE[TEST_API],
                            TEST_OTHER: BASE[TEST_OTHER]}, BASE_DRAFT, BASE, errors,
                           crash_guard={REQS: _test_guard(BASE, {"asyncpg"})}, missing=missing)


def test_setup_error_missing_module_lends_the_gatekeeper_written_requirements_file():
    errors = [_setup(TEST_API, missing="asyncpg"), _setup(TEST_OTHER, missing="asyncpg")]
    plan = _plan(_fb(CONTRACT_TREE, *errors, draft_paths=CONTRACT_DRAFT_PATHS))
    hint = QR.MISSING_MODULE_SETUP_SEED_HINT
    seeds = [_seed(t, "PY.TEST_SETUP_ERROR", _m_setup_catalog(1, ASYNCPG), hint, symbol="qa_setup_error_1")
             for t in (REQS, TESTS_INIT, CONFTEST, TEST_API)]
    seeds += [_seed(TEST_OTHER, "PY.TEST_SETUP_ERROR", _m_setup_catalog(2, ASYNCPG), hint, symbol="qa_setup_error_1")]
    draft = dict(CONTRACT_DRAFT, **{REQS: CONTRACT_TREE[REQS]})
    missing = [{"file": TEST_API, "module": "asyncpg", "status": QR.MODULE_IN_CATALOG, "requirement": ASYNCPG,
                "requirements": REQS}]
    assert plan == _repair("PYTEST_SETUP_ERROR_ON_TEST_SETUP", seeds,
                           {REQS: CONTRACT_TREE[REQS], TESTS_INIT: "", CONFTEST: CONTRACT_TREE[CONFTEST],
                            TEST_API: CONTRACT_TREE[TEST_API], TEST_OTHER: CONTRACT_TREE[TEST_OTHER]},
                           draft, CONTRACT_TREE, errors, guard={REQS: frozenset({"asyncpg"})}, missing=missing,
                           platform={REQS})


def test_setup_error_without_other_setup_targets_takes_the_plain_seed():
    errors = [_setup(TEST_API)]
    plan = _plan(_fb(BASE, *errors, draft_paths=[MAIN, TEST_API]))
    assert plan == _repair("CODE_DEFECT_ON_DRAFT_FILES",
                           [_seed(TEST_API, "PY.TEST_SETUP_ERROR", _m_plain(1, "PY.TEST_SETUP_ERROR"), QR.SEED_HINT)],
                           {TEST_API: BASE[TEST_API]}, {MAIN: MAIN_PY, TEST_API: BASE[TEST_API]}, BASE, errors)


# ------------------------------------------------------------------------------------------------ QA_REPAIR: import
def test_import_failures_with_a_draft_requirements_file():
    errors = [_imp(missing="asyncpg"), _imp(), _imp(missing="os")]
    plan = _plan(_fb(BASE, *errors))
    seeds = [_seed(t, "PY.IMPORT_FAILED", _m_import_catalog(1, ASYNCPG), QR.MISSING_MODULE_SEED_HINT,
                   symbol="qa_import_finding_1") for t in (MAIN, REQS)]
    seeds += [_seed(t, "PY.IMPORT_FAILED", _m_import(n), QR.IMPORT_SEED_HINT, symbol=f"qa_import_finding_{n}")
              for n in (2, 3) for t in (MAIN, REQS)]
    missing = [{"file": MAIN, "module": "asyncpg", "status": QR.MODULE_IN_CATALOG, "requirement": ASYNCPG,
                "requirements": REQS},
               {"file": MAIN, "module": "os", "status": QR.MODULE_STDLIB, "requirement": None, "requirements": None}]
    imported = QR.imported_names(BASE, "shop")
    assert plan == _repair("IMPORT_FAILURE_ON_SERVICE_DEPENDENCIES", seeds, {MAIN: MAIN_PY, REQS: BASE[REQS]},
                           BASE_DRAFT, BASE, errors, guard={REQS: imported | {"asyncpg"}}, missing=missing)


def test_import_failure_lends_the_gatekeeper_written_requirements_file_else_plain_seed():
    errors = [_imp(missing="asyncpg"), _imp(missing="fastapi")]
    plan = _plan(_fb(CONTRACT_TREE, *errors, draft_paths=CONTRACT_DRAFT_PATHS))
    seeds = [_seed(t, "PY.IMPORT_FAILED", _m_import_catalog(1, ASYNCPG), QR.MISSING_MODULE_SEED_HINT,
                   symbol="qa_import_finding_1") for t in (MAIN, REQS)]
    seeds += [_seed(MAIN, "PY.IMPORT_FAILED", _m_plain(2, "PY.IMPORT_FAILED"), QR.SEED_HINT)]
    missing = [{"file": MAIN, "module": "asyncpg", "status": QR.MODULE_IN_CATALOG, "requirement": ASYNCPG,
                "requirements": REQS},
               {"file": MAIN, "module": "fastapi", "status": QR.MODULE_ALREADY_DECLARED, "requirement": FASTAPI,
                "requirements": None}]
    draft = dict(CONTRACT_DRAFT, **{REQS: CONTRACT_TREE[REQS]})
    assert plan == _repair("IMPORT_FAILURE_ON_SERVICE_DEPENDENCIES", seeds, {MAIN: MAIN_PY, REQS: CONTRACT_TREE[REQS]},
                           draft, CONTRACT_TREE, errors, guard={REQS: frozenset({"asyncpg"})}, missing=missing,
                           platform={REQS})


def test_an_unreadable_missing_module_fact_widens_nothing(monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("unreadable")

    monkeypatch.setattr(QR, "missing_module_of", boom)
    errors = [_setup(TEST_API, missing="asyncpg"), _imp(missing="asyncpg")]
    plan = _plan(_fb(BASE, *errors))
    seeds = [_seed(t, "PY.TEST_SETUP_ERROR", _m_setup(1), QR.SETUP_ERROR_SEED_HINT, symbol="qa_setup_error_1")
             for t in (REQS, TESTS_INIT, CONFTEST, TEST_API)]
    seeds += [_seed(t, "PY.IMPORT_FAILED", _m_import(2), QR.IMPORT_SEED_HINT, symbol="qa_import_finding_2")
              for t in (MAIN, REQS)]
    assert plan == _repair("PYTEST_SETUP_ERROR_ON_TEST_SETUP", seeds,
                           {REQS: BASE[REQS], TESTS_INIT: "", CONFTEST: BASE[CONFTEST], TEST_API: BASE[TEST_API],
                            MAIN: MAIN_PY}, BASE_DRAFT, BASE, errors,
                           guard={REQS: QR.imported_names(BASE, "shop")}, crash_guard={REQS: _test_guard(BASE)})


def test_the_reason_precedence_crash_then_setup_then_import():
    errors = [_imp(), _setup(TEST_API), _crash(file=None)]
    assert _plan(_fb(BASE, *errors)).reason == "PYTEST_CRASH_ON_TEST_SETUP"
    assert _plan(_fb(BASE, *errors[:2])).reason == "PYTEST_SETUP_ERROR_ON_TEST_SETUP"
    assert _plan(_fb(BASE, *errors[:1])).reason == "IMPORT_FAILURE_ON_SERVICE_DEPENDENCIES"


# ------------------------------------------------------------------------------------------------ (b) never raises
class _Opaque:
    """A value no rule knows: equality by type, so the deep-copy check still holds."""

    def __eq__(self, other):
        return type(other) is _Opaque

    def __hash__(self):
        return 1


MALFORMED = [None, 0, -1, 1.5, True, "", "x", "a" * 5000, [], ["x"], [5], {}, {"a": 1}, {"x"}, b"x", _Opaque(),
             [MAIN], {MAIN: 5}]
FEEDBACK_FIELDS = ["attempt", "commit_sha", "files", "diagnostics", QR.DRAFT_PATHS_FIELD, QR.QA_REASON_FIELD]
DIAG_FIELDS = ["severity", "code", "file", "line", "message", "detail", "tool", QR.JUDGE_FINDING_FIELD,
               QR.MISSING_MODULE_FIELD, QR.JUDGE_REMOVALS_FIELD]
KINDS = {"plain": _d(MAIN), "crash": _crash(), "setup": _setup(missing="asyncpg"), "import": _imp(missing="asyncpg"),
         "removal": _judge(INTENT, **{QR.JUDGE_REMOVALS_FIELD: [MOD]}), "render": _judge(CUSTOM),
         "pin": _judge(PYV), "rendered": _d(RENDERED), "legacy": _d(LEGACY)}
MODES = {QR.REGENERATE, QR.QA_REPAIR, QR.STOP}


def _check(fb):
    plan = _plan(fb)
    assert isinstance(plan, QR.QARepairPlan) and plan.mode in MODES


@pytest.mark.parametrize("field", FEEDBACK_FIELDS)
def test_never_raises_on_a_malformed_feedback_field(field):
    for tree, paths in ((INTENT_TREE, sorted(INTENT_DRAFT)), (CONTRACT_TREE, CONTRACT_DRAFT_PATHS)):
        for value in MALFORMED:
            fb = _fb(tree, *KINDS.values(), draft_paths=paths)
            fb[field] = value
            _check(fb)


@pytest.mark.parametrize("field", DIAG_FIELDS)
@pytest.mark.parametrize("kind", sorted(KINDS))
def test_never_raises_on_a_malformed_diagnostic_field(kind, field):
    for tree, paths in ((INTENT_TREE, sorted(INTENT_DRAFT)), (CONTRACT_TREE, CONTRACT_DRAFT_PATHS)):
        for value in MALFORMED:
            for others in ((), (_d(MAIN),)):
                d = dict(KINDS[kind], **{field: value})
                _check(_fb(tree, d, *others, draft_paths=paths))
                _check(_fb(tree, d, *others, draft_paths=paths, reason=QR.STAGE2_FAILED_REASON))


def test_never_raises_on_malformed_tree_contents():
    for value in MALFORMED:
        tree = dict(BASE, **{MAIN: value, REQS: value, CONFTEST: value})
        for kind in KINDS.values():
            _check(_fb(tree, kind, _d(SCHEMAS)))
