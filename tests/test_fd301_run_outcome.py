"""P11-FD301 (plan `docs/planning/fd301-run-outcome-display-plan.md` r2, register RUN-OUTCOME-DISPLAY): one server rule
for a run's outcome, sent with every run as `run_outcome` (SUCCEEDED, FAILED, STOPPED, UNCONFIRMED, NOT_FINISHED).

- The rule is P11-FD294's (success = AAR_SUCCEEDED_STATUSES; finished = RUN_ENDED_STATUSES ∪
  EXPRESS_RUN_TERMINAL_STATUSES, except FAILED + DEPLOY_DISPATCH_OUTCOME_UNKNOWN), plus the owner's 2026-12-27 answers:
  ABORTED (and the defensive CANCELLED / REJECTED) and FAILED + POLICY_REJECTED are STOPPED; FAILED +
  DEPLOY_DISPATCH_OUTCOME_UNKNOWN is UNCONFIRMED.
- Every finished status is mapped on purpose: the three outcome sets partition the finished set, written out here.
- The field is computed on every answer (never read from the stored record) and never raises.

Hermetic: the pure module, the real schemas and route functions on an in-memory Firestore fake.
"""
import hermetic_guard  # noqa: F401,E402  (must stay the first import: tests/hermetic_guard.py)

import os
import pathlib
import sys

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from fd4f_support import FakeDB

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CC_DIR = os.path.join(REPO, "apps", "control-center")

# The finished set as written out by hand: growing RUN_ENDED_STATUSES or EXPRESS_RUN_TERMINAL_STATUSES fails
# test_every_finished_status_is_mapped_on_purpose until the new status is placed in one outcome set.
FINISHED = frozenset({"SUCCEEDED", "COMPLETED", "FAILED", "ABORTED", "CANCELLED", "REJECTED"})


@pytest.fixture
def cc(monkeypatch):
    if CC_DIR not in sys.path:
        monkeypatch.syspath_prepend(CC_DIR)
    monkeypatch.setenv("GOOGLE_OAUTH_CLIENT_ID", "test-client-id.apps.example.com")
    import db as cc_db
    monkeypatch.setattr(cc_db, "_db_client", False)
    import run_outcome
    import schemas
    from routes import telemetry, workloads
    return run_outcome, schemas, telemetry, workloads


# ------------------------------------------------------------------------------------------------------ 1. the rule
TABLE = [   # (status, error_class, failed_stage, expected)
    ("SUCCEEDED", None, None, "SUCCEEDED"),
    ("COMPLETED", None, None, "SUCCEEDED"),             # Express (owner 2026-12-24)
    ("FAILED", None, None, "FAILED"),
    ("FAILED", "STAGE_TIMEOUT", None, "FAILED"),
    ("FAILED", "STAGE_TIMEOUT", "release", "FAILED"),   # a person gate's stage alone is not a rejection
    ("FAILED", "EXPRESS_RUN_SUPERSEDED", None, "FAILED"),
    # a person rejected it (owner Q3, narrowed 2026-12-27: only the three person gates)
    ("FAILED", "POLICY_REJECTED", "plan_approval", "STOPPED"),
    ("FAILED", "POLICY_REJECTED", "quota_gate", "STOPPED"),
    ("FAILED", "POLICY_REJECTED", "release", "STOPPED"),
    # the gateway's DEPLOY_ONLY gate refused it: automatic, stays FAILED (keeps Relaunch)
    ("FAILED", "POLICY_REJECTED", "deploy_only_gate", "FAILED"),
    ("FAILED", "POLICY_REJECTED", None, "FAILED"),
    ("FAILED", "POLICY_REJECTED", "Plan_Approval", "FAILED"),     # exact, case-sensitive
    ("FAILED", "POLICY_REJECTED", ["release"], "FAILED"),
    ("FAILED", "DEPLOY_DISPATCH_OUTCOME_UNKNOWN", None, "UNCONFIRMED"),   # owner Q4
    ("FAILED", "DEPLOY_DISPATCH_OUTCOME_UNKNOWN", "release", "UNCONFIRMED"),
    ("ABORTED", None, None, "STOPPED"),
    ("ABORTED", "POLICY_REJECTED", None, "STOPPED"),
    ("CANCELLED", None, None, "STOPPED"),
    ("REJECTED", None, None, "STOPPED"),
    ("SUCCEEDED", "DEPLOY_DISPATCH_OUTCOME_UNKNOWN", None, "SUCCEEDED"),  # the exception is for FAILED only
    ("SUCCEEDED", "POLICY_REJECTED", "release", "SUCCEEDED"),
    ("ACTIVE", None, None, "NOT_FINISHED"),
    ("RUNNING", None, None, "NOT_FINISHED"),
    ("QUEUED", None, None, "NOT_FINISHED"),
    ("PAUSED_RATE_LIMIT_COOLDOWN", None, None, "NOT_FINISHED"),
    ("PAUSED_FOR_APPROVAL", None, None, "NOT_FINISHED"),
    ("IN_PROGRESS", None, None, "NOT_FINISHED"),        # an Express status, not the outcome
    ("UNKNOWN", None, None, "NOT_FINISHED"),
    ("succeeded", None, None, "NOT_FINISHED"),          # exact, case-sensitive
    (" FAILED", None, None, "NOT_FINISHED"),
    ("", None, None, "NOT_FINISHED"),
    (None, None, None, "NOT_FINISHED"),
    (42, None, None, "NOT_FINISHED"),
    (["FAILED"], None, None, "NOT_FINISHED"),
    ("FAILED", ["POLICY_REJECTED"], "release", "FAILED"),
    ("FAILED", 7, None, "FAILED"),
]


@pytest.mark.parametrize("status,error_class,failed_stage,expected", TABLE)
def test_run_outcome_table(cc, status, error_class, failed_stage, expected):
    run_outcome = cc[0]
    assert run_outcome.run_outcome(status, error_class, failed_stage) == expected


def test_the_person_gates_are_the_workflows_rejection_stages(cc):
    """The three stages are the workflow's own POLICY_REJECTED stages; the DEPLOY_ONLY gate's stage is not one."""
    import yaml
    ro = cc[0]
    # Expression-valued classes (e.g. handle_merge_failed's) are not seen here; the Control Center sends only
    # RELEASE_FAILED or MAIN_MOVED there (routes/approvals.py), never POLICY_REJECTED.
    text = pathlib.Path(REPO, "workflows", "main_orchestrator.yaml").read_text(encoding="utf-8")
    stages = set()

    def walk(node):
        if isinstance(node, dict):
            items = node.get("assign")
            if isinstance(items, list):
                merged = {k: v for item in items if isinstance(item, dict) for k, v in item.items()}
                if merged.get("error_class") == "POLICY_REJECTED":
                    stages.add(merged.get("failure_stage"))
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(yaml.safe_load(text))
    assert stages == ro.PERSON_REJECTION_STAGES
    assert "deploy_only_gate" not in ro.PERSON_REJECTION_STAGES


def test_every_gateway_policy_refusal_is_automatic(cc):
    """The gateway's PolicyRejectedError is an automatic refusal: every raise names a literal stage outside the person
    gates, so a typed gateway body can never make a run STOPPED (Fable delta review finding 1)."""
    import ast
    ro = cc[0]
    tree = ast.parse(pathlib.Path(REPO, "apps", "orchestrator-gateway", "main.py").read_text(encoding="utf-8"))
    stages = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "PolicyRejectedError":
            [stage] = [kw.value for kw in node.keywords if kw.arg == "stage"]
            assert isinstance(stage, ast.Constant) and isinstance(stage.value, str), ast.dump(node)
            stages.append(stage.value)
    assert stages, "no PolicyRejectedError raise found"
    assert not set(stages) & ro.PERSON_REJECTION_STAGES, stages


def test_every_finished_status_is_mapped_on_purpose(cc):
    ro = cc[0]
    from shared.cooldown_manager import RUN_ENDED_STATUSES
    assert ro.RUN_FINISHED_STATUSES == RUN_ENDED_STATUSES | ro.EXPRESS_RUN_TERMINAL_STATUSES == FINISHED
    sets = [ro.AAR_SUCCEEDED_STATUSES, ro.RUN_STOPPED_STATUSES, ro.RUN_FAILED_STATUSES]
    assert frozenset().union(*sets) == ro.RUN_FINISHED_STATUSES
    assert sum(len(s) for s in sets) == len(ro.RUN_FINISHED_STATUSES)          # pairwise disjoint
    outcomes = {ro.run_outcome(s, None) for s in ro.RUN_FINISHED_STATUSES}
    assert outcomes == {"SUCCEEDED", "FAILED", "STOPPED"}                       # none falls through


def test_finished_matches_the_report_rule(cc):
    ro, _, telemetry, _ = cc
    for status, error_class, _stage, expected in TABLE:
        finished = expected in ("SUCCEEDED", "FAILED", "STOPPED")
        assert ro.run_finished(status, error_class) is finished, (status, error_class)
        assert telemetry._aar_run_finished(status, error_class) is finished, (status, error_class)


def test_the_rule_has_one_home(cc):
    ro, _, telemetry, workloads = cc
    assert telemetry.AAR_SUCCEEDED_STATUSES is ro.AAR_SUCCEEDED_STATUSES
    assert workloads.EXPRESS_RUN_TERMINAL_STATUSES is ro.EXPRESS_RUN_TERMINAL_STATUSES
    assert workloads.DEPLOY_DISPATCH_OUTCOME_UNKNOWN is ro.DEPLOY_DISPATCH_OUTCOME_UNKNOWN
    src = open(os.path.join(CC_DIR, "run_outcome.py"), encoding="utf-8").read()
    assert "import routes" not in src and "from routes" not in src
    for name in ("routes/telemetry.py", "routes/workloads.py"):
        text = open(os.path.join(CC_DIR, name), encoding="utf-8").read()
        assert "frozenset({\"SUCCEEDED\", \"COMPLETED\"})" not in text, name
        assert "frozenset({\"COMPLETED\", \"FAILED\", \"ABORTED\"})" not in text, name
        assert "= \"DEPLOY_DISPATCH_OUTCOME_UNKNOWN\"" not in text, name


# ------------------------------------------------------------------------------------------------------ 2. the field
def test_both_run_models_carry_the_computed_outcome(cc):
    _, schemas, _, _ = cc
    item = schemas.PipelineExecutionItem(trace_id="t", status="COMPLETED")
    run = schemas.WorkloadExecutionRun(trace_id="t", status="FAILED", error_class="POLICY_REJECTED",
                                       failed_stage="plan_approval")
    assert item.model_dump()["run_outcome"] == "SUCCEEDED"
    dumped = run.model_dump(mode="json")
    assert dumped["run_outcome"] == "STOPPED"
    assert "error_class" not in dumped and "failed_stage" not in dumped   # used for the computation only
    item = schemas.PipelineExecutionItem(trace_id="t", status="FAILED", error_class="POLICY_REJECTED",
                                         failed_stage="release")
    assert item.run_outcome == "STOPPED" and "failed_stage" not in item.model_dump()
    odd = schemas.PipelineExecutionItem(trace_id="t", status="FAILED", error_class="POLICY_REJECTED",
                                        failed_stage={"not": "a string"})        # never fails the run
    assert odd.run_outcome == "FAILED"


def test_a_stored_run_outcome_is_never_read(cc):
    _, schemas, _, _ = cc
    item = schemas.PipelineExecutionItem(**{"trace_id": "t", "status": "FAILED", "run_outcome": "SUCCEEDED"})
    assert item.run_outcome == "FAILED" and item.model_dump()["run_outcome"] == "FAILED"


@pytest.mark.parametrize("status,error_class", [("X" * 500, None), ("", ""), ("FAILED", "")])
def test_odd_values_never_raise(cc, status, error_class):
    _, schemas, _, _ = cc
    for model in (schemas.PipelineExecutionItem, schemas.WorkloadExecutionRun):
        assert model(trace_id="t", status=status, error_class=error_class).run_outcome in (
            "FAILED", "NOT_FINISHED")
    # model_construct skips validation (tests/test_rt14_cc_authz.py builds a run this way): the field still answers
    bare = schemas.PipelineExecutionItem.model_construct(trace_id="t")
    assert bare.run_outcome == "NOT_FINISHED" and bare.model_dump()["run_outcome"] == "NOT_FINISHED"
    assert schemas.WorkloadExecutionRun.model_construct(trace_id="t").run_outcome == "NOT_FINISHED"   # no status set
    assert schemas.WorkloadExecutionRun.model_construct(trace_id="t", status="ABORTED").run_outcome == "STOPPED"


def test_the_field_reaches_the_json_answer(cc):
    """FastAPI's response_model serialization includes the computed field (and leaves the excluded class out)."""
    _, schemas, _, _ = cc
    app = FastAPI()

    @app.get("/one", response_model=schemas.PipelineExecutionItem)
    def one():
        return schemas.PipelineExecutionItem(trace_id="t", status="ABORTED")

    @app.get("/runs", response_model=list[schemas.WorkloadExecutionRun])
    def runs():
        return [schemas.WorkloadExecutionRun(trace_id="a", status="FAILED",
                                             error_class="DEPLOY_DISPATCH_OUTCOME_UNKNOWN")]

    @app.get("/active", response_model=schemas.ActiveExecutionsResponse)
    def active():
        item = schemas.PipelineExecutionItem(trace_id="r", status="SUCCEEDED")
        return schemas.ActiveExecutionsResponse(active_executions=[schemas.PipelineExecutionItem(trace_id="x")],
                                                latest_completed=item, recent_completed=[item])

    @app.get("/deck", response_model=schemas.FlightDeckResponse)
    def deck():
        return schemas.FlightDeckResponse(execution=schemas.PipelineExecutionItem(trace_id="d", status="COMPLETED"))

    client = TestClient(app)
    assert client.get("/one").json()["run_outcome"] == "STOPPED"
    [run] = client.get("/runs").json()
    assert run["run_outcome"] == "UNCONFIRMED" and "error_class" not in run
    body = client.get("/active").json()
    assert body["active_executions"][0]["run_outcome"] == "NOT_FINISHED"
    assert body["latest_completed"]["run_outcome"] == "SUCCEEDED"
    assert body["recent_completed"][0]["run_outcome"] == "SUCCEEDED"
    assert client.get("/deck").json()["execution"]["run_outcome"] == "SUCCEEDED"


# ------------------------------------------------------------------------------------------------------ 3. the routes
def _store(monkeypatch, telemetry, runs):
    store = FakeDB()
    for trace_id, record in runs.items():
        store.docs[f"pipeline_executions/{trace_id}"] = {"product_id": "shop", "started_at": "2026-12-27T00:00:00Z",
                                                         **record}
    monkeypatch.setattr(telemetry, "db", store)
    return store


def test_the_single_run_route_sends_the_outcome(cc, monkeypatch):
    _, _, telemetry, _ = cc
    _store(monkeypatch, telemetry, {"t1": {"status": "FAILED", "error_class": "POLICY_REJECTED",
                                           "failed_stage": "quota_gate", "run_outcome": "SUCCEEDED"}})
    item = telemetry.get_pipeline_execution(trace_id="t1", request=None)
    assert item.run_outcome == "STOPPED"


def test_the_workload_runs_route_sends_the_outcome(cc, monkeypatch):
    _, _, telemetry, _ = cc
    _store(monkeypatch, telemetry, {
        "a": {"status": "COMPLETED"},
        "b": {"status": "FAILED", "error_class": "DEPLOY_DISPATCH_OUTCOME_UNKNOWN"},
        "c": {"status": "ABORTED"},
        "d": {"status": "ACTIVE"},
        "e": {"status": "FAILED", "error_class": {"not": "a string"}},     # a stored odd value: no 500
        "f": {"status": "FAILED", "error_class": "POLICY_REJECTED", "failed_stage": "release"},
        "g": {"status": "FAILED", "error_class": "POLICY_REJECTED", "failed_stage": "deploy_only_gate"},
        "h": {"status": "FAILED", "error_class": "POLICY_REJECTED", "failed_stage": ["release"]},
    })
    runs = {r.trace_id: r for r in telemetry.get_workload_executions(product_id="shop", request=None)}
    assert {k: r.run_outcome for k, r in runs.items()} == {
        "a": "SUCCEEDED", "b": "UNCONFIRMED", "c": "STOPPED", "d": "NOT_FINISHED", "e": "FAILED",
        "f": "STOPPED", "g": "FAILED", "h": "FAILED"}
    assert all("error_class" not in r.model_dump() and "failed_stage" not in r.model_dump() for r in runs.values())


def test_the_flight_deck_route_sends_the_outcome(cc, monkeypatch):
    _, _, telemetry, _ = cc
    _store(monkeypatch, telemetry, {"t2": {"status": "ABORTED"}})
    monkeypatch.setattr(telemetry, "fetch_trace_logs_from_cloud_logging", lambda **k: [])
    body = telemetry.get_pipeline_flight_deck_telemetry(trace_id="t2", request=None).model_dump(mode="json")
    assert body["execution"]["run_outcome"] == "STOPPED"
