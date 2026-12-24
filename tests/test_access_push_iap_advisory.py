"""PUSH-IAP-ADVISORY (FD-281 step 1, register row of the same name): the plan-time warning
`ACCESS.PUSH_UNDELIVERED_IAP`, its gate reason, its block on the plan approval card, and the developer's mode-basis stop.

Direct IAP on Cloud Run refuses a Pub/Sub push subscription's sign-in (PUSH-IAP-LIMIT), so in a Private (IAP) workload
every declared push target never receives its messages. The compliance stage names each one from typed facts only (the
workload's STORED access mode, never the compliance decision's spec-keyword flag, and the architect's validated
topology); the pre-build gate pauses the run (ACCESS_PUSH_UNDELIVERED_IAP, owner 2026-12-17) and the Control Center
shows the warning in its own block. The compliance decision records the mode it read (`access_mode_basis`); the
developer stops a run whose mode became Private (IAP) after that read (ACCESS_MODE_CHANGED_DURING_RUN), before any
model call.

Hermetic: the gateway loaded by path with no project, fake Firestore stores, the real topology validator and
`resolve_compute_intent`. No network.
"""

import hermetic_guard  # noqa: F401,E402  (must stay the first import: tests/hermetic_guard.py)

import ast
import copy
import json
import os
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from fd4f_support import FakeDB as GwFakeDB
from test_access_internal_service_advisory import (  # noqa: F401  (helpers + the gw fixture, not redefined)
    CC_DIR,
    EX01,
    EX02,
    EX06,
    EX09,
    FULFIL_PATH,
    HTTP_CALLEE,
    PID,
    TRACE,
    LOW_COST,
    OVER_BUDGET,
    CARD,
    _PipelineDb,
    _audit,
    _cc_list,
    _fake_topology,
    _gate,
    _plan_card,
    _reader,
    _route,
    _template_block,
    gw,
    raw_topology,
    record,
    validated,
)
from test_compliance_bundle import REPO_ROOT, _handler, _req, _resp, _v2  # noqa: E402

CODE_IAP = "ACCESS.PUSH_UNDELIVERED_IAP"
CODE_PUBLIC = "ACCESS.INTERNAL_SERVICE_PUBLIC"
REASON_IAP = "ACCESS_PUSH_UNDELIVERED_IAP"
CORPUS = os.path.join(REPO_ROOT, "tests", "plan_contract_corpus")


def _corpus_raw(name):
    with open(os.path.join(CORPUS, name), encoding="utf-8") as fh:
        return copy.deepcopy(json.load(fh)["plan"]["service_topology"])


EX01_CORPUS = _corpus_raw("ex01-gatea-rerec-r1-control.json")   # one service, its own push target and entrypoint
EX06_CORPUS = _corpus_raw("ex06-gatea-rerec-r1-control.json")   # storefront + a push-only fulfillment worker


def _iap(raw):
    from compliance_agent.access_advisory import push_undelivered_iap_advisories

    return push_undelivered_iap_advisories(validated(raw))


def _expected_message(service):
    return (f"{service} will not receive its Pub/Sub messages: this workload is Private (IAP), and IAP refuses the push "
            f"subscription's sign-in, so the messages are retried and then dropped, and the code behind that push "
            f"never runs (a known limitation). To receive them now, choose Private: IAM callers only under Who may use "
            f"this app (no browser sign-in: for apps that only other services call), or ask for a pull subscription in "
            f"the specification.")


# ============================================================================ 1. the rule (pure, typed facts only)
def test_ex01_corpus_names_its_only_service_although_it_is_the_entrypoint():
    [adv] = _iap(EX01_CORPUS)
    assert adv == {"code": CODE_IAP, "service": "test-01-event-router", "delivered_by": ["PUBSUB_PUSH"],
                   "push_topics": ["test_events_inbound"], "push_paths": ["/api/v1/tasks/process"],
                   "access_mode": "PRIVATE_IAP", "message": _expected_message("test-01-event-router")}


@pytest.mark.parametrize("raw, services", [
    (EX06, []),                        # a push receiver: rendered internal, without IAP (FD-281 option A)
    (EX06_CORPUS, []),
    (EX01, ["event-router"]),          # the entrypoint is not skipped (IAP fronts every service)
    (HTTP_CALLEE, ["internal-core"]),  # nor an http callee
    (EX02, []),                        # no push edge
    (EX09, []),
], ids=["ex06", "ex06 corpus", "ex01", "http callee", "ex02", "ex09"])
def test_every_push_target_iap_fronts_is_named(raw, services):
    assert [a["service"] for a in _iap(raw)] == services
    assert all(a["code"] == CODE_IAP and a["access_mode"] == "PRIVATE_IAP" for a in _iap(raw))


def test_two_topics_to_one_service_give_one_advisory():
    raw = copy.deepcopy(HTTP_CALLEE)
    raw["resources"].append({"type": "google_pubsub_topic", "logical_name": "returns", "purpose": "events",
                             "consumers": [{"service": "public-gateway", "env_key": "RETURNS_TOPIC",
                                            "attribute": None}]})
    raw["pushes"].append({"topic": "returns", "service": "internal-core", "path": "/returns"})
    [adv] = _iap(raw)
    assert adv["push_topics"] == ["jobs", "returns"] and adv["push_paths"] == ["/jobs", "/returns"]


def test_no_topology_gives_none():
    from compliance_agent.access_advisory import push_undelivered_iap_advisories

    assert push_undelivered_iap_advisories(None) == []


@pytest.mark.parametrize("over", [
    {"pushes": (SimpleNamespace(topic="orders_placed", service="ghost", path="/x"),)},
    {"pushes": (SimpleNamespace(topic=None, service="warehouse-fulfillment", path="/x"),)},
    {"kind": lambda n: "event-worker"},
    {"http_entrypoint": "ghost"},
    {"intent": SimpleNamespace(edges=(SimpleNamespace(caller="storefront", callee="ghost", protocol="http"),))},
], ids=["unknown push service", "push without topic", "push to a non-Cloud-Run kind", "unknown entrypoint",
        "edge to an unknown service"])
def test_malformed_topology_facts_fail_loudly(over):
    from compliance_agent.access_advisory import AccessAdvisoryError, push_undelivered_iap_advisories

    with pytest.raises(AccessAdvisoryError):
        push_undelivered_iap_advisories(_fake_topology(**over))
    with pytest.raises(AccessAdvisoryError):
        push_undelivered_iap_advisories(SimpleNamespace(names=("a",)))   # not a validated topology


@pytest.mark.parametrize("path", ["x", "//x", "/a/../b", "/./a", "/a b", "/a?b=1", ""],
                         ids=["no slash", "double slash", "dotdot", "dot", "space", "query", "empty"])
def test_a_push_path_outside_the_grammar_fails_both_rules(path):
    """Each push path must pass shared.service_topology.push_path_ok, not just be a string (one shared validation)."""
    from compliance_agent.access_advisory import (AccessAdvisoryError, internal_service_advisories,
                                                  push_undelivered_iap_advisories)
    from shared.service_topology import push_path_ok

    assert push_path_ok(path) is False
    bad = _fake_topology(pushes=(SimpleNamespace(topic="orders_placed", service="warehouse-fulfillment", path=path),))
    for rule in (push_undelivered_iap_advisories, internal_service_advisories):
        with pytest.raises(AccessAdvisoryError):
            rule(bad)


def test_public_rule_output_is_byte_identical():
    """Do No Harm: the shared validation leaves `internal_service_advisories` exactly as it was (frozen JSON)."""
    from compliance_agent.access_advisory import internal_service_advisories

    def public_message(s):
        return (f"{s} will be reachable from the internet: in the plan only Pub/Sub push calls it, but this workload "
                f"is Public, so every Cloud Run service accepts requests from anyone and the push identity token is "
                f"checked only if the service's own code checks it. Choose Private to make every service private "
                f"(the main service too).")

    want = [{"code": CODE_PUBLIC, "service": "fulfillment-worker", "delivered_by": ["PUBSUB_PUSH"],
             "push_topics": ["widget_orders_placed"], "push_paths": ["/api/v1/factory/process-order"],
             "access_mode": "PUBLIC_APP", "message": public_message("fulfillment-worker")}]
    got = internal_service_advisories(validated(EX06_CORPUS))
    assert json.dumps(got, separators=(",", ":")) == json.dumps(want, separators=(",", ":"))
    for raw in (EX01, EX01_CORPUS, EX02, EX09, HTTP_CALLEE):
        assert internal_service_advisories(validated(raw)) == []


@pytest.mark.parametrize("mode, iap", [("PRIVATE_IAP", True), ("PRIVATE_IAM", False), ("PUBLIC_APP", False),
                                       (None, False), ("private_iap", False)])
def test_private_iap_is_the_exact_stored_mode(mode, iap):
    from compliance_agent.access_advisory import workload_is_private_iap

    assert workload_is_private_iap(mode) is iap


# ============================================================================ 2. the compliance stage
# A contract-valid Direct IAP answer (RemoteInspectResponseV2: private, regulated, with the mandated IAP task)
IAP_DECISION = {"enable_direct_iap": True, "allow_unauthenticated": False, "is_regulated": True,
                "mandated_tasks": [{"step_id": "STEP-03D-DIRECT-IAP", "title": "Enable Direct IAP", "category": "INFRA",
                                    "description": "Enable Direct IAP on the Cloud Run services.",
                                    "service": "iap.googleapis.com"}]}
EX01_IAP_DECISIONS = {
    "standard fast path (public decision)": {},
    "private decision": {"allow_unauthenticated": False, "is_regulated": True},
    "Direct IAP decision": dict(IAP_DECISION),
}


@pytest.mark.parametrize("over", list(EX01_IAP_DECISIONS.values()), ids=list(EX01_IAP_DECISIONS))
def test_stage_names_ex01_under_a_private_iap_record_whatever_the_decision(monkeypatch, over):
    """Example 01's case: the stored record is PRIVATE_IAP, the spec says nothing about IAP (the decision is public);
    it deploys behind IAP, so its push target is named. The other decisions name it too."""
    res, persisted, db = _audit(monkeypatch, mode="PRIVATE_IAP", raw=EX01_CORPUS, answer=_v2(**over))
    assert [(a["code"], a["service"]) for a in res.access_advisories] == [(CODE_IAP, "test-01-event-router")]
    rec = persisted[0]["args"][0]
    assert rec["access_advisories"] == res.access_advisories and rec["access_mode_basis"] == "PRIVATE_IAP"
    assert db.reads == 1


def test_private_iam_record_under_an_iap_decision_reports_none(monkeypatch):
    res, persisted, db = _audit(monkeypatch, mode="PRIVATE_IAM", answer=_v2(**IAP_DECISION))
    assert res.access_advisories == [] and db.reads == 0
    assert persisted[0]["args"][0]["access_mode_basis"] == "PRIVATE_IAM"


@pytest.mark.parametrize("over, want", [({}, [(CODE_PUBLIC, "warehouse-fulfillment")]),
                                        (dict(IAP_DECISION), []),
                                        ({"allow_unauthenticated": False, "is_regulated": True}, [])],
                         ids=["public decision", "IAP decision", "private decision"])
def test_public_record_keeps_the_public_rule_only(monkeypatch, over, want):
    res, _, _ = _audit(monkeypatch, mode="PUBLIC_APP", answer=_v2(**over))
    assert [(a["code"], a["service"]) for a in res.access_advisories] == want


def test_private_iap_record_without_a_topology_reports_none(monkeypatch):
    """A single-service plan with no service_topology: nothing to name, not an error (one compute-record read)."""
    ch, h, _, persisted = _handler(monkeypatch, lambda *a: _resp(200, _v2()),
                                   workload_access_reader=_reader("PRIVATE_IAP"))
    db = _PipelineDb({"schema": "architect_compute_intent/v2", "target_compute_services": ["event-router"],
                      "bundle_id": None, "compute_archetype": "cloudrun", "service_topology": None})
    h.project_id, h._db = "mock-stackvend-project", db
    monkeypatch.setattr(h, "remediate_conflicts", lambda *a, **k: pytest.fail("no model call for an advisory"))
    res = h.audit_and_enrich(_req(product_id=PID, trace_id=TRACE, spec="a widget shop", policy_matrix=None))
    assert res.access_advisories == [] and db.reads == 1
    assert persisted[0]["args"][0]["access_mode_basis"] == "PRIVATE_IAP"


@pytest.mark.parametrize("kw", [dict(missing=True), dict(raw=None), dict(fail=RuntimeError("firestore down"))],
                         ids=["no execution document", "no record", "read failure"])
def test_private_iap_gaps_on_the_pipeline_fail_loudly_never_empty(monkeypatch, kw):
    import gate_errors

    with pytest.raises(gate_errors.GateUnavailableError) as ei:
        _audit(monkeypatch, mode="PRIVATE_IAP", **kw)
    assert ei.value.reason == "ACCESS_ADVISORY_FACTS_UNAVAILABLE" and ei.value.stage == "compliance"


def test_private_iap_malformed_record_is_a_platform_defect(monkeypatch):
    import gate_errors

    ch, h, _, persisted = _handler(monkeypatch, lambda *a: _resp(200, _v2()),
                                   workload_access_reader=_reader("PRIVATE_IAP"))
    bad = record(EX06)
    bad["service_topology"] = dict(bad["service_topology"], sha256="0" * 64)
    h.project_id, h._db = "mock-stackvend-project", _PipelineDb(bad)
    with pytest.raises(gate_errors.PlatformDefectError) as ei:
        h.audit_and_enrich(_req(product_id=PID, trace_id=TRACE, spec="a widget shop", policy_matrix=None))
    assert ei.value.reason == "ACCESS_ADVISORY_FACTS_INVALID" and persisted == []


def test_pipeline_gate_without_a_reader_is_gate_unavailable(monkeypatch):
    """§10 item 10: `require_remote_engine` with no `workload_access_reader` never reports "no warning"."""
    import gate_errors

    _, h, _, _ = _handler(monkeypatch, lambda *a: _resp(200, _v2()), require_remote_engine=True,
                          workload_access_reader=None)
    req = _req(product_id=PID, trace_id=TRACE, spec="a widget shop", policy_matrix=None)
    with pytest.raises(gate_errors.GateUnavailableError) as ei:
        h._access_advisories(req, True, False)
    assert ei.value.details["failure"] == "NO_READER" and ei.value.reason == "ACCESS_ADVISORY_FACTS_UNAVAILABLE"


def test_off_pipeline_caller_without_a_reader_records_no_basis(monkeypatch):
    """The eval harness passes no reader: no advisory, and the decision carries no `access_mode_basis` key (the
    developer's mode-basis stop is then skipped)."""
    ch, h, _, persisted = _handler(monkeypatch, lambda *a: _resp(200, _v2()))
    h.project_id, h._db = "mock-stackvend-project", _PipelineDb(record(EX06))
    res = h.audit_and_enrich(_req(product_id=PID, trace_id=TRACE, spec="a widget shop", policy_matrix=None))
    assert res.access_advisories == [] and "access_mode_basis" not in persisted[0]["args"][0]


@pytest.mark.parametrize("mode", ["PRIVATE_IAP", "PUBLIC_APP"])
def test_not_evaluated_claims_no_basis(monkeypatch, mode):
    """Fable review F4: a reader but no store (off-pipeline) skips the compute read; the response then claims no basis,
    so the developer's absent-basis path applies."""
    res, persisted, db = _audit(monkeypatch, mode=mode, store=False)
    assert res.access_advisories == [] and db.reads == 0
    assert "access_mode_basis" not in res.model_fields_set
    assert "access_mode_basis" not in persisted[0]["args"][0]
    from developer_agent.handler import DeveloperAgent

    assert DeveloperAgent._refuse_access_mode_changed(PID, TRACE, _resolved("PRIVATE_IAP"),
                                                      {k: v for k, v in persisted[0]["args"][0].items()
                                                       if k == "access_mode_basis"}) is None


def test_route_reads_a_private_iap_record_and_returns_the_advisory(gw, monkeypatch):
    r, persisted, pipeline = _route(gw, monkeypatch, {"access": {"mode": "PRIVATE_IAP"}}, record(HTTP_CALLEE))
    assert r.status_code == 200, r.text
    [adv] = r.json()["access_advisories"]
    assert adv["code"] == CODE_IAP and adv["service"] == "internal-core" and pipeline.reads == 1
    assert persisted[0]["access_advisories"] == r.json()["access_advisories"]
    assert persisted[0]["access_mode_basis"] == "PRIVATE_IAP"


# ============================================================================ 3. the pre-build gate
ADV_IAP = {"code": CODE_IAP, "service": "test-01-event-router", "delivered_by": ["PUBSUB_PUSH"],
           "push_topics": ["test_events_inbound"], "push_paths": ["/api/v1/tasks/process"],
           "access_mode": "PRIVATE_IAP", "message": "test-01-event-router will not receive its Pub/Sub messages."}
ADV_PUBLIC = {"code": CODE_PUBLIC, "service": "warehouse-fulfillment", "delivered_by": ["PUBSUB_PUSH"],
              "push_topics": ["orders_placed"], "push_paths": [FULFIL_PATH], "access_mode": "PUBLIC_APP",
              "message": "warehouse-fulfillment will be reachable from the internet."}
BASE = {"requires_human_approval": False, "has_policy_conflicts": False}


def test_pure_gate_maps_each_code_to_its_reason():
    import workflow_gates as wg

    assert wg.PUSH_IAP_ADVISORY_PAUSES_PLAN is True   # owner 2026-12-17: pause
    assert wg.REASON_ACCESS_PUSH_UNDELIVERED_IAP == REASON_IAP and REASON_IAP in wg.PRE_BUILD_REASONS
    assert wg.evaluate_pre_build_gate(compliance={**BASE, "access_advisories": [ADV_IAP]}, finops=LOW_COST) == (
        "AWAIT_APPROVAL", [REASON_IAP])
    assert wg.evaluate_pre_build_gate(compliance={**BASE, "access_advisories": [ADV_IAP]}, finops=OVER_BUDGET) == (
        "AWAIT_APPROVAL", ["FINOPS_THRESHOLD", REASON_IAP])
    assert wg.evaluate_pre_build_gate(compliance={**BASE, "access_advisories": [ADV_PUBLIC]}, finops=LOW_COST) == (
        "AWAIT_APPROVAL", ["ACCESS_INTERNAL_SERVICE_PUBLIC"])
    assert wg.ACCESS_ADVISORY_REASONS == {CODE_PUBLIC: "ACCESS_INTERNAL_SERVICE_PUBLIC", CODE_IAP: REASON_IAP}


def test_the_pause_has_one_policy_point(monkeypatch):
    import workflow_gates as wg

    monkeypatch.setattr(wg, "PUSH_IAP_ADVISORY_PAUSES_PLAN", False)
    assert wg.evaluate_pre_build_gate(compliance={**BASE, "access_advisories": [ADV_IAP]}, finops=LOW_COST) == (
        "PASS", [])


@pytest.mark.parametrize("advisories", [[ADV_IAP, ADV_PUBLIC], [ADV_PUBLIC, ADV_IAP], [dict(ADV_IAP, code="OTHER")],
                                        ["x"], [dict(ADV_IAP, code=None)]],
                         ids=["both codes", "both codes reversed", "unknown code", "not an object", "no code"])
def test_contract_breaks_raise_access_advisories_invalid(advisories):
    import workflow_gates as wg

    with pytest.raises(wg.AccessAdvisoriesInvalid):
        wg.evaluate_pre_build_gate(compliance={**BASE, "access_advisories": advisories}, finops=LOW_COST)
    with pytest.raises(wg.AccessAdvisoriesInvalid):
        wg.access_advisories_of({"access_advisories": advisories})
    assert issubclass(wg.AccessAdvisoriesInvalid, ValueError)


def test_a_missing_compliance_decision_is_still_compliance_missing(gw):
    db = GwFakeDB()
    gw.app.dependency_overrides[gw.get_governance_db] = lambda: db
    r = TestClient(gw.app).post("/events/pre-build-gate", json={
        "trace_id": TRACE, "product_id": PID, "callback_url": "https://x.invalid/cb", "rework_cycle": 0,
        "compliance": None, "finops": dict(LOW_COST), "finops_error": "", "policy_harvest_status": "SUCCESS",
        "operator_requested": False, "spec_doc_id": "", "task_dag": []})
    assert r.status_code == 422 and r.json()["detail"]["reason"] == "COMPLIANCE_MISSING"


@pytest.mark.parametrize("advisories", [[ADV_IAP, ADV_PUBLIC], [dict(ADV_IAP, code="ACCESS.SOMETHING_NEW")]],
                         ids=["both codes", "unknown code"])
def test_route_answers_access_advisories_invalid_never_compliance_missing(gw, advisories):
    r, db = _gate(gw, {"access_advisories": advisories}, operator_requested=False)
    assert r.status_code == 422 and r.json()["detail"]["reason"] == "ACCESS_ADVISORIES_INVALID"
    assert not [p for p in db.docs if p.startswith("approval_requests/")]


def test_ex01_advisory_pauses_the_run_with_its_reason_on_the_card(gw):
    """With plan approval off (`operator_requested=False`) the advisory alone pauses the run (owner 2026-12-17)."""
    r, db = _gate(gw, {"access_advisories": [ADV_IAP]}, operator_requested=False)
    assert r.status_code == 200, r.text
    assert r.json() == {"status": "SUCCESS", "decision": "AWAIT_APPROVAL", "gate_reasons": [REASON_IAP],
                        "approval_id": f"appr-plan-{TRACE}-0"}
    card = db.docs[CARD]
    assert card["risk_assessment"] == ("Pre-build gate: ACCESS_PUSH_UNDELIVERED_IAP (Pub/Sub push messages not "
                                       "delivered, IAP refuses the push: test-01-event-router)")
    assert [(a["code"], a["service"]) for a in card["access_advisories"]] == [(CODE_IAP, "test-01-event-router")]


def test_card_reasons_line_keeps_every_reason(gw):
    r, db = _gate(gw, {"access_advisories": [ADV_IAP]}, operator_requested=True, finops=OVER_BUDGET)
    assert r.json()["gate_reasons"] == ["OPERATOR_REQUESTED", "FINOPS_THRESHOLD", REASON_IAP]
    assert db.docs[CARD]["risk_assessment"].startswith(
        "Pre-build gate: OPERATOR_REQUESTED, FINOPS_THRESHOLD, ACCESS_PUSH_UNDELIVERED_IAP (")


def test_compliance_answer_to_card_end_to_end(gw, monkeypatch):
    r, _, _ = _route(gw, monkeypatch, {"access": {"mode": "PRIVATE_IAP"}}, record(HTTP_CALLEE))
    g, db = _gate(gw, {k: v for k, v in r.json().items() if k == "access_advisories"}, operator_requested=False)
    assert g.json()["decision"] == "AWAIT_APPROVAL" and g.json()["gate_reasons"] == [REASON_IAP]


def test_more_push_targets_than_the_cap_pause_with_a_count(gw, monkeypatch):
    """Fable review F5: 51 push targets under PRIVATE_IAP -> 50 advisories + 1 counted; the gate accepts and pauses;
    the card note ends "and 1 more"."""
    services = [("storefront", "cloudrun")] + [(f"worker-{i:02d}", "cloudrun") for i in range(50)]
    topics = [{"type": "google_pubsub_topic", "logical_name": f"t{i:02d}", "purpose": "events",
               "consumers": [{"service": "storefront", "env_key": f"T{i:02d}_TOPIC", "attribute": None}]}
              for i in range(51)]
    pushes = [(f"t{i:02d}", f"worker-{i:02d}", "/work") for i in range(50)] + [("t50", "storefront", "/self")]
    # the storefront also calls every worker over http, so IAP fronts each one (none is a push receiver)
    edges = [("storefront", f"worker-{i:02d}", "http") for i in range(50)]
    raw = raw_topology(services, "storefront", edges=edges, resources=topics, pushes=pushes)
    res, _, _ = _audit(monkeypatch, mode="PRIVATE_IAP", raw=raw)
    assert len(res.access_advisories) == 50 and res.access_advisories_omitted == 1
    assert {a["code"] for a in res.access_advisories} == {CODE_IAP}
    r, db = _gate(gw, {"access_advisories": res.access_advisories, "access_advisories_omitted": 1},
                  operator_requested=False)
    assert r.status_code == 200, r.text
    assert r.json()["decision"] == "AWAIT_APPROVAL" and r.json()["gate_reasons"] == [REASON_IAP]
    assert db.docs[CARD]["risk_assessment"].endswith("and 1 more)")


def _resume_db(basis_extra, mode):
    db = GwFakeDB()
    db.docs[f"workloads/{PID}"] = {"product_id": PID, "access": {"mode": mode},
                                   "last_prebuild_gate": {"status": "PASS", "trace_id": TRACE, "product_id": PID,
                                                          "rework_cycle": 0}}
    db.docs[f"workloads/{PID}/compliance_audits/{TRACE}"] = {"trace_id": TRACE, "product_id": PID, **basis_extra}
    db.docs[f"workloads/{PID}/prebuild_task_dags/{TRACE}"] = {
        "trace_id": TRACE, "product_id": PID, "rework_cycle": 0, "status": "STORED", "task_count": 1,
        "task_dag_json": '[{"step_id": "S1"}]'}
    return db


@pytest.mark.parametrize("basis_extra, mode, refused", [
    ({"access_mode_basis": "PUBLIC_APP"}, "PRIVATE_IAP", True),
    ({"access_mode_basis": None}, "PRIVATE_IAP", True),
    ({"access_mode_basis": "PRIVATE_IAP"}, "PRIVATE_IAP", False),   # equal: reusable
    ({}, "PRIVATE_IAP", False),                                     # older gateway's decision: unchanged
    ({"access_mode_basis": "PUBLIC_APP"}, "PRIVATE_IAM", False),    # not Private (IAP) now
], ids=["public basis", "no-record basis", "equal", "absent", "iam now"])
def test_resume_outcome_refuses_a_stale_basis_early(gw, basis_extra, mode, refused):
    """Fable review F3: a resume whose reused decision would trip the developer's mode-basis stop is refused at
    /agent/resume/outcome (ACCESS_MODE_BASIS_STALE), before any developer dispatch."""
    db = _resume_db(basis_extra, mode)
    gw.app.dependency_overrides[gw.get_governance_db] = lambda: db
    r = TestClient(gw.app).post("/agent/resume/outcome", json={"trace_id": "t2", "product_id": PID})
    if refused:
        assert r.status_code == 503 and "ACCESS_MODE_BASIS_STALE" in r.json()["details"]["problems"]
    else:
        assert r.status_code == 200, r.text


def test_qa_platform_satisfied_still_filters_the_public_code_only():
    """platform_satisfied is unchanged: the new code passing through `_qa_access` is ignored there."""
    from qa_auditor import platform_satisfied

    assert platform_satisfied.ACCESS_ADVISORY_CODE == CODE_PUBLIC


def test_access_modes_equal_the_shared_enum():
    import workflow_gates as wg
    from compliance_agent import access_advisory as aa

    from shared.access_policy import AccessMode

    assert set(wg.ACCESS_MODES) == aa.MODES == {m.value for m in AccessMode}
    assert wg.ACCESS_ADVISORY_CODES == tuple(wg.ACCESS_ADVISORY_REASONS) == (CODE_PUBLIC, CODE_IAP)


# ============================================================================ 4. the Control Center card
def test_cc_route_shows_the_push_iap_advisory(monkeypatch):
    item = _cc_list(monkeypatch, _plan_card(access_advisories=[ADV_IAP]))
    assert item.access_advisories == [{"code": CODE_IAP, "service": "test-01-event-router",
                                       "message": ADV_IAP["message"]}]
    assert item.access_advisories_unreadable is False


def test_cc_route_marks_two_codes_unreadable(monkeypatch):
    item = _cc_list(monkeypatch, _plan_card(access_advisories=[ADV_IAP, ADV_PUBLIC]))
    assert item.access_advisories == [] and item.access_advisories_unreadable is True


IAP_FILTER = "(item.access_advisories || []).filter(a => a.code === 'ACCESS.PUSH_UNDELIVERED_IAP')"


def test_cc_template_push_iap_block():
    block = _template_block("approval-push-iap-advisories")
    assert f"x-if=\"item.approval_type === 'ARCHITECTURAL_PLAN' && {IAP_FILTER}.length > 0\"" in block
    assert f'x-for="adv in {IAP_FILTER}"' in block and ':key="adv.code + \':\' + adv.service"' in block
    assert 'x-text="adv.message"' in block and "x-html" not in block
    assert ">Messages will not be delivered</span>" in block
    assert ("Approving continues the run, but the build will stop before anything is built: the access mode changed or "
            "was set after this plan was made. Relaunch a full build.</p>") in block
    assert "is on the way" not in block and "deploys the app as planned" not in block   # step 1's footer, now false
    assert "x-show=\"item.access_advisories_omitted > 0\"" in block
    assert "border-rose-700/50" in block and "border-rose-700/50" not in _template_block()   # visually distinct


def test_cc_workload_page_names_the_narrowed_services():
    """PUSH-RECEIVER-INTERNAL (decision 1): text only, on the workload page, no approval control."""
    html = open(os.path.join(CC_DIR, "templates", "dashboard.html"), encoding="utf-8").read()
    assert html.count('data-testid="push-receiver-advisories"') == 1
    start = html.rindex("<template", 0, html.index('data-testid="push-receiver-advisories"'))
    block = html[start:html.index("<!-- RUNTIME-ENV-CONTRACT-CHECK", start)]
    assert 'x-if="(workloadDetails?.push_receiver_advisories || []).length > 0"' in block
    assert 'x-text="a.service"' in block and 'x-text="a.message"' in block
    assert "x-html" not in block and "@click" not in block and "<button" not in block
    assert "code and jobs running as the workload's own account, and project owners, can" in block
    assert "checked only what its own plan grants on them" in block and "do not check that the sender is Pub/Sub" in block


def test_cc_template_unreadable_block_is_neutral_and_shown_once():
    html = open(os.path.join(CC_DIR, "templates", "dashboard.html"), encoding="utf-8").read()
    block = _template_block("approval-access-advisories-unreadable-block")
    assert ("The plan's access warnings could not be read. Check them before you approve.</p>") in block
    assert "Check which services this workload makes public" not in html   # the old Public-only wording
    for testid in ("approval-access-advisories", "approval-push-iap-advisories"):
        assert "access_advisories_unreadable" not in _template_block(testid)


# ============================================================================ 5. the mode-basis stop (§7.5)
def test_decision_record_basis_is_checked():
    import workflow_gates as wg

    ok = {"product_id": PID, "trace_id": TRACE, "allow_unauthenticated": True, "enable_direct_iap": False,
          "domain_restricted_sharing": False, "allowed_domains": []}
    for extra in ({}, {"access_mode_basis": None}, {"access_mode_basis": "PRIVATE_IAP"},
                  {"access_mode_basis": "PUBLIC_APP"}):
        assert wg.developer_decision_problems({**ok, **extra}, product_id=PID, trace_id=TRACE) == []
    for bad in ("private_iap", 7, ["PRIVATE_IAP"]):
        assert wg.developer_decision_problems({**ok, "access_mode_basis": bad}, product_id=PID, trace_id=TRACE) == [
            "FIELD_INVALID:access_mode_basis"]


def _decision_doc(**extra):
    return {"product_id": PID, "trace_id": TRACE, "allow_unauthenticated": True, "enable_direct_iap": False,
            "domain_restricted_sharing": False, "allowed_domains": [], "compliance_profile": "STANDARD",
            "is_regulated": False, "requires_cmek": False, "requires_audit_logging": False, **extra}


@pytest.mark.parametrize("extra", [{}, {"access_mode_basis": None}, {"access_mode_basis": "PUBLIC_APP"}],
                         ids=["older gateway (absent)", "no record", "public"])
def test_gateway_passes_the_basis_only_when_recorded(gw, extra):
    db = GwFakeDB()
    db.docs[f"workloads/{PID}/compliance_audits/{TRACE}"] = _decision_doc(**extra)
    req = SimpleNamespace(product_id=PID, trace_id=TRACE, compliance_trace_id=None)
    decision = gw._resolve_developer_compliance_decision(req, db)
    assert ("access_mode_basis" in decision) is bool(extra)
    if extra:
        assert decision["access_mode_basis"] == extra["access_mode_basis"]


class _Forwarded(Exception):
    """Stops `_execute_developer_logic` right after the developer call, carrying its kwargs."""


@pytest.mark.parametrize("extra", [{}, {"access_mode_basis": "PUBLIC_APP"}, {"access_mode_basis": None}],
                         ids=["absent", "public", "no record"])
def test_gateway_forwards_the_basis_to_the_developer(gw, monkeypatch, extra):
    """Fable review F5: the stored decision's basis reaches `generate_code_files(compliance_decision=...)` exactly when
    it is recorded (the real `_execute_developer_logic` and decision read; a fake developer records its kwargs)."""
    db = GwFakeDB()
    db.docs[f"workloads/{PID}/compliance_audits/{TRACE}"] = _decision_doc(**extra)
    seen = {}

    def fake_generate(**kw):
        seen.update(kw)
        raise _Forwarded()

    monkeypatch.setattr(gw, "get_governance_db", lambda: db)
    monkeypatch.setattr(gw, "_assert_tf_remediation_allowed", lambda *a, **k: None)
    monkeypatch.setattr(gw, "_resume_developer_task_dag", lambda *a, **k: None)
    monkeypatch.setattr(gw, "_resume_validation_report", lambda *a, **k: None)
    monkeypatch.setattr(gw, "_qa_repair_feedback", lambda *a, **k: None)
    monkeypatch.setattr(gw, "_deploy_repair_draft_paths", lambda *a, **k: None)
    monkeypatch.setattr(gw, "_log_kept_evidence", lambda *a, **k: None)
    monkeypatch.setattr(gw.developer_agent, "generate_code_files", fake_generate)
    with pytest.raises(_Forwarded):
        gw._execute_developer_logic(gw.DeveloperExecuteRequest(product_id=PID, trace_id=TRACE, spec_text="a router"))
    cd = seen["compliance_decision"]
    assert cd["source_trace_id"] == TRACE and cd["compliance_profile"] == "STANDARD"
    assert ("access_mode_basis" in cd) is bool(extra)
    if extra:
        assert cd["access_mode_basis"] == extra["access_mode_basis"]


def _resolved(mode):
    return SimpleNamespace(mode=mode)


@pytest.mark.parametrize("basis", ["PUBLIC_APP", "PRIVATE_IAM", None], ids=["public", "iam", "no record"])
def test_developer_stops_when_the_mode_became_private_iap(basis):
    from developer_agent.errors import ACCESS_ERROR_CLASSES, ACCESS_MODE_CHANGED_DURING_RUN, DeveloperStageError
    from developer_agent.handler import DeveloperAgent

    with pytest.raises(DeveloperStageError) as ei:
        DeveloperAgent._refuse_access_mode_changed(PID, TRACE, _resolved("PRIVATE_IAP"), {"access_mode_basis": basis})
    assert ei.value.error_class == ACCESS_MODE_CHANGED_DURING_RUN and ACCESS_MODE_CHANGED_DURING_RUN in \
        ACCESS_ERROR_CLASSES
    assert "relaunch a full build" in str(ei.value)
    assert f"(trace {TRACE})" in str(ei.value) and "is now PRIVATE_IAP" in str(ei.value)


def test_developer_stop_names_the_reused_trace_on_a_resume():
    """Fable review F2: a resume uses an earlier full build's decision; the text names that trace and never says the
    mode changed "during this run"."""
    from developer_agent.errors import DeveloperStageError
    from developer_agent.handler import DeveloperAgent

    with pytest.raises(DeveloperStageError) as ei:
        DeveloperAgent._refuse_access_mode_changed(PID, "resume-trace", _resolved("PRIVATE_IAP"),
                                                   {"access_mode_basis": "PUBLIC_APP", "source_trace_id": "full-1"})
    text = str(ei.value)
    assert "(trace full-1) read PUBLIC_APP" in text and "during this run" not in text


@pytest.mark.parametrize("mode, decision", [
    ("PRIVATE_IAP", {"access_mode_basis": "PRIVATE_IAP"}),   # basis equal: unchanged
    ("PRIVATE_IAP", {}),                                     # absent (older gateway, RESUME across the deploy)
    ("PRIVATE_IAP", None),                                   # direct caller: no decision passed
    ("PUBLIC_APP", {"access_mode_basis": "PRIVATE_IAP"}),    # not Private (IAP): never this stop
    ("PRIVATE_IAM", {"access_mode_basis": "PUBLIC_APP"}),
], ids=["equal", "absent", "no decision", "public now", "iam now"])
def test_developer_mode_basis_negatives_change_nothing(mode, decision):
    from developer_agent.handler import DeveloperAgent

    assert DeveloperAgent._refuse_access_mode_changed(PID, TRACE, _resolved(mode), decision) is None


def test_developer_stop_comes_before_any_model_call(monkeypatch):
    """The stop through generate_code_files: a PRIVATE_IAP record, a decision computed on PUBLIC_APP, no model call."""
    from unittest.mock import patch

    from developer_agent.errors import ACCESS_MODE_CHANGED_DURING_RUN, DeveloperStageError
    from test_l19_f4_access_widening import _ExplodingModels, _record

    monkeypatch.setenv("ENABLE_DEVELOPER_SWARM", "false")
    for k in ("K_SERVICE", "PROJECT_ID", "GOOGLE_CLOUD_PROJECT", "GEMINI_API_KEY"):
        monkeypatch.delenv(k, raising=False)
    from google.cloud import firestore

    def _no_firestore(*a, **k):
        raise RuntimeError("no Firestore in this test")
    monkeypatch.setattr(firestore, "Client", _no_firestore)
    from developer_agent.handler import DeveloperAgent

    agent = DeveloperAgent()
    db = GwFakeDB()
    db.docs[f"workloads/{PID}"] = {"product_id": PID, "access": _record("PRIVATE_IAP", ["user:a@example.com"])}
    agent.db = db
    models = _ExplodingModels()
    agent.genai_client = SimpleNamespace(models=models)
    decision = {"source_trace_id": TRACE, "compliance_profile": "STANDARD", "is_regulated": False,
                "requires_cmek": False, "requires_audit_logging": False, "access_mode_basis": "PUBLIC_APP"}
    with patch.object(agent, "fetch_existing_repo_files", return_value={}), pytest.raises(DeveloperStageError) as ei:
        agent.generate_code_files(product_id=PID, spec_text="a router", task_dag=[], trace_id=TRACE,
                                  allow_unauthenticated=True, enable_direct_iap=False,
                                  domain_restricted_sharing=False, compliance_decision=decision)
    assert ei.value.error_class == ACCESS_MODE_CHANGED_DURING_RUN and models.calls == []
