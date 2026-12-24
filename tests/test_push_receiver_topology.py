"""PUSH-RECEIVER-INTERNAL (P10-FD281 option A, plan §2.1, §2.2): the one definition of a push receiver, the finding for a
push IAP would refuse, the contract line, and the architect's read of the workload's access mode and its gate.

Hermetic: pure functions, a fake genai client and in-memory Firestore stand-ins."""
import hermetic_guard  # noqa: F401  (first import)

import ast
import copy
import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
GATEWAY = os.path.join(REPO_ROOT, "apps", "orchestrator-gateway")
for p in (GATEWAY, REPO_ROOT, os.path.dirname(__file__)):
    if p not in sys.path:
        sys.path.insert(0, p)

import gate_errors  # noqa: E402
from architect_agent.topology_gate import TopologyInvalidError  # noqa: E402
from shared import service_topology as st  # noqa: E402
from push_receiver_cases import (EVENTS, HTTP_CALLEE, NO_PUSH, ONE_SERVICE, PID, TWO_SERVICE, UPLOADS,  # noqa: E402
                                 topo, vt_of)
from test_architect_topology_gate import BASE, _Client, architect  # noqa: E402,F401  (fixture reused)

CODE = "TOPOLOGY.PUSH_TARGET_BEHIND_IAP"


# ============================================================================ the definition (§2.1)
@pytest.mark.parametrize("raw, receivers", [
    (TWO_SERVICE, ("worker",)),
    (ONE_SERVICE, ()),                   # the push target is the HTTP entrypoint
    (HTTP_CALLEE, ()),                   # another service calls it over http
    (NO_PUSH, ()),
    (topo(edges=(("worker", "shop", "http"),)), ("worker",)),   # a receiver may call others
    (topo("shop", services=(("shop", "cloudrun"), ("jobs", "event-worker")), edges=(("shop", "jobs", "pubsub"),)), ()),
], ids=["push only", "entrypoint", "http callee", "no push", "caller", "entrypoint next to an event-worker"])
def test_push_receivers(raw, receivers):
    assert vt_of(raw).push_receivers() == receivers


def test_the_order_is_the_order_of_names_and_not_of_the_pushes():
    raw = topo("zeta", services=(("shop", "cloudrun"), ("alpha", "cloudrun"), ("zeta", "cloudrun")),
               resources=(EVENTS, dict(EVENTS, logical_name="more", consumers=[])))
    raw["pushes"].append({"topic": "more", "service": "alpha", "path": "/b"})
    vt = vt_of(raw)
    assert [p.service for p in vt.pushes] == ["zeta", "alpha"]
    assert vt.push_receivers() == tuple(n for n in vt.names if n in ("alpha", "zeta")) and len(vt.push_receivers()) == 2


def test_the_definition_is_pure_and_survives_the_record():
    vt = vt_of(TWO_SERVICE)
    before = vt.sha256
    vt.push_receivers()
    again, diags = st.topology_from_record(vt.as_record(), product_id=PID)
    assert not diags and again.sha256 == before and again.push_receivers() == ("worker",)


# ============================================================================ the finding (§2.2)
def _findings(raw, direct_iap=True):
    return st.push_receiver_findings(vt_of(raw), direct_iap=direct_iap)


@pytest.mark.parametrize("raw, service, role", [(ONE_SERVICE, "shop", "HTTP entrypoint"),
                                                (HTTP_CALLEE, "worker", "called by another service over http")])
def test_a_push_to_a_service_behind_iap_is_one_error(raw, service, role):
    (d,) = _findings(raw)
    assert (d.code, d.severity, d.error_class.value, d.block_address) == (CODE, "error", "ARCHITECT_DEFECT",
                                                                          "pushes[0].service")
    assert repr(service) in d.message and role in d.message and "consumer of every resource" in d.hint


def test_the_detail_lists_the_resources_the_target_consumes():
    (d,) = _findings(topo("shop", resources=(EVENTS, UPLOADS)))
    assert "google_pubsub_topic.events" in d.detail and "google_storage_bucket.uploads" in d.detail


@pytest.mark.parametrize("raw", [TWO_SERVICE, NO_PUSH])
def test_negative_a_receiver_or_no_push_has_no_finding(raw):
    assert _findings(raw) == []


@pytest.mark.parametrize("raw", [ONE_SERVICE, HTTP_CALLEE, TWO_SERVICE])
@pytest.mark.parametrize("flag", [False, None, "True", 1])
def test_negative_only_exactly_true_is_private_iap(raw, flag):
    assert _findings(raw, flag) == []


def test_the_validator_stays_mode_free():
    """A push to the entrypoint is a valid topology; only the two callers below add the finding."""
    for raw in (ONE_SERVICE, HTTP_CALLEE):
        vt, diags = st.validate_service_topology(raw, product_id=PID)
        assert vt is not None and [d for d in diags if d.severity == "error"] == []


def test_exactly_two_call_sites():
    files = subprocess.run(["git", "ls-files", "apps/*.py", "shared/*.py", "mcp-servers/*.py"], cwd=REPO_ROOT,
                           capture_output=True, text=True, check=True).stdout.split()
    assert len(files) > 100
    sites = []
    for rel in files:
        if os.path.basename(rel).startswith("test_"):
            continue
        for n in ast.walk(ast.parse(Path(REPO_ROOT, rel).read_text(encoding="utf-8"))):
            if isinstance(n, ast.Call) and getattr(n.func, "id", getattr(n.func, "attr", None)) == "push_receiver_findings":
                sites.append(rel)
    assert sorted(sites) == ["apps/orchestrator-gateway/architect_agent/topology_gate.py",
                             "apps/orchestrator-gateway/developer_agent/push_receiver.py"]


# ============================================================================ the contract line
def test_the_contract_gains_the_line_only_for_private_iap():
    base = st.render_topology_contract()
    assert st.render_topology_contract(push_receiver=False) == base and st.PUSH_RECEIVER_CONTRACT_LINE not in base
    assert st.render_topology_contract(push_receiver="yes") == base   # exactly True
    assert st.render_topology_contract(push_receiver=True) == base + st.PUSH_RECEIVER_CONTRACT_LINE


def test_the_architect_prompt_gains_exactly_the_line(monkeypatch):
    from architect_agent import prompt as ap
    import shared.prompt_resolver as resolver
    monkeypatch.setattr(resolver, "get_agent_system_prompt", lambda **kw: "BASE PROMPT")
    monkeypatch.setattr(ap, "resolve_active_skills", lambda **kw: [])
    monkeypatch.delenv("PROJECT_ID", raising=False)
    off = ap.build_architect_system_prompt(task_context="spec")
    on = ap.build_architect_system_prompt(task_context="spec", push_receiver=True)
    assert ap.build_architect_system_prompt(task_context="spec", push_receiver=False) == off
    assert on.count(st.PUSH_RECEIVER_CONTRACT_LINE) == 1 and on.replace(st.PUSH_RECEIVER_CONTRACT_LINE, "", 1) == off


# ============================================================================ the stored access mode, read once
class _Store:
    """`workloads/{pid}` answers `doc` (None = absent, an exception = unreadable); writes are accepted."""

    def __init__(self, doc):
        self.doc, self.reads, self.writes = doc, [], []

    def collection(self, name):
        return SimpleNamespace(document=lambda d: self._doc(name, d))

    def _doc(self, name, doc_id):
        def get(*a, **k):
            self.reads.append(f"{name}/{doc_id}")
            if isinstance(self.doc, BaseException):
                raise self.doc
            return SimpleNamespace(exists=self.doc is not None, to_dict=lambda: copy.deepcopy(self.doc))
        return SimpleNamespace(get=get, set=lambda payload, merge=False: self.writes.append((name, doc_id, payload)),
                               collection=lambda *_a: SimpleNamespace(document=lambda *_b: self._doc("sub", "x")))


def _read(doc):
    from architect_agent.access_mode import read_direct_iap
    store = _Store(doc)
    return read_direct_iap(lambda: store, PID), store


@pytest.mark.parametrize("doc, want", [({"access": {"mode": "PRIVATE_IAP"}}, True),
                                       ({"access": {"mode": "PRIVATE_IAM"}}, False),
                                       ({"access": {"mode": "PUBLIC_APP"}}, False),
                                       ({"access": None}, False), ({"product_id": PID}, False), ({}, False)],
                         ids=["iap", "iam", "public", "null access", "no access", "empty document"])
def test_the_mode_read(doc, want):
    got, store = _read(doc)
    assert got is want and store.reads == [f"workloads/{PID}"]


@pytest.mark.parametrize("doc", [None, RuntimeError("down")], ids=["absent", "unreadable"])
def test_an_unknown_mode_is_gate_unavailable(doc):
    with pytest.raises(gate_errors.GateUnavailableError) as ei:
        _read(doc)
    assert (ei.value.reason, ei.value.stage) == ("ACCESS_ADVISORY_FACTS_UNAVAILABLE", "architect")


def test_no_client_is_gate_unavailable():
    from architect_agent.access_mode import read_direct_iap

    def none():
        raise RuntimeError("no client")
    with pytest.raises(gate_errors.GateUnavailableError):
        read_direct_iap(none, PID)


@pytest.mark.parametrize("access", ["PRIVATE_IAP", {}, {"mode": "private_iap"}, {"mode": None}])
def test_a_malformed_access_value_is_a_platform_defect(access):
    with pytest.raises(gate_errors.PlatformDefectError) as ei:
        _read({"access": access})
    assert (ei.value.reason, ei.value.stage) == ("ACCESS_ADVISORY_FACTS_INVALID", "architect")


def test_a_stage_stop_is_never_relabelled():
    import stage_deadline
    stop = stage_deadline.STOP_ERRORS[0]
    with pytest.raises(stop):
        _read(stop.__new__(stop))


# ============================================================================ the architect stage
PLAN = {**BASE, "target_compute_services": ["shop"]}


def _run(agent, plan_topology, repairs=(), doc=None):
    agent.project_id = "p"
    agent.db = _Store({"access": {"mode": "PRIVATE_IAP"}} if doc is None else doc)
    agent._load_current_topology = lambda prod: None
    agent.genai_client = _Client({**PLAN, "service_topology": plan_topology}, repairs=list(repairs))
    res = agent.decompose(spec_text="an event router", product_id=PID, trace_id="t-1")
    return res, agent.genai_client.calls, agent.db


@pytest.fixture()
def prompts(architect, monkeypatch):  # noqa: F811
    h, agent = architect
    seen = []
    monkeypatch.setattr(h, "build_architect_system_prompt", lambda **kw: seen.append(kw) or "PROMPT")
    return h, agent, seen


def test_private_iap_push_to_the_primary_is_repaired_to_its_own_service(prompts):
    _h, agent, seen = prompts
    res, calls, db = _run(agent, ONE_SERVICE, repairs=[TWO_SERVICE])
    assert [c[0] for c in calls] == ["plan", "repair"] and CODE in calls[1][2]
    assert [kw.get("push_receiver") for kw in seen] == [True]
    assert db.reads.count(f"workloads/{PID}") == 1   # one read, for the prompt and the gate
    assert res.compute_intent["service_topology"]["intent"]["pushes"][0]["service"] == "worker"
    assert res.compute_intent["topology_provenance"]["repaired"] is True


def test_the_repair_turn_gets_the_contract_with_the_line(prompts):
    _h, agent, _seen = prompts
    systems = []
    real = agent._topology_repair_fn

    def spy(trace):
        fn = real(trace)
        return lambda system, prompt: systems.append(system) or fn(system, prompt)
    agent._topology_repair_fn = spy
    _run(agent, ONE_SERVICE, repairs=[TWO_SERVICE])
    assert systems == [st.render_topology_contract(push_receiver=True)]


def test_private_iap_still_behind_iap_after_the_repair_fails_the_stage(prompts):
    _h, agent, _seen = prompts
    with pytest.raises(TopologyInvalidError) as ei:
        _run(agent, ONE_SERVICE, repairs=[ONE_SERVICE])
    assert [d["code"] for d in ei.value.to_body()["diagnostics"]] == [CODE]


def test_a_finding_revealed_by_a_repair_gets_the_second_turn(prompts):
    """The first repair fixes every finding it was told about and reveals the push finding: `fixed_every_finding` counts
    it like any other error, so the bounded second repair runs (AC-4)."""
    _h, agent, _seen = prompts
    ring = topo("worker", edges=(("shop", "worker", "http"), ("worker", "shop", "http")))
    res, calls, _db = _run(agent, ring, repairs=[ONE_SERVICE, TWO_SERVICE])
    assert [c[0] for c in calls] == ["plan", "repair", "repair"]
    assert "TOPOLOGY.CYCLE" in calls[1][2] and CODE in calls[2][2]
    assert res.compute_intent["target_compute_services"] == ["shop", "worker"]


def test_private_iap_with_its_own_receiver_passes_without_a_repair(prompts):
    _h, agent, _seen = prompts
    _res, calls, _db = _run(agent, TWO_SERVICE)
    assert [c[0] for c in calls] == ["plan"]


@pytest.mark.parametrize("doc", [{"access": {"mode": "PUBLIC_APP"}}, {"access": {"mode": "PRIVATE_IAM"}}, {}],
                         ids=["public", "iam", "no access"])
def test_negative_other_modes_keep_the_push_on_the_primary_and_the_old_prompt(prompts, doc):
    _h, agent, seen = prompts
    res, calls, _db = _run(agent, ONE_SERVICE, doc=doc)
    assert [c[0] for c in calls] == ["plan"] and "push_receiver" not in seen[0]
    assert res.compute_intent["service_topology"]["service_names"] == ["shop"]


@pytest.mark.parametrize("doc, error", [(RuntimeError("down"), gate_errors.GateUnavailableError),
                                        ({"access": "PRIVATE_IAP"}, gate_errors.PlatformDefectError)])
def test_an_unknown_mode_stops_before_any_model_call(prompts, doc, error):
    _h, agent, seen = prompts
    with pytest.raises(error):
        _run(agent, ONE_SERVICE, doc=doc)
    assert agent.genai_client.calls == [] and seen == []


def test_the_eval_harness_has_no_store_and_no_mode(architect):  # noqa: F811
    _h, agent = architect
    agent._firestore_client = lambda: (_ for _ in ()).throw(AssertionError("no store without a project"))
    agent.genai_client = _Client({**PLAN, "service_topology": ONE_SERVICE})
    agent.decompose(spec_text="an event router", product_id=PID, trace_id="t-1")
    assert [c[0] for c in agent.genai_client.calls] == ["plan"]


def test_the_remediation_turn_carries_the_mode_the_outer_call_read():
    from architect_agent.consensus_engine import DualArchitectConsensusEngine
    from architect_agent.context import ArchitectContext
    from architect_agent.schemas import ArchitecturePlan
    from shared.critic_schemas import ArchitecturalCritique
    plan = ArchitecturePlan(**PLAN)
    plan._raw_service_topology = ONE_SERVICE
    critique = ArchitecturalCritique(soundness_score=0.2, has_critical_findings=True, findings=[
        {"category": "TOPOLOGY_AND_ORDERING", "severity": "CRITICAL", "description": "x",
         "recommended_remediation": "y"}], gauntlet_checks=[], verdict_summary="x")
    for direct_iap in (True, False):
        calls = []
        arch = SimpleNamespace(decompose=lambda **kw: calls.append(kw) or SimpleNamespace(architecture_plan=plan))
        eng = DualArchitectConsensusEngine.__new__(DualArchitectConsensusEngine)
        eng._execute_remediation_turn(plan=plan, critique=critique, spec_text="s", architect_agent=arch, product_id=PID,
                                      trace_id="t", context=ArchitectContext(direct_iap=direct_iap))
        assert calls[0].get("direct_iap") is (True if direct_iap else None)


# ============================================================================ the advisories (§2.7)
def test_private_iap_advisory_skips_receivers_and_keeps_the_rest():
    from compliance_agent.access_advisory import internal_service_advisories, push_undelivered_iap_advisories
    assert push_undelivered_iap_advisories(vt_of(TWO_SERVICE)) == []
    for raw, name in ((ONE_SERVICE, "shop"), (HTTP_CALLEE, "worker")):
        assert [a["service"] for a in push_undelivered_iap_advisories(vt_of(raw))] == [name]
    # the Public advisory keeps naming exactly the receivers
    assert [a["service"] for a in internal_service_advisories(vt_of(TWO_SERVICE))] == ["worker"]
    for raw in (ONE_SERVICE, HTTP_CALLEE):
        assert internal_service_advisories(vt_of(raw)) == []


def test_replicas_are_byte_identical():
    assert Path(REPO_ROOT, "shared", "service_topology.py").read_bytes() == \
        Path(GATEWAY, "shared", "service_topology.py").read_bytes()
    json.dumps(vt_of(TWO_SERVICE).as_record())
