"""PUSH-RECEIVER-INTERNAL (P10-FD281 option A, plan §2.6): what the QA judges are told about a push receiver.

One trusted fact per service the developer recorded as rendered (`pipeline_executions/{trace}.push_receivers_rendered`),
mapped through the committed topology; the Direct IAP fact names those services as its exception; nothing about a
receiver ever turns a finding into an advisory. Hermetic: fake judge, FakeDB, fake source backend, fake QA job."""
import hermetic_guard  # noqa: F401  (first import)

import json
from unittest.mock import MagicMock, patch

import pytest

import fd4f_support  # noqa: F401  (puts the gateway dir on sys.path)
from fd4f_support import QA_IAP_ACCESS, SHA_A, SHA_B, FakeBackend, FakeDB, FakeQAClient, backend_factory, \
    passing_outcome, seed_context

import qa_auditor.judge as judge_mod  # noqa: E402
from qa_auditor import judge_input as ji  # noqa: E402
from qa_auditor.platform_facts import build_platform_facts  # noqa: E402
from push_receiver_cases import HTTP_CALLEE, TWO_SERVICE, vt_of  # noqa: E402

BRANCH = "castor/app-1"
FACT = ("internal ingress, IAM-only, invocable only by the workload's own push account; no IAP by design")
DAG = [{"task_id": "CODE-01", "category": "CODE", "target_files": ["apps/shop/main.py"]}]
CR_MAIN = 'module "compute" {\n  source = "../modules/compute-cloudrun"\n}\n'


@pytest.fixture(autouse=True)
def _no_firestore():
    with patch("google.cloud.firestore.Client", MagicMock(side_effect=RuntimeError("no Firestore in tests"))):
        yield


@pytest.fixture()
def gw(monkeypatch):
    mod = fd4f_support.load_gateway(monkeypatch, "push_receiver_qa_gw")
    yield mod
    mod.app.dependency_overrides.clear()


def _text(**kw):
    return ji.platform_facts_text("GITHUB", "generate", DAG, **kw)


# ============================================================================ the fact text
def test_one_fact_per_receiver_and_none_without_one():
    base = _text()
    assert _text(push_receivers=()) == base and FACT not in base
    told = _text(push_receivers=("worker", "audit"))
    added = [x for x in told.split("\n") if x not in base.split("\n")]
    assert [x.split("`")[1] for x in added] == ["worker", "audit"] and all(FACT in x for x in added)
    assert all("(this service only)" in x for x in added)


def test_the_direct_iap_fact_names_the_receivers_as_the_exception():
    base = _text(direct_iap_cloud_run=True)
    assert "The exception:" not in base
    told = _text(direct_iap_cloud_run=True, push_receivers=("worker",))
    (before,) = [x for x in base.split("\n") if x.startswith("- Application authentication:")]
    (line,) = [x for x in told.split("\n") if x.startswith("- Application authentication:")]
    assert line.startswith(before) and line[len(before):].startswith(" The exception: `worker`")
    assert "must not read or verify an IAP header" in line
    assert ji.platform_facts_text("GITHUB", "generate", DAG, direct_iap_cloud_run=False,
                                  push_receivers=("worker",)).count("The exception:") == 0


def test_a_receiver_fact_handles_no_facet():
    facts = build_platform_facts("GITHUB", "generate", DAG, direct_iap_cloud_run=True, push_receivers=("worker",))
    assert FACT in facts.text and facts.handled == {}


def test_the_fact_states_no_route_claim():
    """"Only these routes" is prompt text for the code writer, never a fact a judge may rely on."""
    told = _text(push_receivers=("worker",))
    assert "only these routes" not in told.lower() and "/api/" not in told


# ============================================================================ the typed record -> service names
def _names(gw, labels, topology):
    return gw._push_receivers_for_qa(labels, topology, product_id="shop", trace_id="tr-1")


def test_labels_map_to_the_topologys_service_names(gw):
    vt = vt_of(TWO_SERVICE)
    assert _names(gw, ["compute_worker"], vt) == ("worker",)
    assert _names(gw, [], vt) == () and _names(gw, None, vt) == () and _names(gw, None, None) == ()
    assert _names(gw, [], None) == ()


@pytest.mark.parametrize("labels, raw", [
    (["compute_ghost"], TWO_SERVICE), (["compute_worker"], HTTP_CALLEE), (["compute"], TWO_SERVICE),
    (["compute_worker"], None), ("compute_worker", TWO_SERVICE), ([7], TWO_SERVICE), ({"compute_worker": 1}, TWO_SERVICE)],
    ids=["unknown label", "not a receiver", "the entrypoint", "no topology", "a string", "not a string", "a map"])
def test_a_record_that_does_not_name_receivers_is_a_platform_defect(gw, labels, raw):
    with pytest.raises(gw.PlatformDefectError) as ei:
        _names(gw, labels, None if raw is None else vt_of(raw))
    assert (ei.value.reason, ei.value.stage) == ("QA_PUSH_RECEIVERS_INVALID", "qa")


# ============================================================================ the whole Stage 2
def _run(gw, monkeypatch, *, rendered=None, raw=TWO_SERVICE):
    prompts = []

    def judge(prompt, model, **kw):
        prompts.append(prompt)
        if "Security Engineer" in prompt:
            return json.dumps({"passed": True, "critical_vulnerabilities": []})
        return json.dumps({"instruction_adherence_score": 1.0, "grounding_score": 1.0, "missed_directives": [],
                           "hallucinated_features": [], "summary": "a"})
    monkeypatch.setattr(judge_mod, "call", judge)
    db = FakeDB()
    seed_context(db, product_id="shop")
    db.docs["workloads/shop"]["access"] = dict(QA_IAP_ACCESS)
    if rendered is not None:
        db.docs["pipeline_executions/tr-1"]["push_receivers_rendered"] = rendered
    tree = {"infra/workload/main.tf": CR_MAIN, "apps/shop/main.py": "x = 1\n", "tests/test_main.py": "def test(): pass\n",
            "infra/workload/topology.json": json.dumps(vt_of(raw).as_record())}
    backend = FakeBackend({BRANCH: {p: t.encode() for p, t in tree.items()}, "main": {}}, {BRANCH: SHA_A, "main": SHA_B})
    req = gw.QAVerifyRequest(trace_id="tr-1", product_id="shop", branch_name=BRANCH, attempt=0)
    out = gw.run_qa(req, client=FakeQAClient(passing_outcome()), source_backend_factory=backend_factory(backend),
                    evidence_db=db)
    return out, prompts


def test_every_judge_reads_the_fact_of_a_rendered_receiver(gw, monkeypatch):
    out, prompts = _run(gw, monkeypatch, rendered=["compute_worker"])
    assert out["passed"] is True and len(prompts) == 2
    for prompt in prompts:
        facts = prompt.split("### PLATFORM FACTS", 1)[1]
        assert facts.count(FACT) == 1 and "`worker` (this service only)" in facts and "The exception: `worker`" in facts


@pytest.mark.parametrize("rendered", [None, []], ids=["older build", "none rendered"])
def test_negative_the_topology_alone_gives_no_fact(gw, monkeypatch, rendered):
    """The plan has a push-only service, but this build did not record rendering it as a receiver."""
    _out, prompts = _run(gw, monkeypatch, rendered=rendered)
    assert len(prompts) == 2 and not [p for p in prompts if FACT in p or "The exception:" in p]


def test_a_record_that_contradicts_the_commit_stops_qa(gw, monkeypatch):
    with pytest.raises(gw.PlatformDefectError) as ei:
        _run(gw, monkeypatch, rendered=["compute_worker"], raw=HTTP_CALLEE)
    assert ei.value.reason == "QA_PUSH_RECEIVERS_INVALID"
