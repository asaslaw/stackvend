"""The architect's plan call, the domain map of a large specification and the compliance rewriter: an answer cut off at
the model's output limit is never used, and only an answer that finished normally is read.

When no model gives a usable answer and at least one was cut off, the stage stops with a typed error that lists every
attempt, the numbers and the setting that can help; nothing later (address range, critic, approval) runs. Ends without a
cut-off stay as they were. Hermetic: fake genai client, in-memory Firestore stand-ins, no network.
"""
import hermetic_guard  # noqa: F401  (must stay the first import: tests/hermetic_guard.py)

import enum
import json
import os
import sys
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

pytest.importorskip("google.genai")

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
GATEWAY = os.path.join(REPO, "apps", "orchestrator-gateway")
for _p in (GATEWAY, os.path.dirname(__file__)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from google.genai import types  # noqa: E402

import llm_cutoff  # noqa: E402
from architect_agent import handler as ah  # noqa: E402
from architect_agent import plan_contract  # noqa: E402
from architect_agent import spec_decomposer as sd  # noqa: E402
from architect_agent.schemas import ArchitecturePlanDAG  # noqa: E402
from argon_flash_capture import dump_config  # noqa: E402
from compliance_agent import handler as ch  # noqa: E402
from fd4f_support import load_gateway, sdk_response  # noqa: E402
from gate_errors import GateUnavailableError  # noqa: E402
from llm_cutoff import ModelOutputTruncatedError  # noqa: E402
from test_critic_cutoff import Genai, _TraceDB, stop, use_settings  # noqa: E402
from test_plan_contract_gate import DOCKER_DRAFT  # noqa: E402
from test_plan_contract_gate import architect as contract_architect  # noqa: E402,F401  (fixture)

NEON, HYDROGEN, FLASH, CARBON = "gemini-4-neon", "gemini-4-hydrogen", "gemini-3.8-flash", "gemini-4-carbon"
CHAIN = [NEON, HYDROGEN, FLASH, CARBON]
USAGE = {"prompt_token_count": 20, "candidates_token_count": 300, "thoughts_token_count": 16000,
         "total_token_count": 16320}
NUMBERS = {"outcome": "TRUNCATED", "finish_reason": "MAX_TOKENS", "thoughts_tokens": 16000, "answer_tokens": 300,
           "prompt_tokens": 20}


def plan_json(summary="s", **over):
    return json.dumps({
        "product_id": "shop", "summary": summary, "architecture_overview": "o", "infra_tasks": [], "code_tasks": [],
        "target_compute_services": ["api"], "compute_archetype": "cloudrun", "iac_engine": "tofu",
        "service_topology": {"services": [{"name": "api", "kind": "cloudrun"}], "primary_service": "api", "edges": [],
                             "resources": []}, **over})


def cut(text=None):
    return sdk_response(text=text, finish="MAX_TOKENS", usage=USAGE)


class ProtoFinish(enum.IntEnum):
    """The finish reasons of the older SDK: integers, so only the member's name identifies them."""
    STOP = 1
    MAX_TOKENS = 2
    SAFETY = 3


def proto(text, finish):
    return SimpleNamespace(text=text, candidates=[SimpleNamespace(finish_reason=finish)], usage_metadata=None)


class _RateLimited(Exception):
    code = 429


@pytest.fixture(autouse=True)
def _defaults(monkeypatch):
    for k in ("PROJECT_ID", "GOOGLE_CLOUD_PROJECT", "GCP_PROJECT", "GEMINI_API_KEY", "GOOGLE_API_KEY", "K_SERVICE"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr("google.cloud.firestore.Client", MagicMock(side_effect=RuntimeError("no Firestore in tests")))
    monkeypatch.setitem(sys.modules, "vertexai", None)
    use_settings(monkeypatch)


# ================================================================================================ the architect's plan
@pytest.fixture()
def arch(monkeypatch):
    """An architect agent with consensus on; `ran` records every step that must not run after a cut-off."""
    import shared.ipam as ipam
    ran = []
    monkeypatch.setenv("ENABLE_DUAL_ARCHITECT_CONSENSUS", "true")
    monkeypatch.setattr(ah.ArchitectAgent, "persist_build_plan_to_firestore", lambda self, *a, **kw: True)
    monkeypatch.setattr(ah.ArchitectAgent, "persist_implementation_plan_to_firestore", lambda self, *a, **kw: True)
    monkeypatch.setattr(ah, "get_model_cascade_for_agent", lambda *a, **kw: list(CHAIN))
    monkeypatch.setattr(ah, "build_architect_system_prompt", lambda **kw: "SYS")
    monkeypatch.setattr(ah, "wait_for_rate_limit_cooldown", lambda **kw: ran.append("cooldown") or False)

    def no_range(self, **kw):
        ran.append("ipam")
        raise RuntimeError("no address pool in tests")
    monkeypatch.setattr(ipam.CastorIPAMEngine, "allocate_next_cidr", no_range)
    agent = ah.ArchitectAgent(project_id="")
    real_fallback = agent._fallback_plan
    agent._fallback_plan = lambda *a: ran.append("fallback plan") or real_fallback(*a)
    agent.consensus_engine = SimpleNamespace(
        evaluate_and_reconcile=lambda plan, **kw: ran.append("consensus") or (plan, None))
    agent.project_id, agent.db = "p", _TraceDB()
    agent.model_name, agent.model, agent.spec_decomposer = NEON, None, None
    agent.ran = ran
    return agent


def run(agent, script=None, **kw):
    if script is not None:
        agent.genai_client = Genai(script)
    return agent.decompose(**{"spec_text": "Build a shop on Cloud SQL", "product_id": "shop", "trace_id": "tr-1", **kw})


def stopped(agent, script=None, **kw):
    with pytest.raises(ModelOutputTruncatedError) as ei:
        run(agent, script, **kw)
    return ei.value


@pytest.mark.parametrize("text", [plan_json(), None], ids=["a complete plan as text", "no answer part"])
def test_every_model_cut_off_stops_before_any_later_step(arch, text):
    from google.cloud.firestore_v1.transforms import DELETE_FIELD
    err = stopped(arch, {m: cut(text) for m in CHAIN})
    assert (err.reason, err.stage, err.http_status) == ("MODEL_OUTPUT_TRUNCATED", "architect", 502)
    assert err.to_body()["error_class"] == "GATE_UNAVAILABLE"
    assert err.details["site"] == "architect.decompose"
    assert (err.details["product_id"], err.details["trace_id"]) == ("shop", "tr-1")
    assert err.details["attempts"] == [
        {"model": NEON, **NUMBERS, "cap_sent": 20480, "thinking_level": "LOW", "limit_raises_cap": True},
        {"model": HYDROGEN, **NUMBERS, "cap_sent": 20480, "thinking_level": "LOW", "limit_raises_cap": True},
        {"model": FLASH, **NUMBERS, "cap_sent": 16384, "thinking_level": None, "limit_raises_cap": True},
        {"model": CARBON, **NUMBERS, "cap_sent": 20480, "thinking_level": "LOW", "limit_raises_cap": True}]
    flash_text = str(err).split(f"{FLASH}: ")[1].split("; gemini")[0]
    assert "raise Architect Token Limit (Override)" in flash_text and "Thinking Levels" not in flash_text
    assert "raise Architect Token Limit (Override)" in str(err) and "Thinking Levels" not in str(err)   # LOW was sent
    assert arch.genai_client.asked == CHAIN and arch.ran == []   # no cooldown, range, critic or generic plan
    trace, = arch.db.trace()
    assert trace["topology_error"]["reason"] == "MODEL_OUTPUT_TRUNCATED"
    assert trace["agent_output"] is DELETE_FIELD                 # no plan: an earlier run's text is removed
    assert arch.db.consensus() == [DELETE_FIELD]                 # and so is an earlier cycle's verdict


def test_the_remedy_follows_the_level_sent_and_the_token_limit(arch, monkeypatch):
    use_settings(monkeypatch, thinking_levels={"architect": "HIGH"})
    by_model = {a["model"]: a for a in stopped(arch, {m: cut() for m in CHAIN}).details["attempts"]}
    for m in (NEON, HYDROGEN, CARBON):   # the model family's own largest limit is already sent
        assert (by_model[m]["cap_sent"], by_model[m]["thinking_level"], by_model[m]["limit_raises_cap"]) == (
            32768, "HIGH", False)
    use_settings(monkeypatch, thinking_levels={"architect": "MEDIUM"})
    assert "raise Architect Token Limit (Override) or lower Thinking Levels > Architect" in str(
        stopped(arch, {m: cut() for m in CHAIN}))
    use_settings(monkeypatch, architect_max_output_tokens=65536)
    err = stopped(arch, {m: cut() for m in CHAIN})
    flash = next(a for a in err.details["attempts"] if a["model"] == FLASH)
    assert flash["cap_sent"] == 65536 and flash["limit_raises_cap"] is False   # the highest limit Settings accepts
    assert "no setting can help" in str(err).split(f"{FLASH}: ")[1].split("; gemini")[0]


def test_losing_the_remedy_facts_never_loses_the_cut_off(arch, monkeypatch):
    def broken(*a, **kw):
        raise RuntimeError("settings unreadable")
    monkeypatch.setattr(ah, "thinking_level_for", broken)
    err = stopped(arch, {m: cut() for m in CHAIN})
    assert err.details["attempts"][0] == {"model": NEON, **NUMBERS, "cap_sent": 20480, "thinking_level": None,
                                          "limit_raises_cap": None}   # None: unknown
    for text in (str(err), err.to_body()["summary"]):   # unknown is not "none can"
        assert "4 of 4 model attempt(s) cut off" in text and "it is unknown whether a setting can help" in text
        assert "no setting can help" not in text and "Token Limit" not in text


def test_settings_that_could_not_be_read_are_recorded_as_unknown(arch, monkeypatch):
    import shared.settings as S

    def broken(*a, **kw):
        raise RuntimeError("settings unreadable")
    monkeypatch.setattr(S, "get_platform_settings", broken)
    err = stopped(arch, {m: cut() for m in CHAIN})
    assert {(a["outcome"], a["limit_raises_cap"]) for a in err.details["attempts"]} == {("TRUNCATED", None)}
    assert "it is unknown whether a setting can help" in str(err) and "no setting can help" not in str(err)


@pytest.mark.parametrize("build", [lambda cfg: sd._cut_off_attempt(NEON, cut(), cfg, "Payments"),
                                   lambda cfg: ch._rewriter_cut_off_attempt(NEON, cut(), cfg)],
                         ids=["domain map", "rewriter"])
def test_a_level_whose_name_cannot_be_read_is_still_the_setting_to_lower(monkeypatch, build):
    import shared.gemini_model_config as gmc

    def broken(*a, **kw):
        raise RuntimeError("settings unreadable")
    monkeypatch.setattr(gmc, "thinking_level_for", broken)
    attempt = build({"thinking_config": {"thinking_level": "LOW"}})
    assert (attempt["outcome"], attempt["thinking_level"], attempt["limit_raises_cap"]) == ("TRUNCATED", "unknown", False)
    err = ModelOutputTruncatedError(site="s", stage="architect", settings_role="Other", attempts=[attempt],
                                    product_id=None, trace_id=None)
    assert "lower Thinking Levels > Other" in str(err) and "no setting can help" not in str(err)
    assert build({"thinking_config": {"thinking_budget": 1024}})["thinking_level"] is None


def test_a_consensus_verdict_that_could_not_be_cleared_is_reported(arch):
    arch.db = _TraceDB(refuse=lambda path, merge: merge == ["stages.architect.details.architect_consensus"])
    err = stopped(arch, {m: cut() for m in CHAIN})
    reason = {"code": "ARCHITECT_CONSENSUS_CLEAR_FAILED", "error_type": "RuntimeError"}
    assert err.to_body()["details"]["consensus_clear"] == reason
    trace, = arch.db.trace()   # the trace is still written and says it too
    assert trace["topology_error"]["details"]["consensus_clear"] == reason


def test_a_failed_stage_trace_does_not_keep_an_earlier_verdict(arch):
    from google.cloud.firestore_v1.transforms import DELETE_FIELD
    arch.db = _TraceDB(refuse=lambda path, merge: "/stage_traces/" in path)
    err = stopped(arch, {m: cut() for m in CHAIN})
    assert arch.db.trace() == [] and arch.db.consensus() == [DELETE_FIELD]
    assert "consensus_clear" not in err.details


def test_a_plan_by_the_next_model_is_used_as_if_it_had_answered_alone(arch):
    after_cut = run(arch, {**{m: cut(plan_json("cut")) for m in CHAIN}, HYDROGEN: stop(plan_json("whole"))})
    assert arch.genai_client.asked == [NEON, HYDROGEN]
    arch.model_name = HYDROGEN
    alone = run(arch, {HYDROGEN: stop(plan_json("whole"))})

    def content(res):
        return res.architecture_plan.model_dump_json(exclude={"plan_markdown": True, "sequenced_build_plan": True})
    assert after_cut.architecture_plan.summary == "whole" and content(after_cut) == content(alone)


def test_a_cut_off_among_other_failures_stops_the_stage_and_lists_each_one(arch, monkeypatch):
    chain = [NEON, "m-error", "m-busy", "m-json", "m-archetype"]
    monkeypatch.setattr(ah, "get_model_cascade_for_agent", lambda *a, **kw: list(chain))
    err = stopped(arch, {NEON: cut("SECRET PLAN TEXT"), "m-error": ValueError("400 bad request SECRET"),
                         "m-busy": _RateLimited("429 quota"), "m-json": stop("{not json SECRET"),
                         "m-archetype": stop(plan_json(compute_archetype="k8s"))})
    assert [{k: v for k, v in a.items() if k != "model"} for a in err.details["attempts"][1:]] == [
        {"outcome": "ERROR", "error_type": "ValueError", "transient": False},
        {"outcome": "ERROR", "error_type": "_RateLimited", "transient": True},
        {"outcome": "REJECTED", "why": "INVALID_JSON"}, {"outcome": "REJECTED", "why": "ARCHETYPE_INVALID"}]
    assert [a["model"] for a in err.details["attempts"]] == chain
    assert "every model" not in str(err) and "SECRET" not in json.dumps(err.to_body())
    assert arch.ran == []


def _config_of(agent, model):
    agent.model_name = model
    run(agent, {model: stop(plan_json())})
    config = agent.genai_client.calls[0]["config"]
    assert config.response_schema is ArchitecturePlanDAG
    return json.loads(dump_config(config.model_copy(update={"response_schema": None})))


def test_the_requests_are_pinned(arch):
    common = {"system_instruction": "SYS", "response_mime_type": "application/json",
              "automatic_function_calling": {"disable": True, "maximum_remote_calls": 10}}
    assert _config_of(arch, NEON) == {**common, "max_output_tokens": 20480,
                                      "thinking_config": {"thinking_level": "LOW"}}
    assert _config_of(arch, FLASH) == {**common, "max_output_tokens": 16384, "temperature": 0.1}


@pytest.mark.parametrize("answer, reason, error", [
    (RuntimeError("model down"), "ARCHITECT_NO_MODEL_RESPONSE", GateUnavailableError),
    (sdk_response(text=None, finish=None, candidates=False), "ARCHITECT_RATE_LIMITED", ah.ArchitectRateLimitedError),
    (stop("{not json"), "ARCHITECT_TOPOLOGY_INVALID", ah.TopologyInvalidError),
    (stop(plan_json(compute_archetype="k8s")), "ARCHITECT_COMPUTE_ARCHETYPE_INVALID", ah.ArchitectOutputInvalidError),
    (_RateLimited("429 quota"), "ARCHITECT_RATE_LIMITED", ah.ArchitectRateLimitedError),
], ids=["errors", "nothing at all", "unparseable", "off-enum", "rate limited"])
def test_ends_without_a_cut_off_are_unchanged(arch, answer, reason, error):
    with pytest.raises(error) as ei:
        run(arch, {m: answer for m in CHAIN})
    assert ei.value.reason == reason and not isinstance(ei.value, ModelOutputTruncatedError)


def test_the_name_of_the_finish_reason_decides_like_the_text_check_it_replaces():
    for member in types.FinishReason:
        response = SimpleNamespace(candidates=[SimpleNamespace(finish_reason=member)])
        assert llm_cutoff.is_cut_off(response) is ("MAX_TOKENS" in str(member).upper())


@pytest.mark.parametrize("finish", ["SAFETY", "RECITATION", None])
def test_only_a_finished_plan_is_read(arch, finish):
    unfinished = sdk_response(text=plan_json("unfinished"), finish=finish)
    res = run(arch, {**{m: unfinished for m in CHAIN}, HYDROGEN: stop(plan_json("whole"))})
    assert res.architecture_plan.summary == "whole" and arch.genai_client.asked == [NEON, HYDROGEN]
    with pytest.raises(ah.TopologyInvalidError):   # the models answered, unusably: not an outage
        run(arch, {m: unfinished for m in CHAIN})


def test_the_older_sdk_path_reads_the_finish_reason_too(arch):
    arch.genai_client, arch.model = None, MagicMock()
    arch.model.generate_content.return_value = proto(plan_json(), ProtoFinish.MAX_TOKENS)
    err = stopped(arch)
    attempt, = err.details["attempts"]
    assert attempt["cap_sent"] is None and attempt["thinking_level"] is None
    assert "no output bound sent" in str(err) and "no setting can help" in str(err) and arch.ran == []
    arch.model.generate_content.return_value = proto(plan_json("older"), ProtoFinish.STOP)
    assert run(arch).architecture_plan.summary == "older"
    arch.model.generate_content.return_value = proto(plan_json("blocked"), ProtoFinish.SAFETY)
    with pytest.raises(ah.TopologyInvalidError):
        run(arch)


# ------------------------------------------------------------------------------------------------ the inner plan calls
def test_a_cut_off_remediation_turn_stops_the_stage_without_a_second_review(arch):
    from architect_agent.consensus_engine import DualArchitectConsensusEngine
    finding = {"category": "SPEC_COVERAGE", "severity": "CRITICAL", "description": "missing queue",
               "recommended_remediation": "add it"}
    review = {"soundness_score": 0.4, "has_critical_findings": True, "findings": [finding], "gauntlet_checks": [],
              "verdict_summary": "v"}
    plans = iter([stop(plan_json())])
    schemas = []

    class Client(Genai):
        def generate_content(self, *, model, contents, config):
            schema = config["response_schema"] if isinstance(config, dict) else config.response_schema
            schemas.append(getattr(schema, "__name__", str(schema)))
            if schema is ArchitecturePlanDAG:
                return next(plans, cut(plan_json()))
            return stop(review)
    arch.genai_client = Client({})
    arch.consensus_engine = DualArchitectConsensusEngine(genai_client=arch.genai_client, model_name=NEON)
    err = stopped(arch, spec_text="Build a shop")
    assert err.details["site"] == "architect.decompose"
    assert schemas == ["ArchitecturePlanDAG", "ArchitecturalCritique"] + ["ArchitecturePlanDAG"] * 4
    trace, = arch.db.trace()   # written once, by the outer call, with the draft it kept
    assert trace["topology_error"]["reason"] == "MODEL_OUTPUT_TRUNCATED"


@pytest.mark.parametrize("mode", ["STRIP", "FAIL"])
def test_a_cut_off_plan_contract_re_plan_keeps_its_configured_end(contract_architect, monkeypatch, mode):  # noqa: F811
    h, agent, rec = contract_architect
    monkeypatch.setattr(plan_contract, "PLAN_CONTRACT_ON_EXHAUSTION", mode)
    answers = iter([stop(DOCKER_DRAFT)])
    agent.genai_client = SimpleNamespace(models=SimpleNamespace(
        generate_content=lambda **kw: next(answers, cut(plan_json()))))
    if mode == "STRIP":
        res = run(agent, vcs_kind="GITHUB")
        record = rec.gates[0]["result"].record
        assert (record["outcome"], record["stopped"]) == ("STRIPPED", "REPLAN_MODEL_UNAVAILABLE")
        assert record["turns"][0]["unavailable"]["reason"] == "MODEL_OUTPUT_TRUNCATED"
        assert "apps/api/Dockerfile" not in res.architecture_plan.model_dump_json(include={"code_tasks"})
    else:
        assert stopped(agent, vcs_kind="GITHUB").details["site"] == "architect.decompose"
        assert len(rec.traces) == 1 and rec.traces[0]["plan_contract"]["outcome"] == "INTERRUPTED"
        assert rec.traces[0]["topology_error"]["reason"] == "MODEL_OUTPUT_TRUNCATED"


@pytest.mark.parametrize("cut_off", [True, False], ids=["cut off", "rate limited"])
def test_the_plan_contract_gate_records_a_cut_off_like_the_other_stops(arch, monkeypatch, cut_off):
    """FAIL mode: the typed failure is in the stage trace and no consensus verdict stays; another outage is unchanged."""
    from google.cloud.firestore_v1.transforms import DELETE_FIELD
    err = (ModelOutputTruncatedError(site="architect.decompose", stage="architect", settings_role="Architect",
                                     attempts=[], product_id="shop", trace_id="tr-1")
           if cut_off else GateUnavailableError("busy", reason="ARCHITECT_RATE_LIMITED"))
    err.plan_contract_record = {"outcome": "INTERRUPTED"}

    def gate(*a, **kw):
        raise err
    monkeypatch.setattr(ah, "gate_plan_contract", gate)
    arch.genai_client, verdict = None, {"consensus_status": "CONSENSUS_VERIFIED"}
    with pytest.raises(GateUnavailableError) as ei:
        arch._gate_plan_contract("the draft", None, False, verdict, vcs_kind="GITHUB", trace="tr-1", prod="shop",
                                 ctx=None, spec_text="s", now_iso="now")
    assert ei.value is err
    trace, = arch.db.trace()
    assert (trace["agent_output"], trace["plan_contract"]) == ("the draft", {"outcome": "INTERRUPTED"})
    if cut_off:
        assert trace["topology_error"]["reason"] == "MODEL_OUTPUT_TRUNCATED"
        assert trace["architect_consensus"] is DELETE_FIELD and arch.db.consensus() == [DELETE_FIELD]
    else:
        assert trace["topology_error"] is DELETE_FIELD
        assert trace["architect_consensus"] == verdict and arch.db.consensus() == [verdict]


# ================================================================================================ the domain map
CHUNK = {"domain_title": "Payments", "content": "## Payments\nStripe."}
SUB_PLAN = {"domain": "Payments", "services": ["pay"], "requires_vpc": False, "cloud_apis": [], "shared_contracts": {},
            "infra_tasks": [], "code_tasks": []}
LARGE_SPEC = "\n".join(f"# Domain {i}\n" + ("detail line for this domain.\n" * 700) for i in range(3))


def mapper(answer, model=NEON):
    fake = Genai({model: answer})
    return sd.ChunkedSpecDecomposer(genai_client=fake, model_name=model), fake


@pytest.mark.parametrize("text", ['{"domain": "Payments", "serv', json.dumps(SUB_PLAN), None],
                         ids=["partial", "complete", "empty"])
def test_a_cut_off_domain_stops_before_the_next_domain_is_asked(monkeypatch, text):
    d, fake = mapper(cut(text))
    monkeypatch.setattr(d, "_fallback_domain_subplan", lambda *a: pytest.fail("a cut-off is not a generic sub-plan"))
    with pytest.raises(ModelOutputTruncatedError) as ei:
        d.decompose_large_specification(LARGE_SPEC, "shop", trace_id="tr-1")
    err = ei.value
    attempt, = err.details["attempts"]
    assert (err.stage, err.details["site"], err.details["trace_id"]) == ("architect", "architect.domain_map", "tr-1")
    assert attempt == {"model": NEON, **NUMBERS, "cap_sent": None, "thinking_level": "LOW", "limit_raises_cap": False,
                       "domain": attempt["domain"]}
    assert attempt["domain"] == d.split_spec_into_domains(LARGE_SPEC)[0]["domain_title"]
    assert "no output bound sent" in str(err) and "use another model or a shorter input" in str(err)   # LOW was sent
    assert len(fake.calls) == 1


def test_a_long_domain_title_is_shortened_in_the_record():
    d, _fake = mapper(cut())
    with pytest.raises(ModelOutputTruncatedError) as ei:
        d.map_domain_subplan({**CHUNK, "domain_title": "P" * 5000}, "shop", "Summary")
    assert ei.value.details["attempts"][0]["domain"] == "P" * 120


def test_a_domain_cut_off_on_a_budget_model_names_no_setting():
    d, _fake = mapper(cut(), model=FLASH)
    with pytest.raises(ModelOutputTruncatedError) as ei:
        d.map_domain_subplan(CHUNK, "shop", "Summary")
    assert "no setting can help" in str(ei.value) and "Thinking Levels" not in str(ei.value)


def test_the_architect_stops_on_a_cut_off_domain_without_a_single_turn_plan(arch):
    arch.spec_decomposer, fake = mapper(cut("{}"))
    err = stopped(arch, {}, spec_text=LARGE_SPEC + "\nCloud SQL")
    assert err.details["site"] == "architect.domain_map" and err.details["trace_id"] == "tr-1"
    assert len(fake.calls) == 1 and arch.genai_client.calls == [] and arch.ran == []
    trace, = arch.db.trace()
    assert trace["topology_error"]["reason"] == "MODEL_OUTPUT_TRUNCATED"


def test_a_domain_cut_off_is_read_by_the_name_of_its_finish_reason():
    d, _fake = mapper(proto(json.dumps(SUB_PLAN), ProtoFinish.MAX_TOKENS))
    with pytest.raises(ModelOutputTruncatedError):
        d.map_domain_subplan(CHUNK, "shop", "Summary")


def test_a_finished_domain_answer_is_read_as_before():
    d, fake = mapper(stop(SUB_PLAN))
    assert d.map_domain_subplan(CHUNK, "shop", "Summary") == SUB_PLAN
    assert json.loads(dump_config(fake.calls[0]["config"])) == {
        "response_mime_type": "application/json", "thinking_config": {"thinking_level": "LOW"}}
    generic = d._fallback_domain_subplan("Payments", "shop")
    assert mapper(stop("{not json"))[0].map_domain_subplan(CHUNK, "shop", "Summary") == generic
    assert mapper(stop(""))[0].map_domain_subplan(CHUNK, "shop", "Summary") == {}
    assert mapper(RuntimeError("503"))[0].map_domain_subplan(CHUNK, "shop", "Summary") == generic
    assert sd.ChunkedSpecDecomposer(genai_client=None).map_domain_subplan(CHUNK, "shop", "Summary") == generic


@pytest.mark.parametrize("finish, text", [("SAFETY", json.dumps(SUB_PLAN)), ("RECITATION", None), (None, "{}")])
def test_an_unfinished_domain_answer_becomes_the_generic_sub_plan(finish, text):
    d, _fake = mapper(sdk_response(text=text, finish=finish))
    assert d.map_domain_subplan(CHUNK, "shop", "Summary") == d._fallback_domain_subplan("Payments", "shop")


# ================================================================================================ the rewriter
CONFLICT = "Folder enforces constraints/compute.vmExternalIpAccess. Public IPs on VMs are prohibited."
REWRITE = "# Rewritten plan\n" + "Private VMs behind Cloud NAT. " * 6


def rewriter(monkeypatch, script):
    monkeypatch.setattr(ch, "get_model_cascade_for_agent", lambda *a, **kw: list(CHAIN))
    agent = ch.ComplianceAgentHandler()
    agent.genai_client = Genai(script) if script is not None else None
    agent.model_name = NEON
    return agent


def rewrite(agent, **kw):
    return agent.remediate_conflicts([CONFLICT], "# Plan\nA VM with a public IP.", [], {}, trace_id="tr-1", **kw)


def rewrite_stopped(agent):
    with pytest.raises(ModelOutputTruncatedError) as ei:
        rewrite(agent, product_id="shop")
    err = ei.value
    assert (err.reason, err.stage, err.http_status) == ("MODEL_OUTPUT_TRUNCATED", "compliance", 502)
    assert err.details["site"] == "compliance.rewriter"
    assert (err.details["product_id"], err.details["trace_id"]) == ("shop", "tr-1")
    return err


def test_every_rewrite_cut_off_stops_the_compliance_stage(monkeypatch):
    err = rewrite_stopped(rewriter(monkeypatch, {m: cut(REWRITE) for m in CHAIN}))
    assert [(a["model"], a["cap_sent"], a["thinking_level"], a["limit_raises_cap"])
            for a in err.details["attempts"]] == [
        (NEON, None, "LOW", False), (HYDROGEN, None, "LOW", False), (FLASH, None, None, False),
        (CARBON, None, "LOW", False)]
    assert "no output bound sent" in str(err) and "use another model or a shorter input" in str(err)   # LOW was sent


@pytest.mark.parametrize("finish", ["MAX_TOKENS", "RECITATION"])
def test_a_finished_rewrite_by_the_next_model_is_used(monkeypatch, finish):
    unfinished = sdk_response(text="# Unfinished\n" + "x" * 200, finish=finish)
    agent = rewriter(monkeypatch, {NEON: unfinished, HYDROGEN: stop(REWRITE)})
    plan, _dag = rewrite(agent)
    assert agent.genai_client.asked == [NEON, HYDROGEN]
    assert plan == REWRITE.strip() == rewrite(rewriter(monkeypatch, {NEON: stop(REWRITE)}))[0]


def test_a_rewrite_cut_off_among_other_failures_lists_each_one(monkeypatch):
    err = rewrite_stopped(rewriter(monkeypatch, {
        NEON: cut(REWRITE), HYDROGEN: RuntimeError("down"), FLASH: stop("twenty characters ok"),
        CARBON: sdk_response(text=REWRITE, finish="SAFETY")}))
    assert err.details["attempts"][1:] == [
        {"model": HYDROGEN, "outcome": "ERROR", "error_type": "RuntimeError", "transient": False},
        {"model": FLASH, "outcome": "REJECTED", "why": "SHORT_TEXT"},
        {"model": CARBON, "outcome": "NO_ANSWER", "finish_reason": "SAFETY"}]


def test_the_rewriter_request_is_pinned(monkeypatch):
    agent = rewriter(monkeypatch, {NEON: stop(REWRITE)})
    rewrite(agent)
    config = json.loads(dump_config(agent.genai_client.calls[0]["config"]))
    assert config.pop("system_instruction")
    assert config == {"thinking_config": {"thinking_level": "LOW"}}


@pytest.mark.parametrize("answer", [
    RuntimeError("down"), stop("short"), sdk_response(text=REWRITE, finish="SAFETY"),
    sdk_response(text=REWRITE, finish="RECITATION"), sdk_response(text=REWRITE, finish=None)],
    ids=["errors", "short", "SAFETY", "RECITATION", "no finish reason"])
def test_without_a_cut_off_the_deterministic_remediation_runs(monkeypatch, answer):
    plan, dag = rewrite(rewriter(monkeypatch, {m: answer for m in CHAIN}))
    assert plan.startswith("# Plan\nA VM with a public IP.") and "Tier 3 Compliance Safety Remediation" in plan
    assert [t["step_id"] for t in dag] == ["STEP-01B-VPC-NAT"]


def test_the_older_sdk_rewriter_reads_the_finish_reason_too(monkeypatch):
    agent = rewriter(monkeypatch, None)
    agent.model = MagicMock()
    agent.model.generate_content.return_value = proto(REWRITE, ProtoFinish.MAX_TOKENS)
    attempt, = rewrite_stopped(agent).details["attempts"]
    assert attempt["cap_sent"] is None and agent.model.generate_content.call_count == 1
    agent.model.generate_content.return_value = proto(REWRITE, ProtoFinish.SAFETY)
    assert rewrite(agent)[0].startswith("# Plan\nA VM with a public IP.")
    agent.model.generate_content.return_value = proto(REWRITE, ProtoFinish.STOP)
    assert rewrite(agent)[0] == REWRITE.strip()


def test_the_compliance_route_answers_502_and_records_the_failed_stage(monkeypatch):
    from fastapi.testclient import TestClient
    gw = load_gateway(monkeypatch, "compliance_cutoff_gw_main")
    import compliance_agent.handler as handler_module
    real_init = handler_module.ComplianceAgentHandler.__init__

    def with_client(self, *a, **kw):
        real_init(self, *a, **kw)
        self.genai_client, self.model_name = Genai({m: cut(REWRITE) for m in CHAIN}), NEON
    cls = handler_module.ComplianceAgentHandler
    monkeypatch.setattr(handler_module, "get_model_cascade_for_agent", lambda *a, **kw: list(CHAIN))
    monkeypatch.setattr(cls, "__init__", with_client)
    monkeypatch.setattr(cls, "_fetch_compliance_decision", lambda self, **kw: {"profile": "STANDARD"})
    monkeypatch.setattr(cls, "_access_advisories", lambda self, *a, **kw: ([], None))
    monkeypatch.setenv("COMPLIANCE_SERVER_URL", "http://compliance.invalid")
    monkeypatch.setattr(gw, "_resolve_compliance_selection", lambda *a, **kw: (None, None))
    db = _TraceDB()
    monkeypatch.setattr(gw, "db", db)
    r = TestClient(gw.app).post("/agent/compliance/audit", json={
        "product_id": "shop", "trace_id": "tr-1", "spec_text": "a shop", "task_dag": [],
        "plan_markdown": "# Plan\nUses the default network.", "policy_matrix": {"disallow_default_network": True}})
    assert r.status_code == 502, r.text
    body = r.json()
    assert (body["error_class"], body["reason"], body["stage"]) == (
        "GATE_UNAVAILABLE", "MODEL_OUTPUT_TRUNCATED", "compliance")
    failed = [d["stages"]["compliance"] for p, d, _m in db.writes
              if p == "pipeline_executions/tr-1" and "compliance" in d.get("stages", {})]
    assert [(s["status"], s["error_class"]) for s in failed if s["status"] == "FAILED"] == [
        ("FAILED", "GATE_UNAVAILABLE")]
