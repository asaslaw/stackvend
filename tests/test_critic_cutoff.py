"""The red-team critic: an answer cut off at its output limit is never a review, and a normal answer is used as before.

The critic is a review gate. Only an answer that finished normally is read. When no model gives one and at least one
was cut off, the architect stage stops with a typed error that lists every model tried, the numbers and the setting
that can help. Hermetic: fake genai client, in-memory Firestore stand-ins, no network.
"""
import hermetic_guard  # noqa: F401  (must stay the first import: tests/hermetic_guard.py)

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

import stage_deadline as sdm  # noqa: E402
from architect_agent import red_team_critic as rtc  # noqa: E402
from architect_agent.consensus_engine import DualArchitectConsensusEngine  # noqa: E402
from architect_agent.schemas import ArchitecturePlan  # noqa: E402
from argon_flash_capture import dump_config  # noqa: E402
from fd4f_support import sdk_response  # noqa: E402
from llm_cutoff import ModelOutputTruncatedError  # noqa: E402

NEON, HYDROGEN, CARBON, FLASH = "gemini-4-neon", "gemini-4-hydrogen", "gemini-4-carbon", "gemini-3.8-flash"
CHAIN = [NEON, HYDROGEN, CARBON, FLASH]
USAGE = {"prompt_token_count": 20, "candidates_token_count": 300, "thoughts_token_count": 16000,
         "total_token_count": 16320}
CRITIQUE = {"soundness_score": 0.9, "has_critical_findings": False, "findings": [],
            "gauntlet_checks": [{"invariant_name": "DAG Topology & Cycles", "status": "PASSED", "details": "by the model"}],
            "verdict_summary": "Reviewed by the model."}


class Genai:
    """A genai client that answers each call from `script[model]` (a response, or an exception to raise)."""

    def __init__(self, script):
        self.script, self.calls = script, []
        self.models = self

    def generate_content(self, *, model, contents, config):
        self.calls.append({"model": model, "contents": contents, "config": config})
        outcome = self.script[model]
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    @property
    def asked(self):
        return [c["model"] for c in self.calls]


def stop(payload):
    return sdk_response(text=payload if isinstance(payload, str) else json.dumps(payload))


def cut(text=json.dumps(CRITIQUE)):
    return sdk_response(text=text, finish="MAX_TOKENS", usage=USAGE)


def use_settings(monkeypatch, **models):
    """The platform settings with these `models` fields, served from the settings cache."""
    import shared.settings as S
    ps = S.platform_settings_from_stored({"models": models}) if models else S.PlatformSettings()
    monkeypatch.setattr(S, "_SETTINGS_CACHE", ps)
    monkeypatch.setattr(S, "_LAST_FETCH_TIME", float("inf"))
    monkeypatch.setattr(S, "get_platform_settings", lambda *a, **kw: ps)


@pytest.fixture(autouse=True)
def _defaults(monkeypatch):
    for k in ("PROJECT_ID", "GOOGLE_CLOUD_PROJECT", "GCP_PROJECT"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr("google.cloud.firestore.Client", MagicMock(side_effect=RuntimeError("no Firestore in tests")))
    monkeypatch.setattr(rtc, "get_model_cascade_for_agent", lambda *a, **kw: list(CHAIN))
    use_settings(monkeypatch)


def critic_for(script):
    fake = Genai(script)
    return rtc.RedTeamCritic(genai_client=fake, model_name=NEON), fake


def audit(critic):
    return critic.audit_plan(plan=ArchitecturePlan(product_id="shop"), spec_text="Build a shop", trace_id="tr-1")


# ------------------------------------------------------------------------------------------------ unchanged: literals
def test_the_request_of_a_level_family_model_is_pinned(monkeypatch):
    critic, fake = critic_for({NEON: stop(CRITIQUE)})
    audit(critic)
    cfg = json.loads(dump_config(fake.calls[0]["config"]))
    system = cfg.pop("system_instruction")
    assert system.startswith("You are") or "RED-TEAM" in system.upper()
    assert cfg == {"__dict__": True, "response_mime_type": "application/json",
                   "response_schema": "ArchitecturalCritique", "max_output_tokens": 20480,
                   "thinking_config": {"thinking_level": "LOW"}}
    assert "Build a shop" in fake.calls[0]["contents"]
    # in the last seconds of a stage the request also carries the transport timeout, and nothing else changes
    monkeypatch.setattr(sdm, "llm_call_timeout_ms", lambda: 90000)
    critic, fake = critic_for({NEON: stop(CRITIQUE)})
    audit(critic)
    assert fake.calls[0]["config"]["http_options"].timeout == 90000
    assert fake.calls[0]["config"]["max_output_tokens"] == 20480


def test_one_normal_answer_is_the_review():
    critic, fake = critic_for({NEON: stop(CRITIQUE)})
    out = audit(critic)
    assert fake.asked == [NEON] and critic.last_audit_used_llm is True
    assert out.model_dump(mode="json") == CRITIQUE


# ------------------------------------------------------------------------------------------------ a cut-off answer
def _cut_attempt(model, cap, level, raises_cap):
    return {"model": model, "outcome": "TRUNCATED", "finish_reason": "MAX_TOKENS", "cap_sent": cap,
            "thoughts_tokens": 16000, "answer_tokens": 300, "prompt_tokens": 20, "thinking_level": level,
            "limit_raises_cap": raises_cap}


@pytest.mark.parametrize("text", [json.dumps(CRITIQUE), None], ids=["complete critique as text", "no answer part"])
def test_every_model_cut_off_stops_the_stage_and_lists_the_numbers(text):
    critic, fake = critic_for({m: cut(text) for m in CHAIN})
    with pytest.raises(ModelOutputTruncatedError) as ei:
        audit(critic)
    err = ei.value
    assert fake.asked == CHAIN and critic.last_audit_used_llm is False
    assert err.reason == "MODEL_OUTPUT_TRUNCATED" and err.stage == "architect" and err.http_status == 502
    assert err.details["site"] == "red_team_critic"
    assert (err.details["product_id"], err.details["trace_id"]) == ("shop", "tr-1")
    assert err.details["attempts"] == [_cut_attempt(NEON, 20480, "LOW", True),
                                       _cut_attempt(HYDROGEN, 20480, "LOW", True),
                                       _cut_attempt(CARBON, 20480, "LOW", True),
                                       _cut_attempt(FLASH, 16384, None, True)]
    assert critic.audit_records == [{"answered_model": None, "attempts": err.details["attempts"]}]
    flash = str(err).split(f"{FLASH}: ")[1]
    assert flash.endswith("raise Architect Token Limit (Override)") and "Thinking Levels" not in flash


def test_the_remedy_at_the_high_level_and_at_the_highest_token_limit(monkeypatch):
    use_settings(monkeypatch, thinking_levels={"architect": "HIGH"})
    critic, _fake = critic_for({m: cut() for m in CHAIN})
    with pytest.raises(ModelOutputTruncatedError) as ei:
        audit(critic)
    assert ei.value.details["attempts"][:3] == [_cut_attempt(m, 32768, "HIGH", False) for m in CHAIN[:3]]
    neon = str(ei.value).split("; gemini-4-hydrogen")[0]
    assert neon.endswith("lower Thinking Levels > Architect") and "Token Limit" not in neon

    use_settings(monkeypatch, architect_max_output_tokens=65536)
    critic, _fake = critic_for({m: cut() for m in CHAIN})
    with pytest.raises(ModelOutputTruncatedError) as ei:
        audit(critic)
    assert ei.value.details["attempts"][3] == _cut_attempt(FLASH, 65536, None, False)
    assert str(ei.value).endswith("no setting can help (the model's own output limit)")


def test_a_cut_off_among_other_failures_stops_the_stage_without_any_model_text():
    marker = "MARKER-7f3a"
    critic, fake = critic_for({NEON: cut(), HYDROGEN: RuntimeError(marker),
                               CARBON: stop({"soundness_score": 95, "verdict_summary": marker}),
                               FLASH: sdk_response(text=json.dumps(CRITIQUE), finish="SAFETY")})
    with pytest.raises(ModelOutputTruncatedError) as ei:
        audit(critic)
    assert fake.asked == CHAIN
    assert ei.value.details["attempts"] == [
        _cut_attempt(NEON, 20480, "LOW", True),
        {"model": HYDROGEN, "outcome": "ERROR", "error_type": "RuntimeError"},
        {"model": CARBON, "outcome": "ERROR", "error_type": "ValidationError"},
        {"model": FLASH, "outcome": "NO_ANSWER", "finish_reason": "SAFETY"}]
    assert marker not in str(ei.value) and marker not in json.dumps(ei.value.to_body())


def test_a_review_by_the_next_model_is_used_and_recorded():
    critic, fake = critic_for({NEON: cut(), HYDROGEN: stop(CRITIQUE)})
    out = audit(critic)
    assert out.model_dump(mode="json") == CRITIQUE and critic.last_audit_used_llm is True
    assert fake.asked == [NEON, HYDROGEN]
    assert critic.audit_records[-1] == {"answered_model": HYDROGEN, "attempts": [
        _cut_attempt(NEON, 20480, "LOW", True), {"model": HYDROGEN, "outcome": "OK"}]}


def test_losing_the_remedy_facts_never_loses_the_cut_off(monkeypatch):
    monkeypatch.setattr(rtc, "_limit_max", MagicMock(side_effect=KeyError("gone")))
    critic, _fake = critic_for({m: cut() for m in CHAIN})
    with pytest.raises(ModelOutputTruncatedError) as ei:
        audit(critic)
    assert ei.value.details["attempts"][0] == _cut_attempt(NEON, 20480, "LOW", None)   # None: unknown
    assert {a["outcome"] for a in ei.value.details["attempts"]} == {"TRUNCATED"}
    for text in (str(ei.value), ei.value.to_body()["summary"]):   # unknown is not "none can"
        assert "4 of 4 model attempt(s) cut off" in text and "it is unknown whether a setting can help" in text
        assert "no setting can help" not in text and "Token Limit" not in text


# ------------------------------------------------------------------------------------------------ unchanged ends
@pytest.mark.parametrize("outcome", [RuntimeError("503"), "not json", "blocked"])
def test_without_a_cut_off_the_deterministic_critique_is_returned_as_before(outcome):
    answer = (sdk_response(text=None, finish="SAFETY") if outcome == "blocked"
              else stop(outcome) if isinstance(outcome, str) else outcome)
    critic, fake = critic_for({m: answer for m in CHAIN})
    out = audit(critic)
    assert fake.asked == CHAIN and critic.last_audit_used_llm is False
    assert out.verdict_summary == "Plan passed deterministic topological validation (offline mode)."
    assert [c.status for c in out.gauntlet_checks] == ["PASSED"] + ["WARNING"] * 4
    assert critic.audit_records[-1]["answered_model"] is None


@pytest.mark.parametrize("finish", ["RECITATION", "FINISH_REASON_UNSPECIFIED", None])
def test_only_an_answer_that_finished_normally_is_read(finish):
    critic, _fake = critic_for({m: sdk_response(text=json.dumps(CRITIQUE), finish=finish) for m in CHAIN})
    out = audit(critic)
    assert critic.last_audit_used_llm is False and out.verdict_summary != CRITIQUE["verdict_summary"]
    assert {(a["outcome"], a["finish_reason"]) for a in critic.audit_records[-1]["attempts"]} == {("NO_ANSWER", finish)}


def test_a_finished_but_empty_answer_is_not_a_review():
    empty = sdk_response(text=None, finish="STOP")
    critic, fake = critic_for({m: empty for m in CHAIN})
    out = audit(critic)
    assert fake.asked == CHAIN and critic.last_audit_used_llm is False
    assert out.verdict_summary == "Plan passed deterministic topological validation (offline mode)."
    assert critic.audit_records[-1]["attempts"] == [
        {"model": m, "outcome": "NO_ANSWER", "finish_reason": "STOP"} for m in CHAIN]
    critic, _fake = critic_for({NEON: cut(), **{m: empty for m in CHAIN[1:]}})   # next to a cut-off: the typed stop
    with pytest.raises(ModelOutputTruncatedError) as ei:
        audit(critic)
    assert [a["outcome"] for a in ei.value.details["attempts"]] == ["TRUNCATED"] + ["NO_ANSWER"] * 3


def test_a_stage_stop_still_passes_through():
    critic, fake = critic_for({m: cut() for m in CHAIN})
    sd = sdm.StageDeadline(sdm.budget_for("architect", sdm.StageMode.SYNC), trace_id="tr-1", product_id="shop")
    sd.abandon("SUPERSEDED", "a newer job owns this stage", quiet=True)
    token = sdm._CURRENT.set(sd)
    try:
        with pytest.raises(sdm.StageAbandonedError):
            audit(critic)
    finally:
        sdm._CURRENT.reset(token)
    assert fake.calls == []


# ------------------------------------------------------------------------------------------------ consensus
def _reconcile(critic, architect, plan=None):
    engine = DualArchitectConsensusEngine(critic=critic, genai_client=critic.genai_client, model_name=NEON)
    return engine.evaluate_and_reconcile(plan=plan or ArchitecturePlan(product_id="shop"), spec_text="Build a shop",
                                         architect_agent=architect, product_id="shop", trace_id="tr-1")


def test_consensus_gives_no_verdict_when_the_critic_is_cut_off():
    critic, fake = critic_for({m: cut() for m in CHAIN})
    with pytest.raises(ModelOutputTruncatedError):
        _reconcile(critic, SimpleNamespace(genai_client=fake))


def test_a_cut_off_re_audit_is_not_a_failed_remediation():
    finding = {"category": "SPEC_COVERAGE", "severity": "CRITICAL", "description": "missing queue",
               "recommended_remediation": "add it"}
    first, fake = critic_for({NEON: stop({**CRITIQUE, "has_critical_findings": True, "findings": [finding]})})

    def decompose(**_kw):   # the remediation turn ran; from now on every critic answer is cut off
        fake.script = {m: cut() for m in CHAIN}
        return SimpleNamespace(architecture_plan=ArchitecturePlan(product_id="shop"))
    first.audit_records = [{"answered_model": "an earlier consensus", "attempts": []}]
    with pytest.raises(ModelOutputTruncatedError) as ei:
        _reconcile(first, SimpleNamespace(genai_client=fake, decompose=decompose))
    assert ei.value.details["site"] == "red_team_critic"
    assert [r["answered_model"] for r in first.audit_records] == [NEON, None]   # this consensus only


# ------------------------------------------------------------------------------------------------ the architect stage
CONSENSUS_PATH = "stages.architect.details.architect_consensus"


class _TraceDB:
    """Records every set(): (document path, payload, merge)."""

    def __init__(self, refuse=lambda path, merge: False):
        self.writes, self.refuse = [], refuse

    def _set(self, path, data, merge):
        if self.refuse(path, merge):
            raise RuntimeError("firestore write refused")
        self.writes.append((path, data, merge))

    def collection(self, name, prefix=""):
        def document(doc_id):
            path = f"{prefix}{name}/{doc_id}"
            doc = SimpleNamespace(set=lambda data, merge=False: self._set(path, data, merge),
                                  collection=lambda sub: self.collection(sub, prefix=f"{path}/"))
            if path == "workloads/shop":   # as intake writes it: the architect reads the stored access mode (P10-FD281)
                doc.get = lambda: SimpleNamespace(exists=True, to_dict=lambda: {"product_id": "shop"})
            return doc
        return SimpleNamespace(document=document)

    def trace(self):
        return [d for p, d, _m in self.writes if p == "pipeline_executions/tr-1/stage_traces/architect"]

    def consensus(self):
        return [d["stages"]["architect"]["details"]["architect_consensus"]
                for p, d, m in self.writes if p == "pipeline_executions/tr-1" and m == [CONSENSUS_PATH]]


PLAN_JSON = json.dumps({
    "product_id": "shop", "summary": "s", "architecture_overview": "o", "infra_tasks": [], "code_tasks": [],
    "target_compute_services": ["api"], "compute_archetype": "cloudrun", "iac_engine": "tofu",
    "service_topology": {"services": [{"name": "api", "kind": "cloudrun"}], "primary_service": "api", "edges": [],
                         "resources": []}})


@pytest.fixture()
def architect(monkeypatch):
    for k in ("GEMINI_API_KEY", "GOOGLE_API_KEY", "K_SERVICE"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("ENABLE_DUAL_ARCHITECT_CONSENSUS", "true")
    monkeypatch.setitem(sys.modules, "vertexai", None)
    from architect_agent import handler as h
    monkeypatch.setattr(h.ArchitectAgent, "persist_build_plan_to_firestore", lambda self, *a, **kw: True)
    monkeypatch.setattr(h.ArchitectAgent, "persist_implementation_plan_to_firestore", lambda self, *a, **kw: True)
    monkeypatch.setattr(h, "get_model_cascade_for_agent", lambda *a, **kw: ["model-a"])
    monkeypatch.setattr(h, "build_architect_system_prompt", lambda **kw: "SYS")
    agent = h.ArchitectAgent(project_id="")
    agent.project_id, agent.db = "p", _TraceDB()
    agent.model_name, agent.model, agent.spec_decomposer = "model-a", None, None
    return agent


def _run_architect(agent, critic_answer):
    agent.genai_client = Genai({"model-a": stop(PLAN_JSON), **{m: critic_answer for m in CHAIN}})
    if getattr(agent.consensus_engine, "critic", None) is not None:
        agent.consensus_engine.critic.model_name = NEON
    return agent.decompose(spec_text="Build a shop", product_id="shop", trace_id="tr-1")


def test_the_architect_stage_stops_and_keeps_the_evidence(architect):
    from google.cloud.firestore_v1.transforms import DELETE_FIELD
    with pytest.raises(ModelOutputTruncatedError):
        _run_architect(architect, cut())
    trace, = architect.db.trace()
    assert trace["topology_error"]["reason"] == "MODEL_OUTPUT_TRUNCATED"
    (audit_record,) = trace["critic_audits"]
    assert audit_record["answered_model"] is None and len(audit_record["attempts"]) == 4
    assert architect.db.consensus() == [DELETE_FIELD]   # an earlier cycle's verdict does not stay
    assert not any("architect_compute_intent" in d for _p, d, _m in architect.db.writes)   # nothing after the critic


def test_a_failed_stage_trace_does_not_keep_an_earlier_verdict(architect):
    from google.cloud.firestore_v1.transforms import DELETE_FIELD
    architect.db = _TraceDB(refuse=lambda path, merge: "/stage_traces/" in path)
    with pytest.raises(ModelOutputTruncatedError) as ei:
        _run_architect(architect, cut())
    assert architect.db.trace() == [] and architect.db.consensus() == [DELETE_FIELD]
    assert "consensus_clear" not in ei.value.details


def test_a_verdict_that_could_not_be_cleared_is_reported(architect, caplog):
    architect.db = _TraceDB(refuse=lambda path, merge: merge == [CONSENSUS_PATH])
    with caplog.at_level("ERROR"), pytest.raises(ModelOutputTruncatedError) as ei:
        _run_architect(architect, cut())
    reason = {"code": "ARCHITECT_CONSENSUS_CLEAR_FAILED", "error_type": "RuntimeError"}
    assert ei.value.to_body()["details"]["consensus_clear"] == reason
    trace, = architect.db.trace()   # the trace is still written and says it too
    assert trace["topology_error"]["details"]["consensus_clear"] == reason
    assert any("ARCHITECT_CONSENSUS_CLEAR_FAILED" in r.getMessage() for r in caplog.records)


def test_a_normal_architect_stage_records_which_model_reviewed(architect):
    res = _run_architect(architect, stop(CRITIQUE))
    assert res.consensus_telemetry.consensus_status == "CONSENSUS_VERIFIED"
    trace = architect.db.trace()[-1]
    assert trace["critic_audits"] == [{"answered_model": NEON, "attempts": [{"model": NEON, "outcome": "OK"}]}]
    assert [c["consensus_status"] for c in architect.db.consensus()] == ["CONSENSUS_VERIFIED"]


@pytest.mark.parametrize("case", ["consensus off", "engine without a critic"])
def test_the_stage_trace_is_still_written_without_a_critic(architect, monkeypatch, case):
    from google.cloud.firestore_v1.transforms import DELETE_FIELD
    if case == "consensus off":
        monkeypatch.setenv("ENABLE_DUAL_ARCHITECT_CONSENSUS", "false")
    else:
        architect.consensus_engine = SimpleNamespace(evaluate_and_reconcile=lambda plan, **kw: (plan, None))
    _run_architect(architect, stop(CRITIQUE))
    assert architect.db.trace()[-1]["critic_audits"] is DELETE_FIELD   # absent on the document
    assert DELETE_FIELD not in architect.db.consensus()


# ------------------------------------------------------------------------------------------------ the gateway's answer
def test_the_gateway_answers_502_with_the_typed_body(monkeypatch):
    from fastapi.testclient import TestClient
    from fd4f_support import load_gateway
    gw = load_gateway(monkeypatch, "critic_cutoff_gw_main")
    from architect_agent import handler as h
    # raised as the loaded gateway's own modules raise it
    cls = sys.modules["llm_cutoff"].ModelOutputTruncatedError

    def refuse(self, **_kw):
        raise cls(site="red_team_critic", stage="architect", settings_role="Architect",
                  attempts=[_cut_attempt(NEON, 20480, "LOW", True)], product_id="shop", trace_id="tr-1")
    monkeypatch.setattr(h.ArchitectAgent, "decompose", refuse)
    body = {"spec_text": "Build a shop", "product_id": "shop", "trace_id": "tr-1"}
    resp = TestClient(gw.app, raise_server_exceptions=False).post("/agent/architect/decompose", json=body)
    code, job_body = gw._http_answer(lambda: gw._architect_decompose_body(gw.ArchitectDecomposeRequest(**body)))
    assert resp.status_code == code == 502
    for answer in (resp.json(), job_body):
        assert answer["status"] == "FAILED" and answer["error_class"] == "GATE_UNAVAILABLE"
        assert answer["reason"] == "MODEL_OUTPUT_TRUNCATED" and answer["stage"] == "architect"
        assert answer["details"]["attempts"][0]["cap_sent"] == 20480
