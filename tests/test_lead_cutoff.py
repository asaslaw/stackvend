"""The lead developer: a work breakdown cut off at its output limit is never used and never replaced by a generic plan.

When no model gives a usable plan and at least one answer was cut off, the developer stage stops with a typed error
that lists every attempt: no junior runs and the single-call path is not tried. Hermetic: fake genai clients on an
injected clock, no Firestore client, no network.
"""
import hermetic_guard  # noqa: F401  (must stay the first import: tests/hermetic_guard.py)

import json
import os
import sys
from unittest.mock import MagicMock, patch

import pytest

pytest.importorskip("google.genai")

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
GATEWAY = os.path.join(REPO, "apps", "orchestrator-gateway")
for _p in (GATEWAY, os.path.dirname(__file__)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from argon_flash_capture import dump_config  # noqa: E402
from fd4f_support import sdk_response  # noqa: E402
from llm_cutoff import ModelOutputTruncatedError  # noqa: E402
from platform_settings_defaults import default_platform_settings  # noqa: F401,E402  (autouse)

NEON, HYDROGEN, CARBON, FLASH = "gemini-4-neon", "gemini-4-hydrogen", "gemini-4-carbon", "gemini-3.8-flash"
CHAIN = [NEON, HYDROGEN, CARBON, FLASH]
USAGE = {"prompt_token_count": 40, "candidates_token_count": 60, "total_token_count": 100}
CUT_USAGE = {"prompt_token_count": 40, "candidates_token_count": 300, "thoughts_token_count": 32000,
             "total_token_count": 32340}
PLAN = {"execution_mode": "STANDARD_SWARM", "shared_contracts": {}, "tasks": [
    {"task_id": "db", "persona": "DATABASE_ENGINEER", "wave": 1, "assigned_files": ["apps/shop/models.py"],
     "read_dependencies": [], "task_objective": "db"}]}


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class Genai:
    """Answers each call from `script[model]`: a response, an exception to raise, or (seconds, either)."""

    def __init__(self, script, clock=None):
        self.script, self.clock, self.calls = script, clock, []
        self.models = self

    def generate_content(self, *, model, contents, config):
        self.calls.append({"model": model, "contents": contents, "config": config})
        outcome = self.script[model]
        if isinstance(outcome, tuple):
            seconds, outcome = outcome
            self.clock.t += seconds
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    @property
    def asked(self):
        return [c["model"] for c in self.calls]


def stop(payload):
    return sdk_response(text=payload if isinstance(payload, str) else json.dumps(payload), usage=USAGE)


def cut(text=json.dumps(PLAN)):
    return sdk_response(text=text, finish="MAX_TOKENS", usage=CUT_USAGE)


@pytest.fixture(autouse=True)
def _hermetic():
    with patch("google.cloud.firestore.Client", MagicMock(side_effect=RuntimeError("no Firestore in tests"))), \
            patch("developer_agent.lead_orchestrator.get_model_cascade_for_agent", return_value=list(CHAIN)):
        yield


def lead_for(script):
    from developer_agent.lead_orchestrator import LeadDeveloperOrchestrator
    clock = Clock()
    fake = Genai(script, clock)
    lead = LeadDeveloperOrchestrator(genai_client=fake, model_name=NEON, db=None, project_id="")
    lead._clock = clock
    return lead, fake


def decompose(lead):
    return lead.decompose_specification(product_id="shop", spec_text="x" * 2000, task_dag=[{}, {}], trace_id="tr-1")


# ------------------------------------------------------------------------------------------------ unchanged: literals
OK_ATTEMPT = {"model": NEON, "outcome": "OK", "timeout_s": 240.0, "elapsed_s": 10.0, "usage": "REPORTED",
              "billed_tokens": 100, "prompt_tokens": None, "output_tokens": None, "late": False}


def test_a_normal_answer_keeps_its_request_plan_and_provenance():
    lead, fake = lead_for({NEON: (10, stop(PLAN))})
    plan = decompose(lead)
    call, = fake.calls
    assert call["model"] == NEON and call["contents"].startswith("Product ID: shop\nIaC Engine: OPENTOFU\n")
    cfg = json.loads(dump_config(call["config"]))
    assert "lead" in cfg.pop("system_instruction").lower()
    assert cfg == {"response_mime_type": "application/json", "max_output_tokens": 32768,
                   "thinking_config": {"thinking_level": "MEDIUM"}}
    assert call["config"].http_options.timeout == 240000
    assert lead.last_model_provenance == {"output": "wbs", "model": NEON, "primary_model": NEON, "fallback": False,
                                          "fallback_reason": None, "attempts": [OK_ATTEMPT]}
    got = plan.model_dump(mode="json", exclude={"wave_0_contract_files"})
    (task,) = got.pop("tasks")
    assert got == {"execution_mode": "STANDARD_SWARM", "iac_engine": "OPENTOFU", "vcs_provider": "GITHUB",
                   "max_swarm_token_envelope": 350000, "shared_contracts": {}, "lead_notes": ""}
    assert (task["task_id"], task["persona"], task["wave"], task["assigned_files"], task["task_objective"]) == (
        "db", "DATABASE_ENGINEER", 1, ["apps/shop/models.py"], "db")


def test_invalid_answers_without_a_cut_off_still_give_the_generic_plan():
    lead, fake = lead_for({m: stop("not json") for m in CHAIN})
    plan = decompose(lead)
    assert fake.asked == CHAIN and lead.last_model_provenance["deterministic"] is True
    assert [t.task_id for t in plan.tasks] == ["shop-w1-db", "shop-w2-backend", "shop-w2-iac", "shop-w3-qa",
                                               "shop-w3-devops"]


# ------------------------------------------------------------------------------------------------ a cut-off plan
def _cut_numbers(model, cap, level, raises_cap):
    return {"model": model, "outcome": "TRUNCATED", "finish_reason": "MAX_TOKENS", "cap_sent": cap,
            "thoughts_tokens": 32000, "answer_tokens": 300, "prompt_tokens": 40, "thinking_level": level,
            "limit_raises_cap": raises_cap}


def test_every_model_cut_off_stops_the_stage_and_never_builds_the_generic_plan():
    """The cut-off text is a complete plan: it is still not used."""
    lead, fake = lead_for({m: cut() for m in CHAIN})
    with patch.object(lead, "_build_deterministic_fallback_plan") as generic, \
            pytest.raises(ModelOutputTruncatedError) as ei:
        decompose(lead)
    err = ei.value
    assert generic.call_count == 0 and fake.asked == CHAIN   # one call per model, no cooldown round
    body = err.to_body()
    assert (err.http_status, body["error_class"], body["reason"], body["stage"]) == (
        502, "GATE_UNAVAILABLE", "MODEL_OUTPUT_TRUNCATED", "developer")
    assert body["details"]["site"] == "lead_orchestrator" and body["details"]["product_id"] == "shop"
    attempts = body["details"]["attempts"]
    assert [(a["model"], a["outcome"]) for a in attempts] == [(m, "TRUNCATED") for m in CHAIN]
    assert [a["cut_off"] for a in attempts] == [
        _cut_numbers(NEON, 32768, "MEDIUM", False), _cut_numbers(HYDROGEN, 32768, "MEDIUM", False),
        _cut_numbers(CARBON, 32768, "MEDIUM", False), _cut_numbers(FLASH, 65536, None, False)]
    assert "lower Thinking Levels > Developer" in str(err) and "Token Limit" not in str(err)
    assert str(err).endswith("no setting can help (the model's own output limit)")


def test_the_remedy_names_the_token_limit_only_where_it_raises_the_cap(monkeypatch):
    import shared.settings as S
    monkeypatch.setattr(S, "_SETTINGS_CACHE", S.platform_settings_from_stored(
        {"models": {"developer_max_output_tokens": 32768}}))
    lead, _fake = lead_for({m: cut() for m in CHAIN})
    with pytest.raises(ModelOutputTruncatedError) as ei:
        decompose(lead)
    flash = ei.value.details["attempts"][3]["cut_off"]
    assert flash == _cut_numbers(FLASH, 32768, None, True)
    assert str(ei.value).endswith("raise Developer Token Limit (Override)")
    assert ei.value.details["attempts"][0]["cut_off"]["limit_raises_cap"] is False   # already at the family cap


def test_a_plan_by_the_next_model_is_used_and_the_record_says_why():
    alone, _f = lead_for({NEON: RuntimeError("down"), HYDROGEN: stop(PLAN)})
    expected = decompose(alone)
    lead, fake = lead_for({NEON: cut(), HYDROGEN: stop(PLAN)})
    assert decompose(lead).model_dump() == expected.model_dump()
    assert fake.asked == [NEON, HYDROGEN]
    prov = lead.last_model_provenance
    assert (prov["model"], prov["fallback"], prov["fallback_reason"]) == (HYDROGEN, True, "TRUNCATED")
    assert prov["attempts"][0]["cut_off"] == _cut_numbers(NEON, 32768, "MEDIUM", False)
    assert "cut_off" not in prov["attempts"][1]


def test_a_cut_off_and_timeouts_is_the_cut_off_error():
    lead, fake = lead_for({NEON: cut(), **{m: (999, stop(PLAN)) for m in CHAIN[1:]}})
    with pytest.raises(ModelOutputTruncatedError) as ei:
        decompose(lead)
    assert fake.asked == CHAIN
    assert [a["outcome"] for a in ei.value.details["attempts"]] == ["TRUNCATED", "TIMEOUT", "TIMEOUT", "TIMEOUT"]


def test_a_cut_off_among_other_failures_carries_no_model_text():
    marker = "MARKER-7f3a"

    class NotFound(Exception):
        code = 404
    lead, _fake = lead_for({NEON: cut(marker), HYDROGEN: stop(f"not json {marker}"),
                            CARBON: NotFound(f"404 NOT_FOUND {marker}"), FLASH: stop(marker)})
    with pytest.raises(ModelOutputTruncatedError) as ei:
        decompose(lead)
    # an answer that arrived but could not be used is not listed as OK
    assert [(a["model"], a["outcome"]) for a in ei.value.details["attempts"]] == [
        (NEON, "TRUNCATED"), (HYDROGEN, "OUTPUT_REJECTED"), (CARBON, "ERROR"), (FLASH, "OUTPUT_REJECTED")]
    assert f"{HYDROGEN}: OUTPUT_REJECTED" in str(ei.value) and ": OK" not in str(ei.value)
    assert marker not in str(ei.value) and marker not in json.dumps(ei.value.to_body())


def test_losing_the_remedy_facts_never_loses_the_cut_off(monkeypatch):
    from developer_agent import lead_orchestrator
    monkeypatch.setattr(lead_orchestrator, "_limit_max", MagicMock(side_effect=KeyError("gone")))
    lead, _fake = lead_for({m: cut() for m in CHAIN})
    with pytest.raises(ModelOutputTruncatedError) as ei:
        decompose(lead)
    assert [a["outcome"] for a in ei.value.details["attempts"]] == ["TRUNCATED"] * 4
    assert ei.value.details["attempts"][0]["cut_off"] == _cut_numbers(NEON, 32768, "MEDIUM", None)   # None: unknown
    assert "it is unknown whether a setting can help" in str(ei.value) and "no setting can help" not in str(ei.value)


def _no_cooldown(monkeypatch):
    from developer_agent import lead_orchestrator
    cooldown = MagicMock(return_value=False)
    monkeypatch.setattr(lead_orchestrator, "wait_for_rate_limit_cooldown", cooldown)
    return cooldown


@pytest.mark.parametrize("cut_model", [NEON, FLASH], ids=["cut off first", "cut off last"])
def test_a_cut_off_and_rate_limits_stops_without_a_cooldown_round(monkeypatch, cut_model):
    class RateLimited(Exception):
        code = 429
    cooldown = _no_cooldown(monkeypatch)
    lead, fake = lead_for({m: cut() if m == cut_model else RateLimited("429 RESOURCE_EXHAUSTED") for m in CHAIN})
    lead._sleep = lambda _s: None
    with pytest.raises(ModelOutputTruncatedError) as ei:
        decompose(lead)
    assert cooldown.call_count == 0
    # one same-model retry for each rate-limited model, then the next; no second round
    assert fake.asked == [m for m in CHAIN for _ in range(1 if m == cut_model else 2)]
    assert {a["outcome"] for a in ei.value.details["attempts"]} == {"TRUNCATED", "TRANSIENT_429"}


def test_a_cut_off_the_walk_cannot_mark_still_stops_the_stage(monkeypatch):
    """The walk refuses the mark (an error whose text even looks transient): never the generic plan."""
    from developer_agent.llm_transport import CallWalk
    monkeypatch.setattr(CallWalk, "cut_off", MagicMock(side_effect=ValueError("429 refused")))
    cooldown = _no_cooldown(monkeypatch)
    lead, fake = lead_for({m: cut() for m in CHAIN})
    with patch.object(lead, "_build_deterministic_fallback_plan") as generic, \
            pytest.raises(ModelOutputTruncatedError) as ei:
        decompose(lead)
    assert generic.call_count == 0 and cooldown.call_count == 0 and fake.asked == CHAIN
    cut_offs = [a for a in ei.value.details["attempts"] if a["outcome"] == "TRUNCATED"]
    assert [(a["model"], a["cap_sent"]) for a in cut_offs] == [(NEON, 32768), (HYDROGEN, 32768), (CARBON, 32768),
                                                                (FLASH, 65536)]


# ------------------------------------------------------------------------------------------------ the developer stage
def _developer(monkeypatch, fake):
    from developer_agent import handler as H
    for k in ("GEMINI_API_KEY", "GCP_PROJECT"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("PROJECT_ID", "")
    monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", "")
    monkeypatch.setenv("ENABLE_DEVELOPER_SWARM", "true")
    monkeypatch.setitem(sys.modules, "vertexai", None)
    agent = H.DeveloperAgent()
    agent.model_name, agent.genai_client = NEON, fake
    monkeypatch.setattr(agent, "fetch_existing_repo_files", lambda *a, **kw: {})
    monkeypatch.setattr(agent, "update_build_step_status", lambda *a, **kw: None)
    monkeypatch.setattr(H, "get_model_cascade_for_agent", lambda *a, **kw: list(CHAIN))
    return agent


def _generate(agent):
    return agent.generate_code_files(product_id="shop", spec_text="x" * 2000, task_dag=[{}, {}],
                                     allow_unauthenticated=True, enable_direct_iap=False,
                                     domain_restricted_sharing=False)


def test_the_developer_stage_stops_without_a_junior_or_single_call(monkeypatch):
    pytest.importorskip("hcl2", reason="python-hcl2 (gateway requirement) not installed")
    fake = Genai({m: cut() for m in CHAIN})
    with pytest.raises(ModelOutputTruncatedError):
        _generate(_developer(monkeypatch, fake))
    assert fake.asked == CHAIN   # the lead's calls only


def test_any_typed_gate_outcome_in_the_swarm_stops_the_stage(monkeypatch):
    pytest.importorskip("hcl2", reason="python-hcl2 (gateway requirement) not installed")
    from developer_agent.lead_orchestrator import LeadDeveloperOrchestrator
    from gate_errors import GateUnavailableError
    refusal = GateUnavailableError("the gate could not run", reason="SOME_GATE", stage="developer")
    monkeypatch.setattr(LeadDeveloperOrchestrator, "decompose_specification", MagicMock(side_effect=refusal))
    fake = Genai({})
    with pytest.raises(GateUnavailableError) as ei:
        _generate(_developer(monkeypatch, fake))
    assert ei.value is refusal and fake.calls == []


# ------------------------------------------------------------------------------------------------ the gateway's answer
def test_the_gateway_answers_502_with_the_typed_body_on_every_path():
    pytest.importorskip("hcl2", reason="python-hcl2 (gateway requirement) not installed")
    from fastapi.testclient import TestClient
    from test_step1_typed_failures import _gateway_main
    gw = _gateway_main()
    err = ModelOutputTruncatedError(
        site="lead_orchestrator", stage="developer", settings_role="Developer", product_id="shop", trace_id="tr-1",
        attempts=[{"model": NEON, "outcome": "TRUNCATED", "cut_off": _cut_numbers(NEON, 32768, "MEDIUM", False)}])
    body = {"product_id": "shop", "trace_id": "tr-1"}
    sent = []
    callback = "https://workflowexecutions.googleapis.com/v1/x/callbacks/c"
    with patch.object(gw, "_execute_developer_logic", side_effect=err), patch.object(gw, "db", None), \
            patch.object(gw.CallbackDeliveryClient, "send_callback", side_effect=lambda **kw: sent.append(kw["payload"])):
        resp = TestClient(gw.app, raise_server_exceptions=False).post("/agent/developer/execute", json=body)
        code, job_body = gw._http_answer(lambda: gw._developer_execute_body(gw.DeveloperExecuteRequest(**body)))
        gw.run_developer_execute_in_background(gw.DeveloperExecuteRequest(**body, callback_url=callback))
    assert resp.status_code == code == 502 and len(sent) == 1
    for answer in (resp.json(), job_body, *sent):
        assert answer["status"] == "FAILED" and answer["error_class"] == "GATE_UNAVAILABLE"
        assert answer["reason"] == "MODEL_OUTPUT_TRUNCATED" and answer["stage"] == "developer"
        assert answer["details"]["attempts"][0]["cut_off"]["cap_sent"] == 32768
