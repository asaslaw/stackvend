"""The typed-infrastructure junior call keeps the same room for its answer at every thinking level.

Gemini 4-style models count their thinking inside the output limit, so the call's own limit is its answer room plus
the reserve of the developer's thinking level, within 32,768 tokens; a Gemini 3.x model gets a thinking budget and
keeps the limit it had. Every number is a literal. The fakes never report more tokens than the limit sent. Scripted
fake genai clients only: no network, no record store.
"""
import hermetic_guard  # noqa: F401  (must stay the first import: tests/hermetic_guard.py)

import asyncio
import dataclasses
import importlib
import json
import os
import sys
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

TESTS = os.path.dirname(os.path.abspath(__file__))
if TESTS not in sys.path:
    sys.path.insert(0, TESTS)

import ti5_trunc_capture as cap  # noqa: E402  (also puts the gateway on sys.path)
from developer_agent import swarm_dispatcher as sd  # noqa: E402
from developer_agent.swarm_schemas import (JuniorPersona, JuniorTaskAssignment,  # noqa: E402
                                           LeadDeveloperDecompositionPlan, SwarmExecutionMode)
from llm_cutoff import ModelOutputTruncatedError  # noqa: E402
from platform_settings_defaults import default_platform_settings  # noqa: F401,E402  (autouse)
from shared.diagnostics import StageError  # noqa: E402

NEON, HYDROGEN, CARBON, ARGON = "gemini-4-neon", "gemini-4-hydrogen", "gemini-4-carbon", "gemini-4-argon"
FLASH = "gemini-3.8-flash"
INTENT_KEYS = {"intent_cap", "intent_thinking_budget", "developer_bound", "intent_bound", "binding_term", "thinking"}
VALID = cap.response(cap.VALID_INTENT)
INVALID = cap.response("not json")

def cut(thoughts):
    return cap.response("", "MAX_TOKENS", thoughts, 0)

def run(monkeypatch, answers, *, model=NEON, level="MEDIUM", limit=None, persona="IAC_ENGINEER", path=cap.INTENT_PATH,
        **intent_settings):
    """(result or the raised exception, the requests, the dispatcher) of one junior task on an intent run."""
    settings = importlib.import_module("shared.settings")
    models = {"thinking_levels": {"developer": level}}
    if limit is not None:
        models["developer_max_output_tokens"] = limit
    monkeypatch.setattr(settings, "_SETTINGS_CACHE", settings.platform_settings_from_stored({"models": models}))
    fake = cap.FakeGenai(answers)
    d = sd.SwarmDispatcher(genai_client=fake, model_name=model)
    d.iac_intent = dataclasses.replace(cap.intent_run(), **intent_settings)
    task = JuniorTaskAssignment(task_id="task-1", persona=JuniorPersona(persona), wave=1, assigned_files=[path],
                                task_objective="build it")
    plan = LeadDeveloperDecompositionPlan(execution_mode=SwarmExecutionMode.STANDARD_SWARM, tasks=[task])
    with patch("developer_agent.swarm_dispatcher.get_model_cascade_for_agent", return_value=[model]), \
            patch("developer_agent.swarm_dispatcher.resolve_junior_prompt", return_value="JUNIOR PROMPT"), \
            patch("asyncio.sleep", new_callable=AsyncMock):
        try:
            end = asyncio.run(d.invoke_junior_worker(task, plan, {}, model))
        except Exception as e:  # noqa: BLE001 - the end is what the tests assert
            end = e
    return end, [json.loads(cap.dump_config(c["config"])) for c in fake.calls], d

# ------------------------------------------------------------------------------------------------ unchanged requests
def test_a_thinking_budget_model_keeps_its_request_at_every_level(monkeypatch):
    for level in ("LOW", "MEDIUM", "HIGH"):
        end, [config], _d = run(monkeypatch, [VALID], model=FLASH, level=level)
        assert end.status == "SUCCEEDED"
        assert config == {"max_output_tokens": 16384, "response_mime_type": "application/json", "temperature": 0.2,
                          "system_instruction": "INTENT SYSTEM PROMPT", "thinking_config": {"thinking_budget": 4096}}

@pytest.mark.parametrize("model", [NEON, HYDROGEN, CARBON, ARGON])
def test_the_request_at_low_is_unchanged(monkeypatch, model):
    _end, [config], _d = run(monkeypatch, [VALID], model=model, level="LOW")
    assert config == {"max_output_tokens": 16384, "response_mime_type": "application/json",
                      "system_instruction": "INTENT SYSTEM PROMPT", "thinking_config": {"thinking_level": "LOW"}}

def test_a_low_developer_token_limit_still_bounds_the_call(monkeypatch):
    _end, [config], _d = run(monkeypatch, [VALID], limit=1_024)
    assert config["max_output_tokens"] == 9_216

def test_other_juniors_of_the_same_run_are_unchanged(monkeypatch):
    end, configs, _d = run(monkeypatch, [cut(32_000)] * 4, level="HIGH", persona="BACKEND_ENGINEER", path=cap.APP_PATH)
    assert configs == [{"max_output_tokens": 32768, "response_mime_type": "application/json",
                        "system_instruction": "JUNIOR PROMPT", "thinking_config": {"thinking_level": "HIGH"}}] * 4
    assert all(not INTENT_KEYS & set(a) for a in end.details["attempts"])

def test_the_answers_text_never_says_cut_off(monkeypatch):
    text = json.dumps({"files": {cap.INTENT_PATH: "{\"note\": \"MAX_TOKENS\"}"}})
    end, configs, _d = run(monkeypatch, [cap.response(text)], level="HIGH")
    assert end.status == "SUCCEEDED" and len(configs) == 1

# ------------------------------------------------------------------------------------------------ the answer room

@pytest.mark.parametrize("model", [NEON, HYDROGEN, CARBON, ARGON])
@pytest.mark.parametrize("level,first_cap", [("LOW", 16_384), ("MEDIUM", 20_480), ("HIGH", 28_672)])
def test_the_first_call_adds_the_levels_reserve_to_the_answer_room(monkeypatch, model, level, first_cap):
    end, [config], _d = run(monkeypatch, [VALID], model=model, level=level)
    assert end.status == "SUCCEEDED" and config["max_output_tokens"] == first_cap
    assert config["thinking_config"] == {"thinking_level": level}

@pytest.mark.parametrize("model,level,settings,first_cap", [
    (NEON, "LOW", {"thinking_budget": 8_192}, 16_384),       # without the floor: 12,288
    (NEON, "MEDIUM", {"thinking_budget": 12_000}, 16_384),   # without the floor: 12,576
    (NEON, "HIGH", {"thinking_budget": 12_000}, 20_768),     # the reserve is larger than the budget: as before
    (NEON, "LOW", {"thinking_budget": 16_384, "max_output_tokens": 40_000}, 32_768),   # the model's own limit wins
    (FLASH, "LOW", {"thinking_budget": 8_192}, 16_384),
])
def test_a_large_thinking_budget_never_takes_the_call_below_the_intent_limit(monkeypatch, model, level, settings,
                                                                             first_cap):
    end, [config], _d = run(monkeypatch, [VALID], model=model, level=level, **settings)
    assert end.status == "SUCCEEDED" and config["max_output_tokens"] == first_cap


@pytest.mark.parametrize("level,first_cap,thoughts", [("MEDIUM", 20_480, 20_400), ("HIGH", 28_672, 28_600)])
def test_the_one_re_ask_still_sends_the_largest_limit(monkeypatch, level, first_cap, thoughts):
    end, configs, d = run(monkeypatch, [cut(thoughts), VALID], level=level)
    assert end.status == "SUCCEEDED" and [c["max_output_tokens"] for c in configs] == [first_cap, 32_768]
    assert [r["max_output_tokens"] for r in d.junior_reasks] == [32_768]

def test_after_a_cut_off_the_last_finished_answer_decides(monkeypatch):
    end, configs, _d = run(monkeypatch, [cut(28_600), INVALID, INVALID, INVALID], level="HIGH")
    assert isinstance(end, StageError) and [x.code for x in end.report.diagnostics] == ["JSON.OUTPUT_INVALID"]
    assert [c["max_output_tokens"] for c in configs] == [28_672, 32_768, 32_768, 32_768]
    end, _configs, _d = run(monkeypatch, [cut(28_600), INVALID, INVALID, VALID], level="HIGH")
    assert end.status == "SUCCEEDED"

# ------------------------------------------------------------------------------------------------ the typed end's numbers
def test_the_cut_off_error_shows_the_parts_of_the_bound(monkeypatch):
    end, _configs, _d = run(monkeypatch, [cut(28_600), cut(32_700)], level="HIGH")
    assert isinstance(end, ModelOutputTruncatedError)
    first, second = end.to_body()["details"]["attempts"]
    assert first == {
        "model": NEON, "outcome": "TRUNCATED", "finish_reason": "MAX_TOKENS", "cap_sent": 28_672,
        "thoughts_tokens": 28_600, "answer_tokens": 0, "prompt_tokens": 10, "thinking_level": "HIGH",
        "limit_raises_cap": False, "intent_cap": 16_384, "intent_thinking_budget": 4_096, "developer_bound": 32_768,
        "intent_bound": 28_672, "binding_term": "intent", "thinking": "level HIGH (reserve 16384)",
        "task_id": "task-1", "persona": "IAC_ENGINEER"}
    assert {k: second[k] for k in INTENT_KEYS} == {
        "intent_cap": 32_768, "intent_thinking_budget": 4_096, "developer_bound": 32_768, "intent_bound": 32_768,
        "binding_term": "both", "thinking": "level HIGH (reserve 16384)"}
    assert (second["cap_sent"], second["thoughts_tokens"], second["limit_raises_cap"]) == (32_768, 32_700, False)
    assert "lower Thinking Levels > Developer" in str(end) and "Token Limit" not in str(end)

def test_a_thinking_budget_model_has_no_level_to_lower(monkeypatch):
    end, _configs, _d = run(monkeypatch, [cut(16_000), cut(32_000)], model=FLASH, level="HIGH")
    assert [(a["thinking"], a["thinking_level"]) for a in end.details["attempts"]] == [("budget 4096", None)] * 2
    assert str(end).count("no setting can help") == 2

# A call is (model, token limit, whether it is the re-ask); then its four limits, what bound it, and whether one more
# token of Developer Token Limit would have sent a larger limit.
ROWS = {
    "budget-re-ask-intent-binds": (FLASH, 40_000, True, (40_000, 32_768, 32_768, 32_768), "intent", False),
    "level-first-intent-binds": (NEON, 20_000, False, (28_192, 16_384, 20_480, 20_480), "intent", False),
    "level-first-developer-binds": (NEON, 1_024, False, (9_216, 16_384, 20_480, 9_216), "developer", True),
    "budget-re-ask-follows-the-limit": (FLASH, 20_000, True, (20_000, 20_000, 20_000, 20_000), "both", True),
    "budget-first-tie": (FLASH, 16_384, False, (16_384, 16_384, 16_384, 16_384), "both", False),
    "budget-re-ask-tie": (FLASH, 32_768, True, (32_768, 32_768, 32_768, 32_768), "both", False),
    "level-first-tie": (NEON, 12_288, False, (20_480, 16_384, 20_480, 20_480), "both", False),
}

@pytest.mark.parametrize("model,limit,reask,limits,binding,raises_cap", list(ROWS.values()), ids=list(ROWS))
def test_the_token_limit_is_proposed_only_when_it_raises_the_cap(monkeypatch, model, limit, reask, limits, binding,
                                                                 raises_cap):
    import llm_cutoff
    end, _configs, _d = run(monkeypatch, [cut(8_000), cut(8_000)], model=model, limit=limit)
    attempt = end.details["attempts"][1 if reask else 0]
    assert (attempt["developer_bound"], attempt["intent_cap"], attempt["intent_bound"], attempt["cap_sent"]) == limits
    assert (attempt["binding_term"], attempt["limit_raises_cap"]) == (binding, raises_cap)
    assert ("Developer Token Limit" in llm_cutoff._attempt_text(attempt, "Developer")) is raises_cap
    assert sd._intent_call_cap(model, limit, 16_384, thinking_budget=4_096, reask=reask) == limits

def test_losing_the_bounds_parts_never_loses_the_cut_off(monkeypatch):
    monkeypatch.setattr(sd, "resolve_model_family", MagicMock(side_effect=KeyError("gone")))
    end, _configs, _d = run(monkeypatch, [cut(20_000), cut(32_000)])
    assert isinstance(end, ModelOutputTruncatedError)
    assert [(a["outcome"], a["cap_sent"]) for a in end.details["attempts"]] == [("TRUNCATED", 20_480),
                                                                              ("TRUNCATED", 32_768)]
