"""The shared rules for a model answer that was cut off at its output limit (llm_cutoff).

The signal is the finish reason's name, whatever enum carries it; the record holds numbers only; the typed error names
only a Settings change that can help. Hermetic: no network, no model call.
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

import llm_cutoff as C  # noqa: E402
from developer_agent import llm_transport as T  # noqa: E402
from fd4f_support import sdk_response  # noqa: E402
from google.genai import types  # noqa: E402


class _ProtoLike(enum.IntEnum):
    """The legacy SDK's finish reason: an integer enum whose text form is the number."""
    STOP = 1
    MAX_TOKENS = 2


def _resp(finish):
    return SimpleNamespace(candidates=[SimpleNamespace(finish_reason=finish)])


# ------------------------------------------------------------------------------------------------ the reader
@pytest.mark.parametrize("finish,name", [
    (types.FinishReason.MAX_TOKENS, "MAX_TOKENS"),
    ("MAX_TOKENS", "MAX_TOKENS"),
    (_ProtoLike.MAX_TOKENS, "MAX_TOKENS"),
    (_ProtoLike.STOP, "STOP"),
    (types.FinishReason.STOP, "STOP"),
    (types.FinishReason.SAFETY, "SAFETY"),
    (types.FinishReason.RECITATION, "RECITATION"),
    (types.FinishReason.FINISH_REASON_UNSPECIFIED, "FINISH_REASON_UNSPECIFIED"),
    ("NOT_MAX_TOKENS", "NOT_MAX_TOKENS"),   # a substring check would call this one cut off
    (2, None),
    (None, None),
    (MagicMock(), None),
])
def test_finish_reason_is_read_by_name(finish, name):
    assert C.finish_reason_name(_resp(finish)) == name
    assert C.is_cut_off(_resp(finish)) is (name == "MAX_TOKENS")


def test_legacy_proto_finish_reason_is_read_by_name():
    content = pytest.importorskip("google.cloud.aiplatform_v1.types.content")
    reasons = content.Candidate.FinishReason
    assert C.is_cut_off(_resp(reasons.MAX_TOKENS)) is True
    assert C.finish_reason_name(_resp(reasons.STOP)) == "STOP" and not C.is_cut_off(_resp(reasons.STOP))


def test_unreadable_responses_have_no_finish_reason_and_never_raise():
    class _Boom:
        @property
        def finish_reason(self):
            raise RuntimeError("unreadable")

    class _BoomCandidates:
        @property
        def candidates(self):
            raise RuntimeError("unreadable")
    for response in (None, object(), MagicMock(), SimpleNamespace(candidates=[]), SimpleNamespace(candidates=None),
                     SimpleNamespace(candidates=[SimpleNamespace()]), SimpleNamespace(candidates=[_Boom()]),
                     _BoomCandidates(), sdk_response(text="x", finish=None), sdk_response(candidates=False)):
        assert C.finish_reason_name(response) is None
        assert C.is_cut_off(response) is False


# ------------------------------------------------------------------------------------------------ the record
USAGE = {"prompt_token_count": 20, "candidates_token_count": 300, "thoughts_token_count": 16000,
         "total_token_count": 16320}


@pytest.mark.parametrize("config", [{"max_output_tokens": 20480}, types.GenerateContentConfig(max_output_tokens=20480)])
def test_record_has_the_cap_sent_and_the_token_counts(config):
    rec = C.cut_off_record("m1", sdk_response(text="cut", finish="MAX_TOKENS", usage=USAGE), config,
                           thinking_level="LOW", limit_raises_cap=True)
    assert rec == {"model": "m1", "outcome": "TRUNCATED", "finish_reason": "MAX_TOKENS", "cap_sent": 20480,
                   "thoughts_tokens": 16000, "answer_tokens": 300, "prompt_tokens": 20, "thinking_level": "LOW",
                   "limit_raises_cap": True}


def test_record_says_none_for_what_was_not_sent_or_not_reported():
    odd = SimpleNamespace(usage_metadata=SimpleNamespace(prompt_token_count=True, candidates_token_count="5"))
    for config in (None, {}, types.GenerateContentConfig()):
        rec = C.cut_off_record("m1", odd, config, thinking_level=None, limit_raises_cap=False)
        assert rec["cap_sent"] is None
        assert rec["thoughts_tokens"] is rec["answer_tokens"] is rec["prompt_tokens"] is None
        assert rec["thinking_level"] is None and rec["limit_raises_cap"] is False
    with pytest.raises(TypeError):
        C.cut_off_record("m1", odd, None)   # both facts are required: a caller never forgets one silently


def test_config_has_thinking_level():
    level = types.ThinkingConfig(thinking_level="LOW")
    budget = types.ThinkingConfig(thinking_budget=1024)
    for config in ({"thinking_config": level}, {"thinking_config": {"thinking_level": "HIGH"}},
                   types.GenerateContentConfig(thinking_config=level)):
        assert C.config_has_thinking_level(config) is True
    for config in ({"thinking_config": budget}, types.GenerateContentConfig(thinking_config=budget),
                   {"thinking_config": None}, {}, types.GenerateContentConfig(), None, object(), 7):
        assert C.config_has_thinking_level(config) is False


# ------------------------------------------------------------------------------------------------ the typed error
def _cut(model="m1", *, cap=20480, level="LOW", raises_cap=False):
    return C.cut_off_record(model, sdk_response(text="cut", finish="MAX_TOKENS", usage=USAGE),
                            {"max_output_tokens": cap}, thinking_level=level, limit_raises_cap=raises_cap)


def _error(attempts, role="Architect"):
    return C.ModelOutputTruncatedError(site="some_site", stage="architect", settings_role=role, attempts=attempts,
                                       product_id="shop", trace_id="tr-1")


def test_error_is_a_typed_gate_outcome_with_every_attempt():
    attempts = [_cut("m1"), {"model": "m2", "outcome": "ERROR", "error_type": "RuntimeError"},
                {"model": "m3", "outcome": "NO_ANSWER", "finish_reason": "SAFETY"},
                {"model": "m4", "outcome": "NO_ANSWER", "finish_reason": None}]
    err = _error(attempts)
    assert err.http_status == 502 and err.reason == "MODEL_OUTPUT_TRUNCATED" and err.stage == "architect"
    body = err.to_body()
    assert body["status"] == "FAILED" and body["passed"] is False and body["error_class"] == "GATE_UNAVAILABLE"
    assert body["reason"] == "MODEL_OUTPUT_TRUNCATED" and body["stage"] == "architect"
    assert body["details"] == {"site": "some_site", "product_id": "shop", "trace_id": "tr-1", "attempts": attempts}
    json.dumps(body)
    text = str(err)
    for part in ("1 of 4 model attempt(s)", "m1: cut off (cap sent 20480 tokens; thinking 16000, answer 300, thinking "
                 "level LOW)", "m2: ERROR (RuntimeError)", "m3: NO_ANSWER (finish reason SAFETY)",
                 "m4: NO_ANSWER (finish reason none)"):
        assert part in text, part
    assert "every model" not in text   # the list says which models were tried; a shorter list never claims all


@pytest.mark.parametrize("role,level,raises_cap,remedy", [
    ("Architect", "HIGH", False, "lower Thinking Levels > Architect"),
    ("Architect", "MEDIUM", True, "raise Architect Token Limit (Override) or lower Thinking Levels > Architect"),
    ("Architect", "LOW", False, "thinking is already at its lowest level: use another model or a shorter input"),
    ("Architect", "LOW", True, "raise Architect Token Limit (Override)"),
    ("Architect", "unknown", False, "lower Thinking Levels > Architect"),
    ("Architect", None, True, "raise Architect Token Limit (Override)"),
    ("Architect", None, False, "no setting can help (the model's own output limit)"),
    ("Developer", "MEDIUM", False, "lower Thinking Levels > Developer"),
])
def test_remedy_names_only_a_setting_that_can_help(role, level, raises_cap, remedy):
    text = str(_error([_cut(level=level, raises_cap=raises_cap)], role))
    assert text.endswith(f": {remedy}")
    assert ("Thinking Levels" in text) is (level not in (None, "LOW"))
    assert ("Token Limit" in text) is raises_cap


def test_the_lowest_level_is_the_lowest_one_settings_accepts():
    from shared.gemini_model_config import THINKING_LEVELS
    assert C.LOWEST_THINKING_LEVEL == THINKING_LEVELS[0]


@pytest.mark.parametrize("level,remedy", [("HIGH", "lower Thinking Levels > Other"), (None, "no setting can help"),
                                          ("LOW", "use another model or a shorter input")])
def test_remedy_without_an_output_bound(level, remedy):
    text = str(_error([_cut(cap=None, level=level)], "Other"))
    assert "no output bound sent (the model's own limit)" in text and remedy in text and "Token Limit" not in text


def test_unknown_settings_role_and_missing_arguments_fail_at_once():
    with pytest.raises(ValueError):
        _error([_cut()], "Repair")
    with pytest.raises(TypeError):
        C.ModelOutputTruncatedError(site="s", stage="architect", settings_role="Architect", attempts=[])


# ------------------------------------------------------------------------------------------------ the developer walk
ATTEMPT_KEYS = {"model", "outcome", "timeout_s", "elapsed_s", "usage", "billed_tokens", "prompt_tokens",
                "output_tokens", "late"}


def _walk():
    return T.CallWalk(["m1", "m2"], purpose=T.CallPurpose.WBS, clock=lambda: 1000.0)


def _answered(walk, model="m1"):
    plan = walk.plan(model)
    assert walk.answered(plan, sdk_response(text="x", usage=USAGE))
    return plan


def test_walk_records_a_cut_off_answer_with_its_numbers():
    walk = _walk()
    plan = _answered(walk)
    before = walk.attempts[0].to_dict()
    walk.cut_off(plan, _cut("m1"))
    assert walk.attempts[0].to_dict() == {**before, "outcome": "TRUNCATED", "cut_off": _cut("m1")}
    assert walk.cut_off_attempts == [walk.attempts[0]] and walk.left_primary_reason() == "TRUNCATED"
    assert walk.any_answer is True and walk.answered_model == "m1"
    exhausted = walk.exhausted()
    assert isinstance(exhausted, T.LlmFallbackExhausted)
    assert "m1: TRUNCATED" in str(exhausted) and "(cap 20480; thinking 16000, answer 300)" in str(exhausted)


def test_every_other_outcome_keeps_exactly_its_keys():
    assert set(_answered_attempt().to_dict()) == ATTEMPT_KEYS
    for outcome in ("TIMEOUT", "TRANSIENT_429", "ERROR", "NO_STAGE_BUDGET"):
        assert set(T.CallAttempt("m1", outcome, 240.0).to_dict()) == ATTEMPT_KEYS


def _answered_attempt():
    walk = _walk()
    _answered(walk)
    return walk.attempts[0]


def test_cut_off_needs_the_accepted_answer_of_that_model_in_manual_mode():
    walk = _walk()
    with pytest.raises(ValueError):
        walk.cut_off(walk.plan("m1"), _cut("m1"))      # nothing answered yet
    _answered(walk)
    with pytest.raises(ValueError):
        walk.cut_off(walk.plan("m2"), _cut("m2"))      # another model answered
    walk = _walk()
    with pytest.raises(ValueError):                    # `for plan in walk` would end as answered
        for plan in walk:
            walk.answered(plan, sdk_response(text="x", usage=USAGE))
            walk.cut_off(plan, _cut("m1"))


def test_the_error_reads_a_walk_attempt_and_a_flat_attempt_alike():
    assert T.TRUNCATED == C.OUTCOME_TRUNCATED
    walk = _walk()
    walk.cut_off(_answered(walk), _cut("m1"))
    nested, flat = str(_error([walk.attempts[0].to_dict()])), str(_error([_cut("m1")]))
    assert nested == flat and "cap sent 20480 tokens" in nested
