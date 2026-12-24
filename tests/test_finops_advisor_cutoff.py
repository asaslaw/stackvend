"""The FinOps advisor on a budget-breach card: an answer cut off at its output limit is never shown as advice.

The card gets the typed note MODEL_OUTPUT_TRUNCATED with the numbers and the setting that can help; every other answer
and note stays as it was, and the advisor never raises. Hermetic: fake HTTP session and card store, no network.
"""
import hermetic_guard  # noqa: F401  (must stay the first import: tests/hermetic_guard.py)

import enum
import os
import sys
from types import SimpleNamespace

import pytest

pytest.importorskip("google.genai")

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
for _p in (os.path.join(REPO, "apps", "orchestrator-gateway"), os.path.dirname(__file__)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import llm_cutoff  # noqa: E402
import shared.settings as S  # noqa: E402
from fd4f_support import sdk_response  # noqa: E402

NEON, FLASH = "gemini-4-neon", "gemini-3.8-flash"


@pytest.fixture
def adv(monkeypatch):
    monkeypatch.syspath_prepend(os.path.join(REPO, "apps", "finops-enforcer"))
    import finops_advisor
    return finops_advisor


class _Session:
    """Answers every POST with HTTP 200 and `data`."""

    def __init__(self, data):
        self.data, self.posts = data, []

    def post(self, url, json=None, timeout=None):
        self.posts.append(json)
        return SimpleNamespace(status_code=200, json=lambda: self.data)


class _Cards:
    def __init__(self):
        self.docs = {}

    def collection(self, name):
        return SimpleNamespace(document=lambda doc_id: SimpleNamespace(
            set=lambda data, merge=False: self.docs.setdefault(f"{name}/{doc_id}", {}).update(data)))


def answer(text, finish=None, **usage):
    parts = [{"text": "thinking...", "thought": True}] + ([{"text": text}] if text is not None else [])
    candidate = {"content": {"parts": parts}}
    if finish is not None:
        candidate["finishReason"] = finish
    return {"candidates": [candidate], "usageMetadata": usage}


def recommend(adv, data, model=NEON, level=None):
    """(the stored card, the generationConfig sent) of one advisor call."""
    models = {"finops_model": model, **({"thinking_levels": {"auxiliary": level}} if level else {})}
    session, cards = _Session(data), _Cards()
    out = adv.FinopsAdvisor("host-proj", session=session, location="global", clock=lambda: "NOW",
                            read=lambda **kw: S.platform_settings_from_stored({"models": models})).recommend(
        cards, "appr-1", "shop", 120.0, 100.0)
    assert cards.docs == {"approval_requests/appr-1": out} and len(session.posts) == 1   # one call, no retry
    return out, session.posts[0]["generationConfig"]


# ------------------------------------------------------------------------------------------------ the reader
@pytest.mark.parametrize("value", ["MAX_TOKENS", "STOP", "SAFETY", "RECITATION", "FINISH_REASON_UNSPECIFIED", "OTHER",
                                   "BLOCKLIST", "PROHIBITED_CONTENT", "SPII", "MALFORMED_FUNCTION_CALL",
                                   "NOT_MAX_TOKENS", 2, None])
def test_both_readers_agree_on_what_a_cut_off_is(adv, value):
    from google.genai import types
    known = value in {m.value for m in types.FinishReason}
    response = sdk_response(text="x", finish=value) if known or value is None else SimpleNamespace(
        candidates=[SimpleNamespace(finish_reason=value)])
    rest = {"candidates": [{} if value is None else {"finishReason": value}]}
    cut_off = adv.finish_reason_name(rest) == adv.FINISH_MAX_TOKENS
    assert cut_off is llm_cutoff.is_cut_off(response) is (value == "MAX_TOKENS")


def test_the_shared_words_and_the_one_expected_difference(adv):
    assert adv.FINISH_MAX_TOKENS == llm_cutoff.FINISH_MAX_TOKENS == "MAX_TOKENS"
    assert adv.NOTE_TRUNCATED == llm_cutoff.MODEL_OUTPUT_TRUNCATED == "MODEL_OUTPUT_TRUNCATED"
    # the SDK's enum ignores case; the REST reader takes the API's value exactly (it always sends upper case)
    assert llm_cutoff.is_cut_off(sdk_response(text="x", finish="max_tokens")) is True
    assert adv.finish_reason_name({"candidates": [{"finishReason": "max_tokens"}]}) == "max_tokens"

    class Proto(enum.IntEnum):
        MAX_TOKENS = 2
    assert llm_cutoff.is_cut_off(SimpleNamespace(candidates=[SimpleNamespace(finish_reason=Proto.MAX_TOKENS)]))


@pytest.mark.parametrize("data", [{"candidates": [{"finishReason": v}]} for v in (2, {"a": 1}, None)]
                         + [{"candidates": ["x"]}, {"candidates": {"a": 1}}, {"candidates": []}, {}, [], "x", None])
def test_an_unreadable_answer_has_no_finish_reason(adv, data):
    assert adv.finish_reason_name(data) is None


# ------------------------------------------------------------------------------------------------ cut off
def test_a_cut_off_sentence_is_not_shown_and_the_note_says_what_helps(adv):
    card, _config = recommend(adv, answer("Raise the ceil", "MAX_TOKENS", promptTokenCount=20, candidatesTokenCount=140,
                                          thoughtsTokenCount=16500, totalTokenCount=16660), level="HIGH")
    assert (card["finops_recommendation_status"], card["finops_recommendation_note"]) == (
        "UNAVAILABLE", "MODEL_OUTPUT_TRUNCATED")
    assert "finops_recommendation" not in card and card["finops_recommendation_model"] == NEON
    assert card["finops_recommendation_usage"]["prompt_tokens"] == 20
    detail = card["finops_recommendation_error"]
    for part in ("maxOutputTokens 16640", "thinking 16500", "answer 140", "the HIGH reserve",
                 "lower Thinking Levels > Other"):
        assert part in detail
    assert len(detail) < 300 and detail.endswith("the assistant)") and "Raise the ceil" not in detail


def test_a_cut_off_with_thinking_only_names_the_cut_off(adv):
    card, config = recommend(adv, answer(None, "MAX_TOKENS", promptTokenCount=20, thoughtsTokenCount=4352,
                                         totalTokenCount=4372))
    assert config == {"maxOutputTokens": 4352, "thinkingConfig": {"thinkingLevel": "LOW"}}
    assert card["finops_recommendation_note"] == "MODEL_OUTPUT_TRUNCATED"
    detail = card["finops_recommendation_error"]   # LOW is the lowest level: nothing to lower
    assert detail.endswith("the LOW reserve of Thinking Levels > Other, already the lowest level; another FinOps Agent "
                           "Model can help") and "lower Thinking Levels" not in detail and len(detail) < 300


def test_a_model_without_a_thinking_level_has_no_setting_to_change(adv):
    card, config = recommend(adv, answer("Raise the ceil", "MAX_TOKENS"), model=FLASH)
    assert config == {"maxOutputTokens": 256, "temperature": 0.2}
    assert card["finops_recommendation_note"] == "MODEL_OUTPUT_TRUNCATED"
    assert card["finops_recommendation_error"] == (
        "finish reason MAX_TOKENS at maxOutputTokens 256 (thinking not reported, answer not reported); "
        "room: 256 answer tokens, fixed (budget-family model); no setting can help")


# ------------------------------------------------------------------------------------------------ unchanged
@pytest.mark.parametrize("finish", ["STOP", None, "SAFETY"])
@pytest.mark.parametrize("text", ["Check the spend first.", "MAX_TOKENS reached: check the spend."])
def test_an_answer_that_is_not_cut_off_is_stored_as_before(adv, finish, text):
    card, _config = recommend(adv, answer(text, finish, promptTokenCount=100, candidatesTokenCount=40,
                                          totalTokenCount=140))
    usage = card.pop("finops_recommendation_usage")
    assert (usage["prompt_tokens"], usage["candidates_tokens"]) == (100, 40)
    assert card == {"finops_recommendation_status": "READY", "finops_recommendation": text,
                    "finops_recommendation_model": NEON, "finops_recommendation_at": "NOW"}


@pytest.mark.parametrize("finish", ["STOP", "SAFETY", None])
def test_an_empty_answer_that_is_not_cut_off_keeps_its_note(adv, finish):
    card, _config = recommend(adv, answer(None, finish))
    assert (card["finops_recommendation_note"], card["finops_recommendation_error"]) == (
        "FINOPS_MODEL_EMPTY_ANSWER", "the answer had no text")


@pytest.mark.parametrize("data", [[], "not an object"])
def test_a_malformed_answer_still_gets_a_typed_note(adv, data):
    card, _config = recommend(adv, data)
    assert card["finops_recommendation_status"] == "UNAVAILABLE"
    assert card["finops_recommendation_note"] == "FINOPS_MODEL_EMPTY_ANSWER"
