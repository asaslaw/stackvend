"""Unit tests for the per-attempt QA judge log line (`QA judge attempt:`).

Verifies the typed fields logged after each transport attempt (answer, 504, transient, error), virtual clock
elapsed calculation, token extraction, request-config thinking level, prompt/answer text exclusion, and omitted
lens/trace defaults. Fake clients only: no network, no LLM, no Firestore.
"""

import hermetic_guard  # noqa: F401,E402  (must stay the first import: tests/hermetic_guard.py)

import json
import logging

import pytest

import fd4f_support  # noqa: F401  (puts the gateway dir on sys.path)
from fd4f_support import sdk_response
from platform_settings_defaults import default_platform_settings  # noqa: F401,E402  (autouse)

pytest.importorskip("google.genai")
from google.genai import types  # noqa: E402

import qa_auditor.judge as judge_mod  # noqa: E402
import shared.gemini_model_config as gmc  # noqa: E402
import stage_deadline  # noqa: E402
from qa_auditor.adherence_lens import evaluate_adherence_lens  # noqa: E402
from qa_auditor.coordinator import DualLensAuditorCoordinator  # noqa: E402
from qa_auditor.platform_facts import build_platform_facts  # noqa: E402
from qa_auditor.security_lens import evaluate_security_lens  # noqa: E402
from test_qa_judge_fallback import (  # noqa: E402
    ADH_OK,
    CARBON,
    CHAIN,
    FLASH38,
    HYDROGEN,
    NEON,
    SEC_MARK,
    SEC_OK,
    _Client,
    _Status,
)


class _AttemptClient(_Client):
    """`_Client` with per-call fake clock increments and pre-built `GenerateContentResponse` items."""

    def __init__(self, script=None, default=SEC_OK, *, step_s=10.0, clock_box_on_504=True):
        super().__init__(script, default)
        self.now = 0.0
        self.step_s = step_s
        self.clock_box_on_504 = clock_box_on_504

    def generate_content(self, model, contents, config):
        self.requests.append((model, config))
        queue = self.script.get(model) or []
        item = queue.pop(0) if queue else self.default
        if isinstance(item, tuple):
            cost, item = item
        elif isinstance(item, BaseException) and getattr(item, "code", None) == 504 and self.clock_box_on_504:
            cost = config.http_options.timeout / 1000.0
        else:
            cost = self.step_s
        self.now += cost
        if isinstance(item, BaseException):
            raise item
        return item if hasattr(item, "candidates") else sdk_response(item)


def _attempt_lines(caplog):
    return [
        r.getMessage()
        for r in caplog.records
        if r.name == "castor-qa-judge" and r.levelno == logging.INFO
        and r.getMessage().startswith("QA judge attempt: ")
    ]


def test_answer_logs_one_line_with_clock_elapsed_tokens_level_lens_and_trace(caplog):
    resp = sdk_response(SEC_OK, usage={"prompt_token_count": 120, "thoughts_token_count": 45,
                                       "candidates_token_count": 18})
    c = _AttemptClient({NEON: [(17.3, resp)]})
    c.now = 100.0
    with caplog.at_level(logging.INFO, logger="castor-qa-judge"):
        out = judge_mod.call("prompt", NEON, client=c, deadline=400.0, sleep=lambda s: None,
                             clock=lambda: c.now, fallback_models=(), lens="security", trace_id="tr-ans-1")
    assert out == SEC_OK
    expected_level = "LOW" if gmc.sdk_supports_thinking_level(types) else "none"
    assert _attempt_lines(caplog) == [
        f"QA judge attempt: lens=security trace=tr-ans-1 model={NEON} box=120 elapsed=17.3 "
        f"outcome=ANSWER:STOP prompt_tokens=120 thoughts_tokens=45 output_tokens=18 thinking_level={expected_level}"
    ]


def test_budget_family_and_zero_tokens_format_accurately(caplog):
    resp = sdk_response(SEC_OK, usage={"prompt_token_count": 50, "thoughts_token_count": 0,
                                       "candidates_token_count": 6})
    c = _AttemptClient({FLASH38: [(4.2, resp)]})
    with caplog.at_level(logging.INFO, logger="castor-qa-judge"):
        out = judge_mod.call("prompt", FLASH38, client=c, deadline=300.0, sleep=lambda s: None,
                             clock=lambda: c.now, fallback_models=(), lens="adherence", trace_id="tr-flash")
    assert out == SEC_OK
    assert _attempt_lines(caplog) == [
        f"QA judge attempt: lens=adherence trace=tr-flash model={FLASH38} box=120 elapsed=4.2 "
        "outcome=ANSWER:STOP prompt_tokens=50 thoughts_tokens=0 output_tokens=6 thinking_level=none"
    ]


@pytest.mark.skipif(not gmc.sdk_supports_thinking_level(types),
                    reason="installed google-genai lacks ThinkingConfig.thinking_level")
def test_thinking_level_comes_from_built_request_config_not_settings(monkeypatch, caplog):
    """If the built request config sets HIGH while settings remain at default LOW, the log line records HIGH."""
    monkeypatch.setattr(
        judge_mod, "judge_config",
        lambda model, max_tokens, schema: types.GenerateContentConfig(
            thinking_config=types.ThinkingConfig(thinking_level=types.ThinkingLevel.HIGH)
        ),
    )
    c = _AttemptClient({NEON: [(3.0, sdk_response(SEC_OK))]})
    with caplog.at_level(logging.INFO, logger="castor-qa-judge"):
        judge_mod.call("prompt", NEON, client=c, sleep=lambda s: None, clock=lambda: c.now,
                       fallback_models=(), lens="security", trace_id="tr-cfg")
    (line,) = _attempt_lines(caplog)
    assert "thinking_level=HIGH" in line


def test_504_at_box_then_fallback_answer_logs_deadline_504_then_answer(caplog):
    fb_resp = sdk_response(ADH_OK, usage={"prompt_token_count": 90, "thoughts_token_count": 12,
                                          "candidates_token_count": 7})
    c = _AttemptClient({NEON: [_Status(504)], HYDROGEN: [(23.4, fb_resp)]})
    with caplog.at_level(logging.INFO, logger="castor-qa-judge"):
        out = judge_mod.call("prompt", NEON, client=c, deadline=300.0, sleep=lambda s: None,
                             clock=lambda: c.now, fallback_models=None, lens="adherence", trace_id="tr-504")
    assert out == ADH_OK and out.model == HYDROGEN
    expected_level = "LOW" if gmc.sdk_supports_thinking_level(types) else "none"
    assert _attempt_lines(caplog) == [
        f"QA judge attempt: lens=adherence trace=tr-504 model={NEON} box=120 elapsed=120.0 "
        f"outcome=DEADLINE_504 prompt_tokens=- thoughts_tokens=- output_tokens=- thinking_level={expected_level}",
        f"QA judge attempt: lens=adherence trace=tr-504 model={HYDROGEN} box=87 elapsed=23.4 "
        f"outcome=ANSWER:STOP prompt_tokens=90 thoughts_tokens=12 output_tokens=7 thinking_level={expected_level}",
    ]
    # Existing "time-boxed to" INFO line keeps its condition (box < 120): emitted for Hydrogen, not for Neon.
    boxed = [r.getMessage() for r in caplog.records if "time-boxed to" in r.getMessage()]
    assert len(boxed) == 1 and HYDROGEN in boxed[0] and "87 s" in boxed[0]


def test_transient_and_non_transient_fallback_errors_log_typed_outcomes(caplog):
    fb_resp = sdk_response(SEC_OK, usage={"prompt_token_count": 40, "candidates_token_count": 5})
    c = _AttemptClient({NEON: [(1.5, _Status(429))], HYDROGEN: [(0.4, _Status(404))], FLASH38: [(8.2, fb_resp)]})
    with caplog.at_level(logging.INFO, logger="castor-qa-judge"):
        out = judge_mod.call("prompt", NEON, client=c, deadline=300.0, sleep=lambda s: None,
                             clock=lambda: c.now, fallback_models=(HYDROGEN, FLASH38),
                             lens="security", trace_id="tr-err")
    assert out == SEC_OK and out.model == FLASH38
    expected_level = "LOW" if gmc.sdk_supports_thinking_level(types) else "none"
    assert _attempt_lines(caplog) == [
        f"QA judge attempt: lens=security trace=tr-err model={NEON} box=120 elapsed=1.5 "
        f"outcome=TRANSIENT:_Status prompt_tokens=- thoughts_tokens=- output_tokens=- thinking_level={expected_level}",
        f"QA judge attempt: lens=security trace=tr-err model={HYDROGEN} box=120 elapsed=0.4 "
        f"outcome=ERROR:_Status prompt_tokens=- thoughts_tokens=- output_tokens=- thinking_level={expected_level}",
        f"QA judge attempt: lens=security trace=tr-err model={FLASH38} box=120 elapsed=8.2 "
        "outcome=ANSWER:STOP prompt_tokens=40 thoughts_tokens=- output_tokens=5 thinking_level=none",
    ]


def test_primary_non_transient_error_logs_before_raising(caplog):
    c = _AttemptClient({NEON: [(2.1, RuntimeError("secret-message-never-logged"))]})
    with caplog.at_level(logging.INFO, logger="castor-qa-judge"), pytest.raises(judge_mod.JudgeUnavailableError):
        judge_mod.call("prompt", NEON, client=c, sleep=lambda s: None, clock=lambda: c.now,
                       fallback_models=(HYDROGEN,), lens="security", trace_id="tr-fail")
    expected_level = "LOW" if gmc.sdk_supports_thinking_level(types) else "none"
    assert _attempt_lines(caplog) == [
        f"QA judge attempt: lens=security trace=tr-fail model={NEON} box=120 elapsed=2.1 "
        f"outcome=ERROR:RuntimeError prompt_tokens=- thoughts_tokens=- output_tokens=- thinking_level={expected_level}"
    ]
    assert "secret-message-never-logged" not in _attempt_lines(caplog)[0]


def test_client_timeout_exception_logs_transient_class(caplog):
    httpx = pytest.importorskip("httpx")
    c = _AttemptClient({CARBON: [(119.8, httpx.ReadTimeout("timed out"))],
                        FLASH38: [(5.1, sdk_response(SEC_OK))]})
    with caplog.at_level(logging.INFO, logger="castor-qa-judge"):
        out = judge_mod.call("prompt", CARBON, client=c, deadline=300.0, sleep=lambda s: None,
                             clock=lambda: c.now, fallback_models=(FLASH38,))
    assert out.model == FLASH38
    lines = _attempt_lines(caplog)
    assert len(lines) == 2
    assert "outcome=TRANSIENT:ReadTimeout" in lines[0]
    assert "outcome=ANSWER:STOP" in lines[1]


def test_no_prompt_or_answer_text_in_any_log_line(caplog):
    prompt_secret = "SENTINEL_PROMPT_SECRET_DO_NOT_LOG"
    answer_secret = "SENTINEL_ANSWER_SECRET_DO_NOT_LOG"
    answer_json = json.dumps({"passed": True, "critical_vulnerabilities": [], "summary": answer_secret})
    c = _AttemptClient({NEON: [(4.5, sdk_response(answer_json))]})
    with caplog.at_level(logging.INFO, logger="castor-qa-judge"):
        out = judge_mod.call(prompt_secret, NEON, client=c, sleep=lambda s: None, clock=lambda: c.now,
                             fallback_models=(), lens="security", trace_id="tr-clean")
    assert answer_secret in out
    assert _attempt_lines(caplog)
    assert prompt_secret not in caplog.text
    assert answer_secret not in caplog.text


def test_omitted_lens_and_trace_id_log_dash_and_lenses_pass_context_trace(monkeypatch, caplog):
    c = _AttemptClient({CARBON: [(1.0, sdk_response(SEC_OK))]})
    with caplog.at_level(logging.INFO, logger="castor-qa-judge"):
        judge_mod.call("prompt", CARBON, client=c, sleep=lambda s: None, clock=lambda: c.now, fallback_models=())
    (direct_line,) = _attempt_lines(caplog)
    assert "lens=- trace=-" in direct_line

    caplog.clear()
    monkeypatch.setattr(judge_mod, "_client", _AttemptClient(default=SEC_OK))
    with caplog.at_level(logging.INFO, logger="castor-qa-judge"):
        evaluate_security_lens("+x", model_name=CARBON)
    (sec_no_sd,) = _attempt_lines(caplog)
    assert "lens=security trace=-" in sec_no_sd

    caplog.clear()
    monkeypatch.setattr(judge_mod, "_client", _AttemptClient(default=ADH_OK))
    with caplog.at_level(logging.INFO, logger="castor-qa-judge"):
        evaluate_adherence_lens("+x", task_dag=[{"task_id": "t"}], model_name=CARBON)
    (adh_no_sd,) = _attempt_lines(caplog)
    assert "lens=adherence trace=-" in adh_no_sd

    caplog.clear()

    class _LensStub:
        def __init__(self):
            self.models = self

        def generate_content(self, model, contents, config):
            return sdk_response(SEC_OK if SEC_MARK in contents else ADH_OK)

    monkeypatch.setattr(judge_mod, "_client", _LensStub())
    monkeypatch.setattr(judge_mod, "platform_fallback_models", lambda model, project_id=None: CHAIN)
    sd = stage_deadline.StageDeadline(
        stage_deadline.budget_for("qa", stage_deadline.StageMode.SYNC),
        trace_id="tr-coord-99",
    )
    with caplog.at_level(logging.INFO, logger="castor-qa-judge"):
        sec, adh, comp = stage_deadline.run_with_deadline(
            sd,
            lambda: DualLensAuditorCoordinator(timeout_seconds=300.0).evaluate_stage_two(
                "+x",
                determ_report={"passed": True, "summary": "ok"},
                task_dag=[{"task_id": "t"}],
                ingress_policy={},
                model_name=NEON,
                platform_facts=build_platform_facts(None, "off", [{"task_id": "t"}]),
            ),
        )
    assert comp.passed and sec.passed and adh.passed
    lines = _attempt_lines(caplog)
    assert len(lines) == 2
    assert any("lens=security trace=tr-coord-99 " in ln and f"model={NEON} " in ln for ln in lines)
    assert any("lens=adherence trace=tr-coord-99 " in ln and f"model={NEON} " in ln for ln in lines)
