"""CUTOFF-TYPED-END: one rule set for every model call whose answer can be cut off at its output limit.

1. The signal is the NAME of candidate 0's finish reason (`finish_reason_name`), never the answer's text, never a
   substring of the enum's text form and never "the JSON did not parse". An answer is cut off exactly when that name is
   MAX_TOKENS. Reading the name covers the google-genai string enum, the legacy vertexai integer enum and a recorded
   plain string alike.
2. The text of a cut-off answer is never used. A gate (a call whose answer is a verdict) parses only an answer that
   finished normally (STOP).
3. One model cut off: the site asks the next model of its cascade and records the attempt (`cut_off_record`).
4. The cascade ends with no usable answer and at least one cut-off: the site raises `ModelOutputTruncatedError`
   (GATE_UNAVAILABLE, reason MODEL_OUTPUT_TRUNCATED, HTTP 502) before any later paid call or side effect. Every
   enclosing "fall back" or "proceed" handler re-raises it. One exception: the architect's plan-contract re-plan under
   PLAN_CONTRACT_ON_EXHAUSTION=STRIP (the default). The complete, audited draft exists there, so the cut-off is a failed
   turn (recorded with its reason) and that draft is stripped of the refused entries; under FAIL the error propagates.
5. The message states numbers and the Settings change that can help, and never carries model text: an attempt that
   failed for another reason is recorded by its outcome and exception type only.

A leaf module beside gate_errors.py and stage_deadline.py: standard library and gate_errors only.
"""

from __future__ import annotations

import enum
from typing import Any, Dict, List, Optional

from gate_errors import GateUnavailableError

FINISH_MAX_TOKENS = "MAX_TOKENS"
FINISH_STOP = "STOP"
MODEL_OUTPUT_TRUNCATED = "MODEL_OUTPUT_TRUNCATED"   # the one reason string of every cut-off end
LOWEST_THINKING_LEVEL = "LOW"                       # the lowest level Settings accepts: nothing to lower below it
OUTCOME_TRUNCATED = "TRUNCATED"                     # an attempt whose answer was cut off
OUTCOME_NO_ANSWER = "NO_ANSWER"                     # a gate attempt that did not finish normally, or had no text

# The Settings names a remedy may use: Thinking Levels > <role>, and <role> Token Limit (Override) for the first two.
SETTINGS_ROLES = ("Architect", "Developer", "Other")


def finish_reason_name(response: Any) -> Optional[str]:
    """The name of candidate 0's finish reason: an enum member's `.name`, a plain string as it is, None for anything
    else (no candidate, no finish reason, a bare integer, a mock). Never raises and never reads the answer's text."""
    try:
        candidates = getattr(response, "candidates", None)
        if not candidates:
            return None
        value = getattr(candidates[0], "finish_reason", None)
    except Exception:  # noqa: BLE001 - an unreadable response has no finish reason
        return None
    if isinstance(value, enum.Enum):   # before str: the google-genai FinishReason is both
        return value.name
    return value if isinstance(value, str) else None


def is_cut_off(response: Any) -> bool:
    return finish_reason_name(response) == FINISH_MAX_TOKENS


def _field(obj: Any, name: str) -> Any:
    """`name` of a request config given as a dict or as an object; None when absent or unreadable."""
    if isinstance(obj, dict):
        return obj.get(name)
    try:
        return getattr(obj, name, None)
    except Exception:  # noqa: BLE001
        return None


def _count(value: Any) -> Optional[int]:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def config_has_thinking_level(config: Any) -> bool:
    """Whether the config actually sent (a dict or a GenerateContentConfig) carries a thinking level. False for None,
    a config with a thinking budget only, or no thinking config. Never raises."""
    return _field(_field(config, "thinking_config"), "thinking_level") is not None


def cut_off_record(model: str, response: Any, config: Any, *,
                   thinking_level: Optional[str], limit_raises_cap: bool) -> Dict[str, Any]:
    """The attempt record of one cut-off answer: numbers only, no model text.

    `config` is the config actually sent; `cap_sent` is its max_output_tokens, None when no bound was sent.
    `thinking_level` is the level that request sent (`config_has_thinking_level`), None when it sent none.
    `limit_raises_cap`: whether a higher token limit for the role can raise the cap (the caller computes it; False
    whenever no bound was sent)."""
    usage = _field(response, "usage_metadata")
    return {
        "model": model,
        "outcome": OUTCOME_TRUNCATED,
        "finish_reason": FINISH_MAX_TOKENS,
        "cap_sent": _count(_field(config, "max_output_tokens")),
        "thoughts_tokens": _count(_field(usage, "thoughts_token_count")),
        "answer_tokens": _count(_field(usage, "candidates_token_count")),
        "prompt_tokens": _count(_field(usage, "prompt_token_count")),
        "thinking_level": thinking_level,
        "limit_raises_cap": limit_raises_cap,
    }


def _remedy(numbers: Dict[str, Any], role: str) -> str:
    """What can help this attempt, from its two recorded facts only. A level already at the lowest is never advised."""
    level = numbers.get("thinking_level")
    changes = [f"raise {role} Token Limit (Override)"] if numbers.get("limit_raises_cap") else []
    if level and level != LOWEST_THINKING_LEVEL:
        changes.append(f"lower Thinking Levels > {role}")
    if changes:
        return " or ".join(changes)
    if level:
        return "thinking is already at its lowest level: use another model or a shorter input"
    return "no setting can help (the model's own output limit)"


def _cut_off_text(numbers: Dict[str, Any], role: str) -> str:
    def shown(key: str) -> str:
        value = numbers.get(key)
        return "unknown" if value is None else str(value)
    cap = numbers.get("cap_sent")
    bound = "no output bound sent (the model's own limit)" if cap is None else f"cap sent {cap} tokens"
    level = numbers.get("thinking_level")
    return (f"cut off ({bound}; thinking {shown('thoughts_tokens')}, answer {shown('answer_tokens')}"
            + (f", thinking level {level}" if level else "") + f"): {_remedy(numbers, role)}")


def _attempt_text(attempt: Dict[str, Any], role: str) -> str:
    """One attempt in words. A cut-off one's numbers are in the record itself, or under its `cut_off` key (the
    developer path's call attempts)."""
    outcome = attempt.get("outcome")
    if outcome == OUTCOME_TRUNCATED:
        nested = attempt.get("cut_off")
        return f"{attempt.get('model')}: {_cut_off_text(nested if isinstance(nested, dict) else attempt, role)}"
    if outcome == OUTCOME_NO_ANSWER:
        return f"{attempt.get('model')}: {outcome} (finish reason {attempt.get('finish_reason') or 'none'})"
    error_type = attempt.get("error_type")
    return f"{attempt.get('model')}: {outcome}" + (f" ({error_type})" if error_type else "")


class ModelOutputTruncatedError(GateUnavailableError):
    """No model of a call site's cascade gave a usable answer and at least one answer was cut off at its output limit.

    Typed gate outcome: error_class GATE_UNAVAILABLE, reason MODEL_OUTPUT_TRUNCATED. HTTP 502: the model answered and
    the answer is unusable. The stage stops: the same settings give the same cut-off, so it is never retried by
    regeneration and never replaced by a generated fallback. `attempts` holds every attempt of the cascade; a model
    that is not listed was not tried."""

    http_status = 502

    def __init__(self, *, site: str, stage: str, settings_role: str, attempts: List[Dict[str, Any]],
                 product_id: Optional[str], trace_id: Optional[str]) -> None:
        if settings_role not in SETTINGS_ROLES:
            raise ValueError(f"settings_role must be one of {SETTINGS_ROLES}, got {settings_role!r}")
        listed = [dict(a) for a in attempts]
        n_cut = sum(1 for a in listed if a.get("outcome") == OUTCOME_TRUNCATED)
        super().__init__(
            f"{MODEL_OUTPUT_TRUNCATED}: {site} got no usable answer; {n_cut} of {len(listed)} model attempt(s) cut "
            f"off at the output limit. " + "; ".join(_attempt_text(a, settings_role) for a in listed),
            reason=MODEL_OUTPUT_TRUNCATED, stage=stage,
            details={"site": site, "product_id": product_id, "trace_id": trace_id, "attempts": listed})
