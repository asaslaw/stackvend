"""
Project Castor: Agent Quality Evaluator & Prompt Streamliner
Uses the architect role's configured Gemini model (resolved via platform settings; default primary model:
gemini-4-neon) to evaluate agent executions against their system instructions and streamline prompts.
"""

import json
import logging
import math
import os
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, NamedTuple, Optional

logger = logging.getLogger("agent-evaluator")

# Typed outcomes of an evaluation that has no valid model answer (nothing is scored and nothing is saved).
EVAL_MODEL_UNAVAILABLE = "EVAL_MODEL_UNAVAILABLE"        # no client answered, the answer was cut off or not JSON
EVAL_MODEL_ANSWER_INVALID = "EVAL_MODEL_ANSWER_INVALID"  # a JSON answer whose scores are not real numbers in 0..1
# Typed outcomes of the prompt streamliner.
STREAMLINE_METHOD_MODEL = "MODEL"                        # the model merged the directives into the prompt
STREAMLINE_METHOD_APPENDED = "APPENDED_NO_MODEL"         # no usable model answer: the directives were appended
STREAMLINE_MODEL_UNAVAILABLE = "STREAMLINE_MODEL_UNAVAILABLE"
STREAMLINE_MODEL_ANSWER_INVALID = "STREAMLINE_MODEL_ANSWER_INVALID"
STREAMLINE_APPENDED_SUMMARY = "No model answered: the directives were appended as a section, not merged."
# The judge reads at most this many characters of the agent output (the rest is not judged).
JUDGED_OUTPUT_CHARS = 8000
SCORE_FIELDS = ("instruction_adherence_score", "grounding_score", "tool_efficiency_score")
# The finish reason of an answer cut off at the output-token limit (google-genai and Vertex AI name it the same).
FINISH_MAX_TOKENS = "MAX_TOKENS"


class EvaluatorInferenceFailed(Exception):
    """No client returned a usable answer. `causes` names each attempt's typed cause, in order: an exception class
    name, MAX_TOKENS (the answer was cut off), EMPTY_ANSWER, or PROJECT_ID_UNSET (the backup client is not
    configured)."""

    def __init__(self, model: str, causes: List[str]):
        self.model = model
        self.causes = list(causes)
        self.cause = "; ".join(self.causes)
        super().__init__(f"no usable answer from model '{model}': {self.cause}")


class EvaluationUnavailable(Exception):
    """Evaluate has no valid model evaluation for `stage`: `code` is EVAL_MODEL_UNAVAILABLE or
    EVAL_MODEL_ANSWER_INVALID, `cause` the typed cause. Nothing was scored."""

    def __init__(self, code: str, stage: str, model: str, cause: str):
        self.code = code
        self.stage = stage
        self.model = model
        self.cause = cause
        super().__init__(f"{code}: stage '{stage}', model '{model}': {cause}")


class StreamlineResult(NamedTuple):
    """The streamliner's result. `method` is MODEL or APPENDED_NO_MODEL; for APPENDED_NO_MODEL `error_class` is
    STREAMLINE_MODEL_UNAVAILABLE or STREAMLINE_MODEL_ANSWER_INVALID and `error_cause` the typed cause."""
    streamlined_prompt: str
    diff_summary: str
    method: str
    error_class: Optional[str] = None
    error_cause: Optional[str] = None


def _model_config() -> Any:
    """The vendored model-family module (shared/gemini_model_config.py), or None when it cannot be imported."""
    try:
        try:
            from shared import gemini_model_config as gmc
        except ImportError:  # pragma: no cover - vendored as a relative package
            from . import gemini_model_config as gmc  # type: ignore
        return gmc
    except Exception as e:  # noqa: BLE001
        logger.error(f"model family rules unavailable ({type(e).__name__}: {e})")
        return None


# NEON-DEFAULT-PRIMARY (owner 11-24): the code default primary model, the one the settings use.
DEFAULT_EVALUATION_MODEL = getattr(_model_config(), "DEFAULT_PRIMARY_MODEL", None) or "gemini-4-neon"


def _settings_module() -> Any:
    """The platform settings module (`shared.settings`, else the vendored relative copy)."""
    try:
        from shared import settings as _settings
    except ImportError:  # pragma: no cover - vendored as a relative package
        from . import settings as _settings  # type: ignore
    return _settings


def get_evaluation_model(db_client: Any = None) -> str:
    """Resolves the evaluation model as the architect role's primary model via platform settings.

    Uses cached platform settings (up to 60 s) through `get_model_cascade_for_agent("architect")[0]`, applying the
    same validation, reset, last-good-settings, and `GEMINI_MODEL` fallback rules as the architect agent.
    `db_client` is kept in the signature for caller compatibility and is not read.
    """
    _ = db_client
    return _settings_module().get_model_cascade_for_agent("architect")[0]


def _family_request_kwargs(model_name: str, types: Any) -> Dict[str, Any]:
    """JUDGE-LEVEL-FAMILY-CONFIG (owner 11-11): {"config": ...} by the model family's rules for an "auxiliary" call,
    or {} when the family adds nothing. A Gemini <= 3.x model (or an id with no family) gets {}: its request stays
    exactly `generate_content(model=..., contents=...)`. A level-family model (Gemini 4 Neon, Hydrogen, Carbon, Argon,
    or a stored LEVEL style) gets ThinkingConfig(thinking_level=<the auxiliary level, models.thinking_levels>) and no
    budget."""
    try:
        try:
            from shared.gemini_model_config import Purpose, adapt_generate_config_kwargs
        except ImportError:  # pragma: no cover - vendored as a relative package
            from .gemini_model_config import Purpose, adapt_generate_config_kwargs  # type: ignore
    except Exception as e:  # noqa: BLE001 - no family rules here: the request is sent as before this change
        logger.error(f"model family rules unavailable for '{model_name}' ({type(e).__name__}: {e}); request sent "
                     "without a config")
        return {}
    kwargs = adapt_generate_config_kwargs(model_name, Purpose.AUXILIARY, {}, types=types)
    return {"config": types.GenerateContentConfig(**kwargs)} if kwargs else {}


class _AttemptFailed(Exception):
    """One client returned no usable answer; `cause` is its typed cause (MAX_TOKENS, EMPTY_ANSWER, PROJECT_ID_UNSET)."""

    def __init__(self, cause: str):
        self.cause = cause
        super().__init__(cause)


def _finish_reason_name(response: Any) -> Optional[str]:
    """The finish reason name of candidate 0 (google-genai: a str enum; Vertex AI: a proto enum), or None when the
    response carries no candidate list or no finish reason. Read from the typed field, never from the answer text."""
    candidates = getattr(response, "candidates", None)
    if not isinstance(candidates, (list, tuple)) or not candidates:
        return None
    value = getattr(candidates[0], "finish_reason", None)
    if value is None:
        return None
    if isinstance(getattr(value, "value", None), str):
        return value.value
    name = getattr(value, "name", None)
    return name if isinstance(name, str) else str(value)


def _answer_text(response: Any) -> str:
    """The text of a complete answer. An answer cut off at the output-token limit (finish reason MAX_TOKENS) is
    _AttemptFailed(MAX_TOKENS) and an answer without text is _AttemptFailed(EMPTY_ANSWER): neither is an answer."""
    if _finish_reason_name(response) == FINISH_MAX_TOKENS:
        raise _AttemptFailed(FINISH_MAX_TOKENS)
    text = getattr(response, "text", None) if response is not None else None
    if not isinstance(text, str) or not text.strip():
        raise _AttemptFailed("EMPTY_ANSWER")
    return text


def _genai_answer(prompt_text: str, model_name: str) -> str:
    """The google-genai client (the model family's request rules, _family_request_kwargs)."""
    from google import genai
    from google.genai import types
    client = genai.Client()
    response = client.models.generate_content(
        model=model_name,
        contents=prompt_text,
        **_family_request_kwargs(model_name, types),
    )
    return _answer_text(response)


def _vertex_answer(prompt_text: str, model_name: str) -> str:
    """The legacy Vertex AI SDK backup client. It sends the bare prompt: no thinking level or other family rule."""
    project_id = os.getenv("PROJECT_ID", "")
    if not project_id:
        raise _AttemptFailed("PROJECT_ID_UNSET")
    import vertexai
    from vertexai.generative_models import GenerativeModel
    # NEON-DEFAULT-PRIMARY: a region that does not serve the model's family (Gemini 4 Argon / Carbon /
    # Neon / Hydrogen) is replaced by the global endpoint (typed rule, gemini_model_config.vertex_location_for).
    location = os.getenv("DEFAULT_GCP_REGION", "us-central1")
    gmc = _model_config()
    if gmc is not None:
        location = gmc.vertex_location_for(model_name, location)
    vertexai.init(project=project_id, location=location)
    model = GenerativeModel(model_name)
    return _answer_text(model.generate_content(prompt_text))


def _inference_clients() -> tuple:
    """The clients in the order they are tried (read at call time)."""
    return (("google-genai", _genai_answer), ("vertexai", _vertex_answer))


def _call_gemini_inference(prompt_text: str, model_name: str) -> str:
    """The model's answer text: the google-genai client first, then the legacy Vertex AI SDK. Raises
    EvaluatorInferenceFailed, naming each attempt's typed cause, only after both failed. An answer cut off at the
    output-token limit (MAX_TOKENS) or without text is a failed attempt, never an answer."""
    causes: List[str] = []
    for client_name, attempt in _inference_clients():
        try:
            return attempt(prompt_text, model_name)
        except _AttemptFailed as e:
            cause = e.cause
        except Exception as e:  # noqa: BLE001 - every client failure is a typed cause of the final error
            cause = type(e).__name__
            logger.warning(f"{client_name} evaluation inference error with {model_name}: {cause}: {e}")
        causes.append(f"{client_name}: {cause}")
    logger.error(f"no usable evaluation answer from {model_name}: {'; '.join(causes)}")
    raise EvaluatorInferenceFailed(model_name, causes)


def _strip_json_fences(raw: str) -> str:
    """The answer without a surrounding markdown code fence."""
    clean_json = raw.strip()
    if clean_json.startswith("```json"):
        clean_json = clean_json[7:]
    if clean_json.startswith("```"):
        clean_json = clean_json[3:]
    if clean_json.endswith("```"):
        clean_json = clean_json[:-3]
    return clean_json.strip()


def is_unit_score(value: Any) -> bool:
    """A real number in 0..1 (not a bool, a string, NaN or infinity). The range is checked before isfinite: an int
    compares with a float exactly, while isfinite raises OverflowError on an int too large for a float."""
    return (isinstance(value, (int, float)) and not isinstance(value, bool) and 0.0 <= value <= 1.0
            and math.isfinite(value))


def _eval_rubric_prompt(stage_name: str, rendered_prompt: str, agent_output: str,
                        context_metadata: Optional[Dict[str, Any]]) -> str:
    context_section = ""
    if context_metadata:
        context_section = f"""
### 3. SUBAGENT TASK BREAKDOWN & FILE ATTRIBUTION CONTEXT:
```json
{json.dumps(context_metadata, indent=2)[:3000]}
```
"""

    return f"""You are the StackVend Agent Quality Auditor.
Audit the following autonomous agent execution. The agent executed stage: '{stage_name}'.

### 1. RENDERED SYSTEM PROMPT & CONSTRAINTS GIVEN TO AGENT:
```
{rendered_prompt[:6000]}
```

### 2. ACTUAL AGENT OUTPUT:
```
{agent_output[:JUDGED_OUTPUT_CHARS]}
```{context_section}

### AUDIT INSTRUCTIONS & RUBRIC:
Evaluate the output strictly against the instructions provided to the agent:
1. **Instruction & Negative Constraint Adherence (0.0 to 1.0)**: Did the agent follow all mandatory rules, schema requirements, and avoid prohibited actions? (e.g. no unauthorized public IPs, proper deletion_protection, correct module usage).
2. **Technical Grounding (0.0 to 1.0)**: Are all GCP APIs, resource configurations, and syntax valid without hallucinations?
3. **Tool & Synthesis Efficiency (0.0 to 1.0)**: Is the output concise, correct, and directly addressing the goal without bloated or unnecessary code?

You MUST respond strictly with a single valid JSON object in this exact schema:
{{
  "instruction_adherence_score": 0.95,
  "grounding_score": 1.0,
  "tool_efficiency_score": 0.90,
  "eval_summary": "Brief 1-2 sentence assessment",
  "constraint_violations": ["Any specific rules violated or empty list if none"],
  "attributed_violations": [
    {{
      "persona": "BACKEND_ENGINEER",
      "file_path": "path/to/file",
      "violation": "Detailed description of violation",
      "severity": "WARNING"
    }}
  ]
}}
Do not include any surrounding markdown fences or text outside the JSON object.
"""


def _parsed_answer(raw: str, stage: str, model: str) -> Any:
    try:
        return json.loads(_strip_json_fences(raw))
    except (ValueError, RecursionError) as e:  # json.JSONDecodeError; RecursionError: a deeply nested answer
        raise EvaluationUnavailable(EVAL_MODEL_UNAVAILABLE, stage, model,
                                    f"the answer is not JSON ({type(e).__name__})") from e


def _invalid(stage: str, model: str, cause: str) -> EvaluationUnavailable:
    return EvaluationUnavailable(EVAL_MODEL_ANSWER_INVALID, stage, model, cause)


def _string_list(value: Any, field: str, stage: str, model: str) -> List[str]:
    """A list of strings (absent: empty); anything else is EVAL_MODEL_ANSWER_INVALID."""
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise _invalid(stage, model, f"{field} is not a list of strings")
    return list(value)


_ATTRIBUTED_KEYS = ("violation", "persona", "file_path", "severity")


def _attributed_list(value: Any, stage: str, model: str) -> List[Dict[str, Optional[str]]]:
    """The attributed violations as the model gave them (violation text required; persona, file path and severity
    text or absent); anything else is EVAL_MODEL_ANSWER_INVALID."""
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, dict) for v in value):
        raise _invalid(stage, model, "attributed_violations is not a list of objects")
    out = []
    for item in value:
        entry = {k: item.get(k) for k in _ATTRIBUTED_KEYS}
        if not isinstance(entry["violation"], str) or any(v is not None and not isinstance(v, str)
                                                         for v in entry.values()):
            raise _invalid(stage, model, "an attributed violation is not text")
        out.append(entry)
    return out


def _checked_answer(parsed: Any, stage: str, model: str) -> Dict[str, Any]:
    """The validated scores and texts of a parsed answer. Each score must be a real number in 0..1: there is no
    default score, and a missing summary stays empty."""
    if not isinstance(parsed, dict):
        raise _invalid(stage, model, f"the answer is a JSON {type(parsed).__name__}, not an object")
    bad = [f for f in SCORE_FIELDS if not is_unit_score(parsed.get(f))]
    if bad:
        raise _invalid(stage, model, "not a real number in 0..1: " + ", ".join(bad))
    summary = parsed.get("eval_summary")
    if summary is not None and not isinstance(summary, str):
        raise _invalid(stage, model, "eval_summary is not text")
    return {
        **{f: float(parsed[f]) for f in SCORE_FIELDS},
        "eval_summary": summary or "",
        "constraint_violations": _string_list(parsed.get("constraint_violations"), "constraint_violations",
                                              stage, model),
        "attributed_violations": _attributed_list(parsed.get("attributed_violations"), stage, model),
    }


def evaluate_agent_execution(
    stage_name: str,
    rendered_prompt: str,
    agent_output: str,
    context_metadata: Optional[Dict[str, Any]] = None,
    db_client: Any = None,
) -> Dict[str, Any]:
    """
    Evaluates an agent's output against its rendered system prompt with the evaluation model.
    Returns a structured dictionary matching AgentEvalMetric. Raises EvaluationUnavailable when no model answers, the
    answer was cut off or is not JSON (EVAL_MODEL_UNAVAILABLE, the cause names each client's typed cause, MAX_TOKENS
    for a cut-off answer), or its scores are not real numbers in 0..1 (EVAL_MODEL_ANSWER_INVALID). There is no
    heuristic score.
    """
    model_name = get_evaluation_model(db_client)
    eval_rubric_prompt = _eval_rubric_prompt(stage_name, rendered_prompt, agent_output, context_metadata)
    try:
        raw_resp = _call_gemini_inference(eval_rubric_prompt, model_name)
    except EvaluatorInferenceFailed as e:
        raise EvaluationUnavailable(EVAL_MODEL_UNAVAILABLE, stage_name, model_name, e.cause) from e
    checked = _checked_answer(_parsed_answer(raw_resp, stage_name, model_name), stage_name, model_name)
    return {
        **checked,
        "eval_judge_model": model_name,
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
    }


def _appended_result(base_prompt: str, directives: List[str], error_class: str, cause: str) -> StreamlineResult:
    """The deterministic no-model result: the directives appended as a section, typed APPENDED_NO_MODEL."""
    logger.warning(f"{error_class}: prompt streamliner had no usable model answer ({cause}); the directives were "
                   "appended as a section")
    appended = base_prompt.rstrip() + "\n\n### OPERATIONAL DIRECTIVES:\n" + "\n".join(f"- {d}" for d in directives)
    return StreamlineResult(appended, STREAMLINE_APPENDED_SUMMARY, STREAMLINE_METHOD_APPENDED, error_class, cause)


def streamline_agent_prompt(
    agent_role: str,
    base_prompt: str,
    directives: List[str],
    db_client: Any = None,
) -> StreamlineResult:
    """
    Invokes the evaluation model to consolidate ad-hoc directives into a clean, unified system prompt.
    Returns a StreamlineResult: method MODEL with the model's merged prompt, or APPENDED_NO_MODEL (the directives
    appended as a section) when no model answered (STREAMLINE_MODEL_UNAVAILABLE) or its answer has no merged prompt
    (STREAMLINE_MODEL_ANSWER_INVALID). Nothing is saved here.
    """
    model_name = get_evaluation_model(db_client)

    prompt_refactor_query = f"""You are the StackVend Chief Prompt Engineer.
We have an agent ({agent_role}) whose system prompt has accumulated several operational directives over time.
Refactor and merge these directives directly into the base system prompt instructions.

### BASE SYSTEM PROMPT:
```
{base_prompt}
```

### ACCUMULATED DIRECTIVES TO CONSOLIDATE:
{json.dumps(directives, indent=2)}

### INSTRUCTIONS:
1. Merge the directives seamlessly into the relevant sections of the base prompt.
2. Remove any redundancies, duplicate instructions, or contradictory phrases.
3. Keep the prompt concise, authoritative, and structured.
4. Preserve all existing schema requirements, JSON formats, and API references.

Respond strictly with a JSON object in this format:
{{
  "streamlined_prompt": "The complete refined system prompt...",
  "diff_summary": "1-2 sentence description of changes made"
}}
"""

    try:
        parsed = json.loads(_strip_json_fences(_call_gemini_inference(prompt_refactor_query, model_name)))
    except EvaluatorInferenceFailed as e:
        return _appended_result(base_prompt, directives, STREAMLINE_MODEL_UNAVAILABLE, e.cause)
    except (ValueError, RecursionError) as e:  # json.JSONDecodeError; RecursionError: a deeply nested answer
        return _appended_result(base_prompt, directives, STREAMLINE_MODEL_UNAVAILABLE,
                                f"the answer is not JSON ({type(e).__name__})")
    merged = parsed.get("streamlined_prompt") if isinstance(parsed, dict) else None
    if not isinstance(merged, str) or not merged.strip():
        return _appended_result(base_prompt, directives, STREAMLINE_MODEL_ANSWER_INVALID,
                                "the answer has no streamlined_prompt text")
    summary = parsed.get("diff_summary")
    return StreamlineResult(merged, summary if isinstance(summary, str) else "", STREAMLINE_METHOD_MODEL)
