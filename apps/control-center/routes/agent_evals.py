"""
StackVend: Agent Glass Pane & Evaluation Routes
Exposes endpoints for prompt/output trace inspection, model-as-a-judge evaluations of recorded agent output (logged in
`agent_evaluations`), operator reviews (`agent_feedback`), the figures computed from those two logs, prompt directives,
and prompt streamlining.
"""

from datetime import datetime, timezone
import json
import logging
import os
import threading
import time
import uuid
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple

from fastapi import APIRouter, Request
from authz import ADMIN, TRACE, require

from auth import verify_admin_access
from config import PROJECT_ID, DynamicHTTPException as HTTPException
from db import db
from schemas import (
    AgentAttachedSkill,
    AgentAuditExceptionsResponse,
    AgentDetailsResponse,
    AgentEvalMetric,
    AgentEvaluationException,
    AgentHealthMetric,
    ApplyDirectiveRequest,
    FeedbackRating,
    GlassPaneOverviewResponse,
    HumanFeedbackRecord,
    MetricsStatus,
    StageExecutionTraceRecord,
    SubmitFeedbackRequest,
    StreamlinePromptResponse,
    UserRole,
)

try:
    from shared.agent_evaluator import (
        JUDGED_OUTPUT_CHARS,
        SCORE_FIELDS,
        EvaluationUnavailable,
        evaluate_agent_execution,
        get_evaluation_model,
        is_unit_score,
        streamline_agent_prompt,
    )
except ImportError:
    from .shared.agent_evaluator import (
        JUDGED_OUTPUT_CHARS,
        SCORE_FIELDS,
        EvaluationUnavailable,
        evaluate_agent_execution,
        get_evaluation_model,
        is_unit_score,
        streamline_agent_prompt,
    )

try:
    from shared.settings import (
        PlatformSettingsInvalid,
        get_model_cascade_for_agent,
        get_platform_settings,
        invalidate_settings_cache,
        model_default_reason,
        validate_settings_document,
    )
except ImportError:
    from .shared.settings import (
        PlatformSettingsInvalid,
        get_model_cascade_for_agent,
        get_platform_settings,
        invalidate_settings_cache,
        model_default_reason,
        validate_settings_document,
    )

logger = logging.getLogger("control-center-agent-evals")


def _write_validated_settings(doc_ref, settings_dict):
    """FD-4AK validate-on-write: the directive endpoints store the whole settings document back, so the whole document
    is validated first; an invalid one (e.g. a bad field already stored out of band) is refused (422), never stored.
    FD-4CI-b: a directive change is a settings change, so Config Version moves: a Settings page loaded before it
    cannot save over it (PUT /api/settings answers 409 SETTINGS_VERSION_CONFLICT)."""
    version = settings_dict.get("version")
    settings_dict["version"] = (version if isinstance(version, int) and not isinstance(version, bool) else 1) + 1
    try:
        validate_settings_document(settings_dict)
    except PlatformSettingsInvalid as e:
        raise HTTPException(status_code=422, detail={"code": e.code, "message": e.message, "errors": e.errors})
    doc_ref.set(settings_dict, merge=True)
    # FD-4CI-b RT F3: the next GET / PUT on this instance sees the new version (no false 409 for the same admin)
    invalidate_settings_cache()

router = APIRouter(tags=["Agent Glass Pane & Evals"])


# ==============================================================================
# Evaluate, the evaluation log and reviews
# ==============================================================================

EVAL_LOG_COLLECTION = "agent_evaluations"   # one small record per evaluation made with Evaluate (the record of truth)
FEEDBACK_COLLECTION = "agent_feedback"      # one record per operator review
EVAL_LOG_READ = 1000                        # the newest evaluations read (single-field order, automatic index)
EVAL_LOG_FIELDS = [
    "evaluation_id", "trace_id", "stage_doc_id", "role_key", "persona", "task_id", "output_created_at",
    "evaluated_at", "evaluated_by", "instruction_adherence_score", "grounding_score", "tool_efficiency_score",
    "judge_model", "constraint_violations", "attributed_violations", "summary", "output_snippet", "output_chars",
    "judged_chars", "workload_id",
]
LOG_MAX_VIOLATIONS = 20
LOG_MAX_VIOLATION_CHARS = 300
LOG_MAX_SUMMARY_CHARS = 2000
LOG_SNIPPET_CHARS = 400
JUNIOR_PREFIX = "developer_junior_"
# The rendered prompt the Control Center itself wrote into stand-in architect records before evaluations were logged.
STANDIN_ARCHITECT_PROMPT = "System prompt for stage: architect"

# Typed status of a stage record in the Evaluate modal.
STATUS_EVALUATED = "EVALUATED"                  # a logged evaluation of the current output
STATUS_OUTPUT_CHANGED = "OUTPUT_CHANGED"        # logged evaluations exist, of an earlier output of this record
STATUS_LEGACY_UNCHECKED = "LEGACY_UNCHECKED"    # an evaluation stored before the log existed: not checked, not counted
STATUS_STORED_UNREADABLE = "STORED_UNREADABLE"  # a stored evaluation that does not validate
STATUS_NOT_EVALUATED = "NOT_EVALUATED"          # recorded agent output, no evaluation yet
STATUS_NOTHING_RECORDED = "NOTHING_RECORDED"    # no recorded agent output that Evaluate can score
STATUS_EVALUATION_UNREADABLE = "EVALUATION_UNREADABLE"  # the evaluation log could not be read (see metrics_status)

# Review -> role (roster key) for stages without a sub-agent; any other (stage, sub-agent) pair is not counted.
REVIEW_ROLE_BY_STAGE = {"compliance": "compliance", "qa": "qa-reviewer", "finops": "finops",
                        "terraform": "gcp-devops", "sre": "sre"}


def _junior_personas() -> Tuple[str, ...]:
    """The six junior persona values, from the roster keys developer_junior_<persona lower case>."""
    return tuple(k[len(JUNIOR_PREFIX):].upper() for k in AGENT_ROSTER_REGISTRY if k.startswith(JUNIOR_PREFIX))


def _eval_target(stage: str, subagent: Optional[str]) -> Optional[Tuple[str, Optional[str]]]:
    """(recorded document id, persona) Evaluate scores for (stage, subagent), by exact ids only; the document id is
    also the role key. None: nothing is recorded for that pair (the critic writes only the consensus record; no
    other stage records agent output)."""
    sub = (subagent or "").strip()
    if stage == "architect" and sub in ("", "lead"):
        return "architect", None
    if stage == "developer" and sub.upper() in _junior_personas():
        return f"{JUNIOR_PREFIX}{sub.lower()}", sub.upper()
    return None


def _recorded(doc_id: str, persona: Optional[str], data: Dict[str, Any]) -> bool:
    """True when the stage record holds output an agent wrote, by exact values: the architect's record names its
    stage and is not a Control Center stand-in; a persona record carries the persona the swarm wrote; the output is
    a non-empty string that is not the stand-in text."""
    output = data.get("agent_output")
    if not isinstance(output, str) or not output or output == f"Stage {doc_id} executed successfully.":
        return False
    if persona is None:
        return data.get("stage_name") == "architect" and data.get("rendered_prompt") != STANDIN_ARCHITECT_PROMPT
    return data.get("subagent_persona") == persona


def _review_role(stage: str, subagent: Optional[str]) -> Optional[str]:
    """The roster key a review on (stage, subagent) counts for, or None (not counted)."""
    sub = (subagent or "").strip()
    if stage == "architect":
        return {"": "architect", "lead": "architect", "critic": "architect_critic"}.get(sub)
    if stage == "developer":
        if not sub:
            return "developer"
        return f"{JUNIOR_PREFIX}{sub.lower()}" if sub.upper() in _junior_personas() else None
    return None if sub else REVIEW_ROLE_BY_STAGE.get(stage)


def _stage_trace_ref(trace_id: str, doc_id: str) -> Any:
    return db.collection("pipeline_executions").document(trace_id).collection("stage_traces").document(doc_id)


def _recorded_target(trace_id: str, stage: str, subagent: Optional[str]) -> Optional[Tuple[str, Optional[str], Any, Dict[str, Any]]]:
    """(document id, persona, document reference, data) of the recorded agent output for the request, or None."""
    target = _eval_target(stage, subagent)
    if target is None:
        return None
    doc_id, persona = target
    ref = _stage_trace_ref(trace_id, doc_id)
    snap = ref.get()
    data = (snap.to_dict() or {}) if snap.exists else {}
    if not snap.exists or not _recorded(doc_id, persona, data):
        return None
    return doc_id, persona, ref, data


def _signed_in_email(request: Any) -> Optional[str]:
    """The authenticated user's e-mail address (set by the auth middleware), or None."""
    email = getattr(getattr(request, "state", None), "user_email", None)
    return email.strip() if isinstance(email, str) and email.strip() else None


def _no_identity(code: str, what: str) -> HTTPException:
    return HTTPException(status_code=500, detail={"code": code, "message": f"The request has no signed-in user; {what}."})


def _cut_metric(metric: Dict[str, Any]) -> Dict[str, Any]:
    """The evaluation with its texts cut to the log's bounds (the same values go to the log, the stage record and the
    answer); every text of an attributed violation (violation, persona, file path, severity) is cut like a violation."""
    return {
        **metric,
        "eval_summary": metric["eval_summary"][:LOG_MAX_SUMMARY_CHARS],
        "constraint_violations": [v[:LOG_MAX_VIOLATION_CHARS] for v in metric["constraint_violations"][:LOG_MAX_VIOLATIONS]],
        "attributed_violations": [{k: v[:LOG_MAX_VIOLATION_CHARS] if isinstance(v, str) else v for k, v in av.items()}
                                  for av in metric["attributed_violations"][:LOG_MAX_VIOLATIONS]],
    }


def _run_workload_id(trace_id: str) -> Optional[str]:
    """The run's workload id (its `product_id`), read with a field mask; None when it is not recorded."""
    try:
        snap = db.collection("pipeline_executions").document(trace_id).get(field_paths=["product_id"])
    except Exception as e:  # noqa: BLE001 - an optional label of the log record; the evaluation itself is valid
        logger.error(f"EVAL_WORKLOAD_ID_UNREAD: pipeline_executions/{trace_id} product_id not read "
                     f"({type(e).__name__}: {e}); the evaluation is logged without a workload id")
        return None
    value = (snap.to_dict() or {}).get("product_id") if snap.exists else None
    return value if isinstance(value, str) and value else None


def _evaluation_log_record(evaluation_id: str, trace_id: str, doc_id: str, persona: Optional[str],
                           data: Dict[str, Any], metric: Dict[str, Any], evaluated_by: str) -> Dict[str, Any]:
    """The log record of one evaluation: scores, judge, cut texts and the start of the judged output; no prompt text
    and no full output."""
    output = data["agent_output"]
    task_id, created = data.get("task_id"), data.get("created_at")
    return {
        "evaluation_id": evaluation_id,
        "trace_id": trace_id,
        "stage_doc_id": doc_id,
        "role_key": doc_id,
        "persona": persona,
        "task_id": task_id if persona and isinstance(task_id, str) else None,
        "output_created_at": created if isinstance(created, str) else None,
        "evaluated_at": metric["evaluated_at"],
        "evaluated_by": evaluated_by,
        **{f: metric[f] for f in SCORE_FIELDS},
        "judge_model": metric["eval_judge_model"],
        "input_source": "RECORDED",
        "judge": "MODEL",
        "constraint_violations": metric["constraint_violations"],
        "attributed_violations": metric["attributed_violations"],
        "summary": metric["eval_summary"],
        "output_snippet": output[:LOG_SNIPPET_CHARS],
        "output_chars": len(output),
        "judged_chars": min(len(output), JUDGED_OUTPUT_CHARS),
        "workload_id": _run_workload_id(trace_id),
    }


def _metric_from(fields: Dict[str, Any]) -> Optional[AgentEvalMetric]:
    """An AgentEvalMetric from stored evaluation fields, or None when they do not validate (a score that is not a real
    number in 0..1, a missing judge or time, a wrong type)."""
    if not isinstance(fields, dict) or not all(is_unit_score(fields.get(f)) for f in SCORE_FIELDS):
        return None
    try:
        return AgentEvalMetric(**fields)
    except (TypeError, ValueError):   # pydantic's ValidationError is a ValueError
        return None


def _metric_from_log(rec: Dict[str, Any]) -> Optional[AgentEvalMetric]:
    return _metric_from({
        **{f: rec.get(f) for f in SCORE_FIELDS},
        "eval_judge_model": rec.get("judge_model"),
        "eval_summary": rec.get("summary") or "",
        "constraint_violations": rec.get("constraint_violations") or [],
        "attributed_violations": rec.get("attributed_violations") or [],
        "evaluated_at": rec.get("evaluated_at"),
    })


def _named_evaluation_id(stored: Any) -> Optional[str]:
    """The log record id a stored evaluation names (set by Evaluate since the log exists), or None."""
    evaluation_id = stored.get("evaluation_id") if isinstance(stored, dict) else None
    return evaluation_id if isinstance(evaluation_id, str) and evaluation_id else None


def _logged_by_id(trace_id: str, doc_id: str, evaluation_id: str) -> Optional[Dict[str, Any]]:
    """The log record `evaluation_id`, read by id; None when it does not exist or is not an evaluation of this stage
    record (its trace and stage document must match). A read failure is MetricsUnavailable."""
    try:
        snap = db.collection(EVAL_LOG_COLLECTION).document(evaluation_id).get()
    except Exception as e:  # noqa: BLE001 - typed below
        logger.error(f"METRICS_UNAVAILABLE: {EVAL_LOG_COLLECTION}/{evaluation_id} not read ({type(e).__name__}: {e})")
        raise MetricsUnavailable("read by id", type(e).__name__) from e
    rec = (snap.to_dict() or {}) if snap.exists else {}
    if rec.get("trace_id") == trace_id and rec.get("stage_doc_id") == doc_id:
        return rec
    if snap.exists:
        logger.error(f"EVAL_LOG_RECORD_MISMATCH: {trace_id}/{doc_id} names {evaluation_id}, an evaluation of "
                     f"{rec.get('trace_id')}/{rec.get('stage_doc_id')}; it is not shown")
    return None


def _log_records_for(trace_id: str, doc_id: str, evaluation_id: Optional[str]) -> List[Dict[str, Any]]:
    """The logged evaluations of one stage record, newest first. The record the stage record names is read by id
    when the newest log records (this instance's cache, up to a minute old, or the newest EVAL_LOG_READ) do not hold
    it, so a fresh or an old evaluation is never hidden behind another one. MetricsUnavailable when a read fails."""
    records = [r for r in _read_metrics()["evaluations"]
               if r.get("trace_id") == trace_id and r.get("stage_doc_id") == doc_id]
    if evaluation_id is None or any(r.get("evaluation_id") == evaluation_id for r in records):
        return records
    named = _logged_by_id(trace_id, doc_id, evaluation_id)
    if named is None:
        return records
    # stable sort: on an equal time the record the stage record names stays first
    return sorted([named] + records, key=lambda r: str(r.get("evaluated_at") or ""), reverse=True)


def _stage_eval_status(trace_id: str, doc_id: str, data: Dict[str, Any]) -> Tuple[str, Optional[AgentEvalMetric]]:
    """The typed status of a recorded stage and the evaluation to show with it (None: none to show).
    MetricsUnavailable when the evaluation log cannot be read."""
    stored = data.get("eval_metric")
    evaluation_id = _named_evaluation_id(stored)
    logged = _log_records_for(trace_id, doc_id, evaluation_id)
    if logged:
        current = [r for r in logged if r.get("output_created_at") == data.get("created_at")]
        if not current:
            return STATUS_OUTPUT_CHANGED, None
        metric = _metric_from_log(current[0])
        return (STATUS_EVALUATED, metric) if metric is not None else (STATUS_STORED_UNREADABLE, None)
    if stored is None:
        return STATUS_NOT_EVALUATED, None
    if evaluation_id is not None:   # names a log record this stage record does not have: not shown, not counted
        return STATUS_STORED_UNREADABLE, None
    metric = _metric_from(stored)
    return (STATUS_LEGACY_UNCHECKED, metric) if metric is not None else (STATUS_STORED_UNREADABLE, None)


def _trace_record(trace_id: str, doc_id: str, data: Dict[str, Any], status: str,
                  metric: Optional[AgentEvalMetric],
                  metrics_status: Optional[MetricsStatus] = None) -> StageExecutionTraceRecord:
    stage_name, created = data.get("stage_name"), data.get("created_at")
    return StageExecutionTraceRecord(
        trace_id=trace_id,
        stage_name=stage_name if isinstance(stage_name, str) and stage_name else doc_id,
        rendered_prompt=str(data.get("rendered_prompt") or ""),
        agent_output=str(data.get("agent_output") or ""),
        created_at=created if isinstance(created, str) else None,
        eval_metric=metric,
        human_feedback=data.get("human_feedback"),
        is_few_shot_candidate=bool(data.get("is_few_shot_candidate")),
        status=status,
        metrics_status=metrics_status,
    )


def _nothing_recorded_record(trace_id: str, doc_id: str, data: Dict[str, Any]) -> StageExecutionTraceRecord:
    """A stage record with no agent output Evaluate can score (decided by _eval_target and _recorded, exact values
    only): its review is shown, its prompt and output are not. Only the architect and the swarm write agent output;
    any other text in such a record is one an older Control Center wrote (a stand-in), not an agent's."""
    return StageExecutionTraceRecord(
        trace_id=trace_id,
        stage_name=doc_id,
        human_feedback=data.get("human_feedback"),
        is_few_shot_candidate=bool(data.get("is_few_shot_candidate")),
        status=STATUS_NOTHING_RECORDED,
    )


def _critic_record(trace_id: str) -> StageExecutionTraceRecord:
    """The red-team critic's answer: its prompt and the consensus record as output (the Red-Team Gauntlet tab draws
    from it), with the critic's own soundness score. The critic records no output Evaluate can score."""
    try:
        from shared.builtin_prompts import ARCHITECT_RED_TEAM_CRITIC_PROMPT
    except ImportError:
        ARCHITECT_RED_TEAM_CRITIC_PROMPT = "You are StackVend's Principal Red-Team Reviewer and DAG Auditor."
    run_ref = db.collection("pipeline_executions").document(trace_id)
    trace_snap = run_ref.collection("stage_traces").document("architect").get()
    run_snap = run_ref.get()
    trace_data = (trace_snap.to_dict() or {}) if trace_snap.exists else {}
    run_data = (run_snap.to_dict() or {}) if run_snap.exists else {}
    run_details = (((run_data.get("stages") or {}).get("architect") or {}).get("details") or {})
    consensus = trace_data.get("architect_consensus") or run_details.get("architect_consensus")
    soundness = consensus.get("soundness_score") if isinstance(consensus, dict) else None
    created = trace_data.get("created_at") or run_data.get("started_at")
    return StageExecutionTraceRecord(
        trace_id=trace_id,
        stage_name="architect_critic",
        rendered_prompt=ARCHITECT_RED_TEAM_CRITIC_PROMPT.strip(),
        agent_output=json.dumps(consensus if consensus else {"message": "No consensus telemetry recorded for this execution"}, indent=2),
        created_at=created if isinstance(created, str) else None,
        status=STATUS_NOTHING_RECORDED,
        critic_soundness=float(soundness) if is_unit_score(soundness) else None,
    )


@router.get(
    "/api/pipeline/executions/{trace_id}/stages/{stage_name}/eval",
    response_model=StageExecutionTraceRecord,
    dependencies=[require(TRACE())],
)
def get_stage_execution_eval(
    trace_id: str,
    stage_name: str,
    subagent: Optional[str] = None,
    request: Request = None,
):
    """
    The recorded prompt and agent output of a pipeline stage or junior specialist, its human review, and a typed
    `status`: EVALUATED (a logged evaluation of this output), OUTPUT_CHANGED, LEGACY_UNCHECKED, STORED_UNREADABLE,
    NOT_EVALUATED, NOTHING_RECORDED (no prompt or output shown: none an agent wrote) or EVALUATION_UNREADABLE (the
    evaluation log could not be read: `metrics_status` says why; the prompt and output are still shown). No
    evaluation is synthesized; the critic's own score is `critic_soundness`.
    """
    if not db:
        raise HTTPException(status_code=503, detail="Database unavailable")

    clean_stage = stage_name.lower().strip()
    sub = (subagent or "").strip()
    if clean_stage == "architect" and sub == "critic":
        return _critic_record(trace_id)

    target = _eval_target(clean_stage, sub)
    doc_id = target[0] if target else (f"{clean_stage}_junior_{sub.lower()}" if sub else clean_stage)
    snap = _stage_trace_ref(trace_id, doc_id).get()
    if not snap.exists:
        if not db.collection("pipeline_executions").document(trace_id).get().exists:
            raise HTTPException(status_code=404, detail=f"Trace '{trace_id}' not found")
        return StageExecutionTraceRecord(trace_id=trace_id, stage_name=doc_id, status=STATUS_NOTHING_RECORDED)

    data = snap.to_dict() or {}
    if target is None or not _recorded(doc_id, target[1], data):
        return _nothing_recorded_record(trace_id, doc_id, data)
    try:
        status, metric = _stage_eval_status(trace_id, doc_id, data)
    except MetricsUnavailable as e:
        # the recorded prompt and output are still shown; only the evaluation part is unavailable
        return _trace_record(trace_id, doc_id, data, STATUS_EVALUATION_UNREADABLE, None,
                             MetricsStatus(code=e.code, message=e.message()))
    return _trace_record(trace_id, doc_id, data, status, metric)


@router.post(
    "/api/pipeline/executions/{trace_id}/stages/{stage_name}/evaluate",
    response_model=AgentEvalMetric,
    dependencies=[require(TRACE(manager=True))],
)
def run_stage_evaluation(
    trace_id: str,
    stage_name: str,
    subagent: Optional[str] = None,
    request: Request = None,
):
    """
    Evaluates the recorded agent output of a stage (the architect's plan or a junior persona's files) with the
    evaluation model. 409 EVAL_NOTHING_RECORDED when nothing is recorded; 503 EVAL_MODEL_UNAVAILABLE /
    EVAL_MODEL_ANSWER_INVALID when there is no valid model evaluation (nothing is written). A valid evaluation is
    logged in `agent_evaluations` first, then set as the stage record's `eval_metric`.
    """
    if not db:
        raise HTTPException(status_code=503, detail="Database unavailable")
    evaluated_by = _signed_in_email(request)
    if evaluated_by is None:
        raise _no_identity("EVAL_NO_IDENTITY", "nothing was evaluated")

    found = _recorded_target(trace_id, stage_name.lower().strip(), subagent)
    if found is None:
        raise HTTPException(status_code=409, detail={"code": "EVAL_NOTHING_RECORDED",
                                                     "message": "This stage has no recorded agent output to evaluate."})
    doc_id, persona, doc_ref, data = found
    try:
        metric = _cut_metric(evaluate_agent_execution(
            stage_name=doc_id,
            rendered_prompt=str(data.get("rendered_prompt") or ""),
            agent_output=data["agent_output"],
            db_client=db,
        ))
    except EvaluationUnavailable as e:
        logger.error(f"{e.code}: Evaluate on {trace_id}/{doc_id} with {e.model}: {e.cause}; nothing was saved")
        raise HTTPException(status_code=503, detail={"code": e.code, "message": f"No valid evaluation from model "
                                                     f"'{e.model}' ({e.cause}); nothing was saved."})

    evaluation_id = f"ev-{uuid.uuid4().hex}"
    _write_evaluation_log(evaluation_id, _evaluation_log_record(evaluation_id, trace_id, doc_id, persona, data,
                                                                metric, evaluated_by))
    _drop_metrics_cache()   # the figures of this instance include it from now on (also when the next write fails)
    try:
        doc_ref.set({"eval_metric": {**metric, "evaluation_id": evaluation_id}}, merge=["eval_metric"])
    except Exception as e:  # noqa: BLE001 - typed below; the log record stays (it is the record of truth)
        logger.error(f"EVAL_TRACE_WRITE_FAILED: {trace_id}/{doc_id} ({type(e).__name__}: {e}); evaluation "
                     f"{evaluation_id} is logged")
        raise HTTPException(status_code=503, detail={"code": "EVAL_TRACE_WRITE_FAILED", "message": (
            f"The evaluation was logged ({evaluation_id}) but the stage record was not updated ({type(e).__name__}).")})
    return AgentEvalMetric(**metric)


def _write_evaluation_log(evaluation_id: str, record: Dict[str, Any]) -> None:
    """Writes the log record; a failure is 503 EVAL_LOG_WRITE_FAILED (nothing else is written)."""
    try:
        db.collection(EVAL_LOG_COLLECTION).document(evaluation_id).set(record)
    except Exception as e:  # noqa: BLE001 - typed below
        logger.error(f"EVAL_LOG_WRITE_FAILED: {EVAL_LOG_COLLECTION}/{evaluation_id} ({type(e).__name__}: {e})")
        raise HTTPException(status_code=503, detail={"code": "EVAL_LOG_WRITE_FAILED", "message": (
            f"The evaluation could not be logged ({type(e).__name__}); nothing was saved.")})


@router.post(
    "/api/pipeline/executions/{trace_id}/stages/{stage_name}/feedback",
    response_model=HumanFeedbackRecord,
    dependencies=[require(TRACE(manager=True))],
)
def submit_stage_feedback(
    trace_id: str,
    stage_name: str,
    payload: SubmitFeedbackRequest,
    subagent: Optional[str] = None,
    request: Request = None,
):
    """
    Records an operator review (👍/👎/needs revision, comments, tags) with the sub-agent it is for and the roster key it
    counts for. Written to the recorded stage document when there is one, and always to `agent_feedback`.
    """
    if not db:
        raise HTTPException(status_code=503, detail="Database unavailable")
    reviewer_email = _signed_in_email(request)
    if reviewer_email is None:
        raise _no_identity("FEEDBACK_NO_IDENTITY", "the review was not recorded")

    clean_stage = stage_name.lower().strip()
    sub = (subagent or "").strip() or None
    record = HumanFeedbackRecord(
        feedback_id=f"fb-{uuid.uuid4().hex}",
        trace_id=trace_id,
        stage_name=clean_stage,
        subagent=sub,
        role_key=_review_role(clean_stage, sub),
        rating=payload.rating,
        reviewer_email=reviewer_email,
        feedback_text=payload.feedback_text,
        tags=payload.tags,
        timestamp=datetime.now(timezone.utc).isoformat(),
    )

    found = _recorded_target(trace_id, clean_stage, sub)
    if found is not None:
        found[2].set(
            {
                "human_feedback": record.model_dump(),
                "is_few_shot_candidate": payload.rating == FeedbackRating.THUMBS_UP,
            },
            merge=True,
        )

    # The platform-wide review log the Glass Pane counts.
    try:
        db.collection(FEEDBACK_COLLECTION).document(record.feedback_id).set(record.model_dump())
    except Exception as e:  # noqa: BLE001 - typed below; the stage-record write is idempotent, a retry is safe
        logger.error(f"FEEDBACK_LOG_WRITE_FAILED: {FEEDBACK_COLLECTION}/{record.feedback_id} ({type(e).__name__}: {e})")
        raise HTTPException(status_code=503, detail={"code": "FEEDBACK_LOG_WRITE_FAILED", "message": (
            f"The review could not be logged ({type(e).__name__}).")})
    _drop_metrics_cache()
    return record


@router.post(
    "/api/pipeline/executions/{trace_id}/stages/{stage_name}/promote-example",
    dependencies=[require(ADMIN)],
)
def promote_stage_to_few_shot_skill(
    trace_id: str,
    stage_name: str,
    request: Request = None,
):
    """
    Promotes a 5-star / 👍 execution into a reusable few-shot skill example.
    Strictly requires ADMIN role.
    """
    if request:
        verify_admin_access(request)
    if not db:
        raise HTTPException(status_code=503, detail="Database unavailable")
    created_by = _signed_in_email(request)
    if created_by is None:
        raise _no_identity("PROMOTE_NO_IDENTITY", "the example was not saved")

    clean_stage = stage_name.lower().strip()
    doc = (
        db.collection("pipeline_executions")
        .document(trace_id)
        .collection("stage_traces")
        .document(clean_stage)
        .get()
    )
    if not doc.exists:
        raise HTTPException(status_code=404, detail="Stage trace record not found")

    data = doc.to_dict() or {}
    agent_output = data.get("agent_output", "")
    target_skill_id = f"golden-{clean_stage}-example-{trace_id[:8]}"

    skill_payload = {
        "skill_id": target_skill_id,
        "name": f"Golden Example: {clean_stage.capitalize()} ({trace_id[:8]})",
        "source_type": "CUSTOM",
        "target_agent": f"{clean_stage.upper()}_AGENT",
        "description": f"Curated high-performing execution example from trace {trace_id}.",
        "trigger_keywords": [clean_stage, "example", "golden"],
        "always_active": False,
        "instructions_markdown": f"### EXEMPLAR OUTPUT REFERENCE:\n```json\n{agent_output}\n```",
        "is_builtin": False,
        "is_active": True,
        "created_by": created_by,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }

    db.collection("custom_skills").document(target_skill_id).set(skill_payload)
    return {
        "status": "PROMOTED",
        "skill_id": target_skill_id,
        "message": f"Saved trace {trace_id} output as golden skill example '{target_skill_id}'.",
    }


@router.post(
    "/api/platform/agents/{agent_role}/directives",
    dependencies=[require(ADMIN)],
)
def apply_prompt_directive(
    agent_role: str,
    payload: ApplyDirectiveRequest,
    request: Request = None,
):
    """
    Appends a new operational instruction directive for an agent role.
    Strictly enforces a hard ceiling of 5 active directives per agent to prevent prompt bloat.
    Requires ADMIN role.
    """
    if request:
        verify_admin_access(request)
    if not db:
        raise HTTPException(status_code=503, detail="Database unavailable")

    clean_role = agent_role.upper().strip()
    clean_dir = payload.directive.strip()
    if not clean_dir:
        raise HTTPException(status_code=400, detail="Directive string cannot be empty")

    doc_ref = db.collection("system_config").document("platform_settings")
    doc = doc_ref.get()
    settings_dict = doc.to_dict() if doc.exists else {}

    models_cfg = settings_dict.setdefault("models", {})
    custom_directives = models_cfg.setdefault("custom_directives", {})
    role_dirs = custom_directives.setdefault(clean_role, [])

    if len(role_dirs) >= 5 and clean_dir not in role_dirs:
        raise HTTPException(
            status_code=400,
            detail=f"Agent '{clean_role}' already has 5 active directives (maximum ceiling reached to prevent prompt bloat). Please streamline or remove an existing directive.",
        )

    if clean_dir not in role_dirs:
        role_dirs.append(clean_dir)
        _write_validated_settings(doc_ref, settings_dict)

    return {
        "status": "DIRECTIVE_APPLIED",
        "agent_role": clean_role,
        "active_directives": role_dirs,
        "total_active": len(role_dirs),
    }


@router.delete(
    "/api/platform/agents/{agent_role}/directives",
    dependencies=[require(ADMIN)],
)
def remove_prompt_directive(
    agent_role: str,
    directive: str,
    request: Request = None,
):
    """
    Removes an operational instruction directive for an agent role.
    Requires ADMIN role.
    """
    if request:
        verify_admin_access(request)
    if not db:
        raise HTTPException(status_code=503, detail="Database unavailable")

    clean_role = agent_role.upper().strip()
    doc_ref = db.collection("system_config").document("platform_settings")
    doc = doc_ref.get()
    settings_dict = doc.to_dict() if doc.exists else {}

    models_cfg = settings_dict.setdefault("models", {})
    custom_directives = models_cfg.setdefault("custom_directives", {})
    role_dirs = custom_directives.setdefault(clean_role, [])

    if directive in role_dirs:
        role_dirs.remove(directive)
        _write_validated_settings(doc_ref, settings_dict)

    return {
        "status": "DIRECTIVE_REMOVED",
        "agent_role": clean_role,
        "active_directives": role_dirs,
        "total_active": len(role_dirs),
    }


@router.post(
    "/api/platform/agents/{agent_role}/streamline-prompt",
    response_model=StreamlinePromptResponse,
    dependencies=[require(ADMIN)],
)
def trigger_prompt_streamline(
    agent_role: str,
    request: Request = None,
):
    """
    Uses the evaluation model to consolidate accumulated ad-hoc directives into a cohesive, streamlined prompt
    (method MODEL), or appends them as a section when no model answers (method APPENDED_NO_MODEL). Nothing is saved.
    Requires ADMIN role.
    """
    if request:
        verify_admin_access(request)
    if not db:
        raise HTTPException(status_code=503, detail="Database unavailable")

    clean_role = agent_role.upper().strip()
    doc = db.collection("system_config").document("platform_settings").get()
    settings_dict = doc.to_dict() if doc.exists else {}

    models_cfg = settings_dict.get("models", {})
    custom_directives = models_cfg.get("custom_directives", {}).get(clean_role, [])

    # Base prompt reference
    base_prompt = f"You are the {clean_role} in StackVend."
    if clean_role == "ARCHITECT_AGENT":
        try:
            from architect_agent.prompt import ARCHITECT_SYSTEM_PROMPT
            base_prompt = ARCHITECT_SYSTEM_PROMPT
        except Exception:
            pass

    result = streamline_agent_prompt(
        agent_role=clean_role,
        base_prompt=base_prompt,
        directives=custom_directives,
        db_client=db,
    )

    return StreamlinePromptResponse(
        agent_role=clean_role,
        original_prompt=base_prompt,
        streamlined_prompt=result.streamlined_prompt,
        directives_consolidated=custom_directives,
        diff_summary=result.diff_summary,
        method=result.method,
        error_class=result.error_class,
        error_cause=result.error_cause,
    )


# ==============================================================================
# Glass Pane figures: computed from the evaluation log and the review log only
# ==============================================================================

FEEDBACK_READ = 1000                        # the newest reviews read (single-field order, automatic index)
FEEDBACK_FIELDS = ["role_key", "stage_name", "rating", "timestamp"]
METRICS_CACHE_SECONDS = 60.0
# The release that started the evaluation log (a constant: the running release would make the footnote false later).
EVAL_LOG_FIRST_RELEASE = "0.9.1-preview.9"

# Why a role has (or has no) evaluation figures.
EVALUABLE = "EVALUABLE"                     # records output that Evaluate scores (the lead developer: its juniors')
NO_RECORDED_OUTPUT = "NO_RECORDED_OUTPUT"   # runs a model but records no output to evaluate in this release
NO_MODEL = "NO_MODEL"                       # runs no model
DIRECTIVE_READERS = ("architect", "compliance")   # the only agents whose prompts read custom_directives
NO_MODEL_NOTES = {
    "gcp-devops": "no model (OpenTofu)",
    "release-engineer": "no model (Cloud Buildpacks)",
    "sre": "no model (the error sentinel runs no model; auto-repair is off in this preview)",
}
SETTINGS_FALLBACK_NOTE = "settings unreadable: Control Center environment fallback"


class MetricsUnavailable(Exception):
    """The evaluation or review log could not be read (METRICS_UNAVAILABLE)."""

    code = "METRICS_UNAVAILABLE"

    def __init__(self, stage: str, cause: str):
        self.stage, self.cause = stage, cause
        super().__init__(f"{self.code} ({stage}): {cause}")

    def message(self) -> str:
        return f"The evaluation figures could not be read ({self.stage}: {self.cause})."


# One entry per Control Center instance: (stored at, database client, records). The generation counter, read before
# a read starts and checked before its result is stored, keeps a read that started before a drop from storing.
_METRICS_LOCK = threading.Lock()
_METRICS_CACHE: Optional[Tuple[float, Any, Dict[str, List[Dict[str, Any]]]]] = None
_METRICS_GENERATION = 0


def _drop_metrics_cache() -> None:
    """Drops the figures cache of this instance (after an evaluation or a review is logged)."""
    global _METRICS_CACHE, _METRICS_GENERATION
    with _METRICS_LOCK:
        _METRICS_GENERATION += 1
        _METRICS_CACHE = None


def _newest(collection: str, order_field: str, fields: List[str], limit: int) -> List[Dict[str, Any]]:
    """The newest `limit` records of a top-level collection by one field (single-field order, field mask; no filter,
    so no composite index is needed)."""
    query = db.collection(collection).select(fields).order_by(order_field, direction="DESCENDING").limit(limit)
    return [snap.to_dict() or {} for snap in query.stream()]


def _read_metrics() -> Dict[str, List[Dict[str, Any]]]:
    """{"evaluations": newest log records, "reviews": newest reviews}, cached 60 s; MetricsUnavailable when the
    database is missing or a read fails (ERROR log)."""
    global _METRICS_CACHE
    with _METRICS_LOCK:
        cached, generation = _METRICS_CACHE, _METRICS_GENERATION
    if cached is not None and cached[1] is db and time.monotonic() - cached[0] < METRICS_CACHE_SECONDS:
        return cached[2]
    if not db:
        logger.error("METRICS_UNAVAILABLE: no database client; the evaluation figures are not shown")
        raise MetricsUnavailable("database", "no database client")
    try:
        data = {"evaluations": _newest(EVAL_LOG_COLLECTION, "evaluated_at", EVAL_LOG_FIELDS, EVAL_LOG_READ),
                "reviews": _newest(FEEDBACK_COLLECTION, "timestamp", FEEDBACK_FIELDS, FEEDBACK_READ)}
    except Exception as e:  # noqa: BLE001 - typed below
        logger.error(f"METRICS_UNAVAILABLE: {EVAL_LOG_COLLECTION} / {FEEDBACK_COLLECTION} not read "
                     f"({type(e).__name__}: {e})")
        raise MetricsUnavailable("read", type(e).__name__) from e
    with _METRICS_LOCK:
        if _METRICS_GENERATION == generation:
            _METRICS_CACHE = (time.monotonic(), db, data)
    return data


def _metrics_http_error(e: MetricsUnavailable) -> HTTPException:
    return HTTPException(status_code=503, detail={"code": e.code, "message": e.message()})


def _window_size(window: Any) -> int:
    """The window: the newest N (5, 10, 25 on the page), 0 = every record read."""
    try:
        n = int(window)
    except (TypeError, ValueError):
        return 10
    return n if n > 0 else 0


def _window_label(n: int) -> str:
    return f"Last {n} evaluations" if n > 0 else f"All (newest {EVAL_LOG_READ:,})"


def _windowed(items: List[Any], n: int) -> List[Any]:
    return items[:n] if n > 0 else items


def _readable(rec: Dict[str, Any]) -> bool:
    return all(is_unit_score(rec.get(f)) for f in SCORE_FIELDS)


def _deduped(records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The newest record per (trace_id, stage_doc_id, output_created_at): Evaluate pressed again on the same output
    replaces, it does not add; a rewritten document's new output is a new key (input: newest first)."""
    seen, out = set(), []
    for rec in records:
        key = (rec.get("trace_id"), rec.get("stage_doc_id"), rec.get("output_created_at"))
        if key not in seen:
            seen.add(key)
            out.append(rec)
    return out


def _counts_for(role_key: Any, agent_id: str) -> bool:
    """True when an evaluation of `role_key` counts for the roster row `agent_id` (the developer lead row counts its
    juniors' evaluations)."""
    if agent_id == "developer":
        return isinstance(role_key, str) and (role_key == "developer" or role_key.startswith(JUNIOR_PREFIX))
    return role_key == agent_id


def _mean(records: List[Dict[str, Any]], field: str) -> Optional[float]:
    return round(sum(r[field] for r in records) / len(records), 4) if records else None


def _violation_texts(rec: Dict[str, Any]) -> List[str]:
    """The record's attributed violation texts, else its constraint violation texts (as stored)."""
    attributed = rec.get("attributed_violations")
    texts = [a.get("violation") for a in attributed if isinstance(a, dict)] if isinstance(attributed, list) else []
    texts = [t for t in texts if isinstance(t, str) and t]
    if texts:
        return texts
    plain = rec.get("constraint_violations")
    return [t for t in plain if isinstance(t, str) and t] if isinstance(plain, list) else []


def _most_frequent_violation(records: List[Dict[str, Any]]) -> Tuple[Optional[str], int]:
    """The violation text that occurs most often (exact equality) and its count; (None, 0) when there is none."""
    counts = Counter(t for rec in records for t in _violation_texts(rec))
    if not counts:
        return None, 0
    text, count = counts.most_common(1)[0]
    return text, count


def _review_role_of(rec: Dict[str, Any]) -> Optional[str]:
    """The role a review counts for: its stored role key (None: not counted); a review stored before role keys were
    recorded counts for its stage's lead role."""
    if "role_key" in rec:
        role = rec.get("role_key")
        return role if isinstance(role, str) and role else None
    stage = rec.get("stage_name")
    return _review_role(stage, None) if isinstance(stage, str) else None


def _approval_rate(reviews: List[Dict[str, Any]]) -> Optional[float]:
    """Percent of THUMBS_UP among the reviews (THUMBS_DOWN and NEEDS_REVISION are not approvals); None without."""
    if not reviews:
        return None
    return round(100.0 * sum(1 for r in reviews if r.get("rating") == FeedbackRating.THUMBS_UP.value) / len(reviews), 1)


def _trend(records: List[Dict[str, Any]], field: str, n: int) -> Tuple[Optional[str], Optional[str]]:
    """(text, direction): this window's mean minus the previous N evaluations' mean, in points; "not enough data"
    when either window is short; none for the "all" window."""
    if n <= 0:
        return None, None
    current, previous = records[:n], records[n:2 * n]
    if len(current) < n or len(previous) < n:
        return "not enough data", None
    delta = round((_mean(current, field) - _mean(previous, field)) * 100)
    direction = "up" if delta > 0 else ("down" if delta < 0 else "flat")
    return f"{delta:+d} points vs the previous {n} evaluations", direction


def _role_figures(metrics: Dict[str, List[Dict[str, Any]]], agent_id: str, n: int) -> Dict[str, Any]:
    """The figures of one roster role over the window `n`, from the records (pure)."""
    mine = [r for r in _deduped(metrics["evaluations"]) if _counts_for(r.get("role_key"), agent_id)]
    readable = [r for r in mine if _readable(r)]
    window = _windowed(readable, n)
    violation, violation_count = _most_frequent_violation(window)
    adherence_trend, adherence_direction = _trend(readable, "instruction_adherence_score", n)
    grounding_trend, grounding_direction = _trend(readable, "grounding_score", n)
    reviews = _windowed([r for r in metrics["reviews"] if _review_role_of(r) == agent_id], n)
    return {
        "records": window,
        "average_adherence": _mean(window, "instruction_adherence_score"),
        "average_grounding": _mean(window, "grounding_score"),
        "total": len(window),
        "unreadable_count": len(mine) - len(readable),
        "approval_rate": _approval_rate(reviews),
        "flakiest_directive": violation,
        "flakiest_directive_count": violation_count,
        "adherence_trend": adherence_trend,
        "adherence_trend_direction": adherence_direction,
        "grounding_trend": grounding_trend,
        "grounding_trend_direction": grounding_direction,
    }


NO_FIGURES: Dict[str, Any] = {
    "records": [], "average_adherence": None, "average_grounding": None, "total": 0, "unreadable_count": 0,
    "approval_rate": None, "flakiest_directive": None, "flakiest_directive_count": 0, "adherence_trend": None,
    "adherence_trend_direction": None, "grounding_trend": None, "grounding_trend_direction": None,
}


def _evaluation_status(agent_id: str) -> str:
    if agent_id in NO_MODEL_NOTES:
        return NO_MODEL
    if agent_id in ("architect", "developer") or agent_id.startswith(JUNIOR_PREFIX):
        return EVALUABLE
    return NO_RECORDED_OUTPUT


def _role_model(agent_id: str) -> Tuple[Optional[str], Optional[str]]:
    """(active model, note) of a roster role, from the platform settings the agents use."""
    if agent_id in NO_MODEL_NOTES:
        return None, NO_MODEL_NOTES[agent_id]
    models = get_platform_settings().models
    notes: List[str] = []
    if agent_id == "finops":
        field, model = "finops_model", models.finops_model or None
        notes.append("cost check: no model (Infracost); this model writes budget-breach advice")
    elif agent_id == "qa-reviewer":
        field, model = "architect_model", get_evaluation_model(db)
    elif agent_id == "developer" or agent_id.startswith(JUNIOR_PREFIX):
        field, model = "developer_model", get_model_cascade_for_agent("developer")[0]
        if models.repair_model:
            notes.append(f"repair: {models.repair_model}")
    else:   # architect, critic, compliance
        field, model = "architect_model", get_model_cascade_for_agent("architect")[0]
        if agent_id == "architect_critic":
            notes.append("unless ARCHITECT_CRITIC_MODEL is set on the gateway")
        elif agent_id == "compliance":
            notes.append("follows the architect's model")
    if model_default_reason(models, field) is not None:
        notes.append(SETTINGS_FALLBACK_NOTE)
    return model, ("; ".join(notes) or None)


def _directives_map() -> Dict[str, List[str]]:
    """custom_directives from the stored settings document ({} when it cannot be read: a display count)."""
    if not db:
        return {}
    try:
        doc = db.collection("system_config").document("platform_settings").get()
        data = (doc.to_dict() or {}) if doc.exists else {}
        directives = (data.get("models") or {}).get("custom_directives") or {}
        return directives if isinstance(directives, dict) else {}
    except Exception as e:  # noqa: BLE001 - the count is display only
        logger.debug(f"Could not load custom directives counts: {e}")
        return {}


def _overview_roles() -> List[str]:
    """Every roster row, the six junior personas always: architect, critic, developer, juniors, then the others."""
    juniors = [k for k in AGENT_ROSTER_REGISTRY if k.startswith(JUNIOR_PREFIX)]
    return ["architect", "architect_critic", "developer", *juniors, "compliance", "qa-reviewer", "finops",
            "gcp-devops", "release-engineer", "sre"]


def _health_row(agent_id: str, metrics: Dict[str, List[Dict[str, Any]]], n: int,
                directives: Dict[str, List[str]]) -> AgentHealthMetric:
    meta = AGENT_ROSTER_REGISTRY[agent_id]
    figures = _role_figures(metrics, agent_id, n)
    model, note = _role_model(agent_id)
    return AgentHealthMetric(
        agent_id=agent_id,
        agent_role=meta["agent_role"],
        name=meta["name"],
        active_model=model,
        model_note=note,
        evaluation_status=_evaluation_status(agent_id),
        directives_applied=agent_id in DIRECTIVE_READERS,
        average_adherence=figures["average_adherence"],
        average_grounding=figures["average_grounding"],
        approval_rate=figures["approval_rate"],
        total_evals=figures["total"],
        unreadable_count=figures["unreadable_count"],
        flakiest_directive=figures["flakiest_directive"],
        flakiest_directive_count=figures["flakiest_directive_count"],
        active_directives_count=len(directives.get(meta["agent_role"]) or []),
    )


@router.get(
    "/api/platform/agent-health-glass-pane",
    response_model=GlassPaneOverviewResponse,
    dependencies=[require(ADMIN)],
)
def get_glass_pane_overview(window: int = 10, request: Request = None):
    """
    Platform-wide and per-role adherence, grounding and review approval figures over the newest N evaluations
    (5, 10, 25; 0 = every record read), computed from the evaluation log and the review log only; None = no data yet.
    503 METRICS_UNAVAILABLE when the logs cannot be read.
    """
    n = _window_size(window)
    try:
        metrics = _read_metrics()
    except MetricsUnavailable as e:
        raise _metrics_http_error(e)
    directives = _directives_map()
    deduped = _deduped(metrics["evaluations"])
    evaluations = _windowed([r for r in deduped if _readable(r)], n)
    reviews = _windowed([r for r in metrics["reviews"] if _review_role_of(r) is not None], n)
    return GlassPaneOverviewResponse(
        platform_adherence_avg=_mean(evaluations, "instruction_adherence_score"),
        platform_grounding_avg=_mean(evaluations, "grounding_score"),
        total_evaluations=len(evaluations),
        unreadable_count=sum(1 for r in deduped if not _readable(r)),
        total_reviews=len(reviews),
        approval_rate_pct=_approval_rate(reviews),
        agents=[_health_row(agent_id, metrics, n, directives) for agent_id in _overview_roles()],
        log_since=EVAL_LOG_FIRST_RELEASE,
        window_label=_window_label(n),
    )


# ==============================================================================
# Agent Details & Configuration Roster
# ==============================================================================

AGENT_ROSTER_REGISTRY = {
    "architect": {
        "agent_role": "ARCHITECT_AGENT",
        "name": "The Architect",
        "role_title": "Task Orchestration & Spec Ingestion",
        "avatar_icon": "🧠",
        "tooling": ["Google Docs MCP", "Google Drive Intake", "Vertex AI Gemini", "PubSub Events"],
        "prompt_rel_path": "apps/orchestrator-gateway/architect_agent/prompt.py",
        "prompt_var": "ARCHITECT_SYSTEM_PROMPT",
        "fallback_prompt": "You are The Lead Cloud Architect Agent in StackVend, an autonomous multi-agent software engineering and cloud infrastructure platform on Google Cloud.",
    },
    "architect_critic": {
        "agent_role": "ARCHITECT_RED_TEAM_CRITIC",
        "name": "Principal Red-Team Reviewer",
        "role_title": "Adversarial Architecture & DAG Auditor",
        "avatar_icon": "🧐",
        "tooling": ["Kahn's DAG Cycle Detector", "Golden Modules Catalog", "Spec Coverage Linter", "5-Point Invariant Gauntlet"],
        "prompt_rel_path": "shared/builtin_prompts.py",
        "prompt_var": "ARCHITECT_RED_TEAM_CRITIC_PROMPT",
        "fallback_prompt": "You are StackVend's Principal Red-Team Reviewer and DAG Auditor. Your role is adversarial verification of architectural plans.",
    },
    "developer": {
        "agent_role": "DEVELOPER_AGENT",
        "name": "The Developer",
        "role_title": "Software Engineering & Code Health",
        "avatar_icon": "💻",
        "tooling": ["mcp-github-toolserver", "AST Code Smells", "Pytest Suite", "Git CLI"],
        "prompt_rel_path": "apps/orchestrator-gateway/developer_agent/prompt.py",
        "prompt_var": "DEVELOPER_SYSTEM_PROMPT",
        "fallback_prompt": "You are The Developer Agent in StackVend, an autonomous multi-agent software engineering and cloud infrastructure platform on Google Cloud.",
    },
    "compliance": {
        "agent_role": "COMPLIANCE_AGENT",
        "name": "The Compliance Agent",
        "role_title": "Assured Workloads & Regulatory Policy Sentinel",
        "avatar_icon": "🛡️",
        "tooling": ["mcp-compliance-server", "Assured Workloads API", "CMEK Cloud KMS", "Audit Sinks", "Policy-as-Code"],
        "prompt_rel_path": None,
        "prompt_var": None,
        "fallback_prompt": "You are The Compliance Agent in StackVend. Your mission is to audit infrastructure plans and application code against Google Cloud Organization Policies, Assured Workloads regulatory controls, CMEK encryption mandates, and data residency boundaries prior to provisioning.",
    },
    "gcp-devops": {
        "agent_role": "GCP_DEVOPS_AGENT",
        "name": "The GCP DevOps Agent",
        "role_title": "Cloud Infrastructure & Terraform",
        "avatar_icon": "☁️",
        "tooling": ["mcp-terraform-server", "mcp-gcloud-server", "Cloud Run MCP", "GCS Remote State"],
        "prompt_rel_path": "shared/builtin_prompts.py",
        "prompt_var": "GCP_DEVOPS_SYSTEM_PROMPT",
        "fallback_prompt": "You are The GCP DevOps Agent in StackVend, responsible for deterministic Terraform compilation, state management, and deployment verification.",
    },
    "qa-reviewer": {
        "agent_role": "QA_AGENT",
        "name": "The QA Reviewer",
        "role_title": "Quality Assurance & Security Auditor",
        "avatar_icon": "🧪",
        "tooling": ["qa-sandbox-test-runner", "E2E Regression", "Security Scanner", "AST Linters"],
        "prompt_rel_path": "shared/builtin_prompts.py",
        "prompt_var": "QA_REVIEWER_SYSTEM_PROMPT",
        "fallback_prompt": "You are The QA Reviewer in StackVend, auditing code changes against security standards, running automated test suites, and performing regression analysis.",
    },
    "release-engineer": {
        "agent_role": "RELEASE_ENGINEER_AGENT",
        "name": "The Release Engineer",
        "role_title": "GitOps Governance & Continuous Delivery",
        "avatar_icon": "🚀",
        "tooling": ["mcp-github-toolserver", "Cloud Build CI/CD", "Workflows Promotion", "Changelog Gen"],
        "prompt_rel_path": "shared/builtin_prompts.py",
        "prompt_var": "RELEASE_ENGINEER_SYSTEM_PROMPT",
        "fallback_prompt": "You are The Release Engineer in StackVend, automating GitOps branch promotions, changelog generation, and zero-downtime deployment pipelines.",
    },
    "finops": {
        "agent_role": "FINOPS_AGENT",
        "name": "The FinOps Agent",
        "role_title": "FinOps Budget & Cost Sentinel",
        "avatar_icon": "💰",
        "tooling": ["mcp-infracost-server", "Cloud Billing API", "Budget Sentinel", "Auto-Kill Circuit"],
        "prompt_rel_path": "shared/builtin_prompts.py",
        "prompt_var": "FINOPS_SYSTEM_PROMPT",
        "fallback_prompt": "You are The FinOps Agent in StackVend, calculating projected cloud infrastructure expenditures via Infracost, enforcing cost guardrails, and managing budget thresholds.",
    },
    "sre": {
        "agent_role": "SRE_AGENT",
        "name": "The SRE Agent",
        "role_title": "Observability & Incident Sentinel",
        "avatar_icon": "🚨",
        "tooling": ["log-sre-sentinel", "Cloud Logging Sink", "Stack Fingerprinting", "Automated RCA"],
        "prompt_rel_path": "shared/builtin_prompts.py",
        "prompt_var": "SRE_SYSTEM_PROMPT",
        "fallback_prompt": "You are The SRE Agent in StackVend, diagnosing live production incidents, analyzing stack traces, and drafting autonomous Root Cause Analysis reports.",
    },
    "developer_junior_backend_engineer": {
        "agent_role": "DEVELOPER_JUNIOR_BACKEND_ENGINEER",
        "name": "Junior Backend Engineer",
        "role_title": "FastAPI Services & Data Contracts",
        "avatar_icon": "🌐",
        "tooling": ["mcp-github-toolserver", "Pydantic Schemas", "Firestore Client"],
        "prompt_rel_path": "apps/orchestrator-gateway/developer_agent/juniors/backend_worker.py",
        "prompt_var": "BACKEND_WORKER_PROMPT",
        "fallback_prompt": "You are StackVend's Junior Backend Engineer specializing in FastAPI/Flask backend services and Pydantic contracts.",
    },
    "developer_junior_frontend_engineer": {
        "agent_role": "DEVELOPER_JUNIOR_FRONTEND_ENGINEER",
        "name": "Junior Frontend Engineer",
        "role_title": "UI Presentation & Alpine.js / Tailwind",
        "avatar_icon": "🎨",
        "tooling": ["Tailwind CSS", "Alpine.js", "Jinja2 Templates"],
        "prompt_rel_path": "apps/orchestrator-gateway/developer_agent/juniors/frontend_worker.py",
        "prompt_var": "FRONTEND_WORKER_PROMPT",
        "fallback_prompt": "You are StackVend's Junior Frontend Engineer specializing in responsive web UI presentation and API contracts.",
    },
    "developer_junior_iac_engineer": {
        "agent_role": "DEVELOPER_JUNIOR_IAC_ENGINEER",
        "name": "Junior IaC Engineer",
        "role_title": "Terraform & OpenTofu Golden Modules",
        "avatar_icon": "☁️",
        "tooling": ["Terraform CLI", "OpenTofu CLI", "Enterprise Golden Modules"],
        "prompt_rel_path": "apps/orchestrator-gateway/developer_agent/juniors/iac_worker.py",
        "prompt_var": "IAC_WORKER_PROMPT",
        "fallback_prompt": "You are StackVend's Junior IaC / Cloud Engineer specializing in OpenTofu and Terraform Golden Modules assembly.",
    },
    "developer_junior_test_engineer": {
        "agent_role": "DEVELOPER_JUNIOR_TEST_ENGINEER",
        "name": "Junior Test Engineer",
        "role_title": "Pytest Suites & Regression Verification",
        "avatar_icon": "🧪",
        "tooling": ["Pytest Suite", "Mock GCP Fixtures", "Coverage Analysis"],
        "prompt_rel_path": "apps/orchestrator-gateway/developer_agent/juniors/test_worker.py",
        "prompt_var": "TEST_WORKER_PROMPT",
        "fallback_prompt": "You are StackVend's Junior QA & Test Engineer specializing in Pytest suites and mock fixtures.",
    },
    "developer_junior_devops_engineer": {
        "agent_role": "DEVELOPER_JUNIOR_DEVOPS_ENGINEER",
        "name": "Junior DevOps Engineer",
        "role_title": "Cloud Buildpacks & CI/CD Packaging",
        "avatar_icon": "📦",
        "tooling": ["Google Cloud Buildpacks", "GitHub Actions CI/CD", "Procfile Standards"],
        "prompt_rel_path": "apps/orchestrator-gateway/developer_agent/juniors/devops_worker.py",
        "prompt_var": "DEVOPS_WORKER_PROMPT",
        "fallback_prompt": "You are StackVend's Junior DevOps Engineer specializing in Google Cloud Buildpacks packaging and CI/CD pipelines.",
    },
    "developer_junior_database_engineer": {
        "agent_role": "DEVELOPER_JUNIOR_DATABASE_ENGINEER",
        "name": "Junior Database Engineer",
        "role_title": "Firestore & Cloud SQL Schema Optimization",
        "avatar_icon": "🗄️",
        "tooling": ["Firestore Indexes", "Composite Query Optimizer", "Cloud SQL DDL"],
        "prompt_rel_path": "apps/orchestrator-gateway/developer_agent/juniors/backend_worker.py",
        "prompt_var": "BACKEND_WORKER_PROMPT",
        "fallback_prompt": "You are StackVend's Junior Database Engineer specializing in Firestore queries, composite indexes, and schema definitions.",
    },
}


def _load_base_prompt_text(meta: Dict[str, Any], db_client: Any = None) -> str:
    role = meta.get("agent_role", "")
    if role:
        try:
            try:
                from shared.prompt_resolver import get_agent_system_prompt
            except ImportError:
                from apps.control_center.shared.prompt_resolver import get_agent_system_prompt
            return get_agent_system_prompt(role, db_client=db_client)
        except Exception:
            pass

    rel_path = meta.get("prompt_rel_path")
    if rel_path:
        base_repo = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
        target_path = os.path.join(base_repo, rel_path)
        if os.path.exists(target_path):
            try:
                import importlib.util
                spec = importlib.util.spec_from_file_location("prompt_dyn_mod", target_path)
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                val = getattr(mod, meta.get("prompt_var", ""), None)
                if val and isinstance(val, str):
                    return val.strip()
            except Exception:
                pass
            try:
                with open(target_path, "r", encoding="utf-8") as f:
                    content = f.read()
                    import re
                    m = re.search(r'="""(.*?)"""', content, re.DOTALL)
                    if m:
                        return m.group(1).strip()
            except Exception:
                pass
    return meta.get("fallback_prompt", "")


def _roster_key(agent_id: str) -> str:
    """The roster key for an agent id or alias (architect, architect_critic, qa, release, a junior persona, ...);
    404 when there is none."""
    clean_id = agent_id.lower().strip().replace("-", "_")
    if clean_id.endswith("_agent"):
        clean_id = clean_id[:-6]
    clean_id = {"qa": "qa_reviewer", "devops": "gcp_devops", "gcp": "gcp_devops",
                "release": "release_engineer"}.get(clean_id, clean_id)
    for candidate in (clean_id, clean_id.replace("_", "-"), f"{JUNIOR_PREFIX}{clean_id}"):
        if candidate in AGENT_ROSTER_REGISTRY:
            return candidate
    raise HTTPException(status_code=404, detail=f"Agent '{agent_id}' not found in platform roster")


def _skill_entry(skill: Dict[str, Any], skill_id: str, is_builtin: bool) -> AgentAttachedSkill:
    inst_md = skill.get("instructions_markdown", "")
    return AgentAttachedSkill(
        skill_id=skill_id,
        name=skill.get("name", skill_id),
        description=skill.get("description", ""),
        trigger_keywords=skill.get("trigger_keywords", []),
        always_active=skill.get("always_active", False),
        is_builtin=is_builtin,
        guidelines_snippet=inst_md[:300].strip() + ("..." if len(inst_md) > 300 else ""),
    )


def _attached_skills(role: str) -> List[AgentAttachedSkill]:
    """The built-in skills and the active custom skills that target `role` (or every agent)."""
    attached: List[AgentAttachedSkill] = []
    seen = set()
    try:
        from shared.builtin_skills_provider import get_builtin_skills
    except ImportError:
        try:
            from .shared.builtin_skills_provider import get_builtin_skills
        except ImportError:
            get_builtin_skills = lambda: []
    try:
        for skill in get_builtin_skills():
            s_id = skill.get("skill_id", "")
            if skill.get("target_agent", "") in (role, "ALL_AGENTS") and s_id and s_id not in seen:
                seen.add(s_id)
                attached.append(_skill_entry(skill, s_id, True))
    except Exception as e:
        logger.debug(f"Error resolving builtin skills for {role}: {e}")
    if db:
        try:
            for doc in db.collection("custom_skills").stream():
                skill = doc.to_dict() or {}
                s_id = skill.get("skill_id", doc.id)
                if (skill.get("is_active", True) and skill.get("target_agent", "") in (role, "ALL_AGENTS")
                        and s_id not in seen):
                    seen.add(s_id)
                    attached.append(_skill_entry(skill, s_id, False))
        except Exception as e:
            logger.debug(f"Error querying custom skills for {role}: {e}")
    return attached


def _figures_or_status(agent_id: str, n: int) -> Tuple[Dict[str, Any], Optional[MetricsStatus]]:
    """The role's figures, or no figures and the typed read error (the configuration is shown either way)."""
    try:
        return _role_figures(_read_metrics(), agent_id, n), None
    except MetricsUnavailable as e:
        return dict(NO_FIGURES), MetricsStatus(code=e.code, message=e.message())


@router.get(
    "/api/platform/agents/{agent_id}/details",
    response_model=AgentDetailsResponse,
    dependencies=[require(ADMIN)],
)
def get_agent_details(agent_id: str, window: int = 10, request: Request = None):
    """
    The configuration of one agent (base system prompt, attached skills, directives, model) and its figures over the
    newest N evaluations, computed from the evaluation and review logs (None = no data yet). When the logs cannot be
    read the configuration is still returned, with the figures None and `metrics_status` set.
    """
    key = _roster_key(agent_id)
    meta = AGENT_ROSTER_REGISTRY[key]
    role = meta["agent_role"]
    n = _window_size(window)
    figures, metrics_status = _figures_or_status(key, n)
    model, note = _role_model(key)
    return AgentDetailsResponse(
        agent_id=key,
        agent_role=role,
        name=meta["name"],
        role_title=meta["role_title"],
        avatar_icon=meta["avatar_icon"],
        active_model=model,
        model_note=note,
        evaluation_status=_evaluation_status(key),
        directives_applied=key in DIRECTIVE_READERS,
        base_prompt=_load_base_prompt_text(meta, db_client=db),
        attached_skills=_attached_skills(role),
        directives=list(_directives_map().get(role) or []),
        average_adherence=figures["average_adherence"],
        average_grounding=figures["average_grounding"],
        approval_rate=figures["approval_rate"],
        total_builds_evaluated=figures["total"],
        unreadable_count=figures["unreadable_count"],
        flakiest_directive=figures["flakiest_directive"],
        flakiest_directive_count=figures["flakiest_directive_count"],
        tooling=meta["tooling"],
        selected_window=n,
        window_label=_window_label(n),
        log_since=EVAL_LOG_FIRST_RELEASE,
        adherence_trend=figures["adherence_trend"],
        grounding_trend=figures["grounding_trend"],
        adherence_trend_direction=figures["adherence_trend_direction"],
        grounding_trend_direction=figures["grounding_trend_direction"],
        metrics_status=metrics_status,
    )


def _optional_text(value: Any) -> Optional[str]:
    return value if isinstance(value, str) and value else None


def _optional_count(value: Any) -> Optional[int]:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _audit_exception(rec: Dict[str, Any], category: str, score_field: str) -> AgentEvaluationException:
    """One exception from one log record: only what the record holds (no invented id, workload or time)."""
    violations = _violation_texts(rec)
    summary = _optional_text(rec.get("summary"))
    attributed = rec.get("attributed_violations")
    files = [a.get("file_path") for a in attributed if isinstance(a, dict)] if isinstance(attributed, list) else []
    return AgentEvaluationException(
        trace_id=str(rec.get("trace_id") or ""),
        timestamp=_optional_text(rec.get("evaluated_at")),
        workload_id=_optional_text(rec.get("workload_id")),
        category=category,
        score=rec[score_field],
        rule_or_directive=violations[0] if violations else None,
        deduction_reason=summary or ("; ".join(violations) if violations else "no reason recorded"),
        snippet_or_diff=_optional_text(rec.get("output_snippet")),
        persona=_optional_text(rec.get("persona")),
        file_path=next((f for f in files if _optional_text(f)), None),
        output_chars=_optional_count(rec.get("output_chars")),
        judged_chars=_optional_count(rec.get("judged_chars")),
        judge_model=_optional_text(rec.get("judge_model")),
    )


@router.get(
    "/api/platform/agents/{agent_id}/audit-exceptions",
    response_model=AgentAuditExceptionsResponse,
    dependencies=[require(ADMIN)],
)
def get_agent_audit_exceptions(agent_id: str, window: int = 10, request: Request = None):
    """
    The evaluations of one agent within the window that scored under 100% or recorded violations, from the
    evaluation log only: ADHERENCE (adherence under 1.0 or violations) and GROUNDING (grounding under 1.0). When the
    log cannot be read, no exceptions and `metrics_status` set.
    """
    key = _roster_key(agent_id)
    meta = AGENT_ROSTER_REGISTRY[key]
    n = _window_size(window)
    figures, metrics_status = _figures_or_status(key, n)
    records = figures["records"]
    adherence = [_audit_exception(r, "ADHERENCE", "instruction_adherence_score") for r in records
                 if r["instruction_adherence_score"] < 1.0 or _violation_texts(r)]
    grounding = [_audit_exception(r, "GROUNDING", "grounding_score") for r in records if r["grounding_score"] < 1.0]
    return AgentAuditExceptionsResponse(
        agent_id=key,
        agent_role=meta["agent_role"],
        name=meta["name"],
        avatar_icon=meta["avatar_icon"],
        evaluation_status=_evaluation_status(key),
        average_adherence=figures["average_adherence"],
        average_grounding=figures["average_grounding"],
        total_builds_evaluated=figures["total"],
        unreadable_count=figures["unreadable_count"],
        window_label=_window_label(n),
        flakiest_directive=figures["flakiest_directive"],
        hallucinations_detected_count=len(grounding),
        adherence_exceptions=adherence,
        grounding_exceptions=grounding,
        metrics_status=metrics_status,
    )
