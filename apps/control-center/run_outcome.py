"""P11-FD301 (owner 2026-12-27, register RUN-OUTCOME-DISPLAY): one rule for a pipeline run's outcome.

The server decides; the Control Center page only compares `run_outcome` to the five constants below and never re-lists
run statuses. Pure: no Firestore, no I/O, no `routes` import (schemas.py imports this at module level), and
`run_outcome()` never raises, so a run is never dropped from a list because of it.

The rule is P11-FD294's (`routes/telemetry.py` reports): success = `AAR_SUCCEEDED_STATUSES` (Express runs end
`COMPLETED`); finished = `RUN_ENDED_STATUSES` ∪ `EXPRESS_RUN_TERMINAL_STATUSES`, except a `FAILED` run whose Fast-Path
build event may still be delivered (`DEPLOY_DISPATCH_OUTCOME_UNKNOWN`). The constants live here and are imported back by
`routes/telemetry.py` and `routes/workloads.py` (same objects).
"""

from typing import Any

from shared.cooldown_manager import RUN_ENDED_STATUSES

# P11-FD294 (owner 2026-12-24, "yes, treat COMPLETED as success"): the run statuses a report counts as success.
# Express runs end COMPLETED (routes/workloads.py); every other run ends SUCCEEDED.
AAR_SUCCEEDED_STATUSES = frozenset({"SUCCEEDED", "COMPLETED"})
# An Express run's terminal statuses (routes/workloads.py; moved here by P11-FD301).
EXPRESS_RUN_TERMINAL_STATUSES = frozenset({"COMPLETED", "FAILED", "ABORTED"})
# A Fast-Path re-apply whose build event publish timed out: it may still be delivered (routes/workloads.py).
DEPLOY_DISPATCH_OUTCOME_UNKNOWN = "DEPLOY_DISPATCH_OUTCOME_UNKNOWN"
# POLICY_REJECTED: a person rejected the run at the plan, quota or release gate, or the gateway's DEPLOY_ONLY gate
# refused it (apps/orchestrator-gateway/gate_errors.py). The record's `failed_stage` tells them apart (the failure's
# stage: the workflow's `failure_stage` or a typed gateway body's `stage`, stored by the gateway): only the three gates
# where a person decides make the run STOPPED (owner
# 2026-12-27); an automatic refusal (stage `deploy_only_gate`) stays FAILED and keeps Relaunch.
POLICY_REJECTED = "POLICY_REJECTED"
PERSON_REJECTION_STAGES = frozenset({"plan_approval", "quota_gate", "release"})

# Every finished status is in exactly one of these three (tests/test_fd301_run_outcome.py asserts the partition).
# REJECTED and CANCELLED are never written to a run today; they are mapped because RUN_ENDED_STATUSES holds them.
RUN_STOPPED_STATUSES = frozenset({"ABORTED", "CANCELLED", "REJECTED"})
RUN_FAILED_STATUSES = frozenset({"FAILED"})
RUN_FINISHED_STATUSES = RUN_ENDED_STATUSES | EXPRESS_RUN_TERMINAL_STATUSES

RUN_OUTCOME_SUCCEEDED = "SUCCEEDED"        # finished: did what it was asked (incl. Express COMPLETED)
RUN_OUTCOME_FAILED = "FAILED"              # finished: ended in a failure
RUN_OUTCOME_STOPPED = "STOPPED"            # finished: aborted, or rejected by a person (POLICY_REJECTED at a gate)
RUN_OUTCOME_UNCONFIRMED = "UNCONFIRMED"    # FAILED + DEPLOY_DISPATCH_OUTCOME_UNKNOWN: it may still start
RUN_OUTCOME_NOT_FINISHED = "NOT_FINISHED"  # anything else: running, queued, paused, unknown or not a string


def run_finished(status: Any, error_class: Any) -> bool:
    """P11-FD294: the run has ended, so its report can be written (and cached for good). Exact and case-sensitive."""
    return (isinstance(status, str) and status in RUN_FINISHED_STATUSES
            and not (status == "FAILED" and error_class == DEPLOY_DISPATCH_OUTCOME_UNKNOWN))


def person_rejected(error_class: Any, failed_stage: Any) -> bool:
    """A person rejected the run: POLICY_REJECTED at one of the three person gates. Exact matches only."""
    return (error_class == POLICY_REJECTED and isinstance(failed_stage, str)
            and failed_stage in PERSON_REJECTION_STAGES)


def run_outcome(status: Any, error_class: Any, failed_stage: Any = None) -> str:
    """P11-FD301: the run's outcome for display. Total: any input gives one of the five RUN_OUTCOME_* values."""
    if not isinstance(status, str):
        return RUN_OUTCOME_NOT_FINISHED
    if status == "FAILED" and error_class == DEPLOY_DISPATCH_OUTCOME_UNKNOWN:
        return RUN_OUTCOME_UNCONFIRMED
    if not run_finished(status, error_class):
        return RUN_OUTCOME_NOT_FINISHED
    if status in AAR_SUCCEEDED_STATUSES:
        return RUN_OUTCOME_SUCCEEDED
    if status in RUN_STOPPED_STATUSES:
        return RUN_OUTCOME_STOPPED
    if status in RUN_FAILED_STATUSES:
        return RUN_OUTCOME_STOPPED if person_rejected(error_class, failed_stage) else RUN_OUTCOME_FAILED
    return RUN_OUTCOME_NOT_FINISHED   # unreachable while the three sets partition RUN_FINISHED_STATUSES
