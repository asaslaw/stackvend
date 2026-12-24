"""PUSH-RECEIVER-INTERNAL (FD-281 option A, plan §2.2): the architect's one read of the workload's stored access mode.

In a Private (IAP) workload a Pub/Sub push must go to its own push-only Cloud Run service, so the architect's contract
and its topology gate need the mode. It is read once, before the architect prompt is built, with the compliance
stage's reader (`compliance_agent.access_advisory.access_mode_of`), and it fails closed:
- no client, an unreadable or an absent `workloads/{pid}` document -> GateUnavailableError (the document is written at
  intake, so its absence is a platform fault, never "no mode");
- a malformed `access` value -> PlatformDefectError (the compliance stage's mapping);
- an absent `access` field -> no mode (False): the developer's own check on the resolved access is the backstop.
"""
from __future__ import annotations

from typing import Any, Callable

import stage_deadline
from compliance_agent import access_advisory as _aa
from gate_errors import GateUnavailableError, PlatformDefectError

STAGE = "architect"


def read_direct_iap(client: Callable[[], Any], product_id: str) -> bool:
    """True exactly when `workloads/{product_id}.access.mode` is PRIVATE_IAP. `client` returns the Firestore client."""
    where = f"workloads/{product_id}"
    details = {"product_id": product_id}
    try:
        snap = client().collection("workloads").document(product_id).get()
        data = snap.to_dict() if snap.exists else None
    except stage_deadline.STOP_ERRORS:
        raise
    except Exception as e:  # noqa: BLE001 - typed below: the mode is unknown, never "no mode"
        raise GateUnavailableError(f"could not read {where} for the workload's access mode: {type(e).__name__}",
                                   reason=_aa.REASON_FACTS_UNAVAILABLE, stage=STAGE, details=details) from e
    if not isinstance(data, dict):
        raise GateUnavailableError(f"{where} does not exist: the workload's access mode is unknown",
                                   reason=_aa.REASON_FACTS_UNAVAILABLE, stage=STAGE, details=details)
    try:
        return _aa.workload_is_private_iap(_aa.access_mode_of(data.get("access"), where=f"{where}.access"))
    except _aa.AccessAdvisoryError as e:
        raise PlatformDefectError(str(e), reason=_aa.REASON_FACTS_INVALID, stage=STAGE, details=details) from e
