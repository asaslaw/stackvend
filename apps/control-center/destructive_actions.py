"""
StackVend Control Center: destructive actions go through project-vending (wave 2 lane 18, step S2).

Plan: docs/planning/wave2-lane18-destructive-guards-plan.md §2.5 / §3.2; S1 code red-team "minimum S2 content".
Register row 26 (owner 10-12) and rows L18-a/b/e/f/g.

The Control Center never deletes a GCP project itself (the in-process CRM fallback is gone). Vending is the only
executor and runs the destructive guard (apps/project-vending/destructive_guard.py). The CC:

* mints a single-use approval `destructive_approvals/{uuid}` for a human ADMIN request -- `principal_type` comes from
  the auth layer (authz.principal_type: IAP / session => "USER"), never from the email text -- with the exact action
  and target (product, project id and number from the ledger) and a 15-minute window; the record lives in the guard
  database (env STACKVEND_GUARD_FIRESTORE_DATABASE, lane 18 S0b) when that is set;
* calls vending with its own Google ID token for the vending URL (routes.settings.make_vending_request) and
* on any non-200 answer surfaces vending's `{code, detail}` as HTTP 502 and changes nothing in the ledger; its own
  approval refusals (MintRefused) keep their status and carry the same typed `code` (refusal_response).

Approval record schema (checked by vending, destructive_guard.check_approval): status "APPROVED"; action; product_id;
project_id; project_number; resource_name (None for project-level actions); principal_type "USER"; approved_by (the
verified email); approved_by_role "ADMIN"; approved_at; expires_at (= approved_at + 15 min).

MCP action approvals (register row APPROVAL-CONSUME-VIA-VENDING, owner 11-07; docs/planning/mcp-action-approval-plan.md):
HELM_UNINSTALL, AGENT_ENGINE_DEPLOY and DATASTORE_CREATE are minted the same way from an MCP_ACTION approval card
(routes/approvals.py) and additionally carry `binding` (the exact tool arguments, MCP_ACTION_BINDING_KEYS),
`binding_digest` and `request_id`. The MCP server consumes them through project-vending, never through the CC.
PRC-07 (register row PRC-07-REJECT-REVOKES, owner 2026-11-22): an issued MCP action approval can be withdrawn before it
is used. Rejecting a card voids every unused approval for exactly the same action, workload and arguments
(revoke_mcp_approvals, void_reason CARD_REJECTED); an administrator can revoke the approvals of one card directly
(revoke_card_approvals, ADMIN_REVOKED). One guard-database transaction per approval; failure is RevokeFailed.
"""
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import json
import logging
from typing import Any, Callable, Dict, Optional, Tuple
import uuid

from authz import PRINCIPAL_USER, principal_type
# C10: one definition of the sweep vocabulary and helpers for the Control Center and the sandbox-workload-sweeper-job.
from shared.sandbox_sweep import (  # noqa: F401 - re-exported (destructive_actions.<name> is the CC's spelling)
    DECOMMISSION_TIMEOUT_SECONDS,
    EXPLICIT_DESIGNATION_SOURCES,
    SANDBOX_TTL,
    TTL_AUTHORITY_DISPLAY_ONLY,
    sandbox_awaiting_confirmation,
    sandbox_notice_suffix,
    vending_error as _vending_error,
)
from db import get_guard_db
from schemas import UserRole

logger = logging.getLogger("control-center-destructive-actions")

APPROVALS = "destructive_approvals"
PROVENANCE = "workload_provenance"
APPROVAL_LIFETIME = timedelta(minutes=15)

PROJECT_DECOMMISSION = "PROJECT_DECOMMISSION"
CONFIRM_SANDBOX = "CONFIRM_SANDBOX"

# MCP action approvals. The SAME table and digest live in mcp-servers/*/managed_target_seam.py and
# apps/project-vending/mcp_approvals.py (tests/test_mcp_action_approvals.py checks the three agree).
MCP_ACTION_BINDING_KEYS = {
    "HELM_UNINSTALL": ("cluster", "location", "namespace", "release"),
    "AGENT_ENGINE_DEPLOY": ("agent_name", "display_name", "source_digest"),
    "DATASTORE_CREATE": ("datastore_id", "location", "content_type"),
}


def binding_digest(binding: Dict[str, str]) -> str:
    canonical = json.dumps(dict(binding), sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


def clean_mcp_binding(action: Any, binding: Any) -> Optional[Dict[str, str]]:
    """The binding with exactly the action's keys (non-empty strings), else None."""
    keys = MCP_ACTION_BINDING_KEYS.get(action) if isinstance(action, str) else None
    if keys is None or not isinstance(binding, dict) or set(binding) != set(keys) \
            or not all(isinstance(binding[k], str) and binding[k] for k in keys):
        return None
    return {k: binding[k] for k in keys}

# Sandbox designation vocabulary: CC ledger value -> vending vend-request value (exact table, lane 14 Q1 / lane 18 9b).
# Only OPERATOR_CHECKBOX / API_FIELD / OPERATOR_CONFIRMED are ever TTL-eligible; KEYWORD is recorded, never eligible.
VEND_DESIGNATION_SOURCE = {
    "OPERATOR_CHECKBOX": "OPERATOR_CHECKBOX",
    "API_FIELD": "API_FIELD",
    "OPERATOR_CONFIRMED": "OPERATOR_CONFIRMED",
    "KEYWORD_DETECTED": "KEYWORD",
    "KEYWORD": "KEYWORD",
}
# EXPLICIT_DESIGNATION_SOURCES: shared.sandbox_sweep (C10; imported at the top of this module).
MAX_VEND_TTL_DAYS = 90  # vending's MAX_SANDBOX_TTL_DAYS

# Where a sandbox's expiry is enforced (ledger field `ttl_authority`, lane 18 window RT H3). VENDING_PROVENANCE: the
# vend-time provenance that vending's SANDBOX_TTL guard enforces. LEDGER_DISPLAY_ONLY: vending answered
# LEDGER_UNPROVENANCED / SANDBOX_NOT_ELIGIBLE to an extend or promote, so nothing will ever auto-delete the project and
# the ledger countdown is informational only.
TTL_AUTHORITY_VENDING = "VENDING_PROVENANCE"
# TTL_AUTHORITY_DISPLAY_ONLY = "LEDGER_DISPLAY_ONLY": shared.sandbox_sweep (C10).

# Project-delete calls can take a while inside vending (guard reads + F8 re-check, each CRM call up to 10 s, then DNS,
# state archive and IPAM). The CC waits long enough that a slow success is not reported as VENDING_UNREACHABLE
# (lane 18 window RT H4; the CC's Cloud Run request timeout is far above this).
# DECOMMISSION_TIMEOUT_SECONDS = 180.0: shared.sandbox_sweep (C10; the sweeper job uses the same timeout).


class MintRefused(Exception):
    def __init__(self, http_status: int, code: str, detail: str):
        super().__init__(f"{code}: {detail}")
        self.http_status, self.code, self.detail = http_status, code, detail


@dataclass
class VendingOutcome:
    ok: bool
    http_status: int          # vending's HTTP status (0 = no answer)
    code: str
    detail: str
    body: Dict[str, Any] = field(default_factory=dict)


def _digits(value) -> str:
    if isinstance(value, bool):
        return ""
    if isinstance(value, int):
        return str(value) if value > 0 else ""
    if isinstance(value, str) and value.isdigit():
        return value
    return ""


def resolve_target(product_id: str, workload: Dict[str, Any]) -> Dict[str, str]:
    """Project id and number for an approval, from the ledger (vending writes both at vend; its guard refuses when the
    ledger number differs from the provenance number). When the ledger has no number, the provenance record in the
    guard database is read (best effort). Missing values are "" (no approval is minted; vending reports why)."""
    project_id = workload.get("project_id") if isinstance(workload.get("project_id"), str) else ""
    number = _digits(workload.get("project_number"))
    if project_id and not number:
        try:
            gdb = get_guard_db()
            snap = gdb.collection(PROVENANCE).document(product_id).get() if gdb else None
            prov = (snap.to_dict() or {}) if snap is not None and getattr(snap, "exists", False) is True else {}
            if prov.get("project_id") == project_id:
                number = _digits(prov.get("project_number"))
        except Exception as e:  # noqa: BLE001 - the approval is then not minted; vending refuses with its own code
            logger.warning(f"Could not read provenance of '{product_id}' for the approval target: {e}")
    return {"project_id": project_id or "", "project_number": number}


def ledger_target_refusal(db, product_id: str, project_id: str, env=None) -> Optional[str]:
    """APPROVAL-CONSUME-VIA-VENDING RT F4: the MCP seam's remaining ledger rules (verify_ledger_target) before an MCP
    approval is minted. Returns a reason (the approval is then refused APPROVAL_TARGET_UNKNOWN) or None:
    no host project id configured, the project is a host project, or not exactly this workload claims it. A
    Firestore error is a reason too (fail closed)."""
    import os
    env = os.environ if env is None else env
    hosts = {v for v in (env.get("PROJECT_ID"), env.get("PLATFORM_PROJECT_ID")) if v}
    if not hosts:
        return "PROJECT_ID is not set"
    if project_id in hosts:
        return f"{project_id} is a host project"
    try:
        claimers = [getattr(d, "id", None)
                    for d in db.collection("workloads").where("project_id", "==", project_id).limit(2).stream()]
    except Exception as e:  # noqa: BLE001
        return f"ledger reverse lookup failed ({type(e).__name__})"
    if claimers != [product_id]:
        return f"{project_id} is not owned by exactly {product_id}"
    return None


def mint_approval(request, *, action: str, product_id: str, project_id: str, project_number: str,
                  reason: Optional[str] = None, now: Optional[datetime] = None,
                  delete_without_archive: bool = False, binding: Optional[Dict[str, str]] = None,
                  request_id: Optional[str] = None) -> str:
    """Writes destructive_approvals/{uuid} for this exact action and target. Only a human (principal_type USER) with the
    ADMIN role may mint; raises MintRefused (403/503) otherwise. Returns the approval id. An MCP action
    (MCP_ACTION_BINDING_KEYS) must carry its exact binding (MintRefused 409 APPROVAL_BINDING_INVALID otherwise); any
    other action never carries one."""
    state = getattr(request, "state", None)
    if principal_type(request) != PRINCIPAL_USER:
        raise MintRefused(403, "APPROVAL_NOT_HUMAN", "destructive actions need a human session (IAP or sign-in)")
    role = getattr(state, "user_role", None)
    if role != UserRole.ADMIN and role != UserRole.ADMIN.value:
        raise MintRefused(403, "APPROVAL_NOT_ADMIN", "destructive actions need the ADMIN role")
    email = getattr(state, "user_email", None)
    if not isinstance(email, str) or not email.strip():
        raise MintRefused(401, "APPROVAL_NOT_HUMAN", "no verified email on this session")
    if not product_id or not project_id or not _digits(project_number):
        raise MintRefused(409, "APPROVAL_TARGET_UNKNOWN", "the ledger has no project id and number for this workload")
    clean_binding = None
    if action in MCP_ACTION_BINDING_KEYS:
        clean_binding = clean_mcp_binding(action, binding)
        if clean_binding is None:
            raise MintRefused(409, "APPROVAL_BINDING_INVALID", f"{action} needs exactly {list(MCP_ACTION_BINDING_KEYS[action])}")
    elif binding is not None:
        raise MintRefused(409, "APPROVAL_BINDING_INVALID", f"{action} approvals carry no binding")
    gdb = get_guard_db()
    if not gdb:
        raise MintRefused(503, "APPROVAL_STORE_UNAVAILABLE", "the guard database is unavailable")
    approved_at = now or datetime.now(timezone.utc)
    record = {
        "status": "APPROVED",
        "action": action,
        "product_id": product_id,
        "project_id": project_id,
        "project_number": _digits(project_number),
        "resource_name": None,
        "principal_type": PRINCIPAL_USER,
        "approved_by": email.strip().lower(),
        "approved_by_role": UserRole.ADMIN.value,
        "approved_at": approved_at.isoformat(),
        "expires_at": (approved_at + APPROVAL_LIFETIME).isoformat(),
        "minted_by": "control-center",
        "reason": reason,
    }
    if delete_without_archive is True and action == PROJECT_DECOMMISSION:
        record["delete_without_archive"] = True   # FD-7L plan 2.8 / Q4: only ever set by the human ADMIN's choice
    if clean_binding is not None:
        record.update(binding=clean_binding, binding_digest=binding_digest(clean_binding), request_id=request_id)
    approval_id = uuid.uuid4().hex
    try:
        gdb.collection(APPROVALS).document(approval_id).create(record)
    except Exception as e:  # noqa: BLE001
        logger.error(f"Could not mint {action} approval for '{product_id}': {e}")
        raise MintRefused(503, "APPROVAL_STORE_UNAVAILABLE", f"could not write the approval ({type(e).__name__})")
    logger.info(f"Minted {action} approval {approval_id} for '{product_id}' ({project_id}) by {record['approved_by']}")
    return approval_id


def void_approval(approval_id: Optional[str], outcome: "VendingOutcome", *, now: Optional[datetime] = None) -> bool:
    """Lane 18 window RT H2: after vending ANSWERED with a refusal, an approval it never consumed is set to VOID so it
    is never "live but unused" for the rest of its 15 minutes (vending refuses any status other than APPROVED).
    Only when vending answered (http_status != 0): on no answer vending may still be working with the approval.
    Only an APPROVED, unconsumed record is touched (CONSUMED / EXECUTION_FAILED written by vending are kept). The CC
    never forwards the id to anyone but vending, which has finished with it, so nothing else can consume it in
    between. Best effort: a failure is logged and never changes the HTTP outcome. Returns True when voided."""
    if not approval_id or outcome.ok or not outcome.http_status:
        return False
    try:
        gdb = get_guard_db()
        if not gdb:
            return False
        ref = gdb.collection(APPROVALS).document(approval_id)
        snap = ref.get()
        data = snap.to_dict() if getattr(snap, "exists", False) is True else None
        if not isinstance(data, dict) or data.get("status") != "APPROVED" or data.get("consumed_at"):
            return False
        ref.set({"status": "VOID", "void_reason": outcome.code,
                 "voided_at": (now or datetime.now(timezone.utc)).isoformat()}, merge=True)
        logger.info(f"Voided approval {approval_id} after vending refused it ({outcome.code})")
        return True
    except Exception as e:  # noqa: BLE001 - best effort; the approval expires on its own after 15 minutes
        logger.warning(f"Could not void approval {approval_id}: {e}")
        return False


# ---------------------------------------------------------------- PRC-07: withdrawing issued MCP action approvals
# Plan docs/implemented/prc07-reject-revokes-approval-plan.md (owner-approved 2026-11-22, register row
# PRC-07-REJECT-REVOKES). Rejecting an MCP_ACTION card voids every unused approval for exactly the same action,
# workload and arguments (revoke_mcp_approvals); an administrator can also revoke the approvals issued from one card
# directly (revoke_card_approvals). Both go through ONE guard-database transaction per approval (_void_one), which
# re-reads the record and writes `status VOID` only while it is still APPROVED and unconsumed; vending's consume is a
# transaction on the same document, so Firestore serializes the two (whichever commits first wins). Any guard-database
# problem is a typed RevokeFailed (the caller answers 503 APPROVAL_REVOKE_FAILED; fail closed, invariant 8).
VOID_REASON_CARD_REJECTED = "CARD_REJECTED"
VOID_REASON_ADMIN_REVOKED = "ADMIN_REVOKED"
SPENT_STATUSES = frozenset({"CONSUMED", "EXECUTED", "EXECUTION_FAILED"})   # vending's spent vocabulary


class RevokeFailed(Exception):
    """The approvals could not be read or voided (guard database missing, or a Firestore error). `revoked` is how many
    were already voided (committed) before the failure; they stay VOID (safe), a retry is idempotent."""

    def __init__(self, detail: str, revoked: int = 0):
        super().__init__(detail)
        self.detail, self.revoked = detail, revoked


@dataclass
class RevokeOutcome:
    revoked_count: int = 0
    consumed_count: int = 0                      # used (consumed) records inside their window: the action may have run
    consumed_at: Optional[str] = None            # the latest such consume time


def _parse_iso(value: Any) -> Optional[datetime]:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc)


def _str_field(rec: Dict[str, Any], key: str) -> Optional[str]:
    value = rec.get(key)
    return value if isinstance(value, str) else None


def _is_mcp_record(rec: Any) -> bool:
    """A dict whose `action` is a string naming an MCP action (a malformed field never reaches a set lookup)."""
    return isinstance(rec, dict) and _str_field(rec, "action") in MCP_ACTION_BINDING_KEYS


def _is_spent(rec: Dict[str, Any]) -> bool:
    return bool(rec.get("consumed_at")) or _str_field(rec, "status") in SPENT_STATUSES


def _recently_approved(rec: Dict[str, Any], now: datetime) -> bool:
    approved = _parse_iso(rec.get("approved_at"))
    return approved is not None and abs(now - approved) <= APPROVAL_LIFETIME


def _plain_record_runner(ref, body):
    """Unit-test fakes only (production references are real Firestore DocumentReferences, see _run_record_txn):
    the same read-check-write body without a transaction. Tests replace it (RECORD_TXN_RUNNER) to serialize or fail."""
    def read():
        snap = ref.get()
        return snap.to_dict() if getattr(snap, "exists", False) is True else None
    return body(read, ref.update)


RECORD_TXN_RUNNER: Callable[[Any, Callable], Any] = _plain_record_runner


def _run_record_txn(ref, body):
    """Runs body(read, write) in ONE Firestore transaction on `ref` (the isinstance pattern of
    routes/approvals.py::_cas_claim: a real DocumentReference takes firestore_v1.transactional, whose retry loop
    re-runs the body when the document changed since it was read)."""
    try:
        from google.cloud.firestore_v1.document import DocumentReference as _FirestoreDocRef
    except ImportError:  # pragma: no cover - the CC image always ships google-cloud-firestore
        _FirestoreDocRef = None
    if _FirestoreDocRef is not None and isinstance(ref, _FirestoreDocRef):
        from google.cloud.firestore_v1 import transactional

        @transactional
        def _txn(txn):
            def read():
                snap = ref.get(transaction=txn)
                return snap.to_dict() if getattr(snap, "exists", False) is True else None
            return body(read, lambda fields: txn.update(ref, fields))

        return _txn(ref._client.transaction())
    return RECORD_TXN_RUNNER(ref, body)


def _void_one(gdb, approval_id: str, matches: Callable[[Dict[str, Any]], bool], void_fields: Dict[str, Any]
              ) -> Tuple[str, Dict[str, Any]]:
    """ONE transaction: re-read the approval; VOID it only while it is an MCP action approval that still matches, is
    APPROVED and has no consumed_at. Returns (outcome, record as read): "VOIDED", "SPENT" (consumed first: kept) or
    "SKIPPED" (gone, not an MCP action, no longer matching, or already VOID / other). Firestore errors propagate."""
    ref = gdb.collection(APPROVALS).document(approval_id)

    def body(read, write):
        rec = read()
        if not _is_mcp_record(rec) or not matches(rec):
            return "SKIPPED", rec if isinstance(rec, dict) else {}
        if _is_spent(rec):
            return "SPENT", rec
        if rec.get("status") != "APPROVED":
            return "SKIPPED", rec
        write(dict(void_fields))
        return "VOIDED", rec

    return _run_record_txn(ref, body)


@dataclass
class _RevokeRun:
    """One revoke (reject or direct): what every per-record step needs, and the outcome it builds."""
    gdb: Any
    matches: Callable[[Dict[str, Any]], bool]
    void_fields: Dict[str, Any]
    void_reason: str
    admin: str
    card_id: str
    now: datetime
    what: str
    outcome: RevokeOutcome = field(default_factory=RevokeOutcome)


def _count_spent(run: _RevokeRun, approval_id: str, rec: Dict[str, Any]) -> None:
    if not _recently_approved(rec, run.now):
        return
    outcome = run.outcome
    outcome.consumed_count += 1
    used = rec.get("consumed_at") if isinstance(rec.get("consumed_at"), str) else None
    if used and (outcome.consumed_at is None or used > outcome.consumed_at):
        outcome.consumed_at = used
    logger.warning(f"PRC-07: approval {approval_id} ({rec.get('action')}, '{rec.get('product_id')}', request "
                   f"{rec.get('request_id')}) was already used at {used or 'an unknown time'} before card "
                   f"{run.card_id} was {run.what} by {run.admin}: the action may have run")


def _prefilter(rec: Any, matches: Callable[[Dict[str, Any]], bool], now: datetime) -> str:
    """M1 prefilter (no transaction): only APPROVED records are candidates, an approval expired more than one
    lifetime ago is left alone, and a used record counts only while it is recent. A malformed record (not a dict,
    or an `action` that is not an MCP action string) is never consumable by vending and is skipped."""
    if not _is_mcp_record(rec) or not matches(rec):
        return "SKIP"
    if _is_spent(rec):
        return "SPENT"
    if rec.get("status") != "APPROVED":
        return "SKIP"
    expires = _parse_iso(rec.get("expires_at"))
    if expires is not None and expires < now - APPROVAL_LIFETIME:
        return "SKIP"
    return "CANDIDATE"


def _revoke_snapshot(run: _RevokeRun, snap) -> None:
    """One matched snapshot: prefilter (a used record is counted), then the per-record transaction."""
    outcome = run.outcome
    try:
        rec = snap.to_dict()
        kind = _prefilter(rec, run.matches, run.now)
        if kind == "SPENT":
            _count_spent(run, snap.id, rec)
    except Exception as e:  # noqa: BLE001 - typed (invariant 8); nothing written for this record
        raise RevokeFailed(f"could not read an approval ({type(e).__name__}); {outcome.revoked_count} voided "
                           "before the failure", revoked=outcome.revoked_count) from None
    if kind != "CANDIDATE":
        return
    try:
        result, seen = _void_one(run.gdb, snap.id, run.matches, run.void_fields)
    except Exception as e:  # noqa: BLE001 - typed; voids already committed stay VOID (safe)
        raise RevokeFailed(f"could not void an approval ({type(e).__name__}); {outcome.revoked_count} voided "
                           "before the failure", revoked=outcome.revoked_count) from None
    if result == "VOIDED":
        outcome.revoked_count += 1
        logger.warning(f"PRC-07: voided approval {snap.id} ({seen.get('action')}, '{seen.get('product_id')}', "
                       f"request {seen.get('request_id')}): card {run.card_id} {run.what} by {run.admin} "
                       f"({run.void_reason})")
    elif result == "SPENT":
        _count_spent(run, snap.id, seen)


def _revoke(snaps_query: Callable[[Any], list], matches: Callable[[Dict[str, Any]], bool], *, void_reason: str,
            admin: str, card_id: str, now: datetime, what: str) -> RevokeOutcome:
    gdb = get_guard_db()
    if not gdb:
        raise RevokeFailed("the guard database is unavailable")
    try:
        snaps = list(snaps_query(gdb))
    except Exception as e:  # noqa: BLE001 - fail closed: it cannot prove that no approval exists
        raise RevokeFailed(f"could not read the approvals ({type(e).__name__})") from None
    void_fields = {"status": "VOID", "void_reason": void_reason, "voided_at": now.isoformat(), "voided_by": admin,
                   "voided_by_card": card_id}
    run = _RevokeRun(gdb=gdb, matches=matches, void_fields=void_fields, void_reason=void_reason, admin=admin,
                     card_id=card_id, now=now, what=what)
    for snap in snaps:
        _revoke_snapshot(run, snap)
    return run.outcome


def revoke_mcp_approvals(action: str, product_id: str, digest: str, card_id: str, *, admin: str,
                         now: datetime) -> RevokeOutcome:
    """PRC-07 §2.2: on the REJECTED decision of card `card_id`, void every unused approval for exactly this action,
    workload and arguments. Matched by the CC-computed digest of the displayed arguments (guard-database equality
    query on binding_digest), then the same action and product_id in code; the project is not matched (the card's
    project field is agent-writable) and the card's stored digest is never used. Only byte-identical arguments match.
    Raises RevokeFailed."""
    def matches(rec: Dict[str, Any]) -> bool:
        return rec.get("binding_digest") == digest and rec.get("action") == action \
            and rec.get("product_id") == product_id

    return _revoke(lambda gdb: gdb.collection(APPROVALS).where("binding_digest", "==", digest).stream(), matches,
                   void_reason=VOID_REASON_CARD_REJECTED, admin=admin, card_id=card_id, now=now, what="rejected")


def revoke_card_approvals(card_id: str, *, admin: str, now: datetime) -> RevokeOutcome:
    """PRC-07 §2.1: an administrator revokes every unused MCP action approval minted from card `card_id` (guard
    database `request_id == card_id`). Reads and writes nothing in the default-database card, so a rewritten or
    deleted card cannot block or redirect it. Raises RevokeFailed."""
    def matches(rec: Dict[str, Any]) -> bool:
        return rec.get("request_id") == card_id

    return _revoke(lambda gdb: gdb.collection(APPROVALS).where("request_id", "==", card_id).stream(), matches,
                   void_reason=VOID_REASON_ADMIN_REVOKED, admin=admin, card_id=card_id, now=now, what="revoked")


def sandbox_display_fields(data: Dict[str, Any]) -> Dict[str, Any]:
    """Fields the dashboard needs to tell an enforced countdown from one that will not delete anything (RT H1/H3)."""
    source = data.get("sandbox_designation_source")
    authority = data.get("ttl_authority")
    return {
        "sandbox_designation_source": source if isinstance(source, str) else None,
        "sandbox_awaiting_confirmation": sandbox_awaiting_confirmation(data),
        "ttl_authority": authority if isinstance(authority, str) else None,
    }


def call_vending(requester: Callable[..., Any], path: str, body: Dict[str, Any], *, request=None,
                 timeout: float = 60.0) -> VendingOutcome:
    """POST to vending with the CC's ID token (requester = routes.settings.make_vending_request or a test double)."""
    try:
        resp = requester(method="POST", path=path, json_body=body, timeout=timeout, request=request)
    except Exception as e:  # noqa: BLE001
        return VendingOutcome(False, 0, "VENDING_UNREACHABLE", f"{type(e).__name__}: {e}")
    if resp is None:
        return VendingOutcome(False, 0, "VENDING_UNCONFIGURED", "VENDING_SERVICE_URL is not configured")
    status = getattr(resp, "status_code", 0)
    if status == 200:
        try:
            data = resp.json()
        except Exception:  # noqa: BLE001
            data = {}
        return VendingOutcome(True, 200, "OK", "", data if isinstance(data, dict) else {})
    err = _vending_error(resp)
    return VendingOutcome(False, status, err["code"], err["detail"])


def failure_response(outcome: VendingOutcome, *, action: str, product_id: str):
    """HTTP 502 carrying vending's {code, detail}. `detail` stays a string so the dashboard toast shows it as-is."""
    from fastapi.responses import JSONResponse  # lazy: several root-suite tests replace `fastapi` in sys.modules
    logger.warning(f"{action} for '{product_id}' not executed by vending: HTTP {outcome.http_status} "
                   f"{outcome.code}: {outcome.detail}")
    return JSONResponse(status_code=502, content={
        "detail": f"{outcome.code}: {outcome.detail}",
        "code": outcome.code,
        "vending_detail": outcome.detail,
        "vending_status": outcome.http_status,
    })


def refusal_response(refused: MintRefused):
    """The CC's own typed refusal (MintRefused) as an HTTP answer. Same status and the same `detail` string as before
    ("CODE: detail"); `code` and `reason` were added (backward-compatible) so the dashboard reads the typed code the same
    way as from failure_response, never out of the message text."""
    from fastapi.responses import JSONResponse  # lazy: several root-suite tests replace `fastapi` in sys.modules
    return JSONResponse(status_code=refused.http_status, content={
        "detail": f"{refused.code}: {refused.detail}",
        "code": refused.code,
        "reason": refused.detail,
    })


def vend_sandbox_fields(*, is_sandbox: Any, auto_decommission: Any, designation_source: Any,
                        ttl_days: Any) -> Dict[str, Any]:
    """The explicit sandbox fields vending's vend routes accept (strict types), from the workload's sandbox selection.
    Not a sandbox -> all off. A keyword-detected sandbox is sent as source KEYWORD (recorded, never TTL-eligible)."""
    sandbox = is_sandbox is True
    ttl = ttl_days if (isinstance(ttl_days, int) and not isinstance(ttl_days, bool)
                       and 0 < ttl_days <= MAX_VEND_TTL_DAYS) else None
    source = VEND_DESIGNATION_SOURCE.get(designation_source) if isinstance(designation_source, str) else None
    return {
        "is_sandbox": sandbox,
        "sandbox_auto_decommission": sandbox and auto_decommission is True,
        "sandbox_designation_source": source if sandbox else None,
        "sandbox_ttl_days": ttl if sandbox else None,
    }
