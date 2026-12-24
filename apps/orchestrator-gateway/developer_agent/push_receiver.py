"""PUSH-RECEIVER-INTERNAL (FD-281 option A, owner 2026-12-17): the developer's side of the internal push receiver.

A push receiver is a Cloud Run service that only Pub/Sub push calls (`ValidatedTopology.push_receivers`: the one
definition). In a private workload on the typed-infrastructure path the platform renders it internal-only, without IAP
in front, invocable only by the workload's own push account (terraform_engine). This module holds the decisions around
that render; every input is a typed fact (the resolved access mode, the validated topology, the dispatch's IaC mode,
parsed module blocks), never specification text:

- `refuse_push_behind_iap`: a Private (IAP) run whose plan pushes into a service IAP fronts stops before any model call
  (the architect gate refuses such a plan now, so the mode was changed or set after the plan was made, or an earlier
  version of the platform made the plan);
- `refuse_unrenderable_receivers`: a Private (IAP) run with a receiver the platform cannot render stops before any model
  call (no typed infrastructure, or a repository file already declares the receiver's module);
- `refuse_unrendered_receivers`: a receiver the Private (IAP) assembly did not render is a platform defect, never a
  service deployed behind IAP without a word;
- `narrowed_advisories`: the record-only workload warning `ACCESS.PUSH_RECEIVER_NARROWED` (plan §13 decision 1).
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from gate_errors import PlatformDefectError

try:
    from shared.service_topology import push_receiver_findings
except ImportError:  # pragma: no cover - package-relative fallback
    from ..shared.service_topology import push_receiver_findings  # type: ignore

from .assembly import HclUnavailable, index_blocks
from .errors import ACCESS_MODE_CHANGED_DURING_RUN, PUSH_RECEIVER_NOT_RENDERABLE, DeveloperStageError
from .iac_intent_contract import INTENT_PATH, INTENT_WITHOUT_RENDER, LEGACY_WORKLOAD_STAYS_HCL, RENDER_PATH
from .terraform_engine import SERVICES_TF, push_receiver_names, services_tf_skip_addresses

PRIVATE_IAP = "PRIVATE_IAP"   # shared.access_policy.AccessMode values (a test pins the equality)
PRIVATE_IAM = "PRIVATE_IAM"
NARROWED_CODE = "ACCESS.PUSH_RECEIVER_NARROWED"
NARROWED_FIELD = "push_receiver_advisories"          # workloads/{pid}; the Control Center's workload page reads it
RENDERED_FIELD = "push_receivers_rendered"           # pipeline_executions/{trace}; the QA judges' typed fact
RECORD_FAILED = "PUSH_RECEIVER_RECORD_FAILED"
NOT_RENDERED = "PUSH_RECEIVER_NOT_RENDERED"

__all__ = ["NARROWED_CODE", "NARROWED_FIELD", "RENDERED_FIELD", "RECORD_FAILED", "NOT_RENDERED",
           "refuse_push_behind_iap", "refuse_unrenderable_receivers", "refuse_unrendered_receivers",
           "iap_front_split", "receiver_paths", "joined_app_rule", "narrowed_advisories", "HclUnavailable"]


def _names(services: Iterable[str]) -> str:
    return ", ".join(f"'{s}'" for s in services)


def refuse_push_behind_iap(product_id: str, topology: Any, access_mode: Any) -> None:
    """Plan §2.2: the developer's one check of the plan against the run's resolved access. A finding means the mode
    changed, or was first set, after the architect made the plan, or that a gateway without the architect gate made it
    under the same mode: the same class and advice as the basis stop, which runs first (one stop for one cause)."""
    findings = (push_receiver_findings(topology, direct_iap=access_mode == PRIVATE_IAP, source="precommit")
                if topology is not None else [])
    if not findings:
        return
    raise DeveloperStageError(
        ACCESS_MODE_CHANGED_DURING_RUN,
        f"the access mode of '{product_id}' is PRIVATE_IAP, and this plan was not made for it (the mode was changed or "
        f"set later, or an earlier StackVend version made the plan): "
        + "; ".join(f.message for f in findings) + "; relaunch a full build")


def refuse_unrenderable_receivers(product_id: str, topology: Any, access_mode: Any, intent_run: Any,
                                  not_typed_reason: str, existing_files: Optional[Mapping[str, str]]) -> None:
    """Plan §2.3: only typed infrastructure renders a push receiver, so in a Private (IAP) workload a plan with one stops
    before any model call when this dispatch has none (`intent_run` None; `not_typed_reason` is the typed code of the
    IaC mode decision, "" = generate mode is off), or when a repository file outside services.tf already declares the
    receiver's module (the platform keeps that file, so the service would stay behind IAP and never get its push)."""
    receivers = topology.push_receivers() if topology is not None and access_mode == PRIVATE_IAP else ()
    if not receivers:
        return
    if intent_run is None:
        why, choice = _not_typed_advice(not_typed_reason)
        raise DeveloperStageError(
            PUSH_RECEIVER_NOT_RENDERABLE,
            f"'{product_id}' is Private (IAP) and its plan has push-only services ({_names(receivers)}), which need "
            f"typed infrastructure: {why}; {choice}")
    kept = services_tf_skip_addresses(dict(existing_files or {}), existing_files)
    declared = [n for n in receivers if f"module.{topology.label(n)}" in kept]
    if declared:
        raise DeveloperStageError(
            PUSH_RECEIVER_NOT_RENDERABLE,
            f"'{product_id}' is Private (IAP) and the repository's own Terraform declares the module of its push-only "
            f"services ({_names(declared)}), so the platform cannot make them internal push receivers; remove those "
            f"module blocks from the repository, or choose Private: IAM callers only")


def _not_typed_advice(reason: str) -> Tuple[str, str]:
    """(why this dispatch has no typed infrastructure, what the operator can do) per typed reason code."""
    if not reason:
        return ("generate mode is off", "turn generate mode on, or choose Private: IAM callers only")
    if reason == LEGACY_WORKLOAD_STAYS_HCL:
        return (f"this workload keeps its earlier Terraform ({reason})",
                "choose Private: IAM callers only, or rebuild it as a new workload")
    if reason == INTENT_WITHOUT_RENDER:
        return (f"the repository has {INTENT_PATH} without the {RENDER_PATH} the platform writes from it ({reason})",
                f"restore {RENDER_PATH} from the repository's history, or choose Private: IAM callers only")
    return (f"this plan needs a module or network fact typed infrastructure cannot express yet ({reason})",
            "choose Private: IAM callers only")


def refuse_unrendered_receivers(product_id: str, topology: Any, *, enable_direct_iap: Any, typed_iac: bool,
                                rendered: Sequence[str]) -> None:
    """After a Private (IAP) typed assembly: every receiver of the plan must be in the engine's rendered labels."""
    if topology is None or enable_direct_iap is not True or not typed_iac:
        return
    missing = [n for n in topology.push_receivers() if topology.label(n) not in rendered]
    if missing:
        raise PlatformDefectError(
            f"'{product_id}': the platform did not render the push receivers {_names(missing)}; behind IAP they would "
            f"never receive a message, so nothing was committed", reason=NOT_RENDERED, stage="developer")


def iap_front_split(topology: Any, cloud_run: Sequence[str], others: Sequence[str]) -> Tuple[List[str], List[str]]:
    """(the Cloud Run services Direct IAP fronts, the services it does not) for `prompt.direct_iap_auth_rule`: a push
    receiver moves to the second set. Without a receiver both lists are unchanged."""
    receivers = topology.push_receivers() if topology is not None else ()
    return [s for s in cloud_run if s not in receivers], list(others) + [s for s in cloud_run if s in receivers]


def receiver_paths(topology: Any, *, allow_unauthenticated: Any, typed_iac: bool) -> Dict[str, List[str]]:
    """{push receiver: its push paths, in the plan's order} under the renderer's own condition ({} otherwise)."""
    out: Dict[str, List[str]] = {}
    for name in push_receiver_names(topology, allow_unauthenticated, typed_iac):
        out[name] = list(dict.fromkeys(p.path for p in topology.pushes if p.service == name))
    return out


def joined_app_rule(*rules: str) -> str:
    """The app rules of one dispatch as one text (the prompts and the repairs carry one value); "" when none applies."""
    return "\n\n".join(r for r in rules if r)


def narrowed_advisories(topology: Any, access_mode: Any, rendered: Sequence[str],
                        existing_files: Optional[Mapping[str, str]]) -> List[Dict[str, str]]:
    """Plan §13 decision 1: one record per service that the previously committed platform render (services.tf) had
    without `push_receiver` and this Private (IAM) build renders as a push receiver: its URL answers only inside the
    project's network from this deploy on. [] for a first build, another mode, or an unchanged receiver.
    An earlier services.tf that does not parse raises ValueError, and a missing HCL parser raises HclUnavailable (the
    caller logs it typed and records null: unknown)."""
    previous = (existing_files or {}).get(SERVICES_TF)
    if topology is None or access_mode != PRIVATE_IAM or not rendered or not isinstance(previous, str):
        return []
    blocks = index_blocks(previous)
    if blocks is None:
        raise ValueError(f"the committed {SERVICES_TF} does not parse")
    earlier = {b.labels[0]: (b.body or {}) for b in blocks if b.kind == "module" and b.labels}
    return [{"code": NARROWED_CODE, "service": n,
             "message": (f"{n} became an internal push receiver: users and the internet can no longer reach it; code and "
                         f"jobs running as the workload's own account, and project owners, can.")}
            for n in topology.push_receivers()
            if topology.label(n) in rendered and topology.label(n) in earlier
            and earlier[topology.label(n)].get("push_receiver") is not True]
