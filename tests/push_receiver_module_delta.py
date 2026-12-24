"""PUSH-RECEIVER-INTERNAL (P10-FD281 option A): the exact text the golden compute-cloudrun module gained (the
push_receiver input, its preconditions and the stated invoker check). Tests that pin older bytes of those files remove
exactly this (each once) first, so any further change to those files still fails them."""

OLD_INVOKER_CONDITION = '      condition     = var.allow_unauthenticated || length(var.authorized_invoker_members) > 0\n'
NEW_INVOKER_CONDITION = '      condition     = var.allow_unauthenticated || length(var.authorized_invoker_members) > 0 || (var.push_receiver && length(var.push_service_accounts) > 0)\n'
ADDED_PRECONDITIONS = '    # StackVend PUSH-RECEIVER-INTERNAL (P10-FD281): a push receiver is internal, IAM-only and invoked by its push\n    # identities alone. These are build-time guards; the apply-time compliance gate checks the planned values itself.\n    precondition {\n      condition     = !var.push_receiver || (!var.allow_unauthenticated && !var.enable_direct_iap && length(var.authorized_invoker_members) == 0)\n      error_message = "A push receiver (push_receiver = true) is private without IAP and takes no authorized_invoker_members: set allow_unauthenticated = false, enable_direct_iap = false and authorized_invoker_members = []."\n    }\n    precondition {\n      condition     = !var.push_receiver || var.ingress == "INGRESS_TRAFFIC_INTERNAL_ONLY"\n      error_message = "A push receiver (push_receiver = true) must set ingress = INGRESS_TRAFFIC_INTERNAL_ONLY."\n    }\n    precondition {\n      condition     = !var.push_receiver || length(var.push_service_accounts) > 0\n      error_message = "A push receiver (push_receiver = true) needs at least one push_service_accounts entry: its push identity is its only invoker."\n    }\n'
ADDED_INVOKER_CHECK = '\n  # StackVend PUSH-RECEIVER-INTERNAL (P10-FD281): on a receiver the invoker IAM check is stated, so an apply turns it back\n  # on if someone switched it off; null = not set, as before, for every other service.\n  invoker_iam_disabled = var.push_receiver ? false : null\n'
ADDED_VARIABLES = '\nvariable "push_receiver" {\n  description = "PUSH-RECEIVER-INTERNAL: true for a private workload\'s push-only service. The service is then internal (INGRESS_TRAFFIC_INTERNAL_ONLY), has no IAP and no authorized_invoker_members, and its only invokers are push_service_accounts; any other combination fails at plan. false changes nothing. Rendered by the platform from the typed topology."\n  type        = bool\n  default     = false\n}\n'


def pre_push_receiver(rel: str, text: str) -> str:
    """`text` without the PUSH-RECEIVER-INTERNAL change when `rel` is compute-cloudrun/main.tf or variables.tf (asserted
    present exactly once); any other file is returned unchanged."""
    if rel.endswith("compute-cloudrun/main.tf"):
        for added in (NEW_INVOKER_CONDITION, ADDED_PRECONDITIONS, ADDED_INVOKER_CHECK):
            assert text.count(added) == 1, rel
        return (text.replace(NEW_INVOKER_CONDITION, OLD_INVOKER_CONDITION).replace(ADDED_PRECONDITIONS, "")
                .replace(ADDED_INVOKER_CHECK, ""))
    if rel.endswith("compute-cloudrun/variables.tf"):
        assert text.count(ADDED_VARIABLES) == 1 and text.endswith(ADDED_VARIABLES), rel
        return text[:-len(ADDED_VARIABLES)]
    return text
