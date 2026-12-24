"""PUSH-RECEIVER-INTERNAL (P10-FD281 option A, plan §2.5): the apply-time gate's PUSH_RECEIVER check.

A module call with the literal `push_receiver = true` is honoured only when it has the platform's shape; its Cloud Run
service must then be internal, keep its invoker IAM check and grant only roles/run.invoker, only to this project's
Pub/Sub push service accounts, whatever the compliance decision says. A plan without such a call gets the same result
as before, byte for byte.

Every case is evaluated twice, on the full plan and on what the terraform server sends (`minimize_plan`), and both
results must be equal: the projection carries everything the check reads, and nothing is decided from what is dropped.

The first-deploy plan here is HAND-BUILT in the `tofu show -json` shape. A plan recorded from a real first deploy
replaces it with the live check's evidence (plan §5, confirm item 5).
"""
import hermetic_guard  # noqa: F401  (first import)

import copy
import importlib.util
import json
import os
import sys

import pytest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def _load(name, *rel):
    spec = importlib.util.spec_from_file_location(name, os.path.join(REPO_ROOT, *rel))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


pg = _load("push_receiver_plan_gate", "mcp-servers", "compliance", "plan_gate.py")
cg = _load("push_receiver_compliance_gate", "mcp-servers", "terraform", "compliance_gate.py")

PROJECT = "receiver-demo"
REGION = "us-central1"
SA = f"workload-sa@{PROJECT}.iam.gserviceaccount.com"
PUSH_MEMBER = f"serviceAccount:{SA}"
NO_REQUIREMENTS = {"requires_cmek": False, "requires_audit_logging": False}
PUBLIC = {"enable_direct_iap": False, "allow_unauthenticated": True, "enforce_private_ingress": False}
PRIVATE_IAP = {"enable_direct_iap": True, "allow_unauthenticated": False, "enforce_private_ingress": False}
SERVICE = "google_cloud_run_v2_service"
MEMBER, BINDING, POLICY = (f"{SERVICE}_iam_{k}" for k in ("member", "binding", "policy"))
V1_MEMBER, V1_BINDING, V1_POLICY = (f"google_cloud_run_service_iam_{k}" for k in ("member", "binding", "policy"))
WORKER = "module.compute_worker"
ENDPOINT_TOKEN = "s3cr3t-endpoint-token"


# ------------------------------------------------------------------------------------------------ plan builder
def rc(address, rtype, after, *, unknown=None, module="", actions=("create",)):
    prefix = f"{module}." if module else ""
    return {"address": f"{prefix}{address}", "module_address": module, "mode": "managed", "type": rtype,
            "name": address.split(".")[1].split("[")[0],
            "change": {"actions": list(actions), "before": None, "after": after, "after_unknown": unknown or {},
                       "after_sensitive": {}}}


def service(module, name, **after):
    return rc(f"{SERVICE}.app", SERVICE, {
        "name": name, "project": PROJECT, "location": REGION, "iap_enabled": False,
        "ingress": "INGRESS_TRAFFIC_INTERNAL_ONLY", "invoker_iam_disabled": False, **after}, module=module)


def grant(rtype=MEMBER, parent="worker", module="", name="extra", **after):
    key = "service" if rtype.startswith("google_cloud_run_service_") else "name"
    return rc(f"{rtype}.{name}", rtype, {key: parent, "project": PROJECT, "location": REGION, **after}, module=module)


def member(who, role="roles/run.invoker", **kw):
    return grant(role=role, member=who, **kw)


def policy(*bindings, **kw):
    return grant(rtype=POLICY, policy_data=json.dumps({"bindings": list(bindings)}), **kw)


def subscription(email=SA, project=PROJECT, name="push"):
    return rc(f"google_pubsub_subscription.{name}", "google_pubsub_subscription", {
        "name": name, "project": project,
        "push_config": [{"push_endpoint": f"https://worker.invalid/push?token={ENDPOINT_TOKEN}",
                         "attributes": {"x-note": "attribute-value"}, "no_wrapper": [],
                         "oidc_token": [{"service_account_email": email, "audience": "audience-value"}]}]})


def call(source="../modules/compute-cloudrun", module=None, **expressions):
    return {"source": source, "expressions": expressions, "module": module or {"resources": []}}


def const(value):
    return {"constant_value": value}


def refs(*names):
    return {"references": list(names)}


def receiver_call(**changes):
    expressions = {"allow_unauthenticated": const(False), "enable_direct_iap": const(False),
                   "ingress": const("INGRESS_TRAFFIC_INTERNAL_ONLY"), "push_receiver": const(True),
                   "push_service_accounts": refs("module.foundation.workload_sa_email", "module.foundation")}
    expressions.update(changes)
    return call(**{k: v for k, v in expressions.items() if v is not None})


def first_deploy():
    """A hand-built first deploy of a two-service app: the API is public in the plan's own terms, the worker is the
    receiver, the push subscription is the golden messaging-pubsub module's."""
    api = service("module.compute", "shop", ingress="INGRESS_TRAFFIC_ALL", iap_enabled=True, invoker_iam_disabled=None)
    worker = service(WORKER, "worker")
    invoker = rc(f'{MEMBER}.push_invokers["fact.workload_sa_email"]', MEMBER,
                 {"name": "worker", "project": PROJECT, "location": REGION, "role": "roles/run.invoker",
                  "member": PUSH_MEMBER}, unknown={"etag": True, "id": True}, module=WORKER)
    sub = subscription(name="subscription")
    sub["address"], sub["module_address"] = "module.events.google_pubsub_subscription.subscription[0]", "module.events"
    uri = ("module.compute_worker.service_uri", "module.compute_worker")
    return {
        "format_version": "1.2", "variables": {},
        "resource_changes": [api, worker, invoker, sub],
        "configuration": {"root_module": {"resources": [], "module_calls": {
            "foundation": call("../modules/workload-foundation/base"),
            "compute": call(allow_unauthenticated=refs("var.allow_unauthenticated")),
            "compute_worker": receiver_call(),
            "events": call("../modules/messaging-pubsub", push=refs(*uri, "module.foundation.workload_sa_email")),
        }}}}


def calls(plan):
    return plan["configuration"]["root_module"]["module_calls"]


def change(plan, address):
    (found,) = [r for r in plan["resource_changes"] if r["address"] == address]
    return found["change"]


def evaluate(plan, ingress=PUBLIC):
    def run(p):
        return pg.evaluate_plan(p, profile="STANDARD", requirements=NO_REQUIREMENTS, ingress=dict(ingress))
    before = copy.deepcopy(plan)
    full = run(plan)
    assert plan == before                       # the gate never changes the plan
    sent = cg.minimize_plan(plan)
    assert ENDPOINT_TOKEN not in json.dumps(sent)
    assert run(sent) == full
    return full


def found(result):
    return sorted({v["code"] for v in result["violations"]})


def with_extra(*extra):
    plan = first_deploy()
    plan["resource_changes"].extend(extra)
    return plan


# ------------------------------------------------------------------------------------------------ a receiver passes
def test_the_platform_receiver_passes_on_a_first_deploy():
    out = evaluate(first_deploy())
    assert out["decision"] == "PASS" and out["violations"] == []
    assert out["checks_run"] == ["PUSH_RECEIVER"]


def test_a_receiver_is_not_required_to_have_iap_when_the_decision_enabled_it():
    out = evaluate(first_deploy(), PRIVATE_IAP)
    assert out["decision"] == "PASS", out
    assert out["checks_run"] == ["DIRECT_IAP", "NO_PUBLIC_INVOKER", "PUSH_RECEIVER"]
    # the exemption is the receiver's alone: the API without IAP is still refused
    plan = first_deploy()
    change(plan, f"module.compute.{SERVICE}.app")["after"]["iap_enabled"] = False
    out = evaluate(plan, PRIVATE_IAP)
    assert [(v["code"], v["address"]) for v in out["violations"]] == [
        ("IAP_NOT_ENABLED", f"module.compute.{SERVICE}.app")]


def test_internal_ingress_satisfies_a_private_ingress_decision():
    plan = first_deploy()
    change(plan, f"module.compute.{SERVICE}.app")["after"]["ingress"] = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"
    assert evaluate(plan, {"enforce_private_ingress": True})["decision"] == "PASS"


def test_a_raw_push_subscription_routes_to_a_receiver_too():
    plan = first_deploy()
    del calls(plan)["events"]
    plan["resource_changes"][-1] = subscription()
    plan["configuration"]["root_module"]["resources"] = [{
        "mode": "managed", "type": "google_pubsub_subscription", "name": "push", "expressions": {
            "push_config": [{"push_endpoint": refs("module.compute_worker.service_uri", "module.compute_worker"),
                             "oidc_token": [{"service_account_email": refs("module.foundation.workload_sa_email")}]}]}}]
    assert evaluate(plan)["decision"] == "PASS"


def test_a_receiver_already_deployed_and_a_removed_user_grant_pass():
    """PRIVATE_IAM app whose worker becomes a receiver: the users' grant is a delete in the same plan."""
    gone = member("user:ana@example.com", module=WORKER, name="domain_access")
    gone["change"].update(actions=["delete"], after=None)
    plan = with_extra(gone)
    for r in plan["resource_changes"][:3]:
        r["change"]["actions"] = ["no-op"]
    assert evaluate(plan)["decision"] == "PASS"


# ------------------------------------------------------------------------------------------------ the service itself
@pytest.mark.parametrize("after, codes", [
    ({"ingress": "INGRESS_TRAFFIC_ALL"}, ["RECEIVER_NOT_INTERNAL"]),
    ({"ingress": "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"}, ["RECEIVER_NOT_INTERNAL"]),
    ({"ingress": None}, ["RECEIVER_NOT_INTERNAL"]),
    ({"invoker_iam_disabled": True}, ["PUBLIC_INVOKER"]),
    ({"invoker_iam_disabled": "(sensitive)"}, ["RECEIVER_INVOKER_UNVERIFIABLE"]),
    ({"name": None}, ["RECEIVER_INVOKER_UNVERIFIABLE"]),
    ({"project": None}, ["RECEIVER_INVOKER_UNVERIFIABLE"]),
])
@pytest.mark.parametrize("ingress", [PUBLIC, PRIVATE_IAP], ids=["public-decision", "iap-decision"])
def test_receiver_service_properties_are_checked_whatever_the_decision(after, codes, ingress):
    plan = first_deploy()
    change(plan, f"{WORKER}.{SERVICE}.app")["after"].update(after)
    out = evaluate(plan, ingress)
    assert out["decision"] == "VIOLATION" and found(out) == codes


@pytest.mark.parametrize("attr, codes", [("ingress", ["RECEIVER_NOT_INTERNAL"]),
                                         ("invoker_iam_disabled", ["RECEIVER_INVOKER_UNVERIFIABLE"]),
                                         ("name", ["RECEIVER_INVOKER_UNVERIFIABLE"])])
def test_receiver_properties_unknown_at_plan_are_refused(attr, codes):
    plan = first_deploy()
    c = change(plan, f"{WORKER}.{SERVICE}.app")
    del c["after"][attr]
    c["after_unknown"] = {attr: True}
    assert found(evaluate(plan)) == codes


def test_a_listed_service_behind_iap_gets_the_ordinary_checks():
    plan = first_deploy()
    change(plan, f"{WORKER}.{SERVICE}.app")["after"].update(iap_enabled=True, ingress="INGRESS_TRAFFIC_ALL")
    plan["resource_changes"].append(member("user:ana@example.com"))
    assert evaluate(plan, PRIVATE_IAP)["decision"] == "PASS"
    change(plan, f"{WORKER}.{SERVICE}.app")["after"]["invoker_iam_disabled"] = True
    assert found(evaluate(plan, PRIVATE_IAP)) == ["PUBLIC_INVOKER"]


V1_SERVICE = "google_cloud_run_service"


def _service_named(rtype, name, **kw):
    return rc(f"{rtype}.second", rtype, {"name": name, "project": PROJECT, "location": REGION,
                                         "ingress": "INGRESS_TRAFFIC_ALL", "invoker_iam_disabled": True}, **kw)


@pytest.mark.parametrize("rtype", [SERVICE, V1_SERVICE])
@pytest.mark.parametrize("module", ["", "module.other"])
def test_a_second_resource_for_the_receivers_service_is_refused(rtype, module):
    out = evaluate(with_extra(_service_named(rtype, "worker", module=module)))
    assert [(v["code"], v["attribute"]) for v in out["violations"]] == [("RECEIVER_SERVICE_NOT_SINGLE", "name")]


@pytest.mark.parametrize("rtype", [SERVICE, V1_SERVICE])
@pytest.mark.parametrize("name", [None, "", "(sensitive)", "worke%72", "x/worker"])
def test_another_service_whose_name_cannot_be_read_is_refused(rtype, name):
    assert found(evaluate(with_extra(_service_named(rtype, name)))) == ["RECEIVER_SERVICE_UNVERIFIABLE"]
    unknown = _service_named(rtype, name, unknown={"name": True})
    del unknown["change"]["after"]["name"]
    assert found(evaluate(with_extra(unknown))) == ["RECEIVER_SERVICE_UNVERIFIABLE"]


def test_sibling_services_of_any_kind_pass_beside_a_receiver():
    """Negative: the primary is already in the first deploy; a second sibling, a v1 service and a removed duplicate
    pass too, and without a receiver a service name is never compared."""
    gone = _service_named(SERVICE, "worker")
    gone["change"].update(actions=["delete"], after=None)
    plan = with_extra(service("module.compute_reports", "reports", ingress="INGRESS_TRAFFIC_ALL"),
                      _service_named(V1_SERVICE, "legacy"), gone)
    assert evaluate(plan)["decision"] == "PASS"
    plan = _no_receiver(None)
    plan["resource_changes"].extend([_service_named(SERVICE, "worker"), _service_named(V1_SERVICE, None)])
    assert evaluate(plan)["decision"] == "PASS"


# ------------------------------------------------------------------------------------------------ who may invoke it
@pytest.mark.parametrize("who", ["user:ana@example.com", "group:ops@example.com", "domain:example.com", "allUsers",
                                 "allAuthenticatedUsers", "serviceAccount:pusher@other-demo.iam.gserviceaccount.com",
                                 "serviceAccount:service-1@gcp-sa-iap.iam.gserviceaccount.com",
                                 f"serviceAccount:other@{PROJECT}.iam.gserviceaccount.com", SA])
def test_a_root_level_grant_to_anyone_but_the_push_account_is_refused(who):
    assert found(evaluate(with_extra(member(who)))) == ["RECEIVER_INVOKER_NOT_PUSH_IDENTITY"]


def test_the_push_account_itself_may_be_granted_again_in_any_resource_type():
    b = {"role": "roles/run.invoker", "members": [PUSH_MEMBER]}
    assert evaluate(with_extra(member(PUSH_MEMBER), grant(BINDING, **b), policy(b),
                               grant(V1_MEMBER, role="roles/run.invoker", member=PUSH_MEMBER)))["decision"] == "PASS"


PARENTS = {"short": "worker", "location": f"{REGION}/worker", "project": f"{PROJECT}/{REGION}/worker",
           "full": f"projects/{PROJECT}/locations/{REGION}/services/worker",
           "project_number": f"projects/412345678901/locations/{REGION}/services/worker"}


@pytest.mark.parametrize("parent", PARENTS.values(), ids=PARENTS.keys())
@pytest.mark.parametrize("rtype", [MEMBER, V1_MEMBER])
def test_every_documented_parent_form_names_the_receiver(parent, rtype):
    out = evaluate(with_extra(grant(rtype, parent, role="roles/run.invoker", member="user:ana@example.com")))
    assert found(out) == ["RECEIVER_INVOKER_NOT_PUSH_IDENTITY"]


def test_grants_on_another_service_are_not_the_receivers():
    """Negative: the API's own invokers, and a service certainly in another project or region, are left alone."""
    others = [f"{PROJECT}/europe-west1/worker", f"projects/other-demo/locations/{REGION}/services/worker", "shop"]
    assert evaluate(with_extra(*(member("user:ana@example.com", parent=p, name=f"g{i}")
                                 for i, p in enumerate(others))))["decision"] == "PASS"


def test_a_same_named_service_in_another_region_is_refused_when_only_its_name_is_given():
    """Over-match, the safe direction: `worker` alone (or with a region) does not prove it is another service."""
    for parent in ("worker", "europe-west1/worker"):
        out = evaluate(with_extra(member("user:ana@example.com", parent=parent, location="europe-west1")))
        assert found(out) == ["RECEIVER_INVOKER_NOT_PUSH_IDENTITY"], parent


@pytest.mark.parametrize("parent", ["projects/x/services/y", None, "", "worker/", "/worker", "worke%72", "Worker",
                                    "(sensitive)", f"(sensitive)/{REGION}/worker", "worker?x=1", 7,
                                    f"locations/{REGION}/namespaces/{PROJECT}/services/worker",
                                    f"x/projects/{PROJECT}/locations/{REGION}/services/worker"])
@pytest.mark.parametrize("rtype", [MEMBER, V1_MEMBER])
def test_a_parent_that_cannot_be_read_is_refused(parent, rtype):
    out = evaluate(with_extra(grant(rtype, parent, role="roles/run.invoker", member=PUSH_MEMBER)))
    assert found(out) == ["RECEIVER_INVOKER_UNVERIFIABLE"]


def test_a_parent_unknown_at_plan_is_refused():
    g = member(PUSH_MEMBER)
    del g["change"]["after"]["name"]
    g["change"]["after_unknown"] = {"name": True}
    assert found(evaluate(with_extra(g))) == ["RECEIVER_INVOKER_UNVERIFIABLE"]


def test_a_parent_marked_sensitive_is_refused_once_redacted():
    g = member("user:ana@example.com")
    g["change"]["after_sensitive"] = {"name": True}
    sent = cg.minimize_plan(with_extra(g))
    out = pg.evaluate_plan(sent, profile="STANDARD", requirements=NO_REQUIREMENTS, ingress=PUBLIC)
    assert found(out) == ["RECEIVER_INVOKER_UNVERIFIABLE"]


@pytest.mark.parametrize("role", ["roles/run.servicesInvoker", "roles/run.developer", "roles/run.admin",
                                  f"projects/{PROJECT}/roles/custom", "(sensitive)"])
@pytest.mark.parametrize("who", ["allAuthenticatedUsers", PUSH_MEMBER])
def test_any_other_role_on_a_receiver_is_refused(role, who):
    assert found(evaluate(with_extra(member(who, role=role)))) == ["RECEIVER_ROLE_NOT_ALLOWED"]
    assert found(evaluate(with_extra(grant(V1_BINDING, role=role, members=[who])))) == ["RECEIVER_ROLE_NOT_ALLOWED"]


PUSH_BINDING = {"role": "roles/run.invoker", "members": [PUSH_MEMBER]}


@pytest.mark.parametrize("second, codes", [
    ({"role": "roles/run.admin", "members": [PUSH_MEMBER]}, ["RECEIVER_ROLE_NOT_ALLOWED"]),
    ({"role": "roles/run.invoker", "members": ["allUsers"]}, ["RECEIVER_INVOKER_NOT_PUSH_IDENTITY"]),
    ({"role": "roles/run.invoker", "members": ["allUsers"], "condition": {"expression": "true"}},
     ["RECEIVER_INVOKER_NOT_PUSH_IDENTITY"]),
])
@pytest.mark.parametrize("rtype", [POLICY, V1_POLICY])
def test_every_binding_of_a_policy_is_checked(rtype, second, codes):
    g = grant(rtype, policy_data=json.dumps({"bindings": [PUSH_BINDING, second]}))
    assert found(evaluate(with_extra(g))) == codes


@pytest.mark.parametrize("data", [
    "{", "[]", None, '{"bindings": {}}', '{"bindings": [7]}', '{"bindings": [{"role": "roles/run.invoker", "members": "x"}]}',
    # the provider decodes keys case-insensitively and takes the last of a repeated key
    '{"Bindings": [{"role": "roles/run.invoker", "members": ["allUsers"]}]}',
    '{"bindings": [{"Role": "roles/run.admin", "role": "roles/run.invoker", "members": []}]}',
    '{"bindings": [{"role": "roles/run.invoker", "members": ["allUsers"], "members": []}]}',
])
def test_a_policy_that_cannot_be_read_exactly_is_refused(data):
    assert found(evaluate(with_extra(grant(POLICY, policy_data=data)))) == ["RECEIVER_INVOKER_UNVERIFIABLE"]


@pytest.mark.parametrize("rtype, unknown", [
    (MEMBER, {"member": True}), (MEMBER, {"role": True}), (BINDING, {"members": True}),
    (BINDING, {"members": [False, True]}), (POLICY, {"policy_data": True})])
def test_grants_unknown_at_plan_are_refused(rtype, unknown):
    after = {MEMBER: {"role": "roles/run.invoker", "member": PUSH_MEMBER},
             BINDING: {"role": "roles/run.invoker", "members": [PUSH_MEMBER, None]},
             POLICY: {"policy_data": None}}[rtype]
    g = grant(rtype, **{k: v for k, v in after.items() if unknown.get(k) is not True})
    g["change"]["after_unknown"] = unknown
    assert found(evaluate(with_extra(g))) == ["RECEIVER_INVOKER_UNVERIFIABLE"]


# ------------------------------------------------------------------------------------------------ the push identity
def _push_sub(plan):
    return change(plan, "module.events.google_pubsub_subscription.subscription[0]")


def test_a_push_account_unknown_at_plan_is_refused():
    plan = first_deploy()
    c = _push_sub(plan)
    del c["after"]["push_config"][0]["oidc_token"][0]["service_account_email"]
    c["after_unknown"] = {"push_config": [{"oidc_token": [{"service_account_email": True}]}]}
    assert "RECEIVER_INVOKER_UNVERIFIABLE" in found(evaluate(plan))


@pytest.mark.parametrize("email", [
    "pusher@other-demo.iam.gserviceaccount.com", "1234-compute@developer.gserviceaccount.com", "ana@example.com",
    f"x@{PROJECT}.iam.gserviceaccount.com@example.com", f"@{PROJECT}.iam.gserviceaccount.com"])
def test_a_push_account_of_another_project_never_becomes_an_invoker(email):
    plan = first_deploy()
    _push_sub(plan)["after"]["push_config"][0]["oidc_token"][0]["service_account_email"] = email
    change(plan, f'{WORKER}.{MEMBER}.push_invokers["fact.workload_sa_email"]')["after"]["member"] = f"serviceAccount:{email}"
    assert found(evaluate(plan)) == ["RECEIVER_INVOKER_NOT_PUSH_IDENTITY", "RECEIVER_NO_PUSH_IDENTITY"]


def test_a_subscription_of_another_project_gives_no_push_identity():
    plan = first_deploy()
    _push_sub(plan)["after"]["project"] = "other-demo"
    assert "RECEIVER_NO_PUSH_IDENTITY" in found(evaluate(plan))


def test_a_pull_subscription_or_a_push_without_a_token_gives_no_push_identity():
    for push in ([], [{"push_endpoint": "https://worker.invalid/", "oidc_token": []}]):
        plan = first_deploy()
        _push_sub(plan)["after"]["push_config"] = push
        assert "RECEIVER_NO_PUSH_IDENTITY" in found(evaluate(plan))


# ------------------------------------------------------------------------------------------------ the call's shape
def _invalid(plan):
    out = evaluate(plan)
    assert out["decision"] == "VIOLATION" and "PUSH_RECEIVER" in out["checks_run"]
    return [(v["code"], v["address"]) for v in out["violations"]]


@pytest.mark.parametrize("expr", [refs("var.x"), const("true"), const(1), const(None), {}], ids=str)
def test_a_push_receiver_that_is_not_a_literal_boolean_is_refused(expr):
    plan = first_deploy()
    calls(plan)["compute_worker"]["expressions"]["push_receiver"] = expr
    assert _invalid(plan) == [("RECEIVER_CALL_INVALID", WORKER)]


@pytest.mark.parametrize("mutate", [
    lambda c: c["compute_worker"].update(source="../modules/compute-cloudrun/"),
    lambda c: c["compute_worker"].update(source="./compute-cloudrun"),
    lambda c: c["compute_worker"].update(count_expression=const(1)),
    lambda c: c["compute_worker"].update(for_each_expression=refs("var.x")),
    lambda c: c["compute_worker"]["expressions"].pop("push_service_accounts"),
    lambda c: c["events"]["expressions"].pop("push"),
    lambda c: c["events"].update(source="../modules/other"),
    lambda c: c["events"]["expressions"].update(push=refs("module.compute_worker", "module.compute.service_uri")),
    lambda c: c["events"]["expressions"].update(push=refs("module.compute_worker2.service_uri")),
], ids=["other-source", "relative-source", "count", "for_each", "no-push-accounts", "no-push", "not-the-pubsub-module",
        "push-to-the-primary", "push-to-a-longer-name"])
def test_a_call_without_the_platforms_shape_is_refused(mutate):
    plan = first_deploy()
    mutate(calls(plan))
    assert _invalid(plan) == [("RECEIVER_CALL_INVALID", WORKER)]


def test_the_primary_service_is_never_a_receiver():
    plan = first_deploy()
    calls(plan)["compute"] = receiver_call()
    calls(plan)["events"]["expressions"]["push"]["references"].append("module.compute.service_uri")
    assert _invalid(plan) == [("RECEIVER_CALL_INVALID", "module.compute")]


def test_a_nested_module_call_is_never_a_receiver():
    plan = first_deploy()
    calls(plan)["wrapper"] = call("./wrapper", module={"resources": [], "module_calls": {
        "compute_inner": receiver_call()}})
    assert _invalid(plan) == [("RECEIVER_CALL_INVALID", "module.wrapper.module.compute_inner")]


@pytest.mark.parametrize("module, address", [
    ('module.compute_worker["a"]', f'module.compute_worker["a"].{SERVICE}.app'),
    (WORKER, f"{WORKER}.{SERVICE}.app[0]"), (WORKER, f"{WORKER}.{SERVICE}.other")])
def test_an_indexed_or_renamed_service_is_refused(module, address):
    plan = first_deploy()
    plan["resource_changes"][1].update(address=address, module_address=module)
    assert _invalid(plan) == [("RECEIVER_CALL_INVALID", WORKER)]


def test_a_second_or_missing_service_in_the_receiver_module_is_refused():
    plan = first_deploy()
    second = service(WORKER, "side-door", ingress="INGRESS_TRAFFIC_ALL")
    second["address"] = f"{WORKER}.{SERVICE}.side_door"
    plan["resource_changes"].append(second)
    assert _invalid(plan) == [("RECEIVER_CALL_INVALID", WORKER)]
    plan = first_deploy()
    del plan["resource_changes"][1]
    assert _invalid(plan) == [("RECEIVER_CALL_INVALID", WORKER)]


def test_a_forged_literal_never_removes_the_decisions_checks():
    """An invalid receiver call is refused and its service still gets the ordinary checks."""
    plan = first_deploy()
    calls(plan)["compute_worker"]["source"] = "./mine"
    assert found(evaluate(plan, PRIVATE_IAP)) == ["IAP_NOT_ENABLED", "RECEIVER_CALL_INVALID"]


RECEIVER_PATHS = ("../modules/compute-cloudrun", "./infra/modules/compute-cloudrun")
PUSH_PATHS = ("../modules/messaging-pubsub", "./infra/modules/messaging-pubsub")


@pytest.mark.parametrize("push", PUSH_PATHS)
@pytest.mark.parametrize("receiver", RECEIVER_PATHS)
def test_the_golden_paths_pass_before_and_after_the_deploy_step_moves_the_root(receiver, push):
    plan = first_deploy()
    calls(plan)["compute_worker"]["source"], calls(plan)["events"]["source"] = receiver, push
    out = evaluate(plan, PRIVATE_IAP)
    assert (out["decision"], out["violations"]) == ("PASS", [])


@pytest.mark.parametrize("path", [
    "./modules/{m}", "infra/modules/{m}", "../infra/modules/{m}", "../../modules/{m}", "./infra/modules/{m}/",
    "./infra/modules/{m}/../mine", "./infra/modules/{m}-copy", "./infra/workload/infra/modules/{m}",
    "git::https://example.com/infra/modules/{m}", None, ["./infra/modules/{m}"]], ids=str)
def test_a_lookalike_module_path_is_refused(path):
    def named(module):
        return path.format(m=module) if isinstance(path, str) else path

    plan = first_deploy()
    calls(plan)["compute_worker"]["source"] = named("compute-cloudrun")
    assert _invalid(plan) == [("RECEIVER_CALL_INVALID", WORKER)]
    plan = first_deploy()
    calls(plan)["events"]["source"] = named("messaging-pubsub")
    assert _invalid(plan) == [("RECEIVER_CALL_INVALID", WORKER)]   # then no push of this plan points at the receiver


def test_two_receivers_are_both_checked():
    plan = first_deploy()
    calls(plan)["compute_mailer"] = receiver_call()
    calls(plan)["events"]["expressions"]["push"]["references"].append("module.compute_mailer.service_uri")
    plan["resource_changes"].append(service("module.compute_mailer", "mailer"))
    assert evaluate(plan)["decision"] == "PASS"
    plan["resource_changes"].append(member("user:ana@example.com", parent="mailer"))
    out = evaluate(plan)
    assert [v["code"] for v in out["violations"]] == ["RECEIVER_INVOKER_NOT_PUSH_IDENTITY"]
    assert "module.compute_mailer" in out["violations"][0]["detail"]


# ------------------------------------------------------------------------------------------------ no receiver: unchanged
def _no_receiver(literal):
    """The PRIVATE_IAP Fast-Path plan of a workload rendered before option A: its worker has IAP like the API."""
    plan = first_deploy()
    calls(plan)["compute_worker"]["expressions"].pop("push_receiver")
    if literal is not None:
        calls(plan)["compute_worker"]["expressions"]["push_receiver"] = literal
    change(plan, f"{WORKER}.{SERVICE}.app")["after"].update(iap_enabled=True, ingress="INGRESS_TRAFFIC_ALL",
                                                          invoker_iam_disabled=None)
    plan["resource_changes"].append(member("user:ana@example.com", parent="anything/at/all/here"))
    return plan


def _result(decision, error_class, ingress, checks, violations, count, detail):
    return json.dumps({
        "gate_contract_version": 1, "decision": decision, "error_class": error_class, "profile": "STANDARD",
        "requirements": {"requires_cmek": False, "requires_audit_logging": False, "allowed_regions": None, **ingress},
        "checks_run": checks, "violations": violations, "resources_evaluated": count,
        "location_table_version": "2026-10-13", "detail": detail})


@pytest.mark.parametrize("literal", [None, const(False)], ids=["absent", "false"])
def test_a_plan_without_a_receiver_gets_the_previous_result_byte_for_byte(literal):
    """The expected text is what the gate returned before this check existed (main 276d905e)."""
    iap = {"enable_direct_iap": True, "allow_unauthenticated": False, "enforce_private_ingress": False}
    plan = _no_receiver(literal)
    assert json.dumps(evaluate(plan, PRIVATE_IAP)) == _result(
        "PASS", None, iap, ["DIRECT_IAP", "NO_PUBLIC_INVOKER"], [], 5,
        "plan satisfies profile STANDARD (DIRECT_IAP, NO_PUBLIC_INVOKER)")
    assert json.dumps(evaluate(plan, PUBLIC)) == _result(
        "PASS", None, PUBLIC, [], [], 5, "plan satisfies profile STANDARD (no checks required)")
    worker = change(plan, f"{WORKER}.{SERVICE}.app")["after"]
    worker.update(iap_enabled=False, invoker_iam_disabled=True)
    address = f"{WORKER}.{SERVICE}.app"
    assert json.dumps(evaluate(plan, PRIVATE_IAP)) == _result(
        "VIOLATION", "COMPLIANCE_VIOLATION", iap, ["DIRECT_IAP", "NO_PUBLIC_INVOKER"], [
            {"code": "IAP_NOT_ENABLED", "address": address, "attribute": "iap_enabled",
             "detail": "the compliance decision enabled Direct IAP"},
            {"code": "PUBLIC_INVOKER", "address": address, "attribute": "invoker_iam_disabled",
             "detail": "invoker IAM check disabled; unauthenticated access is not allowed"}], 5,
        "2 compliance violation(s) for profile STANDARD")


def test_hcl_checks_never_run_the_receiver_check():
    """The pre-commit HCL check reads single files without module calls: no receiver there, only in the plan."""
    pytest.importorskip("hcl2")
    hcl = 'module "compute_worker" {\n  source        = "../modules/compute-cloudrun"\n  push_receiver = true\n}\n'
    out = pg.evaluate_hcl({"main.tf": hcl}, profile="STANDARD", requirements=NO_REQUIREMENTS, ingress=PRIVATE_IAP)
    assert out["compliant"] is True and out["findings"] == []


# ------------------------------------------------------------------------------------------------ mixed versions
class _Doc:
    exists = True

    def __init__(self, data):
        self.data = data

    def get(self):
        return self

    def to_dict(self):
        return copy.deepcopy(self.data)


class _DB:
    """workloads/{id} only; the gate's evidence writes (no trace id here) are skipped."""

    def __init__(self, data):
        self.data = data

    def collection(self, _name):
        return self

    def document(self, _id):
        return _Doc(self.data)


def _apply_gate(monkeypatch, plan, *, old_server=False, profile="STANDARD", **edit):
    """`gate_plan` against the real evaluation; `old_server`: one without the receiver check, as before this change."""
    monkeypatch.setenv("COMPLIANCE_SERVER_URL", "http://compliance.invalid")
    monkeypatch.delenv("K_SERVICE", raising=False)
    monkeypatch.delenv("CLOUD_RUN_JOB", raising=False)

    def post(_url, body, _headers, _timeout):
        with monkeypatch.context() as m:
            if old_server:
                m.setattr(pg, "_check_push_receivers", lambda *_a: ([], [], frozenset()))
            answer = pg.evaluate_plan(body["plan"], profile=body["profile"], requirements=NO_REQUIREMENTS,
                                      ingress=body["ingress"])
        return 200, {**json.loads(json.dumps(answer)), **edit}

    decision = {"profile": profile, **PUBLIC}
    return cg.gate_plan(db=_DB({"compliance_decision": decision, "requested_compliance_profile": profile}),
                        product_id="shop", trace_id="", plan_json=plan, client=cg.ComplianceGateClient(http_post=post))


def test_a_receiver_plan_passes_with_both_servers_current(monkeypatch):
    out = _apply_gate(monkeypatch, first_deploy())
    assert out["passed"] is True and out["evidence"]["checks_run"] == ["PUSH_RECEIVER"]


def _forged(plan):
    calls(plan)["compute_worker"]["expressions"]["push_receiver"] = refs("var.x")


def _nested(plan):
    calls(plan)["wrapper"] = call("./w", module={"module_calls": {"compute_x": receiver_call()}})
    calls(plan)["compute_worker"]["expressions"]["push_receiver"] = const(False)


@pytest.mark.parametrize("mutate", [lambda plan: None, _forged, _nested], ids=["receiver", "reference", "nested"])
def test_an_old_compliance_server_never_passes_a_receiver_plan(monkeypatch, mutate):
    """The old server's own answer is PASS (public decision, no receiver check): the apply still stops."""
    plan = first_deploy()
    change(plan, f"{WORKER}.{SERVICE}.app")["after"]["ingress"] = "INGRESS_TRAFFIC_ALL"
    mutate(plan)
    out = _apply_gate(monkeypatch, plan, old_server=True)
    assert out["passed"] is False and out["result"]["error_class"] == "COMPLIANCE_UNAVAILABLE"
    assert out["result"]["compliance_gate"]["failure"] == "CHECK_NOT_RUN"


@pytest.mark.parametrize("checks", [None, "PUSH_RECEIVER", ["DIRECT_IAP"]], ids=str)
def test_the_receiver_check_must_be_listed_exactly(monkeypatch, checks):
    out = _apply_gate(monkeypatch, first_deploy(), checks_run=checks)
    assert out["passed"] is False and out["result"]["compliance_gate"]["failure"] == "CHECK_NOT_RUN"


@pytest.mark.parametrize("old_server", [False, True], ids=["current", "old"])
@pytest.mark.parametrize("literal", [None, const(False)], ids=["absent", "false"])
def test_a_plan_without_a_receiver_passes_either_server_as_before(monkeypatch, old_server, literal):
    out = _apply_gate(monkeypatch, _no_receiver(literal), old_server=old_server)
    assert out["passed"] is True and out["evidence"]["checks_run"] == []


def test_a_refused_answer_keeps_its_own_class(monkeypatch):
    out = _apply_gate(monkeypatch, first_deploy(), old_server=True, profile="FOO")
    assert out["result"]["error_class"] == "UNKNOWN_PROFILE"


# ------------------------------------------------------------------------------------------------ what leaves the runner
def test_the_contract_version_is_unchanged_on_both_sides():
    assert cg.GATE_CONTRACT_VERSION == pg.GATE_CONTRACT_VERSION == 1


def test_only_the_push_account_of_a_push_configuration_leaves_the_runner():
    plan = first_deploy()
    plan["resource_changes"].append(subscription("other@" + PROJECT + ".iam.gserviceaccount.com"))
    sent = cg.minimize_plan(plan)
    text = json.dumps(sent)
    for dropped in (ENDPOINT_TOKEN, "worker.invalid", "audience-value", "attribute-value", "no_wrapper", "x-note"):
        assert dropped not in text, dropped
    (sub,) = [r for r in sent["resource_changes"] if r["address"] == "google_pubsub_subscription.push"]
    assert sub["change"]["after"] == {"project": PROJECT, "push_config": [
        {"oidc_token": [{"service_account_email": f"other@{PROJECT}.iam.gserviceaccount.com"}]}]}


def test_the_literal_is_kept_on_module_calls_only_and_only_as_a_boolean():
    plan = first_deploy()
    calls(plan)["compute"]["expressions"]["push_receiver"] = const("a-secret-string")
    calls(plan)["compute"]["expressions"]["api_key"] = const("another-secret")
    plan["configuration"]["root_module"]["resources"] = [{"mode": "managed", "type": "x", "name": "y",
                                                          "expressions": {"push_receiver": const(True)}}]
    sent = cg.minimize_plan(plan)
    kept = calls(sent)
    assert kept["compute_worker"]["expressions"]["push_receiver"] == {"constant_value": True}
    assert kept["compute_worker"]["expressions"]["ingress"] == {}      # every other constant is dropped, as before
    assert kept["compute"]["expressions"]["push_receiver"] == {} == kept["compute"]["expressions"]["api_key"]
    assert sent["configuration"]["root_module"]["resources"][0]["expressions"] == {"push_receiver": {}}
    assert "secret" not in json.dumps(kept["compute"])


def test_the_tables_of_both_servers_agree():
    assert cg.GATE_NESTED_PATHS == pg.GATE_NESTED_PATHS
    assert cg.GATE_CALL_BOOLEAN_CONSTANTS == {pg.PUSH_RECEIVER_INPUT}
    assert cg.CHECK_PUSH_RECEIVER == pg.CHECK_PUSH_RECEIVER
    for rtype in pg.CLOUD_RUN_SERVICE_TYPES:
        assert {"name", "project"} <= set(cg.PROJECTED_TYPE_ATTRIBUTES[rtype])
    assert set(pg.RUN_IAM_PARENT_ATTRIBUTE) == pg.RUN_IAM_MEMBER_TYPES | pg.RUN_IAM_BINDING_TYPES | pg.RUN_IAM_POLICY_TYPES
    for rtype, parent in pg.RUN_IAM_PARENT_ATTRIBUTE.items():
        assert {parent, "project"} <= set(cg.PROJECTED_TYPE_ATTRIBUTES[rtype])


def test_the_gates_ingress_is_the_modules():
    with open(os.path.join(REPO_ROOT, "infra", "modules", "compute-cloudrun", "main.tf"), encoding="utf-8") as f:
        assert f'!var.push_receiver || var.ingress == "{pg.RECEIVER_INGRESS}"' in f.read()
