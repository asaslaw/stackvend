"""PUSH-RECEIVER-INTERNAL (P10-FD281 option A, plan §2.2, §2.3, §2.5, §2.6, §13 decision 1): the developer stage.

The stops before any model call, the receiver's render (and every other render unchanged), the two pre-commit checks, the
app rule, the deploy workflow and the two records. Fakes stand in for the models; no network, no credentials."""
import hermetic_guard  # noqa: F401  (first import)

import json
import logging
import os
import sys
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
GATEWAY = os.path.join(REPO_ROOT, "apps", "orchestrator-gateway")
for p in (GATEWAY, REPO_ROOT, os.path.dirname(__file__)):
    if p not in sys.path:
        sys.path.insert(0, p)

hcl2 = pytest.importorskip("hcl2", reason="python-hcl2 (gateway requirement) not installed")

import gate_errors  # noqa: E402
from shared.artifact_ownership import Ownership  # noqa: E402
from shared.diagnostics import AssemblyRecord, ErrorClass, RepairBudgetExhausted, StageError  # noqa: E402
from developer_agent import iac_intent_contract as C  # noqa: E402
from developer_agent import access_policy_validator as apv  # noqa: E402
from developer_agent import prompt as P  # noqa: E402
from developer_agent import push_receiver as PR  # noqa: E402
from developer_agent import terraform_engine as te  # noqa: E402
from developer_agent.access_resolution import ResolvedAccess  # noqa: E402
from developer_agent.assembly import CUSTOM_TF, index_blocks  # noqa: E402
from developer_agent.errors import (ACCESS_ERROR_CLASSES, ACCESS_MODE_CHANGED_DURING_RUN,  # noqa: E402
                                    PUSH_RECEIVER_NOT_RENDERABLE, DeveloperStageError)
from developer_agent.validators import push_plan as PP  # noqa: E402
from developer_agent.validators.access_idp import AccessIdpValidator  # noqa: E402
from developer_agent.validators.base import ValidationContext  # noqa: E402
from push_receiver_cases import (HTTP_CALLEE, NO_PUSH, ONE_SERVICE, PID, PUSH_PATH, TWO_SERVICE,  # noqa: E402
                                 record_of, topo, vt_of)
import test_typed_iac_ti3_contract as ti3  # noqa: E402

W = "infra/workload/"
IAP, IAM, PUBLIC = "PRIVATE_IAP", "PRIVATE_IAM", "PUBLIC_APP"
PUSH_ID = {"fact.workload_sa_email": "google_service_account.workload_sa.email"}
RECEIVER_LABEL = "compute_worker"


@pytest.fixture(autouse=True)
def _no_firestore():
    with patch("google.cloud.firestore.Client", MagicMock(side_effect=RuntimeError("no Firestore in tests"))):
        yield


def _access(mode):
    return ResolvedAccess(mode=mode, invoker_members=() if mode == PUBLIC else ("user:ana@example.com",),
                          app_admin_emails=(), source="record",
                          effective_app_admin_emails=("ana@example.com",) if mode == IAP else ())


# ============================================================================ the checks, as functions
def test_modes_equal_the_shared_access_enum():
    from shared.access_policy import AccessMode
    assert (PR.PRIVATE_IAP, PR.PRIVATE_IAM) == (AccessMode.PRIVATE_IAP.value, AccessMode.PRIVATE_IAM.value)


@pytest.mark.parametrize("raw", [ONE_SERVICE, HTTP_CALLEE])
def test_a_push_behind_iap_is_the_mode_changed_stop(raw):
    with pytest.raises(DeveloperStageError) as ei:
        PR.refuse_push_behind_iap(PID, vt_of(raw), IAP)
    text = str(ei.value)
    assert ei.value.error_class == ACCESS_MODE_CHANGED_DURING_RUN
    # true for both causes: the mode changed after planning, or an older gateway planned under the same mode
    assert "is PRIVATE_IAP, and this plan was not made for it" in text
    assert "the mode was changed or set later, or an earlier StackVend version made the plan" in text
    assert text.endswith("relaunch a full build")


@pytest.mark.parametrize("raw, mode", [(ONE_SERVICE, IAM), (ONE_SERVICE, PUBLIC), (HTTP_CALLEE, IAM),
                                       (TWO_SERVICE, IAP), (NO_PUSH, IAP)])
def test_negative_no_stop(raw, mode):
    assert PR.refuse_push_behind_iap(PID, vt_of(raw), mode) is None


def test_negative_no_topology_never_stops():
    assert PR.refuse_push_behind_iap(PID, None, IAP) is None
    assert PR.refuse_unrenderable_receivers(PID, None, IAP, None, "", {}) is None
    assert PR.refuse_unrendered_receivers(PID, None, enable_direct_iap=True, typed_iac=True, rendered=[]) is None


NOT_TYPED = [("", "generate mode is off", "turn generate mode on, or choose Private: IAM callers only"),
             (C.LEGACY_WORKLOAD_STAYS_HCL, "keeps its earlier Terraform", "rebuild it as a new workload"),
             (C.INTENT_WITHOUT_RENDER, "without the infra/workload/custom.tf.json the platform writes from it",
              "restore infra/workload/custom.tf.json from the repository's history, or choose Private: IAM callers only"),
             (C.NOT_WIRED_YET, "cannot express yet", "choose Private: IAM callers only"),
             (C.NETWORK_FACT_UNAVAILABLE, "cannot express yet", "choose Private: IAM callers only")]


@pytest.mark.parametrize("why, reason, choice", NOT_TYPED, ids=["mode off", "legacy", "no render", "not wired",
                                                             "network fact"])
def test_private_iap_without_typed_infrastructure_stops_with_the_reason(why, reason, choice):
    with pytest.raises(DeveloperStageError) as ei:
        PR.refuse_unrenderable_receivers(PID, vt_of(TWO_SERVICE), IAP, None, why, {})
    text = str(ei.value)
    assert ei.value.error_class == PUSH_RECEIVER_NOT_RENDERABLE and PUSH_RECEIVER_NOT_RENDERABLE in ACCESS_ERROR_CLASSES
    assert "'worker'" in text and "typed infrastructure" in text and reason in text and text.endswith(choice)
    assert why in text
    assert ("turn generate mode on" in text) is (why == "")   # only advised where it helps
    assert ("cannot express yet" in text) is (why in (C.NOT_WIRED_YET, C.NETWORK_FACT_UNAVAILABLE))


def test_restoring_the_render_gives_typed_infrastructure_back():
    """The advice of IAC.INTENT_WITHOUT_RENDER, against the mode decision itself."""
    intent = {C.INTENT_PATH: "{}"}
    assert C.iac_intent_mode_decision("generate", intent, vt_of(TWO_SERVICE)) == ("off", C.INTENT_WITHOUT_RENDER)
    assert C.iac_intent_mode_decision("generate", {**intent, C.RENDER_PATH: "{}"}, vt_of(TWO_SERVICE))[0] == "generate"


@pytest.mark.parametrize("raw, mode, run", [
    (TWO_SERVICE, PUBLIC, None), (TWO_SERVICE, IAM, None),   # confirm item 2: no stop outside Private (IAP)
    (NO_PUSH, IAP, None), (TWO_SERVICE, IAP, object())])
def test_negative_the_typed_stop(raw, mode, run):
    assert PR.refuse_unrenderable_receivers(PID, vt_of(raw), mode, run, "", {}) is None


OWN_MODULE = 'module "compute_worker" {\n  source = "../modules/compute-cloudrun"\n}\n'


def test_a_repository_file_that_declares_the_receiver_stops():
    repo = {W + "mine.tf": OWN_MODULE}
    with pytest.raises(DeveloperStageError) as ei:
        PR.refuse_unrenderable_receivers(PID, vt_of(TWO_SERVICE), IAP, object(), "", repo)
    assert ei.value.error_class == PUSH_RECEIVER_NOT_RENDERABLE and "repository's own Terraform" in str(ei.value)
    # negatives: the platform's own earlier services.tf, another module, and Private (IAM)
    for files, mode in (({te.SERVICES_TF: OWN_MODULE}, IAP), ({W + "mine.tf": OWN_MODULE.replace("worker", "x")}, IAP),
                        (repo, IAM)):
        assert PR.refuse_unrenderable_receivers(PID, vt_of(TWO_SERVICE), mode, object(), "", files) is None


def test_an_unrendered_receiver_is_a_platform_defect():
    vt = vt_of(TWO_SERVICE)
    with pytest.raises(gate_errors.PlatformDefectError) as ei:
        PR.refuse_unrendered_receivers(PID, vt, enable_direct_iap=True, typed_iac=True, rendered=[])
    assert (ei.value.reason, ei.value.stage) == ("PUSH_RECEIVER_NOT_RENDERED", "developer")
    for kw in (dict(enable_direct_iap=True, typed_iac=True, rendered=[RECEIVER_LABEL]),
               dict(enable_direct_iap=False, typed_iac=True, rendered=[]),
               dict(enable_direct_iap=True, typed_iac=False, rendered=[])):
        assert PR.refuse_unrendered_receivers(PID, vt, **kw) is None


# ============================================================================ the render (§2.3)
ACCESS = {IAP: (False, True), IAM: (False, False), PUBLIC: (True, False)}


def _render(raw, mode, *, typed=True, push=None, files=None, out=None, skip=(), **kw):
    vt = vt_of(raw)
    allow, iap = ACCESS[mode]
    tree = {CUSTOM_TF: "", **{f"apps/{n}/main.py": "x = 1\n" for n in vt.names}, **(files or {})}
    te.reconcile_multi_service_declarations(
        files=tree, product_id=PID, spec_text="", archetype=vt.archetype, assembly_record=AssemblyRecord(),
        llm_iac_paths=[CUSTOM_TF], target_services=list(vt.names), topology=vt, typed_iac=typed,
        allow_unauthenticated=allow, enable_direct_iap=iap, push_identities=push, receivers_out=out,
        services_tf_skip=skip, **kw)
    return tree.get(te.SERVICES_TF, "")


def _module(text, label=RECEIVER_LABEL):
    return {k: v for m in hcl2.loads(text).get("module", []) for k, v in m.items()}[label]


@pytest.mark.parametrize("mode", [IAP, IAM])
def test_a_receiver_renders_internal_without_iap_or_workload_invokers(mode):
    out = []
    push = {f"module.{RECEIVER_LABEL}": PUSH_ID}
    text = _render(TWO_SERVICE, mode, push=push, out=out)
    mod = _module(text)
    assert out == [RECEIVER_LABEL]
    assert mod["allow_unauthenticated"] is False and mod["enable_direct_iap"] is False
    assert mod["authorized_invoker_members"] == [] and mod["push_receiver"] is True
    assert mod["ingress"] == te.RECEIVER_INGRESS == "INGRESS_TRAFFIC_INTERNAL_ONLY"
    assert list(mod["push_service_accounts"]) == ["fact.workload_sa_email"]
    # literals only: no access variable of the workload, no IAP project number
    for name in ("var.allow_unauthenticated", "var.enable_direct_iap", "var.authorized_invoker_members"):
        assert name not in text
    assert "iap_project_number" not in mod and te.iap_project_number_line(False, True).strip()


def _classic(raw, mode, **kw):
    """The same render with no receiver in the plan's derivation: what every service got before this change."""
    with patch.object(te, "push_receiver_names", lambda *a: ()):
        return _render(raw, mode, **kw)


@pytest.mark.parametrize("raw, mode, typed", [
    (TWO_SERVICE, PUBLIC, True), (TWO_SERVICE, PUBLIC, False), (TWO_SERVICE, IAM, False), (TWO_SERVICE, IAP, False),
    (HTTP_CALLEE, IAP, True), (HTTP_CALLEE, IAM, True), (NO_PUSH, IAP, True), (NO_PUSH, IAM, True)],
    ids=["public typed", "public classic", "iam classic", "iap classic", "http callee iap", "http callee iam",
         "no push iap", "no push iam"])
def test_negative_every_other_render_is_byte_identical(raw, mode, typed):
    out = []
    push = {f"module.{RECEIVER_LABEL}": PUSH_ID}
    got = _render(raw, mode, typed=typed, push=push, out=out)
    assert got == _classic(raw, mode, typed=typed, push=push) and out == []
    assert "push_receiver" not in got and "  allow_unauthenticated = var.allow_unauthenticated\n" in got
    assert "  enable_direct_iap     = var.enable_direct_iap\n" in got and "ingress " not in got


def test_negative_an_unknown_access_flag_never_renders_a_receiver():
    assert te.push_receiver_names(vt_of(TWO_SERVICE), None, True) == ()
    assert te.push_receiver_names(None, False, True) == ()
    assert te.push_receiver_names(vt_of(TWO_SERVICE), False, True) == ("worker",)


def test_only_the_receiver_changes_next_to_another_secondary():
    raw = topo(services=(("shop", "cloudrun"), ("admin", "cloudrun"), ("worker", "cloudrun")))
    got, classic = _render(raw, IAP), _classic(raw, IAP)
    assert _module(got, "compute_admin") == _module(classic, "compute_admin")
    assert _module(got) != _module(classic)


def test_a_module_the_repository_keeps_is_not_recorded_as_rendered():
    out = []
    _render(TWO_SERVICE, IAP, out=out, skip=frozenset({f"module.{RECEIVER_LABEL}"}))
    assert out == []


def test_the_rendered_inputs_are_inputs_of_the_golden_module():
    with open(os.path.join(REPO_ROOT, "infra", "modules", "compute-cloudrun", "variables.tf"), encoding="utf-8") as fh:
        known = {k for v in hcl2.loads(fh.read())["variable"] for k in v}
    mod = _module(_render(TWO_SERVICE, IAP, push={f"module.{RECEIVER_LABEL}": PUSH_ID}))
    assert {k for k in mod if not k.startswith("__")} - {"source", "depends_on", "providers"} <= known


def test_the_receivers_deploy_workflow_never_touches_ingress_or_the_invoker_check():
    from developer_agent.handler import generate_service_workflow
    text = generate_service_workflow("worker", PID, archetype="cloudrun", allow_unauthenticated=False, region="us-central1")
    assert "--ingress" not in text and "--no-invoker-iam-check" not in text and "--invoker-iam-check" not in text


# ============================================================================ V-IAC-PUSH-ID
def _identity_run(identities, receivers=(RECEIVER_LABEL,), rendered=("infra/workload/custom.tf.json",), raw=TWO_SERVICE):
    asm = C.IntentAssembly(rendered=rendered, push_identities=identities)
    ctx = ValidationContext.build({}, ownership=lambda p: None, iteration=2, extras={"iac_intent": asm})
    return PP.PushReceiverIdentityValidator(vt_of(raw), list(receivers)).validate(ctx)


def test_a_receiver_without_a_push_identity_is_one_finding_on_the_intent():
    (d,) = _identity_run({"module.compute": PUSH_ID})
    assert (d.code, d.file, d.severity, d.error_class, d.iteration) == (
        "IAC.PUSH_RECEIVER_IDENTITY_MISSING", C.INTENT_PATH, "error", ErrorClass.CODE_DEFECT, 2)
    assert "'worker'" in d.message and repr(PUSH_PATH) in d.hint and '"service_account_email"' in d.hint
    assert json.dumps(C.PUSH_PLAN_IDENTITY, sort_keys=True) in d.hint


def test_negative_identity_present_not_rendered_or_not_a_receiver():
    assert _identity_run({f"module.{RECEIVER_LABEL}": PUSH_ID}) == []
    assert _identity_run({}, rendered=()) == []          # the intent did not render: its own findings come first
    assert _identity_run({}, receivers=()) == []         # Public: no receiver was rendered
    assert PP.push_identity_judged(None) is False


def test_the_identity_check_is_registered_only_with_a_receiver():
    from developer_agent.validators.step1 import build_step1_stack

    def ids(raw, intent_run=object()):
        kw = {"iac_intent": intent_run} if intent_run is not None else {}
        return build_step1_stack(validate_client=None, verifier_factory=None, topology=vt_of(raw), **kw)
    stack = ids(TWO_SERVICE)
    assert stack.mode_of("V-IAC-PUSH-ID") == "blocking"
    for raw in (ONE_SERVICE, HTTP_CALLEE, NO_PUSH):
        assert "V-IAC-PUSH-ID" not in ids(raw).ids
    assert "V-IAC-PUSH-ID" not in ids(TWO_SERVICE, None).ids


# ============================================================================ POLICY.PUSH_RECEIVER_NOT_PLATFORM (§2.5)
CALL = 'module "{label}" {{\n  source = "../modules/compute-cloudrun"\n  push_receiver = {value}\n}}\n'
PLATFORM_FILE, AI_FILE, HUMAN_FILE = te.SERVICES_TF, W + "extra.tf", W + "human_override.tf"
GOLDEN_FILE = "infra/modules/compute-cloudrun/main.tf"
OWNERS = {PLATFORM_FILE: Ownership.PLATFORM_RENDERED, AI_FILE: Ownership.LLM_AUTHORED,
          HUMAN_FILE: Ownership.USER_OWNED, GOLDEN_FILE: Ownership.PLATFORM_VENDORED}


def _policy(files, rendered=(RECEIVER_LABEL,), access=None):
    ctx = ValidationContext.build(files, ownership=lambda p: OWNERS.get(p, Ownership.LLM_AUTHORED))
    return [d for d in AccessIdpValidator(access, list(rendered)).validate(ctx) if d.code == apv.PUSH_RECEIVER_CODE]


@pytest.mark.parametrize("value", ["true", "false", "var.x", '"true"'])
@pytest.mark.parametrize("path", [AI_FILE, HUMAN_FILE, PLATFORM_FILE])
def test_a_push_receiver_argument_the_platform_did_not_render_is_refused(path, value):
    (d,) = _policy({path: CALL.format(label="compute_admin", value=value)})
    assert (d.file, d.block_address, d.attribute_path, d.severity) == (path, "module.compute_admin", "push_receiver",
                                                                      "error")
    assert d.error_class is ErrorClass.CODE_DEFECT and "Remove the push_receiver argument" in d.hint


def test_the_json_form_is_judged_too():
    text = json.dumps({"module": {"compute_admin": {"source": "../modules/compute-cloudrun", "push_receiver": True}}})
    assert [d.file for d in _policy({W + "extra.tf.json": text})] == [W + "extra.tf.json"]


def test_negative_the_platforms_own_render_and_the_golden_module_have_no_finding():
    own = _render(TWO_SERVICE, IAP, push={f"module.{RECEIVER_LABEL}": PUSH_ID})
    with open(os.path.join(REPO_ROOT, GOLDEN_FILE), encoding="utf-8") as fh:
        golden = fh.read()
    nested = golden + CALL.format(label="inner", value="true")
    assert _policy({PLATFORM_FILE: own, GOLDEN_FILE: nested}) == []
    assert _policy({AI_FILE: OWN_MODULE, HUMAN_FILE: OWN_MODULE}) == []   # no push_receiver argument


def test_the_rendered_label_is_not_a_pass_for_a_persons_override():
    files = {PLATFORM_FILE: CALL.format(label=RECEIVER_LABEL, value="true"),
             HUMAN_FILE: CALL.format(label=RECEIVER_LABEL, value="false")}
    assert [d.file for d in _policy(files)] == [HUMAN_FILE]


def test_services_tf_already_in_the_repository_is_still_the_platforms_render(monkeypatch):
    """A pre-existing services.tf is classed USER_OWNED by path; only the labels rendered this run are exempt in it."""
    monkeypatch.setitem(OWNERS, PLATFORM_FILE, Ownership.USER_OWNED)
    own = CALL.format(label=RECEIVER_LABEL, value="true")
    assert _policy({PLATFORM_FILE: own}) == []
    assert [d.file for d in _policy({PLATFORM_FILE: own}, rendered=())] == [PLATFORM_FILE]
    other = own + CALL.format(label="compute_admin", value="true")
    assert [d.block_address for d in _policy({PLATFORM_FILE: other})] == ["module.compute_admin"]


def test_the_check_does_not_need_a_private_workload_and_reports_the_owner():
    assert len(_policy({AI_FILE: CALL.format(label="a", value="true")}, access=_access(PUBLIC))) == 1
    got = apv.push_receiver_calls({AI_FILE: CALL.format(label="a", value="true"),
                                   HUMAN_FILE: CALL.format(label="b", value="true"), W + "bad.tf": "module {{"},
                                  (), [HUMAN_FILE])
    assert [(d["file"], d["disposition"]) for d in got] == [(AI_FILE, "REPAIR"), (HUMAN_FILE, "OPERATOR")]


# ============================================================================ prompts (§2.6)
def test_receiver_paths_follow_the_renderers_condition():
    vt = vt_of(TWO_SERVICE)
    assert PR.receiver_paths(vt, allow_unauthenticated=False, typed_iac=True) == {"worker": [PUSH_PATH]}
    for kw in (dict(allow_unauthenticated=True, typed_iac=True), dict(allow_unauthenticated=False, typed_iac=False)):
        assert PR.receiver_paths(vt, **kw) == {}


def test_the_receiver_rule_states_the_route_contract():
    from developer_agent.topology_wiring import health_path
    rule = P.receiver_rule({"worker": [PUSH_PATH, "/b"]})
    for part in ("`worker`", "does not read the IAP header", "untrusted input", "`message.messageId`",
                 "2xx only after the work is durable", f"`{PUSH_PATH}`, `/b`", f"`{health_path()}`"):
        assert part in rule
    assert P.receiver_rule({}) == "" and PR.joined_app_rule("", "") == "" and PR.joined_app_rule("a", "") == "a"


def test_iap_split_moves_only_receivers():
    vt = vt_of(TWO_SERVICE)
    assert PR.iap_front_split(vt, ["shop", "worker"], ["jobs"]) == (["shop"], ["jobs", "worker"])
    for topology in (None, vt_of(HTTP_CALLEE), vt_of(NO_PUSH)):
        assert PR.iap_front_split(topology, ["shop", "worker"], ["jobs"]) == (["shop", "worker"], ["jobs"])


def test_the_backend_worker_line_names_no_service():
    from developer_agent.juniors import backend_worker
    with open(backend_worker.__file__, encoding="utf-8") as fh:
        assert fh.read().count("When the dispatch names a push receiver service, its push route goes in that service's "
                               "code.") == 1


# ============================================================================ the whole stage
WORKER_APP = {k.replace("apps/shop/", "apps/worker/"): v for k, v in ti3.APP.items()}


def _push(service="worker", identity=True):
    p = {"service": {"$ref": {"kind": "service", "service": service, "output": "service_uri"}}, "path": PUSH_PATH}
    return {**p, "service_account_email": dict(C.PUSH_PLAN_IDENTITY)} if identity else p


def _intent(push=None):
    m = {"module": "messaging-pubsub", "name": "events", "realizes": "events", "args": {"topic_name_suffix": "events"}}
    if push is not None:
        m["args"]["push"] = push
    return ti3.intent([m])


class _Db:
    """Every read is an absent document; merged writes are kept."""

    def __init__(self):
        self.writes = []

    def collection(self, name):
        return SimpleNamespace(document=lambda d: SimpleNamespace(
            get=lambda *a, **k: SimpleNamespace(exists=False, to_dict=lambda: None),
            set=lambda payload, merge=False: self.writes.append((f"{name}/{d}", payload, merge)),
            collection=lambda n: self.collection(f"{name}/{d}/{n}")))


def _stage(mode, raw=TWO_SERVICE, *, iac="generate", push=None, existing=None, decision=None, repairs=(), db=None,
           feedback=None, **settings):
    """generate_code_files with a fixed access record; returns (files, agent, what the models were given)."""
    from developer_agent import handler as h
    agent = ti3._agent(ti3._runtime(ti3.Client(), iac_intent_mode=iac, **settings))
    agent.genai_client = ti3._NoCallGenai()
    access = _access(mode)
    agent._resolve_run_access = lambda *a, **k: (access, False, [])
    draft = {**ti3.APP, **WORKER_APP, C.INTENT_PATH: _intent(push or _push())}
    plan = MagicMock()
    plan.execution_mode = h.SwarmExecutionMode.STANDARD_SWARM
    plan.tasks = [MagicMock()]
    seen, answers = {"model_calls": 0, "repairs": []}, list(repairs)

    class Dispatcher:
        def __init__(self, *a, **k):
            self.last_file_attribution = {p: "IAC_ENGINEER" if p == C.INTENT_PATH else "BACKEND_ENGINEER" for p in draft}
            self.envelope_checks = [{"ok": True, "error": None}]
            self.iac_intent = None

        async def execute_phased_junior_swarm(self, *a, **k):
            seen["model_calls"] += 1
            seen["rule"] = self.app_auth_rule
            return dict(draft)

        def invoke_repair(self, persona, system_instruction, prompt, model, max_out, **k):
            seen["repairs"].append((persona, prompt))
            if db is not None:
                agent.db = db   # a QA repair plans nothing, so `decompose` below never runs
            return {"files": answers.pop(0), "envelope_ok": True, "finish_reason": "STOP", "tokens_in": 1,
                    "tokens_out": 1, "tokens_thoughts": 0, "model": model, "persona": persona}

    with patch.object(h, "LeadDeveloperOrchestrator") as lead, patch.object(h, "SwarmDispatcher", Dispatcher), \
            patch.object(agent, "fetch_existing_repo_files", return_value=dict(existing or {})), \
            patch.dict(os.environ, {"PROJECT_ID": "", "GOOGLE_CLOUD_PROJECT": "", "GCP_PROJECT": ""}):
        def decompose(*a, **k):
            seen["model_calls"] += 1
            seen["lead_rule"] = k.get("app_auth_rule", "")
            if db is not None:
                agent.db = db
            return plan
        lead.return_value.decompose_specification.side_effect = decompose
        try:
            files = agent.generate_code_files(
                product_id=PID, spec_text="an event router", task_dag=[], trace_id="t-1",
                architect_compute_intent=record_of(raw), allow_unauthenticated=access.allow_unauthenticated,
                enable_direct_iap=access.enable_direct_iap, domain_restricted_sharing=False,
                **({"compliance_decision": decision} if decision else {}),
                **({"qa_feedback": feedback} if feedback else {}))
        except Exception as e:
            e.seen = seen
            raise
    return files, agent, seen


def _qa_feedback(tree, path):
    """The gateway's typed feedback for one failed test in `path` of the tested tree."""
    finding = {"code": "PY.TEST_FAILED", "file": path, "source": "qa", "tool": "pytest", "severity": "error",
               "message": "assert 500 == 422", "detail": "", "line": 1}
    return {"trace_id": "t-1", "attempt": 0, "commit_sha": "a" * 40, "branch_name": "castor/shop-abc123",
            "diagnostics": [finding], "files": dict(tree), "draft_paths": sorted(tree)}


def _services(files):
    return {b.key: b.body for b in index_blocks(files[te.SERVICES_TF])}


@pytest.mark.parametrize("mode", [IAP, IAM])
def test_the_stage_renders_example_01_with_its_receiver(mode):
    files, agent, seen = _stage(mode)
    assert agent.last_validation_report.status == "PASS" and seen["repairs"] == []
    mod = _services(files)[f"module.{RECEIVER_LABEL}"]
    assert mod["push_receiver"] is True and mod["ingress"] == te.RECEIVER_INGRESS
    assert list(mod["push_service_accounts"]) == ["fact.workload_sa_email"]
    main = {b.key: b.body for b in index_blocks(files[W + "main.tf"])}["module.compute"]
    assert "push_receiver" not in main and "ingress" not in main and "push_service_accounts" not in main
    assert "PUB/SUB PUSH RECEIVERS" in seen["rule"] and "`worker`" in seen["rule"] and seen["rule"] == seen["lead_rule"]
    assert agent.stack_run("t-1")["push_receivers_rendered"] == [RECEIVER_LABEL]


@pytest.mark.parametrize("mode", [IAP, IAM])
def test_a_second_pass_over_the_platforms_own_services_tf_passes(mode):
    """Live run ex01-p10a (2026-12-20): a QA repair and a rebuild find the first pass's services.tf in the repository.
    The platform writes that file again on every run, so its own receiver is not a person's push_receiver argument."""
    first, _agent, _seen = _stage(mode)
    files, agent, seen = _stage(mode, existing=first)
    assert agent.last_validation_report.status == "PASS" and seen["repairs"] == []
    assert files[te.SERVICES_TF] == first[te.SERVICES_TF]
    assert agent.stack_run("t-1")["push_receivers_rendered"] == [RECEIVER_LABEL]


@pytest.mark.parametrize("mode", [IAP, IAM])
def test_a_qa_repair_of_an_app_with_a_receiver_runs(mode):
    """The path of ex01-p10a: QA fails one test file, the tested tree is the repository, only that file is repaired."""
    main = "apps/shop/main.py"
    tree, _agent, _seen = _stage(mode)
    fixed = tree[main] + "\n\nREPAIRED = True\n"
    files, agent, seen = _stage(mode, feedback=_qa_feedback(tree, main), repairs=[{main: fixed}])
    assert agent.last_validation_report.status == "PASS" and len(seen["repairs"]) == 1 and seen["model_calls"] == 0
    assert files[main] == fixed and files[te.SERVICES_TF] == tree[te.SERVICES_TF]


def test_a_hand_edited_services_tf_is_written_again():
    """An opened ingress is put back; a service added by hand stops the run before any model call."""
    first, _agent, _seen = _stage(IAP)
    opened = first[te.SERVICES_TF].replace(te.RECEIVER_INGRESS, "INGRESS_TRAFFIC_ALL")
    assert opened != first[te.SERVICES_TF]
    files, agent, _seen = _stage(IAP, existing={**first, te.SERVICES_TF: opened})
    assert agent.last_validation_report.status == "PASS" and files[te.SERVICES_TF] == first[te.SERVICES_TF]
    added = first[te.SERVICES_TF] + CALL.format(label="compute_admin", value="true")
    with pytest.raises(StageError, match="TOPOLOGY.COMPUTE_REMOVED") as ei:
        _stage(IAP, existing={**first, te.SERVICES_TF: added})
    assert ei.value.seen["model_calls"] == 0


def test_a_second_pass_still_refuses_a_persons_receiver_argument():
    first, _agent, _seen = _stage(IAP)
    persons = 'module "mine" {\n  source = "./mine"\n  push_receiver = true\n}\n'
    with pytest.raises(StageError) as ei:
        _stage(IAP, existing={**first, HUMAN_FILE: persons})
    assert ei.value.error_class is ErrorClass.BROWNFIELD_CONFLICT
    assert {d.file for d in ei.value.report.diagnostics if d.code == apv.PUSH_RECEIVER_CODE} == {HUMAN_FILE}


def test_the_iap_rule_names_the_receiver_as_not_fronted():
    from developer_agent.prompt import direct_iap_auth_rule, receiver_rule
    _f, _a, seen = _stage(IAP)
    assert seen["rule"] == PR.joined_app_rule(direct_iap_auth_rule(True, False, ["shop"], ["worker"]),
                                              receiver_rule({"worker": [PUSH_PATH]}))
    _f, _a, seen = _stage(IAM)
    assert seen["rule"] == receiver_rule({"worker": [PUSH_PATH]})


@pytest.mark.parametrize("mode, iac", [(PUBLIC, "generate"), (PUBLIC, "off"), (IAM, "off")])
def test_negative_public_and_classic_private_iam_neither_stop_nor_render_a_receiver(mode, iac):
    """Confirm item 2. With generate mode off the draft carries no intent run; the render and the prompts are today's."""
    files, agent, seen = _stage(mode, iac=iac)
    assert "push_receiver" not in files[te.SERVICES_TF] and seen["rule"] == ""
    assert agent.stack_run("t-1")["push_receivers_rendered"] == []


def _stops(error_class, *a, **k):
    with pytest.raises(DeveloperStageError) as ei:
        _stage(*a, **k)
    assert ei.value.error_class == error_class and ei.value.seen["model_calls"] == 0
    return str(ei.value)


def test_the_mode_changed_stop_comes_before_any_model_call():
    assert "relaunch a full build" in _stops(ACCESS_MODE_CHANGED_DURING_RUN, IAP, ONE_SERVICE)


def test_the_typed_infrastructure_stop_comes_before_any_model_call():
    assert "generate mode is off" in _stops(PUSH_RECEIVER_NOT_RENDERABLE, IAP, iac="off")


def _decision(basis):
    return {"source_trace_id": "t-1", "compliance_profile": "STANDARD", "is_regulated": False, "requires_cmek": False,
            "requires_audit_logging": False, "access_mode_basis": basis}


def test_one_stop_for_one_cause_the_basis_stop_first():
    """Step 1 §7.5 and the push check both hold: the operator gets the basis stop's message only."""
    text = _stops(ACCESS_MODE_CHANGED_DURING_RUN, IAP, ONE_SERVICE, decision=_decision(PUBLIC))
    assert "read PUBLIC_APP" in text and "pushes to" not in text
    # an equal basis leaves the push check as the stop
    text = _stops(ACCESS_MODE_CHANGED_DURING_RUN, IAP, ONE_SERVICE, decision=_decision(IAP))
    assert "pushes to 'shop'" in text and "read PUBLIC_APP" not in text


def test_a_missing_push_identity_is_repaired_by_the_iac_persona():
    """A raw subscription without an OIDC identity satisfies the push plan but gives the receiver no invoker."""
    topic = {"type": "google_pubsub_topic", "name": "events", "realizes": "events", "arguments": {"name": "events"}}

    def sub(identity):
        cfg = {"push_endpoint": {"$fn": "format", "$args": [
            "%s" + PUSH_PATH, {"$ref": {"kind": "service", "service": "worker", "output": "service_uri"}}]}}
        if identity:
            cfg["oidc_token"] = {"service_account_email": dict(C.PUSH_PLAN_IDENTITY)}
        return {"type": "google_pubsub_subscription", "name": "events_push", "arguments": {
            "name": "events-push", "push_config": cfg,
            "topic": {"$ref": {"kind": "resource_attr", "type": "google_pubsub_topic", "name": "events", "attr": "id"}}}}
    good, bad = (ti3.intent([], [topic, sub(x)]) for x in (True, False))
    with patch(f"{__name__}._intent", lambda push: bad):
        files, agent, seen = _stage(IAP, repairs=[{C.INTENT_PATH: good}], repair_max_iterations_precommit=1)
        assert agent.last_validation_report.status == "PASS" and files[C.INTENT_PATH] == good
        ((persona, prompt),) = seen["repairs"]
        assert persona == "IAC_ENGINEER" and "IAC.PUSH_RECEIVER_IDENTITY_MISSING" in prompt
        with pytest.raises(RepairBudgetExhausted) as ei:
            _stage(IAP, repair_max_iterations_precommit=0)
    assert {d.code for d in ei.value.report.diagnostics if d.severity == "error"} == {
        "IAC.PUSH_RECEIVER_IDENTITY_MISSING"}


def _ref(rtype, name, attr):
    return {"$ref": {"kind": "resource_attr", "type": rtype, "name": name, "attr": attr}}


def _fact(name):
    return {"$ref": {"kind": "fact", "fact": name}}


def _format(*args):
    return {"$fn": "format", "$args": list(args)}


RANDOM = {"type": "random_id", "name": "suffix", "arguments": {"byte_length": 4}}
ACCOUNT_EMAIL = _ref("google_service_account", "pusher", "email")
COMPUTED_ID = _format("push-%s", _ref("random_id", "suffix", "hex"))


def _account_intent(account_id, email=None):
    """The push is signed by an account of the intent."""
    push = {**_push(), "service_account_email": email or ACCOUNT_EMAIL}
    module = json.loads(_intent(push))["modules"]
    account = {"type": "google_service_account", "name": "pusher", "arguments": {"account_id": account_id}}
    return ti3.intent(module, [RANDOM, account])


def _not_known(text, receivers=(RECEIVER_LABEL,), rendered=("infra/workload/custom.tf.json",)):
    asm = C.IntentAssembly(rendered=rendered, push_identities={f"module.{RECEIVER_LABEL}": PUSH_ID})
    ctx = ValidationContext.build({C.INTENT_PATH: text}, ownership=lambda p: None, iteration=2,
                                  extras={"iac_intent": asm})
    return PP.PushReceiverIdentityValidator(vt_of(TWO_SERVICE), list(receivers)).validate(ctx)


@pytest.mark.parametrize("account_id", [
    COMPUTED_ID, _ref("random_id", "suffix", "hex"),
    {"$ref": {"kind": "module_output", "module": "events", "output": "topic_name"}}],
    ids=["format of a computed value", "computed attribute", "module output"])
def test_a_push_account_known_only_after_apply_is_one_finding(account_id):
    (d,) = _not_known(_account_intent(account_id))
    assert (d.code, d.file, d.severity, d.error_class, d.symbol) == (
        "IAC.PUSH_RECEIVER_IDENTITY_NOT_KNOWN", C.INTENT_PATH, "error", ErrorClass.CODE_DEFECT, "push_identity:pusher")
    assert "google_service_account.pusher" in d.message and "account_id" in d.hint and "literal" in d.hint
    # negatives: no receiver rendered (Public, or no receiver in the plan), or the intent did not render
    assert _not_known(_account_intent(account_id), receivers=()) == []
    assert _not_known(_account_intent(account_id), rendered=()) == []


@pytest.mark.parametrize("text", [
    _account_intent("push-caller"), _account_intent(_format("push-%s", _fact("product_id"))),
    _account_intent(_ref("google_pubsub_topic", "other", "name")).replace(
        '"resources": [', '"resources": [{"type": "google_pubsub_topic", "name": "other", "arguments": '
                          '{"name": "other-topic"}},'),
    _account_intent(COMPUTED_ID, email=dict(C.PUSH_PLAN_IDENTITY)),   # an account that signs no push
    _intent(_push()), "not json"],
    ids=["literal", "fact", "another resource's literal", "signs nothing", "platform account", "unparseable"])
def test_negative_a_push_account_known_at_plan_is_no_finding(text):
    assert _not_known(text) == []


def test_a_computed_push_account_is_repaired_before_the_deploy():
    good, bad = _account_intent("push-caller"), _account_intent(COMPUTED_ID)
    with patch(f"{__name__}._intent", lambda push: bad):
        files, agent, seen = _stage(IAP, repairs=[{C.INTENT_PATH: good}], repair_max_iterations_precommit=1)
        assert agent.last_validation_report.status == "PASS" and files[C.INTENT_PATH] == good
        ((persona, prompt),) = seen["repairs"]
        assert persona == "IAC_ENGINEER" and "IAC.PUSH_RECEIVER_IDENTITY_NOT_KNOWN" in prompt
        # a workload without a receiver keeps the same intent as it is
        files, agent, seen = _stage(PUBLIC, repairs=[])
        assert files[C.INTENT_PATH] == bad and seen["repairs"] == []


RUN_IAM_TYPES = [f"google_cloud_run_{v}service_iam_{k}" for v in ("", "v2_") for k in ("member", "binding", "policy")]


@pytest.mark.parametrize("rtype", RUN_IAM_TYPES)
def test_the_ai_can_never_write_a_cloud_run_grant_next_to_a_receiver(rtype):
    """A grant whose parent is computed (`.id`) would be refused at deploy. With a receiver the infrastructure is typed,
    where existing blocking checks already refuse every Cloud Run IAM resource of the AI, whatever its parent: in HCL
    (V-IAC-PATH) and in the intent (V-IAC)."""
    from developer_agent.validators.iac_intent import IacHclPathValidator
    from developer_agent.validators.step1 import build_step1_stack
    from shared import iac_intent as II
    assert te.push_receiver_names(vt_of(TWO_SERVICE), False, False) == ()   # no receiver without typed infrastructure
    draft = {W + "grants.tf": f'resource "{rtype}" "g" {{\n  name = google_cloud_run_v2_service.x.id\n}}\n'}
    ctx = ValidationContext.build(draft, ownership=lambda p: None, draft=draft, iteration=1)
    (d,) = IacHclPathValidator().validate(ctx)
    assert (d.code, d.block_address) == (C.IAC_HCL_NOT_ALLOWED_CODE, f"{rtype}.g") and d.hint
    grant = {"type": rtype, "name": "g", "arguments": {
        "name": {"$ref": {"kind": "service", "service": "worker", "output": "service_id"}}}}
    found = II.validate_intent(ti3.intent([], [grant])).diagnostics
    assert "IAC.TYPE_NOT_ALLOWED" in {x.code for x in found}
    stack = build_step1_stack(validate_client=None, verifier_factory=None, topology=vt_of(TWO_SERVICE),
                              iac_intent=object())
    assert {stack.mode_of(v) for v in ("V-IAC", "V-IAC-PATH")} == {"blocking"}


# ============================================================================ the records (§2.6, §13 decision 1)
def _outcome(agent_db, mode, rendered, existing, raw=TWO_SERVICE, **kw):
    from developer_agent import handler as h
    agent = h.DeveloperAgent.__new__(h.DeveloperAgent)
    agent.db = agent_db
    inputs = SimpleNamespace(product_id=PID, trace_id="t-1", run_access=_access(mode), existing_files=existing,
                             compute_intent=SimpleNamespace(topology=None if raw is None else vt_of(raw)))
    agent._push_receiver_outcome(inputs, list(rendered), **kw)


EARLIER = _render(TWO_SERVICE, IAM, typed=False)


def test_a_private_iam_rebuild_records_the_services_it_narrowed(caplog):
    db = _Db()
    with caplog.at_level(logging.WARNING):
        _outcome(db, IAM, [RECEIVER_LABEL], {te.SERVICES_TF: EARLIER})
    records = {path: payload for path, payload, merge in db.writes if merge}
    assert records["pipeline_executions/t-1"] == {"push_receivers_rendered": [RECEIVER_LABEL]}
    (adv,) = records[f"workloads/{PID}"]["push_receiver_advisories"]
    assert set(adv) == {"code", "service", "message"}
    assert (adv["code"], adv["service"]) == ("ACCESS.PUSH_RECEIVER_NARROWED", "worker")
    assert adv["message"].startswith("worker became an internal push receiver: users and the internet can no longer")
    assert "project owners, can." in adv["message"]   # the stated reach, never "only Pub/Sub"
    assert records[f"workloads/{PID}"]["push_receiver_advisories_trace_id"] == "t-1"
    assert any("ACCESS.PUSH_RECEIVER_NARROWED" in r.getMessage() for r in caplog.records)


@pytest.mark.parametrize("mode, rendered, existing", [
    (IAM, [RECEIVER_LABEL], {}),                                                          # a fresh run
    (IAM, [RECEIVER_LABEL], {te.SERVICES_TF: _render(TWO_SERVICE, IAM)}),                 # already a receiver
    (IAM, [RECEIVER_LABEL], {te.SERVICES_TF: EARLIER.replace(RECEIVER_LABEL, "other")}),  # a new service
    (IAP, [RECEIVER_LABEL], {te.SERVICES_TF: EARLIER}),
    (IAM, [], {te.SERVICES_TF: EARLIER}),
], ids=["fresh", "unchanged", "new service", "iap", "not rendered"])
def test_negative_no_narrowing_clears_the_record(mode, rendered, existing):
    db = _Db()
    _outcome(db, mode, rendered, existing)
    records = {path: payload for path, payload, _m in db.writes}
    assert records[f"workloads/{PID}"]["push_receiver_advisories"] == []
    assert records["pipeline_executions/t-1"]["push_receivers_rendered"] == rendered


@pytest.mark.parametrize("existing, written", [
    (_render(TWO_SERVICE, IAM), False),   # the first pass's own render: nothing to compare with
    ("module {{", False),                 # unknown: the earlier record is better than null
    (EARLIER, True),                      # a repair that does narrow a service records it
], ids=["first pass's render", "unreadable", "narrowed"])
def test_a_repair_keeps_the_narrowing_the_first_pass_recorded(existing, written):
    db = _Db()
    _outcome(db, IAM, [RECEIVER_LABEL], {te.SERVICES_TF: existing}, repair=True)
    records = {path: payload for path, payload, _m in db.writes}
    assert records["pipeline_executions/t-1"] == {"push_receivers_rendered": [RECEIVER_LABEL]}
    assert (f"workloads/{PID}" in records) is written


def test_a_qa_repair_of_a_narrowing_rebuild_keeps_its_record():
    """Through the stage: the rebuild records the narrowed worker; the QA repair of its tested tree does not clear it."""
    main, rebuild, repair = "apps/shop/main.py", _Db(), _Db()
    tree, _agent, _seen = _stage(IAM, existing={te.SERVICES_TF: EARLIER}, db=rebuild)
    noted = [p["push_receiver_advisories"] for path, p, _m in rebuild.writes if "push_receiver_advisories" in p]
    assert [[a["service"] for a in n] for n in noted] == [["worker"]]
    _stage(IAM, feedback=_qa_feedback(tree, main), repairs=[{main: tree[main] + "\n\nREPAIRED = True\n"}], db=repair)
    assert [p for path, p, _m in repair.writes if path == "pipeline_executions/t-1" and "push_receivers_rendered" in p]
    assert not [p for _path, p, _m in repair.writes if "push_receiver_advisories" in p]


@pytest.mark.parametrize("cause", ["unparseable", "no parser"])
def test_an_unreadable_earlier_render_is_recorded_as_unknown(cause, caplog):
    """Null, never [] ("nothing was narrowed"), and the build goes on."""
    from developer_agent.assembly import HclUnavailable
    db, existing = _Db(), {te.SERVICES_TF: "module {{" if cause == "unparseable" else EARLIER}
    broken = patch.object(PR, "index_blocks", side_effect=HclUnavailable("python-hcl2 is not installed"))
    with caplog.at_level(logging.WARNING):
        if cause == "unparseable":
            _outcome(db, IAM, [RECEIVER_LABEL], existing)
        else:
            with broken:
                _outcome(db, IAM, [RECEIVER_LABEL], existing)
    records = {path: payload for path, payload, _m in db.writes}
    assert records[f"workloads/{PID}"] == {"push_receiver_advisories": None, "push_receiver_advisories_trace_id": "t-1"}
    assert records["pipeline_executions/t-1"] == {"push_receivers_rendered": [RECEIVER_LABEL]}
    (line,) = [r.getMessage() for r in caplog.records if "PUSH_RECEIVER_RECORD_FAILED" in r.getMessage()]
    assert "unknown" in line


def test_no_topology_writes_nothing():
    db = _Db()
    _outcome(db, IAM, [], {}, raw=None)
    assert db.writes == []


def test_a_failed_record_is_logged_and_never_changes_the_build(caplog):
    down = MagicMock()
    down.collection.side_effect = RuntimeError("down")
    with caplog.at_level(logging.WARNING):
        _outcome(down, IAM, [RECEIVER_LABEL], {te.SERVICES_TF: EARLIER})
        _outcome(_Db(), IAM, [RECEIVER_LABEL], {te.SERVICES_TF: "module {{"})
    assert sum("PUSH_RECEIVER_RECORD_FAILED" in r.getMessage() for r in caplog.records) == 3
