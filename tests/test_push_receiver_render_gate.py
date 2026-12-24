"""PUSH-RECEIVER-INTERNAL (P10-FD281 option A): the platform's rendered receiver against the apply-time gate.

The developer stage renders example 01 with its receiver; the real OpenTofu engine plans exactly that services.tf and
custom.tf.json, with the golden modules replaced by stand-ins that only declare the inputs the render passes (the sandbox
has no Google provider). The plan's configuration and the modules' input values are therefore the engine's own; the Google
resources those inputs produce are written here as the golden modules define them. The gate reads the result twice, whole
and as the terraform server sends it (`evaluate`)."""
import hermetic_guard  # noqa: F401  (first import)

import json
import os
import re
import shutil
import subprocess
import sys
from unittest.mock import MagicMock, patch

import pytest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
GATEWAY = os.path.join(REPO_ROOT, "apps", "orchestrator-gateway")
for p in (GATEWAY, REPO_ROOT, os.path.dirname(__file__)):
    if p not in sys.path:
        sys.path.insert(0, p)

hcl2 = pytest.importorskip("hcl2", reason="python-hcl2 (gateway requirement) not installed")

import test_push_receiver_developer as dev  # noqa: E402
import test_push_receiver_gate as gate  # noqa: E402
from fd4g_support import load_tf_service  # noqa: E402
from developer_agent import iac_intent_contract as C  # noqa: E402
from developer_agent import terraform_engine as te  # noqa: E402
from shared import iac_intent as II  # noqa: E402

TOFU = shutil.which("tofu")
pytestmark = pytest.mark.skipif(TOFU is None, reason="OpenTofu is not installed")
FOUNDATION = "../modules/stand-in-foundation"
VARIABLE_VALUES = {"env_vars": "{}"}   # the root variables that are not strings (the engine merges this one)
STANDIN_VALUES = {"workload_sa_email": gate.SA, "service_uri": "https://worker.invalid"}


@pytest.fixture(scope="module", params=[dev.IAP, dev.IAM])
def rendered(request):
    with patch("google.cloud.firestore.Client", MagicMock(side_effect=RuntimeError("no Firestore in tests"))):
        files, _agent, _seen = dev._stage(request.param)
    return {p: files[p] for p in (te.SERVICES_TF, C.RENDER_PATH)}


def _calls(files):
    """{label: call} of the rendered module calls, parsed."""
    calls = {b.labels[0]: b.body for b in dev.index_blocks(files[te.SERVICES_TF]) if b.kind == "module"}
    return {**calls, **json.loads(files[C.RENDER_PATH]).get("module", {})}


def _standins(root, files):
    """A module directory per rendered source and the root's other half: every variable, and any module the render refers
    to but does not declare (main.tf's)."""
    text = "\n".join(files.values())
    calls, outputs = _calls(files), {}
    for label, name in re.findall(r"\bmodule\.(\w+)\.(\w+)", text):
        outputs.setdefault(label, set()).add(name)
    sources, shim = {}, ['output "inputs" {\n  value = { ' + ", ".join(f"{n} = module.{n}.inputs" for n in calls) + " }\n}"]
    for label, call in calls.items():
        args, outs = sources.setdefault(call["source"].strip('"'), (set(), set()))
        args |= {k for k in call if k not in ("source", "depends_on", "providers", "lifecycle") and not k.startswith("__")}
        outs |= outputs.get(label, set())
    for label in sorted((set(outputs) | {"foundation"}) - set(calls)):
        shim.append(f'module "{label}" {{\n  source = "{FOUNDATION}"\n}}')
        sources.setdefault(FOUNDATION, (set(), set()))[1].update(outputs.get(label, set()))
    shim += [f'variable "{v}" {{\n  default = {VARIABLE_VALUES.get(v, json.dumps(v.replace("_", "-")))}\n}}'
             for v in sorted(set(re.findall(r"\bvar\.(\w+)", text)))]
    (root / "stand_in.tf").write_text("\n".join(shim), encoding="utf-8")
    for source, (args, outs) in sources.items():
        where = (root / source).resolve()
        where.mkdir(parents=True, exist_ok=True)
        body = [f'variable "{a}" {{\n  type    = any\n  default = null\n}}' for a in sorted(args)]
        body += [f'output "{o}" {{\n  value = "{STANDIN_VALUES.get(o, o)}"\n}}' for o in sorted(outs)]
        body.append('output "inputs" {\n  value = { ' + ", ".join(f"{a} = var.{a}" for a in sorted(args)) + " }\n}")
        (where / "main.tf").write_text("\n".join(body), encoding="utf-8")


def _engine_plan(tmp_path, files):
    """(the engine's configuration, {label: {input: value}})."""
    root = tmp_path / "infra" / "workload"
    root.mkdir(parents=True)
    for path, text in files.items():
        (root / os.path.basename(path)).write_text(text, encoding="utf-8")
    _standins(root, files)
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "TF_IN_AUTOMATION": "1", "CHECKPOINT_DISABLE": "1"}
    for args in (["init", "-backend=false", "-input=false", "-no-color"],
                 ["plan", "-input=false", "-no-color", "-out=p.bin"], ["show", "-json", "p.bin"]):
        done = subprocess.run([TOFU, *args], cwd=root, env=env, capture_output=True, text=True, timeout=180)
        assert done.returncode == 0, (done.stdout + done.stderr)[-4000:]
    shown = json.loads(done.stdout)
    return shown["configuration"], shown["planned_values"]["outputs"]["inputs"]["value"]


def _gate_plan(tmp_path, files):
    configuration, inputs = _engine_plan(tmp_path, files)
    worker, events = inputs[dev.RECEIVER_LABEL], inputs["events"]
    receiver = worker.get("push_receiver") is True
    changes = [gate.service(gate.WORKER, worker["service_name"], ingress=worker.get("ingress"),
                            iap_enabled=worker["enable_direct_iap"], invoker_iam_disabled=False if receiver else None)]
    changes.append(gate.service("module.compute", dev.PID, ingress="INGRESS_TRAFFIC_ALL", iap_enabled=True,
                                invoker_iam_disabled=None))   # main.tf's primary service, named after the product
    changes += [gate.rc(f'{gate.MEMBER}.push_invokers["{key}"]', gate.MEMBER, {
        "name": worker["service_name"], "project": gate.PROJECT, "location": gate.REGION, "role": "roles/run.invoker",
        "member": f"serviceAccount:{email}"}, module=gate.WORKER) for key, email in worker["push_service_accounts"].items()]
    sub = gate.subscription(email=(events.get("push") or {}).get("service_account_email"), name="subscription")
    sub["address"], sub["module_address"] = "module.events.google_pubsub_subscription.subscription[0]", "module.events"
    return {"format_version": "1.2", "variables": {}, "resource_changes": changes + [sub], "configuration": configuration}


def test_the_rendered_receiver_passes_the_gate(rendered, tmp_path):
    plan = _gate_plan(tmp_path, rendered)
    call = plan["configuration"]["root_module"]["module_calls"][dev.RECEIVER_LABEL]
    # the gate's shape rules, as the engine reports the render: the exact source, the literal, no count / for_each
    assert call["source"] == "../modules/compute-cloudrun" and call["expressions"]["push_receiver"] == {"constant_value": True}
    assert "count_expression" not in call and "for_each_expression" not in call
    for ingress, checks in ((gate.PRIVATE_IAP, ["DIRECT_IAP", "NO_PUBLIC_INVOKER", "PUSH_RECEIVER"]),
                            (gate.PUBLIC, ["PUSH_RECEIVER"])):
        out = gate.evaluate(plan, ingress)
        assert (out["decision"], out["violations"], out["checks_run"]) == ("PASS", [], checks)


def _as_deployed(tf, files):
    """The files as deploy_workload copies them to the workspace root: its own source rewrite on every .tf file; a
    .tf.json file keeps its text (the workspace links ../modules to infra/modules)."""
    return {p: tf.rewrite_flattened_module_sources(t, filename=p) if p.endswith(".tf") else t for p, t in files.items()}


def test_the_receiver_passes_the_gate_as_the_deploy_workspace_holds_it(rendered, tmp_path, monkeypatch):
    """Live failure ex01-p10b (2026-12-21): the gate reads the plan of the flattened workspace, where services.tf names
    ./infra/modules/compute-cloudrun, not the ../modules/ path the platform renders into the repository."""
    files = _as_deployed(load_tf_service(monkeypatch), rendered)
    plan = _gate_plan(tmp_path, files)
    module_calls = plan["configuration"]["root_module"]["module_calls"]
    assert module_calls[dev.RECEIVER_LABEL]["source"] == "./infra/modules/compute-cloudrun"
    assert module_calls["events"]["source"] == "../modules/messaging-pubsub"
    for access in (gate.PRIVATE_IAP, gate.PUBLIC):
        out = gate.evaluate(plan, access)
        assert (out["decision"], out["violations"]) == ("PASS", [])


def test_the_gates_module_paths_are_the_deploy_steps(monkeypatch):
    """Each accepted path is the rendered one or what the deploy step's rewrite makes of it, nothing else."""
    tf = load_tf_service(monkeypatch)
    for accepted in (gate.pg.RECEIVER_MODULE_SOURCES, gate.pg.PUSH_MODULE_SOURCES):
        rendered_path = accepted[0]
        assert accepted == (rendered_path, tf._flattened_module_source(rendered_path))


def test_the_grants_parent_is_a_plain_name(rendered):
    """The golden module grants on the service's own name, which is the topology's service name."""
    call = _calls(rendered)[dev.RECEIVER_LABEL]
    assert gate.pg.parse_run_service_parent(call["service_name"].strip('"')) == (None, None, "worker")


@pytest.mark.parametrize("old, new, code", [
    ('"INGRESS_TRAFFIC_INTERNAL_ONLY"', '"INGRESS_TRAFFIC_ALL"', "RECEIVER_NOT_INTERNAL"),
    ("push_receiver         = true", 'push_receiver         = "true"', "RECEIVER_CALL_INVALID"),
], ids=["public ingress", "not a literal boolean"])
def test_an_edited_render_is_refused(rendered, tmp_path, old, new, code):
    text = rendered[te.SERVICES_TF]
    assert text.count(old) == 1
    plan = _gate_plan(tmp_path, {**rendered, te.SERVICES_TF: text.replace(old, new)})
    assert code in gate.found(gate.evaluate(plan, gate.PRIVATE_IAP))


@pytest.mark.parametrize("meta", ["count_expression", "for_each_expression"])
def test_a_repeated_receiver_call_is_refused(rendered, tmp_path, meta):
    plan = _gate_plan(tmp_path, rendered)
    gate.calls(plan)[dev.RECEIVER_LABEL][meta] = gate.const(1)
    assert "RECEIVER_CALL_INVALID" in gate.found(gate.evaluate(plan, gate.PRIVATE_IAP))


@pytest.mark.parametrize("parent", ["Worker", "work%65r", "(sensitive)"])
def test_a_grant_on_a_name_that_is_not_plain_is_refused(rendered, tmp_path, parent):
    plan = _gate_plan(tmp_path, rendered)
    (grant,) = [r for r in plan["resource_changes"] if r["type"] == gate.MEMBER]
    grant["change"]["after"]["name"] = parent
    assert gate.evaluate(plan, gate.PRIVATE_IAP)["decision"] != "PASS"


def _golden(module, name):
    with open(os.path.join(REPO_ROOT, "infra", "modules", module, name), encoding="utf-8") as fh:
        return hcl2.loads(fh.read())


def _resources(doc, rtype):
    return {n: body for block in doc.get("resource", []) for t, named in block.items() if t == rtype
            for n, body in named.items()}


def test_every_platform_grant_names_its_service_from_configuration():
    """The gate refuses a Cloud Run grant whose parent is unknown at plan. Every grant of the golden module names the
    service by the argument `name`, which configuration sets (never `.id`), and no other golden module has one."""
    main = _golden("compute-cloudrun", "main.tf")
    (app,) = _resources(main, gate.SERVICE).values()
    assert app["name"] == '${var.service_name != "" ? var.service_name : var.product_id}'
    grants = _resources(main, gate.MEMBER)
    assert "push_invokers" in grants
    assert {g["name"] for g in grants.values()} == {"${google_cloud_run_v2_service.app.name}"}
    holders = set()
    modules = os.path.join(REPO_ROOT, "infra", "modules")
    for folder, _dirs, names in os.walk(modules):
        for doc in (_golden(os.path.relpath(folder, modules), n) for n in names if n.endswith(".tf")):
            holders |= {(os.path.basename(folder), t) for t in gate.pg.RUN_IAM_PARENT_ATTRIBUTE if _resources(doc, t)}
    assert holders == {("compute-cloudrun", gate.MEMBER)}


def test_the_platform_push_account_is_known_at_plan():
    """The provider plans google_service_account.email from account_id and project (shared.iac_intent.PLAN_KNOWN_FACTS
    holds the evidence); the workload account sets both from root inputs."""
    account = _resources(_golden("workload-foundation/base", "iam.tf"), "google_service_account")["workload_sa"]
    assert account["project"] == "${var.project_id}"
    assert set(re.findall(r"\b(?:var|local|data|module|random_\w+|google_\w+)\.\w+", account["account_id"])) == {
        "var.product_id"}
    outputs = {n: b for o in _golden("workload-foundation/base", "outputs.tf")["output"] for n, b in o.items()}
    assert outputs["workload_sa_email"]["value"] == "${google_service_account.workload_sa.email}"
    assert "workload_sa_email" in II.PLAN_KNOWN_FACTS


def test_a_render_whose_push_goes_elsewhere_is_refused(rendered, tmp_path):
    custom = rendered[C.RENDER_PATH]
    assert "module.compute_worker.service_uri" in custom
    files = {**rendered, C.RENDER_PATH: custom.replace("module.compute_worker.service_uri", "module.compute.service_uri")}
    out = gate.evaluate(_gate_plan(tmp_path, files), gate.PRIVATE_IAP)
    assert "RECEIVER_CALL_INVALID" in gate.found(out)
