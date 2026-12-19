"""The Terraform runner's checks after the engine installed modules, and before every later engine command.

Rules pinned here (mcp-servers/terraform/service.py with provider_allowlist):
  * the engine's installed module set (`.terraform/modules/modules.json`) must be a subset of the checked module tree;
  * every `init` site installs modules first (`get`), checks, then initializes the backend and checks again;
  * the policy backstop in `_run_subprocess` re-checks the workspace before every engine command but the exempt ones,
    first thing (outside its `try`, before any file is staged), and needs the run's registered context;
  * a refusal anywhere on a plan / apply / drift / unlock / deploy path ends as a typed result (APPLY_CONTENT_POLICY,
    operator required), never VALIDATION_FAILED; the applier keeps the class;
  * a run whose only finding is a missing module directory is developer-repairable;
  * the initialized backend record is logged (type, key names, nulls, `bucket` / `prefix` values only), never refused;
  * the provider settings the engine read (plan `provider_config`) stay inside the attribute tables;
  * `/validate` applies the same rules before installing anything (Per-workload installs refuse, Shared installs log).
Shared installs only log. Hermetic fakes only; no engine runs.
"""
import hermetic_guard  # noqa: F401  (first import)
from platform_settings_defaults import default_platform_settings  # noqa: F401,E402  (autouse: the engine version reads Settings)

import ast
import json
import logging
import os
import sys
from collections import Counter

import pytest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TF_DIR = os.path.join(REPO_ROOT, "mcp-servers", "terraform")
for _p in (os.path.dirname(__file__), TF_DIR, REPO_ROOT):
    if _p not in sys.path:
        sys.path.insert(0, _p)

pytest.importorskip("hcl2", reason="python-hcl2 (terraform MCP requirement) not installed")

import provider_allowlist as PA  # noqa: E402
from test_fd7l_2b_runner_state import (CHILD_BUCKET, PID, _guard, _per_workload, _svc, signed_record,  # noqa: E402
                                       tf)  # noqa: F401  (fixture)

SITES = os.path.join(REPO_ROOT, "tests", "fixtures", "fd101_run_subprocess_sites.json")
FORBIDDEN_TF = 'provider "google" {\n  credentials = "x"\n}\n'
OK = {"success": True, "exit_code": 0, "stdout": "", "stderr": ""}


def _write(root, files):
    for rel, text in files.items():
        path = os.path.join(str(root), *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text if isinstance(text, str) else json.dumps(text))
    return str(root)


def _tree(root, allowed=lambda t: True):
    return PA.preinit_scan(str(root), product_id=PID, state_bucket=CHILD_BUCKET, module_target_allowed=allowed)


def _engine_file(root, parts, content):
    """A file the engine writes under its working directory's reserved state directory."""
    path = os.path.join(str(root), ".terraform", *parts)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content if isinstance(content, str) else json.dumps(content))


def _manifest(root, modules):
    _engine_file(root, ("modules", "modules.json"), {"Modules": modules})


# ------------------------------------------------------------------------------------------------ the engine's module set
ROOT_ENTRY = {"Key": "", "Source": "", "Dir": "."}


def test_engine_module_set_within_the_checked_tree_passes(tmp_path):
    root = _write(tmp_path, {"main.tf": 'module "a" {\n  source = "./m"\n}\n',
                             "m/main.tf": 'module "b" {\n  source = "../n"\n}\n', "n/x.tf": ""})
    findings, tree = _tree(root)
    assert findings == []
    _manifest(root, [ROOT_ENTRY, {"Key": "a", "Source": "./m", "Dir": "m"}, {"Key": "a.b", "Source": "../n",
                                                                              "Dir": "n"}])
    assert PA.engine_module_set_findings(root, tree) == []
    _manifest(root, [ROOT_ENTRY, {"Key": "a", "Source": "./m", "Dir": os.path.join(root, "m")}])   # absolute Dir
    assert PA.engine_module_set_findings(root, tree) == []


@pytest.mark.parametrize("entry", [{"Key": "x", "Source": "./m", "Dir": "m"},
                                   {"Key": "a", "Source": "./m", "Dir": "n"},
                                   {"Key": "a", "Source": "registry/x/y", "Dir": ".terraform/modules/a"}])
def test_engine_module_outside_the_checked_tree_is_refused(tmp_path, entry):
    root = _write(tmp_path, {"main.tf": 'module "a" {\n  source = "./m"\n}\n', "m/x.tf": "", "n/x.tf": ""})
    _findings, tree = _tree(root)
    _manifest(root, [ROOT_ENTRY, entry])
    assert [f["code"] for f in PA.engine_module_set_findings(root, tree)] == [PA.POLICY_MODULE_SET_MISMATCH]


def test_missing_or_duplicate_key_manifest_is_refused_when_modules_are_called(tmp_path):
    root = _write(tmp_path, {"main.tf": 'module "a" {\n  source = "./m"\n}\n', "m/x.tf": ""})
    _findings, tree = _tree(root)
    assert [f["code"] for f in PA.engine_module_set_findings(root, tree)] == [PA.POLICY_MODULE_MANIFEST_UNREADABLE]
    _engine_file(root, ("modules", "modules.json"), '{"Modules": [], "Modules": []}')
    assert [f["code"] for f in PA.engine_module_set_findings(root, tree)] == [PA.POLICY_MODULE_MANIFEST_UNREADABLE]


def test_no_manifest_without_module_calls_passes(tmp_path):
    root = _write(tmp_path, {"main.tf": 'locals {\n  a = 1\n}\n'})
    _findings, tree = _tree(root)
    assert PA.engine_module_set_findings(root, tree) == []


def test_shadowed_configuration_file_passes(tmp_path):
    """A `.tofu` file shadows the same-named `.tf`; the checked tree holds both, the engine loads one (subset)."""
    root = _write(tmp_path, {"main.tf": 'module "a" {\n  source = "./m"\n}\n',
                             "main.tofu": 'module "b" {\n  source = "./n"\n}\n', "m/x.tf": "", "n/x.tf": ""})
    _findings, tree = _tree(root)
    _manifest(root, [ROOT_ENTRY, {"Key": "b", "Source": "./n", "Dir": "n"}])
    assert PA.engine_module_set_findings(root, tree) == []


# ------------------------------------------------------------------------------------------------ backend record (log only)
def test_backend_record_log_holds_only_bucket_and_prefix_values(tmp_path, caplog, tf):
    root = str(tmp_path)
    _engine_file(root, ("terraform.tfstate",), {"version": 3, "backend": {"type": "gcs", "config": {
        "bucket": "b1", "prefix": "workloads/shop", "credentials": "SECRET-A", "access_token": "SECRET-B",
        "impersonate_service_account": None}, "hash": 1}})
    with caplog.at_level(logging.INFO):
        tf.TerraformService._log_backend_record(root, PID, "t1")
    line = next(json.loads(r.getMessage()) for r in caplog.records if PA.BACKEND_RECORD_OBSERVED in r.getMessage())
    assert line["type"] == "gcs" and line["values"] == {"bucket": "b1", "prefix": "workloads/shop"}
    assert line["config_keys"] == ["access_token", "bucket", "credentials", "impersonate_service_account", "prefix"]
    assert line["null_keys"] == ["impersonate_service_account"]
    assert "SECRET" not in json.dumps(line)


def test_backend_record_unreadable_is_logged_not_refused(tmp_path):
    assert PA.backend_record_summary(str(tmp_path))["readable"] is False
    _engine_file(tmp_path, ("terraform.tfstate",), '{"backend": {}, "backend": {}}')
    assert PA.backend_record_summary(str(tmp_path)) == {"readable": False, "reason": "DuplicateJsonKey"}


# ------------------------------------------------------------------------------------------------ provider config (plan)
def test_plan_provider_config_rule(tf):
    plan = {"configuration": {"provider_config": {
        "google": {"name": "google", "full_name": "registry.opentofu.org/hashicorp/google",
                   "expressions": {"project": {"constant_value": "p"}, "region": {"constant_value": "r"}}},
        "random": {"name": "random", "full_name": "registry.opentofu.org/hashicorp/random"},
        "terraform": {"name": "terraform", "full_name": "terraform.io/builtin/terraform"}}}}
    assert tf.plan_provider_config_violations(plan) == []
    plan["configuration"]["provider_config"]["kubernetes.h"] = {
        "name": "kubernetes", "alias": "h", "full_name": "registry.opentofu.org/hashicorp/kubernetes",
        "expressions": {"host": {"constant_value": "x"}, "exec": [{"command": {"constant_value": "c"}}]}}
    plan["configuration"]["provider_config"]["module.m:other"] = {"full_name": "registry.opentofu.org/x/other"}
    found = tf.plan_provider_config_violations(plan)
    assert [(f["code"], f["address"]) for f in found] == [
        (PA.POLICY_PROVIDER_ATTRIBUTE_FORBIDDEN, "kubernetes.h"), (PA.POLICY_PROVIDER_ATTRIBUTE_FORBIDDEN,
                                                                   "module.m:other")]
    assert "exec" in found[0]["message"]
    assert tf.plan_provider_config_violations({}) == [] and tf.plan_provider_config_violations(None) == []


# ------------------------------------------------------------------------------------------------ the backstop
def _ws(svc, files):
    ws = svc._workspace_dir("t1", PID)
    return _write(ws, files)


def test_backstop_is_the_first_statement_outside_any_try():
    src = open(os.path.join(TF_DIR, "service.py"), encoding="utf-8").read()
    fn = next(n for n in ast.walk(ast.parse(src)) if isinstance(n, ast.FunctionDef) and n.name == "_run_subprocess")
    first = fn.body[1] if isinstance(fn.body[0], ast.Expr) and isinstance(fn.body[0].value, ast.Constant) else fn.body[0]
    assert isinstance(first, ast.Expr) and ast.unparse(first) == "self._policy_backstop(cmd, cwd, iac_engine)"


@pytest.mark.parametrize("cmd", [["terraform", "validate", "-json"], ["terraform", "plan"], ["terraform", "apply"],
                                 ["terraform", "import", "a.b", "c"], ["terraform", "show", "-json", "p"],
                                 ["terraform", "state", "rm", "a.b"], ["terraform", "force-unlock", "-force", "1"],
                                 ["terraform", "destroy"]])
def test_backstop_fires_for_every_non_exempt_command(tf, tmp_path, monkeypatch, cmd):
    _per_workload(monkeypatch)
    svc = _svc(tf, tmp_path, _guard(signed_record()))
    ws = _ws(svc, {"main.tf": FORBIDDEN_TF})
    svc._register_runner_ctx(ws, svc._runner_state_context(PID))
    with pytest.raises(tf.PreinitPolicyRefused) as refused:
        svc._run_subprocess(cmd, cwd=ws, iac_engine="OPENTOFU")
    assert refused.value.result["error_class"] == "APPLY_CONTENT_POLICY"
    assert not os.path.exists(os.path.join(ws, "_castor_k8s_override.tf"))


@pytest.mark.parametrize("cmd", [["terraform", "init"], ["terraform", "get"], ["terraform", "fmt", "-"],
                                 ["terraform", "version"], ["terraform", "output", "-json"],
                                 ["terraform", "state", "pull"], ["terraform", "state", "list"]])
def test_backstop_skips_the_exempt_commands(tf, cmd):
    assert tf.TerraformService._backstop_exempt(cmd)


def test_backstop_without_a_registered_context(tf, tmp_path, monkeypatch, caplog):
    _per_workload(monkeypatch)
    svc = _svc(tf, tmp_path, _guard(signed_record()))
    ws = _ws(svc, {"main.tf": 'locals {\n  a = 1\n}\n'})
    with pytest.raises(tf.PreinitPolicyRefused) as refused:
        svc._policy_backstop(["terraform", "plan"], ws, "OPENTOFU")
    assert refused.value.result["code"] == PA.POLICY_CONTEXT_MISSING
    # evicted: the registry keeps RUNNER_CTX_REGISTRY_MAX entries
    svc._register_runner_ctx(ws, svc._runner_state_context(PID))
    for i in range(svc.RUNNER_CTX_REGISTRY_MAX):
        svc._register_runner_ctx(str(tmp_path / f"other{i}"), svc._runner_state_context(PID))
    with pytest.raises(tf.PreinitPolicyRefused):
        svc._policy_backstop(["terraform", "plan"], ws, "OPENTOFU")
    shared = _svc(tf, tmp_path / "shared")
    monkeypatch.setattr(shared, "_runner_identity_mode", lambda: "PLATFORM")
    with caplog.at_level(logging.WARNING):
        shared._policy_backstop(["terraform", "plan"], ws, "OPENTOFU")   # Shared: logged only
    assert any(PA.POLICY_CONTEXT_MISSING in r.getMessage() for r in caplog.records)


def test_recorded_context_lets_the_workloads_own_remote_state_pass(tf, tmp_path, monkeypatch):
    _per_workload(monkeypatch)
    svc = _svc(tf, tmp_path, _guard(signed_record()))
    own = (f'data "terraform_remote_state" "r" {{\n  backend = "gcs"\n  config = {{\n    bucket = "{CHILD_BUCKET}"\n'
           f'    prefix = "workloads/{PID}"\n  }}\n}}\n')
    ws = _ws(svc, {"main.tf": own})
    svc._register_runner_ctx(ws, svc._runner_state_context(PID))
    svc._policy_backstop(["terraform", "plan"], ws, "OPENTOFU")


def test_backstop_hash_reruns_only_on_a_walked_change(tf, tmp_path, monkeypatch):
    _per_workload(monkeypatch)
    svc = _svc(tf, tmp_path, _guard(signed_record()))
    ws = _ws(svc, {"main.tf": 'module "a" {\n  source = "./m"\n}\n', "m/x.tf": ""})
    _manifest(ws, [ROOT_ENTRY, {"Key": "a", "Source": "./m", "Dir": "m"}])
    svc._register_runner_ctx(ws, svc._runner_state_context(PID))
    calls = []
    real = PA.preinit_scan
    monkeypatch.setattr(PA, "preinit_scan", lambda *a, **kw: calls.append(1) or real(*a, **kw))
    svc._policy_backstop(["terraform", "plan"], ws, "OPENTOFU")
    _write(ws, {"README.md": "x", "app/main.py": "print(1)"})   # outside the hash input
    svc._policy_backstop(["terraform", "plan"], ws, "OPENTOFU")
    assert len(calls) == 1
    _write(ws, {"m/x.tf": 'locals {\n  b = 1\n}\n'})              # a walked file changed
    svc._policy_backstop(["terraform", "plan"], ws, "OPENTOFU")
    assert len(calls) == 2
    _write(ws, {"m/moved.tf": FORBIDDEN_TF})                       # a file added to a walked directory
    with pytest.raises(tf.PreinitPolicyRefused):
        svc._policy_backstop(["terraform", "plan"], ws, "OPENTOFU")
    assert len(calls) == 3


def test_backstop_on_a_shared_install_only_logs(tf, tmp_path, caplog):
    svc = _svc(tf, tmp_path)
    ws = _ws(svc, {"main.tf": FORBIDDEN_TF})
    svc._register_runner_ctx(ws, svc._runner_state_context(PID))
    with caplog.at_level(logging.WARNING):
        svc._policy_backstop(["terraform", "plan"], ws, "OPENTOFU")
        svc._policy_backstop(["terraform", "plan"], ws, "OPENTOFU")
    lines = [r.getMessage() for r in caplog.records if "POLICY_WOULD_REFUSE" in r.getMessage()]
    assert len(lines) == 1 and PA.POLICY_PROVIDER_ATTRIBUTE_FORBIDDEN in lines[0]


# ------------------------------------------------------------------------------------------------ typed results
def _engine(svc, monkeypatch, refuse_at=None, seen=None, manifest=None):
    """A recorded engine: every command succeeds; `refuse_at` (a subcommand) raises the backstop's typed refusal the
    first time it is reached; `seen` records the registered context at each command."""
    def run(cmd, cwd, env=None, iac_engine=None):
        if seen is not None:
            seen.append((cmd[1], svc._recorded_runner_ctx(cwd) is not None))
        if cmd[1] == refuse_at:
            raise sys.modules[type(svc).__module__].PreinitPolicyRefused(
                {"status": "FAILED", "error_class": "APPLY_CONTENT_POLICY", "code": "POLICY.X", "error": "refused",
                 "stage": PA.POSTINIT_POLICY_STAGE, "operator_required": True})
        if cmd[1] in ("get", "init") and manifest is not None:
            _manifest(cwd, manifest)
        if cmd[1] == "show":
            return dict(OK, stdout=json.dumps({"configuration": {"root_module": {}}, "resource_changes": []}))
        return dict(OK)
    monkeypatch.setattr(svc, "_run_subprocess", run)
    monkeypatch.setattr(svc, "_validate_no_engine_downgrade", lambda *a, **kw: None)
    monkeypatch.setattr(svc, "_ensure_binary", lambda *a, **kw: "tofu")


def _typed(res):
    assert res["error_class"] == "APPLY_CONTENT_POLICY" and res["operator_required"] is True, res
    assert "VALIDATION_FAILED" not in json.dumps(res)


@pytest.mark.parametrize("sub", ["validate", "plan", "show"])
def test_generate_plan_refusal_is_typed(tf, tmp_path, monkeypatch, sub):
    svc = _svc(tf, tmp_path)
    _engine(svc, monkeypatch, refuse_at=sub)
    res = svc.generate_plan(PID, "t1", {"main.tf": 'locals {\n  a = 1\n}\n'}, iac_engine="OPENTOFU")
    _typed(res)
    assert res["is_safe_autonomous"] is False


def test_check_drift_refusal_is_typed(tf, tmp_path, monkeypatch):
    svc = _svc(tf, tmp_path)
    _ws(svc, {"main.tf": 'locals {\n  a = 1\n}\n'})
    _engine(svc, monkeypatch, refuse_at="plan")
    res = svc.check_drift(PID, "t1", iac_engine="OPENTOFU")
    _typed(res)
    assert res["status"] == "ERROR"


def test_force_unlock_refusal_is_typed(tf, tmp_path, monkeypatch):
    svc = _svc(tf, tmp_path)
    monkeypatch.setattr(svc, "_read_state_lock_object",
                        lambda *a, **kw: ({"lock_id": "17", "who": "cnb@localhost", "operation": "OperationTypeApply"},
                                          {"ID": "17", "Operation": "OperationTypeApply", "Who": "cnb@localhost"}))
    _engine(svc, monkeypatch, refuse_at="force-unlock")
    res = svc.force_unlock(product_id=PID, lock_id="17", trace_id="t9", iac_engine="OPENTOFU")
    _typed(res)


@pytest.mark.parametrize("sub", ["show", "apply"])
def test_apply_plan_refusal_is_typed(tf, tmp_path, monkeypatch, sub):
    svc = _svc(tf, tmp_path)
    ws = _ws(svc, {"main.tf": 'locals {\n  a = 1\n}\n', "tfplan": "x"})
    _engine(svc, monkeypatch, refuse_at=sub)
    monkeypatch.setattr(svc, "_compliance_gate_check", lambda *a, **kw: {"passed": True})
    res = svc.apply_plan(PID, "t1", iac_engine="OPENTOFU")
    _typed(res)
    assert os.path.isdir(ws)


def test_every_entry_point_registers_its_context_before_its_first_engine_command(tf, tmp_path, monkeypatch):
    svc = _svc(tf, tmp_path)
    seen = []
    _engine(svc, monkeypatch, seen=seen)
    svc.generate_plan(PID, "t1", {"main.tf": 'locals {\n  a = 1\n}\n'}, iac_engine="OPENTOFU")
    svc.check_drift(PID, "t1", iac_engine="OPENTOFU")
    monkeypatch.setattr(svc, "_compliance_gate_check", lambda *a, **kw: {"passed": True})
    _write(svc._workspace_dir("t1", PID), {"tfplan": "x"})
    svc.apply_plan(PID, "t1", iac_engine="OPENTOFU")
    monkeypatch.setattr(svc, "_read_state_lock_object",
                        lambda *a, **kw: ({"lock_id": "17", "who": "cnb@localhost", "operation": "OperationTypeApply"},
                                          {"ID": "17", "Operation": "OperationTypeApply", "Who": "cnb@localhost"}))
    svc.force_unlock(product_id=PID, lock_id="17", trace_id="t8", iac_engine="OPENTOFU")
    assert seen and all(registered for _sub, registered in seen), seen
    assert ("force-unlock", True) in seen


def test_init_sites_install_modules_then_check_then_initialize(tf, tmp_path, monkeypatch):
    svc = _svc(tf, tmp_path)
    seen = []
    _engine(svc, monkeypatch, seen=seen, manifest=[ROOT_ENTRY])
    svc.generate_plan(PID, "t1", {"main.tf": 'locals {\n  a = 1\n}\n'}, iac_engine="OPENTOFU")
    assert [s for s, _r in seen][:3] == ["get", "init", "validate"]


def test_a_module_set_mismatch_after_the_install_stops_before_init(tf, tmp_path, monkeypatch):
    _per_workload(monkeypatch)
    svc = _svc(tf, tmp_path, _guard(signed_record()))
    seen = []
    _engine(svc, monkeypatch, seen=seen, manifest=[ROOT_ENTRY, {"Key": "hidden", "Source": "./h", "Dir": "h"}])
    res = svc.generate_plan(PID, "t1", {"main.tf": 'locals {\n  a = 1\n}\n'}, iac_engine="OPENTOFU")
    assert (res["code"], res["stage"]) == (PA.POLICY_MODULE_SET_MISMATCH, PA.POSTINIT_POLICY_STAGE)
    assert [s for s, _r in seen] == ["get"]


def test_missing_module_directory_alone_is_developer_repairable(tf, tmp_path, monkeypatch):
    _per_workload(monkeypatch)
    svc = _svc(tf, tmp_path, _guard(signed_record()))
    _engine(svc, monkeypatch)
    res = svc.generate_plan(PID, "t1", {"main.tf": 'module "m" {\n  source = "./nope"\n}\n'}, iac_engine="OPENTOFU")
    assert (res["error_class"], res["code"], res["operator_required"]) == ("IAC_DEFECT", PA.POLICY_MODULE_DIR_MISSING,
                                                                           False)
    res = svc.generate_plan(PID, "t2", {"main.tf": 'module "m" {\n  source = "./nope"\n}\n' + FORBIDDEN_TF},
                            iac_engine="OPENTOFU")
    assert (res["error_class"], res["operator_required"]) == ("APPLY_CONTENT_POLICY", True)


def test_an_engine_outside_the_checked_set_is_refused(tf, tmp_path, monkeypatch):
    _per_workload(monkeypatch)
    monkeypatch.setenv("OPENTOFU_VERSION", "1.11.0")
    svc = _svc(tf, tmp_path, _guard(signed_record()))
    _engine(svc, monkeypatch)
    res = svc.generate_plan(PID, "t1", {"main.tf": 'locals {\n  a = 1\n}\n'}, iac_engine="OPENTOFU")
    assert res["code"] == PA.POLICY_ENGINE_VERSION_NOT_CHECKED


def test_applier_keeps_the_typed_class(monkeypatch):
    src = open(os.path.join(TF_DIR, "applier.py"), encoding="utf-8").read()
    tree = ast.parse(src)
    handlers = [h for n in ast.walk(tree) if isinstance(n, ast.Try) for h in n.handlers]
    typed = [h for h in handlers if isinstance(h.type, ast.Name) and h.type.id == "DestroyBlocked"]
    assert len(typed) == 2   # the synchronous run and the asynchronous deploy
    for fn in ("_run_sync_job", "_run_deploy"):
        node = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == fn)
        tries = [t for t in ast.walk(node) if isinstance(t, ast.Try)
                 and any(isinstance(h.type, ast.Name) and h.type.id == "DestroyBlocked" for h in t.handlers)]
        assert tries, fn
        for t in tries:   # the typed handler comes before any broad one
            names = [h.type.id if isinstance(h.type, ast.Name) else None for h in t.handlers]
            assert names.index("DestroyBlocked") == 0, (fn, names)


# ------------------------------------------------------------------------------------------------ call sites
def _current_sites():
    src = open(os.path.join(TF_DIR, "service.py"), encoding="utf-8").read()
    sites = []

    class V(ast.NodeVisitor):
        def __init__(self):
            self.stack = []

        def visit_FunctionDef(self, node):
            self.stack.append(node.name)
            self.generic_visit(node)
            self.stack.pop()

        def visit_Call(self, node):
            f = node.func
            if isinstance(f, ast.Attribute) and f.attr in ("_run_subprocess", "_run_with_own_budget") and node.args:
                a = node.args[0]
                if isinstance(a, ast.List) and len(a.elts) > 1 and isinstance(a.elts[1], ast.Constant):
                    words = [e.value for e in a.elts[1:3] if isinstance(e, ast.Constant)]
                    sub = " ".join(words[:2]) if words[0] == "state" else words[0]
                else:
                    sub = "<" + ast.unparse(a) + ">"
                sites.append((".".join(self.stack), sub))
            self.generic_visit(node)

    V().visit(ast.parse(src))
    return sites


def test_call_site_list_is_complete(tf):
    with open(SITES, encoding="utf-8") as fh:
        listed = json.load(fh)["sites"]
    assert Counter((s["function"], s["subcommand"]) for s in listed) == Counter(_current_sites())
    for s in listed:
        if not s["subcommand"].startswith("<"):
            assert tf.TerraformService._backstop_exempt(["terraform", *s["subcommand"].split()]) == s["exempt"], s


def test_no_broad_handler_swallows_a_typed_refusal_on_an_engine_path():
    """Every `except Exception` whose `try` reaches `_run_subprocess` either has a DestroyBlocked handler before it,
    re-raises, or reaches only exempt commands (listed in the call-site fixture)."""
    allowed = _handler_allow_list()
    src = open(os.path.join(TF_DIR, "service.py"), encoding="utf-8").read()
    tree = ast.parse(src)
    funcs = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef):
            funcs.setdefault(node.name, []).append(node)

    def called(node):
        return {(n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", None))
                for n in ast.walk(node) if isinstance(n, ast.Call)}
    reach, changed = {"_run_subprocess"}, True
    while changed:
        changed = False
        for name, defs in funcs.items():
            if name not in reach and any(called(d) & reach for d in defs):
                reach.add(name)
                changed = True
    bad = []
    for fname, defs in funcs.items():
        for d in defs:
            for t in (n for n in ast.walk(d) if isinstance(n, ast.Try)):
                if not set().union(*(called(st) for st in t.body)) & reach:
                    continue
                for i, h in enumerate(t.handlers):
                    names = [x.id for x in ([h.type] if not isinstance(h.type, ast.Tuple) else h.type.elts)
                             if isinstance(x, ast.Name)] if h.type is not None else ["Exception"]
                    earlier = {x.id for hh in t.handlers[:i] for x in
                               ([hh.type] if not isinstance(hh.type, ast.Tuple) else hh.type.elts)
                               if isinstance(x, ast.Name)}
                    reraises = any(isinstance(n, ast.Raise) and n.exc is None for n in ast.walk(h))
                    if ({"Exception", "BaseException"} & set(names) and "DestroyBlocked" not in earlier
                            and not reraises and fname not in allowed):
                        bad.append((fname, t.lineno))
    assert bad == []


def _handler_allow_list():
    with open(SITES, encoding="utf-8") as fh:
        return set(json.load(fh)["broad_handlers_reaching_only_exempt_commands"])


# ------------------------------------------------------------------------------------------------ /validate
class _NoEngine:
    def ensure_typed(self, engine):
        return "/nonexistent/tofu", "", ""


def _validate_service(tmp_path, runner=None):
    import validate_service as VS
    return VS, VS.ValidateService(str(tmp_path / "tooling"), binaries=_NoEngine(),
                                  runner=runner or (lambda *a, **kw: pytest.fail("the engine must not run")))


WL = "infra/workload"


@pytest.mark.parametrize("files", [
    {f"{WL}/main.tf": 'module "m" {\n  source = "./${local.d}"\n}\n'},
    {f"{WL}/main.tf": 'module "m" {\n  source = "git::https://example.com/x.git"\n}\n'},
    {f"{WL}/main.tf.json": '{"module": {"m": {"source": "../modules/x"}, "m": {"source": "../modules/y"}}}'},
    {f"{WL}/main.tf": 'module "m" {\n  source = "../../x"\n}\n', "x/main.tf": ""},
    {f"{WL}/main.tf": 'module "m" {\n  source = "./"\n}\n'},
    {f"{WL}/main.tf": FORBIDDEN_TF},
    {f"{WL}/main.tf": 'terraform {\n  backend "local" {}\n}\n'},
    {f"{WL}/main.tf": 'terraform {\n  encryption {}\n}\n'},
    {f"{WL}/main.tf": 'resource "terraform_data" "x" {\n  provisioner "local-exec" {\n    command = "true"\n  }\n}\n'},
    {f"{WL}/main.tf.json": json.dumps({"provider": {"kubernetes": [[{"exec": {"command": "true"}}]]}})},
    {f"{WL}/main.tf.json": "[" * 2000 + "]" * 2000},
    {f"{WL}/main.tf.json": '[{"locals": {"a": 1}}]'},
])
def test_validate_refuses_with_located_diagnostics_without_running_the_engine(tmp_path, files):
    _VS, svc = _validate_service(tmp_path)
    res = svc.validate(files, iac_engine="OPENTOFU", enforce_policy=True)
    assert res["status"] == "FAIL", res
    assert res["diagnostics"] and all(d["severity"] == "error" and d["range"]["filename"].startswith("infra/")
                                      for d in res["diagnostics"])


def test_validate_accepts_every_bundle_and_the_module_target_rule(tmp_path):
    from shared.builtin_bundles_payload import list_builtin_bundles
    VS, _svc = _validate_service(tmp_path)
    for bundle in list_builtin_bundles():
        assert VS.validate_module_target_allowed(f"../bundles/{bundle.bundle_id}")
    assert VS.validate_module_target_allowed("../modules/x") and VS.validate_module_target_allowed("./x")
    assert not VS.validate_module_target_allowed("../../x") and not VS.validate_module_target_allowed(".")
    assert not VS.validate_module_target_allowed("../../../infra/x")


def test_validate_bundle_tree_passes_the_rules(tmp_path):
    from shared.builtin_bundles_payload import list_builtin_bundles
    import shutil
    _VS, svc = _validate_service(tmp_path)
    for bundle in list_builtin_bundles():
        root = tmp_path / bundle.bundle_id
        _write(root / "infra" / "workload", {"main.tf": f'module "b" {{\n  source = "../bundles/{bundle.bundle_id}"\n}}\n'})
        _write(root / "infra" / "bundles" / bundle.bundle_id, dict(bundle.hcl_files))
        shutil.copytree(os.path.join(REPO_ROOT, "infra", "modules"), str(root / "infra" / "modules"))
        assert svc.policy_findings(str(root / "infra" / "workload")) == [], bundle.bundle_id


def test_validate_on_a_shared_install_logs_and_runs(tmp_path, caplog):
    ran = []

    def runner(cmd, cwd, env, timeout):
        ran.append(cmd[1])
        import subprocess
        return subprocess.CompletedProcess(cmd, 0, stdout='{"valid": true, "diagnostics": []}', stderr="")
    _VS, svc = _validate_service(tmp_path, runner=runner)
    with caplog.at_level(logging.WARNING):
        res = svc.validate({f"{WL}/main.tf": FORBIDDEN_TF}, iac_engine="OPENTOFU", enforce_policy=False)
    assert res["status"] == "PASS" and ran == ["init", "validate"]
    assert any("POLICY_WOULD_REFUSE" in r.getMessage() for r in caplog.records)


def test_validate_route_has_the_workload_caller_check_and_reads_the_mode():
    src = open(os.path.join(TF_DIR, "main.py"), encoding="utf-8").read()
    fn = next(n for n in ast.walk(ast.parse(src)) if isinstance(n, ast.FunctionDef) and n.name == "validate_tree")
    deco = ast.unparse(fn.decorator_list[0])
    assert deco == "app.post('/validate', dependencies=WORKLOAD_ROUTE)"
    assert "enforce_policy=_install_mode() == ri.MODE_PER_WORKLOAD" in ast.unparse(fn)


def test_gateway_v1b_blocks_on_a_policy_fail(tmp_path):
    """The gateway's V1b maps the FAIL's located diagnostics to blocking errors (never a pass)."""
    gw = os.path.join(REPO_ROOT, "apps", "orchestrator-gateway")
    if gw not in sys.path:
        sys.path.insert(0, gw)
    from developer_agent.validators.step1 import TofuValidateValidator
    from developer_agent.validators.base import ValidationContext
    _VS, svc = _validate_service(tmp_path)
    files = {f"{WL}/main.tf": FORBIDDEN_TF}
    answer = svc.validate(files, iac_engine="OPENTOFU", enforce_policy=True)

    class Client:
        def validate(self, tree, iac_engine="OPENTOFU", trace_id=""):
            return answer
    diags = TofuValidateValidator(Client()).validate(ValidationContext.build(files, ownership=lambda _p: None,
                                                                             trace_id="t1"))
    assert diags and any(d.severity == "error" for d in diags)
