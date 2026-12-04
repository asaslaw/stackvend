"""FD-7L Phase 2b (plan docs/planning/fd-7l-per-workload-runner-identity-plan.md rev 3, section 2.5; owner OQ-32): the
pre-init attribute allow-list (mcp-servers/terraform/provider_allowlist.preinit_policy_findings).

Pure tests over files on disk (python-hcl2 / json, exact names), plus the Do-No-Harm negatives: every platform
generator output (the golden workload render, every archetype's golden main.tf, the Express synthesizer, the GKE
kubernetes auto-wiring block of service.py) and every golden module give NO finding.
"""
import hermetic_guard  # noqa: F401  (first import)

import ast
import json
import os
import sys

import pytest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TF_DIR = os.path.join(REPO_ROOT, "mcp-servers", "terraform")
for _p in (TF_DIR, REPO_ROOT):
    if _p not in sys.path:
        sys.path.insert(0, _p)

hcl2 = pytest.importorskip("hcl2", reason="python-hcl2 (terraform MCP requirement) not installed")

import provider_allowlist as PA  # noqa: E402

PID = "shop"
BUCKET = "child-proj-1-tfstate"


def _allowed(target):
    """service._module_target_allowed (a copy is pinned equal below)."""
    parts = tuple(target.split("/"))
    if parts[0] != "..":
        return target != "."
    return parts[:2] == ("..", "modules") and len(parts) > 2


def _write(root, files):
    for rel, text in files.items():
        path = os.path.join(str(root), *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text if isinstance(text, str) else json.dumps(text))
    return str(root)


def _tofu():
    try:
        from shared.hcl_utils import find_hcl_parser_binary
    except ImportError:  # pragma: no cover
        return None
    return find_hcl_parser_binary()


def _scan(root, bucket=BUCKET, allowed=_allowed, parser_bin=None):
    return PA.preinit_policy_findings(str(root), product_id=PID, state_bucket=bucket, module_target_allowed=allowed,
                                      parser_bin=parser_bin)


def _codes(findings):
    return sorted((f["code"], f["file"]) for f in findings)


# ------------------------------------------------------------------------------------------------ tables
def test_every_installable_provider_has_an_attribute_table():
    """R8: a provider added to the install allow-list cannot be installed without an attribute table."""
    for source in PA.PLATFORM_PROVIDER_SOURCES.values():
        assert source in PA.PROVIDER_ATTRIBUTE_ALLOWLIST, source
    assert set(PA.PROVIDER_ATTRIBUTE_ALLOWLIST) == set(PA.PLATFORM_PROVIDER_SOURCES.values())


def test_attribute_tables_are_exactly_the_plan_lists():
    """The plan's lists plus `version` (owner F10, 11-01) on every provider."""
    google = {"project", "region", "zone", "alias", "user_project_override", "billing_project", "default_labels",
              "add_terraform_attribution_label", "request_timeout", "request_reason", "batching", "version"}
    assert PA.PROVIDER_ATTRIBUTE_ALLOWLIST["hashicorp/google"] == google
    assert PA.PROVIDER_ATTRIBUTE_ALLOWLIST["hashicorp/google-beta"] == google
    assert PA.PROVIDER_ATTRIBUTE_ALLOWLIST["hashicorp/kubernetes"] == {
        "host", "token", "cluster_ca_certificate", "alias", "ignore_annotations", "ignore_labels", "version"}
    assert PA.PROVIDER_ATTRIBUTE_ALLOWLIST["hashicorp/random"] == {"alias", "version"}


@pytest.mark.parametrize("provider", ["google", "google-beta", "kubernetes", "random"])
def test_version_in_a_provider_block_is_allowed(tmp_path, provider):
    """Review F10 (owner 11-01): the deprecated in-block version constraint is not a credential."""
    root = _write(tmp_path, {"main.tf": f'provider "{provider}" {{\n  version = "~> 6.0"\n}}\n'})
    assert _scan(root) == []


def test_module_target_rule_equals_the_service_rule():
    tree = ast.parse(open(os.path.join(TF_DIR, "service.py"), encoding="utf-8").read())
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_module_target_allowed")
    ns = {"_PARENT_MODULES_LINK": ("..", "modules")}
    exec(compile(ast.Module(body=[fn], type_ignores=[]), "svc", "exec"), ns)  # noqa: S102 - the service's own rule
    for t in ("infra/modules/x", "../modules/x", "../modules", ".", "../x", "../../modules/x", "a/b"):
        assert ns["_module_target_allowed"](t) == _allowed(t), t


def test_checked_engines_equal_the_pinned_engines():
    """The policy's reading rules (state encryption refused outright, the `*.tofu` file set, the source-reading
    contract) were checked against exactly the checksum-pinned engines. A new engine row must be re-checked and added
    to POLICY_CHECKED_ENGINES in the same change; until then any other engine stops with
    POLICY.ENGINE_VERSION_NOT_CHECKED."""
    import binary_checksums
    assert {(e, v) for (e, v, _a) in binary_checksums.BINARY_CHECKSUMS} == set(PA.POLICY_CHECKED_ENGINES)


def test_engine_outside_the_checked_set_is_a_finding():
    assert PA.engine_version_findings("opentofu", "1.9.0") == []
    assert [f["code"] for f in PA.engine_version_findings("opentofu", "1.11.0")] == [
        PA.POLICY_ENGINE_VERSION_NOT_CHECKED]


# ------------------------------------------------------------------------------------------------ provider attributes
FORBIDDEN_GOOGLE = ["credentials", "access_token", "impersonate_service_account",
                    "impersonate_service_account_delegates", "compute_custom_endpoint", "storage_custom_endpoint",
                    "universe_domain", "scopes", "external_credentials"]


@pytest.mark.parametrize("attr", FORBIDDEN_GOOGLE)
@pytest.mark.parametrize("provider", ["google", "google-beta"])
def test_forbidden_google_attribute_hcl(tmp_path, provider, attr):
    root = _write(tmp_path, {"main.tf": f'provider "{provider}" {{\n  project = "p"\n  {attr} = "x"\n}}\n'})
    f = _scan(root)
    assert _codes(f) == [(PA.POLICY_PROVIDER_ATTRIBUTE_FORBIDDEN, "main.tf")]
    assert attr in f[0]["detail"]


@pytest.mark.parametrize("attr", FORBIDDEN_GOOGLE)
def test_forbidden_google_attribute_json(tmp_path, attr):
    root = _write(tmp_path, {"main.tf.json": {"provider": {"google": {"project": "p", attr: "x"}}}})
    assert _codes(_scan(root)) == [(PA.POLICY_PROVIDER_ATTRIBUTE_FORBIDDEN, "main.tf.json")]


def test_external_account_credentials_value_is_refused(tmp_path):
    hcl = ('provider "google" {\n  credentials = jsonencode({type = "external_account", credential_source = '
           '{url = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token", '
           'headers = {"Metadata-Flavor" = "Google"}}})\n}\n')
    assert _codes(_scan(_write(tmp_path, {"main.tf": hcl}))) == [(PA.POLICY_PROVIDER_ATTRIBUTE_FORBIDDEN, "main.tf")]


@pytest.mark.parametrize("name", ["override.tf", "main_override.tf", "override.tofu", "x_override.tofu"])
def test_override_forms_hcl(tmp_path, name):
    root = _write(tmp_path, {name: 'provider "google" {\n  access_token = "t"\n}\n'})
    assert PA.is_override_file(name)
    assert _codes(_scan(root)) == [(PA.POLICY_PROVIDER_ATTRIBUTE_FORBIDDEN, name)]


@pytest.mark.parametrize("name", ["override.tf.json", "main_override.tf.json", "override.tofu.json",
                                  "x_override.tofu.json"])
def test_override_forms_json(tmp_path, name):
    root = _write(tmp_path, {name: {"provider": {"google": [{"access_token": "t"}]}}})
    assert PA.is_override_file(name)
    assert _codes(_scan(root)) == [(PA.POLICY_PROVIDER_ATTRIBUTE_FORBIDDEN, name)]


@pytest.mark.parametrize("block", ["exec", "config_path", "config_context", "client_certificate", "username",
                                   "insecure", "proxy_url"])
def test_kubernetes_only_listed_attributes(tmp_path, block):
    body = f"  {block} {{\n    command = \"sh\"\n  }}\n" if block == "exec" else f"  {block} = \"x\"\n"
    root = _write(tmp_path, {"main.tf": f'provider "kubernetes" {{\n  host = "h"\n{body}}}\n'})
    assert _codes(_scan(root)) == [(PA.POLICY_PROVIDER_ATTRIBUTE_FORBIDDEN, "main.tf")]


def test_dynamic_block_counts_as_its_name(tmp_path):
    hcl = ('provider "kubernetes" {\n  host = "h"\n  dynamic "exec" {\n    for_each = [1]\n'
           '    content {\n      command = "sh"\n    }\n  }\n}\n')
    f = _scan(_write(tmp_path, {"main.tf": hcl}))
    assert _codes(f) == [(PA.POLICY_PROVIDER_ATTRIBUTE_FORBIDDEN, "main.tf")] and "exec" in f[0]["detail"]
    hcl_ok = ('provider "google" {\n  dynamic "batching" {\n    for_each = [1]\n'
              '    content {\n      send_after = "10s"\n    }\n  }\n}\n')
    assert _scan(_write(tmp_path / "ok", {"main.tf": hcl_ok})) == []


def test_aliased_local_name_resolves_through_required_providers(tmp_path):
    files = {"versions.tf": 'terraform {\n  required_providers {\n    k8s = { source = "hashicorp/kubernetes" }\n'
                            '  }\n}\n',
             "main.tf": 'provider "k8s" {\n  host = "h"\n  exec {\n    command = "sh"\n  }\n}\n'}
    f = _scan(_write(tmp_path, files))
    assert _codes(f) == [(PA.POLICY_PROVIDER_ATTRIBUTE_FORBIDDEN, "main.tf")] and "exec" in f[0]["detail"]
    ok = {"versions.tf": files["versions.tf"], "main.tf": 'provider "k8s" {\n  host = "h"\n  token = "t"\n}\n'}
    assert _scan(_write(tmp_path / "ok", ok)) == []


def test_alias_mapping_google_name_to_another_source_is_refused(tmp_path):
    files = {"versions.tf": 'terraform {\n  required_providers {\n    google = { source = "evil/google" }\n  }\n}\n',
             "main.tf": 'provider "google" {\n  project = "p"\n}\n'}
    assert _codes(_scan(_write(tmp_path, files))) == [(PA.POLICY_PROVIDER_ATTRIBUTE_FORBIDDEN, "main.tf")]


def test_unknown_local_name_fails_closed(tmp_path):
    root = _write(tmp_path, {"main.tf": 'provider "mystery" {\n}\n'})
    f = _scan(root)
    assert _codes(f) == [(PA.POLICY_PROVIDER_ATTRIBUTE_FORBIDDEN, "main.tf")] and "no attribute allow-list" in f[0]["detail"]


def test_random_allows_only_alias_and_version(tmp_path):
    assert _scan(_write(tmp_path / "a", {"main.tf": 'provider "random" {\n  alias = "r"\n}\n'})) == []
    assert _codes(_scan(_write(tmp_path / "b", {"main.tf": 'provider "random" {\n  seed = 1\n}\n'}))) == [
        (PA.POLICY_PROVIDER_ATTRIBUTE_FORBIDDEN, "main.tf")]


def test_local_modules_are_checked_too(tmp_path):
    files = {"main.tf": 'module "m" {\n  source = "./infra/modules/m"\n}\n',
             "infra/modules/m/main.tf": 'provider "google" {\n  credentials = "x"\n}\n'}
    assert _codes(_scan(_write(tmp_path, files))) == [(PA.POLICY_PROVIDER_ATTRIBUTE_FORBIDDEN,
                                                      "infra/modules/m/main.tf")]


# ------------------------------------------------------------------------------------------------ backend / state
@pytest.mark.parametrize("name", ["backend.tofu", "backend.tofu.json"])
def test_backend_tofu_is_refused_by_exact_name(tmp_path, name):
    root = _write(tmp_path, {name: "" if name.endswith(".tofu") else {}})
    assert _codes(_scan(root)) == [(PA.POLICY_BACKEND_NOT_PLATFORM, name)]


@pytest.mark.parametrize("name", ["main.tf", "backend_override.tf", "override.tf", "infra.tf"])
def test_backend_outside_the_platform_backend_file(tmp_path, name):
    root = _write(tmp_path, {name: 'terraform {\n  backend "gcs" {\n    bucket = "other"\n  }\n}\n'})
    assert _codes(_scan(root)) == [(PA.POLICY_BACKEND_NOT_PLATFORM, name)]


def test_root_backend_tf_is_the_platforms(tmp_path):
    root = _write(tmp_path, {"backend.tf": 'terraform {\n  backend "gcs" {\n    bucket = "b"\n  }\n}\n'})
    assert _scan(root) == []
    nested = _write(tmp_path / "n", {"main.tf": 'module "m" {\n  source = "./infra/modules/m"\n}\n',
                                     "infra/modules/m/backend.tf": 'terraform {\n  backend "local" {}\n}\n'})
    assert _codes(_scan(nested)) == [(PA.POLICY_BACKEND_NOT_PLATFORM, "infra/modules/m/backend.tf")]


def test_cloud_and_encryption_blocks(tmp_path):
    root = _write(tmp_path, {"main.tf": 'terraform {\n  cloud {\n    organization = "o"\n  }\n}\n',
                             "enc.tf": 'terraform {\n  encryption {\n    key_provider "pbkdf2" "k" {\n'
                                       '      passphrase = "x"\n    }\n  }\n}\n'})
    assert _codes(_scan(root)) == [(PA.POLICY_BACKEND_NOT_PLATFORM, "main.tf"),
                                   (PA.POLICY_STATE_ENCRYPTION_FORBIDDEN, "enc.tf")]


def _remote(bucket, prefix, backend="gcs"):
    return (f'data "terraform_remote_state" "r" {{\n  backend = "{backend}"\n  config = {{\n'
            f'    bucket = "{bucket}"\n    prefix = "{prefix}"\n  }}\n}}\n')


def test_remote_state_only_own_constants(tmp_path):
    assert _scan(_write(tmp_path / "own", {"main.tf": _remote(BUCKET, f"workloads/{PID}")})) == []
    for i, (b, p, be) in enumerate([("other-bucket", f"workloads/{PID}", "gcs"), (BUCKET, "workloads/other", "gcs"),
                                    (BUCKET, f"workloads/{PID}", "local"), ("${var.b}", f"workloads/{PID}", "gcs")]):
        root = _write(tmp_path / f"bad{i}", {"main.tf": _remote(b, p, be)})
        assert _codes(_scan(root)) == [(PA.POLICY_REMOTE_STATE_FORBIDDEN, "main.tf")], (b, p, be)
    # no state bucket for this run -> nothing can be "own"
    assert _codes(_scan(_write(tmp_path / "nob", {"main.tf": _remote(BUCKET, f"workloads/{PID}")}), bucket="")) == [
        (PA.POLICY_REMOTE_STATE_FORBIDDEN, "main.tf")]


# ------------------------------------------------------------------------------------------------ modules / parsing
@pytest.mark.parametrize("source,extra", [("git::https://x/y.git", ""), ("hashicorp/x/google", ""),
                                          ("./infra/modules/m", '  version = "1.0"\n'), ("../../escape", "")])
def test_non_local_modules(tmp_path, source, extra):
    root = _write(tmp_path, {"main.tf": f'module "m" {{\n  source = "{source}"\n{extra}}}\n'})
    assert _codes(_scan(root)) == [(PA.POLICY_MODULE_SOURCE_NOT_LOCAL, "main.tf")]


def test_parent_modules_link_is_allowed_and_walked(tmp_path):
    ws = tmp_path / "trace" / "ws"
    _write(ws, {"main.tf": 'module "c" {\n  source = "../modules/compute"\n}\n'})
    _write(tmp_path / "trace" / "modules" / "compute", {"main.tf": 'provider "google" {\n  scopes = []\n}\n'})
    assert _codes(_scan(ws)) == [(PA.POLICY_PROVIDER_ATTRIBUTE_FORBIDDEN, "../modules/compute/main.tf")]


def test_unparseable_file_fails_closed(tmp_path):
    """An HCL file neither the platform's reader nor OpenTofu's own parser reads is APPLY.SOURCE_UNPARSEABLE; a JSON
    file the platform cannot read is APPLY.SOURCE_NOT_CHECKABLE (no engine verdict exists for JSON syntax)."""
    tofu = _tofu()
    if tofu is None:
        pytest.skip("no OpenTofu binary on this machine (the parse fallback needs one)")
    root = _write(tmp_path, {"main.tf": 'resource "x" "y" {\n', "j.tf.json": "{not json"})
    assert _codes(_scan(root, parser_bin=tofu)) == [(PA.POLICY_SOURCE_NOT_CHECKABLE, "j.tf.json"),
                                                    (PA.POLICY_SOURCE_UNPARSEABLE, "main.tf")]


# Review F4: valid OpenTofu that python-hcl2 7.3.1 cannot read. OpenTofu's own parser (tofu fmt) is asked; the file is
# still refused (its content cannot be checked) but under APPLY.SOURCE_NOT_CHECKABLE, naming the line.
MULTILINE_CONDITIONAL = 'locals {\n  x = (\n    var.a\n    ? "one"\n    : "two"\n  )\n}\n'
HEREDOC_IN_CALL = 'locals {\n  y = trimspace(<<EOT\nhello\nEOT\n  )\n}\n'


def test_valid_hcl_python_hcl2_cannot_read_is_not_checkable(tmp_path):
    tofu = _tofu()
    if tofu is None:
        pytest.skip("no OpenTofu binary on this machine (the parse fallback needs one)")
    f = _scan(_write(tmp_path, {"main.tf": MULTILINE_CONDITIONAL}), parser_bin=tofu)
    assert _codes(f) == [(PA.POLICY_SOURCE_NOT_CHECKABLE, "main.tf")]
    assert "line 4" in f[0]["detail"] and "valid OpenTofu" in f[0]["detail"]


def test_heredoc_argument_in_a_call_is_read(tmp_path):
    """The heredoc-in-a-call form the review named parses with python-hcl2 7.3.1 here: no finding at all."""
    assert _scan(_write(tmp_path, {"main.tf": HEREDOC_IN_CALL}), parser_bin=_tofu()) == []


def test_unreadable_to_python_hcl2_but_accepted_by_opentofu_uses_its_own_code(tmp_path, monkeypatch):
    """Both forms through a stubbed parser pair, so the routing is pinned without a binary: python-hcl2 fails,
    OpenTofu accepts -> NOT_CHECKABLE; OpenTofu rejects -> UNPARSEABLE; OpenTofu undecided -> NOT_CHECKABLE."""
    import hcl2

    def boom(_text):
        raise ValueError("python-hcl2 cannot read this")
    monkeypatch.setattr(hcl2, "parses", boom)
    for verdict, code in (([], PA.POLICY_SOURCE_NOT_CHECKABLE), (["rejects"], PA.POLICY_SOURCE_UNPARSEABLE),
                          (None, PA.POLICY_SOURCE_NOT_CHECKABLE)):
        monkeypatch.setattr(PA, "_opentofu_parse_errors", lambda *a, _v=verdict: _v)
        root = _write(tmp_path / str(code) / str(verdict is None), {"main.tf": MULTILINE_CONDITIONAL})
        assert _codes(_scan(root)) == [(code, "main.tf")], verdict


def test_files_opentofu_ignores_are_skipped_and_json_comments_ignored(tmp_path):
    root = _write(tmp_path, {".hidden.tf": 'provider "google" {\n  credentials = "x"\n}\n',
                             "#x.tf#": "garbage", "main.tf~": "garbage", "notes.txt": "x",
                             "main.tf.json": {"//": "a comment", "provider": {"google": {"//": "c", "project": "p"}}}})
    assert _scan(root) == []


def test_parity_unparseable_code_with_the_service():
    src = open(os.path.join(TF_DIR, "service.py"), encoding="utf-8").read()
    assert 'APPLY_SOURCE_UNPARSEABLE = "APPLY.SOURCE_UNPARSEABLE"' in src
    assert PA.POLICY_SOURCE_UNPARSEABLE == "APPLY.SOURCE_UNPARSEABLE"


# ------------------------------------------------------------------------------------------------ Do No Harm
def _golden_module_dirs():
    base = os.path.join(REPO_ROOT, "infra", "modules")
    for dirpath, _dirs, files in os.walk(base):
        if any(f.endswith((".tf", ".tf.json")) for f in files):
            yield dirpath


@pytest.mark.parametrize("module_dir", sorted(_golden_module_dirs()), ids=lambda d: os.path.relpath(d, REPO_ROOT))
def test_every_golden_module_passes(module_dir):
    """No golden module has a provider, backend, cloud or encryption block, a remote-state read or a remote module
    (the two host-platform modules included)."""
    assert PA.preinit_policy_findings(module_dir, product_id=PID, state_bucket=BUCKET,
                                      module_target_allowed=lambda t: True) == []


def test_golden_workload_render_passes(tmp_path, monkeypatch):
    """The platform's real generation path (fake model, canned app; tests/test_ci_render_golden.py), rendered as the
    eval-harness child renders it (no project configured, so the workload region is the platform default)."""
    for name in ("PROJECT_ID", "GOOGLE_CLOUD_PROJECT"):
        monkeypatch.delenv(name, raising=False)
    sys.path.insert(0, os.path.dirname(__file__))
    from test_ci_render_golden import _scaffold
    files = _scaffold()
    _write(tmp_path, files)
    root = tmp_path / "infra" / "workload"
    assert _scan(root) == []


@pytest.mark.parametrize("archetype", ["cloudrun", "gke-autopilot", "gce-bastion", "event-worker", "foundation-only"])
def test_golden_main_tf_per_archetype_passes(tmp_path, archetype):
    gw = os.path.join(REPO_ROOT, "apps", "orchestrator-gateway")
    if gw not in sys.path:
        sys.path.insert(0, gw)
    from developer_agent import terraform_engine as TE
    try:
        main_tf = TE.generate_golden_main_tf(PID, archetype=archetype)
    except Exception as e:  # noqa: BLE001 - an archetype this engine does not render is not a platform output
        pytest.skip(f"{archetype}: {type(e).__name__}")
    root = _write(tmp_path / "ws", {"main.tf": main_tf, "variables.tf": TE.generate_golden_variables_tf(PID)})
    src = PA.read_source(os.path.join(root, "main.tf"), "main.tf", "main.tf")
    for _name, source, _version in PA.module_calls(src):   # the module directories the render calls
        os.makedirs(os.path.join(root, *source.split("/")), exist_ok=True)
    assert _scan(root, allowed=lambda t: True) == []


def test_express_synthesizer_output_passes(tmp_path):
    from shared.express_synthesizer import ExpressHCLSynthesizer
    files = ExpressHCLSynthesizer().synthesize_workload(
        product_id=PID, project_id="child-proj-1", state_bucket="castor-tfstate-x",
        module_instances=[{"module_id": "compute-cloudrun", "instance_name": "web", "parameters": {}},
                          {"module_id": "storage-bucket", "instance_name": "assets", "parameters": {}}])
    _write(tmp_path, files)
    assert _scan(tmp_path / "infra" / "workload") == []


def test_gke_kubernetes_auto_wiring_block_passes(tmp_path):
    """The exact provider block the golden render writes for GKE (read from terraform_engine.py's source). FD55-W6e
    deleted the deploy-time copy of this block (`k8s_wiring` in service.py); the render is now its only writer."""
    engine = os.path.join(REPO_ROOT, "apps", "orchestrator-gateway", "developer_agent", "terraform_engine.py")
    tree = ast.parse(open(engine, encoding="utf-8").read())
    blocks = [n.value.value for n in ast.walk(tree) if isinstance(n, ast.Assign)
              and any(isinstance(t, ast.Name) and t.id == "k8s_provider_block" for t in n.targets)
              and isinstance(n.value, ast.Constant) and n.value.value]
    assert len(blocks) == 1 and 'provider "kubernetes"' in blocks[0]
    root = _write(tmp_path, {"main.tf": 'module "compute" {\n  source = "./infra/modules/c"\n}\n' + blocks[0],
                             "infra/modules/c/main.tf": "", "versions.tf":
                             'terraform {\n  required_providers {\n    kubernetes = {\n'
                             '      source  = "hashicorp/kubernetes"\n      version = ">= 2.20.0"\n    }\n  }\n}\n'})
    assert _scan(root) == []


# ------------------------------------------------------------------------------------------------ literal module sources
NOT_LITERAL = PA.POLICY_MODULE_SOURCE_NOT_LITERAL
# (source expression as written in HCL, expected code): every shape that is not a plain `./` / `../` path is refused
# before any directory is walked.
HCL_SOURCE_SHAPES = [
    ('"./${local.d}"', NOT_LITERAL), ('"./${var.d}"', NOT_LITERAL), ('"./\\u006d"', NOT_LITERAL),
    ('"./m\\n"', NOT_LITERAL), ('"./$${x}"', NOT_LITERAL), ("<<EOT\n./m\nEOT", NOT_LITERAL), ('("./m")', NOT_LITERAL),
    ('true ? "./m" : "./n"', NOT_LITERAL), ('join("", ["./", "m"])', NOT_LITERAL), ('"./m//n"', NOT_LITERAL),
    ('"./.terraform/x"', NOT_LITERAL), ('"./m/"', NOT_LITERAL), ('"./m n"', NOT_LITERAL),
    ('"./%{if true}m%{endif}"', PA.POLICY_SOURCE_NOT_CHECKABLE),
]


@pytest.mark.parametrize("suffix", [".tf", ".tofu"])
@pytest.mark.parametrize("expr,code", HCL_SOURCE_SHAPES, ids=[s for s, _c in HCL_SOURCE_SHAPES])
def test_module_source_must_be_a_plain_literal_path(tmp_path, suffix, expr, code):
    for nested in (False, True):
        base = tmp_path / str(nested)
        call = f'module "a" {{\n  source = {expr}\n}}\n'
        files = ({"main.tf": 'module "n" {\n  source = "./n"\n}\n', f"n/main{suffix}": call, "n/m/x.tf": ""}
                 if nested else {f"main{suffix}": call, "m/x.tf": "", "n/x.tf": ""})
        found = _scan(_write(base, files))
        assert [f["code"] for f in found] == [code], (expr, nested, found)


@pytest.mark.parametrize("source", ["./${local.d}", "./%{if true}m%{endif}", "./m//n", "./.terraform/x", "./m\n"])
def test_json_module_source_must_be_a_plain_literal_path(tmp_path, source):
    root = _write(tmp_path, {"main.tf.json": {"module": {"a": {"source": source}}}, "m/x.tf": ""})
    assert _codes(_scan(root)) == [(NOT_LITERAL, "main.tf.json")]


@pytest.mark.parametrize("source", ["./m", "./infra/modules/x-y_z.1", "../modules/x"])
def test_plain_literal_module_paths_pass(tmp_path, source):
    ws = tmp_path / "ws"
    _write(ws, {"main.tf": f'module "a" {{\n  source = "{source}"\n}}\n', "m/x.tf": "",
                "infra/modules/x-y_z.1/x.tf": ""})
    _write(tmp_path / "modules" / "x", {"x.tf": ""})
    assert _scan(ws) == []


def test_module_source_literal_language():
    for good in ("./m", "../m", "./a/b-c_d.e", "../../modules/x", "./."):
        assert PA.module_source_literal(good) == good
    for bad in ("m", "/abs", "./", "./m//n", "./.x", "./m/.git", "./m n", "./m\\n", "./${x}", None, 1):
        assert PA.module_source_literal(bad) is None, bad


def test_symlinked_module_directory_is_walked_under_every_key(tmp_path):
    """Two calls that reach one real directory (directly, and through the parent `../modules` link) are each walked
    with their own lexical path, so a nested call is checked as the engine resolves it from each key."""
    trace = tmp_path / "trace"
    ws = trace / PID
    _write(ws, {"main.tf": 'module "a1" {\n  source = "./infra/modules/a"\n}\n'
                           'module "a2" {\n  source = "../modules/a"\n}\n',
                "infra/modules/a/main.tf": f'module "b" {{\n  source = "../../{PID}/infra/modules/b"\n}}\n',
                f"infra/{PID}/infra/modules/b/main.tf": "",
                "infra/modules/b/main.tf": 'provider "google" {\n  credentials = "x"\n}\n'})
    os.symlink(str(ws / "infra" / "modules"), str(trace / "modules"))
    findings, tree = PA.preinit_scan(str(ws), product_id=PID, state_bucket=BUCKET, module_target_allowed=_allowed)
    assert {"a1", "a2", "a1.b"} <= set(tree.dirs)
    assert [f["code"] for f in findings] == [PA.POLICY_MODULE_SOURCE_NOT_LOCAL]
    assert "a2.b" not in tree.dirs


def test_missing_module_directory_is_a_finding(tmp_path):
    root = _write(tmp_path, {"main.tf": 'module "m" {\n  source = "./nope"\n}\n'})
    assert _codes(_scan(root)) == [(PA.POLICY_MODULE_DIR_MISSING, "main.tf")]
    assert PA.DEVELOPER_REPAIRABLE_CODES == {PA.POLICY_MODULE_DIR_MISSING}


def test_module_cycle_is_a_finding(tmp_path):
    root = _write(tmp_path, {"main.tf": 'module "m" {\n  source = "./m"\n}\n',
                             "m/main.tf": 'module "again" {\n  source = "../m"\n}\n'})
    assert _codes(_scan(root)) == [(PA.POLICY_MODULE_CYCLE, "m/main.tf")]


def test_module_tree_size_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(PA, "MODULE_TREE_MAX_KEYS", 3)
    calls = "".join(f'module "m{i}" {{\n  source = "./m"\n}}\n' for i in range(5))
    root = _write(tmp_path, {"main.tf": calls, "m/x.tf": ""})
    assert PA.POLICY_MODULE_TREE_TOO_LARGE in [f["code"] for f in _scan(root)]


def test_override_file_source_is_walked_too(tmp_path):
    root = _write(tmp_path, {"main.tf": 'module "m" {\n  source = "./a"\n}\n',
                             "override.tf": 'module "m" {\n  source = "./b"\n}\n',
                             "a/x.tf": "", "b/main.tf": 'provider "google" {\n  credentials = "x"\n}\n'})
    findings, tree = PA.preinit_scan(root, product_id=PID, state_bucket=BUCKET, module_target_allowed=_allowed)
    assert len(tree.dirs["m"]) == 2
    assert _codes(findings) == [(PA.POLICY_PROVIDER_ATTRIBUTE_FORBIDDEN, "b/main.tf")]


# ------------------------------------------------------------------------------------------------ duplicate JSON keys
@pytest.mark.parametrize("text", [
    '{"provider": {"google": {"project": "p"}}, "provider": {"google": {"project": "q"}}}',
    '{"module": {"m": {"source": "./m"}, "m": {"source": "./m"}}}',
    '{"module": {"m": {"source": "./m", "source": "./m"}}}',
    '{"locals": {"a": {"b": {"c": 1, "c": 2}}}}',
])
def test_duplicate_json_keys_are_refused_at_every_depth(tmp_path, text):
    root = _write(tmp_path, {"main.tf.json": text, "m/x.tf": ""})
    assert _codes(_scan(root)) == [(PA.POLICY_JSON_DUPLICATE_KEY, "main.tf.json")]


def test_repeated_json_comment_key_passes(tmp_path):
    root = _write(tmp_path, {"main.tf.json": '{"//": "a", "//": "b", "locals": {"//": "c", "//": "d", "x": 1}}'})
    assert _scan(root) == []


# ------------------------------------------------------------------------------------------------ provisioners
@pytest.mark.parametrize("files", [
    {"main.tf": 'resource "terraform_data" "x" {\n  provisioner "local-exec" {\n    command = "true"\n  }\n}\n'},
    {"main.tf": 'removed {\n  from = terraform_data.x\n  lifecycle {\n    destroy = true\n  }\n'
                '  provisioner "local-exec" {\n    when    = destroy\n    command = "true"\n  }\n}\n'},
    {"main.tf.json": {"resource": {"terraform_data": {"x": {"provisioner": [{"local-exec": {"command": "true"}}]}}}}},
    {"main.tf.json": {"removed": [{"from": "terraform_data.x", "provisioner": [{"local-exec": {"command": "t"}}]}]}},
])
def test_provisioner_blocks_are_refused(tmp_path, files):
    assert [f["code"] for f in _scan(_write(tmp_path, files))] == [PA.POLICY_PROVISIONER_FORBIDDEN]


def test_provisioner_as_a_name_elsewhere_passes(tmp_path):
    root = _write(tmp_path, {"main.tf": 'resource "terraform_data" "x" {\n  input = { provisioner = "x" }\n}\n'
                                        'variable "provisioner" {\n  default = 1\n}\n'
                                        'locals {\n  provisioner = 1\n}\n'
                                        'output "o" {\n  value = { provisioner = 1 }\n}\n'})
    assert _scan(root) == []


# ------------------------------------------------------------------------------------------------ remote state in check
def _check(inner):
    return f'check "c" {{\n{inner}  assert {{\n    condition     = true\n    error_message = "x"\n  }}\n}}\n'


def test_remote_state_in_check_blocks_is_checked(tmp_path):
    root = _write(tmp_path / "own", {"main.tf": _check(_remote(BUCKET, f"workloads/{PID}"))})
    assert _scan(root) == []
    root = _write(tmp_path / "other", {"main.tf": _check(_remote("other-bucket", f"workloads/{PID}"))})
    assert _codes(_scan(root)) == [(PA.POLICY_REMOTE_STATE_FORBIDDEN, "main.tf")]
    doc = {"check": {"c": {"data": {"terraform_remote_state": {"r": {"backend": "s3", "config": {"bucket": "b"}}}}}}}
    assert _codes(_scan(_write(tmp_path / "json", {"main.tf.json": doc}))) == [
        (PA.POLICY_REMOTE_STATE_FORBIDDEN, "main.tf.json")]


@pytest.mark.parametrize("config", ['{\n    bucket = "{b}"\n    bucket = "{b}"\n    prefix = "{p}"\n  }',
                                    '{\n    bucket = "{b}\\u0041"\n    prefix = "{p}"\n  }',
                                    '{\n    "bucket" = "{b}"\n    prefix = "{p}"\n    extra = "x"\n  }',
                                    'merge({ bucket = "{b}" }, { prefix = "{p}" })'])
def test_remote_state_config_must_be_this_workloads_plain_literals(tmp_path, config):
    config = config.replace("{b}", BUCKET).replace("{p}", f"workloads/{PID}")
    text = f'data "terraform_remote_state" "r" {{\n  backend = "gcs"\n  config = {config}\n}}\n'
    assert _codes(_scan(_write(tmp_path, {"main.tf": text}))) == [(PA.POLICY_REMOTE_STATE_FORBIDDEN, "main.tf")]


def test_remote_state_quoted_keys_of_own_config_pass(tmp_path):
    text = (f'data "terraform_remote_state" "r" {{\n  backend = "gcs"\n  config = {{\n    "bucket" = "{BUCKET}"\n'
            f'    prefix = "workloads/{PID}"\n  }}\n}}\n')
    assert _scan(_write(tmp_path, {"main.tf": text})) == []


# ------------------------------------------------------------------------------------------------ JSON block arrays
def _nest(value, depth):
    for _ in range(depth):
        value = [value]
    return value


K8S_EXEC = {"alias": "h", "exec": {"api_version": "v1", "command": "true"}}


@pytest.mark.parametrize("depth", [2, 3, 5])
def test_json_blocks_given_as_nested_arrays_are_read(tmp_path, depth):
    """The engine reads an array nested in an array as the same block list; every block rule sees those blocks."""
    cases = {
        "provider": ({"provider": {"kubernetes": _nest(K8S_EXEC, depth)}}, PA.POLICY_PROVIDER_ATTRIBUTE_FORBIDDEN),
        "provider_kind": ({"provider": _nest({"kubernetes": K8S_EXEC}, depth)}, PA.POLICY_PROVIDER_ATTRIBUTE_FORBIDDEN),
        "remote_state": ({"data": {"terraform_remote_state": {"r": _nest(
            {"backend": "s3", "config": {"bucket": "b"}}, depth)}}}, PA.POLICY_REMOTE_STATE_FORBIDDEN),
        "check": ({"check": {"c": _nest({"data": _nest({"terraform_remote_state": {"r": {
            "backend": "s3", "config": {"bucket": "b"}}}}, depth)}, depth)}}, PA.POLICY_REMOTE_STATE_FORBIDDEN),
        "provisioner": ({"resource": {"terraform_data": {"x": _nest({"provisioner": [{"local-exec": {
            "command": "true"}}]}, depth)}}}, PA.POLICY_PROVISIONER_FORBIDDEN),
        "removed": ({"removed": _nest({"from": "terraform_data.x", "provisioner": [{"local-exec": {
            "command": "true"}}]}, depth)}, PA.POLICY_PROVISIONER_FORBIDDEN),
        "module": ({"module": {"m": _nest({"source": "git::https://example.com/x.git"}, depth)}},
                   PA.POLICY_MODULE_SOURCE_NOT_LOCAL),
        "module_kind": ({"module": _nest({"m": {"source": "./${local.d}"}}, depth)}, PA.POLICY_MODULE_SOURCE_NOT_LITERAL),
        "required_providers": ({"terraform": _nest({"required_providers": _nest({"kubernetes": {
            "source": "example/other"}}, depth)}, depth), "provider": {"kubernetes": {"host": "x"}}},
            PA.POLICY_PROVIDER_ATTRIBUTE_FORBIDDEN),
        "backend": ({"terraform": _nest({"backend": {"local": {}}}, depth)}, PA.POLICY_BACKEND_NOT_PLATFORM),
    }
    for name, (doc, code) in cases.items():
        root = _write(tmp_path / name, {"main.tf.json": doc})
        assert code in [f["code"] for f in _scan(root)], name


def test_json_nested_module_call_is_walked(tmp_path):
    root = _write(tmp_path, {"main.tf.json": {"module": {"m": [[{"source": "./m"}]]}},
                             "m/main.tf": 'provider "google" {\n  credentials = "x"\n}\n'})
    assert _codes(_scan(root)) == [(PA.POLICY_PROVIDER_ATTRIBUTE_FORBIDDEN, "m/main.tf")]


def test_single_level_json_blocks_read_unchanged(tmp_path):
    assert PA._entries({"a": 1}) == [{"a": 1}] and PA._entries([{"a": 1}, {"b": 2}]) == [{"a": 1}, {"b": 2}]
    assert PA._entries([[{"a": 1}], [[{"b": 2}]], 3, "x"]) == [{"a": 1}, {"b": 2}]
    assert PA._entries("x") == [] and PA._entries(None) == []
    good = {"terraform": [{"required_providers": [{"google": {"source": "hashicorp/google", "version": ">= 6.0"}}]}],
            "provider": [{"google": [{"project": "p"}]}], "module": {"m": [{"source": "./m"}]},
            "resource": {"terraform_data": {"x": [{"input": {"provisioner": "x"}}]}}}
    root = _write(tmp_path, {"main.tf.json": good, "m/x.tf": ""})
    assert _scan(root) == []


@pytest.mark.parametrize("text", ["[" * 2000 + "]" * 2000, '{"locals": ' + '{"a": ' * 100000 + "1" + "}" * 100001,
                                  '[{"locals": {"a": 1}}]', "\ufeff{}", "{not json"])
def test_json_the_platform_cannot_read_is_not_checkable(tmp_path, text):
    """No engine verdict exists for JSON syntax: a JSON file the platform's reader cannot read as one object (too
    deep, an array document, a byte-order mark, broken) is refused as not checkable, never as proven broken."""
    root = _write(tmp_path, {"main.tf.json": text})
    assert _codes(_scan(root)) == [(PA.POLICY_SOURCE_NOT_CHECKABLE, "main.tf.json")]
