"""How the Terraform runner's pre-init policy reads a source file (mcp-servers/terraform/provider_allowlist.read_source).

Rules pinned here: the file-name and size limits, the exact text (no newline translation), the code-point contract,
the token rules that hold each reader terminal to the engine lexer's rule for the same text (heredoc closing lines,
quoted character runs, escaped interpolations, block labels), the plain-literal rule for values a policy rule reads
(single values and object values), the same rules for the root's variables files, and the Do No Harm side: every
platform-written file (golden modules and renders, bundles, typed-intent renders, committed fixture trees) reads with
no finding. Pure tests over files on disk; no engine is run.
"""
import hermetic_guard  # noqa: F401  (first import)

import json
import os
import shutil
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
NOT_CHECKABLE = PA.POLICY_SOURCE_NOT_CHECKABLE


def _allowed(target):
    parts = tuple(target.split("/"))
    if parts[0] != "..":
        return target != "."
    return parts[:2] == ("..", "modules") and len(parts) > 2


def _write(root, files):
    for rel, content in files.items():
        path = os.path.join(str(root), *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        data = content if isinstance(content, bytes) else (
            content if isinstance(content, str) else json.dumps(content)).encode("utf-8")
        with open(path, "wb") as fh:
            fh.write(data)
    return str(root)


def _scan(root, allowed=_allowed, bucket=BUCKET):
    return PA.preinit_policy_findings(str(root), product_id=PID, state_bucket=bucket, module_target_allowed=allowed)


def _codes(findings):
    return sorted((f["code"], f["file"]) for f in findings)


def _read_text(tmp_path, text, name="main.tf"):
    root = _write(tmp_path, {name: text})
    return PA.read_source(os.path.join(root, name), name, name)


# ------------------------------------------------------------------------------------------------ heredoc closing line
HEREDOC_TWO = ('locals {\n  a = <<EOT\none\nEOT{close}\n}}\nprovider "google" {{\n  project = "p"\n}}\n'
               'locals {{\n  b = <<EOT\ntwo\nEOT\n}}\n')


@pytest.mark.parametrize("close", [" ", "\t", " ", "  \t"])
def test_heredoc_closing_line_follows_the_engine_rule(tmp_path, close):
    """A line the engine's TrimSpace reads as the marker must be a closing line for the platform's reader too."""
    text = HEREDOC_TWO.replace("{close}", close).replace("{{", "{").replace("}}", "}")
    src = _read_text(tmp_path, text)
    assert [f["code"] for f in src.findings] == [NOT_CHECKABLE]
    assert "heredoc" in src.findings[0]["detail"]


def test_trimmed_heredoc_closing_line_follows_the_engine_rule(tmp_path):
    text = 'locals {\n  a = <<-EOT\n  one\n  EOT \n}\nlocals {\n  b = <<-EOT\n  two\n  EOT\n}\n'
    assert [f["code"] for f in _read_text(tmp_path, text).findings] == [NOT_CHECKABLE]


def test_heredoc_closing_line_led_by_characters_the_engine_does_not_trim(tmp_path):
    """Leading characters must be in the engine's whitespace set (control characters are refused first)."""
    text = 'locals {\n  a = <<EOT\none\n\x1cEOT\n}\n'
    src = _read_text(tmp_path, text)
    assert [f["code"] for f in src.findings] == [NOT_CHECKABLE]


@pytest.mark.parametrize("text", [
    'locals {\n  a = <<EOT\none\nEOT\n}\n',
    'locals {\n  a = <<-EOT\n    one\n    EOT\n}\n',
    'locals {\n  a = <<EOT\none\nEOT\n  b = <<EOT\ntwo\nEOT\n}\n',
    'locals {\n  a = <<EOT\none ${var.x}\nEOT\n}\n',
    'locals {\n  a = <<EOT\none\n EOT\n}\n',
    'locals {\n  y = trimspace(<<EOT\nhello\nEOT\n  )\n}\n',
])
def test_heredocs_the_two_readers_end_alike_pass(tmp_path, text):
    assert _read_text(tmp_path, text).findings == []


def test_go_whitespace_set_is_exact():
    assert set(PA.GO_SPACE) == {"\t", "\n", "\v", "\f", "\r", " ", "\u0085", " ", " ", " ", " ",
                                " ", " ", "　"} | {chr(c) for c in range(0x2000, 0x200B)}


# ------------------------------------------------------------------------------------------------ quoted strings
@pytest.mark.parametrize("value", ['"a\nb"', '"%{if true}x%{endif}"', '"a%{ for x in [] }b%{ endfor }"'])
def test_quoted_character_run_rule(tmp_path, value):
    """A quoted character run holds no raw line break and no unescaped template directive."""
    assert [f["code"] for f in _read_text(tmp_path, f"locals {{\n  a = {value}\n}}\n").findings] == [NOT_CHECKABLE]


@pytest.mark.parametrize("value", ['"%%{x}"', '"$${x}"', '"a$${a\\"b}c"', '"$${$${x}}"', '"$${%%{x}}"',
                                   '"$$${x}"', '"%%%{x}"', '"a ${var.x} b"', '"100%"', '"$"', '"a\\\\b"'])
def test_escaped_templates_on_one_line_pass(tmp_path, value):
    assert _read_text(tmp_path, f"locals {{\n  a = {value}\n}}\n").findings == []


@pytest.mark.parametrize("value", ['"$${x\ny}"', '"$${a"b}"', '"$${a\\\\"b}"', '"$${${x}}"', '"$${%{x}}"'])
def test_escaped_interpolation_rule(tmp_path, value):
    """An escaped interpolation holds no raw line break, no unescaped quote, and after its leading `$${` no unescaped
    `${` or `%{`."""
    src = _read_text(tmp_path, f'locals {{\n  a = {value}\n  b = "}}"\n}}\n')
    assert NOT_CHECKABLE in [f["code"] for f in src.findings], value


@pytest.mark.parametrize("text,opener", [("abc", None), ("a$${b", None), ("a%%{b", None), ("a${b", "${"),
                                         ("a%{b", "%{"), ('a"b', '"'), ('a\\"b', None), ('a\\\\"b', '"'),
                                         ("$$${", None), ("%%%{", None), ("$$$${", None), ("a\\${b", None)])
def test_template_scan_resolves_escapes_left_to_right(text, opener):
    assert PA.template_opener(text) == opener


def test_generator_escape_output_passes(tmp_path):
    from shared.iac_intent import escape_template, hcl_string_literal
    for raw in ("${a}", "%{if x}", 'say "hi"', "${a\"b}", "a$${b}", "%%{c", "50% off ${x} and %{y}"):
        assert _read_text(tmp_path / "h", f"locals {{\n  a = {hcl_string_literal(raw)}\n}}\n").findings == [], raw
    for raw in ("${a}", "%{if x}", 'say "hi"', "${a\"b}", "a$${b", "%%{c", "50% off ${x} and %{y}"):
        doc = {"locals": {"a": escape_template(raw)}}
        assert _read_text(tmp_path / "j", json.dumps(doc), name="x.tf.json").findings == [], raw


def test_block_label_is_a_plain_literal(tmp_path):
    for label in ('"terraform_remote\\u005fstate"', '"a$${b}"', '"a%b"'):
        src = _read_text(tmp_path, f'data {label} "r" {{\n}}\n')
        assert [f["code"] for f in src.findings] == [NOT_CHECKABLE], label


# ------------------------------------------------------------------------------------------------ code points
REFUSED = [0x00, 0x01, 0x08, 0x0B, 0x0C, 0x0E, 0x1C, 0x1F, 0x7F, 0x80, 0x85, 0x9F, 0x2028, 0x2029]


@pytest.mark.parametrize("cp", REFUSED, ids=lambda c: f"U+{c:04X}")
def test_code_point_contract(tmp_path, cp):
    src = _read_text(tmp_path, f'locals {{\n  a = "x"\n}}\n# {chr(cp)}\n')
    assert [f["code"] for f in src.findings] == [NOT_CHECKABLE]
    assert f"U+{cp:04X}" in src.findings[0]["detail"] and "line 4" in src.findings[0]["detail"]


@pytest.mark.parametrize("text", ['locals {\r  a = "x"\r}\r', 'locals {\n  a = "x"\r}\n',
                                  'locals {\n  a = "x"\n}\n﻿', '﻿﻿locals {\n}\n'])
def test_lone_cr_and_inner_bom_are_refused(tmp_path, text):
    assert [f["code"] for f in _read_text(tmp_path, text).findings] == [NOT_CHECKABLE]


@pytest.mark.parametrize("text", ['﻿locals {\n  a = "x"\n}\n', 'locals {\r\n  a = "x"\r\n}\r\n',
                                  'locals {\n\ta = "x"\n}\n', 'locals {\n  a = "x"\n}\n# final comment',
                                  'locals {\r\n  a = <<EOT\r\none\r\nEOT\r\n}\r\n'])
def test_one_leading_bom_tab_lf_and_crlf_pass(tmp_path, text):
    assert _read_text(tmp_path, text).findings == []


def test_text_is_read_exactly_and_the_engine_parser_gets_the_original(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(PA, "_opentofu_parse_errors", lambda text, name, _bin: seen.append(text) or [])
    original = 'locals {\r\n  x = (\r\n    var.a\r\n    ? "one"\r\n    : "two"\r\n  )\r\n}\r\n'
    src = _read_text(tmp_path, original)
    assert [f["code"] for f in src.findings] == [NOT_CHECKABLE]
    assert seen == [original]


def test_invalid_utf8_is_not_checkable(tmp_path):
    assert [f["code"] for f in _read_text(tmp_path, b'locals {\n  a = "\xff"\n}\n').findings] == [NOT_CHECKABLE]


# ------------------------------------------------------------------------------------------------ names and sizes
@pytest.mark.parametrize("name", ["ma\nin.tf", "main tf.tf", "mäin.tf", "a$b.tf", "x:y.tf.json"])
def test_file_name_rule(tmp_path, name):
    root = _write(tmp_path, {name: 'locals {\n  a = "x"\n}\n'})
    assert [f["code"] for f in _scan(root)] == [PA.POLICY_SOURCE_NAME_NOT_ALLOWED]


def test_names_outside_the_suffix_table_are_not_read(tmp_path):
    root = _write(tmp_path, {"notes.txt": "\x00", "app.py": "x\x01", "main.tf": 'locals {\n  a = "x"\n}\n'})
    assert _scan(root) == []
    assert not PA.source_name_allowed("main.tf.bak") and PA.source_name_allowed("terraform.tfvars")


def test_file_size_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(PA, "SOURCE_FILE_MAX_BYTES", 64)
    root = _write(tmp_path, {"main.tf": "locals {\n" + '  a = "x"\n' * 20 + "}\n", "app.bin": b"\x00" * 4096})
    assert _codes(_scan(root)) == [(PA.POLICY_SOURCE_TOO_LARGE, "main.tf")]


def test_workspace_size_limit_counts_source_files_only(tmp_path, monkeypatch):
    monkeypatch.setattr(PA, "SOURCE_WORKSPACE_MAX_BYTES", 100)
    small = 'locals {\n  a = "x"\n}\n'
    root = _write(tmp_path / "ok", {"main.tf": small, "big.bin": b"\x00" * 4096, "README.md": "x" * 4096})
    assert _scan(root) == []
    root = _write(tmp_path / "big", {f"f{i}.tf": small for i in range(8)})
    assert PA.POLICY_SOURCE_TOO_LARGE in [f["code"] for f in _scan(root)]


# ------------------------------------------------------------------------------------------------ plain-literal rule
def _expr(text):
    body = PA._hcl_body(hcl2.parses(f"a = {text}\n"))
    return PA._hcl_attribute(body, "a")


@pytest.mark.parametrize("text,value", [('"abc"', "abc"), ('"./m"', "./m"), ('">= 6.0.0, < 7.0.0"', ">= 6.0.0, < 7.0.0"),
                                        ('"a\\\\b"', None), ('"a$b"', None), ('"a%b"', None), ('"${x}"', None),
                                        ('"$${x}"', None), ('"x\\u0041"', None), ('("a")', None), ("1", None),
                                        ('""', None)])
def test_plain_literal_rule(text, value):
    assert PA.plain_literal(_expr(text)) == value


def test_json_plain_literal_rule():
    assert PA.json_plain_literal("hashicorp/google") == "hashicorp/google"
    assert PA.json_plain_literal("./${x}") is None and PA.json_plain_literal("a%b") is None
    assert PA.json_plain_literal(1) is None


VERSIONS_TF = ('terraform {\n  required_providers {\n'
               '    google = {\n      source  = "hashicorp/google"\n      version = "{v}"\n    }\n'
               '  }\n}\n')


@pytest.mark.parametrize("version", [">= 5.0.0", "~> 6.0", ">= 2.20.0", ">= 6.0.0, < 7.0.0", ">= 5.0"])
def test_required_providers_object_form_passes(tmp_path, version):
    assert _scan(_write(tmp_path, {"versions.tf": VERSIONS_TF.replace("{v}", version)})) == []


def test_required_providers_shorthand_and_aliases_pass(tmp_path):
    text = ('terraform {\n  required_providers {\n    google = "~> 6.0"\n'
            '    google-beta = {\n      source = "hashicorp/google-beta"\n'
            '      configuration_aliases = [google-beta.west]\n    }\n  }\n}\n')
    assert _scan(_write(tmp_path, {"versions.tf": text})) == []


@pytest.mark.parametrize("entry", ['{ source = "hashicorp/${var.p}" }', '{ source = { a = 1 } }',
                                   '{ source = "hashicorp/google", source = "hashicorp/random" }',
                                   '{ source = "hashicorp/google", version = "${var.v}" }', 'var.x',
                                   '"~> ${var.v}"'])
def test_required_providers_values_must_be_plain(tmp_path, entry):
    text = f'terraform {{\n  required_providers {{\n    google = {entry}\n  }}\n}}\n'
    assert NOT_CHECKABLE in [f["code"] for f in _scan(_write(tmp_path, {"versions.tf": text}))], entry


def test_required_providers_json_values_must_be_plain(tmp_path):
    good = {"terraform": {"required_providers": {"google": {"source": "hashicorp/google", "version": ">= 6.0.0"}}}}
    assert _scan(_write(tmp_path / "g", {"v.tf.json": good})) == []
    bad = {"terraform": {"required_providers": {"google": {"source": "hashicorp/${var.p}"}}}}
    assert NOT_CHECKABLE in [f["code"] for f in _scan(_write(tmp_path / "b", {"v.tf.json": bad}))]


# ------------------------------------------------------------------------------------------------ variables files
def test_variables_files_get_the_same_rules(tmp_path):
    text = ('a = <<EOT\none\nEOT \nproject_id = "x"\nb = <<EOT\ntwo\nEOT\n')
    root = _write(tmp_path / "hd", {"terraform.tfvars": text})
    assert _codes(_scan(root)) == [(NOT_CHECKABLE, "terraform.tfvars")]
    root = _write(tmp_path / "cp", {"x.auto.tfvars": 'a = "x"\r'})
    assert _codes(_scan(root)) == [(NOT_CHECKABLE, "x.auto.tfvars")]
    root = _write(tmp_path / "dup", {"terraform.tfvars.json": '{"a": 1, "a": 2}'})
    assert _codes(_scan(root)) == [(PA.POLICY_JSON_DUPLICATE_KEY, "terraform.tfvars.json")]
    root = _write(tmp_path / "esc", {"terraform.tfvars": 'a = "$${x\ny}"\nb = "}"\n'})
    assert _codes(_scan(root)) == [(NOT_CHECKABLE, "terraform.tfvars")]


def test_plain_variables_files_pass(tmp_path):
    root = _write(tmp_path, {"terraform.tfvars": 'project_id = "p"\nregion = "us-central1"\nx = <<EOT\nok\nEOT\n',
                             "a.auto.tfvars": "﻿n = 1\r\n", "terraform.tfvars.json": '﻿{"a": "b"}',
                             "b.auto.tfvars.json": '{"c": {"d": 1}}'})
    assert _scan(root) == []


def test_variables_files_in_module_directories_are_not_read(tmp_path):
    root = _write(tmp_path, {"main.tf": 'module "m" {\n  source = "./m"\n}\n', "m/terraform.tfvars": "a = \x00"})
    assert _scan(root) == []


# ------------------------------------------------------------------------------------------------ Do No Harm
def _layout(tmp_path, files, root_rel="ws"):
    """The deploy workspace layout: golden modules under ws/infra/modules, and <trace>/modules -> ws/infra/modules."""
    trace = tmp_path / "trace"
    ws = trace / root_rel
    _write(ws, files)
    shutil.copytree(os.path.join(REPO_ROOT, "infra", "modules"), str(ws / "infra" / "modules"), dirs_exist_ok=True)
    os.symlink(str(ws / "infra" / "modules"), str(trace / "modules"))
    return str(ws)


def test_example_fixture_tree_passes(tmp_path):
    fix = os.path.join(REPO_ROOT, "tests", "fixtures", "ex04_1115b")
    files = {n: open(os.path.join(fix, n), encoding="utf-8", newline="").read() for n in os.listdir(fix)
             if PA.source_name_allowed(n)}
    assert "main.tf" in files and "custom.tf.json" in files
    assert _scan(_layout(tmp_path, files)) == []


def test_typed_intent_render_passes(tmp_path):
    sys.path.insert(0, os.path.dirname(__file__))
    from test_gke_wi_intent_network import _ctx, _fix
    from shared import iac_intent as II
    res = II.validate_intent(json.loads(_fix("iac_intent.json")), ctx=_ctx())
    rendered = II.render_intent(res.validated).files
    assert II.RENDER_PATH in rendered
    root = _layout(tmp_path, {os.path.basename(k): v for k, v in rendered.items()})
    assert {os.path.basename(k) for k in rendered} <= {n for n, _p in PA.configuration_files(root)}
    assert _scan(root) == []


def test_bundles_pass(tmp_path):
    from shared.builtin_bundles_payload import list_builtin_bundles
    bundles = list_builtin_bundles()
    assert bundles
    for bundle in bundles:
        ws = _layout(tmp_path / bundle.bundle_id, {f"infra/bundles/{bundle.bundle_id}/{n}": t
                                                   for n, t in bundle.hcl_files.items()})
        root = os.path.join(ws, "infra", "bundles", bundle.bundle_id)
        assert _scan(root, allowed=lambda t: True) == [], bundle.bundle_id


def test_module_inspector_fixtures_pass(tmp_path):
    fix = os.path.join(REPO_ROOT, "tests", "fixtures", "cc_module_inspector")
    for name in sorted(os.listdir(fix)):
        src = PA.read_source(os.path.join(fix, name), name, name)
        assert src.findings == [], name


def test_platform_files_sit_far_below_the_size_limits():
    largest, total = 0, 0
    for base in (os.path.join(REPO_ROOT, "infra"), os.path.join(REPO_ROOT, "tests", "fixtures")):
        for dirpath, _dirs, names in os.walk(base):
            for n in names:
                if n.endswith(PA.SOURCE_SUFFIXES):
                    size = os.path.getsize(os.path.join(dirpath, n))
                    largest, total = max(largest, size), total + size
    assert largest * 10 < PA.SOURCE_FILE_MAX_BYTES and total * 4 < PA.SOURCE_WORKSPACE_MAX_BYTES
