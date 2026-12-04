"""The providers OpenTofu may install for a workload (FD-4AQ W1b, finding AQ-X1a; proposed owner row AQ-6).

This module is the terraform server's single allow-list source. Everything below derives from
PLATFORM_PROVIDER_SOURCES x PROVIDER_REGISTRIES:
  * service.py `_ensure_provider_mirror`: the CLI config (`cli_config`) and the verified mirror's pre-cache
    (MIRROR_PROVIDER_VERSIONS);
  * service.py FD-4AW-b apply content policy (APPLY_PLATFORM_PROVIDER_SOURCES / APPLY_PROVIDER_REGISTRIES /
    APPLY_ALLOWED_PROVIDERS are these objects);
  * validate_service.py (VALIDATE_PROVIDERS / REGISTRIES and its mirror-only CLI config, `cli_config(registry=False)`).
The gateway (a separate deployable) keeps an exact copy in developer_agent/validators/policy_tables.py; tests pin it
equal to this module.

Install rule (`cli_config`): both installation methods carry the same exact `include` list, so OpenTofu (and
Terraform) can install exactly these 8 provider addresses and nothing else. Any other provider, from any registry or
namespace, matches no installation method and `tofu init` fails ("not found in any of the search locations"); the
plugin cache does not bypass this (OpenTofu queries the installation methods even for a locked, cached provider;
checked with tofu 1.9.0). OpenTofu's built-in `terraform` provider is never installed.
  * filesystem_mirror: the platform's verified copies (FD-4BQ: only checksum-verified zips are unpacked there).
  * direct, limited to the same 8 addresses: the official registries (OpenTofu checks each package against the
    registry's published checksums). It stays because `tofu init -upgrade` merges the versions of every matching
    method and selects the newest allowed one; without it every workload would silently move to the mirror's pinned
    versions (google 6.35.0, kubernetes 2.36.0, random 3.7.1) from the newer versions the registry serves (the eval
    oracle mirror, resolved from the registry, holds google 6.50.0, kubernetes 3.3.0, random 3.9.1; see the FD-4AQ W1b
    report). Dropping it is an owner decision.

Typed failure (`disallowed_providers`): when `init` fails, the configuration's provider requirements are read with
python-hcl2 (a real parser) and Terraform's own rules, and every required provider address outside the allow-list is
named (error class PROVIDER_NOT_ALLOWED). The rules: each `required_providers` entry is required (its `source`, else
the implied `hashicorp/<local name>`); each provider local name used by a `provider` block, a resource / data block
(the `provider` meta-argument, else the type label's prefix before the first `_`), a `check` block's nested data
block, an `import` block's `provider`, or a module call's `providers` map maps to that module's `required_providers`
entry, else to `hashicorp/<local name>`. Modules: the root, every local module call (`./` / `../` sources, followed
recursively) and every directory in OpenTofu's own module manifest (`.terraform/modules/modules.json`, written by
`init` before it installs providers, so remote modules count too). Files: `*.tf`, `*.tf.json`, `*.tofu`, `*.tofu.json`.
State (`state_disallowed_providers`): a provider needed only by resources recorded in state is read from
`tofu state pull` JSON (`resources[].provider`), so a state-only provider is typed too (an operator `state rm`s it).
The classification runs only after `init` has already failed, so it never blocks a configuration OpenTofu accepts.
"""
from __future__ import annotations

import json
import logging
import os
import posixpath
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Set, Tuple

logger = logging.getLogger("mcp-terraform-provider-allowlist")

# Exact {local name: source}; the validate service's pinned set (Q-S5 utility set, owner) and FD-4AW-a's table.
PLATFORM_PROVIDER_SOURCES = {
    "google": "hashicorp/google",
    "google-beta": "hashicorp/google-beta",
    "kubernetes": "hashicorp/kubernetes",
    "random": "hashicorp/random",
}
# The two registry hosts a short `hashicorp/<type>` source resolves to (OpenTofu / Terraform 1.5.7).
PROVIDER_REGISTRIES = ("registry.opentofu.org", "registry.terraform.io")
BUILTIN_PROVIDER = "terraform.io/builtin/terraform"   # terraform_data / terraform_remote_state; never installed
INSTALLABLE_PROVIDERS = tuple(f"{reg}/{src}" for reg in PROVIDER_REGISTRIES
                              for src in PLATFORM_PROVIDER_SOURCES.values())
# Versions the server pre-caches into its verified mirror (FD-4BQ), per provider type.
MIRROR_PROVIDER_VERSIONS = {
    "google": ("6.35.0", "5.44.0"),
    "google-beta": ("6.35.0", "5.44.0"),
    "kubernetes": ("2.36.0", "2.35.0"),
    "random": ("3.7.1", "3.6.3"),
}
ERROR_PROVIDER_NOT_ALLOWED = "PROVIDER_NOT_ALLOWED"


def cli_config(mirror_dir: str, registry: bool = True) -> str:
    """The exact CLI config of the terraform server's tofu/terraform runs (see the module docstring). `registry=False`
    is the validate service's mirror-only form (no provider egress at all; same include list)."""
    include = "    include = [\n" + ",\n".join(f"      {json.dumps(a)}" for a in INSTALLABLE_PROVIDERS) + "\n    ]\n"
    text = "provider_installation {\n  filesystem_mirror {\n    path = " + json.dumps(mirror_dir) + "\n" + include + "  }\n"
    if registry:
        text += "  direct {\n" + include + "  }\n"
    return text + "}\n"


# ----------------------------------------------------------------------------------------------- classification
_HCL2_KEYWORD_RENDERING = {"None": "null", "True": "true", "False": "false"}   # python-hcl2 renders these keywords
_LOCAL_SOURCE_PREFIXES = ("./", "../")   # Terraform's local-path module source rule (exact prefixes)
_MODULE_MANIFEST = (".terraform", "modules", "modules.json")
_NAME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-_")
# OpenTofu loads `*.tf` / `*.tf.json` and (1.8+) `*.tofu` / `*.tofu.json`; a `.tofu` file shadows the same-named `.tf`
# file. Reading both is a superset, which is right for naming providers after init already failed.
_HCL_SUFFIXES = (".tf", ".tofu")
_JSON_SUFFIXES = (".tf.json", ".tofu.json")


def _entries(value: Any) -> List[Dict[str, Any]]:
    """The block bodies of a block-kind value, in order. The platform's reader renders a block kind as a list of dicts;
    Terraform JSON gives one object, or an array of them, and the engine reads an array nested in an array (at any
    depth) as the same block list, so nested arrays are flattened at every depth. Anything else holds no block."""
    out: List[Dict[str, Any]] = []
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            out.append(item)
        elif isinstance(item, list):
            stack.extend(reversed(item))
    return out


def _local_name(value: Any) -> Optional[str]:
    """The provider local name of a reference (`google`, `google.west`, `${google.west}`), or None when the value is
    not a plain reference."""
    if not isinstance(value, str):
        return None
    ref = value[2:-1] if value.startswith("${") and value.endswith("}") else value
    name = ref.split(".", 1)[0]
    name = _HCL2_KEYWORD_RENDERING.get(name, name)
    if not name or not name[0].isalpha() or not set(name) <= _NAME_CHARS:
        return None
    return name


def normalize_source(source: Any, default_registry: str) -> Optional[str]:
    """Fully qualified, lower-case provider address of a `source` string (provider addresses are case-insensitive;
    a two-part source gets the engine's default registry host). None for a value that is not a provider address."""
    if not isinstance(source, str):
        return None
    parts = source.strip().lower().split("/")
    if len(parts) == 2:
        parts = [default_registry] + parts
    if len(parts) != 3 or not all(parts):
        return None
    return "/".join(parts)


def is_allowed(address: str) -> bool:
    if address == BUILTIN_PROVIDER:
        return True
    host, _, rest = address.partition("/")
    return host in PROVIDER_REGISTRIES and rest in PLATFORM_PROVIDER_SOURCES.values()


def _load_module_files(module_dir: str) -> List[Dict[str, Any]]:
    """Parsed `*.tf` / `*.tf.json` / `*.tofu` / `*.tofu.json` files of one module directory (not recursive, like
    OpenTofu). A file the parser cannot read is skipped: OpenTofu reports it itself."""
    docs: List[Dict[str, Any]] = []
    try:
        names = sorted(os.listdir(module_dir))
    except OSError:
        return docs
    for name in names:
        path = os.path.join(module_dir, name)
        if not os.path.isfile(path):
            continue
        try:
            if name.endswith(_JSON_SUFFIXES):
                with open(path, "r", encoding="utf-8") as fh:
                    doc = json.load(fh)
            elif name.endswith(_HCL_SUFFIXES):
                import hcl2  # python-hcl2==7.3.1 (requirements.txt)
                with open(path, "r", encoding="utf-8") as fh:
                    doc = hcl2.load(fh)
            else:
                continue
        except Exception as e:  # noqa: BLE001 - unparseable: OpenTofu names it in its own error
            logger.debug(f"provider allow-list: {path} not parsed ({type(e).__name__})")
            continue
        if isinstance(doc, dict):
            docs.append(doc)
    return docs


def _typed_blocks(value: Any) -> Iterator[Tuple[str, Dict[str, Any]]]:
    """(type label, body) of every `resource` / `data` block in a parsed block-kind value."""
    for entry in _entries(value):
        for rtype, by_name in entry.items():
            if rtype.startswith("__"):
                continue
            for named in _entries(by_name):
                for name, body in named.items():
                    if name.startswith("__"):
                        continue
                    yield from ((rtype, b) for b in _entries(body))


def _module_requirements(docs: List[Dict[str, Any]], default_registry: str) -> Tuple[Set[str], List[str]]:
    """(required provider addresses, local module sources) of one module (Terraform's rules, module docstring)."""
    declared: Dict[str, Optional[str]] = {}
    used: Set[str] = set()
    sources: List[str] = []
    for doc in docs:
        for tf in _entries(doc.get("terraform")):
            for rp in _entries(tf.get("required_providers")):
                for local, spec in rp.items():
                    if local.startswith("__"):
                        continue
                    src = spec.get("source") if isinstance(spec, dict) else None
                    declared[local] = normalize_source(src, default_registry) if src is not None else None
        for prov in _entries(doc.get("provider")):
            used.update(k for k in prov if not k.startswith("__"))
        blocks = [*_typed_blocks(doc.get("resource")), *_typed_blocks(doc.get("data"))]
        for check in _entries(doc.get("check")):
            for name, body in check.items():
                if not name.startswith("__"):
                    for inner in _entries(body):
                        blocks.extend(_typed_blocks(inner.get("data")))
        for rtype, body in blocks:
            used.add(_local_name(body.get("provider")) or rtype.split("_", 1)[0])
        for imp in _entries(doc.get("import")):
            name = _local_name(imp.get("provider"))
            if name:
                used.add(name)
        for entry in _entries(doc.get("module")):
            for call_name, call in entry.items():
                if call_name.startswith("__"):
                    continue
                for body in _entries(call):
                    passed = body.get("providers")
                    for target in (passed.values() if isinstance(passed, dict) else ()):
                        name = _local_name(target)
                        if name:
                            used.add(name)
                    src = body.get("source")
                    if isinstance(src, str) and src.startswith(_LOCAL_SOURCE_PREFIXES):
                        sources.append(src)
    addresses: Set[str] = set()
    for local in set(declared) | used:
        address = declared.get(local)
        if address is None:
            address = BUILTIN_PROVIDER if local == "terraform" else f"{default_registry}/hashicorp/{local}"
        addresses.add(address)
    return addresses, sources


def _manifest_dirs(root_dir: str) -> Iterator[str]:
    path = os.path.join(root_dir, *_MODULE_MANIFEST)
    try:
        with open(path, "r", encoding="utf-8") as fh:
            manifest = json.load(fh)
    except (OSError, ValueError):
        return
    for mod in _entries((manifest or {}).get("Modules") if isinstance(manifest, dict) else None):
        rel = mod.get("Dir")
        if isinstance(rel, str) and rel:
            yield os.path.normpath(os.path.join(root_dir, rel))


def required_providers(root_dir: str, default_registry: str = PROVIDER_REGISTRIES[0]) -> Set[str]:
    """Every provider address the configuration rooted at `root_dir` requires (module docstring)."""
    pending: List[str] = [os.path.normpath(root_dir), *_manifest_dirs(root_dir)]
    seen: Set[str] = set()
    out: Set[str] = set()
    while pending:
        module_dir = pending.pop()
        real = os.path.realpath(module_dir)
        if real in seen or not os.path.isdir(module_dir):
            continue
        seen.add(real)
        addresses, sources = _module_requirements(_load_module_files(module_dir), default_registry)
        out |= addresses
        pending.extend(os.path.normpath(os.path.join(module_dir, *posixpath.normpath(s).split("/"))) for s in sources)
    return out


def disallowed_providers(root_dir: str, default_registry: str = PROVIDER_REGISTRIES[0]) -> List[str]:
    """Sorted provider addresses the configuration requires that OpenTofu may not install ([] when none)."""
    return sorted(a for a in required_providers(root_dir, default_registry) if not is_allowed(a))


def state_disallowed_providers(state_json: str) -> List[str]:
    """Sorted provider addresses outside the allow-list recorded in a `tofu state pull` document (JSON keys only:
    `resources[].provider`, an absolute provider configuration address `[module.<name>.]provider["<address>"][.<alias>]`
    whose bracketed part is a JSON string). Unreadable JSON or an unexpected shape -> [] (the untyped failure stands)."""
    try:
        doc = json.loads(state_json)
    except ValueError:
        return []
    bad: Set[str] = set()
    for res in _entries(doc.get("resources") if isinstance(doc, dict) else None):
        config = res.get("provider")
        if not isinstance(config, str):
            continue
        _, marker, rest = config.partition("provider[")
        quoted, close, _alias = rest.partition("]")
        if not marker or not close:
            continue
        try:
            address = json.loads(quoted)
        except ValueError:
            continue
        norm = normalize_source(address, PROVIDER_REGISTRIES[0]) if isinstance(address, str) else None
        if norm and not is_allowed(norm):
            bad.add(norm)
    return sorted(bad)


def not_allowed_message(addresses: Iterable[str], state_addresses: Iterable[str] = ()) -> str:
    """The typed sentence. `addresses`: required by the configuration; `state_addresses`: recorded only in state."""
    config, state = list(addresses), list(state_addresses)
    parts = [f"{ERROR_PROVIDER_NOT_ALLOWED}:"]
    if config:
        parts.append(f"this workload's Terraform requires {', '.join(config)}, which the platform does not install.")
    if state:
        parts.append(f"This workload's Terraform state records resources of {', '.join(state)}, which the platform "
                     "does not install (recorded in state; an operator removes those resources with `state rm`).")
    parts.append(f"OpenTofu may install only these providers: {', '.join(sorted(PLATFORM_PROVIDER_SOURCES.values()))} "
                 "(from the platform's verified copies or the official registry).")
    if config:
        parts.append("Remove the resources, data sources and provider blocks of that provider.")
    return " ".join(parts)


# ----------------------------------------------------------------------------------------------- pre-init policy
# FD-7L Phase 2b (plan docs/planning/fd-7l-per-workload-runner-identity-plan.md rev 3, section 2.5; owner OQ-32):
# before the first `tofu init` of every plan / apply / drift / unlock run, the workload Terraform may not configure a
# way to reach a platform token or another state. Exact names only, read with python-hcl2 / json (never a pattern):
#  * POLICY.PROVIDER_ATTRIBUTE_FORBIDDEN: a `provider` block whose local name resolves (through that module's own
#    `required_providers`, else Terraform's implied `hashicorp/<local name>`) to a provider with an attribute table
#    below may set only those attributes and nested blocks (`dynamic "<name>"` counts as block `<name>`). A local name
#    that resolves to a provider without a table (anything outside PLATFORM_PROVIDER_SOURCES) is refused (fail
#    closed). `credentials`, `access_token`, `impersonate_service_account*`, every `*_custom_endpoint`,
#    `universe_domain`, `scopes`, kubernetes `exec` / `config_*` / `client_*` and the like are refused because they
#    are not listed, not because they are named here.
#  * POLICY.REMOTE_STATE_FORBIDDEN: `data "terraform_remote_state"` unless `backend = "gcs"` and `config` is exactly
#    {bucket = <this run's state bucket>, prefix = "workloads/<product_id>"} as literals (FD-4AW-b's rule, pre-init).
#  * POLICY.BACKEND_NOT_PLATFORM: a `backend` block in any file but the root `backend.tf` (which the platform writes;
#    override files included), `terraform { cloud {} }`, and a file named exactly `backend.tofu` / `backend.tofu.json`
#    (OpenTofu loads `<name>.tofu` instead of `<name>.tf`, so it would shadow the platform's `backend.tf`).
#  * POLICY.STATE_ENCRYPTION_FORBIDDEN: `terraform { encryption {} }` (OpenTofu state encryption; a key provider can
#    run a program, and the platform must be able to read the state it migrates and archives).
#  * POLICY.MODULE_SOURCE_NOT_LOCAL: a module call whose source is a remote address, sets `version`, or names a local
#    directory the caller's `module_target_allowed` refuses. POLICY.MODULE_SOURCE_NOT_LITERAL: a local source that is
#    not a plain literal path (module_source_literal). POLICY.MODULE_DIR_MISSING: a local target directory that does not
#    exist (OpenTofu's `init` fails on it as well). POLICY.MODULE_CYCLE / POLICY.MODULE_TREE_TOO_LARGE: a call that
#    re-enters one of its own ancestors, or more than MODULE_TREE_MAX_KEYS module keys.
#  * POLICY.PROVISIONER_FORBIDDEN: the key `provisioner` directly in a `resource` or `removed` block body.
#  * POLICY.JSON_DUPLICATE_KEY: a JSON configuration or variables file with one name twice in one object ("//" exempt).
#  * The source-reading contract (read_source): POLICY.SOURCE_NAME_NOT_ALLOWED (a file name outside SOURCE_NAME_CHARS),
#    POLICY.SOURCE_TOO_LARGE (SOURCE_FILE_MAX_BYTES / SOURCE_WORKSPACE_MAX_BYTES), and APPLY.SOURCE_NOT_CHECKABLE for
#    a code point outside the contract or a token the platform's reader and the engine's lexer would end differently.
#  * APPLY.SOURCE_UNPARSEABLE: an HCL configuration file that neither python-hcl2 nor OpenTofu's own parser
#    (`tofu fmt`, hcl_utils.hcl_parse_errors) can read. APPLY.SOURCE_NOT_CHECKABLE (review F4): an HCL file python-hcl2
#    cannot read although OpenTofu's parser accepts it (or no OpenTofu binary could decide), and every JSON file json
#    cannot read as one object (no engine verdict exists for JSON syntax, so it is never "proven broken"). Its content cannot be
#    checked, so it is still refused (fail closed), under its own code so the measurement tells "unreadable to the
#    platform" from "forbidden"; the detail names the line python-hcl2 stopped at.
# Files: every `*.tf`, `*.tf.json`, `*.tofu`, `*.tofu.json` OpenTofu loads from the root module and from every local
# module it calls (followed per module key, recursively), override files included, plus the variables files of the
# root (VARIABLE_FILE_SUFFIXES); names OpenTofu itself ignores (a leading `.`, a trailing `~`, `#...#`) are skipped
# exactly as OpenTofu skips them. The check reports; it never rewrites.
PREINIT_POLICY_STAGE = "preinit_policy"
POSTINIT_POLICY_STAGE = "postinit_policy"
POLICY_PROVIDER_ATTRIBUTE_FORBIDDEN = "POLICY.PROVIDER_ATTRIBUTE_FORBIDDEN"
POLICY_REMOTE_STATE_FORBIDDEN = "POLICY.REMOTE_STATE_FORBIDDEN"
POLICY_BACKEND_NOT_PLATFORM = "POLICY.BACKEND_NOT_PLATFORM"
POLICY_STATE_ENCRYPTION_FORBIDDEN = "POLICY.STATE_ENCRYPTION_FORBIDDEN"
POLICY_MODULE_SOURCE_NOT_LOCAL = "POLICY.MODULE_SOURCE_NOT_LOCAL"
POLICY_SOURCE_UNPARSEABLE = "APPLY.SOURCE_UNPARSEABLE"   # = service.APPLY_SOURCE_UNPARSEABLE (parity test)
POLICY_SOURCE_NOT_CHECKABLE = "APPLY.SOURCE_NOT_CHECKABLE"
POLICY_SOURCE_NAME_NOT_ALLOWED = "POLICY.SOURCE_NAME_NOT_ALLOWED"
POLICY_SOURCE_TOO_LARGE = "POLICY.SOURCE_TOO_LARGE"
POLICY_MODULE_SOURCE_NOT_LITERAL = "POLICY.MODULE_SOURCE_NOT_LITERAL"
POLICY_MODULE_DIR_MISSING = "POLICY.MODULE_DIR_MISSING"
POLICY_MODULE_CYCLE = "POLICY.MODULE_CYCLE"
POLICY_MODULE_TREE_TOO_LARGE = "POLICY.MODULE_TREE_TOO_LARGE"
POLICY_JSON_DUPLICATE_KEY = "POLICY.JSON_DUPLICATE_KEY"
POLICY_PROVISIONER_FORBIDDEN = "POLICY.PROVISIONER_FORBIDDEN"
POLICY_ENGINE_VERSION_NOT_CHECKED = "POLICY.ENGINE_VERSION_NOT_CHECKED"
POLICY_MODULE_SET_MISMATCH = "POLICY.MODULE_SET_MISMATCH"
POLICY_MODULE_MANIFEST_UNREADABLE = "POLICY.MODULE_MANIFEST_UNREADABLE"
POLICY_CONTEXT_MISSING = "POLICY.CONTEXT_MISSING"
PREINIT_POLICY_CODES = (POLICY_PROVIDER_ATTRIBUTE_FORBIDDEN, POLICY_REMOTE_STATE_FORBIDDEN, POLICY_BACKEND_NOT_PLATFORM,
                        POLICY_STATE_ENCRYPTION_FORBIDDEN, POLICY_MODULE_SOURCE_NOT_LOCAL, POLICY_SOURCE_UNPARSEABLE,
                        POLICY_SOURCE_NOT_CHECKABLE, POLICY_SOURCE_NAME_NOT_ALLOWED, POLICY_SOURCE_TOO_LARGE,
                        POLICY_MODULE_SOURCE_NOT_LITERAL, POLICY_MODULE_DIR_MISSING, POLICY_MODULE_CYCLE,
                        POLICY_MODULE_TREE_TOO_LARGE, POLICY_JSON_DUPLICATE_KEY, POLICY_PROVISIONER_FORBIDDEN,
                        POLICY_ENGINE_VERSION_NOT_CHECKED, POLICY_MODULE_SET_MISMATCH,
                        POLICY_MODULE_MANIFEST_UNREADABLE, POLICY_CONTEXT_MISSING)
# A finding a developer can repair when it is the run's only kind of finding (owner 2026-11-30): a module directory the
# configuration names but does not contain. Every other finding stops for an operator.
DEVELOPER_REPAIRABLE_CODES = frozenset({POLICY_MODULE_DIR_MISSING})
# The engines whose reading rules this policy was checked against (the four checksum-pinned engines; a test pins this
# set equal to binary_checksums.BINARY_CHECKSUMS). Another engine gets POLICY.ENGINE_VERSION_NOT_CHECKED.
POLICY_CHECKED_ENGINES = frozenset({("opentofu", "1.8.8"), ("opentofu", "1.9.0"), ("opentofu", "1.10.0"),
                                    ("terraform", "1.5.7")})

# `version` (owner F10, 11-01): the deprecated in-block version constraint OpenTofu still accepts; a constraint, never
# a credential or an endpoint, so it is allowed on every provider (with `alias`, a meta-argument of every block).
_PROVIDER_META_ARGUMENTS = frozenset({"alias", "version"})
_GOOGLE_PROVIDER_ATTRIBUTES = frozenset({
    "project", "region", "zone", "user_project_override", "billing_project", "default_labels",
    "add_terraform_attribution_label", "request_timeout", "request_reason", "batching",
}) | _PROVIDER_META_ARGUMENTS
# Exact attribute / nested-block names each installable provider may be configured with (plan 2.5). Keyed by the
# provider source without the registry host; every PLATFORM_PROVIDER_SOURCES value has a table (pinned by a test, R8).
PROVIDER_ATTRIBUTE_ALLOWLIST = {
    "hashicorp/google": _GOOGLE_PROVIDER_ATTRIBUTES,
    "hashicorp/google-beta": _GOOGLE_PROVIDER_ATTRIBUTES,
    "hashicorp/kubernetes": frozenset({"host", "token", "cluster_ca_certificate", "ignore_annotations",
                                       "ignore_labels"}) | _PROVIDER_META_ARGUMENTS,
    "hashicorp/random": _PROVIDER_META_ARGUMENTS,
}
PLATFORM_BACKEND_FILE = "backend.tf"   # the root file the platform writes (service.py prepare_workspace)
BACKEND_SHADOW_FILES = frozenset({"backend.tofu", "backend.tofu.json"})
OVERRIDE_FILE_NAMES = frozenset({"override.tf", "override.tf.json", "override.tofu", "override.tofu.json"})
OVERRIDE_FILE_SUFFIXES = ("_override.tf", "_override.tf.json", "_override.tofu", "_override.tofu.json")
_JSON_COMMENT_KEY = "//"   # Terraform JSON syntax: a "//" property is a comment and ignored
_DYNAMIC_BLOCK = "dynamic"


def is_override_file(name: str) -> bool:
    """OpenTofu's override-file names (an exact name, or one of the exact `_override` suffix forms)."""
    return name in OVERRIDE_FILE_NAMES or name.endswith(OVERRIDE_FILE_SUFFIXES)


def opentofu_ignores(name: str) -> bool:
    """OpenTofu's IsIgnoredFile: a name starting with '.', ending with '~', or starting and ending with '#'."""
    return name.startswith(".") or name.endswith("~") or (name.startswith("#") and name.endswith("#"))


def configuration_files(module_dir: str) -> List[Tuple[str, str]]:
    """(name, path) of every configuration file OpenTofu loads from one module directory (override files included),
    sorted by name. Not recursive, like OpenTofu."""
    try:
        names = sorted(os.listdir(module_dir))
    except OSError:
        return []
    out: List[Tuple[str, str]] = []
    for name in names:
        path = os.path.join(module_dir, name)
        if opentofu_ignores(name) or not os.path.isfile(path):
            continue
        if name.endswith(_JSON_SUFFIXES) or name.endswith(_HCL_SUFFIXES):
            out.append((name, path))
    return out


def provider_table_key(source: Optional[str]) -> Optional[str]:
    """`hashicorp/google` for a fully qualified address on one of PROVIDER_REGISTRIES, else None."""
    if not isinstance(source, str):
        return None
    host, _, rest = source.partition("/")
    return rest if host in PROVIDER_REGISTRIES else None


def _body_keys(body: Dict[str, Any], is_json: bool) -> Set[str]:
    """Attribute and nested-block names of one block body; `dynamic "<name>"` counts as block `<name>`."""
    keys: Set[str] = set()
    for key, value in body.items():
        if is_json and key == _JSON_COMMENT_KEY:
            continue
        if key == _DYNAMIC_BLOCK:
            for dyn in _entries(value):
                keys.update(k for k in dyn if not (is_json and k == _JSON_COMMENT_KEY))
            continue
        keys.add(key)
    return keys


def _local_provider_sources(docs: List[Tuple[str, Dict[str, Any], bool]]) -> Dict[str, Optional[str]]:
    """{local name: fully qualified source, or None for a source that is not a provider address} from one module's
    `required_providers` (an entry without `source` is Terraform's implied `hashicorp/<local name>`)."""
    declared: Dict[str, Optional[str]] = {}
    for _name, doc, is_json in docs:
        for tf in _entries(doc.get("terraform")):
            for rp in _entries(tf.get("required_providers")):
                for local, spec in rp.items():
                    if is_json and local == _JSON_COMMENT_KEY:
                        continue
                    src = spec.get("source") if isinstance(spec, dict) else None
                    declared[local] = (f"{PROVIDER_REGISTRIES[0]}/hashicorp/{local}" if src is None
                                       else normalize_source(src, PROVIDER_REGISTRIES[0]))
    return declared


def _finding(code: str, rel_file: str, detail: str) -> Dict[str, str]:
    return {"code": code, "file": rel_file, "detail": detail}


# ----------------------------------------------------------------------------------------------- source reading
# One reader for every configuration and variables file the policy checks (read_source). It reads the exact bytes once
# and applies, in order:
#  (a) the file name: only SOURCE_NAME_CHARS, ending in one of SOURCE_SUFFIXES (POLICY.SOURCE_NAME_NOT_ALLOWED);
#  (b) the size: SOURCE_FILE_MAX_BYTES per file, SOURCE_WORKSPACE_MAX_BYTES per workspace (POLICY.SOURCE_TOO_LARGE);
#  (c) the exact text: UTF-8, no newline translation (a lone CR is never read as a line break);
#  (d) the code-point contract (APPLY.SOURCE_NOT_CHECKABLE): no C0 / C1 control character other than tab, LF and a CR
#      directly before LF; no U+2028 / U+2029; U+FEFF only once, as the very first character;
#  (e) the token rules (APPLY.SOURCE_NOT_CHECKABLE): each reader terminal is held to the engine lexer's rule for the
#      same text, so a token the two readers would end in different places is refused:
#      - a quoted-string character run holds no raw line break and no unescaped `%{` (a template directive);
#      - an escaped interpolation (`$${...}`) holds no raw line break, no unescaped quote, and after its leading `$${` no
#        unescaped `${` or `%{` (escapes resolved left to right as the engine resolves them: `$$${` is `$` + `$${`);
#      - heredocs, file-wide: every line whose Go-TrimSpace form equals the marker of any heredoc must be the closing
#        line of a heredoc with that marker, and a closing line is led only by characters Go trims (GO_SPACE);
#      - a block label is a plain literal (one character run without `\`, `$` or `%`).
#  JSON files: a name repeated in one object is POLICY.JSON_DUPLICATE_KEY ("//" comments exempt).
# Values a policy rule reads are taken only under the plain-literal rule (plain_literal): one quoted character run with
# no `\`, `$`, `%` or line break (HCL), or a JSON string with no `$` or `%`. For such a value the platform's reader and
# the engine read the same characters; anything else is refused by the rule that reads it, never decoded here.
SOURCE_NAME_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")
VARIABLE_FILE_SUFFIXES = ("terraform.tfvars", ".auto.tfvars", ".tfvars.json")   # `.tfvars.json`: a deliberate superset
SOURCE_SUFFIXES = _HCL_SUFFIXES + _JSON_SUFFIXES + VARIABLE_FILE_SUFFIXES + (".auto.tfvars.json",)
# Both limits sit far above the largest platform-written file and workspace (tests/test_fd101_source_reading.py
# measures them); a variables file may hold certificates or JSON documents.
SOURCE_FILE_MAX_BYTES = 4 * 1024 * 1024
SOURCE_WORKSPACE_MAX_BYTES = 32 * 1024 * 1024
MODULE_TREE_MAX_KEYS = 256
# Go's unicode.IsSpace set (what hclsyntax's bytes.TrimSpace trims around a heredoc's closing marker).
GO_SPACE = ("\t\n\v\f\r \u0085\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a"
            "\u2028\u2029\u202f\u205f\u3000")
_PLAIN_LITERAL_EXCLUDED = frozenset("\\$%\n")
_JSON_PLAIN_EXCLUDED = frozenset("$%")
_HEREDOC_NODES = ("heredoc_template", "heredoc_template_trim")
_HEREDOC_MARKER_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")


class DuplicateJsonKey(ValueError):
    """A JSON object names one member twice (the engine keeps both; json keeps only the last)."""

    def __init__(self, key: str):
        super().__init__(f"duplicate JSON key {key!r}")
        self.key = key


def _no_duplicates(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    """json object_pairs_hook: a dict, or DuplicateJsonKey for a name given twice (the "//" comment key exempt)."""
    out: Dict[str, Any] = {}
    for key, value in pairs:
        if key in out and key != _JSON_COMMENT_KEY:
            raise DuplicateJsonKey(key)
        out[key] = value
    return out


def load_json_no_duplicates(text: str) -> Any:
    """json.loads that refuses a repeated name at any depth (DuplicateJsonKey)."""
    return json.loads(text, object_pairs_hook=_no_duplicates)


def _hcl2_kids(node) -> list:
    return [c for c in getattr(node, "children", []) if getattr(c, "data", None) is not None]


def _hcl2_identifier(node) -> Optional[str]:
    """identifier -> its single NAME token."""
    if getattr(node, "data", None) == "identifier" and len(node.children) == 1:
        return str(node.children[0])
    return None


def _hcl2_plain_string_token(node):
    """expr_term/string -> its single STRING_CHARS token: one quoted character run with no interpolation. The platform's reader
    lexes template directives (`%{...}`) and backslash escapes into the same token, so a caller that reads the value
    also applies plain_literal."""
    if getattr(node, "data", None) == "expr_term" and len(node.children) == 1:
        node = node.children[0]
    if getattr(node, "data", None) == "string" and len(node.children) == 1:
        part = node.children[0]
        if getattr(part, "data", None) == "string_part" and len(part.children) == 1:
            tok = part.children[0]
            if getattr(tok, "start_pos", None) is not None and getattr(tok, "type", None) == "STRING_CHARS":
                return tok
    return None


def plain_literal(node) -> Optional[str]:
    """The plain-literal rule: the value of a quoted string that is one character run holding no `\\`, `$`, `%` or
    line break (the platform's reader then gives the source text itself, which is also the engine's value); else None."""
    tok = _hcl2_plain_string_token(node)
    if tok is None:
        return None
    text = str(tok)
    return None if _PLAIN_LITERAL_EXCLUDED & set(text) else text


def json_plain_literal(value: Any) -> Optional[str]:
    """The plain-literal rule for a JSON string: no `$` and no `%` (no template at all); else None."""
    if isinstance(value, str) and not (_JSON_PLAIN_EXCLUDED & set(value)):
        return value
    return None


def _hcl2_lexable_view(text: str) -> Tuple[str, List[int]]:
    """FD55-TFVARS F1: the view of `text` python-hcl2 7.3.1 can lex, and for every view offset (plus the end) the
    offset in `text` where that character's source starts. OpenTofu accepts three forms python-hcl2's lexer rejects:
    one leading UTF-8 BOM (dropped: +1 offset), CRLF line endings (each `\r\n` read as `\n`, mapped to its `\r`, so
    an exclusive end before a line break never includes the `\r`), and a last line without a newline (e.g. a final
    `#` / `//` comment: one `\n` appended, mapped to the end). Exact characters only; `text` itself is never
    rewritten: callers slice the ORIGINAL text through the map."""
    view: List[str] = []
    orig: List[int] = []
    i = 1 if text.startswith("\ufeff") else 0
    n = len(text)
    while i < n:
        if text[i] == "\r" and i + 1 < n and text[i + 1] == "\n":
            view.append("\n")
            orig.append(i)
            i += 2
            continue
        view.append(text[i])
        orig.append(i)
        i += 1
    if not view or view[-1] != "\n":
        view.append("\n")
        orig.append(n)
    orig.append(n)   # the view's end
    return "".join(view), orig


def _hcl2_top_level_body(text: str):
    """(the top-level `body` node of `text` parsed by python-hcl2, the view -> `text` offset map), or (None, None)
    when unparseable / python-hcl2 is missing. Parsed through _hcl2_lexable_view (FD55-TFVARS F1): node offsets
    index the VIEW; translate them with the map (`orig[pos]`) before slicing `text`."""
    try:
        import hcl2  # python-hcl2==7.3.1 (requirements.txt)
    except ImportError:
        return None, None
    view, orig = _hcl2_lexable_view(text or "")
    try:
        tree = hcl2.parses(view)
    except Exception:  # noqa: BLE001 - unparseable: structure unknown
        return None, None
    return next((c for c in _hcl2_kids(tree) if c.data == "body"), None), orig


def refused_code_point(text: str) -> Optional[Tuple[int, int]]:
    """(code point, line) of the first character outside the source contract (rule (d) above), else None."""
    for i, ch in enumerate(text):
        cp = ord(ch)
        if cp >= 0x20 and not (0x7F <= cp <= 0x9F) and cp not in (0x2028, 0x2029, 0xFEFF):
            continue
        if cp in (0x09, 0x0A) or (cp == 0x0D and text[i + 1:i + 2] == "\n") or (cp == 0xFEFF and i == 0):
            continue
        return cp, text.count("\n", 0, i) + 1
    return None


def template_opener(text: str, start: int = 0) -> Optional[str]:
    """Scan `text[start:]` with HCL's quoted-template escapes, left to right: a backslash takes the next character;
    `$${` and `%%{` are escapes. Returns the first unescaped `${`, `%{` or `"`, else None."""
    i, n = start, len(text)
    while i < n:
        if text[i] == "\\":
            i += 2
        elif text.startswith(("$${", "%%{"), i):
            i += 3
        elif text.startswith(("${", "%{"), i):
            return text[i:i + 2]
        elif text[i] == '"':
            return '"'
        else:
            i += 1
    return None


def _token_line(view: str, pos: int) -> int:
    return view.count("\n", 0, pos) + 1


def _string_token_problem(tok, view: str) -> Optional[str]:
    """Rule (e) for one STRING_CHARS / ESCAPED_INTERPOLATION token, else None."""
    text, kind = str(tok), getattr(tok, "type", "")
    where = f" at line {_token_line(view, tok.start_pos)}"
    if kind == "STRING_CHARS":
        if "\n" in text:
            return "a quoted string holds a raw line break" + where
        if template_opener(text) == "%{":
            return "a quoted string holds a template directive" + where
    elif kind == "ESCAPED_INTERPOLATION":
        if "\n" in text:
            return "an escaped interpolation holds a raw line break" + where
        found = template_opener(text, 3)
        if found == '"':
            return "an escaped interpolation holds an unescaped quote" + where
        if found:
            return "an escaped interpolation is followed by a template opener" + where
    return None


def _heredoc_marker(token_text: str) -> str:
    body = token_text[3:] if token_text.startswith("<<-") else token_text[2:]
    end = 0
    while end < len(body) and body[end] in _HEREDOC_MARKER_CHARS:
        end += 1
    return body[:end]


def _heredoc_problem(heredocs: List[Any], view: str) -> Optional[str]:
    """Rule (e), heredocs, file-wide: see the section comment."""
    closing: Set[Tuple[str, int]] = set()
    lines = view.split("\n")
    for tok in heredocs:
        text = str(tok)
        marker = _heredoc_marker(text)
        last_start = tok.start_pos + text.rfind("\n", 0, len(text) - 1) + 1
        line_no = _token_line(view, last_start)
        lead = lines[line_no - 1][:-len(marker)] if marker else ""
        if lead.strip(GO_SPACE):
            return f"the heredoc closing line {line_no} is led by characters the engine does not trim"
        closing.add((marker, line_no))
    markers = {m for m, _ in closing}
    for no, line in enumerate(lines, start=1):
        trimmed = line.strip(GO_SPACE)
        if trimmed in markers and (trimmed, no) not in closing:
            return f"line {no} would end a heredoc for the engine but not for the platform's reader"
    return None


def _label_problem(block, view: str) -> Optional[str]:
    kids = _hcl2_kids(block)
    for label in kids[1:]:
        if label.data == "string" and plain_literal(label) is None:
            meta = getattr(label, "meta", None)
            line = getattr(meta, "line", None)
            return "a block label is not a plain literal" + (f" at line {line}" if isinstance(line, int) else "")
    return None


def token_rule_problem(tree, view: str) -> Optional[str]:
    """Rule (e) over the platform reader's parse tree (`hcl2.parses(view)`): the first problem found, else None."""
    heredocs: List[Any] = []
    stack = [tree]
    while stack:
        node = stack.pop()
        data = getattr(node, "data", None)
        if data is None:
            problem = _string_token_problem(node, view)
            if problem:
                return problem
            continue
        if data in _HEREDOC_NODES:
            heredocs.extend(c for c in node.children if getattr(c, "data", None) is None)
            continue
        if data == "block":
            problem = _label_problem(node, view)
            if problem:
                return problem
        stack.extend(node.children)
    return _heredoc_problem(heredocs, view) if heredocs else None


class SourceFile:
    """One configuration or variables file as the policy read it: `doc` (the reader's / json dict), `tree` and
    `view` (HCL only), `size` (bytes) and `findings` (the source-reading findings; `doc` is None when there are any)."""

    __slots__ = ("name", "rel_file", "is_json", "is_vars", "doc", "tree", "view", "size", "findings")

    def __init__(self, name: str, rel_file: str, is_json: bool, is_vars: bool):
        self.name, self.rel_file, self.is_json, self.is_vars = name, rel_file, is_json, is_vars
        self.doc: Any = None
        self.tree: Any = None
        self.view: str = ""
        self.size = 0
        self.findings: List[Dict[str, str]] = []


def source_name_allowed(name: str) -> bool:
    """Rule (a): only SOURCE_NAME_CHARS, and one of SOURCE_SUFFIXES."""
    return bool(name) and set(name) <= SOURCE_NAME_CHARS and name.endswith(SOURCE_SUFFIXES)


def _read_bytes(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read(SOURCE_FILE_MAX_BYTES + 1)


def _decode_source(src: SourceFile, raw: bytes) -> Optional[str]:
    """Rules (c) and (d): the exact text, or None with the finding recorded."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as err:
        src.findings.append(_finding(POLICY_SOURCE_NOT_CHECKABLE, src.rel_file,
                                     f"not UTF-8 text (byte offset {err.start})"))
        return None
    bad = refused_code_point(text)
    if bad is not None:
        src.findings.append(_finding(POLICY_SOURCE_NOT_CHECKABLE, src.rel_file,
                                     f"code point U+{bad[0]:04X} at line {bad[1]} is outside the source contract "
                                     "(control characters other than tab and line breaks, a CR outside CRLF, a line "
                                     "or paragraph separator, or a byte-order mark after the start)"))
        return None
    return text


def _read_json_source(src: SourceFile, text: str) -> None:
    body = text[1:] if src.is_vars and text.startswith("\ufeff") else text
    try:
        doc = load_json_no_duplicates(body)
    except DuplicateJsonKey as dup:
        src.findings.append(_finding(POLICY_JSON_DUPLICATE_KEY, src.rel_file,
                                     f"the JSON name {dup.key!r} appears twice in one object"))
        return
    except (ValueError, RecursionError) as err:
        line = getattr(err, "lineno", None)
        where = f" at line {line}" if isinstance(line, int) else ""
        src.findings.append(_finding(POLICY_SOURCE_NOT_CHECKABLE, src.rel_file,
                                     f"the platform's reader cannot read this JSON ({type(err).__name__}{where}); the "
                                     "engine is not asked, so it is refused as not checkable"))
        return
    if not isinstance(doc, dict):
        src.findings.append(_finding(POLICY_SOURCE_NOT_CHECKABLE, src.rel_file,
                                     "the JSON document is not one object, so it cannot be checked"))
        return
    src.doc = doc


def _read_hcl_source(src: SourceFile, text: str, parser_bin: Optional[str]) -> None:
    import hcl2  # python-hcl2==7.3.1 (requirements.txt)
    view, _orig = _hcl2_lexable_view(text)
    try:
        tree = hcl2.parses(view)
        problem = token_rule_problem(tree, view)
        doc = None if problem else hcl2.transform(tree)
    except Exception as e:  # noqa: BLE001 - content the platform cannot read cannot be checked: fail closed
        src.findings.append(_unreadable_finding(text, src.name, src.rel_file, e, parser_bin))
        return
    if problem:
        src.findings.append(_finding(POLICY_SOURCE_NOT_CHECKABLE, src.rel_file,
                                     f"{problem}; the platform's reader and the engine would read this text "
                                     "differently, so it cannot be checked"))
        return
    if not isinstance(doc, dict):
        src.findings.append(_finding(POLICY_SOURCE_UNPARSEABLE, src.rel_file, "not a configuration object"))
        return
    src.doc, src.tree, src.view = doc, tree, view


def read_source(path: str, name: str, rel_file: str, *, is_vars: bool = False,
                parser_bin: Optional[str] = None) -> SourceFile:
    """Read one file under rules (a) to (e) (section comment). The caller decides what a finding does."""
    src = SourceFile(name, rel_file, name.endswith(".json"), is_vars)
    if not source_name_allowed(name):
        src.findings.append(_finding(POLICY_SOURCE_NAME_NOT_ALLOWED, rel_file,
                                     f"the file name {name!r} is outside the allowed characters (letters, digits, "
                                     "`.`, `_`, `-`) or file types"))
        return src
    try:
        raw = _read_bytes(path)
    except OSError as err:
        src.findings.append(_finding(POLICY_SOURCE_UNPARSEABLE, rel_file, f"cannot be read ({type(err).__name__})"))
        return src
    src.size = len(raw)
    if src.size > SOURCE_FILE_MAX_BYTES:
        src.findings.append(_finding(POLICY_SOURCE_TOO_LARGE, rel_file,
                                     f"larger than {SOURCE_FILE_MAX_BYTES} bytes"))
        return src
    text = _decode_source(src, raw)
    if text is None:
        return src
    if src.is_json:
        _read_json_source(src, text)
    else:
        _read_hcl_source(src, text, parser_bin)
    return src


def _opentofu_parse_errors(text: str, name: str, parser_bin: Optional[str]) -> Optional[List[str]]:
    """OpenTofu's own parser on one file's exact text (hcl_utils.hcl_parse_errors: [] parses, [msg] rejects, None
    undecided)."""
    try:
        from shared.hcl_utils import hcl_parse_errors
    except ImportError:  # pragma: no cover - loaded without the shared package on sys.path
        from hcl_utils import hcl_parse_errors
    return hcl_parse_errors(text, filename=name, parser_bin=parser_bin)


def _unreadable_finding(text: str, name: str, rel_file: str, err: BaseException,
                        parser_bin: Optional[str]) -> Dict[str, str]:
    """APPLY.SOURCE_UNPARSEABLE when OpenTofu's parser rejects the file too, else APPLY.SOURCE_NOT_CHECKABLE (valid
    OpenTofu the platform's reader cannot check). Both refuse in PER_WORKLOAD."""
    line = getattr(err, "line", None)
    where = f" at line {line}" if isinstance(line, int) else ""
    verdict = _opentofu_parse_errors(text, name, parser_bin)
    if verdict:   # OpenTofu rejects it as well
        return _finding(POLICY_SOURCE_UNPARSEABLE, rel_file,
                        f"neither the platform's parser nor OpenTofu's can read it ({type(err).__name__}{where})")
    return _finding(POLICY_SOURCE_NOT_CHECKABLE, rel_file,
                    f"valid OpenTofu that the platform's reader cannot check ({type(err).__name__}{where}); rewrite "
                    "that construct in plain HCL (for example a conditional on one line, a heredoc assigned to a "
                    "local first)" if verdict == [] else
                    f"the platform's reader cannot check it ({type(err).__name__}{where}) and OpenTofu's parser could "
                    "not decide")


# ----------------------------------------------------------------------------------------------- values the rules read
_NOT_PLAIN = object()   # a value that exists but is not a plain literal


def _hcl_body(tree) -> Any:
    return next((c for c in _hcl2_kids(tree) if c.data == "body"), None)


def _hcl_blocks(body, block_type: str) -> Iterator[Tuple[List[Optional[str]], Any]]:
    """(labels, body) of every `block_type` block directly in `body` (a label that is not plain is None)."""
    for node in _hcl2_kids(body):
        kids = _hcl2_kids(node)
        if node.data != "block" or not kids or _hcl2_identifier(kids[0]) != block_type or kids[-1].data != "body":
            continue
        labels = [(_hcl2_identifier(k) if k.data == "identifier" else plain_literal(k))
                  for k in kids[1:-1] if k.data in ("identifier", "string")]
        yield labels, kids[-1]


def _hcl_attributes(body) -> Iterator[Tuple[str, Any]]:
    for node in _hcl2_kids(body):
        kids = _hcl2_kids(node)
        if node.data == "attribute" and len(kids) == 2:
            name = _hcl2_identifier(kids[0])
            if name:
                yield name, kids[1]


def _hcl_attribute(body, name: str) -> Any:
    """The expression of attribute `name` directly in `body`, else None."""
    return next((expr for attr, expr in _hcl_attributes(body) if attr == name), None)


def _object_key(key_node) -> Optional[str]:
    kids = _hcl2_kids(key_node)
    if len(kids) != 1:
        return None
    return _hcl2_identifier(kids[0]) if kids[0].data == "identifier" else plain_literal(kids[0])


def _hcl_object_elems(expr) -> Optional[List[Tuple[Optional[str], Any]]]:
    """[(key or None when not plain, value expression)] of an object expression, else None."""
    if getattr(expr, "data", None) == "expr_term" and len(_hcl2_kids(expr)) == 1:
        expr = _hcl2_kids(expr)[0]
    if getattr(expr, "data", None) != "object":
        return None
    out = []
    for elem in _hcl2_kids(expr):
        if elem.data == "new_line_or_comment":
            continue
        kids = _hcl2_kids(elem)
        if elem.data != "object_elem" or len(kids) != 2:
            return None
        out.append((_object_key(kids[0]), kids[1]))
    return out


def _plain_object_hcl(expr) -> Optional[Dict[str, str]]:
    """A literal object whose every key and value is a plain literal, with no repeated key; else None."""
    elems = _hcl_object_elems(expr)
    if elems is None:
        return None
    out: Dict[str, str] = {}
    for key, value in elems:
        text = plain_literal(value)
        if key is None or text is None or key in out:
            return None
        out[key] = text
    return out


def _plain_object_json(value: Any) -> Optional[Dict[str, str]]:
    if not isinstance(value, dict):
        return None
    out = {k: json_plain_literal(v) for k, v in value.items()}
    return None if any(v is None for v in out.values()) else out


def _hcl_value(expr) -> Any:
    """The plain literal of an expression, _NOT_PLAIN for any other expression, None for no expression."""
    if expr is None:
        return None
    text = plain_literal(expr)
    return _NOT_PLAIN if text is None else text


def _json_value(value: Any) -> Any:
    if value is None:
        return None
    text = json_plain_literal(value)
    return _NOT_PLAIN if text is None else text


def module_calls(src: SourceFile) -> List[Tuple[str, Any, bool]]:
    """[(call name, source: its plain literal, _NOT_PLAIN or None, sets version)] of every module call in one file."""
    calls: List[Tuple[str, Any, bool]] = []
    if src.tree is not None:
        for labels, body in _hcl_blocks(_hcl_body(src.tree), "module"):
            name = labels[0] if len(labels) == 1 and labels[0] else "?"
            calls.append((name, _hcl_value(_hcl_attribute(body, "source")),
                          _hcl_attribute(body, "version") is not None))
        return calls
    for entry in _entries(src.doc.get("module")):
        for call_name, bodies in entry.items():
            if call_name == _JSON_COMMENT_KEY:
                continue
            for body in _entries(bodies):
                calls.append((call_name, _json_value(body.get("source")), "version" in body))
    return calls


def _hcl_remote_state_reads(body) -> Iterator[Tuple[Any, Optional[Dict[str, str]]]]:
    for labels, data in _hcl_blocks(body, "data"):
        if labels and labels[0] == "terraform_remote_state":
            config = _hcl_attribute(data, "config")
            yield _hcl_value(_hcl_attribute(data, "backend")), (_plain_object_hcl(config) if config else None)


def _json_remote_state_reads(data_value: Any) -> Iterator[Tuple[Any, Optional[Dict[str, str]]]]:
    for rtype, body in _typed_blocks(data_value):
        if rtype == "terraform_remote_state":
            yield _json_value(body.get("backend")), _plain_object_json(body.get("config"))


def remote_state_reads(src: SourceFile) -> List[Tuple[Any, Optional[Dict[str, str]]]]:
    """[(backend plain literal / _NOT_PLAIN / None, config as a plain-literal object or None)] of every
    `data "terraform_remote_state"` block in one file: top level and nested in `check` blocks."""
    if src.tree is not None:
        top = _hcl_body(src.tree)
        reads = list(_hcl_remote_state_reads(top))
        for _labels, check in _hcl_blocks(top, "check"):
            reads.extend(_hcl_remote_state_reads(check))
        return reads
    reads = list(_json_remote_state_reads(src.doc.get("data")))
    for check in _entries(src.doc.get("check")):
        for name, bodies in check.items():
            if name == _JSON_COMMENT_KEY:
                continue
            for body in _entries(bodies):
                reads.extend(_json_remote_state_reads(body.get("data")))
    return reads


def _hcl_required_provider(expr) -> Tuple[Any, bool]:
    """(source plain literal / None for none, readable) of one HCL `required_providers` entry."""
    if plain_literal(expr) is not None:   # the old shorthand: a version string, source implied
        return None, True
    elems = _hcl_object_elems(expr)
    if elems is None:
        return None, False
    seen: Dict[str, Any] = {}
    for key, value in elems:
        if key is None or key in seen:
            return None, False
        seen[key] = plain_literal(value) if key in ("source", "version") else value
        if seen[key] is None:
            return None, False
    return seen.get("source"), True


def _json_required_provider(spec: Any) -> Tuple[Any, bool]:
    if isinstance(spec, str):
        return None, json_plain_literal(spec) is not None
    if not isinstance(spec, dict):
        return None, False
    for key in ("source", "version"):
        if key in spec and json_plain_literal(spec[key]) is None:
            return None, False
    return spec.get("source"), True


def required_provider_entries(src: SourceFile) -> Iterator[Tuple[str, Any, bool]]:
    """(local name, source or None for the implied one, readable under the plain-literal rule) of every
    `required_providers` entry of one file."""
    if src.tree is not None:
        for _labels, tf in _hcl_blocks(_hcl_body(src.tree), "terraform"):
            for _l, rp in _hcl_blocks(tf, "required_providers"):
                for local, expr in _hcl_attributes(rp):
                    yield (local, *_hcl_required_provider(expr))
        return
    for tf in _entries(src.doc.get("terraform")):
        for rp in _entries(tf.get("required_providers")):
            for local, spec in rp.items():
                if local != _JSON_COMMENT_KEY:
                    yield (local, *_json_required_provider(spec))


# ----------------------------------------------------------------------------------------------- module sources
SOURCE_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-/")


def module_source_literal(value: Any) -> Optional[str]:
    """The accepted local module-path language (an exact allow-list over a plain-literal value): starts with `./` or
    `../`, only SOURCE_CHARS, no empty segment, and no segment other than `.` / `..` starting with `.`. Else None."""
    if not isinstance(value, str) or not value.startswith(_LOCAL_SOURCE_PREFIXES) or not set(value) <= SOURCE_CHARS:
        return None
    for seg in value.split("/"):
        if not seg or (seg not in (".", "..") and seg.startswith(".")):
            return None
    return value


def _is_remote_literal(value: Any) -> bool:
    return isinstance(value, str) and not value.startswith(_LOCAL_SOURCE_PREFIXES)


# ----------------------------------------------------------------------------------------------- per-file rules
def _declared_sources(files: List[SourceFile]) -> Tuple[Dict[str, Optional[str]], List[Dict[str, str]]]:
    """{local name: fully qualified source, or None for a value that is not a provider address} of one module's
    `required_providers` (no source = Terraform's implied `hashicorp/<local name>`), and the findings for entries that
    are not plain literals."""
    declared: Dict[str, Optional[str]] = {}
    findings: List[Dict[str, str]] = []
    for src in files:
        for local, source, readable in required_provider_entries(src):
            if not readable:
                findings.append(_finding(POLICY_SOURCE_NOT_CHECKABLE, src.rel_file,
                                         f'required_providers "{local}" is not a plain literal source / version'))
                declared[local] = None
                continue
            declared[local] = (f"{PROVIDER_REGISTRIES[0]}/hashicorp/{local}" if source is None
                               else normalize_source(source, PROVIDER_REGISTRIES[0]))
    return declared, findings


def _terraform_block_findings(src: SourceFile, is_root: bool) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    for tf in _entries(src.doc.get("terraform")):
        if "backend" in tf and not (is_root and src.name == PLATFORM_BACKEND_FILE):
            out.append(_finding(POLICY_BACKEND_NOT_PLATFORM, src.rel_file, "backend block"))
        if "cloud" in tf:
            out.append(_finding(POLICY_BACKEND_NOT_PLATFORM, src.rel_file, "terraform { cloud {} }"))
        if "encryption" in tf:
            out.append(_finding(POLICY_STATE_ENCRYPTION_FORBIDDEN, src.rel_file, "terraform { encryption {} }"))
    return out


def _provider_block_findings(src: SourceFile, declared: Dict[str, Optional[str]]) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    for prov in _entries(src.doc.get("provider")):
        for local, bodies in prov.items():
            if src.is_json and local == _JSON_COMMENT_KEY:
                continue
            source = declared[local] if local in declared else f"{PROVIDER_REGISTRIES[0]}/hashicorp/{local}"
            allowed = PROVIDER_ATTRIBUTE_ALLOWLIST.get(provider_table_key(source))
            if allowed is None:
                out.append(_finding(POLICY_PROVIDER_ATTRIBUTE_FORBIDDEN, src.rel_file,
                                    f'provider "{local}" resolves to '
                                    f'{source or "a source that is not a provider address"}, which has no attribute '
                                    "allow-list"))
                continue
            for body in _entries(bodies):
                extra = sorted(_body_keys(body, src.is_json) - allowed)
                if extra:
                    out.append(_finding(POLICY_PROVIDER_ATTRIBUTE_FORBIDDEN, src.rel_file,
                                        f'provider "{local}" sets {", ".join(extra)}'))
    return out


def _remote_state_findings(src: SourceFile, own_config: Dict[str, str], state_bucket: str) -> List[Dict[str, str]]:
    return [_finding(POLICY_REMOTE_STATE_FORBIDDEN, src.rel_file,
                     "data terraform_remote_state reads a state other than this workload's own (backend and config "
                     "must be the plain literals of this workload's own state)")
            for backend, config in remote_state_reads(src)
            if not (state_bucket and backend == "gcs" and config == own_config)]


def _provisioner_findings(src: SourceFile) -> List[Dict[str, str]]:
    """The key `provisioner` directly in a `resource` or `removed` body (no other depth: a map key may be named so)."""
    out: List[Dict[str, str]] = []
    bodies = [body for _rtype, body in _typed_blocks(src.doc.get("resource"))]
    bodies.extend(_entries(src.doc.get("removed")))
    for body in bodies:
        if "provisioner" in body:
            out.append(_finding(POLICY_PROVISIONER_FORBIDDEN, src.rel_file,
                                "a provisioner block runs a program the platform does not check"))
    return out


def _module_dir_findings(files: List[SourceFile], *, is_root: bool, own_config: Optional[Dict[str, str]],
                         state_bucket: str) -> List[Dict[str, str]]:
    """Every per-file rule of one module directory's readable configuration files."""
    config = [s for s in files if s.doc is not None and not s.is_vars]
    declared, findings = _declared_sources(config)
    for src in config:
        findings.extend(_terraform_block_findings(src, is_root))
        findings.extend(_provider_block_findings(src, declared))
        if own_config is not None:
            findings.extend(_remote_state_findings(src, own_config, state_bucket))
        findings.extend(_provisioner_findings(src))
    return findings


def variable_files(module_dir: str) -> List[Tuple[str, str]]:
    """(name, path) of every variables file of the root that the policy reads (VARIABLE_FILE_SUFFIXES, a superset of
    the names the engine loads by itself), sorted by name."""
    try:
        names = sorted(os.listdir(module_dir))
    except OSError:
        return []
    return [(n, os.path.join(module_dir, n)) for n in names
            if n.endswith(VARIABLE_FILE_SUFFIXES) and os.path.isfile(os.path.join(module_dir, n))]


# ----------------------------------------------------------------------------------------------- the module tree
class ModuleTree:
    """The module keys the policy checked (`""` = the root, `a`, `a.b`: the engine's manifest key format) and, per key,
    the set of real directories it read (an override file can give one key two sources)."""

    def __init__(self):
        self.dirs: Dict[str, Set[str]] = {}

    def add(self, key: str, real_dir: str) -> None:
        self.dirs.setdefault(key, set()).add(real_dir)

    @property
    def has_calls(self) -> bool:
        return any(key for key in self.dirs)


class _PreinitScan:
    """One pre-init walk (preinit_scan): per module key, each key's lexical directory; file contents read once per
    real directory, but a key is never skipped because its real directory was already read."""

    def __init__(self, root_dir: str, product_id: str, state_bucket: str,
                 module_target_allowed: Callable[[str], bool], parser_bin: Optional[str], remote_state: bool = True):
        self.root = os.path.normpath(root_dir)
        self.state_bucket = state_bucket
        self.own_config = {"bucket": state_bucket, "prefix": f"workloads/{product_id}"} if remote_state else None
        self.allowed = module_target_allowed
        self.parser_bin = parser_bin
        self.findings: List[Dict[str, str]] = []
        self.tree = ModuleTree()
        self.read: Dict[Tuple[str, bool], List[SourceFile]] = {}
        self.total = 0

    def _add(self, finding: Dict[str, str]) -> None:
        if finding not in self.findings:
            self.findings.append(finding)

    def _read_dir(self, module_dir: str, rel_dir: str, is_root: bool) -> List[SourceFile]:
        key = (os.path.realpath(module_dir), is_root)
        if key in self.read:
            return self.read[key]
        files: List[SourceFile] = []
        listed = configuration_files(module_dir) + ([(n, p) for n, p in variable_files(module_dir)]
                                                    if is_root else [])
        for name, path in listed:
            rel_file = name if is_root else posixpath.join(rel_dir, name)
            if name in BACKEND_SHADOW_FILES:
                self._add(_finding(POLICY_BACKEND_NOT_PLATFORM, rel_file,
                                   f"{name} would replace the platform's {PLATFORM_BACKEND_FILE}"))
            src = read_source(path, name, rel_file, is_vars=not name.endswith(_HCL_SUFFIXES + _JSON_SUFFIXES),
                              parser_bin=self.parser_bin)
            self.total += src.size
            for f in src.findings:
                self._add(f)
            files.append(src)
        if self.total > SOURCE_WORKSPACE_MAX_BYTES:
            self._add(_finding(POLICY_SOURCE_TOO_LARGE, ".", f"the configuration is larger than "
                                                             f"{SOURCE_WORKSPACE_MAX_BYTES} bytes"))
        for f in _module_dir_findings(files, is_root=is_root, own_config=self.own_config,
                                      state_bucket=self.state_bucket):
            self._add(f)
        self.read[key] = files
        return files

    def _child(self, call: Tuple[str, Any, bool], rel_file: str, module_dir: str, rel_dir: str
               ) -> Optional[Tuple[str, str]]:
        """(lexical directory, workspace-relative target) of one module call, or None with its finding recorded."""
        call_name, value, has_version = call
        if has_version or _is_remote_literal(value):
            self._add(_finding(POLICY_MODULE_SOURCE_NOT_LOCAL, rel_file,
                               f'module "{call_name}" source {value!r} is not a local module inside the workspace'
                               + (" (it sets version)" if has_version else "")))
            return None
        src = module_source_literal(value)
        if src is None:
            self._add(_finding(POLICY_MODULE_SOURCE_NOT_LITERAL, rel_file,
                               f'module "{call_name}" source is not a plain `./` / `../` path of letters, digits, '
                               "`.`, `_`, `-` and `/` with no empty or hidden segment"))
            return None
        target = posixpath.normpath(posixpath.join(rel_dir, src))
        if not self.allowed(target):
            self._add(_finding(POLICY_MODULE_SOURCE_NOT_LOCAL, rel_file,
                               f'module "{call_name}" source {src!r} is not a local module inside the workspace'))
            return None
        child_dir = os.path.normpath(os.path.join(module_dir, *src.split("/")))
        if not os.path.isdir(child_dir):
            self._add(_finding(POLICY_MODULE_DIR_MISSING, rel_file,
                               f'module "{call_name}" source {src!r} names a directory that does not exist'))
            return None
        return child_dir, target

    def run(self) -> None:
        pending: List[Tuple[str, str, str, Tuple[str, ...]]] = [("", self.root, ".", (os.path.realpath(self.root),))]
        while pending:
            key, module_dir, rel_dir, ancestry = pending.pop(0)
            self.tree.add(key, ancestry[-1])
            if len(self.tree.dirs) > MODULE_TREE_MAX_KEYS:
                self._add(_finding(POLICY_MODULE_TREE_TOO_LARGE, ".",
                                   f"more than {MODULE_TREE_MAX_KEYS} module keys"))
                return
            for src in self._read_dir(module_dir, rel_dir, key == ""):
                if src.doc is None or src.is_vars:
                    continue
                for call in module_calls(src):
                    child = self._child(call, src.rel_file, module_dir, rel_dir)
                    if child is None:
                        continue
                    real = os.path.realpath(child[0])
                    if real in ancestry:
                        self._add(_finding(POLICY_MODULE_CYCLE, src.rel_file,
                                           f'module "{call[0]}" calls a module that calls it'))
                        continue
                    child_key = call[0] if key == "" else f"{key}.{call[0]}"
                    pending.append((child_key, child[0], child[1], ancestry + (real,)))


def preinit_scan(root_dir: str, *, product_id: str, state_bucket: str, module_target_allowed: Callable[[str], bool],
                 parser_bin: Optional[str] = None, remote_state: bool = True
                 ) -> Tuple[List[Dict[str, str]], ModuleTree]:
    """(every pre-init policy finding, the checked module tree) of the configuration rooted at `root_dir`.
    `remote_state=False` leaves out the remote-state rule (a run that reads no state: `/validate`)."""
    scan = _PreinitScan(root_dir, product_id, state_bucket, module_target_allowed, parser_bin, remote_state)
    scan.run()
    return scan.findings, scan.tree


def preinit_policy_findings(root_dir: str, *, product_id: str, state_bucket: str,
                            module_target_allowed: Callable[[str], bool],
                            parser_bin: Optional[str] = None) -> List[Dict[str, str]]:
    """Every pre-init policy finding of the configuration rooted at `root_dir` ([] = allowed); see the section
    comments. Each finding is {"code", "file" (path relative to `root_dir`), "detail"}. `state_bucket`: the bucket this
    run's backend uses (the only one a remote-state data source may read). `module_target_allowed(target)`: the
    workspace rule for a local module directory (`target` is the normalized path relative to the root, for example
    `infra/modules/x` or `../modules/x`)."""
    return preinit_scan(root_dir, product_id=product_id, state_bucket=state_bucket,
                        module_target_allowed=module_target_allowed, parser_bin=parser_bin)[0]


def engine_version_findings(engine: str, version: str) -> List[Dict[str, str]]:
    """POLICY.ENGINE_VERSION_NOT_CHECKED for an engine outside POLICY_CHECKED_ENGINES."""
    if (engine, version) in POLICY_CHECKED_ENGINES:
        return []
    return [_finding(POLICY_ENGINE_VERSION_NOT_CHECKED, ".",
                     f"{engine} {version} is not an engine this policy's reading rules were checked against")]


# ----------------------------------------------------------------------------------------------- the engine's view
def _read_engine_json(path: str) -> Any:
    """An engine-written JSON file read with the duplicate-refusing reader; FileNotFoundError when absent."""
    with open(path, "r", encoding="utf-8", newline="") as fh:
        return load_json_no_duplicates(fh.read())


def engine_module_set_findings(root_dir: str, tree: ModuleTree) -> List[Dict[str, str]]:
    """The engine's installed module set must be a subset of the checked one: every key of
    `.terraform/modules/modules.json` is a key of `tree`, and its `Dir` resolves to one of that key's real
    directories (POLICY.MODULE_SET_MISMATCH). A missing or unreadable manifest while the configuration has module
    calls is POLICY.MODULE_MANIFEST_UNREADABLE."""
    path = os.path.join(root_dir, *_MODULE_MANIFEST)
    try:
        manifest = _read_engine_json(path)
    except FileNotFoundError:
        if not tree.has_calls:
            return []
        return [_finding(POLICY_MODULE_MANIFEST_UNREADABLE, ".", "the engine wrote no module manifest")]
    except (OSError, ValueError, RecursionError) as err:
        return [_finding(POLICY_MODULE_MANIFEST_UNREADABLE, ".", f"the module manifest is unreadable "
                                                                 f"({type(err).__name__})")]
    modules = manifest.get("Modules") if isinstance(manifest, dict) else None
    if not isinstance(modules, list):
        return [_finding(POLICY_MODULE_MANIFEST_UNREADABLE, ".", "the module manifest has no module list")]
    out: List[Dict[str, str]] = []
    for mod in modules:
        key = mod.get("Key") if isinstance(mod, dict) else None
        rel = mod.get("Dir") if isinstance(mod, dict) else None
        if not isinstance(key, str) or not isinstance(rel, str):
            out.append(_finding(POLICY_MODULE_MANIFEST_UNREADABLE, ".", "a module manifest entry has no Key / Dir"))
            continue
        real = os.path.realpath(os.path.join(root_dir, rel))
        if real not in tree.dirs.get(key, set()):
            out.append(_finding(POLICY_MODULE_SET_MISMATCH, ".",
                                f"the engine installed module {key!r} from a directory the policy did not check"))
    return out


# The backend record the engine writes after `init` (`.terraform/terraform.tfstate`): logged only in this release.
BACKEND_RECORD_OBSERVED = "BACKEND_RECORD_OBSERVED"
_BACKEND_RECORD_LOGGED_VALUES = ("bucket", "prefix")


def backend_record_summary(root_dir: str) -> Dict[str, Any]:
    """The initialized backend record's shape: `type`, the sorted `config` key names, for each key whether it is null,
    and the values of `bucket` and `prefix` only (no other value, never a credential). {"readable": False, ...} when
    the record is absent or unreadable."""
    path = os.path.join(root_dir, ".terraform", "terraform.tfstate")
    try:
        record = _read_engine_json(path)
    except (OSError, ValueError, RecursionError) as err:
        return {"readable": False, "reason": type(err).__name__}
    backend = record.get("backend") if isinstance(record, dict) else None
    if not isinstance(backend, dict):
        return {"readable": True, "type": None, "config_keys": [], "null_keys": [], "values": {}}
    config = backend.get("config") if isinstance(backend.get("config"), dict) else {}
    return {"readable": True, "type": backend.get("type") if isinstance(backend.get("type"), str) else None,
            "config_keys": sorted(config), "null_keys": sorted(k for k, v in config.items() if v is None),
            "values": {k: config[k] for k in _BACKEND_RECORD_LOGGED_VALUES
                       if isinstance(config.get(k), str)}}


def module_resource_bodies(module_dir: str) -> Optional[Dict[Tuple[str, str], Dict[str, Any]]]:
    """{(resource type, name): body} of one module directory as python-hcl2 / json read it (FD-7L 2b review F1: the
    content policy checks that an unknown identity attribute is a bare reference in the workload's own HCL). None
    when any configuration file cannot be read under the source-reading contract; a resource that an override file
    also declares maps to None (its effective expression is a merge the platform does not reconstruct), so the caller
    refuses it."""
    bodies: Dict[Tuple[str, str], Any] = {}
    for name, path in configuration_files(module_dir):
        src = read_source(path, name, name)
        if src.findings or not isinstance(src.doc, dict):
            return None
        for entry in _entries(src.doc.get("resource")):
            for rtype, by_name in entry.items():
                for named in _entries(by_name):
                    for rname, body in named.items():
                        key = (rtype, rname)
                        if is_override_file(name) or key in bodies:
                            bodies[key] = None
                        else:
                            bodies[key] = body if isinstance(body, dict) else None
    return bodies
