#!/usr/bin/env python3
"""
CI: the test-suite allow-lists may only SHRINK relative to the base branch (red-team F9/F10).

Checked against the base commit's copy of each file (``git ls-tree`` + ``git cat-file blob``):
  * .github/lint-baseline.json      no fingerprint count may grow, no new fingerprint, except a code the head newly
                                    selects (seeded once); select keeps every base code; max_complexity
                                    present and never raised (lint_problems)
  * tests/hermetic_known_leaks.py   KNOWN_LEAKS: no new nodeid, no later expiry
                                    FIRESTORE_ALLOWANCE: no new file, no higher count
                                    PREAMBLE_EXEMPT: no new file
                                    PENDING_LANE_FILES: no new path, no new check, no later expiry
The data module is read with ``ast`` (literal values only), never imported or executed.

Fail closed (FD-162, docs/implemented/fd162-ci-hardening-plan.md rows 4-5; exit 2 with a code, nothing checked): --base
must name a commit (BASE_NOT_FOUND; only its SHA reaches later git calls, after --end-of-options); each guarded file
must exist at the base (BASE_FILE_MISSING) as exactly one regular blob (BASE_READ_FAILED, also for any git error);
and, because conftest.py executes the whole data module, both its base and head versions must be UTF-8 data only
(LEAKS_NOT_DATA_ONLY, ``leaks_source``).

  python .github/scripts/allowlist_guard.py --base origin/main
"""
import argparse
import ast
import io
import json
import os
import re
import subprocess
import sys
import tokenize

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
LINT = ".github/lint-baseline.json"
LEAKS = "tests/hermetic_known_leaks.py"
LEGACY_SELECT = "F821,F811"  # what a baseline written before it recorded `select` held (FD-60)
LEAKS_NAMES = ("KNOWN_LEAKS", "FIRESTORE_ALLOWANCE", "PREAMBLE_EXEMPT", "PENDING_LANE_FILES")
_SHA = re.compile(r"[0-9a-f]{40}")
_OID = re.compile(rb"[0-9a-f]{40}")


class GuardError(Exception):
    """A refusal with a code (AGENTS.md invariant 8): main prints ``ERROR: <detail> (<code>)`` and exits 2."""

    def __init__(self, code, detail):
        super().__init__(f"{detail} ({code})")
        self.code = code


def resolve_base(base):
    """The 40-hex SHA of the commit ``base`` names. --end-of-options: a base shaped like an option (`--output=<file>`)
    is a revision, never an option (git < 2.30 rejects the marker under --verify: BASE_NOT_FOUND, closed)."""
    res = subprocess.run(["git", "rev-parse", "--verify", "--quiet", "--end-of-options", f"{base}^{{commit}}"],
                         cwd=ROOT, capture_output=True, text=True)
    sha = res.stdout.strip()
    if res.returncode != 0 or not _SHA.fullmatch(sha):
        raise GuardError("BASE_NOT_FOUND", f"base {base!r} is not a commit in this checkout; nothing was checked")
    return sha


def _blob_oid(entries, sha, path):
    """The object id of the one ls-tree entry for ``path``: exactly that path, a regular (non-link) blob."""
    meta, _, name = entries[0].partition(b"\t")
    fields = meta.split(b" ")
    if (len(entries) != 1 or name != path.encode() or len(fields) != 3 or fields[0] not in (b"100644", b"100755")
            or fields[1] != b"blob" or not _OID.fullmatch(fields[2])):
        raise GuardError("BASE_READ_FAILED", f"{path} at base {sha} is not one regular file: {entries[:2]!r}")
    return fields[2].decode()


def git_show(sha, path):
    """The bytes of ``path`` at commit ``sha`` (from resolve_base). Never None: a missing file or a failed read used to
    read as "first introduction", which skipped every check. Both guarded files exist on every base in use (added
    2026-10-12, before every public base): deleting one means changing this guard in the same change."""
    res = subprocess.run(["git", "ls-tree", "-z", "--end-of-options", sha, "--", path], cwd=ROOT, capture_output=True)
    if res.returncode != 0:
        raise GuardError("BASE_READ_FAILED", f"git ls-tree {sha} -- {path} failed (exit {res.returncode})")
    entries = [e for e in res.stdout.split(b"\0") if e]
    if not entries:
        raise GuardError("BASE_FILE_MISSING", f"{path} does not exist at base {sha}; nothing was checked")
    oid = _blob_oid(entries, sha, path)
    blob = subprocess.run(["git", "cat-file", "blob", oid], cwd=ROOT, capture_output=True)
    if blob.returncode != 0:
        raise GuardError("BASE_READ_FAILED", f"git cat-file blob {oid} ({path} at {sha}) failed "
                         f"(exit {blob.returncode})")
    return blob.stdout


def read_head(path):
    p = os.path.join(ROOT, path)
    if not os.path.exists(p):
        return None
    with open(p, encoding="utf-8") as fh:
        return fh.read()


def read_head_bytes(path):
    p = os.path.join(ROOT, path)
    if not os.path.exists(p):
        return None
    with open(p, "rb") as fh:
        return fh.read()


def _base_lint_text(raw, sha):
    """The base lint baseline as text, when it is a UTF-8 JSON object (BASE_READ_FAILED otherwise)."""
    try:
        text = raw.decode("utf-8")
        doc = json.loads(text)
    except ValueError as exc:  # UnicodeDecodeError and JSONDecodeError
        raise GuardError("BASE_READ_FAILED", f"{LINT} at base {sha} is not UTF-8 JSON ({type(exc).__name__})") from exc
    if not isinstance(doc, dict):
        raise GuardError("BASE_READ_FAILED", f"{LINT} at base {sha} is not a JSON object")
    return text


def _literal(node):
    # frozenset({...}) / set() are the only non-literal shapes the data module uses: one positional argument at most,
    # no keywords (anything else would be code the guard never evaluates but conftest.py runs)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("frozenset", "set"):
        if len(node.args) > 1 or node.keywords:
            raise ValueError(f"{node.func.id}() takes one positional argument here, no keywords")
        return set(ast.literal_eval(node.args[0])) if node.args else set()
    return ast.literal_eval(node)


def _not_data(line, why):
    return GuardError("LEAKS_NOT_DATA_ONLY", f"{LEAKS}:{line}: {why}")


def _guarded_name(node):
    """The name of a `NAME = <value>` statement with a single Name target from LEAKS_NAMES, else None."""
    if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
        return node.targets[0].id if node.targets[0].id in LEAKS_NAMES else None
    return None


def _check_data_only(tree):
    """An optional docstring first, then only `NAME = <literal>` for the four guarded names, each at most once."""
    seen = set()
    for index, node in enumerate(tree.body):
        if index == 0 and isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) \
                and isinstance(node.value.value, str):
            continue
        name = _guarded_name(node)
        if name is None or name in seen:
            raise _not_data(node.lineno, f"only `NAME = <literal>` for {', '.join(LEAKS_NAMES)} (each once) and a "
                                         "first docstring are allowed")
        seen.add(name)
        try:
            _literal(node.value)
        except (ValueError, TypeError, SyntaxError, RecursionError) as exc:
            raise _not_data(node.lineno, f"the value of {name} is not a literal ({exc})") from exc


def leaks_source(raw):
    """The text of a known-leaks file version (bytes) when it is UTF-8 data only, else GuardError. conftest.py executes
    the whole file and Python honours a coding line (`# coding: utf-7` can hide an assignment in what UTF-8 reads as a
    comment), so tokenize must report exactly utf-8 (refusing `utf8`, a BOM's utf-8-sig and every other name), and the
    bytes parsed the way Python reads them must give the same tree as the UTF-8 text: detect_encoding splits lines on
    \n only, while Python first turns a bare \r into a line end and can then find a cookie on line 2."""
    try:
        encoding, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
    except SyntaxError as exc:
        raise _not_data(1, f"no usable encoding ({exc})") from exc
    if encoding != "utf-8":
        raise _not_data(1, f"encoding {encoding!r}; only utf-8 is accepted")
    try:
        text = raw.decode("utf-8")
        text_tree = ast.parse(text)
        tree = ast.parse(raw)  # bytes: Python's own decoding (line ends, coding line, BOM)
    except (ValueError, SyntaxError, RecursionError) as exc:  # UnicodeDecodeError is a ValueError
        raise _not_data(getattr(exc, "lineno", None) or 1, f"not valid UTF-8 Python ({type(exc).__name__})") from exc
    if ast.dump(tree) != ast.dump(text_tree):
        raise _not_data(1, "Python reads these bytes differently from their UTF-8 text (a coding line after a bare "
                           "carriage return?)")
    _check_data_only(tree)
    return text


def leaks_data(src):
    out = {"KNOWN_LEAKS": {}, "FIRESTORE_ALLOWANCE": {}, "PREAMBLE_EXEMPT": set(), "PENDING_LANE_FILES": {}}
    if src is None:
        return out
    for node in ast.parse(src).body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            if name in out:
                out[name] = _literal(node.value)
    return out


def lint_data(src):
    return json.loads(src) if src else {}


def _codes(select):
    return {c.strip() for c in select.split(",") if c.strip()} if isinstance(select, str) else set()


def _is_int(value):
    return type(value) is int


def lint_problems(base_src, head_src):
    """Shrink-only problems of .github/lint-baseline.json (head vs base sources). Unit-tested in
    tests/test_ruff_ratchet.py.

    * every code in the base's ``select`` stays selected (head ``select`` is a superset of base ``select``);
    * a fingerprint of a code in base ``select`` may not be added or grow;
    * a fingerprint of a code the head newly selects (in head ``select``, not in base ``select``) may be added: a newly
      selected code seeds its list once, after which the base selects it and it is shrink-only (FD-85 seeding rule);
    * head ``max_complexity`` must be an integer, and no higher than base's when the base records one.
    A base that predates the ``select`` key is read as LEGACY_SELECT, the only codes such a baseline ever held."""
    problems = []
    if base_src is None:  # first introduction of the file is allowed
        return problems
    base, head = lint_data(base_src), lint_data(head_src)
    base_select = _codes(base.get("select", LEGACY_SELECT))
    head_select = _codes(head.get("select"))
    seeding = head_select - base_select
    for code in sorted(base_select - head_select):
        problems.append(f"{LINT}: select no longer includes {code} (head select must include every base code)")
    base_fp, head_fp = base.get("fingerprints", {}), head.get("fingerprints", {})
    for fp, n in sorted(head_fp.items()):
        old = base_fp.get(fp, 0)
        if n <= old:
            continue
        parts = fp.split("|")
        if len(parts) == 3 and parts[1] in seeding:  # exactly path|code|symbol: a '|' in a path never seeds
            continue  # seeds the list of a code the head newly selects
        problems.append(f"{LINT}: '{fp}' grew {old} -> {n}")
    head_mc, base_mc = head.get("max_complexity"), base.get("max_complexity")
    if not _is_int(head_mc):
        problems.append(f"{LINT}: max_complexity is {head_mc!r} (missing or not an integer)")
    elif _is_int(base_mc) and head_mc > base_mc:
        problems.append(f"{LINT}: max_complexity raised {base_mc} -> {head_mc} (the threshold may only go down)")
    return problems


def leaks_problems(base_src, head_src):
    """Shrink-only problems of tests/hermetic_known_leaks.py (head vs base sources). Unit-tested in
    tests/test_hermetic_guard.py."""
    problems = []
    if base_src is None:  # first introduction of the file is allowed
        return problems
    base, head = leaks_data(base_src), leaks_data(head_src)
    for nodeid, meta in head["KNOWN_LEAKS"].items():
        old = base["KNOWN_LEAKS"].get(nodeid)
        if old is None:
            problems.append(f"{LEAKS}: new KNOWN_LEAKS entry {nodeid} (fix the test instead)")
        elif str(meta.get("expires", "")) > str(old.get("expires", "")):
            problems.append(f"{LEAKS}: KNOWN_LEAKS expiry extended for {nodeid}")
    for path, n in head["FIRESTORE_ALLOWANCE"].items():
        if n > base["FIRESTORE_ALLOWANCE"].get(path, 0):
            problems.append(f"{LEAKS}: FIRESTORE_ALLOWANCE[{path}] grew {base['FIRESTORE_ALLOWANCE'].get(path, 0)}"
                            f" -> {n} (inject a fake db instead)")
    for path in sorted(head["PREAMBLE_EXEMPT"] - base["PREAMBLE_EXEMPT"]):
        problems.append(f"{LEAKS}: new PREAMBLE_EXEMPT entry {path} (start the file with `import hermetic_guard`)")
    # Registered once, by lane 2, for other lanes' not-yet-merged files (code-RT finding 3). Never grows.
    for path, meta in head["PENDING_LANE_FILES"].items():
        old = base["PENDING_LANE_FILES"].get(path)
        if old is None:
            problems.append(f"{LEAKS}: new PENDING_LANE_FILES entry {path} (add the preamble / child_env instead)")
            continue
        if set(meta.get("checks", ())) - set(old.get("checks", ())):
            problems.append(f"{LEAKS}: PENDING_LANE_FILES[{path}] exempts more checks than on the base branch")
        if str(meta.get("expires", "")) > str(old.get("expires", "")):
            problems.append(f"{LEAKS}: PENDING_LANE_FILES expiry extended for {path}")
    return problems


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True, help="base ref, e.g. origin/main")
    args = ap.parse_args()
    # Fail closed: a base that is not a commit, or a base file that cannot be read, would otherwise read as "first
    # introduction" (all checks skipped); the known-leaks file is checked as data only at both ends.
    try:
        sha = resolve_base(args.base)
        problems = lint_problems(_base_lint_text(git_show(sha, LINT), sha), read_head(LINT))
        head_leaks = read_head_bytes(LEAKS)
        problems += leaks_problems(leaks_source(git_show(sha, LEAKS)),
                                   None if head_leaks is None else leaks_source(head_leaks))
    except GuardError as exc:
        print(f"ERROR: {exc}")
        return 2

    if problems:
        print("Allow-lists may only shrink:")
        for p in problems:
            print("  - " + p)
        return 1
    print(f"allow-lists OK against {args.base}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
