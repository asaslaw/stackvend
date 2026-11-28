#!/usr/bin/env python3
"""
F821 (undefined name) / F811 (redefined unused name) / C901 (function too complex) ratchet for CI (FD-60, FD-4AH,
FD-85; red-team F10).

The baseline is a multiset of fingerprints ``path|code|symbol`` (no line numbers, so unrelated edits do not churn it).
CI fails on any fingerprint whose count exceeds the baseline: one lane fixing an F821 cannot hide another lane adding
one. The baseline may only shrink (.github/scripts/allowlist_guard.py compares it with the base branch).

  python .github/scripts/ruff_ratchet.py                 # check (exit 1 on new findings)
  python .github/scripts/ruff_ratchet.py --update        # rewrite the baseline (only ever to remove entries)
  python .github/scripts/ruff_ratchet.py --list-files    # the checked file list, NUL-separated (CI's py_compile input)

ruff runs with --isolated (no repo/user config can exclude files or disable rules), --no-cache and --ignore-noqa
(code red-team finding 5: a `# noqa: F821` comment must not hide a new undefined name from the ratchet; the two test
harnesses that used such comments now bind their exec()-defined names explicitly).

C901 (FD-85, docs/planning/code-readability-plan.md section 2): a function whose mccabe complexity is above
MAX_COMPLEXITY. Its fingerprint is ``path|C901|name``: no line, no score, so a listed function may grow (count-only);
a new function above the threshold is a new fingerprint and fails. C901 findings under the paths the public export
drops (C901_EXCLUDED, the EXCLUDES of scripts/release/fresh_history.sh; tests/test_release_onto.py checks both
directions) are not counted, so the public tree and the private one hold the same C901 list. F821/F811 keep the full
file set. Check mode also fails on a "fixed" C901 entry (a listed function now at or below the threshold, or gone):
remove it with --update in the same change, so a freed slot cannot be reused later. The baseline records ``select``
and ``max_complexity``; check mode refuses a baseline whose values differ from this script's, or that lacks either.

One F811 shape is not counted: a function parameter, or an assignment local to a function, that shadows a module-level
import (the pytest pattern ``from support import gw`` then ``def test_x(gw)``). It rebinds nothing outside the function.
That is decided from ruff's location and the file's AST, one finding at a time. Everything else stays reported:
duplicate ``def test_x`` (the first one silently never runs), re-imports, module-level and class-level rebinding,
``global`` assignments. A file Python cannot parse keeps all its findings and is named on stderr.

The file list and ruff's own input fail closed (FD-162, docs/implemented/fd162-ci-hardening-plan.md rows 2-3; exit 2 with
a code): every tracked ``*.py`` must be a regular file inside the checkout (TRACKED_PY_NOT_REGULAR: ruff and py_compile
follow a symlink or a submodule), no bytecode may be tracked (TRACKED_BYTECODE: Python loads a committed ``.pyc``
instead of the reviewed source), the list may not be empty (NO_TRACKED_FILES: ruff given no paths lints ``.``), the
files go after ``--`` (a file named ``--output-file=x.py`` is a path, not an option), ruff runs without any ``RUFF_*``
variable (RUFF_OUTPUT_FILE would redirect its JSON), and empty ruff output is an error (RUFF_NO_OUTPUT), never zero
findings.
"""
import argparse
import ast
import collections
import io
import json
import os
import re
import stat
import subprocess
import sys
import tokenize

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BASELINE = os.path.join(ROOT, ".github", "lint-baseline.json")
SELECT = "F821,F811,C901"
MAX_COMPLEXITY = 15
# scripts/release/fresh_history.sh EXCLUDES (not exported): C901 is not counted under these paths (a directory or an
# exact file). tests/test_release_onto.py::test_c901_excluded_matches_the_export_excludes checks both directions.
C901_EXCLUDED = ("docs", "eval/cassettes", "eval/.deps", "eval/.tofu-mirror", "eval/.tofu-mirror-prod",
                 "eval/.tofu-cache", "eval/.tools", "scripts/release", "tests/test_release_fresh_history.py",
                 "tests/test_release_onto.py", "eval/baseline/manifest.json", "eval/baseline/summary.json",
                 "eval/baseline/SCOREBOARD.md")
_SYMBOL = re.compile(r"`([^`]+)`")
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
_SCOPES = _FUNCTIONS + (ast.ClassDef, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)


class BaselineMismatch(Exception):
    """The baseline was not written with this script's SELECT / MAX_COMPLEXITY (check mode refuses it)."""


class RatchetError(Exception):
    """A refusal with a code (AGENTS.md invariant 8: fail closed, never a pass on input the ratchet did not check);
    main prints ``ERROR: <detail> (<code>)`` and exits 2."""

    def __init__(self, code, detail):
        super().__init__(f"{detail} ({code})")
        self.code = code


def _relpath(item):
    return os.path.relpath(item["filename"], ROOT).replace(os.sep, "/")


def fingerprint(item):
    m = _SYMBOL.search(item.get("message", ""))
    return f"{_relpath(item)}|{item['code']}|{m.group(1) if m else item.get('message', '')}"


def c901_excluded(path):
    """True when a repo-relative path is one of C901_EXCLUDED or under one of them."""
    return any(path == rel or path.startswith(rel + "/") for rel in C901_EXCLUDED)


def drop_excluded_c901(items):
    """Split ruff's JSON findings into (kept, number dropped). Only C901 under C901_EXCLUDED is ever dropped."""
    kept = [i for i in items if not (i.get("code") == "C901" and c901_excluded(_relpath(i)))]
    return kept, len(items) - len(kept)


def _in_scope(nodes):
    """Yield ``nodes`` and their descendants, without entering a nested scope (the scope's own node is yielded)."""
    stack = list(nodes)
    while stack:
        node = stack.pop()
        yield node
        if not isinstance(node, _SCOPES):
            stack.extend(ast.iter_child_nodes(node))


def _module_imports(tree):
    names = set()
    for node in _in_scope(tree.body):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names.update(alias.asname or alias.name.split(".")[0] for alias in node.names)
    return names


def _target_names(target):
    if isinstance(target, ast.Name):
        yield target
    elif isinstance(target, (ast.Tuple, ast.List)):
        for element in target.elts:
            yield from _target_names(element)
    elif isinstance(target, ast.Starred):
        yield from _target_names(target.value)


def _parameters(func):
    args = func.args
    return [*args.posonlyargs, *args.args, *args.kwonlyargs, *filter(None, (args.vararg, args.kwarg))]


def _local_assignments(func):
    body = func.body if isinstance(func.body, list) else [func.body]
    nodes = list(_in_scope(body))
    outer = {name for n in nodes if isinstance(n, (ast.Global, ast.Nonlocal)) for name in n.names}
    for node in nodes:
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)):
            targets = [node.target]
        else:
            continue
        for target in targets:
            for name in _target_names(target):
                if name.id not in outer:  # a `global x` assignment does rebind the module-level name
                    yield name


def import_shadow_sites(source):
    """(row, column) of each parameter / function-local assignment named after a module-level import.

    ``source`` is the file's bytes. Rows and columns are 1-based and count characters, as ruff's JSON does; ``ast``
    counts UTF-8 bytes. Raises what the parse raises: the caller decides what an unparseable file means.
    """
    encoding, _ = tokenize.detect_encoding(io.BytesIO(source).readline)
    text = source.decode(encoding)
    tree = ast.parse(text)
    lines = text.encode("utf-8").splitlines()
    imports = _module_imports(tree)
    sites = set()
    for func in ast.walk(tree):
        if isinstance(func, _FUNCTIONS):
            for node in _parameters(func):
                if node.arg in imports:
                    sites.add((node.lineno, node.col_offset))
            for node in _local_assignments(func):
                if node.id in imports:
                    sites.add((node.lineno, node.col_offset))
    return {(row, len(lines[row - 1][:col].decode("utf-8")) + 1) for row, col in sites}


def drop_import_shadows(items):
    """Split ruff's JSON findings into (kept, number skipped, unparseable paths). Only F811 is ever skipped."""
    kept, skipped, unparseable, sites_by_file = [], 0, [], {}
    for item in items:
        if item.get("code") == "F811":
            path = item["filename"]
            if path not in sites_by_file:
                try:
                    with open(path, "rb") as fh:
                        sites_by_file[path] = import_shadow_sites(fh.read())
                except (OSError, SyntaxError, ValueError, RecursionError) as exc:
                    sites_by_file[path] = frozenset()
                    unparseable.append((path, exc))
            location = item["location"]
            if (location["row"], location["column"]) in sites_by_file[path]:
                skipped += 1
                continue
        kept.append(item)
    return kept, skipped, unparseable


_REGULAR_MODES = ("100644", "100755")


def _git_z(*args):
    """The NUL-separated entries git prints; surrogateescape keeps a non-UTF-8 name byte for byte. A failing git is
    GIT_LS_FILES_FAILED (exit 2), not a traceback."""
    try:
        res = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, encoding="utf-8",
                             errors="surrogateescape")
    except OSError as exc:
        raise RatchetError("GIT_LS_FILES_FAILED", f"git {' '.join(args)} could not run: {exc}") from exc
    if res.returncode != 0:
        raise RatchetError("GIT_LS_FILES_FAILED", f"git {' '.join(args)} failed (exit {res.returncode}): "
                           f"{(res.stderr or '').strip()[:200]}")
    return [entry for entry in res.stdout.split("\0") if entry]


def _is_bytecode(path):
    # lower-cased: on a case-insensitive file system (macOS, Windows defaults) a __PYCACHE__/x.PYC loads too
    parts = path.lower().split("/")
    return parts[-1].endswith(".pyc") or "__pycache__" in parts


def _check_regular(path, mode, root):
    """Refuse an index entry that is not a regular file (a symlink 120000 or submodule 160000 is followed by ruff and
    py_compile), is not one on disk, or resolves outside the checkout (a symlinked directory earlier in the path)."""
    full = os.path.join(ROOT, path)
    try:
        regular = stat.S_ISREG(os.lstat(full).st_mode)
    except OSError:
        regular = False
    if mode not in _REGULAR_MODES or not regular or not os.path.realpath(full).startswith(root + os.sep):
        raise RatchetError("TRACKED_PY_NOT_REGULAR", f"{path} (index mode {mode}) is not a regular file inside the "
                           "checkout; ruff and py_compile would follow it")


def tracked_py_files():
    """The tracked ``*.py`` files ruff and CI's py_compile check, after the FD-162 checks (RatchetError otherwise)."""
    bytecode = [p for p in _git_z("ls-files", "-z") if _is_bytecode(p)]
    if bytecode:
        raise RatchetError("TRACKED_BYTECODE", f"tracked bytecode {', '.join(bytecode[:5])}: Python can load it "
                           "instead of the reviewed source; remove it from the repository")
    root = os.path.realpath(ROOT)
    files = []
    for entry in _git_z("ls-files", "-s", "-z", "--", "*.py"):
        meta, _, path = entry.partition("\t")
        _check_regular(path, meta.split(" ")[0], root)
        files.append(path)
    if not files:
        raise RatchetError("NO_TRACKED_FILES", "git lists no tracked *.py file; ruff given no paths would lint "
                           "the whole directory, untracked files included")
    return files


def _ruff_env():
    # RUFF_OUTPUT_FILE redirects the JSON (`--` does not stop it); --isolated --no-cache and the flags set the rest
    return {k: v for k, v in os.environ.items() if not k.startswith("RUFF_")}


def run_ruff(ruff):
    files = tracked_py_files()
    out = subprocess.run([ruff, "check", "--isolated", "--no-cache", "--ignore-noqa", "--select", SELECT,
                          "--config", f"lint.mccabe.max-complexity={MAX_COMPLEXITY}",
                          "--output-format", "json", "--exit-zero", "--", *files],
                         cwd=ROOT, check=True, capture_output=True, text=True, env=_ruff_env()).stdout
    if not out.strip():  # ruff prints `[]` for no findings: nothing at all means its output went elsewhere
        raise RatchetError("RUFF_NO_OUTPUT", "ruff printed nothing (its JSON is `[]` when there are no findings)")
    kept, excluded = drop_excluded_c901(json.loads(out))
    kept, skipped, unparseable = drop_import_shadows(kept)
    for path, exc in unparseable:
        print(f"WARNING: cannot parse {os.path.relpath(path, ROOT)} ({type(exc).__name__}: {exc}); "
              "all its F811 findings stay reported", file=sys.stderr)
    return collections.Counter(fingerprint(i) for i in kept), skipped, excluded


def load(path, strict=True):
    """The baseline's fingerprints. ``strict`` (check mode) raises BaselineMismatch for a missing file, or for a
    ``select`` / ``max_complexity`` that is absent or differs from SELECT / MAX_COMPLEXITY."""
    rel = os.path.relpath(path, ROOT)
    if not os.path.exists(path):
        if strict:
            raise BaselineMismatch(f"{rel} does not exist")
        return collections.Counter()
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if strict:
        if data.get("select") != SELECT:
            raise BaselineMismatch(f"{rel} has select {data.get('select', '(missing)')!r}; "
                                   f"this script selects {SELECT!r}")
        mc = data.get("max_complexity")
        if type(mc) is not int or mc != MAX_COMPLEXITY:
            raise BaselineMismatch(f"{rel} has max_complexity {data.get('max_complexity', '(missing)')!r}; "
                                   f"this script uses {MAX_COMPLEXITY}")
    return collections.Counter(data.get("fingerprints", {}))


def save(path, counter):
    data = {
        "_comment": "F821/F811/C901 fingerprints (path|code|symbol: count) accepted on main. May only shrink. "
                    "Regenerate with: python .github/scripts/ruff_ratchet.py --update",
        "select": SELECT,
        "max_complexity": MAX_COMPLEXITY,
        "total": sum(counter.values()),
        "fingerprints": dict(sorted(counter.items())),
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
        fh.write("\n")


def _list_files_main():
    """--list-files: the checked files, NUL-separated on stdout (nothing printed on a refusal)."""
    try:
        files = tracked_py_files()
    except RatchetError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    sys.stdout.flush()
    sys.stdout.buffer.write(b"".join(f.encode("utf-8", "surrogateescape") + b"\0" for f in files))
    sys.stdout.buffer.flush()
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ruff", default="ruff")
    ap.add_argument("--baseline", default=BASELINE)
    ap.add_argument("--update", action="store_true")
    ap.add_argument("--list-files", action="store_true", help="print the checked files NUL-separated and exit")
    args = ap.parse_args()
    if args.list_files:
        return _list_files_main()
    try:
        baseline = load(args.baseline, strict=not args.update)
    except BaselineMismatch as exc:
        print(f"ERROR: baseline mismatch: {exc}. Regenerate it with --update; a changed rule set or threshold is an "
              "owner-approved re-seed (docs/planning/behavior-change-register.md, FD-85-READABILITY)",
              file=sys.stderr)
        return 2
    try:
        current, skipped, excluded = run_ruff(args.ruff)
    except RatchetError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    new = current - baseline
    fixed = baseline - current
    fixed_c901 = collections.Counter({k: n for k, n in fixed.items() if k.split("|")[1:2] == ["C901"]})
    by_code = collections.Counter(k.split("|")[1] for k in current.elements())
    print(f"ruff {SELECT} (C901 above {MAX_COMPLEXITY}): {sum(current.values())} finding(s) {dict(by_code)}; "
          f"baseline {sum(baseline.values())}; new {sum(new.values())}; fixed {sum(fixed.values())}; "
          f"not counted (F811 parameter/local shadowing a module-level import) {skipped}; "
          f"not counted (C901 under paths the public export drops) {excluded}")
    if args.update:
        save(args.baseline, current)
        print(f"wrote {os.path.relpath(args.baseline, ROOT)}")
        return 0
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as fh:
            fh.write(f"- ruff {SELECT}: {sum(current.values())} accepted-baseline findings, "
                     f"{sum(new.values())} new, {sum(fixed.values())} fixed\n")
    if fixed - fixed_c901:
        print("Fixed since the baseline (shrink it with --update):")
        for k in sorted(fixed - fixed_c901):
            print(f"  - {k}")
    if new:
        print(f"NEW F821/F811/C901 findings (undefined / shadowed names crash at runtime; a function above complexity "
              f"{MAX_COMPLEXITY} must be split; fix them):")
        for k in sorted(new):
            print(f"  + {k}")
    if fixed_c901:
        print(f"FIXED C901 entries still in the baseline ({sum(fixed_c901.values())}): remove them with --update in "
              "this change, so a later function cannot take the freed slot:")
        for k in sorted(fixed_c901):
            print(f"  - {k}")
    return 1 if new or fixed_c901 else 0


if __name__ == "__main__":
    sys.exit(main())
