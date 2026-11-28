"""
.github/scripts/ruff_ratchet.py: which F811 findings the CI ratchet does not count.

Only a parameter or function-local assignment shadowing a module-level import is skipped, decided from ruff's location
and the file's AST. The hand-written findings below pin the rule; the last test runs the real ruff (when it is on PATH)
so the location contract between ruff's JSON and ``ast`` is proven too.

The C901 ratchet (FD-85, docs/planning/code-readability-plan.md section 2) and the lint-baseline half of
.github/scripts/allowlist_guard.py are tested at the end of this file.
"""

import hermetic_guard  # noqa: F401,E402  (must stay the first import: tests/hermetic_guard.py)

import ast
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import textwrap
import types

import pytest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def _load_ratchet():
    spec = importlib.util.spec_from_file_location(
        "ruff_ratchet_under_test", os.path.join(REPO, ".github", "scripts", "ruff_ratchet.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ratchet = _load_ratchet()


def _finding(path, row, column, code="F811", symbol="gw"):
    return {
        "code": code,
        "filename": str(path),
        "location": {"row": row, "column": column},
        "message": f"Redefinition of unused `{symbol}` from line 1",
    }


def _write(tmp_path, source, name="sample.py"):
    path = tmp_path / name
    path.write_text(textwrap.dedent(source).lstrip("\n"), encoding="utf-8")
    return path


def _is_skipped(path, row, column):
    kept, skipped, unparseable = ratchet.drop_import_shadows([_finding(path, row, column)])
    assert unparseable == []
    assert skipped + len(kept) == 1
    return skipped == 1


@pytest.mark.parametrize("source,row,column", [
    pytest.param("from s import gw\n\ndef test_x(gw):\n    pass\n", 3, 12, id="positional"),
    pytest.param("from s import gw\n\nasync def test_x(gw):\n    pass\n", 3, 18, id="async"),
    pytest.param("from s import gw\n\ndef test_x(a, *, gw=None):\n    pass\n", 3, 18, id="keyword-only"),
    pytest.param("from s import gw\n\ndef test_x(*gw):\n    pass\n", 3, 13, id="varargs"),
    pytest.param("from s import gw\n\ndef test_x(gw: int = 1):\n    pass\n", 3, 12, id="annotated"),
    pytest.param("from s import gw\n\nclass T:\n    def test_x(self, gw):\n        pass\n", 4, 22, id="method"),
    pytest.param("from s import gw\n\nf = lambda gw: 1\n", 3, 12, id="lambda"),
    pytest.param("import s.gw as gw\n\ndef test_x(gw):\n    pass\n", 3, 12, id="import-as"),
    pytest.param("try:\n    import gw\nexcept ImportError:\n    gw = None\n\ndef test_x(gw):\n    pass\n", 6, 12,
                 id="import-under-module-level-try"),
])
def test_parameter_shadowing_a_module_import_is_skipped(tmp_path, source, row, column):
    assert _is_skipped(_write(tmp_path, source), row, column)


@pytest.mark.parametrize("source,row,column", [
    pytest.param("from s import gw\n\ndef test_x():\n    gw = 1\n", 4, 5, id="plain"),
    pytest.param("from s import gw\n\ndef test_x():\n    a, (gw, b) = 1, (2, 3)\n", 4, 9, id="unpacking"),
    pytest.param("from s import gw\n\ndef test_x():\n    a, *gw = [1]\n", 4, 9, id="starred"),
    pytest.param("from s import gw\n\ndef test_x():\n    gw: int = 1\n", 4, 5, id="annotated"),
    pytest.param("from s import gw\n\ndef test_x():\n    if (gw := 1):\n        pass\n", 4, 9, id="walrus"),
    pytest.param("from s import gw\n\ndef test_x():\n    if True:\n        gw = 1\n", 5, 9, id="nested-block"),
])
def test_local_assignment_shadowing_a_module_import_is_skipped(tmp_path, source, row, column):
    assert _is_skipped(_write(tmp_path, source), row, column)


def test_duplicate_test_function_is_still_reported(tmp_path):
    """The first `def test_x` silently never runs: the finding the ratchet exists for."""
    path = _write(tmp_path, "def test_x():\n    pass\n\ndef test_x():\n    pass\n")
    kept, skipped, _ = ratchet.drop_import_shadows([_finding(path, 4, 5, symbol="test_x")])
    assert skipped == 0 and len(kept) == 1


def test_function_named_like_a_module_import_is_still_reported(tmp_path):
    assert not _is_skipped(_write(tmp_path, "from s import gw\n\ndef gw():\n    pass\n"), 3, 5)


@pytest.mark.parametrize("source,row,column", [
    pytest.param("import gw\nimport gw\n", 2, 8, id="module-level"),
    pytest.param("from s import gw\nfrom t import gw\n", 2, 15, id="from-import"),
    pytest.param("from s import gw\n\ndef test_x():\n    from t import gw\n", 4, 19, id="inside-a-function"),
])
def test_reimport_is_still_reported(tmp_path, source, row, column):
    assert not _is_skipped(_write(tmp_path, source), row, column)


@pytest.mark.parametrize("source,row,column", [
    pytest.param("from s import gw\ngw = 1\n", 2, 1, id="module-level-assignment"),
    pytest.param("from s import gw\n\nclass T:\n    gw = 1\n", 4, 5, id="class-level-assignment"),
    pytest.param("from s import gw\n\ndef test_x():\n    global gw\n    gw = 1\n", 5, 5, id="global-assignment"),
    pytest.param("from s import gw\n\ndef test_x():\n    def gw():\n        pass\n", 4, 9, id="nested-def"),
    pytest.param("from s import gw\n\ndef test_x():\n    for gw in []:\n        pass\n", 4, 9, id="for-target"),
    pytest.param("from s import gw\n\ndef test_x():\n    with open('f') as gw:\n        pass\n", 4, 23, id="with-target"),
    pytest.param("from s import gw\n\ndef test_x():\n    try:\n        pass\n    except E as gw:\n        pass\n", 6, 17,
                 id="except-name"),
    pytest.param("from s import gw\n\ndef test_x():\n    return [gw for gw in []]\n", 4, 20, id="comprehension"),
    pytest.param("def outer():\n    import gw\n    def inner(gw):\n        pass\n", 3, 15,
                 id="shadowing-a-function-level-import"),
    pytest.param("gw = object()\n\ndef test_x(gw):\n    pass\n", 3, 12, id="shadowing-a-non-import"),
])
def test_other_redefinitions_are_still_reported(tmp_path, source, row, column):
    assert not _is_skipped(_write(tmp_path, source), row, column)


def test_location_must_match_exactly(tmp_path):
    path = _write(tmp_path, "from s import gw\n\ndef test_x(gw):\n    pass\n")
    assert _is_skipped(path, 3, 12)
    assert not _is_skipped(path, 3, 13)
    assert not _is_skipped(path, 3, 11)
    assert not _is_skipped(path, 99, 12)


def test_columns_count_characters_not_bytes(tmp_path):
    """ast reports UTF-8 byte offsets, ruff reports characters."""
    path = _write(tmp_path, 'from s import gw\n\ndef test_x(a="\u00e9\U0001f600", gw=None):\n    pass\n')
    assert _is_skipped(path, 3, 20)
    assert not _is_skipped(path, 3, 25)


@pytest.mark.parametrize("content", [
    pytest.param(b"from s import gw\n\ndef test_x(gw:\n", id="syntax-error"),
    pytest.param(b"from s import gw\n\ndef test_x(gw):\n    pass\x00\n", id="null-byte"),
    pytest.param(b"from s import gw\n\ndef test_x(gw):\n    x = '\xff'\n", id="not-utf8"),
    pytest.param(b"# -*- coding: no-such-codec -*-\nfrom s import gw\n", id="unknown-codec"),
])
def test_unparseable_file_keeps_every_finding(tmp_path, content):
    path = tmp_path / "broken.py"
    path.write_bytes(content)
    items = [_finding(path, 3, 12), _finding(path, 3, 12, symbol="other")]
    kept, skipped, unparseable = ratchet.drop_import_shadows(items)
    assert kept == items and skipped == 0
    assert [p for p, _ in unparseable] == [str(path)]  # named once, however many findings the file has


def test_missing_file_keeps_its_finding(tmp_path):
    items = [_finding(tmp_path / "gone.py", 3, 12)]
    kept, skipped, unparseable = ratchet.drop_import_shadows(items)
    assert kept == items and skipped == 0 and len(unparseable) == 1


@pytest.mark.parametrize("code", ["F821", "F401", "E999", None])
def test_other_rule_codes_are_untouched(tmp_path, code):
    """Same location as a skippable shadow; no other code is even looked at, so an unparseable file adds no noise."""
    path = _write(tmp_path, "from s import gw\n\ndef test_x(gw):\n    pass\n")
    items = [_finding(path, 3, 12, code=code)]
    assert ratchet.drop_import_shadows(items) == (items, 0, [])
    missing = [_finding(tmp_path / "gone.py", 3, 12, code=code)]
    assert ratchet.drop_import_shadows(missing) == (missing, 0, [])


def _baseline_doc(fingerprints, **overrides):
    """The shape save() writes; ``overrides`` replace (or, with None, remove) its keys."""
    doc = {"select": ratchet.SELECT, "max_complexity": ratchet.MAX_COMPLEXITY, "fingerprints": fingerprints}
    for key, value in overrides.items():
        if value is None:
            doc.pop(key, None)
        else:
            doc[key] = value
    return doc


def _run_main(monkeypatch, tmp_path, findings, baseline, doc=None, update=False):
    """main() with `git ls-files` and ruff replaced by their canned output. ``doc`` replaces the whole baseline."""
    base = tmp_path / "baseline.json"
    base.write_text(json.dumps(_baseline_doc(baseline) if doc is None else doc), encoding="utf-8")

    def fake_run(cmd, **_kwargs):
        return types.SimpleNamespace(stdout="x.py\0" if cmd[0] == "git" else json.dumps(findings))

    monkeypatch.setattr(ratchet.subprocess, "run", fake_run)
    # FD-162: the tracked-file checks have their own tests (canned `git ls-files -s` below, a scratch repository for
    # --list-files); here the file list is given. raising=False: the same fixture also runs on the pre-FD-162 script.
    monkeypatch.setattr(ratchet, "tracked_py_files", lambda: ["x.py"], raising=False)
    monkeypatch.setattr(ratchet.sys, "argv", ["ruff_ratchet.py", "--baseline", str(base), *(["--update"] if update
                                                                                            else [])])
    monkeypatch.setattr(ratchet, "ROOT", str(tmp_path))
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    return ratchet.main()


def test_main_passes_on_a_shadow_and_fails_on_a_duplicate(monkeypatch, tmp_path, capsys):
    path = _write(tmp_path, "from s import gw\n\ndef test_x(gw):\n    pass\n\ndef test_x(gw):\n    pass\n")
    shadows = [_finding(path, 3, 12), _finding(path, 6, 12)]
    assert _run_main(monkeypatch, tmp_path, shadows, {}) == 0
    assert "new 0" in capsys.readouterr().out

    duplicate = _finding(path, 6, 5, symbol="test_x")
    assert _run_main(monkeypatch, tmp_path, [*shadows, duplicate], {}) == 1
    assert "+ sample.py|F811|test_x" in capsys.readouterr().out


def test_main_fails_loudly_on_an_unparseable_file(monkeypatch, tmp_path, capsys):
    path = tmp_path / "broken.py"
    path.write_bytes(b"from s import gw\n\ndef test_x(gw:\n")
    assert _run_main(monkeypatch, tmp_path, [_finding(path, 3, 12)], {}) == 1
    captured = capsys.readouterr()
    assert "+ broken.py|F811|gw" in captured.out
    assert "cannot parse broken.py" in captured.err


REAL_RUFF_SAMPLE = '''
from s import gw, other, third, fifth

import again
import again


def test_param(gw):
    pass


def test_local():
    other = 1
    return other


def test_unicode(a="\u00e9\U0001f600", third=None):
    pass


def test_dup():
    pass


def test_dup():
    pass


def test_reimport():
    from t import fifth
    return fifth
'''


def test_against_the_real_ruff(tmp_path):
    """Runs only where ruff is installed (the CI pytest job has none): ruff's JSON and ast must agree on locations."""
    ruff = shutil.which("ruff")
    if ruff is None:
        pytest.skip("ruff is not on PATH")
    path = _write(tmp_path, REAL_RUFF_SAMPLE)
    out = subprocess.run([ruff, "check", "--isolated", "--no-cache", "--ignore-noqa", "--select", "F811",
                          "--output-format", "json", "--exit-zero", str(path)],
                         check=True, capture_output=True, text=True, cwd=tmp_path).stdout
    items = json.loads(out)
    assert len(items) == 6, items  # ruff still reports every shape the ratchet then sorts
    kept, skipped, unparseable = ratchet.drop_import_shadows(items)
    assert unparseable == []
    assert skipped == 3
    assert sorted(ratchet._SYMBOL.search(i["message"]).group(1) for i in kept) == ["again", "fifth", "test_dup"]


# ------------------------------------------------------------------------------------------------ C901 (FD-85)
def _load_guard():
    spec = importlib.util.spec_from_file_location(
        "allowlist_guard_under_ratchet_test", os.path.join(REPO, ".github", "scripts", "allowlist_guard.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


guard = _load_guard()


def _c901(path, name, score=16):
    return {"code": "C901", "filename": str(path), "location": {"row": 1, "column": 1},
            "message": f"`{name}` is too complex ({score} > {ratchet.MAX_COMPLEXITY})"}


def _f821(path, name):
    return {"code": "F821", "filename": str(path), "location": {"row": 1, "column": 1},
            "message": f"Undefined name `{name}`"}


def _pinned_ruff_or_skip():
    """The real ruff, only when it is the version ci.yml pins (messages and scores are version-specific)."""
    ruff = shutil.which("ruff")
    if ruff is None:
        pytest.skip("ruff is not on PATH")
    with open(os.path.join(REPO, ".github", "workflows", "ci.yml"), encoding="utf-8") as fh:
        pin = re.search(r'^\s*RUFF_VERSION:\s*"([^"]+)"', fh.read(), re.M).group(1)
    version = subprocess.run([ruff, "--version"], check=True, capture_output=True, text=True).stdout.split()[-1]
    if version != pin:
        pytest.skip(f"ruff {version} is not the ci.yml pin {pin}")
    return ruff


def _complex_source(name, branches=16, noqa=False):
    """A function of mccabe complexity ``branches + 1``."""
    body = "".join(f"    if x == {i}:\n        return {i}\n" for i in range(branches))
    return f"def {name}(x):{'  # noqa: C901' if noqa else ''}\n{body}    return -1\n"


def _ls_files_stdout(cmd, modes):
    """What `git ls-files` prints for ``modes`` ({path: mode}): the index format for `-s`, plain names otherwise."""
    if "-s" in cmd:
        return "".join(f"{mode} {'0' * 40} 0\t{rel}\0" for rel, mode in sorted(modes.items()))
    return "".join(f"{rel}\0" for rel in sorted(modes))


def _run_main_real_ruff(monkeypatch, tmp_path, ruff, files, baseline):
    """main() with the real ruff over ``files`` (written under tmp_path): only `git ls-files` is canned (FD-162: in the
    index format for `git ls-files -s`, plain names for the bytecode check's `git ls-files -z`)."""
    for rel, source in files.items():
        _write(tmp_path, source, name=rel)
    base = tmp_path / "baseline.json"
    base.write_text(json.dumps(_baseline_doc(baseline)), encoding="utf-8")
    real_run = subprocess.run

    def fake_run(cmd, **kwargs):
        if cmd[0] == "git":
            return types.SimpleNamespace(stdout=_ls_files_stdout(cmd, {rel: "100644" for rel in files}),
                                         returncode=0)
        return real_run(cmd, **kwargs)

    monkeypatch.setattr(ratchet.subprocess, "run", fake_run)
    monkeypatch.setattr(ratchet.sys, "argv", ["ruff_ratchet.py", "--ruff", ruff, "--baseline", str(base)])
    monkeypatch.setattr(ratchet, "ROOT", str(tmp_path))
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    return ratchet.main()


def test_c901_today_s_tree_passes_with_the_committed_baseline():
    """Test 1: the committed baseline is what the pinned ruff finds on this tree (no new, no fixed C901 entry)."""
    ruff = _pinned_ruff_or_skip()
    r = subprocess.run([sys.executable, os.path.join(".github", "scripts", "ruff_ratchet.py"), "--ruff", ruff],
                       cwd=REPO, capture_output=True, text=True, timeout=600, env=hermetic_guard.child_env())
    assert r.returncode == 0, r.stdout + r.stderr
    assert "new 0; fixed 0;" in r.stdout


def test_c901_new_function_fails_in_a_listed_and_an_unlisted_file(monkeypatch, tmp_path, capsys):
    """Test 2: a new function over the threshold fails, named, whether or not its file already has a listed one."""
    listed = {"listed.py|C901|old_busy": 1}
    keep = _c901(tmp_path / "listed.py", "old_busy", 40)
    assert _run_main(monkeypatch, tmp_path, [keep], listed) == 0
    assert "new 0; fixed 0;" in capsys.readouterr().out
    for finding, key in ((_c901(tmp_path / "listed.py", "new_busy"), "listed.py|C901|new_busy"),
                         (_c901(tmp_path / "other.py", "new_busy"), "other.py|C901|new_busy")):
        assert _run_main(monkeypatch, tmp_path, [keep, finding], listed) == 1
        out = capsys.readouterr().out
        assert f"+ {key}" in out and "NEW F821/F811/C901" in out


def test_c901_listed_function_may_grow_count_only(monkeypatch, tmp_path, capsys):
    """Gap (d), by design: a listed function's score is not stored, so it may grow (plan Q2)."""
    assert _run_main(monkeypatch, tmp_path, [_c901(tmp_path / "a.py", "busy", 99)], {"a.py|C901|busy": 1}) == 0


def test_c901_fixed_entry_fails_check_mode_until_update_removes_it(monkeypatch, tmp_path, capsys):
    """Test 3 (ratchet half, gap c): a listed function now <= the threshold fails check mode until --update."""
    listed = {"a.py|C901|busy": 1, "a.py|C901|still": 1}
    findings = [_c901(tmp_path / "a.py", "still")]  # `busy` dropped to <= 15: ruff no longer reports it
    assert _run_main(monkeypatch, tmp_path, findings, listed) == 1
    out = capsys.readouterr().out
    assert "FIXED C901 entries still in the baseline (1)" in out and "- a.py|C901|busy" in out
    assert "+ " not in out
    assert _run_main(monkeypatch, tmp_path, findings, listed, update=True) == 0
    written = json.loads((tmp_path / "baseline.json").read_text(encoding="utf-8"))
    assert written["fingerprints"] == {"a.py|C901|still": 1}
    assert _run_main(monkeypatch, tmp_path, findings, written["fingerprints"]) == 0


def test_fixed_f821_still_only_warns(monkeypatch, tmp_path, capsys):
    """Only C901 fails on a fixed entry; a fixed F821/F811 keeps the old shrink-with---update advice (exit 0)."""
    assert _run_main(monkeypatch, tmp_path, [], {"a.py|F821|gone": 1}) == 0
    out = capsys.readouterr().out
    assert "Fixed since the baseline" in out and "- a.py|F821|gone" in out and "FIXED C901" not in out


def test_c901_rename_is_a_new_key_and_the_old_key_is_fixed(monkeypatch, tmp_path, capsys):
    """Test 5: renaming a listed function fails (new fingerprint) and reports the old fingerprint as fixed."""
    findings = [_c901(tmp_path / "a.py", "renamed")]
    assert _run_main(monkeypatch, tmp_path, findings, {"a.py|C901|busy": 1}) == 1
    out = capsys.readouterr().out
    assert "+ a.py|C901|renamed" in out and "- a.py|C901|busy" in out


def test_update_writes_select_and_max_complexity(monkeypatch, tmp_path):
    """save() records the rule set and the threshold; --update re-seeds even from a mismatched baseline."""
    stale = {"select": "F821,F811", "fingerprints": {}}
    assert _run_main(monkeypatch, tmp_path, [_c901(tmp_path / "a.py", "busy")], {}, doc=stale, update=True) == 0
    written = json.loads((tmp_path / "baseline.json").read_text(encoding="utf-8"))
    assert written["select"] == ratchet.SELECT == "F821,F811,C901"
    assert written["max_complexity"] == ratchet.MAX_COMPLEXITY == 15
    assert written["fingerprints"] == {"a.py|C901|busy": 1} and written["total"] == 1


@pytest.mark.parametrize("doc", [
    pytest.param(_baseline_doc({}, select="F821,F811"), id="select-without-C901"),
    pytest.param(_baseline_doc({}, select="F821,F811,C901,E501"), id="select-with-more"),
    pytest.param(_baseline_doc({}, select=None), id="select-missing"),
    pytest.param(_baseline_doc({}, max_complexity=16), id="max-complexity-higher"),
    pytest.param(_baseline_doc({}, max_complexity=14), id="max-complexity-lower"),
    pytest.param(_baseline_doc({}, max_complexity="15"), id="max-complexity-string"),
    pytest.param(_baseline_doc({}, max_complexity=True), id="max-complexity-bool"),
    pytest.param(_baseline_doc({}, max_complexity=None), id="max-complexity-missing"),
    pytest.param({"fingerprints": {}}, id="both-missing"),
])
def test_check_mode_refuses_a_mismatched_baseline(monkeypatch, tmp_path, capsys, doc):
    """Test 7: a baseline not written with this script's SELECT / MAX_COMPLEXITY fails loudly, before ruff runs."""
    assert _run_main(monkeypatch, tmp_path, [], {}, doc=doc) == 2
    assert "ERROR: baseline mismatch" in capsys.readouterr().err


def test_check_mode_refuses_a_missing_baseline(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(ratchet.sys, "argv", ["ruff_ratchet.py", "--baseline", str(tmp_path / "absent.json")])
    monkeypatch.setattr(ratchet, "ROOT", str(tmp_path))
    monkeypatch.setattr(ratchet.subprocess, "run", lambda *a, **k: pytest.fail("ruff must not run"))
    assert ratchet.main() == 2
    assert "absent.json does not exist" in capsys.readouterr().err


def test_c901_noqa_does_not_hide_a_new_function(monkeypatch, tmp_path, capsys):
    """Test 6: `# noqa: C901` does not hide a new complex function (the ratchet runs ruff with --ignore-noqa)."""
    ruff = _pinned_ruff_or_skip()
    files = {"sample.py": _complex_source("hidden", noqa=True)}
    assert _run_main_real_ruff(monkeypatch, tmp_path, ruff, files, {}) == 1
    assert "+ sample.py|C901|hidden" in capsys.readouterr().out


def test_c901_real_ruff_message_yields_the_function_name(monkeypatch, tmp_path, capsys):
    """Test 8: real ruff's C901 message gives the bare function name (also for a method); the threshold is 15."""
    ruff = _pinned_ruff_or_skip()
    method = "class K:\n" + "".join(f"    {line}\n" for line in _complex_source("meth").splitlines())
    files = {"sample.py": _complex_source("busy") + "\n\n" + _complex_source("calm", branches=14),
             "methods.py": method}
    assert _run_main_real_ruff(monkeypatch, tmp_path, ruff, files, {}) == 1  # complexity 17 and 15
    out = capsys.readouterr().out
    assert "+ sample.py|C901|busy" in out and "+ methods.py|C901|meth" in out
    assert "calm" not in out  # complexity 15 is not above the threshold
    assert _run_main_real_ruff(monkeypatch, tmp_path, ruff, files,
                               {"sample.py|C901|busy": 1, "methods.py|C901|meth": 1}) == 0


@pytest.mark.parametrize("rel", ratchet.C901_EXCLUDED)
def test_c901_under_an_export_excluded_path_is_dropped(monkeypatch, tmp_path, capsys, rel):
    """Test 9: C901 under (or at) each C901_EXCLUDED path is not counted; F821 there still is.
    tests/test_release_onto.py checks C901_EXCLUDED against fresh_history.sh EXCLUDES in both directions."""
    path = tmp_path / rel if rel.endswith((".py", ".json", ".md")) else tmp_path / rel / "sub" / "x.py"
    monkeypatch.setattr(ratchet, "ROOT", str(tmp_path))
    kept, dropped = ratchet.drop_excluded_c901([_c901(path, "busy"), _f821(path, "nope")])
    assert dropped == 1 and [i["code"] for i in kept] == ["F821"]
    assert _run_main(monkeypatch, tmp_path, [_c901(path, "busy")], {}) == 0
    assert "not counted (C901 under paths the public export drops) 1" in capsys.readouterr().out


@pytest.mark.parametrize("rel", ["docsx/a.py", "doc/a.py", "src/docs/a.py", "scripts/release_x.py",
                                 "scripts/releases/a.py", "tests/test_release_onto_extra.py", "eval/cassettes2/a.py",
                                 "eval/run_child.py"])
def test_c901_excluded_paths_match_whole_components_only(monkeypatch, tmp_path, rel):
    monkeypatch.setattr(ratchet, "ROOT", str(tmp_path))
    assert ratchet.drop_excluded_c901([_c901(tmp_path / rel, "busy")])[1] == 0


# ------------------------------------------------------------------------------------------------ guard: lint baseline
def _doc(fingerprints, select="F821,F811,C901", max_complexity=15):
    doc = {"fingerprints": fingerprints}
    if select is not None:
        doc["select"] = select
    if max_complexity is not None:
        doc["max_complexity"] = max_complexity
    return json.dumps(doc)


LISTED = {"a.py|C901|busy": 1, "b.py|C901|other": 1}


def test_guard_accepts_an_unchanged_or_shrunk_baseline():
    assert guard.lint_problems(_doc(LISTED), _doc(LISTED)) == []
    assert guard.lint_problems(_doc(LISTED), _doc({"a.py|C901|busy": 1})) == []
    assert guard.lint_problems(None, _doc(LISTED)) == []  # first introduction of the file


@pytest.mark.parametrize("head, needle", [
    pytest.param(_doc({**LISTED, "c.py|C901|back": 1}), "'c.py|C901|back' grew 0 -> 1", id="re-added"),
    pytest.param(_doc({**LISTED, "a.py|C901|busy": 2}), "'a.py|C901|busy' grew 1 -> 2", id="count-1-to-2"),
    pytest.param(_doc(LISTED, max_complexity=16), "max_complexity raised 15 -> 16", id="threshold-raised"),
    pytest.param(_doc(LISTED, max_complexity=None), "max_complexity is None", id="threshold-missing"),
    pytest.param(_doc(LISTED, max_complexity="15"), "max_complexity is '15'", id="threshold-string"),
    pytest.param(_doc({}, select="F821,F811"), "select no longer includes C901", id="select-loses-C901"),
    pytest.param(_doc(LISTED, select=None), "select no longer includes C901", id="select-missing"),
])
def test_guard_refuses_growth_of_a_selected_code(head, needle):
    """Test 3 (guard half): every code in base `select` stays shrink-only; the threshold never goes up."""
    problems = guard.lint_problems(_doc(LISTED), head)
    assert any(needle in p for p in problems), problems


def test_guard_refuses_a_deleted_baseline():
    assert guard.lint_problems(_doc(LISTED), None)


def test_guard_accepts_a_lower_threshold():
    """A synthetic 15 -> 14 passes the guard (lowering N for real is a separate owner step: the script pins 15)."""
    assert guard.lint_problems(_doc(LISTED), _doc(LISTED, max_complexity=14)) == []


def _committed_baseline():
    with open(os.path.join(REPO, ".github", "lint-baseline.json"), encoding="utf-8") as fh:
        return fh.read()


@pytest.mark.parametrize("base", [
    pytest.param(_doc({}, select="F821,F811", max_complexity=None), id="base-selects-F821-F811"),
    pytest.param(json.dumps({"fingerprints": {}}), id="base-predates-select"),
])
def test_guard_seeding_a_newly_selected_code(base):
    """Test 4 (plan H1): the committed seeding baseline (C901 entries, base without C901) is accepted; a new F821 in
    the same head is not; nor is an entry of a code the head does not select."""
    head = json.loads(_committed_baseline())
    c901 = [k for k in head["fingerprints"] if k.split("|")[1] == "C901"]
    assert c901 and head["select"] == "F821,F811,C901" and head["max_complexity"] == 15
    assert guard.lint_problems(base, json.dumps(head)) == []
    with_f821 = dict(head, fingerprints={**head["fingerprints"], "src/app.py|F821|nope": 1})
    assert guard.lint_problems(base, json.dumps(with_f821)) == [f"{guard.LINT}: 'src/app.py|F821|nope' grew 0 -> 1"]
    unselected = dict(head, fingerprints={**head["fingerprints"], "src/app.py|E501|x": 1})
    assert any("'src/app.py|E501|x' grew 0 -> 1" in p for p in guard.lint_problems(base, json.dumps(unselected)))


def test_guard_seeds_only_once():
    """A second C901 seeding against a base that already selects C901 is refused."""
    head = _committed_baseline()
    base = _doc({}, select="F821,F811,C901", max_complexity=15)
    problems = guard.lint_problems(base, head)
    assert problems and all("C901" in p and "grew 0 -> 1" in p for p in problems)


def test_guard_pipe_in_path_never_seeds():
    """Code review F1: a tracked path holding '|' shifts the segments; such a fingerprint is never read as a seed."""
    base = _doc({}, select="F821,F811", max_complexity=None)
    head = _doc({"apps/atk|F822|x/a.py|C901|busy_pipe": 1}, select="F821,F811,F822", max_complexity=15)
    assert guard.lint_problems(base, head) == [f"{guard.LINT}: 'apps/atk|F822|x/a.py|C901|busy_pipe' grew 0 -> 1"]


def test_guard_refuses_a_base_that_is_not_a_commit(monkeypatch, capsys):
    """Code review F2: an unknown --base fails closed (exit 2) instead of skipping every check."""
    monkeypatch.setattr(sys, "argv", ["allowlist_guard.py", "--base", "0000000000000000000000000000000000000bad"])
    assert guard.main() == 2
    assert "BASE_NOT_FOUND" in capsys.readouterr().out


# ------------------------------------------------------------------------------------------------ FD-162: CI hardening
# docs/implemented/fd162-ci-hardening-plan.md section 2: the ratchet's file list and ruff call, the guard's base reads,
# the known-leaks file's data-only shape and the lint job's isolated Python.
def test_ruff_option_shaped_filename_is_linted_as_a_path(monkeypatch, tmp_path, capsys):
    """FD-162 test 1 (L1): a tracked file named like a ruff option goes after `--`: it cannot redirect ruff's JSON to a
    file (which emptied stdout, read as zero findings) and another file's finding is still reported."""
    ruff = _pinned_ruff_or_skip()
    files = {"a.py": "x = undefined_name\n", "--output-file=x.py": "y = 1\n"}
    assert _run_main_real_ruff(monkeypatch, tmp_path, ruff, files, {}) == 1
    assert "+ a.py|F821|undefined_name" in capsys.readouterr().out
    assert not (tmp_path / "x.py").exists()


def test_ruff_output_file_variable_is_ignored(monkeypatch, tmp_path, capsys):
    """FD-162 test 2: RUFF_OUTPUT_FILE (which `--` does not stop) is removed from ruff's environment."""
    ruff = _pinned_ruff_or_skip()
    redirected = tmp_path / "redirected.json"
    monkeypatch.setenv("RUFF_OUTPUT_FILE", str(redirected))
    assert _run_main_real_ruff(monkeypatch, tmp_path, ruff, {"a.py": "x = undefined_name\n"}, {}) == 1
    assert "+ a.py|F821|undefined_name" in capsys.readouterr().out
    assert not redirected.exists()


def _run_main_canned(monkeypatch, tmp_path, modes, ruff_out="[]"):
    """main() with `git ls-files` answering ``modes`` ({path: index mode}, each written under tmp_path as a regular
    file) and ruff printing ``ruff_out``. Returns (exit code, [(argv, kwargs) of every subprocess call])."""
    for rel in modes:
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        _write(tmp_path, "x = 1\n", name=rel)
    base = tmp_path / "baseline.json"
    base.write_text(json.dumps(_baseline_doc({})), encoding="utf-8")
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append((list(cmd), kwargs))
        out = _ls_files_stdout(cmd, modes) if cmd[0] == "git" else ruff_out
        return types.SimpleNamespace(stdout=out, returncode=0)

    monkeypatch.setattr(ratchet.subprocess, "run", fake_run)
    monkeypatch.setattr(ratchet.sys, "argv", ["ruff_ratchet.py", "--ruff", "fake-ruff", "--baseline", str(base)])
    monkeypatch.setattr(ratchet, "ROOT", str(tmp_path))
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    return ratchet.main(), calls


def _ruff_calls(calls):
    return [c for c in calls if c[0][0] == "fake-ruff"]


def test_ruff_printing_nothing_fails_closed(monkeypatch, tmp_path, capsys):
    """FD-162 test 3: ruff's JSON is never empty (`[]` for no findings), so empty stdout is an error, not zero."""
    rc, _calls = _run_main_canned(monkeypatch, tmp_path, {"a.py": "100644"}, ruff_out="")
    assert rc == 2
    assert "RUFF_NO_OUTPUT" in capsys.readouterr().err


def test_no_tracked_files_fails_closed(monkeypatch, tmp_path, capsys):
    """FD-162 test 3: ruff given no paths would lint `.` (untracked files too); an empty list is an error."""
    rc, calls = _run_main_canned(monkeypatch, tmp_path, {})
    assert rc == 2
    assert "NO_TRACKED_FILES" in capsys.readouterr().err
    assert _ruff_calls(calls) == []


@pytest.mark.parametrize("mode", ["120000", "160000"], ids=["symlink", "submodule"])
def test_tracked_py_that_is_not_a_regular_file_fails_closed(monkeypatch, tmp_path, capsys, mode):
    """FD-162 test 3: a symlink or submodule entry named *.py is refused (ruff and py_compile would follow it)."""
    rc, calls = _run_main_canned(monkeypatch, tmp_path, {"a.py": "100644", "link.py": mode})
    assert rc == 2
    err = capsys.readouterr().err
    assert "TRACKED_PY_NOT_REGULAR" in err and "link.py" in err
    assert _ruff_calls(calls) == []


def test_tracked_py_regular_in_the_index_but_a_symlink_on_disk_fails_closed(monkeypatch, tmp_path, capsys):
    """FD-162 review: the index says 100644 but the work tree holds a symlink (lstat): refused."""
    os.symlink("a.py", tmp_path / "link.py")
    rc, calls = _run_main_canned(monkeypatch, tmp_path, {"a.py": "100644", "link.py": "100644"})
    assert rc == 2
    err = capsys.readouterr().err
    assert "TRACKED_PY_NOT_REGULAR" in err and "link.py" in err
    assert _ruff_calls(calls) == []


def test_failing_git_ls_files_is_a_typed_refusal(monkeypatch, tmp_path, capsys):
    """FD-162 review (invariant 8): a failing `git ls-files` is RatchetError GIT_LS_FILES_FAILED, exit 2, not a
    traceback."""
    base = tmp_path / "baseline.json"
    base.write_text(json.dumps(_baseline_doc({})), encoding="utf-8")

    def fake_run(cmd, **kwargs):
        result = subprocess.CompletedProcess(cmd, 128, "", "fatal: not a git repository")
        if kwargs.get("check"):
            result.check_returncode()
        return result

    monkeypatch.setattr(ratchet.subprocess, "run", fake_run)
    monkeypatch.setattr(ratchet.sys, "argv", ["ruff_ratchet.py", "--ruff", "fake-ruff", "--baseline", str(base)])
    monkeypatch.setattr(ratchet, "ROOT", str(tmp_path))
    assert ratchet.main() == 2
    assert "GIT_LS_FILES_FAILED" in capsys.readouterr().err


def test_regular_files_reach_ruff_after_end_of_options_without_ruff_variables(monkeypatch, tmp_path, capsys):
    """FD-162 test 3 (negative test): regular entries and canned `[]` pass; ruff's argv ends `--` then the files, and
    its environment holds no RUFF_* variable (the rest of the environment is kept)."""
    monkeypatch.setenv("RUFF_OUTPUT_FILE", str(tmp_path / "redirected.json"))
    monkeypatch.setenv("RUFF_NO_CACHE", "false")
    rc, calls = _run_main_canned(monkeypatch, tmp_path, {"a.py": "100644", "pkg/b.py": "100755"})
    assert rc == 0
    assert "new 0" in capsys.readouterr().out
    [(argv, kwargs)] = _ruff_calls(calls)
    end = argv.index("--")
    assert argv[end + 1:] == ["a.py", "pkg/b.py"]
    assert all(arg.startswith("-") or argv[i - 1].startswith("-") for i, arg in enumerate(argv[2:end], 2)), argv
    env = kwargs.get("env")
    assert env is not None and not [k for k in env if k.startswith("RUFF_")], env
    assert env["PATH"] == os.environ["PATH"]


def _scratch_env():
    """git for the scratch repositories below: no user or system configuration (no signing, no excludes file)."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_AUTHOR_NAME="t",
               GIT_AUTHOR_EMAIL="t@example.invalid", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
    return env


def _sgit(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, env=_scratch_env(),
                          timeout=60).stdout.decode()


def _scratch_files(repo, files):
    """Write ``files`` under ``repo``: {path: str | bytes} for a file, {path: ("link", target)} for a symlink."""
    for rel, content in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, tuple):
            os.symlink(content[1], path)
        else:
            path.write_bytes(content.encode() if isinstance(content, str) else content)


def _scratch_repo(tmp_path, files):
    repo = tmp_path / "repo"
    repo.mkdir()
    _sgit(repo, "init", "-q")
    _scratch_files(repo, files)
    _sgit(repo, "add", "-f", "-A")
    return repo


def _list_files(monkeypatch, capsysbinary, repo):
    monkeypatch.setattr(ratchet, "ROOT", str(repo))
    monkeypatch.setattr(ratchet.sys, "argv", ["ruff_ratchet.py", "--list-files"])
    rc = ratchet.main()
    captured = capsysbinary.readouterr()
    return rc, captured.out, captured.err.decode()


def test_list_files_prints_the_regular_py_files(monkeypatch, tmp_path, capsysbinary):
    """FD-162 test 4: --list-files prints the tracked regular .py files, NUL-separated (the py_compile step's input)."""
    repo = _scratch_repo(tmp_path, {"a.py": "x = 1\n", "pkg/b.py": "y = 2\n", "README.md": "r\n"})
    assert _list_files(monkeypatch, capsysbinary, repo) == (0, b"a.py\0pkg/b.py\0", "")


@pytest.mark.parametrize("files, code", [
    pytest.param({"a.py": "x = 1\n", "leak.py": ("link", "a.py")}, "TRACKED_PY_NOT_REGULAR", id="symlink"),
    pytest.param({"a.py": "x = 1\n", "__pycache__/x.txt": "t\n"}, "TRACKED_BYTECODE", id="pycache-any-file"),
    pytest.param({"a.py": "x = 1\n", "tests/__pycache__/x.cpython-312.pyc": b"\0"}, "TRACKED_BYTECODE",
                 id="pycache"),
    pytest.param({"a.py": "x = 1\n", "x.pyc": b"\0"}, "TRACKED_BYTECODE", id="root-pyc"),
    pytest.param({"a.py": "x = 1\n", "tests/__PYCACHE__/x.cpython-312.PYC": b"\0"}, "TRACKED_BYTECODE",
                 id="mixed-case"),
])
def test_list_files_refuses_links_and_bytecode(monkeypatch, tmp_path, capsysbinary, files, code):
    """FD-162 test 4: a tracked .py symlink or any tracked bytecode: exit 2, nothing printed."""
    repo = _scratch_repo(tmp_path, files)
    rc, out, err = _list_files(monkeypatch, capsysbinary, repo)
    assert (rc, out) == (2, b"")
    assert code in err


def test_list_files_refuses_a_path_resolving_outside_the_repository(monkeypatch, tmp_path, capsysbinary):
    """FD-162 test 4: a path that resolves outside the checkout (a symlinked directory earlier in the path, possible
    on a case-insensitive file system) is refused; simulated through os.path.realpath."""
    repo = _scratch_repo(tmp_path, {"a.py": "x = 1\n", "sub/b.py": "y = 2\n"})
    real = os.path.realpath
    monkeypatch.setattr(ratchet.os.path, "realpath",
                        lambda p, **kw: "/outside/b.py" if str(p).endswith("sub/b.py") else real(p, **kw))
    rc, out, err = _list_files(monkeypatch, capsysbinary, repo)
    assert (rc, out) == (2, b"")
    assert "TRACKED_PY_NOT_REGULAR" in err and "sub/b.py" in err


# ------------------------------------------------------------------------------------------------ FD-162: guard reads
LEAKS_TODAY = open(os.path.join(REPO, "tests", "hermetic_known_leaks.py"), "rb").read()
LINT_DOC = _doc(LISTED)


def _guard_repo(tmp_path, base_files, head_files=None):
    """A scratch repository with one commit holding ``base_files`` (see _scratch_files; a "dir/x" key makes "dir" a
    directory), then a work tree holding ``head_files`` (default: both guarded files as in LINT_DOC / LEAKS_TODAY)."""
    repo = _scratch_repo(tmp_path, base_files)
    _sgit(repo, "commit", "-q", "-m", "base")
    for top in {repo / rel.split("/")[0] for rel in base_files}:
        if top.is_dir() and not top.is_symlink():
            shutil.rmtree(top)
        else:
            top.unlink()
    _scratch_files(repo, {guard.LINT: LINT_DOC, guard.LEAKS: LEAKS_TODAY} if head_files is None else head_files)
    return repo


def _guard_main(monkeypatch, repo, *argv):
    monkeypatch.setattr(guard, "ROOT", str(repo))
    monkeypatch.setattr(sys, "argv", ["allowlist_guard.py", *argv])
    return guard.main()


BOTH = {guard.LINT: LINT_DOC, guard.LEAKS: LEAKS_TODAY}


def test_guard_base_shaped_like_an_option_is_not_found(monkeypatch, tmp_path, capsys):
    """FD-162 test 5 (regression check): a --base that git would read as an option writes nothing, exit 2."""
    repo = _guard_repo(tmp_path, BOTH)
    leak = tmp_path / "leak"
    assert _guard_main(monkeypatch, repo, f"--base=--output={leak}") == 2
    assert "BASE_NOT_FOUND" in capsys.readouterr().out
    assert not leak.exists() and not list(tmp_path.glob("leak*"))


def test_guard_unchanged_files_pass_and_later_reads_use_the_sha(monkeypatch, tmp_path, capsys):
    """FD-162 test 5 (negative test): base with both files, unchanged head: exit 0; the git calls after the base is
    resolved name the commit's SHA, never the ref the caller passed."""
    repo = _guard_repo(tmp_path, BOTH)
    sha = _sgit(repo, "rev-parse", "HEAD").strip()
    real_run, calls = subprocess.run, []

    def recording_run(cmd, **kwargs):
        calls.append(list(cmd))
        return real_run(cmd, **kwargs)

    monkeypatch.setattr(guard.subprocess, "run", recording_run)
    assert _guard_main(monkeypatch, repo, "--base", "HEAD") == 0
    assert "allow-lists OK" in capsys.readouterr().out
    [rev_parse] = [c for c in calls if "rev-parse" in c]
    assert rev_parse[rev_parse.index("--end-of-options") + 1] == "HEAD^{commit}", rev_parse
    later = [c for c in calls if "rev-parse" not in c]
    assert later and all("HEAD" not in arg for c in later for arg in c), later
    assert any(sha in c for c in later)


def test_guard_base_without_a_guarded_file_fails_closed(monkeypatch, tmp_path, capsys):
    """FD-162 test 5: a base lacking the lint baseline was read as "first introduction" (every check skipped)."""
    repo = _guard_repo(tmp_path, {guard.LEAKS: LEAKS_TODAY})
    assert _guard_main(monkeypatch, repo, "--base", "HEAD") == 2
    assert "BASE_FILE_MISSING" in capsys.readouterr().out


@pytest.mark.parametrize("base_files", [
    pytest.param({guard.LINT: LINT_DOC, guard.LEAKS: ("link", "elsewhere.py")}, id="leaks-symlink"),
    pytest.param({guard.LINT + "/inner": LINT_DOC, guard.LEAKS: LEAKS_TODAY}, id="lint-directory"),
])
def test_guard_base_entry_that_is_not_a_regular_blob_fails_closed(monkeypatch, tmp_path, capsys, base_files):
    """FD-162 test 5: at the base, a guarded path that is a symlink or a directory is refused."""
    repo = _guard_repo(tmp_path, base_files)
    assert _guard_main(monkeypatch, repo, "--base", "HEAD") == 2
    assert "BASE_READ_FAILED" in capsys.readouterr().out


def _guard_with_faked_git(monkeypatch, tmp_path, subcommand, answer):
    repo = _guard_repo(tmp_path, BOTH)
    real_run = subprocess.run

    def fake_run(cmd, **kwargs):
        if cmd[:2] == ["git", subcommand]:
            return answer(real_run(cmd, **kwargs))
        return real_run(cmd, **kwargs)

    monkeypatch.setattr(guard.subprocess, "run", fake_run)
    return _guard_main(monkeypatch, repo, "--base", "HEAD")


def test_guard_ls_tree_entry_for_another_path_fails_closed(monkeypatch, tmp_path, capsys):
    """FD-162 test 5: the base entry must be exactly the requested path."""
    def other_path(real):
        meta = real.stdout.split(b"\t", 1)[0]
        return subprocess.CompletedProcess(real.args, 0, meta + b"\t.github/other.json\0", b"")

    assert _guard_with_faked_git(monkeypatch, tmp_path, "ls-tree", other_path) == 2
    assert "BASE_READ_FAILED" in capsys.readouterr().out


def test_guard_failing_ls_tree_fails_closed(monkeypatch, tmp_path, capsys):
    """FD-162 review: a failing ls-tree is BASE_READ_FAILED, never "first introduction"."""
    def failing(real):
        return subprocess.CompletedProcess(real.args, 128, b"", b"fatal: simulated")

    assert _guard_with_faked_git(monkeypatch, tmp_path, "ls-tree", failing) == 2
    assert "BASE_READ_FAILED" in capsys.readouterr().out


@pytest.mark.parametrize("lint", [b"\xff\xfe not UTF-8", b"not json", b"[]"],
                         ids=["non-utf8", "not-json", "not-object"])
def test_guard_unreadable_base_lint_baseline_is_a_typed_refusal(monkeypatch, tmp_path, capsys, lint):
    """FD-162 review (invariant 8): a base lint baseline that is not a UTF-8 JSON object is BASE_READ_FAILED, exit 2."""
    repo = _guard_repo(tmp_path, {guard.LINT: lint, guard.LEAKS: LEAKS_TODAY})
    assert _guard_main(monkeypatch, repo, "--base", "HEAD") == 2
    assert "BASE_READ_FAILED" in capsys.readouterr().out


def test_guard_base_known_leaks_must_be_data_only(monkeypatch, tmp_path, capsys):
    """FD-162 review: the base version of the known-leaks file is checked as data only too."""
    repo = _guard_repo(tmp_path, {guard.LINT: LINT_DOC, guard.LEAKS: LEAKS_TODAY + b"\nOTHER = 1\n"})
    assert _guard_main(monkeypatch, repo, "--base", "HEAD") == 2
    assert "LEAKS_NOT_DATA_ONLY" in capsys.readouterr().out


def test_guard_failing_cat_file_fails_closed(monkeypatch, tmp_path, capsys):
    """FD-162 test 5: a base read that fails is an error, never "first introduction"."""
    def failing(real):
        return subprocess.CompletedProcess(real.args, 128, b"", b"fatal: simulated")

    assert _guard_with_faked_git(monkeypatch, tmp_path, "cat-file", failing) == 2
    assert "BASE_READ_FAILED" in capsys.readouterr().out


# ------------------------------------------------------------------------------------------------ FD-162: known leaks
_FROZENSET_END = LEAKS_TODAY.rindex(b"\n})")
# UTF-7, written by hand: +AAo- is a newline, +AFs- and +AF0- are [ and ]. Python (coding line honoured) runs
# `KNOWN_LEAKS['x::t'] = 1` after PREAMBLE_EXEMPT; a UTF-8 reading sees one comment.
_UTF7_PAYLOAD = b"  #+AAo-KNOWN_LEAKS+AFs-'x::t'+AF0- = 1+AAo-"
_UTF7_HEAD = b"# coding: utf-7\n" + LEAKS_TODAY.rstrip(b"\n") + _UTF7_PAYLOAD + b"\n"
# A bare CR first: tokenize.detect_encoding splits on \n only (reports utf-8), Python reads the cookie on line 2.
_CR_HIDDEN = b'# coding: utf-7\n"""d"""\nKNOWN_LEAKS = {}' + _UTF7_PAYLOAD + b"\n"


@pytest.mark.parametrize("head", [
    pytest.param(LEAKS_TODAY + b"\nKNOWN_LEAKS['x::t'] = {'expires': '2099-01-01'}\n", id="subscript"),
    pytest.param(LEAKS_TODAY + b"\nKNOWN_LEAKS: dict = {**KNOWN_LEAKS, 'x::t': {}}\n", id="annotated"),
    pytest.param(LEAKS_TODAY.replace(b"KNOWN_LEAKS = {", b"KNOWN_LEAKS: dict = {", 1), id="annotated-literal"),
    pytest.param(LEAKS_TODAY + b"\nOTHER = 1\n", id="non-guarded-name"),
    pytest.param(LEAKS_TODAY + b"\nFIRESTORE_ALLOWANCE |= {'tests/test_x.py': 99}\n", id="augmented"),
    pytest.param(LEAKS_TODAY + b"\nif True:\n    PREAMBLE_EXEMPT = PREAMBLE_EXEMPT | {'tests/test_x.py'}\n",
                 id="inside-if"),
    pytest.param(LEAKS_TODAY + b"\nKNOWN_LEAKS = {}\n", id="repeated-name"),
    pytest.param(LEAKS_TODAY.replace(b"KNOWN_LEAKS = {", b"KNOWN_LEAKS = {**__import__('os').environ, ", 1),
                 id="non-literal"),
    pytest.param(LEAKS_TODAY[:_FROZENSET_END] + b"\n}, key=None)" + LEAKS_TODAY[_FROZENSET_END + 3:],
                 id="frozenset-keyword"),
    pytest.param(LEAKS_TODAY[:_FROZENSET_END] + b"\n}, ())" + LEAKS_TODAY[_FROZENSET_END + 3:],
                 id="frozenset-two-arguments"),
    pytest.param(b"0\n" + LEAKS_TODAY, id="non-string-first-expression"),
    pytest.param(_UTF7_HEAD, id="utf-7"),
    pytest.param(b"\r" + _CR_HIDDEN, id="cr-then-utf-7"),
    pytest.param(b" \r" + _CR_HIDDEN, id="space-cr-then-utf-7"),
    pytest.param(b"\x0c\r" + _CR_HIDDEN, id="formfeed-cr-then-utf-7"),
    # Code review confirm: the hidden text is an extra entry inside a literal, so the bytes' tree is itself data only
    # ({"a.py": 1, "g.py": 9}); only the bytes-tree == UTF-8-tree check refuses it.
    pytest.param(b'\r# coding: utf-7\nFIRESTORE_ALLOWANCE = {"a.py": 1,  #+AAo- "g.py": 9,\n}\n',
                 id="cr-utf-7-literal-entry"),
    pytest.param(b"# coding: utf8\n" + LEAKS_TODAY, id="utf8-spelling"),
    pytest.param(b"\xef\xbb\xbf" + LEAKS_TODAY, id="utf-8-sig"),
])
def test_guard_known_leaks_must_be_data_only(monkeypatch, tmp_path, capsys, head):
    """FD-162 test 6: conftest.py executes the whole known-leaks file, so anything the guard does not parse as data
    (another statement shape, a repeated name, a non-literal value, another encoding) is refused, exit 2."""
    repo = _guard_repo(tmp_path, BOTH, {guard.LINT: LINT_DOC, guard.LEAKS: head})
    assert _guard_main(monkeypatch, repo, "--base", "HEAD") == 2
    assert "LEAKS_NOT_DATA_ONLY" in capsys.readouterr().out


@pytest.mark.parametrize("head", [_UTF7_HEAD, b"\r" + _CR_HIDDEN, b" \r" + _CR_HIDDEN, b"\x0c\r" + _CR_HIDDEN],
                         ids=["utf-7", "cr", "space-cr", "formfeed-cr"])
def test_hidden_assignment_premise(tmp_path, head):
    """The premise of the encoding cases above: importing the file (as conftest.py does) yields the hidden key, while
    the UTF-8 reading has no subscript and passes the data-only statement check, so only the encoding checks refuse
    these heads."""
    path = tmp_path / "hermetic_known_leaks_probe.py"
    path.write_bytes(head)
    spec = importlib.util.spec_from_file_location("hermetic_known_leaks_probe", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.KNOWN_LEAKS.get("x::t") == 1
    utf8_tree = ast.parse(head.decode("utf-8"))
    assert not [n for n in ast.walk(utf8_tree) if isinstance(n, ast.Subscript)]
    guard._check_data_only(utf8_tree)  # does not raise


def test_known_leaks_source_accepts_today_s_file():
    """FD-162 test 6 (negative test): today's file is UTF-8 data only (docstring + four assignments)."""
    text = guard.leaks_source(LEAKS_TODAY)
    assert text == LEAKS_TODAY.decode("utf-8")
    assert guard.leaks_problems(text, text) == []


# ------------------------------------------------------------------------------------------------ FD-162: ci.yml
def _lint_steps():
    import yaml

    with open(os.path.join(REPO, ".github", "workflows", "ci.yml"), encoding="utf-8") as fh:
        return yaml.safe_load(fh)["jobs"]["lint"]["steps"]


def test_lint_job_runs_python_isolated_from_the_checkout():
    """FD-162 test 7 (security review S1): `python -m x` from the checkout root runs a tracked root x.py; every
    Python call of the lint job is isolated (-I), py_compile's file list comes from --list-files and ends options."""
    steps = _lint_steps()
    lines = [ln.strip() for s in steps for ln in s.get("run", "").splitlines() if ln.strip()]
    python = [ln for ln in lines if ln.startswith("python")]
    assert len(python) >= 4 and all(ln.startswith("python -I ") for ln in python), python
    scripts = [ln for ln in python if ".github/scripts/" in ln]
    assert len(scripts) == 3 and all(ln.startswith("python -I -B .github/scripts/") for ln in scripts), scripts
    [listing] = [ln for ln in lines if "--list-files" in ln]
    assert listing == 'python -I -B .github/scripts/ruff_ratchet.py --list-files > "$RUNNER_TEMP/py-files"'
    [compile_line] = [ln for ln in lines if "py_compile" in ln]
    assert compile_line.startswith('xargs -0 -a "$RUNNER_TEMP/py-files" python -I ')
    assert compile_line.endswith(" -m py_compile --")
    assert ' -X pycache_prefix="$RUNNER_TEMP/pyc" ' in compile_line
    assert not [s for s in steps if "PYTHONPYCACHEPREFIX" in json.dumps(s)]
