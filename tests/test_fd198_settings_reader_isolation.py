"""P8-FD198: every test in tests/ starts with a clean platform-settings reader, and the Firestore ratchet names the
code path of each attempt.

The settings reader (shared/settings.py) remembers a good value for 60 s and a failed read for 5 s. A test that made a
read fail used to leave that failure for the next tests of the same file, so whether a later unfaked read built a
(blocked, counted) real Firestore client depended on the wall clock (tests/test_dag_wiring_topology.py, 12-05 and
preview.7 prep). tests/conftest.py now resets every loaded settings copy before each test.

The tests below never construct a real Firestore client in this process: the reader's document read is patched, and
the ratchet's end-to-end check runs in a child pytest with a verbatim copy of the root conftest (the FD-08 pattern)."""
import hermetic_guard  # noqa: F401,E402  (must stay the first import: tests/hermetic_guard.py)

import importlib.util
import os
import shutil
import subprocess
import sys
import textwrap
import time
import types

import pytest

import settings_reader_reset as srr

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO not in sys.path:
    sys.path.insert(0, REPO)

import shared.settings as S  # noqa: E402

_CALLS = {"reads": 0}


# --- 1. a pin does not leak to the next test --------------------------------------------------------------------
def test_1a_pin_without_monkeypatch():
    S._SETTINGS_CACHE, S._LAST_FETCH_TIME = S.PlatformSettings(), float("inf")   # deliberately never undone


def test_1b_next_test_sees_no_pin():
    assert S._SETTINGS_CACHE is None and S._LAST_FETCH_TIME == 0.0


# --- 2. a remembered failure does not leak to the next test -----------------------------------------------------
def test_2a_remember_a_failure():
    S._LAST_FAILURE = S.PlatformSettingsReadError("probe: read failed")
    S._LAST_FAILURE_TIME = time.time()


def test_2b_next_test_sees_no_failure():
    assert S._LAST_FAILURE is None and S._LAST_FAILURE_TIME == 0.0


# --- 3. the confirmed case: a failing read, then an unfaked read in a later test ---------------------------------
def test_3a_a_read_fails(monkeypatch):
    def _fail(project_id):
        raise S.PlatformSettingsReadError("probe: client refused")
    monkeypatch.setattr(S, "_read_stored_document", _fail)
    S.get_platform_settings()                       # non-strict: defaults, failure remembered for 5 s
    assert S._LAST_FAILURE is not None


def test_3b_the_next_read_really_reads(monkeypatch):
    def _read(project_id):
        _CALLS["reads"] += 1
        return None                                 # no document: the defaults ARE the settings
    monkeypatch.setattr(S, "_read_stored_document", _read)
    before = _CALLS["reads"]
    S.get_platform_settings()
    assert _CALLS["reads"] == before + 1            # not answered by test 3a's remembered failure, whatever the clock


# --- 4. every loaded copy is reset; nothing else is called -------------------------------------------------------
def _load_copy(rel, name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(REPO, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_4_every_copy_reset_and_lookalikes_untouched():
    gw = _load_copy("apps/orchestrator-gateway/shared/settings.py", "fd198_gw_settings")
    cc = _load_copy("apps/control-center/shared/settings.py", "fd198_cc_settings")
    for mod in (gw, cc):
        mod._SETTINGS_CACHE, mod._LAST_FETCH_TIME = mod.PlatformSettings(), float("inf")
        mod._LAST_FAILURE, mod._LAST_FAILURE_TIME = mod.PlatformSettingsReadError("probe"), time.time()
    called = []
    lookalike = types.ModuleType("fd198_lookalike")
    lookalike.__file__ = os.path.join(REPO, "tests", "not_a_settings_copy.py")
    lookalike._SETTINGS_CACHE = object()
    lookalike.invalidate_settings_cache = lambda: called.append("lookalike")
    modules = {"a.settings": gw, "b.settings": cc, "c": lookalike, "d": None}
    assert {id(m) for m in srr.loaded_settings_copies(modules)} == {id(gw), id(cc)}
    srr.reset_settings_readers(modules)
    for mod in (gw, cc):
        assert mod._SETTINGS_CACHE is None and mod._LAST_FETCH_TIME == 0.0
        assert mod._LAST_FAILURE is None and mod._LAST_FAILURE_TIME == 0.0
    assert called == []


def test_4b_same_module_under_two_names_reset_once():
    calls = []
    fake = types.ModuleType("fd198_fake")
    fake.__file__ = os.path.join(REPO, "shared", "settings.py")
    fake._SETTINGS_CACHE = None
    fake.invalidate_settings_cache = lambda: calls.append(1)
    srr.reset_settings_readers({"shared.settings": fake, "shared_settings": fake})
    assert calls == [1]


# --- 5. the path set is complete -------------------------------------------------------------------------------
def test_5_settings_copies_match_the_tracked_files():
    out = subprocess.run(["git", "ls-files"], cwd=REPO, capture_output=True, text=True, check=True).stdout.split()
    tracked = {p for p in out if p == "shared/settings.py" or p.endswith("/shared/settings.py")}
    assert tracked == set(srr.SETTINGS_COPIES_REL)
    assert len(srr.SETTINGS_COPIES) == len(srr.SETTINGS_COPIES_REL) == 8


# --- 7. the ratchet message (pure helper) ------------------------------------------------------------------------
def _root_conftest():
    spec = importlib.util.spec_from_file_location("fd198_root_conftest_helpers", os.path.join(REPO, "conftest.py"))
    with open(os.path.join(REPO, "conftest.py"), encoding="utf-8") as fh:
        src = fh.read()
    start, end = src.index("def _file_of(nodeid):"), src.index("@pytest.hookimpl(tryfirst=True)\ndef pytest_sessionfinish")
    ns = {}
    exec(compile(src[start:end], spec.origin, "exec"), ns)  # noqa: S102 - only the pure helpers, never the guard install
    return ns


def _rec(nodeid, site):
    return {"kind": "firestore", "detail": "google.cloud.firestore Client", "nodeid": nodeid,
            "stack": f'  File "/x/caller.py", line 1, in outer\n    outer()\n  File "/x/{site}.py", line 9, in f\n    f()\n'}


def test_7a_over_allowance_names_every_nodeid_and_distinct_stacks():
    h = _root_conftest()
    recs = [_rec("tests/test_a.py::t1", "s1"), _rec("tests/test_a.py::t1", "s1"), _rec("tests/test_a.py::t2", "s2"),
            _rec("tests/test_a.py::t3", "s3"), _rec("tests/test_a.py::t4", "s4")]
    (msg,) = h["_firestore_ratchet_problems"](recs, {"tests/test_a.py": 1})
    assert "tests/test_a.py attempted 5 real Firestore client(s), allowance 1" in msg
    assert "tests/test_a.py::t1 x2" in msg and "tests/test_a.py::t2 x1" in msg and "tests/test_a.py::t4 x1" in msg
    assert msg.count("  stack:") == 3                                         # one per distinct site, at most 3
    assert "/x/s1.py" in msg and "/x/s2.py" in msg and "/x/s3.py" in msg and "/x/s4.py" not in msg
    assert "  +1 more distinct call site(s) not shown" in msg                # review L3: the drop is said


def test_7a2_call_site_skips_the_client_library_frame():
    """Real stacks end in the client library's constructor (the same line for every attempt): the distinct site is
    the innermost frame outside installed packages, so two repository sites print two stacks."""
    h = _root_conftest()
    lib = '  File "/r/.venv/lib/python3.12/site-packages/google/cloud/firestore_v1/client.py", line 98, in __init__\n'

    def rec(site):
        return {"kind": "firestore", "detail": "google.cloud.firestore Client", "nodeid": "tests/test_a.py::t",
                "stack": f'  File "/r/tests/test_a.py", line 5, in t\n  File "/r/{site}.py", line 9, in f\n' + lib}
    (msg,) = h["_firestore_ratchet_problems"]([rec("service"), rec("settings"), rec("settings")], {})
    assert msg.count("  stack:") == 2 and "/r/service.py" in msg and "/r/settings.py" in msg
    assert "more distinct call site" not in msg                          # nothing dropped, nothing said
    assert h["_stack_call_site"](rec("service")["stack"]) == 'File "/r/service.py", line 9, in f'
    assert h["_stack_call_site"](lib) == lib.strip()                     # only library frames: the innermost one


def test_7b_at_allowance_and_outside_tests_no_problem():
    h = _root_conftest()
    recs = [_rec("tests/test_a.py::t1", "s1"), _rec("apps/x/test_b.py::t", "s1"), _rec("tests/test_c.py::t", "s1")]
    assert h["_firestore_ratchet_problems"](recs, {"tests/test_a.py": 1, "tests/test_c.py": 1}) == []
    assert h["_firestore_counts"](recs) == {"tests/test_a.py": 1, "tests/test_c.py": 1}


# --- 7c. end to end in a child pytest: a real blocked attempt stores its stack, and the message prints it ---------
PROBE = '''
def test_swallowed_attempt():
    from google.cloud import firestore
    try:
        firestore.Client(project="mock-stackvend-project")
    except Exception:
        pass
'''


def test_7c_real_attempt_message_carries_its_stack(tmp_path):
    if importlib.util.find_spec("google.cloud.firestore_v1") is None:
        pytest.skip("google-cloud-firestore not installed")
    shutil.copy(os.path.join(REPO, "conftest.py"), tmp_path / "conftest.py")
    (tmp_path / "tests").mkdir()
    for helper in ("hermetic_guard.py", "hermetic_known_leaks.py"):
        shutil.copy(os.path.join(REPO, "tests", helper), tmp_path / "tests" / helper)
    (tmp_path / "pytest.ini").write_text("[pytest]\n")
    (tmp_path / "tests" / "test_fd198_probe.py").write_text(textwrap.dedent(PROBE))
    env = hermetic_guard.child_env(drop=("FIRESTORE_EMULATOR_HOST",),
                                   extra={"PROJECT_ID": "mock-stackvend-project",
                                          "GOOGLE_CLOUD_PROJECT": "mock-stackvend-project"})
    out = subprocess.run([sys.executable, "-m", "pytest", "-p", "no:cacheprovider", "--import-mode=importlib",
                          str(tmp_path)], cwd=tmp_path, capture_output=True, text=True, timeout=300, env=env,
                         check=False)
    text = out.stdout + out.stderr
    assert out.returncode != 0, text
    assert "1 passed" in text, text
    assert "Firestore ratchet: tests/test_fd198_probe.py attempted 1 real Firestore client(s), allowance 0" in text
    assert "tests/test_fd198_probe.py::test_swallowed_attempt x1" in text
    assert "test_fd198_probe.py" in text.split("  stack:", 1)[1]               # the stored stack names the probe
