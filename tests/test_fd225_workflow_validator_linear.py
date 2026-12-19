"""Linear-time equivalence, adversarial timing, and clean-compile tests for workflow_validator."""

import hermetic_guard  # noqa: F401,E402  (must stay the first import: tests/hermetic_guard.py)

import ast
import hashlib
import importlib.util
from pathlib import Path
import random
import re
import subprocess
import sys
import time
import types

import pytest

REPO = Path(__file__).resolve().parent.parent
ROOT_VALIDATOR_PATH = REPO / "shared" / "workflow_validator.py"
FIXTURE_PATH = REPO / "tests" / "fixtures" / "fd225_workflow_validator_pre.py.txt"
EXPECTED_FIXTURE_SHA1 = "99b0f8ae469b60e971593ffc0cbf0575039443af"

_OLD_HAS_NAME = re.compile(r"^name:\s*.+$", re.MULTILINE)
_NEW_HAS_NAME = re.compile(r"^name:(?=\n*[^\n])", re.MULTILINE)
_OLD_EXPR = re.compile(r"\$\{\{([\s\S]*?)\}\}")
_OLD_SA = re.compile(r"\b(?<!sa-)([a-zA-Z0-9_-]+-sa)@[a-zA-Z0-9_-]+\.iam\.gserviceaccount\.com")
_OLD_KEY = re.compile(r'^(?:["\']?([A-Za-z0-9_-]+)["\']?):(?:\s+.*)?$')
_NEW_KEY = re.compile(r'^(?:["\']?([A-Za-z0-9_-]+)["\']?):(?:\s.*)?$')

_OUTCOME_MARKERS = (
    ("empty", "Workflow file is empty"),
    ("missing_keys", "Missing required top-level GitHub Actions keys:"),
    ("unbalanced", "Unbalanced GitHub Actions expression braces:"),
    ("vars_secrets_env", "Illegal context 'vars.env.' or 'secrets.env.'"),
    ("top_level_env", "within the top-level env block"),
    ("legacy_sa", "Non-canonical service account format"),
    ("duplicate_key", "Duplicate mapping key"),
)


def _load_root_validator():
    spec = importlib.util.spec_from_file_location("root_workflow_validator", ROOT_VALIDATOR_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_frozen_validator():
    raw = FIXTURE_PATH.read_bytes()
    assert hashlib.sha1(raw).hexdigest() == EXPECTED_FIXTURE_SHA1
    ns = {"__name__": "frozen_workflow_validator"}
    exec(compile(raw.decode("utf-8"), str(FIXTURE_PATH), "exec"), ns)
    return types.SimpleNamespace(**ns)


ROOT_MOD = _load_root_validator()


def _generated_archetype_workflows():
    gateway = str(REPO / "apps" / "orchestrator-gateway")
    repo_str = str(REPO)
    orig_path = list(sys.path)
    try:
        sys.path[:] = [repo_str, gateway] + [p for p in orig_path if p not in (repo_str, gateway)]
        from developer_agent.handler import generate_service_workflow

        return [
            generate_service_workflow(
                service_name="paymentservice",
                product_id="paymentservice",
                project_id="mock-stackvend-project",
                project_number="123456789012",
                archetype=arch,
            )
            for arch in ("cloudrun", "event-worker", "gce-bastion", "gke-autopilot")
        ]
    finally:
        sys.path[:] = orig_path


def _existing_test_workflows():
    source = (REPO / "tests" / "test_workflow_validator.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    snippets = [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and "\n" in node.value
    ]
    assert snippets
    return snippets + _generated_archetype_workflows()


def _tracked_github_workflows():
    # An exported tree with no git checkout has no tracked list: the rest of the corpus still runs (L1).
    if not (REPO / ".git").exists():
        return []
    res = subprocess.run(
        ["git", "-C", str(REPO), "ls-files", ".github/workflows/*.yml", ".github/workflows/*.yaml"],
        capture_output=True,
        text=True,
        check=True,
    )
    paths = [line.strip() for line in res.stdout.splitlines() if line.strip()]
    assert paths
    return [(REPO / p).read_text(encoding="utf-8") for p in paths]


def _all_repo_workflows():
    return _existing_test_workflows() + _tracked_github_workflows()


def _derive_key_texts(text: str):
    out = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        key_text = stripped[2:].strip() if stripped.startswith("- ") else stripped
        assert "\n" not in key_text
        out.append(key_text)
    return out


def _gen_has_name_corpus(count: int):
    rng = random.Random(225037)
    tokens = ("name:", "on:", "jobs:", " ", "\t", "\r", "\n", "\n\n", "a", "x", "#", "foo: bar")
    out = []
    for i in range(count):
        prefix = "name:" if i % 3 == 0 else ("\nname:" if i % 7 == 0 else "")
        body = "".join(rng.choices(tokens, k=rng.randint(0, 8)))
        out.append(prefix + body)
    return out


def _gen_expr_corpus(count: int):
    rng = random.Random(225075)
    tokens = ("${{", "}}", "${", "}", "{{", "a", " ", "vars.X", "env.Y", "secrets.Z", "\\", "\t")
    out = []
    for i in range(count):
        parts = rng.choices(tokens, k=rng.randint(0, 10))
        if i % 3 == 0:
            parts.insert(rng.randint(0, len(parts)), "${{")
            parts.insert(rng.randint(0, len(parts)), "}}")
        out.append("".join(parts))
    return out


def _gen_sa_corpus(count: int):
    rng = random.Random(225097)
    prefixes = ("", " ", "sa-", "sa-!", "ü", "1", "-", "x@")
    stems = ("a", "b", "-", "_", "1", "sa-")
    projs = ("p", "proj", "1", "-", "_", ".iam")
    suffixes = ("", " ", ".com", "-sa@q.iam.gserviceaccount.com")
    tokens = ("sa-", "-sa", "a", "b", "0", "_", "-", "@", ".iam.gserviceaccount.com", ".iam", " ", "!", "ü", "x-sa@")
    out = []
    for i in range(count):
        if i % 6 == 0:
            line = (
                rng.choice(prefixes)
                + "".join(rng.choices(stems, k=rng.randint(1, 4)))
                + "-sa@"
                + "".join(rng.choices(projs, k=rng.randint(1, 3)))
                + ".iam.gserviceaccount.com"
                + rng.choice(suffixes)
            )
        else:
            line = "".join(rng.choices(tokens, k=rng.randint(0, 10)))
        out.append(line)
    return out


def _gen_key_corpus(count: int):
    rng = random.Random(225122)
    tokens = ("  ", "- ", "'", '"', "key", "A_1-b", ":", " ", "\t", "value", "123", "#", "\r", "\v", "!", "x: y")
    quotes = ("", "'", '"')
    seps = ("", " ", "\t", "  ", "x")
    out = []
    for i in range(count):
        if i % 3 == 0:
            q = rng.choice(quotes)
            lead = "  - " if i % 6 == 0 else "  "
            stem = "".join(rng.choices(("k", "1", "_", "-"), k=rng.randint(1, 4)))
            tail = "".join(rng.choices(tokens, k=rng.randint(0, 3)))
            out.append(f"{lead}{q}{stem}{q}:{rng.choice(seps)}{tail}")
        else:
            out.append("".join(rng.choices(tokens, k=rng.randint(0, 8))))
    return out


def test_per_pattern_differential_has_name():
    source = ROOT_VALIDATOR_PATH.read_text(encoding="utf-8")
    assert r"r'^name:(?=\n*[^\n])'" in source
    edge_cases = ["", "name:", "name:\n", "name:\r", "name: \n\n", "name:\non: push", "x\nname:\n\n", " name: x", "name:  \t ", "\nname:\n\nx"]
    for text in edge_cases + _all_repo_workflows():
        assert bool(_NEW_HAS_NAME.search(text)) == bool(_OLD_HAS_NAME.search(text))
    matches = 0
    for text in _gen_has_name_corpus(50_000):
        expected = bool(_OLD_HAS_NAME.search(text))
        actual = bool(_NEW_HAS_NAME.search(text))
        assert actual == expected
        if actual:
            matches += 1
    assert matches >= 1000


def test_name_after_another_top_level_key_is_found():
    # Pins re.MULTILINE on the has_name pattern (Opus N4): a top-level `name:` need not be the first line, and an
    # indented step `- name:` is not a top-level name.
    wf = (
        "on:\n  push:\n    branches: [main]\nname: Test Deploy\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n"
        "    steps:\n      - name: Step 1\n        uses: actions/checkout@v4\n"
    )
    ROOT_MOD.validate_github_workflow_yaml(wf, filename="deploy.yml")
    with pytest.raises(ROOT_MOD.WorkflowValidationError, match=r"\['name'\]"):
        ROOT_MOD.validate_github_workflow_yaml(wf.replace("name: Test Deploy\n", ""), filename="deploy.yml")


def test_per_pattern_differential_expressions():
    edge_cases = ["", "${{}}", "${{}}}}", "${{${{}}}}", "}}${{", "${{ a } ${{ b }}", "${{ a }}", "${{ a }} ${{ b"]
    repo_lines = [line for wf in _all_repo_workflows() for line in wf.splitlines()]
    for line in edge_cases + repo_lines:
        assert list(ROOT_MOD._iter_expressions(line)) == [m.group(1) for m in _OLD_EXPR.finditer(line)]
    matches = 0
    for line in _gen_expr_corpus(50_000):
        expected = [m.group(1) for m in _OLD_EXPR.finditer(line)]
        actual = list(ROOT_MOD._iter_expressions(line))
        assert actual == expected
        if actual:
            matches += 1
    assert matches >= 1000


def test_per_pattern_differential_legacy_sa():
    edge_cases = [
        "",
        "a-sa@p.iam.gserviceaccount.com",
        "sa-a-sa@p.iam.gserviceaccount.com",
        "sa-!a-sa@p.iam.gserviceaccount.com",
        "---a-sa@p.iam.gserviceaccount.com",
        "_-sa@p.iam.gserviceaccount.com",
        "ü-a-sa@p.iam.gserviceaccount.com",
        "sa-ü-a-sa@p.iam.gserviceaccount.com",
        "a-sa@b-sa@p.iam.gserviceaccount.com",
        "sa-app@p.iam.gserviceaccount.com",
        "foo sa-@bar-sa@p.iam.gserviceaccount.com",
        "a-sa@p.iam.gserviceaccount.co",
    ]
    repo_lines = [line for wf in _all_repo_workflows() for line in wf.splitlines()]
    for line in edge_cases + repo_lines:
        m = _OLD_SA.search(line)
        assert ROOT_MOD._find_legacy_sa(line) == (m.group(0) if m else None)
    matches = 0
    for line in _gen_sa_corpus(50_000):
        m = _OLD_SA.search(line)
        expected = m.group(0) if m else None
        actual = ROOT_MOD._find_legacy_sa(line)
        assert actual == expected
        if actual is not None:
            matches += 1
    assert matches >= 1000


def test_per_pattern_differential_key_match():
    source = ROOT_VALIDATOR_PATH.read_text(encoding="utf-8")
    assert r"""r'^(?:["\']?([A-Za-z0-9_-]+)["\']?):(?:\s.*)?$'""" in source
    edge_cases = ["", "key:", "key: value", "'key':\tval", '"k-1_2": ', "- item: v", "key:val", "a:   ", "a:\u00a0b"]
    repo_keys = [kt for wf in _all_repo_workflows() for kt in _derive_key_texts(wf)]
    for raw in edge_cases:
        for kt in _derive_key_texts(raw):
            repo_keys.append(kt)
    for kt in repo_keys:
        m_old = _OLD_KEY.match(kt)
        m_new = _NEW_KEY.match(kt)
        expected = (m_old.group(0), m_old.group(1)) if m_old else None
        actual = (m_new.group(0), m_new.group(1)) if m_new else None
        assert actual == expected
    matches = 0
    for raw in _gen_key_corpus(50_000):
        for kt in _derive_key_texts(raw):
            m_old = _OLD_KEY.match(kt)
            m_new = _NEW_KEY.match(kt)
            expected = (m_old.group(0), m_old.group(1)) if m_old else None
            actual = (m_new.group(0), m_new.group(1)) if m_new else None
            assert actual == expected
            if actual is not None:
                matches += 1
    assert matches >= 1000


def _build_env_block(mode: str):
    lines = ["env:"]
    if mode == "vars_env":
        lines.append("  A: ${{ vars.env.FOO }}")
    elif mode == "secrets_env":
        lines.append("  A: ${{ secrets.env.BAR }}")
    elif mode == "self_env":
        lines.append("  A: ${{ env.OTHER }}")
    elif mode == "dup_env":
        lines.extend(["  A: one", "  A: two"])
    elif mode == "legacy_sa":
        lines.append("  SA: my-app-sa@mock-stackvend-project.iam.gserviceaccount.com")
    elif mode == "unbalanced":
        lines.append("  A: ${{ vars.FOO")
    else:
        lines.extend(["  A: ${{ vars.FOO }}", "  SA: sa-my-app@mock-stackvend-project.iam.gserviceaccount.com"])
    return lines


def _build_jobs_block(mode: str):
    lines = ["jobs:", "  deploy:", "    runs-on: ubuntu-latest"]
    if mode == "dup_job":
        lines.append("    runs-on: ubuntu-22.04")
    lines.append("    steps:")
    if mode == "dup_step":
        lines.extend(["      - name: s1", "        uses: actions/checkout@v4", "        uses: actions/checkout@v3"])
    elif mode == "multiline":
        lines.extend(["      - name: run", "        run: |", "          echo '${{ github.sha }}'", "          echo a-b-c"])
    else:
        lines.extend(["      - name: s1", "        uses: actions/checkout@v4", "      - name: s2", "        run: echo ${{ env.A }}"])
    return lines


def _one_random_workflow(rng: random.Random, idx: int) -> str:
    if idx % 50 == 0:
        return rng.choice(("", "   \n\t "))
    parts = []
    name_choice = rng.choice(("ok", "ok", "ok", "empty_val", "omit"))
    if name_choice == "ok":
        parts.append("name: Test Workflow")
    elif name_choice == "empty_val":
        parts.append("name:")
    if rng.random() < 0.9:
        parts.append(rng.choice(("on: push", "on:\n  push:\n    branches: [main]")))
    env_mode = rng.choice(("ok", "ok", "ok", "vars_env", "secrets_env", "self_env", "dup_env", "legacy_sa", "unbalanced", "none"))
    if env_mode != "none":
        parts.extend(_build_env_block(env_mode))
    if rng.random() < 0.9:
        parts.extend(_build_jobs_block(rng.choice(("ok", "ok", "multiline", "dup_job", "dup_step"))))
    if rng.random() < 0.15:
        parts.append("  # comment ${{ broken")
    return "\n".join(parts) + "\n"


def _run_validator(mod, content: str, filename: str):
    try:
        mod.validate_github_workflow_yaml(content, filename=filename)
        return ("OK", None, None, None, None)
    except Exception as exc:
        return (
            type(exc).__name__,
            str(exc),
            getattr(exc, "line_number", None),
            getattr(exc, "key", None),
            getattr(exc, "filename", None),
        )


def _classify_outcome(res) -> str:
    if res[0] == "OK":
        return "ok"
    msg = res[1]
    for label, marker in _OUTCOME_MARKERS:
        if marker in msg:
            return label
    raise AssertionError(f"Unexpected error message: {msg!r}")


def test_whole_function_differential():
    frozen_mod = _load_frozen_validator()
    rng = random.Random(225999)
    workflows = _all_repo_workflows() + [_one_random_workflow(rng, i) for i in range(20_000)]
    seen_outcomes = set()
    for i, wf in enumerate(workflows):
        fname = "deploy.yml" if i % 2 == 0 else ""
        expected = _run_validator(frozen_mod, wf, fname)
        actual = _run_validator(ROOT_MOD, wf, fname)
        assert actual == expected
        seen_outcomes.add(_classify_outcome(actual))
    expected_outcomes = {"ok"} | {label for label, _ in _OUTCOME_MARKERS}
    assert seen_outcomes == expected_outcomes


def _wrap_workflow_line(payload: str) -> str:
    return (
        "name: CI\non: push\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    steps:\n"
        f"      - run: {payload}\n"
    )


def test_linear_time_adversarial_inputs():
    cases = [
        ("has_name", "on: push\njobs:\n  j:\n    runs-on: ubuntu-latest\nname:" + "\n" * 400_000, True),
        ("key_match_no_colon", (
            "name: CI\non: push\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n"
            f"      {'a' * 200_000}{' ' * 200_000}!\n"
        ), False),
        ("key_match_long_key", (
            "name: CI\non: push\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: ok\n"
            f"      {'k' * 200_000}: {' ' * 200_000}v\n"
        ), False),
        ("expressions", (
            "name: CI\non: push\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    steps:\n"
            f"      - name: {'}}' * 80_000}\n"
            f"        run: {'${{' * 80_000}\n"
        ), False),
        ("sa_a_dash", _wrap_workflow_line("a-" * 200_000), False),
        ("sa_a_sa", _wrap_workflow_line("a-sa" * 100_000), False),
        ("sa_no_boundary", _wrap_workflow_line("-" * 400_000 + "-sa@p.iam.gserviceaccount.com"), False),
        ("sa_bad_tail", _wrap_workflow_line("a-" * 100_000 + "sa@" + "b" * 200_000), False),
        ("sa_repeated_at", _wrap_workflow_line("x-sa@" * 80_000), False),
    ]
    for label, content, expect_error in cases:
        assert len(content) >= 390_000, label
        t0 = time.perf_counter()
        if expect_error:
            with pytest.raises(ROOT_MOD.WorkflowValidationError):
                ROOT_MOD.validate_github_workflow_yaml(content, filename="adversarial.yml")
        else:
            ROOT_MOD.validate_github_workflow_yaml(content, filename="adversarial.yml")
        elapsed = time.perf_counter() - t0
        assert elapsed < 2.0, f"{label} took {elapsed:.3f}s (>= 2.0s)"


def test_root_module_compiles_without_warnings(tmp_path):
    # Bytecode goes to a temp folder, not shared/__pycache__ (L2); the child gets the hermetic env.
    res = subprocess.run(
        [sys.executable, "-W", "error", "-m", "py_compile", str(ROOT_VALIDATOR_PATH)],
        capture_output=True,
        text=True,
        env=hermetic_guard.child_env(extra={"PYTHONPYCACHEPREFIX": str(tmp_path / "pycache")}),
        timeout=60,
    )
    assert res.returncode == 0, f"py_compile failed: {res.stderr}"
