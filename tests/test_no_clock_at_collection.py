"""Guard test: no test module under tests/ may read the wall/monotonic clock at import or collection time.

Uses Python's ``ast`` module (not text matching) to scan every ``tests/**/*.py`` file for calls to
``now``, ``utcnow``, ``today``, ``time``, ``time_ns``, or ``monotonic`` on ``datetime``, ``date``, or
``time`` inside expressions that evaluate during import or pytest collection:
  * module and class bodies (including ``pytestmark`` and module/class constants),
  * decorator arguments (including ``@pytest.mark.parametrize`` and ``@pytest.fixture(params=...)``),
  * function and lambda default arguments,
  * the body of ``pytest_generate_tests``.

The two MCP ``test_service.py`` suites were checked once (no such read) and are not scanned
(``tests/`` is ``pytest.ini``'s ``testpaths``).
"""
from __future__ import annotations

import hermetic_guard  # noqa: F401  (must stay the first import: tests/hermetic_guard.py)

import ast
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
TESTS_DIR = REPO_ROOT / "tests"

CLOCK_METHODS = frozenset({"now", "utcnow", "today", "time", "time_ns", "monotonic"})
CLOCK_BASES = frozenset({"datetime", "date", "time"})

ALLOWLIST: dict[tuple[str, str], str] = {
    (
        "tests/test_adherence_platform_satisfied.py",
        "_EXPIRES = datetime.now(timezone.utc) + timedelta(days=30)",
    ): "module-level sandbox expiry constant with a +30 day margin",
    (
        "tests/test_lane19_app_auth_contract.py",
        "_now = datetime.datetime.now(datetime.timezone.utc)",
    ): "module-level self-signed test certificate valid for +/- 1 day",
    (
        "tests/cc_identity_harness.py",
        "_t0 = time.time()",
    ): "script-style harness comparing retry_after within a few lines of execution",
    (
        "tests/cc_identity_harness_fd103.py",
        "identity._retry_after = time.time() + 30",
    ): "script-style harness setting a 30-second backoff window compared within a few lines",
}


@dataclass
class _ScanContext:
    source: str
    rel_path: str
    allowlist: Mapping[tuple[str, str], str]
    hits: list[tuple[str, int, str]]
    matched: set[tuple[str, str]] = field(default_factory=set)


def _is_clock_call(node: ast.Call) -> bool:
    func = node.func
    if not (isinstance(func, ast.Attribute) and func.attr in CLOCK_METHODS):
        return False
    base = func.value
    if isinstance(base, ast.Name):
        return base.id in CLOCK_BASES
    if isinstance(base, ast.Attribute):
        return base.attr in CLOCK_BASES
    return False


def _scan_function_def(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    ctx: _ScanContext,
    in_generate_tests: bool,
) -> None:
    for dec in node.decorator_list:
        _scan_node(dec, ctx, node, in_generate_tests)
    for default in node.args.defaults:
        _scan_node(default, ctx, node, in_generate_tests)
    for kw_default in node.args.kw_defaults:
        if kw_default is not None:
            _scan_node(kw_default, ctx, node, in_generate_tests)
    if node.name == "pytest_generate_tests" or in_generate_tests:
        for child in node.body:
            _scan_node(child, ctx, child, True)


def _scan_class_def(node: ast.ClassDef, ctx: _ScanContext, in_generate_tests: bool) -> None:
    for item in (*node.decorator_list, *node.bases, *node.keywords):
        _scan_node(item, ctx, node, in_generate_tests)
    for child in node.body:
        _scan_node(child, ctx, child, in_generate_tests)


def _scan_lambda(
    node: ast.Lambda,
    ctx: _ScanContext,
    stmt: ast.stmt | None,
    in_generate_tests: bool,
) -> None:
    for default in node.args.defaults:
        _scan_node(default, ctx, stmt, in_generate_tests)
    for kw_default in node.args.kw_defaults:
        if kw_default is not None:
            _scan_node(kw_default, ctx, stmt, in_generate_tests)


def _scan_node(
    node: ast.AST,
    ctx: _ScanContext,
    stmt: ast.stmt | None = None,
    in_generate_tests: bool = False,
) -> None:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        _scan_function_def(node, ctx, in_generate_tests)
        return
    if isinstance(node, ast.ClassDef):
        _scan_class_def(node, ctx, in_generate_tests)
        return
    if isinstance(node, ast.Lambda):
        _scan_lambda(node, ctx, stmt, in_generate_tests)
        return
    cur_stmt = node if isinstance(node, ast.stmt) else stmt
    if isinstance(node, ast.Call) and _is_clock_call(node):
        stmt_src = (ast.get_source_segment(ctx.source, cur_stmt) or "").strip() if cur_stmt is not None else ""
        if (ctx.rel_path, stmt_src) in ctx.allowlist:
            ctx.matched.add((ctx.rel_path, stmt_src))
        else:
            call_src = (ast.get_source_segment(ctx.source, node) or "").strip()
            ctx.hits.append((ctx.rel_path, node.lineno, call_src))
    for child in ast.iter_child_nodes(node):
        _scan_node(child, ctx, cur_stmt, in_generate_tests)


def scan_source(
    source: str,
    rel_path: str,
    *,
    allowlist: Mapping[tuple[str, str], str] = ALLOWLIST,
    matched: set[tuple[str, str]] | None = None,
) -> list[tuple[str, int, str]]:
    tree = ast.parse(source, filename=rel_path)
    ctx = _ScanContext(source=source, rel_path=rel_path, allowlist=allowlist, hits=[])
    _scan_node(tree, ctx)
    if matched is not None:
        matched.update(ctx.matched)
    return ctx.hits


def find_collection_clock_calls(
    root: Path = TESTS_DIR,
    *,
    repo_root: Path | None = None,
    allowlist: Mapping[tuple[str, str], str] = ALLOWLIST,
    matched: set[tuple[str, str]] | None = None,
) -> list[tuple[str, int, str]]:
    base = REPO_ROOT if repo_root is None and root == TESTS_DIR else (repo_root or root)
    hits: list[tuple[str, int, str]] = []
    for path in sorted(root.rglob("*.py")):
        rel_path = path.relative_to(base).as_posix()
        hits.extend(scan_source(path.read_text(encoding="utf-8"), rel_path, allowlist=allowlist, matched=matched))
    return hits


def test_no_clock_at_collection_in_repo() -> None:
    assert all(reason.strip() for reason in ALLOWLIST.values())
    # The cap can only go down: fix a new collection-time read instead of adding an entry.
    assert len(ALLOWLIST) <= 4, "the allow-list may only shrink: resolve the new clock read at test run time"
    matched: set[tuple[str, str]] = set()
    hits = find_collection_clock_calls(TESTS_DIR, repo_root=REPO_ROOT, allowlist=ALLOWLIST, matched=matched)
    # No stale entries: one whose statement was edited or deleted must be removed, not kept as a standing allowance.
    stale = sorted(set(ALLOWLIST) - matched)
    assert stale == [], f"allow-list entries that no longer match any statement (remove them): {stale}"
    assert hits == [], (
        "Collection-time clock calls found (use offsets resolved at test run time): "
        + ", ".join(f"{path}:{line} ({call})" for path, line, call in hits)
    )


@pytest.mark.parametrize(
    ("case_id", "source", "expected_line"),
    [
        (
            "parametrize",
            "from datetime import datetime, timezone\n"
            "import pytest\n\n"
            "@pytest.mark.parametrize('ts', [datetime.now(timezone.utc)])\n"
            "def test_bad(ts):\n"
            "    pass\n",
            4,
        ),
        (
            "fixture_params",
            "from datetime import datetime\n"
            "import pytest\n\n"
            "@pytest.fixture(params=[datetime.utcnow()])\n"
            "def ts(request):\n"
            "    return request.param\n",
            4,
        ),
        (
            "pytestmark",
            "from datetime import datetime\n"
            "import pytest\n\n"
            "pytestmark = pytest.mark.skipif(datetime.now().year < 2000, reason='x')\n",
            4,
        ),
        (
            "default_arg",
            "from datetime import datetime\n\n"
            "def helper(ts=datetime.now()):\n"
            "    return ts\n",
            3,
        ),
        (
            "kw_default_arg",
            "import time\n\n"
            "def helper(*, ts=time.time()):\n"
            "    return ts\n",
            3,
        ),
        (
            "module_constant",
            "import time\n\n"
            "STARTED = time.time()\n",
            3,
        ),
        (
            "class_body",
            "from datetime import date\n\n"
            "class Suite:\n"
            "    TODAY = date.today()\n",
            4,
        ),
        (
            "pytest_generate_tests",
            "import time\n\n"
            "def pytest_generate_tests(metafunc):\n"
            "    metafunc.parametrize('ns', [time.time_ns()])\n",
            4,
        ),
        (
            "time_monotonic",
            "import time\n\n"
            "T0 = time.monotonic()\n",
            3,
        ),
    ],
)
def test_guard_flags_collection_time_clock_calls(
    tmp_path: Path,
    case_id: str,
    source: str,
    expected_line: int,
) -> None:
    sample = tmp_path / "sample.py"
    sample.write_text(source, encoding="utf-8")
    hits = find_collection_clock_calls(tmp_path)
    assert len(hits) == 1, f"{case_id}: expected 1 hit, got {hits}"
    rel_path, line, _call = hits[0]
    assert rel_path == "sample.py"
    assert line == expected_line


def test_guard_allows_clock_calls_inside_test_and_helper_bodies(tmp_path: Path) -> None:
    sample = tmp_path / "sample_ok.py"
    sample.write_text(
        "from datetime import date, datetime, timedelta, timezone\n"
        "import time\n"
        "import pytest\n\n"
        "def _helper(clock=lambda: datetime.now(timezone.utc)):\n"
        "    return clock(), time.monotonic(), time.time_ns(), date.today()\n\n"
        "@pytest.mark.parametrize('offset', [lambda t: t + timedelta(minutes=5)])\n"
        "def test_ok(offset):\n"
        "    t = datetime.now(timezone.utc)\n"
        "    assert offset(t) and _helper()\n",
        encoding="utf-8",
    )
    assert find_collection_clock_calls(tmp_path) == []


def test_guard_reports_an_allowlist_entry_that_no_longer_matches(tmp_path: Path) -> None:
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    target = tests_dir / "test_adherence_platform_satisfied.py"
    key = ("tests/test_adherence_platform_satisfied.py", "_EXPIRES = datetime.now(timezone.utc) + timedelta(days=30)")
    assert key in ALLOWLIST
    target.write_text("from datetime import datetime, timedelta, timezone\n" + key[1] + "\n", encoding="utf-8")
    matched: set[tuple[str, str]] = set()
    assert find_collection_clock_calls(tests_dir, repo_root=tmp_path, allowlist=ALLOWLIST, matched=matched) == []
    assert matched == {key}

    target.write_text(
        "from datetime import datetime, timezone\n_EXPIRES = datetime(2030, 1, 1, tzinfo=timezone.utc)\n",
        encoding="utf-8",
    )
    matched = set()
    assert find_collection_clock_calls(tests_dir, repo_root=tmp_path, allowlist=ALLOWLIST, matched=matched) == []
    assert key in set(ALLOWLIST) - matched


def test_guard_allowlist_matches_statement_not_line_and_rejects_new_reads(tmp_path: Path) -> None:
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    target = tests_dir / "test_adherence_platform_satisfied.py"
    target.write_text(
        "\n" * 10
        + "from datetime import datetime, timedelta, timezone\n"
        + "_EXPIRES = datetime.now(timezone.utc) + timedelta(days=30)\n",
        encoding="utf-8",
    )
    assert find_collection_clock_calls(tests_dir, repo_root=tmp_path, allowlist=ALLOWLIST) == []

    target.write_text(
        target.read_text(encoding="utf-8") + "NEW_READ = datetime.now(timezone.utc)\n",
        encoding="utf-8",
    )
    hits = find_collection_clock_calls(tests_dir, repo_root=tmp_path, allowlist=ALLOWLIST)
    assert len(hits) == 1
    assert hits[0][0] == "tests/test_adherence_platform_satisfied.py"
    assert hits[0][2] == "datetime.now(timezone.utc)"
