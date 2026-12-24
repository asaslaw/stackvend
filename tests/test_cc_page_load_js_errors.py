"""The Control Center dashboard loads without script errors, and the Upgrade IaC dialog shows a failed read.

What was wrong:
  * Settings > Quotas' "GCP Console Quotas" link read a name defined nowhere, so it had no address at all;
  * the Upgrade IaC dialog's modules table sat under `x-show`, which hides but still evaluates what is inside, so three
    bindings read `.modules` of null on every load;
  * a failed drift read was a toast under the open dialog, and a failed history read said "none recorded".

The page is checked statically (html.parser), and then every binding Alpine evaluates on load is evaluated with node,
once per role, so a new load-time error of any kind fails here. The module selection survives the table's re-render
because it lives in `iacSelectedModules`, not in the table.

The walker follows Alpine's rules: `with` over the scope stack; `x-show` does not stop its children from being
evaluated; `<template x-if>` and `<template x-for>` do. Where it deviates from Alpine:
  * it compiles with `Function`, not `AsyncFunction`, so a binding that uses `await`, or that starts with `if` / `let` /
    `const`, is reported as a SyntaxError finding (none exists);
  * a function-valued result is not called;
  * html.parser applies no HTML5 implicit closes; scoping is unaffected, because `<template>` content stays inside;
  * events (`@...`) and `x-init` are not evaluated, and a list is walked for its first two items.

Hermetic: the template file only; the program goes to node on stdin, in a `vm` context with browser-shaped stubs. Its
free names resolve as in a browser (`require` and `process` are not reachable through the globals); `vm` is not a
security boundary, and the page is this repository's own code.
"""
import hermetic_guard  # noqa: F401  (must stay the first import: tests/hermetic_guard.py)

import json
import os
import re
import shutil
import subprocess
import sys
from html.parser import HTMLParser

import pytest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DASHBOARD = os.path.join(REPO, "apps", "control-center", "templates", "dashboard.html")
ROLES = ("ADMIN", "WORKLOAD_MANAGER", "VIEWER")

QUOTA_HREF = ("safeUrl('https://console.cloud.google.com/iam-admin/quotas?project=' + "
              "encodeURIComponent(billingStatus.project_id))")
QUOTA_KNOWN = "billingStatus.project_id"
QUOTA_LOADING = "!billingStatus.project_id && billingStatus.loading"
QUOTA_FAILED = "!billingStatus.project_id && !billingStatus.loading"
DRIFT_TABLE = ("!isIaCDriftLoading && iacDriftStatus && iacDriftStatus.modules && "
               "iacDriftStatus.modules.length > 0")
DRIFT_ERROR = "!isIaCDriftLoading && iacDriftError"
HISTORY_ERROR = "!isIaCHistoryLoading && iacHistoryError"
# The dashboard evaluates about 1,040 bindings on load per role; far fewer means the walker lost its way.
MIN_BINDINGS = 1000


@pytest.fixture(scope="module")
def html():
    with open(DASHBOARD, encoding="utf-8") as f:
        return f.read()


# ------------------------------------------------------------------------------------------------ the element tree
_VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}


class _Node:
    def __init__(self, tag, attrs, parent):
        self.tag, self.attrs, self.parent = tag, [[k, v if v is not None else ""] for k, v in attrs], parent
        self.children, self.text = [], ""

    def get(self, name):
        return dict(self.attrs).get(name)

    def walk(self):
        yield self
        for child in self.children:
            yield from child.walk()

    def ancestors(self):
        node = self.parent
        while node is not None:
            yield node
            node = node.parent

    def full_text(self):
        return self.text + "".join(c.full_text() for c in self.children)

    def as_json(self):
        return {"t": self.tag, "a": self.attrs, "c": [c.as_json() for c in self.children]}


class _Tree(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.root = self.current = _Node("#root", [], None)

    def handle_starttag(self, tag, attrs):
        node = _Node(tag, attrs, self.current)
        self.current.children.append(node)
        if tag not in _VOID:
            self.current = node

    def handle_startendtag(self, tag, attrs):
        self.current.children.append(_Node(tag, attrs, self.current))

    def handle_endtag(self, tag):
        node = self.current
        while node is not None and node.tag != tag:
            node = node.parent
        if node is not None and node.parent is not None:
            self.current = node.parent

    def handle_data(self, data):
        self.current.text += data


def _body(html):
    """The <body> element, without the page's own script."""
    parser = _Tree()
    start = html.index("<body ")
    parser.feed(html[start:html.index("<script nonce", start)])
    parser.close()
    [body] = [n for n in parser.root.children if n.tag == "body"]
    return body


@pytest.fixture(scope="module")
def body(html):
    return _body(html)


def _only(nodes):
    nodes = list(nodes)
    assert len(nodes) == 1, len(nodes)
    return nodes[0]


def _template(body, condition):
    return _only(n for n in body.walk() if n.tag == "template" and n.get("x-if") == condition)


def _method(html, name):
    """The body of one Alpine component method (`name(...) {` up to the next method at the same indent)."""
    start = html.index("\n                " + name + "(")
    end = html.index("\n                },\n", start)
    return html[start:end + len("\n                },")]


# ------------------------------------------------------------------------------------------------ static checks
def test_quota_link_names_the_host_project(html, body):
    link = _only(n for n in body.walk() if n.tag == "a" and "GCP Console Quotas" in n.full_text())
    assert link.get(":href") == QUOTA_HREF
    nearest = next(n for n in link.ancestors() if n.tag == "template")
    assert nearest.get("x-if") == QUOTA_KNOWN
    assert "host project" in link.full_text()
    assert [n.get("x-text") for n in link.walk() if n.get("x-text")] == ["billingStatus.project_id"]
    assert "Loading the host project id…" in _template(body, QUOTA_LOADING).full_text()
    assert "Console link unavailable: the host project id could not be read" in _template(
        body, QUOTA_FAILED).full_text()
    assert _template(body, QUOTA_LOADING).parent is nearest.parent is _template(body, QUOTA_FAILED).parent
    start = html.index("\n                billingStatus: {")
    initial = html[start:html.index("\n                }", start)]
    assert "project_id: ''," in initial and "loading: true" in initial


def test_drift_table_is_rendered_only_once_loaded(body):
    rows = _only(n for n in body.walk() if n.get("x-for") == "m in iacDriftStatus.modules")
    chain = []
    for node in rows.ancestors():
        if node.tag == "template" and node.get("x-if") == DRIFT_TABLE:
            break
        chain.append(node)
    else:
        raise AssertionError("the drift table has no <template x-if> around it")
    assert all(n.get("x-show") is None for n in chain)
    assert len(_template(body, DRIFT_TABLE).children) == 1          # Alpine renders only the first element


LOADERS = {"async loadIaCDriftStatus": ("iacDriftReq", "iacDriftError"),
           "async loadIaCUpgradeHistory": ("iacHistoryReq", "iacHistoryError")}


@pytest.mark.parametrize("name", sorted(LOADERS))
def test_loader_checks_the_sequence_before_every_assignment(html, name):
    req, error = LOADERS[name]
    check = f"if (req !== this.{req}) return;"
    fn = _method(html, name)
    lines = [ln.strip() for ln in fn.splitlines() if ln.strip()]
    awaits = [i for i, ln in enumerate(lines) if "await " in ln]
    assert len(awaits) == 3
    for i in awaits:
        assert re.match(r"const \w+ = await ", lines[i]), lines[i]
        assert lines[i + 1] == check, lines[i]
    assert not re.search(r"this\.iac\w+ = await", fn)
    assert lines[lines.index("} catch (e) {") + 1] == check
    assert f"if (req === this.{req})" in lines[lines.index("} finally {") + 1]
    assert "await this.describeActionError(res," in fn
    assert "showToast(" not in fn and "networkActionError(" not in fn
    assert f"\n                {req}: 0," in html and f"\n                {error}: null," in html


def test_error_boxes_are_text_only(body):
    for condition, error in ((DRIFT_ERROR, "iacDriftError"), (HISTORY_ERROR, "iacHistoryError")):
        box = _template(body, condition)
        assert [n.get("x-text") for n in box.walk() if n.get("x-text")] == [
            f"'HTTP ' + {error}.status", f"{error}.detail"]
        assert all(n.get("x-html") is None for n in box.walk())
    empty = _only(n for n in body.walk()
                  if n.get("x-show") and "No IaC module upgrades have been recorded yet" in n.full_text()
                  and not any("No IaC module upgrades" in c.full_text() and c.get("x-show") for c in n.children)
                  and "iacUpgradeHistory.length === 0" in n.get("x-show"))
    assert "!iacHistoryError" in empty.get("x-show")


def _swarm_bindings(body):
    label = _only(n for n in body.walk() if n.tag == "span" and "FinOps Token Spend Envelope" in n.text)
    block = next(n for n in label.ancestors() if n.tag == "template")
    return [(n.tag, k, v) for n in block.walk() for k, v in n.attrs if "max_swarm_token_envelope" in v]


def test_swarm_bar_survives_unread_settings(body):
    found = _swarm_bindings(body)
    assert len(found) == 3
    for _, _, value in found:
        assert "platformSettings?.models?.max_swarm_token_envelope" in value
        assert "platformSettings.models" not in value


# ------------------------------------------------------------------------------------------------ run with node
# Everything below `PRELUDE` runs inside the vm context: the stubs, the page's scripts, the tree and the walker.
PRELUDE = r"""
var window = globalThis, self = globalThis;
var __noop = function () {};
var console = {log: __noop, warn: __noop, error: __noop, info: __noop, debug: __noop};
var __classes = {add: __noop, remove: __noop, toggle: __noop, contains: function () { return false; }};
var __element = {classList: __classes, style: {}, setAttribute: __noop, removeAttribute: __noop,
                 getAttribute: function () { return null; }, appendChild: __noop, addEventListener: __noop};
var document = {documentElement: __element, body: __element, head: __element, cookie: '', hidden: false,
                addEventListener: __noop, removeEventListener: __noop, createElement: function () { return __element; },
                getElementById: function () { return null; }, querySelector: function () { return null; },
                querySelectorAll: function () { return []; }};
var __store = {getItem: function () { return null; }, setItem: __noop, removeItem: __noop, clear: __noop};
var localStorage = __store, sessionStorage = __store;
var location = {origin: 'https://cc.example.test', href: 'https://cc.example.test/', pathname: '/', search: '', hash: ''};
var history = {pushState: __noop, replaceState: __noop};
var navigator = {userAgent: 'test', language: 'en-US', clipboard: {writeText: __noop}};
var fetch = function () { return new Promise(__noop); };
var setTimeout = function () { return 0; }, setInterval = function () { return 0; };
var clearTimeout = __noop, clearInterval = __noop, requestAnimationFrame = function () { return 0; };
var addEventListener = __noop, removeEventListener = __noop, confirm = function () { return false; }, alert = __noop;
var tailwind = {}, mermaid = {initialize: __noop, run: __noop, render: __noop};
var marked = {parse: function (s) { return String(s); }, setOptions: __noop, use: __noop};
"""

WALKER = r"""
(function () {
    var tree = JSON.parse(__TREE__);
    var state = controlCenterApp(__ROLE__, 'op@example.com');
    (function (state) { __PATCH__ })(state);
    var magics = {$el: __element, $root: __element, $refs: {}, $store: {}, $data: state, $watch: __noop,
                  $dispatch: __noop, $nextTick: __noop, $id: function (n) { return n + '-1'; }};
    var count = 0, errors = [], seen = {};
    function run(expr, scopes) {
        var open = '', close = '';
        for (var i = 0; i < scopes.length; i++) { open += 'with (__s[' + i + ']) { '; close += ' }'; }
        return new Function('__s', open + 'return (' + expr + '\n);' + close)(scopes);
    }
    function evaluate(node, name, value, scopes) {
        count += 1;
        try {
            var out = run(value, scopes);
            seen[[node.t, name, value].join('|')] = String(out);
            return out;
        } catch (e) {
            seen[[node.t, name, value].join('|')] = 'THREW';
            errors.push({tag: node.t, attr: name, value: value, error: e.name, message: e.message});
            return undefined;
        }
    }
    function bindings(node, scopes, skip) {
        node.a.forEach(function (pair) {
            var n = pair[0];
            if (skip.indexOf(n) >= 0 || pair[1] === '') return;
            if (n.charAt(0) === ':' || n === 'x-text' || n === 'x-show' || n === 'x-html' || n.indexOf('x-model') === 0) {
                evaluate(node, n, pair[1], scopes);
            }
        });
    }
    function attr(node, name) {
        for (var i = 0; i < node.a.length; i++) { if (node.a[i][0] === name) return node.a[i][1]; }
        return undefined;
    }
    function children(node, scopes) { node.c.forEach(function (c) { visit(c, scopes); }); }
    function names(spec, item, key, items) {
        var scope = {}, parts;
        if (/^\{.*\}$/.test(spec) && spec.indexOf(',') < 0 || /^\[.*\]$/.test(spec)) {
            spec.slice(1, -1).split(',').forEach(function (n, i) {
                n = n.trim(); scope[n] = spec.charAt(0) === '[' ? (item || [])[i] : (item || {})[n];
            });
            return scope;
        }
        parts = spec.replace(/^\s*\(|\)\s*$/g, '').split(',').map(function (s) { return s.trim(); });
        scope[parts[0]] = item;
        if (parts[1]) scope[parts[1]] = key;
        if (parts[2]) scope[parts[2]] = items;
        return scope;
    }
    function loop(node, spec, scopes) {
        var m = /^([\s\S]*?)\s+(?:in|of)\s+([\s\S]*)$/.exec(spec);
        var items = evaluate(node, 'x-for', m[2].trim(), scopes), entries = [];
        if (typeof items === 'number') items = Array.from({length: items}, function (_, i) { return i + 1; });
        if (Array.isArray(items)) entries = items.map(function (v, i) { return [i, v]; });
        else if (items && typeof items === 'object') entries = Object.entries(items);
        // a list written out in the page is walked whole (its items can differ); of a data list two items are enough
        if (m[2].trim().charAt(0) !== '[') entries = entries.slice(0, 2);
        entries.forEach(function (e) {
            var inner = scopes.concat([names(m[1].trim(), e[1], e[0], items)]);
            bindings(node, inner, ['x-for']);
            children(node, inner);
        });
    }
    function visit(node, scopes) {
        var data = attr(node, 'x-data');
        if (data !== undefined && node.t !== 'body') scopes = scopes.concat([evaluate(node, 'x-data', data, scopes) || {}]);
        if (node.t === 'template' && attr(node, 'x-for') !== undefined) return loop(node, attr(node, 'x-for'), scopes);
        if (node.t === 'template' && attr(node, 'x-if') !== undefined) {
            if (evaluate(node, 'x-if', attr(node, 'x-if'), scopes)) children(node, scopes);
            return;
        }
        bindings(node, scopes, []);
        children(node, scopes);
    }
    visit(tree, [magics, state]);
    return JSON.stringify({count: count, errors: errors, seen: seen});
})()
"""

# The context's own JavaScript built-ins do not include these two; nothing else of node is passed in.
HOST = r"""
const vm = require('vm');
const ctx = vm.createContext({URL: URL, URLSearchParams: URLSearchParams});
Promise.resolve(vm.runInContext(%s, ctx, {timeout: 30000})).then(
    (out) => process.stdout.write(out),
    (e) => { process.stderr.write(String(e && e.stack || e)); process.exitCode = 1; });
"""


def _node(code, tmp_path):
    node = shutil.which("node")
    if node is None:
        if sys.platform == "linux":
            pytest.fail("node is missing: this check must run in CI and in the test sandbox")
        pytest.skip("no node on this machine; the static checks above still apply")
    out = subprocess.run([node, "-"], input=HOST % json.dumps(code), env={"PATH": os.environ.get("PATH", "")},
                         cwd=str(tmp_path), capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr[-3000:]
    return json.loads(out.stdout)


def _scripts(html):
    found = re.findall(r'<script nonce="[^"]*">\n(.*?)</script>', html, flags=re.S)
    assert len(found) == 3                       # tailwind config, the HTML sinks, controlCenterApp
    return "\n".join(found)


def _load(html, tmp_path, role="ADMIN", patch=""):
    walker = (WALKER.replace("__TREE__", json.dumps(json.dumps(_body(html).as_json())))
              .replace("__ROLE__", json.dumps(role)).replace("__PATCH__", patch))
    return _node(PRELUDE + _scripts(html) + "\n" + walker, tmp_path)


def _key(tag, attr, value):
    return "|".join((tag, attr, value))


@pytest.mark.parametrize("role", ROLES)
def test_no_binding_fails_on_load(html, tmp_path, role):
    got = _load(html, tmp_path, role)
    assert got["errors"] == []
    assert got["count"] >= MIN_BINDINGS
    for condition in (QUOTA_KNOWN, QUOTA_LOADING, QUOTA_FAILED, DRIFT_TABLE, DRIFT_ERROR, HISTORY_ERROR):
        assert _key("template", "x-if", condition) in got["seen"], condition


LOADED = """
Object.assign(state.billingStatus, {project_id: 'host-proj-1', loading: false});
state.iacDriftStatus = {drift_detected: true, total_modules: 1, outdated_modules: 1, modules: [
    {name: 'compute-cloudrun', type: 'module', drift_detected: true, current_sha256: 'a1', latest_sha256: 'b2',
     changed_files: ['main.tf']}]};
state.iacSelectedModules = ['compute-cloudrun'];
"""


def test_loaded_page_links_to_the_host_project_and_lists_the_modules(html, tmp_path):
    got = _load(html, tmp_path, patch=LOADED)
    assert got["errors"] == []
    seen = got["seen"]
    assert seen[_key("a", ":href", QUOTA_HREF)] == (
        "https://console.cloud.google.com/iam-admin/quotas?project=host-proj-1")
    assert seen[_key("input", ":checked", "iacSelectedModules.length === iacDriftStatus.modules.length && "
                                          "iacDriftStatus.modules.length > 0")] == "true"
    assert seen[_key("span", "x-text", "iacSelectedModules.length + ' of ' + iacDriftStatus.modules.length + "
                                       "' selected for upgrade'")] == "1 of 1 selected for upgrade"
    assert seen[_key("span", "x-text", "m.name")] == "compute-cloudrun"


def _once(text, pattern, replacement):
    new, n = re.subn(pattern, lambda _: replacement, text, flags=re.S)
    assert n == 1, (n, pattern[:80])
    return new


def test_the_old_markup_gives_exactly_the_four_errors(html, tmp_path):
    """Not vacuous: the two fixes, undone in the current page, give back the errors they removed."""
    old = _once(html, re.escape(f'<template x-if="{DRIFT_TABLE}">') + r'\s*<div class="',
                f'<div x-show="{DRIFT_TABLE}" class="')
    old = _once(old, r"</template>(?=\s*<!-- Empty modules state -->)", "")
    old = _once(old, re.escape(f'<template x-if="{QUOTA_KNOWN}">') + r".*?" + re.escape(f'x-if="{QUOTA_FAILED}">')
                + r".*?</template>",
                "<a :href=\"safeUrl('https://console.cloud.google.com/iam-admin/quotas' + "
                "(currentProjectId ? '?project=' + currentProjectId : ''))\"><span>GCP Console Quotas</span></a>")
    errors = _load(old, tmp_path)["errors"]
    assert sorted(e["error"] for e in errors) == ["ReferenceError", "TypeError", "TypeError", "TypeError"]
    [undefined] = [e for e in errors if e["error"] == "ReferenceError"]
    assert "currentProjectId" in undefined["message"]
    assert all("modules" in e["message"] for e in errors if e["error"] == "TypeError")


SWARM_WITHOUT_SETTINGS = """
state.platformSettings = null;
state.activeTab = 'flightdeck';
state.flightDeckExecution = {stages: {developer: {state: 'RUNNING', details: {swarm: {total_tokens_consumed: 10}}}}};
"""


def test_swarm_bar_renders_when_the_settings_were_not_read(html, body, tmp_path):
    keys = [_key(*b) for b in _swarm_bindings(body)]
    seen = _load(html, tmp_path, patch=SWARM_WITHOUT_SETTINGS)["seen"]
    assert [seen[k] for k in keys] == ["10 / 350,000", "bg-cyan-400", "width: 0%"]
    old = html.replace("max_tokens_budget || platformSettings?.models?.", "max_tokens_budget || platformSettings.models?.")
    seen = _load(old, tmp_path, patch=SWARM_WITHOUT_SETTINGS)["seen"]
    assert [seen[k.replace("platformSettings?.models", "platformSettings.models")] for k in keys] == ["THREW"] * 3


# ------------------------------------------------------------------------------------------------ the two loaders, run
# Each call of `fetch` and each body waits until the scenario releases it, so the order of the answers is exact.
LOADER_RUN = r"""
(async function () {
    var state = controlCenterApp('ADMIN', 'op@example.com');
    var calls = [];
    function gate() { var g = {}; g.promise = new Promise(function (ok, no) { g.ok = ok; g.no = no; }); return g; }
    globalThis.fetch = function (url, options) {
        var call = {url: url, sent: options && options.body, head: gate(), body: gate()};
        calls.push(call);
        return call.head.promise;
    };
    async function settle() { for (var i = 0; i < 20; i++) await null; }
    async function head(call, status) {
        call.head.ok({status: status, ok: status >= 200 && status < 300,
                      text: function () { return call.body.promise; },
                      json: function () { return call.body.promise.then(JSON.parse); }});
        await settle();
    }
    async function answer(call, status, text) { await head(call, status); call.body.ok(text); await settle(); }
    async function reject(call, message) { call.head.no(new TypeError(message)); await settle(); }
    function view() {
        return {drift: state.iacDriftStatus, driftError: state.iacDriftError, driftLoading: state.isIaCDriftLoading,
                selected: state.iacSelectedModules, history: state.iacUpgradeHistory,
                historyError: state.iacHistoryError, historyLoading: state.isIaCHistoryLoading,
                success: state.iacUpgradeSuccessData, failure: state.iacUpgradeError};
    }
    var out = [];
    __SCENARIO__
    return JSON.stringify(out);
})()
"""
DRIFT_B = json.dumps({"modules": [{"name": "compute-cloudrun", "drift_detected": True},
                                  {"name": "storage", "drift_detected": False}]})
HISTORY_B = json.dumps({"upgrades": [{"upgrade_id": "up-b"}]})


def _loaders(html, tmp_path, scenario):
    return _node(PRELUDE + _scripts(html) + "\n" + LOADER_RUN.replace("__SCENARIO__", scenario), tmp_path)


def _one_read(html, tmp_path, method, step):
    [during, after] = _loaders(html, tmp_path, f"state.{method}('wl-a'); out.push(view()); {step} out.push(view());")
    return during, after


FAILED_READS = [
    # (how the read ends, status shown, detail shown)
    ("await answer(calls[0], 409, %s);" % json.dumps(json.dumps(
        {"detail": "REPO_TREE_INCOMPLETE: 2 files unread. Drift was not inspected."})),
     409, "REPO_TREE_INCOMPLETE: 2 files unread. Drift was not inspected."),
    ("await answer(calls[0], 502, %s);" % json.dumps(json.dumps(
        {"detail": "VCS_TREE_UNREADABLE: RuntimeError. Drift was not inspected."})),
     502, "VCS_TREE_UNREADABLE: RuntimeError. Drift was not inspected."),
    ("await answer(calls[0], 502, %s);" % json.dumps("<html>" + "x" * 3000), 502, ("<html>" + "x" * 3000)[:2000]),
    ("await reject(calls[0], 'Failed to fetch');", 0, "No answer from the Control Center (Failed to fetch)."),
]


@pytest.mark.parametrize("method, error, loading", [("loadIaCDriftStatus", "driftError", "driftLoading"),
                                                    ("loadIaCUpgradeHistory", "historyError", "historyLoading")])
def test_an_answer_that_is_not_json_is_not_called_no_answer(html, tmp_path, method, error, loading):
    _, after = _one_read(html, tmp_path, method, "await answer(calls[0], 200, '<html>signed out</html>');")
    assert after[loading] is False and after[error]["status"] == 200
    said = r"The Control Center answered, but the answer could not be read \(.+\)\."
    assert re.fullmatch(said, after[error]["detail"])


@pytest.mark.parametrize("step, status, detail", FAILED_READS)
@pytest.mark.parametrize("method, error, loading, empty", [
    ("loadIaCDriftStatus", "driftError", "driftLoading", ("drift", None)),
    ("loadIaCUpgradeHistory", "historyError", "historyLoading", ("history", [])),
])
def test_a_failed_read_is_shown(html, tmp_path, method, error, loading, empty, step, status, detail):
    during, after = _one_read(html, tmp_path, method, step)
    assert during[loading] is True and during[error] is None
    assert after[loading] is False
    assert (after[error]["status"], after[error]["code"], after[error]["detail"]) == (status, "", detail)
    assert after[empty[0]] == empty[1] and after["selected"] == []


def test_a_good_read_shows_no_error(html, tmp_path):
    _, got = _one_read(html, tmp_path, "loadIaCDriftStatus", f"await answer(calls[0], 200, {json.dumps(DRIFT_B)});")
    assert got["driftError"] is None and got["driftLoading"] is False
    assert got["selected"] == ["compute-cloudrun"] and len(got["drift"]["modules"]) == 2
    # a good history read after a failed one clears the error
    [got] = _loaders(html, tmp_path, f"""
        state.loadIaCUpgradeHistory('wl-a'); await answer(calls[0], 500, 'boom');
        state.loadIaCUpgradeHistory('wl-a'); await answer(calls[1], 200, {json.dumps(HISTORY_B)});
        out.push(view());""")
    assert got["historyError"] is None and got["history"] == [{"upgrade_id": "up-b"}]


# How the older read (wl-a) ends after the newer one (wl-b) has answered. `slow body`: its 409 arrived before wl-b was
# even started, and only its text is late.
STALE = {
    "good answer": ("", "await answer(calls[0], 200, '{\"modules\": [], \"upgrades\": []}');"),
    "refusal": ("", "await answer(calls[0], 409, '{\"detail\": \"stale\"}');"),
    "no answer": ("", "await reject(calls[0], 'Failed to fetch');"),
    "slow body": ("await head(calls[0], 409);", "calls[0].body.ok('{\"detail\": \"stale\"}'); await settle();"),
}


def _stale(html, tmp_path, method, good, case):
    before, late = STALE[case]
    return _loaders(html, tmp_path, f"""
        state.{method}('wl-a'); await settle(); {before}
        state.{method}('wl-b'); await settle(); out.push(view());
        await answer(calls[1], 200, {json.dumps(good)}); out.push(view());
        {late} out.push(view());""")


@pytest.mark.parametrize("case", sorted(STALE))
def test_an_older_read_never_lands_in_a_newer_dialog(html, tmp_path, case):
    waiting, answered, late = _stale(html, tmp_path, "loadIaCDriftStatus", DRIFT_B, case)
    assert waiting["driftLoading"] is True and waiting["driftError"] is None
    assert answered["driftLoading"] is False and answered["selected"] == ["compute-cloudrun"]
    assert late == answered
    waiting, answered, late = _stale(html, tmp_path, "loadIaCUpgradeHistory", HISTORY_B, case)
    assert waiting["historyLoading"] is True and waiting["historyError"] is None
    assert answered["historyLoading"] is False and answered["history"] == [{"upgrade_id": "up-b"}]
    assert late == answered


def test_a_stale_first_answer_keeps_the_newer_read_loading(html, tmp_path):
    [got] = _loaders(html, tmp_path, """
        state.loadIaCDriftStatus('wl-a'); state.loadIaCDriftStatus('wl-b'); await settle();
        await answer(calls[0], 409, '{"detail": "stale"}'); out.push(view());""")
    assert got["driftLoading"] is True and got["driftError"] is None and got["drift"] is None


def test_without_the_sequence_check_the_stale_error_lands(html, tmp_path):
    """Not vacuous: the same scenario fails on a page without the check."""
    old = html.replace("if (req !== this.iacDriftReq) return;", "")
    assert old != html
    _, _, late = _stale(old, tmp_path, "loadIaCDriftStatus", DRIFT_B, "slow body")
    assert late["driftError"]["detail"] == "stale"


# ------------------------------------------------------------------------------------------------ an upgrade's answer
DRIFT_A = json.dumps({"modules": [{"name": "legacy-network", "drift_detected": True}]})
HISTORY_A = json.dumps({"upgrades": [{"upgrade_id": "up-a"}]})
START_A = f"""
    var toasts = [];
    state.showToast = function (text, kind) {{ toasts.push([kind, text]); }};
    state.openIaCUpgradeModal('wl-a'); await settle();
    await answer(calls[0], 200, {json.dumps(DRIFT_A)}); await answer(calls[1], 200, {json.dumps(HISTORY_A)});
    state.submitIaCUpgrade(); await settle();
"""
OPEN_B = f"""
    state.openIaCUpgradeModal('wl-b'); await settle();
    await answer(calls[3], 200, {json.dumps(DRIFT_B)}); await answer(calls[4], 200, {json.dumps(HISTORY_B)});
"""
# how the upgrade of wl-a (calls[2]) ends -> (step, kind of the message, its text, field of the dialog)
UPGRADE_ENDS = {
    "success": ("await answer(calls[2], 200, '{\"pull_request_number\": 7}');", "success",
                "IaC modules upgraded successfully! PR created.", "success", {"pull_request_number": 7}),
    "refused": ("await answer(calls[2], 400, '{\"detail\": \"validation failed\"}');", "error",
                "validation failed", "failure", "validation failed"),
    "network error": ("await reject(calls[2], 'Failed to fetch');", "error",
                      "Network error executing IaC upgrade.", "failure", "Network error executing IaC upgrade."),
}


def _upgrade_with_the_dialog_moved(html, tmp_path, case):
    """wl-a's upgrade answers while the dialog shows wl-b; then every later read is answered and wl-b is upgraded."""
    return _loaders(html, tmp_path, START_A + OPEN_B + f"""
        out.push(view()); out.push(state.isUpgradingIaC);
        state.submitIaCUpgrade(); await settle(); out.push(calls.length);
        {UPGRADE_ENDS[case][0]} out.push(view());
        out.push(calls.slice(5).map(function (c) {{ return c.url; }}));
        for (var i = 5; i < calls.length; i++) await answer(calls[i], 200, '[]');
        out.push(state.isUpgradingIaC); out.push(toasts);
        state.submitIaCUpgrade(); await settle();
        out.push([calls[calls.length - 1].url, calls[calls.length - 1].sent]);""")


@pytest.mark.parametrize("case", sorted(UPGRADE_ENDS))
def test_an_upgrade_never_answers_in_another_workloads_dialog(html, tmp_path, case):
    _, kind, text, _, _ = UPGRADE_ENDS[case]
    got = _upgrade_with_the_dialog_moved(html, tmp_path, case)
    before, busy, sent, after, reads, still_busy, toasts, following = got
    assert before["selected"] == ["compute-cloudrun"] and before["success"] is None and before["failure"] is None
    assert busy is True and sent == 5                                  # no second upgrade while the first one runs
    assert after == before
    assert reads == (["/api/workloads"] if case == "success" else [])  # no drift or history read for wl-a
    assert still_busy is False                                         # wl-b's button is free again
    assert toasts == [[kind, f"wl-a: {text}"]]
    assert following[0] == "/api/workloads/wl-b/upgrade-iac"
    assert json.loads(following[1]) == {"modules_to_upgrade": ["compute-cloudrun"]}


@pytest.mark.parametrize("case", sorted(UPGRADE_ENDS))
def test_without_the_workload_check_the_answer_lands_in_the_other_dialog(html, tmp_path, case):
    """Not vacuous: on a page without the check each of the three endings changes wl-b's dialog."""
    old = _once(html, re.escape("const shown = () => this.selectedWorkloadId === pid;"), "const shown = () => true;")
    _, _, _, field, value = UPGRADE_ENDS[case]
    before, _, _, after, *_ = _upgrade_with_the_dialog_moved(old, tmp_path, case)
    assert before[field] is None and after[field] == value


def test_moving_the_dialog_during_the_reads_after_an_upgrade(html, tmp_path):
    """wl-a's upgrade has answered and its drift is being read again when the dialog is opened on wl-b."""
    moved, late, urls = _loaders(html, tmp_path, START_A + UPGRADE_ENDS["success"][0] + f"""
        state.openIaCUpgradeModal('wl-b'); await settle();
        await answer(calls[4], 200, {json.dumps(DRIFT_B)}); await answer(calls[5], 200, {json.dumps(HISTORY_B)});
        out.push(view()); await answer(calls[3], 200, {json.dumps(DRIFT_A)}); out.push(view());
        out.push(calls.slice(6).map(function (c) {{ return c.url; }}));""")
    assert moved["selected"] == ["compute-cloudrun"] and moved["history"] == [{"upgrade_id": "up-b"}]
    assert late == moved and urls == ["/api/workloads"]


@pytest.mark.parametrize("case", sorted(UPGRADE_ENDS))
def test_an_upgrade_answers_in_its_own_dialog(html, tmp_path, case):
    step, kind, text, field, value = UPGRADE_ENDS[case]
    got, reads, toasts, busy = _loaders(html, tmp_path, START_A + step + """
        out.push(view());
        for (var i = 3; i < calls.length; i++) await answer(calls[i], 200, '{}');
        out.push(calls.slice(3, 5).map(function (c) { return c.url; })); out.push(toasts);
        out.push(state.isUpgradingIaC);""")
    assert got[field] == value and toasts[0] == [kind, f"wl-a: {text}"]
    drift, history = "/api/workloads/wl-a/iac-drift-status", "/api/workloads/wl-a/iac-upgrades"
    assert reads == {"success": [drift, history], "refused": [history], "network error": []}[case]
    assert busy is False
