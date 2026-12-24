"""Contrast audit of the Control Center template: what colour a text has, on what background, in the light theme.

Test helper (no test in here); standard library only. It reads the template, the page's own <style> block and the
palette of the vendored Tailwind build as text, and computes colours the way a browser does:

* cascade: for one property on one element, `!important` beats the rest, then specificity, then source order. The
  page's rules come from the parsed <style> block; a Tailwind utility is a non-important rule with the palette's colour.
  Between two Tailwind utilities the later one in the class list wins (a `:class` string comes after `class`);
* the tree is walked with html.parser. A background with transparency, or a gradient's every stop, is composited over
  the element's real parent, from the page down; a text without its own colour inherits it;
* every form of `:class` is followed: ternaries (nested too), object syntax, and any other string literal; a call of one
  of the page's own functions shows each class string that function can return (`expand_class_functions`). The same
  condition takes the same branch on an ancestor and inside it;
* `opacity-*` fades an element with all it contains, its background too, towards what is behind it; text at opacity 0 is
  not shown;
* hover: a hovered element and everything above it are hovered, what is below it is not;
* text is a text node, `x-text`, `x-html` or a form field. An element whose only text is colour emoji is skipped (a colour
  emoji ignores the text colour); text glyphs such as a cross or an arrow are judged.

Not covered, with the reason:
* HTML made at run time (its classes are in the functions that make it, and `script_classes` lists those);
* `disabled:opacity-*`, and opacity together with `pointer-events-none`: controls that are switched off, which WCAG 1.4.3
  exempts (their text is judged at full opacity);
* `animate-pulse` and transitions: the text returns to full opacity within each cycle;
* shadows, and the fade of a background in the hover comparison.
"""
import functools
import re
from html.parser import HTMLParser

VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}
FAMILIES = ("amber", "emerald", "indigo", "cyan", "rose", "sky", "purple", "violet", "blue", "pink", "orange", "red")
HOVERED = frozenset({"hover"})
_BMP_EMOJI = set("\u23f3\u26a1\u2705\u2728\u274c\u2795\u2b50")


# ---------------------------------------------------------------------------------------------------- colours
def parse_colour(text):
    """`#rrggbb` or `rgba(r, g, b, a)` -> (r, g, b, a)."""
    text = text.strip()
    m = re.fullmatch(r"#([0-9a-fA-F]{6})", text)
    if m:
        return tuple(int(m.group(1)[i:i + 2], 16) for i in (0, 2, 4)) + (1.0,)
    m = re.fullmatch(r"rgba?\(\s*([\d.]+)\s*,\s*([\d.]+)\s*,\s*([\d.]+)\s*(?:,\s*([\d.]+)\s*)?\)", text)
    if m:
        return tuple(float(g) for g in m.groups()[:3]) + (float(m.group(4) or 1),)
    raise ValueError(f"not a colour: {text!r}")


def over(top, below):
    """`top` (with alpha) composited over the opaque `below`, rounded to the 8 bits a screen shows."""
    a = top[3]
    return tuple(float(round(top[i] * a + below[i] * (1 - a))) for i in range(3)) + (1.0,)


def luminance(colour):
    def linear(c):
        c = c / 255
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4
    r, g, b = (linear(c) for c in colour[:3])
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def ratio(one, two):
    a, b = sorted((luminance(one), luminance(two)), reverse=True)
    return (a + 0.05) / (b + 0.05)


def read_palette(tailwind_js):
    """{"slate-950": "#020617", ...} from the vendored Tailwind build."""
    out = {"white": "#ffffff", "black": "#000000"}
    for name, body in re.findall(r"\b([a-z]+):\{(50:\"#[0-9a-f]{6}\",100:[^}]*)\}", tailwind_js):
        for shade, value in re.findall(r"(\d+):\"(#[0-9a-f]{6})\"", body):
            out.setdefault(f"{name}-{shade}", value)
    return out


# ---------------------------------------------------------------------------------------------------- stylesheet
class Compound:
    """One compound selector: a tag, classes, pseudo-classes and attribute tests."""

    def __init__(self):
        self.tag, self.classes, self.states, self.attrs = None, set(), set(), []
        self.any_of, self.none_of, self.element = [], [], None

    def specificity(self):
        ids, cls, typ = 0, len(self.classes) + len(self.states) + len(self.attrs), 0
        typ += (self.tag not in (None, "*")) + (self.element is not None)
        for group in self.any_of + self.none_of:
            best = max(_specificity(s) for s in group)
            ids, cls, typ = ids + best[0], cls + best[1], typ + best[2]
        return (ids, cls, typ)


def _specificity(chain):
    parts = [c.specificity() for _, c in chain]
    return tuple(sum(p[i] for p in parts) for i in range(3))


def split_top(text, sep):
    """Split on `sep` outside brackets and quotes."""
    out, depth, quote, start, i = [], 0, None, 0, 0
    while i < len(text):
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if quote:
            quote = None if ch == quote else quote
        elif ch in "'\"`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == sep and depth == 0:
            out.append(text[start:i])
            start = i + 1
        i += 1
    return out + [text[start:]]


_NAME = r"(?:\\.|[\w-])+"


def _closing(text, start):
    depth = 0
    for i in range(start, len(text)):
        if text[i - 1] == "\\":
            continue
        depth += {"(": 1, ")": -1}.get(text[i], 0)
        if depth == 0:
            return i
    raise ValueError(text)


def _pseudo(compound, text, i):
    m = re.compile(r"::?(" + _NAME + r")").match(text, i)
    name, end = m.group(1), m.end()
    if text.startswith("::", i):
        compound.element = name
        return end
    if end < len(text) and text[end] == "(":
        close = _closing(text, end)
        inner = text[end + 1:close]
        if name in ("is", "not"):
            target = compound.any_of if name == "is" else compound.none_of
            target.append([parse_selector(s) for s in split_top(inner, ",")])
        else:
            compound.states.add(f"{name}({inner})")
        return close + 1
    compound.states.add(name)
    return end


def _compound(text, i):
    c = Compound()
    while i < len(text) and text[i] not in " >~":
        if text[i] == ".":
            m = re.compile(r"\.(" + _NAME + ")").match(text, i)
            c.classes.add(re.sub(r"\\(.)", r"\1", m.group(1)))
            i = m.end()
        elif text[i] == ":":
            i = _pseudo(c, text, i)
        elif text[i] == "[":
            end = text.index("]", i)
            name, _, value = text[i + 1:end].partition("=")
            c.attrs.append((name, value.strip('"') if value else None))
            i = end + 1
        else:
            m = re.compile(r"\*|" + _NAME).match(text, i)
            c.tag, i = m.group(0), m.end()
    return c, i


def parse_selector(text):
    """-> [(combinator before it, Compound), ...] from left to right."""
    text, chain, i, comb = text.strip(), [], 0, None
    while i < len(text):
        c, i = _compound(text, i)
        chain.append((comb, c))
        gap = re.compile(r"\s*([>~]?)\s*").match(text, i)
        comb, i = gap.group(1) or " ", gap.end()
    return chain


class Rule:
    def __init__(self, selectors, declarations, order):
        self.selectors, self.declarations, self.order = selectors, declarations, order


def parse_rules(css):
    """The rules in source order: selectors as text, declarations as (property, value, important)."""
    css = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
    rules = []
    for order, m in enumerate(re.finditer(r"([^{}]+)\{([^{}]*)\}", css)):
        decls = []
        for d in split_top(m.group(2), ";"):
            if d.strip():
                prop, _, value = d.partition(":")
                value = " ".join(value.split())
                important = value.endswith("!important")
                decls.append((prop.strip(), value.removesuffix("!important").strip(), important))
        rules.append(Rule([" ".join(s.split()) for s in split_top(m.group(1), ",")], decls, order))
    return rules


def style_block(html):
    start = html.index("<style>") + len("<style>")
    return html[start:html.index("</style>", start)]


class Sheet:
    """The page's rules for one theme, indexed by the classes their last compound can match."""

    def __init__(self, css, palette):
        self.palette, self.rules, self.tokens = palette, parse_rules(css), {}
        self.by_class, self.others = {}, []
        for rule in self.rules:
            if "html.theme-light" in rule.selectors:
                self.tokens.update({p: v for p, v, _ in rule.declarations if p.startswith("--")})
            for text in rule.selectors:
                chain = parse_selector(text)
                entry = (chain, _specificity(chain), rule)
                last = chain[-1][1]
                keys = set(last.classes) or self._is_classes(last)
                for key in keys:
                    self.by_class.setdefault(key, []).append(entry)
                if not keys:
                    self.others.append(entry)

    @staticmethod
    def _is_classes(compound):
        for group in compound.any_of:
            firsts = [c[-1][1].classes for c in group]
            if all(firsts):
                return set().union(*firsts)
        return set()

    def value(self, text):
        return re.sub(r"var\((--sv-[a-z0-9-]+)\)", lambda m: self.tokens[m.group(1)], text)

    def matching(self, stack):
        node = stack[-1]
        seen = list(self.others)
        for c in node.classes:
            seen += self.by_class.get(c, ())
        done = set()
        for entry in seen:
            if id(entry) not in done and entry[0][-1][1].element is None and _matches(entry[0], stack):
                yield entry
            done.add(id(entry))


class Shown:
    """An element in one state: its classes on this branch and its pseudo-classes (`hover`, `focus`)."""
    __slots__ = ("tag", "classes", "attrs", "states", "fades")

    def __init__(self, tag, classes, attrs, states=frozenset()):
        self.tag, self.classes, self.attrs, self.states = tag, classes, attrs, states
        self.fades = ()                      # ((opacity, the backgrounds behind it), ...) from the page inwards


def _fits(compound, stack):
    node = stack[-1]
    if compound.tag not in (None, "*", node.tag) or not compound.classes <= node.classes:
        return False
    if not compound.states <= node.states:
        return False
    if any(node.attrs.get(n) != v for n, v in compound.attrs):
        return False
    return (all(any(_matches(s, stack) for s in g) for g in compound.any_of)
            and not any(_matches(s, stack) for g in compound.none_of for s in g))


def _matches(chain, stack):
    if not _fits(chain[-1][1], stack):
        return False
    if len(chain) == 1:
        return True
    comb, rest = chain[-1][0], chain[:-1]
    if comb == ">":
        return len(stack) > 1 and _matches(rest, stack[:-1])
    if comb == "~":
        return False
    return any(_matches(rest, stack[:i]) for i in range(len(stack) - 1, 0, -1))


# ---------------------------------------------------------------------------------------------------- template
class Node:
    def __init__(self, tag, attrs, parent):
        self.tag, self.attrs, self.parent = tag, {k: v or "" for k, v in attrs}, parent
        self.children, self.text, self.line = [], "", 0

    def walk(self):
        yield self
        for child in self.children:
            yield from child.walk()


class _Parser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.root = self.current = Node("#root", [], None)

    def handle_starttag(self, tag, attrs):
        node = Node(tag, attrs, self.current)
        node.line = self.getpos()[0]
        self.current.children.append(node)
        if tag not in VOID:
            self.current = node

    def handle_startendtag(self, tag, attrs):
        node = Node(tag, attrs, self.current)
        node.line = self.getpos()[0]
        self.current.children.append(node)

    def handle_endtag(self, tag):
        node = self.current
        while node is not None and node.tag != tag:
            node = node.parent
        if node is not None and node.parent is not None:
            self.current = node.parent

    def handle_data(self, data):
        if self.current.tag not in ("script", "style"):
            self.current.text += data


def parse_html(text):
    parser = _Parser()
    parser.feed(text)
    parser.close()
    return parser.root


def string_literals(expr):
    """The string literals of a JavaScript expression (quotes or backticks), comments skipped."""
    pattern = r"//[^\n]*|/\*.*?\*/|'((?:\\.|[^'\\\n])*)'|\"((?:\\.|[^\"\\\n])*)\"|`((?:\\.|[^`\\])*)`"
    return [next(g for g in m.groups() if g is not None)
            for m in re.finditer(pattern, expr, flags=re.S) if any(g is not None for g in m.groups())]


def _unwrap(expr):
    expr = expr.strip()
    while expr.startswith("(") and _closes_at_end(expr):
        expr = expr[1:-1].strip()
    return expr


def _closes_at_end(expr):
    depth, quote = 0, None
    for i, ch in enumerate(expr):
        if quote:
            quote = None if ch == quote else quote
        elif ch in "'\"`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                return i == len(expr) - 1
    return False


def _ternary(expr):
    """(condition, then, else) of a top-level ternary, or None."""
    masked = re.sub(r"\?\.|\?\?", "\x00\x00", expr)
    parts = split_top(masked, "?")
    if len(parts) < 2:
        return None
    cond = len(parts[0])
    depth, pos = 0, cond + 1
    for piece in split_top(masked[cond + 1:], ":"):
        depth += len(split_top(piece, "?")) - 1
        pos += len(piece)
        if depth == 0:
            return expr[:cond], expr[cond + 1:pos], expr[pos + 1:]
        depth, pos = depth - 1, pos + 1
    return None


@functools.lru_cache(maxsize=None)
def class_choices(expr):
    """`:class` -> ((conditions, class string), ...); conditions = ((text, bool), ...)."""
    expr = _unwrap(expr)
    if not expr:
        return (((), ""),)
    if expr.startswith("{") and _closes_at_end(expr):
        out = [((), "")]
        for entry in split_top(expr[1:-1], ","):
            key, _, cond = entry.strip().partition(":") if entry.strip()[:1] not in "'\"" else _object_entry(entry)
            if key:
                out.append((((_norm(cond), True),), key.strip("'\" ")))
        return tuple(out)
    found = _ternary(expr)
    if found:
        cond, yes, no = found
        return tuple(((((_norm(cond), flag),) + c), s)
                     for flag, side in ((True, yes), (False, no)) for c, s in class_choices(side))
    literals = string_literals(expr)
    return tuple(((), s) for s in literals) or (((), ""),)


def _object_entry(entry):
    entry = entry.strip()
    end = entry.index(entry[0], 1)
    return entry[:end + 1], ":", entry[end + 1:].lstrip(" :")


def _norm(cond):
    return re.sub(r"\s+", "", _unwrap(cond))


def is_only_emoji(text):
    """True when every visible character is a colour emoji."""
    chars = [c for c in text if not c.isspace() and c not in "\u200d\ufe0f"]
    if not chars:
        return False
    for i, ch in enumerate(text):
        if ch.isspace() or ch in "\u200d\ufe0f":
            continue
        if ord(ch) < 0x1F000 and ch not in _BMP_EMOJI and text[i + 1:i + 2] != "\ufe0f":
            return False
    return True


def has_text(node):
    if node.tag in ("select", "textarea"):
        return True
    if node.tag == "input":
        return node.attrs.get("type", "text") not in ("checkbox", "radio", "hidden", "file", "range", "color")
    if "x-text" in node.attrs or "x-html" in node.attrs:
        return True
    return bool(node.text.strip()) and not is_only_emoji(node.text)


# ---------------------------------------------------------------------------------------------------- the audit
_COLOUR = r"(white|black|[a-z]+-\d{2,3})(?:/(\d+))?"
_OPACITY = re.compile(r"((?:[a-z-]+:)*)opacity-(\d+)")
_UTILITY = re.compile(r"((?:[a-z-]+:)*)(bg|text|from|via|to)-" + _COLOUR + r"$")


def utility(cls):
    """`hover:bg-slate-800/40` -> (("hover",), "bg", "slate-800", 0.4), else None."""
    m = _UTILITY.match(cls)
    if not m:
        return None
    return (tuple(m.group(1).split(":")[:-1]), m.group(2), m.group(3), int(m.group(4) or 100) / 100)


class Style:
    """The winning declarations of one element."""
    __slots__ = ("values",)

    def __init__(self):
        self.values = {}

    def offer(self, prop, value, weight):
        if prop not in self.values or weight >= self.values[prop][1]:
            self.values[prop] = (value, weight)

    def get(self, prop):
        return self.values.get(prop, (None,))[0]


_PROPERTY = {"bg": "background-color", "text": "color", "from": "from", "via": "via", "to": "to"}


class Finding:
    def __init__(self, node, text, background, colour, on, value):
        self.node, self.line, self.text, self.background = node, node.line, text, background
        self.colour, self.on, self.ratio = colour, on, value


class Audit:
    def __init__(self, css, palette):
        self.sheet, self.palette = Sheet(css, palette), palette

    # -- one element
    def _utilities(self, style, stack, order):
        node = stack[-1]
        for i, cls in enumerate(order):
            faded = _OPACITY.fullmatch(cls)
            if faded and self._applies(tuple(faded.group(1).split(":")[:-1]), stack):
                level = (0, (0, 1 + faded.group(1).count(":"), 0), 10_000 + i)
                style.offer("opacity", (int(faded.group(2)) / 100, cls), level)
            u = utility(cls)
            if u is None or u[2] not in self.palette:
                continue
            variants, kind, name, alpha = u
            if not self._applies(variants, stack):
                continue
            colour = parse_colour(self.palette[name])[:3] + (alpha,)
            level = (0, (0, 1 + len(variants), 0), 10_000 + i)
            style.offer(_PROPERTY[kind], (colour, cls), level)
        if any(c.startswith("bg-gradient-to-") for c in node.classes):
            style.offer("background-image", ("gradient", ""), (0, (0, 1, 0), 10_000))

    @staticmethod
    def _applies(variants, stack):
        if not variants:
            return True
        if variants == ("hover",):
            return "hover" in stack[-1].states
        if variants == ("group-hover",):
            return any("group" in n.classes and "hover" in n.states for n in stack[:-1])
        return False

    def style(self, stack, order):
        style = Style()
        self._utilities(style, stack, order)
        for _, specificity, rule in self.sheet.matching(stack):
            for prop, value, important in rule.declarations:
                if prop.startswith("--sv-"):
                    continue
                self._declare(style, prop, self.sheet.value(value), (int(important), specificity, rule.order))
        return style

    @staticmethod
    def _declare(style, prop, value, weight):
        if prop in ("color", "border-color", "background-color", "background"):
            colour = (0, 0, 0, 0.0) if value == "transparent" else parse_colour(value)
            style.offer("background-color" if prop == "background" else prop, (colour, ""), weight)
        elif prop == "background-image":
            style.offer(prop, (value, ""), weight)
        elif prop == "opacity":
            style.offer(prop, (float(value), ""), weight)
        elif prop in ("--tw-gradient-from", "--tw-gradient-to"):
            colour = re.sub(r"\s*var\(--tw-[a-z-]+\)$", "", value)
            style.offer(prop.removeprefix("--tw-gradient-"), (parse_colour(colour), ""), weight)
        elif prop == "--tw-gradient-stops":
            middle = split_top(value, ",")[1]
            style.offer("via", (parse_colour(re.sub(r"\s*var\(--tw-[a-z-]+\)$", "", middle)), ""), weight)

    @staticmethod
    def backgrounds(style, below):
        """The colours the element shows over each of `below` (a gradient: one per stop)."""
        flat = style.get("background-color")
        base = [over(flat[0], b) for b in below] if flat else list(below)
        image = style.get("background-image")
        if not image or image[0] != "gradient":
            return tuple(dict.fromkeys(base))
        stops = [style.get(k)[0] for k in ("from", "via", "to") if style.get(k)]
        return tuple(dict.fromkeys(over(s, b) for s in stops for b in base))

    @staticmethod
    def fade(style, order, below):
        opacity = (style.get("opacity") or (1,))[0]
        return () if opacity == 1 or "pointer-events-none" in order else ((opacity, below),)

    # -- the tree
    def visit(self, node, env, report):
        """env = (stack, conditions, backgrounds, text colour, hover: None | "on" | "off")."""
        stack, conds, below, colour, hover = env
        static = node.attrs.get("class", "").split()
        for extra, dynamic in class_choices(node.attrs.get(":class", "")):
            merged = _merge(conds, extra)
            if merged is None:
                continue
            order = static + dynamic.split()
            here = stack + [Shown(node.tag, frozenset(order), node.attrs, HOVERED if hover == "on" else frozenset())]
            style = self.style(here, order)
            shown = self.backgrounds(style, below)
            own = style.get("color")
            text = own if own else colour
            here[-1].fades = stack[-1].fades + self.fade(style, order, below)
            report(node, here, order, style, below, shown, text, hover)
            for child in node.children:
                for state in _hover_states(hover, order):
                    self.visit(child, (here, merged, shown, text, state), report)

    def run(self, root, report):
        page = (parse_colour("#f8fafc"),)
        start = [Shown("html", frozenset({"theme-light"}), {})]
        ink = (parse_colour("#0f172a"), "")
        memo = {}

        def once(node, here, order, style, below, shown, text, hover):
            key = (id(node), tuple(order), below, shown, text, hover, style.get("background-color"), here[-1].fades)
            if key not in memo:
                memo[key] = True
                report(node, here, order, style, below, shown, text, hover)
        for hover in (None, "on"):
            for child in root.children:
                self.visit(child, (start, (), page, ink, hover), once)


def _merge(conds, extra):
    known = dict(conds)
    for cond, flag in extra:
        if known.setdefault(cond, flag) != flag:
            return None
    return tuple(sorted(known.items()))


def _hover_states(hover, order):
    if hover == "on" and any("hover:" in c for c in order):
        return ("on", "off")
    return (hover,)


def faded(pair, fades):
    """Every (text, background) a pair can look like behind the opacities around it, the innermost applied first."""
    pairs = [pair]
    for opacity, behind in reversed(fades):
        pairs = [tuple(over(c[:3] + (opacity,), b) for c in p) for p in pairs for b in behind]
    return pairs


def text_findings(css, root, palette, minimum=4.5):
    """Every (element, state) whose text is under `minimum`, and how many pairs were judged."""
    audit, found, judged = Audit(css, palette), [], set()

    def report(node, here, order, style, below, shown, text, hover):
        fades = here[-1].fades
        if not has_text(node) or any(opacity == 0 for opacity, _ in fades):
            return
        for ink, background in [p for b in shown for p in faded((over(text[0], b), b), fades)]:
            value = ratio(ink, background)
            judged.add((ink, background))
            if value < minimum:
                label = " ".join(c for c in order if utility(c) and utility(c)[1] != "text")
                found.append(Finding(node, text[1], label, ink, background, value))
    audit.run(root, report)
    return found, judged


def hover_findings(css, root, palette):
    """Every element with a `hover:bg-*` whose hover background is not darker than what it shows without hover (its own
    background or, when it has none, the one behind it), and how many (element, state) pairs were judged."""
    audit, found, rows, count = Audit(css, palette), [], [], 0

    def report(node, here, order, style, below, shown, text, hover):
        if any(utility(c) and utility(c)[:2] == (("hover",), "bg") for c in order):
            if hover == "on":
                rows.append((node, order, here, below, shown))
    audit.run(root, report)
    for node, order, here, below, shown in rows:
        rest = here[:-1] + [Shown(here[-1].tag, here[-1].classes, here[-1].attrs)]
        before = audit.backgrounds(audit.style(rest, order), below)
        count += 1
        if not all(luminance(a) < luminance(b) - 1e-6 for a, b in zip(shown, before)):
            found.append(node)
    return found, count


def script_classes(html):
    """The class strings written in the page's inline scripts."""
    out = []
    for script in re.findall(r"<script nonce=[^>]*>(.*?)</script>", html, flags=re.S):
        for literal in string_literals(script):
            if any(utility(c) for c in literal.split()) and re.fullmatch(r"[\w\s:/.\[\]-]+", literal):
                out.append(" ".join(literal.split()))
    return sorted(set(out))


def expand_class_functions(root, html):
    """Replace a `:class` that only calls one of the page's functions by the class strings that function returns, so what
    is inside the element is judged on each of them. Returns {function: its class strings}."""
    script = "\n".join(re.findall(r"<script nonce=[^>]*>(.*?)</script>", html, flags=re.S))
    out = {}
    for node in root.walk():
        call = re.fullmatch(r"(\w+)\(.*\)", node.attrs.get(":class", "").strip(), flags=re.S)
        if call is None:
            continue
        name = call.group(1)
        if name not in out:
            body, = re.findall(r"\n( +)" + name + r"\([^\n]*\) \{\n(.*?)\n\1\}", script, flags=re.S)
            out[name] = [s for line in re.findall(r"\breturn ([^;]*);", body[1]) for s in string_literals(line)]
            assert out[name], name
        node.attrs[":class"] = ", ".join(f"'{s}'" for s in out[name])
    return out


def field_borders(css, palette):
    """The border colours of a text field in the light theme: at rest, and focused."""
    audit, out = Audit(css, palette), []
    for states in (frozenset(), frozenset({"focus"})):
        stack = [Shown("html", frozenset({"theme-light"}), {}), Shown("input", frozenset(), {"type": "text"}, states)]
        out.append(audit.style(stack, []).get("border-color")[0])
    return tuple(out)


def wash_parents(css, root, palette):
    """{hover class: the darkest background it is composited over}, for the translucent `hover:bg-*` classes."""
    audit, out = Audit(css, palette), {}

    def report(node, here, order, style, below, shown, text, hover):
        for cls in order:
            u = utility(cls)
            if u and u[:2] == (("hover",), "bg") and u[3] < 1:
                out[cls] = min([*below, *([out[cls]] if cls in out else [])], key=luminance)
    audit.run(root, report)
    return out


def template_classes(root, html):
    """Every class the page can show: `class`, every string of `:class`, and the class strings of the scripts."""
    out = set()
    for node in root.walk():
        out.update(node.attrs.get("class", "").split())
        for literal in string_literals(node.attrs.get(":class", "")):
            out.update(literal.split())
    for literal in script_classes(html):
        out.update(literal.split())
    return out


def light_rule(audit, cls, prop):
    """The page's own light rule value for `prop` on an element that carries only `cls` (hovered when `cls` is a hover
    class, inside a hovered `.group` for a group-hover class), or None when only Tailwind's dark colour applies."""
    group = Shown("div", frozenset({"group"}), {}, HOVERED)
    states = HOVERED if cls.startswith("hover:") else frozenset()
    stack = [Shown("html", frozenset({"theme-light"}), {}), group, Shown("span", frozenset({cls}), {}, states)]
    value, weight = audit.style(stack, [cls]).values.get(prop, (None, (0,)))
    return value if weight[0] == 1 else None
