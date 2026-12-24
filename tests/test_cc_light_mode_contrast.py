"""The Control Center's light theme is readable: every text meets WCAG AA (4.5:1) on the background it really has, every
text field has a visible border (3:1), every hover is darker than its base, and the dark theme is untouched.

The light theme is a layer of `html.theme-light` rules in dashboard.html's one <style> block over classes written for a
dark page. The colours come from two blocks of `--sv-*` tokens: `:root` records what the dark theme shows (no rule reads
it) and `html.theme-light` holds the light values. `tests/cc_contrast_audit.py` computes the colours.
"""
import hermetic_guard  # noqa: F401,E402  (must stay the first import: tests/hermetic_guard.py)

import functools
import hashlib
import pathlib
import re

import pytest

from tests import cc_contrast_audit as cca

ROOT = pathlib.Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "apps/control-center/templates/dashboard.html"
TAILWIND = ROOT / "apps/control-center/static/vendor/tailwind-play-3.4.17.js"
BEFORE = ROOT / "tests/fixtures/cc_light_style_before.css"   # the <style> block before the light theme was fixed
DARK_RULES = 21
DARK_RULES_SHA256 = "7b737df68641b76713af2e27e8691b883fa552f32c4b256d085eaeca6affc04f"
TINTED = ("amber", "emerald", "indigo", "cyan", "rose", "sky", "orange", "red")
MUTED = "#566479"                                            # the owner's choice for muted text

# text token | background token | the dark theme's ratio (a record: it must not move)
PAIRS = """
text-strong|surface-page|20.17 text-strong|surface-card|17.85 text-strong|surface-raised|14.63
text-strong|surface-hover|10.35 text-body|surface-page|7.87 text-muted|surface-page|4.24
text-body|surface-card|6.96 text-muted|surface-card|3.75 text-body|surface-raised|5.71
text-muted|surface-raised|3.07 text-body|surface-hover|4.04 text-muted|surface-hover|2.18
text-placeholder|surface-card|7.03 text-closed-row|surface-card|3.75 text-closed-row|surface-page|4.24
border-input|surface-card|1.72 border-input|surface-raised|1.41 border-focus|surface-card|4.00
border-focus|surface-raised|3.27 amber-text|surface-page|13.99 amber-text|surface-card|12.38
amber-text|surface-raised|10.15 amber-text|amber-tint|10.39 emerald-text|surface-page|13.23
emerald-text|surface-card|11.71 emerald-text|surface-raised|9.60 emerald-text|emerald-tint|9.94
indigo-text|surface-page|10.12 indigo-text|surface-card|8.96 indigo-text|surface-raised|7.34
indigo-text|indigo-tint|8.02 cyan-text|surface-page|13.92 cyan-text|surface-card|12.32
cyan-text|surface-raised|10.09 cyan-text|cyan-tint|9.24 rose-text|surface-page|10.67
rose-text|surface-card|9.44 rose-text|surface-raised|7.74 rose-text|rose-tint|8.27 sky-text|surface-page|12.10
sky-text|surface-card|10.71 sky-text|surface-raised|8.77 sky-text|sky-tint|8.32 purple-text|surface-page|11.41
purple-text|surface-card|10.10 purple-text|surface-raised|8.28 violet-text|surface-page|10.93
violet-text|surface-card|9.67 violet-text|surface-raised|7.92 blue-text|surface-page|11.19
blue-text|surface-card|9.90 blue-text|surface-raised|8.11 pink-text|surface-page|11.12
pink-text|surface-card|9.84 pink-text|surface-raised|8.07 orange-text|surface-page|11.96
orange-text|surface-card|10.59 orange-text|surface-raised|8.67 orange-text|orange-tint|9.28
red-text|surface-page|10.63 red-text|surface-card|9.41 red-text|surface-raised|7.71 red-text|red-tint|8.51
rose-text|rose-tint-hover|5.06 rose-text-hover|rose-tint-hover|6.78 amber-text|amber-wash-hover-40|7.68
text-strong|amber-wash-hover-40|11.08 cyan-text|cyan-wash-hover-40|7.94 text-strong|cyan-wash-hover-40|11.50
emerald-text|emerald-wash-hover-40|7.68 text-strong|emerald-wash-hover-40|11.70
indigo-text|indigo-wash-hover-40|7.14 text-strong|indigo-wash-hover-40|14.23 rose-text|rose-wash-hover-40|7.17
text-strong|rose-wash-hover-40|13.57 amber-text-hover|amber-wash-hover-50|7.15
text-strong|amber-wash-hover-50|8.90 emerald-text-hover|emerald-wash-hover-50|7.55
text-strong|emerald-wash-hover-50|9.68 indigo-text-hover|indigo-wash-hover-50|8.44
text-strong|indigo-wash-hover-50|12.58 amber-text-hover|amber-wash-hover-60|5.72
text-strong|amber-wash-hover-60|7.12 indigo-text-hover|indigo-wash-hover-60|7.38
text-strong|indigo-wash-hover-60|11.01 zinc-text|zinc-tint|13.55 text-on-fill|fill-amber|3.19
text-on-fill|fill-cyan|3.68 text-on-fill|fill-emerald|3.77 text-on-fill|fill-indigo-500|4.47
text-on-fill|fill-indigo-hover|4.47 text-on-fill|fill-emerald-hover|2.54 text-on-fill|fill-amber-hover|2.15
text-on-fill|fill-cyan-hover|2.43 text-on-fill|fill-rose-hover|3.67 text-on-fill|fill-blue-hover|3.68
text-on-fill|grad-from-amber|3.19 text-on-fill|grad-via-orange|3.56 text-on-fill|grad-to-amber|5.02
text-on-fill|grad-from-emerald|3.77 text-on-fill|grad-to-teal|3.74 text-on-fill|grad-from-indigo-500|4.47
text-on-fill|grad-to-cyan|3.68 text-on-fill|grad-from-rose|3.67 text-on-fill|grad-to-rose|4.70
text-on-fill|grad-hover-from-indigo|4.47 text-on-fill|grad-hover-from-emerald|2.54
text-on-fill|grad-hover-from-rose|2.69 text-on-fill|grad-hover-to-cyan|2.43
text-on-fill|grad-hover-to-teal|2.49 text-on-fill|grad-hover-to-indigo|4.47
text-on-fill|grad-hover-to-rose|3.67
"""

# token -> (what the dark theme shows, the light value): Tailwind colour names, `/NN` = opacity
COLOURS = {
    "surface-page": ("slate-950", "slate-50"), "surface-card": ("slate-900", "white"),
    "surface-raised": ("slate-800", "slate-100"), "surface-hover": ("slate-700", "slate-200"),
    "surface-hover-subtle": ("slate-800", "slate-100"), "overlay": ("slate-950/80", "slate-900/40"),
    "border": ("slate-800", "slate-200"), "text-strong": ("white", "slate-900"),
    "text-body": ("slate-400", "slate-600"),
    "text-muted": ("slate-500", MUTED), "text-placeholder": ("gray-400", "slate-500"),
    "text-closed-row": ("slate-500", MUTED), "border-input": ("slate-700", "slate-500"),
    "border-focus": ("indigo-500", "indigo-600"), "text-on-fill": ("white", "white"),
    "pill-on-fill": ("white/20", "slate-900/20"), "rose-tint-hover": ("rose-900", "rose-100"),
    "zinc-tint": ("zinc-800", "zinc-100"), "zinc-text": ("zinc-100", "zinc-800"),
    "fill-amber": ("amber-600", "amber-700"), "fill-cyan": ("cyan-600", "cyan-700"),
    "fill-emerald": ("emerald-600", "emerald-700"), "fill-indigo-500": ("indigo-500", "indigo-600"),
    "grad-from-amber": ("amber-600", "amber-700"), "grad-via-orange": ("orange-600", "orange-700"),
    "grad-to-amber": ("amber-700", "amber-800"), "grad-from-emerald": ("emerald-600", "emerald-700"),
    "grad-to-teal": ("teal-600", "teal-700"), "grad-from-indigo-500": ("indigo-500", "indigo-600"),
    "grad-to-cyan": ("cyan-600", "cyan-700"), "grad-from-rose": ("rose-500", "rose-700"),
    "grad-to-rose": ("rose-600", "rose-700"), "grad-hover-from-indigo": ("indigo-500", "indigo-700"),
    "grad-hover-from-emerald": ("emerald-500", "emerald-700"), "grad-hover-from-rose": ("rose-400", "rose-700"),
    "grad-hover-to-cyan": ("cyan-500", "cyan-800"), "grad-hover-to-teal": ("teal-500", "teal-800"),
    "grad-hover-to-indigo": ("indigo-500", "indigo-800"), "grad-hover-to-rose": ("rose-500", "rose-800"),
    **{f"{f}-text": (f"{f}-300", f"{f}-800") for f in cca.FAMILIES},
    **{f"{f}-text-hover": (f"{f}-200", f"{f}-900") for f in cca.FAMILIES},
    **{f"{f}-tint": (f"{f}-950", f"{f}-50") for f in TINTED},
    **{f"fill-{f}-hover": (f"{f}-500", f"{f}-800") for f in ("indigo", "emerald", "amber", "cyan", "rose", "blue")},
    **{f"{f}-wash-hover-{n}": (f"{f}-600/{n}", f"{f}-600/{n - 10}")
       for n, families in ((40, ("amber", "cyan", "emerald", "indigo", "rose")), (50, ("amber", "emerald", "indigo")),
                           (60, ("amber", "indigo"))) for f in families},
}

# One small piece of page per kind of defect the light theme had. Each fails with the old rules and passes with today's.
SHAPES = {
    "tint card": '<div class="bg-amber-950/40"><p class="text-amber-300">x</p></div>',
    "pastel text on a light card": '<div class="bg-slate-900"><p class="text-emerald-400">x</p></div>',
    "card taken for a backdrop": '<div class="bg-slate-950/80"><p class="text-indigo-400">x</p></div>',
    "dark gradient card":
        '<div class="bg-gradient-to-r from-slate-900 via-indigo-950/40 to-slate-900">'
        '<p class="text-slate-400">x</p></div>',
    "row that turned dark on hover": '<div class="hover:bg-slate-900/90"><p class="text-slate-100">x</p></div>',
    "hover text that turned white": '<div class="bg-slate-900"><a class="hover:text-white">x</a></div>',
    "white on a light fill": '<button class="bg-amber-600 text-white">x</button>',
    "navy on a gradient button":
        '<button class="bg-gradient-to-r from-indigo-600 to-cyan-600 text-white">x</button>',
    "dark-theme text inside a fill":
        '<div class="bg-gradient-to-r from-rose-700 via-red-600 to-rose-700 text-white">'
        '<p class="text-rose-100">x</p></div>',
    "count pill on a fill": '<div class="bg-amber-600 text-white"><span class="bg-white/20">3</span></div>',
    "text on a hovered ancestor":
        '<div class="bg-emerald-950/20"><button class="bg-amber-600/30 hover:bg-amber-600/50 text-amber-300">'
        '<span>x</span></button></div>',
    "skipped pipeline stage":
        '<div class="bg-slate-950/40 text-slate-500 opacity-60"><b>x</b><p class="text-slate-400">x</p></div>',
    "faded sender label on a fill": '<div class="bg-indigo-600 text-white"><div class="opacity-70">You</div></div>',
    "faded version in a badge": '<b class="bg-amber-500/10 text-amber-400"><span class="opacity-75">1.9.0</span></b>',
    "tint from :class over a static surface":
        '''<div class="bg-slate-900/90" :class="bad ? 'bg-rose-950/40' : 'bg-emerald-950/30'">'''
        '''<p :class="bad ? 'text-rose-300' : 'text-emerald-300'">x</p></div>''',
}


@functools.lru_cache(maxsize=None)
def page():
    """(the template's text, its <style> block, the parsed body, the Tailwind palette)."""
    html = TEMPLATE.read_text(encoding="utf-8")
    body = html[html.index("<body "):html.rindex("<script nonce")]
    root = cca.parse_html(body)
    functions = cca.expand_class_functions(root, html)
    assert {"getStageClass", "getSeverityBadgeClass"} <= functions.keys()
    assert any("opacity-60" in classes for classes in functions["getStageClass"])
    return html, cca.style_block(html), root, cca.read_palette(TAILWIND.read_text(encoding="utf-8"))


def tokens(selector):
    blocks = [r for r in cca.parse_rules(page()[1]) if r.selectors == [selector]
              and any(p.startswith("--sv-") for p, _, _ in r.declarations)]
    assert len(blocks) == 1
    names = [p for p, _, _ in blocks[0].declarations]
    assert len(names) == len(set(names))
    return {p.removeprefix("--sv-"): v for p, v, _ in blocks[0].declarations}


def tailwind(name):
    """`slate-950/80` -> (r, g, b, alpha); a literal colour is read as it is."""
    if name.startswith("#"):
        return cca.parse_colour(name)
    base, _, alpha = name.partition("/")
    return cca.parse_colour(page()[3][base])[:3] + (int(alpha or 100) / 100,)


def is_light(selector):
    return re.match(r"html\.theme-light(?![\w-])", selector) is not None


def darkest_parent(background):
    """The darkest colour a wash token is composited over on the real page."""
    family, _, _, alpha = background.split("-")
    return wash_parents()[f"hover:bg-{family}-600/{alpha}"]


@functools.lru_cache(maxsize=None)
def wash_parents():
    _, css, body, palette = page()
    return cca.wash_parents(css, body, palette)


def shade(colours, background, parent):
    return cca.over(cca.parse_colour(colours[background]), parent)


# ------------------------------------------------------------------------------------------------ the tokens
def test_token_pairs_meet_aa_in_light_and_keep_their_dark_values():
    dark, light = tokens(":root"), tokens("html.theme-light")
    assert dark.keys() == light.keys() == COLOURS.keys()
    page_dark, pairs = cca.parse_colour(dark["surface-page"]), PAIRS.split()
    assert len(pairs) == 112
    for pair in pairs:
        text, background, recorded = pair.split("|")
        parent = darkest_parent(background) if "-wash-hover-" in background else cca.parse_colour("#ffffff")
        ink = cca.parse_colour(light[text])
        assert cca.ratio(ink, shade(light, background, parent)) >= (3.0 if text.startswith("border-") else 4.5), pair
        ink = cca.parse_colour(dark[text])
        assert cca.ratio(ink, shade(dark, background, page_dark)) == pytest.approx(float(recorded), abs=0.0051), pair


def test_accent_text_meets_aa_on_its_own_familys_tints():
    light, base = tokens("html.theme-light"), tailwind("slate-50")
    checks = [(f, f"{f}-{s}/{a}") for f in cca.FAMILIES for s in (500, 600) for a in (10, 20, 30)]
    assert len(checks) == 72
    for family, tint in checks:
        assert cca.ratio(cca.parse_colour(light[f"{family}-text"]), cca.over(tailwind(tint), base)) >= 4.5, tint


def test_tokens_are_the_tailwind_values_they_stand_for():
    dark, light = tokens(":root"), tokens("html.theme-light")
    for name, (dark_name, light_name) in COLOURS.items():
        assert cca.parse_colour(dark[name]) == pytest.approx(tailwind(dark_name)), name
        assert cca.parse_colour(light[name]) == pytest.approx(tailwind(light_name)), name


def test_every_token_a_light_rule_reads_is_defined():
    """An undefined variable fails silently in the browser."""
    css = re.sub(r"/\*.*?\*/", "", page()[1], flags=re.S)
    read = set(re.findall(r"var\(--sv-([a-z0-9-]+)\)", css))
    assert len(read) > 70 and read <= tokens("html.theme-light").keys()


# ------------------------------------------------------------------------------------------------ the dark theme
def test_no_dark_theme_rule_changed():
    """Every selector list is all light or all non-light. The non-light rules are the `:root` record (only `--sv-*`)
    and the 21 older ones, pinned by hash: comments stripped, each rule as `selector{decl;decl}` with the selectors
    joined by ", " and each declaration as `prop: value`, rules joined by a newline."""
    css = page()[1]
    assert "@" not in re.sub(r"/\*.*?\*/", "", css, flags=re.S)
    others = []
    for rule in cca.parse_rules(css):
        kinds = {is_light(s) for s in rule.selectors}
        assert len(kinds) == 1, rule.selectors
        if kinds == {False}:
            others.append(rule)
    record = [r for r in others if r.selectors == [":root"]]
    assert len(record) == 1 and all(p.startswith("--sv-") for p, _, _ in record[0].declarations)
    pinned = [r for r in others if r is not record[0]]
    assert len(pinned) == DARK_RULES
    text = "\n".join(
        ", ".join(r.selectors) + "{"
        + ";".join(f"{p}: {v}{' !important' if important else ''}" for p, v, important in r.declarations) + "}"
        for r in pinned)
    assert "--sv-" not in text
    assert hashlib.sha256(text.encode()).hexdigest() == DARK_RULES_SHA256


def test_tints_come_after_the_surfaces():
    """Same specificity, both !important: an element with a static surface and a tint from `:class` shows the later."""
    rules = cca.parse_rules(page()[1])
    surface = [r.order for r in rules if "html.theme-light .bg-slate-900" in r.selectors]
    raised = [r.order for r in rules if "html.theme-light .bg-slate-700" in r.selectors]
    tints = [r.order for r in rules if any(re.fullmatch(r"var\(--sv-[a-z]+-tint\)", v) for _, v, _ in r.declarations)]
    assert len(surface) == len(raised) == 1 and tints
    assert max(surface + raised) < min(tints)


# ------------------------------------------------------------------------------------------------ the coverage
F = "(?:" + "|".join(cca.FAMILIES) + ")"
DARK_DESIGNED = (
    ("background-color", rf"bg-(?:slate-(?:[78][05]0|900|950)|{F}-9[05]0|zinc-800)(?:/\d+)?"),
    ("background-color", rf"hover:bg-(?:slate-[6-9]\d0|{F}-[89]\d0)(?:/\d+)?|hover:bg-{F}-600/[456]0"),
    ("background-image", rf"from-(?:slate-900|{F}-950)(?:/\d+)?"),
    ("color", rf"text-(?:white|zinc-100|slate-[1-5]00|{F}-[1-5]00|(?:cyan|emerald|rose)-600)(?:/\d+)?"),
    ("color", rf"(?:group-)?hover:text-(?:white|slate-\d+|{F}-\d+)(?:/\d+)?"),
    ("border-color", r"border-slate-[7-9]00(?:/\d+)?"),
)


def test_every_class_made_for_a_dark_page_has_a_light_rule():
    """A new opacity or shade in the template needs its light rule; this names the missing one."""
    html, css, body, palette = page()
    audit, used = cca.Audit(css, palette), cca.template_classes(body, html)
    old = cca.Audit(BEFORE.read_text(encoding="utf-8"), palette)
    missing, missing_before = [], []
    for prop, pattern in DARK_DESIGNED:
        classes = [c for c in used if re.fullmatch(pattern, c)]
        assert classes, pattern
        missing += [c for c in classes if cca.light_rule(audit, c, prop) is None]
        missing_before += [c for c in classes if cca.light_rule(old, c, prop) is None]
    assert not missing, sorted(missing)
    assert len(missing_before) > 100
    divides = {c for c in used if re.fullmatch(r"divide-slate-[89]00(?:/\d+)?", c)}
    named = " ".join(s for r in cca.parse_rules(css) for s in r.selectors if is_light(s) and ":not([hidden])" in s)
    assert divides and divides <= {c.replace("\\", "") for c in re.findall(r"\.((?:\\.|[\w-])+)", named)}


def test_only_modal_backdrops_dim_the_page():
    """`bg-slate-950/80`, `/85` and `/90` are also card classes: the overlay colour belongs to `.fixed.inset-0` only."""
    _, css, body, palette = page()
    overlay, seen = cca.parse_colour(tokens("html.theme-light")["overlay"]), {True: 0, False: 0}

    def report(node, here, order, style, below, shown, text, hover):
        if hover is None and re.search(r"(?:^| )bg-slate-950/(?:80|85|90)(?: |$)", " ".join(order)):
            backdrop = {"fixed", "inset-0"} <= set(order)
            seen[backdrop] += 1
            assert (style.get("background-color")[0] == overlay) is backdrop, (node.line, order)
    cca.Audit(css, palette).run(body, report)
    assert seen[True] >= 20 and seen[False] >= 20


# ------------------------------------------------------------------------------------------------ the page
def describe(findings):
    return sorted({f"{f.ratio:.2f} {f.text or '(inherited)'} on {f.background or '(parent)'} <{f.node.tag}> "
                   f"{f.node.text.strip()[:30]!r}" for f in findings})[:30]


def test_every_text_of_the_page_meets_aa_in_the_light_theme():
    _, css, body, palette = page()
    found, judged = cca.text_findings(css, body, palette)
    assert not found, describe(found)
    assert len(judged) > 200
    before, _ = cca.text_findings(BEFORE.read_text(encoding="utf-8"), body, palette)
    assert len({id(f.node) for f in before}) > 800


def test_class_strings_of_the_scripts_meet_aa():
    """The page's functions return class strings; each is judged on the page, a card and a raised card."""
    html, css, _, palette = page()
    strings = cca.script_classes(html)
    assert len(strings) >= 15
    snippet = "".join(f'<div class="{surface}"><p class="{classes}">x</p></div>'
                      for surface in ("bg-slate-950", "bg-slate-900", "bg-slate-800") for classes in strings)
    found, _ = cca.text_findings(css, cca.parse_html(snippet), palette)
    assert not found, describe(found)
    assert cca.text_findings(BEFORE.read_text(encoding="utf-8"), cca.parse_html(snippet), palette)[0]


@pytest.mark.parametrize("shape", SHAPES)
def test_each_kind_of_defect_is_seen_by_the_audit(shape):
    """Not vacuous: with the rules as they were each shape fails, with today's rules it passes."""
    _, css, _, palette = page()
    root = cca.parse_html(SHAPES[shape])
    assert cca.text_findings(BEFORE.read_text(encoding="utf-8"), root, palette)[0]
    assert not cca.text_findings(css, root, palette)[0]


def test_the_audit_follows_hover_into_nested_text():
    """Without the text switch of the 50% hover wash, text nested in the hovered button falls under AA."""
    _, css, _, palette = page()
    root = cca.parse_html(SHAPES["text on a hovered ancestor"])
    wash = "background-color: var(--sv-amber-wash-hover-50) !important;"
    broken, n = re.subn(re.escape(wash) + r"\s*color: [^;]+;", wash, css)
    assert n == 1
    assert cca.text_findings(broken, root, palette)[0]


FADE_RULE = r"\n +html\.theme-light :is\(\.opacity-60, [^{]*\{\s*opacity: 0\.95 !important;\s*\}"


def test_the_audit_counts_opacity():
    """The whole element fades towards what is behind it, its background too, and nested fades add up. Without the fade
    rule the page fails in the three places that fade their text."""
    _, css, body, palette = page()

    def worst(snippet):
        return min((cca.ratio(*p) for p in cca.text_findings("", cca.parse_html(snippet), palette)[1]), default=None)
    text = '<p class="text-black {}">x</p>'
    white = '<div class="bg-white">{}</div>'.format
    assert worst(white(text.format(""))) == pytest.approx(21)
    assert worst(white(text.format("opacity-50"))) == pytest.approx(cca.ratio((128, 128, 128), (255, 255, 255)))
    nested = white('<div class="opacity-50">' + text.format("opacity-50") + "</div>")
    assert worst(nested) == pytest.approx(cca.ratio((192, 192, 192), (255, 255, 255)), abs=0.05)
    own = white('<p class="bg-black text-white opacity-50">x</p>')
    assert worst(own) == pytest.approx(cca.ratio((128, 128, 128), (255, 255, 255)))
    assert worst(white(text.format("opacity-0"))) is None                              # not shown
    assert worst(white(text.format("opacity-50 pointer-events-none"))) == pytest.approx(21)   # a switched-off control

    unfaded, n = re.subn(FADE_RULE, "", css)
    assert n == 1
    found, _ = cca.text_findings(unfaded, body, palette)
    fading = {next(u for u in fades_of(f.node) if u) for f in found}
    assert fading == {"opacity-60", "opacity-70", "opacity-75"}


def fades_of(node):
    """The fade class of the element and of each element around it, or None."""
    while node is not None:
        classes = re.search(r"(?<![\w:-])opacity-\d+", node.attrs.get("class", "") + " " + node.attrs.get(":class", ""))
        yield classes and classes.group(0)
        node = node.parent


def test_only_colour_emoji_are_skipped():
    _, css, _, palette = page()

    def judged(text):
        root = cca.parse_html(f'<div class="bg-slate-800"><button class="text-slate-400">{text}</button></div>')
        return len(cca.text_findings(css, root, palette)[1])
    glyphs = ("\u2715", "\u00d7", "\u2197", "\u25bc", "\u21bb", "\u2713", "\U0001f504 Refresh")
    assert all(judged(glyph) for glyph in glyphs)
    assert not any(judged(emoji) for emoji in ("\U0001f504", "\u2699\ufe0f", "\u26a1"))


def test_white_text_of_a_fill_spares_what_has_its_own_light_surface():
    """The white-text rule names classes (never `*`), leaves the logo's gradient alone, and skips a descendant that
    carries any light surface of its own."""
    _, css, _, palette = page()
    rule, = [r for r in cca.parse_rules(css) if any("var(--sv-text-on-fill)" == v for _, v, _ in r.declarations)]
    assert "*" not in "".join(rule.selectors) and "bg-gradient-to-tr" not in "".join(rule.selectors)
    surfaces = ["bg-white", "bg-slate-950", "bg-slate-950/30", "bg-slate-900/40", "bg-slate-800", "bg-slate-800/60",
                "bg-amber-950/80", "bg-rose-900/60", "bg-zinc-800", "from-slate-900", "from-indigo-950/90"]
    for surface in surfaces:
        root = cca.parse_html(f'<div class="bg-indigo-600 text-white"><b class="{surface} text-rose-300">x</b></div>')
        assert not cca.text_findings(css, root, palette)[0], surface
    guard = rule.selectors[1][rule.selectors[1].index(":not("):]
    light = set()
    for prop, pattern in (DARK_DESIGNED[0], DARK_DESIGNED[2]):
        light |= {c for c in cca.template_classes(page()[2], page()[0]) if re.fullmatch(pattern, c)}
    assert light <= {c.replace("\\", "") for c in re.findall(r"\.((?:\\.|[\w-])+)", guard)}


def test_hover_backgrounds_darken_their_base():
    """The one known exception is the Decommission dialog's close button: a neutral hover in a rose header, where only
    the hue changes."""
    _, css, body, palette = page()
    found, count = cca.hover_findings(css, body, palette)
    assert count > 200
    assert {n.text.strip() for n in found} <= {"\u00d7"}
    assert len(found) <= 1
    for node in found:
        assert "bg-rose-950/40" in node.parent.attrs["class"].split()
    before, _ = cca.hover_findings(BEFORE.read_text(encoding="utf-8"), body, palette)
    assert len(before) > 100


def test_text_fields_have_a_visible_border_and_focus():
    _, css, _, palette = page()
    for surface in ("white", "slate-100"):
        rest, focus = cca.field_borders(css, palette)
        assert cca.ratio(rest, tailwind(surface)) >= 3 and cca.ratio(focus, tailwind(surface)) >= 3
        assert rest != focus
    rest, focus = cca.field_borders(BEFORE.read_text(encoding="utf-8"), palette)
    assert rest == focus and cca.ratio(rest, tailwind("white")) < 3
