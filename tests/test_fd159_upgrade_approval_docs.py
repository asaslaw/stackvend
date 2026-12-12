"""Documentation checks for upgrade approval and trigger variables."""

import hermetic_guard  # noqa: F401  # isort: skip  (must stay first: tests/hermetic_guard.py)

import os
import re

import hcl2

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CONFIG_DOC = os.path.join(REPO_ROOT, "documentation", "configuration.md")
SETTINGS_REF_DOC = os.path.join(REPO_ROOT, "documentation", "settings-reference.md")
THREAT_MODEL_DOC = os.path.join(REPO_ROOT, "documentation", "threat-model.md")
KNOWN_LIMITATIONS_DOC = os.path.join(REPO_ROOT, "documentation", "known-limitations.md")
README_DOC = os.path.join(REPO_ROOT, "README.md")
VARIABLES_TF = os.path.join(REPO_ROOT, "infra", "platform", "variables.tf")
INFRA_DIR = os.path.join(REPO_ROOT, "infra")

APPROVAL_ENV_NAME = "STACKVEND_PLATFORM_UPGRADE_APPROVAL_REQUIRED"
CARD_APPROVAL_LIMITATION_TEXT = "the card still says an administrator must approve within 60 minutes"

SHARED_APPROVAL_SENTENCE = (
    "Approve only a request you made yourself, or one whose requester (named on this card) "
    "confirms it to you outside StackVend, made in the last 60 minutes by pressing "
    "**Update StackVend**, **Retry** or **Roll back services**. "
    "The console cannot show what this build installs. "
    "If no one you trust started it, reject it and check Settings ▸ Upgrades ▸ Release source."
)


def _read(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def _section_text(doc_text: str, heading: str) -> str:
    """Return text from ``heading`` up to the next Markdown heading of level <= heading."""
    lines = doc_text.splitlines()
    level = len(heading) - len(heading.lstrip("#"))
    start_idx: int | None = None
    for idx, line in enumerate(lines):
        if line.strip() == heading:
            start_idx = idx + 1
            break
    if start_idx is None:
        raise AssertionError(f"Heading not found: {heading!r}")
    end_idx = len(lines)
    for idx in range(start_idx, len(lines)):
        stripped = lines[idx].lstrip()
        if stripped.startswith("#"):
            next_level = len(stripped) - len(stripped.lstrip("#"))
            if next_level <= level and (len(stripped) == next_level or stripped[next_level] == " "):
                end_idx = idx
                break
    return "\n".join(lines[start_idx:end_idx])


def _split_md_row(line: str) -> list[str]:
    """Split a Markdown table row into stripped cell strings."""
    stripped = line.strip().removeprefix("|").removesuffix("|")
    return [cell.strip() for cell in stripped.split("|")]


def _is_separator_row(cells: list[str]) -> bool:
    return bool(cells) and all(bool(re.fullmatch(r":?-{3,}:?", c)) for c in cells)


def _parse_first_markdown_table(section_text: str) -> tuple[list[str], list[dict[str, str]]]:
    """Parse the first GitHub-Flavored Markdown table in ``section_text``."""
    lines = section_text.splitlines()
    for idx in range(len(lines) - 1):
        if not lines[idx].lstrip().startswith("|"):
            continue
        headers = _split_md_row(lines[idx])
        sep = _split_md_row(lines[idx + 1])
        if len(headers) != len(sep) or not _is_separator_row(sep):
            continue
        rows: list[dict[str, str]] = []
        for row_line in lines[idx + 2 :]:
            if not row_line.lstrip().startswith("|"):
                break
            cells = _split_md_row(row_line)
            if len(cells) != len(headers):
                raise AssertionError(f"Column count mismatch in row: {row_line!r}")
            rows.append(dict(zip(headers, cells)))
        return headers, rows
    raise AssertionError("Markdown table not found in section")


def _tf_variable_defaults() -> dict[str, object]:
    """Parse ``infra/platform/variables.tf`` via python-hcl2 and map variable name -> default."""
    with open(VARIABLES_TF, encoding="utf-8") as fh:
        parsed = hcl2.load(fh)
    defaults: dict[str, object] = {}
    for entry in parsed.get("variable", []):
        for name, body in entry.items():
            if "default" in body:
                defaults[name] = body["default"]
    return defaults


def _extract_doc_default(row: dict[str, str]) -> str:
    """Extract the documented default from a Configuration table row by column."""
    cell = row.get("Default") or row["Meaning"]
    match = re.search(r"\bDefault\s+`(true|false)`", cell)
    if match is None:
        raise AssertionError(f"No `Default \\`true|false\\`` found in cell: {cell!r}")
    return match.group(1)


def test_markdown_table_parser_ignores_prose_and_requires_column_match():
    """Negative test: table parser checks columns strictly and ignores prose outside the table."""
    sample = (
        "`platform_upgrade_approval_required` mentioned in prose with `Default `false``.\n\n"
        "| Variable | Meaning |\n"
        "| :--- | :--- |\n"
        "| `other_var` | Mentions `platform_upgrade_approval_required` in meaning. Default `false`. |\n"
    )
    _, rows = _parse_first_markdown_table(sample)
    by_name = {r["Variable"].strip("`"): r for r in rows}
    assert "platform_upgrade_approval_required" not in by_name
    assert "other_var" in by_name


def test_configuration_table_rows_and_hcl2_defaults():
    """Both upgrade variables have rows in configuration.md whose defaults match variables.tf."""
    section = _section_text(_read(CONFIG_DOC), "## Platform variables (`<project_id>.tfvars`)")
    headers, rows = _parse_first_markdown_table(section)
    assert headers == ["Variable", "Meaning"]
    by_name = {row["Variable"].strip("`"): row for row in rows}
    tf_defaults = _tf_variable_defaults()

    for var_name in ("platform_upgrade_approval_required", "platform_upgrade_trigger_disabled"):
        assert var_name in by_name, f"Missing row for {var_name} in configuration.md"
        doc_default = _extract_doc_default(by_name[var_name])
        tf_val = tf_defaults[var_name]
        assert isinstance(tf_val, bool), f"Expected bool default in variables.tf for {var_name}"
        assert doc_default == ("true" if tf_val else "false")


def test_settings_reference_approval_bullet_and_checks():
    """Settings reference Approval bullet links Configuration and carries the shared approval rule."""
    text = _read(SETTINGS_REF_DOC)
    start = text.index("* **Approval.**")
    end = text.index("* **What the build checks again**", start)
    approval_bullet = text[start:end]
    assert "`platform_upgrade_approval_required`" in approval_bullet
    assert "configuration.md#platform-variables-project_idtfvars" in approval_bullet
    assert SHARED_APPROVAL_SENTENCE in approval_bullet

    next_end = text.index("* **Progress.**", end)
    checks_bullet = text[end:next_end]
    assert "Settings ▸ Upgrades" in checks_bullet
    assert "chosen by whoever controls the Control Center" in checks_bullet


def test_readme_links_configuration_next_to_switch():
    """README links Configuration next to the approval switch and scopes default protection."""
    text = _read(README_DOC)
    matching_lines = [line for line in text.splitlines() if "platform_upgrade_approval_required" in line]
    assert len(matching_lines) == 1
    line = matching_lines[0]
    assert "By default, the console approval is a second check" in line
    assert "a taken-over Control Center cannot deploy on its own" in line
    assert "[Configuration](documentation/configuration.md#platform-variables-project_idtfvars)" in line


def test_threat_model_has_residual_risk_row():
    """Threat model residual-risk table includes a row naming platform_upgrade_approval_required."""
    section = _section_text(_read(THREAT_MODEL_DOC), "## 6. Residual risks")
    headers, rows = _parse_first_markdown_table(section)
    assert headers == ["#", "Risk", "Impact", "Status"]
    matching = [row for row in rows if "platform_upgrade_approval_required" in row["Risk"]]
    assert len(matching) == 1
    row = matching[0]
    assert "release source" in row["Impact"]
    assert "rollback" in row["Impact"]
    assert "platform_upgrade_approval_required = true" in row["Status"]


def test_known_limitations_notes_off_risk_and_card_text_limitation():
    """Known limitations links Configuration and documents the card text limitation when approval is off."""
    text = _read(KNOWN_LIMITATIONS_DOC)
    matching = [
        line for line in text.splitlines()
        if line.startswith("* **In-product upgrade:")
    ]
    assert len(matching) == 1
    bullet = matching[0]
    assert SHARED_APPROVAL_SENTENCE in bullet
    assert "platform_upgrade_approval_required = false" in bullet
    assert "configuration.md#platform-variables-project_idtfvars" in bullet
    assert "within 60 minutes" in bullet


def _infra_files_with_token(infra_dir: str, token: str) -> list[str]:
    """Return relative paths under ``infra_dir`` whose contents contain ``token``."""
    matches: list[str] = []
    for root, dirnames, filenames in os.walk(infra_dir):
        # Skip ignored dot-directories (e.g. infra/platform/.terraform-*, ~1 GB of provider binaries).
        dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
        for filename in sorted(filenames):
            path = os.path.join(root, filename)
            with open(path, encoding="utf-8", errors="replace") as fh:
                if token in fh.read():
                    matches.append(os.path.relpath(path, infra_dir))
    return sorted(matches)


def test_known_limitations_card_text_note_matches_infra_env_wiring():
    """Fail if infra/ sets STACKVEND_PLATFORM_UPGRADE_APPROVAL_REQUIRED while known-limitations.md says otherwise."""
    wired_files = _infra_files_with_token(INFRA_DIR, APPROVAL_ENV_NAME)
    known_limitations = _read(KNOWN_LIMITATIONS_DOC)
    if wired_files and CARD_APPROVAL_LIMITATION_TEXT in known_limitations:
        raise AssertionError(
            f"{APPROVAL_ENV_NAME} is now referenced in infra/ ({', '.join(wired_files)}); "
            "update the card approval-text limitation in documentation/known-limitations.md."
        )
