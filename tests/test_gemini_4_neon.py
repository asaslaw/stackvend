"""Gemini 4 Neon (default primary) and Gemini 4 Hydrogen built-in support + fallback rule (FD-161).

Probed live 2026-11-26 (docs/handoff/FD-161-probes-1126.jsonl; register rows NEON-DEFAULT-PRIMARY,
GEMINI-4-HYDROGEN, FALLBACK-NEWEST-MODELS). Fake genai types / clients only: no network, no LLM, no Firestore.
Do No Harm: every model known before FD-161 keeps its family, locations, and price."""
import hermetic_guard  # noqa: F401  (first import)

import ast
import glob
import importlib
import json
import os
import sys
from datetime import date
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

pytest.importorskip("hcl2", reason="python-hcl2 (gateway requirement) not installed")
import argon_flash_capture as cap  # noqa: E402
from platform_settings_defaults import default_platform_settings  # noqa: F401,E402  (autouse; row SWARM-TOK-1)

import shared.gemini_model_config as gmc  # noqa: E402
from shared.gemini_model_config import (ARGON_FAMILY, BUDGET_FAMILY, CARBON_FAMILY, HYDROGEN_FAMILY,  # noqa: E402
                                        MODEL_FAMILIES, NEON_FAMILY, Purpose, ThinkingControl,
                                        adapt_generate_config_kwargs, known_model_id, max_output_tokens_for,
                                        resolve_model_family, thinking_config_for, validate_model_id,
                                        vertex_location_for)

NEON = "gemini-4-neon"
HYDROGEN = "gemini-4-hydrogen"
CARBON = "gemini-4-carbon"
ARGON = "gemini-4-argon"
FLASH38 = "gemini-3.8-flash"
EXPECTED_FALLBACKS = (HYDROGEN, FLASH38, CARBON)

_FAMILIES_BEFORE = {
    "gemini-1.5-flash": BUDGET_FAMILY, "gemini-1.5-pro": BUDGET_FAMILY, "gemini-2.0-flash": BUDGET_FAMILY,
    "gemini-2.0-flash-lite": BUDGET_FAMILY, "gemini-2.5-flash": BUDGET_FAMILY, "gemini-2.5-flash-lite": BUDGET_FAMILY,
    "gemini-2.5-pro": BUDGET_FAMILY, "gemini-3.0-flash": BUDGET_FAMILY, "gemini-3.7-flash": BUDGET_FAMILY,
    "gemini-3.8-flash": BUDGET_FAMILY, "gemini-3.8-pro": BUDGET_FAMILY, ARGON: ARGON_FAMILY, CARBON: CARBON_FAMILY,
}
_PRICES_BEFORE = {
    "gemini-3.8-flash": {"prompt_per_m": 0.075, "candidates_per_m": 0.30},
    "gemini-3.7-flash": {"prompt_per_m": 0.075, "candidates_per_m": 0.30},
    "gemini-2.0-flash": {"prompt_per_m": 0.10, "candidates_per_m": 0.40},
    "gemini-2.0-flash-lite": {"prompt_per_m": 0.075, "candidates_per_m": 0.30},
    "gemini-1.5-flash": {"prompt_per_m": 0.075, "candidates_per_m": 0.30},
    "gemini-1.5-pro": {"prompt_per_m": 1.25, "candidates_per_m": 5.00},
    ARGON: {"prompt_per_m": 2.00, "candidates_per_m": 10.00, "cached_prompt_per_m": 0.10},
    CARBON: {"prompt_per_m": 4.00, "candidates_per_m": 20.00, "cached_prompt_per_m": 0.20},
    "default": {"prompt_per_m": 0.075, "candidates_per_m": 0.30},
}
_EVAL_ROWS_BEFORE = {
    "gemini-3.8-flash": (0.50, 4.00, False, 65536), "gemini-3.7-flash": (0.50, 4.00, False, 65536),
    "gemini-2.5-flash": (0.30, 2.50, False, 65536), "gemini-2.0-flash": (0.15, 0.60, False, 8192),
    ARGON: (4.00, 20.00, False, 32768), CARBON: (4.00, 20.00, True, 32768),
}
_STUBS = (
    ("apps/orchestrator-gateway/architect_agent/handler.py", True),
    ("apps/orchestrator-gateway/architect_agent/red_team_critic.py", True),
    ("apps/orchestrator-gateway/compliance_agent/handler.py", True),
    ("apps/orchestrator-gateway/developer_agent/handler.py", True),
    ("apps/orchestrator-gateway/developer_agent/lead_orchestrator.py", False),
    ("apps/orchestrator-gateway/developer_agent/swarm_dispatcher.py", False),
    ("apps/control-center/assistant.py", True),
)


class _FakeThinkingConfig:
    model_fields = {"thinking_budget": None, "thinking_level": None}

    def __init__(self, **kw):
        self.kw = kw


class _FakeTypes:
    ThinkingConfig = _FakeThinkingConfig
    ThinkingLevel = SimpleNamespace(LOW="LOW", MEDIUM="MEDIUM", HIGH="HIGH", MINIMAL="MINIMAL")


class _OldTypes:
    class ThinkingConfig(_FakeThinkingConfig):
        model_fields = {"thinking_budget": None}


T = _FakeTypes


# ------------------------------------------------------------------------------------------------ family & id rules
@pytest.mark.parametrize("mid,fam", [(NEON, NEON_FAMILY), (HYDROGEN, HYDROGEN_FAMILY)])
def test_family_matches_measured_probe_rules(mid, fam):
    assert MODEL_FAMILIES[mid] is fam
    assert fam.name == mid
    assert fam.thinking is ThinkingControl.LEVEL
    assert fam.non_streaming_max_output_tokens == 32_768
    assert fam.sampling_params_honoured is False
    assert fam.rejected_params == frozenset({"frequency_penalty", "presence_penalty", "cached_content"})
    assert "candidate_count" not in fam.rejected_params


@pytest.mark.parametrize("mid,fam", [(NEON, NEON_FAMILY), (HYDROGEN, HYDROGEN_FAMILY)])
def test_id_rule_is_the_exact_table(mid, fam):
    assert resolve_model_family(mid) is fam
    assert resolve_model_family(f"publishers/google/models/{mid}") is fam
    assert resolve_model_family(mid.upper()) is fam
    assert resolve_model_family(f"{mid}-preview-12-2026") is fam
    assert known_model_id(f"{mid}-001") == mid
    for unknown in (mid.split("-")[-1], mid[:-1], f"my-{mid}", f"{mid}x"):
        assert resolve_model_family(unknown) is None, unknown


def test_do_no_harm_existing_families_unchanged():
    assert {m: f for m, f in MODEL_FAMILIES.items() if m not in (NEON, HYDROGEN)} == _FAMILIES_BEFORE
    assert ARGON_FAMILY == gmc.ModelFamily(name=ARGON, thinking=ThinkingControl.LEVEL,
                                           non_streaming_max_output_tokens=32_768, sampling_params_honoured=False,
                                           rejected_params=frozenset({"candidate_count", "frequency_penalty",
                                                                      "presence_penalty", "cached_content"}))
    assert CARBON_FAMILY.rejected_params == ARGON_FAMILY.rejected_params
    assert BUDGET_FAMILY.thinking is ThinkingControl.BUDGET and BUDGET_FAMILY.rejected_params == frozenset()


# ------------------------------------------------------------------------------------------------ request shaping
@pytest.mark.parametrize("mid", [NEON, HYDROGEN])
@pytest.mark.parametrize("purpose,level", [(Purpose.ARCHITECT, "LOW"), (Purpose.REPAIR, "LOW"),
                                           (Purpose.DEVELOPER, "MEDIUM"), (Purpose.AUXILIARY, "LOW")])
def test_thinking_level_never_budget_never_minimal(mid, purpose, level):
    tc = thinking_config_for(mid, 2048, purpose, types=T)
    assert tc.kw == {"thinking_level": level}
    assert "thinking_budget" not in tc.kw and tc.kw["thinking_level"] != "MINIMAL"


@pytest.mark.parametrize("mid", [NEON, HYDROGEN])
def test_adapter_keeps_candidate_count_and_drops_budget_penalties_sampling(mid):
    kwargs = {"system_instruction": "S", "response_mime_type": "application/json", "response_schema": dict,
              "temperature": 0.1, "top_p": 0.9, "top_k": 40, "candidate_count": 2, "frequency_penalty": 0.1,
              "presence_penalty": 0.1, "cached_content": "c", "max_output_tokens": 65536,
              "thinking_config": _FakeThinkingConfig(thinking_budget=2048)}
    snapshot = dict(kwargs)
    out = adapt_generate_config_kwargs(mid, Purpose.DEVELOPER, kwargs, types=T)
    assert set(out) == {"system_instruction", "response_mime_type", "response_schema", "candidate_count",
                        "max_output_tokens", "thinking_config"}
    assert out["candidate_count"] == 2
    assert out["thinking_config"].kw == {"thinking_level": "MEDIUM"}
    assert out["max_output_tokens"] == 32_768
    assert kwargs == snapshot


@pytest.mark.parametrize("mid", [ARGON, CARBON])
def test_do_no_harm_argon_and_carbon_still_drop_candidate_count(mid):
    out = adapt_generate_config_kwargs(mid, Purpose.DEVELOPER, {"candidate_count": 2, "temperature": 0.2}, types=T)
    assert "candidate_count" not in out


@pytest.mark.parametrize("mid", [NEON, HYDROGEN])
def test_cc_assistant_output_caps_repair_and_sdk_gate(mid):
    out = adapt_generate_config_kwargs(mid, Purpose.AUXILIARY, {"system_instruction": "S", "temperature": 0.4}, types=T)
    assert set(out) == {"system_instruction", "thinking_config"} and out["thinking_config"].kw == {"thinking_level": "LOW"}
    for requested, purpose, reserved in ((16384, Purpose.ARCHITECT, 0), (65536, Purpose.DEVELOPER, 0),
                                         (9000, Purpose.REPAIR, 2048), (None, Purpose.AUXILIARY, 0)):
        assert max_output_tokens_for(mid, requested, purpose, reserved) == max_output_tokens_for(
            ARGON, requested, purpose, reserved)
    from shared.hallucination_stack import (HallucinationStackSettings, repair_call_max_output_tokens,
                                            repair_call_thinking_budget)
    s = HallucinationStackSettings(repair_thinking_budget=8192)
    assert repair_call_thinking_budget(s, model=mid) is None
    assert repair_call_max_output_tokens(s, 0, model=mid) == repair_call_max_output_tokens(s, 0, model=ARGON)
    gmc.assert_sdk_supports_families([mid], types=T)
    with pytest.raises(gmc.UnsupportedModelConfig):
        gmc.assert_sdk_supports_families([mid], types=_OldTypes)


@pytest.mark.skipif(not gmc.sdk_supports_thinking_level(__import__("google.genai.types", fromlist=["x"])),
                    reason="installed google-genai lacks thinking_level")
@pytest.mark.parametrize("mid", [NEON, HYDROGEN])
def test_call_site_configs(mid):
    got = {k: json.loads(v) for k, v in cap.capture(mid).items()}
    for site, cfg in got.items():
        assert "temperature" not in cfg and "top_p" not in cfg and "top_k" not in cfg, site
        assert "thinking_budget" not in cfg["thinking_config"], site
        assert cfg["thinking_config"]["thinking_level"] != "MINIMAL", site
        for p in ("frequency_penalty", "presence_penalty", "cached_content"):
            assert p not in cfg, (site, p)
    assert got == {k: json.loads(v) for k, v in cap.capture(ARGON).items()}


# ------------------------------------------------------------------------------------------------ locations & defaults
@pytest.mark.parametrize("mid", [NEON, HYDROGEN])
def test_vertex_locations_global_only(mid):
    assert gmc.VERTEX_LOCATIONS[mid] == frozenset({gmc.VERTEX_GLOBAL_LOCATION})
    for loc in ("global", "us", "eu", "us-central1", "europe-west1", "", None):
        assert vertex_location_for(mid, loc) == "global", (mid, loc)


def test_defaults_and_fallback_rule():
    from shared import settings as st
    assert gmc.DEFAULT_PRIMARY_MODEL == NEON
    assert gmc.DEFAULT_FALLBACK_MODELS == EXPECTED_FALLBACKS
    assert len(gmc.DEFAULT_FALLBACK_MODELS) == 3
    assert gmc.DEFAULT_FALLBACK_MODELS[1] == FLASH38
    assert gmc.known_model_id(FLASH38) not in st.PURGED_LEGACY_FALLBACK_IDS
    from shared.token_accounting import MODEL_PRICING
    for mid in gmc.DEFAULT_FALLBACK_MODELS:
        assert mid in MODEL_FAMILIES and mid in MODEL_PRICING


def _cc_settings_harness(monkeypatch, stored_doc, behaviour=lambda m, c: SimpleNamespace(text="OK")):
    from unittest.mock import MagicMock
    from shared import settings as st
    cc_dir = os.path.join(cap.REPO_ROOT, "apps", "control-center")
    if cc_dir not in sys.path:
        monkeypatch.syspath_prepend(cc_dir)
    monkeypatch.setenv("GOOGLE_OAUTH_CLIENT_ID", "test-client-id.apps.example.com")
    import db as cc_db
    from routes import settings as rs
    from settings_write_fake import wire_settings_writes
    from test_fd4ak_settings_fail_closed import _store
    monkeypatch.setattr(cc_db, "_db_client", False)
    cc_store, doc_ref = MagicMock(), MagicMock()
    cc_store.collection.return_value.document.return_value = doc_ref
    monkeypatch.setattr(rs, "db", cc_store)
    wire_settings_writes(cc_store, doc_ref)
    _store(monkeypatch, json.loads(json.dumps(stored_doc)))
    calls = []

    class _FakeClient:
        class models:
            @staticmethod
            def generate_content(*, model, contents, config):
                calls.append({"model": model, "config": config})
                return behaviour(model, config)

    monkeypatch.setattr(rs, "model_check_client_factory", lambda timeout: _FakeClient())
    req = MagicMock()
    req.state.user_role, req.state.user_email = rs.UserRole.ADMIN, "admin@example.com"
    st.invalidate_settings_cache()
    return rs, req, doc_ref, calls, lambda data: _store(monkeypatch, data)


@pytest.mark.parametrize("mid,fam", [(NEON, NEON_FAMILY), (HYDROGEN, HYDROGEN_FAMILY)])
def test_stored_custom_entry_for_a_builtin_id_loads_resolves_builtin_and_is_not_referenced(monkeypatch, mid, fam):
    from shared import settings as st
    cc_dir = os.path.join(cap.REPO_ROOT, "apps", "control-center")
    if cc_dir not in sys.path:
        monkeypatch.syspath_prepend(cc_dir)
    monkeypatch.setenv("GOOGLE_OAUTH_CLIENT_ID", "test-client-id.apps.example.com")
    from services import model_check as mc
    ps = st.PlatformSettings(models={"architect_model": mid, "developer_model": mid,
                                     "custom_families": {mid: "LEVEL"}})
    assert resolve_model_family(mid, ps.models.custom_families) is fam
    assert resolve_model_family(mid, {mid: "BUDGET"}) is fam
    assert mc.referenced_custom_ids(ps.models) == []
    # The stored document (stackvend13's shape) loads with no reset: no field falls back to its default.
    loaded = st.platform_settings_from_stored({"models": {"architect_model": mid, "developer_model": mid,
                                                          "custom_families": {mid: "LEVEL"}}})
    assert loaded.models.architect_model == mid and loaded.models.developer_model == mid
    for field in st.ROLE_MODEL_FIELDS:
        assert st.model_default_reason(loaded.models, field) is None, field
    assert resolve_model_family(mid, loaded.models.custom_families) is fam


@pytest.mark.parametrize("stored_mid,other_mid", [(NEON, HYDROGEN), (HYDROGEN, NEON)])
def test_update_settings_api_drops_stored_custom_entry_and_probes_the_other_model(monkeypatch, stored_mid, other_mid):
    from shared import settings as st
    sv13_stored = {
        "version": 12,
        "models": {
            "architect_model": stored_mid, "developer_model": stored_mid,
            "finops_model": stored_mid, "assistant_model": stored_mid, "repair_model": "",
            "fallback_models": [ARGON, FLASH38, "gemini-3.7-flash"],
            "custom_families": {stored_mid: "LEVEL"},
        },
    }
    rs, req, doc_ref, calls, store = _cc_settings_harness(monkeypatch, sv13_stored)
    try:
        body = st.PlatformSettings(**json.loads(json.dumps(sv13_stored))).model_dump(mode="json")
        body["finops"]["default_monthly_budget_usd"] = 50.0
        out = rs.update_settings_api(body, req)
        assert calls == []
        assert out.models.custom_families == {}
        assert out.models.fallback_models == [ARGON, FLASH38, "gemini-3.7-flash"]
        (written,), _ = doc_ref.set.call_args
        assert written["models"]["custom_families"] == {}

        store(json.loads(json.dumps(written)))
        body2 = json.loads(json.dumps(written))
        body2["models"]["developer_model"] = other_mid
        out2 = rs.update_settings_api(body2, req)
        assert len(calls) == 1 and calls[0]["model"] == other_mid
        assert calls[0]["config"].thinking_config.thinking_level.value == "MEDIUM"
        assert out2.models.custom_families == {}
    finally:
        st.invalidate_settings_cache()


# ------------------------------------------------------------------------------------------------ prices
@pytest.mark.parametrize("mid,in_p,out_p,cached_p", [
    (NEON, 3.00, 15.00, 0.15), (HYDROGEN, 1.50, 7.50, 0.075),
])
def test_price_rows_and_eval_pricing(mid, in_p, out_p, cached_p):
    from shared.token_accounting import calculate_token_cost, model_pricing
    row = {"prompt_per_m": in_p, "candidates_per_m": out_p, "cached_prompt_per_m": cached_p}
    for d in (date(2026, 11, 26), date(2026, 12, 1), date(2027, 6, 1)):
        assert model_pricing(mid, d) == row
    assert model_pricing(f"publishers/google/models/{mid}", date(2026, 11, 26)) == row
    assert calculate_token_cost(mid, 1_000_000, 1_000_000, on=date(2026, 11, 26)) == pytest.approx(in_p + out_p)
    with open(os.path.join(cap.REPO_ROOT, "eval", "config", "pricing.json"), encoding="utf-8") as f:
        models = json.load(f)["models"]
    erow = models[mid]
    assert (erow["list_in_per_m"], erow["list_out_per_m"], erow["max_output_tokens"]) == (in_p, out_p, 32768)
    assert erow["verified"] is True
    harness = os.path.join(cap.REPO_ROOT, "eval")
    with patch("sys.path", [harness] + sys.path):
        from stackvend_eval.budget import PriceTable
    price = PriceTable.load(Path(harness) / "config" / "pricing.json").get(mid)
    assert price.verified is True and (price.in_per_m, price.out_per_m) == (2 * in_p, 2 * out_p)


def test_do_no_harm_existing_prices_unchanged():
    from shared.token_accounting import MODEL_PRICE_CHANGES, MODEL_PRICING
    assert {m: r for m, r in MODEL_PRICING.items() if m not in (NEON, HYDROGEN)} == _PRICES_BEFORE
    assert set(MODEL_PRICE_CHANGES) == {ARGON}
    with open(os.path.join(cap.REPO_ROOT, "eval", "config", "pricing.json"), encoding="utf-8") as f:
        models = json.load(f)["models"]
    assert {m: (r["list_in_per_m"], r["list_out_per_m"], r["verified"], r["max_output_tokens"])
            for m, r in models.items() if m not in (NEON, HYDROGEN)} == _EVAL_ROWS_BEFORE


# ------------------------------------------------------------------------------------------------ stub AST & parity
def _extract_stub_return(path: str) -> ast.List:
    tree = ast.parse(open(os.path.join(cap.REPO_ROOT, path), encoding="utf-8").read())
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "get_model_cascade_for_agent":
            stmts = [s for s in node.body if isinstance(s, ast.Return)]
            assert len(stmts) == 1 and isinstance(stmts[0].value, ast.List), path
            return stmts[0].value
    raise AssertionError(f"get_model_cascade_for_agent stub not found in {path}")


@pytest.mark.parametrize("rel_path,uses_env", _STUBS)
def test_import_fallback_stubs_match_defaults(rel_path, uses_env):
    ret = _extract_stub_return(rel_path)
    assert len(ret.elts) == 2, rel_path
    first, second = ret.elts
    assert isinstance(second, ast.Constant) and second.value == gmc.DEFAULT_FALLBACK_MODELS[0], rel_path
    if uses_env:
        assert isinstance(first, ast.BoolOp) and isinstance(first.op, ast.Or), rel_path
        assert len(first.values) == 2, rel_path
        env = first.values[0]
        assert (isinstance(env, ast.Call) and isinstance(env.func, ast.Attribute) and env.func.attr == "getenv"
                and isinstance(env.func.value, ast.Name) and env.func.value.id == "os"), rel_path
        assert [a.value for a in env.args if isinstance(a, ast.Constant)] == ["GEMINI_MODEL"], rel_path
        assert isinstance(first.values[1], ast.Constant) and first.values[1].value == gmc.DEFAULT_PRIMARY_MODEL
    else:
        assert isinstance(first, ast.Constant) and first.value == gmc.DEFAULT_PRIMARY_MODEL, rel_path


def test_agent_evaluator_literal_fallback_is_the_default_primary():
    """The `or "<model>"` literal in DEFAULT_EVALUATION_MODEL (used only when gemini_model_config can't be imported)
    follows DEFAULT_PRIMARY_MODEL; the other three copies are pinned by the parity test below."""
    tree = ast.parse(open(os.path.join(cap.REPO_ROOT, "shared", "agent_evaluator.py"), encoding="utf-8").read())
    values = [n.value for n in tree.body if isinstance(n, ast.Assign)
              and any(isinstance(t, ast.Name) and t.id == "DEFAULT_EVALUATION_MODEL" for t in n.targets)]
    assert len(values) == 1 and isinstance(values[0], ast.BoolOp) and isinstance(values[0].op, ast.Or)
    last = values[0].values[-1]
    assert isinstance(last, ast.Constant) and last.value == gmc.DEFAULT_PRIMARY_MODEL


@pytest.mark.parametrize("name,count", [("gemini_model_config.py", 7), ("token_accounting.py", 5),
                                        ("settings.py", 7), ("agent_evaluator.py", 3)])
def test_every_copy_is_byte_identical(name, count):
    with open(os.path.join(cap.REPO_ROOT, "shared", name), "rb") as f:
        canonical = f.read()
    copies = sorted(glob.glob(os.path.join(cap.REPO_ROOT, "apps", "*", "shared", name))
                    + glob.glob(os.path.join(cap.REPO_ROOT, "mcp-servers", "*", "shared", name)))
    assert len(copies) == count, copies
    for path in copies:
        with open(path, "rb") as f:
            assert f.read() == canonical, f"{os.path.relpath(path, cap.REPO_ROOT)} drifted from shared/{name}"
