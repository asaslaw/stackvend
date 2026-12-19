"""All four thinking-level roles set to HIGH: settings acceptance, per-site bounds, MAX_TOKENS handling, and defaults.

Covers:
1. Settings validation and save-check probes with all four roles (architect, developer, repair, auxiliary) at HIGH.
2. Literal output-token bounds and thinking-level configs sent by every level-family call site across Neon, Hydrogen,
   Carbon, and Argon, plus negative checks for the budget-family model gemini-3.8-flash.
3. All-truncated (finish_reason=MAX_TOKENS) outcomes across typed call sites and topology repair, and strict xfails
   for known silent or misnamed ends.
4. Cut off once then success (re-ask for IaC-intent junior and QA judge; cascade fallback for architect and lead).
5. Negative test confirming compile-time default levels keep today's bounds unchanged.

Fake clients and in-memory doubles only: no network, no LLM calls, no Firestore.
"""
import hermetic_guard  # noqa: F401,E402  (must stay the first import: tests/hermetic_guard.py)

import asyncio
import importlib
import json
import os
import sys
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

pytest.importorskip("hcl2", reason="python-hcl2 (gateway requirement) not installed")
pytest.importorskip("google.genai")

TESTS_DIR = os.path.dirname(__file__)
if TESTS_DIR not in sys.path:
    sys.path.insert(0, TESTS_DIR)

from argon_flash_capture import FakeGenai, dump_config  # noqa: E402
from fd4f_support import FakeDB, REPO_ROOT, sdk_response  # noqa: E402
from google.genai import types  # noqa: E402
from platform_settings_defaults import default_platform_settings  # noqa: F401,E402
import shared.gemini_model_config as gmc  # noqa: E402
from shared.gemini_model_config import Purpose, thinking_config_for  # noqa: E402

CC_DIR = os.path.join(REPO_ROOT, "apps", "control-center")
FINOPS_DIR = os.path.join(REPO_ROOT, "apps", "finops-enforcer")

LEVEL_MODELS = ("gemini-4-neon", "gemini-4-hydrogen", "gemini-4-carbon", "gemini-4-argon")
FLASH_MODEL = "gemini-3.8-flash"
ALL_HIGH_LEVELS = {"architect": "HIGH", "developer": "HIGH", "repair": "HIGH", "auxiliary": "HIGH"}
DEFAULT_LEVELS = {"architect": "LOW", "developer": "MEDIUM", "repair": "LOW", "auxiliary": "LOW"}

_NEEDS_LEVEL_SDK = pytest.mark.skipif(
    not gmc.sdk_supports_thinking_level(types),
    reason="installed google-genai lacks ThinkingConfig.thinking_level",
)

_BASE_PLAN = {
    "product_id": "shop",
    "summary": "s",
    "architecture_overview": "o",
    "infra_tasks": [],
    "code_tasks": [],
    "target_compute_services": ["api", "core"],
    "compute_archetype": "cloudrun",
    "iac_engine": "tofu",
}
_VALID_TOPOLOGY = {
    "services": [{"name": "api", "kind": "cloudrun"}, {"name": "core", "kind": "cloudrun"}],
    "primary_service": "api",
    "edges": [{"caller": "api", "callee": "core", "protocol": "http"}],
    "resources": [],
}
_INVALID_TOPOLOGY = {
    "services": [{"name": "api", "kind": "cloudrun"}, {"name": "core", "kind": "cloudrun"}],
    "primary_service": "api",
    "edges": [{"caller": "api", "callee": "core", "protocol": "http"},
              {"caller": "core", "callee": "api", "protocol": "http"}],
    "resources": [],
}
_VALID_PLAN_JSON = json.dumps({**_BASE_PLAN, "service_topology": _VALID_TOPOLOGY})
_VALID_CRITIC_JSON = json.dumps({
    "soundness_score": 0.95,
    "has_critical_findings": False,
    "findings": [],
    "gauntlet_checks": [],
    "verdict_summary": "ok",
})
_VALID_WBS_JSON = json.dumps({
    "execution_mode": "STANDARD_SWARM",
    "shared_contracts": {},
    "tasks": [{
        "task_id": "t1",
        "persona": "BACKEND_ENGINEER",
        "wave": 1,
        "assigned_files": ["apps/shop/main.py"],
        "read_dependencies": [],
        "task_objective": "Implement API",
    }],
})
_VALID_INTENT_JSON = json.dumps({"files": {"infra/workload/iac_intent.json": "{\"schema\": \"iac_intent/v1\"}"}})
_VALID_APP_JSON = json.dumps({"files": {
    "apps/shop/main.py": "from fastapi import FastAPI\napp = FastAPI()\n",
    "apps/shop/requirements.txt": "fastapi>=0.110.0\nuvicorn>=0.28.0\n",
    "apps/shop/Procfile": "web: uvicorn main:app --host 0.0.0.0 --port $PORT\n",
    "apps/shop/.python-version": "3.12\n",
    "tests/test_shop.py": "def test_ok():\n    assert True\n",
}})
_VALID_JUDGE_JSON = json.dumps({
    "instruction_adherence_score": 1.0,
    "grounding_score": 1.0,
    "missed_directives": [],
    "hallucinated_features": [],
    "summary": "ok",
})
_VALID_AAR_JSON = json.dumps({
    "executive_summary": "Deployed.",
    "root_cause": None,
    "blast_radius": None,
    "remediation": None,
})


class _ScriptedGenai(FakeGenai):
    """FakeGenai extension that returns scripted GenerateContentResponse objects or raises exceptions."""

    def __init__(self, responses):
        super().__init__()
        self._responses = list(responses)

    def generate_content(self, *, model, contents, config):
        self.calls.append({"model": model, "contents": contents, "config": config})
        item = self._responses.pop(0) if len(self._responses) > 1 else self._responses[0]
        if callable(item):
            return item(model=model, contents=contents, config=config)
        if isinstance(item, BaseException):
            raise item
        return item


class _FakeHttpSession:
    """Fake REST session recording POST JSON bodies for the FinOps advisor."""

    def __init__(self, status_code=200, payload=None):
        self.status_code = status_code
        self.payload = payload if payload is not None else {
            "candidates": [{"content": {"role": "model", "parts": [{"text": "Raise ceiling."}]}, "finishReason": "STOP"}],
            "usageMetadata": {"promptTokenCount": 20, "candidatesTokenCount": 5, "totalTokenCount": 25},
        }
        self.posts = []

    def post(self, url, json=None, timeout=None):
        self.posts.append({"url": url, "json": json, "timeout": timeout})
        data = self.payload
        status = self.status_code
        return SimpleNamespace(status_code=status, json=lambda: data)


@pytest.fixture
def cc_path(monkeypatch):
    """The Control Center's modules (db, routes, services, assistant) importable for one test. monkeypatch restores
    sys.path afterwards: a session-wide entry made later CC tests skip their own prepend and resolve `db`, `routes`
    or `services` from another app (review L2)."""
    monkeypatch.syspath_prepend(CC_DIR)


@pytest.fixture
def finops_path(monkeypatch):
    """apps/finops-enforcer (finops_advisor) importable for one test; restored afterwards like cc_path."""
    monkeypatch.syspath_prepend(FINOPS_DIR)


def _settings_mod():
    return importlib.import_module("shared.settings")


def _set_thinking_levels(monkeypatch, levels, **model_overrides):
    S = _settings_mod()
    doc = {"models": {"thinking_levels": dict(levels), **model_overrides}}
    ps = S.platform_settings_from_stored(doc)
    monkeypatch.setattr(S, "_SETTINGS_CACHE", ps)
    monkeypatch.setattr(S, "_LAST_FETCH_TIME", float("inf"))
    return S, ps, doc


def _set_all_high(monkeypatch, **model_overrides):
    return _set_thinking_levels(monkeypatch, ALL_HIGH_LEVELS, **model_overrides)


def _cfg(call):
    """The request config as a dict. argon_flash_capture.dump_config dumps a GenerateContentConfig before it names a
    class-valued response_schema (the architect sends `response_schema=ArchitecturePlanDAG`), and pydantic cannot
    serialize a model class, so that one case is dumped here with the schema named, as dump_config would."""
    config = call["config"]
    schema = getattr(config, "response_schema", None)
    if not isinstance(config, dict) and isinstance(schema, type):
        d = config.model_dump(mode="json", exclude_none=True, exclude={"http_options", "response_schema"})
        d["response_schema"] = schema.__name__
        return d
    return json.loads(dump_config(config))


def _max_tokens_resp(text=None, *, thoughts=16000, answer=300):
    usage = {"prompt_token_count": 20, "candidates_token_count": answer, "thoughts_token_count": thoughts}
    return sdk_response(text=text, finish="MAX_TOKENS", usage=usage)


def _intent_run():
    from developer_agent.iac_intent_contract import IntentRun
    return IntentRun(artifacts=None, system_prompt="INTENT SYSTEM PROMPT", run_context="INTENT RUN CONTEXT")


def _new_architect(monkeypatch, fake_client, model="gemini-4-neon", *, consensus=False):
    for k in ("GEMINI_API_KEY", "GOOGLE_API_KEY", "PROJECT_ID", "GOOGLE_CLOUD_PROJECT", "K_SERVICE"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("ENABLE_DUAL_ARCHITECT_CONSENSUS", "true" if consensus else "false")
    monkeypatch.setitem(sys.modules, "vertexai", None)
    from architect_agent import handler as ah
    monkeypatch.setattr(ah.ArchitectAgent, "persist_build_plan_to_firestore", lambda self, *a, **kw: True)
    monkeypatch.setattr(ah.ArchitectAgent, "persist_implementation_plan_to_firestore", lambda self, *a, **kw: True)
    monkeypatch.setattr(ah, "build_architect_system_prompt", lambda **kw: "ARCHITECT PROMPT")
    agent = ah.ArchitectAgent(project_id="", model_name=model)
    agent.model = None
    agent.spec_decomposer = None
    agent.genai_client = fake_client
    if agent.consensus_engine is not None:
        agent.consensus_engine.genai_client = fake_client
        agent.consensus_engine.critic.genai_client = fake_client
    return ah, agent


def _new_developer(monkeypatch, fake_client, model="gemini-4-neon", *, swarm=False):
    for k in ("GEMINI_API_KEY", "GOOGLE_CLOUD_PROJECT", "GCP_PROJECT"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("PROJECT_ID", "")
    monkeypatch.setenv("ENABLE_DEVELOPER_SWARM", "true" if swarm else "false")
    monkeypatch.setitem(sys.modules, "vertexai", None)
    monkeypatch.setattr("google.cloud.firestore.Client",
                        lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("no Firestore in test")))
    from developer_agent import handler as dh
    agent = dh.DeveloperAgent()
    agent.model_name = model
    agent.genai_client = fake_client
    monkeypatch.setattr(agent, "fetch_existing_repo_files", lambda pid: {})
    monkeypatch.setattr(agent, "update_build_step_status", lambda *a, **kw: None)
    monkeypatch.setattr(dh, "wait_for_rate_limit_cooldown", lambda *a, **kw: False)
    return dh, agent


def _make_junior_task(*, persona="BACKEND_ENGINEER", path="apps/shop/main.py"):
    from developer_agent.swarm_schemas import (
        JuniorPersona,
        JuniorTaskAssignment,
        LeadDeveloperDecompositionPlan,
        SwarmExecutionMode,
    )
    task = JuniorTaskAssignment(
        task_id="task-1",
        persona=JuniorPersona(persona),
        wave=1,
        assigned_files=[path],
        task_objective="Implement file",
    )
    plan = LeadDeveloperDecompositionPlan(execution_mode=SwarmExecutionMode.STANDARD_SWARM, tasks=[task])
    return task, plan


def _run_junior(monkeypatch, fake_client, model="gemini-4-neon", *, persona="BACKEND_ENGINEER", intent=False):
    from developer_agent import swarm_dispatcher as sd
    d = sd.SwarmDispatcher(genai_client=fake_client, model_name=model)
    if intent:
        d.iac_intent = _intent_run()
    path = "infra/workload/iac_intent.json" if intent else "apps/shop/main.py"
    task, plan = _make_junior_task(persona=persona, path=path)
    monkeypatch.setattr(sd, "resolve_junior_prompt", lambda *a, **kw: "JUNIOR PROMPT")
    monkeypatch.setattr("asyncio.sleep", AsyncMock())
    return asyncio.run(d.invoke_junior_worker(task, plan, {}, model))


# ================================================================================================
# 1. Accepted, saved and sent
# ================================================================================================
def test_all_high_document_passes_strict_and_lenient_validation():
    S = _settings_mod()
    doc = {"models": {"thinking_levels": dict(ALL_HIGH_LEVELS)}}
    strict = S.validate_settings_document(doc)
    stored = S.platform_settings_from_stored(doc)
    assert strict.models.thinking_levels == ALL_HIGH_LEVELS
    assert stored.models.thinking_levels == ALL_HIGH_LEVELS
    assert gmc.validate_thinking_levels(ALL_HIGH_LEVELS) == ALL_HIGH_LEVELS


@_NEEDS_LEVEL_SDK
def test_save_path_plans_and_runs_256_token_high_probes_and_422_on_error(monkeypatch, cc_path):
    monkeypatch.setenv("GOOGLE_OAUTH_CLIENT_ID", "test-client-id.apps.example.com")
    import db as cc_db
    monkeypatch.setattr(cc_db, "_db_client", False)
    from routes import settings as rs
    from services import model_check as mc

    S = _settings_mod()
    old_models = S.AgentModelSettings()
    new_models = S.AgentModelSettings(thinking_levels=dict(ALL_HIGH_LEVELS))
    checks = mc.plan_checks(old_models, new_models, {})
    # architect(neon), developer(neon), auxiliary(neon for finops+assistant), hydrogen(developer), carbon(developer)
    assert len(checks) == 5
    fake_probe = FakeGenai("OK")
    probed = mc.run_checks(checks, thinking_levels=ALL_HIGH_LEVELS, client_factory=lambda _t: fake_probe)
    assert probed == {} and len(fake_probe.calls) == 5
    for call in fake_probe.calls:
        assert call["model"] != FLASH_MODEL
        cfg = _cfg(call)
        assert cfg["max_output_tokens"] == 256
        assert cfg["thinking_config"] == {"thinking_level": "HIGH"}
        assert "temperature" not in cfg

    # With explicit repair_model set, repair role gets its own probe too (6 total)
    new_with_repair = S.AgentModelSettings(thinking_levels=dict(ALL_HIGH_LEVELS), repair_model="gemini-4-neon")
    repair_checks = mc.plan_checks(old_models, new_with_repair, {})
    assert len(repair_checks) == 6

    # Failing probe raises ModelCheckError -> PUT /api/settings returns 422 without storing
    def failing_factory(_t):
        return _ScriptedGenai([RuntimeError("probe rejected")])

    with pytest.raises(mc.ModelCheckError) as ei:
        mc.run_checks(checks, thinking_levels=ALL_HIGH_LEVELS, client_factory=failing_factory)
    assert ei.value.code == mc.MODEL_CHECK_FAILED

    stored_docs = []
    monkeypatch.setattr(rs, "_read_current_settings_for_write", lambda: (S.PlatformSettings(), None))
    monkeypatch.setattr(rs, "store_settings_document", lambda doc, ver: stored_docs.append((doc, ver)))
    monkeypatch.setattr(rs, "db", MagicMock())
    monkeypatch.setattr(rs, "model_check_client_factory", failing_factory)
    req = SimpleNamespace(state=SimpleNamespace(user_role=rs.UserRole.ADMIN, user_email="admin-user"))
    body = S.PlatformSettings(models=new_models).model_dump(mode="json")
    with pytest.raises(Exception) as http_err:
        rs.update_settings_api(body, req)
    assert http_err.value.status_code == 422
    assert http_err.value.detail["code"] == mc.MODEL_CHECK_FAILED
    assert stored_docs == []

    # Succeeding probe through update_settings_api stores all-HIGH
    ok_probe = FakeGenai("OK")
    monkeypatch.setattr(rs, "model_check_client_factory", lambda _t: ok_probe)
    saved = rs.update_settings_api(body, req)
    assert saved.models.thinking_levels == ALL_HIGH_LEVELS
    assert len(stored_docs) == 1 and stored_docs[0][0]["models"]["thinking_levels"] == ALL_HIGH_LEVELS
    assert len(ok_probe.calls) == 5


@_NEEDS_LEVEL_SDK
@pytest.mark.parametrize("model", LEVEL_MODELS)
@pytest.mark.parametrize("purpose", list(Purpose))
def test_thinking_config_for_sends_high_without_budget_for_every_level_model(monkeypatch, model, purpose):
    _set_all_high(monkeypatch)
    tc = thinking_config_for(model, 2048, purpose, types=types)
    assert tc.thinking_level.value == "HIGH"
    assert tc.thinking_budget is None


@_NEEDS_LEVEL_SDK
@pytest.mark.parametrize("purpose", list(Purpose))
def test_thinking_config_for_keeps_budget_unchanged_for_flash(monkeypatch, purpose):
    _set_all_high(monkeypatch)
    tc = thinking_config_for(FLASH_MODEL, 2048, purpose, types=types)
    assert tc.thinking_budget == 2048
    assert tc.thinking_level is None


# ================================================================================================
# 2. Bounds (literal numbers per call site at HIGH, and Flash negative test)
# ================================================================================================
def _capture_architect_cfg(monkeypatch, model):
    fake = FakeGenai(_VALID_PLAN_JSON)
    _ah, agent = _new_architect(monkeypatch, fake, model=model)
    agent._single_turn_decompose("Build a service", "shop", "tr-1")
    return _cfg(fake.calls[-1])


def _capture_critic_cfg(monkeypatch, model):
    from architect_agent.red_team_critic import RedTeamCritic
    fake = FakeGenai(_VALID_CRITIC_JSON)
    topo = SimpleNamespace(is_valid=True, cycle_detected=False, orphan_dependencies=[], ordering_violations=[])
    RedTeamCritic(genai_client=fake, model_name=model)._invoke_llm_critic({"steps": []}, "spec", topo, None)
    return _cfg(fake.calls[-1])


def _capture_lead_cfg(monkeypatch, model):
    from developer_agent.lead_orchestrator import LeadDeveloperOrchestrator
    fake = FakeGenai(_VALID_WBS_JSON)
    lead = LeadDeveloperOrchestrator(genai_client=fake, model_name=model)
    lead.decompose_specification("shop", "Build an API", [])
    return _cfg(fake.calls[-1])


def _capture_junior_cfg(monkeypatch, model):
    from developer_agent.swarm_dispatcher import SwarmDispatcher
    fake = FakeGenai(_VALID_APP_JSON)
    asyncio.run(SwarmDispatcher(genai_client=fake, model_name=model)._call_gemini_with_backoff("P", "SYS", model))
    return _cfg(fake.calls[-1])


def _capture_single_call_cfg(monkeypatch, model):
    fake = FakeGenai(_VALID_APP_JSON)
    _dh, agent = _new_developer(monkeypatch, fake, model=model, swarm=False)
    agent.generate_code_files(
        product_id="shop", spec_text="Build app", task_dag=[],
        allow_unauthenticated=True, enable_direct_iap=False, domain_restricted_sharing=False,
    )
    return _cfg(fake.calls[-1])


def _capture_repair_cfg(monkeypatch, model, files_tokens=20_000):
    from developer_agent.swarm_dispatcher import SwarmDispatcher
    from shared.hallucination_stack import (
        HallucinationStackSettings,
        repair_call_max_output_tokens,
        repair_call_thinking_budget,
    )
    hs = HallucinationStackSettings()
    cap = repair_call_max_output_tokens(hs, files_tokens, model=model)
    budget = repair_call_thinking_budget(hs, model=model)
    fake = FakeGenai(_VALID_APP_JSON)
    SwarmDispatcher(genai_client=fake, model_name=model).invoke_repair("developer", "SYS", "P", model, cap,
                                                                      thinking_budget=budget)
    return _cfg(fake.calls[-1])


def _capture_judge_cfg(monkeypatch, model, *, reask=False):
    from qa_auditor import judge as judge_mod
    responses = ([_max_tokens_resp('{"instruction_adherence_score": 1.0'), sdk_response(_VALID_JUDGE_JSON)]
                 if reask else [sdk_response(_VALID_JUDGE_JSON)])
    fake = _ScriptedGenai(responses)
    judge_mod.call("Audit diff", model, client=fake, fallback_models=())
    return _cfg(fake.calls[-1])


def _capture_finops_cfg(monkeypatch, model):
    import finops_advisor as fa
    S = _settings_mod()
    ps = S.get_platform_settings()
    sess = _FakeHttpSession()
    fa.FinopsAdvisor("mock-stackvend-project", session=sess, read=lambda **k: ps).recommend(
        FakeDB(), "appr-1", "shop", 120.0, 100.0,
    )
    return sess.posts[-1]["json"]["generationConfig"]


@_NEEDS_LEVEL_SDK
@pytest.mark.parametrize("model", LEVEL_MODELS)
def test_bounded_sites_send_literal_high_bounds_and_level_config(monkeypatch, finops_path, model):
    _set_all_high(
        monkeypatch,
        architect_model=model,
        developer_model=model,
        repair_model=model,
        finops_model=model,
        assistant_model=model,
        fallback_models=[model],
    )
    assert _capture_architect_cfg(monkeypatch, model)["max_output_tokens"] == 32_768
    assert _capture_critic_cfg(monkeypatch, model)["max_output_tokens"] == 32_768
    assert _capture_lead_cfg(monkeypatch, model)["max_output_tokens"] == 32_768
    assert _capture_junior_cfg(monkeypatch, model)["max_output_tokens"] == 32_768
    assert _capture_single_call_cfg(monkeypatch, model)["max_output_tokens"] == 32_768
    assert _capture_repair_cfg(monkeypatch, model, 20_000)["max_output_tokens"] == 30_720
    assert _capture_repair_cfg(monkeypatch, model, 0)["max_output_tokens"] == 18_432
    assert _capture_judge_cfg(monkeypatch, model, reask=False)["max_output_tokens"] == 24_576
    assert _capture_judge_cfg(monkeypatch, model, reask=True)["max_output_tokens"] == 32_768
    assert _capture_finops_cfg(monkeypatch, model) == {
        "maxOutputTokens": 16_640,
        "thinkingConfig": {"thinkingLevel": "HIGH"},
    }

    # IaC-intent junior: 16,384 first call (0 answer room above HIGH reserve), 32,768 re-ask
    intent_fake = _ScriptedGenai([_max_tokens_resp('{"files": {"infra/workload/iac_intent.json": "{"'),
                                  sdk_response(_VALID_INTENT_JSON)])
    res = _run_junior(monkeypatch, intent_fake, model=model, persona="IAC_ENGINEER", intent=True)
    assert res.status == "SUCCEEDED" and len(intent_fake.calls) == 2
    assert _cfg(intent_fake.calls[0])["max_output_tokens"] == 16_384
    assert _cfg(intent_fake.calls[1])["max_output_tokens"] == 32_768
    assert _cfg(intent_fake.calls[0])["thinking_config"] == {"thinking_level": "HIGH"}


@_NEEDS_LEVEL_SDK
@pytest.mark.parametrize("model", LEVEL_MODELS)
def test_unbounded_sites_send_high_thinking_without_output_cap(monkeypatch, cc_path, model):
    _set_all_high(
        monkeypatch,
        architect_model=model,
        developer_model=model,
        finops_model=model,
        assistant_model=model,
        fallback_models=[model],
    )
    # 1. Compliance rewriter
    monkeypatch.setenv("PROJECT_ID", "")
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.setitem(sys.modules, "vertexai", None)
    from compliance_agent import handler as ch
    comp_fake = FakeGenai("# Remediated\n" + "Private VPC with Cloud NAT. " * 6)
    comp = ch.ComplianceAgentHandler()
    comp.genai_client = comp_fake
    comp.model_name = model
    comp.remediate_conflicts(["Folder enforces vmExternalIpAccess"], "# Plan\nPublic VM.", [], {})
    assert "max_output_tokens" not in _cfg(comp_fake.calls[-1])
    assert _cfg(comp_fake.calls[-1])["thinking_config"] == {"thinking_level": "HIGH"}

    # 2. Map-reduce domain map
    from architect_agent.spec_decomposer import ChunkedSpecDecomposer
    map_fake = FakeGenai(json.dumps({"domain": "Auth", "services": ["auth"]}))
    ChunkedSpecDecomposer(genai_client=map_fake, model_name=model).map_domain_subplan(
        {"domain_title": "Auth", "content": "Auth service"}, "shop", "Summary",
    )
    assert "max_output_tokens" not in _cfg(map_fake.calls[-1])
    assert _cfg(map_fake.calls[-1])["thinking_config"] == {"thinking_level": "HIGH"}

    # 3. Topology repair
    topo_fake = FakeGenai(json.dumps(_VALID_TOPOLOGY))
    _ah, arch = _new_architect(monkeypatch, topo_fake, model=model)
    arch._topology_repair_fn("tr-1")("SYS", "PROMPT")
    assert "max_output_tokens" not in _cfg(topo_fake.calls[-1])
    assert _cfg(topo_fake.calls[-1])["thinking_config"] == {"thinking_level": "HIGH"}

    # 4. CC assistant
    monkeypatch.setenv("GOOGLE_OAUTH_CLIENT_ID", "test-client-id.apps.example.com")
    import db as cc_db
    monkeypatch.setattr(cc_db, "_db_client", False)
    from assistant import CastorAssistantEngine
    asst_fake = FakeGenai("Here is the workload summary.")
    with patch("google.genai.Client", return_value=asst_fake):
        CastorAssistantEngine(project_id="mock-stackvend-project", firestore_client=FakeDB()).generate_ai_response(
            "Summarize", [], user_role="ADMIN",
        )
    assert "max_output_tokens" not in _cfg(asst_fake.calls[-1])
    assert _cfg(asst_fake.calls[-1])["thinking_config"] == {"thinking_level": "HIGH"}

    # 5. After-action report
    from routes import telemetry
    aar_fake = FakeGenai(_VALID_AAR_JSON)
    telemetry.aar_model_report("PROMPT", client_factory=lambda _t: aar_fake, cascade=[model])
    assert "max_output_tokens" not in _cfg(aar_fake.calls[-1])
    assert _cfg(aar_fake.calls[-1])["thinking_config"] == {"thinking_level": "HIGH"}

    # 6. Agent evaluator
    ae = importlib.import_module("shared.agent_evaluator")
    eval_fake = FakeGenai(_VALID_JUDGE_JSON)
    with patch("google.genai.Client", return_value=eval_fake):
        ae._call_gemini_inference("Evaluate", model)
    assert "max_output_tokens" not in _cfg(eval_fake.calls[-1])
    assert _cfg(eval_fake.calls[-1])["thinking_config"] == {"thinking_level": "HIGH"}


def test_flash_keeps_full_bounds_and_no_level_under_all_high(monkeypatch, finops_path):
    _set_all_high(
        monkeypatch,
        architect_model=FLASH_MODEL,
        developer_model=FLASH_MODEL,
        repair_model=FLASH_MODEL,
        finops_model=FLASH_MODEL,
        assistant_model=FLASH_MODEL,
        fallback_models=[FLASH_MODEL],
    )
    assert _capture_architect_cfg(monkeypatch, FLASH_MODEL)["max_output_tokens"] == 16_384
    assert "thinking_config" not in _capture_architect_cfg(monkeypatch, FLASH_MODEL)
    assert _capture_critic_cfg(monkeypatch, FLASH_MODEL)["max_output_tokens"] == 16_384
    assert _capture_lead_cfg(monkeypatch, FLASH_MODEL)["max_output_tokens"] == 65_536
    assert _capture_junior_cfg(monkeypatch, FLASH_MODEL)["max_output_tokens"] == 65_536
    assert _capture_single_call_cfg(monkeypatch, FLASH_MODEL)["max_output_tokens"] == 65_536
    assert _capture_repair_cfg(monkeypatch, FLASH_MODEL, 20_000)["max_output_tokens"] == 16_384
    assert _capture_repair_cfg(monkeypatch, FLASH_MODEL, 20_000)["thinking_config"] == {"thinking_budget": 2048}
    assert _capture_judge_cfg(monkeypatch, FLASH_MODEL, reask=False)["max_output_tokens"] == 8_192
    assert _capture_judge_cfg(monkeypatch, FLASH_MODEL, reask=True)["max_output_tokens"] == 16_384
    assert _capture_finops_cfg(monkeypatch, FLASH_MODEL) == {"maxOutputTokens": 256, "temperature": 0.2}


# ================================================================================================
# 3. Every answer cut off (finish_reason == MAX_TOKENS)
# ================================================================================================
def test_typed_single_call_all_truncated_raises_llm_output_invalid(monkeypatch):
    _set_all_high(monkeypatch)
    from developer_agent.errors import LLM_OUTPUT_INVALID, DeveloperStageError

    fake = _ScriptedGenai([_max_tokens_resp('{"files": {"apps/shop/main.py": "cut')])
    _dh, agent = _new_developer(monkeypatch, fake, model="gemini-4-neon", swarm=False)
    with pytest.raises(DeveloperStageError) as ei:
        agent.generate_code_files(
            product_id="shop", spec_text="Build app", task_dag=[],
            allow_unauthenticated=True, enable_direct_iap=False, domain_restricted_sharing=False,
        )
    assert ei.value.error_class == LLM_OUTPUT_INVALID


def test_typed_iac_intent_junior_reasks_once_then_raises_json_output_truncated(monkeypatch):
    _set_all_high(monkeypatch)
    from developer_agent import swarm_dispatcher as sd
    from shared.diagnostics import ErrorClass, StageError

    fake = _ScriptedGenai([
        _max_tokens_resp('{"files": {"infra/workload/iac_intent.json": "{\\"schema', thoughts=16000, answer=384),
        _max_tokens_resp('{"files": {"infra/workload/iac_intent.json": "{\\"schema', thoughts=32000, answer=768),
    ])
    with pytest.raises(StageError) as ei:
        _run_junior(monkeypatch, fake, model="gemini-4-neon", persona="IAC_ENGINEER", intent=True)
    assert ei.value.report.error_class is ErrorClass.CODE_DEFECT
    assert [d.code for d in ei.value.report.diagnostics] == ["JSON.OUTPUT_TRUNCATED"]
    assert len(fake.calls) == 2
    assert [_cfg(c)["max_output_tokens"] for c in fake.calls] == [16_384, 32_768]
    assert sd.TRUNCATION_REASK in fake.calls[1]["contents"]


def test_typed_repair_all_truncated_reports_unfinished_finish_reason(monkeypatch):
    _set_all_high(monkeypatch)
    from developer_agent.swarm_dispatcher import SwarmDispatcher
    from shared.hallucination_stack import HallucinationStackSettings, repair_call_max_output_tokens

    cap = repair_call_max_output_tokens(HallucinationStackSettings(), 20_000, model="gemini-4-neon")
    fake = _ScriptedGenai([_max_tokens_resp('{"files": {"apps/shop/main.py": "cut')])
    out = SwarmDispatcher(genai_client=fake, model_name="gemini-4-neon").invoke_repair(
        "developer", "SYS", "PROMPT", "gemini-4-neon", cap,
    )
    assert out["finish_reason"] == "MAX_TOKENS"
    assert out["files"] == {} and out["envelope_ok"] is False
    assert out["error"].startswith("FINISH_REASON_MAX_TOKENS:")


def test_typed_qa_judge_reasks_once_then_raises_truncated(monkeypatch):
    _set_all_high(monkeypatch)
    from qa_auditor import judge as judge_mod

    fake = _ScriptedGenai([_max_tokens_resp('{"passed": true'), _max_tokens_resp('{"passed": true')])
    with pytest.raises(judge_mod.JudgeReplyError) as ei:
        judge_mod.call("Audit", "gemini-4-neon", client=fake, fallback_models=())
    assert ei.value.reason == judge_mod.REPLY_TRUNCATED
    assert ei.value.finish_reason == "MAX_TOKENS"
    assert ei.value.answers == 2
    assert len(fake.calls) == 2
    assert [_cfg(c)["max_output_tokens"] for c in fake.calls] == [24_576, 32_768]


def test_typed_after_action_report_all_truncated_raises_call_failed(monkeypatch, cc_path):
    _set_all_high(monkeypatch)
    monkeypatch.setenv("GOOGLE_OAUTH_CLIENT_ID", "test-client-id.apps.example.com")
    import db as cc_db
    monkeypatch.setattr(cc_db, "_db_client", False)
    from routes import telemetry

    fake = _ScriptedGenai([_max_tokens_resp('{"executive_summary": "cut')])
    with pytest.raises(telemetry.AARModelFailure) as ei:
        telemetry.aar_model_report("PROMPT", client_factory=lambda _t: fake)
    assert ei.value.code == telemetry.AAR_MODEL_CALL_FAILED


def test_topology_repair_all_truncated_raises_topology_invalid_error(monkeypatch):
    """Topology repair does not end silently when truncated: it raises TopologyInvalidError."""
    _set_all_high(monkeypatch)
    from architect_agent.topology_gate import TopologyInvalidError, gate_service_topology
    from gate_errors import ErrorClass   # the gate's own enum (topology_gate.py), not shared.diagnostics.ErrorClass

    for text in ('{"services": [{"name": "api"', None):
        fake = _ScriptedGenai([_max_tokens_resp(text)])
        _ah, arch = _new_architect(monkeypatch, fake, model="gemini-4-neon")
        plan = SimpleNamespace(
            product_id="shop",
            compute_archetype="cloudrun",
            target_compute_services=["api", "core"],
            summary="s",
            architecture_overview="o",
            _raw_service_topology=_INVALID_TOPOLOGY,
        )
        with pytest.raises(TopologyInvalidError) as ei:
            gate_service_topology(plan, product_id="shop", trace_id="tr-topo",
                                  repair_fn=arch._topology_repair_fn("tr-topo"))
        assert ei.value.error_class is ErrorClass.ARCHITECT_DEFECT
        assert ei.value.reason == "ARCHITECT_TOPOLOGY_INVALID"


def test_finops_advisor_thinking_only_gives_typed_empty_answer_note(monkeypatch, finops_path):
    _set_all_high(monkeypatch)
    import finops_advisor as fa
    S = _settings_mod()
    ps = S.get_platform_settings()
    sess = _FakeHttpSession(200, {
        "candidates": [{"content": {"role": "model", "parts": [{"text": "thinking", "thought": True}]},
                        "finishReason": "MAX_TOKENS"}],
        "usageMetadata": {"promptTokenCount": 20, "thoughtsTokenCount": 16640, "totalTokenCount": 16660},
    })
    db = FakeDB()
    card = fa.FinopsAdvisor("mock-stackvend-project", session=sess, read=lambda **k: ps).recommend(
        db, "appr-empty", "shop", 120.0, 100.0,
    )
    assert card[fa.FIELD_STATUS] == fa.STATUS_UNAVAILABLE
    assert card[fa.FIELD_NOTE] == fa.NOTE_EMPTY_ANSWER


# --- Six strict xfails for silent or misnamed ends ---
@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="a critic whose every model answer is cut off must not verify the plan as CONSENSUS_VERIFIED with the critic SUCCEEDED",
)
def test_xfail_cut_off_critic_must_not_verify_plan(monkeypatch):
    _set_all_high(monkeypatch)
    # No project: the critic's token accounting would otherwise build a real Firestore client per model (review H3).
    for k in ("PROJECT_ID", "GOOGLE_CLOUD_PROJECT"):
        monkeypatch.delenv(k, raising=False)
    from architect_agent.consensus_engine import DualArchitectConsensusEngine
    from architect_agent.red_team_critic import RedTeamCritic
    from architect_agent.schemas import ArchitecturePlan

    fake = _ScriptedGenai([_max_tokens_resp('{"is_approved": true')])
    critic = RedTeamCritic(genai_client=fake, model_name="gemini-4-neon")
    engine = DualArchitectConsensusEngine(critic=critic, genai_client=fake, model_name="gemini-4-neon")
    arch = SimpleNamespace(genai_client=fake, db=None, last_architect_tokens=None)
    _plan, telemetry = engine.evaluate_and_reconcile(ArchitecturePlan(), "Build API", arch, "shop", "tr-crit")
    critic_subs = [s for s in telemetry.subagents if s.persona == "RED_TEAM_CRITIC"]
    critic_status = critic_subs[0].status if critic_subs else None
    assert not (telemetry.consensus_status == "CONSENSUS_VERIFIED" and critic_status == "SUCCEEDED")


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="a lead decomposition whose every model answer is cut off must not silently return a deterministic 3-wave WBS",
)
def test_xfail_cut_off_lead_must_not_use_deterministic_fallback(monkeypatch):
    _set_all_high(monkeypatch)
    from developer_agent.lead_orchestrator import LeadDeveloperOrchestrator

    fake = _ScriptedGenai([_max_tokens_resp('{"tasks": [{"task_id": "t1"')])
    lead = LeadDeveloperOrchestrator(genai_client=fake, model_name="gemini-4-neon")
    lead.decompose_specification("shop", "Build an API", [])
    assert not (lead.last_model_provenance or {}).get("deterministic")


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="an ordinary junior whose answers are cut off must not return SUCCEEDED with missing files or report partial JSON as JSON.OUTPUT_INVALID",
)
def test_xfail_cut_off_ordinary_junior_empty_partial_and_mix(monkeypatch):
    _set_all_high(monkeypatch)
    from shared.diagnostics import StageError

    def silent_or_misnamed_end(fake):
        try:
            res = _run_junior(monkeypatch, fake, model="gemini-4-neon", persona="BACKEND_ENGINEER", intent=False)
        except StageError as err:
            return any(d.code == "JSON.OUTPUT_INVALID" for d in err.report.diagnostics)
        return res.status == "SUCCEEDED" and "apps/shop/main.py" not in res.files

    problems = []
    # Case 1: thinking consumed the bound -> empty text -> must not SUCCEED with missing assigned files
    if silent_or_misnamed_end(_ScriptedGenai([_max_tokens_resp(None, thoughts=32768, answer=0)])):
        problems.append("empty")
    # Case 2: partial JSON -> must not report JSON.OUTPUT_INVALID for a truncated answer. Today: the JSON re-ask at
    # the same 32,768 bound, 4 calls in all, then JSON.OUTPUT_INVALID.
    if silent_or_misnamed_end(_ScriptedGenai([_max_tokens_resp('{"files": {"apps/shop/main.py": "x')])):
        problems.append("partial")
    # Case 3: mix of empty and partial MAX_TOKENS answers
    if silent_or_misnamed_end(_ScriptedGenai([
        _max_tokens_resp(None, thoughts=32768, answer=0),
        _max_tokens_resp('{"files": {"apps/shop/main.py": "x'),
        _max_tokens_resp(None, thoughts=32768, answer=0),
        _max_tokens_resp(None, thoughts=32768, answer=0),
    ])):
        problems.append("mix")
    assert problems == []


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="the IaC-intent junior's first-call bound at HIGH thinking must exceed the 16,384-token HIGH thinking reserve",
)
def test_xfail_iac_intent_junior_first_call_needs_answer_room_at_high(monkeypatch):
    _set_all_high(monkeypatch)
    fake = _ScriptedGenai([sdk_response(_VALID_INTENT_JSON)])
    _run_junior(monkeypatch, fake, model="gemini-4-neon", persona="IAC_ENGINEER", intent=True)
    assert _cfg(fake.calls[0])["max_output_tokens"] > 16_384


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="a cut-off FinOps advisor answer (finishReason MAX_TOKENS) must not be stored as READY",
)
def test_xfail_cut_off_finops_advisor_must_not_be_ready(monkeypatch, finops_path):
    _set_all_high(monkeypatch)
    import finops_advisor as fa
    S = _settings_mod()
    ps = S.get_platform_settings()
    sess = _FakeHttpSession(200, {
        "candidates": [{"content": {"role": "model", "parts": [{"text": "Raise the ceiling after"}]},
                        "finishReason": "MAX_TOKENS"}],
        "usageMetadata": {"promptTokenCount": 20, "candidatesTokenCount": 5, "thoughtsTokenCount": 16630,
                          "totalTokenCount": 16655},
    })
    db = FakeDB()
    card = fa.FinopsAdvisor("mock-stackvend-project", session=sess, read=lambda **k: ps).recommend(
        db, "appr-cut", "shop", 120.0, 100.0,
    )
    assert card[fa.FIELD_STATUS] != fa.STATUS_READY


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="cut-off answers must not be used by compliance rewriter or domain map, and an all-truncated architect must not raise ARCHITECT_NO_MODEL_RESPONSE",
)
def test_xfail_cut_off_compliance_domain_map_and_architect_misnaming(monkeypatch):
    _set_all_high(monkeypatch)
    monkeypatch.setenv("PROJECT_ID", "")
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.setitem(sys.modules, "vertexai", None)

    problems = []
    from compliance_agent import handler as ch
    comp_fake = _ScriptedGenai([_max_tokens_resp("# Remediated\n" + "Private VPC with Cloud NAT. " * 6)])
    comp = ch.ComplianceAgentHandler()
    comp.genai_client = comp_fake
    comp.model_name = "gemini-4-neon"
    rem, _dag = comp.remediate_conflicts(["Folder enforces vmExternalIpAccess"], "# Plan\nPublic VM.", [], {})
    if rem.startswith("# Remediated"):
        problems.append("compliance rewriter used the cut-off text")

    from architect_agent.spec_decomposer import ChunkedSpecDecomposer
    map_fake = _ScriptedGenai([_max_tokens_resp('{"domain": "Auth", "services": ["auth"')])
    dec = ChunkedSpecDecomposer(genai_client=map_fake, model_name="gemini-4-neon")
    sub = dec.map_domain_subplan({"domain_title": "Auth", "content": "Auth service"}, "shop", "Summary")
    if sub == dec._fallback_domain_subplan("Auth", "shop"):
        problems.append("domain map fell back silently")

    # Today every architect model (neon, hydrogen, flash, carbon) is cut off, the deterministic fallback plan goes on
    # (this test runs with consensus off; with it on, IPAM and the critic cascade would still run on the fallback),
    # and the outer call then raises ARCHITECT_NO_MODEL_RESPONSE: typed, but under the wrong name.
    from gate_errors import GateUnavailableError
    arch_fake = _ScriptedGenai([_max_tokens_resp('{"product_id": "shop"')])
    _ah, arch = _new_architect(monkeypatch, arch_fake, model="gemini-4-neon", consensus=False)
    try:
        arch.decompose(spec_text="Build a service", product_id="shop", trace_id="tr-x")
    except GateUnavailableError as err:
        if err.reason == "ARCHITECT_NO_MODEL_RESPONSE":
            problems.append("architect cut-off named ARCHITECT_NO_MODEL_RESPONSE")
    assert problems == []


# ================================================================================================
# 4. Cut off once, then success
# ================================================================================================
def test_cut_off_once_then_success_across_reask_and_cascade_sites(monkeypatch):
    _set_all_high(monkeypatch)
    # IaC-intent junior succeeds on re-ask
    intent_fake = _ScriptedGenai([
        _max_tokens_resp('{"files": {"infra/workload/iac_intent.json": "{"'),
        sdk_response(_VALID_INTENT_JSON),
    ])
    res_j = _run_junior(monkeypatch, intent_fake, model="gemini-4-neon", persona="IAC_ENGINEER", intent=True)
    assert res_j.status == "SUCCEEDED" and len(intent_fake.calls) == 2

    # QA judge succeeds on re-ask
    from qa_auditor import judge as judge_mod
    judge_fake = _ScriptedGenai([_max_tokens_resp('{"summary": "cut'), sdk_response(_VALID_JUDGE_JSON)])
    reply = judge_mod.call("Audit", "gemini-4-neon", client=judge_fake, fallback_models=())
    assert json.loads(reply)["grounding_score"] == 1.0 and len(judge_fake.calls) == 2

    # Architect succeeds on the next cascade model (gemini-4-hydrogen)
    arch_fake = _ScriptedGenai([_max_tokens_resp('{"product_id": "shop"'), sdk_response(_VALID_PLAN_JSON)])
    _ah, arch = _new_architect(monkeypatch, arch_fake, model="gemini-4-neon", consensus=False)
    arch_res = arch.decompose(spec_text="Build a shop", product_id="shop", trace_id="tr-rec")
    assert arch_res.compute_intent["target_compute_services"] == ["api", "core"]
    assert arch_res.compute_intent["service_topology"]["intent"]["primary_service"] == "api"
    assert [c["model"] for c in arch_fake.calls] == ["gemini-4-neon", "gemini-4-hydrogen"]

    # Lead succeeds on the next cascade model (gemini-4-hydrogen)
    from developer_agent.lead_orchestrator import LeadDeveloperOrchestrator
    lead_fake = _ScriptedGenai([_max_tokens_resp('{"tasks":'), sdk_response(_VALID_WBS_JSON)])
    lead = LeadDeveloperOrchestrator(genai_client=lead_fake, model_name="gemini-4-neon")
    wbs = lead.decompose_specification("shop", "Build an API", [])
    assert len(wbs.tasks) == 1
    assert lead.last_model_provenance["model"] == "gemini-4-hydrogen"
    assert lead.last_model_provenance["fallback"] is True


# ================================================================================================
# 5. Defaults unchanged (negative test)
# ================================================================================================
@_NEEDS_LEVEL_SDK
def test_default_levels_keep_todays_bounds_unchanged(monkeypatch, finops_path):
    _set_thinking_levels(monkeypatch, DEFAULT_LEVELS)
    model = "gemini-4-neon"
    assert _capture_architect_cfg(monkeypatch, model)["max_output_tokens"] == 20_480
    assert _capture_critic_cfg(monkeypatch, model)["max_output_tokens"] == 20_480
    assert _capture_lead_cfg(monkeypatch, model)["max_output_tokens"] == 32_768
    assert _capture_junior_cfg(monkeypatch, model)["max_output_tokens"] == 32_768
    assert _capture_single_call_cfg(monkeypatch, model)["max_output_tokens"] == 32_768
    assert _capture_repair_cfg(monkeypatch, model, 20_000)["max_output_tokens"] == 18_432
    assert _capture_judge_cfg(monkeypatch, model, reask=False)["max_output_tokens"] == 12_288
    assert _capture_judge_cfg(monkeypatch, model, reask=True)["max_output_tokens"] == 20_480
    assert _capture_finops_cfg(monkeypatch, model) == {
        "maxOutputTokens": 4_352,
        "thinkingConfig": {"thinkingLevel": "LOW"},
    }
    intent_fake = _ScriptedGenai([sdk_response(_VALID_INTENT_JSON)])
    _run_junior(monkeypatch, intent_fake, model=model, persona="IAC_ENGINEER", intent=True)
    assert _cfg(intent_fake.calls[0])["max_output_tokens"] == 16_384
    assert _cfg(intent_fake.calls[0])["thinking_config"] == {"thinking_level": "MEDIUM"}
