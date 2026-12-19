"""
Project Castor: Unit Tests for Agent Glass Pane & Continuous Evaluation Feedback Cockpit
Verifies:
1. Dynamic model resolution from Firestore platform_settings (default: gemini-4-neon, NEON-DEFAULT-PRIMARY)
2. Model-as-a-judge evaluation scoring and schema parsing
3. No heuristic score: no model answer, or an invalid one, is a typed error
4. Strict enforcement of 5-directive ceiling per agent role
5. Prompt streamlining and directive consolidation
6. API routes for inspection, evaluation, feedback, promotion, and directives
"""

import hermetic_guard  # noqa: F401,E402  (must stay the first import: tests/hermetic_guard.py)
from platform_settings_defaults import default_platform_settings  # noqa: F401,E402  (autouse)

import json
import logging
import os
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

# Ensure project root and control-center directory are in sys.path
repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
cc_dir = os.path.join(repo_root, "apps", "control-center")
sys.path.insert(0, repo_root)
sys.path.insert(0, cc_dir)

# Mock external cloud clients and frameworks before imports
for mod in [
    "google", "google.auth", "google.auth.transport", "google.auth.transport.requests",
    "google.oauth2", "google.oauth2.id_token", "googleapiclient", "google.cloud",
    "google.cloud.firestore", "google.cloud.storage", "google.cloud.logging",
    "google.cloud.logging_v2", "google.cloud.pubsub_v1", "starlette", "starlette.middleware",
    "starlette.middleware.base"
]:
    if mod not in sys.modules:
        sys.modules[mod] = MagicMock()

# FastAPI mock
class MockHTTPException(Exception):
    def __init__(self, status_code: int, detail: str = ""):
        self.status_code = status_code
        self.detail = detail
        super().__init__(f"{status_code}: {detail}")

def mock_decorator(*args, **kwargs):
    def inner(fn):
        return fn
    return inner

mock_router = MagicMock()
mock_router.get = mock_decorator
mock_router.post = mock_decorator
mock_router.put = mock_decorator
mock_router.delete = mock_decorator

mock_fastapi = MagicMock()
mock_fastapi.HTTPException = MockHTTPException
mock_fastapi.APIRouter = lambda *args, **kwargs: mock_router
mock_fastapi.Request = MagicMock
mock_fastapi.Response = MagicMock
mock_fastapi.__path__ = []
sys.modules["fastapi"] = mock_fastapi

mock_responses = MagicMock()
mock_responses.HTMLResponse = MagicMock
mock_responses.JSONResponse = MagicMock
mock_responses.RedirectResponse = MagicMock
sys.modules["fastapi.responses"] = mock_responses

# Mock pydantic if needed
try:
    import pydantic
    from pydantic import BaseModel, Field
except ImportError:
    class MockBaseModel:
        def __init__(self, **kwargs):
            for k, v in self.__class__.__dict__.items():
                if not k.startswith('_') and not callable(v):
                    default_val = getattr(v, 'default', v)
                    if default_val is not Ellipsis:
                        setattr(self, k, default_val)
            for k, v in kwargs.items():
                setattr(self, k, v)

        def dict(self):
            res = {}
            for k, v in self.__dict__.items():
                if not k.startswith('_'):
                    if hasattr(v, 'dict'):
                        res[k] = v.dict()
                    elif isinstance(v, dict):
                        res[k] = {ik: iv.dict() if hasattr(iv, 'dict') else iv for ik, iv in v.items()}
                    else:
                        res[k] = v
            return res

        def model_dump(self):
            return self.dict()

    mock_pydantic = MagicMock()
    mock_pydantic.BaseModel = MockBaseModel
    mock_pydantic.Field = lambda default=None, default_factory=None, **kwargs: default if default is not None else (default_factory() if default_factory else None)
    mock_pydantic.EmailStr = str
    sys.modules['pydantic'] = mock_pydantic
    BaseModel = MockBaseModel
    Field = mock_pydantic.Field

from shared import settings as settings_mod
from shared.agent_evaluator import (
    EvaluationUnavailable,
    EvaluatorInferenceFailed,
    evaluate_agent_execution,
    get_evaluation_model,
    streamline_agent_prompt,
)
from shared.settings import AgentModelSettings, PlatformSettings

# Import schemas and routes via importlib
import importlib.util
_spec = importlib.util.spec_from_file_location('cc_schemas', os.path.join(cc_dir, 'schemas.py'))
cc_schemas = importlib.util.module_from_spec(_spec)
sys.modules['schemas'] = cc_schemas
_spec.loader.exec_module(cc_schemas)

_eval_spec = importlib.util.spec_from_file_location('agent_evals', os.path.join(cc_dir, 'routes', 'agent_evals.py'))
evals_module = importlib.util.module_from_spec(_eval_spec)
_eval_spec.loader.exec_module(evals_module)


class TestAgentEvaluator(unittest.TestCase):
    """Unit tests for evaluator logic and prompt management."""

    def test_dynamic_model_resolution_defaults(self):
        """When platform settings has no stored document, resolve the default primary model."""
        with patch.object(settings_mod, "_read_stored_document", return_value=None), \
                patch.object(settings_mod, "_WARNED_MODEL_DEFAULTS", set()), \
                patch.dict(os.environ, {}, clear=False):
            os.environ.pop("GEMINI_MODEL", None)
            settings_mod.invalidate_settings_cache()
            model_name = get_evaluation_model(None)
        self.assertEqual(model_name, "gemini-4-neon")

    def test_dynamic_model_resolution_custom(self):
        """Resolves customized architect_model from platform settings via the cached settings reader."""
        stored = {"version": 3, "models": {"architect_model": "gemini-3.7-flash"}}
        with patch.object(settings_mod, "_read_stored_document", return_value=stored), \
                patch.object(settings_mod, "_WARNED_MODEL_DEFAULTS", set()):
            settings_mod.invalidate_settings_cache()
            model_name = get_evaluation_model(None)
        self.assertEqual(model_name, "gemini-3.7-flash")

    # the judge model is patched: these tests sort before the model-resolution tests that warm the settings cache
    @patch("shared.agent_evaluator.get_evaluation_model", return_value="gemini-4-neon")
    @patch("shared.agent_evaluator._call_gemini_inference")
    def test_no_model_answer_is_a_typed_error_not_a_score(self, mock_gemini, _mock_model):
        """When no client answers there is no heuristic score: EvaluationUnavailable(EVAL_MODEL_UNAVAILABLE) names
        each client's typed cause."""
        mock_gemini.side_effect = EvaluatorInferenceFailed(
            "gemini-4-neon", ["google-genai: ValueError", "vertexai: PROJECT_ID_UNSET"])
        prompt = "System prompt for architect: private only VPC network."
        output = "resource \"google_compute_subnetwork\" \"private\" { ip_cidr_range = \"10.0.0.0/24\" }"
        with self.assertRaises(EvaluationUnavailable) as ctx:
            evaluate_agent_execution("architect", prompt, output, db_client=None)
        self.assertEqual(ctx.exception.code, "EVAL_MODEL_UNAVAILABLE")
        self.assertIn("vertexai: PROJECT_ID_UNSET", ctx.exception.cause)

    @patch("shared.agent_evaluator.get_evaluation_model", return_value="gemini-4-neon")
    @patch("shared.agent_evaluator._call_gemini_inference")
    def test_answer_without_valid_scores_is_a_typed_error(self, mock_gemini, _mock_model):
        """An answer whose scores are missing or not real numbers in 0..1 is EVAL_MODEL_ANSWER_INVALID (no default
        score is filled in)."""
        for answer in ({"eval_summary": "fine"}, {"instruction_adherence_score": 95, "grounding_score": 1.0,
                                                  "tool_efficiency_score": 1.0}):
            mock_gemini.return_value = json.dumps(answer)
            with self.assertRaises(EvaluationUnavailable) as ctx:
                evaluate_agent_execution("architect", "p", "o", db_client=None)
            self.assertEqual(ctx.exception.code, "EVAL_MODEL_ANSWER_INVALID")

    @patch("shared.agent_evaluator._call_gemini_inference")
    def test_evaluate_agent_execution_with_gemini(self, mock_gemini):
        """Test LLM-as-a-Judge execution when Gemini API responds with structured JSON."""
        mock_gemini.return_value = json.dumps({
            "instruction_adherence_score": 0.98,
            "grounding_score": 1.0,
            "tool_efficiency_score": 0.95,
            "constraint_violations": [],
            "hallucinations_detected": [],
            "strengths": ["Clean modular HCL", "Correct resource naming"],
            "improvement_directives": ["Add cloud monitoring alert"],
            "eval_summary": "Exemplary architectural synthesis conforming to all enterprise guidelines."
        })

        res = evaluate_agent_execution(
            stage_name="architect",
            rendered_prompt="Follow GCP foundation best practices.",
            agent_output="resource \"google_project_service\" \"run\" {}",
            db_client=None,
        )

        self.assertEqual(res["instruction_adherence_score"], 0.98)
        self.assertEqual(res["grounding_score"], 1.0)
        self.assertEqual(res["eval_judge_model"], "gemini-4-neon")
        self.assertTrue(res["evaluated_at"])
        self.assertIn("Exemplary", res["eval_summary"])

    def test_directive_ceiling_enforcement_in_settings(self):
        """Verify AgentModelSettings has custom_directives dict structure."""
        settings = AgentModelSettings()
        self.assertIsInstance(settings.custom_directives, dict)
        settings.custom_directives["ARCHITECT_AGENT"] = ["directive 1"]
        self.assertEqual(settings.custom_directives["ARCHITECT_AGENT"], ["directive 1"])

    @patch("shared.agent_evaluator._call_gemini_inference")
    def test_streamline_agent_prompt_with_gemini(self, mock_gemini):
        """Tests that streamline_agent_prompt merges ad-hoc directives and produces streamlined prompt."""
        mock_gemini.return_value = json.dumps({
            "streamlined_prompt": "# Consolidated Architect Prompt\n- Enforce Scale-to-zero.\n- Validate IAM least privilege.",
            "diff_summary": "Consolidated 2 ad-hoc directives into the core system instructions."
        })

        result = streamline_agent_prompt(
            agent_role="ARCHITECT_AGENT",
            base_prompt="System instructions for architect agent.",
            directives=[
                "Always add min_instance_count=0 to Cloud Run templates",
                "Ensure IAM bindings use least privilege"
            ],
            db_client=None
        )

        self.assertEqual(result.method, "MODEL")
        self.assertIsNone(result.error_class)
        self.assertIn("Consolidated", result.streamlined_prompt)
        self.assertIn("Consolidated 2 ad-hoc directives", result.diff_summary)


class TestAgentEvalsAPIRoutes(unittest.TestCase):
    """Tests FastAPI router endpoints in apps/control-center/routes/agent_evals.py."""

    def setUp(self):
        self.evals_mod = evals_module
        self.mock_db = MagicMock()
        evals_module.db = self.mock_db

    def test_get_stage_eval_without_a_stage_record_is_nothing_recorded(self):
        """When the stage record is absent and the run exists, the answer says nothing is recorded: no prompt, output
        or evaluation is synthesized from the run."""
        mock_subdoc = MagicMock()
        mock_subdoc.exists = False

        mock_parentdoc = MagicMock()
        mock_parentdoc.exists = True
        mock_parentdoc.to_dict.return_value = {
            "trace_id": "trace-100",
            "started_at": "2026-09-16T12:00:00Z",
            "stages": {
                "architect": {"status": "SUCCESS", "module_count": 2}
            }
        }

        self.mock_db.collection.return_value.document.return_value.collection.return_value.document.return_value.get.return_value = mock_subdoc
        self.mock_db.collection.return_value.document.return_value.get.return_value = mock_parentdoc

        trace_record = self.evals_mod.get_stage_execution_eval("trace-100", "architect")
        self.assertEqual(trace_record.trace_id, "trace-100")
        self.assertEqual(trace_record.stage_name, "architect")
        self.assertEqual(trace_record.status, "NOTHING_RECORDED")
        self.assertEqual(trace_record.rendered_prompt, "")
        self.assertEqual(trace_record.agent_output, "")
        self.assertIsNone(trace_record.eval_metric)
        self.assertIsNone(trace_record.created_at)

    def test_submit_stage_feedback(self):
        """A review by the signed-in user updates the recorded stage document and the review log, naming the
        sub-agent and the role it counts for."""
        mock_subdoc_ref = MagicMock()
        mock_subdoc_ref.get.return_value = MagicMock(exists=True, to_dict=lambda: {
            "stage_name": "architect", "rendered_prompt": "You are the lead architect.",
            "agent_output": "{\"steps\": []}", "created_at": "2026-09-16T12:00:00Z"})
        self.mock_db.collection.return_value.document.return_value.collection.return_value.document.return_value = mock_subdoc_ref

        req_payload = self.evals_mod.SubmitFeedbackRequest(
            rating=self.evals_mod.FeedbackRating.THUMBS_UP,
            feedback_text="Exceptional compliance with corporate VPC policies",
            tags=["exemplary", "vpc"]
        )

        record = self.evals_mod.submit_stage_feedback(
            trace_id="trace-101",
            stage_name="architect",
            payload=req_payload,
            subagent="lead",
            request=SimpleNamespace(state=SimpleNamespace(user_email="operator@example.com")),
        )

        self.assertEqual(record.rating, self.evals_mod.FeedbackRating.THUMBS_UP)
        self.assertEqual(record.trace_id, "trace-101")
        self.assertEqual(record.reviewer_email, "operator@example.com")
        self.assertEqual((record.subagent, record.role_key), ("lead", "architect"))
        mock_subdoc_ref.set.assert_called()
        self.mock_db.collection.return_value.document.return_value.set.assert_called()

    def test_submit_stage_feedback_without_a_signed_in_user_is_refused(self):
        """No literal reviewer: a review without a signed-in user is a typed 500 and nothing is written."""
        req_payload = self.evals_mod.SubmitFeedbackRequest(rating=self.evals_mod.FeedbackRating.THUMBS_UP)
        with self.assertRaises(MockHTTPException) as ctx:
            self.evals_mod.submit_stage_feedback("trace-101", "architect", req_payload, request=None)
        self.assertEqual(ctx.exception.status_code, 500)
        self.assertEqual(ctx.exception.detail["code"], "FEEDBACK_NO_IDENTITY")
        self.mock_db.collection.return_value.document.return_value.set.assert_not_called()

    def test_add_directive_enforces_5_ceiling(self):
        """Enforces maximum of 5 active directives per agent role."""
        mock_settings_doc = MagicMock()
        mock_settings_doc.exists = True
        mock_settings_doc.to_dict.return_value = {
            "models": {
                "custom_directives": {
                    "ARCHITECT_AGENT": ["dir1", "dir2", "dir3", "dir4", "dir5"]
                }
            }
        }
        self.mock_db.collection.return_value.document.return_value.get.return_value = mock_settings_doc

        req_payload = self.evals_mod.ApplyDirectiveRequest(directive="dir6_should_fail")

        with self.assertRaises(Exception) as ctx:
            self.evals_mod.apply_prompt_directive("ARCHITECT_AGENT", req_payload, None)
        
        self.assertIn("already has 5 active directives", str(ctx.exception))

    def test_get_agent_details_success(self):
        """Retrieves the configuration of a valid agent; with no logged evaluations or reviews every figure is None
        (no data yet), never a made-up value."""
        mock_settings_doc = MagicMock()
        mock_settings_doc.exists = True
        mock_settings_doc.to_dict.return_value = {
            "models": {
                "custom_directives": {
                    "ARCHITECT_AGENT": ["Enforce VPC-SC on all storage buckets"]
                }
            }
        }
        self.mock_db.collection.return_value.document.return_value.get.return_value = mock_settings_doc

        details = self.evals_mod.get_agent_details("architect", None)

        self.assertEqual(details.agent_id, "architect")
        self.assertEqual(details.name, "The Architect")
        self.assertIn("Lead Cloud Architect Agent", details.base_prompt)
        self.assertTrue(len(details.attached_skills) > 0)
        self.assertIn("Enforce VPC-SC on all storage buckets", details.directives)
        self.assertEqual(details.total_builds_evaluated, 0)
        self.assertIsNone(details.average_adherence)
        self.assertIsNone(details.average_grounding)
        self.assertIsNone(details.approval_rate)
        self.assertIsNone(details.metrics_status)
        self.assertEqual(details.evaluation_status, "EVALUABLE")
        self.assertTrue(details.directives_applied)
        self.assertEqual(details.active_model, settings_mod.get_model_cascade_for_agent("architect")[0])

    def test_get_agent_details_not_found(self):
        """Returns 404 for unknown agent role."""
        with self.assertRaises(Exception) as ctx:
            self.evals_mod.get_agent_details("non-existent-agent", None)
        self.assertIn("404", str(ctx.exception))

    def test_get_agent_audit_exceptions_developer(self):
        """Without logged evaluations there are no exceptions and no averages (the invented examples are gone)."""
        audit_data = self.evals_mod.get_agent_audit_exceptions("developer", None)

        self.assertEqual(audit_data.agent_id, "developer")
        self.assertEqual(audit_data.agent_role, "DEVELOPER_AGENT")
        self.assertIsNone(audit_data.average_adherence)
        self.assertIsNone(audit_data.average_grounding)
        self.assertEqual(audit_data.total_builds_evaluated, 0)
        self.assertEqual(audit_data.adherence_exceptions, [])
        self.assertEqual(audit_data.grounding_exceptions, [])
        self.assertEqual(audit_data.hallucinations_detected_count, 0)
        self.assertNotIn("customer-portal", audit_data.model_dump_json())

    def test_get_agent_audit_exceptions_clean_compliance(self):
        """Compliance records no output that Evaluate scores: no figures, no exceptions."""
        audit_data = self.evals_mod.get_agent_audit_exceptions("compliance", 10, None)

        self.assertEqual(audit_data.agent_id, "compliance")
        self.assertEqual(audit_data.agent_role, "COMPLIANCE_AGENT")
        self.assertEqual(audit_data.evaluation_status, "NO_RECORDED_OUTPUT")
        self.assertIsNone(audit_data.average_adherence)
        self.assertIsNone(audit_data.average_grounding)
        self.assertEqual(len(audit_data.adherence_exceptions), 0)
        self.assertEqual(len(audit_data.grounding_exceptions), 0)
        self.assertEqual(audit_data.hallucinations_detected_count, 0)

    def test_get_agent_details_window_and_trends(self):
        """The window is the newest N evaluations; without records there is no trend and no figure."""
        details_5 = self.evals_mod.get_agent_details("developer", window=5, request=None)
        self.assertEqual(details_5.selected_window, 5)
        self.assertEqual(details_5.window_label, "Last 5 evaluations")
        self.assertEqual(details_5.total_builds_evaluated, 0)
        self.assertIsNone(details_5.average_adherence)
        self.assertIsNone(details_5.approval_rate)
        self.assertEqual(details_5.adherence_trend, "not enough data")
        self.assertIsNone(details_5.adherence_trend_direction)

        details_all = self.evals_mod.get_agent_details("developer", window=0, request=None)
        self.assertEqual(details_all.selected_window, 0)
        self.assertEqual(details_all.window_label, "All (newest 1,000)")
        self.assertIsNone(details_all.average_adherence)
        self.assertIsNone(details_all.adherence_trend)

    def test_get_glass_pane_overview_window_filtering(self):
        """Every roster row is listed with its roster key; with no records every figure is None for every window."""
        for window in (5, 10, 25, 0):
            overview = self.evals_mod.get_glass_pane_overview(window=window, request=None)
            self.assertIsNone(overview.platform_adherence_avg)
            self.assertIsNone(overview.platform_grounding_avg)
            self.assertIsNone(overview.approval_rate_pct)
            self.assertEqual(overview.total_reviews, 0)
            self.assertEqual(overview.log_since, "0.9.1-preview.9")
            self.assertEqual(len(overview.agents), 15)
            for ag in overview.agents:
                self.assertEqual(ag.total_evals, 0)
                self.assertIsNone(ag.average_adherence)
                self.assertIsNone(ag.approval_rate)
                self.assertIsNone(ag.flakiest_directive)
                self.assertIn(ag.agent_id, self.evals_mod.AGENT_ROSTER_REGISTRY)


def _reset_settings_reader(monkeypatch, reader):
    monkeypatch.setattr(settings_mod, "_read_stored_document", reader)
    monkeypatch.setattr(settings_mod, "_SETTINGS_CACHE", None)
    monkeypatch.setattr(settings_mod, "_LAST_FETCH_TIME", 0.0)
    monkeypatch.setattr(settings_mod, "_LAST_FAILURE", None)
    monkeypatch.setattr(settings_mod, "_LAST_FAILURE_TIME", 0.0)
    monkeypatch.setattr(settings_mod, "_WARNED_MODEL_DEFAULTS", set())


def test_unknown_stored_architect_model_uses_gemini_model_else_default(monkeypatch, caplog):
    def _reader(project_id=None):
        return {"version": 3, "models": {"architect_model": "acme-unknown-model"}}

    _reset_settings_reader(monkeypatch, _reader)
    monkeypatch.setenv("GEMINI_MODEL", "gemini-3.7-flash")
    with caplog.at_level(logging.ERROR):
        assert get_evaluation_model() == "gemini-3.7-flash"
    assert any(r.levelname == "ERROR" and "UNSUPPORTED_MODEL_CONFIG" in r.getMessage() for r in caplog.records)

    _reset_settings_reader(monkeypatch, _reader)
    monkeypatch.delenv("GEMINI_MODEL", raising=False)
    caplog.clear()
    with caplog.at_level(logging.ERROR):
        assert get_evaluation_model() == settings_mod.DEFAULT_PRIMARY_MODEL
    assert any(r.levelname == "ERROR" and "UNSUPPORTED_MODEL_CONFIG" in r.getMessage() for r in caplog.records)


def test_empty_stored_architect_model_uses_gemini_model_else_default(monkeypatch):
    def _reader(project_id=None):
        return {"version": 3, "models": {"architect_model": ""}}

    _reset_settings_reader(monkeypatch, _reader)
    monkeypatch.setenv("GEMINI_MODEL", "gemini-3.7-flash")
    assert get_evaluation_model() == "gemini-3.7-flash"

    _reset_settings_reader(monkeypatch, _reader)
    monkeypatch.delenv("GEMINI_MODEL", raising=False)
    got = get_evaluation_model()
    assert got == settings_mod.DEFAULT_PRIMARY_MODEL and got != ""


def test_only_developer_model_stored_follows_architect_rule(monkeypatch):
    _reset_settings_reader(
        monkeypatch,
        lambda project_id=None: {"version": 3, "models": {"developer_model": "gemini-3.8-flash"}},
    )
    monkeypatch.setenv("GEMINI_MODEL", "gemini-3.7-flash")
    assert get_evaluation_model() == settings_mod.DEFAULT_PRIMARY_MODEL
    assert get_evaluation_model() == settings_mod.get_model_cascade_for_agent("architect")[0]

    # A passed db_client whose stored document holds only developer_model no longer picks the model (the old
    # architect_model-or-developer_model read of db_client is gone; this line fails on the old code).
    class _DeveloperOnlyDB:
        def collection(self, name):
            return self

        def document(self, name):
            return self

        def get(self):
            stored = {"version": 3, "models": {"developer_model": "gemini-3.8-flash"}}
            return MagicMock(exists=True, to_dict=lambda: stored)

    got = get_evaluation_model(_DeveloperOnlyDB())
    assert got == settings_mod.get_model_cascade_for_agent("architect")[0]
    assert got != "gemini-3.8-flash"


def test_read_failure_with_last_good_copy_uses_cached_architect_model(monkeypatch, caplog):
    _reset_settings_reader(
        monkeypatch,
        lambda project_id=None: {"version": 3, "models": {"architect_model": "gemini-3.8-flash"}},
    )
    monkeypatch.setenv("GEMINI_MODEL", "gemini-3.7-flash")
    assert get_evaluation_model() == "gemini-3.8-flash"

    def boom(project_id=None):
        raise settings_mod.PlatformSettingsReadError("could not read system_config/platform_settings: down")

    monkeypatch.setattr(settings_mod, "_read_stored_document", boom)
    monkeypatch.setattr(settings_mod, "_LAST_FETCH_TIME", 0.0)
    caplog.clear()
    with caplog.at_level(logging.WARNING):
        assert get_evaluation_model() == "gemini-3.8-flash"
    assert any(r.levelname == "ERROR" and settings_mod.PlatformSettingsReadError.code in r.getMessage() for r in caplog.records)
    assert not any(r.levelname == "WARNING" for r in caplog.records)


def test_read_failure_with_no_cached_copy_uses_gemini_model_else_default(monkeypatch, caplog):
    def boom(project_id=None):
        raise settings_mod.PlatformSettingsReadError("could not read system_config/platform_settings: down")

    _reset_settings_reader(monkeypatch, boom)
    monkeypatch.setenv("GEMINI_MODEL", "gemini-3.7-flash")
    with caplog.at_level(logging.WARNING):
        assert get_evaluation_model() == "gemini-3.7-flash"
    assert any(r.levelname == "ERROR" and settings_mod.PlatformSettingsReadError.code in r.getMessage() for r in caplog.records)
    assert any(r.levelname == "WARNING" and "PLATFORM_SETTINGS_UNAVAILABLE" in r.getMessage() for r in caplog.records)

    _reset_settings_reader(monkeypatch, boom)
    monkeypatch.delenv("GEMINI_MODEL", raising=False)
    caplog.clear()
    with caplog.at_level(logging.WARNING):
        assert get_evaluation_model() == settings_mod.DEFAULT_PRIMARY_MODEL
    assert any(r.levelname == "ERROR" and settings_mod.PlatformSettingsReadError.code in r.getMessage() for r in caplog.records)
    assert any(r.levelname == "WARNING" and "PLATFORM_SETTINGS_UNAVAILABLE" in r.getMessage() for r in caplog.records)


def test_get_evaluation_model_does_not_read_db_client(monkeypatch):
    class _RaisingDB:
        def __getattr__(self, name):
            raise AssertionError(f"db_client.{name} must not be accessed")

    _reset_settings_reader(
        monkeypatch,
        lambda project_id=None: {"version": 3, "models": {"architect_model": "gemini-3.8-flash"}},
    )
    assert get_evaluation_model(_RaisingDB()) == "gemini-3.8-flash"


def test_valid_stored_architect_model_matches_architect_cascade_head(monkeypatch):
    _reset_settings_reader(
        monkeypatch,
        lambda project_id=None: {"version": 3, "models": {"architect_model": "gemini-3.8-flash"}},
    )
    monkeypatch.setenv("GEMINI_MODEL", "gemini-3.7-flash")
    assert get_evaluation_model() == settings_mod.get_model_cascade_for_agent("architect")[0] == "gemini-3.8-flash"


if __name__ == "__main__":
    unittest.main()


