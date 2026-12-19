"""The Glass Pane, the agent pages and the audit exceptions show figures computed from the evaluation log
(`agent_evaluations`) and the review log (`agent_feedback`) only, or "no data yet" (None); each role shows the model
the settings give it; a read failure is typed (503 on the overview, `metrics_status` on the agent page).

Hermetic: the Control Center routes run against the in-memory Firestore of tests/c10_fakes.py; no model, no cloud
client."""
import hermetic_guard  # noqa: F401,E402  (must stay the first import: tests/hermetic_guard.py)
from platform_settings_defaults import default_platform_settings  # noqa: F401,E402  (autouse)

import json
import os
import re
import sys
from types import SimpleNamespace

import pytest

import c10_fakes as F  # noqa: E402

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CC_DIR = os.path.join(REPO_ROOT, "apps", "control-center")
TEMPLATE = os.path.join(CC_DIR, "templates", "dashboard.html")
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

JUNIORS = ["developer_junior_backend_engineer", "developer_junior_frontend_engineer", "developer_junior_iac_engineer",
           "developer_junior_test_engineer", "developer_junior_devops_engineer",
           "developer_junior_database_engineer"]
ROWS = ["architect", "architect_critic", "developer", *JUNIORS, "compliance", "qa-reviewer", "finops", "gcp-devops",
        "release-engineer", "sre"]
_seq = iter(range(1, 100000))


@pytest.fixture
def cc(monkeypatch):
    if CC_DIR not in sys.path:
        monkeypatch.syspath_prepend(CC_DIR)
    monkeypatch.setenv("GOOGLE_OAUTH_CLIENT_ID", "test-client-id.apps.example.com")
    import db as cc_db
    monkeypatch.setattr(cc_db, "_db_client", False)
    from routes import agent_evals as ae
    fake = F.FakeDB()
    monkeypatch.setattr(ae, "db", fake)
    ae._drop_metrics_cache()
    # the prompt text of the agent page is configuration, not under test here (it may build a settings client)
    monkeypatch.setattr(ae, "_load_base_prompt_text", lambda meta, db_client=None: "base prompt")
    ev = sys.modules[ae.evaluate_agent_execution.__module__]
    settings = sys.modules[ae.get_platform_settings.__module__]
    yield SimpleNamespace(ae=ae, db=fake, ev=ev, settings=settings)
    ae._drop_metrics_cache()


def evaluation(role_key="architect", adherence=1.0, grounding=1.0, trace=None, created="c1", **extra):
    """One log record, newer than every record made before it."""
    n = next(_seq)
    rec = {
        "evaluation_id": f"ev-{n:05d}", "trace_id": trace or f"trace-{n}", "stage_doc_id": role_key,
        "role_key": role_key, "persona": None, "task_id": None, "output_created_at": created,
        "evaluated_at": f"2026-12-16T00:00:00.{n:06d}+00:00", "evaluated_by": "operator@example.com",
        "instruction_adherence_score": adherence, "grounding_score": grounding, "tool_efficiency_score": 1.0,
        "judge_model": "judge-model", "input_source": "RECORDED", "judge": "MODEL", "constraint_violations": [],
        "attributed_violations": [], "summary": "", "output_snippet": '{"steps": []}', "output_chars": 13,
        "judged_chars": 13, "workload_id": "shop",
    }
    rec.update(extra)
    return rec


def put_evaluations(cc, *records):
    for rec in records:
        cc.db.put("agent_evaluations", rec["evaluation_id"], rec)


def review(role_key="architect", rating="THUMBS_UP", stage="architect", with_role=True):
    n = next(_seq)
    rec = {"feedback_id": f"fb-{n:05d}", "trace_id": f"trace-{n}", "stage_name": stage, "rating": rating,
           "reviewer_email": "operator@example.com", "timestamp": f"2026-12-16T00:00:00.{n:06d}+00:00"}
    if with_role:
        rec.update({"role_key": role_key, "subagent": None})
    return rec


def put_reviews(cc, *records):
    for rec in records:
        cc.db.put("agent_feedback", rec["feedback_id"], rec)


def row(overview, agent_id):
    return next(a for a in overview.agents if a.agent_id == agent_id)


def http_error(excinfo):
    return excinfo.value.status_code, excinfo.value.detail


# ------------------------------------------------------------------------------------------------ 7: no records
OLD_LITERALS = ["0.96", "0.93", "0.98", "VPC CIDR allocation", "Cloud Run probe definition", "Alert threshold tuning",
                "customer-portal", "analytics-pipeline", "core-datastore", "trace-dev-build", "auto_heal_policy",
                "gemini-3.7-flash", "terraform-cli-v1.7.5", "infracost-deterministic", "cloud-buildpack-packager",
                "castor-service", "Baseline", "100% Verified", "Zero Hallucinations"]


def test_no_records_every_figure_is_none_and_no_old_literal_remains(cc):
    responses = []
    for window in (5, 10, 25, 0):
        overview = cc.ae.get_glass_pane_overview(window=window)
        assert overview.platform_adherence_avg is None and overview.platform_grounding_avg is None
        assert overview.approval_rate_pct is None and overview.total_reviews == 0 and overview.total_evaluations == 0
        assert [a.agent_id for a in overview.agents] == ROWS
        for ag in overview.agents:
            assert (ag.average_adherence, ag.average_grounding, ag.approval_rate, ag.total_evals) == (None, None, None, 0)
            assert ag.flakiest_directive is None and ag.flakiest_directive_count == 0
        responses.append(overview.model_dump_json())
    for agent_id in ROWS:
        details = cc.ae.get_agent_details(agent_id, window=10)
        audit = cc.ae.get_agent_audit_exceptions(agent_id, window=10)
        assert details.average_adherence is None and details.approval_rate is None
        assert details.total_builds_evaluated == 0 and details.metrics_status is None
        assert audit.adherence_exceptions == [] and audit.grounding_exceptions == []
        assert audit.average_adherence is None and audit.hallucinations_detected_count == 0
        # configuration text (skills, prompt, tooling) is not a figure: the figures and labels are checked
        responses += [details.model_dump_json(exclude={"attached_skills", "base_prompt", "tooling"}),
                      audit.model_dump_json()]
    text = "\n".join(responses)
    for literal in OLD_LITERALS:
        assert literal not in text, literal


def test_the_invented_tables_and_fallbacks_are_gone_from_the_route():
    text = open(os.path.join(CC_DIR, "routes", "agent_evals.py"), encoding="utf-8").read()
    for literal in ["customer-portal", "trace-dev-build", "auto_heal_policy", "VPC CIDR allocation",
                    "castor-service", "collection_group", '"active_model":', "gemini-3.7-flash"]:
        assert literal not in text, literal


def test_the_roster_has_no_model_literals(cc):
    for key, meta in cc.ae.AGENT_ROSTER_REGISTRY.items():
        assert "active_model" not in meta, key


# ------------------------------------------------------------------------------------------------ 8: figures
def test_means_windows_and_platform_mean_over_evaluations(cc):
    put_evaluations(cc, evaluation("architect", 0.6, 1.0), evaluation("architect", 1.0, 0.8),
                    evaluation("developer_junior_backend_engineer", 0.4, 0.4))
    overview = cc.ae.get_glass_pane_overview(window=10)
    arch = row(overview, "architect")
    assert arch.average_adherence == 0.8 and arch.average_grounding == 0.9 and arch.total_evals == 2
    # the platform mean is over every evaluation (0.6 + 1.0 + 0.4) / 3, not a mean of the role means
    assert overview.platform_adherence_avg == pytest.approx(0.6667, abs=1e-4)
    assert overview.total_evaluations == 3
    # the developer lead row counts its juniors' evaluations
    assert row(overview, "developer").average_adherence == 0.4 and row(overview, "developer").total_evals == 1
    assert row(overview, "developer_junior_backend_engineer").total_evals == 1
    assert row(overview, "developer_junior_iac_engineer").average_adherence is None
    # window 1: the newest only
    assert row(cc.ae.get_glass_pane_overview(window=1), "architect").average_adherence == 1.0


def test_approval_rate_counts_only_thumbs_up_and_older_reviews_count_for_the_stage_lead(cc):
    put_reviews(cc, review("architect", "THUMBS_UP"), review("architect", "NEEDS_REVISION"),
                review("architect", "THUMBS_DOWN"), review(stage="architect", with_role=False),
                review("architect_critic", "THUMBS_DOWN"), review(None, "THUMBS_UP", stage="discovery"),
                review("qa-reviewer", "THUMBS_UP", stage="qa"), review(stage="developer", with_role=False))
    overview = cc.ae.get_glass_pane_overview(window=0)
    assert row(overview, "architect").approval_rate == 50.0          # 2 of 4 (one older review without a role)
    assert row(overview, "architect_critic").approval_rate == 0.0
    assert row(overview, "qa-reviewer").approval_rate == 100.0
    assert row(overview, "developer").approval_rate == 100.0           # the older developer-stage review
    assert row(overview, "compliance").approval_rate is None
    # the discovery review has no role: not counted anywhere
    assert overview.total_reviews == 7 and overview.approval_rate_pct == pytest.approx(57.1)


def test_trend_values_and_directions(cc):
    put_evaluations(cc, *[evaluation("architect", 0.8, 1.0) for _ in range(5)],
                    *[evaluation("architect", 0.9, 0.9) for _ in range(5)])
    details = cc.ae.get_agent_details("architect", window=5)
    assert details.average_adherence == 0.9 and details.total_builds_evaluated == 5
    assert details.adherence_trend == "+10 points vs the previous 5 evaluations"
    assert details.adherence_trend_direction == "up"
    assert details.grounding_trend == "-10 points vs the previous 5 evaluations"
    assert details.grounding_trend_direction == "down"
    flat = cc.ae.get_agent_details("architect", window=10)
    assert flat.adherence_trend == "not enough data" and flat.adherence_trend_direction is None
    everything = cc.ae.get_agent_details("architect", window=0)
    assert everything.adherence_trend is None and everything.window_label == "All (newest 1,000)"


def test_flat_trend(cc):
    put_evaluations(cc, *[evaluation("architect", 0.9, 0.9) for _ in range(4)])
    details = cc.ae.get_agent_details("architect", window=2)
    assert details.adherence_trend == "+0 points vs the previous 2 evaluations"
    assert details.adherence_trend_direction == "flat"


def test_most_frequent_violation_with_its_count(cc):
    put_evaluations(
        cc,
        evaluation("architect", 0.9, constraint_violations=["no min instances", "public bucket"]),
        evaluation("architect", 0.9, constraint_violations=["public bucket"]),
        evaluation("architect", 0.9, constraint_violations=["ignored"],
                   attributed_violations=[{"violation": "public bucket", "persona": None}]),
    )
    arch = row(cc.ae.get_glass_pane_overview(window=0), "architect")
    assert (arch.flakiest_directive, arch.flakiest_directive_count) == ("public bucket", 3)


@pytest.mark.parametrize("bad", [True, float("nan"), 1.5, -0.1, "0.9", None], ids=["bool", "nan", "over", "under",
                                                                                   "string", "missing"])
def test_unreadable_scores_are_skipped_and_counted(cc, bad):
    put_evaluations(cc, evaluation("architect", 0.5), evaluation("architect", bad))
    overview = cc.ae.get_glass_pane_overview(window=0)
    arch = row(overview, "architect")
    assert arch.average_adherence == 0.5 and arch.total_evals == 1 and arch.unreadable_count == 1
    assert overview.unreadable_count == 1
    assert cc.ae.get_agent_details("architect", window=0).unreadable_count == 1


def test_do_no_harm_scores_at_the_bounds_are_readable(cc):
    put_evaluations(cc, evaluation("architect", 0, 1), evaluation("architect", 1, 0))
    arch = row(cc.ae.get_glass_pane_overview(window=0), "architect")
    assert arch.total_evals == 2 and arch.unreadable_count == 0 and arch.average_adherence == 0.5


def test_repeats_of_one_output_count_once_and_a_new_output_counts_separately(cc):
    put_evaluations(cc, *[evaluation("architect", 0.2, trace="t1", created="c1") for _ in range(4)],
                    evaluation("architect", 0.8, trace="t1", created="c1"))
    arch = row(cc.ae.get_glass_pane_overview(window=0), "architect")
    assert arch.total_evals == 1 and arch.average_adherence == 0.8     # the newest of the five
    put_evaluations(cc, evaluation("architect", 0.4, trace="t1", created="c2"))   # the document was rewritten
    cc.ae._drop_metrics_cache()
    arch = row(cc.ae.get_glass_pane_overview(window=0), "architect")
    assert arch.total_evals == 2 and arch.average_adherence == 0.6


# ------------------------------------------------------------------------------------------------ audit exceptions
def test_audit_exceptions_come_from_log_records_only(cc):
    put_evaluations(
        cc,
        evaluation("architect", 1.0, 1.0),
        evaluation("architect", 0.7, 1.0, summary="Skipped the region rule.", output_chars=9000, judged_chars=8000,
                   output_snippet='{"steps": [1]}'),
        evaluation("architect", 1.0, 0.5, constraint_violations=["invented argument"], workload_id=None,
                   attributed_violations=[{"violation": "invented argument", "persona": "BACKEND_ENGINEER",
                                           "file_path": "infra/workload/main.tf", "severity": None}]),
        evaluation("architect", 0.9, 1.0, summary=""),
    )
    audit = cc.ae.get_agent_audit_exceptions("architect", window=0)
    assert audit.total_builds_evaluated == 4
    assert [e.category for e in audit.adherence_exceptions] == ["ADHERENCE"] * 3
    assert [e.category for e in audit.grounding_exceptions] == ["GROUNDING"]
    newest, violation_only, summarized = audit.adherence_exceptions
    assert newest.deduction_reason == "no reason recorded" and newest.rule_or_directive is None
    assert violation_only.score == 1.0 and violation_only.deduction_reason == "invented argument"
    assert violation_only.file_path == "infra/workload/main.tf" and violation_only.workload_id is None
    assert summarized.deduction_reason == "Skipped the region rule." and summarized.score == 0.7
    assert summarized.snippet_or_diff == '{"steps": [1]}'
    assert (summarized.output_chars, summarized.judged_chars) == (9000, 8000)
    assert summarized.build_id is None and summarized.timestamp.startswith("2026-12-16")
    assert summarized.workload_id == "shop" and summarized.judge_model == "judge-model"
    assert audit.hallucinations_detected_count == 1 and audit.grounding_exceptions[0].score == 0.5
    # no stage-trace document was read for the snippets
    assert cc.db.coll("pipeline_executions") == {}
    assert all(q["path"] in (["agent_evaluations"], ["agent_feedback"]) for q in cc.db.queries)


# ------------------------------------------------------------------------------------------------ 9: the cache
def test_the_cache_is_used_and_dropped_after_evaluate_and_a_review(cc, monkeypatch):
    put_evaluations(cc, evaluation("architect", 0.5))
    assert row(cc.ae.get_glass_pane_overview(window=0), "architect").total_evals == 1
    put_evaluations(cc, evaluation("architect", 0.5))
    assert row(cc.ae.get_glass_pane_overview(window=0), "architect").total_evals == 1   # cached
    reads = len(cc.db.queries)

    # Evaluate drops it
    cc.db.put("pipeline_executions", "tr", {"product_id": "shop"})
    cc.db.put("pipeline_executions", "tr", "stage_traces", "architect", {
        "stage_name": "architect", "rendered_prompt": "You are the lead architect.", "agent_output": '{"steps": []}',
        "created_at": "2026-12-16T01:00:00+00:00"})
    answer = json.dumps({"instruction_adherence_score": 0.5, "grounding_score": 1.0, "tool_efficiency_score": 1.0})
    monkeypatch.setattr(cc.ev, "_call_gemini_inference", lambda prompt, model: answer)
    request = SimpleNamespace(state=SimpleNamespace(user_email="operator@example.com"))
    cc.ae.run_stage_evaluation("tr", "architect", request=request)
    assert row(cc.ae.get_glass_pane_overview(window=0), "architect").total_evals == 3
    assert len(cc.db.queries) == reads + 2

    # a review drops it
    payload = cc.ae.SubmitFeedbackRequest(rating="THUMBS_UP")
    cc.ae.submit_stage_feedback("tr", "architect", payload, request=request)
    assert row(cc.ae.get_glass_pane_overview(window=0), "architect").approval_rate == 100.0


def test_the_cache_is_dropped_when_the_stage_record_write_fails(cc, monkeypatch):
    assert row(cc.ae.get_glass_pane_overview(window=0), "architect").total_evals == 0   # cached: nothing
    cc.db.put("pipeline_executions", "tr", {"product_id": "shop"})
    cc.db.put("pipeline_executions", "tr", "stage_traces", "architect", {
        "stage_name": "architect", "rendered_prompt": "p", "agent_output": "{}", "created_at": "c"})
    answer = json.dumps({"instruction_adherence_score": 0.5, "grounding_score": 1.0, "tool_efficiency_score": 1.0})
    monkeypatch.setattr(cc.ev, "_call_gemini_inference", lambda prompt, model: answer)
    cc.db.fail.add(("set", "pipeline_executions"))
    with pytest.raises(Exception) as ei:
        cc.ae.run_stage_evaluation("tr", "architect",
                                   request=SimpleNamespace(state=SimpleNamespace(user_email="op@example.com")))
    assert http_error(ei)[1]["code"] == "EVAL_TRACE_WRITE_FAILED"
    assert row(cc.ae.get_glass_pane_overview(window=0), "architect").total_evals == 1


def test_a_read_started_before_a_drop_does_not_store(cc, monkeypatch):
    real_newest = cc.ae._newest

    def newest_with_a_concurrent_write(*args):
        out = real_newest(*args)
        cc.ae._drop_metrics_cache()      # an evaluation was logged while this read ran
        return out
    monkeypatch.setattr(cc.ae, "_newest", newest_with_a_concurrent_write)
    cc.ae.get_glass_pane_overview(window=0)
    assert cc.ae._METRICS_CACHE is None
    monkeypatch.setattr(cc.ae, "_newest", real_newest)
    cc.ae.get_glass_pane_overview(window=0)
    assert cc.ae._METRICS_CACHE is not None


def test_the_cache_is_not_shared_with_another_database_client(cc, monkeypatch):
    put_evaluations(cc, evaluation("architect", 0.5))
    assert row(cc.ae.get_glass_pane_overview(window=0), "architect").total_evals == 1
    monkeypatch.setattr(cc.ae, "db", F.FakeDB())
    assert row(cc.ae.get_glass_pane_overview(window=0), "architect").total_evals == 0


# ------------------------------------------------------------------------------------------------ 10: read failure
@pytest.mark.parametrize("failure", ["evaluations", "reviews", "no-db"])
def test_read_failure_is_typed(cc, monkeypatch, failure):
    put_evaluations(cc, evaluation("architect", 0.5))
    if failure == "evaluations":
        cc.db.fail.add(("stream", "agent_evaluations"))
    elif failure == "reviews":
        cc.db.fail.add(("stream", "agent_feedback"))
    else:
        monkeypatch.setattr(cc.ae, "db", None)
    with pytest.raises(Exception) as ei:
        cc.ae.get_glass_pane_overview(window=10)
    status, detail = http_error(ei)
    assert status == 503 and detail["code"] == "METRICS_UNAVAILABLE" and detail["message"]
    details = cc.ae.get_agent_details("architect", window=10)
    assert details.metrics_status.code == "METRICS_UNAVAILABLE"
    assert details.average_adherence is None and details.total_builds_evaluated == 0
    assert details.name == "The Architect" and details.base_prompt == "base prompt" and details.active_model
    audit = cc.ae.get_agent_audit_exceptions("architect", window=10)
    assert audit.metrics_status.code == "METRICS_UNAVAILABLE" and audit.adherence_exceptions == []


# ------------------------------------------------------------------------------------------------ 11: models
def configured(cc, monkeypatch, defaulted=(), **models):
    s = cc.settings
    ps = s.PlatformSettings(models=s.AgentModelSettings(**models))
    if defaulted:
        s._mark_model_defaults(ps.models, list(defaulted), s.ModelDefaultReason.SETTINGS_UNAVAILABLE)
    monkeypatch.setattr(s, "_SETTINGS_CACHE", ps)
    monkeypatch.setattr(s, "_LAST_FETCH_TIME", float("inf"))
    monkeypatch.setattr(s, "_WARNED_MODEL_DEFAULTS", set())
    return ps


def test_every_role_shows_the_model_the_settings_give_it(cc, monkeypatch):
    configured(cc, monkeypatch, architect_model="gemini-3.8-flash", developer_model="gemini-4-hydrogen",
               finops_model="gemini-4-carbon", repair_model="gemini-4-argon")
    overview = cc.ae.get_glass_pane_overview(window=10)
    expected = {
        "architect": ("gemini-3.8-flash", None),
        "architect_critic": ("gemini-3.8-flash", "unless ARCHITECT_CRITIC_MODEL is set on the gateway"),
        "developer": ("gemini-4-hydrogen", "repair: gemini-4-argon"),
        "compliance": ("gemini-3.8-flash", "follows the architect's model"),
        "qa-reviewer": ("gemini-3.8-flash", None),
        "finops": ("gemini-4-carbon", "cost check: no model (Infracost); this model writes budget-breach advice"),
        "gcp-devops": (None, "no model (OpenTofu)"),
        "release-engineer": (None, "no model (Cloud Buildpacks)"),
        "sre": (None, "no model (the error sentinel runs no model; auto-repair is off in this preview)"),
        **{j: ("gemini-4-hydrogen", "repair: gemini-4-argon") for j in JUNIORS},
    }
    for agent_id, (model, note) in expected.items():
        ag = row(overview, agent_id)
        assert (ag.active_model, ag.model_note) == (model, note), agent_id
        details = cc.ae.get_agent_details(agent_id)
        assert (details.active_model, details.model_note) == (model, note), agent_id


def test_without_a_repair_model_there_is_no_repair_note(cc, monkeypatch):
    configured(cc, monkeypatch, developer_model="gemini-4-hydrogen")
    assert row(cc.ae.get_glass_pane_overview(), "developer").model_note is None


def test_settings_fallback_is_named(cc, monkeypatch):
    monkeypatch.setenv("GEMINI_MODEL", "gemini-4-carbon")
    configured(cc, monkeypatch, defaulted=("architect_model", "developer_model", "finops_model"))
    overview = cc.ae.get_glass_pane_overview()
    for agent_id in ("architect", "architect_critic", "compliance", "qa-reviewer", "developer", "finops"):
        assert cc.ae.SETTINGS_FALLBACK_NOTE in (row(overview, agent_id).model_note or ""), agent_id
    assert row(overview, "architect").active_model == "gemini-4-carbon"
    assert row(overview, "gcp-devops").model_note == "no model (OpenTofu)"


def test_evaluation_status_and_directives_applied_per_role(cc):
    overview = cc.ae.get_glass_pane_overview()
    status = {a.agent_id: a.evaluation_status for a in overview.agents}
    assert {k for k, v in status.items() if v == "EVALUABLE"} == {"architect", "developer", *JUNIORS}
    assert {k for k, v in status.items() if v == "NO_RECORDED_OUTPUT"} == {"architect_critic", "compliance",
                                                                           "qa-reviewer", "finops"}
    assert {k for k, v in status.items() if v == "NO_MODEL"} == {"gcp-devops", "release-engineer", "sre"}
    assert {a.agent_id for a in overview.agents if a.directives_applied} == {"architect", "compliance"}


def test_directive_counts_per_role(cc):
    cc.db.put("system_config", "platform_settings",
              {"models": {"custom_directives": {"ARCHITECT_AGENT": ["a", "b"], "SRE_AGENT": ["c"]}}})
    overview = cc.ae.get_glass_pane_overview()
    assert row(overview, "architect").active_directives_count == 2 and row(overview, "sre").active_directives_count == 1
    assert cc.ae.get_agent_details("architect").directives == ["a", "b"]


# ------------------------------------------------------------------------------------------------ 12: rows and links
def test_every_row_links_to_its_agent_page(cc):
    for ag in cc.ae.get_glass_pane_overview().agents:
        details = cc.ae.get_agent_details(ag.agent_id)
        assert details.agent_id == ag.agent_id and details.agent_role == ag.agent_role


@pytest.mark.parametrize("alias,key", [("qa", "qa-reviewer"), ("release", "release-engineer"),
                                       ("devops", "gcp-devops"), ("ARCHITECT_AGENT", "architect"),
                                       ("backend_engineer", "developer_junior_backend_engineer")])
def test_do_no_harm_aliases_still_resolve(cc, alias, key):
    assert cc.ae.get_agent_details(alias).agent_id == key


def test_log_since_is_the_release_that_started_the_log(cc):
    assert cc.ae.get_glass_pane_overview().log_since == "0.9.1-preview.9" == cc.ae.EVAL_LOG_FIRST_RELEASE
    assert cc.ae.get_agent_details("architect").log_since == "0.9.1-preview.9"


# ------------------------------------------------------------------------------------------------ 13: the reads
def test_reads_are_two_ordered_masked_queries_without_filters(cc):
    cc.ae.get_glass_pane_overview()
    by_path = {tuple(q["path"]): q for q in cc.db.queries}
    assert set(by_path) == {("agent_evaluations",), ("agent_feedback",)}
    ev, fb = by_path[("agent_evaluations",)], by_path[("agent_feedback",)]
    assert ev["order"] == ("evaluated_at", "DESCENDING") and ev["limit"] == 1000 and ev["filters"] == []
    assert fb["order"] == ("timestamp", "DESCENDING") and fb["limit"] == 1000 and fb["filters"] == []
    assert "instruction_adherence_score" in ev["mask"] and "rating" in fb["mask"]
    assert "subagent" not in fb["mask"]   # no figure uses it; a free query value is not read back 1,000 times
    with pytest.raises(AssertionError):
        cc.db.collection_group("stage_traces")


# ------------------------------------------------------------------------------------------------ 14: the page
def _template():
    return open(TEMPLATE, encoding="utf-8").read()


@pytest.mark.parametrize("gone", [
    "?? 0.96", "?? 0.99", "?? 96.0", "Zero hallucinated APIs", "Zero flakiness detected",
    "100% Negative constraint compliance", "?? 100) + '% HITL", "|| 'gemini-3.7-flash'", "Gemini 3.7 Flash Auditor",
    "eval_metric?.instruction_adherence_score ?? 1.0", "eval_metric?.grounding_score ?? 1.0",
    "eval_metric?.tool_efficiency_score ?? 1.0", "consensus_status || 'VERIFIED'",
    "|| 'Auto-Patched Invariant Violations'", "|| 'Plan reconciled with 0 cycles'", "Builds Evaluated",
    "'Lifetime'", "evaluated builds", "Last 5 Builds", "All Lifetime", "soundness_score ?? 1.0",
    "ag.agent_role.toLowerCase().replace('_agent', '')", "100% Technically Grounded",
    "Gemini 3.7 Flash LLM-as-a-Judge", "Gemini 3.7 Flash Consolidation Summary",
])
def test_template_fallbacks_and_claims_are_gone(gone):
    assert gone not in _template()


@pytest.mark.parametrize("present", [
    "Evaluations are made by hand with <b>Evaluate</b> on a run's stage; evaluations made before",
    "Last 5 evaluations", "All (newest 1,000)", "glassPaneError", "metrics_status", "openAgentDetails(ag.agent_id)",
    "No evaluations recorded for this agent yet.", "none with ${tab === 'grounding' ? 'grounding' : 'adherence'} below",
    "no stage to review in this release", "Directives are stored but not applied to this agent.",
    "Critic soundness: ", "'not recorded'", "This stage has no recorded agent output to evaluate.",
    "No model answered: the directives were appended as a section, not merged.", "?subagent=${encodeURIComponent",
    "judged the first ",
])
def test_template_new_labels_and_states_are_present(present):
    assert present in _template()


def test_the_glass_pane_loads_on_tab_open_not_awaited_in_init():
    text = _template()
    init = text[text.index("async init() {"):]
    init = init[:init.index("setInterval(")]
    assert "await this.fetchGlassPaneOverview()" not in init
    assert "if (this.activeTab === 'pipeline') this.fetchGlassPaneOverview();" in init
    assert re.search(r"this\.\$watch\('activeTab', \(tab\) => \{ if \(tab === 'pipeline'\) "
                     r"this\.fetchGlassPaneOverview\(\); \}\);", init)


def test_feedback_sends_the_subagent():
    text = _template()
    body = text[text.index("async submitStageFeedback(rating) {"):]
    body = body[:body.index("async promoteStageToSkill()")]
    assert "?subagent=${encodeURIComponent(this.stageEvalSubagent)}" in body
