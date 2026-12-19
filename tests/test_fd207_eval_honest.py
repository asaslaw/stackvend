"""Evaluations are made honestly: Evaluate scores only recorded agent output, a missing, cut-off or invalid model
answer is a typed error that saves nothing (no heuristic score), every evaluation is logged in `agent_evaluations`
with only `eval_metric` set on the stage record, the Evaluate modal never synthesizes an evaluation, the prompt
streamliner says when it only appended the directives, and reviews record the sub-agent and the role they count for.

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
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

TRACE = "trace-1"
ARCH_CREATED = "2026-12-01T00:01:00+00:00"
ARCH_DOC = {
    "trace_id": TRACE,
    "stage_name": "architect",
    "rendered_prompt": "You are the lead architect. Never expose public IPs.",
    "agent_output": json.dumps({"steps": [{"id": "s1", "module": "compute-cloudrun"}]}),
    "created_at": ARCH_CREATED,
    "is_few_shot_candidate": False,
}
GOOD_ANSWER = {
    "instruction_adherence_score": 0.9,
    "grounding_score": 0.8,
    "tool_efficiency_score": 1.0,
    "eval_summary": "Plan follows the rules; one module argument is unverified.",
    "constraint_violations": ["min_instance_count missing"],
    "attributed_violations": [{"persona": "BACKEND_ENGINEER", "file_path": "apps/api/main.py",
                               "violation": "no health endpoint", "severity": "WARNING"}],
}
NO_ANSWER_CAUSES = ["google-genai: ValueError", "vertexai: PROJECT_ID_UNSET"]


def persona_doc(persona="BACKEND_ENGINEER", **extra):
    doc = {
        "trace_id": TRACE,
        "stage_name": "developer",
        "subagent_persona": persona,
        "rendered_prompt": "You are a junior engineer.",
        "agent_output": json.dumps({"files": {"apps/api/main.py": "app = 1"}}, indent=2),
        "created_at": "2026-12-01T00:05:00+00:00",
        "task_id": "task-be-1",
    }
    doc.update(extra)
    return doc


def req(email="operator@example.com"):
    return SimpleNamespace(state=SimpleNamespace(user_email=email))


@pytest.fixture
def cc(monkeypatch):
    """The Control Center's agent-eval routes on an in-memory Firestore, with one run (workload `shop`)."""
    if CC_DIR not in sys.path:
        monkeypatch.syspath_prepend(CC_DIR)
    monkeypatch.setenv("GOOGLE_OAUTH_CLIENT_ID", "test-client-id.apps.example.com")
    import db as cc_db
    monkeypatch.setattr(cc_db, "_db_client", False)
    from routes import agent_evals as ae
    fake = F.FakeDB()
    monkeypatch.setattr(ae, "db", fake)
    ae._drop_metrics_cache()   # the evaluation log is read through the per-instance cache
    monkeypatch.setattr(ae, "_METRICS_CACHE", None)
    ev = sys.modules[ae.evaluate_agent_execution.__module__]
    monkeypatch.setattr(ev, "get_evaluation_model", lambda db_client=None: "judge-model")
    fake.put("pipeline_executions", TRACE, {"trace_id": TRACE, "product_id": "shop",
                                            "started_at": "2026-12-01T00:00:00+00:00"})
    calls = []

    def answer(payload):
        """The model answers `payload` (a dict is sent as JSON, a str as it is)."""
        text = payload if isinstance(payload, str) else json.dumps(payload)

        def call(prompt, model):
            calls.append((prompt, model))
            return text
        monkeypatch.setattr(ev, "_call_gemini_inference", call)

    def no_answer(causes=None):
        def call(prompt, model):
            calls.append((prompt, model))
            raise ev.EvaluatorInferenceFailed(model, causes or NO_ANSWER_CAUSES)
        monkeypatch.setattr(ev, "_call_gemini_inference", call)

    return SimpleNamespace(ae=ae, db=fake, ev=ev, answer=answer, no_answer=no_answer, calls=calls)


def stage_doc(cc, doc_id):
    return cc.db.doc("pipeline_executions", TRACE, "stage_traces", doc_id)


def put_stage(cc, doc_id, data):
    cc.db.put("pipeline_executions", TRACE, "stage_traces", doc_id, dict(data))


def log_records(cc):
    return cc.db.coll("agent_evaluations")


def writes(cc):
    return [op for op in cc.db.ops if op[0] in ("set", "create", "update", "commit")]


def http_error(excinfo):
    return excinfo.value.status_code, excinfo.value.detail


def evaluate(cc, stage="architect", subagent=None, request="default"):
    return cc.ae.run_stage_evaluation(TRACE, stage, subagent=subagent, request=req() if request == "default" else request)


# ------------------------------------------------------------------------------------------------ A1: no score
def test_no_model_answer_is_503_and_nothing_is_written(cc):
    put_stage(cc, "architect", ARCH_DOC)
    cc.no_answer()
    with pytest.raises(Exception) as ei:
        evaluate(cc)
    status, detail = http_error(ei)
    assert status == 503 and detail["code"] == "EVAL_MODEL_UNAVAILABLE"
    assert "vertexai: PROJECT_ID_UNSET" in detail["message"]
    assert writes(cc) == [] and log_records(cc) == {} and stage_doc(cc, "architect") == ARCH_DOC


def test_the_heuristic_score_is_gone():
    for rel in ("shared/agent_evaluator.py", "apps/control-center/routes/agent_evals.py"):
        text = open(os.path.join(REPO_ROOT, rel), encoding="utf-8").read()
        assert "heuristic-fallback" not in text and "deterministic heuristic checks" not in text, rel
        assert "Autonomous evaluation completed." not in text, rel


@pytest.mark.parametrize("raw", [
    "{}",
    json.dumps({**GOOD_ANSWER, "instruction_adherence_score": True}),
    json.dumps({**GOOD_ANSWER, "grounding_score": "0.9"}),
    json.dumps({**GOOD_ANSWER, "tool_efficiency_score": 95}),
    '{"instruction_adherence_score": NaN, "grounding_score": 1.0, "tool_efficiency_score": 1.0}',
    json.dumps({k: v for k, v in GOOD_ANSWER.items() if k != "grounding_score"}),
    json.dumps({**GOOD_ANSWER, "instruction_adherence_score": -0.1}),
    json.dumps([GOOD_ANSWER]),
    json.dumps({**GOOD_ANSWER, "constraint_violations": "not a list"}),
    json.dumps({**GOOD_ANSWER, "attributed_violations": [{"persona": "BACKEND_ENGINEER"}]}),
    json.dumps({**GOOD_ANSWER, "eval_summary": 3}),
    '{"instruction_adherence_score": 1' + "0" * 400 + ', "grounding_score": 1.0, "tool_efficiency_score": 1.0}',
    '{"instruction_adherence_score": -1' + "0" * 400 + ', "grounding_score": 1.0, "tool_efficiency_score": 1.0}',
], ids=["empty", "bool", "string", "95", "nan", "missing-key", "negative", "list", "violations-str",
        "attributed-no-text", "summary-int", "huge-int", "huge-negative-int"])
def test_invalid_model_answer_is_503_answer_invalid_and_nothing_is_written(cc, raw):
    put_stage(cc, "architect", ARCH_DOC)
    cc.answer(raw)
    with pytest.raises(Exception) as ei:
        evaluate(cc)
    status, detail = http_error(ei)
    assert status == 503 and detail["code"] == "EVAL_MODEL_ANSWER_INVALID", detail
    assert writes(cc) == [] and log_records(cc) == {} and stage_doc(cc, "architect") == ARCH_DOC


def test_is_unit_score_never_raises(cc):
    """An int too large for a float is not a score (no OverflowError); 0, 1 and 0.5 are (Do No Harm)."""
    for value in (10 ** 400, -10 ** 400, float("inf"), float("-inf"), float("nan"), True, "0.5", None, 2):
        assert cc.ev.is_unit_score(value) is False, value
    for value in (0, 1, 0.0, 0.5, 1.0):
        assert cc.ev.is_unit_score(value) is True, value


DEEP = "[" * 100_000 + "]" * 100_000   # json.loads raises RecursionError on it


def test_deeply_nested_answer_is_typed_model_unavailable(cc):
    put_stage(cc, "architect", ARCH_DOC)
    cc.answer(DEEP)
    with pytest.raises(Exception) as ei:
        evaluate(cc)
    status, detail = http_error(ei)
    assert status == 503 and detail["code"] == "EVAL_MODEL_UNAVAILABLE" and "RecursionError" in detail["message"]
    assert writes(cc) == []


def test_deeply_nested_streamline_answer_is_typed_appended(cc):
    cc.answer(DEEP)
    res = cc.ev.streamline_agent_prompt("SRE_AGENT", "Base prompt.", ["d1"])
    assert res.method == "APPENDED_NO_MODEL" and res.error_class == "STREAMLINE_MODEL_UNAVAILABLE"
    assert "RecursionError" in res.error_cause


def test_unparseable_answer_is_model_unavailable(cc):
    put_stage(cc, "architect", ARCH_DOC)
    cc.answer("I reviewed the plan and it looks fine.")
    with pytest.raises(Exception) as ei:
        evaluate(cc)
    assert http_error(ei)[0] == 503 and http_error(ei)[1]["code"] == "EVAL_MODEL_UNAVAILABLE"
    assert writes(cc) == []


def test_do_no_harm_boundary_scores_and_missing_summary_are_kept(cc):
    """Negative test of the score check: 0 and 1 (ints) are valid scores; a missing summary stays empty."""
    put_stage(cc, "architect", ARCH_DOC)
    cc.answer({"instruction_adherence_score": 0, "grounding_score": 1, "tool_efficiency_score": 0.5})
    metric = evaluate(cc)
    assert (metric.instruction_adherence_score, metric.grounding_score, metric.tool_efficiency_score) == (0.0, 1.0, 0.5)
    assert metric.eval_summary == "" and metric.eval_judge_model == "judge-model"
    (rec,) = log_records(cc).values()
    assert rec["summary"] == "" and rec["constraint_violations"] == [] and rec["attributed_violations"] == []


# ------------------------------------------------------------------------------------------------ MAX_TOKENS
def cut_off(text='{"instruction_adherence_score": 0.9, "grounding'):
    return SimpleNamespace(candidates=[SimpleNamespace(finish_reason="MAX_TOKENS")], text=text)


def test_cut_off_answer_names_max_tokens_in_the_typed_error(cc, monkeypatch):
    put_stage(cc, "architect", ARCH_DOC)
    monkeypatch.delenv("PROJECT_ID", raising=False)
    monkeypatch.setattr(cc.ev, "_genai_answer", lambda prompt, model: cc.ev._answer_text(cut_off()))
    with pytest.raises(Exception) as ei:
        evaluate(cc)
    status, detail = http_error(ei)
    assert status == 503 and detail["code"] == "EVAL_MODEL_UNAVAILABLE"
    assert "google-genai: MAX_TOKENS" in detail["message"] and "vertexai: PROJECT_ID_UNSET" in detail["message"]
    assert writes(cc) == []


def test_cut_off_answer_is_never_an_answer_even_when_its_text_parses(cc, monkeypatch):
    monkeypatch.delenv("PROJECT_ID", raising=False)
    monkeypatch.setattr(cc.ev, "_genai_answer", lambda prompt, model: cc.ev._answer_text(cut_off(json.dumps(GOOD_ANSWER))))
    with pytest.raises(cc.ev.EvaluationUnavailable) as ei:
        cc.ev.evaluate_agent_execution("architect", "p", "o")
    assert ei.value.code == "EVAL_MODEL_UNAVAILABLE" and "MAX_TOKENS" in ei.value.cause


@pytest.mark.parametrize("finish", ["MAX_TOKENS", SimpleNamespace(value=2, name="MAX_TOKENS"),
                                    SimpleNamespace(value="MAX_TOKENS")], ids=["str", "proto-enum", "str-enum"])
def test_finish_reason_is_read_from_the_typed_field(cc, finish):
    response = SimpleNamespace(candidates=[SimpleNamespace(finish_reason=finish)], text="{}")
    assert cc.ev._finish_reason_name(response) == "MAX_TOKENS"
    with pytest.raises(cc.ev._AttemptFailed) as ei:
        cc.ev._answer_text(response)
    assert ei.value.cause == "MAX_TOKENS"


@pytest.mark.parametrize("response", [
    SimpleNamespace(candidates=[SimpleNamespace(finish_reason="STOP")], text='{"a": 1}'),
    SimpleNamespace(text='{"a": 1}'),                      # the legacy client's answer object without candidates
    SimpleNamespace(candidates=[], text='{"a": 1}'),
], ids=["stop", "no-candidates-attr", "empty-candidates"])
def test_do_no_harm_complete_answers_pass_through(cc, response):
    assert cc.ev._answer_text(response) == '{"a": 1}'


def test_real_sdk_cut_off_response_through_the_inference_call(cc, monkeypatch):
    from unittest.mock import patch
    from google.genai import types
    cut = types.GenerateContentResponse.model_validate({"candidates": [{
        "content": {"role": "model", "parts": [{"text": '{"instruction_adherence_score": 0.9'}]},
        "finish_reason": "MAX_TOKENS"}]})
    done = types.GenerateContentResponse.model_validate({"candidates": [{
        "content": {"role": "model", "parts": [{"text": '{"ok": true}'}]}, "finish_reason": "STOP"}]})
    replies = [cut]

    class Client:
        def __init__(self, *a, **kw):
            self.models = self

        def generate_content(self, **kw):
            return replies[0]

    monkeypatch.delenv("PROJECT_ID", raising=False)
    with patch("google.genai.Client", Client):
        with pytest.raises(cc.ev.EvaluatorInferenceFailed) as ei:
            cc.ev._call_gemini_inference("prompt", "gemini-3.7-flash")
        assert ei.value.causes == ["google-genai: MAX_TOKENS", "vertexai: PROJECT_ID_UNSET"]
        replies[0] = done
        assert cc.ev._call_gemini_inference("prompt", "gemini-3.7-flash") == '{"ok": true}'


def test_inference_keeps_the_genai_then_vertex_order(cc, monkeypatch):
    order = []

    def genai_fails(prompt, model):
        order.append("genai")
        raise ValueError("no key")

    def vertex_answers(prompt, model):
        order.append("vertex")
        return "V"
    monkeypatch.setattr(cc.ev, "_genai_answer", genai_fails)
    monkeypatch.setattr(cc.ev, "_vertex_answer", vertex_answers)
    assert cc.ev._call_gemini_inference("p", "m") == "V" and order == ["genai", "vertex"]

    order.clear()
    monkeypatch.setattr(cc.ev, "_genai_answer", lambda prompt, model: order.append("genai") or "G")
    assert cc.ev._call_gemini_inference("p", "m") == "G" and order == ["genai"]


# ------------------------------------------------------------------------------------------------ A1: streamliner
def test_streamline_without_a_model_is_typed_appended(cc):
    cc.no_answer(["google-genai: MAX_TOKENS", "vertexai: PROJECT_ID_UNSET"])
    res = cc.ev.streamline_agent_prompt("SRE_AGENT", "Base prompt.", ["d1", "d2"])
    assert res.method == "APPENDED_NO_MODEL" and res.error_class == "STREAMLINE_MODEL_UNAVAILABLE"
    assert "MAX_TOKENS" in res.error_cause
    assert res.diff_summary == "No model answered: the directives were appended as a section, not merged."
    assert res.streamlined_prompt == "Base prompt.\n\n### OPERATIONAL DIRECTIVES:\n- d1\n- d2"


@pytest.mark.parametrize("answer", [{"diff_summary": "merged"}, {"streamlined_prompt": "", "diff_summary": "x"},
                                    {"streamlined_prompt": 5}, ["not", "an", "object"]],
                         ids=["missing", "empty", "not-text", "list"])
def test_streamline_answer_without_a_merged_prompt_is_never_merged(cc, answer):
    cc.answer(answer)
    res = cc.ev.streamline_agent_prompt("SRE_AGENT", "Base prompt.", ["d1"])
    assert res.method == "APPENDED_NO_MODEL" and res.error_class == "STREAMLINE_MODEL_ANSWER_INVALID"
    assert res.streamlined_prompt != "Base prompt." and "Consolidated active directives" not in res.diff_summary


def test_streamline_with_a_valid_answer_is_model(cc):
    cc.answer({"streamlined_prompt": "Merged prompt.", "diff_summary": "Merged 1 directive."})
    res = cc.ev.streamline_agent_prompt("SRE_AGENT", "Base prompt.", ["d1"])
    assert tuple(res) == ("Merged prompt.", "Merged 1 directive.", "MODEL", None, None)
    cc.answer({"streamlined_prompt": "Merged prompt."})
    assert cc.ev.streamline_agent_prompt("SRE_AGENT", "Base prompt.", ["d1"]).diff_summary == ""


def test_streamline_route_returns_the_method(cc):
    cc.db.put("system_config", "platform_settings", {"models": {"custom_directives": {"SRE_AGENT": ["d1"]}}})
    cc.no_answer()
    out = cc.ae.trigger_prompt_streamline("SRE_AGENT", request=None)
    assert out.method == "APPENDED_NO_MODEL" and out.error_class == "STREAMLINE_MODEL_UNAVAILABLE"
    assert out.directives_consolidated == ["d1"] and writes(cc) == []


# ------------------------------------------------------------------------------------------------ A2: targets
@pytest.mark.parametrize("subagent", [None, "lead"])
def test_architect_and_lead_evaluate_the_recorded_architect_document(cc, subagent):
    put_stage(cc, "architect", ARCH_DOC)
    cc.answer(GOOD_ANSWER)
    metric = evaluate(cc, "architect", subagent)
    assert metric.instruction_adherence_score == 0.9
    (rec,) = log_records(cc).values()
    assert rec["stage_doc_id"] == "architect" and rec["role_key"] == "architect" and rec["persona"] is None
    assert ARCH_DOC["agent_output"] in cc.calls[0][0]


@pytest.mark.parametrize("stage,subagent", [
    ("architect", "critic"), ("architect", "remediation"), ("compliance", None), ("qa", None), ("finops", None),
    ("discovery", None), ("vending", None), ("gatekeeper", None), ("terraform", None), ("sre", None),
    ("developer", None), ("developer", "lead"), ("developer", "ARCHITECT"), ("compliance", "BACKEND_ENGINEER"),
])
def test_nothing_recorded_is_409_and_no_document_is_created(cc, stage, subagent):
    put_stage(cc, "architect", ARCH_DOC)
    cc.answer(GOOD_ANSWER)
    with pytest.raises(Exception) as ei:
        evaluate(cc, stage, subagent)
    status, detail = http_error(ei)
    assert status == 409 and detail == {"code": "EVAL_NOTHING_RECORDED",
                                        "message": "This stage has no recorded agent output to evaluate."}
    assert writes(cc) == [] and cc.calls == []
    assert set(cc.db.coll("pipeline_executions", TRACE, "stage_traces")) == {"architect"}


@pytest.mark.parametrize("subagent", ["BACKEND_ENGINEER", "backend_engineer", " Backend_Engineer "])
def test_junior_persona_resolves_in_upper_and_lower_case(cc, subagent):
    put_stage(cc, "developer_junior_backend_engineer", persona_doc())
    cc.answer(GOOD_ANSWER)
    evaluate(cc, "developer", subagent)
    (rec,) = log_records(cc).values()
    assert rec["stage_doc_id"] == rec["role_key"] == "developer_junior_backend_engineer"
    assert rec["persona"] == "BACKEND_ENGINEER" and rec["task_id"] == "task-be-1"


def test_genuine_persona_document_renamed_by_an_old_evaluate_still_resolves(cc):
    put_stage(cc, "developer_junior_backend_engineer",
              persona_doc(stage_name="developer_junior_backend_engineer"))
    cc.answer(GOOD_ANSWER)
    evaluate(cc, "developer", "BACKEND_ENGINEER")
    assert len(log_records(cc)) == 1


@pytest.mark.parametrize("doc_id,stage,subagent,data", [
    ("architect", "architect", None, {**ARCH_DOC, "rendered_prompt": "System prompt for stage: architect"}),
    ("architect", "architect", None, {**ARCH_DOC, "agent_output": "Stage architect executed successfully."}),
    ("architect", "architect", None, {**ARCH_DOC, "agent_output": ""}),
    ("architect", "architect", None, {**ARCH_DOC, "stage_name": "architect_junior_lead"}),
    ("architect", "architect", None, {"human_feedback": {"rating": "THUMBS_UP"}, "is_few_shot_candidate": True}),
    ("developer_junior_backend_engineer", "developer", "BACKEND_ENGINEER",
     {"trace_id": TRACE, "stage_name": "developer_junior_backend_engineer",
      "rendered_prompt": "System prompt for stage: developer_junior_backend_engineer", "agent_output": "{}"}),
    ("developer_junior_backend_engineer", "developer", "BACKEND_ENGINEER",
     persona_doc(agent_output="Stage developer_junior_backend_engineer executed successfully.")),
    ("developer_junior_backend_engineer", "developer", "BACKEND_ENGINEER", persona_doc(subagent_persona="IAC_ENGINEER")),
], ids=["standin-architect-prompt", "standin-output", "empty-output", "wrong-stage-name", "feedback-only",
        "standin-persona", "standin-persona-output", "other-persona"])
def test_stand_in_and_feedback_only_documents_are_nothing_recorded(cc, doc_id, stage, subagent, data):
    put_stage(cc, doc_id, data)
    cc.answer(GOOD_ANSWER)
    with pytest.raises(Exception) as ei:
        evaluate(cc, stage, subagent)
    assert http_error(ei)[0] == 409 and writes(cc) == [] and cc.calls == []


# ------------------------------------------------------------------------------------------------ A3: the log
def test_successful_evaluate_writes_one_log_record_and_only_eval_metric(cc):
    long_output = json.dumps({"steps": ["x" * 9000]})
    arch = {**ARCH_DOC, "agent_output": long_output}
    put_stage(cc, "architect", arch)
    cc.answer({**GOOD_ANSWER, "eval_summary": "s" * 2500,
               "constraint_violations": [f"v{i}" + "c" * 400 for i in range(25)],
               "attributed_violations": [{"violation": "a" * 400, "persona": None, "file_path": None}]
               + [{"violation": "a" * 400, "persona": "p" * 400, "file_path": "f" * 400, "severity": "s" * 400}] * 24})
    metric = evaluate(cc)
    (rec,) = log_records(cc).values()
    assert set(rec) == {
        "evaluation_id", "trace_id", "stage_doc_id", "role_key", "persona", "task_id", "output_created_at",
        "evaluated_at", "evaluated_by", "instruction_adherence_score", "grounding_score", "tool_efficiency_score",
        "judge_model", "input_source", "judge", "constraint_violations", "attributed_violations", "summary",
        "output_snippet", "output_chars", "judged_chars", "workload_id"}
    assert rec["trace_id"] == TRACE and rec["output_created_at"] == ARCH_CREATED
    assert rec["evaluated_by"] == "operator@example.com" and rec["judge_model"] == "judge-model"
    assert rec["input_source"] == "RECORDED" and rec["judge"] == "MODEL" and rec["workload_id"] == "shop"
    assert len(rec["summary"]) == 2000
    assert len(rec["constraint_violations"]) == 20 and all(len(v) == 300 for v in rec["constraint_violations"])
    assert len(rec["attributed_violations"]) == 20
    # every text of an attributed violation is cut to 300 (violation, persona, file path, severity)
    first, *rest = rec["attributed_violations"]
    assert len(first["violation"]) == 300 and first["persona"] is None and first["file_path"] is None
    assert all(len(av[k]) == 300 for av in rest for k in ("violation", "persona", "file_path", "severity"))
    assert all(len(av.persona) == 300 for av in metric.attributed_violations[1:])
    assert rec["output_snippet"] == long_output[:400] and rec["output_chars"] == len(long_output)
    assert rec["judged_chars"] == 8000
    assert ARCH_DOC["rendered_prompt"] not in json.dumps(rec)
    # the run is read with a field mask
    assert ((("pipeline_executions", TRACE), ("product_id",))) in cc.db.masked_gets
    # the stage record: only eval_metric changed, naming the log record
    after = stage_doc(cc, "architect")
    assert {k: v for k, v in after.items() if k != "eval_metric"} == arch
    assert after["eval_metric"]["evaluation_id"] == rec["evaluation_id"]
    assert after["eval_metric"]["instruction_adherence_score"] == 0.9
    assert metric.eval_summary == "s" * 2000 and len(metric.constraint_violations) == 20


def test_a_new_evaluation_replaces_the_whole_eval_metric(cc):
    """The stage write is a field-path merge on eval_metric: the map is replaced whole, so no key of an older
    evaluation survives (a merge=True write would keep it in Firestore), and no other field is written."""
    old = {"instruction_adherence_score": 0.1, "grounding_score": 0.1, "tool_efficiency_score": 0.1,
           "eval_judge_model": "judge-model-heuristic-fallback", "stale_key": "from an older evaluation"}
    put_stage(cc, "architect", {**ARCH_DOC, "eval_metric": old})
    cc.answer(GOOD_ANSWER)
    evaluate(cc)
    after = stage_doc(cc, "architect")
    assert "stale_key" not in after["eval_metric"] and after["eval_metric"]["grounding_score"] == 0.8
    assert {k: v for k, v in after.items() if k != "eval_metric"} == ARCH_DOC
    stage_key = ("pipeline_executions", TRACE, "stage_traces", "architect")
    assert [m for key, m in cc.db.set_merges if key == stage_key] == [["eval_metric"]]


def test_fake_field_path_merge_writes_only_the_listed_fields():
    db = F.FakeDB()
    db.put("c", "d", {"keep": 1, "m": {"old": 1}, "other": "x"})
    db.collection("c").document("d").set({"m": {"new": 2}, "other": "ignored"}, merge=["m"])
    assert db.doc("c", "d") == {"keep": 1, "m": {"new": 2}, "other": "x"}
    with pytest.raises(ValueError):
        db.collection("c").document("d").set({"m": {}}, merge=["absent"])


def test_do_no_harm_fake_set_without_a_field_list_is_unchanged():
    db = F.FakeDB()
    db.put("c", "d", {"keep": 1, "m": {"old": 1}})
    db.collection("c").document("d").set({"m": {"new": 2}}, merge=True)
    assert db.doc("c", "d") == {"keep": 1, "m": {"new": 2}}
    db.collection("c").document("d").set({"only": 1})
    assert db.doc("c", "d") == {"only": 1}
    batch = db.batch()
    batch.set(db.collection("c").document("d"), {"b": 2}, merge=True)
    batch.commit()
    assert db.doc("c", "d") == {"only": 1, "b": 2}
    assert [m for _, m in db.set_merges] == [True, False, True]


def test_log_write_failure_is_503_and_nothing_else_is_written(cc):
    put_stage(cc, "architect", ARCH_DOC)
    cc.answer(GOOD_ANSWER)
    cc.db.fail.add(("set", "agent_evaluations"))
    with pytest.raises(Exception) as ei:
        evaluate(cc)
    assert http_error(ei)[0] == 503 and http_error(ei)[1]["code"] == "EVAL_LOG_WRITE_FAILED"
    assert log_records(cc) == {} and stage_doc(cc, "architect") == ARCH_DOC


def test_trace_write_failure_after_the_log_is_503_and_the_log_record_stays(cc):
    put_stage(cc, "architect", ARCH_DOC)
    cc.answer(GOOD_ANSWER)
    cc.db.fail.add(("set", "pipeline_executions"))
    with pytest.raises(Exception) as ei:
        evaluate(cc)
    assert http_error(ei)[0] == 503 and http_error(ei)[1]["code"] == "EVAL_TRACE_WRITE_FAILED"
    assert len(log_records(cc)) == 1 and stage_doc(cc, "architect") == ARCH_DOC
    # the modal shows the logged evaluation (the log is the source)
    cc.db.fail.clear()
    record = cc.ae.get_stage_execution_eval(TRACE, "architect")
    assert record.status == "EVALUATED" and record.eval_metric.grounding_score == 0.8


@pytest.mark.parametrize("request_obj", [None, SimpleNamespace(state=SimpleNamespace()), req(""), req(None)],
                         ids=["no-request", "no-user", "empty", "none"])
def test_no_signed_in_user_is_500_and_nothing_is_evaluated(cc, request_obj):
    put_stage(cc, "architect", ARCH_DOC)
    cc.answer(GOOD_ANSWER)
    with pytest.raises(Exception) as ei:
        evaluate(cc, request=request_obj)
    assert http_error(ei)[0] == 500 and http_error(ei)[1]["code"] == "EVAL_NO_IDENTITY"
    assert writes(cc) == [] and cc.calls == []


def test_no_literal_identities_remain():
    text = open(os.path.join(CC_DIR, "routes", "agent_evals.py"), encoding="utf-8").read()
    assert "admin@example.com" not in text and '"user_email", "admin")' not in text


# ------------------------------------------------------------------------------------------------ A4: the modal
CONSENSUS = {"consensus_status": "CONSENSUS_VERIFIED", "soundness_score": 0.98, "gauntlet_checks": [
    {"invariant_name": "DAG Topology & Cycles", "status": "PASSED"}], "findings": [
    {"category": "SPEC_COVERAGE", "severity": "WARNING", "description": "check buffer size"}]}


def test_critic_answer_keeps_its_data_and_shows_its_own_soundness(cc):
    put_stage(cc, "architect", {**ARCH_DOC, "architect_consensus": CONSENSUS})
    record = cc.ae.get_stage_execution_eval(TRACE, "architect", subagent="critic")
    assert record.stage_name == "architect_critic" and "Red-Team" in record.rendered_prompt
    assert json.loads(record.agent_output) == CONSENSUS
    assert record.eval_metric is None and record.critic_soundness == 0.98
    assert record.status == "NOTHING_RECORDED" and record.created_at == ARCH_CREATED
    assert writes(cc) == []


@pytest.mark.parametrize("consensus", [None, {"consensus_status": "X"}, {"soundness_score": True},
                                       {"soundness_score": 1.5}])
def test_critic_soundness_is_null_when_absent_or_not_a_score(cc, consensus):
    put_stage(cc, "architect", {**ARCH_DOC, **({"architect_consensus": consensus} if consensus else {})})
    record = cc.ae.get_stage_execution_eval(TRACE, "architect", subagent="critic")
    assert record.critic_soundness is None and record.eval_metric is None


def test_missing_stage_record_is_nothing_recorded_never_invented(cc):
    record = cc.ae.get_stage_execution_eval(TRACE, "compliance")
    assert record.status == "NOTHING_RECORDED" and record.created_at is None
    assert record.rendered_prompt == "" and record.agent_output == "" and record.eval_metric is None
    assert "unrecorded historical execution" not in record.model_dump_json()
    with pytest.raises(Exception) as ei:
        cc.ae.get_stage_execution_eval("no-such-trace", "compliance")
    assert http_error(ei)[0] == 404


def test_modal_statuses_from_the_log(cc):
    put_stage(cc, "architect", ARCH_DOC)
    assert cc.ae.get_stage_execution_eval(TRACE, "architect").status == "NOT_EVALUATED"
    cc.answer(GOOD_ANSWER)
    evaluate(cc)
    record = cc.ae.get_stage_execution_eval(TRACE, "architect", subagent="lead")
    assert record.status == "EVALUATED" and record.eval_metric.instruction_adherence_score == 0.9
    assert record.eval_metric.eval_judge_model == "judge-model"
    # an architect re-plan rewrites the record; eval_metric survives the rewrite
    put_stage(cc, "architect", {**stage_doc(cc, "architect"), "agent_output": '{"steps": []}',
                                "created_at": "2026-12-02T00:00:00+00:00"})
    record = cc.ae.get_stage_execution_eval(TRACE, "architect")
    assert record.status == "OUTPUT_CHANGED" and record.eval_metric is None


def test_legacy_evaluation_is_unchecked_and_a_bad_one_unreadable(cc):
    legacy = {"instruction_adherence_score": 0.7, "grounding_score": 1.0, "tool_efficiency_score": 1.0,
              "eval_judge_model": "judge-model-heuristic-fallback", "eval_summary": "old",
              "constraint_violations": [], "attributed_violations": [], "evaluated_at": "2026-11-01T00:00:00+00:00"}
    put_stage(cc, "architect", {**ARCH_DOC, "eval_metric": legacy})
    record = cc.ae.get_stage_execution_eval(TRACE, "architect")
    assert record.status == "LEGACY_UNCHECKED" and record.eval_metric.instruction_adherence_score == 0.7
    for bad in ({**legacy, "instruction_adherence_score": 95}, {**legacy, "grounding_score": True},
                {k: v for k, v in legacy.items() if k != "eval_judge_model"}):
        put_stage(cc, "architect", {**ARCH_DOC, "eval_metric": bad})
        record = cc.ae.get_stage_execution_eval(TRACE, "architect")
        assert record.status == "STORED_UNREADABLE" and record.eval_metric is None


def test_stand_in_record_is_nothing_recorded_in_the_modal(cc):
    put_stage(cc, "architect", {**ARCH_DOC, "rendered_prompt": "System prompt for stage: architect",
                                "eval_metric": {"instruction_adherence_score": 1.0}})
    record = cc.ae.get_stage_execution_eval(TRACE, "architect")
    assert record.status == "NOTHING_RECORDED" and record.eval_metric is None
    # the stand-in texts an older Control Center wrote are not shown as a prompt or an output
    assert record.rendered_prompt == "" and record.agent_output == "" and record.created_at is None


FEEDBACK = {"feedback_id": "fb-1", "trace_id": TRACE, "stage_name": "compliance", "rating": "THUMBS_UP",
            "reviewer_email": "operator@example.com", "timestamp": "2026-12-01T00:00:00+00:00"}


@pytest.mark.parametrize("stage,subagent,doc_id", [
    ("compliance", None, "compliance"), ("qa", None, "qa"), ("developer", None, "developer"),
    ("developer", "BACKEND_ENGINEER", "developer_junior_backend_engineer"),
])
def test_stand_in_texts_of_a_stage_with_nothing_recorded_are_not_shown(cc, stage, subagent, doc_id):
    put_stage(cc, doc_id, {"trace_id": TRACE, "stage_name": doc_id,
                           "rendered_prompt": f"System prompt for stage: {doc_id}",
                           "agent_output": "Run summary: 3 services deployed.", "created_at": ARCH_CREATED,
                           "human_feedback": FEEDBACK, "is_few_shot_candidate": True})
    record = cc.ae.get_stage_execution_eval(TRACE, stage, subagent=subagent)
    assert record.status == "NOTHING_RECORDED" and record.stage_name == doc_id
    assert record.rendered_prompt == "" and record.agent_output == "" and record.created_at is None
    assert record.human_feedback.feedback_id == "fb-1" and record.is_few_shot_candidate is True
    assert writes(cc) == []


@pytest.mark.parametrize("stage,subagent,doc_id,data", [
    ("architect", None, "architect", ARCH_DOC),
    ("developer", "BACKEND_ENGINEER", "developer_junior_backend_engineer", persona_doc()),
], ids=["architect", "persona"])
def test_do_no_harm_recorded_output_is_still_shown(cc, stage, subagent, doc_id, data):
    put_stage(cc, doc_id, data)
    record = cc.ae.get_stage_execution_eval(TRACE, stage, subagent=subagent)
    assert record.status == "NOT_EVALUATED" and record.metrics_status is None
    assert record.rendered_prompt == data["rendered_prompt"] and record.agent_output == data["agent_output"]
    assert record.created_at == data["created_at"]


def test_modal_shows_the_evaluation_the_stage_record_names_over_a_stale_cache(cc, monkeypatch):
    """Another instance's cached log (up to a minute old) holds only the first evaluation; the stage record names the
    second, which is read by id and shown."""
    put_stage(cc, "architect", ARCH_DOC)
    cc.answer(GOOD_ANSWER)
    evaluate(cc)
    assert cc.ae.get_stage_execution_eval(TRACE, "architect").eval_metric.grounding_score == 0.8   # cache warm
    monkeypatch.setattr(cc.ae, "_drop_metrics_cache", lambda: None)   # the new evaluation is made elsewhere
    cc.answer({**GOOD_ANSWER, "grounding_score": 0.4})
    evaluate(cc)
    newest = stage_doc(cc, "architect")["eval_metric"]["evaluation_id"]
    record = cc.ae.get_stage_execution_eval(TRACE, "architect")
    assert record.status == "EVALUATED" and record.eval_metric.grounding_score == 0.4
    # it came from the read by id: when that read fails, the evaluation part is unavailable (typed), not the older one
    cc.db.fail.add(("get", ("agent_evaluations", newest)))
    record = cc.ae.get_stage_execution_eval(TRACE, "architect")
    assert record.status == "EVALUATION_UNREADABLE" and record.eval_metric is None
    assert record.metrics_status.code == "METRICS_UNAVAILABLE"
    assert record.agent_output == ARCH_DOC["agent_output"]


def test_modal_does_not_read_by_id_what_the_newest_records_hold(cc, monkeypatch):
    put_stage(cc, "architect", ARCH_DOC)
    cc.answer(GOOD_ANSWER)
    evaluate(cc)
    # (The fake's query reads each document through its get, so a get failure cannot stand in for "no read by id".)
    monkeypatch.setattr(cc.ae, "_logged_by_id", lambda *a, **kw: pytest.fail("read by id although the newest hold it"))
    assert cc.ae.get_stage_execution_eval(TRACE, "architect").status == "EVALUATED"


def test_a_named_record_of_another_stage_is_not_shown(cc):
    put_stage(cc, "developer_junior_backend_engineer", persona_doc())
    cc.answer(GOOD_ANSWER)
    evaluate(cc, "developer", "BACKEND_ENGINEER")
    foreign = stage_doc(cc, "developer_junior_backend_engineer")["eval_metric"]
    put_stage(cc, "architect", {**ARCH_DOC, "eval_metric": foreign})
    record = cc.ae.get_stage_execution_eval(TRACE, "architect")
    assert record.status == "STORED_UNREADABLE" and record.eval_metric is None


def test_a_named_record_missing_from_the_log_is_unreadable_never_legacy(cc):
    put_stage(cc, "architect", ARCH_DOC)
    cc.answer(GOOD_ANSWER)
    evaluate(cc)
    del cc.db.docs[("agent_evaluations", stage_doc(cc, "architect")["eval_metric"]["evaluation_id"])]
    cc.ae._drop_metrics_cache()
    record = cc.ae.get_stage_execution_eval(TRACE, "architect")
    assert record.status == "STORED_UNREADABLE" and record.eval_metric is None


def test_modal_reads_an_older_logged_evaluation_by_its_id(cc, monkeypatch):
    put_stage(cc, "architect", ARCH_DOC)
    put_stage(cc, "developer_junior_backend_engineer", persona_doc())
    cc.answer(GOOD_ANSWER)
    evaluate(cc)
    evaluate(cc, "developer", "BACKEND_ENGINEER")
    monkeypatch.setattr(cc.ae, "EVAL_LOG_READ", 1)   # only the newest (the persona's) record is read
    assert cc.ae.get_stage_execution_eval(TRACE, "architect").status == "EVALUATED"


def test_modal_log_read_failure_still_shows_the_prompt_and_output(cc):
    """A log read failure marks only the evaluation part unavailable (typed metrics_status); the recorded prompt and
    output are shown."""
    put_stage(cc, "architect", ARCH_DOC)
    cc.db.fail.add(("stream", "agent_evaluations"))
    record = cc.ae.get_stage_execution_eval(TRACE, "architect")
    assert record.status == "EVALUATION_UNREADABLE" and record.eval_metric is None
    assert record.metrics_status.code == "METRICS_UNAVAILABLE" and record.metrics_status.message
    assert record.rendered_prompt == ARCH_DOC["rendered_prompt"] and record.agent_output == ARCH_DOC["agent_output"]
    assert writes(cc) == []


def test_evaluate_window_names_an_unreadable_log():
    text = open(os.path.join(CC_DIR, "templates", "dashboard.html"), encoding="utf-8").read()
    assert "EVALUATION_UNREADABLE: 'The evaluation log could not be read; the evaluation is not shown.'" in text
    assert 'x-show="stageEvalModalData?.metrics_status"' in text


# ------------------------------------------------------------------------------------------------ A5: reviews
def review(cc, stage, subagent=None, rating="THUMBS_UP", request="default"):
    payload = cc.ae.SubmitFeedbackRequest(rating=rating, feedback_text="note", tags=["t"])
    return cc.ae.submit_stage_feedback(TRACE, stage, payload, subagent=subagent,
                                       request=req() if request == "default" else request)


@pytest.mark.parametrize("stage,subagent,role", [
    ("architect", None, "architect"), ("architect", "lead", "architect"), ("architect", "critic", "architect_critic"),
    ("developer", "BACKEND_ENGINEER", "developer_junior_backend_engineer"),
    ("developer", "database_engineer", "developer_junior_database_engineer"), ("developer", None, "developer"),
    ("compliance", None, "compliance"), ("qa", None, "qa-reviewer"), ("finops", None, "finops"),
    ("terraform", None, "gcp-devops"), ("sre", None, "sre"), ("discovery", None, None), ("vending", None, None),
    ("gatekeeper", None, None), ("compliance", "x", None), ("architect", "remediation", None),
    ("developer", "lead", None),
])
def test_review_stores_the_subagent_and_the_role_it_counts_for(cc, stage, subagent, role):
    rec = review(cc, stage, subagent)
    assert rec.role_key == role and rec.subagent == subagent and rec.reviewer_email == "operator@example.com"
    (stored,) = cc.db.coll("agent_feedback").values()
    assert stored["role_key"] == role and stored["subagent"] == subagent and stored["stage_name"] == stage
    # a full uuid4: the review log of record never reuses an id (no 32-bit ids)
    assert re.fullmatch(r"fb-[0-9a-f]{32}", rec.feedback_id) and stored["feedback_id"] == rec.feedback_id


def test_critic_and_lead_reviews_do_not_overwrite_each_other(cc):
    put_stage(cc, "architect", ARCH_DOC)
    lead = review(cc, "architect", "lead", "THUMBS_UP")
    review(cc, "architect", "critic", "THUMBS_DOWN")
    assert stage_doc(cc, "architect")["human_feedback"]["feedback_id"] == lead.feedback_id
    assert sorted(r["role_key"] for r in cc.db.coll("agent_feedback").values()) == ["architect", "architect_critic"]


def test_review_on_a_stage_with_nothing_recorded_writes_only_the_review_log(cc):
    review(cc, "compliance")
    assert cc.db.coll("pipeline_executions", TRACE, "stage_traces") == {}
    assert [op[1][0] for op in writes(cc)] == ["agent_feedback"]


def test_review_on_a_recorded_persona_marks_that_document(cc):
    put_stage(cc, "developer_junior_backend_engineer", persona_doc())
    rec = review(cc, "developer", "backend_engineer")
    doc = stage_doc(cc, "developer_junior_backend_engineer")
    assert doc["human_feedback"]["feedback_id"] == rec.feedback_id and doc["is_few_shot_candidate"] is True


def test_review_log_failure_is_503(cc):
    cc.db.fail.add(("set", "agent_feedback"))
    with pytest.raises(Exception) as ei:
        review(cc, "compliance")
    assert http_error(ei)[0] == 503 and http_error(ei)[1]["code"] == "FEEDBACK_LOG_WRITE_FAILED"


def test_review_without_a_signed_in_user_is_500(cc):
    with pytest.raises(Exception) as ei:
        review(cc, "compliance", request=None)
    assert http_error(ei)[0] == 500 and http_error(ei)[1]["code"] == "FEEDBACK_NO_IDENTITY"
    assert writes(cc) == []


def test_promote_without_a_signed_in_user_is_500(cc):
    put_stage(cc, "architect", ARCH_DOC)
    with pytest.raises(Exception) as ei:
        cc.ae.promote_stage_to_few_shot_skill(TRACE, "architect", request=None)
    assert http_error(ei)[0] == 500 and http_error(ei)[1]["code"] == "PROMOTE_NO_IDENTITY"
    assert writes(cc) == []
