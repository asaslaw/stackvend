"""A swarm junior succeeds only with every file it was asked for, and a cut-off answer is never used.

The last answer decides when it finished: without a required file it is SWARM.JUNIOR_FILES_MISSING, as invalid JSON it
is JSON.OUTPUT_INVALID (both CODE_DEFECT). An answer cut off at its output limit is asked again (the next model; the
typed-infrastructure junior once more on the same model with a raised limit), and when no usable answer follows the
stage stops with the shared cut-off error. One task's typed stop is never hidden by another task's untyped error. A
lead that gives the typed-infrastructure task another file is asked again; a plan kept with one lets that junior, and
only it, leave only that file out, and the run says so. A junior that finishes normally is unchanged. An answer ended
by another finish reason (SAFETY, for example) keeps the handling it had and is not pinned here. Hermetic: scripted
fake genai clients, a recording fake record store, no network.
"""
import hermetic_guard  # noqa: F401  (must stay the first import: tests/hermetic_guard.py)

import asyncio
import copy
import importlib
import json
import os
import sys
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

TESTS = os.path.dirname(os.path.abspath(__file__))
GATEWAY = os.path.join(os.path.dirname(TESTS), "apps", "orchestrator-gateway")
for _p in (GATEWAY, TESTS):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import ti5_trunc_capture as cap  # noqa: E402
from developer_agent import swarm_dispatcher as sd  # noqa: E402
from developer_agent.llm_transport import (CallPurpose, LlmFallbackExhausted,  # noqa: E402
                                           LlmStageBudgetExhausted)
from developer_agent.platform_owned_paths import is_platform_owned  # noqa: E402
from developer_agent.swarm_schemas import (JuniorPersona, JuniorTaskAssignment,  # noqa: E402
                                           LeadDeveloperDecompositionPlan, PoisonedContractEscalationError,
                                           SwarmExecutionMode)
from gate_errors import StageDeadlineExceededError  # noqa: E402
from llm_cutoff import ModelOutputTruncatedError  # noqa: E402
from platform_settings_defaults import default_platform_settings  # noqa: F401,E402  (autouse)
from shared.diagnostics import ErrorClass, StageError  # noqa: E402

NEON, HYDROGEN, CARBON, FLASH = "gemini-4-neon", "gemini-4-hydrogen", "gemini-4-carbon", "gemini-3.8-flash"
CHAIN = [NEON, HYDROGEN, CARBON, FLASH]
APP = "apps/shop/main.py"
INTENT = cap.INTENT_PATH
PARTIAL = '{"files": {"apps/shop/main.py": "x'
MISSING = "SWARM.JUNIOR_FILES_MISSING"
LEVELS = {"architect": "LOW", "developer": "MEDIUM", "repair": "LOW", "auxiliary": "LOW"}


class Unavailable(Exception):
    """A typed transient provider status."""
    code = 503


def files(*paths, content="x = 1\n"):
    return json.dumps({"files": {p: content for p in paths}})


def stop(text):
    return cap.response(text, "STOP", 100, 50)


def cut(text="", thoughts=32_000, answer=0):
    return cap.response(text, "MAX_TOKENS", thoughts, answer)


class Genai:
    """Answers call after call from a list (the last one again and again), or from a function of (model, contents)."""

    def __init__(self, answers):
        self.answers, self.calls, self.models = answers, [], self

    def generate_content(self, *, model, contents, config):
        self.calls.append({"model": model, "contents": contents, "config": config})
        if callable(self.answers):
            answer = self.answers(model, contents)
        else:
            answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(answer, BaseException):
            raise answer
        return answer

    @property
    def asked(self):
        return [c["model"] for c in self.calls]

    @property
    def caps(self):
        return [c["config"].max_output_tokens for c in self.calls]


def task_for(*paths, persona="BACKEND_ENGINEER", task_id="task-1"):
    return JuniorTaskAssignment(task_id=task_id, persona=JuniorPersona(persona), wave=1, assigned_files=list(paths),
                                task_objective="build it")


def plan_of(*tasks):
    return LeadDeveloperDecompositionPlan(execution_mode=SwarmExecutionMode.STANDARD_SWARM, tasks=list(tasks))


@pytest.fixture(autouse=True)
def _offline():
    with patch("developer_agent.swarm_dispatcher.resolve_junior_prompt", return_value="JUNIOR PROMPT"), \
            patch("asyncio.sleep", new_callable=AsyncMock):
        yield


def use_settings(monkeypatch, **models):
    settings = importlib.import_module("shared.settings")
    monkeypatch.setattr(settings, "_SETTINGS_CACHE", settings.platform_settings_from_stored({"models": models}))


def run(answers, *paths, persona="BACKEND_ENGINEER", intent=False, cascade=CHAIN):
    """(result or the raised exception, the fake client, the dispatcher) of one junior task."""
    fake = Genai(answers)
    d = sd.SwarmDispatcher(genai_client=fake, model_name=cascade[0])
    if intent:
        d.iac_intent = cap.intent_run()
    task = task_for(*(paths or (INTENT if persona == "IAC_ENGINEER" else APP,)), persona=persona)
    with patch("developer_agent.swarm_dispatcher.get_model_cascade_for_agent", return_value=list(cascade)):
        try:
            return asyncio.run(d.invoke_junior_worker(task, plan_of(task), {}, cascade[0], trace_id="tr-1")), fake, d
        except Exception as e:  # noqa: BLE001 - the end is what the tests assert
            return e, fake, d


def assert_cut_off_end(end, n):
    assert isinstance(end, ModelOutputTruncatedError), repr(end)
    body = end.to_body()
    assert (end.http_status, body["error_class"], body["reason"], body["stage"]) == (
        502, "GATE_UNAVAILABLE", "MODEL_OUTPUT_TRUNCATED", "developer")
    assert body["details"]["site"] == "swarm_junior" and body["details"]["trace_id"] == "tr-1"
    attempts = body["details"]["attempts"]
    assert len(attempts) == n and all(a["task_id"] == "task-1" and a["persona"] for a in attempts)
    return attempts


def assert_files_missing(end, missing, unexpected=()):
    assert isinstance(end, StageError) and end.error_class is ErrorClass.CODE_DEFECT, repr(end)
    [diag] = end.report.diagnostics
    assert diag.code == MISSING and diag.file == "<junior:task-1>"
    assert json.loads(diag.detail) == {"missing": list(missing), "unexpected": list(unexpected)}
    return diag


# ------------------------------------------------------------------------------------------------ cut-off answers
@pytest.mark.parametrize("intent", [False, True], ids=["intent-off", "intent-on"])
@pytest.mark.parametrize("texts", [[""], [PARTIAL], ["", PARTIAL, "", PARTIAL], [files(APP)]],
                         ids=["empty", "partial", "mix", "complete"])
def test_an_ordinary_junior_cut_off_every_time_walks_the_cascade_and_ends_as_the_cut_off(intent, texts):
    end, fake, d = run([cut(t) for t in texts], intent=intent)
    attempts = assert_cut_off_end(end, 4)
    assert fake.asked == CHAIN and fake.caps == [32_768, 32_768, 32_768, 65_536]   # each model's own bound
    first = fake.calls[0]["contents"]
    assert [c["contents"] for c in fake.calls[1:]] == [first + sd.TRUNCATION_REASK] * 3   # replaced, never stacked
    assert [(a["model"], a["outcome"], a["cap_sent"], a["thoughts_tokens"], a["answer_tokens"]) for a in attempts] == [
        (NEON, "TRUNCATED", 32_768, 32_000, 0), (HYDROGEN, "TRUNCATED", 32_768, 32_000, 0),
        (CARBON, "TRUNCATED", 32_768, 32_000, 0), (FLASH, "TRUNCATED", 65_536, 32_000, 0)]
    assert [r["code"] for r in d.junior_reasks] == ["JSON.OUTPUT_TRUNCATED"] * 3
    assert [c["ok"] for c in d.envelope_checks] == [False] * 4


@pytest.mark.parametrize("text", ["", PARTIAL], ids=["empty", "partial"])
def test_the_typed_infrastructure_junior_is_asked_once_more_on_the_same_model(text):
    end, fake, d = run([cut(text)], persona="IAC_ENGINEER", intent=True)
    assert_cut_off_end(end, 2)
    assert fake.asked == [NEON, NEON] and fake.caps[1] == 32_768
    [r] = d.junior_reasks
    assert r["max_output_tokens"] == 32_768 and "cap_hit" not in r


def test_the_last_model_is_asked_again_when_the_cascade_is_shorter():
    end, fake, _d = run([cut()], cascade=[NEON, HYDROGEN])
    assert_cut_off_end(end, 4)
    assert fake.asked == [NEON, HYDROGEN, HYDROGEN, HYDROGEN]


def test_cut_off_once_then_a_complete_answer_is_used_and_says_why_another_model_wrote_it():
    res, fake, d = run([cut(PARTIAL), stop(files(APP))])
    assert res.status == "SUCCEEDED" and res.files == {APP: "x = 1\n"}
    assert fake.asked == [NEON, HYDROGEN] and (res.model, res.model_fallback_reason) == (HYDROGEN, "TRUNCATED")
    [r] = d.junior_reasks
    assert (r["kind"], r["code"], r["attempt"], r["model"], r["cap_hit"]) == (
        "junior_reask", "JSON.OUTPUT_TRUNCATED", 1, NEON, 32_768)
    assert [c["ok"] for c in d.envelope_checks] == [False, True]


# ------------------------------------------------------------------------------------------------ the last answer decides
def test_files_missing_from_every_finished_answer_is_typed_and_never_escalated():
    end, fake, d = run([stop(files(APP))], APP, "apps/shop/models.py")
    diag = assert_files_missing(end, ["apps/shop/models.py"])
    assert fake.asked == CHAIN and "after 4 attempts: apps/shop/models.py" in diag.message
    assert diag.message.count("(finish reason STOP)") == 4 and all(m in diag.message for m in CHAIN)
    assert [(r["code"], r["files"], r["error"]) for r in d.junior_reasks] == [
        (MISSING, ["apps/shop/models.py"], "1 assigned file(s) missing; finish reason STOP")] * 3
    assert fake.calls[1]["contents"] == fake.calls[0]["contents"] + (
        "\n\nERROR: You omitted the following required files: ['apps/shop/models.py']. Generate ALL assigned files.")


@pytest.mark.parametrize("text", ["", "{}", '{"files": "x"}'])
def test_a_finished_answer_without_files_is_never_called_a_cut_off(text):
    end, fake, _d = run([stop(text)])
    assert_files_missing(end, [APP])
    assert len(fake.calls) == 4


def test_the_typed_infrastructure_junior_must_return_its_file_too():
    end, _fake, _d = run([stop('{"files": {}}')], persona="IAC_ENGINEER", intent=True)
    assert_files_missing(end, [INTENT])


def test_after_cut_offs_a_finished_answer_without_its_file_is_files_missing():
    end, _fake, _d = run([cut(), cut(), cut(), stop("{}")])
    diag = assert_files_missing(end, [APP])
    assert diag.message.count("TRUNCATED (finish reason MAX_TOKENS)") == 3


def test_after_cut_offs_a_finished_invalid_answer_is_invalid_json():
    end, _fake, _d = run([cut(), cut(), cut(), stop("not json")])
    assert isinstance(end, StageError) and [x.code for x in end.report.diagnostics] == ["JSON.OUTPUT_INVALID"]
    assert "on 1 of 4 attempts (the others: 3 cut off at the output token cap); last parser error: " in (
        end.report.diagnostics[0].message)


# One letter per attempt: C cut off, M finished without the file, I finished as invalid JSON, B an unclassified call
# error, X every model of the attempt unavailable (nothing can follow it).
CUT_END, INVALID_END, ESCALATES = "MODEL_OUTPUT_TRUNCATED", "JSON.OUTPUT_INVALID", "PoisonedContractEscalationError"
NO_ANSWER = "LLM_FALLBACK_EXHAUSTED"
MIXES = {
    # with a cut-off, the last answer decides when it finished; a failed call is no answer
    "CMII": (INVALID_END, "on 2 of 4 attempts (the others: 1 cut off at the output token cap; 1 without every "
                          "assigned file)"),
    "CBII": (INVALID_END, "on 2 of 4 attempts (the others: 1 cut off at the output token cap; 1 ended by a call "
                          "error)"),
    "MCII": (INVALID_END, "on 2 of 4 attempts"), "CICI": (INVALID_END, "on 2 of 4 attempts"),
    "BMCI": (INVALID_END, "on 1 of 4 attempts"), "CMIB": (INVALID_END, "on 1 of 4 attempts"),
    "CIBB": (INVALID_END, "on 1 of 4 attempts"), "CIX": (INVALID_END, "on 1 of 3 attempts"),
    "CIIM": (MISSING, "after 4 attempts"), "CIMB": (MISSING, "after 4 attempts"), "CMX": (MISSING, "after 3 attempts"),
    # with a cut-off as the last answer, or as the only one
    "IIIC": (CUT_END, ""), "MIMC": (CUT_END, ""), "ICBB": (CUT_END, ""), "MCX": (CUT_END, ""), "CBBB": (CUT_END, ""),
    # without a cut-off: only a last answer without its file, or four invalid answers, are typed (as before)
    "IIII": (INVALID_END, "on all 4 attempts; last parser error: "), "BIIM": (MISSING, "after 4 attempts"),
    "MIII": (ESCALATES, ""), "BIII": (ESCALATES, ""), "MMMB": (ESCALATES, ""), "IX": (NO_ANSWER, ""),
}


@pytest.mark.parametrize("mix", list(MIXES))
def test_the_last_answer_decides_over_every_mix(mix):
    answers = {"C": cut(), "M": stop("{}"), "I": stop("not json"), "B": RuntimeError("boom MARKER-43"),
               "X": Unavailable("503 MARKER-43")}
    end, _fake, _d = run([answers[letter] for letter in mix])
    code, says = MIXES[mix]
    assert sd._failure_code(end) == code, repr(end)
    if isinstance(end, StageError):
        [diag] = end.report.diagnostics
        assert end.error_class is ErrorClass.CODE_DEFECT and says in diag.message and "MARKER-43" not in diag.message
    elif code == CUT_END:
        assert_cut_off_end(end, len(mix))


def test_a_misspelled_path_is_reported_and_never_normalized():
    end, _fake, _d = run([stop(files("./" + APP))])
    assert_files_missing(end, [APP], unexpected=["./" + APP])


# ------------------------------------------------------------------------------------------------ no answer at all
def test_cut_offs_then_an_unclassified_error_is_the_cut_off_end():
    end, _fake, _d = run([cut(), cut(), cut(), RuntimeError("boom MARKER-41")])
    attempts = assert_cut_off_end(end, 4)
    assert attempts[3] == {"model": FLASH, "outcome": "TRANSPORT", "finish_reason": None,
                           "error_type": "RuntimeError", "task_id": "task-1", "persona": "BACKEND_ENGINEER"}
    assert "MARKER-41" not in json.dumps(end.to_body())


def test_cut_offs_then_a_walk_that_no_model_answers_is_the_cut_off_end():
    end, _fake, _d = run([cut(), cut(), cut(), Unavailable("503 MARKER-42")])
    attempts = assert_cut_off_end(end, 4)
    assert isinstance(end.__cause__, LlmFallbackExhausted)
    assert [a["outcome"] for a in attempts] == ["TRUNCATED"] * 3 + ["TRANSPORT"]
    assert attempts[3]["model"] == FLASH and set(attempts[3]["walk"]) == {"TRANSIENT_503"}
    assert "MARKER-42" not in json.dumps(end.to_body())


def test_a_walk_that_no_model_answers_is_unchanged_without_a_cut_off():
    end, _fake, _d = run([Unavailable("503")])
    assert type(end) is LlmFallbackExhausted
    assert (end.error_class, end.reason) == ("LLM_UNAVAILABLE", "LLM_FALLBACK_EXHAUSTED")


def test_the_stage_budget_end_is_unchanged_even_after_a_cut_off():
    d = sd.SwarmDispatcher(genai_client=MagicMock(), model_name=NEON)
    budget = LlmStageBudgetExhausted("developer", CallPurpose.JUNIOR, [])
    truncated = sd.JuniorOutputTruncated(32_768, 32_768, settings_limit=65_536,
                                         record={"model": NEON, "outcome": "TRUNCATED"})
    task = task_for(APP)
    with patch("developer_agent.swarm_dispatcher.get_model_cascade_for_agent", return_value=CHAIN), \
            patch.object(d, "_call_gemini_with_backoff", AsyncMock(side_effect=[truncated, budget])), \
            pytest.raises(LlmStageBudgetExhausted) as ei:
        asyncio.run(d.invoke_junior_worker(task, plan_of(task), {}, NEON))
    assert ei.value is budget


def test_failures_without_a_cut_off_still_escalate():
    end, _fake, _d = run([stop("not json"), RuntimeError("boom")])
    assert isinstance(end, PoisonedContractEscalationError)


# ------------------------------------------------------------------------------------------------ platform-owned files
def test_a_file_the_platform_writes_itself_is_not_required():
    res, fake, d = run([stop(files("Procfile"))], "Procfile", "cloudbuild.yaml", ".github/workflows/ci.yml",
                       "infra/workload/topology.json", persona="DEVOPS_ENGINEER")
    assert res.status == "SUCCEEDED" and len(fake.calls) == 1 and d.junior_reasks == []
    assert '"cloudbuild.yaml"' in fake.calls[0]["contents"]          # the prompt still lists every assigned file
    end, _fake, _d = run([stop(files("Procfile"))], "Procfile", "requirements.txt", "cloudbuild.yaml",
                         persona="DEVOPS_ENGINEER")
    assert_files_missing(end, ["requirements.txt"])


def test_the_platform_owned_paths_are_exact():
    tree = ["cloudbuild.yaml", "apps/shop/cloudbuild.yaml", ".github/workflows/a.yml", ".github/workflows-x/b.yml",
            ".github/CODEOWNERS", "infra/workload/topology.json", "infra/workload/main.tf", "topology.json", APP]
    assert [p for p in tree if is_platform_owned(p)] == ["cloudbuild.yaml", ".github/workflows/a.yml",
                                                         "infra/workload/topology.json"]


# ------------------------------------------------------------------------------------------------ what can help
def facts(end):
    return [(a["model"], a["cap_sent"], a["thinking_level"], a["limit_raises_cap"])
            for a in end.details["attempts"] if a["outcome"] == "TRUNCATED"]


def test_the_remedy_facts_of_an_ordinary_junior(monkeypatch):
    end, _fake, _d = run([cut()])   # the token limit is at its maximum: never proposed
    assert facts(end) == [(NEON, 32_768, "MEDIUM", False), (HYDROGEN, 32_768, "MEDIUM", False),
                          (CARBON, 32_768, "MEDIUM", False), (FLASH, 65_536, None, False)]
    assert str(end).endswith("no setting can help (the model's own output limit)")
    use_settings(monkeypatch, developer_max_output_tokens=20_000)
    end, _fake, _d = run([cut()], cascade=[FLASH])
    assert facts(end) == [(FLASH, 20_000, None, True)] * 4
    assert str(end).endswith("raise Developer Token Limit (Override)")


@pytest.mark.parametrize("limit,expected", [
    (65_536, [(16_384, False), (32_768, False)]),    # the intent limit binds, and the token limit is at its maximum
    (20_000, [(16_384, False), (20_000, True)]),     # the raised limit follows the token limit
    (16_384, [(16_384, False), (16_384, True)]),     # a tie on the first call: one more token would change nothing
    (8_192, [(8_192, True), (8_192, True)]),
])
def test_the_remedy_facts_of_the_typed_infrastructure_junior(monkeypatch, limit, expected):
    use_settings(monkeypatch, developer_max_output_tokens=limit)
    end, fake, _d = run([cut()], persona="IAC_ENGINEER", intent=True, cascade=[FLASH])
    assert fake.caps == [c for c, _r in expected]
    assert facts(end) == [(FLASH, c, None, r) for c, r in expected]


def test_losing_the_remedy_facts_never_loses_the_cut_off(monkeypatch):
    monkeypatch.setattr(sd, "_limit_max", MagicMock(side_effect=KeyError("gone")))
    end, _fake, _d = run([cut()])
    assert [a["outcome"] for a in assert_cut_off_end(end, 4)] == ["TRUNCATED"] * 4


def test_a_re_ask_that_falls_back_to_another_model_is_sized_for_that_model(monkeypatch):
    use_settings(monkeypatch, developer_max_output_tokens=20_000, thinking_levels={**LEVELS, "developer": "LOW"})
    down = Unavailable("503")                                       # asked once more on the same model, then walked past
    res, fake, _d = run([cut(), down, down, stop(files(INTENT, content="{}"))], persona="IAC_ENGINEER", intent=True,
                        cascade=[FLASH, NEON])
    assert res.status == "SUCCEEDED" and fake.asked == [FLASH, FLASH, FLASH, NEON]
    assert fake.caps == [16_384, 20_000, 20_000, 24_096]


def test_the_request_the_re_ask_and_the_remedy_use_one_sizing_rule(monkeypatch):
    real, seen = sd._intent_call_cap, []

    def spy(*args, **kwargs):
        seen.append((args, kwargs))
        return real(*args, **kwargs)
    monkeypatch.setattr(sd, "_intent_call_cap", spy)
    use_settings(monkeypatch, developer_max_output_tokens=40_000, default_thinking_budget=777)
    run([cut(), stop(files(INTENT, content="{}"))], persona="IAC_ENGINEER", intent=True, cascade=[FLASH])
    assert {(a[2], k["thinking_budget"]) for a, k in seen} == {(16_384, 4_096)}   # the intent's own budget
    assert {(a[1], k["reask"]) for a, k in seen} == {(40_000, False), (40_001, False), (40_000, True)}
    assert real(FLASH, 40_000, 16_384, thinking_budget=4_096, reask=False) == (40_000, 16_384, 16_384, 16_384)
    assert real(FLASH, 40_000, 16_384, thinking_budget=4_096, reask=True) == (40_000, 32_768, 32_768, 32_768)


# ------------------------------------------------------------------------------------------------ the whole swarm
class Store:
    """Records every document write; a read fails like a missing backend."""

    def __init__(self):
        self.writes = []

    def collection(self, name):
        return self

    def document(self, name):
        return self

    def set(self, payload, merge=False):
        self.writes.append(copy.deepcopy(payload))

    def last_swarm(self):
        return [w["stages"]["developer"]["details"]["swarm"] for w in self.writes
                if "details" in (w.get("stages") or {}).get("developer", {})][-1]


def swarm(answer, store):
    fake = Genai(answer)
    d = sd.SwarmDispatcher(genai_client=fake, model_name=NEON, db=store)
    plan = plan_of(task_for("apps/shop/a.py", task_id="good"), task_for("apps/shop/b.py", task_id="bad"))
    with patch("developer_agent.swarm_dispatcher.get_model_cascade_for_agent", return_value=list(CHAIN)):
        return asyncio.run(d.execute_phased_junior_swarm(plan, "tr-1", "shop", NEON)), d


@pytest.mark.parametrize("bad,error,code", [(stop("{}"), StageError, MISSING),
                                            (cut(), ModelOutputTruncatedError, "MODEL_OUTPUT_TRUNCATED"),
                                            (RuntimeError("boom text"), PoisonedContractEscalationError,
                                             "PoisonedContractEscalationError")])
def test_the_swarm_card_shows_the_failed_task_and_the_error_is_unchanged(bad, error, code):
    store = Store()
    with pytest.raises(error) as ei:
        swarm(lambda _m, contents: stop(files("apps/shop/a.py")) if "Task ID: good\n" in contents else bad, store)
    if error is ModelOutputTruncatedError:
        assert ei.value.details["product_id"] == "shop"
    [wave] = store.last_swarm()["waves"]
    assert wave["status"] == "FAILED"
    assert {t["task_id"]: (t["status"], t["error_message"]) for t in wave["tasks"]} == {
        "good": ("SUCCEEDED", None), "bad": ("FAILED", code)}


def typed_stops():
    return {"a deadline": StageDeadlineExceededError("the stage ran out of time"),
            "a cut-off": ModelOutputTruncatedError(site="swarm_junior", stage="developer", settings_role="Developer",
                                                   attempts=[], product_id="shop", trace_id="tr-1"),
            "missing files": sd.junior_files_missing_error(task_for(APP), [APP], {}, []),
            "the stage budget": LlmStageBudgetExhausted("developer", CallPurpose.JUNIOR, [])}


@pytest.mark.parametrize("order", [("untyped", "typed"), ("typed", "untyped")], ids=" then ".join)
@pytest.mark.parametrize("kind", list(typed_stops()))
def test_an_untyped_error_never_hides_another_tasks_typed_stop(kind, order, caplog):
    ends = {"typed": typed_stops()[kind], "untyped": PoisonedContractEscalationError("gave up MARKER-44")}
    d = sd.SwarmDispatcher(genai_client=MagicMock(), model_name=NEON)

    async def worker(task, *_a, **_kw):
        raise ends[task.task_id]
    d.invoke_junior_worker = worker
    plan = plan_of(*(task_for(f"apps/shop/{name}.py", task_id=name) for name in order))
    with pytest.raises(type(ends["typed"])) as ei:
        asyncio.run(d.execute_phased_junior_swarm(plan, "tr-1", "shop", NEON))
    assert ei.value is ends["typed"]
    assert "another task failed too: PoisonedContractEscalationError: gave up MARKER-44" in caplog.text


def test_a_waves_results_without_a_typed_stop_keep_their_order():
    results = [("task", "result"), PoisonedContractEscalationError("a"), RuntimeError("b")]
    assert sd._typed_stop_first(results) is results


def test_the_swarm_records_why_another_model_wrote_a_task():
    def answer(model, contents):
        if "Task ID: good\n" in contents:
            return stop(files("apps/shop/a.py"))
        return cut() if model == NEON else stop(files("apps/shop/b.py"))
    tree, d = swarm(answer, None)
    assert sorted(tree) == ["apps/shop/a.py", "apps/shop/b.py"]
    assert {p["task_id"]: (p["model"], p["fallback"], p["fallback_reason"]) for p in d.task_provenance} == {
        "good": (NEON, False, None), "bad": (HYDROGEN, True, "TRUNCATED")}


# ------------------------------------------------------------------------------------------------ the developer stage
def lead_plan(*tasks):
    """A lead answer: (task id, persona, assigned files) per task."""
    return json.dumps({"execution_mode": "STANDARD_SWARM", "shared_contracts": {}, "tasks": [
        {"task_id": task_id, "persona": persona, "wave": 1, "assigned_files": list(paths), "read_dependencies": [],
         "task_objective": task_id} for task_id, persona, paths in tasks]})


LEAD_PLAN = lead_plan(("db", "DATABASE_ENGINEER", ["apps/shop/models.py"]))


def developer(monkeypatch, fake):
    pytest.importorskip("hcl2", reason="python-hcl2 (gateway requirement) not installed")
    from developer_agent import handler
    from developer_agent import lead_orchestrator
    for k in ("GEMINI_API_KEY", "GCP_PROJECT"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("PROJECT_ID", "")
    monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", "")
    monkeypatch.setenv("ENABLE_DEVELOPER_SWARM", "true")
    monkeypatch.setitem(sys.modules, "vertexai", None)
    monkeypatch.setattr("google.cloud.firestore.Client", MagicMock(side_effect=RuntimeError("no Firestore in tests")))
    agent = handler.DeveloperAgent()
    agent.model_name, agent.genai_client = NEON, fake
    monkeypatch.setattr(agent, "fetch_existing_repo_files", lambda *a, **kw: {})
    monkeypatch.setattr(agent, "update_build_step_status", lambda *a, **kw: None)
    for module in (handler, lead_orchestrator, sd):
        monkeypatch.setattr(module, "get_model_cascade_for_agent", lambda *a, **kw: list(CHAIN))
    return agent


def generate(agent):
    return agent.generate_code_files(product_id="shop", spec_text="x" * 2000, task_dag=[{}, {}],
                                     allow_unauthenticated=True, enable_direct_iap=False,
                                     domain_restricted_sharing=False)


@pytest.mark.parametrize("answer,error,code", [(stop("{}"), StageError, MISSING),
                                               (cut(), ModelOutputTruncatedError, "JSON.OUTPUT_TRUNCATED")])
def test_the_developer_stage_stops_and_keeps_the_re_asks(monkeypatch, answer, error, code):
    fake = Genai(lambda _m, contents: answer if "IMMUTABLE ARCHITECTURAL ANCHOR" in contents else stop(LEAD_PLAN))
    agent = developer(monkeypatch, fake)
    with pytest.raises(error):
        generate(agent)
    assert fake.asked == [NEON, *CHAIN]                              # the lead, then four junior calls: no single call
    stack = agent.stack_run(None)
    assert [(e.kind, e.codes, e.attempt) for e in stack["repair_events"]] == [
        ("junior_reask", [code], n) for n in (1, 2, 3)]
    assert len(stack["envelope_checks"]) == 4


@pytest.mark.parametrize("bad,error", [(stop("{}"), StageError), (cut(), ModelOutputTruncatedError)],
                         ids=["files missing", "cut off"])
@pytest.mark.parametrize("order", [("broken", "bad"), ("bad", "broken")], ids=" then ".join)
def test_the_single_call_build_never_runs_after_a_typed_stop_in_the_wave(monkeypatch, order, bad, error):
    plan = lead_plan(*((name, "BACKEND_ENGINEER", [f"apps/shop/{name}.py"]) for name in order))

    def answer(_model, contents):
        if "IMMUTABLE ARCHITECTURAL ANCHOR" not in contents:
            return stop(plan)
        return bad if "Task ID: bad\n" in contents else RuntimeError("boom")
    fake = Genai(answer)
    agent = developer(monkeypatch, fake)
    with pytest.raises(error):
        generate(agent)
    juniors = [c for c in fake.calls if "IMMUTABLE ARCHITECTURAL ANCHOR" in c["contents"]]
    assert len(juniors) == 8 and len(fake.calls) == 9                # the lead, then two juniors of four calls each


# ------------------------------------------------------------------------------------------------ the lead's plan
TFVARS = "infra/workload/terraform.tfvars"
API = ("api", "BACKEND_ENGINEER", [APP])
CLEAN = lead_plan(API, ("iac", "IAC_ENGINEER", [INTENT]))


def decompose(answers, intent=True, cascade=CHAIN):
    """(the plan or the raised exception, the fake client) of one lead decomposition on the typed-intent path; the
    client carries the lead's provenance."""
    from developer_agent import iac_intent_contract as contract
    from developer_agent.lead_orchestrator import LeadDeveloperOrchestrator
    fake = Genai(answers)
    lead = LeadDeveloperOrchestrator(genai_client=fake, model_name=NEON, db=None, project_id="")
    lead._sleep = lambda _s: None
    with patch("developer_agent.lead_orchestrator.get_model_cascade_for_agent", return_value=list(cascade)):
        try:
            end = lead.decompose_specification(
                product_id="shop", spec_text="x" * 2000, task_dag=[{}, {}],
                **({"iac_intent_rule": contract.lead_intent_rule()} if intent else {}))
        except Exception as e:  # noqa: BLE001 - the end is what the tests assert
            end = e
    fake.provenance = lead.last_model_provenance
    return end, fake


def assigned(plan):
    return {t.task_id: t.assigned_files for t in plan.tasks}


@pytest.mark.parametrize("extra", [[INTENT, TFVARS], [INTENT, "k8s/shop.yaml"], ["docs/infra.md"]], ids=" ".join)
def test_a_plan_with_another_file_in_the_intent_task_is_asked_again(extra):
    plan, fake = decompose([stop(lead_plan(API, ("iac", "IAC_ENGINEER", extra))), stop(CLEAN)])
    assert assigned(plan) == {"api": [APP], "iac": [INTENT]} and fake.asked == [NEON, HYDROGEN]
    note = fake.calls[1]["contents"][len(fake.calls[0]["contents"]):]
    others = [p for p in extra if p != INTENT]
    assert note.startswith("\n\nERROR IAC.INTENT_TASK_EXTRA_FILES: ") and json.dumps(others) in note


HPA = "k8s/hpa.yaml"
KEEP = lead_plan(API, ("iac", "IAC_ENGINEER", [INTENT, HPA]))
HCL = lead_plan(API, ("iac", "IAC_ENGINEER", [INTENT, HPA, "infra/workload/main.tf"]))
DOWN, SLOW = Unavailable("503"), TimeoutError("read timed out")


@pytest.mark.parametrize("answers,cascade,model", [
    ([stop(KEEP)], [NEON], NEON), ([stop(KEEP)], CHAIN, FLASH), ([stop(KEEP), DOWN], CHAIN, NEON),
    ([stop(KEEP), SLOW], CHAIN, NEON), ([stop(KEEP), stop("")], CHAIN, NEON),
    ([stop(KEEP), stop("not json")], CHAIN, NEON), ([stop(KEEP), cut(CLEAN)], CHAIN, NEON),
    ([cut(CLEAN), stop(KEEP), stop("")], CHAIN, HYDROGEN),
    ([stop(HCL), stop(KEEP), stop(HCL)], CHAIN, HYDROGEN), ([DOWN, DOWN, stop(KEEP), DOWN], CHAIN, HYDROGEN),
], ids=["one model", "every model", "then unavailable", "then timeouts", "then empty", "then invalid", "then cut off",
        "after a cut-off", "between refused plans", "after a fallback"])
def test_the_leads_own_plan_is_kept_when_no_model_gives_a_clean_one(answers, cascade, model, caplog):
    plan, fake = decompose(answers, cascade=cascade)
    assert assigned(plan) == {"api": [APP], "iac": [INTENT, HPA]} and plan._intent_extra_files == {HPA}
    prov = fake.provenance
    assert (prov["model"], prov["fallback"], prov["intent_extra_files"]) == (model, model != cascade[0], [HPA])
    assert {a["model"] for a in prov["attempts"]} == set(fake.asked)     # the attempts after the kept plan too
    assert f"keeping the plan of '{model}' with ['{HPA}']" in caplog.text


def test_a_later_clean_plan_wins_over_a_kept_one():
    plan, fake = decompose([stop(KEEP), cut(CLEAN), stop(CLEAN)])
    assert assigned(plan)["iac"] == [INTENT] and plan._intent_extra_files == frozenset()
    assert fake.provenance["model"] == CARBON and "intent_extra_files" not in fake.provenance


@pytest.mark.parametrize("refused", [
    HCL, lead_plan(("api", "BACKEND_ENGINEER", ["apps/shop/schemas.py"]), ("iac", "IAC_ENGINEER", [INTENT, HPA]))],
                         ids=["a Terraform file", "a reserved path"])
def test_a_plan_with_another_finding_is_never_kept(refused):
    plan, fake = decompose([stop(refused)])
    assert assigned(plan)["shop-w2-iac"] == [INTENT] and fake.provenance["deterministic"] is True
    end, _fake = decompose([cut(CLEAN), stop(refused)])
    assert isinstance(end, ModelOutputTruncatedError)


def test_a_lead_answer_cannot_name_the_files_itself():
    answer = {**json.loads(CLEAN), "_intent_extra_files": [INTENT], "intent_extra_files": [INTENT]}
    plan, _fake = decompose([stop(json.dumps(answer))])
    assert plan._intent_extra_files == frozenset()


def test_no_room_for_the_re_ask_keeps_the_plan_in_hand(monkeypatch):
    from developer_agent import lead_orchestrator
    real, budget = lead_orchestrator.CallWalk.plan, LlmStageBudgetExhausted("developer", CallPurpose.WBS, [])

    def plan_call(walk, model, **kw):
        if model != NEON:
            raise budget
        return real(walk, model, **kw)
    monkeypatch.setattr(lead_orchestrator.CallWalk, "plan", plan_call)
    plan, fake = decompose([stop(KEEP)])
    assert assigned(plan)["iac"] == [INTENT, HPA] and fake.asked == [NEON]
    end, _fake = decompose([stop(HCL)])
    assert end is budget


# ------------------------------------------------------------------------------------------------ a kept plan's junior
def run_kept(answers, *paths, persona="IAC_ENGINEER", kept=(HPA,), store=None):
    """(the tree or the raised exception, the fake client, the dispatcher) of a one-task swarm on a kept plan."""
    fake = Genai(answers)
    d = sd.SwarmDispatcher(genai_client=fake, model_name=NEON, db=store)
    d.iac_intent = cap.intent_run()
    plan = plan_of(task_for(*(paths or (INTENT, HPA)), persona=persona))
    plan._intent_extra_files = frozenset(kept)
    with patch("developer_agent.swarm_dispatcher.get_model_cascade_for_agent", return_value=list(CHAIN)):
        try:
            return asyncio.run(d.execute_phased_junior_swarm(plan, "tr-1", "shop", NEON)), fake, d
        except Exception as e:  # noqa: BLE001 - the end is what the tests assert
            return e, fake, d


ONLY_INTENT, BOTH = stop(files(INTENT, content="{}")), stop(files(INTENT, HPA, content="{}"))


def test_a_returned_extra_file_is_staged():
    tree, fake, d = run_kept([BOTH])
    assert tree == {INTENT: "{}", HPA: "{}"} and len(fake.calls) == 1
    assert "unreturned_files" not in d.task_provenance[0]
    tree, fake, _d = run_kept([ONLY_INTENT, BOTH])                   # asked again by name, as before
    assert sorted(tree) == sorted([INTENT, HPA]) and len(fake.calls) == 2 and HPA in fake.calls[1]["contents"]


def test_an_extra_file_that_never_comes_does_not_stop_the_build_and_is_named(caplog):
    from developer_agent.llm_transport import model_provenance_record
    store = Store()
    tree, fake, d = run_kept([ONLY_INTENT], store=store)
    assert tree == {INTENT: "{}"} and fake.asked == CHAIN                # four attempts, no more
    assert f"did not return ['{HPA}'] in 4 attempts" in caplog.text
    [entry] = d.task_provenance
    assert entry["unreturned_files"] == [HPA]
    assert model_provenance_record(d.task_provenance)["summary"].endswith(f"; task-1 did not return {HPA}")
    assert [w["unreturned_files"] for w in store.writes if "unreturned_files" in w] == [[HPA], [HPA]]


@pytest.mark.parametrize("answers", [
    [cut(), ONLY_INTENT], [cut(), ONLY_INTENT, ONLY_INTENT, RuntimeError("boom")], [stop("not json"), ONLY_INTENT]],
                         ids=["after a cut-off", "then a call error", "after invalid JSON"])
def test_the_last_finished_answer_is_the_one_used(answers):
    tree, fake, _d = run_kept(answers)
    assert tree == {INTENT: "{}"} and len(fake.calls) == 4


def test_the_exception_covers_only_the_extra_files_of_the_intent_task():
    end, _fake, _d = run_kept([stop(files(HPA))])                        # the extra file without the intent
    assert_files_missing(end, [INTENT])
    end, _fake, _d = run_kept([ONLY_INTENT], INTENT, HPA, "k8s/other.yaml")     # a file the plan was not kept for
    assert_files_missing(end, [HPA, "k8s/other.yaml"])
    end, _fake, _d = run_kept([ONLY_INTENT], kept=())                    # not a kept plan
    assert_files_missing(end, [HPA])
    end, _fake, _d = run_kept([stop(files(APP))], APP, HPA, persona="BACKEND_ENGINEER")
    assert_files_missing(end, [HPA])


@pytest.mark.parametrize("answers", [[ONLY_INTENT, cut(files(INTENT, HPA))], [cut(files(INTENT, HPA))]],
                         ids=["last", "only"])
def test_a_cut_off_answer_is_never_used_on_a_kept_plan(answers):
    end, _fake, _d = run_kept(answers)
    assert isinstance(end, ModelOutputTruncatedError)


def test_a_missing_kubernetes_workload_still_reaches_its_check():
    from test_pwb3_pwb4_gke_worker_contract import R2, _k8s, _r2_topo
    manifest = "k8s/fleet-gke.yaml"
    tree, _fake, _d = run_kept([ONLY_INTENT], INTENT, manifest, kept=(manifest,))
    assert manifest not in tree and _k8s({**R2, **tree}, _r2_topo()) == [("CONTAINER.K8S_WORKLOAD_MISSING", manifest)]


def test_the_run_record_holds_the_kept_plan_and_names_the_missing_file_once():
    from developer_agent.llm_transport import model_provenance_record
    _plan, fake = decompose([stop(KEEP)], cascade=[NEON])
    outputs = [fake.provenance, *run_kept([ONLY_INTENT])[2].task_provenance]
    record = model_provenance_record(outputs)
    assert record["outputs"][0]["intent_extra_files"] == [HPA] and record["summary"].count(HPA) == 1


@pytest.mark.parametrize("files_of_the_task,intent", [
    ([INTENT], True), ([INTENT, "infra/workload/topology.json"], True),    # the platform writes that one itself
    (["infra/workload/main.tf", TFVARS], False)], ids=["intent alone", "a platform file", "not on the intent path"])
def test_a_plan_the_intent_task_can_fulfil_is_accepted_at_once(files_of_the_task, intent):
    plan, fake = decompose([stop(lead_plan(API, ("iac", "IAC_ENGINEER", files_of_the_task)))], intent=intent)
    assert assigned(plan) == {"api": [APP], "iac": files_of_the_task} and fake.asked == [NEON]
    assert plan._intent_extra_files == frozenset() and "intent_extra_files" not in fake.provenance


def test_another_personas_files_are_not_the_intent_tasks():
    plan, fake = decompose([stop(lead_plan(("iac", "IAC_ENGINEER", [INTENT]),
                                           ("ops", "DEVOPS_ENGINEER", ["k8s/shop.yaml", "Procfile"])))])
    assert assigned(plan)["ops"] == ["k8s/shop.yaml", "Procfile"] and fake.asked == [NEON]


def test_a_cut_off_lead_passes_through_the_same_stop(monkeypatch):
    from developer_agent.lead_orchestrator import LeadDeveloperOrchestrator
    lead_end = ModelOutputTruncatedError(site="lead_orchestrator", stage="developer", settings_role="Developer",
                                         attempts=[], product_id="shop", trace_id=None)
    monkeypatch.setattr(LeadDeveloperOrchestrator, "decompose_specification", MagicMock(side_effect=lead_end))
    fake = Genai([stop("{}")])
    agent = developer(monkeypatch, fake)
    with pytest.raises(ModelOutputTruncatedError) as ei:
        generate(agent)
    assert ei.value is lead_end and fake.calls == []
    assert agent.stack_run(None)["repair_events"] == agent.stack_run(None)["envelope_checks"] == []


def test_the_gateway_answers_422_for_missing_files_and_502_for_a_cut_off():
    pytest.importorskip("hcl2", reason="python-hcl2 (gateway requirement) not installed")
    from fastapi.testclient import TestClient
    from test_step1_typed_failures import _gateway_main
    gw = _gateway_main()
    missing, _f, _d = run([stop("{}")])
    truncated, _f, _d = run([cut()])
    answers = []
    for end in (missing, truncated):
        with patch.object(gw, "_execute_developer_logic", side_effect=end), patch.object(gw, "db", None):
            answers.append(TestClient(gw.app, raise_server_exceptions=False).post(
                "/agent/developer/execute", json={"product_id": "shop", "trace_id": "tr-1"}))
    first, second = answers
    assert first.status_code == 422 and first.json()["error_class"] == "CODE_DEFECT" and MISSING in first.text
    assert second.status_code == 502
    assert (second.json()["error_class"], second.json()["reason"]) == ("GATE_UNAVAILABLE", "MODEL_OUTPUT_TRUNCATED")


# ------------------------------------------------------------------------------------------------ unchanged
def test_a_complete_answer_is_used_at_once():
    res, fake, d = run([stop(files(APP, content="print('é')\n"))])
    assert res.status == "SUCCEEDED" and res.files == {APP: "print('é')\n"} and res.model_fallback_reason is None
    assert len(fake.calls) == 1 and d.junior_reasks == [] and d.envelope_checks == [{"ok": True, "error": None}]


def test_an_empty_file_is_a_file():
    res, fake, _d = run([stop(files("apps/shop/__init__.py", content=""))], "apps/shop/__init__.py")
    assert res.status == "SUCCEEDED" and res.files == {"apps/shop/__init__.py": ""} and len(fake.calls) == 1


@pytest.mark.parametrize("finish", ["STOP", None])
def test_only_the_finish_reason_says_cut_off(finish):
    answer = stop(files(APP, content="# MAX_TOKENS\n"))
    answer.candidates[0].finish_reason = finish
    res, fake, _d = run([answer])
    assert res.status == "SUCCEEDED" and len(fake.calls) == 1


def test_files_omitted_three_times_and_complete_on_the_last_attempt_succeed():
    res, fake, _d = run([stop("{}"), stop("{}"), stop("{}"), stop(files(APP))])
    assert res.status == "SUCCEEDED" and fake.asked == CHAIN and res.model_fallback_reason is None
