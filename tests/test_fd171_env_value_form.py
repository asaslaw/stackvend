"""Environment variable value-form contract tests for shared topology, developer prompts, repair, and QA facts."""
import hermetic_guard  # noqa: F401  (first import)

import asyncio
import copy
import json
import os
import sys
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
GATEWAY = os.path.join(REPO_ROOT, "apps", "orchestrator-gateway")
for p in (GATEWAY, REPO_ROOT):
    if p not in sys.path:
        sys.path.insert(0, p)

from shared import service_topology as st  # noqa: E402
from developer_agent import iac_intent_contract as ic  # noqa: E402
from developer_agent import topology_wiring as tw  # noqa: E402
from developer_agent.swarm_dispatcher import SwarmDispatcher  # noqa: E402
from developer_agent.swarm_schemas import (JuniorPersona, JuniorTaskAssignment,  # noqa: E402
                                           LeadDeveloperDecompositionPlan, SwarmExecutionMode)
from platform_settings_defaults import default_platform_settings  # noqa: F401,E402  (autouse)
from qa_auditor import judge_input as ji  # noqa: E402
from qa_auditor.platform_facts import build_platform_facts  # noqa: E402


def _topo(services=(("shop", "cloudrun"),), primary="shop", edges=(), resources=()):
    return {
        "services": [{"name": n, "kind": k} for n, k in services],
        "primary_service": primary,
        "edges": [{"caller": a, "callee": b, "protocol": p} for a, b, p in edges],
        "resources": [copy.deepcopy(r) for r in resources],
    }


def _vt(raw, product_id="shop"):
    vt, diags = st.validate_service_topology(raw, product_id=product_id)
    assert vt is not None, [(d.code, d.message) for d in diags]
    return vt


# ------------------------------------------------------------------------------------------------ 1 & 2: tables & notes
def test_attribute_and_module_only_tables_cover_bootstrap_catalog_disjointly():
    catalog_keys = {(rtype, attr) for rtype, attrs in st.BOOTSTRAP_CATALOG.items() for attr, _ in attrs}
    attr_keys = set(st.ATTRIBUTE_VALUE_NOTES)
    mod_keys = set(st.MODULE_ONLY_ATTRIBUTE_NOTES)
    assert attr_keys & mod_keys == set()
    assert attr_keys | mod_keys == catalog_keys
    assert set(st.MODULE_ONLY_ATTRIBUTE_NOTES_GCE_WORKER) == mod_keys


def test_edge_value_notes_cover_every_capability_suffix():
    suffixes = {suffix for cap in st.CAPABILITIES.values() for suffix, _ in cap.callee_outputs}
    assert set(st.EDGE_VALUE_NOTES) == suffixes


def test_every_note_is_single_line_format_free_and_clear():
    short_id_keys = {
        ("google_storage_bucket", "name"),
        ("google_pubsub_topic", "name"),
        ("google_pubsub_subscription", "name"),
        ("google_secret_manager_secret", "secret_id"),
        ("google_firestore_database", "name"),
        ("google_bigquery_dataset", "dataset_id"),
        ("google_vertex_ai_endpoint", "name"),
        ("google_bigtable_instance", "name"),
    }
    full_name_keys = {
        ("google_pubsub_topic", "id"),
        ("google_secret_manager_secret", "id"),
        ("google_vertex_ai_endpoint", "id"),
    }
    for table_name, table in (("ATTRIBUTE_VALUE_NOTES", st.ATTRIBUTE_VALUE_NOTES),
                              ("EDGE_VALUE_NOTES", st.EDGE_VALUE_NOTES)):
        for key, pair in table.items():
            assert isinstance(pair, tuple) and len(pair) == 2, (table_name, key)
            form, builder = pair
            assert isinstance(form, str) and form.strip(), (table_name, key)
            assert "\n" not in form and "{" not in form and "}" not in form, (table_name, key)
            if table_name == "ATTRIBUTE_VALUE_NOTES":
                if key in short_id_keys:
                    assert "short id" in form, (key, form)
                if key in full_name_keys:
                    assert "resource name" in form, (key, form)
            if builder is not None:
                assert isinstance(builder, str) and builder.strip(), (table_name, key)
                assert "\n" not in builder and "{" not in builder and "}" not in builder, (table_name, key)
    for key, note in st.MODULE_ONLY_ATTRIBUTE_NOTES_GCE_WORKER.items():
        assert isinstance(note, str) and note.strip()
        assert "\n" not in note and "{" not in note and "}" not in note
        assert "computeMetadata/v1/project/project-id" in note
        assert "PROJECT_ID" not in note
    assert "topic_path" in st.ATTRIBUTE_VALUE_NOTES[("google_pubsub_topic", "name")][1]


# ------------------------------------------------------------------------------------------------ 3: value_notes()
def test_value_notes_event_router_shape_defaults_and_id_attributes():
    raw_name = _topo(resources=[
        {"type": "google_pubsub_topic", "logical_name": "events", "purpose": "events",
         "consumers": [{"service": "shop", "env_key": "PUBSUB_TOPIC", "attribute": "name"}]},
        {"type": "google_storage_bucket", "logical_name": "raw", "purpose": "raw",
         "consumers": [{"service": "shop", "env_key": "GCS_BUCKET_NAME"}]},
        {"type": "google_firestore_database", "logical_name": "db", "purpose": "db",
         "consumers": [{"service": "shop", "env_key": "FIRESTORE_DATABASE"}]},
    ])
    notes = _vt(raw_name).value_notes("shop", typed=False)
    assert sorted(notes) == ["FIRESTORE_DATABASE", "GCS_BUCKET_NAME", "PUBSUB_TOPIC"]
    assert "topic_path(PROJECT_ID, value)" in notes["PUBSUB_TOPIC"]
    assert "short id" in notes["PUBSUB_TOPIC"]
    assert "not a `gs://` URI" in notes["GCS_BUCKET_NAME"]
    assert "Firestore database's short id" in notes["FIRESTORE_DATABASE"]

    raw_id = _topo(resources=[
        {"type": "google_pubsub_topic", "logical_name": "events", "purpose": "events",
         "consumers": [{"service": "shop", "env_key": "PUBSUB_TOPIC", "attribute": "id"}]},
    ])
    id_notes = _vt(raw_id).value_notes("shop", typed=False)
    assert "full resource name `projects/<project>/topics/<id>`" in id_notes["PUBSUB_TOPIC"]
    assert "topic_path" not in id_notes["PUBSUB_TOPIC"]

    # Absent attribute uses catalog default (google_pubsub_topic default = name)
    raw_default = _topo(resources=[
        {"type": "google_pubsub_topic", "logical_name": "events", "purpose": "events",
         "consumers": [{"service": "shop", "env_key": "PUBSUB_TOPIC"}]},
    ])
    assert _vt(raw_default).value_notes("shop", typed=False)["PUBSUB_TOPIC"] == notes["PUBSUB_TOPIC"]


def test_value_notes_typed_vs_classic_edges_kinds_and_workers():
    # Typed implied + explicit module-only key
    raw_sql = _topo(resources=[
        {"type": "google_sql_database_instance", "logical_name": "postgres", "purpose": "db",
         "consumers": [{"service": "shop", "env_key": "DB_HOST", "attribute": "connection_name"}]},
        {"type": "google_alloydb_instance", "logical_name": "analytics", "purpose": "alloy",
         "consumers": [{"service": "shop", "env_key": "ALLOY_PW", "attribute": "password_secret_id"}]},
    ])
    vt_sql = _vt(raw_sql)
    classic = vt_sql.value_notes("shop", typed=False)
    typed = vt_sql.value_notes("shop", typed=True)
    assert set(classic) == {"DB_HOST"}
    assert set(typed) == {"ALLOY_PW", "DB_HOST", "POSTGRES_PASSWORD_SECRET_ID"}
    assert typed["POSTGRES_PASSWORD_SECRET_ID"] == (
        "the Secret Manager secret id (in the project PROJECT_ID) of the password of the Cloud SQL database user that "
        "the realizing database-cloudsql module creates (its `db_user`, `app_user` unless the infrastructure sets "
        "another); read its `latest` version with the Secret Manager API and sign in as that user with it to the "
        "module's database (its `database_name`, `app_db` unless the infrastructure sets another) (never a "
        "password literal or a default)"
    )
    assert typed["ALLOY_PW"] == (
        "the Secret Manager secret id (in the project PROJECT_ID) of the password of the AlloyDB user `postgres`; "
        "read its `latest` version with the Secret Manager API and sign in as `postgres` with it"
    )
    assert typed["POSTGRES_PASSWORD_SECRET_ID"] == st.MODULE_ONLY_ATTRIBUTE_NOTES[
        ("google_sql_database_instance", "password_secret_id")]
    assert typed["ALLOY_PW"] == st.MODULE_ONLY_ATTRIBUTE_NOTES[
        ("google_alloydb_instance", "password_secret_id")]

    # Direct unit test of _format_value_note for google_vertex_ai_endpoint/name on gce-worker
    vtx_form, vtx_builder = st.ATTRIBUTE_VALUE_NOTES[("google_vertex_ai_endpoint", "name")]
    vtx_worker_note = st._format_value_note(
        vtx_form, vtx_builder, "gce-worker", key_type=("google_vertex_ai_endpoint", "name")
    )
    assert "computeMetadata/v1/project/project-id" in vtx_worker_note
    assert "computeMetadata/v1/instance/zone" in vtx_worker_note
    assert "PROJECT_ID" not in vtx_worker_note

    # Edges: http + pubsub + launch
    raw_edges = _topo(
        services=(("web", "cloudrun"), ("api", "cloudrun"), ("jobs", "event-worker"), ("batch", "gce-worker")),
        primary="web",
        edges=(("web", "api", "http"), ("web", "jobs", "pubsub"), ("web", "batch", "launch")),
        resources=[
            {"type": "google_pubsub_topic", "logical_name": "work", "purpose": "work",
             "consumers": [{"service": "batch", "env_key": "WORK_TOPIC", "attribute": "name"}]},
            {"type": "google_alloydb_instance", "logical_name": "pg", "purpose": "db",
             "consumers": [{"service": "web", "env_key": "DB_IP"}]},
        ],
    )
    vt_edges = _vt(raw_edges, product_id="web")
    web_notes = vt_edges.value_notes("web", typed=False)
    assert set(web_notes) == {
        "API_AUDIENCE", "API_URL", "BATCH_INSTANCE_TEMPLATE", "BATCH_NAME_PREFIX", "BATCH_ZONE", "DB_IP", "JOBS_TOPIC",
    }
    assert "https://" in web_notes["API_URL"] and "https://" in web_notes["API_AUDIENCE"]
    assert "topic_path(PROJECT_ID, value)" in web_notes["JOBS_TOPIC"]
    assert "sourceInstanceTemplate" in web_notes["BATCH_INSTANCE_TEMPLATE"]
    assert "zone name" in web_notes["BATCH_ZONE"]
    assert "prefix" in web_notes["BATCH_NAME_PREFIX"]

    # gce-worker gets metadata-server wording and never Python helpers or PROJECT_ID
    batch_notes = vt_edges.value_notes("batch", typed=False)
    assert "computeMetadata/v1/project/project-id" in batch_notes["WORK_TOPIC"]
    assert "topic_path" not in batch_notes["WORK_TOPIC"]
    assert "PROJECT_ID" not in batch_notes["WORK_TOPIC"]
    assert vt_edges.has_value_note_builder("web") is True
    assert vt_edges.has_value_note_builder("batch") is True

    # gke-autopilot and gce-bastion get {}
    vt_gke = _vt(_topo([("cluster", "gke-autopilot")], primary="cluster", resources=[
        {"type": "google_pubsub_topic", "logical_name": "t", "purpose": "t",
         "consumers": [{"service": "cluster", "env_key": "T"}]}]), product_id="cluster")
    assert vt_gke.value_notes("cluster", typed=True) == {}
    vt_bastion = _vt(_topo([("ops", "gce-bastion")], primary="ops", resources=[
        {"type": "google_storage_bucket", "logical_name": "b", "purpose": "b",
         "consumers": [{"service": "ops", "env_key": "B"}]}]), product_id="ops")
    assert vt_bastion.value_notes("ops", typed=True) == {}


# ------------------------------------------------------------------------------------------------ 4: contract rule
def test_topology_contract_rule_includes_value_notes_and_preserves_early_return():
    assert tw.topology_contract_rule(None) == ""
    assert tw.topology_contract_rule(_vt(_topo())) == ""

    vt_router = _vt(_topo(resources=[
        {"type": "google_pubsub_topic", "logical_name": "events", "purpose": "events",
         "consumers": [{"service": "shop", "env_key": "PUBSUB_TOPIC", "attribute": "name"}]},
    ]))
    classic = tw.topology_contract_rule(vt_router, iac_intent=False)
    assert "`PUBSUB_TOPIC` on `shop` is " in classic
    assert "topic_path(PROJECT_ID, value)" in classic

    # Old typed-only module notes are preserved verbatim and rendered once
    vt_sql = _vt(_topo(resources=[
        {"type": "google_sql_database_instance", "logical_name": "postgres", "purpose": "db",
         "consumers": [{"service": "shop", "env_key": "DB_HOST"}]},
    ]))
    typed_contract = tw.topology_contract_rule(vt_sql, iac_intent=True)
    for line in tw.typed_binding_note_lines(vt_sql):
        assert typed_contract.count(line) == 1


# ------------------------------------------------------------------------------------------------ 5: secrets
def test_secret_notes_respect_attribute_and_merge_to_one_line():
    def secret_vt(attr, initial_value):
        return _vt(_topo(resources=[
            {"type": "google_secret_manager_secret", "logical_name": "api_key", "purpose": "key",
             "initial_value": initial_value,
             "consumers": [{"service": "shop", "env_key": "API_KEY", "attribute": attr}]},
        ]))

    # secret_note_lines with secret_id keeps exact legacy text
    lines_sid_random = ic.secret_note_lines(secret_vt("secret_id", "random"))
    assert lines_sid_random == [
        f"- `API_KEY` on `shop` is the Secret Manager secret id of `api_key`, whose first version the platform "
        f"creates at deploy: {st.GENERATED_SECRET_LENGTH} random letters and digits. Read its `latest` version as "
        f"UTF-8 text and use it as the key material (derive a fixed-length key from it, e.g. with SHA-256, when an "
        f"algorithm needs one); never generate or store a key yourself."
    ]
    lines_sid = ic.secret_note_lines(secret_vt("secret_id", "operator"))
    assert lines_sid == [
        "- `API_KEY` on `shop` is the Secret Manager secret id of `api_key`, whose value an operator adds after the "
        "deploy. Until then reading its `latest` version fails: answer HTTP 503 with a clear message at that point, "
        "never fail at start-up."
    ]
    # secret_note_lines with id says "resource name", not "secret id"
    lines_id = ic.secret_note_lines(secret_vt("id", "operator"))
    assert len(lines_id) == 1
    assert "the Secret Manager resource name of `api_key`" in lines_id[0]
    assert "secret id" not in lines_id[0]

    # Merged contract line: exactly one line per key
    for attr, iv in (("secret_id", "random"), ("secret_id", "operator"), ("id", "operator")):
        vt = secret_vt(attr, iv)
        contract = tw.topology_contract_rule(vt, iac_intent=True)
        api_lines = [ln for ln in contract.splitlines() if ln.startswith("- `API_KEY` on `shop` is ")]
        assert len(api_lines) == 1, (attr, iv, api_lines)
        if attr == "id":
            assert "/versions/latest" in api_lines[0]
            assert "an operator adds the value" in api_lines[0]
        else:
            assert "secret_version_path(PROJECT_ID, value, 'latest')" in api_lines[0]

    # Cross-type logical_name collision: secret + pubsub topic both named "orders" -> topic gets NO secret lifecycle note
    vt_collision = _vt(_topo(resources=[
        {"type": "google_secret_manager_secret", "logical_name": "orders", "purpose": "key",
         "initial_value": "random",
         "consumers": [{"service": "shop", "env_key": "ORDERS_SECRET", "attribute": "secret_id"}]},
        {"type": "google_pubsub_topic", "logical_name": "orders", "purpose": "events",
         "consumers": [{"service": "shop", "env_key": "ORDERS_TOPIC", "attribute": "name"}]},
    ]))
    lifecycle = ic.secret_lifecycle_notes(vt_collision)
    assert set(lifecycle) == {("shop", "ORDERS_SECRET")}
    collision_lines = tw.value_note_lines(vt_collision, iac_intent=True)
    topic_lines = [ln for ln in collision_lines if ln.startswith("- `ORDERS_TOPIC` on `shop` is ")]
    assert len(topic_lines) == 1
    assert "creates the first version" not in topic_lines[0]
    assert "secret" not in topic_lines[0].lower()


# ------------------------------------------------------------------------------------------------ 6: SwarmDispatcher
def _dispatch_junior_prompt(vt, persona, assigned_files, *, iac_intent=None):
    seen = []

    class FakeModels:
        def generate_content(self, model, contents, config=None):
            seen.append(contents)
            return SimpleNamespace(text=json.dumps({"files": {f: "x = 1\n" for f in assigned_files}}))

    dispatcher = SwarmDispatcher(genai_client=SimpleNamespace(models=FakeModels()), model_name="m")
    dispatcher.topology = vt
    dispatcher.iac_intent = iac_intent
    task = JuniorTaskAssignment(
        task_id="t1", persona=persona, wave=1, assigned_files=list(assigned_files),
        task_objective="implement", injected_contracts={}, specific_guardrails=[],
    )
    plan = LeadDeveloperDecompositionPlan(
        execution_mode=SwarmExecutionMode.STANDARD_SWARM,
        tasks=[task],
        lead_notes="",
    )
    with patch("developer_agent.swarm_dispatcher.resolve_junior_prompt", return_value="JUNIOR SYS"), \
            patch("developer_agent.swarm_dispatcher.get_model_cascade_for_agent", return_value=["m"]):
        asyncio.run(dispatcher.invoke_junior_worker(task, plan, {}, "m"))
    return seen[0]


def test_swarm_dispatcher_scopes_value_notes_by_persona_and_paths():
    vt_single = _vt(_topo(resources=[
        {"type": "google_pubsub_topic", "logical_name": "events", "purpose": "events",
         "consumers": [{"service": "shop", "env_key": "PUBSUB_TOPIC", "attribute": "name"}]},
    ]))
    vt_multi = _vt(_topo(
        services=(("api", "cloudrun"), ("worker", "cloudrun")),
        primary="api",
        edges=(("api", "worker", "http"),),
        resources=[
            {"type": "google_pubsub_topic", "logical_name": "events", "purpose": "events",
             "consumers": [{"service": "api", "env_key": "PUBSUB_TOPIC", "attribute": "name"}]},
            {"type": "google_storage_bucket", "logical_name": "raw", "purpose": "raw",
             "consumers": [{"service": "worker", "env_key": "RAW_BUCKET", "attribute": "name"}]},
        ],
    ), product_id="api")
    vt_bucket_only = _vt(_topo(resources=[
        {"type": "google_storage_bucket", "logical_name": "raw", "purpose": "raw",
         "consumers": [{"service": "shop", "env_key": "RAW_BUCKET", "attribute": "name"}]},
    ]))

    base_single = _dispatch_junior_prompt(None, JuniorPersona.BACKEND_ENGINEER, ["apps/shop/main.py"])
    backend_prompt = _dispatch_junior_prompt(vt_single, JuniorPersona.BACKEND_ENGINEER, ["apps/shop/main.py"])
    assert "ENVIRONMENT VARIABLE VALUES (platform contract):" in backend_prompt
    assert "`PUBSUB_TOPIC` on `shop` is " in backend_prompt
    assert tw.VALUE_NOTE_TEST_RULE in backend_prompt

    # Only infra files -> byte-identical
    assert _dispatch_junior_prompt(
        vt_single, JuniorPersona.BACKEND_ENGINEER, ["infra/workload/custom.tf"]
    ) == _dispatch_junior_prompt(None, JuniorPersona.BACKEND_ENGINEER, ["infra/workload/custom.tf"])

    # DevOps on requirements.txt -> byte-identical
    assert _dispatch_junior_prompt(
        vt_single, JuniorPersona.DEVOPS_ENGINEER, ["apps/shop/requirements.txt"]
    ) == _dispatch_junior_prompt(None, JuniorPersona.DEVOPS_ENGINEER, ["apps/shop/requirements.txt"])

    # IaC persona -> byte-identical
    assert _dispatch_junior_prompt(vt_single, JuniorPersona.IAC_ENGINEER, ["apps/shop/main.py"]) == \
        _dispatch_junior_prompt(None, JuniorPersona.IAC_ENGINEER, ["apps/shop/main.py"])

    # DATABASE_ENGINEER on db.py -> gets the block
    db_prompt = _dispatch_junior_prompt(vt_single, JuniorPersona.DATABASE_ENGINEER, ["apps/shop/db.py"])
    assert "ENVIRONMENT VARIABLE VALUES (platform contract):" in db_prompt

    # Single service: TEST_ENGINEER on root tests/test_api.py -> gets the block
    test_single = _dispatch_junior_prompt(vt_single, JuniorPersona.TEST_ENGINEER, ["tests/test_api.py"])
    assert "ENVIRONMENT VARIABLE VALUES (platform contract):" in test_single
    assert tw.VALUE_NOTE_TEST_RULE in test_single

    # Two services: root tests/test_api.py -> gets nothing (byte-identical)
    assert _dispatch_junior_prompt(vt_multi, JuniorPersona.TEST_ENGINEER, ["tests/test_api.py"]) == \
        _dispatch_junior_prompt(None, JuniorPersona.TEST_ENGINEER, ["tests/test_api.py"])

    # Multi-service isolation: api gets api's notes and NOT worker's RAW_BUCKET
    api_only = _dispatch_junior_prompt(vt_multi, JuniorPersona.BACKEND_ENGINEER, ["apps/api/main.py"])
    assert "`PUBSUB_TOPIC` on `api` is " in api_only and "`WORKER_URL` on `api` is " in api_only
    assert "RAW_BUCKET" not in api_only

    # Spanning two services -> gets both services' lines
    both = _dispatch_junior_prompt(vt_multi, JuniorPersona.BACKEND_ENGINEER, ["apps/api/main.py", "apps/worker/main.py"])
    assert "`PUBSUB_TOPIC` on `api` is " in both and "`WORKER_URL` on `api` is " in both
    assert "`RAW_BUCKET` on `worker` is " in both

    # FRONTEND_ENGINEER + iac_intent=True dispatch merges secret lifecycle notes
    vt_secret = _vt(_topo(resources=[
        {"type": "google_secret_manager_secret", "logical_name": "api_key", "purpose": "key",
         "initial_value": "random",
         "consumers": [{"service": "shop", "env_key": "API_KEY", "attribute": "secret_id"}]},
    ]))
    fe_prompt = _dispatch_junior_prompt(
        vt_secret, JuniorPersona.FRONTEND_ENGINEER, ["apps/shop/ui.tsx"],
        iac_intent=SimpleNamespace(provenance={}, generated_secrets=frozenset()),
    )
    assert "ENVIRONMENT VARIABLE VALUES (platform contract):" in fe_prompt
    assert "creates the first version of `api_key`" in fe_prompt

    # gce-worker value_notes_prompt_block: metadata header and no Python test rule
    vt_worker_only = _vt(_topo(
        services=(("web", "cloudrun"), ("batch", "gce-worker")),
        primary="web",
        edges=(("web", "batch", "launch"),),
        resources=[
            {"type": "google_pubsub_topic", "logical_name": "work", "purpose": "work",
             "consumers": [{"service": "batch", "env_key": "WORK_TOPIC", "attribute": "name"}]},
        ],
    ), product_id="web")
    worker_block = tw.value_notes_prompt_block(vt_worker_only, ["apps/batch/startup.sh"])
    assert worker_block.startswith(
        "INSTANCE METADATA ATTRIBUTE VALUES (platform contract, computeMetadata/v1/instance/attributes/<KEY>):"
    )
    assert "ENVIRONMENT VARIABLE VALUES (platform contract):" not in worker_block
    assert tw.VALUE_NOTE_TEST_RULE not in worker_block

    # Mixed cloudrun (no builder) + gce-worker (with builder): env header, still no Python test rule
    vt_mixed = _vt(_topo(
        services=(("web", "cloudrun"), ("batch", "gce-worker")),
        primary="web",
        edges=(("web", "batch", "launch"),),
        resources=[
            {"type": "google_storage_bucket", "logical_name": "raw", "purpose": "raw",
             "consumers": [{"service": "web", "env_key": "RAW_BUCKET", "attribute": "name"}]},
            {"type": "google_pubsub_topic", "logical_name": "work", "purpose": "work",
             "consumers": [{"service": "batch", "env_key": "WORK_TOPIC", "attribute": "name"}]},
        ],
    ), product_id="web")
    mixed_block = tw.value_notes_prompt_block(vt_mixed, ["apps/web/main.py", "apps/batch/startup.sh"])
    assert mixed_block.startswith("ENVIRONMENT VARIABLE VALUES (platform contract):")
    assert tw.VALUE_NOTE_TEST_RULE not in mixed_block

    # Matched cloudrun service with NO lines + gce-worker WITH lines -> metadata header (contributing services only)
    vt_silent_cloudrun_and_worker = _vt(_topo(
        services=(("web", "cloudrun"), ("api", "cloudrun"), ("batch", "gce-worker")),
        primary="web",
        edges=(("web", "api", "http"), ("web", "batch", "launch")),
        resources=[
            {"type": "google_pubsub_topic", "logical_name": "work", "purpose": "work",
             "consumers": [{"service": "batch", "env_key": "WORK_TOPIC", "attribute": "name"}]},
        ],
    ), product_id="web")
    contrib_worker_block = tw.value_notes_prompt_block(
        vt_silent_cloudrun_and_worker, ["apps/api/main.py", "apps/batch/startup.sh"],
    )
    assert contrib_worker_block.startswith(
        "INSTANCE METADATA ATTRIBUTE VALUES (platform contract, computeMetadata/v1/instance/attributes/<KEY>):"
    )
    assert "ENVIRONMENT VARIABLE VALUES (platform contract):" not in contrib_worker_block
    assert tw.VALUE_NOTE_TEST_RULE not in contrib_worker_block

    # No builder in service's notes -> test rule omitted
    bucket_prompt = _dispatch_junior_prompt(vt_bucket_only, JuniorPersona.BACKEND_ENGINEER, ["apps/shop/main.py"])
    assert "`RAW_BUCKET` on `shop` is " in bucket_prompt
    assert tw.VALUE_NOTE_TEST_RULE not in bucket_prompt
    assert base_single != backend_prompt


# ------------------------------------------------------------------------------------------------ 7: repair()
class _Stop(BaseException):
    pass


def _run_repair_capture(vt, persona, files_to_fix, *, iac_intent=None, prompt_registry_fails=False):
    from developer_agent import handler as H
    from developer_agent.compute_intent import ComputeIntent

    captured = {}

    class Loop:
        def __init__(self, ctx):
            self.ctx = ctx

        def run(self, draft):
            self.ctx.repair_fn(SimpleNamespace(
                persona=persona, files_to_fix=files_to_fix, prompt=lambda: "fix",
                max_output_tokens=1, thinking_budget=0,
            ))
            raise _Stop()

    dispatcher = MagicMock()
    dispatcher.return_value.invoke_repair.side_effect = (
        lambda _persona, instruction, *a, **k: captured.update(instruction=instruction) or {}
    )
    inputs = H.AssemblyInputs(
        product_id="shop", spec_text="x", trace_id="t", task_dag=[], plan_markdown=None, plan_file_path=None,
        domain_restricted_sharing=False, allowed_domains=[], allow_unauthenticated=False, enable_direct_iap=False,
        target_compute_services=["shop"], existing_files={}, prior_llm={}, llm_draft_paths=[], swarm_attribution={},
        target_project_id="mock-stackvend-project", project_number="1", workload_vcs="GITHUB", stored_repo=None,
        auth_invokers=[],
        compute_intent=ComputeIntent(
            archetype="cloudrun", service_names=("shop",), source="architect.service_topology",
            archetype_source="architect.service_topology", topology=vt,
        ),
        iac_intent=iac_intent,
    )
    runtime = MagicMock()
    runtime.settings.repair_model = "m"
    runtime.settings.validate_ready_wait_s = 0
    gate = {"runtime": runtime, "trace_id": "t", "providers": [], "engine_label": "x"}
    reg = "developer_agent.juniors.prompt_registry.resolve_junior_prompt"
    reg_kw = {"side_effect": RuntimeError("no prompt")} if prompt_registry_fails else {"return_value": "JUNIOR PROMPT"}
    with patch.dict(os.environ, {"PROJECT_ID": "", "GCP_PROJECT": "", "GOOGLE_CLOUD_PROJECT": "", "GEMINI_API_KEY": ""}), \
            patch("google.cloud.firestore.Client", MagicMock(side_effect=RuntimeError("no firestore"))), \
            patch("developer_agent.repair_loop.RepairLoop", Loop), \
            patch("developer_agent.validators.step1.build_step1_stack", MagicMock()), \
            patch("developer_agent.handler.SwarmDispatcher", dispatcher), \
            patch(reg, **reg_kw), \
            patch("developer_agent.handler.has_existing_network", return_value=False), \
            pytest.raises(_Stop):
        dev = H.DeveloperAgent(project_id="")
        dev.genai_client = MagicMock()
        dev._run_hallucination_stack(dict(files_to_fix), inputs, gate)
    return captured["instruction"]


def test_repair_prompt_gets_value_notes_for_code_personas_and_not_infra_or_devops():
    vt = _vt(_topo(resources=[
        {"type": "google_pubsub_topic", "logical_name": "events", "purpose": "events",
         "consumers": [{"service": "shop", "env_key": "PUBSUB_TOPIC", "attribute": "name"}]},
    ]))
    # Normal branch with BACKEND_ENGINEER and string "developer"
    p_backend = _run_repair_capture(vt, JuniorPersona.BACKEND_ENGINEER.value, {"apps/shop/clients.py": "x\n"})
    p_dev = _run_repair_capture(vt, "developer", {"apps/shop/clients.py": "x\n"})
    assert "ENVIRONMENT VARIABLE VALUES (platform contract):" in p_backend
    assert "`PUBSUB_TOPIC` on `shop` is " in p_backend
    assert p_dev == p_backend

    # Only infra file -> byte-identical to no-topology
    p_infra = _run_repair_capture(vt, "developer", {"infra/workload/custom.tf": "# tf\n"})
    p_infra_no_vt = _run_repair_capture(None, "developer", {"infra/workload/custom.tf": "# tf\n"})
    assert p_infra == p_infra_no_vt == "JUNIOR PROMPT"

    # DEVOPS_ENGINEER and IAC_ENGINEER -> byte-identical to no-topology
    p_devops = _run_repair_capture(vt, JuniorPersona.DEVOPS_ENGINEER.value, {"apps/shop/clients.py": "x\n"})
    p_iac = _run_repair_capture(vt, JuniorPersona.IAC_ENGINEER.value, {"apps/shop/clients.py": "x\n"})
    assert p_devops == p_iac == "JUNIOR PROMPT"

    # Except branch passes iac_intent=True + generated_secrets, and does NOT duplicate value notes
    vt_secret = _vt(_topo(resources=[
        {"type": "google_pubsub_topic", "logical_name": "events", "purpose": "events",
         "consumers": [{"service": "shop", "env_key": "PUBSUB_TOPIC", "attribute": "name"}]},
        {"type": "google_secret_manager_secret", "logical_name": "api_key", "purpose": "key",
         "initial_value": "random",
         "consumers": [{"service": "shop", "env_key": "API_KEY", "attribute": "secret_id"}]},
    ]))
    fake_intent_empty = SimpleNamespace(provenance={}, generated_secrets=frozenset())
    fake_intent_gen = SimpleNamespace(provenance={}, generated_secrets=frozenset({"api_key"}))
    with patch("developer_agent.handler.intent_contract.repair_task_needs_intent_prompt", return_value=False):
        p_fallback = _run_repair_capture(
            vt_secret, "developer", {"apps/shop/clients.py": "x\n"},
            iac_intent=fake_intent_empty, prompt_registry_fails=True,
        )
        p_fallback_gen = _run_repair_capture(
            vt_secret, "developer", {"apps/shop/clients.py": "x\n"},
            iac_intent=fake_intent_gen, prompt_registry_fails=True,
        )
    assert "ENVIRONMENT VARIABLE VALUES (platform contract):" not in p_fallback
    assert p_fallback.count("- `PUBSUB_TOPIC` on `shop` is ") == 1
    assert p_fallback.count("- `API_KEY` on `shop` is ") == 1
    assert "realize it with golden module messaging-pubsub" in p_fallback
    # Forwarding generated_secrets=frozenset() vs {"api_key"} changes slot wording & whether resource option is offered
    assert "a google_secret_manager_secret resource" in p_fallback
    assert "it already exists in this workload" in p_fallback
    assert "a google_secret_manager_secret resource" not in p_fallback_gen
    assert "the platform creates its first version" in p_fallback_gen


# ------------------------------------------------------------------------------------------------ 8: QA facts & main
def test_qa_facts_and_commit_topology_validation(monkeypatch):
    import fd4f_support

    vt = _vt(_topo(resources=[
        {"type": "google_pubsub_topic", "logical_name": "events", "purpose": "events",
         "consumers": [{"service": "shop", "env_key": "PUBSUB_TOPIC", "attribute": "name"}]},
        {"type": "google_sql_database_instance", "logical_name": "postgres", "purpose": "db",
         "consumers": [{"service": "shop", "env_key": "DB_HOST"}]},
    ]))
    base = ji.platform_facts_text("GITHUB", "generate", [])
    assert ji.platform_facts_text("GITHUB", "generate", [], topology=None) == base

    with_topo = ji.platform_facts_text("GITHUB", "generate", [], topology=vt)
    assert "- `PUBSUB_TOPIC` on `shop` holds the topic's short id" in with_topo
    assert "POSTGRES_PASSWORD_SECRET_ID` on `shop` holds " in with_topo

    classic_facts = ji.platform_facts_text("GITHUB", "off", [], topology=vt)
    assert "- `DB_HOST` on `shop` holds " in classic_facts
    assert "POSTGRES_PASSWORD_SECRET_ID" not in classic_facts

    pf = build_platform_facts("GITHUB", "generate", [], topology=vt)
    assert "- `PUBSUB_TOPIC` on `shop` holds " in pf.section()

    # main._commit_topology_for_qa (loaded cleanly via fd4f_support.load_gateway)
    with patch("google.cloud.firestore.Client", MagicMock(side_effect=RuntimeError("no firestore"))):
        gw_main = fd4f_support.load_gateway(monkeypatch, "env_value_form_gw")
        try:
            PlatformDefectError = gw_main.PlatformDefectError
            assert gw_main._commit_topology_for_qa({"apps/shop/main.py": "x"}, product_id="shop", trace_id="t") is None

            good_json = st.render_topology_json(vt)
            parsed = gw_main._commit_topology_for_qa(
                {st.TOPOLOGY_JSON_PATH: good_json}, product_id="shop", trace_id="t",
            )
            assert parsed is not None and parsed.sha256 == vt.sha256

            with pytest.raises(PlatformDefectError) as non_str_exc:
                gw_main._commit_topology_for_qa(
                    {st.TOPOLOGY_JSON_PATH: 123}, product_id="shop", trace_id="t",
                )
            assert non_str_exc.value.reason == "QA_TOPOLOGY_FACTS_INVALID"
            assert non_str_exc.value.stage == "qa"
            assert "is int, not JSON text" in non_str_exc.value.message

            with patch.object(st, "topology_from_record", side_effect=RuntimeError("boom")):
                with pytest.raises(PlatformDefectError) as load_exc:
                    gw_main._commit_topology_for_qa(
                        {st.TOPOLOGY_JSON_PATH: "{}"}, product_id="shop", trace_id="t",
                    )
                assert load_exc.value.reason == "QA_TOPOLOGY_FACTS_INVALID"
                assert "failed topology load" in load_exc.value.message
                assert "is not valid JSON" not in load_exc.value.message

            for bad_val in ("{bad json", json.dumps({"schema": "wrong"}),
                            st.render_topology_json(vt).replace(vt.sha256, "0" * 64)):
                with pytest.raises(PlatformDefectError) as exc:
                    gw_main._commit_topology_for_qa(
                        {st.TOPOLOGY_JSON_PATH: bad_val}, product_id="shop", trace_id="t",
                    )
                assert exc.value.reason == "QA_TOPOLOGY_FACTS_INVALID"
                assert exc.value.stage == "qa"
        finally:
            gw_main.app.dependency_overrides.clear()


def test_qa_stage2_propagates_and_persists_platform_defect_on_invalid_topology(monkeypatch):
    import fd4f_support
    from fd4f_support import (SHA_A, SHA_B, FakeBackend, FakeDB, FakeQAClient, backend_factory, code_defect_outcome,
                              passing_outcome, seed_context)

    bad_tree = {
        "apps/app/main.py": b"x = 1\n",
        st.TOPOLOGY_JSON_PATH: b"{bad json",
    }
    branch = "castor/app-1"
    with patch("google.cloud.firestore.Client", MagicMock(side_effect=RuntimeError("no firestore"))):
        gw_main = fd4f_support.load_gateway(monkeypatch, "env_value_form_qa_gw")
        try:
            PlatformDefectError = gw_main.PlatformDefectError

            # Pass path: run_qa persists evidence doc and records QA sign-off before re-raising PlatformDefectError
            db_pass = FakeDB()
            seed_context(db_pass)
            backend = FakeBackend({branch: bad_tree, "main": {}}, {branch: SHA_A, "main": SHA_B})
            req = gw_main.QAVerifyRequest(trace_id="tr-1", product_id="app", branch_name=branch, attempt=0)
            with patch.object(gw_main, "record_qa_sign_off_on_plan", wraps=gw_main.record_qa_sign_off_on_plan) as signoff:
                with pytest.raises(PlatformDefectError) as exc:
                    gw_main.run_qa(req, client=FakeQAClient(passing_outcome()),
                                   source_backend_factory=backend_factory(backend), evidence_db=db_pass)
            assert exc.value.reason == "QA_TOPOLOGY_FACTS_INVALID"
            doc = db_pass.docs["qa_test_runs/tr-1"]
            assert doc["passed"] is False
            assert doc["error_class"] == "PLATFORM_DEFECT"
            assert doc["reason"] == "QA_TOPOLOGY_FACTS_INVALID"
            assert doc["retryable"] is False
            assert signoff.call_count == 1
            assert signoff.call_args.args[3] is False
            assert signoff.call_args.args[6] == "PLATFORM_DEFECT"

            # Test-fail path: run_qa persists evidence doc and records QA sign-off before re-raising PlatformDefectError
            db_fail = FakeDB()
            seed_context(db_fail)
            with patch.object(gw_main, "record_qa_sign_off_on_plan", wraps=gw_main.record_qa_sign_off_on_plan) as fail_signoff:
                with pytest.raises(PlatformDefectError) as fail_exc:
                    gw_main.run_qa(req, client=FakeQAClient(code_defect_outcome()),
                                   source_backend_factory=backend_factory(backend), evidence_db=db_fail)
            assert fail_exc.value.reason == "QA_TOPOLOGY_FACTS_INVALID"
            fail_doc = db_fail.docs["qa_test_runs/tr-1"]
            assert fail_doc["passed"] is False
            assert fail_doc["error_class"] == "PLATFORM_DEFECT"
            assert fail_doc["reason"] == "QA_TOPOLOGY_FACTS_INVALID"
            assert fail_doc["retryable"] is False
            assert fail_doc["stage2_on_test_fail"]["status"] == "PLATFORM_DEFECT"
            assert fail_doc["stage2_on_test_fail"]["reason"] == "QA_TOPOLOGY_FACTS_INVALID"
            assert fail_signoff.call_count == 1
            assert fail_signoff.call_args.args[3] is False
            assert fail_signoff.call_args.args[6] == "PLATFORM_DEFECT"
        finally:
            gw_main.app.dependency_overrides.clear()
