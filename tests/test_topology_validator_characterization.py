"""What `validate_service_topology` answers, pinned as it is today.

Each case gives the validator one topology and compares the whole answer: the validated record (with its sha256), every
field of every finding, and the order of the findings. The expected values are written out literally, so a change to the
validator that alters a message, a path, a hint, a severity or the order fails here. Two cases pin behaviour that looks
odd on purpose (`repeated-edge-also-collides`, `rejected-consumer-still-collides`): they record it, they do not endorse
it. The last test replays every case and requires that each line of the validator ran. Pure: the only file read is the
validator's own source."""
import hermetic_guard  # noqa: F401  (first import)

import ast
import copy
import os
import sys

import pytest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
GATEWAY = os.path.join(REPO_ROOT, "apps", "orchestrator-gateway")
for p in (GATEWAY, REPO_ROOT):
    if p not in sys.path:
        sys.path.insert(0, p)

from shared import service_topology as st  # noqa: E402
from shared.service_topology import ExistingComputeEntry, ServiceTopologyIntent  # noqa: E402

PID = "shop"
FILE = "spec:topology"
SRC = "precommit"
AT = {"file": FILE, "source": SRC}   # every case but two names its own file and source, so a lost one shows


# ------------------------------------------------------------------------------------------------ building blocks
def svc(name, kind="cloudrun", **kw):
    return {"name": name, "kind": kind, **kw}


def edge(caller, callee, protocol="http", **kw):
    return {"caller": caller, "callee": callee, "protocol": protocol, **kw}


def use(service, env_key, attribute=None):
    c = {"service": service, "env_key": env_key}
    return c if attribute is None else {**c, "attribute": attribute}


def res(rtype, name, *consumers, **kw):
    return {"type": rtype, "logical_name": name, "consumers": list(consumers), **kw}


def push(topic, service, path):
    return {"topic": topic, "service": service, "path": path}


def topo(services, primary="api", **kw):
    """`edges`, `resources` and `pushes` only when given."""
    return {"services": list(services), "primary_service": primary, **kw}


def module(label, kind, service_name):
    return ExistingComputeEntry(address=f"module.{label}", label=label, kind=kind, file="infra/workload/main.tf",
                                root=True, service_name=service_name)


BUCKET = "google_storage_bucket"
TOPIC = "google_pubsub_topic"
SECRET = "google_secret_manager_secret"
SQL = "google_sql_database_instance"
REDIS = "google_redis_instance"

API, B, C = svc("api"), svc("b"), svc("c")
EV = svc("ev", "event-worker")
W = svc("w", "gce-worker")
LAUNCH_W = edge("api", "w", "launch")
JOBS = res(TOPIC, "jobs")
LONG_A, LONG_B = "abcdefghijklmnopqrstuvwxyz1", "abcdefghijklmnopqrstuvwxyz2"   # the same first 25 characters
# The first 25 characters of CUT_A end in dashes, which the resource id drops: its id is a prefix of CUT_B's, while
# neither full name is a prefix of the other.
CUT_A, CUT_B = "abcdefghijklmnopqrstuvw--z1", "abcdefghijklmnopqrstuvw-y"


def D(code, message, path=None, *, severity="error", cls="ARCHITECT_DEFECT", symbol=None, hint=None, detail=None,
      file=FILE, source=SRC):
    """One finding in full, as `model_dump(mode="json")` gives it."""
    return {"attribute_path": None, "block_address": path, "code": code, "column": None, "detail": detail,
            "end_line": None, "error_class": cls, "file": file, "hint": hint, "iteration": 0, "line": None,
            "message": message, "severity": severity, "snippet": None, "source": source, "symbol": symbol,
            "tool": "topology"}


def bad(*diags):
    """No validated topology."""
    return {"vt": None, "diags": list(diags)}


def good(record, *diags):
    """A validated topology with this record (`diags`: warnings)."""
    return {"vt": {"product_id": "shop", "record": record}, "diags": list(diags)}


# ------------------------------------------------------------------------------------------------ the cases
# (case id, raw topology, keyword arguments, the whole expected answer)
CASES = [
    # --- input form
    ("none", None, {},
     bad(D("TOPOLOGY.MISSING", "the plan has no service_topology",
           hint="Return service_topology with every compute service, its kind, the primary and the edges.",
           file="architect:service_topology", source="architect"))),
    ("not-a-mapping", "not a topology", AT,
     bad(D("TOPOLOGY.SCHEMA_INVALID", ": Input should be a valid dictionary or instance of ServiceTopologyIntent"))),
    ("schema-errors", {"services": [svc("api", "lambda")], "primary_service": "api", "edges": [{"caller": "api"}]}, AT,
     bad(D("TOPOLOGY.SCHEMA_INVALID", "edges[0].callee: Field required", "edges[0].callee"),
         D("TOPOLOGY.SCHEMA_INVALID",
           "services[0].kind: Input should be 'cloudrun', 'event-worker', 'gke-autopilot', 'gce-bastion' or "
           "'gce-worker'", "services[0].kind"))),
    ("intent-instance", ServiceTopologyIntent.model_validate(topo([API])), AT,
     good({
         "schema": "service_topology/v1",
         "intent": {
             "services": [{"kind": "cloudrun", "name": "api", "purpose": "", "scaling": None}],
             "primary_service": "api",
             "edges": [],
             "resources": [],
         },
         "sha256": "821bb564cdbac62c39a951802fe687691df42048492df017cd392111993af9e8",
         "archetype": "cloudrun",
         "service_names": ["api"],
         "http_entrypoint": "api",
     })),
    ("dict-with-archetype", topo([API]), {"expected_archetype": "cloudrun"},
     good({
         "schema": "service_topology/v1",
         "intent": {
             "services": [{"kind": "cloudrun", "name": "api", "purpose": "", "scaling": None}],
             "primary_service": "api",
             "edges": [],
             "resources": [],
         },
         "sha256": "821bb564cdbac62c39a951802fe687691df42048492df017cd392111993af9e8",
         "archetype": "cloudrun",
         "service_names": ["api"],
         "http_entrypoint": "api",
     })),

    # --- services, primary, archetype, kinds
    ("duplicate-service", topo([API, API]), AT,
     bad(D("TOPOLOGY.DUPLICATE_SERVICE", "service 'api' is listed more than once", "services[1].name"))),
    ("primary-without-services", topo([]), AT,
     bad(D("TOPOLOGY.PRIMARY_WITHOUT_SERVICES", "primary_service 'api' is set but services is []", "primary_service"))),
    ("foundation-only", topo([], None), {**AT, "expected_archetype": "foundation-only"},
     good({
         "schema": "service_topology/v1",
         "intent": {"services": [], "primary_service": None, "edges": [], "resources": []},
         "sha256": "1f9ca3e8de08638f278069c0b1388038e79d0de0db10f37dcebab918fcf580f5",
         "archetype": "foundation-only",
         "service_names": [],
         "http_entrypoint": None,
     })),
    ("foundation-only-mismatch", topo([], None), {**AT, "expected_archetype": "cloudrun"},
     bad(D("TOPOLOGY.ARCHETYPE_MISMATCH",
           "compute_archetype is 'cloudrun' but service_topology's primary kind is 'foundation-only'",
           "primary_service",
           hint="compute_archetype must equal the primary service's kind ('foundation-only' when services is [])."))),
    ("primary-missing", topo([API], None), {**AT, "expected_archetype": "cloudrun"},
     bad(D("TOPOLOGY.ARCHETYPE_MISMATCH",
           "compute_archetype is 'cloudrun' but service_topology's primary kind is 'foundation-only'",
           "primary_service",
           hint="compute_archetype must equal the primary service's kind ('foundation-only' when services is [])."),
         D("TOPOLOGY.PRIMARY_MISSING", "services is not empty but primary_service is null", "primary_service"))),
    ("primary-unknown", topo([API, svc("gk", "gke-autopilot")], "web"), {**AT, "expected_archetype": "cloudrun"},
     bad(D("TOPOLOGY.ARCHETYPE_MISMATCH",
           "compute_archetype is 'cloudrun' but service_topology's primary kind is 'foundation-only'",
           "primary_service",
           hint="compute_archetype must equal the primary service's kind ('foundation-only' when services is [])."),
         D("TOPOLOGY.PRIMARY_UNKNOWN", "primary_service 'web' is not a listed service", "primary_service"))),
    ("archetype-mismatch", topo([API]), {**AT, "expected_archetype": "event-worker"},
     bad(D("TOPOLOGY.ARCHETYPE_MISMATCH",
           "compute_archetype is 'event-worker' but service_topology's primary kind is 'cloudrun'", "primary_service",
           hint="compute_archetype must equal the primary service's kind ('foundation-only' when services is [])."))),
    ("kind-not-secondary", topo([API, svc("gk", "gke-autopilot")]), AT,
     bad(D("TOPOLOGY.KIND_NOT_ALLOWED_AS_SECONDARY",
           "service 'gk' has kind 'gke-autopilot', which can only be the primary", "services[1].kind"))),
    ("kind-not-primary", topo([W], "w"), AT,
     bad(D("TOPOLOGY.KIND_NOT_ALLOWED_AS_PRIMARY", "service 'w' has kind 'gce-worker', which can only be a secondary",
           "primary_service", hint="A gce-worker is launched by a cloudrun service; make that service the primary."))),
    ("vm-on-cloudrun", topo([svc("api", vm={})]), AT,
     bad(D("TOPOLOGY.VM_SHAPE_NOT_ALLOWED", "service 'api' has kind 'cloudrun'; only a gce-worker has `vm`",
           "services[0].vm"))),
    ("worker-same-stem", topo([API, svc(LONG_A, "gce-worker"), svc(LONG_B, "gce-worker")],
                              edges=[edge("api", LONG_A, "launch"), edge("api", LONG_B, "launch")]), AT,
     bad(D("TOPOLOGY.WORKER_NAME_COLLISION",
           "gce-workers 'abcdefghijklmnopqrstuvwxyz1' and 'abcdefghijklmnopqrstuvwxyz2' collide: the same "
           "25-character resource id ('gcew-abcdefghijklmnopqrstuvwxy' / 'gcew-abcdefghijklmnopqrstuvwxy') or "
           "nested name prefixes (their launch grant prefixes would overlap)", "services",
           symbol="abcdefghijklmnopqrstuvwxyz1,abcdefghijklmnopqrstuvwxyz2",
           hint="Give each gce-worker a name that is not a prefix of another and differs within its first 25 "
                "characters."))),
    ("worker-name-prefix", topo([API, svc("w1", "gce-worker"), svc("w1-b", "gce-worker"), svc("w2", "gce-worker")],
                                edges=[edge("api", "w1", "launch"), edge("api", "w1-b", "launch"),
                                       edge("api", "w2", "launch")]), AT,
     bad(D("TOPOLOGY.WORKER_NAME_COLLISION",
           "gce-workers 'w1' and 'w1-b' collide: the same 25-character resource id ('gcew-w1' / 'gcew-w1-b') or "
           "nested name prefixes (their launch grant prefixes would overlap)", "services", symbol="w1,w1-b",
           hint="Give each gce-worker a name that is not a prefix of another and differs within its first 25 "
                "characters."))),
    ("worker-shortened-name-prefix", topo([API, svc(CUT_A, "gce-worker"), svc(CUT_B, "gce-worker")],
                                          edges=[edge("api", CUT_A, "launch"), edge("api", CUT_B, "launch")]), AT,
     bad(D("TOPOLOGY.WORKER_NAME_COLLISION",
           "gce-workers 'abcdefghijklmnopqrstuvw--z1' and 'abcdefghijklmnopqrstuvw-y' collide: the same "
           "25-character resource id ('gcew-abcdefghijklmnopqrstuvw' / 'gcew-abcdefghijklmnopqrstuvw-y') or nested "
           "name prefixes (their launch grant prefixes would overlap)", "services",
           symbol="abcdefghijklmnopqrstuvw--z1,abcdefghijklmnopqrstuvw-y",
           hint="Give each gce-worker a name that is not a prefix of another and differs within its first 25 "
                "characters."))),
    ("kind-count", topo([API, svc("ev1", "event-worker"), svc("ev2", "event-worker")]), AT,
     bad(D("TOPOLOGY.KIND_COUNT_EXCEEDED", "2 services have kind 'event-worker'; at most 1 per workload", "services",
           symbol="event-worker"))),

    # --- edges, launches, cycles
    ("edge-unknown-ends", topo([API], edges=[edge("x", "y")]), AT,
     bad(D("TOPOLOGY.EDGE_UNKNOWN_SERVICE", "callee 'y' is not a listed service", "edges[0].callee"),
         D("TOPOLOGY.EDGE_UNKNOWN_SERVICE", "caller 'x' is not a listed service", "edges[0].caller"))),
    ("edge-unknown-callee", topo([API], edges=[edge("api", "y")]), AT,
     bad(D("TOPOLOGY.EDGE_UNKNOWN_SERVICE", "callee 'y' is not a listed service", "edges[0].callee"))),
    ("edge-unknown-caller", topo([API], edges=[edge("x", "api")]), AT,
     bad(D("TOPOLOGY.EDGE_UNKNOWN_SERVICE", "caller 'x' is not a listed service", "edges[0].caller"))),
    ("self-edge", topo([API], edges=[edge("api", "api")]), AT,
     bad(D("TOPOLOGY.SELF_EDGE", "service 'api' calls itself", "edges[0]"))),
    ("repeated-edge-also-collides", topo([API, B], edges=[edge("api", "b"), edge("api", "b")]), AT,
     bad(D("TOPOLOGY.DUPLICATE_EDGE", "edge api -> b (http) is listed more than once", "edges[1]"),
         D("TOPOLOGY.ENV_KEY_COLLISION", "'api' would receive B_AUDIENCE twice (edges[1] and edges[0])", "edges[1]",
           symbol="B_AUDIENCE"),
         D("TOPOLOGY.ENV_KEY_COLLISION", "'api' would receive B_URL twice (edges[1] and edges[0])", "edges[1]",
           symbol="B_URL"))),
    ("same-pair-other-protocol", topo([API, B], edges=[edge("api", "b"), edge("api", "b", "pubsub")]), AT,
     bad(D("TOPOLOGY.EDGE_CALLEE_UNSUPPORTED",
           "a 'pubsub' edge cannot target 'b' (kind 'cloudrun'); http edges target cloudrun services, pubsub edges "
           "target the event-worker, launch edges target a gce-worker", "edges[1].callee"),
         D("TOPOLOGY.ENV_KEY_COLLISION", "'api' would receive B_AUDIENCE twice (edges[1] and edges[0])", "edges[1]",
           symbol="B_AUDIENCE"),
         D("TOPOLOGY.ENV_KEY_COLLISION", "'api' would receive B_URL twice (edges[1] and edges[0])", "edges[1]",
           symbol="B_URL"))),
    ("callee-unsupported-caller-cannot-bind",
     topo([API, W, EV], edges=[LAUNCH_W, edge("w", "ev")], resources=[res(BUCKET, "data", use("w", "EV_URL"))]), AT,
     bad(D("TOPOLOGY.EDGE_CALLEE_UNSUPPORTED",
           "a 'http' edge cannot target 'ev' (kind 'event-worker'); http edges target cloudrun services, pubsub "
           "edges target the event-worker, launch edges target a gce-worker", "edges[1].callee"))),
    ("worker-as-caller", topo([API, B, W], edges=[LAUNCH_W, edge("w", "b")]), AT,
     bad(D("TOPOLOGY.EDGE_CALLER_UNSUPPORTED",
           "'w' (kind 'gce-worker') cannot be the caller of an http edge; a worker reaches other services only "
           "through declared resources", "edges[1].caller"))),
    ("launch-from-event-worker", topo([API, EV, W], edges=[edge("ev", "w", "launch")]), AT,
     bad(D("TOPOLOGY.LAUNCH_CALLER_UNSUPPORTED",
           "'ev' (kind 'event-worker') cannot launch gce-worker 'w'; only a cloudrun service launches workers",
           "edges[0].caller"),
         D("TOPOLOGY.WORKER_NOT_LAUNCHED",
           "gce-worker 'w' has no launch edge from a cloudrun service, so nothing can start it", "services[2]",
           hint="Add an edge {caller: <cloudrun service>, callee: 'w', protocol: launch}."))),
    ("caller-without-env-input", topo([API, B, EV], edges=[edge("ev", "b")]), AT,
     bad(D("TOPOLOGY.EDGE_CALLER_NO_ENV_INPUT",
           "caller 'ev' (kind 'event-worker') has no env_vars input, so it cannot be wired", "edges[0].caller"))),
    ("valid-with-everything",
     topo([API, B, EV, svc("w", "gce-worker", vm={"machine_type": "e2-small"})],
          edges=[edge("api", "b"), edge("api", "ev", "pubsub"), LAUNCH_W],
          resources=[res(BUCKET, "data", use("api", "DATA_BUCKET"), use("w", "DATA_BUCKET")),
                     res(TOPIC, "jobs", use("api", "JOBS_TOPIC")),
                     res(SECRET, "signing", use("api", "SIGNING_SECRET"), initial_value="random")],
          pushes=[push("jobs", "b", "/tasks/run")]), AT,
     good({
         "schema": "service_topology/v1",
         "intent": {
             "services": [
                 {"kind": "cloudrun", "name": "api", "purpose": "", "scaling": None},
                 {"kind": "cloudrun", "name": "b", "purpose": "", "scaling": None},
                 {"kind": "event-worker", "name": "ev", "purpose": "", "scaling": None},
                 {
                     "kind": "gce-worker",
                     "name": "w",
                     "purpose": "",
                     "scaling": None,
                     "vm": {"disk_size_gb": 10, "machine_type": "e2-small", "spot": True},
                 },
             ],
             "primary_service": "api",
             "edges": [
                 {"callee": "b", "caller": "api", "env_key_base": None, "protocol": "http"},
                 {"callee": "ev", "caller": "api", "env_key_base": None, "protocol": "pubsub"},
                 {"callee": "w", "caller": "api", "env_key_base": None, "protocol": "launch"},
             ],
             "resources": [
                 {
                     "consumers": [
                         {"attribute": None, "env_key": "DATA_BUCKET", "service": "api"},
                         {"attribute": None, "env_key": "DATA_BUCKET", "service": "w"},
                     ],
                     "logical_name": "data",
                     "purpose": "",
                     "type": "google_storage_bucket",
                 },
                 {
                     "consumers": [{"attribute": None, "env_key": "JOBS_TOPIC", "service": "api"}],
                     "logical_name": "jobs",
                     "purpose": "",
                     "type": "google_pubsub_topic",
                 },
                 {
                     "consumers": [{"attribute": None, "env_key": "SIGNING_SECRET", "service": "api"}],
                     "initial_value": "random",
                     "logical_name": "signing",
                     "purpose": "",
                     "type": "google_secret_manager_secret",
                 },
             ],
             "pushes": [{"path": "/tasks/run", "service": "b", "topic": "jobs"}],
         },
         "sha256": "d336519f1df3f9f06b6ef5b8c1c9fe61d8fbbdeba29f866f7e135866342a6fe4",
         "archetype": "cloudrun",
         "service_names": ["api", "b", "ev", "w"],
         "http_entrypoint": "api",
     })),
    ("worker-not-launched", topo([API, W]), AT,
     bad(D("TOPOLOGY.WORKER_NOT_LAUNCHED",
           "gce-worker 'w' has no launch edge from a cloudrun service, so nothing can start it", "services[1]",
           hint="Add an edge {caller: <cloudrun service>, callee: 'w', protocol: launch}."))),
    ("worker-not-launched-before-the-primary", topo([W, API]), AT,
     bad(D("TOPOLOGY.WORKER_NOT_LAUNCHED",
           "gce-worker 'w' has no launch edge from a cloudrun service, so nothing can start it", "services[0]",
           hint="Add an edge {caller: <cloudrun service>, callee: 'w', protocol: launch}."))),
    ("worker-as-primary-listed-second", topo([API, W], "w"), AT,
     bad(D("TOPOLOGY.KIND_NOT_ALLOWED_AS_PRIMARY", "service 'w' has kind 'gce-worker', which can only be a secondary",
           "primary_service", hint="A gce-worker is launched by a cloudrun service; make that service the primary."))),
    ("cycle", topo([svc("a"), B], "a", edges=[edge("a", "b"), edge("b", "a")]), AT,
     bad(D("TOPOLOGY.CYCLE", "service calls form a cycle: a -> b -> a", "edges",
           hint="Route one direction through Pub/Sub (pubsub edge to the event-worker) or invert the call; "
                "Invariant 6 forbids A->B->A.", detail="[\"a\", \"b\", \"a\"]"))),
    ("two-cycles", topo([svc("a"), B, C, svc("d"), svc("e")], "a",
                        edges=[edge("a", "b"), edge("b", "a"), edge("c", "d"), edge("d", "c"), edge("a", "e")]), AT,
     bad(D("TOPOLOGY.CYCLE", "service calls form a cycle: a -> b -> a", "edges",
           hint="Route one direction through Pub/Sub (pubsub edge to the event-worker) or invert the call; "
                "Invariant 6 forbids A->B->A.", detail="[\"a\", \"b\", \"a\"]"),
         D("TOPOLOGY.CYCLE", "service calls form a cycle: c -> d -> c", "edges",
           hint="Route one direction through Pub/Sub (pubsub edge to the event-worker) or invert the call; "
                "Invariant 6 forbids A->B->A.", detail="[\"c\", \"d\", \"c\"]"))),

    # --- resources and what reads them
    ("duplicate-resource", topo([API], resources=[res(BUCKET, "data"), res(BUCKET, "data")]), AT,
     bad(D("TOPOLOGY.DUPLICATE_RESOURCE", "resource google_storage_bucket.data is listed more than once",
           "resources[1]"))),
    ("duplicate-resource-consumers-still-checked",
     topo([API], resources=[res(BUCKET, "data", use("api", "DATA")),
                            res(BUCKET, "data", use("api", "DATA"), use("ghost", "OTHER"))]), AT,
     bad(D("TOPOLOGY.DUPLICATE_RESOURCE", "resource google_storage_bucket.data is listed more than once",
           "resources[1]"),
         D("TOPOLOGY.ENV_KEY_COLLISION",
           "'api' would receive DATA twice (resources[0].consumers[0] and resources[1].consumers[0])",
           "resources[1].consumers[0]", symbol="DATA"),
         D("TOPOLOGY.RESOURCE_CONSUMER_UNKNOWN", "consumer 'ghost' is not a listed service",
           "resources[1].consumers[1].service"))),
    ("resource-type-unknown", topo([API], resources=[res("google_spanner_instance", "db", use("ghost", "DB", "zzz"))]),
     AT,
     bad(D("TOPOLOGY.RESOURCE_TYPE_UNKNOWN",
           "resource type 'google_spanner_instance' is not one of ['google_alloydb_instance', "
           "'google_bigquery_dataset', 'google_bigtable_instance', 'google_firestore_database', "
           "'google_pubsub_subscription', 'google_pubsub_topic', 'google_redis_instance', "
           "'google_secret_manager_secret', 'google_sql_database_instance', 'google_storage_bucket', "
           "'google_vertex_ai_endpoint']", "resources[0].type",
           hint="List only catalog types in resources; describe anything else in a service's purpose."))),
    ("initial-value-on-bucket", topo([API], resources=[res(BUCKET, "data", initial_value="random")]), AT,
     bad(D("TOPOLOGY.INITIAL_VALUE_NOT_APPLICABLE",
           "initial_value is set on google_storage_bucket.data; only ['google_secret_manager_secret'] take one",
           "resources[0].initial_value", hint="Remove initial_value from this resource."))),
    ("generated-secret-attribute",
     topo([API], resources=[res(SECRET, "s", use("api", "S_ID", "id"), use("api", "S_SID"), initial_value="random"),
                            res(SECRET, "o", use("api", "O_ID", "id"), initial_value="operator")]), AT,
     bad(D("TOPOLOGY.SECRET_ATTRIBUTE_NOT_GENERATED",
           "S_ID reads 'id' of google_secret_manager_secret.s, whose first version the platform generates; such a "
           "secret exports only ['secret_id']", "resources[0].consumers[0].attribute",
           hint="Read secret_id (omit attribute)."))),
    ("generated-secret-unknown-consumer",
     topo([API], resources=[res(SECRET, "s", use("ghost", "S_ID", "id"), initial_value="random")]), AT,
     bad(D("TOPOLOGY.RESOURCE_CONSUMER_UNKNOWN", "consumer 'ghost' is not a listed service",
           "resources[0].consumers[0].service"),
         D("TOPOLOGY.SECRET_ATTRIBUTE_NOT_GENERATED",
           "S_ID reads 'id' of google_secret_manager_secret.s, whose first version the platform generates; such a "
           "secret exports only ['secret_id']", "resources[0].consumers[0].attribute",
           hint="Read secret_id (omit attribute)."))),
    ("consumer-unknown", topo([API], resources=[res(BUCKET, "data", use("ghost", "DATA", "nope"))]), AT,
     bad(D("TOPOLOGY.RESOURCE_CONSUMER_UNKNOWN", "consumer 'ghost' is not a listed service",
           "resources[0].consumers[0].service"))),
    ("attribute-unsupported", topo([API], resources=[res(BUCKET, "data", use("api", "DATA", "id"))]), AT,
     bad(D("TOPOLOGY.RESOURCE_ATTRIBUTE_UNSUPPORTED",
           "attribute 'id' of google_storage_bucket is not one of ['name']", "resources[0].consumers[0].attribute"))),
    ("worker-resource-unsupported",
     topo([API, W], edges=[LAUNCH_W], resources=[res(REDIS, "cache", use("w", "CACHE_HOST"))]), AT,
     bad(D("TOPOLOGY.WORKER_RESOURCE_UNSUPPORTED",
           "gce-worker 'w' cannot be granted access to google_redis_instance; a worker reads only "
           "['google_bigquery_dataset', 'google_pubsub_subscription', 'google_pubsub_topic', "
           "'google_secret_manager_secret', 'google_storage_bucket']", "resources[0].consumers[0].service"))),
    ("binding-not-rendered", topo([API, EV], resources=[res(BUCKET, "data", use("ev", "PORT"))]), AT,
     good({
         "schema": "service_topology/v1",
         "intent": {
             "services": [
                 {"kind": "cloudrun", "name": "api", "purpose": "", "scaling": None},
                 {"kind": "event-worker", "name": "ev", "purpose": "", "scaling": None},
             ],
             "primary_service": "api",
             "edges": [],
             "resources": [
                 {
                     "consumers": [{"attribute": None, "env_key": "PORT", "service": "ev"}],
                     "logical_name": "data",
                     "purpose": "",
                     "type": "google_storage_bucket",
                 },
             ],
         },
         "sha256": "c895b531516a246ff453340c7c88237bb93df5fa8cd3e65e9b5a646983197482",
         "archetype": "cloudrun",
         "service_names": ["api", "ev"],
         "http_entrypoint": "api",
     },
          D("TOPOLOGY.BINDING_NOT_RENDERED",
            "'ev' (kind 'event-worker') has no env_vars input; PORT is not rendered by the platform",
            "resources[0].consumers[0]", severity="warning"))),
    ("binding-typed-only",
     topo([API], resources=[res(SQL, "db", use("api", "DB_PASSWORD_SECRET_ID", "password_secret_id"))]), AT,
     good({
         "schema": "service_topology/v1",
         "intent": {
             "services": [{"kind": "cloudrun", "name": "api", "purpose": "", "scaling": None}],
             "primary_service": "api",
             "edges": [],
             "resources": [
                 {
                     "consumers": [
                         {"attribute": "password_secret_id", "env_key": "DB_PASSWORD_SECRET_ID", "service": "api"},
                     ],
                     "logical_name": "db",
                     "purpose": "",
                     "type": "google_sql_database_instance",
                 },
             ],
         },
         "sha256": "1b945494603ee0e9af283f93df1ee7f81893f88742de74f443ee110156328e30",
         "archetype": "cloudrun",
         "service_names": ["api"],
         "http_entrypoint": "api",
     },
          D("TOPOLOGY.BINDING_TYPED_ONLY",
            "DB_PASSWORD_SECRET_ID reads 'password_secret_id' of google_sql_database_instance, which only the "
            "golden module exports: it is bound when the workload's infrastructure is typed (generate mode), not "
            "on the classic path", "resources[0].consumers[0].attribute", severity="warning"))),
    ("binding-typed-only-still-bound",
     topo([API], resources=[res(SQL, "db", use("api", "DB_PASSWORD_SECRET_ID", "password_secret_id")),
                            res(BUCKET, "data", use("api", "DB_PASSWORD_SECRET_ID"))]), AT,
     bad(D("TOPOLOGY.BINDING_TYPED_ONLY",
           "DB_PASSWORD_SECRET_ID reads 'password_secret_id' of google_sql_database_instance, which only the "
           "golden module exports: it is bound when the workload's infrastructure is typed (generate mode), not on "
           "the classic path", "resources[0].consumers[0].attribute", severity="warning"),
         D("TOPOLOGY.ENV_KEY_COLLISION",
           "'api' would receive DB_PASSWORD_SECRET_ID twice (resources[0].consumers[0] and "
           "resources[1].consumers[0])", "resources[1].consumers[0]", symbol="DB_PASSWORD_SECRET_ID"))),

    # --- pushes
    ("push-topic-unknown",
     topo([API], resources=[res(BUCKET, "data")],
          pushes=[push("jobs", "api", "/a"), push("jobs", "api", "/a"), push("data", "api", "/a")]), AT,
     bad(D("TOPOLOGY.PUSH_TOPIC_UNKNOWN", "push topic 'jobs' is not a listed google_pubsub_topic resource",
           "pushes[0].topic", symbol="jobs",
           hint="Set topic to the logical_name of a google_pubsub_topic entry of resources (add that resource if "
                "the workload has none)."),
         D("TOPOLOGY.PUSH_TOPIC_UNKNOWN", "push topic 'jobs' is not a listed google_pubsub_topic resource",
           "pushes[1].topic", symbol="jobs",
           hint="Set topic to the logical_name of a google_pubsub_topic entry of resources (add that resource if "
                "the workload has none)."),
         D("TOPOLOGY.PUSH_TOPIC_UNKNOWN", "push topic 'data' is not a listed google_pubsub_topic resource",
           "pushes[2].topic", symbol="data",
           hint="Set topic to the logical_name of a google_pubsub_topic entry of resources (add that resource if "
                "the workload has none)."))),
    ("duplicate-push", topo([API], resources=[JOBS], pushes=[push("jobs", "api", "/a"), push("jobs", "api", "/b")]), AT,
     bad(D("TOPOLOGY.DUPLICATE_PUSH",
           "topic 'jobs' pushes more than once (pushes[0] and pushes[1]); a topic has one push subscription",
           "pushes[1]", symbol="jobs"))),
    ("repeated-push-names-the-first",
     topo([API], resources=[JOBS], pushes=[push("jobs", "api", "/a"), push("ghost_topic", "api", "/a"),
                                           push("jobs", "api", "/b"), push("jobs", "api", "/c")]), AT,
     bad(D("TOPOLOGY.DUPLICATE_PUSH",
           "topic 'jobs' pushes more than once (pushes[0] and pushes[2]); a topic has one push subscription",
           "pushes[2]", symbol="jobs"),
         D("TOPOLOGY.DUPLICATE_PUSH",
           "topic 'jobs' pushes more than once (pushes[0] and pushes[3]); a topic has one push subscription",
           "pushes[3]", symbol="jobs"),
         D("TOPOLOGY.PUSH_TOPIC_UNKNOWN", "push topic 'ghost_topic' is not a listed google_pubsub_topic resource",
           "pushes[1].topic", symbol="ghost_topic",
           hint="Set topic to the logical_name of a google_pubsub_topic entry of resources (add that resource if "
                "the workload has none)."))),
    ("push-service-unknown", topo([API], resources=[JOBS], pushes=[push("jobs", "ghost", "/a")]), AT,
     bad(D("TOPOLOGY.PUSH_UNKNOWN_SERVICE", "push service 'ghost' is not a listed service", "pushes[0].service",
           symbol="ghost"))),
    ("push-target-unsupported", topo([API, EV], resources=[JOBS], pushes=[push("jobs", "ev", "/a")]), AT,
     bad(D("TOPOLOGY.PUSH_TARGET_UNSUPPORTED",
           "a push cannot target 'ev' (kind 'event-worker'); pushes go to a cloudrun service of this workload",
           "pushes[0].service", symbol="ev",
           hint="The event-worker reads its own pull subscription: describe that with a pubsub edge instead."))),
    ("push-path-invalid",
     topo([API], resources=[res(TOPIC, "t1"), res(TOPIC, "t2"), res(TOPIC, "t3")],
          pushes=[push("t1", "api", "tasks"), push("t2", "api", "/a/../b"), push("t3", "api", "/a//b")]), AT,
     bad(D("TOPOLOGY.PUSH_PATH_INVALID",
           "push path 'tasks' is not a literal URL path that starts with / (letters, digits and ._~!&'()*+,;=/- "
           "only; no empty, \".\" or \"..\" segment)", "pushes[0].path",
           hint="Use the exact endpoint path of the service that receives the push, e.g. /api/v1/tasks/process."),
         D("TOPOLOGY.PUSH_PATH_INVALID",
           "push path '/a/../b' is not a literal URL path that starts with / (letters, digits and ._~!&'()*+,;=/- "
           "only; no empty, \".\" or \"..\" segment)", "pushes[1].path",
           hint="Use the exact endpoint path of the service that receives the push, e.g. /api/v1/tasks/process."),
         D("TOPOLOGY.PUSH_PATH_INVALID",
           "push path '/a//b' is not a literal URL path that starts with / (letters, digits and ._~!&'()*+,;=/- "
           "only; no empty, \".\" or \"..\" segment)", "pushes[2].path",
           hint="Use the exact endpoint path of the service that receives the push, e.g. /api/v1/tasks/process."))),
    ("push-all-wrong", topo([API], pushes=[push("jobs", "ghost", "x")]), AT,
     bad(D("TOPOLOGY.PUSH_PATH_INVALID",
           "push path 'x' is not a literal URL path that starts with / (letters, digits and ._~!&'()*+,;=/- only; "
           "no empty, \".\" or \"..\" segment)", "pushes[0].path",
           hint="Use the exact endpoint path of the service that receives the push, e.g. /api/v1/tasks/process."),
         D("TOPOLOGY.PUSH_TOPIC_UNKNOWN", "push topic 'jobs' is not a listed google_pubsub_topic resource",
           "pushes[0].topic", symbol="jobs",
           hint="Set topic to the logical_name of a google_pubsub_topic entry of resources (add that resource if "
                "the workload has none)."),
         D("TOPOLOGY.PUSH_UNKNOWN_SERVICE", "push service 'ghost' is not a listed service", "pushes[0].service",
           symbol="ghost"))),

    # --- environment names each service receives
    ("edges-same-env-base",
     topo([API, B, C], edges=[edge("api", "b", env_key_base="SVC"), edge("api", "c", env_key_base="SVC")]), AT,
     bad(D("TOPOLOGY.ENV_KEY_COLLISION", "'api' would receive SVC_AUDIENCE twice (edges[1] and edges[0])", "edges[1]",
           symbol="SVC_AUDIENCE"),
         D("TOPOLOGY.ENV_KEY_COLLISION", "'api' would receive SVC_URL twice (edges[1] and edges[0])", "edges[1]",
           symbol="SVC_URL"))),
    ("edge-against-resource",
     topo([API, B], edges=[edge("api", "b")], resources=[res(BUCKET, "data", use("api", "B_URL"))]), AT,
     bad(D("TOPOLOGY.ENV_KEY_COLLISION", "'api' would receive B_URL twice (edges[0] and resources[0].consumers[0])",
           "edges[0]", symbol="B_URL"))),
    ("pubsub-to-cloudrun-collides",
     topo([API, B], edges=[edge("api", "b", "pubsub")], resources=[res(BUCKET, "data", use("api", "B_TOPIC"))]), AT,
     bad(D("TOPOLOGY.EDGE_CALLEE_UNSUPPORTED",
           "a 'pubsub' edge cannot target 'b' (kind 'cloudrun'); http edges target cloudrun services, pubsub edges "
           "target the event-worker, launch edges target a gce-worker", "edges[0].callee"),
         D("TOPOLOGY.ENV_KEY_COLLISION", "'api' would receive B_TOPIC twice (edges[0] and resources[0].consumers[0])",
           "edges[0]", symbol="B_TOPIC",
           hint="a pubsub edge already gives the caller B_TOPIC (the platform creates that topic); drop the other "
                "binding (resources[0].consumers[0]) or set a different env_key_base on this edge."))),
    ("rejected-edge-own-env-base",
     topo([API, B], edges=[edge("api", "b", "pubsub", env_key_base="X")],
          resources=[res(BUCKET, "data", use("api", "X_TOPIC"))]), AT,
     bad(D("TOPOLOGY.EDGE_CALLEE_UNSUPPORTED",
           "a 'pubsub' edge cannot target 'b' (kind 'cloudrun'); http edges target cloudrun services, pubsub edges "
           "target the event-worker, launch edges target a gce-worker", "edges[0].callee"),
         D("TOPOLOGY.ENV_KEY_COLLISION", "'api' would receive X_TOPIC twice (edges[0] and resources[0].consumers[0])",
           "edges[0]", symbol="X_TOPIC",
           hint="a pubsub edge already gives the caller X_TOPIC (the platform creates that topic); drop the other "
                "binding (resources[0].consumers[0]) or set a different env_key_base on this edge."))),
    ("http-to-event-worker-collides",
     topo([API, EV], edges=[edge("api", "ev")], resources=[res(BUCKET, "data", use("api", "EV_URL"))]), AT,
     bad(D("TOPOLOGY.EDGE_CALLEE_UNSUPPORTED",
           "a 'http' edge cannot target 'ev' (kind 'event-worker'); http edges target cloudrun services, pubsub "
           "edges target the event-worker, launch edges target a gce-worker", "edges[0].callee"),
         D("TOPOLOGY.ENV_KEY_COLLISION", "'api' would receive EV_URL twice (edges[0] and resources[0].consumers[0])",
           "edges[0]", symbol="EV_URL",
           hint="an http edge already gives the caller EV_URL (the callee service's URL); drop the other binding "
                "(resources[0].consumers[0]) or set a different env_key_base on this edge."))),
    ("launch-of-cloudrun-collides",
     topo([API, B], edges=[edge("api", "b", "launch")], resources=[res(BUCKET, "data", use("api", "B_ZONE"))]), AT,
     bad(D("TOPOLOGY.EDGE_CALLEE_UNSUPPORTED",
           "a 'launch' edge cannot target 'b' (kind 'cloudrun'); http edges target cloudrun services, pubsub edges "
           "target the event-worker, launch edges target a gce-worker", "edges[0].callee"),
         D("TOPOLOGY.ENV_KEY_COLLISION", "'api' would receive B_ZONE twice (edges[0] and resources[0].consumers[0])",
           "edges[0]", symbol="B_ZONE",
           hint="a launch edge already gives the caller B_ZONE (the worker's launch settings); drop the other "
                "binding (resources[0].consumers[0]) or set a different env_key_base on this edge."))),
    ("rejected-edge-then-owner",
     topo([API, B, EV], edges=[edge("api", "b", "pubsub"), edge("api", "ev", "pubsub", env_key_base="B")]), AT,
     bad(D("TOPOLOGY.EDGE_CALLEE_UNSUPPORTED",
           "a 'pubsub' edge cannot target 'b' (kind 'cloudrun'); http edges target cloudrun services, pubsub edges "
           "target the event-worker, launch edges target a gce-worker", "edges[0].callee"),
         D("TOPOLOGY.ENV_KEY_COLLISION", "'api' would receive B_TOPIC twice (edges[1] and edges[0])", "edges[1]",
           symbol="B_TOPIC",
           hint="a pubsub edge already gives the caller B_TOPIC (the platform creates that topic); drop the other "
                "binding (edges[0]) or set a different env_key_base on this edge."))),
    ("owner-then-rejected-edge",
     topo([API, B, EV], edges=[edge("api", "ev", "pubsub", env_key_base="B"), edge("api", "b", "pubsub")]), AT,
     bad(D("TOPOLOGY.EDGE_CALLEE_UNSUPPORTED",
           "a 'pubsub' edge cannot target 'b' (kind 'cloudrun'); http edges target cloudrun services, pubsub edges "
           "target the event-worker, launch edges target a gce-worker", "edges[1].callee"),
         D("TOPOLOGY.ENV_KEY_COLLISION", "'api' would receive B_TOPIC twice (edges[1] and edges[0])", "edges[1]",
           symbol="B_TOPIC",
           hint="a pubsub edge already gives the caller B_TOPIC (the platform creates that topic); drop the other "
                "binding (edges[0]) or set a different env_key_base on this edge."))),
    ("two-rejected-edges-do-not-collide",
     topo([API, B, C], edges=[edge("api", "b", "pubsub"), edge("api", "c", "pubsub", env_key_base="B")]), AT,
     bad(D("TOPOLOGY.EDGE_CALLEE_UNSUPPORTED",
           "a 'pubsub' edge cannot target 'b' (kind 'cloudrun'); http edges target cloudrun services, pubsub edges "
           "target the event-worker, launch edges target a gce-worker", "edges[0].callee"),
         D("TOPOLOGY.EDGE_CALLEE_UNSUPPORTED",
           "a 'pubsub' edge cannot target 'c' (kind 'cloudrun'); http edges target cloudrun services, pubsub edges "
           "target the event-worker, launch edges target a gce-worker", "edges[1].callee"))),
    ("two-resources-same-env-key",
     topo([API], resources=[res(BUCKET, "d1", use("api", "DATA")), res(BUCKET, "d2", use("api", "DATA"))]), AT,
     bad(D("TOPOLOGY.ENV_KEY_COLLISION",
           "'api' would receive DATA twice (resources[0].consumers[0] and resources[1].consumers[0])",
           "resources[1].consumers[0]", symbol="DATA"))),
    ("reserved-env-key", topo([API], resources=[res(BUCKET, "data", use("api", "PORT"))]), AT,
     bad(D("TOPOLOGY.ENV_KEY_RESERVED", "PORT on 'api' is set by the platform itself", "resources[0].consumers[0]",
           symbol="PORT"))),
    ("derived-env-key-too-long", topo([API, B], edges=[edge("api", "b", env_key_base="A" * 60)]), AT,
     bad(D("TOPOLOGY.SCHEMA_INVALID",
           "derived env key 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA_AUDIENCE' on 'api' is "
           "not a valid name", "edges[0]"),
         D("TOPOLOGY.SCHEMA_INVALID",
           "derived env key 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA_URL' on 'api' is not a "
           "valid name", "edges[0]"))),
    ("rejected-consumer-still-collides",
     topo([API, B], edges=[edge("api", "b")], resources=[res(BUCKET, "data", use("api", "B_URL", "id"))]), AT,
     bad(D("TOPOLOGY.ENV_KEY_COLLISION", "'api' would receive B_URL twice (edges[0] and resources[0].consumers[0])",
           "resources[0].consumers[0]", symbol="B_URL"),
         D("TOPOLOGY.RESOURCE_ATTRIBUTE_UNSUPPORTED",
           "attribute 'id' of google_storage_bucket is not one of ['name']", "resources[0].consumers[0].attribute"))),

    # --- compute already in the repository
    ("existing-kept", topo([API]), {**AT, "existing": (module("compute", "cloudrun", "api"),)},
     good({
         "schema": "service_topology/v1",
         "intent": {
             "services": [{"kind": "cloudrun", "name": "api", "purpose": "", "scaling": None}],
             "primary_service": "api",
             "edges": [],
             "resources": [],
         },
         "sha256": "821bb564cdbac62c39a951802fe687691df42048492df017cd392111993af9e8",
         "archetype": "cloudrun",
         "service_names": ["api"],
         "http_entrypoint": "api",
     })),
    ("existing-removed", topo([API]),
     {**AT, "existing": (module("compute", "cloudrun", "api"), module("compute_old", "cloudrun", "old"))},
     bad(D("TOPOLOGY.COMPUTE_REMOVED",
           "existing module.compute_old (cloudrun) has no service 'old' in the new topology",
           cls="BROWNFIELD_CONFLICT", symbol="module.compute_old",
           hint="Removing a deployed service needs decommission (FD-4Q). Re-plan with every existing service kept: "
                "module.compute=cloudrun:api, module.compute_old=cloudrun:old."))),
    ("existing-removal-approved", topo([API]),
     {**AT, "existing": (module("compute", "cloudrun", "api"), module("compute_old", "cloudrun", "old")),
      "approved_removals": ["module.compute_old"]},
     good({
         "schema": "service_topology/v1",
         "intent": {
             "services": [{"kind": "cloudrun", "name": "api", "purpose": "", "scaling": None}],
             "primary_service": "api",
             "edges": [],
             "resources": [],
         },
         "sha256": "821bb564cdbac62c39a951802fe687691df42048492df017cd392111993af9e8",
         "archetype": "cloudrun",
         "service_names": ["api"],
         "http_entrypoint": "api",
     })),
    ("existing-empty", topo([API]), {**AT, "existing": []},
     good({
         "schema": "service_topology/v1",
         "intent": {
             "services": [{"kind": "cloudrun", "name": "api", "purpose": "", "scaling": None}],
             "primary_service": "api",
             "edges": [],
             "resources": [],
         },
         "sha256": "821bb564cdbac62c39a951802fe687691df42048492df017cd392111993af9e8",
         "archetype": "cloudrun",
         "service_names": ["api"],
         "http_entrypoint": "api",
     })),
    ("existing-removed-and-self-edge", topo([API], edges=[edge("api", "api")]),
     {**AT, "existing": (module("compute", "cloudrun", "api"), module("compute_old", "cloudrun", "old"))},
     bad(D("TOPOLOGY.COMPUTE_REMOVED",
           "existing module.compute_old (cloudrun) has no service 'old' in the new topology",
           cls="BROWNFIELD_CONFLICT", symbol="module.compute_old",
           hint="Removing a deployed service needs decommission (FD-4Q). Re-plan with every existing service kept: "
                "module.compute=cloudrun:api, module.compute_old=cloudrun:old."),
         D("TOPOLOGY.SELF_EDGE", "service 'api' calls itself", "edges[0]"))),
]


def run(raw, **kw):
    """Validate and check that the inputs were left as they were."""
    before = copy.deepcopy((raw, kw.get("existing")))
    out = st.validate_service_topology(raw, product_id=PID, **kw)
    assert (raw, kw.get("existing")) == before
    return out


def snap(vt, diags):
    return {"vt": None if vt is None else {"product_id": vt.product_id, "record": vt.as_record()},
            "diags": [d.model_dump(mode="json") for d in diags]}


def test_case_ids_are_unique():
    ids = [c[0] for c in CASES]
    assert len(ids) == len(set(ids)) == 72


@pytest.mark.parametrize("raw, kw, expected", [c[1:] for c in CASES], ids=[c[0] for c in CASES])
def test_the_whole_answer(raw, kw, expected):
    assert snap(*run(raw, **kw)) == expected


def test_an_intent_instance_is_used_as_given():
    raw = ServiceTopologyIntent.model_validate(topo([API]))
    vt, _ = run(raw, **AT)
    assert vt.intent is raw


def test_the_repository_guard_gets_the_facts_of_this_call(monkeypatch):
    """The guard reads no product id today, so no finding can show a wrong one: what it is given is checked here."""
    given = []
    monkeypatch.setattr(st, "_brownfield", lambda *args: given.append(args[:-1]))   # the last one reports findings
    raw, kept = topo([B, API]), module("compute", "cloudrun", "api")
    vt, diags = st.validate_service_topology(raw, product_id="another-shop", existing=(kept,),
                                             approved_removals=iter(["module.compute_old"]))
    assert given == [(ServiceTopologyIntent.model_validate(raw), {"b": "cloudrun", "api": "cloudrun"}, "api",
                      "another-shop", [kept], {"module.compute_old"})]
    assert (vt.product_id, diags) == ("another-shop", [])


# ------------------------------------------------------------------------------------------------ every line runs
PARENT = "validate_service_topology"
# The module's own functions the validator calls that are not part of it (each has its own tests).
OUT_OF_SCOPE = {"_diag", "_loc", "_sorted", "_brownfield", "topology_sha256", "worker_short_name",
                "strongly_connected_components", "_cycle_path", "_caller_can_bind", "push_path_ok", "_env_key_ok",
                "env_base"}
# (function, stripped source line) -> why no input reaches it. Keep empty unless that is proven.
UNREACHABLE = {}


def _validator_functions(tree):
    """The validator and the steps it calls by plain name, checked to sit right after it in the file."""
    funcs = {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}
    assert OUT_OF_SCOPE <= set(funcs), f"renamed: {sorted(OUT_OF_SCOPE - set(funcs))}"
    called = {n.func.id for n in ast.walk(funcs[PARENT]) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
    steps = (called & set(funcs)) - OUT_OF_SCOPE
    first, last = funcs[PARENT].lineno, funcs["_env_key_ok"].lineno
    misplaced = [n for n in steps if not first < funcs[n].lineno < last]
    assert not misplaced, f"not between {PARENT} and _env_key_ok: {sorted(misplaced)}"
    return {PARENT} | steps


def _code_objects(code):
    out = [code]
    for const in code.co_consts:
        if hasattr(const, "co_consts"):
            out += _code_objects(const)
    return out


def _lines_run(codes):
    """(code object, line) pairs executed while every case is replayed."""
    seen = set()

    def local(frame, event, _arg):
        if event == "line":
            seen.add((frame.f_code, frame.f_lineno))
        return local

    previous = sys.gettrace()
    sys.settrace(lambda frame, _event, _arg: local if frame.f_code in codes else None)
    try:
        for _, raw, kw, _ in CASES:
            run(raw, **kw)
    finally:
        sys.settrace(previous)
    return seen


def test_every_line_of_the_validator_runs():
    with open(st.__file__, encoding="utf-8") as fh:
        text = fh.read()
    source = text.splitlines()
    owner = {code: name for name in _validator_functions(ast.parse(text))
             for code in _code_objects(getattr(st, name).__code__)}
    wanted = {(code, line) for code in owner for _, _, line in code.co_lines()
              if line is not None and line != code.co_firstlineno}
    missing = sorted({(line, source[line - 1].strip()) for code, line in wanted - _lines_run(set(owner))
                      if (owner[code], source[line - 1].strip()) not in UNREACHABLE})
    assert len(wanted) > 100 and not missing, missing
