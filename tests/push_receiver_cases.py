"""PUSH-RECEIVER-INTERNAL (P10-FD281 option A): topologies shared by the push receiver tests. `shop` is the product, its
primary service and its HTTP entrypoint."""
import copy

PID = "shop"
PUSH_PATH = "/api/v1/tasks/process"
EVENTS = {"type": "google_pubsub_topic", "logical_name": "events", "purpose": "events",
          "consumers": [{"service": "shop", "env_key": "EVENTS_TOPIC", "attribute": "id"}]}
UPLOADS = {"type": "google_storage_bucket", "logical_name": "uploads", "purpose": "payloads",
           "consumers": [{"service": "shop", "env_key": "UPLOADS_BUCKET", "attribute": None},
                         {"service": "worker", "env_key": "UPLOADS_BUCKET", "attribute": None}]}


def topo(target="worker", *, services=(("shop", "cloudrun"), ("worker", "cloudrun")), edges=(), resources=(EVENTS,),
         path=PUSH_PATH, primary="shop"):
    """One topic pushed to `target` (None = no push)."""
    out = {"services": [{"name": n, "kind": k} for n, k in services], "primary_service": primary,
           "edges": [{"caller": a, "callee": b, "protocol": p} for a, b, p in edges],
           "resources": [copy.deepcopy(r) for r in resources]}
    if target is not None:
        out["pushes"] = [{"topic": "events", "service": target, "path": path}]
    return out


TWO_SERVICE = topo()                                              # example 01 under option A
ONE_SERVICE = topo("shop", services=(("shop", "cloudrun"),))      # example 01 before: the push goes to the entrypoint
HTTP_CALLEE = topo(edges=(("shop", "worker", "http"),))           # the push target is also called over http
NO_PUSH = topo(None)


def vt_of(raw, pid=PID):
    from shared.service_topology import validate_service_topology
    vt, diags = validate_service_topology(raw, product_id=pid)
    assert vt is not None, [(d.code, d.message) for d in diags]
    return vt


def with_workload(client):
    """A MagicMock Firestore client whose documents exist and are empty: the architect's stage reads the workload's
    access mode before any model call, and `{}` is a workload without an access record."""
    client.collection.return_value.document.return_value.get.return_value.to_dict.return_value = {}
    return client


def record_of(raw):
    vt = vt_of(raw)
    return {"schema": "architect_compute_intent/v2", "target_compute_services": list(vt.names), "bundle_id": None,
            "compute_archetype": vt.archetype, "service_topology": vt.as_record()}
