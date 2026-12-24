"""The workload paths the platform writes itself, whatever a model answered for them.

The assembly removes a model-written file at one of these paths and renders its own (handler: the CI workflows and the
topology review file; a `cloudbuild.yaml` is removed and not replaced). A swarm junior therefore does not fail when its
answer leaves one out. Exact paths and one directory prefix, the rule the assembly has always applied.
"""

try:
    from shared.service_topology import TOPOLOGY_JSON_PATH
except ImportError:  # pragma: no cover
    from ..shared.service_topology import TOPOLOGY_JSON_PATH  # type: ignore

CLOUDBUILD_PATH = "cloudbuild.yaml"
WORKFLOWS_PREFIX = ".github/workflows/"


def is_platform_owned(path: str) -> bool:
    return path == TOPOLOGY_JSON_PATH or path == CLOUDBUILD_PATH or path.startswith(WORKFLOWS_PREFIX)
