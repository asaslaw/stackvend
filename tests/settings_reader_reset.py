"""P8-FD198: reset every loaded copy of the platform-settings reader (used by tests/conftest.py before each test).

shared/settings.py keeps process-wide state (a good value for 60 s, the last failed read for 5 s). Only the 8 tracked
copies of settings.py are reset, matched by real path after a cheap attribute filter: a realpath of every
sys.modules entry would cost ~25 ms per test."""
import os
import sys

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

SETTINGS_COPIES_REL = (
    "shared/settings.py",
    "apps/billing-alert-drain/shared/settings.py",
    "apps/control-center/shared/settings.py",
    "apps/finops-enforcer/shared/settings.py",
    "apps/orchestrator-gateway/shared/settings.py",
    "apps/project-vending/shared/settings.py",
    "apps/spec-ingestion/shared/settings.py",
    "mcp-servers/terraform/shared/settings.py",
)
SETTINGS_COPIES = frozenset(os.path.realpath(os.path.join(REPO_ROOT, rel)) for rel in SETTINGS_COPIES_REL)


def loaded_settings_copies(modules=None):
    """The loaded modules that are one of the tracked settings.py copies (each once, whatever name it is loaded
    under)."""
    found = {}
    for mod in list((sys.modules if modules is None else modules).values()):
        try:
            d = vars(mod)
        except TypeError:  # no __dict__ (None placeholders in sys.modules, C objects)
            continue
        if "_SETTINGS_CACHE" not in d or not callable(d.get("invalidate_settings_cache")):
            continue
        path = d.get("__file__")
        if isinstance(path, str) and os.path.realpath(path) in SETTINGS_COPIES:
            found[id(mod)] = mod
    return list(found.values())


def reset_settings_readers(modules=None):
    """Clear the cached value, its time and the remembered failure of every loaded settings copy."""
    for mod in loaded_settings_copies(modules):
        mod.invalidate_settings_cache()
