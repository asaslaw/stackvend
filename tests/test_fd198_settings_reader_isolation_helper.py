"""P8-FD198 test 6: tests/platform_settings_defaults.py still applies on top of the per-test reset (it is a module
fixture, set up after the tests/conftest.py autouse reset), so a settings read returns the defaults without a read."""
import hermetic_guard  # noqa: F401,E402  (must stay the first import: tests/hermetic_guard.py)
from platform_settings_defaults import default_platform_settings  # noqa: F401,E402  (autouse fixture)

import os
import sys

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO not in sys.path:
    sys.path.insert(0, REPO)

import shared.settings as S  # noqa: E402


def test_6_helper_wins_over_the_reset(monkeypatch):
    def _never(project_id):
        raise AssertionError("the pinned defaults must answer; no document read")
    monkeypatch.setattr(S, "_read_stored_document", _never)
    assert S.get_platform_settings() == S.PlatformSettings()
    assert S.get_platform_settings(strict=True) == S.PlatformSettings()
