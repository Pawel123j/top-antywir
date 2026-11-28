"""Run every test inside a throw-away user profile.

All persistent writes of Top Antywir (quarantine, audit log, signature
packs, scheduler units) and of its GUI dependencies (customtkinter copies
fonts into ``~/.fonts``) are derived from these variables. Pointing them at
``tmp_path`` keeps a test run from touching the developer's real profile,
even when a test forgets to inject an explicit path.
"""
from __future__ import annotations

import pytest

PROFILE_VARIABLES = {
    "HOME": "home",
    "USERPROFILE": "home",
    "APPDATA": "home/AppData/Roaming",
    "LOCALAPPDATA": "home/AppData/Local",
    "XDG_CONFIG_HOME": "home/.config",
    "XDG_DATA_HOME": "home/.local/share",
    "XDG_STATE_HOME": "home/.local/state",
    "XDG_CACHE_HOME": "home/.cache",
}


@pytest.fixture(autouse=True)
def temporary_profile(tmp_path_factory, monkeypatch):
    root = tmp_path_factory.mktemp("profile")
    for name, relative in PROFILE_VARIABLES.items():
        path = root / relative
        path.mkdir(parents=True, exist_ok=True)
        monkeypatch.setenv(name, str(path))
    return root / "home"
