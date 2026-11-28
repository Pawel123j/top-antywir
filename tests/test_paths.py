"""Default storage locations stay inside the active (temporary) profile."""
from __future__ import annotations

import hashlib
from pathlib import Path

from top_antywir import paths
from top_antywir.audit import AuditLog
from top_antywir.quarantine import Quarantine
from top_antywir.scanner import Scanner
from top_antywir.signature_store import signatures_dir
from top_antywir.signatures import HashSignature


def _inside(path: Path, root: Path) -> bool:
    return path.resolve().is_relative_to(root.resolve())


def test_default_locations_follow_the_profile(temporary_profile):
    profile = temporary_profile.parent
    for location in (
        paths.user_data_dir(), paths.quarantine_dir(), paths.log_dir(), signatures_dir(),
    ):
        assert _inside(location, profile), location


def test_default_writes_land_in_the_profile(temporary_profile, tmp_path):
    profile = temporary_profile.parent
    payload = b"\x10TOP-ANTYWIR-PROFILE-ISOLATION\x20" * 3
    source = tmp_path / "scan" / "sample.bin"
    source.parent.mkdir()
    source.write_bytes(payload)
    scanner = Scanner(
        hash_signatures=(HashSignature("Profile-Test", hashlib.sha256(payload).hexdigest(),
                                       "high", "test"),),
        pattern_signatures=(),
    )

    # No explicit paths: exactly what the CLI and GUI construct.
    audit = AuditLog()
    quarantine = Quarantine(audit=audit)
    item = quarantine.add(scanner.scan_file(source))
    assert quarantine.restore(item.item_id).read_bytes() == payload

    assert _inside(audit.path, profile)
    assert _inside(quarantine.root, profile)
    assert [entry.event for entry in audit.read_recent()] == [
        "quarantine.restore", "quarantine.add",
    ]
