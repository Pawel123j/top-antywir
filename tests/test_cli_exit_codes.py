"""Exit codes of ``top-antywir scan`` (README: 0 clean, 1 suspicious or scan
errors, 2 infected), driven through the public ``cli.main`` entry point."""
from __future__ import annotations

import hashlib
import json
import os

import pytest

from top_antywir import cli
from top_antywir.scanner import Scanner
from top_antywir.signatures import HashSignature

_INFECTED = b"\x10TOP-ANTYWIR-EXIT-CODE-FIXTURE\x20" * 3


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    profile = tmp_path / "profile"
    for name in ("HOME", "USERPROFILE", "LOCALAPPDATA", "XDG_DATA_HOME", "XDG_STATE_HOME"):
        monkeypatch.setenv(name, str(profile))
    signature = HashSignature("Exit-Test", hashlib.sha256(_INFECTED).hexdigest(), "high", "t")
    monkeypatch.setattr(
        cli, "Scanner", lambda: Scanner(hash_signatures=(signature,), pattern_signatures=()),
    )


def _scan(target, capsys) -> tuple[int, list[dict]]:
    code = cli.main(["scan", str(target), "--json"])
    return code, json.loads(capsys.readouterr().out)


def _deny_reads(monkeypatch, name: str) -> None:
    real = Scanner._hash_and_sample

    def maybe_deny(self, path):
        if path.name == name:
            raise PermissionError(13, "Permission denied", str(path))
        return real(self, path)

    monkeypatch.setattr(Scanner, "_hash_and_sample", maybe_deny)


def test_empty_directory_is_a_complete_clean_scan(tmp_path, capsys):
    empty = tmp_path / "empty"
    empty.mkdir()
    assert _scan(empty, capsys) == (0, [])


def test_unreadable_file_is_a_scan_error(tmp_path, capsys, monkeypatch):
    target = tmp_path / "scan"
    target.mkdir()
    (target / "ok.txt").write_text("hello\n")
    (target / "locked.txt").write_text("hello\n")
    _deny_reads(monkeypatch, "locked.txt")

    code, results = _scan(target, capsys)

    assert code == 1
    by_name = {os.path.basename(r["path"]): r for r in results}
    assert by_name["ok.txt"]["verdict"] == "clean"
    assert by_name["locked.txt"]["verdict"] == "error"
    assert "Permission denied" in by_name["locked.txt"]["error"]
    # Single file target: same code as inside a directory.
    assert _scan(target / "locked.txt", capsys)[0] == 1


def test_infected_result_outranks_scan_error(tmp_path, capsys, monkeypatch):
    target = tmp_path / "scan"
    target.mkdir()
    (target / "bad.bin").write_bytes(_INFECTED)
    (target / "locked.txt").write_text("hello\n")
    _deny_reads(monkeypatch, "locked.txt")
    assert _scan(target, capsys)[0] == 2


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0,
                    reason="needs a non-root POSIX user for real permission denial")
def test_real_permission_denial_exit_code(tmp_path, capsys):
    locked = tmp_path / "locked.txt"
    locked.write_text("hello\n")
    locked.chmod(0)
    try:
        assert _scan(locked, capsys)[0] == 1
    finally:
        locked.chmod(0o600)
