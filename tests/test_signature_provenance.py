"""Signature-pack identity in scan reports and explaining report differences.

Every sample here is inert text containing made-up marker words; nothing is
executed. The packs are synthetic and only match those markers.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from top_antywir import cli
from top_antywir import signature_store as store
from top_antywir.report import render_html_report
from top_antywir.scan_report import diff_reports, load_scan_report
from top_antywir.scanner import Scanner, Verdict

SAMPLE_TEXT = (
    "Inert test sample for Top Antywir. Never executed.\n"
    "marker: TA-SAFE-ALPHA\n"
    "marker: TA-SAFE-BETA\n"
)


def _pack(version: str, patterns: list[dict], hashes: list[dict] | None = None) -> dict:
    return {"name": "demo-pack", "version": version, "hashes": hashes or [],
            "patterns": patterns}


ALPHA = {"name": "Demo-Alpha", "regex": "TA-SAFE-ALPHA", "severity": "low",
         "description": "Synthetic marker A."}
BETA = {"name": "Demo-Beta", "regex": "TA-SAFE-BETA", "severity": "medium",
        "description": "Synthetic marker B."}


def _install(tmp_path: Path, pack: dict) -> None:
    src = tmp_path / "src" / "demo-pack.json"
    src.parent.mkdir(exist_ok=True)
    src.write_text(json.dumps(pack), encoding="utf-8")
    assert cli.main(["signatures", "import", str(src)]) == 0


def _scan_report(target: Path, out: Path, capsys) -> dict:
    cli.main(["scan", str(target), "--no-progress", "--report", str(out)])
    capsys.readouterr()
    return load_scan_report(out)


def _finding_sources(report: dict) -> set[tuple[str, str]]:
    return {(f["pack"], f["rule"]) for r in report["results"] for f in r["findings"]}


# ── pack identity ────────────────────────────────────────────────────────────

def test_findings_name_pack_and_rule(tmp_path):
    sample = tmp_path / "sample.txt"
    sample.write_text(SAMPLE_TEXT + "powershell.exe -EncodedCommand NOT_EXECUTED\n")
    sigdir = tmp_path / "sigs"
    sigdir.mkdir()
    (sigdir / "demo-pack.json").write_text(json.dumps(_pack("1.0", [ALPHA])))
    active = store.load_active_signatures(sigdir)
    scanner = Scanner(hash_signatures=active.hashes, pattern_signatures=active.patterns)

    result = scanner.scan_file(sample)

    sources = {(f.pack, f.name) for f in result.findings}
    assert ("demo-pack", "Demo-Alpha") in sources
    assert ("builtin", "Suspicious-Encoded-Powershell") in sources


def test_pack_checksum_tracks_rules_not_formatting(tmp_path):
    def packs_for(content: str) -> dict[str, store.PackInfo]:
        d = tmp_path / f"d{abs(hash(content))}"
        d.mkdir()
        (d / "demo-pack.json").write_text(content, encoding="utf-8")
        return {p.pack_id: p for p in store.load_active_signatures(d).packs}

    base = packs_for(json.dumps(_pack("1.0", [ALPHA])))["demo-pack"]
    reformatted = packs_for(json.dumps(_pack("1.0", [ALPHA]), indent=4))["demo-pack"]
    reworded = packs_for(json.dumps(_pack("1.0", [{**ALPHA, "description": "x"}])))["demo-pack"]
    new_regex = packs_for(json.dumps(_pack("1.0", [{**ALPHA, "regex": "TA-SAFE-A"}])))["demo-pack"]

    assert base.version == "1.0" and base.kind == "user" and base.file_name == "demo-pack.json"
    assert base.rules_sha256 == reformatted.rules_sha256
    assert base.file_sha256 != reformatted.file_sha256
    assert base.rules_sha256 == reworded.rules_sha256  # description is not a detection input
    assert base.rules_sha256 != new_regex.rules_sha256


def test_shadowed_rules_do_not_count_as_active(tmp_path):
    eicar = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
    (tmp_path / "demo-pack.json").write_text(json.dumps(_pack(
        "1.0", [], hashes=[{"name": "Dup", "sha256": eicar, "severity": "high"}],
    )))
    packs = {p.pack_id: p for p in store.load_active_signatures(tmp_path).packs}
    assert packs["demo-pack"].rules == ()  # installed, but contributed nothing
    assert [p.pack_id for p in store.load_active_signatures(tmp_path).packs] == [
        "builtin", "demo-pack", "heuristics",
    ]


def test_reserved_and_duplicate_pack_names(tmp_path):
    (tmp_path / "a.json").write_text(json.dumps({**_pack("1", [ALPHA]), "name": "builtin"}))
    (tmp_path / "b.json").write_text(json.dumps(_pack("1", [ALPHA])))
    (tmp_path / "c.json").write_text(json.dumps(_pack("2", [BETA])))
    report = store.load_user_signatures(tmp_path)
    assert [s.file_name for s in report.sources] == ["b.json"]
    assert any("reserved" in e for e in report.errors)
    assert any("already loaded" in e for e in report.errors)
    with pytest.raises(ValueError, match="reserved"):
        src = tmp_path / "src" / "heuristics.json"
        src.parent.mkdir()
        src.write_text(json.dumps(_pack("1", [ALPHA])))
        store.import_pack(src, tmp_path / "installed")


def test_import_keeps_pack_version(tmp_path):
    _install(tmp_path, _pack("2026.12.1", [ALPHA]))
    installed = json.loads((store.signatures_dir() / "demo-pack.json").read_text())
    assert installed["version"] == "2026.12.1"


# ── exported reports ─────────────────────────────────────────────────────────

def test_json_and_html_reports_list_active_packs(tmp_path, capsys):
    _install(tmp_path, _pack("1.0", [ALPHA]))
    sample = tmp_path / "scan" / "sample.txt"
    sample.parent.mkdir()
    sample.write_text(SAMPLE_TEXT)
    html_path = tmp_path / "r.html"

    cli.main(["scan", str(sample.parent), "--no-progress",
              "--report", str(tmp_path / "r.json"), "--html", str(html_path)])
    capsys.readouterr()
    report = load_scan_report(tmp_path / "r.json")

    packs = {p["id"]: p for p in report["signature_packs"]}
    assert set(packs) == {"builtin", "demo-pack", "heuristics"}
    assert packs["demo-pack"]["version"] == "1.0"
    assert packs["demo-pack"]["pattern_rules"] == 1
    assert len(packs["demo-pack"]["rules_sha256"]) == 64
    assert packs["builtin"]["pattern_rules"] > 0
    assert _finding_sources(report) == {("demo-pack", "Demo-Alpha")}

    html = html_path.read_text(encoding="utf-8")
    assert "Signature packs used" in html
    assert packs["demo-pack"]["rules_sha256"] in html
    assert "pack: demo-pack &middot; rule: Demo-Alpha" in html

    # --json on stdout stays a list (backwards compatible), now with the pack.
    cli.main(["scan", str(sample), "--json"])
    printed = json.loads(capsys.readouterr().out)
    assert printed[0]["findings"][0]["pack"] == "demo-pack"


def test_render_html_without_packs_says_not_recorded():
    html = render_html_report([])
    assert "Not recorded for this report." in html


# ── explaining differences ──────────────────────────────────────────────────

def test_pack_update_explains_report_difference(tmp_path, capsys):
    target = tmp_path / "scan"
    target.mkdir()
    (target / "sample.txt").write_text(SAMPLE_TEXT)
    (target / "plain.txt").write_text("hello world\n")

    _install(tmp_path, _pack("1.0", [ALPHA]))
    old = _scan_report(target, tmp_path / "old.json", capsys)
    _install(tmp_path, _pack("1.1", [ALPHA, BETA]))
    new = _scan_report(target, tmp_path / "new.json", capsys)

    diff = diff_reports(old, new)

    changed = {p.pack_id: p for p in diff.packs if p.status != "unchanged"}
    assert set(changed) == {"demo-pack"}
    assert (changed["demo-pack"].old_version, changed["demo-pack"].new_version) == ("1.0", "1.1")
    assert changed["demo-pack"].rules_added == ["Demo-Beta"]
    assert [(f.change, f.pack, f.rule, f.reason) for f in diff.findings] == [(
        "gained", "demo-pack", "Demo-Beta", "rule added in pack demo-pack (1.0 -> 1.1)",
    )]
    # low -> low + medium is still "suspicious": the verdict alone hides it.
    assert diff.verdicts == []
    assert {r["verdict"] for r in new["results"]} == {Verdict.SUSPICIOUS.value, "clean"}

    assert cli.main(["report", "diff", str(tmp_path / "old.json"),
                     str(tmp_path / "new.json")]) == 0
    text = capsys.readouterr().out
    assert "~ demo-pack: changed, version 1.0 -> 1.1" in text
    assert "rules added: Demo-Beta" in text
    assert "+ demo-pack/Demo-Beta: rule added in pack demo-pack (1.0 -> 1.1)" in text
    assert "= builtin" in text


def test_removed_rule_and_changed_file_are_told_apart(tmp_path, capsys):
    target = tmp_path / "scan"
    target.mkdir()
    sample = target / "sample.txt"
    sample.write_text(SAMPLE_TEXT)
    other = target / "other.txt"
    other.write_text("marker: TA-SAFE-ALPHA\n")

    _install(tmp_path, _pack("1.0", [ALPHA, BETA]))
    old = _scan_report(target, tmp_path / "old.json", capsys)
    _install(tmp_path, _pack("2.0", [ALPHA]))
    other.write_text("nothing to see\n")
    new = _scan_report(target, tmp_path / "new.json", capsys)

    diff = diff_reports(old, new)
    reasons = {(Path(f.path).name, f.change, f.rule): f.reason for f in diff.findings}
    assert reasons == {
        ("sample.txt", "lost", "Demo-Beta"): "rule removed from pack demo-pack (1.0 -> 2.0)",
        ("other.txt", "lost", "Demo-Alpha"):
            "file content changed (different sha256); rules unchanged",
    }
    assert [(Path(v.path).name, v.old, v.new) for v in diff.verdicts] == [
        ("other.txt", "suspicious", "clean"),
    ]


def test_same_packs_give_no_difference(tmp_path, capsys):
    target = tmp_path / "scan"
    target.mkdir()
    (target / "sample.txt").write_text(SAMPLE_TEXT)
    _install(tmp_path, _pack("1.0", [ALPHA]))
    old = _scan_report(target, tmp_path / "a.json", capsys)
    new = _scan_report(target, tmp_path / "b.json", capsys)
    diff = diff_reports(old, new)
    assert diff.identical_rules and not diff.findings and not diff.verdicts


def test_report_diff_rejects_non_reports(tmp_path, capsys):
    bogus = tmp_path / "list.json"
    bogus.write_text("[]")
    assert cli.main(["report", "diff", str(bogus), str(bogus)]) == 1
    assert "not a Top Antywir JSON scan report" in capsys.readouterr().err
