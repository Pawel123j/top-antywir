"""Machine-readable scan reports and report comparison.

A JSON scan report records *which* signature packs were active (id,
version, checksum of their rules, and a checksum per rule) next to the
results, and every finding names the pack and the rule that matched. That
makes two reports comparable: :func:`diff_reports` explains why a file's
findings differ, e.g. "rule added in pack X 1.0 -> 1.1" or "the file itself
changed", instead of leaving the reader to guess.
"""
from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from . import __version__
from .scanner import ScanResult, Verdict
from .signature_store import PackInfo

REPORT_FORMAT = "top-antywir-scan-report"
REPORT_VERSION = 1


def finding_to_json(finding: Any) -> dict[str, object]:
    return {
        "name": finding.name,
        "rule": finding.name,
        "pack": finding.pack or None,
        "severity": finding.severity,
        "description": finding.description,
    }


def results_to_json(
    results: Iterable[ScanResult], quarantined: Mapping[str, str] | None = None,
) -> list[dict[str, object]]:
    quarantined = quarantined or {}
    return [
        {
            "path": str(result.path),
            "verdict": result.verdict.value,
            "sha256": result.sha256,
            "error": result.error,
            "quarantine_id": quarantined.get(str(result.path)),
            "findings": [finding_to_json(f) for f in result.findings],
        }
        for result in results
    ]


def build_scan_report(
    results: list[ScanResult],
    packs: Iterable[PackInfo],
    *,
    mode: str = "custom",
    duration: float = 0.0,
    quarantined: Mapping[str, str] | None = None,
    generated_at: str | None = None,
) -> dict[str, object]:
    counts = {verdict.value: 0 for verdict in Verdict}
    for result in results:
        counts[result.verdict.value] += 1
    return {
        "format": REPORT_FORMAT,
        "report_version": REPORT_VERSION,
        "tool_version": __version__,
        "generated_at": generated_at or datetime.now().astimezone().isoformat(timespec="seconds"),
        "mode": mode,
        "duration_seconds": round(duration, 3),
        "summary": {"scanned": len(results), **counts},
        "signature_packs": [pack.to_json() for pack in packs],
        "results": results_to_json(results, quarantined),
    }


def write_scan_report(path: Path, report: Mapping[str, object]) -> Path:
    path = path.expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False)
    path.write_text(text + "\n", encoding="utf-8", errors="backslashreplace")
    return path


def load_scan_report(path: Path) -> dict[str, Any]:
    data = json.loads(path.expanduser().read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("format") != REPORT_FORMAT:
        raise ValueError(f"{path}: not a Top Antywir JSON scan report (scan --report FILE)")
    if not isinstance(data.get("signature_packs"), list) or not isinstance(
        data.get("results"), list
    ):
        raise ValueError(f"{path}: report is missing signature_packs or results")
    return data


# ── Comparison ────────────────────────────────────────────────────────────────

@dataclass
class PackChange:
    pack_id: str
    status: str  # "added", "removed", "changed", "unchanged"
    old_version: str | None = None
    new_version: str | None = None
    old_sha256: str | None = None
    new_sha256: str | None = None
    rules_added: list[str] = field(default_factory=list)
    rules_removed: list[str] = field(default_factory=list)
    rules_changed: list[str] = field(default_factory=list)


@dataclass
class FindingChange:
    path: str
    change: str  # "gained" or "lost"
    pack: str | None
    rule: str
    reason: str


@dataclass
class VerdictChange:
    path: str
    old: str | None
    new: str | None


@dataclass
class ReportDiff:
    packs: list[PackChange]
    findings: list[FindingChange]
    verdicts: list[VerdictChange]

    @property
    def identical_rules(self) -> bool:
        return all(p.status == "unchanged" for p in self.packs)

    def to_json(self) -> dict[str, object]:
        return {
            "signature_packs": [vars(p) for p in self.packs if p.status != "unchanged"],
            "unchanged_packs": [p.pack_id for p in self.packs if p.status == "unchanged"],
            "verdict_changes": [vars(v) for v in self.verdicts],
            "finding_changes": [vars(f) for f in self.findings],
        }


def _rules_by_name(pack: Mapping[str, Any]) -> dict[tuple[str, str], str]:
    return {
        (str(rule.get("kind")), str(rule.get("name"))): str(rule.get("sha256"))
        for rule in pack.get("rules") or []
        if isinstance(rule, Mapping)
    }


def _compare_packs(old: list[Mapping[str, Any]], new: list[Mapping[str, Any]]) -> list[PackChange]:
    old_by_id = {str(p.get("id")): p for p in old if isinstance(p, Mapping)}
    new_by_id = {str(p.get("id")): p for p in new if isinstance(p, Mapping)}
    order = list(old_by_id) + [pid for pid in new_by_id if pid not in old_by_id]
    changes: list[PackChange] = []
    for pack_id in order:
        before, after = old_by_id.get(pack_id), new_by_id.get(pack_id)
        change = PackChange(
            pack_id=pack_id,
            status="unchanged",
            old_version=before.get("version") if before else None,
            new_version=after.get("version") if after else None,
            old_sha256=before.get("rules_sha256") if before else None,
            new_sha256=after.get("rules_sha256") if after else None,
        )
        old_rules = _rules_by_name(before) if before else {}
        new_rules = _rules_by_name(after) if after else {}
        change.rules_added = sorted(name for kind, name in new_rules.keys() - old_rules.keys())
        change.rules_removed = sorted(name for kind, name in old_rules.keys() - new_rules.keys())
        change.rules_changed = sorted(
            key[1] for key in old_rules.keys() & new_rules.keys()
            if old_rules[key] != new_rules[key]
        )
        if before is None:
            change.status = "added"
        elif after is None:
            change.status = "removed"
        elif (change.old_sha256, change.old_version) != (change.new_sha256, change.new_version):
            change.status = "changed"
        changes.append(change)
    return changes


def _label(change: PackChange | None, side: str) -> str:
    if change is None:
        return "?"
    version = change.new_version if side == "new" else change.old_version
    return f"{change.pack_id} {version}" if version else change.pack_id


def _explain(
    gained: bool,
    pack: str | None,
    rule: str,
    packs: Mapping[str, PackChange],
    file_changed: bool,
) -> str:
    change = packs.get(pack or "")
    if change is not None:
        if change.status == "added" and gained:
            return f"pack {_label(change, 'new')} was not active in the old report"
        if change.status == "removed" and not gained:
            return f"pack {_label(change, 'old')} is not active in the new report"
        if gained and rule in change.rules_added:
            return (f"rule added in pack {change.pack_id} "
                    f"({change.old_version or '-'} -> {change.new_version or '-'})")
        if not gained and rule in change.rules_removed:
            return (f"rule removed from pack {change.pack_id} "
                    f"({change.old_version or '-'} -> {change.new_version or '-'})")
        if rule in change.rules_changed:
            return (f"rule changed in pack {change.pack_id} "
                    f"({change.old_version or '-'} -> {change.new_version or '-'})")
    if file_changed:
        return "file content changed (different sha256); rules unchanged"
    return "rules and file unchanged; cause not recorded in the reports"


def diff_reports(old: Mapping[str, Any], new: Mapping[str, Any]) -> ReportDiff:
    packs = _compare_packs(list(old["signature_packs"]), list(new["signature_packs"]))
    by_id = {p.pack_id: p for p in packs}

    def index(report: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
        return {str(r.get("path")): r for r in report["results"] if isinstance(r, Mapping)}

    old_results, new_results = index(old), index(new)
    findings: list[FindingChange] = []
    verdicts: list[VerdictChange] = []
    for path in sorted(old_results.keys() | new_results.keys()):
        before, after = old_results.get(path), new_results.get(path)
        old_verdict = before.get("verdict") if before else None
        new_verdict = after.get("verdict") if after else None
        if old_verdict != new_verdict:
            verdicts.append(VerdictChange(path, old_verdict, new_verdict))
        if before is None or after is None:
            continue
        file_changed = before.get("sha256") != after.get("sha256")

        def keys(result: Mapping[str, Any]) -> set[tuple[str | None, str]]:
            return {
                (f.get("pack"), str(f.get("rule") or f.get("name")))
                for f in result.get("findings") or []
                if isinstance(f, Mapping)
            }

        old_keys, new_keys = keys(before), keys(after)
        for pack, rule in sorted(new_keys - old_keys, key=lambda k: (k[0] or "", k[1])):
            findings.append(FindingChange(
                path, "gained", pack, rule, _explain(True, pack, rule, by_id, file_changed),
            ))
        for pack, rule in sorted(old_keys - new_keys, key=lambda k: (k[0] or "", k[1])):
            findings.append(FindingChange(
                path, "lost", pack, rule, _explain(False, pack, rule, by_id, file_changed),
            ))
    return ReportDiff(packs=packs, findings=findings, verdicts=verdicts)


def format_diff(diff: ReportDiff) -> str:
    lines: list[str] = ["Signature packs:"]
    for p in diff.packs:
        if p.status == "unchanged":
            lines.append(f"  = {p.pack_id} {p.new_version or ''} ({(p.new_sha256 or '')[:12]})")
            continue
        mark = {"added": "+", "removed": "-", "changed": "~"}[p.status]
        lines.append(
            f"  {mark} {p.pack_id}: {p.status}, version {p.old_version or '-'} -> "
            f"{p.new_version or '-'}, rules_sha256 {(p.old_sha256 or '-')[:12]} -> "
            f"{(p.new_sha256 or '-')[:12]}"
        )
        for label, names in (("added", p.rules_added), ("removed", p.rules_removed),
                             ("changed", p.rules_changed)):
            if names:
                lines.append(f"      rules {label}: {', '.join(names)}")
    lines.append("")
    if not diff.verdicts and not diff.findings:
        lines.append("Results: no verdict or finding differences.")
        return "\n".join(lines)
    lines.append("Results:")
    findings_by_path: dict[str, list[FindingChange]] = {}
    for f in diff.findings:
        findings_by_path.setdefault(f.path, []).append(f)
    verdicts = {v.path: v for v in diff.verdicts}
    for path in sorted(findings_by_path.keys() | verdicts.keys()):
        v = verdicts.get(path)
        head = f"  {path}"
        if v:
            head += f": {v.old or 'not scanned'} -> {v.new or 'not scanned'}"
        lines.append(head)
        for f in findings_by_path.get(path, []):
            sign = "+" if f.change == "gained" else "-"
            lines.append(f"    {sign} {f.pack or '?'}/{f.rule}: {f.reason}")
    return "\n".join(lines)
