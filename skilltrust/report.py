"""Human, JSON and SARIF report rendering."""

from __future__ import annotations

import json

from . import __version__
from .models import ScanResult, Severity

SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}


def render_text(result: ScanResult) -> str:
    counts = result.counts
    lines = [
        f"SkillTrust scan: {result.target}",
        f"Files scanned: {result.files_scanned}",
        f"Score: {result.score}/100  Grade: {result.grade}",
        "Findings: "
        + ", ".join(f"{counts[s.value]} {s.value}" for s in Severity),
        "",
    ]
    if not result.findings:
        lines.append("No findings. This skill/config looks clean.")
    for finding in result.findings:
        lines.append(
            f"[{finding.severity.value.upper()}] {finding.id} "
            f"{finding.file}:{finding.line} — {finding.message}"
        )
        lines.append(f"    {finding.evidence}")
    return "\n".join(lines)


def render_json(result: ScanResult) -> str:
    return json.dumps(result.to_dict(), indent=2)


def render_sarif(result: ScanResult) -> str:
    rules: dict[str, dict] = {}
    results = []
    for finding in result.findings:
        rules.setdefault(finding.id, {
            "id": finding.id,
            "name": finding.id,
            "shortDescription": {"text": finding.message},
            "fullDescription": {"text": finding.message},
            "defaultConfiguration": {"level": SARIF_LEVEL[finding.severity]},
        })
        results.append({
            "ruleId": finding.id,
            "level": SARIF_LEVEL[finding.severity],
            "message": {"text": finding.message},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": finding.file},
                    "region": {"startLine": max(1, finding.line), "snippet": {"text": finding.evidence}},
                }
            }],
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "SkillTrust",
                "version": __version__,
                "informationUri": "https://github.com/SamAlpha1/SkillTrust",
                "rules": list(rules.values()),
            }},
            "results": results,
            "properties": {"score": result.score, "grade": result.grade},
        }],
    }
    return json.dumps(sarif, indent=2)
