"""Parses a SARIF 2.1.0 report into our Hypothesis model, for the `triage`
command. SARIF is the target format because it's a tool-agnostic standard
(Checkmarx, Semgrep, CodeQL, Snyk Code, Fortify, etc. all emit it), so this
importer isn't Checkmarx-specific even though that's the first tool driving
it — no model call is involved, this is plain deterministic parsing.

Every field is read defensively: SARIF producers vary widely in what they
actually populate (codeFlows, security-severity, rule metadata are all
optional per the spec), so missing pieces degrade gracefully rather than
raising.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from ..models import Hypothesis, PathStep, Severity

_CWE_RE = re.compile(r"cwe-?(\d+)", re.IGNORECASE)


def parse_sarif(report_path: Path, tool_name: str | None = None) -> list[Hypothesis]:
    data = json.loads(report_path.read_text())
    hypotheses: list[Hypothesis] = []

    for run in data.get("runs", []):
        run_tool_name = tool_name or _tool_name(run)
        rules_by_id = _collect_rules(run)

        for i, result in enumerate(run.get("results", [])):
            rule_id = result.get("ruleId", "")
            rule = rules_by_id.get(rule_id, {})
            severity = _severity(result, rule)
            cwe = _cwe(result, rule)
            title = _title(result, rule, rule_id)
            file, line_start, line_end = _primary_location(result)
            if file is None:
                continue  # nothing to point at; skip rather than guess

            path = _code_flow_path(result)
            if not path:
                path = [PathStep(file=file, line=line_start, note=title)]

            n = len(hypotheses) + 1
            hypotheses.append(
                Hypothesis(
                    id=f"ext-{n}",
                    entry_point_id=f"ext-{n}",
                    vuln_class=f"CWE-{cwe} {title}" if cwe else title,
                    title=title,
                    file=file,
                    line_start=line_start,
                    line_end=line_end,
                    severity=severity,
                    reasoning=_message(result) or f"Flagged by {run_tool_name} rule {rule_id}",
                    candidate_path=path,
                    source="imported",
                    external_tool=run_tool_name,
                    external_rule_id=rule_id or None,
                    external_severity=severity,
                )
            )

    return hypotheses


def _tool_name(run: dict[str, Any]) -> str:
    return run.get("tool", {}).get("driver", {}).get("name") or "unknown tool"


def _collect_rules(run: dict[str, Any]) -> dict[str, dict[str, Any]]:
    rules: dict[str, dict[str, Any]] = {}
    driver = run.get("tool", {}).get("driver", {})
    for rule in driver.get("rules", []):
        if "id" in rule:
            rules[rule["id"]] = rule
    for ext in run.get("tool", {}).get("extensions", []):
        for rule in ext.get("rules", []):
            if "id" in rule:
                rules.setdefault(rule["id"], rule)
    return rules


def _message(result: dict[str, Any]) -> str:
    return result.get("message", {}).get("text", "") or ""


def _title(result: dict[str, Any], rule: dict[str, Any], rule_id: str) -> str:
    short = rule.get("shortDescription", {}).get("text")
    if short:
        return short
    message = _message(result)
    if message:
        return message[:120]
    return rule_id or "Imported finding"


def _cwe(result: dict[str, Any], rule: dict[str, Any]) -> str | None:
    candidates: list[str] = []
    candidates.extend(rule.get("properties", {}).get("tags", []) or [])
    props = result.get("properties", {}) or {}
    if isinstance(props.get("cwe"), str):
        candidates.append(props["cwe"])
    for c in candidates:
        m = _CWE_RE.search(c)
        if m:
            return m.group(1)
    return None


_STRING_SEVERITY = {
    "critical": Severity.critical,
    "high": Severity.high,
    "medium": Severity.medium,
    "moderate": Severity.medium,
    "low": Severity.low,
    "informational": Severity.low,
    "info": Severity.low,
}


def _severity(result: dict[str, Any], rule: dict[str, Any]) -> Severity:
    # 1. A direct string severity property (common for tools that don't use
    #    GitHub's numeric security-severity convention, e.g. Checkmarx's own
    #    SARIF export puts "High"/"Medium"/"Low"/"Critical" directly).
    for props in (result.get("properties", {}) or {}, rule.get("properties", {}) or {}):
        for key in ("severity", "problem.severity"):
            value = props.get(key)
            if isinstance(value, str) and value.lower() in _STRING_SEVERITY:
                return _STRING_SEVERITY[value.lower()]

    # 2. GitHub code-scanning's numeric "security-severity" (CVSS-like, 0-10).
    for props in (result.get("properties", {}) or {}, rule.get("properties", {}) or {}):
        raw = props.get("security-severity")
        if raw is not None:
            try:
                score = float(raw)
            except (TypeError, ValueError):
                continue
            if score >= 9.0:
                return Severity.critical
            if score >= 7.0:
                return Severity.high
            if score >= 4.0:
                return Severity.medium
            return Severity.low

    # 3. Fall back to SARIF's coarse error/warning/note level.
    level = result.get("level") or rule.get("defaultConfiguration", {}).get("level")
    return {"error": Severity.high, "warning": Severity.medium, "note": Severity.low}.get(level, Severity.medium)


def _primary_location(result: dict[str, Any]) -> tuple[str | None, int | None, int | None]:
    locations = result.get("locations") or []
    if not locations:
        return None, None, None
    phys = locations[0].get("physicalLocation", {})
    uri = phys.get("artifactLocation", {}).get("uri")
    region = phys.get("region", {}) or {}
    return uri, region.get("startLine"), region.get("endLine") or region.get("startLine")


def _code_flow_path(result: dict[str, Any]) -> list[PathStep]:
    code_flows = result.get("codeFlows") or []
    if not code_flows:
        return []
    thread_flows = code_flows[0].get("threadFlows") or []
    if not thread_flows:
        return []
    steps: list[PathStep] = []
    for loc in thread_flows[0].get("locations") or []:
        phys = loc.get("location", {}).get("physicalLocation", {})
        uri = phys.get("artifactLocation", {}).get("uri")
        if not uri:
            continue
        region = phys.get("region", {}) or {}
        note = loc.get("location", {}).get("message", {}).get("text") or "tainted data flows through here"
        steps.append(PathStep(file=uri, line=region.get("startLine"), note=note))
    return steps
