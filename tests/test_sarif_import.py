"""Verifies the SARIF importer against a synthetic Checkmarx-shaped report:
one finding with full rule metadata + a codeFlow taint path, and one
degenerate finding with neither, to exercise the fallback paths."""

from __future__ import annotations

import json
from pathlib import Path

from vuln_harness.importers.sarif import parse_sarif
from vuln_harness.models import Severity

SARIF_DOC = {
    "version": "2.1.0",
    "runs": [
        {
            "tool": {
                "driver": {
                    "name": "Checkmarx SAST",
                    "rules": [
                        {
                            "id": "SQL_Injection",
                            "shortDescription": {"text": "SQL Injection"},
                            "properties": {"tags": ["security", "external/cwe/cwe-089"]},
                        }
                    ],
                }
            },
            "results": [
                {
                    "ruleId": "SQL_Injection",
                    "level": "error",
                    "message": {"text": "Untrusted input flows into a SQL query without sanitization."},
                    "properties": {"severity": "High"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "app.py"},
                                "region": {"startLine": 20, "endLine": 21},
                            }
                        }
                    ],
                    "codeFlows": [
                        {
                            "threadFlows": [
                                {
                                    "locations": [
                                        {
                                            "location": {
                                                "physicalLocation": {
                                                    "artifactLocation": {"uri": "app.py"},
                                                    "region": {"startLine": 18},
                                                },
                                                "message": {"text": "username read from request.args"},
                                            }
                                        },
                                        {
                                            "location": {
                                                "physicalLocation": {
                                                    "artifactLocation": {"uri": "app.py"},
                                                    "region": {"startLine": 20},
                                                },
                                                "message": {"text": "concatenated into SQL string"},
                                            }
                                        },
                                    ]
                                }
                            ]
                        }
                    ],
                },
                {
                    "ruleId": "Generic_Weakness",
                    "level": "warning",
                    "message": {"text": "Possible path traversal."},
                    "locations": [
                        {"physicalLocation": {"artifactLocation": {"uri": "upload.py"}, "region": {"startLine": 5}}}
                    ],
                },
            ],
        }
    ],
}


def test_parse_sarif_full_finding_with_code_flow(tmp_path: Path):
    report = tmp_path / "report.sarif"
    report.write_text(json.dumps(SARIF_DOC))

    hypotheses = parse_sarif(report)

    assert len(hypotheses) == 2
    h1 = hypotheses[0]
    assert h1.source == "imported"
    assert h1.external_tool == "Checkmarx SAST"
    assert h1.external_rule_id == "SQL_Injection"
    assert h1.vuln_class == "CWE-089 SQL Injection"
    assert h1.file == "app.py"
    assert h1.line_start == 20 and h1.line_end == 21
    assert h1.severity == Severity.high  # from properties.severity="High", not the SARIF level
    assert h1.external_severity == Severity.high
    assert len(h1.candidate_path) == 2
    assert h1.candidate_path[0].line == 18
    assert h1.candidate_path[1].note == "concatenated into SQL string"


def test_parse_sarif_degenerate_finding_falls_back_to_level_and_single_step_path(tmp_path: Path):
    report = tmp_path / "report.sarif"
    report.write_text(json.dumps(SARIF_DOC))

    hypotheses = parse_sarif(report)

    h2 = hypotheses[1]
    assert h2.external_rule_id == "Generic_Weakness"
    assert h2.title == "Possible path traversal."
    assert h2.severity == Severity.medium  # from level="warning", no rule metadata at all
    assert h2.file == "upload.py"
    assert len(h2.candidate_path) == 1  # no codeFlows -> single-step fallback from the primary location
    assert h2.candidate_path[0].line == 5


def test_parse_sarif_respects_tool_name_override(tmp_path: Path):
    report = tmp_path / "report.sarif"
    report.write_text(json.dumps(SARIF_DOC))

    hypotheses = parse_sarif(report, tool_name="Custom Scanner")

    assert all(h.external_tool == "Custom Scanner" for h in hypotheses)
