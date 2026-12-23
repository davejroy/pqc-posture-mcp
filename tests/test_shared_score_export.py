# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""The helpers the local and remote servers share: score export and SBOM/fix error wrapping."""

import pytest
from fastmcp.exceptions import ToolError

from pqc_posture_mcp import cnsa_score, exporters, tools_gap

FINDING = {"rule_id": "weak-rsa-1024", "category": "asymmetric", "severity": "high",
           "file": "app.py", "line": 3, "message": "RSA-1024 key"}


def _score():
    return cnsa_score.score_posture(findings=[FINDING], secrets_found=[], cbom_assets=[],
                                    profile="strict", files_scanned=1, coverage_truncated=False)


@pytest.mark.parametrize("fmt,key", [("sarif", "sarif"), ("oscal", "oscal_export"),
                                     ("html", "html"), ("badge", "badge_svg")])
def test_each_export_format_adds_its_payload_and_keeps_the_score(fmt, key):
    data = _score()
    out = exporters.with_score_export(data, [FINDING], secrets_found=[], system_name="demo",
                                      export_format=fmt)
    assert key in out and out[key]
    assert out["score"] == data["score"] and out["grade"] == data["grade"]
    assert key not in data, "the caller's score dict must not be changed"


@pytest.mark.parametrize("fmt", ["none", "summary", ""])
def test_no_export_or_an_unknown_one_adds_nothing(fmt):
    data = _score()
    assert exporters.with_score_export(data, None, secrets_found=None, system_name="x",
                                       export_format=fmt) == data


def test_sarif_export_with_no_findings_is_still_valid_sarif():
    out = exporters.with_score_export(_score(), None, secrets_found=None, system_name="x",
                                      export_format="sarif")
    assert out["sarif"]["version"] == "2.1.0"


def test_bad_sbom_is_a_tool_error():
    with pytest.raises(ToolError):
        tools_gap.analyze_sbom_tool("{}", "strict")


def test_unpatchable_fix_input_is_a_tool_error():
    with pytest.raises(ToolError):
        tools_gap.generate_fix_tool("no-such-kind", "x", "strict")
