# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""docs/THREAT-MODEL.md stays complete and every row points at real evidence."""

from __future__ import annotations

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "docs" / "THREAT-MODEL.md"
ROW = re.compile(r"^\| (T-\d{2}) \|(.+)\|\s*$", re.M)
STATUSES = {"Tested", "Enforced", "Partial", "Client", "Gap", "N/A"}
OWASP = [f"LLM{i:02d}" for i in range(1, 11)] + [f"ASI{i:02d}" for i in range(1, 11)] + [f"MCP{i:02d}" for i in range(1, 11)]


def _rows() -> dict[str, list[str]]:
    return {m.group(1): [c.strip() for c in m.group(2).split("|")] for m in ROW.finditer(DOC.read_text(encoding="utf-8"))}


def _test_names(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return {n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)}


def test_catalog_has_exactly_t01_to_t50():
    assert list(_rows()) == [f"T-{i:02d}" for i in range(1, 51)]


def test_every_row_is_complete():
    for tid, cells in _rows().items():
        threat, sources, where, control, evidence, status = cells
        assert all([threat, sources, where, control, evidence]), f"{tid}: empty cell"
        assert status in STATUSES, f"{tid}: unknown status {status!r}"


def test_every_owasp_top10_item_is_mapped():
    sources = " ".join(cells[1] for cells in _rows().values())
    missing = [k for k in OWASP if k not in sources]
    assert not missing, f"OWASP items with no threat row: {missing}"


def test_evidence_exists():
    """A Tested row must name a test that exists; any other row must name a file that exists."""
    for tid, cells in _rows().items():
        evidence, status = cells[4], cells[5]
        path_part = evidence.split("::")[0].split(" (")[0].strip()
        assert (ROOT / path_part).exists(), f"{tid}: evidence path {path_part} does not exist"
        if status == "Tested":
            assert "::" in evidence, f"{tid}: Tested rows must name a test function"
            name = evidence.split("::", 1)[1].strip()
            assert name in _test_names(ROOT / path_part), f"{tid}: {evidence} not found"


def test_threat_ids_cited_in_code_exist():
    known = set(_rows())
    for f in [*ROOT.glob("tests/*.py"), *ROOT.glob("src/**/*.py"), *ROOT.glob("scripts/*")]:
        if f.is_file() and f.name != Path(__file__).name:
            for tid in re.findall(r"\bT-\d{2}\b", f.read_text(errors="ignore")):
                assert tid in known, f"{f.relative_to(ROOT)} cites {tid}, which is not in the threat model"
