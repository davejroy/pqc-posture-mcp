# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""The design review through the MCP tool on the local and the hosted read-only server."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

from pqc_posture_mcp import segmentation
from pqc_posture_mcp.server import create_server
from pqc_remote_mcp.server import create_server as create_remote

EXAMPLES = Path(__file__).resolve().parents[1] / "examples" / "segmentation-review"
TOOL = "pqc_verify_zero_trust"


@pytest.fixture(autouse=True)
def _env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PQC_DATA_DIR", str(tmp_path / "cbom"))
    monkeypatch.setenv("PQC_TODAY", "2026-12-26")
    monkeypatch.delenv("PQC_CODE_SCAN_ROOTS", raising=False)


def _inline() -> dict:
    return json.loads(json.dumps(segmentation.load_design_file(EXAMPLES / "after.yaml"), default=str))


@pytest.mark.asyncio
@pytest.mark.parametrize("factory", [create_server, create_remote])
async def test_inline_design(factory) -> None:
    async with Client(factory()) as c:
        res = (await c.call_tool(TOOL, {"mode": "design", "design": _inline()})).data
        assert res["verdict"] == "no_open_findings" and res["profile"] == "T"
        md = (await c.call_tool(TOOL, {"mode": "design", "design": _inline(), "output": "markdown"})).data
        assert md["markdown"].startswith("# Segmentation design review")
        with pytest.raises(ToolError, match="schema"):
            await c.call_tool(TOOL, {"mode": "design", "design": {"schema": "other"}})
        with pytest.raises(ToolError, match="design"):
            await c.call_tool(TOOL, {"mode": "design"})


@pytest.mark.asyncio
async def test_design_path_needs_an_operator_allowed_folder(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    args = {"mode": "design", "design_path": str(EXAMPLES / "before.yaml"), "alias_ids": True}
    async with Client(create_server()) as c:
        with pytest.raises(ToolError, match="PQC_CODE_SCAN_ROOTS"):
            await c.call_tool(TOOL, args)
        monkeypatch.setenv("PQC_CODE_SCAN_ROOTS", str(tmp_path))
        with pytest.raises(ToolError, match="outside"):
            await c.call_tool(TOOL, args)
        monkeypatch.setenv("PQC_CODE_SCAN_ROOTS", str(EXAMPLES))
        res = (await c.call_tool(TOOL, args)).data
        assert res["verdict"] == "not_ready" and res["ids_are_aliases"] is True
        assert "storefront" not in json.dumps(res)


@pytest.mark.asyncio
async def test_hosted_server_takes_no_file_path() -> None:
    async with Client(create_remote()) as c:
        tool = next(t for t in await c.list_tools() if t.name == TOOL)
    schema = getattr(tool, "input_schema", None) or getattr(tool, "inputSchema", None)
    assert "design" in schema["properties"] and "design_path" not in schema["properties"]
