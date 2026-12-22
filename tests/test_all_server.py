# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""The combined server: same tools as the two servers, and the same auth scopes over HTTP."""

import threading

import pytest
import uvicorn
from conftest import _wait_port, free_port
from fastmcp import Client
from fastmcp.exceptions import ToolError
from test_auth import READ_TOKEN, WRITE_TOKEN, tokens_file  # noqa: F401  (fixture reuse)

from pqc_all_mcp.server import create_server
from pqc_mcp_common.auth import HashedTokenVerifier
from pqc_posture_mcp.server import create_server as create_posture
from pqc_skills_mcp.server import create_server as create_skills


@pytest.fixture(autouse=True)
def _data_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("PQC_DATA_DIR", str(tmp_path / "data"))


async def _names(server):
    async with Client(server) as c:
        return ({t.name for t in await c.list_tools()}, {str(r.uri) for r in await c.list_resources()},
                {p.name for p in await c.list_prompts()})


async def test_union_of_both_servers():
    allt, allr, allp = await _names(create_server())
    pt, pr, pp = await _names(create_posture())
    st, sr, sp = await _names(create_skills())
    assert pt <= allt and st <= allt
    assert pr <= allr and sr <= allr
    assert pp <= allp and sp <= allp
    assert len(allt) >= 19 and len(allp) >= 6


async def test_no_tool_renamed():
    names, _, _ = await _names(create_server())
    assert {"pqc_probe_network", "pqc_verify_compliance", "pqc_skills_search", "pqc_skills_list"} <= names


@pytest.fixture
def http_all(tokens_file):  # noqa: F811
    auth = HashedTokenVerifier(tokens_file, required_scopes=["pqc:read"])
    app = create_server(auth=auth).http_app(path="/mcp", stateless_http=True)
    port = free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    assert _wait_port(port)
    yield f"http://127.0.0.1:{port}/mcp"
    server.should_exit = True
    t.join(5)


async def test_http_scopes_on_combined_server(http_all):
    async with Client(http_all, auth=READ_TOKEN) as c:
        names = {t.name for t in await c.list_tools()}
        assert "pqc_verify_compliance" in names and "pqc_skills_list" in names
        assert "pqc_write_cbom" not in names
        with pytest.raises(ToolError):
            await c.call_tool("pqc_write_cbom", {"action": "add_asset", "name": "nope", "asset_type": "protocol", "location": "192.0.2.10:443"})
    async with Client(http_all, auth=WRITE_TOKEN) as c:
        r = await c.call_tool("pqc_write_cbom", {"action": "add_asset", "name": "ok asset", "asset_type": "protocol", "location": "192.0.2.10:443"})
        assert r.data["name"] == "ok asset"
        r = await c.call_tool("pqc_skills_list", {})
        assert r.data
