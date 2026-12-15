# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""SHA-512 hashed bearer tokens: unit tests and an HTTP end-to-end run."""

import asyncio
import hashlib
import json
import os
import threading
import time

import httpx2
import pytest
import uvicorn
from conftest import _wait_port, free_port
from fastmcp import Client
from fastmcp.exceptions import ToolError

from pqc_mcp_common.auth import HashedTokenVerifier, hash_token
from pqc_mcp_common.runner import build_auth
from pqc_posture_mcp.server import create_server

READ_TOKEN = "r" * 20 + "-read-token-for-tests-0123456789abcdef"
WRITE_TOKEN = "w" * 20 + "-write-token-for-tests-0123456789abcdef"


def write_tokens(path, entries):
    path.write_text(json.dumps({"tokens": entries}))


@pytest.fixture
def tokens_file(tmp_path):
    p = tmp_path / "tokens.json"
    write_tokens(p, [
        {"client_id": "reader", "sha512": hash_token(READ_TOKEN), "scopes": ["pqc:read"], "expires": "2099-01-01"},
        {"client_id": "writer", "sha512": hash_token(WRITE_TOKEN), "scopes": ["pqc:read", "pqc:write"]},
        {"client_id": "old", "sha512": hash_token("o" * 40), "scopes": ["pqc:read"], "expires": "2020-01-01"},
    ])
    return p


def test_hash_is_sha512():
    assert hash_token("abc") == hashlib.sha512(b"abc").hexdigest() and len(hash_token("abc")) == 128


async def test_verifier(tokens_file):
    v = HashedTokenVerifier(tokens_file, required_scopes=["pqc:read"])
    tok = await v.verify_token(WRITE_TOKEN)
    assert tok.client_id == "writer" and "pqc:write" in tok.scopes
    assert await v.verify_token("x" * 40) is None  # unknown
    assert await v.verify_token("o" * 40) is None  # expired
    assert await v.verify_token("short") is None


async def test_verifier_reloads_on_change(tokens_file):
    v = HashedTokenVerifier(tokens_file)
    new = "n" * 48
    await asyncio.sleep(0.01)
    data = json.loads(tokens_file.read_text())
    data["tokens"].append({"client_id": "new", "sha512": hash_token(new), "scopes": ["pqc:read"]})
    tokens_file.write_text(json.dumps(data))
    os.utime(tokens_file, (time.time() + 5, time.time() + 5))
    assert (await v.verify_token(new)).client_id == "new"


def test_plaintext_token_in_file_rejected(tmp_path):
    p = tmp_path / "t.json"
    write_tokens(p, [{"client_id": "a", "token": "secret", "sha512": "0" * 128, "scopes": []}])
    with pytest.raises(ValueError, match="plaintext"):
        HashedTokenVerifier(p)


def test_build_auth_rules(monkeypatch, tokens_file):
    monkeypatch.delenv("MCP_TOKENS_FILE", raising=False)
    monkeypatch.delenv("MCP_ALLOW_NO_AUTH", raising=False)
    assert build_auth("stdio", "127.0.0.1", "pqc:read") is None
    with pytest.raises(SystemExit):
        build_auth("http", "0.0.0.0", "pqc:read")
    monkeypatch.setenv("MCP_ALLOW_NO_AUTH", "1")
    assert build_auth("http", "127.0.0.1", "pqc:read") is None
    with pytest.raises(SystemExit):
        build_auth("http", "0.0.0.0", "pqc:read")  # opt-out is loopback only
    monkeypatch.setenv("MCP_TOKENS_FILE", str(tokens_file))
    assert isinstance(build_auth("http", "0.0.0.0", "pqc:read"), HashedTokenVerifier)


@pytest.fixture
def http_server(tokens_file, store):
    auth = HashedTokenVerifier(tokens_file, required_scopes=["pqc:read"])
    app = create_server(auth=auth, store=store).http_app(path="/mcp", stateless_http=True)
    port = free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    assert _wait_port(port)
    yield f"http://127.0.0.1:{port}/mcp"
    server.should_exit = True
    t.join(5)


async def test_http_requires_token(http_server):
    async with httpx2.AsyncClient() as h:
        r = await h.post(http_server, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                         headers={"Accept": "application/json, text/event-stream"})
        assert r.status_code == 401
        r = await h.post(http_server, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                         headers={"Authorization": "Bearer " + "z" * 40, "Accept": "application/json, text/event-stream"})
        assert r.status_code == 401


async def test_http_read_vs_write_scopes(http_server):
    async with Client(http_server, auth=READ_TOKEN) as c:
        names = {t.name for t in await c.list_tools()}
        assert "pqc_verify_compliance" in names and "pqc_write_cbom" not in names
        r = await c.call_tool("pqc_verify_compliance", {"check": "profile", "profile": "S"})
        assert r.data["profile"] == "S"
        with pytest.raises(ToolError):
            await c.call_tool("pqc_write_cbom", {"action": "add_asset", "name": "nope", "asset_type": "protocol", "location": "192.0.2.10:443"})
    async with Client(http_server, auth=WRITE_TOKEN) as c:
        names = {t.name for t in await c.list_tools()}
        assert "pqc_write_cbom" in names
        r = await c.call_tool("pqc_write_cbom", {"action": "add_asset", "name": "ok asset", "asset_type": "protocol", "location": "192.0.2.10:443"})
        assert r.data["name"] == "ok asset"
