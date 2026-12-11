# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Runtime guards every server shares: audit trail, error hygiene, rate and size limits, DNS-rebinding
protection on HTTP. Threat IDs refer to docs/THREAT-MODEL.md."""

from __future__ import annotations

import json
import logging

import pytest
from fastmcp import Client, FastMCP
from fastmcp.server.middleware.error_handling import ErrorHandlingMiddleware
from fastmcp.server.middleware.rate_limiting import RateLimitingMiddleware
from fastmcp.server.middleware.response_limiting import ResponseLimitingMiddleware

from pqc_mcp_common import runner
from pqc_mcp_common.audit import AuditMiddleware, args_digest


def _server() -> FastMCP:
    mcp = FastMCP("guards")
    runner.add_standard_middleware(mcp)

    @mcp.tool
    def echo(text: str) -> str:
        return text

    @mcp.tool
    def boom() -> str:
        raise RuntimeError("internal detail /etc/secret-path")

    return mcp


def test_standard_middleware_stack():
    """T-08, T-17, T-47: audit outermost, no tracebacks to clients, rate and response limits on."""
    kinds = [type(m) for m in _server().middleware]
    assert AuditMiddleware in kinds
    assert kinds.index(AuditMiddleware) < kinds.index(RateLimitingMiddleware)
    mw = {type(m): m for m in _server().middleware}
    assert mw[ErrorHandlingMiddleware].include_traceback is False
    assert 0 < mw[RateLimitingMiddleware].max_requests_per_second <= 50
    assert 0 < mw[ResponseLimitingMiddleware].max_size <= 1_000_000


async def test_audit_records_calls_without_arguments(caplog):
    """T-47: one JSON line per call with caller, outcome and a SHA-512 of the arguments, never the arguments."""
    secret_like = "password=hunter2-should-not-be-logged"
    caplog.set_level(logging.INFO, logger="pqc_mcp.audit")
    async with Client(_server()) as c:
        await c.call_tool("echo", {"text": secret_like})
        with pytest.raises(Exception):  # noqa: B017
            await c.call_tool("boom", {})
    lines = [json.loads(r.getMessage()) for r in caplog.records if r.name == "pqc_mcp.audit"]
    assert [ln["tool"] for ln in lines] == ["echo", "boom"]
    assert lines[0]["outcome"] == "ok" and lines[1]["outcome"] == "error"
    assert lines[0]["caller"] == "local"
    assert lines[0]["args_sha512"] == args_digest({"text": secret_like}) and len(lines[0]["args_sha512"]) == 128
    assert secret_like not in caplog.text


async def test_tool_errors_do_not_leak_tracebacks():
    """T-08: a failing tool returns no stack trace to the client."""
    async with Client(_server()) as c:
        res = await c.call_tool("boom", {}, raise_on_error=False)
    text = " ".join(getattr(part, "text", "") for part in res.content)
    assert "Traceback" not in text and 'File "' not in text


def test_http_transport_has_origin_protection_and_is_stateless(monkeypatch):
    """T-12, T-42: Host/Origin checks against DNS rebinding; no server-side session state."""
    seen: dict = {}

    class Fake:
        name = "fake"

        def run(self, **kw):
            seen.update(kw)

    monkeypatch.setenv("MCP_TRANSPORT", "http")
    monkeypatch.setenv("MCP_HOST", "127.0.0.1")
    monkeypatch.setenv("MCP_ALLOW_NO_AUTH", "1")
    monkeypatch.delenv("MCP_TOKENS_FILE", raising=False)
    runner.serve(lambda auth: Fake(), read_scope="pqc:read", default_port=8000)
    assert seen["transport"] == "http"
    assert seen["host_origin_protection"] == "auto"
    assert seen["stateless_http"] is True


def test_http_without_tokens_refused_off_loopback(monkeypatch):
    """T-22: no unauthenticated HTTP on a routable address, even with the lab flag set."""
    monkeypatch.setenv("MCP_ALLOW_NO_AUTH", "1")
    monkeypatch.delenv("MCP_TOKENS_FILE", raising=False)
    with pytest.raises(SystemExit):
        runner.build_auth("http", "0.0.0.0", "pqc:read")
