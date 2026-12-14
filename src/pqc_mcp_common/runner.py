# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Common runtime: logging, OWASP LLM governance, ASGI guards, auth and transport wiring.

Environment (all optional):

    MCP_TRANSPORT           stdio (default) | http
    MCP_HOST                default 127.0.0.1 (Docker: 0.0.0.0 on internal network)
    MCP_PORT                default per server
    MCP_PATH                default /mcp
    MCP_TOKENS_FILE         JSON file of SHA-512 token hashes (required for http)
    MCP_ALLOW_NO_AUTH       "1" allows http without tokens, loopback host only (lab use)
    MCP_PUBLIC_READONLY     "1" allows unauthenticated public http ONLY on pqc-remote-mcp
    MCP_ALLOWED_HOSTS       comma list of Host header values forwarded by reverse proxy
    MCP_FORWARDED_ALLOW_IPS IPs whose X-Forwarded-For uvicorn may trust (default 127.0.0.1)
    MCP_LOG_LEVEL           default INFO
    MCP_RATE_RPS            default 5 requests/second per client
    MCP_RATE_BURST          default 20
    MCP_MAX_RESPONSE        default 400000 bytes
    MCP_MAX_ARGS            default 65536 bytes of tool arguments per call
    MCP_MAX_STRING          default 20000 characters per returned string
    MCP_AUDIT_FILE          append SHA-512 hash-chained JSONL audit lines here (0600)
    MCP_AUDIT_TARGETS       "1" to include short non-secret target fields in audit lines
    MCP_TOOL_SURFACE_SHA512 pin the tool surface; mismatch stops startup
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import logging
import os
import sys
from collections.abc import Callable

from fastmcp import FastMCP
from fastmcp.server.auth import AuthProvider
from fastmcp.server.middleware.error_handling import ErrorHandlingMiddleware
from fastmcp.server.middleware.middleware import MiddlewareContext
from fastmcp.server.middleware.rate_limiting import RateLimitingMiddleware
from fastmcp.server.middleware.response_limiting import ResponseLimitingMiddleware

from pqc_mcp_common import governance
from pqc_mcp_common.audit import AuditMiddleware
from pqc_mcp_common.auth import HashedTokenVerifier
from pqc_mcp_common.fips import enforce_fips_mode
from pqc_mcp_common.http_guard import HttpGuardMiddleware, install_log_redaction

log = logging.getLogger("pqc_mcp")


def configure_logging() -> None:
    """Log to stderr only: stdout is the stdio transport channel."""
    level = os.environ.get("MCP_LOG_LEVEL", "INFO").upper()
    logging.basicConfig(
        stream=sys.stderr,
        level=level,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    install_log_redaction()


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except ValueError:
        return default


def mcp_client_id(context: MiddlewareContext) -> str:
    """Rate-limit key: verified client_id, else hash of Authorization, else peer IP."""
    try:
        from fastmcp.server.dependencies import get_access_token
        tok = get_access_token()
        cid = getattr(tok, "client_id", None) if tok is not None else None
        if cid:
            return f"client:{cid}"
    except Exception:
        pass
    try:
        from fastmcp.server.dependencies import get_http_headers
        auth = (get_http_headers(include={"authorization"}) or {}).get("authorization") or ""
        if auth.strip():
            digest = hashlib.sha512(auth.encode("utf-8", errors="replace")).hexdigest()[:32]
            return f"tok:{digest}"
    except Exception:
        pass
    try:
        from fastmcp.server.dependencies import get_http_request
        req = get_http_request()
        host = req.client.host if req is not None and req.client is not None else None
        if host:
            return f"ip:{host}"
    except Exception:
        pass
    return "anonymous"


def add_standard_middleware(mcp: FastMCP, *, include_tool_surface: bool = True) -> None:
    """Outer to inner: hash-chained audit, error masking, arg cap, per-client rate limit,
    output guard, response cap. Also serves governance://tool-surface."""
    mcp.add_middleware(AuditMiddleware())
    mcp.add_middleware(ErrorHandlingMiddleware(include_traceback=False, transform_errors=False))
    governance.add_governance_middleware(mcp)
    mcp.add_middleware(RateLimitingMiddleware(
        max_requests_per_second=_env_float("MCP_RATE_RPS", 5.0),
        burst_capacity=int(_env_float("MCP_RATE_BURST", 20)),
        get_client_id=mcp_client_id,
        global_limit=False,
    ))
    governance.add_output_guard(mcp)
    mcp.add_middleware(ResponseLimitingMiddleware(max_size=int(_env_float("MCP_MAX_RESPONSE", 400_000))))
    if include_tool_surface:
        governance.add_tool_surface_resource(mcp)


def _is_loopback(host: str) -> bool:
    if host in ("localhost",):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def build_auth(
    transport: str,
    host: str,
    read_scope: str,
    *,
    allow_public_readonly: bool = False,
) -> AuthProvider | None:
    """Return the auth provider for this transport, or exit with a clear message."""
    if transport == "stdio":
        return None
    tokens_file = os.environ.get("MCP_TOKENS_FILE")
    if tokens_file:
        return HashedTokenVerifier(tokens_file, required_scopes=[read_scope])
    if allow_public_readonly and os.environ.get("MCP_PUBLIC_READONLY") == "1":
        log.info("HTTP transport in PUBLIC READ-ONLY mode on %s (MCP_PUBLIC_READONLY=1)", host)
        return None
    if os.environ.get("MCP_ALLOW_NO_AUTH") == "1" and _is_loopback(host):
        log.warning("HTTP transport WITHOUT auth on %s (MCP_ALLOW_NO_AUTH=1): lab use only", host)
        return None
    raise SystemExit(
        "MCP_TRANSPORT=http requires MCP_TOKENS_FILE (SHA-512 token hashes). "
        "Create one with scripts/gen_token.py. MCP_ALLOW_NO_AUTH=1 is only honoured on a loopback host."
    )


def _fail_closed_signing() -> None:
    """Refuse to start if PQC_RESULT_SIGNING_KEY is set but unusable."""
    try:
        from pqc_posture_mcp.integrity import configure_signing
    except ImportError:
        return
    try:
        configure_signing()
    except ValueError as exc:
        raise SystemExit(f"PQC_RESULT_SIGNING_KEY is misconfigured: {exc}") from exc


def serve(factory: Callable[[AuthProvider | None], FastMCP], *, read_scope: str,
          default_port: int, allow_public_readonly: bool = False) -> None:
    from starlette.middleware import Middleware

    configure_logging()
    enforce_fips_mode()
    _fail_closed_signing()
    transport = os.environ.get("MCP_TRANSPORT", "stdio").lower()
    host = os.environ.get("MCP_HOST", "127.0.0.1")
    port = int(os.environ.get("MCP_PORT", default_port))
    path = os.environ.get("MCP_PATH", "/mcp")
    if transport not in ("stdio", "http"):
        raise SystemExit("MCP_TRANSPORT must be stdio or http")
    auth = build_auth(transport, host, read_scope, allow_public_readonly=allow_public_readonly)
    mcp = factory(auth)
    asyncio.run(governance.check_tool_surface_pin(mcp))
    if transport == "stdio":
        mcp.run(transport="stdio", show_banner=False)
        return
    allowed_hosts = [h.strip() for h in os.environ.get("MCP_ALLOWED_HOSTS", "").split(",") if h.strip()]
    log.info("serving %s over http on %s:%s%s (auth=%s)", mcp.name, host, port, path,
             type(auth).__name__ if auth else "none")
    mcp.run(
        transport="http",
        host=host,
        port=port,
        path=path,
        show_banner=False,
        stateless_http=True,
        host_origin_protection="auto",
        allowed_hosts=allowed_hosts or None,
        middleware=[Middleware(HttpGuardMiddleware)],
        uvicorn_config={
            "proxy_headers": True,
            "forwarded_allow_ips": os.environ.get("MCP_FORWARDED_ALLOW_IPS", "127.0.0.1"),
            "log_level": os.environ.get("MCP_LOG_LEVEL", "info").lower(),
        },
    )
