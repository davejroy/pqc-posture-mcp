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
    MCP_ALLOWED_HOSTS       comma list of Host header values forwarded by reverse proxy. Required when
                            MCP_HOST is not a loopback address: without it the server refuses to start,
                            because FastMCP's "auto" mode would check no Host or Origin header at all
                            (DNS rebinding). MCP_ALLOW_ANY_HOST=1 is the explicit, logged opt-out.
    MCP_FORWARDED_ALLOW_IPS IPs (or CIDRs) of your reverse proxy, whose X-Forwarded-For uvicorn trusts
                            (default 127.0.0.1). Set it to the proxy's address when one sits in front:
                            the per-client rate limit and the 401/403 throttle key on the client IP that
                            uvicorn reports, so with the default every client behind a remote proxy
                            shares the proxy's IP and therefore one bucket. Never set it to "*" when
                            clients can reach the server directly: they could then forge their IP.
    MCP_LOG_LEVEL           default INFO
    MCP_RATE_RPS            default 5 requests/second per client
    MCP_RATE_BURST          default 20
    MCP_MAX_RESPONSE        default 400000 bytes
    MCP_MAX_ARGS            default 65536 bytes of tool arguments per call
    MCP_MAX_STRING          default 20000 characters per returned string
    MCP_AUDIT_FILE          append SHA-512 hash-chained JSONL audit lines here (0600)
    MCP_AUDIT_TARGETS       "1" to include short non-secret target fields in audit lines
    MCP_TOOL_TIMEOUT_S      default 300 seconds wall-clock budget per tool call (0 disables)
    MCP_TOOL_SURFACE_SHA512 pin the tool surface; mismatch stops startup
"""

from __future__ import annotations

import asyncio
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
    """Rate-limit key: verified client_id, else peer IP.

    Only a token the server verified may pick the bucket. An unverified Authorization header
    (public read-only mode has no verifier) is attacker-chosen: hashing it gave every request with
    a fresh random header a fresh, full bucket, which bypassed the limit entirely.
    """
    try:
        from fastmcp.server.dependencies import get_access_token
        tok = get_access_token()
        cid = getattr(tok, "client_id", None) if tok is not None else None
        if cid:
            return f"client:{cid}"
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


_STANDARD_MARK = "_pqc_standard_middleware"


def add_standard_middleware(mcp: FastMCP, *, include_tool_surface: bool = True) -> None:
    """Outer to inner: hash-chained audit, error masking, arg cap, per-client rate limit,
    time budget, output guard, response cap. Also serves governance://tool-surface.

    A server that is later mounted into another one must not keep this stack: use
    ``mount_child`` (or ``strip_standard_middleware``), and give the parent the stack instead.
    """
    before = len(mcp.middleware)
    mcp.add_middleware(AuditMiddleware())
    mcp.add_middleware(ErrorHandlingMiddleware(include_traceback=False, transform_errors=False))
    governance.add_governance_middleware(mcp)
    mcp.add_middleware(RateLimitingMiddleware(
        max_requests_per_second=_env_float("MCP_RATE_RPS", 5.0),
        burst_capacity=int(_env_float("MCP_RATE_BURST", 20)),
        get_client_id=mcp_client_id,
        global_limit=False,
    ))
    mcp.add_middleware(governance.ToolTimeoutMiddleware())
    governance.add_output_guard(mcp)
    mcp.add_middleware(ResponseLimitingMiddleware(max_size=int(_env_float("MCP_MAX_RESPONSE", 400_000))))
    for mw in mcp.middleware[before:]:
        setattr(mw, _STANDARD_MARK, True)
    if include_tool_surface:
        governance.add_tool_surface_resource(mcp)


def strip_standard_middleware(mcp: FastMCP) -> int:
    """Remove the stack that ``add_standard_middleware`` added; returns how many were removed.

    A mounted child that kept its own stack audited every call twice with a second sequence
    counter on the same MCP_AUDIT_FILE (breaking ``verify_audit_chain``), and rate-limited and
    output-guarded twice. The parent's stack covers the child's tools, resources and prompts.
    """
    keep = [mw for mw in mcp.middleware if not getattr(mw, _STANDARD_MARK, False)]
    removed = len(mcp.middleware) - len(keep)
    mcp.middleware[:] = keep
    return removed


def mount_child(parent: FastMCP, child: FastMCP, **kwargs) -> FastMCP:
    """Mount ``child`` into ``parent`` after removing the child's standard middleware."""
    strip_standard_middleware(child)
    parent.mount(child, **kwargs)
    return child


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


def host_policy(host: str) -> list[str]:
    """Return MCP_ALLOWED_HOSTS, or refuse to start on a non-loopback bind without one.

    FastMCP's "auto" Host/Origin protection only checks requests to a loopback-bound server, so a
    0.0.0.0 bind with no allow-list accepted any Host and Origin (DNS rebinding from a browser on
    the same network). MCP_ALLOW_ANY_HOST=1 is the explicit opt-out for a proxy that already
    pins Host; it is logged on every start.
    """
    allowed = [h.strip() for h in os.environ.get("MCP_ALLOWED_HOSTS", "").split(",") if h.strip()]
    if allowed or _is_loopback(host):
        if not _is_loopback(host) and os.environ.get("MCP_FORWARDED_ALLOW_IPS") is None:
            log.warning("MCP_FORWARDED_ALLOW_IPS is not set: if a reverse proxy sits in front of %s, every "
                        "client behind it shares one rate-limit and auth-failure bucket. Set it to the "
                        "proxy's address.", host)
        return allowed
    if os.environ.get("MCP_ALLOW_ANY_HOST") == "1":
        log.warning("MCP_ALLOW_ANY_HOST=1: serving on %s with NO Host/Origin check. Only safe when the "
                    "reverse proxy in front pins the Host header.", host)
        return []
    raise SystemExit(
        f"MCP_HOST={host} is not a loopback address and MCP_ALLOWED_HOSTS is empty, so no Host/Origin "
        "header would be checked. Set MCP_ALLOWED_HOSTS to the hostname(s) clients use (comma list), "
        "or MCP_ALLOW_ANY_HOST=1 if your reverse proxy already enforces Host."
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
    # Fail fast, before the factory opens stores or audit files.
    allowed_hosts = host_policy(host) if transport == "http" else []
    mcp = factory(auth)
    asyncio.run(governance.check_tool_surface_pin(mcp))
    if transport == "stdio":
        mcp.run(transport="stdio", show_banner=False)
        return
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
        middleware=[Middleware(HttpGuardMiddleware, token_verifier=auth)],
        uvicorn_config={
            "proxy_headers": True,
            "forwarded_allow_ips": os.environ.get("MCP_FORWARDED_ALLOW_IPS", "127.0.0.1"),
            "log_level": os.environ.get("MCP_LOG_LEVEL", "info").lower(),
        },
    )
