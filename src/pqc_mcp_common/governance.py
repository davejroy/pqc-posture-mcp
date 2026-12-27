# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Input, output and audit governance shared by every server.

Mapped to the OWASP Top 10 for LLM Applications 2025 (genai.owasp.org/llm-top-10/, checked 2026-12-07):

- AuditMiddleware          LLM06 Excessive Agency, LLM10 Unbounded Consumption: one JSON line per tool call
                           (who, which tool, outcome, time). Lives in pqc_mcp_common.audit and is re-exported
                           here. Arguments are hashed, never logged; MCP_AUDIT_TARGETS=1 adds target fields.
- ArgumentLimitMiddleware  LLM10: rejects a tool call whose arguments exceed MCP_MAX_ARGS bytes.
- OutputGuardMiddleware    LLM01 Prompt Injection (indirect), LLM05 Improper Output Handling, LLM02 Sensitive
                           Information Disclosure: strips control, bidi and zero-width characters from every string
                           a tool returns, caps each string, and redacts private-key blocks and common token shapes.
                           Resources and prompts get the same scrub (without the per-string cap).
                           Text that came from a scanned target (certificate subjects, banners, vendor IDs, code
                           lines) is data; this keeps it from carrying hidden instructions or terminal escapes.
- tool_surface_digest      LLM03 Supply Chain: SHA-512 over every tool's name, description, schemas and annotations.
                           Pin it with MCP_TOOL_SURFACE_SHA512 and the server refuses to start if a tool changed
                           (a "rug pull" defence). The digest is also served at governance://tool-surface.

Environment (all optional):
    MCP_AUDIT_FILE          append JSON audit lines here as well as to the log (file mode 0600)
    MCP_AUDIT_TARGETS       1 to log short target fields (host, port, url ...) in the audit line
    MCP_MAX_ARGS            default 65536 bytes of JSON arguments per call
    MCP_MAX_STRING          default 20000 characters per returned string
    MCP_TOOL_TIMEOUT_S      default 300 seconds of wall-clock time per tool call; 0 disables
    MCP_TOOL_SURFACE_SHA512 expected digest; mismatch stops the server at startup
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
from collections.abc import Mapping
from typing import Any, TypedDict

import pydantic_core
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.middleware import Middleware
from fastmcp.tools import ToolResult
from mcp.types import TextContent

from pqc_mcp_common.audit import TARGET_KEYS, AuditMiddleware, audit_log  # noqa: F401  (re-exported)

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
# Bidi overrides, marks and isolates, zero-width characters, BOM, the Unicode tag block (invisible "ASCII
# smuggling"), variation selectors (FE00-FE0F and the supplement E0100-E01EF, usable as a covert byte channel),
# soft hyphen, combining grapheme joiner, Mongolian vowel separator and the Hangul filler characters.
_INVISIBLE = re.compile(
    "[\u00ad\u034f\u061c\u115f\u1160\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f"
    "\u3164\ufe00-\ufe0f\ufeff\uffa0]|[\U000e0000-\U000e007f]|[\U000e0100-\U000e01ef]"
)
# LINE SEPARATOR and PARAGRAPH SEPARATOR break lines in some renderers and terminals but not in others.
_LINE_SEP = re.compile("[\u2028\u2029]")
_SECRETS = (
    ("private-key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(-----END [A-Z0-9 ]*PRIVATE KEY-----|$)", re.S)),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("slack-token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("bearer", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/-]{20,}=*")),
    # OpenAI (sk-, sk-proj-), Anthropic (sk-ant-), and similar "sk-" API keys.
    ("sk-api-key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}")),
    ("gitlab-token", re.compile(r"\bglpat-[0-9A-Za-z_-]{20,}")),
)


_NO_TRUNCATE = 1 << 62


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


def clean_text(s: str, max_len: int, counts: dict[str, int]) -> str:
    """Return s with control and invisible characters removed, secrets redacted and length capped."""
    out = _CONTROL.sub("", s)
    if out != s:
        counts["control_chars"] = counts.get("control_chars", 0) + 1
    t = _INVISIBLE.sub("", out)
    if t != out:
        counts["invisible_chars"] = counts.get("invisible_chars", 0) + 1
    t, n = _LINE_SEP.subn("\n", t)
    if n:
        counts["line_separators"] = counts.get("line_separators", 0) + 1
    for name, rx in _SECRETS:
        t, n = rx.subn(f"[redacted {name}]", t)
        if n:
            counts[f"redacted_{name}"] = counts.get(f"redacted_{name}", 0) + n
    if len(t) > max_len:
        counts["truncated_strings"] = counts.get("truncated_strings", 0) + 1
        # Keep the marker inside max_len so a second pass leaves the string as it is.
        keep = max(0, max_len - len(f" [truncated {len(t)} chars]"))
        t = t[:keep] + f" [truncated {len(t) - keep} chars]"
    return t


def clean_value(v: Any, max_len: int, counts: dict[str, int], depth: int = 0) -> Any:
    if depth > 40:
        # Fail closed: a value this deep is not scanned, so it is not passed on either.
        counts["removed_too_deep"] = counts.get("removed_too_deep", 0) + 1
        return "[removed: nested more than 40 levels deep]"
    if isinstance(v, str):
        return clean_text(v, max_len, counts)
    if isinstance(v, dict):
        return {(clean_text(k, 200, counts) if isinstance(k, str) else k): clean_value(x, max_len, counts, depth + 1)
                for k, x in v.items()}
    if isinstance(v, list):
        return [clean_value(x, max_len, counts, depth + 1) for x in v]
    return v


def sanitize(v: Any) -> Any:
    """Apply the output guard's cleaning now, with the same limit.

    Call this on a payload before you hash it, so the guard finds nothing left to change
    and the digest still matches what the client receives.
    """
    return clean_value(v, _env_int("MCP_MAX_STRING", 20000), {})


class ArgumentLimitMiddleware(Middleware):
    def __init__(self, max_bytes: int | None = None) -> None:
        self.max_bytes = max_bytes or _env_int("MCP_MAX_ARGS", 65536)

    async def on_call_tool(self, context, call_next):
        arguments = context.message.arguments or {}
        size = len(pydantic_core.to_json(arguments, fallback=str))
        if size > self.max_bytes:
            raise ToolError(f"arguments are {size} bytes; the limit is {self.max_bytes} (MCP_MAX_ARGS)")
        tool_name = context.message.name
        needs_probe_authorization = (
            tool_name == "pqc_probe_network"
            or tool_name == "pqc_write_cbom" and arguments.get("action") == "record_probe"
        )
        if needs_probe_authorization and "authorized_to_scan" in arguments:
            if type(arguments["authorized_to_scan"]) is not bool:
                raise ToolError("authorized_to_scan must be a JSON boolean")
        return await call_next(context)


class ToolTimeoutMiddleware(Middleware):
    """LLM10 Unbounded Consumption: wall-clock budget per tool call (MCP_TOOL_TIMEOUT_S, 0 disables).

    The call is abandoned and the client gets an error when the budget runs out. This frees the
    caller and the event loop only for handlers that await or run in a worker thread (FastMCP runs
    plain sync tools in a thread pool); a thread that is still busy cannot be killed and finishes in
    the background. CPU-heavy pure-Python code that holds the event loop cannot be pre-empted at all,
    so handlers must also bound their own input sizes.
    """

    def __init__(self, timeout_s: float | None = None) -> None:
        if timeout_s is None:
            try:
                timeout_s = float(os.environ.get("MCP_TOOL_TIMEOUT_S", "300"))
            except ValueError:
                timeout_s = 300.0
        self.timeout_s = timeout_s if timeout_s > 0 else None

    async def on_call_tool(self, context, call_next):
        if self.timeout_s is None:
            return await call_next(context)
        try:
            return await asyncio.wait_for(call_next(context), timeout=self.timeout_s)
        except TimeoutError as exc:
            raise ToolError(f"tool exceeded its {self.timeout_s:g} s time budget (MCP_TOOL_TIMEOUT_S)") from exc


class OutputGuardMiddleware(Middleware):
    def __init__(self, max_string: int | None = None) -> None:
        self.max_string = max_string or _env_int("MCP_MAX_STRING", 20000)

    async def on_call_tool(self, context, call_next):
        result = await call_next(context)
        if not isinstance(result, ToolResult):
            return result
        counts: dict[str, int] = {}
        content = []
        for block in result.content:
            if isinstance(block, TextContent):
                block = block.model_copy(update={"text": clean_text(block.text, max(self.max_string, 400_000), counts)})
            content.append(block)
        structured = clean_value(result.structured_content, self.max_string, counts) \
            if result.structured_content is not None else None
        if not counts:
            return result
        meta = dict(result.meta or {})
        meta["guard"] = counts
        return ToolResult(content=content, structured_content=structured, meta=meta, is_error=result.is_error)

    async def on_read_resource(self, context, call_next):
        """Resources (docs, templates, skill files) get the same invisible-character and secret scrub.

        Strings are not truncated here: a resource is a whole document and the response cap applies.
        """
        result = await call_next(context)
        contents = getattr(result, "contents", None)
        if not contents:
            return result
        counts: dict[str, int] = {}
        changed = []
        for item in contents:
            text = getattr(item, "content", None)
            if isinstance(text, str):
                cleaned = clean_text(text, _NO_TRUNCATE, counts)
                if cleaned != text:
                    item = item.model_copy(update={"content": cleaned})
            changed.append(item)
        if not counts:
            return result
        meta = dict(getattr(result, "meta", None) or {})
        meta["guard"] = counts
        return result.model_copy(update={"contents": changed, "meta": meta})

    async def on_get_prompt(self, context, call_next):
        result = await call_next(context)
        messages = getattr(result, "messages", None)
        if not messages:
            return result
        counts: dict[str, int] = {}
        changed = []
        for msg in messages:
            block = getattr(msg, "content", None)
            if isinstance(block, TextContent):
                cleaned = clean_text(block.text, _NO_TRUNCATE, counts)
                if cleaned != block.text:
                    msg = msg.model_copy(update={"content": block.model_copy(update={"text": cleaned})})
            changed.append(msg)
        if not counts:
            return result
        meta = dict(getattr(result, "meta", None) or {})
        meta["guard"] = counts
        return result.model_copy(update={"messages": changed, "meta": meta})


def add_governance_middleware(mcp: FastMCP) -> None:
    """Argument cap. The runner adds AuditMiddleware outermost, so the audit sees refused calls too."""
    mcp.add_middleware(ArgumentLimitMiddleware())


def add_output_guard(mcp: FastMCP) -> None:
    mcp.add_middleware(OutputGuardMiddleware())


class _ToolSurfaceRow(TypedDict):
    name: str
    description: str
    input: Any
    output: Any
    annotations: dict[str, Any]


class _ToolSurfaceSummary(TypedDict):
    name: str
    read_only: Any


def _annotation_fields(value: object) -> dict[str, Any]:
    if value is None:
        return {}
    if isinstance(value, Mapping):
        fields = value
    else:
        model_dump = getattr(value, "model_dump", None)
        if not callable(model_dump):
            raise TypeError("tool annotations must be a mapping or a model with model_dump")
        fields = model_dump(exclude_none=True)
        if not isinstance(fields, dict):
            raise TypeError("tool annotation model_dump must return a mapping")
    result: dict[str, Any] = {}
    for key, item in fields.items():
        if not isinstance(key, str):
            raise TypeError("tool annotation keys must be strings")
        result[key] = item
    return result


async def tool_surface(mcp: FastMCP) -> dict[str, Any]:
    tools = await mcp.list_tools()
    rows: list[_ToolSurfaceRow] = []
    for tool in sorted(tools, key=lambda item: item.name):
        rows.append({
            "name": tool.name,
            "description": tool.description or "",
            "input": tool.parameters,
            "output": tool.output_schema,
            "annotations": _annotation_fields(tool.annotations),
        })
    blob = json.dumps(rows, sort_keys=True, separators=(",", ":"), default=str).encode()
    summaries: list[_ToolSurfaceSummary] = [
        {
            "name": row["name"],
            "read_only": row["annotations"].get(
                "readOnlyHint", row["annotations"].get("read_only_hint")
            ),
        }
        for row in rows
    ]
    return {"server": mcp.name, "tool_count": len(rows), "sha512": hashlib.sha512(blob).hexdigest(),
            "tools": summaries, "pin_with": "MCP_TOOL_SURFACE_SHA512"}


def add_tool_surface_resource(mcp: FastMCP) -> None:
    @mcp.resource("governance://tool-surface", mime_type="application/json",
                  description="SHA-512 of every tool's name, description, schemas and annotations, for pinning")
    async def _surface() -> str:
        return json.dumps(await tool_surface(mcp), indent=2)


async def check_tool_surface_pin(mcp: FastMCP) -> None:
    want = os.environ.get("MCP_TOOL_SURFACE_SHA512", "").strip().lower()
    if not want:
        return
    got = (await tool_surface(mcp))["sha512"]
    if got != want:
        raise SystemExit(f"{mcp.name}: tool surface SHA-512 does not match MCP_TOOL_SURFACE_SHA512. "
                         "A tool's name, description, schema or annotations changed. Review, then re-pin.")
