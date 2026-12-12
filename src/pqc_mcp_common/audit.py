# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Tamper-evident SHA-512 hash-chained audit trail (OWASP MCP08, LLM06/LLM10, CIS v8 8.2/8.5).

One JSON line per tool call on the ``pqc_mcp.audit`` logger: monotonic sequence number,
timestamp, tool, caller (client_id on HTTP, "local" on stdio), argument names, outcome,
duration, output-guard counts, SHA-512 digest of canonical arguments, and a cryptographic
hash-chain link (``prev_sha512`` -> ``entry_sha512``) so deleting, reordering, or altering
any historical entry breaks verification via ``verify_audit_chain()``.

Environment (all optional):
    MCP_AUDIT_FILE     also append each line here (file mode 0600)
    MCP_AUDIT_TARGETS  set to 1 to also log short, non-secret target fields in TARGET_KEYS
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import threading
import time
from pathlib import Path
from typing import Any

from fastmcp.server.dependencies import get_access_token
from fastmcp.server.middleware import Middleware, MiddlewareContext

audit_log = logging.getLogger("pqc_mcp.audit")

GENESIS_SHA512 = "0" * 128

# Argument keys whose values are short, non-secret and answer "what did the agent touch".
TARGET_KEYS = frozenset({
    "host", "hosts", "target", "targets", "addr", "address", "port", "url", "sni",
    "pillar", "system_name", "profile", "skill_name", "starttls", "audience",
})


def args_digest(arguments: dict[str, Any] | None) -> str:
    """SHA-512 over the canonical JSON of the arguments (sorted keys, no whitespace)."""
    blob = json.dumps(arguments or {}, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha512(blob.encode("utf-8")).hexdigest()


def _entry_digest(record: dict[str, Any]) -> str:
    body = {k: v for k, v in record.items() if k not in ("entry_sha512", "entry_hmac_sha512")}
    blob = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha512(blob.encode("utf-8")).hexdigest()


def _entry_hmac(record: dict[str, Any], key: bytes) -> str:
    body = {k: v for k, v in record.items() if k != "entry_hmac_sha512"}
    blob = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)
    return hmac.new(key, blob.encode("utf-8"), hashlib.sha512).hexdigest()


def _load_hmac_key(key_path: str | os.PathLike[str] | None = None) -> bytes | None:
    path = key_path or os.environ.get("MCP_AUDIT_HMAC_KEY_FILE")
    if not path:
        return None
    raw = Path(path).read_bytes().strip()
    if len(raw) < 32:
        raise ValueError("MCP_AUDIT_HMAC_KEY_FILE must contain at least 32 bytes")
    return raw


def verify_audit_chain(
    path: str | os.PathLike[str],
    *,
    hmac_key: bytes | None = None,
) -> tuple[bool, int, str]:
    """Verify the SHA-512 hash chain (and optional HMAC-SHA512 tags) of a JSONL audit log.

    Returns ``(ok, entry_count, detail)``. Detects modified lines, deleted lines,
    reordered entries, sequence gaps, and (when ``hmac_key`` is supplied) full-chain
    recomputation by an attacker without the audit HMAC key.
    """
    p = Path(path)
    if not p.exists():
        return False, 0, f"audit file not found: {p}"
    prev = GENESIS_SHA512
    expected_seq = 1
    count = 0
    for lineno, raw in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError as exc:
            return False, count, f"line {lineno}: invalid JSON ({exc})"
        if not isinstance(rec, dict):
            return False, count, f"line {lineno}: entry is not a JSON object"
        if rec.get("seq") != expected_seq:
            return False, count, f"line {lineno}: expected seq {expected_seq}, got {rec.get('seq')}"
        if rec.get("prev_sha512") != prev:
            return False, count, f"line {lineno}: prev_sha512 mismatch (chain broken)"
        want = _entry_digest(rec)
        if not hmac.compare_digest(str(rec.get("entry_sha512") or ""), want):
            return False, count, f"line {lineno}: entry_sha512 mismatch (entry tampered)"
        if hmac_key is not None:
            want_mac = _entry_hmac(rec, hmac_key)
            got_mac = str(rec.get("entry_hmac_sha512") or "")
            if not hmac.compare_digest(got_mac, want_mac):
                return False, count, f"line {lineno}: entry_hmac_sha512 mismatch (unauthorized chain rewrite)"
        prev = want
        expected_seq += 1
        count += 1
    return True, count, f"verified {count} chained audit entries"


def _caller() -> str:
    try:
        token = get_access_token()
    except Exception:  # noqa: BLE001 (no request context on stdio)
        token = None
    return token.client_id if token is not None and token.client_id else "local"


def _on(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


class AuditMiddleware(Middleware):
    def __init__(self, path: str | None = None, *, hmac_key: bytes | None = None) -> None:
        self.path = path if path is not None else os.environ.get("MCP_AUDIT_FILE") or None
        self._hmac_key = hmac_key if hmac_key is not None else _load_hmac_key()
        self._lock = threading.Lock()
        self._seq = 0
        self._prev_sha512 = GENESIS_SHA512
        if self.path and Path(self.path).exists():
            self._resume_chain()

    def _resume_chain(self) -> None:
        """Resume sequence and hash chain from the last valid line of an existing log."""
        try:
            lines = [ln.strip() for ln in Path(self.path).read_text(encoding="utf-8").splitlines() if ln.strip()]  # type: ignore[arg-type]
            if lines:
                last = json.loads(lines[-1])
                if isinstance(last, dict) and isinstance(last.get("seq"), int) and isinstance(last.get("entry_sha512"), str):
                    self._seq = last["seq"]
                    self._prev_sha512 = last["entry_sha512"]
        except Exception:  # noqa: BLE001 - start fresh chain if unreadable
            pass

    def _write(self, record: dict[str, Any], level: int) -> None:
        with self._lock:
            self._seq += 1
            record["seq"] = self._seq
            record["prev_sha512"] = self._prev_sha512
            digest = _entry_digest(record)
            record["entry_sha512"] = digest
            if self._hmac_key is not None:
                record["entry_hmac_sha512"] = _entry_hmac(record, self._hmac_key)
            self._prev_sha512 = digest
            line = json.dumps(record, sort_keys=True, separators=(",", ":"))
            audit_log.log(level, line)
            if self.path:
                flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
                fd = os.open(self.path, flags, 0o600)
                with os.fdopen(fd, "a", encoding="utf-8") as f:
                    f.write(line + "\n")

    async def on_call_tool(self, context: MiddlewareContext, call_next):  # type: ignore[override]
        args = getattr(context.message, "arguments", None) or {}
        record: dict[str, Any] = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "event": "tool_call",
            "tool": getattr(context.message, "name", "?"),
            "caller": _caller(),
            "arg_keys": sorted(args)[:50],
            "args_sha512": args_digest(args),
        }
        if _on("MCP_AUDIT_TARGETS"):
            record["targets"] = {k: str(args[k])[:200] for k in sorted(args) if k in TARGET_KEYS}
        start = time.monotonic()
        try:
            result = await call_next(context)
        except Exception as exc:
            record.update(
                outcome="error",
                error=type(exc).__name__,
                ms=round((time.monotonic() - start) * 1000),
            )
            self._write(record, logging.WARNING)
            raise
        record.update(
            outcome="error" if getattr(result, "is_error", False) else "ok",
            ms=round((time.monotonic() - start) * 1000),
        )
        guard = (getattr(result, "meta", None) or {}).get("guard")
        if guard:
            record["guard"] = guard
        self._write(record, logging.INFO)
        return result
