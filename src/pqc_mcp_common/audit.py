# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Tamper-evident SHA-512 hash-chained audit trail (OWASP MCP08, LLM06/LLM10, CIS v8 8.2/8.5).

One JSON line per tool call on the ``pqc_mcp.audit`` logger: monotonic sequence number,
timestamp, tool, caller (client_id on HTTP, "local" on stdio), argument names, outcome,
duration, output-guard counts, SHA-512 digest of canonical arguments, and a cryptographic
hash-chain link (``prev_sha512`` -> ``entry_sha512``) so deleting, reordering, or altering
any historical entry breaks verification via ``verify_audit_chain()``.

Environment (all optional):
    MCP_AUDIT_FILE             also append each line here (file mode 0600)
    MCP_AUDIT_TARGETS          set to 1 to also log short, non-secret target fields in TARGET_KEYS
    MCP_AUDIT_HMAC_KEY_FILE    file with >= 32 bytes of key: every entry also gets an HMAC-SHA512 tag
    MCP_AUDIT_ON_BROKEN_CHAIN  refuse (default) | rotate: what to do when the existing file does
                               not verify at start (see AuditMiddleware)

Ship the ``pqc_mcp.audit`` log stream to a SIEM. Each line carries ``seq`` and ``entry_sha512``,
so the SIEM holds the chain head off-host; a file whose last entry is older than that head was
truncated.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import threading
import time
from dataclasses import dataclass, field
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


MARKER_EVENTS = frozenset({"chain_start", "segment_start"})


class AuditChainError(RuntimeError):
    """The existing audit file does not verify, and policy says not to continue it."""


def _scan_chain(path: Path, hmac_key: bytes | None) -> dict[str, Any]:
    """Walk the chain once. Returns ok, detail, entries (non-marker), markers, seq and head of the
    last entry that verified."""
    prev = GENESIS_SHA512
    expected_seq = 1
    count = markers = 0
    out: dict[str, Any] = {"ok": True, "detail": "", "entries": 0, "markers": 0, "seq": 0, "head": GENESIS_SHA512}

    def fail(detail: str) -> dict[str, Any]:
        out.update(ok=False, detail=detail, entries=count, markers=markers, seq=expected_seq - 1, head=prev)
        return out

    with path.open("r", encoding="utf-8", errors="strict", newline="") as fh:
        for lineno, raw in enumerate(fh, 1):
            if raw and not raw.endswith("\n"):
                return fail(f"line {lineno}: last line has no newline (torn write or tail truncation)")
            line = raw.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as exc:
                return fail(f"line {lineno}: invalid JSON ({exc})")
            if not isinstance(rec, dict):
                return fail(f"line {lineno}: entry is not a JSON object")
            if rec.get("seq") != expected_seq:
                return fail(f"line {lineno}: expected seq {expected_seq}, got {rec.get('seq')}")
            if rec.get("prev_sha512") != prev:
                return fail(f"line {lineno}: prev_sha512 mismatch (chain broken)")
            want = _entry_digest(rec)
            if not hmac.compare_digest(str(rec.get("entry_sha512") or ""), want):
                return fail(f"line {lineno}: entry_sha512 mismatch (entry tampered)")
            if hmac_key is not None:
                want_mac = _entry_hmac(rec, hmac_key)
                got_mac = str(rec.get("entry_hmac_sha512") or "")
                if not hmac.compare_digest(got_mac, want_mac):
                    return fail(f"line {lineno}: entry_hmac_sha512 mismatch (unauthorized chain rewrite)")
            prev = want
            expected_seq += 1
            if rec.get("event") in MARKER_EVENTS:
                markers += 1
            else:
                count += 1
    detail = f"verified {count} chained audit entries"
    if markers:
        detail += f" and {markers} chain marker(s)"
    out.update(detail=detail, entries=count, markers=markers, seq=expected_seq - 1, head=prev)
    return out


def verify_audit_chain(
    path: str | os.PathLike[str],
    *,
    hmac_key: bytes | None = None,
) -> tuple[bool, int, str]:
    """Verify the SHA-512 hash chain (and optional HMAC-SHA512 tags) of a JSONL audit log.

    Returns ``(ok, entry_count, detail)``; chain_start / segment_start markers are not counted.
    Detects modified lines, deleted lines, reordered entries, sequence gaps, a torn or garbage last
    line, and (when ``hmac_key`` is supplied) full-chain recomputation by an attacker without the
    audit HMAC key.

    Dropping whole lines from the END of the file leaves a shorter chain that still verifies: no
    file-local check can see it. Ship the ``pqc_mcp.audit`` log stream (every line carries
    ``seq`` and ``entry_sha512``) to your SIEM, and compare its latest head with the file's.
    """
    p = Path(path)
    if not p.exists():
        return False, 0, f"audit file not found: {p}"
    try:
        res = _scan_chain(p, hmac_key)
    except (OSError, UnicodeDecodeError) as exc:
        return False, 0, f"audit file unreadable ({type(exc).__name__})"
    return res["ok"], res["entries"], res["detail"]


@dataclass
class _ChainState:
    lock: threading.Lock = field(default_factory=threading.Lock)
    seq: int = 0
    prev: str = GENESIS_SHA512
    stamp: tuple[int, int, int] | None = None  # (st_dev, st_ino, st_size) after our last write


# One chain state per audit file per process, so two middleware instances pointed at the same
# file (for example a mounted child that kept its stack) still extend a single chain.
_CHAINS: dict[str, _ChainState] = {}
_CHAINS_LOCK = threading.Lock()


def _stamp(path: str) -> tuple[int, int, int] | None:
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return None
    return (st.st_dev, st.st_ino, st.st_size)


def _file_sha512(path: str) -> str:
    h = hashlib.sha512()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _broken_chain_policy() -> str:
    value = os.environ.get("MCP_AUDIT_ON_BROKEN_CHAIN", "refuse").strip().lower()
    return value if value in {"refuse", "rotate"} else "refuse"


def _caller() -> str:
    try:
        token = get_access_token()
    except Exception:  # noqa: BLE001 (no request context on stdio)
        token = None
    return token.client_id if token is not None and token.client_id else "local"


def _on(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


class AuditMiddleware(Middleware):
    """Append one hash-chained audit entry per tool call.

    On start an existing MCP_AUDIT_FILE is verified end to end (with the HMAC key when one is
    configured) before the chain is continued. A file that does not verify (torn last line,
    garbage, edited entry) is never silently restarted at genesis:

    * ``MCP_AUDIT_ON_BROKEN_CHAIN=refuse`` (default): raise ``AuditChainError``; the server does
      not start until an operator looks at the file.
    * ``MCP_AUDIT_ON_BROKEN_CHAIN=rotate``: move the file aside to ``<file>.broken-<UTC>-<pid>`` and
      start a new file whose first entry is a ``segment_start`` marker carrying the old file's
      SHA-512, its last verified head and the failure reason (HMAC-tagged when a key is set).

    A brand-new file starts with a ``chain_start`` marker. If the file is removed or truncated
    while the server runs, the next entry opens a new ``segment_start`` that names the previous
    in-memory head, so the gap is on record. Every entry is also logged on ``pqc_mcp.audit``:
    ship that stream to a SIEM so the head hash lives off-host (this is what detects tail
    truncation, which the file alone cannot show).
    """

    def __init__(self, path: str | None = None, *, hmac_key: bytes | None = None) -> None:
        self.path = path if path is not None else os.environ.get("MCP_AUDIT_FILE") or None
        self._hmac_key = hmac_key if hmac_key is not None else _load_hmac_key()
        if not self.path:
            self._state = _ChainState()
            return
        key = os.path.realpath(self.path)
        with _CHAINS_LOCK:
            state = _CHAINS.get(key)
            if state is None or state.stamp != _stamp(self.path):
                state = _ChainState()
                with state.lock:
                    self._state = state
                    self._open_chain(state, at_start=True)
                _CHAINS[key] = state
        self._state = state

    @property
    def head(self) -> tuple[int, str]:
        """(seq, entry_sha512) of the newest entry this process wrote or resumed from."""
        return self._state.seq, self._state.prev

    # -- chain management (caller holds state.lock) -------------------------------------------

    def _open_chain(self, state: _ChainState, *, at_start: bool, previous: tuple[int, str] | None = None) -> None:
        path = self.path
        if path is None:
            return
        st = _stamp(path)
        if st is None or st[2] == 0:
            state.seq, state.prev = 0, GENESIS_SHA512
            if previous is None:
                self._append(state, self._marker("chain_start"), logging.INFO)
            else:
                audit_log.error("audit file %s was removed or truncated while running; opening a new segment", path)
                self._append(state, self._marker(
                    "segment_start", reason="audit file removed or truncated while the server was running",
                    previous_seq=previous[0], previous_head_sha512=previous[1]), logging.WARNING)
            return
        try:
            res = _scan_chain(Path(path), self._hmac_key)
        except (OSError, UnicodeDecodeError) as exc:
            res = {"ok": False, "detail": f"unreadable ({type(exc).__name__})", "seq": 0,
                   "head": GENESIS_SHA512, "entries": 0}
        if res["ok"] and previous is not None and (
            res["seq"] < previous[0] or (res["seq"] == previous[0] and res["head"] != previous[1])
        ):
            res = {
                **res,
                "ok": False,
                "detail": f"audit file rolled back or diverged from seq {previous[0]} (now seq {res['seq']})",
            }
        if res["ok"]:
            state.seq, state.prev, state.stamp = res["seq"], res["head"], st
            if previous is not None and previous != (res["seq"], res["head"]):
                audit_log.warning("audit file %s changed outside this process; continuing from its verified head", path)
            return
        policy = _broken_chain_policy()
        msg = (f"audit file {path} does not verify: {res['detail']}. Refusing to continue or restart the "
               "chain. Inspect the file (scripts or verify_audit_chain), then set "
               "MCP_AUDIT_ON_BROKEN_CHAIN=rotate to archive it and open a new, linked segment.")
        if policy != "rotate":
            audit_log.critical(msg)
            raise AuditChainError(msg)
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        archived = f"{path}.broken-{stamp}-{os.getpid()}"
        digest = _file_sha512(path)
        os.replace(path, archived)
        audit_log.error("audit file %s did not verify (%s); archived as %s and opened a new segment",
                        path, res["detail"], archived)
        state.seq, state.prev = 0, GENESIS_SHA512
        extra: dict[str, Any] = {
            "reason": f"previous file did not verify: {res['detail']}"[:300],
            "previous_file": os.path.basename(archived),
            "previous_file_sha512": digest,
            "previous_valid_entries": res["entries"],
            "previous_seq": res["seq"],
            "previous_head_sha512": res["head"],
        }
        if previous is not None:
            extra["in_memory_seq"], extra["in_memory_head_sha512"] = previous
        self._append(state, self._marker("segment_start", **extra), logging.WARNING)

    def _marker(self, event: str, **extra: Any) -> dict[str, Any]:
        rec: dict[str, Any] = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "event": event,
            "pid": os.getpid(),
            "hmac": self._hmac_key is not None,
        }
        rec.update(extra)
        return rec

    def _append(self, state: _ChainState, record: dict[str, Any], level: int) -> None:
        state.seq += 1
        record["seq"] = state.seq
        record["prev_sha512"] = state.prev
        digest = _entry_digest(record)
        record["entry_sha512"] = digest
        if self._hmac_key is not None:
            record["entry_hmac_sha512"] = _entry_hmac(record, self._hmac_key)
        state.prev = digest
        line = json.dumps(record, sort_keys=True, separators=(",", ":"))
        audit_log.log(level, line)
        if self.path:
            flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(self.path, flags, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as f:
                f.write(line + "\n")
                f.flush()
                st = os.fstat(f.fileno())
                state.stamp = (st.st_dev, st.st_ino, st.st_size)

    def _write(self, record: dict[str, Any], level: int) -> None:
        state = self._state
        with state.lock:
            if self.path and _stamp(self.path) != state.stamp:
                self._open_chain(state, at_start=False, previous=(state.seq, state.prev))
            self._append(state, record, level)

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
