# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Bearer-token verifier that stores only SHA-512 hashes of tokens.

The tokens file holds hashes, never tokens. The token itself lives in your
secrets manager and in the client's config. Generate entries with
`scripts/gen_token.py` on a trusted machine.

Tokens file (JSON), path from MCP_TOKENS_FILE:

    {
      "tokens": [
        {"client_id": "ai-gateway",
         "sha512": "<128 hex chars>",
         "scopes": ["pqc:read", "pqc:write"],
         "expires": "2027-01-15"}
      ]
    }

The file is re-read when its modification time changes, so a rotation does not
need a restart. Unknown, expired or short tokens are rejected with no detail
returned to the caller.

Revocation: MCP_TOKENS_FAIL_CLOSED=1 (the default) treats a missing, empty or
unparseable tokens file as empty, so deleting or blanking it revokes every
token, and an unreadable denylist rejects every token. A bad file is parsed and
logged once per change, not on every request. Set MCP_TOKENS_FAIL_CLOSED=0 to
keep the last good set (availability). Also put SHA-512 hashes in
MCP_TOKEN_DENYLIST_FILE (JSON `{"sha512": ["…"]}`) to revoke without rewriting
the allow list. An empty `tokens: []` after a successful load is revocation.
Tokens in URL query strings are never accepted; put the bearer token in the
Authorization header.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import logging
import os
import re
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from fastmcp.server.auth import AccessToken, TokenVerifier

log = logging.getLogger("pqc_mcp.auth")

MIN_TOKEN_LEN = 32  # gen_token.py issues 64 url-safe chars (384 bits)
_HEX512 = re.compile(r"^[0-9a-f]{128}$")
_MISSING = (-1, -1, -1)  # stamp recorded while the tokens file is absent


def hash_token(token: str) -> str:
    """SHA-512 hex digest of a bearer token (the only form ever stored)."""
    return hashlib.sha512(token.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class TokenEntry:
    client_id: str
    sha512: str
    scopes: tuple[str, ...]
    expires: float | None  # epoch seconds, None = no expiry


def _parse_expiry(value: str | None) -> float | None:
    if not value:
        return None
    text = str(value).strip()
    if len(text) == 10:  # YYYY-MM-DD: valid through the end of that day, UTC
        day = dt.date.fromisoformat(text)
        end = dt.datetime.combine(day, dt.time(23, 59, 59), tzinfo=dt.UTC)
        return end.timestamp()
    stamp = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=dt.UTC)
    return stamp.timestamp()


def load_entries(path: Path) -> list[TokenEntry]:
    data = json.loads(path.read_text(encoding="utf-8"))
    raw = data.get("tokens") if isinstance(data, dict) else None
    if not isinstance(raw, list):
        raise ValueError("tokens file must be an object with a 'tokens' list")
    entries: list[TokenEntry] = []
    seen: set[str] = set()
    for i, item in enumerate(raw):
        if not isinstance(item, dict):
            raise ValueError(f"tokens[{i}] is not an object")
        if "token" in item:
            raise ValueError(f"tokens[{i}] contains a plaintext 'token': store only the sha512 hash")
        digest = str(item.get("sha512", "")).lower()
        if not _HEX512.match(digest):
            raise ValueError(f"tokens[{i}].sha512 must be 128 lowercase hex characters")
        if digest in seen:
            raise ValueError(f"tokens[{i}] duplicates another entry's hash")
        seen.add(digest)
        client_id = str(item.get("client_id", "")).strip()
        if not client_id:
            raise ValueError(f"tokens[{i}].client_id is required")
        scopes = item.get("scopes") or []
        if not isinstance(scopes, list) or not all(isinstance(s, str) for s in scopes):
            raise ValueError(f"tokens[{i}].scopes must be a list of strings")
        entries.append(TokenEntry(client_id, digest, tuple(scopes), _parse_expiry(item.get("expires"))))
    return entries


def _env_flag(name: str, default: str = "0") -> bool:
    return os.environ.get(name, default).strip().lower() in {"1", "true", "yes", "on"}


def load_denylist(path: Path) -> frozenset[str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    raw = data.get("sha512") if isinstance(data, dict) else data
    if not isinstance(raw, list):
        raise ValueError("denylist must be an object with a sha512 list")
    out: set[str] = set()
    for i, item in enumerate(raw):
        digest = str(item).lower()
        if not _HEX512.match(digest):
            raise ValueError(f"denylist sha512[{i}] must be 128 lowercase hex characters")
        out.add(digest)
    return frozenset(out)


class HashedTokenVerifier(TokenVerifier):
    """Verify bearer tokens against SHA-512 hashes in a JSON file."""

    def __init__(self, tokens_file: str | os.PathLike[str], *,
                 required_scopes: list[str] | None = None,
                 base_url: str | None = None) -> None:
        super().__init__(base_url=base_url, required_scopes=required_scopes)
        self.path = Path(tokens_file)
        self._lock = threading.Lock()
        self._mtime: tuple[int, int, int] | None = None
        self._entries: list[TokenEntry] = []
        self._fail_closed = _env_flag("MCP_TOKENS_FAIL_CLOSED", "1")
        deny = os.environ.get("MCP_TOKEN_DENYLIST_FILE", "").strip()
        self._deny_path = Path(deny) if deny else None
        self._deny_mtime: tuple[int, int, int] | None = None
        self._denied: frozenset[str] = frozenset()
        self._deny_broken = False
        self._reload(force=True)
        self._reload_denylist(force=True)
        if not self._entries:
            raise ValueError(f"no tokens in {self.path}")

    def _reload(self, force: bool = False) -> None:
        try:
            st = self.path.stat()
            stamp = (st.st_mtime_ns, st.st_size, st.st_ino)
        except FileNotFoundError:
            if force:
                raise
            if self._mtime == _MISSING:
                return  # already handled and logged
            if self._fail_closed:
                log.error("tokens file %s disappeared; fail-closed, all tokens revoked", self.path)  # nosemgrep: python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure (logs file path only, never token values)
                with self._lock:
                    self._entries = []
                    self._mtime = _MISSING
                return
            self._mtime = _MISSING
            log.error("tokens file %s disappeared; keeping the last good set", self.path)  # nosemgrep: python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure (logs file path only, never token values)
            return
        if not force and stamp == self._mtime:
            return
        with self._lock:
            if not force and stamp == self._mtime:
                return
            try:
                entries = load_entries(self.path)
            except (ValueError, OSError) as exc:  # JSONDecodeError and UnicodeDecodeError are ValueErrors
                if force:
                    raise
                # Remember the stamp of the bad file so it is parsed and logged once, not per request.
                self._mtime = stamp
                if self._fail_closed:
                    self._entries = []
                    log.error("tokens file %s is invalid (%s); fail-closed, all tokens revoked until it is fixed", self.path, type(exc).__name__)  # nosemgrep: python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure (logs file path and exception type only)
                else:
                    log.error("tokens file %s is invalid (%s); keeping the last good set (MCP_TOKENS_FAIL_CLOSED=0)", self.path, type(exc).__name__)  # nosemgrep: python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure (logs file path and exception type only)
                return
            self._entries, self._mtime = entries, stamp
            log.info("loaded %d token hash(es) from %s", len(entries), self.path)  # nosemgrep: python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure (logs count and file path only)

    def _reload_denylist(self, force: bool = False) -> None:
        if self._deny_path is None:
            return
        try:
            st = self._deny_path.stat()
            stamp = (st.st_mtime_ns, st.st_size, st.st_ino)
        except FileNotFoundError:
            if self._fail_closed and (self._deny_broken or self._denied):
                # A denylist that existed and vanished cannot prove tokens are not revoked.
                self._deny_broken = True
                self._deny_mtime = None
                return
            self._denied = frozenset()
            self._deny_mtime = None
            self._deny_broken = False
            return
        if not force and stamp == self._deny_mtime:
            return
        try:
            self._denied = load_denylist(self._deny_path)
            self._deny_mtime = stamp
            self._deny_broken = False
        except (ValueError, OSError) as exc:
            if force:
                raise
            self._deny_mtime = stamp  # parse and log a bad file once, not on every request
            if self._fail_closed:
                # A revocation list that cannot be read cannot prove any token is not revoked.
                self._deny_broken = True
                log.error("token denylist %s is invalid (%s); fail-closed, rejecting every token until it is fixed", self._deny_path, type(exc).__name__)  # nosemgrep: python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure (logs file path and exception type only)
            else:
                log.error("token denylist %s is invalid (%s); keeping the last good set", self._deny_path, type(exc).__name__)  # nosemgrep: python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure (logs file path and exception type only)

    async def verify_token(self, token: str) -> AccessToken | None:
        if not token or len(token) < MIN_TOKEN_LEN:
            return None
        self._reload()
        self._reload_denylist()
        if self._deny_broken:
            return None
        digest = hash_token(token)
        if any(hmac.compare_digest(digest, d) for d in self._denied):
            log.warning("rejected a denylisted bearer token")
            return None
        match: TokenEntry | None = None
        for entry in self._entries:  # compare against every entry: no early exit
            if hmac.compare_digest(digest, entry.sha512):
                match = entry
        if match is None:
            log.warning("rejected an unknown bearer token")
            return None
        if match.expires is not None and time.time() > match.expires:
            log.warning("rejected an expired token for client %s", match.client_id)  # nosemgrep: python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure (logs non-secret client_id only)
            return None
        return AccessToken(
            token=token,
            client_id=match.client_id,
            scopes=list(match.scopes),
            expires_at=int(match.expires) if match.expires else None,
            subject=match.client_id,
            claims={"sub": match.client_id, "auth": "sha512-hashed-bearer"},  # NOSONAR - auth method metadata label, not a secret
        )
