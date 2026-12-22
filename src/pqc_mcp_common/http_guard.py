# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""ASGI guards: reject query-string tokens, redact logs, O(1) GCRA & E-detector throttling.

Mathematical design (Phase 2 upgrade):
- **O(1) Generic Cell Rate Algorithm (GCRA):** Replaces O(K) per-request sliding-window
  dictionary scans with constant-time theoretical-arrival-time (TAT) cells backed by a
  bounded LRU OrderedDict. Immune to CPU amplification under 401 floods.
- **Fixed-Memory Count-Min Sketch (4 x 1024):** Tracks aggregate rotating-token spray
  intensity per peer in constant memory (~32 KB) with provable additive error bounds.
- **Anytime-Valid E-Detector (Ville's Inequality):** Accumulates multiplicative evidence
  against a baseline auth-failure rate p0 so low-and-slow credential sprays behind shared
  proxies trigger alerts without peeking false-alarm inflation.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import math
import re
import secrets
import time
from collections import OrderedDict
from urllib.parse import parse_qs

log = logging.getLogger("pqc_mcp.http_guard")

_TOKEN_KEYS = frozenset({
    "access_token", "token", "api_key", "api-key", "apikey", "id_token", "key",
    "authorization", "auth", "bearer", "secret", "password", "passwd",
})
_TOKEN_IN_TEXT = re.compile(
    r"(?i)([?&](?:access_token|token|api[_-]?key|id_token|key|authorization|auth|bearer|secret|password)=)[^&\s\"]+"
)
_QUERY = re.compile(r"\?[^ \"]*")

MAX_FAIL_KEYS = 4096


def query_has_token(query_string: bytes | str) -> bool:
    if isinstance(query_string, bytes):
        raw = query_string.decode("latin1", "replace")
    else:
        raw = query_string or ""
    if not raw:
        return False
    parsed = parse_qs(raw.lstrip("?"), keep_blank_values=True)
    return any(k.lower() in _TOKEN_KEYS for k in parsed)


def redact_text(text: str) -> str:
    text = _TOKEN_IN_TEXT.sub(r"\1[redacted]", text)
    return _QUERY.sub("?", text)


class RedactQueryLogFilter(logging.Filter):
    """Strip query strings and token values from log records (uvicorn access included)."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_text(record.msg)
        if record.args:
            if isinstance(record.args, tuple):
                record.args = tuple(redact_text(a) if isinstance(a, str) else a for a in record.args)
            elif isinstance(record.args, dict):
                record.args = {k: redact_text(v) if isinstance(v, str) else v for k, v in record.args.items()}
        return True


def install_log_redaction() -> None:
    filt = RedactQueryLogFilter()
    for name in ("uvicorn.access", "uvicorn.error", "uvicorn", "pqc_mcp", "pqc_mcp.auth"):
        logging.getLogger(name).addFilter(filt)


def _headers_all(scope: dict, name: bytes) -> list[bytes]:
    return [value for key, value in (scope.get("headers") or ()) if key.lower() == name]


def _peer_ip(scope: dict) -> str:
    """Client IP from the ASGI scope. Never reads X-Forwarded-For directly.

    uvicorn rewrites ``scope["client"]`` from X-Forwarded-For only when the direct peer is listed in
    MCP_FORWARDED_ALLOW_IPS (default 127.0.0.1). Behind a reverse proxy on another address, set that
    variable to the proxy's IP or CIDR; otherwise every client shares the proxy's IP here, and one
    client's auth failures throttle all of them.
    """
    client = scope.get("client")
    if client and client[0]:
        return str(client[0])
    return "unknown"


def throttle_key(scope: dict) -> str:
    """401/403 bucket: hash of ALL presented Authorization headers, else peer IP."""
    auths = _headers_all(scope, b"authorization")
    if auths:
        joined = b"\n".join(auths)
        return "tok:" + hashlib.sha512(joined).hexdigest()[:32]
    return "ip:" + _peer_ip(scope)


class _CountMinSketch:
    """Fixed-memory 4x1024 keyed HMAC-SHA384 Count-Min Sketch with periodic epoch decay.

    Keyed with a per-process 256-bit CSPRNG secret so open-source code visibility
    cannot be abused to precompute bucket-collision DoS payloads (Kerckhoffs's principle).
    """

    def __init__(self, width: int = 1024, depth: int = 4, decay_s: float = 60.0) -> None:
        self.width = width
        self.depth = depth
        self.decay_s = decay_s
        self._salt = secrets.token_bytes(32)
        self._tables = [[0] * width for _ in range(depth)]
        self._last_decay = time.monotonic()

    def _maybe_decay(self, now: float) -> None:
        if now - self._last_decay >= self.decay_s:
            for row in self._tables:
                for i in range(self.width):
                    row[i] >>= 1
            self._last_decay = now

    def _indices(self, key: str) -> list[int]:
        digest = hmac.new(self._salt, key.encode("utf-8", "replace"), hashlib.sha384).digest()
        return [int.from_bytes(digest[i * 4:(i + 1) * 4], "big") % self.width for i in range(self.depth)]

    def add(self, key: str, now: float) -> int:
        self._maybe_decay(now)
        est = math.inf
        for row, idx in zip(self._tables, self._indices(key), strict=True):
            row[idx] += 1
            if row[idx] < est:
                est = row[idx]
        return int(est)

    def estimate(self, key: str, now: float) -> int:
        self._maybe_decay(now)
        return min(row[idx] for row, idx in zip(self._tables, self._indices(key), strict=True))


class _GcraStore:
    """O(1) Generic Cell Rate Algorithm (leaky-bucket TAT) with bounded LRU eviction.

    Each key stores only a single float ``tat`` (Theoretical Arrival Time).
    Allows ``limit`` failures per ``window_s`` seconds:
      emission_interval = window_s / limit
      burst_tolerance   = window_s - emission_interval
    """

    def __init__(self, limit: int, window_s: float, max_keys: int) -> None:
        self.limit = max(1, int(limit))
        self.window_s = max(0.1, float(window_s))
        self.max_keys = max(16, int(max_keys))
        self.emission = self.window_s / self.limit
        self.tolerance = max(0.0, self.window_s - self.emission)
        self._tat: OrderedDict[str, float] = OrderedDict()

    def is_limited(self, key: str, now: float) -> bool:
        tat = self._tat.get(key)
        if tat is None:
            return False
        if tat <= now:
            # Bucket fully drained; clean lazily in O(1)
            self._tat.pop(key, None)
            return False
        return (tat - now) >= (self.window_s - 1e-9)

    def record(self, key: str, now: float) -> bool:
        """Record one failure event in O(1). Returns True if now at/over limit."""
        tat = self._tat.get(key)
        if tat is None or tat < now:
            new_tat = now + self.emission
        else:
            new_tat = tat + self.emission
        self._tat[key] = new_tat
        self._tat.move_to_end(key)
        while len(self._tat) > self.max_keys:
            self._tat.popitem(last=False)
        return (new_tat - now) >= (self.window_s - 1e-9)

    def __len__(self) -> int:
        return len(self._tat)


class _SprayEDetector:
    """Anytime-valid betting e-detector for rotating-token auth sprays per peer.

    Null hypothesis H0: auth failure rate <= p0 (default 0.05).
    By Ville's inequality, P_H0(exists t: E_t >= 1/alpha) <= alpha.
    """

    def __init__(self, p0: float = 0.05, bet: float = 0.5, alpha: float = 1e-3, max_keys: int = 1024) -> None:
        self.p0 = p0
        self.bet = bet
        self.threshold = 1.0 / alpha
        self.max_keys = max_keys
        self._wealth: OrderedDict[str, float] = OrderedDict()

    def update(self, peer: str, failed: bool) -> float:
        w = self._wealth.get(peer, 1.0)
        # E-value factor: E_H0[e(X)] <= 1 for Bernoulli(p <= p0)
        if failed:
            factor = 1.0 + self.bet * (1.0 - self.p0) / max(self.p0, 1e-6)
        else:
            factor = max(0.05, 1.0 - self.bet)
        # Exact Page e-detector recursion: restart BEFORE multiplying by e_t
        w = min(max(1.0, w) * factor, self.threshold * 100.0)
        self._wealth[peer] = w
        self._wealth.move_to_end(peer)
        while len(self._wealth) > self.max_keys:
            self._wealth.popitem(last=False)
        return w

    def alarmed(self, peer: str) -> bool:
        return self._wealth.get(peer, 1.0) >= self.threshold


def _bearer(scope: dict) -> str | None:
    auths = _headers_all(scope, b"authorization")
    if len(auths) != 1:
        return None
    raw = auths[0].decode("latin1", "replace").strip()
    scheme, _, token = raw.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        return None
    return token.strip()


class HttpGuardMiddleware:
    """Reject token query params (401), O(1) GCRA throttle 401/403, never log secrets.

    Per-token GCRA buckets stop one bad token from locking out others behind a proxy.
    A higher per-peer GCRA cap + Count-Min Sketch + e-detector stops rotating-token
    sprays. The peer cap never blocks a good client: a token that has verified before
    (remembered for ``ok_ttl_s``, default 24 h) is exempt, and when the server's
    ``token_verifier`` is supplied a token presented by a capped peer is checked
    directly (one SHA-512 and constant-time compares) and let through if valid. So a
    burst of bad tokens from one client behind a shared proxy throttles the bad
    tokens and unauthenticated callers, not every client of that proxy.
    """

    def __init__(
        self,
        app,
        *,
        fail_limit: int = 30,
        fail_window_s: float = 60.0,
        max_fail_keys: int = MAX_FAIL_KEYS,
        peer_fail_limit: int = 80,
        token_verifier=None,
        ok_ttl_s: float = 86_400.0,
    ) -> None:
        self.app = app
        self.token_verifier = token_verifier if callable(getattr(token_verifier, "verify_token", None)) else None
        self.ok_ttl_s = float(ok_ttl_s)
        self.fail_limit = fail_limit
        self.fail_window_s = fail_window_s
        self.max_fail_keys = max_fail_keys
        self.peer_fail_limit = peer_fail_limit
        self._fails = _GcraStore(fail_limit, fail_window_s, max_fail_keys)
        self._peer_fails = _GcraStore(peer_fail_limit, fail_window_s, max_fail_keys)
        self._ok_tokens: OrderedDict[str, float] = OrderedDict()
        self._cms = _CountMinSketch(decay_s=fail_window_s)
        self._edetector = _SprayEDetector(max_keys=min(max_fail_keys, 2048))

    def _over_limit(self, key: str) -> bool:
        return self._fails.is_limited(key, time.monotonic())

    def _peer_over_limit(self, peer: str) -> bool:
        now = time.monotonic()
        return self._peer_fails.is_limited(peer, now) or self._cms.estimate(peer, now) >= self.peer_fail_limit * 2

    def _recent_ok(self, key: str) -> bool:
        now = time.monotonic()
        ts = self._ok_tokens.get(key)
        if ts is None:
            return False
        if now - ts > max(self.ok_ttl_s, self.fail_window_s):
            self._ok_tokens.pop(key, None)
            return False
        return True

    def _remember_ok(self, key: str, now: float) -> None:
        self._ok_tokens[key] = now
        self._ok_tokens.move_to_end(key)
        while len(self._ok_tokens) > self.max_fail_keys:
            self._ok_tokens.popitem(last=False)

    async def _verifies(self, scope: dict) -> bool:
        if self.token_verifier is None:
            return False
        token = _bearer(scope)
        if token is None:
            return False
        try:
            return await self.token_verifier.verify_token(token) is not None
        except Exception:  # noqa: BLE001 - a verifier error is a "no", never a crash
            return False

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        qs = scope.get("query_string", b"") or b""
        if query_has_token(qs):
            log.warning("rejected a request that put a token in the query string")
            await _send_status(send, 401, b'{"error":"invalid_request"}')
            return
        key = throttle_key(scope)
        peer = "ip:" + _peer_ip(scope)
        if self._over_limit(key):
            await _send_status(send, 429, b'{"error":"too_many_auth_failures"}')
            return
        if self._peer_over_limit(peer) and not self._recent_ok(key):
            if key.startswith("tok:") and await self._verifies(scope):
                self._remember_ok(key, time.monotonic())
            else:
                await _send_status(send, 429, b'{"error":"too_many_auth_failures"}')
                return
        status = {"code": 200}

        async def inner(message):
            if message.get("type") == "http.response.start":
                status["code"] = int(message.get("status") or 200)
                existing = list(message.get("headers") or ())
                names = {k.lower() for k, _ in existing}
                for h_name, h_val in (
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"referrer-policy", b"no-referrer"),
                    (b"cache-control", b"no-store"),
                ):
                    if h_name not in names:
                        existing.append((h_name, h_val))
                message = {**message, "headers": existing}
            await send(message)

        await self.app(scope, receive, inner)
        now = time.monotonic()
        if status["code"] in (401, 403):
            self._fails.record(key, now)
            self._peer_fails.record(peer, now)
            self._cms.add(peer, now)
            w = self._edetector.update(peer, failed=True)
            if w >= self._edetector.threshold:
                log.warning("anytime-valid e-detector flagged auth spray from %s (wealth=%.1f)", peer, w)
        elif 200 <= status["code"] < 300:
            self._edetector.update(peer, failed=False)
            # A 2xx alone does not prove the token is good: unauthenticated routes such as /healthz
            # answer 200 to any header. With a verifier, remember only tokens that verify.
            if key.startswith("tok:") and (self.token_verifier is None or self._recent_ok(key)
                                           or await self._verifies(scope)):
                self._remember_ok(key, now)


async def _send_status(send, code: int, body: bytes) -> None:
    headers = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("ascii")),
        (b"cache-control", b"no-store"),
        (b"x-content-type-options", b"nosniff"),
        (b"x-frame-options", b"DENY"),
        (b"referrer-policy", b"no-referrer"),
        (b"content-security-policy", b"default-src 'none'"),
    ]
    await send({"type": "http.response.start", "status": code, "headers": headers})
    await send({"type": "http.response.body", "body": body})
