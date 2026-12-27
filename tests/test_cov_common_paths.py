# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Behaviour tests for the less-travelled paths of ``pqc_mcp_common``.

Covers token-file rotation and revocation edge cases (auth), the ASGI guard's throttles and
security headers (http_guard), FIPS posture detection with every probe mocked (fips), the
hash-chained audit trail's verification and recovery paths (audit), the output guard and time
budget (governance), and the runner's startup checks (runner). No network, no real secrets, no
wall-clock dependence: clocks are faked and every environment variable a test reads is set or
removed with monkeypatch.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
import os
import subprocess
import sys
import types
from pathlib import Path
from types import SimpleNamespace

import pytest
from mcp.types import ImageContent, TextContent
from pydantic import BaseModel

from pqc_mcp_common import audit, auth, brand, fips, governance, http_guard, runner, zt_pqc
from pqc_mcp_common.auth import HashedTokenVerifier, hash_token, load_denylist, load_entries
from pqc_mcp_common.secrets import contains_secret

# Dummy bearer tokens: long enough for MIN_TOKEN_LEN, shaped so no secret scanner mistakes them.
GOOD_TOKEN = "unit-test-dummy-bearer-" + "g" * 24
OTHER_TOKEN = "unit-test-dummy-bearer-" + "o" * 24
DENIED_TOKEN = "unit-test-dummy-bearer-" + "d" * 24


# --------------------------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    """No variable that these modules read may leak in from the machine running the suite."""
    for name in (
        "MCP_TOKENS_FAIL_CLOSED", "MCP_TOKEN_DENYLIST_FILE", "MCP_AUDIT_FILE", "MCP_AUDIT_TARGETS",
        "MCP_AUDIT_HMAC_KEY_FILE", "MCP_AUDIT_ON_BROKEN_CHAIN", "MCP_MAX_ARGS", "MCP_MAX_STRING",
        "MCP_TOOL_TIMEOUT_S", "MCP_TOOL_SURFACE_SHA512", "PQC_FIPS_MODE", "PQC_FIPS_STRICT",
        "OPENSSL_CONF", "OPENSSL_FORCE_FIPS_MODE", "PQC_BRAND", "MCP_RATE_RPS", "MCP_TRANSPORT",
        "MCP_HOST", "MCP_PORT", "MCP_PATH", "MCP_TOKENS_FILE", "MCP_ALLOW_NO_AUTH",
        "MCP_PUBLIC_READONLY", "PQC_RESULT_SIGNING_KEY",
    ):
        monkeypatch.delenv(name, raising=False)


def _entry(client_id: str, token: str, **extra) -> dict:
    return {"client_id": client_id, "sha512": hash_token(token), "scopes": ["pqc:read"], **extra}


def _write_json(path: Path, data) -> None:
    """Write JSON and move the mtime forward a full second, so the reload check always sees a
    change even on file systems with coarse timestamps."""
    before = path.stat().st_mtime_ns if path.exists() else 0
    path.write_text(json.dumps(data), encoding="utf-8")
    later = max(before, path.stat().st_mtime_ns) + 1_000_000_000
    os.utime(path, ns=(later, later))


@pytest.fixture
def tokens_path(tmp_path):
    p = tmp_path / "tokens.json"
    _write_json(p, {"tokens": [_entry("good-client", GOOD_TOKEN)]})
    return p


# --------------------------------------------------------------------------------------------
# auth.py: parsing
# --------------------------------------------------------------------------------------------


def test_parse_expiry_full_iso_with_z_offset_and_naive_all_mean_utc():
    want = dt.datetime(2099, 1, 2, 3, 4, 5, tzinfo=dt.UTC).timestamp()
    assert auth._parse_expiry("2099-01-02T03:04:05Z") == want
    assert auth._parse_expiry("2099-01-02T03:04:05") == want  # naive is read as UTC
    assert auth._parse_expiry("2099-01-02T05:04:05+02:00") == want
    end_of_day = dt.datetime(2099, 1, 2, 23, 59, 59, tzinfo=dt.UTC).timestamp()
    assert auth._parse_expiry("2099-01-02") == end_of_day
    assert auth._parse_expiry("") is None and auth._parse_expiry(None) is None


@pytest.mark.parametrize(
    ("tokens", "message"),
    [
        (["not-an-object"], "tokens[0] is not an object"),
        ([{"client_id": "a", "sha512": "ab" * 10}], "tokens[0].sha512 must be 128 lowercase hex"),
        ([_entry("a", GOOD_TOKEN), _entry("b", GOOD_TOKEN)], "tokens[1] duplicates another entry's hash"),
        ([{"client_id": "   ", "sha512": hash_token(GOOD_TOKEN)}], "tokens[0].client_id is required"),
        ([_entry("a", GOOD_TOKEN, scopes="pqc:read")], "tokens[0].scopes must be a list of strings"),
        ([_entry("a", GOOD_TOKEN, scopes=["pqc:read", 7])], "tokens[0].scopes must be a list of strings"),
    ],
)
def test_load_entries_rejects_each_malformed_entry_with_its_index(tmp_path, tokens, message):
    p = tmp_path / "t.json"
    _write_json(p, {"tokens": tokens})
    with pytest.raises(ValueError, match=message.replace("[", r"\[").replace("]", r"\]")):
        load_entries(p)


def test_load_entries_uppercase_hash_is_normalised_and_missing_scopes_mean_none(tmp_path):
    p = tmp_path / "t.json"
    _write_json(p, {"tokens": [{"client_id": "c", "sha512": hash_token(GOOD_TOKEN).upper()}]})
    (entry,) = load_entries(p)
    assert entry.sha512 == hash_token(GOOD_TOKEN) and entry.scopes == () and entry.expires is None


def test_load_entries_rejects_a_top_level_list(tmp_path):
    p = tmp_path / "t.json"
    _write_json(p, [_entry("a", GOOD_TOKEN)])
    with pytest.raises(ValueError, match="'tokens' list"):
        load_entries(p)


def test_load_denylist_accepts_object_or_bare_list_and_rejects_bad_shapes(tmp_path):
    p = tmp_path / "deny.json"
    digest = hash_token(DENIED_TOKEN)
    _write_json(p, {"sha512": [digest.upper()]})
    assert load_denylist(p) == frozenset({digest})
    _write_json(p, [digest])
    assert load_denylist(p) == frozenset({digest})
    _write_json(p, {"sha512": "not-a-list"})
    with pytest.raises(ValueError, match="sha512 list"):
        load_denylist(p)
    _write_json(p, {"sha512": [digest, "zz"]})
    with pytest.raises(ValueError, match=r"denylist sha512\[1\]"):
        load_denylist(p)


# --------------------------------------------------------------------------------------------
# auth.py: HashedTokenVerifier lifecycle
# --------------------------------------------------------------------------------------------


def test_verifier_refuses_to_start_without_a_tokens_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        HashedTokenVerifier(tmp_path / "absent.json")


def test_verifier_refuses_to_start_with_an_empty_token_list(tmp_path):
    p = tmp_path / "t.json"
    _write_json(p, {"tokens": []})
    with pytest.raises(ValueError, match="no tokens in"):
        HashedTokenVerifier(p)


def test_verifier_refuses_to_start_with_an_invalid_tokens_file(tmp_path):
    p = tmp_path / "t.json"
    p.write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError):
        HashedTokenVerifier(p)


async def test_access_token_carries_client_scopes_expiry_and_auth_claim(tmp_path):
    p = tmp_path / "t.json"
    _write_json(p, {"tokens": [_entry("ci", GOOD_TOKEN, expires="2099-01-02T03:04:05Z")]})
    tok = await HashedTokenVerifier(p).verify_token(GOOD_TOKEN)
    assert tok.client_id == "ci" and tok.subject == "ci" and tok.scopes == ["pqc:read"]
    assert tok.expires_at == int(dt.datetime(2099, 1, 2, 3, 4, 5, tzinfo=dt.UTC).timestamp())
    assert tok.claims == {"sub": "ci", "auth": "sha512-hashed-bearer"}


async def test_deleted_tokens_file_revokes_everything_and_logs_once_when_fail_closed(tokens_path, caplog):
    v = HashedTokenVerifier(tokens_path)
    assert await v.verify_token(GOOD_TOKEN) is not None
    tokens_path.unlink()
    caplog.set_level(logging.ERROR, logger="pqc_mcp.auth")
    assert await v.verify_token(GOOD_TOKEN) is None
    assert await v.verify_token(GOOD_TOKEN) is None
    gone = [r for r in caplog.records if "disappeared; fail-closed" in r.getMessage()]
    assert len(gone) == 1  # logged once per change, not per request
    # Putting a file back restores service without a restart.
    _write_json(tokens_path, {"tokens": [_entry("back", OTHER_TOKEN)]})
    tok = await v.verify_token(OTHER_TOKEN)
    assert tok is not None and tok.client_id == "back"


async def test_deleted_tokens_file_keeps_last_good_set_when_fail_open(tokens_path, monkeypatch, caplog):
    monkeypatch.setenv("MCP_TOKENS_FAIL_CLOSED", "0")
    v = HashedTokenVerifier(tokens_path)
    tokens_path.unlink()
    caplog.set_level(logging.ERROR, logger="pqc_mcp.auth")
    tok = await v.verify_token(GOOD_TOKEN)
    assert tok is not None and tok.client_id == "good-client"
    assert await v.verify_token(GOOD_TOKEN) is not None
    kept = [r for r in caplog.records if "keeping the last good set" in r.getMessage()]
    assert len(kept) == 1


async def test_invalid_tokens_file_keeps_last_good_set_when_fail_open(tokens_path, monkeypatch, caplog):
    monkeypatch.setenv("MCP_TOKENS_FAIL_CLOSED", "no")
    v = HashedTokenVerifier(tokens_path)
    caplog.set_level(logging.ERROR, logger="pqc_mcp.auth")
    tokens_path.write_text("{broken", encoding="utf-8")
    os.utime(tokens_path, ns=(tokens_path.stat().st_mtime_ns + 2_000_000_000,) * 2)
    assert await v.verify_token(GOOD_TOKEN) is not None
    assert await v.verify_token(GOOD_TOKEN) is not None
    bad = [r for r in caplog.records if "is invalid" in r.getMessage()]
    assert len(bad) == 1 and "MCP_TOKENS_FAIL_CLOSED=0" in bad[0].getMessage()


async def test_invalid_tokens_file_revokes_everything_when_fail_closed(tokens_path):
    v = HashedTokenVerifier(tokens_path)
    tokens_path.write_text("[]", encoding="utf-8")
    os.utime(tokens_path, ns=(tokens_path.stat().st_mtime_ns + 2_000_000_000,) * 2)
    assert await v.verify_token(GOOD_TOKEN) is None


async def test_reload_skips_parsing_when_another_thread_reloaded_while_it_waited(tokens_path, monkeypatch):
    """The second stamp check inside the lock stops a duplicate parse after a concurrent reload."""
    v = HashedTokenVerifier(tokens_path)
    _write_json(tokens_path, {"tokens": [_entry("rotated", OTHER_TOKEN)]})
    real_load = auth.load_entries
    calls: list[Path] = []

    def counting_load(path):
        calls.append(path)
        return real_load(path)

    class RacingLock:
        """Stands in for the lock: by the time we get it, another thread has done the reload."""

        def __enter__(self):
            st = tokens_path.stat()
            v._entries = real_load(tokens_path)
            v._mtime = (st.st_mtime_ns, st.st_size, st.st_ino)

        def __exit__(self, *exc):
            return False

    monkeypatch.setattr(auth, "load_entries", counting_load)
    v._lock = RacingLock()
    tok = await v.verify_token(OTHER_TOKEN)
    assert tok is not None and tok.client_id == "rotated"
    assert calls == []  # our own reload path did not parse the file again


async def test_denylist_file_absent_at_start_rejects_nothing(tokens_path, tmp_path, monkeypatch):
    monkeypatch.setenv("MCP_TOKEN_DENYLIST_FILE", str(tmp_path / "no-deny.json"))
    v = HashedTokenVerifier(tokens_path)
    assert v._deny_broken is False
    assert await v.verify_token(GOOD_TOKEN) is not None


def test_invalid_denylist_at_start_stops_the_server(tokens_path, tmp_path, monkeypatch):
    deny = tmp_path / "deny.json"
    deny.write_text("{nope", encoding="utf-8")
    monkeypatch.setenv("MCP_TOKEN_DENYLIST_FILE", str(deny))
    with pytest.raises(ValueError):
        HashedTokenVerifier(tokens_path)


async def test_denylisted_token_is_rejected_and_others_pass(tmp_path, monkeypatch):
    p = tmp_path / "t.json"
    _write_json(p, {"tokens": [_entry("good", GOOD_TOKEN), _entry("bad", DENIED_TOKEN)]})
    deny = tmp_path / "deny.json"
    _write_json(deny, {"sha512": [hash_token(DENIED_TOKEN)]})
    monkeypatch.setenv("MCP_TOKEN_DENYLIST_FILE", str(deny))
    v = HashedTokenVerifier(p)
    assert await v.verify_token(DENIED_TOKEN) is None
    assert await v.verify_token(GOOD_TOKEN) is not None


async def test_invalid_denylist_later_keeps_last_good_set_when_fail_open(tmp_path, monkeypatch, caplog):
    monkeypatch.setenv("MCP_TOKENS_FAIL_CLOSED", "0")
    p = tmp_path / "t.json"
    _write_json(p, {"tokens": [_entry("good", GOOD_TOKEN), _entry("bad", DENIED_TOKEN)]})
    deny = tmp_path / "deny.json"
    _write_json(deny, {"sha512": [hash_token(DENIED_TOKEN)]})
    monkeypatch.setenv("MCP_TOKEN_DENYLIST_FILE", str(deny))
    v = HashedTokenVerifier(p)
    caplog.set_level(logging.ERROR, logger="pqc_mcp.auth")
    deny.write_text("{broken", encoding="utf-8")
    os.utime(deny, ns=(deny.stat().st_mtime_ns + 2_000_000_000,) * 2)
    assert await v.verify_token(DENIED_TOKEN) is None  # still revoked by the last good list
    assert await v.verify_token(GOOD_TOKEN) is not None  # availability kept
    assert await v.verify_token(GOOD_TOKEN) is not None
    msgs = [r.getMessage() for r in caplog.records if "denylist" in r.getMessage()]
    assert len(msgs) == 1 and "keeping the last good set" in msgs[0]


async def test_vanished_denylist_rejects_every_token_when_fail_closed(tmp_path, monkeypatch):
    p = tmp_path / "t.json"
    _write_json(p, {"tokens": [_entry("good", GOOD_TOKEN)]})
    deny = tmp_path / "deny.json"
    _write_json(deny, {"sha512": [hash_token(DENIED_TOKEN)]})
    monkeypatch.setenv("MCP_TOKEN_DENYLIST_FILE", str(deny))
    v = HashedTokenVerifier(p)
    deny.unlink()
    assert await v.verify_token(GOOD_TOKEN) is None
    assert await v.verify_token(GOOD_TOKEN) is None  # stays broken until a list is back
    _write_json(deny, {"sha512": []})
    assert await v.verify_token(GOOD_TOKEN) is not None


async def test_vanished_empty_denylist_is_not_treated_as_broken(tmp_path, monkeypatch):
    p = tmp_path / "t.json"
    _write_json(p, {"tokens": [_entry("good", GOOD_TOKEN)]})
    deny = tmp_path / "deny.json"
    _write_json(deny, {"sha512": []})
    monkeypatch.setenv("MCP_TOKEN_DENYLIST_FILE", str(deny))
    v = HashedTokenVerifier(p)
    deny.unlink()
    assert await v.verify_token(GOOD_TOKEN) is not None


async def test_vanished_denylist_clears_revocations_when_fail_open(tmp_path, monkeypatch):
    monkeypatch.setenv("MCP_TOKENS_FAIL_CLOSED", "0")
    p = tmp_path / "t.json"
    _write_json(p, {"tokens": [_entry("bad", DENIED_TOKEN)]})
    deny = tmp_path / "deny.json"
    _write_json(deny, {"sha512": [hash_token(DENIED_TOKEN)]})
    monkeypatch.setenv("MCP_TOKEN_DENYLIST_FILE", str(deny))
    v = HashedTokenVerifier(p)
    assert await v.verify_token(DENIED_TOKEN) is None
    deny.unlink()
    assert await v.verify_token(DENIED_TOKEN) is not None  # documented availability trade-off


# --------------------------------------------------------------------------------------------
# secrets.py
# --------------------------------------------------------------------------------------------


def test_contains_secret_flags_literals_and_skips_references():
    assert contains_secret("password = " + "Hunter2" + "Correct!")
    assert not contains_secret("password = ${DB_PASSWORD}")
    assert not contains_secret("secret = env:VAULT_PASS")
    assert not contains_secret("secret = pass:insta")
    assert not contains_secret("")
    assert not contains_secret(None)  # type: ignore[arg-type]


# --------------------------------------------------------------------------------------------
# http_guard.py
# --------------------------------------------------------------------------------------------


class _Clock:
    def __init__(self, t: float = 10_000.0) -> None:
        self.t = t

    def monotonic(self) -> float:
        return self.t


@pytest.fixture
def clock(monkeypatch):
    c = _Clock()
    monkeypatch.setattr(http_guard, "time", c)
    return c


def _scope(*, token: str | None = None, headers=(), client=("192.0.2.10", 5000), qs=b"", kind="http"):
    hdrs = list(headers)
    if token is not None:
        hdrs.append((b"authorization", f"Bearer {token}".encode()))
    return {"type": kind, "headers": hdrs, "client": client, "query_string": qs}


def _app(status: int, extra_headers=()):
    calls: list[dict] = []

    async def app(scope, receive, send):
        calls.append(scope)
        await send({"type": "http.response.start", "status": status, "headers": list(extra_headers)})
        await send({"type": "http.response.body", "body": b"{}"})

    app.calls = calls  # type: ignore[attr-defined]
    return app


async def _run(mw, scope) -> list[dict]:
    sent: list[dict] = []

    async def send(message):
        sent.append(message)

    async def receive():
        return {"type": "http.request", "body": b""}

    await mw(scope, receive, send)
    return sent


def _status(sent) -> int:
    return next(m["status"] for m in sent if m["type"] == "http.response.start")


class _Verifier:
    def __init__(self, good: set[str], *, raises: bool = False) -> None:
        self.good = good
        self.raises = raises
        self.calls: list[str] = []

    async def verify_token(self, token):
        self.calls.append(token)
        if self.raises:
            raise RuntimeError("verifier backend down")
        return SimpleNamespace(client_id="ok") if token in self.good else None


def test_query_has_token_accepts_str_and_bytes_and_ignores_harmless_keys():
    assert http_guard.query_has_token("?access_token=x") is True
    assert http_guard.query_has_token("API_KEY=x&page=2") is True
    assert http_guard.query_has_token(b"page=2&sort=asc") is False
    assert http_guard.query_has_token("") is False
    assert http_guard.query_has_token(b"") is False


def test_log_filter_redacts_dict_args_and_leaves_non_string_values_alone():
    filt = http_guard.RedactQueryLogFilter()
    rec = logging.LogRecord("uvicorn.access", logging.INFO, __file__, 1, "%(line)s %(n)d",
                            ({"line": "GET /mcp?token=abc123&x=1", "n": 7},), None)
    assert isinstance(rec.args, dict)
    assert filt.filter(rec) is True
    assert rec.args["n"] == 7
    assert "abc123" not in rec.getMessage() and rec.getMessage().startswith("GET /mcp?")


def test_log_filter_keeps_non_string_messages_and_tuple_args():
    filt = http_guard.RedactQueryLogFilter()
    obj = {"structured": "event"}
    rec = logging.LogRecord("pqc_mcp", logging.INFO, __file__, 1, obj, None, None)
    assert filt.filter(rec) is True and rec.msg is obj
    rec2 = logging.LogRecord("pqc_mcp", logging.INFO, __file__, 1, "%s %d", ("/x?key=zz9", 3), None)
    filt.filter(rec2)
    assert rec2.args == ("/x?", 3)


def test_log_filter_never_drops_a_record_with_a_foreign_args_type():
    """The logging API always hands over a tuple or dict; a hand-built record with a list still
    passes (filters must not drop log lines) and its message is still redacted."""
    filt = http_guard.RedactQueryLogFilter()
    rec = logging.LogRecord("pqc_mcp", logging.INFO, __file__, 1, "GET /a?token=zz9 %s", None, None)
    rec.args = ["v"]
    assert filt.filter(rec) is True
    assert rec.msg == "GET /a? %s" and rec.args == ["v"]


def test_throttle_key_falls_back_to_unknown_peer_without_client():
    assert http_guard.throttle_key({"headers": []}) == "ip:unknown"
    assert http_guard.throttle_key({"headers": [], "client": (None, 0)}) == "ip:unknown"
    assert http_guard.throttle_key({"headers": [], "client": ("198.51.100.4", 1)}) == "ip:198.51.100.4"


def test_bearer_requires_exactly_one_bearer_header_with_a_value():
    one = [(b"authorization", b"Bearer  abc ")]
    assert http_guard._bearer({"headers": one}) == "abc"
    assert http_guard._bearer({"headers": []}) is None
    assert http_guard._bearer({"headers": one * 2}) is None
    assert http_guard._bearer({"headers": [(b"Authorization", b"Basic dXNlcjpwYXNz")]}) is None
    assert http_guard._bearer({"headers": [(b"authorization", b"Bearer   ")]}) is None


def test_count_min_sketch_halves_counts_after_each_decay_period(clock):
    cms = http_guard._CountMinSketch(width=64, depth=4, decay_s=60.0)
    for _ in range(4):
        last = cms.add("ip:192.0.2.1", clock.t)
    assert last == 4 and cms.estimate("ip:192.0.2.1", clock.t) == 4
    clock.t += 59.0
    assert cms.estimate("ip:192.0.2.1", clock.t) == 4  # not yet
    clock.t += 1.0
    assert cms.estimate("ip:192.0.2.1", clock.t) == 2
    assert cms.estimate("ip:192.0.2.99", clock.t) <= 2  # never counts more than it saw overall


def test_gcra_store_is_bounded_and_evicts_the_oldest_key():
    store = http_guard._GcraStore(limit=1, window_s=60.0, max_keys=1)
    assert store.max_keys == 16  # floor
    now = 100.0
    for i in range(17):
        assert store.record(f"k{i}", now) is True  # limit 1: first failure fills the bucket
    assert len(store) == 16
    assert store.is_limited("k0", now) is False  # evicted
    assert store.is_limited("k16", now) is True
    assert store.is_limited("k16", now + 61.0) is False  # drained and cleaned
    assert len(store) == 15


def test_e_detector_alarms_on_a_spray_and_forgets_the_oldest_peer():
    det = http_guard._SprayEDetector(max_keys=2)
    for _ in range(3):
        det.update("ip:a", failed=True)
    assert det.alarmed("ip:a") is True
    assert det.update("ip:b", failed=False) == pytest.approx(0.5)
    det.update("ip:c", failed=False)
    assert det.alarmed("ip:a") is False  # evicted, so back to the baseline
    assert set(det._wealth) == {"ip:b", "ip:c"}


async def test_guard_passes_non_http_scopes_straight_through():
    seen = []

    async def app(scope, receive, send):
        seen.append((scope["type"], send))

    mw = http_guard.HttpGuardMiddleware(app)
    sent: list[dict] = []

    async def send(message):
        sent.append(message)

    await mw({"type": "lifespan"}, None, send)
    assert seen == [("lifespan", send)]  # the original send, not the header-adding wrapper
    assert sent == []


async def test_guard_rejects_a_token_in_the_query_string_with_hardened_401(caplog):
    app = _app(200)
    mw = http_guard.HttpGuardMiddleware(app)
    caplog.set_level(logging.WARNING, logger="pqc_mcp.http_guard")
    sent = await _run(mw, _scope(qs=b"access_token=dummy"))
    assert _status(sent) == 401 and app.calls == []
    headers = dict(sent[0]["headers"])
    assert headers[b"cache-control"] == b"no-store"
    assert headers[b"content-security-policy"] == b"default-src 'none'"
    assert sent[1]["body"] == b'{"error":"invalid_request"}'
    assert headers[b"content-length"] == str(len(sent[1]["body"])).encode()
    assert "token in the query string" in caplog.text


async def test_guard_adds_security_headers_without_overriding_the_apps_own(clock):
    mw = http_guard.HttpGuardMiddleware(_app(200, [(b"x-frame-options", b"SAMEORIGIN")]))
    sent = await _run(mw, _scope())
    names = [k for k, _ in sent[0]["headers"]]
    assert names.count(b"x-frame-options") == 1
    assert dict(sent[0]["headers"])[b"x-frame-options"] == b"SAMEORIGIN"
    for h in (b"x-content-type-options", b"referrer-policy", b"cache-control"):
        assert h in names


async def test_guard_throttles_one_bad_token_without_blocking_another(clock):
    app = _app(401)
    mw = http_guard.HttpGuardMiddleware(app, fail_limit=2, peer_fail_limit=1000)
    assert _status(await _run(mw, _scope(token=OTHER_TOKEN))) == 401
    assert _status(await _run(mw, _scope(token=OTHER_TOKEN))) == 401
    sent = await _run(mw, _scope(token=OTHER_TOKEN))
    assert _status(sent) == 429 and sent[1]["body"] == b'{"error":"too_many_auth_failures"}'
    assert len(app.calls) == 2  # the throttled request never reached the app
    assert _status(await _run(mw, _scope(token=GOOD_TOKEN))) == 401  # another token still gets through


async def test_guard_records_nothing_for_server_errors(clock):
    app = _app(500)
    mw = http_guard.HttpGuardMiddleware(app, fail_limit=1, peer_fail_limit=1)
    for _ in range(3):
        assert _status(await _run(mw, _scope(token=GOOD_TOKEN))) == 500
    assert len(mw._fails) == 0 and len(mw._peer_fails) == 0 and not mw._ok_tokens


async def _cap_peer(mw, *, peer=("192.0.2.10", 5000)):
    """Drive one 401 from a throwaway token so the peer hits a peer_fail_limit of 1."""
    real_app = mw.app
    mw.app = _app(401)
    assert _status(await _run(mw, _scope(token="throwaway-token-" + "t" * 20, client=peer))) == 401
    mw.app = real_app
    assert mw._peer_over_limit("ip:" + peer[0]) is True


async def test_capped_peer_lets_a_token_that_verifies_through_and_remembers_it(clock):
    verifier = _Verifier({GOOD_TOKEN})
    app = _app(200)
    mw = http_guard.HttpGuardMiddleware(app, fail_limit=100, peer_fail_limit=1, token_verifier=verifier)
    await _cap_peer(mw)
    assert _status(await _run(mw, _scope(token=GOOD_TOKEN))) == 200
    assert verifier.calls == [GOOD_TOKEN]  # checked once at the cap; then remembered
    assert _status(await _run(mw, _scope(token=GOOD_TOKEN))) == 200
    assert verifier.calls == [GOOD_TOKEN]  # recent_ok exempt: no second verification
    assert _status(await _run(mw, _scope(token=OTHER_TOKEN))) == 429
    assert _status(await _run(mw, _scope())) == 429  # no token: plain peer throttle


async def test_capped_peer_rejects_when_the_verifier_errors(clock):
    verifier = _Verifier({GOOD_TOKEN}, raises=True)
    mw = http_guard.HttpGuardMiddleware(_app(200), fail_limit=100, peer_fail_limit=1, token_verifier=verifier)
    await _cap_peer(mw)
    assert _status(await _run(mw, _scope(token=GOOD_TOKEN))) == 429
    assert verifier.calls == [GOOD_TOKEN]


async def test_capped_peer_rejects_ambiguous_or_non_bearer_authorization(clock):
    verifier = _Verifier({GOOD_TOKEN})
    mw = http_guard.HttpGuardMiddleware(_app(200), fail_limit=100, peer_fail_limit=1, token_verifier=verifier)
    await _cap_peer(mw)
    two = [(b"authorization", f"Bearer {GOOD_TOKEN}".encode())] * 2
    assert _status(await _run(mw, _scope(headers=two))) == 429
    basic = [(b"authorization", b"Basic dXNlcjpwYXNz")]
    assert _status(await _run(mw, _scope(headers=basic))) == 429
    assert verifier.calls == []  # neither header form reached the verifier


async def test_capped_peer_without_a_verifier_blocks_unremembered_tokens(clock):
    mw = http_guard.HttpGuardMiddleware(_app(200), fail_limit=100, peer_fail_limit=1,
                                        token_verifier=object())  # no verify_token: ignored
    assert mw.token_verifier is None
    await _cap_peer(mw)
    assert _status(await _run(mw, _scope(token=GOOD_TOKEN))) == 429


async def test_remembered_token_expires_after_its_ttl(clock):
    verifier = _Verifier({GOOD_TOKEN})
    mw = http_guard.HttpGuardMiddleware(_app(200), fail_limit=100, peer_fail_limit=1, fail_window_s=60.0,
                                        token_verifier=verifier, ok_ttl_s=10.0)
    assert _status(await _run(mw, _scope(token=GOOD_TOKEN))) == 200  # verified on the 2xx: remembered
    assert verifier.calls == [GOOD_TOKEN]
    await _cap_peer(mw)
    key = http_guard.throttle_key(_scope(token=GOOD_TOKEN))
    assert mw._recent_ok(key) is True
    clock.t += 61.0  # past max(ok_ttl_s, fail_window_s)
    assert mw._recent_ok(key) is False and key not in mw._ok_tokens


async def test_2xx_remembers_only_tokens_that_verify_when_a_verifier_is_set(clock):
    verifier = _Verifier({GOOD_TOKEN})
    mw = http_guard.HttpGuardMiddleware(_app(200), token_verifier=verifier)
    await _run(mw, _scope(token=OTHER_TOKEN))  # e.g. /healthz answering 200 to any header
    await _run(mw, _scope(token=GOOD_TOKEN))
    assert list(mw._ok_tokens) == [http_guard.throttle_key(_scope(token=GOOD_TOKEN))]


async def test_remembered_tokens_are_bounded_by_max_fail_keys(clock):
    mw = http_guard.HttpGuardMiddleware(_app(200), max_fail_keys=2)  # no verifier: any 2xx token
    keys = []
    for i in range(3):
        tok = f"dummy-bearer-{i}-" + "z" * 30
        keys.append(http_guard.throttle_key(_scope(token=tok)))
        await _run(mw, _scope(token=tok))
    assert list(mw._ok_tokens) == keys[1:]


# --------------------------------------------------------------------------------------------
# fips.py (every probe mocked: no real FIPS host or openssl binary needed)
# --------------------------------------------------------------------------------------------


class _FakeFile:
    def __init__(self, *, text=None, error=None, is_file=True):
        self._text, self._error, self._is_file = text, error, is_file

    def is_file(self):
        return self._is_file

    def read_text(self, encoding=None):
        if self._error:
            raise self._error
        return self._text


@pytest.mark.parametrize(
    ("fake", "want"),
    [
        (_FakeFile(text="1\n"), True),
        (_FakeFile(text="0\n"), False),
        (_FakeFile(error=PermissionError("denied")), None),
        (_FakeFile(is_file=False), None),
    ],
)
def test_linux_kernel_fips_reads_proc_flag(monkeypatch, fake, want):
    seen = []
    monkeypatch.setattr(fips, "Path", lambda p: seen.append(p) or fake)
    assert fips._linux_kernel_fips() is want
    assert seen == ["/proc/sys/crypto/fips_enabled"]


def _fake_winreg(value=None, error=None):
    mod = types.ModuleType("winreg")
    mod.REG_DWORD = 4
    mod.HKEY_LOCAL_MACHINE = "HKLM"
    opened = []

    class _Key:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def open_key(root, sub):
        opened.append((root, sub))
        if error:
            raise error
        return _Key()

    mod.OpenKey = open_key
    mod.QueryValueEx = lambda key, name: (value, 4)
    mod.opened = opened
    return mod


def test_windows_fips_policy_reads_the_lsa_registry_value(monkeypatch):
    monkeypatch.setattr(fips, "os", SimpleNamespace(name="nt", environ=os.environ))
    reg = _fake_winreg(value=1)
    monkeypatch.setitem(sys.modules, "winreg", reg)
    assert fips._windows_fips_policy() is True
    assert reg.opened == [("HKLM", r"SYSTEM\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy")]
    monkeypatch.setitem(sys.modules, "winreg", _fake_winreg(value=0))
    assert fips._windows_fips_policy() is False


def test_windows_fips_policy_is_unknown_when_the_key_is_missing_or_not_windows(monkeypatch):
    monkeypatch.setattr(fips, "os", SimpleNamespace(name="nt", environ=os.environ))
    monkeypatch.setitem(sys.modules, "winreg", _fake_winreg(error=FileNotFoundError("no key")))
    assert fips._windows_fips_policy() is None
    monkeypatch.setattr(fips, "os", SimpleNamespace(name="posix", environ=os.environ))
    assert fips._windows_fips_policy() is None


@pytest.mark.parametrize("value", ["not-an-integer", "1", True, 2, -1, None])
def test_windows_fips_policy_is_unknown_when_registry_value_is_malformed(monkeypatch, value):
    monkeypatch.setattr(fips, "os", SimpleNamespace(name="nt", environ=os.environ))
    monkeypatch.setitem(sys.modules, "winreg", _fake_winreg(value=value))
    assert fips._windows_fips_policy() is None


def test_windows_fips_requires_dword_evidence(monkeypatch):
    monkeypatch.setattr(fips, "os", SimpleNamespace(name="nt"))
    reg = _fake_winreg(value=1)
    reg.QueryValueEx = lambda key, name: (1, 11)  # REG_QWORD
    monkeypatch.setitem(sys.modules, "winreg", reg)
    assert fips._windows_fips_policy() is None
    monkeypatch.setitem(sys.modules, "winreg", None)
    assert fips._windows_fips_policy() is None


def _patch_backend(monkeypatch, **attrs):
    from cryptography.hazmat.backends.openssl import backend

    for name, value in attrs.items():
        monkeypatch.setattr(backend, name, value, raising=False)


def test_cryptography_fips_uses_bool_attribute_then_callable_then_unknown(monkeypatch):
    _patch_backend(monkeypatch, _fips_enabled=True)
    assert fips._cryptography_fips() is True
    _patch_backend(monkeypatch, _fips_enabled=None, _is_fips_enabled=lambda: 1)
    assert fips._cryptography_fips() is True
    _patch_backend(monkeypatch, _fips_enabled=None, _is_fips_enabled=lambda: 0)
    assert fips._cryptography_fips() is False
    _patch_backend(monkeypatch, _fips_enabled=None, _is_fips_enabled=None)
    assert fips._cryptography_fips() is None


def test_cryptography_fips_is_unknown_when_the_backend_cannot_be_imported(monkeypatch):
    monkeypatch.setitem(sys.modules, "cryptography.hazmat.backends.openssl", types.ModuleType("empty"))
    assert fips._cryptography_fips() is None


def _fake_subprocess(*, result=None, error=None):
    calls = []

    def run(cmd, **kw):
        calls.append((cmd, kw))
        if error:
            raise error
        return result

    return SimpleNamespace(run=run, TimeoutExpired=subprocess.TimeoutExpired, calls=calls)


def test_openssl_provider_unknown_when_cli_missing(monkeypatch):
    monkeypatch.setattr(fips, "shutil", SimpleNamespace(which=lambda name: None))
    assert fips._openssl_fips_provider() == (None, "openssl CLI not on PATH")


@pytest.mark.parametrize(
    ("error", "name"),
    [(subprocess.TimeoutExpired(["openssl"], 5), "TimeoutExpired"), (PermissionError("x"), "PermissionError")],
)
def test_openssl_provider_unknown_when_the_cli_fails_to_run(monkeypatch, error, name):
    monkeypatch.setattr(fips, "shutil", SimpleNamespace(which=lambda name: "/usr/bin/openssl"))
    fake = _fake_subprocess(error=error)
    monkeypatch.setattr(fips, "subprocess", fake)
    assert fips._openssl_fips_provider() == (None, f"openssl check failed: {name}")
    cmd, kw = fake.calls[0]
    assert cmd == ["/usr/bin/openssl", "list", "-providers"] and kw["timeout"] == 5 and kw["check"] is False


def test_openssl_provider_reports_nonzero_exit_detail(monkeypatch):
    monkeypatch.setattr(fips, "shutil", SimpleNamespace(which=lambda name: "openssl"))
    res = SimpleNamespace(returncode=1, stderr="  unknown option " + "x" * 300, stdout="")
    monkeypatch.setattr(fips, "subprocess", _fake_subprocess(result=res))
    ok, detail = fips._openssl_fips_provider()
    assert ok is False and detail.startswith("unknown option") and len(detail) == 160
    res2 = SimpleNamespace(returncode=2, stderr="", stdout="")
    monkeypatch.setattr(fips, "subprocess", _fake_subprocess(result=res2))
    assert fips._openssl_fips_provider() == (False, "nonzero exit")


_PROVIDERS_FIPS_ACTIVE = """Providers:
  default
    name: OpenSSL Default Provider
    status: active
  fips
    name: OpenSSL FIPS Provider

    status: active
"""

# A "status: active" that belongs to a later, unindented section must not count for fips.
_PROVIDERS_FIPS_SECTION_ENDS = """Providers:
  fips
    name: OpenSSL FIPS Provider
Other:
  status: active
"""

# A FIPS provider whose self-test failed is listed with "status: inactive".
_PROVIDERS_FIPS_INACTIVE = """Providers:
  fips
    name: OpenSSL FIPS Provider
    status: inactive
"""


@pytest.mark.parametrize(
    ("stdout", "want"),
    [
        (_PROVIDERS_FIPS_ACTIVE, (True, "fips provider active")),
        (_PROVIDERS_FIPS_SECTION_ENDS, (False, "fips provider not active")),
        ("Providers:\n  default\n    status: active\n", (False, "fips provider not active")),
        (None, (False, "fips provider not active")),
    ],
)
def test_openssl_provider_parses_the_fips_section_only(monkeypatch, stdout, want):
    monkeypatch.setattr(fips, "shutil", SimpleNamespace(which=lambda name: "openssl"))
    res = SimpleNamespace(returncode=0, stderr="", stdout=stdout)
    monkeypatch.setattr(fips, "subprocess", _fake_subprocess(result=res))
    assert fips._openssl_fips_provider() == want


def test_openssl_provider_listed_as_inactive_is_not_reported_active(monkeypatch):
    monkeypatch.setattr(fips, "shutil", SimpleNamespace(which=lambda name: "openssl"))
    res = SimpleNamespace(returncode=0, stderr="", stdout=_PROVIDERS_FIPS_INACTIVE)
    monkeypatch.setattr(fips, "subprocess", _fake_subprocess(result=res))
    assert fips._openssl_fips_provider() == (False, "fips provider not active")


def _patch_probes(monkeypatch, *, kernel, crypto, ossl):
    monkeypatch.setattr(fips, "_linux_kernel_fips", lambda: kernel)
    monkeypatch.setattr(fips, "_windows_fips_policy", lambda: kernel)
    monkeypatch.setattr(fips, "_cryptography_fips", lambda: crypto)
    monkeypatch.setattr(fips, "_openssl_fips_provider", lambda: (ossl, "detail"))


def test_fips_status_partial_signals_are_active_but_not_fully_validated(monkeypatch):
    _patch_probes(monkeypatch, kernel=False, crypto=True, ossl=False)
    st = fips.fips_status()
    assert st["fips_active"] is True and st["fully_validated"] is False
    assert len(st["notes"]) == 1 and st["notes"][0].startswith("Partial FIPS signals")


def test_fips_status_kernel_plus_provider_is_fully_validated_with_no_notes(monkeypatch):
    _patch_probes(monkeypatch, kernel=True, crypto=None, ossl=True)
    monkeypatch.setenv("OPENSSL_CONF", "/etc/ssl/openssl-fips.cnf")
    monkeypatch.setenv("OPENSSL_FORCE_FIPS_MODE", "1")
    st = fips.fips_status()
    assert st["fips_active"] is True and st["fully_validated"] is True and st["notes"] == []
    assert st["openssl_conf"] == "/etc/ssl/openssl-fips.cnf" and st["openssl_force_fips_mode"] == "1"


def test_enforce_fips_mode_strict_refuses_a_non_fips_host(monkeypatch):
    _patch_probes(monkeypatch, kernel=False, crypto=False, ossl=None)
    monkeypatch.setenv("PQC_FIPS_STRICT", "1")
    with pytest.raises(SystemExit, match="PQC_FIPS_STRICT=1 refused startup"):
        fips.enforce_fips_mode()


def test_enforce_fips_mode_requested_on_fips_host_logs_and_returns_status(monkeypatch, caplog):
    _patch_probes(monkeypatch, kernel=True, crypto=True, ossl=True)
    monkeypatch.setenv("PQC_FIPS_MODE", "1")
    monkeypatch.setenv("PQC_FIPS_STRICT", "1")
    caplog.set_level(logging.INFO, logger="pqc_mcp.fips")
    st = fips.enforce_fips_mode()
    assert st["fips_mode_requested"] is True and st["fips_active"] is True
    assert "FIPS mode requested" in caplog.text


# --------------------------------------------------------------------------------------------
# audit.py
# --------------------------------------------------------------------------------------------


def _chain_text(records: list[dict]) -> str:
    prev = audit.GENESIS_SHA512
    lines = []
    for i, rec in enumerate(records, 1):
        rec = {**rec, "seq": i, "prev_sha512": prev}
        rec["entry_sha512"] = audit._entry_digest(rec)
        prev = rec["entry_sha512"]
        lines.append(json.dumps(rec, sort_keys=True))
    return "\n".join(lines) + "\n"


def _ctx(name="echo", arguments=None):
    return SimpleNamespace(message=SimpleNamespace(name=name, arguments=arguments or {}))


async def _ok(_context):
    return SimpleNamespace(is_error=False, meta=None)


def _records(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_verify_chain_without_markers_counts_entries_and_skips_blank_lines(tmp_path):
    p = tmp_path / "a.jsonl"
    text = _chain_text([{"event": "tool_call", "tool": "a"}, {"event": "tool_call", "tool": "b"}])
    p.write_text(text.replace("\n", "\n\n", 1), encoding="utf-8", newline="")
    assert audit.verify_audit_chain(p) == (True, 2, "verified 2 chained audit entries")


def test_verify_chain_reports_missing_unreadable_and_non_object_files(tmp_path):
    ok, n, detail = audit.verify_audit_chain(tmp_path / "nope.jsonl")
    assert (ok, n) == (False, 0) and detail.startswith("audit file not found")
    bad = tmp_path / "bin.jsonl"
    bad.write_bytes(b"\xff\xfe\x00\n")
    assert audit.verify_audit_chain(bad) == (False, 0, "audit file unreadable (UnicodeDecodeError)")
    arr = tmp_path / "arr.jsonl"
    arr.write_text("[1, 2]\n", encoding="utf-8", newline="")
    assert audit.verify_audit_chain(arr) == (False, 0, "line 1: entry is not a JSON object")


def test_verify_chain_detects_a_broken_prev_link(tmp_path):
    p = tmp_path / "a.jsonl"
    lines = _chain_text([{"event": "x"}, {"event": "y"}]).splitlines()
    second = json.loads(lines[1])
    second["prev_sha512"] = "f" * 128
    p.write_text(lines[0] + "\n" + json.dumps(second) + "\n", encoding="utf-8", newline="")
    assert audit.verify_audit_chain(p) == (False, 1, "line 2: prev_sha512 mismatch (chain broken)")


def test_hmac_key_file_is_loaded_from_env_and_too_short_keys_are_refused(tmp_path, monkeypatch):
    short = tmp_path / "short.key"
    short.write_bytes(b"k" * 31)
    with pytest.raises(ValueError, match="at least 32 bytes"):
        audit._load_hmac_key(short)
    good = tmp_path / "good.key"
    good.write_bytes(b"unit-test-audit-hmac-key-material-0123456789\n")
    monkeypatch.setenv("MCP_AUDIT_HMAC_KEY_FILE", str(good))
    assert audit._load_hmac_key() == b"unit-test-audit-hmac-key-material-0123456789"
    assert audit._load_hmac_key(good) == audit._load_hmac_key()


async def test_hmac_tagged_chain_verifies_only_with_the_right_key(tmp_path, monkeypatch):
    key = tmp_path / "audit.key"
    key.write_bytes(b"unit-test-audit-hmac-key-material-0123456789")
    monkeypatch.setenv("MCP_AUDIT_HMAC_KEY_FILE", str(key))
    p = tmp_path / "audit.jsonl"
    mw = audit.AuditMiddleware(str(p))
    await mw.on_call_tool(_ctx(), _ok)
    recs = _records(p)
    assert all(len(r["entry_hmac_sha512"]) == 128 for r in recs) and recs[0]["hmac"] is True
    assert audit.verify_audit_chain(p, hmac_key=key.read_bytes()) == (
        True, 1, "verified 1 chained audit entries and 1 chain marker(s)")
    ok, _, detail = audit.verify_audit_chain(p, hmac_key=b"another-key-of-sufficient-length-000")
    assert ok is False and "entry_hmac_sha512 mismatch" in detail


def test_open_chain_is_a_no_op_without_an_audit_file():
    mw = audit.AuditMiddleware(path=None)
    assert mw.path is None
    state = audit._ChainState()
    mw._open_chain(state, at_start=True)
    assert (state.seq, state.prev, state.stamp) == (0, audit.GENESIS_SHA512, None)
    assert mw.head == (0, audit.GENESIS_SHA512)


def test_unreadable_existing_audit_file_refuses_start(tmp_path):
    p = tmp_path / "audit.jsonl"
    p.write_bytes(b"\xff\xfe garbage\n")
    with pytest.raises(audit.AuditChainError, match=r"unreadable \(UnicodeDecodeError\)"):
        audit.AuditMiddleware(str(p))
    assert p.read_bytes() == b"\xff\xfe garbage\n"  # left in place for the operator


def test_unreadable_existing_audit_file_is_archived_when_policy_is_rotate(tmp_path, monkeypatch):
    monkeypatch.setenv("MCP_AUDIT_ON_BROKEN_CHAIN", "ROTATE")
    p = tmp_path / "audit.jsonl"
    p.write_bytes(b"\xff\xfe garbage\n")
    mw = audit.AuditMiddleware(str(p))
    archived = list(tmp_path.glob("audit.jsonl.broken-*"))
    assert len(archived) == 1 and archived[0].read_bytes() == b"\xff\xfe garbage\n"
    (rec,) = _records(p)
    assert rec["event"] == "segment_start" and "UnicodeDecodeError" in rec["reason"]
    assert rec["previous_file"] == archived[0].name and "in_memory_seq" not in rec
    assert mw.head == (1, rec["entry_sha512"])


async def test_valid_append_by_another_writer_is_continued_with_a_warning(tmp_path, caplog):
    p = tmp_path / "audit.jsonl"
    mw = audit.AuditMiddleware(str(p))
    await mw.on_call_tool(_ctx("first"), _ok)
    last = _records(p)[-1]
    ext = {"event": "tool_call", "tool": "external", "seq": last["seq"] + 1, "prev_sha512": last["entry_sha512"]}
    ext["entry_sha512"] = audit._entry_digest(ext)
    with p.open("a", encoding="utf-8", newline="") as fh:
        fh.write(json.dumps(ext, sort_keys=True) + "\n")
    caplog.set_level(logging.WARNING, logger="pqc_mcp.audit")
    await mw.on_call_tool(_ctx("second"), _ok)
    assert "changed outside this process; continuing from its verified head" in caplog.text
    recs = _records(p)
    assert recs[-1]["tool"] == "second" and recs[-1]["prev_sha512"] == ext["entry_sha512"]
    assert audit.verify_audit_chain(p)[:2] == (True, 3)


async def test_corruption_while_running_rotates_and_records_the_in_memory_head(tmp_path, monkeypatch):
    p = tmp_path / "audit.jsonl"
    mw = audit.AuditMiddleware(str(p))
    await mw.on_call_tool(_ctx("first"), _ok)
    head_before = mw.head
    with p.open("a", encoding="utf-8", newline="") as fh:
        fh.write("garbage line\n")
    monkeypatch.setenv("MCP_AUDIT_ON_BROKEN_CHAIN", "rotate")
    await mw.on_call_tool(_ctx("second"), _ok)
    recs = _records(p)
    assert recs[0]["event"] == "segment_start"
    assert (recs[0]["in_memory_seq"], recs[0]["in_memory_head_sha512"]) == head_before
    assert recs[1]["tool"] == "second" and audit.verify_audit_chain(p)[0] is True
    assert len(list(tmp_path.glob("audit.jsonl.broken-*"))) == 1


async def test_caller_is_local_when_the_token_lookup_raises(monkeypatch, caplog):
    def boom():
        raise RuntimeError("no request context")

    monkeypatch.setattr(audit, "get_access_token", boom)
    caplog.set_level(logging.INFO, logger="pqc_mcp.audit")
    mw = audit.AuditMiddleware(path=None)
    await mw.on_call_tool(_ctx("echo", {"host": "a"}), _ok)
    line = json.loads([r for r in caplog.records if r.name == "pqc_mcp.audit"][-1].getMessage())
    assert line["caller"] == "local" and line["arg_keys"] == ["host"] and line["outcome"] == "ok"


async def test_caller_is_the_verified_client_id(monkeypatch, caplog):
    monkeypatch.setattr(audit, "get_access_token", lambda: SimpleNamespace(client_id="ci-bot"))
    caplog.set_level(logging.INFO, logger="pqc_mcp.audit")
    await audit.AuditMiddleware(path=None).on_call_tool(_ctx(), _ok)
    lines = [json.loads(r.getMessage()) for r in caplog.records if r.name == "pqc_mcp.audit"]
    assert lines[-1]["caller"] == "ci-bot"


# --------------------------------------------------------------------------------------------
# governance.py
# --------------------------------------------------------------------------------------------


def test_invalid_numeric_env_values_fall_back_to_defaults(monkeypatch):
    monkeypatch.setenv("MCP_MAX_ARGS", "lots")
    monkeypatch.setenv("MCP_MAX_STRING", "huge")
    monkeypatch.setenv("MCP_TOOL_TIMEOUT_S", "soon")
    assert governance.ArgumentLimitMiddleware().max_bytes == 65536
    assert governance.OutputGuardMiddleware().max_string == 20000
    assert governance.ToolTimeoutMiddleware().timeout_s == 300.0
    assert governance.sanitize("x" * 20_000) == "x" * 20_000  # default cap: exactly 20000 kept
    out = governance.sanitize("x" * 20_001)
    assert len(out) <= 20_000 and out.endswith(" [truncated 25 chars]")


async def test_explicit_timeout_wins_over_env_and_zero_disables_the_budget(monkeypatch):
    monkeypatch.setenv("MCP_TOOL_TIMEOUT_S", "1")
    assert governance.ToolTimeoutMiddleware(timeout_s=7.5).timeout_s == 7.5
    mw = governance.ToolTimeoutMiddleware(timeout_s=0)
    assert mw.timeout_s is None
    sentinel = object()

    async def call_next(_ctx):
        return sentinel

    assert await mw.on_call_tool(None, call_next) is sentinel


def _nest(value, depth: int):
    for _ in range(depth):
        value = [value]
    return value


def _unnest(value, depth: int):
    for _ in range(depth):
        value = value[0]
    return value


def test_clean_value_scrubs_strings_down_to_depth_forty():
    counts: dict[str, int] = {}
    out = governance.clean_value(_nest("a\x1bb", 40), 100, counts)
    assert _unnest(out, 40) == "ab" and counts["control_chars"] == 1


def test_clean_value_removes_values_nested_deeper_than_forty_levels():
    # Fail closed: a value too deep to scan is replaced, never passed on unscanned.
    counts: dict[str, int] = {}
    out = governance.clean_value(_nest("a\x1bb", 41), 100, counts)
    assert _unnest(out, 41) == "[removed: nested more than 40 levels deep]"
    assert counts == {"removed_too_deep": 1}


async def test_output_guard_passes_non_toolresult_values_through_unchanged():
    raw = {"not": "a ToolResult"}

    async def call_next(_ctx):
        return raw

    assert await governance.OutputGuardMiddleware(max_string=100).on_call_tool(None, call_next) is raw


async def test_output_guard_scrubs_text_blocks_and_keeps_other_blocks():
    from fastmcp.tools import ToolResult

    image = ImageContent(type="image", data="aGVsbG8=", mimeType="image/png")
    result = ToolResult(content=[TextContent(type="text", text="hi\x07there"), image])

    async def call_next(_ctx):
        return result

    out = await governance.OutputGuardMiddleware(max_string=100).on_call_tool(None, call_next)
    assert out.content[0].text == "hithere" and out.content[1] == image
    assert out.meta["guard"] == {"control_chars": 1}


class _Item(BaseModel):
    content: str | bytes


class _Resource(BaseModel):
    contents: list[_Item]
    meta: dict | None = None


class _Msg(BaseModel):
    role: str = "user"
    content: TextContent | ImageContent


class _Prompt(BaseModel):
    messages: list[_Msg]
    meta: dict | None = None


async def test_resource_guard_returns_empty_results_untouched_and_scrubs_only_text():
    mw = governance.OutputGuardMiddleware()
    empty = _Resource(contents=[])

    async def give_empty(_ctx):
        return empty

    assert await mw.on_read_resource(None, give_empty) is empty
    secret = "token " + "sk-" + "u" * 24
    res = _Resource(contents=[_Item(content=b"\x00binary"), _Item(content=secret)])

    async def give(_ctx):
        return res

    out = await mw.on_read_resource(None, give)
    assert out.contents[0].content == b"\x00binary"  # bytes are not text: untouched
    assert out.contents[1].content == "token [redacted sk-api-key]"
    assert out.meta == {"guard": {"redacted_sk-api-key": 1}}


async def test_prompt_guard_returns_empty_results_untouched_and_scrubs_only_text():
    mw = governance.OutputGuardMiddleware()
    empty = _Prompt(messages=[])

    async def give_empty(_ctx):
        return empty

    assert await mw.on_get_prompt(None, give_empty) is empty
    image = ImageContent(type="image", data="aGVsbG8=", mimeType="image/png")
    prompt = _Prompt(messages=[_Msg(content=image), _Msg(content=TextContent(type="text", text="a\u200bb"))])

    async def give(_ctx):
        return prompt

    out = await mw.on_get_prompt(None, give)
    assert out.messages[0].content == image
    assert out.messages[1].content.text == "ab"
    assert out.meta == {"guard": {"invisible_chars": 1}}


# --------------------------------------------------------------------------------------------
# runner.py
# --------------------------------------------------------------------------------------------


def test_env_float_falls_back_on_garbage(monkeypatch):
    monkeypatch.setenv("MCP_RATE_RPS", "fast")
    assert runner._env_float("MCP_RATE_RPS", 5.0) == 5.0
    monkeypatch.setenv("MCP_RATE_RPS", "2.5")
    assert runner._env_float("MCP_RATE_RPS", 5.0) == 2.5


def _patch_deps(monkeypatch, *, token=None, request=None, token_error=None, request_error=None):
    import fastmcp.server.dependencies as deps

    def get_token():
        if token_error:
            raise token_error
        return token

    def get_request():
        if request_error:
            raise request_error
        return request

    monkeypatch.setattr(deps, "get_access_token", get_token)
    monkeypatch.setattr(deps, "get_http_request", get_request)


def test_client_id_prefers_verified_client_then_peer_ip_then_anonymous(monkeypatch):
    _patch_deps(monkeypatch, token=SimpleNamespace(client_id="ci"))
    assert runner.mcp_client_id(None) == "client:ci"
    _patch_deps(monkeypatch, token_error=RuntimeError("no ctx"),
                request=SimpleNamespace(client=SimpleNamespace(host="203.0.113.7")))
    assert runner.mcp_client_id(None) == "ip:203.0.113.7"
    _patch_deps(monkeypatch, token=SimpleNamespace(client_id=""), request=SimpleNamespace(client=None))
    assert runner.mcp_client_id(None) == "anonymous"
    _patch_deps(monkeypatch, token=None, request_error=RuntimeError("no http request"))
    assert runner.mcp_client_id(None) == "anonymous"


@pytest.mark.parametrize(
    ("host", "want"),
    [("localhost", True), ("127.0.0.1", True), ("::1", True), ("192.0.2.1", False), ("mcp.example.org", False)],
)
def test_is_loopback(host, want):
    assert runner._is_loopback(host) is want


def test_signing_check_is_skipped_when_the_integrity_module_is_absent(monkeypatch):
    monkeypatch.setitem(sys.modules, "pqc_posture_mcp.integrity", None)
    assert runner._fail_closed_signing() is None


def test_misconfigured_signing_key_stops_startup(monkeypatch):
    import pqc_posture_mcp.integrity as integrity

    def bad():
        raise ValueError("key file is not a valid ML-DSA key")

    monkeypatch.setattr(integrity, "configure_signing", bad)
    with pytest.raises(SystemExit, match="PQC_RESULT_SIGNING_KEY is misconfigured: key file is not a valid"):
        runner._fail_closed_signing()


class _FakeServer:
    name = "fake"

    def __init__(self):
        self.runs: list[dict] = []

    def run(self, **kw):
        self.runs.append(kw)


def _quiet_startup(monkeypatch):
    monkeypatch.setattr(runner, "configure_logging", lambda: None)
    monkeypatch.setattr(runner, "enforce_fips_mode", lambda: {})
    monkeypatch.setattr(runner, "_fail_closed_signing", lambda: None)


def test_serve_rejects_an_unknown_transport(monkeypatch):
    _quiet_startup(monkeypatch)
    monkeypatch.setenv("MCP_TRANSPORT", "carrier-pigeon")
    built = []
    with pytest.raises(SystemExit, match="MCP_TRANSPORT must be stdio or http"):
        runner.serve(lambda auth: built.append(auth), read_scope="pqc:read", default_port=8000)
    assert built == []  # refused before the factory ran


def test_serve_stdio_runs_without_auth_or_banner(monkeypatch):
    _quiet_startup(monkeypatch)
    monkeypatch.setenv("MCP_TRANSPORT", "STDIO")
    server = _FakeServer()
    seen_auth = []
    runner.serve(lambda auth: seen_auth.append(auth) or server, read_scope="pqc:read", default_port=8000)
    assert seen_auth == [None]
    assert server.runs == [{"transport": "stdio", "show_banner": False}]


# --------------------------------------------------------------------------------------------
# brand.py and zt_pqc.py
# --------------------------------------------------------------------------------------------


def test_custom_brand_footer_names_the_preparing_organization(monkeypatch):
    monkeypatch.setenv("PQC_BRAND", "Acme Labs")
    footer = brand.markdown_footer()
    assert footer.startswith("---\n*Prepared by **Acme Labs** using **pqc-posture-mcp**.*")
    assert "OpenSSF Best Practices" in footer


def test_touchpoints_rejects_an_unknown_pillar_and_filters_a_known_one():
    with pytest.raises(ValueError, match="pillar must be one of"):
        zt_pqc.touchpoints("Moon")
    data = zt_pqc.touchpoints("Data")
    assert data and all(t["pillar"] == "Data" for t in data)
