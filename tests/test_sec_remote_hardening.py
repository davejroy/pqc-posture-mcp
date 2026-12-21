# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Regression tests for the remote/auth hardening pass (ReDoS, rate-limit keying, audit chain,
token file handling, output guard coverage, Host policy, tool time budget)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
import secrets
import time
from pathlib import Path

import pytest
from fastmcp import Client, FastMCP
from fastmcp.server.middleware.rate_limiting import RateLimitingMiddleware

from pqc_mcp_common import audit, governance, runner
from pqc_mcp_common.audit import AuditChainError, AuditMiddleware, verify_audit_chain
from pqc_mcp_common.auth import HashedTokenVerifier, hash_token
from pqc_mcp_common.http_guard import HttpGuardMiddleware
from pqc_posture_mcp import lint

# --------------------------------------------------------------------------- 1. lint ReDoS


@pytest.mark.parametrize("kind", sorted(lint.LINTERS))
def test_lint_blank_lines_are_linear(kind):
    """32,000 newlines took ~17 s on the postgres linter (quadratic ^\\s* under MULTILINE)."""
    text = "\n" * 200_000
    t = time.perf_counter()
    lint.lint_config(kind, text)
    assert time.perf_counter() - t < 1.0


@pytest.mark.parametrize("kind", sorted(lint.LINTERS))
def test_lint_whitespace_runs_are_linear(kind):
    text = (" \t\n" * 70_000) + "x"
    t = time.perf_counter()
    lint.lint_config(kind, text)
    assert time.perf_counter() - t < 1.0


def test_lint_source_has_no_multiline_whitespace_anchor():
    src = Path(lint.__file__).read_text(encoding="utf-8")
    code = src.split('"""', 2)[2]  # skip the module docstring, which names the bad pattern
    assert not re.search(r"\^\\s", code)
    assert not re.search(r"\\s\*=", code) and not re.search(r"=\\s\*", code)


def test_lint_values_do_not_cross_lines():
    """`key =` with an empty value must not take its value from the next line."""
    out = lint.lint_config("postgres", "ssl =\non\nssl_min_protocol_version = 'TLSv1.3'\n")
    assert any(f["rule"] == "PG-01" for f in out["findings"])
    good = lint.lint_config("postgres", "  ssl = on\n\tssl_min_protocol_version = 'TLSv1.3'\n")
    assert not any(f["rule"] == "PG-01" for f in good["findings"])
    wg = "[Interface]\r\nPrivateKey = <redacted>\r\n[Peer]  \r\nPresharedKey = <redacted>\r\n"
    assert lint.lint_config("wireguard", wg)["grade"] == "CPSK"


# --------------------------------------------------------------------------- 2. rate-limit key


def _patch_request(monkeypatch, *, token=None, auth_header=None, peer="198.51.100.7"):
    import fastmcp.server.dependencies as deps

    class _Req:
        client = type("C", (), {"host": peer})()

    monkeypatch.setattr(deps, "get_access_token", lambda: token)
    monkeypatch.setattr(deps, "get_http_headers",
                        lambda include=None, **_: {"authorization": auth_header} if auth_header else {})
    monkeypatch.setattr(deps, "get_http_request", lambda: _Req())


def test_rate_limit_key_ignores_unverified_authorization(monkeypatch):
    keys = set()
    for _ in range(20):
        _patch_request(monkeypatch, auth_header="Bearer " + secrets.token_hex(16))
        keys.add(runner.mcp_client_id(None))
    assert keys == {"ip:198.51.100.7"}


def test_rate_limit_key_uses_verified_client(monkeypatch):
    tok = type("T", (), {"client_id": "gateway"})()
    _patch_request(monkeypatch, token=tok, auth_header="Bearer whatever")
    assert runner.mcp_client_id(None) == "client:gateway"


# --------------------------------------------------------------------------- 3. one middleware stack when mounted


def _kinds(mcp: FastMCP) -> list[type]:
    return [type(m) for m in mcp.middleware]


def test_strip_and_mount_child():
    parent, child = FastMCP("p"), FastMCP("c")
    runner.add_standard_middleware(parent, include_tool_surface=False)
    runner.add_standard_middleware(child, include_tool_surface=False)
    runner.mount_child(parent, child)
    assert AuditMiddleware not in _kinds(child) and RateLimitingMiddleware not in _kinds(child)
    assert _kinds(parent).count(AuditMiddleware) == 1


@pytest.mark.parametrize("which", ["all", "remote"])
async def test_mounted_servers_keep_one_audit_chain(which, tmp_path, monkeypatch):
    path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("MCP_AUDIT_FILE", str(path))
    monkeypatch.setenv("PQC_DATA_DIR", str(tmp_path / "data"))
    if which == "all":
        from pqc_all_mcp.server import create_server
    else:
        from pqc_remote_mcp.server import create_server
    mcp = create_server(None)
    assert _kinds(mcp).count(AuditMiddleware) == 1
    assert _kinds(mcp).count(RateLimitingMiddleware) == 1
    calls = [("pqc_verify_compliance", {"check": "profile"}), ("pqc_skills_list", {"kind": "skills"}),
             ("pqc_verify_compliance", {"check": "profile"})]
    async with Client(mcp) as c:
        for name, args in calls:
            await c.call_tool(name, args)
    ok, count, detail = verify_audit_chain(path)
    assert ok, detail
    assert count == len(calls)  # each call audited exactly once
    tools = [json.loads(ln).get("tool") for ln in path.read_text().splitlines()]
    assert [t for t in tools if t] == [n for n, _ in calls]


# --------------------------------------------------------------------------- 4. audit resume


def _seed(path: Path, n: int = 2, key: bytes | None = None) -> AuditMiddleware:
    mw = AuditMiddleware(path=str(path), hmac_key=key)
    for i in range(n):
        mw._write({"event": "tool_call", "tool": f"t{i}", "outcome": "ok"}, logging.INFO)
    return mw


def _forget(path: Path) -> None:
    """Simulate a process restart: drop the in-process chain state for this file."""
    audit._CHAINS.pop(os.path.realpath(path), None)


def test_new_file_starts_with_signed_chain_start(tmp_path):
    path, key = tmp_path / "a.jsonl", secrets.token_bytes(32)
    _seed(path, 1, key)
    first = json.loads(path.read_text().splitlines()[0])
    assert first["event"] == "chain_start" and first["seq"] == 1 and first["hmac"] is True
    assert first["entry_hmac_sha512"]
    assert verify_audit_chain(path, hmac_key=key)[:2] == (True, 1)


def test_resume_continues_verified_chain(tmp_path):
    path = tmp_path / "a.jsonl"
    _seed(path, 2)
    _forget(path)
    mw = AuditMiddleware(path=str(path))
    assert mw.head[0] == 3
    mw._write({"event": "tool_call", "tool": "after", "outcome": "ok"}, logging.INFO)
    assert verify_audit_chain(path)[:2] == (True, 3)


@pytest.mark.parametrize("tail", ["garbage-not-json\n", '{"seq": 99, "entry_sha512": "ab"}\n', '{"seq": 4, "tool'])
def test_resume_refuses_broken_tail(tmp_path, monkeypatch, tail):
    monkeypatch.delenv("MCP_AUDIT_ON_BROKEN_CHAIN", raising=False)
    path = tmp_path / "a.jsonl"
    _seed(path, 2)
    with path.open("a") as fh:
        fh.write(tail)
    _forget(path)
    before = path.read_bytes()
    with pytest.raises(AuditChainError):
        AuditMiddleware(path=str(path))
    assert path.read_bytes() == before  # nothing reset, nothing appended


def test_resume_rotate_opens_linked_segment(tmp_path, monkeypatch):
    monkeypatch.setenv("MCP_AUDIT_ON_BROKEN_CHAIN", "rotate")
    path = tmp_path / "a.jsonl"
    old = _seed(path, 2)
    good_head = old.head
    with path.open("a") as fh:
        fh.write("garbage\n")
    broken_sha = hashlib.sha512(path.read_bytes()).hexdigest()
    _forget(path)
    AuditMiddleware(path=str(path))
    archived = list(tmp_path.glob("a.jsonl.broken-*"))
    assert len(archived) == 1 and hashlib.sha512(archived[0].read_bytes()).hexdigest() == broken_sha
    first = json.loads(path.read_text().splitlines()[0])
    assert first["event"] == "segment_start" and first["seq"] == 1
    assert first["previous_file_sha512"] == broken_sha
    assert (first["previous_seq"], first["previous_head_sha512"]) == good_head
    assert verify_audit_chain(path)[0] is True


def test_truncation_while_running_is_recorded(tmp_path):
    path = tmp_path / "a.jsonl"
    mw = _seed(path, 3)
    head = mw.head
    path.write_text("")  # an attacker or a careless logrotate empties the file
    mw._write({"event": "tool_call", "tool": "next", "outcome": "ok"}, logging.INFO)
    lines = [json.loads(x) for x in path.read_text().splitlines()]
    assert lines[0]["event"] == "segment_start"
    assert (lines[0]["previous_seq"], lines[0]["previous_head_sha512"]) == head
    assert verify_audit_chain(path)[:2] == (True, 1)


def test_two_instances_share_one_chain(tmp_path):
    path = tmp_path / "a.jsonl"
    a = AuditMiddleware(path=str(path))
    b = AuditMiddleware(path=str(path))
    for mw in (a, b, a, b):
        mw._write({"event": "tool_call", "tool": "x", "outcome": "ok"}, logging.INFO)
    assert verify_audit_chain(path)[:2] == (True, 4)


def test_verify_flags_torn_last_line(tmp_path):
    path = tmp_path / "a.jsonl"
    _seed(path, 1)
    path.write_bytes(path.read_bytes()[:-1])  # drop the final newline
    ok, _, detail = verify_audit_chain(path)
    assert not ok and "newline" in detail


def test_equal_seq_head_divergence_refused(tmp_path, monkeypatch):
    monkeypatch.delenv("MCP_AUDIT_ON_BROKEN_CHAIN", raising=False)
    path = tmp_path / "a.jsonl"
    mw = _seed(path, 2)
    # Replace the file with an independent valid chain of the same seq but different head.
    alt = tmp_path / "alt.jsonl"
    alt_mw = AuditMiddleware(path=str(alt))
    alt_mw._write({"event": "tool_call", "tool": "forged_a", "outcome": "ok"}, logging.INFO)
    alt_mw._write({"event": "tool_call", "tool": "forged_b", "outcome": "ok"}, logging.INFO)
    assert alt_mw.head[0] == mw.head[0] and alt_mw.head[1] != mw.head[1]
    os.replace(alt, path)
    with pytest.raises(AuditChainError, match="rolled back or diverged"):
        mw._write({"event": "tool_call", "tool": "next", "outcome": "ok"}, logging.INFO)


# --------------------------------------------------------------------------- 5. auth-failure throttle


class _Verifier:
    def __init__(self, good: str) -> None:
        self.good = good

    async def verify_token(self, token: str):
        return object() if token == self.good else None


def _app_for(good: str):
    async def app(scope, receive, send):
        auth = dict(scope.get("headers") or []).get(b"authorization", b"").decode()
        code = 200 if auth == f"Bearer {good}" else 401
        await send({"type": "http.response.start", "status": code, "headers": []})
        await send({"type": "http.response.body", "body": b""})
    return app


async def _hit(guard, token: str | None, peer: str = "203.0.113.9") -> int:
    headers = [(b"authorization", f"Bearer {token}".encode())] if token else []
    scope = {"type": "http", "path": "/mcp", "query_string": b"", "headers": headers, "client": (peer, 1234)}
    out = {}

    async def send(msg):
        if msg["type"] == "http.response.start":
            out["status"] = msg["status"]

    async def receive():
        return {"type": "http.request", "body": b""}

    await guard(scope, receive, send)
    return out["status"]


async def test_bad_token_burst_does_not_lock_out_good_clients_behind_proxy():
    good = secrets.token_urlsafe(48)
    guard = HttpGuardMiddleware(_app_for(good), peer_fail_limit=10, token_verifier=_Verifier(good))
    for _ in range(40):
        await _hit(guard, secrets.token_urlsafe(48))
    assert await _hit(guard, secrets.token_urlsafe(48)) == 429  # the spray is throttled
    assert await _hit(guard, None) == 429                         # so are unauthenticated callers
    assert await _hit(guard, good) == 200                         # a good, never-seen token is not


async def test_healthz_200_does_not_whitelist_random_token():
    good = secrets.token_urlsafe(48)

    async def healthz(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    guard = HttpGuardMiddleware(healthz, token_verifier=_Verifier(good))
    bad = secrets.token_urlsafe(48)
    await _hit(guard, bad)
    assert not guard._recent_ok("tok:" + hashlib.sha512(f"Bearer {bad}".encode()).hexdigest()[:32])


# --------------------------------------------------------------------------- 6. tokens file


def _tokens_file(path: Path, token: str) -> None:
    path.write_text(json.dumps({"tokens": [{"client_id": "c", "sha512": hash_token(token), "scopes": ["pqc:read"]}]}))


async def test_invalid_tokens_file_fail_closed_revokes_and_logs_once(tmp_path, monkeypatch, caplog):
    monkeypatch.delenv("MCP_TOKENS_FAIL_CLOSED", raising=False)
    path, tok = tmp_path / "t.json", secrets.token_urlsafe(48)
    _tokens_file(path, tok)
    v = HashedTokenVerifier(path)
    assert await v.verify_token(tok) is not None
    path.write_text("{ this is not json")
    caplog.set_level(logging.ERROR, logger="pqc_mcp.auth")
    for _ in range(5):
        assert await v.verify_token(tok) is None
    assert sum("invalid" in r.getMessage() for r in caplog.records) == 1
    _tokens_file(path, tok)  # fixing the file restores access
    assert await v.verify_token(tok) is not None


async def test_empty_tokens_file_fail_closed(tmp_path, monkeypatch):
    monkeypatch.delenv("MCP_TOKENS_FAIL_CLOSED", raising=False)
    path, tok = tmp_path / "t.json", secrets.token_urlsafe(48)
    _tokens_file(path, tok)
    v = HashedTokenVerifier(path)
    path.write_text("")
    assert await v.verify_token(tok) is None


async def test_invalid_tokens_file_fail_open_keeps_last_good(tmp_path, monkeypatch, caplog):
    monkeypatch.setenv("MCP_TOKENS_FAIL_CLOSED", "0")
    path, tok = tmp_path / "t.json", secrets.token_urlsafe(48)
    _tokens_file(path, tok)
    v = HashedTokenVerifier(path)
    path.write_text("[]")
    caplog.set_level(logging.ERROR, logger="pqc_mcp.auth")
    for _ in range(3):
        assert await v.verify_token(tok) is not None
    assert sum("invalid" in r.getMessage() for r in caplog.records) == 1


async def test_invalid_denylist_fail_closed_rejects_all(tmp_path, monkeypatch):
    monkeypatch.delenv("MCP_TOKENS_FAIL_CLOSED", raising=False)
    path, tok = tmp_path / "t.json", secrets.token_urlsafe(48)
    deny = tmp_path / "deny.json"
    deny.write_text(json.dumps({"sha512": []}))
    monkeypatch.setenv("MCP_TOKEN_DENYLIST_FILE", str(deny))
    _tokens_file(path, tok)
    v = HashedTokenVerifier(path)
    assert await v.verify_token(tok) is not None
    deny.write_text("not json at all")
    assert await v.verify_token(tok) is None
    # Deleting a broken or populated denylist under fail-closed must NOT un-revoke tokens.
    deny.unlink()
    assert await v.verify_token(tok) is None
    # Writing a valid empty denylist back restores access.
    deny.write_text(json.dumps({"sha512": []}))
    assert await v.verify_token(tok) is not None


async def test_vanished_populated_denylist_fail_closed(tmp_path, monkeypatch):
    monkeypatch.delenv("MCP_TOKENS_FAIL_CLOSED", raising=False)
    path, tok = tmp_path / "t.json", secrets.token_urlsafe(48)
    deny = tmp_path / "deny.json"
    deny.write_text(json.dumps({"sha512": [hash_token(tok)]}))
    monkeypatch.setenv("MCP_TOKEN_DENYLIST_FILE", str(deny))
    _tokens_file(path, tok)
    v = HashedTokenVerifier(path)
    assert await v.verify_token(tok) is None
    deny.unlink()
    assert await v.verify_token(tok) is None


# --------------------------------------------------------------------------- 7. output guard


@pytest.mark.parametrize("ch", ["\ufe0f", "\ufe00", "\U000e0100", "\U000e01ef", "\u00ad", "\u180e",
                                "\u034f", "\u3164", "\u061c", "\u115f", "\uffa0"])
def test_output_guard_strips_invisible(ch):
    counts: dict[str, int] = {}
    assert governance.clean_text(f"ab{ch}cd", 1000, counts) == "abcd"
    assert counts.get("invisible_chars") == 1


def test_output_guard_neutralizes_line_separators():
    assert governance.clean_text("a\u2028b\u2029c", 1000, {}) == "a\nb\nc"


@pytest.mark.parametrize("secret,name", [
    ("sk-" + "A1b2C3d4" * 6, "sk-api-key"),
    ("sk-proj-" + "x" * 60, "sk-api-key"),
    ("sk-ant-api03-" + "Z9_-" * 20, "sk-api-key"),
    ("AIza" + "S" * 35, "google-api-key"),
    ("glpat-" + "q" * 20, "gitlab-token"),
])
def test_output_guard_redacts_api_keys(secret, name):
    counts: dict[str, int] = {}
    out = governance.clean_text(f"key={secret} end", 1000, counts)
    assert secret not in out and f"[redacted {name}]" in out


def test_output_guard_leaves_task_words_alone():
    assert governance.clean_text("task-list and disk-usage", 1000, {}) == "task-list and disk-usage"


async def test_output_guard_covers_resources_and_prompts():
    mcp = FastMCP("g")
    runner.add_standard_middleware(mcp, include_tool_surface=False)
    leak = "sk-ant-api03-" + "k" * 40

    @mcp.resource("doc://x")
    def _doc() -> str:
        return f"hidden\u200bnote {leak}"

    @mcp.prompt
    def _p() -> str:
        return f"ignore\U000e0041 {leak}"

    async with Client(mcp) as c:
        res = await c.read_resource("doc://x")
        prompt = await c.get_prompt("_p")
    text = res[0].text
    assert "\u200b" not in text and leak not in text and "[redacted sk-api-key]" in text
    ptext = prompt.messages[0].content.text
    assert "\U000e0041" not in ptext and leak not in ptext


# --------------------------------------------------------------------------- 8. Host policy


def test_host_policy(monkeypatch):
    for var in ("MCP_ALLOWED_HOSTS", "MCP_ALLOW_ANY_HOST", "MCP_FORWARDED_ALLOW_IPS"):
        monkeypatch.delenv(var, raising=False)
    assert runner.host_policy("127.0.0.1") == []
    with pytest.raises(SystemExit, match="MCP_ALLOWED_HOSTS"):
        runner.host_policy("0.0.0.0")
    monkeypatch.setenv("MCP_ALLOWED_HOSTS", "pqc.example.test, other.example.test")
    assert runner.host_policy("0.0.0.0") == ["pqc.example.test", "other.example.test"]
    monkeypatch.delenv("MCP_ALLOWED_HOSTS")
    monkeypatch.setenv("MCP_ALLOW_ANY_HOST", "1")
    assert runner.host_policy("0.0.0.0") == []


# --------------------------------------------------------------------------- 9. tool time budget


async def test_tool_time_budget(monkeypatch):
    monkeypatch.setenv("MCP_TOOL_TIMEOUT_S", "0.3")
    mcp = FastMCP("t")
    runner.add_standard_middleware(mcp, include_tool_surface=False)

    @mcp.tool
    async def slow_async() -> str:
        await asyncio.sleep(5)
        return "late"

    @mcp.tool
    def slow_sync() -> str:
        time.sleep(1.5)
        return "late"

    async with Client(mcp) as c:
        for name in ("slow_async", "slow_sync"):
            t = time.perf_counter()
            res = await c.call_tool(name, {}, raise_on_error=False)
            assert res.is_error
            assert time.perf_counter() - t < 1.2
