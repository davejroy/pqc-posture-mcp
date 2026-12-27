# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Regression tests for the probes/scope/grading hardening (v2.1.0).

Every server here is a local fake on 127.0.0.1; nothing leaves the host.
"""

from __future__ import annotations

import asyncio
import os
import shutil
import socket
import ssl
import struct
import subprocess
import threading
import time

import pytest
from conftest import _wait_port, free_port
from fastmcp import Client
from fastmcp.exceptions import ToolError

from pqc_posture_mcp import gap, ike_probe, scheduler, scope, ssh_probe, tls_handshake, tls_probe, tls_versions
from pqc_posture_mcp.server import create_server

# --------------------------------------------------------------------------- helpers


def _data(res):
    d = res.structured_content if res.structured_content is not None else res.data
    return d.get("result", d) if isinstance(d, dict) else d


def _blackhole() -> tuple[socket.socket, int]:
    """Accepts TCP connections and never speaks."""
    srv = socket.create_server(("127.0.0.1", 0))
    held: list[socket.socket] = []

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            held.append(c)

    threading.Thread(target=loop, daemon=True).start()
    return srv, srv.getsockname()[1]


def _nl(names: list[str]) -> bytes:
    raw = ",".join(names).encode()
    return struct.pack("!I", len(raw)) + raw


def _kexinit(kex, hostkeys, ciphers, macs) -> bytes:
    payload = bytes([20]) + os.urandom(16)
    for lst in (kex, hostkeys, ciphers, ciphers, macs, macs, ["none"], ["none"], [], []):
        payload += _nl(lst)
    payload += b"\x00" + b"\x00" * 4
    pad = 8 - ((len(payload) + 5) % 8)
    pad = pad + 8 if pad < 4 else pad
    body = bytes([pad]) + payload + b"\x00" * pad
    return struct.pack("!I", len(body)) + body


def _ssh_server(kex, hostkeys=("ssh-ed25519",), ciphers=("aes256-gcm@openssh.com",),
                macs=("hmac-sha2-512",)) -> tuple[socket.socket, int]:
    srv = socket.create_server(("127.0.0.1", 0))
    pkt = _kexinit(list(kex), list(hostkeys), list(ciphers), list(macs))

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            with c:
                try:
                    c.sendall(b"SSH-2.0-OpenSSH_9.9\r\n")
                    c.recv(64)
                    c.sendall(pkt)
                    time.sleep(0.05)
                except OSError:
                    pass

    threading.Thread(target=loop, daemon=True).start()
    return srv, srv.getsockname()[1]


# --------------------------------------------------------------------------- 1. event loop


async def test_slow_probe_does_not_block_health(store, monkeypatch):
    """A 3 s SSH probe against a silent port must not delay pqc_check_health (was 4.58 s)."""
    srv, port = _blackhole()
    try:
        async with Client(create_server(store=store)) as c:
            t0 = time.monotonic()
            done: dict[str, float] = {}

            async def probe():
                await c.call_tool("pqc_probe_network", {"protocol": "ssh", "host": "127.0.0.1", "port": port,
                                                        "authorized_to_scan": True, "timeout_s": 3},
                                  raise_on_error=False)
                done["probe"] = time.monotonic() - t0

            async def health():
                await asyncio.sleep(0.3)
                await c.call_tool("pqc_check_health", {})
                done["health"] = time.monotonic() - t0

            await asyncio.gather(probe(), health())
        assert done["probe"] >= 2.5
        assert done["health"] < 2.0, done
    finally:
        srv.close()


def test_sync_batch_wrapper_refuses_running_loop():
    async def inner():
        with pytest.raises(RuntimeError, match="run_scheduled_batch_async"):
            scheduler.run_scheduled_batch([{"host": "127.0.0.1"}], lambda t: {"grade": "C"})
        res, _ = await scheduler.run_scheduled_batch_async([{"host": "127.0.0.1"}], lambda t: {"grade": "C"})
        assert res == [{"grade": "C"}]

    asyncio.run(inner())


async def test_probe_semaphore_bounds_concurrency(store, monkeypatch):
    from pqc_posture_mcp import tools_v2

    monkeypatch.setenv("PQC_MAX_CONCURRENT_PROBES", "1")
    tools_v2._PROBE_SEMAPHORES.clear()
    srv, port = _blackhole()
    try:
        async with Client(create_server(store=store)) as c:
            t0 = time.monotonic()
            args = {"protocol": "ssh", "host": "127.0.0.1", "port": port, "authorized_to_scan": True, "timeout_s": 1}
            await asyncio.gather(c.call_tool("pqc_probe_network", args, raise_on_error=False),
                                 c.call_tool("pqc_probe_network", args, raise_on_error=False))
            assert time.monotonic() - t0 >= 1.9  # serialized by the 1-slot semaphore
    finally:
        srv.close()
        tools_v2._PROBE_SEMAPHORES.clear()


# --------------------------------------------------------------------------- 2. scope defaults


def test_default_port_allowlist(monkeypatch):
    monkeypatch.delenv("PQC_ALLOWED_PORTS", raising=False)
    for ok in (22, 443, 500, 4500, 5432, 8443, 636, 993, 995, 465, 587, 853, 6443, 8006):
        assert scope.check_probe_port(ok) == ok
    for bad in (21, 80, 3306, 6379, 12345):
        with pytest.raises(scope.ScopeError, match="port allowlist"):
            scope.check_probe_port(bad)
    monkeypatch.setenv("PQC_ALLOWED_PORTS", "443,9000-9002")
    assert scope.check_probe_port(9001) == 9001
    with pytest.raises(scope.ScopeError):
        scope.check_probe_port(22)
    monkeypatch.setenv("PQC_ALLOWED_PORTS", "*")
    assert scope.check_probe_port(12345) == 12345
    monkeypatch.setenv("PQC_ALLOWED_PORTS", "0-99999")
    with pytest.raises(scope.ScopeError):
        scope.check_probe_port(443)


async def test_port_allowlist_enforced_on_v2_and_batch(store, monkeypatch):
    monkeypatch.delenv("PQC_ALLOWED_PORTS", raising=False)
    async with Client(create_server(store=store)) as c:
        with pytest.raises(ToolError, match="port allowlist"):
            await c.call_tool("pqc_probe_network", {"protocol": "tls", "host": "127.0.0.1", "port": 6379,
                                                    "authorized_to_scan": True})
        d = _data(await c.call_tool("pqc_probe_network", {"protocol": "many", "authorized_to_scan": True,
                                                          "targets": [{"host": "127.0.0.1", "port": 3306}]}))
        assert d["results"][0]["grade"] == "FAIL"
        assert "port allowlist" in d["results"][0]["errors"][0]


def test_probe_budget(monkeypatch):
    monkeypatch.setenv("PQC_PROBE_MAX_TARGETS", "2")
    monkeypatch.setenv("PQC_PROBE_MAX_CALLS", "4")
    b = scope.ProbeBudget()
    b.consume("10.0.0.1", 443)
    b.consume("10.0.0.2", 443)
    b.consume("10.0.0.1", 443)  # already counted target: allowed
    with pytest.raises(scope.ScopeError, match="target budget"):
        b.consume("10.0.0.3", 443)
    b.consume("10.0.0.2", 443)
    with pytest.raises(scope.ScopeError, match="call budget"):
        b.consume("10.0.0.1", 443)
    monkeypatch.setenv("PQC_PROBE_MAX_TARGETS", "0")
    monkeypatch.setenv("PQC_PROBE_MAX_CALLS", "0")
    b.consume("10.0.0.9", 443)  # 0 disables both limits


async def test_probe_budget_enforced_through_tool(store, monkeypatch):
    monkeypatch.setenv("PQC_PROBE_MAX_TARGETS", "1")
    closed1, closed2 = free_port(), free_port()
    async with Client(create_server(store=store)) as c:
        await c.call_tool("pqc_probe_network", {"protocol": "ssh", "host": "127.0.0.1", "port": closed1,
                                                "authorized_to_scan": True, "timeout_s": 1}, raise_on_error=False)
        with pytest.raises(ToolError, match="target budget"):
            await c.call_tool("pqc_probe_network", {"protocol": "ssh", "host": "127.0.0.1", "port": closed2,
                                                    "authorized_to_scan": True, "timeout_s": 1})


async def test_connect_errors_collapse_to_unreachable(store, monkeypatch):
    closed = free_port()
    args = {"protocol": "ssh", "host": "127.0.0.1", "port": closed, "authorized_to_scan": True, "timeout_s": 1}
    async with Client(create_server(store=store)) as c:
        with pytest.raises(ToolError) as e:
            await c.call_tool("pqc_probe_network", args)
        assert "unreachable" in str(e.value) and "refused" not in str(e.value).lower()
        monkeypatch.setenv("PQC_DEBUG_PROBE_ERRORS", "1")
        with pytest.raises(ToolError) as e2:
            await c.call_tool("pqc_probe_network", args)
        # Debug mode shows the raw cause. Windows reports a closed loopback port as a
        # timeout (SYN retries) instead of "connection refused", so accept either.
        raw = str(e2.value).lower()
        assert "unreachable" not in raw and ("refused" in raw or "timeout" in raw or "timed out" in raw)
    assert scope.generic_probe_error("classical offer refused: NO_PROPOSAL_CHOSEN").startswith("classical")


def test_always_denied_metadata_and_nat64(monkeypatch):
    monkeypatch.setenv("PQC_ALLOWED_TARGETS",
                       "168.63.0.0/16,100.100.0.0/16,fd20::/16,64:ff9b::/96,metadata.google.internal,metadata")
    sc = scope.load_scope()
    for host in ("fd20:ce::254", "168.63.129.16", "100.100.100.200", "metadata.google.internal", "metadata",
                 "METADATA.GOOGLE.INTERNAL.", "fd00::200:5efe:a9fe:a9fe"):
        with pytest.raises(scope.ScopeError):
            scope.resolve_target(host, sc)
    # NAT64 to a public IPv4 is refused even though 64:ff9b::/96 is allowlisted ...
    with pytest.raises(scope.ScopeError, match="outside the probe allowlist"):
        scope.resolve_target("64:ff9b::808:808", sc)
    with pytest.raises(scope.ScopeError, match="outside the probe allowlist"):
        scope.resolve_target("::ffff:8.8.8.8", sc)
    # ... while one that embeds an allowlisted private IPv4 still works and connects over IPv4.
    assert scope.resolve_target("64:ff9b::a00:1", sc)[0] == "10.0.0.1"


# --------------------------------------------------------------------------- 3. SSH grading


def test_ssh_advertisement_is_not_a_grade():
    srv, port = _ssh_server(["mlkem1024nistp384-sha384"])
    try:
        r = ssh_probe.probe_ssh("127.0.0.1", port, timeout=3)
    finally:
        srv.close()
    assert r.grade == "UNVERIFIED" and r.advertised_grade == "H1024"
    assert r.grade_status == "unverified" and r.kex_verification == "advertised_unverified"
    assert r.errors and "not verified" in r.errors[0]
    g = gap.build_gap({"grade": r.grade, "protocol": "ssh", "errors": r.errors})
    assert g["meets_profile_S"] is None  # no verdict, not "classical"


def test_ssh_classical_only_is_upper_bound():
    srv, port = _ssh_server(["curve25519-sha256", "ecdh-sha2-nistp384"])
    try:
        r = ssh_probe.probe_ssh("127.0.0.1", port, timeout=3)
    finally:
        srv.close()
    assert r.grade == "C" and r.grade_status == "upper_bound" and not r.errors


def test_ssh_negotiated_grade_and_classical_fallback_note(monkeypatch):
    monkeypatch.setattr(ssh_probe, "_try_negotiate", lambda h, p, k, d: ("mlkem768x25519-sha256", "negotiated"))
    srv, port = _ssh_server(["mlkem768x25519-sha256", "curve25519-sha256"])
    try:
        r = ssh_probe.probe_ssh("127.0.0.1", port, timeout=3)
    finally:
        srv.close()
    assert r.grade == "H768" and r.grade_status == "verified"
    assert any("classical fallback still accepted (curve25519-sha256)" in n for n in r.notes)


def test_ssh_weak_algorithms_are_findings():
    srv, port = _ssh_server(["diffie-hellman-group14-sha1", "curve25519-sha256"],
                            hostkeys=["ssh-rsa", "ssh-ed25519"], ciphers=["aes128-cbc", "aes128-ctr"],
                            macs=["hmac-sha1"])
    try:
        r = ssh_probe.probe_ssh("127.0.0.1", port, timeout=3)
    finally:
        srv.close()
    rules = {(f["rule"], f["algorithm"]) for f in r.findings}
    assert ("SSH-WEAK-KEX", "diffie-hellman-group14-sha1") in rules
    assert ("SSH-WEAK-CIPHER", "aes128-cbc") in rules
    assert ("SSH-WEAK-MAC", "hmac-sha1") in rules
    assert ("SSH-WEAK-HOSTKEY", "ssh-rsa") in rules
    assert not any(f["algorithm"] == "aes128-ctr" for f in r.findings)
    # attacker-shaped names never reach a finding
    assert ssh_probe.weak_algorithm_findings(["gss-group1-sha1-<script>"], [], [], []) == []


async def test_ssh_findings_reach_the_tool(store):
    srv, port = _ssh_server(["diffie-hellman-group1-sha1"], macs=["hmac-md5"])
    try:
        async with Client(create_server(store=store)) as c:
            d = _data(await c.call_tool("pqc_probe_network", {"protocol": "ssh", "host": "127.0.0.1",
                                                              "port": port, "authorized_to_scan": True}))
    finally:
        srv.close()
    assert d["grade"] == "C" and {f["rule"] for f in d["findings"]} >= {"SSH-WEAK-KEX", "SSH-WEAK-MAC"}


# --------------------------------------------------------------------------- 4. tls_versions audience


async def test_v2_audience_maps_to_v1_profile(store, monkeypatch):
    seen: list[str] = []

    def fake_probe_versions(addr, port, **kw):
        seen.append(kw["audience"])
        res = tls_versions.TlsVersionResult()
        res.versions = {"SSL3.0": False, "TLS1.0": True, "TLS1.1": False, "TLS1.2": True, "TLS1.3": True}
        res.findings, res.verdict = tls_versions.assess(res.versions, [], kw["audience"])
        return res

    monkeypatch.setattr(tls_versions, "probe_versions", fake_probe_versions)
    async with Client(create_server(store=store)) as c:
        sev = {}
        for aud in ("gov_only", "citizen"):
            d = _data(await c.call_tool("pqc_probe_network", {"protocol": "tls_versions", "host": "127.0.0.1",
                                                              "audience": aud, "authorized_to_scan": True}))
            sev[aud] = next(f["severity"] for f in d["findings"] if "TLS 1.0" in f["message"])
    assert seen == ["government", "general"]
    assert sev == {"gov_only": "high", "citizen": "medium"}
    assert tls_versions.normalize_audience("gov_only") == "government"
    assert tls_versions.normalize_audience("citizen") == "general"


# --------------------------------------------------------------------------- 5. IKE validation


def _ike_reply(req: bytes, *, flags=0x20, spi_r=b"\x11" * 8, transforms=None, ke_group=None,
               nonce=True, raw_sa: bytes | None = None) -> bytes:
    parsed = ike_probe.parse_reply(req, req[:8])
    group = ke_group or parsed.ke_group or 20
    t = transforms or [(ike_probe.T_ENCR, ike_probe.ENCR_AES_GCM_16, 256), (ike_probe.T_PRF, ike_probe.PRF_SHA2_384, None),
                       (ike_probe.T_KE, group, None), (ike_probe.T_ADDKE1, 37, None)]
    parts = [(ike_probe.PL_SA, raw_sa if raw_sa is not None else ike_probe._proposal(1, True, t)),
             (ike_probe.PL_KE, struct.pack("!HH", group, 0) + b"\x04" * 96)]
    if nonce:
        parts.append((ike_probe.PL_NONCE, os.urandom(32)))
    body = b""
    for i, (_, data) in enumerate(parts):
        nxt = parts[i + 1][0] if i + 1 < len(parts) else 0
        body += ike_probe._payload(nxt, data)
    return req[:8] + spi_r + struct.pack("!BBBBII", parts[0][0], 0x20, 34, flags, 0, 28 + len(body)) + body


def _ike_server(make):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))

    def loop():
        while True:
            try:
                req, peer = s.recvfrom(65535)
            except OSError:
                return
            s.sendto(make(req), peer)

    threading.Thread(target=loop, daemon=True).start()
    return s, s.getsockname()[1]


@pytest.mark.parametrize("label,make,expect", [
    ("valid", lambda r: _ike_reply(r), "H1024"),
    ("no response flag", lambda r: _ike_reply(r, flags=0x08), "Response flag"),
    ("zero responder spi", lambda r: _ike_reply(r, spi_r=b"\x00" * 8), "zero responder SPI"),
    ("no nonce", lambda r: _ike_reply(r, nonce=False), "Nonce"),
    ("modp-1024 not offered", lambda r: _ike_reply(r, ke_group=2), "not offered"),
    ("addke not offered", lambda r: _ike_reply(r, transforms=[
        (ike_probe.T_ENCR, ike_probe.ENCR_AES_GCM_16, 256), (ike_probe.T_PRF, ike_probe.PRF_SHA2_384, None),
        (ike_probe.T_KE, 20, None), (ike_probe.T_ADDKE1, 36, None)]), "not offered"),
])
def test_ike_reply_validation(label, make, expect):
    s, port = _ike_server(make)
    try:
        r = ike_probe.probe_ike("127.0.0.1", port, timeout=0.5)
    finally:
        s.close()
    if expect == "H1024":
        assert r.grade == "H1024", r
    else:
        assert r.grade == "FAIL", (label, r)
        assert any(expect in e for e in r.errors), (label, r.errors)


def test_ike_malformed_transform_is_probe_error():
    def make(req):
        t = struct.pack("!BBHBBH", 0, 0, 0xFFFF, 1, 0, 20) + struct.pack("!HH", 0x000E, 0)
        prop = struct.pack("!BBHBBBB", 0, 0, 8 + len(t), 1, 1, 0, 1) + t
        return _ike_reply(req, raw_sa=prop)

    s, port = _ike_server(make)
    try:
        with pytest.raises(ike_probe.IkeProbeError):
            ike_probe.probe_ike("127.0.0.1", port, timeout=0.5)
    finally:
        s.close()
    with pytest.raises(ike_probe.IkeProbeError):
        ike_probe.parse_reply(b"\x00" * 8 + b"\x11" * 8 + bytes([33, 0x20, 34, 0x20]) + b"\x00" * 4
                              + struct.pack("!I", 40) + b"\x00\x00\x00\x0c" + b"\x00" * 8, b"\x00" * 8)


def test_ike_ignores_datagrams_from_other_sources():
    """The socket is connect()ed: a spoofed answer from another port is dropped by the kernel."""
    real = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    real.bind(("127.0.0.1", 0))
    spoof = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    spoof.bind(("127.0.0.1", 0))

    def loop():
        try:
            req, peer = real.recvfrom(65535)
        except OSError:
            return
        spoof.sendto(_ike_reply(req), peer)  # answer arrives from the wrong source port

    threading.Thread(target=loop, daemon=True).start()
    try:
        r = ike_probe.probe_ike("127.0.0.1", real.getsockname()[1], timeout=0.4)
    finally:
        real.close()
        spoof.close()
    assert r.grade == "FAIL" and not r.mlkem_accepted


# --------------------------------------------------------------------------- 6. v2 limits & reflection


async def test_v2_enforces_v1_limits(store):
    async with Client(create_server(store=store)) as c:
        with pytest.raises(ToolError, match="500 or 4500"):
            await c.call_tool("pqc_probe_network", {"protocol": "ike", "host": "127.0.0.1", "port": 4501,
                                                    "authorized_to_scan": True})
        for args in ({"alpha": 0.4}, {"p0": 0.0005}):
            with pytest.raises(ToolError):
                await c.call_tool("pqc_watch_drift", {"observations": [{"grade": "C"}], **args})
        with pytest.raises(ToolError):
            await c.call_tool("pqc_plan_migration", {"assets": [{"id": "a", "grade": "C"}], "budget_hours": 500_000})


async def test_tool_errors_do_not_reflect_markup(store):
    payload = "<script>alert(1)</script>"
    async with Client(create_server(store=store)) as c:
        for tool, args in (("pqc_verify_compliance", {"check": "exceptions", "query": payload}),
                           ("pqc_write_cbom", {"action": "remove_asset", "asset_id": payload})):
            with pytest.raises(ToolError) as e:
                await c.call_tool(tool, args)
            assert "<script>" not in str(e.value), tool


async def test_v2_drift_accepts_timestamp_key(store):
    obs = [{"grade": "C", "timestamp": f"2026-01-{i + 1:02d}T00:00:00Z"} for i in range(30)]
    async with Client(create_server(store=store)) as c:
        d = _data(await c.call_tool("pqc_watch_drift", {"observations": obs, "min_grade": "H768"}))
    assert d["status"] == "alarm"
    assert d.get("first_alarm_at", "").startswith("2026-01-")


# --------------------------------------------------------------------------- 8. subprocess storm


def test_capability_checks_are_cached_and_deadline_bound(monkeypatch):
    from pqc_posture_mcp.deadline import Deadline

    tls_handshake.clear_capability_cache()
    calls: list[tuple] = []
    real = subprocess.run
    me = threading.get_ident()

    def counting(cmd, *a, **kw):
        # The patch replaces subprocess.run process-wide, so a worker thread left over from an
        # earlier test can call it too. Count only this test's own calls.
        if threading.get_ident() == me:
            calls.append((cmd[0], kw.get("timeout")))
        return real(cmd, *a, **kw)

    monkeypatch.setattr(tls_handshake.subprocess, "run", counting)
    first = tls_handshake._openssl_version()
    for _ in range(5):
        assert tls_handshake._openssl_version() == first
        tls_handshake._openssl35_python()
    n = len(calls)
    assert n <= 6  # one `openssl version` + at most one probe per candidate python
    tls_handshake.clear_capability_cache()
    calls.clear()
    from pqc_posture_mcp.deadline import DeadlineExceeded

    def timeout_within_test_thread(cmd, *a, **kw):
        if threading.get_ident() == me:
            calls.append((cmd[0], kw.get("timeout")))
            raise subprocess.TimeoutExpired(cmd, kw.get("timeout"))
        return real(cmd, *a, **kw)

    monkeypatch.setattr(tls_handshake.subprocess, "run", timeout_within_test_thread)
    with pytest.raises(DeadlineExceeded, match="probe deadline exceeded"):
        tls_handshake._openssl35_python(Deadline.after(0.4))
    assert len(calls) == 1 and calls[0][1] is not None and 0 < calls[0][1] <= 0.4, calls


# --------------------------------------------------------------------------- 9/10. honest TLS grading


def _openssl35() -> str | None:
    for cand in (shutil.which("openssl"), "/usr/local/bin/openssl"):
        if not cand:
            continue
        try:
            out = subprocess.run([cand, "version"], capture_output=True, text=True, timeout=5).stdout.split()
            major, minor = (int(x) for x in out[1].split(".")[:2])
        except (OSError, ValueError, IndexError, subprocess.TimeoutExpired):
            continue
        if (major, minor) >= (3, 5):
            return cand
    return None


@pytest.fixture
def s_server(test_cert):
    openssl = _openssl35()
    if not openssl:
        pytest.skip("needs an OpenSSL 3.5+ CLI for an ML-KEM test server")
    procs = []

    def start(*args: str, cert: tuple[str, str] | None = None) -> int:
        c, k = cert or test_cert
        port = free_port()
        p = subprocess.Popen([openssl, "s_server", "-accept", f"127.0.0.1:{port}", "-cert", c, "-key", k,
                              "-quiet", *args],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
        procs.append(p)
        assert _wait_port(port), "s_server did not start"
        return port

    yield start
    for p in procs:
        p.terminate()
        p.wait(timeout=5)


def test_untestable_pq_with_mlkem_server_is_unverified_not_c(s_server, monkeypatch):
    """Dogfood: a probe host without ML-KEM must not grade an ML-KEM server 'C - fix first'."""
    port = s_server("-tls1_3", "-groups", "X25519MLKEM768:x25519")
    monkeypatch.setattr(tls_probe, "pq_handshake_possible", lambda: False)
    r = tls_probe.probe_tls("127.0.0.1", port, timeout=3)
    assert r.grade == "UNVERIFIED" and r.grade_status == "unverified" and r.pq_testable is False
    assert r.classical_grade == "C" and "X25519MLKEM768" in r.advertised_groups
    summary = gap.gap_summary([{"host": "127.0.0.1", "port": port, "protocol": "tls", "grade": r.grade,
                                "errors": r.errors, "accepted_groups": r.accepted_groups}])
    assert not any("Fix first" in o["action"] for o in summary["fix_order"])


def test_untestable_pq_with_classical_server_is_verified_c(s_server, monkeypatch):
    port = s_server("-tls1_3", "-groups", "x25519:secp384r1")
    monkeypatch.setattr(tls_probe, "pq_handshake_possible", lambda: False)
    r = tls_probe.probe_tls("127.0.0.1", port, timeout=3)
    assert r.grade == "C" and r.grade_status == "verified" and r.pq_testable is True


def test_untestable_group_paths_without_a_server(monkeypatch):
    monkeypatch.setattr(tls_probe, "_hrr_probe", lambda *a, **k: (True, "hello_retry_request", None))
    adv = tls_probe._untestable_group("127.0.0.1", 1, "MLKEM1024", sni=None, starttls=None,
                                      deadline=tls_probe.Deadline.after(1))
    assert adv.verification == "untestable" and adv.advertised and not adv.accepted
    monkeypatch.setattr(tls_probe, "_hrr_probe", lambda *a, **k: (False, "alert:handshake_failure", None))
    rej = tls_probe._untestable_group("127.0.0.1", 1, "MLKEM1024", sni=None, starttls=None,
                                      deadline=tls_probe.Deadline.after(1))
    assert rej.verification == "rejected"


def test_legacy_tls_only_is_a_real_finding(s_server):
    port = s_server("-tls1", "-cipher", "DEFAULT:@SECLEVEL=0")
    r = tls_probe.probe_tls("127.0.0.1", port, timeout=3)
    assert r.grade == "C" and r.legacy_versions == ["TLS1.0"] and not r.tls13
    assert any("legacy TLS only" in n for n in r.notes)


def test_inspect_certificates_mlkem_only_server_and_claimed_label(s_server, tmp_path):
    openssl = _openssl35()
    key, crt = tmp_path / "k.pem", tmp_path / "c.pem"
    made = subprocess.run([openssl, "req", "-x509", "-newkey", "ML-DSA-87", "-keyout", str(key), "-out", str(crt),
                           "-days", "1", "-nodes", "-subj", "/CN=mldsa.test"], capture_output=True, timeout=30)
    if made.returncode != 0:
        pytest.skip("OpenSSL CLI cannot make ML-DSA-87 certificates")
    port = s_server("-tls1_3", "-groups", "MLKEM1024", cert=(str(crt), str(key)))
    from pqc_posture_mcp import certs
    out = certs.inspect_endpoint("127.0.0.1", port, None, 5)
    assert out["verdict"]["grade"] == "PQ-CNSA2"
    assert out["verification"] == "claimed (signatures not verified)"
    assert out["verdict"]["basis"] == "claimed (signatures not verified)"
    if not hasattr(ssl.SSLContext, "set_groups") or ssl.OPENSSL_VERSION_INFO < (3, 5):
        assert out["fetch_method"] == "openssl-s_client"


def test_cert_fetch_has_total_deadline():
    srv = socket.create_server(("127.0.0.1", 0))
    port = srv.getsockname()[1]

    def drip():
        c, _ = srv.accept()
        try:
            c.recv(4096)
            c.sendall(b"\x16\x03\x03\x3e\x80")
            while True:
                c.sendall(b"\x02")
                time.sleep(0.4)
        except OSError:
            pass

    threading.Thread(target=drip, daemon=True).start()
    from pqc_posture_mcp import certs
    t0 = time.monotonic()
    with pytest.raises(certs.CertError):
        certs.fetch_chain("127.0.0.1", port, None, 1.5)
    assert time.monotonic() - t0 < 3.0
    srv.close()


async def test_health_reports_ssh_client_and_pq_testability(store, monkeypatch):
    monkeypatch.setenv("PQC_SSH_NEGOTIATE", "1")
    real_which = shutil.which
    monkeypatch.setattr(shutil, "which", lambda n, *a, **k: None if n == "ssh" else real_which(n, *a, **k))
    async with Client(create_server(store=store)) as c:
        d = _data(await c.call_tool("pqc_check_health", {}))
    assert d["ssh_client"] is False and d["ssh_negotiate_requested"] is True and d["ssh_negotiate_ready"] is False
    assert d["status"] != "ok"
    assert "pq_tls_testable" in d and any(x["id"] == "ssh_negotiate" and x["status"] == "warn" for x in d["checks"])


def test_restricted_groups_does_not_claim_legacy_only(monkeypatch):
    monkeypatch.setattr(
        tls_probe,
        "probe_group",
        lambda host, port, group, **kw: tls_probe.GroupResult(
            group, False, "alert:handshake_failure", verification="rejected"
        ),
    )
    called = []
    monkeypatch.setattr(tls_probe, "_legacy_versions", lambda *a, **k: (called.append(True) or ["TLS1.2"]))
    r = tls_probe.probe_tls("127.0.0.1", 443, groups=["MLKEM1024"], timeout=1.0, _allow_sni_discovery=False)
    assert r.grade == "FAIL"
    assert not called
    assert not any("legacy TLS only" in n for n in r.notes)
    # Full default group set (groups=None) still detects legacy TLS 1.2-only endpoints as Grade C.
    r_full = tls_probe.probe_tls("127.0.0.1", 443, groups=None, timeout=1.0, _allow_sni_discovery=False)
    assert r_full.grade == "C" and called and any("legacy TLS only" in n for n in r_full.notes)


def test_untestable_group_timeout_preserves_b2_untestable(monkeypatch):
    monkeypatch.setattr(tls_probe, "_hrr_probe", lambda *a, **k: (False, "timeout", None))
    t = tls_probe._untestable_group("127.0.0.1", 1, "MLKEM1024", sni=None, starttls=None,
                                    deadline=tls_probe.Deadline.after(1))
    assert t.verification == "untestable"
    monkeypatch.setattr(tls_probe, "_hrr_probe", lambda *a, **k: (_ for _ in ()).throw(TimeoutError("hang")))
    t2 = tls_probe._untestable_group("127.0.0.1", 1, "MLKEM1024", sni=None, starttls=None,
                                     deadline=tls_probe.Deadline.after(1))
    assert t2.verification == "untestable"


async def test_shared_probe_semaphore_caps_batch_workers():
    from pqc_posture_mcp import scheduler

    active = 0
    peak = 0
    lock = threading.Lock()

    def worker(t):
        nonlocal active, peak
        with lock:
            active += 1
            peak = max(peak, active)
        time.sleep(0.05)
        with lock:
            active -= 1
        return {"host": t["host"], "grade": "FAIL", "errors": ["target unreachable (connection failed, timed out or filtered)"], "_timed_out": False}

    targets = [{"host": f"192.0.2.{i}", "port": 443} for i in range(1, 5)]
    tok = scheduler.SHARED_PROBE_SEMAPHORE.set(asyncio.Semaphore(1))
    try:
        results, telemetry = await scheduler.run_scheduled_batch_async(targets, worker, max_workers=4)
    finally:
        scheduler.SHARED_PROBE_SEMAPHORE.reset(tok)
    assert peak == 1
    assert all("_timed_out" not in r for r in results)
    subnet_stats = next(iter(telemetry["subnets"].values()))
    assert subnet_stats["timeouts"] == 0
