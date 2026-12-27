# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Branch tests for the network probes: ssh_probe, ike_probe, tls_probe and tls_versions.

Each test drives one decision in a probe (a malformed reply, a refused offer, a deadline, a failed
peer check) and checks what the probe reports: grade, accepted or refused groups, notes, errors or
the exception it raises. Sockets and subprocesses are faked; the only real sockets are socketpairs,
unix sockets and 127.0.0.1 listeners that a test opens itself. Nothing depends on the host's
OpenSSL version or on wall-clock timing.
"""

from __future__ import annotations

import contextlib
import os
import shlex
import shutil
import socket
import ssl
import struct
import subprocess
import threading
from types import SimpleNamespace

import pytest
from conftest import free_port, kexinit_packet

from pqc_posture_mcp import ike_probe, ssh_probe, tls_probe, tls_versions
from pqc_posture_mcp.tls_handshake import HandshakeEvidence

# --------------------------------------------------------------------------- shared fakes


class FakeSock:
    """A connected stream socket with a scripted peer: recv() serves `data`, then EOF or `then`."""

    def __init__(self, data: bytes = b"", *, then: BaseException | None = None) -> None:
        self.buf = bytearray(data)
        self.sent = bytearray()
        self.then = then
        self.closed = False

    def settimeout(self, _t) -> None:
        return None

    def sendall(self, data: bytes) -> None:
        self.sent += data

    def recv(self, n: int) -> bytes:
        if not self.buf:
            if self.then is not None:
                raise self.then
            return b""
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def close(self) -> None:
        self.closed = True

    def __enter__(self):
        return self

    def __exit__(self, *_exc) -> None:
        self.close()


class _ModuleProxy:
    """Stand-in for a stdlib module inside one probe module: listed names are replaced, the rest delegate."""

    def __init__(self, real, **override) -> None:
        self._real = real
        self.__dict__.update(override)

    def __getattr__(self, name):
        return getattr(self._real, name)


def _connect_to(sock_or_exc):
    def create_connection(_addr, timeout=None):
        if isinstance(sock_or_exc, BaseException):
            raise sock_or_exc
        return sock_or_exc
    return create_connection


def _use_socket(monkeypatch, module, sock_or_exc) -> None:
    monkeypatch.setattr(module, "socket", _ModuleProxy(socket, create_connection=_connect_to(sock_or_exc)))


class StubDeadline:
    """A Deadline whose expiry is scripted: expired() pops from `expired_seq` (last value sticks)."""

    def __init__(self, remaining: float = 5.0, expired_seq=(False,)) -> None:
        self._remaining = remaining
        self._expired = list(expired_seq)

    def remaining(self) -> float:
        return self._remaining

    def expired(self) -> bool:
        return self._expired.pop(0) if len(self._expired) > 1 else self._expired[0]


# --------------------------------------------------------------------------- TLS record builders


def _record(ctype: int, payload: bytes) -> bytes:
    return struct.pack("!BHH", ctype, 0x0303, len(payload)) + payload


def _legacy_server_hello(version: int, cipher: int) -> bytes:
    body = struct.pack("!H", version) + b"\x00" * 32 + b"\x00" + struct.pack("!H", cipher) + b"\x00"
    return b"\x02" + len(body).to_bytes(3, "big") + body


def _tls13_server_hello(*, random: bytes = tls_probe.HRR_RANDOM, sid: bytes = b"", cipher: int = 0x1302,
                        exts: bytes | None = None, group: int = 0x0018) -> bytes:
    if exts is None:
        exts = tls_probe._ext(0x002B, b"\x03\x04") + tls_probe._ext(0x0033, struct.pack("!H", group))
    body = (b"\x03\x03" + random + bytes([len(sid)]) + sid + struct.pack("!H", cipher) + b"\x00"
            + struct.pack("!H", len(exts)) + exts)
    return b"\x02" + len(body).to_bytes(3, "big") + body


ALERT_HANDSHAKE_FAILURE = b"\x02\x28"


# =========================================================================== tls_versions


def test_legacy_hello_carries_sni_only_when_asked():
    with_sni = tls_versions.build_legacy_hello(0x0303, [0xC02F], "www.example.com")
    without = tls_versions.build_legacy_hello(0x0303, [0xC02F], None)
    assert with_sni.count(b"www.example.com") == 1
    assert b"www.example.com" not in without
    # server_name entry: type 0 (host_name) + 2-byte length + name
    assert b"\x00\x00\x0fwww.example.com" in with_sni


@pytest.mark.parametrize("ctype,payload,detail", [
    (21, b"\x02", "alert:-1"),
    (23, b"\x02\x00\x00\x26" + b"\x00" * 38, "unexpected handshake message"),
    (22, b"\x0b\x00\x00\x26" + b"\x00" * 38, "unexpected handshake message"),
    (22, b"\x02\x00\x00\x10" + b"\x00" * 16, "short ServerHello"),
    (22, b"\x02\x00\x00\x26" + b"\x03\x03" + b"\x00" * 32 + b"\x20" + b"\x00" * 3, "short ServerHello"),
])
def test_legacy_server_hello_rejects_non_hello_and_truncated_answers(ctype, payload, detail):
    assert tls_versions.parse_legacy_server_hello(ctype, payload) == (None, None, detail)


def test_legacy_server_hello_reports_version_and_cipher():
    payload = _legacy_server_hello(0x0302, 0xC013)
    assert tls_versions.parse_legacy_server_hello(22, payload) == (0x0302, 0xC013, "server_hello")


def test_exchange_sends_postgres_sslrequest_before_the_hello(monkeypatch):
    hello = tls_versions.build_legacy_hello(0x0303, [0xC02F], None)
    sock = FakeSock(b"S" + _record(22, _legacy_server_hello(0x0303, 0xC02F)))
    _use_socket(monkeypatch, tls_versions, sock)
    ctype, payload = tls_versions._exchange("127.0.0.1", 5432, hello, "postgres", 2.0)
    assert ctype == 22 and payload == _legacy_server_hello(0x0303, 0xC02F)
    assert bytes(sock.sent) == tls_probe.POSTGRES_SSLREQUEST + hello
    assert sock.closed


def test_exchange_raises_when_postgres_refuses_tls(monkeypatch):
    sock = FakeSock(b"N")
    _use_socket(monkeypatch, tls_versions, sock)
    with pytest.raises(tls_probe.ProbeError, match="postgres refused SSLRequest"):
        tls_versions._exchange("127.0.0.1", 5432, b"hello", "postgres", 2.0)
    assert bytes(sock.sent) == tls_probe.POSTGRES_SSLREQUEST  # the ClientHello is never sent


def test_exchange_turns_connect_failure_into_connect_error(monkeypatch):
    _use_socket(monkeypatch, tls_versions, ConnectionRefusedError(111, "Connection refused"))
    with pytest.raises(tls_versions._ConnectError) as info:
        tls_versions._exchange("127.0.0.1", 443, b"hello", None, 2.0)
    assert isinstance(info.value, OSError)
    assert info.value.strerror == "Connection refused"


def test_try_legacy_and_tls13_report_no_answer_when_server_closes(monkeypatch):
    _use_socket(monkeypatch, tls_versions, FakeSock(b""))
    assert tls_versions._try_legacy("127.0.0.1", 443, 0x0303, [0xC02F], None, None, 2.0) == (
        None, None, "no-answer:connection closed by server")
    _use_socket(monkeypatch, tls_versions, FakeSock(b""))
    assert tls_versions._tls13("127.0.0.1", 443, None, None, 2.0) == (False, "no-answer:connection closed by server")


def test_try_legacy_and_tls13_report_timeout(monkeypatch):
    _use_socket(monkeypatch, tls_versions, FakeSock(then=socket.timeout("timed out")))
    assert tls_versions._try_legacy("127.0.0.1", 443, 0x0303, [0xC02F], None, None, 2.0) == (None, None, "timeout")
    _use_socket(monkeypatch, tls_versions, FakeSock(then=TimeoutError()))
    assert tls_versions._tls13("127.0.0.1", 443, None, None, 2.0) == (False, "timeout")


def test_assess_grades_each_tls12_suite_class():
    rows = [tls_versions._suite_row(c) for c in (0x009C, 0xC02D, 0xC013, 0xC02F)]
    by_name = {r["name"]: r for r in rows}
    assert by_name["TLS_RSA_WITH_AES_128_GCM_SHA256"]["sp800_52r2_approved"] is False
    assert by_name["TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256"]["ephemeral"] is False
    assert by_name["TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"]["aead"] is False
    versions = {"SSL3.0": False, "TLS1.0": False, "TLS1.1": False, "TLS1.2": True, "TLS1.3": True}
    findings, verdict = tls_versions.assess(versions, rows, "general")
    sev = {f["message"].split(" ")[0]: f["severity"] for f in findings if f["rule"] == "SP800-52r2-3.3.1"}
    assert sev == {"TLS_RSA_WITH_AES_128_GCM_SHA256": "high",
                   "TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256": "medium",
                   "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA": "low"}
    assert "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" not in sev  # approved, ephemeral, AEAD: no finding
    assert any(f["rule"] == "M-26-15-AppA-Sec2" for f in findings)
    assert verdict == "DOES_NOT_MEET"


@pytest.mark.parametrize("codes,verdict", [((0xC013,), "MEETS"), ((0xC02D,), "PARTIAL")])
def test_assess_verdict_follows_worst_suite(codes, verdict):
    versions = {"TLS1.2": True, "TLS1.3": True}
    assert tls_versions.assess(versions, [tls_versions._suite_row(c) for c in codes], "government")[1] == verdict


def test_assess_flags_ssl3_for_every_audience():
    for audience in ("government", "citizen"):
        findings, verdict = tls_versions.assess({"SSL3.0": True, "TLS1.2": True, "TLS1.3": True}, [], audience)
        assert [f["severity"] for f in findings if "SSL 3.0" in f["message"]] == ["high"]
        assert verdict == "DOES_NOT_MEET"


def _hello_kind(hello: bytes) -> tuple[int, int, list[int]]:
    """(legacy_version, session_id_len, offered suites) of a ClientHello record."""
    version = struct.unpack("!H", hello[9:11])[0]
    sid_len = hello[43]
    p = 44 + sid_len
    (cs_len,) = struct.unpack("!H", hello[p:p + 2])
    suites = [struct.unpack("!H", hello[i:i + 2])[0] for i in range(p + 2, p + 2 + cs_len, 2)]
    return version, sid_len, suites


def _fake_server(*, versions: set[int], prefer: list[int] | None = None, tls13: bool = False):
    """An `_exchange` stand-in: answers legacy hellos for `versions`, picking the first offered suite
    from `prefer` (or the first offered at all), and alerts everything else."""
    calls: list[int] = []

    def exchange(_host, _port, hello, _starttls, _timeout):
        version, sid_len, suites = _hello_kind(hello)
        if sid_len == 32:  # build_client_hello (TLS 1.3 probe) always sends a 32-byte session id
            calls.append(0x0304)
            if tls13:
                return 22, _tls13_server_hello()
            return 21, ALERT_HANDSHAKE_FAILURE
        calls.append(version)
        if version not in versions:
            return 21, ALERT_HANDSHAKE_FAILURE
        offered = [s for s in suites if s != 0x00FF]
        pick = next((s for s in (prefer or offered) if s in offered), None)
        if pick is None:
            return 21, ALERT_HANDSHAKE_FAILURE
        return 22, _legacy_server_hello(version, pick)

    return exchange, calls


def test_probe_versions_enumerates_suites_until_the_offer_runs_out(monkeypatch):
    small = {0xC02F: tls_versions.ALL_TLS12[0xC02F], 0xC013: tls_versions.ALL_TLS12[0xC013],
             0x009C: tls_versions.ALL_TLS12[0x009C]}
    monkeypatch.setattr(tls_versions, "ALL_TLS12", small)
    exchange, calls = _fake_server(versions={0x0303}, prefer=[0xC02F, 0xC013, 0x009C])
    monkeypatch.setattr(tls_versions, "_exchange", exchange)
    res = tls_versions.probe_versions("127.0.0.1", 443, timeout=1.0)
    assert res.versions == {"SSL3.0": False, "TLS1.0": False, "TLS1.1": False, "TLS1.2": True, "TLS1.3": False}
    assert [s["name"] for s in res.tls12_suites] == [
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
        "TLS_RSA_WITH_AES_128_GCM_SHA256"]
    # 4 legacy versions + TLS 1.3 + one round per suite; no extra round once every suite was taken
    assert calls.count(0x0303) == 1 + 3
    assert res.verdict == "DOES_NOT_MEET"
    assert any("TLS 1.3 is not offered" in f["message"] for f in res.findings)
    assert res.errors == []


def test_probe_versions_caps_suite_enumeration_at_max_rounds(monkeypatch):
    exchange, calls = _fake_server(versions={0x0303}, tls13=True)
    monkeypatch.setattr(tls_versions, "_exchange", exchange)
    res = tls_versions.probe_versions("127.0.0.1", 443, timeout=1.0)
    assert len(tls_versions.ALL_TLS12) > tls_versions.MAX_ROUNDS
    assert len(res.tls12_suites) == tls_versions.MAX_ROUNDS
    assert calls.count(0x0303) == 1 + tls_versions.MAX_ROUNDS
    assert res.versions["TLS1.3"] is True


def test_probe_versions_with_no_answer_at_all_fails_without_findings(monkeypatch):
    def exchange(*_a):
        raise TimeoutError

    monkeypatch.setattr(tls_versions, "_exchange", exchange)
    res = tls_versions.probe_versions("127.0.0.1", 443, timeout=1.0)
    assert res.verdict == "FAIL"
    assert res.findings == [] and res.tls12_suites == []
    assert res.errors == ["SSL3.0: timeout", "TLS1.0: timeout", "TLS1.1: timeout", "TLS1.2: timeout",
                          "no TLS version answered: not TLS, or filtered"]


# =========================================================================== tls_probe: ClientHello / parser


def test_client_hello_rejects_sni_that_is_not_a_hostname():
    with pytest.raises(tls_probe.ProbeError, match="invalid SNI"):
        tls_probe.build_client_hello(0x001D, "bad..example.com")
    too_long = ".".join(["a" * 63] * 4)  # 255 bytes, every label legal
    with pytest.raises(tls_probe.ProbeError, match="SNI too long"):
        tls_probe.build_client_hello(0x001D, too_long)


def test_read_record_rejects_eof_and_non_tls_bytes():
    from pqc_posture_mcp.deadline import Deadline

    with pytest.raises(tls_probe.ProbeError, match="connection closed by server"):
        tls_probe._read_record(FakeSock(b"\x16\x03"), Deadline.after(2))
    with pytest.raises(tls_probe.ProbeError, match="response is not TLS"):
        tls_probe._read_record(FakeSock(b"HTTP/1.1 400 Bad Request\r\n"), Deadline.after(2))


def _hs(body: bytes) -> bytes:
    return b"\x02" + len(body).to_bytes(3, "big") + body


def _body(*, sid: bytes = b"", tail: bytes = b"") -> bytes:
    return b"\x03\x03" + tls_probe.HRR_RANDOM + bytes([len(sid)]) + sid + tail


_SV13 = tls_probe._ext(0x002B, b"\x03\x04")


@pytest.mark.parametrize("ctype,payload,detail", [
    (22, b"\x0b\x00\x00\x00", "unexpected handshake message"),
    (22, b"\x02\x00", "malformed ServerHello"),
    (22, _hs(_body(sid=b"\x01" * 32, tail=b"\x13")), "malformed ServerHello: truncated session or cipher fields"),
    (22, _hs(_body(tail=b"\x13\x02\x00")), "ServerHello without extensions (TLS 1.2 or older)"),
    (22, _hs(_body(tail=b"\x13\x02\x00\x00\x02\x00\x2b")), "malformed ServerHello: truncated extension header"),
    (22, _hs(_body(tail=b"\x13\x02\x00\x00\x06\x00\x2b\x00\x08\x03\x04")),
     "malformed ServerHello: truncated extension data"),
    (22, _hs(_body(tail=b"\x13\x02\x00" + struct.pack("!H", 5) + tls_probe._ext(0x0033, b"\x00"))),
     "malformed key_share extension"),
    (22, _hs(_body(tail=b"\x13\x02\x00" + struct.pack("!H", 7) + tls_probe._ext(0x002B, b"\x03\x04\x00"))),
     "malformed supported_versions extension"),
])
def test_server_response_parser_names_each_malformation(ctype, payload, detail):
    ok, got, group, _cipher = tls_probe.parse_server_response(ctype, payload)
    assert (ok, got, group) == (False, detail, None)


def test_server_response_parser_skips_unrelated_extensions():
    exts = tls_probe._ext(0x0029, b"\x00\x00") + _SV13 + tls_probe._ext(0x0033, b"\x00\x18")
    ok, detail, group, cipher = tls_probe.parse_server_response(22, _tls13_server_hello(exts=exts))
    assert (ok, detail, group, cipher) == (True, "hello_retry_request", 0x0018, 0x1302)


# =========================================================================== tls_probe: _hrr_probe


def test_hrr_probe_over_postgres_reports_advertised_group(monkeypatch):
    from pqc_posture_mcp.deadline import Deadline

    sock = FakeSock(b"S" + _record(22, _tls13_server_hello(group=0x0018)))
    _use_socket(monkeypatch, tls_probe, sock)
    got = tls_probe._hrr_probe("127.0.0.1", 5432, "secp384r1", sni=None, starttls="postgres",
                               deadline=Deadline.after(2))
    assert got == (True, "hello_retry_request", "TLS_AES_256_GCM_SHA384")
    assert bytes(sock.sent).startswith(tls_probe.POSTGRES_SSLREQUEST)


def test_hrr_probe_postgres_without_tls_is_not_advertised(monkeypatch):
    from pqc_posture_mcp.deadline import Deadline

    _use_socket(monkeypatch, tls_probe, FakeSock(b"N"))
    assert tls_probe._hrr_probe("127.0.0.1", 5432, "secp384r1", sni=None, starttls="postgres",
                                deadline=Deadline.after(2)) == (False, "postgres refused SSLRequest (TLS off)", None)


@pytest.mark.parametrize("selected,expect", [(0x001D, "server picked x25519"), (0x7777, "server picked 0x7777")])
def test_hrr_probe_names_the_group_the_server_picked_instead(monkeypatch, selected, expect):
    from pqc_posture_mcp.deadline import Deadline

    _use_socket(monkeypatch, tls_probe, FakeSock(_record(22, _tls13_server_hello(group=selected))))
    advertised, detail, suite = tls_probe._hrr_probe("127.0.0.1", 443, "secp384r1", sni=None, starttls=None,
                                                     deadline=Deadline.after(2))
    assert (advertised, detail, suite) == (False, expect, "TLS_AES_256_GCM_SHA384")


def test_hrr_probe_maps_transport_failures(monkeypatch):
    from pqc_posture_mcp.deadline import Deadline

    dl = Deadline.after(2)
    _use_socket(monkeypatch, tls_probe, FakeSock(b""))
    assert tls_probe._hrr_probe("127.0.0.1", 443, "x25519", sni=None, starttls=None, deadline=dl) == (
        False, "no-tls13:connection closed by server", None)
    _use_socket(monkeypatch, tls_probe, FakeSock(then=socket.timeout()))
    assert tls_probe._hrr_probe("127.0.0.1", 443, "x25519", sni=None, starttls=None, deadline=dl) == (
        False, "timeout", None)
    _use_socket(monkeypatch, tls_probe, ConnectionRefusedError(111, "Connection refused"))
    with pytest.raises(tls_probe.ProbeError, match=r"cannot connect to 127\.0\.0\.1:443: Connection refused"):
        tls_probe._hrr_probe("127.0.0.1", 443, "x25519", sni=None, starttls=None, deadline=dl)


def test_hrr_probe_reports_parser_crash_as_malformed(monkeypatch):
    from pqc_posture_mcp.deadline import Deadline

    def boom(_ctype, _payload):
        raise IndexError("parser bug")

    _use_socket(monkeypatch, tls_probe, FakeSock(_record(22, _tls13_server_hello())))
    monkeypatch.setattr(tls_probe, "parse_server_response", boom)
    assert tls_probe._hrr_probe("127.0.0.1", 443, "x25519", sni=None, starttls=None,
                                deadline=Deadline.after(2)) == (False, "malformed ServerHello", None)


# =========================================================================== tls_probe: probe_group


@pytest.fixture
def classical_only_host(monkeypatch):
    """probe_group sees a host that can run every handshake (no 'untestable' detour)."""
    monkeypatch.setattr(tls_probe, "group_needs_openssl35", lambda _g: False)


def test_probe_group_aes256_only_offer_restricts_the_handshake(monkeypatch, classical_only_host):
    seen = {}

    def handshake(host, port, group, **kw):
        seen.update(kw)
        return HandshakeEvidence(True, group, "python-ssl", "ok", cipher="TLS_AES_256_GCM_SHA384",
                                 protocol="TLSv1.3", finished_verified=True)

    monkeypatch.setattr(tls_probe, "complete_handshake", handshake)
    res = tls_probe.probe_group("127.0.0.1", 443, "secp384r1", sni=None, starttls=None, timeout=2, suites=[0x1302])
    assert seen["ciphersuites"] == ["TLS_AES_256_GCM_SHA384"]
    assert res.accepted and res.verification == "handshake_completed"
    assert res.evidence["finished_verified"] is True and res.evidence["cipher"] == "TLS_AES_256_GCM_SHA384"
    assert res.evidence["peer_authentication"] == "not_performed"


def test_probe_group_reraises_probe_errors_and_wraps_os_errors(monkeypatch, classical_only_host):
    def probe_error(*_a, **_k):
        raise tls_probe.ProbeError("cannot connect to 127.0.0.1:443: refused")

    monkeypatch.setattr(tls_probe, "complete_handshake", probe_error)
    with pytest.raises(tls_probe.ProbeError, match="refused"):
        tls_probe.probe_group("127.0.0.1", 443, "x25519", sni=None, starttls=None, timeout=2)

    def os_error(*_a, **_k):
        raise ConnectionResetError(104, "Connection reset by peer")

    monkeypatch.setattr(tls_probe, "complete_handshake", os_error)
    with pytest.raises(tls_probe.ProbeError, match="cannot connect to 127.0.0.1:443: Connection reset by peer"):
        tls_probe.probe_group("127.0.0.1", 443, "x25519", sni=None, starttls=None, timeout=2)


def test_probe_group_connect_failed_detail_is_a_probe_error(monkeypatch, classical_only_host):
    monkeypatch.setattr(tls_probe, "complete_handshake",
                        lambda h, p, g, **k: HandshakeEvidence(False, g, "openssl-cli", "connect failed: No route"))
    with pytest.raises(tls_probe.ProbeError, match="cannot connect to 127.0.0.1:443: No route"):
        tls_probe.probe_group("127.0.0.1", 443, "x25519", sni=None, starttls=None, timeout=2)


@pytest.mark.parametrize("exc,hs_detail", [
    (TimeoutError(), "timeout"),
    (RuntimeError("stack bug"), "handshake error: RuntimeError"),
])
def test_probe_group_falls_back_to_hrr_when_handshake_fails(monkeypatch, classical_only_host, exc, hs_detail):
    def handshake(*_a, **_k):
        raise exc

    monkeypatch.setattr(tls_probe, "complete_handshake", handshake)
    monkeypatch.setattr(tls_probe, "_hrr_probe", lambda *a, **k: (True, "hello_retry_request", "TLS_AES_128_GCM_SHA256"))
    res = tls_probe.probe_group("127.0.0.1", 443, "x25519", sni=None, starttls=None, timeout=2)
    assert res.accepted is False and res.advertised is True
    assert res.verification == "advertised_unverified"
    assert res.detail == "advertised, unverified (hello_retry_request)"
    assert res.evidence == {"hrr": True, "handshake": hs_detail}
    assert res.cipher_suite == "TLS_AES_128_GCM_SHA256"


def test_probe_group_does_not_raise_when_hrr_group_is_missing(monkeypatch, classical_only_host):
    monkeypatch.setattr(tls_probe, "complete_handshake",
                        lambda *a, **k: HandshakeEvidence(False, "secp384r1", "python-ssl", "failed"))
    _use_socket(monkeypatch, tls_probe, FakeSock(_record(22, b"reply")))
    monkeypatch.setattr(tls_probe, "parse_server_response",
                        lambda *_a: (True, "hello_retry_request", None, 0x1302))
    result = tls_probe.probe_group("127.0.0.1", 443, "secp384r1", sni=None, starttls=None, timeout=1.0)
    assert result.accepted is False and result.detail == "server picked none"


@pytest.mark.parametrize("exc,detail,verification", [
    (socket.timeout(), "timeout", "timeout"),
    (ValueError("odd"), "probe error: ValueError", "rejected"),
])
def test_probe_group_hrr_failure_is_never_credited(monkeypatch, classical_only_host, exc, detail, verification):
    monkeypatch.setattr(tls_probe, "complete_handshake",
                        lambda h, p, g, **k: HandshakeEvidence(False, g, "python-ssl", "alert:handshake_failure"))

    def hrr(*_a, **_k):
        raise exc

    monkeypatch.setattr(tls_probe, "_hrr_probe", hrr)
    res = tls_probe.probe_group("127.0.0.1", 443, "x25519", sni=None, starttls=None, timeout=2)
    assert (res.accepted, res.advertised, res.detail, res.verification) == (False, False, detail, verification)


# =========================================================================== tls_probe: SNI discovery


def test_ptr_lookup_failure_yields_no_candidates(monkeypatch):
    def fail(_host):
        raise socket.herror(1, "Unknown host")

    monkeypatch.setattr(tls_probe.socket, "gethostbyaddr", fail)
    assert tls_probe._ptr_hostnames("192.0.2.10", 1.0) == []


def test_ptr_lookup_drops_duplicates_wildcards_and_ips(monkeypatch):
    monkeypatch.setattr(tls_probe.socket, "gethostbyaddr", lambda _h: (
        "Host.Example.com.", ["host.example.com", "*.example.com", "198.51.100.7", "alt.example.com"], ["192.0.2.10"]))
    assert tls_probe._ptr_hostnames("192.0.2.10", 1.0) == [
        ("host.example.com", "reverse-dns"), ("alt.example.com", "reverse-dns")]


def _der_cert(*, cn: str, sans: list[str] | None) -> bytes:
    import datetime as dt

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.UTC)
    builder = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
               .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=5))
               .not_valid_after(now + dt.timedelta(days=1)))
    if sans is not None:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), False)
    return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


class _FakeTls:
    def __init__(self, der):
        self.der = der

    def getpeercert(self, binary_form=False):
        assert binary_form
        return self.der

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return None


def _serve_cert(monkeypatch, der) -> None:
    class Ctx:
        def __init__(self, _proto):
            self.minimum_version = None
            self.check_hostname = True
            self.verify_mode = None

        def wrap_socket(self, _raw, server_hostname=None):
            assert server_hostname is None  # the default certificate is asked for without SNI
            return _FakeTls(der)

    monkeypatch.setattr(tls_probe, "ssl", _ModuleProxy(ssl, SSLContext=Ctx))
    _use_socket(monkeypatch, tls_probe, FakeSock())


@pytest.mark.parametrize("der,expect", [
    (None, []),
    (b"not a certificate", []),
    (_der_cert(cn="cn-only.example.com", sans=None), [("cn-only.example.com", "cert-cn")]),
    (_der_cert(cn="www.example.com", sans=["www.example.com", "api.example.com", "*.example.com"]),
     [("www.example.com", "cert-san"), ("api.example.com", "cert-san")]),
])
def test_default_cert_names_become_sni_candidates(monkeypatch, der, expect):
    _serve_cert(monkeypatch, der)
    assert tls_probe._cert_hostnames_without_sni("192.0.2.10", 443, 1.0) == expect


@pytest.mark.parametrize("duplicate", [True, False])
def test_invalid_extensions_do_not_supply_fallback_sni(monkeypatch, duplicate):
    from cryptography import x509

    class BadCert:
        @property
        def extensions(self):
            if duplicate:
                raise x509.DuplicateExtension("duplicate", x509.ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
            raise ValueError("invalid extension")

    _serve_cert(monkeypatch, b"mock")
    monkeypatch.setattr(x509, "load_der_x509_certificate", lambda _: BadCert())
    assert tls_probe._cert_hostnames_without_sni("192.0.2.10", 443, 1.0) == []


def test_sni_candidates_are_deduplicated_across_sources(monkeypatch):
    monkeypatch.setattr(tls_probe, "_ptr_hostnames", lambda h, t: [("www.example.com", "reverse-dns")])
    monkeypatch.setattr(tls_probe, "_cert_hostnames_without_sni",
                        lambda h, p, t: [("www.example.com", "cert-san"), ("api.example.com", "cert-san")])
    assert tls_probe._discover_sni_candidates("192.0.2.10", 443, 1.0) == [
        ("www.example.com", "reverse-dns"), ("api.example.com", "cert-san")]


# =========================================================================== tls_probe: probe_tls


def _gr(group, *, accepted=False, detail="alert:handshake_failure", verification="rejected", cipher=None,
        advertised=False):
    evidence = {"method": "python-ssl", "certificates": [{"subject": "CN=www.example.com"}],
                "cert_downgrade_notes": []} if accepted else {}
    return tls_probe.GroupResult(group, accepted, detail, cipher, advertised=advertised,
                                 verification=verification, evidence=evidence)


def test_probe_tls_stops_when_the_overall_deadline_is_already_gone(monkeypatch):
    monkeypatch.setattr(tls_probe, "Deadline", SimpleNamespace(after=lambda _s: StubDeadline(expired_seq=(True,))))
    monkeypatch.setattr(tls_probe, "probe_group", lambda *a, **k: pytest.fail("no group may be probed"))
    res = tls_probe.probe_tls("127.0.0.1", 443, timeout=1.0)
    assert res.grade == "FAIL" and res.results == []
    assert res.errors == ["probe deadline exceeded"]


def test_probe_tls_notes_classical_fallback_next_to_a_pq_group(monkeypatch):
    table = {"X25519MLKEM768": _gr("X25519MLKEM768", accepted=True, detail="ok", verification="handshake_completed",
                                   cipher="TLS_AES_256_GCM_SHA384"),
             "x25519": _gr("x25519", accepted=True, detail="ok", verification="handshake_completed",
                           cipher="TLS_AES_256_GCM_SHA384")}
    monkeypatch.setattr(tls_probe, "probe_group", lambda h, p, g, **k: table.get(g) or _gr(g))
    res = tls_probe.probe_tls("127.0.0.1", 443, timeout=1.0)
    assert res.grade == "H768" and res.accepted_groups == ["X25519MLKEM768", "x25519"]
    assert res.aes256_gcm_sha384 is True
    assert any(n.startswith("classical fallback still accepted (x25519)") for n in res.notes)
    assert res.peer_authentication == "not_performed"
    assert any("peer identity is unauthenticated" in n for n in res.notes)
    serialized = tls_probe.result_asdict(res)
    assert serialized["peer_authentication"] == "not_performed"
    assert res.certificates == [{"subject": "CN=www.example.com"}]


def test_tls_result_preserves_legacy_positional_constructor_order():
    result = tls_probe.TlsProbeResult(
        "example.invalid", 443, None, "H768", True, ["X25519MLKEM768"], [], [], True,
        [], [], 12, [], [], None, ["legacy note"], "example.invalid", True, "verified",
        False, "C", ["TLS1.2"],
    )
    assert result.pq_testable is False
    assert result.classical_grade == "C" and result.legacy_versions == ["TLS1.2"]
    assert result.peer_authentication == "not_performed"


def test_probe_tls_reports_every_failed_sni_retry(monkeypatch):
    monkeypatch.setattr(tls_probe, "probe_group", lambda h, p, g, **k: _gr(g))
    monkeypatch.setattr(tls_probe, "_legacy_versions", lambda *a, **k: [])
    monkeypatch.setattr(tls_probe, "_discover_sni_candidates", lambda h, p, t: [
        ("www.example.com", "reverse-dns"), ("api.example.com", "cert-san")])
    res = tls_probe.probe_tls("192.0.2.10", 443, timeout=1.0)
    assert res.grade == "FAIL" and res.sni is None and res.sni_auto_discovered is False
    assert len(res.errors) == 1
    assert "auto-discovered SNI retry (www.example.com (reverse-dns), api.example.com (cert-san)) also failed" \
        in res.errors[0]


def test_probe_tls_stops_sni_retries_once_the_deadline_passes(monkeypatch):
    clock = {"expired": False}
    probed: list[str] = []

    class Dl(StubDeadline):
        def expired(self):
            return clock["expired"]

    def discover(_h, _p, _t):
        clock["expired"] = True  # discovery used the rest of the budget
        return [("www.example.com", "reverse-dns")]

    monkeypatch.setattr(tls_probe, "Deadline", SimpleNamespace(after=lambda _s: Dl()))
    monkeypatch.setattr(tls_probe, "probe_group", lambda h, p, g, **k: probed.append(g) or _gr(g))
    monkeypatch.setattr(tls_probe, "_legacy_versions", lambda *a, **k: [])
    monkeypatch.setattr(tls_probe, "_discover_sni_candidates", discover)
    res = tls_probe.probe_tls("192.0.2.10", 443, timeout=1.0)
    assert res.grade == "FAIL" and res.sni_auto_discovered is False
    assert probed == tls_probe.DEFAULT_ORDER  # one pass only: no retry with the discovered name
    assert res.errors[0].startswith("all TLS 1.3 group offers were rejected (alert:handshake_failure)")


def test_probe_tls_with_explicit_sni_gives_no_discovery_hint(monkeypatch):
    monkeypatch.setattr(tls_probe, "probe_group", lambda h, p, g, **k: _gr(g))
    monkeypatch.setattr(tls_probe, "_legacy_versions", lambda *a, **k: [])
    monkeypatch.setattr(tls_probe, "_discover_sni_candidates", lambda *a: pytest.fail("explicit SNI: no discovery"))
    res = tls_probe.probe_tls("192.0.2.10", 443, sni="www.example.com", timeout=1.0)
    assert res.errors == ["all TLS 1.3 group offers were rejected (alert:handshake_failure)"]


def test_legacy_versions_lists_what_answers_and_stops_at_a_transport_error(monkeypatch):
    def try_legacy(_h, _p, code, _offer, _sni, _starttls, _t):
        if code == 0x0303:
            return 0x0303, 0xC02F, "server_hello"
        raise tls_versions._ConnectError(111, "Connection refused")

    monkeypatch.setattr(tls_versions, "_try_legacy", try_legacy)
    assert tls_probe._legacy_versions("127.0.0.1", 443, sni=None, starttls=None, timeout=1.0) == ["TLS1.2"]


# =========================================================================== ike_probe


@pytest.mark.parametrize("group", [19, 20, 21, 31])
def test_ike_init_uses_only_public_encoding(monkeypatch, group):
    from cryptography.hazmat.primitives.asymmetric import ec, x25519
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    # Expose only public_key(). An exchange or private export would fail this test.
    if group == 31:
        public = x25519.X25519PrivateKey.generate().public_key()
        expected = public.public_bytes(Encoding.Raw, PublicFormat.Raw)
        monkeypatch.setattr(x25519, "X25519PrivateKey", SimpleNamespace(generate=lambda: key))
    else:
        curve = {19: ec.SECP256R1, 20: ec.SECP384R1, 21: ec.SECP521R1}[group]()
        public = ec.generate_private_key(curve).public_key()
        expected = public.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)[1:]
        monkeypatch.setattr(ec, "generate_private_key", lambda _: key)
    key = SimpleNamespace(public_key=lambda: public)
    assert ike_probe.ke_public(group) == expected


def test_ke_public_sizes_and_unsupported_group():
    assert len(ike_probe.ke_public(31)) == 32  # Curve25519: raw 32-byte public key
    assert len(ike_probe.ke_public(21)) == 132  # ECP-521: x || y, 66 bytes each
    with pytest.raises(ike_probe.IkeProbeError, match="group 2 not supported"):
        ike_probe.ke_public(2)


def _sa(transforms: bytes, ntrans: int, *, plen: int | None = None, spi: bytes = b"") -> bytes:
    body = spi + transforms
    return struct.pack("!BBHBBBB", 0, 0, plen if plen is not None else 8 + len(body), 1, 1, len(spi), ntrans) + body


def _raw_transform(ttype: int, tid: int, attrs: bytes = b"") -> bytes:
    return struct.pack("!BBHBBH", 0, 0, 8 + len(attrs), ttype, 0, tid) + attrs


@pytest.mark.parametrize("data,msg", [
    (b"\x00" * 7, "short proposal"),
    (_sa(_raw_transform(1, 20), 1, plen=200), "proposal length"),
    (_sa(b"", 65), "too many transforms"),
    (_sa(_raw_transform(1, 20), 2), "truncated transform"),
    (_sa(_raw_transform(1, 20, struct.pack("!HH", 0x0001, 40)), 1), "attribute length"),
])
def test_sa_parser_rejects_malformed_proposals(data, msg):
    with pytest.raises(ike_probe.IkeProbeError, match=msg):
        ike_probe._parse_sa(data)


def test_sa_parser_reads_tlv_attributes_and_caps_attribute_count():
    tlv = struct.pack("!HH", 0x0001, 2) + b"\xab\xcd"  # TLV attribute (AF bit clear) that is not a key length
    first = _raw_transform(1, 12, tlv + struct.pack("!HH", ike_probe.ATTR_KEY_LENGTH, 256))
    # 16 attributes are read; a 17th key-length attribute is past the cap and ignored
    many = struct.pack("!HH", ike_probe.ATTR_KEY_LENGTH, 192) + struct.pack("!HH", 0x8001, 0) * 15 \
        + struct.pack("!HH", ike_probe.ATTR_KEY_LENGTH, 128)
    second = _raw_transform(2, 7, many)
    out = ike_probe._parse_sa(_sa(first + second, 2, spi=b"\x01\x02\x03\x04"))
    assert out == {1: [(12, 256)], 2: [(7, 192)]}


SPI_I = b"\x01" * 8


def _ike(parts: list[tuple[int, bytes]], *, spi_i: bytes = SPI_I, spi_r: bytes = b"\x22" * 8,
         ver: int = 0x20, exch: int = 34, flags: int = 0x20, length: int | None = None) -> bytes:
    body = b""
    for i, (_, data) in enumerate(parts):
        nxt = parts[i + 1][0] if i + 1 < len(parts) else 0
        body += ike_probe._payload(nxt, data)
    first = parts[0][0] if parts else 0
    return spi_i + spi_r + struct.pack("!BBBBII", first, ver, exch, flags, 0, length or 28 + len(body)) + body


def _notify(code: int, data: bytes = b"") -> tuple[int, bytes]:
    return ike_probe.PL_NOTIFY, struct.pack("!BBH", 0, 0, code) + data


def _accept(*, encr=(ike_probe.ENCR_AES_GCM_16, 256), prf=ike_probe.PRF_SHA2_384, integ=None, ke=20,
            addke=None, ke_payload=None, extra=(), nonce=True) -> list[tuple[int, bytes]]:
    t: list[tuple[int, int, int | None]] = [(ike_probe.T_ENCR, *encr), (ike_probe.T_PRF, prf, None)]
    if integ is not None:
        t.append((ike_probe.T_INTEG, integ, None))
    t.append((ike_probe.T_KE, ke, None))
    if addke is not None:
        t.append((ike_probe.T_ADDKE1, addke, None))
    t += list(extra)
    parts = [(ike_probe.PL_SA, ike_probe._proposal(1, True, t)),
             (ike_probe.PL_KE, struct.pack("!HH", ke_payload or ke, 0) + b"\x04" * 96)]
    if nonce:
        parts.append((ike_probe.PL_NONCE, b"\x05" * 32))
    return parts


@pytest.mark.parametrize("data,msg", [
    (b"\x00" * 20, "short IKE reply"),
    (_ike([], spi_i=b"\x09" * 8), "SPI does not match"),
    (_ike([], ver=0x10), r"not IKEv2 \(version byte 0x10\)"),
    (_ike([], exch=37), "unexpected exchange type 37"),
    (SPI_I + b"\x22" * 8 + struct.pack("!BBBBII", 40, 0x20, 34, 0x20, 0, 40) + struct.pack("!BBH", 0, 0, 2)
     + b"\x00" * 8, "malformed payload length"),
])
def test_ike_reply_parser_rejects_bad_headers(data, msg):
    with pytest.raises(ike_probe.IkeProbeError, match=msg):
        ike_probe.parse_reply(data, SPI_I)


def test_ike_reply_parser_skips_unknown_payloads_and_hexes_binary_vendor_ids():
    parts = [(38, b"\x04" + b"\x00" * 20),  # CERTREQ: not used by the probe
             (ike_probe.PL_VID, b"\x9a\xbc" * 8),
             (ike_probe.PL_VID, b"strongSwan"),
             _notify(ike_probe.N_FRAGMENTATION_SUPPORTED)]
    rep = ike_probe.parse_reply(_ike(parts), SPI_I)
    assert rep.vendor_ids == ["9abc" * 8, "strongSwan"]
    assert rep.notifies == [(ike_probe.N_FRAGMENTATION_SUPPORTED, b"")]
    assert rep.is_response and rep.spi_r == b"\x22" * 8


def test_ike_reply_parser_turns_struct_errors_into_probe_errors(monkeypatch):
    def broken(_data, _spi):
        raise struct.error("unpack requires a buffer of 4 bytes")

    monkeypatch.setattr(ike_probe, "_parse_reply", broken)
    with pytest.raises(ike_probe.IkeProbeError, match=r"malformed IKE reply \(error\)") as info:
        ike_probe.parse_reply(b"", SPI_I)
    assert info.value.__cause__ is None and info.value.__suppress_context__


class FakeUdp:
    def __init__(self, replies):
        self.replies = list(replies)
        self.sent: list[bytes] = []
        self.dest = None

    def connect(self, dest):
        self.dest = dest

    def settimeout(self, _t):
        return None

    def send(self, data):
        self.sent.append(data)

    def recv(self, _n):
        item = self.replies.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item


def test_ike_exchange_natt_adds_and_strips_the_non_esp_marker():
    sock = FakeUdp([ike_probe.NON_ESP_MARKER + b"reply"])
    assert ike_probe._exchange(sock, ("192.0.2.1", 4500), b"pkt", True, 1.0) == b"reply"
    assert sock.sent == [ike_probe.NON_ESP_MARKER + b"pkt"]


def test_ike_exchange_natt_rejects_a_reply_without_the_marker():
    with pytest.raises(ike_probe.IkeProbeError, match="non-ESP marker"):
        ike_probe._exchange(FakeUdp([b"\x01\x02\x03\x04reply"]), ("192.0.2.1", 4500), b"pkt", True, 1.0)


def test_ike_exchange_retransmits_once_then_gives_up():
    sock = FakeUdp([socket.timeout(), TimeoutError()])
    assert ike_probe._exchange(sock, ("192.0.2.1", 500), b"pkt", False, 1.0) is None
    assert sock.sent == [b"pkt", b"pkt"]


def _gateway(monkeypatch, answer):
    """Replace the UDP exchange: `answer(spi_i, request)` returns the gateway's reply bytes (or None)."""
    sent: list[bytes] = []

    def exchange(_sock, _dest, pkt, _natt, _timeout):
        sent.append(pkt)
        return answer(pkt[:8], pkt)

    monkeypatch.setattr(ike_probe, "_exchange", exchange)
    return sent


@pytest.mark.parametrize("parts,detail", [
    ([_notify(ike_probe.N_INVALID_KE_PAYLOAD, struct.pack("!H", 14))],
     "wants group 14 (MODP-2048), which the probe does not offer"),
    ([_notify(ike_probe.N_INVALID_KE_PAYLOAD, b"")], "wants group None (unknown), which the probe does not offer"),
    ([_notify(24)], "error notify AUTHENTICATION_FAILED"),
    ([_notify(ike_probe.N_FRAGMENTATION_SUPPORTED)], "answer without an SA"),
])
def test_ike_round_refusals_say_why(monkeypatch, parts, detail):
    _gateway(monkeypatch, lambda spi, _req: _ike(parts, spi_i=spi))
    outcome, rep, got = ike_probe._one_round(None, None, False, 37, 1.0, [ike_probe.MAX_SEND])
    assert (outcome, got) == ("refused", detail)
    assert rep is not None


def test_ike_round_with_no_budget_sends_nothing(monkeypatch):
    sent = _gateway(monkeypatch, lambda spi, _req: pytest.fail("budget is used up"))
    assert ike_probe._one_round(None, None, False, 37, 1.0, [0]) == ("refused", None, "send budget used up")
    assert sent == []


def _reply(**kw) -> ike_probe.IkeReply:
    rep = ike_probe.parse_reply(_ike(_accept(**{k: v for k, v in kw.items() if k != "chosen"})), SPI_I)
    if "chosen" in kw:
        rep.chosen = kw["chosen"]
    return rep


@pytest.mark.parametrize("label,rep,msg", [
    ("two encryption transforms",
     _reply(chosen={1: [(20, 256), (12, 256)], 2: [(6, None)], 4: [(20, None)]}), "chose 2 transforms of type 1"),
    ("AES-CBC-128", _reply(encr=(ike_probe.ENCR_AES_CBC, 128), integ=ike_probe.AUTH_SHA2_384_192),
     "encryption transform that was not offered"),
    ("PRF-HMAC-SHA1", _reply(prf=2), "PRF that was not offered"),
    ("GCM plus integrity", _reply(integ=ike_probe.AUTH_SHA2_384_192), "paired AES-GCM with an integrity transform"),
    ("CBC without integrity", _reply(encr=(ike_probe.ENCR_AES_CBC, 256)), "integrity transform that was not offered"),
    ("KE payload for another group", _reply(ke_payload=19), "KE payload does not match the offered group"),
    ("extended sequence numbers", _reply(extra=[(5, 0, None)]), "transform type that was not offered"),
])
def test_ike_accept_validation_catches_answers_that_were_never_offered(label, rep, msg):
    assert msg in (ike_probe._validate_accept(rep, None, 20) or ""), label


def test_ike_accept_validation_passes_cbc_with_offered_integrity():
    rep = _reply(encr=(ike_probe.ENCR_AES_CBC, 256), integ=ike_probe.AUTH_SHA2_512_256, addke=36)
    assert ike_probe._validate_accept(rep, 36, 20) is None


def test_ike_gateway_that_drops_addke_is_noted_and_graded_classical(monkeypatch):
    sent = _gateway(monkeypatch, lambda spi, _req: _ike(_accept(), spi_i=spi))
    res = ike_probe.probe_ike("127.0.0.1", 500, timeout=0.5)
    assert res.grade == "C" and res.classical_group == "ECP-384"
    assert res.mlkem_accepted == [] and res.mlkem_refused == []
    assert sum("without ADDKE1; RFC 9370 says it must not" in n for n in res.notes) == 3
    assert [r["outcome"] for r in res.rounds] == ["accepted"] * 4
    assert res.encryption == "AES-GCM-16-256" and res.prf == "PRF-HMAC-SHA2-384"
    assert len(sent) == 4 and res.errors == []


@pytest.mark.parametrize("outcome,error", [
    ("invalid", "invalid IKE answer, not graded: reply is broken"),
    ("timeout", "no IKE answer on UDP 500 to the classical offer"),
    ("refused", "classical offer refused: NO_PROPOSAL_CHOSEN"),
])
def test_ike_classical_round_outcomes_become_errors(monkeypatch, outcome, error):
    script = [("refused", None, "NO_PROPOSAL_CHOSEN")] * 3 + [
        (outcome, None, {"invalid": "reply is broken", "timeout": "no answer", "refused": "NO_PROPOSAL_CHOSEN"}[outcome])]
    monkeypatch.setattr(ike_probe, "_one_round", lambda *a, **k: script.pop(0))
    res = ike_probe.probe_ike("127.0.0.1", 500, timeout=0.5)
    assert res.grade == "FAIL"
    assert res.mlkem_refused == ["ML-KEM-1024", "ML-KEM-768", "ML-KEM-512"]
    assert res.errors == [error]
    assert any(n.startswith("FAIL means the check did not finish") for n in res.notes)


def test_ike_summary_tolerates_an_accept_without_ke_or_encryption(monkeypatch):
    bare = ike_probe.IkeReply(spi_r=b"\x22" * 8, is_response=True, chosen={ike_probe.T_ADDKE1: [(37, None)]})
    monkeypatch.setattr(ike_probe, "_one_round", lambda *a, **k: ("accepted", bare, ""))
    res = ike_probe.probe_ike("127.0.0.1", 500, timeout=0.5)
    assert res.grade == "H1024" and res.mlkem_accepted == ["ML-KEM-1024"]
    assert (res.classical_group, res.encryption, res.prf) == (None, None, None)


def test_ike_notes_flag_short_keys_non_p384_groups_and_missing_intermediate():
    res = ike_probe.IkeProbeResult(port=500, mlkem_accepted=["ML-KEM-512"], classical_group="ECP-256",
                                   encryption="AES-CBC-128")
    res.grade = ike_probe.grade(res)
    notes = ike_probe.notes_for(res)
    assert res.measurement_scope == "ike_sa_init_offer_selection"
    assert res.peer_authenticated is False
    assert res.ike_intermediate_completed is False
    assert res.child_sa_negotiated is False and res.tunnel_established is False
    assert any("peer is unauthenticated" in note for note in notes)
    assert res.grade == "C"
    assert "IKE encryption AES-CBC-128 is short of AES-256 (CNSA 2.0)." in notes
    assert any(n.startswith("ML-KEM-512 accepted but graded C") for n in notes)
    assert any(n.startswith("Classical group ECP-256") for n in notes)
    assert any(n.startswith("ADDKE accepted but INTERMEDIATE_EXCHANGE_SUPPORTED not echoed") for n in notes)


# =========================================================================== ssh_probe: low-level parsing


def test_ssh_socket_readers_fail_closed():
    from pqc_posture_mcp.deadline import Deadline

    dl = Deadline.after(2)
    with pytest.raises(ssh_probe.SshProbeError, match="connection closed before KEXINIT"):
        ssh_probe._recv_exact(FakeSock(b"\x00\x00"), 4, dl)
    with pytest.raises(ssh_probe.SshProbeError, match="connection closed during banner"):
        ssh_probe._read_line(FakeSock(b"SSH-2.0-cut"), dl)
    with pytest.raises(ssh_probe.SshProbeError, match="banner line too long"):
        ssh_probe._read_line(FakeSock(b"A" * 300), dl)


def _kexinit_payload(kex: list[str], **lists: list[str]) -> bytes:
    payload = bytes([20]) + b"\x00" * 16
    for name in ("kex", "hostkeys", "enc", "enc2", "mac", "mac2", "comp", "comp2", "lang", "lang2"):
        raw = ",".join(kex if name == "kex" else lists.get(name, [])).encode()
        payload += struct.pack("!I", len(raw)) + raw
    return payload + b"\x00" + b"\x00" * 4


@pytest.mark.parametrize("payload,msg", [
    (b"", "not SSH_MSG_KEXINIT"),
    (bytes([21]) + b"\x00" * 40, "not SSH_MSG_KEXINIT"),
    (_kexinit_payload(["curve25519-sha256"])[:40], "truncated KEXINIT"),  # cut at a list boundary
    (bytes([20]) + b"\x00" * 16 + struct.pack("!I", 40_000), "implausible KEXINIT name-list"),
    (bytes([20]) + b"\x00" * 16 + struct.pack("!I", 64) + b"curve25519-sha256", "truncated KEXINIT name-list"),
])
def test_kexinit_parser_rejects_truncated_and_oversized_lists(payload, msg):
    with pytest.raises(ssh_probe.SshProbeError, match=msg):
        ssh_probe.parse_kexinit(payload)


def test_kexinit_kex_names_is_empty_for_other_packets():
    assert ssh_probe.kexinit_kex_names(bytes([21])) == []
    assert ssh_probe.kexinit_kex_names(_kexinit_payload(["mlkem768x25519-sha256", "curve25519-sha256"])) == [
        "mlkem768x25519-sha256", "curve25519-sha256"]


def test_negotiated_name_follows_client_order_and_skips_extensions_and_disallowed():
    client = ["ext-info-c", "bad name!", "sntrup761x25519-sha512", "mlkem768x25519-sha256", "curve25519-sha256"]
    server = ["curve25519-sha256", "mlkem768x25519-sha256", "kex-strict-s-v00@openssh.com"]
    assert ssh_probe.negotiated_from_kexinits(client, server) == "mlkem768x25519-sha256"
    assert ssh_probe.negotiated_from_kexinits(client, server, ["curve25519-sha256"]) == "curve25519-sha256"
    assert ssh_probe.negotiated_from_kexinits(client, server, ["mlkem1024-sha384"]) is None
    assert ssh_probe.negotiated_from_kexinits(["ext-info-c"], ["ext-info-c"]) is None


def test_ssh_ident_and_binary_packet_framing_edges():
    assert ssh_probe._ssh_ident(bytearray(b"SSH-2.0-partial")) == (None, 0)  # wait for more
    assert ssh_probe._ssh_ident(bytearray(b"x" * 256)) == (None, -1)  # no newline in 255 bytes: not SSH
    assert ssh_probe._ssh_ident(bytearray(b"Welcome\r\nSSH-2.0-x\r\n")) == (b"", 9)  # pre-banner line
    assert ssh_probe._ssh_bin_packet(bytearray(struct.pack("!I", 0) + b"\x04")) == (None, -1)
    assert ssh_probe._ssh_bin_packet(bytearray(struct.pack("!I", 300_000) + b"\x04")) == (None, -1)
    assert ssh_probe._ssh_bin_packet(bytearray(struct.pack("!I", 16) + b"\x04abc")) == (None, 0)  # incomplete
    assert ssh_probe._ssh_bin_packet(bytearray(struct.pack("!I", 8) + b"\x02" + b"\x00" * 7)) == (None, -1)
    assert ssh_probe._ssh_bin_packet(bytearray(struct.pack("!I", 8) + b"\x08" + b"\x00" * 7)) == (None, -1)


def _pkt(payload: bytes) -> bytes:
    pad = 8 - ((len(payload) + 5) % 8)
    if pad < 4:
        pad += 8
    body = bytes([pad]) + payload + b"\x00" * pad
    return struct.pack("!I", len(body)) + body


def test_wireproof_waits_for_banner_and_skips_pre_banner_lines():
    proof = ssh_probe.WireProof(["mlkem768x25519-sha256"])
    proof.feed_server(b"")  # nothing happens on empty input
    proof.feed_server(b"Hello from the server\r\nSSH-2.0-Fake")  # banner not finished yet
    assert proof.server_kex is None and not proof.broken
    proof.feed_server(b"_1.0\r\n" + kexinit_packet(["mlkem768x25519-sha256"], ["ssh-ed25519"], ["aes256-ctr"]))
    assert proof.server_kex == ["mlkem768x25519-sha256"]


def test_wireproof_marks_illegal_framing_as_broken_and_stops_parsing():
    banner = ssh_probe.WireProof(["mlkem768x25519-sha256"])
    banner.feed_client(b"z" * 300)
    assert banner.broken
    banner.feed_client(b"SSH-2.0-late\r\n")  # broken proofs ignore further input
    assert banner.client_kex is None and not banner.complete

    packet = ssh_probe.WireProof(["mlkem768x25519-sha256"])
    packet.feed_server(b"SSH-2.0-x\r\n" + struct.pack("!I", 0) + b"\x00")
    assert packet.broken and not packet.complete


def test_wireproof_ignores_empty_payloads_and_data_after_newkeys():
    proof = ssh_probe.WireProof(["mlkem768x25519-sha256"])
    empty = struct.pack("!I", 5) + b"\x04" + b"\x00" * 4  # padding only, zero-length payload
    proof.feed_server(b"SSH-2.0-x\r\n" + empty + kexinit_packet(["mlkem768x25519-sha256"], ["ssh-ed25519"], ["a"]))
    assert proof.server_kex == ["mlkem768x25519-sha256"]
    proof.feed_server(_pkt(bytes([31]) + b"reply") + _pkt(bytes([21])))
    assert proof.server_kex_reply
    proof.feed_server(kexinit_packet(["curve25519-sha256"], ["ssh-ed25519"], ["a"]))  # ciphertext after NEWKEYS
    assert proof.server_kex == ["mlkem768x25519-sha256"]


# =========================================================================== ssh_probe: negotiation helpers


def _fake_run(monkeypatch, result):
    def run(argv, **_kw):
        assert argv[1:] == ["-Q", "kex"]
        if isinstance(result, BaseException):
            raise result
        return result

    monkeypatch.setattr(ssh_probe, "subprocess", _ModuleProxy(subprocess, run=run))


@pytest.mark.parametrize("result,expect", [
    (OSError(2, "No such file"), None),
    (subprocess.TimeoutExpired("ssh", 2), None),
    (SimpleNamespace(returncode=255, stdout="unknown option -- Q\n"), None),
    (SimpleNamespace(returncode=0, stdout="\n\n"), None),
    (SimpleNamespace(returncode=0, stdout="curve25519-sha256\n mlkem768x25519-sha256 \n"),
     {"curve25519-sha256", "mlkem768x25519-sha256"}),
])
def test_ssh_supported_kex_is_unknown_unless_ssh_lists_names(monkeypatch, result, expect):
    _fake_run(monkeypatch, result)
    assert ssh_probe._ssh_supported_kex("ssh") == expect


class _OptSock:
    """getsockopt stand-in: SO_PEERCRED (3 args) answers `cred`, SO_PEERPIDFD (2 args) answers `pidfd`."""

    def __init__(self, cred=None, pidfd=None):
        self.cred = cred
        self.pidfd = pidfd

    def getsockopt(self, _level, _opt, *size):
        value = self.cred if size else self.pidfd
        if isinstance(value, BaseException):
            raise value
        return value


def test_peer_cred_and_pidfd_fail_safe():
    assert ssh_probe._peer_cred(_OptSock(cred=OSError(92, "Protocol not available"))) == (None, None)
    assert ssh_probe._peer_cred(_OptSock(cred=b"\x00\x01")) == (None, None)  # short struct
    assert ssh_probe._peer_cred(_OptSock(cred=struct.pack("3i", 0, 1000, 1000))) == (None, 1000)
    assert ssh_probe._peer_pid(_OptSock(cred=struct.pack("3i", 4321, 1000, 1000))) == 4321
    assert ssh_probe._peer_pidfd(_OptSock(pidfd=OSError(92, "Protocol not available"))) is None
    assert ssh_probe._peer_pidfd(_OptSock(pidfd=0)) is None
    assert ssh_probe._peer_pidfd(_OptSock(pidfd=b"\x07")) is None
    assert ssh_probe._peer_pidfd(_OptSock(pidfd=7)) == 7


@pytest.mark.parametrize("text,expect", [
    (OSError(9, "Bad file descriptor"), None),
    ("pos:\t0\nflags:\t02\n", None),
    ("pos:\t0\nPid:\tnot-a-number\n", None),
    ("pos:\t0\nPid:\t4321\nNSpid:\t4321\n", 4321),
])
def test_pid_from_pidfd_reads_the_pid_line_only(monkeypatch, text, expect):
    class FakePath:
        def __init__(self, path):
            assert str(path).endswith("/fdinfo/77")

        def read_text(self):
            if isinstance(text, BaseException):
                raise text
            return text

    monkeypatch.setattr(ssh_probe, "Path", FakePath)
    assert ssh_probe._pid_from_pidfd(77) == expect


def test_peer_is_ssh_child_rejects_other_users_and_unknown_pids(monkeypatch):
    monkeypatch.setattr(ssh_probe.os, "getuid", lambda: 1000, raising=False)
    cred = struct.pack("3i", 4321, 1000, 1000)
    other_user = _OptSock(cred=struct.pack("3i", 4321, 0, 0), pidfd=OSError(92, "n/a"))
    assert ssh_probe._peer_is_ssh_child(other_user, 4321) is False
    no_pid = _OptSock(cred=struct.pack("3i", 0, 1000, 1000), pidfd=OSError(92, "n/a"))
    assert ssh_probe._peer_is_ssh_child(no_pid, 4321) is False
    monkeypatch.setattr(ssh_probe, "_pid_from_pidfd", lambda fd: None)  # pidfd unreadable: keep SO_PEERCRED pid
    unused_fd = 2 ** 30  # far above any open descriptor: closing it fails, and the failure is swallowed
    assert ssh_probe._peer_is_ssh_child(_OptSock(cred=cred, pidfd=unused_fd), 4321) is True


def test_peer_is_ssh_child_prefers_the_pidfd_pid_and_closes_it(monkeypatch):
    monkeypatch.setattr(ssh_probe.os, "getuid", lambda: 1000, raising=False)
    fd = os.open(os.devnull, os.O_RDONLY)
    monkeypatch.setattr(ssh_probe, "_pid_from_pidfd", lambda _fd: 99)
    try:
        assert ssh_probe._peer_is_ssh_child(_OptSock(cred=struct.pack("3i", 4321, 1000, 1000), pidfd=fd), 99) is True
        with pytest.raises(OSError):
            os.fstat(fd)  # the pidfd was closed by the check
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)


def test_is_descendant_is_false_when_the_process_table_cannot_be_read():
    assert ssh_probe._is_descendant(4_194_305, 1) is False  # above Linux pid_max; no /proc elsewhere


def test_negotiate_timeout_ignores_bad_env_and_never_returns_zero(monkeypatch):
    monkeypatch.setenv("PQC_SSH_NEGOTIATE_TIMEOUT", "soon")
    assert ssh_probe._negotiate_subprocess_timeout(StubDeadline(remaining=100.0)) == ssh_probe._DEFAULT_NEGOTIATE_TIMEOUT
    assert 0 < ssh_probe._negotiate_subprocess_timeout(StubDeadline(remaining=0.0)) <= 0.5


def _which(monkeypatch, path):
    monkeypatch.setattr(ssh_probe, "shutil", _ModuleProxy(shutil, which=lambda name: path if name == "ssh" else None))


@pytest.fixture
def negotiate_env(monkeypatch):
    monkeypatch.setenv("PQC_SSH_NEGOTIATE", "1")
    monkeypatch.setattr(ssh_probe, "_ssh_negotiate_supported", lambda: True)
    _which(monkeypatch, "/usr/bin/ssh")
    return monkeypatch


PQ_KEX = ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256"]


def test_try_negotiate_without_ssh_or_time_stays_unverified(negotiate_env):
    _which(negotiate_env, None)
    assert ssh_probe._try_negotiate("127.0.0.1", 22, PQ_KEX, StubDeadline()) == (None, "advertised_unverified")
    _which(negotiate_env, "/usr/bin/ssh")
    assert ssh_probe._try_negotiate("127.0.0.1", 22, PQ_KEX, StubDeadline(remaining=0.1)) == (
        None, "advertised_unverified")


def test_try_negotiate_reports_offered_only_when_no_name_completes(negotiate_env):
    tried = []

    def one(_ssh, _h, _p, name, _t):
        tried.append(name)
        return (None, "offered_only") if name == "mlkem768x25519-sha256" else (None, "advertised_unverified")

    negotiate_env.setattr(ssh_probe, "_ssh_supported_kex", lambda _s: None)  # unknown: try every advertised PQ name
    negotiate_env.setattr(ssh_probe, "_negotiate_one", one)
    assert ssh_probe._try_negotiate("127.0.0.1", 22, PQ_KEX, StubDeadline()) == (None, "offered_only")
    assert tried == ["mlkem768x25519-sha256", "sntrup761x25519-sha512"]


def test_try_negotiate_returns_the_first_completed_name(negotiate_env):
    negotiate_env.setattr(ssh_probe, "_ssh_supported_kex", lambda _s: set(PQ_KEX))
    negotiate_env.setattr(ssh_probe, "_negotiate_one", lambda _s, _h, _p, name, _t: (
        (name, "negotiated") if name.startswith("sntrup") else (None, "advertised_unverified")))
    assert ssh_probe._try_negotiate("127.0.0.1", 22, PQ_KEX, StubDeadline()) == (
        "sntrup761x25519-sha512", "negotiated")


def test_try_negotiate_stops_when_the_deadline_passes_mid_list(negotiate_env):
    tried = []
    negotiate_env.setattr(ssh_probe, "_ssh_supported_kex", lambda _s: set(PQ_KEX))
    negotiate_env.setattr(ssh_probe, "_negotiate_one",
                          lambda _s, _h, _p, name, _t: tried.append(name) or (None, "advertised_unverified"))
    # expired(): line check False, first name False, second name True
    dl = StubDeadline(expired_seq=(False, False, True))
    assert ssh_probe._try_negotiate("127.0.0.1", 22, PQ_KEX, dl) == (None, "advertised_unverified")
    assert tried == ["mlkem768x25519-sha256"]


# =========================================================================== ssh_probe: relay


class _RecvFails(socket.socket):
    def recv(self, *_a):
        raise ConnectionResetError(104, "Connection reset by peer")


class _SendFails(socket.socket):
    def sendall(self, *_a):
        raise BrokenPipeError(32, "Broken pipe")


def _wrap(sock: socket.socket, cls):
    return cls(sock.family, sock.type, sock.proto, fileno=sock.detach())


def _pending(sock: socket.socket) -> bytes:
    sock.setblocking(False)
    try:
        return sock.recv(65536)
    except (BlockingIOError, InterruptedError):
        return b""


def test_relay_with_no_time_left_forwards_nothing():
    c_relay, c_ssh = socket.socketpair()
    b_relay, b_srv = socket.socketpair()
    with c_relay, c_ssh, b_relay, b_srv:
        c_ssh.sendall(b"SSH-2.0-client\r\n")
        proof = ssh_probe.WireProof(["mlkem768x25519-sha256"])
        ssh_probe._relay_until(c_relay, b_relay, proof, 0)
        assert _pending(b_srv) == b""
        assert proof.client_kex is None and not proof.complete


def test_relay_forwards_then_ends_when_both_sides_hang_up():
    c_relay, c_ssh = socket.socketpair()
    b_relay, b_srv = socket.socketpair()
    with c_relay, c_ssh, b_relay, b_srv:
        c_ssh.sendall(b"SSH-2.0-client\r\n")
        c_ssh.shutdown(socket.SHUT_WR)
        b_srv.shutdown(socket.SHUT_WR)
        proof = ssh_probe.WireProof(["mlkem768x25519-sha256"])
        ssh_probe._relay_until(c_relay, b_relay, proof, 30.0)  # returns on EOF, not on the timeout
        b_srv.settimeout(5)
        assert b_srv.recv(64) == b"SSH-2.0-client\r\n"
        assert not proof.complete and not proof.broken

def test_relay_stops_when_a_side_cannot_be_read():
    c_relay, c_ssh = socket.socketpair()
    b_relay, b_srv = socket.socketpair()
    c_relay = _wrap(c_relay, _RecvFails)
    with c_relay, c_ssh, b_relay, b_srv:
        c_ssh.sendall(b"SSH-2.0-client\r\n")
        proof = ssh_probe.WireProof(["mlkem768x25519-sha256"])
        ssh_probe._relay_until(c_relay, b_relay, proof, 5.0)
        assert _pending(b_srv) == b""
        assert not proof.complete


def test_relay_stops_when_forwarding_fails_but_keeps_what_it_parsed():
    c_relay, c_ssh = socket.socketpair()
    b_relay, b_srv = socket.socketpair()
    b_relay = _wrap(b_relay, _SendFails)
    with c_relay, c_ssh, b_relay, b_srv:
        c_ssh.sendall(b"SSH-2.0-client\r\n" + kexinit_packet(["mlkem768x25519-sha256"], ["ssh-ed25519"], ["a"]))
        proof = ssh_probe.WireProof(["mlkem768x25519-sha256"])
        ssh_probe._relay_until(c_relay, b_relay, proof, 5.0)
        assert proof.client_kex == ["mlkem768x25519-sha256"]
        assert not proof.complete


# =========================================================================== ssh_probe: _negotiate_one

needs_unix = pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="the ssh relay listens on a unix socket")

KEX = "mlkem768x25519-sha256"


def _ssh_backend(*, kex_reply: bool):
    """A 127.0.0.1 SSH server: banner + KEXINIT (+ a KEX reply and NEWKEYS when kex_reply)."""
    srv = socket.create_server(("127.0.0.1", 0))

    def run():
        try:
            conn, _ = srv.accept()
        except OSError:
            return
        with conn:
            conn.settimeout(10)
            data = b"SSH-2.0-FakeBackend\r\n" + kexinit_packet([KEX, "curve25519-sha256"], ["ssh-ed25519"], ["a"])
            if kex_reply:
                data += _pkt(bytes([31]) + b"host-key-and-signature") + _pkt(bytes([21]))
            try:
                conn.sendall(data)
                while conn.recv(65536):
                    pass
            except OSError:
                return

    threading.Thread(target=run, daemon=True).start()
    return srv, srv.getsockname()[1]


def _ssh_client(path: str, *, attempts: int, send_newkeys: bool) -> None:
    """Play OpenSSH on the relay's unix socket. Rejected connections are closed by the relay."""
    for attempt in range(attempts):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(10)
        try:
            s.connect(path)
            if attempt < attempts - 1:
                s.recv(1)  # the relay closes a rejected peer
                continue
            s.sendall(b"SSH-2.0-OpenSSH_fake\r\n" + kexinit_packet([KEX], ["ssh-ed25519"], ["a"])
                      + _pkt(bytes([30]) + b"client-share"))
            seen = ssh_probe.WireProof([KEX])
            while not seen.server_kex_reply:
                chunk = s.recv(65536)
                if not chunk:
                    return
                seen.feed_server(chunk)
            if send_newkeys:
                s.sendall(_pkt(bytes([21])))
            while s.recv(65536):
                pass
        except OSError:
            return
        finally:
            s.close()


class _FakeSshProc:
    """subprocess.Popen stand-in for ssh: runs `client(path)` in a thread; poll/wait are scripted."""

    instances: list[_FakeSshProc] = []

    def __init__(self, argv, *, client=None, polls=(None,), wait_raises=()):
        proxy = next(a.split("=", 1)[1] for a in argv if a.startswith("ProxyCommand="))
        self.argv = argv
        self.path = shlex.split(proxy)[-1]
        self.pid = os.getpid()
        self.killed = False
        self._polls = list(polls)
        self._wait_raises = list(wait_raises)
        self.thread = None
        if client is not None:
            self.thread = threading.Thread(target=client, args=(self.path,), daemon=True)
            self.thread.start()
        _FakeSshProc.instances.append(self)

    def poll(self):
        if self.killed:
            return -9
        return self._polls.pop(0) if len(self._polls) > 1 else self._polls[0]

    def kill(self):
        self.killed = True

    def wait(self, timeout=None):
        if self._wait_raises and self._wait_raises.pop(0):
            raise subprocess.TimeoutExpired("ssh", timeout)
        return 0


def _install_ssh(monkeypatch, **proc_kw):
    _FakeSshProc.instances = []
    monkeypatch.setattr(ssh_probe, "subprocess", _ModuleProxy(
        subprocess, Popen=lambda argv, **_kw: _FakeSshProc(argv, **proc_kw)))


def _peer_checks(monkeypatch, answers):
    seen = []

    def check(_sock, pid):
        seen.append(pid)
        return answers.pop(0) if len(answers) > 1 else answers[0]

    monkeypatch.setattr(ssh_probe, "_peer_is_ssh_child", check)
    return seen


class _CloseFails(socket.socket):
    """A socket whose close() fails after closing; accepted connections behave the same."""

    def accept(self):
        conn, addr = super().accept()
        return _wrap(conn, _CloseFails), addr

    def close(self):
        super().close()
        raise OSError(9, "Bad file descriptor")


@needs_unix
def test_negotiate_one_completes_through_the_relay_after_rejecting_a_stranger(monkeypatch):
    srv, port = _ssh_backend(kex_reply=True)
    checks = _peer_checks(monkeypatch, [False, True])
    _install_ssh(monkeypatch, client=lambda path: _ssh_client(path, attempts=2, send_newkeys=True),
                 wait_raises=(True, True))
    monkeypatch.setattr(ssh_probe, "socket", _ModuleProxy(socket, socket=_CloseFails))  # close errors are swallowed
    try:
        assert ssh_probe._negotiate_one("ssh", "127.0.0.1", port, KEX, 5.0) == (KEX, "negotiated")
    finally:
        srv.close()
    proc = _FakeSshProc.instances[0]
    assert proc.killed  # ssh is stopped as soon as NEWKEYS proves the exchange
    assert len(checks) == 2 and checks[0] == proc.pid
    assert f"KexAlgorithms={KEX}" in proc.argv and "BatchMode=yes" in proc.argv
    assert not os.path.exists(os.path.dirname(proc.path))  # relay directory removed


@needs_unix
def test_negotiate_one_without_newkeys_is_offered_only(monkeypatch):
    srv, port = _ssh_backend(kex_reply=False)
    _peer_checks(monkeypatch, [True])
    _install_ssh(monkeypatch, client=lambda path: _ssh_client(path, attempts=1, send_newkeys=False),
                 wait_raises=(True, False))
    try:
        assert ssh_probe._negotiate_one("ssh", "127.0.0.1", port, KEX, 1.0) == (None, "offered_only")
    finally:
        srv.close()
    proc = _FakeSshProc.instances[0]
    assert proc.killed  # ssh did not exit in time, so it was killed
    assert not os.path.exists(os.path.dirname(proc.path))


@needs_unix
def test_negotiate_one_when_ssh_exits_before_connecting(monkeypatch):
    _peer_checks(monkeypatch, [True])
    _install_ssh(monkeypatch, client=None, polls=(None, 255))
    assert ssh_probe._negotiate_one("ssh", "127.0.0.1", 22, KEX, 2.0) == (None, "advertised_unverified")
    proc = _FakeSshProc.instances[0]
    assert not proc.killed
    assert not os.path.exists(os.path.dirname(proc.path))


@needs_unix
def test_negotiate_one_cleans_up_when_the_backend_is_unreachable(monkeypatch):
    closed_port = free_port()
    _peer_checks(monkeypatch, [True])
    _install_ssh(monkeypatch, client=lambda path: _ssh_client(path, attempts=1, send_newkeys=True),
                 wait_raises=(True,))
    monkeypatch.setattr(ssh_probe, "socket", _ModuleProxy(socket, socket=_CloseFails))
    assert ssh_probe._negotiate_one("ssh", "127.0.0.1", closed_port, KEX, 3.0) == (None, "advertised_unverified")
    proc = _FakeSshProc.instances[0]
    assert proc.killed
    assert not os.path.exists(os.path.dirname(proc.path))



class _BindFails(socket.socket):
    def bind(self, _addr):
        raise OSError(98, "Address already in use")


@needs_unix
def test_negotiate_one_never_starts_ssh_when_the_relay_cannot_listen(monkeypatch, tmp_path):
    made = []

    def mkdtemp(prefix=""):
        path = tmp_path / f"{prefix}x"
        path.mkdir()
        made.append(path)
        return str(path)

    _install_ssh(monkeypatch, client=None)
    monkeypatch.setattr(ssh_probe, "socket", _ModuleProxy(socket, socket=_BindFails))
    monkeypatch.setattr(ssh_probe, "tempfile", _ModuleProxy(__import__("tempfile"), mkdtemp=mkdtemp))
    assert ssh_probe._negotiate_one("ssh", "127.0.0.1", 22, KEX, 2.0) == (None, "advertised_unverified")
    assert _FakeSshProc.instances == []  # ssh was never launched
    assert made and not made[0].exists()

@needs_unix
def test_negotiate_one_swallows_a_wait_timeout_after_kill_on_every_path(monkeypatch):
    srv, port = _ssh_backend(kex_reply=False)
    _peer_checks(monkeypatch, [True])
    _install_ssh(monkeypatch, client=lambda path: _ssh_client(path, attempts=1, send_newkeys=False),
                 wait_raises=(True, True))
    try:
        assert ssh_probe._negotiate_one("ssh", "127.0.0.1", port, KEX, 1.0) == (None, "offered_only")
    finally:
        srv.close()


# =========================================================================== ssh_probe: probe_ssh


def _ssh_server_bytes(*lines: bytes, kexinit: bytes | None = None) -> bytes:
    return b"".join(lines) + (kexinit or b"")


def test_probe_ssh_skips_pre_banner_lines(monkeypatch):
    data = _ssh_server_bytes(b"Authorized use only\r\n", b"SSH-2.0-OpenSSH_9.9\r\n",
                             kexinit=kexinit_packet(["curve25519-sha256"], ["ssh-ed25519"], ["aes256-gcm@openssh.com"]))
    sock = FakeSock(data)
    _use_socket(monkeypatch, ssh_probe, sock)
    res = ssh_probe.probe_ssh("127.0.0.1", 22, timeout=2)
    assert res.server_id == "SSH-2.0-OpenSSH_9.9"
    assert res.grade == "C" and res.grade_status == "upper_bound"
    assert bytes(sock.sent) == ssh_probe.CLIENT_ID


@pytest.mark.parametrize("data,msg", [
    (b"not ssh\r\n" * 20 + b"SSH-2.0-too-late\r\n", "no SSH identification string"),
    (b"SSH-2.0-x\r\n" + struct.pack("!I", 3), "implausible packet length"),
    (b"SSH-2.0-x\r\n" + struct.pack("!I", 8) + b"\x08" + b"\x00" * 7, "implausible padding"),
])
def test_probe_ssh_rejects_servers_that_do_not_frame_ssh(monkeypatch, data, msg):
    _use_socket(monkeypatch, ssh_probe, FakeSock(data))
    with pytest.raises(ssh_probe.SshProbeError, match=msg):
        ssh_probe.probe_ssh("127.0.0.1", 22, timeout=2)


def test_probe_ssh_offered_only_is_explained_and_not_graded(monkeypatch):
    data = b"SSH-2.0-x\r\n" + kexinit_packet(PQ_KEX, ["ssh-ed25519"], ["aes256-gcm@openssh.com"])
    _use_socket(monkeypatch, ssh_probe, FakeSock(data))
    monkeypatch.setattr(ssh_probe, "_try_negotiate", lambda *a: (None, "offered_only"))
    res = ssh_probe.probe_ssh("127.0.0.1", 22, timeout=2)
    assert res.grade == "UNVERIFIED" and res.advertised_grade == "H768"
    assert res.kex_verification == "offered_only"
    assert any("offered_only" in n and "NEWKEYS" in n for n in res.notes)
    assert res.errors and "would grade H768" in res.errors[0]



def test_negotiate_one_fails_closed_without_unix_socket(monkeypatch):
    monkeypatch.delattr(socket, "AF_UNIX", raising=False)
    monkeypatch.setattr(ssh_probe.tempfile, "mkdtemp", lambda **kwargs: pytest.fail("must not create a relay"))
    assert ssh_probe._negotiate_one("ssh", "127.0.0.1", 22, KEX, 1.0) == (None, "unsupported_platform")
