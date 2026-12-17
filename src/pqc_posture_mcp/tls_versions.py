# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Protocol versions and TLS 1.2 cipher suites, checked against NIST SP 800-52r2.

Sends one ClientHello per check and reads only the ServerHello (or alert). No
handshake is completed and nothing is authenticated. SSL 2.0 is not probed.

SP 800-52r2 rules used here (checked 2026-12-07 against the publication):
- servers shall support TLS 1.2 and shall support TLS 1.3 (by Jan 1, 2024);
- servers for government-only clients should not use TLS 1.1 and shall not use
  TLS 1.0, SSL 3.0 or SSL 2.0; citizen-facing servers may allow TLS 1.0/1.1
  when needed, never SSL;
- TLS 1.2 suites come from the approved list in Sec 3.3.1.
EO 14306 and OMB M-26-15 App A Sec 4 add: TLS 1.3 by Jan 2, 2030.
"""

from __future__ import annotations

import os
import socket
import struct
from dataclasses import asdict, dataclass, field

from pqc_posture_mcp.deadline import Deadline, DeadlineExceeded
from pqc_posture_mcp.tls_probe import (
    ALERTS, GROUPS, POSTGRES_SSLREQUEST, SIG_ALGS, ProbeError, _ext, _read_record, _recv_exact,
    build_client_hello, parse_server_response,
)

VERSIONS = {"SSL3.0": 0x0300, "TLS1.0": 0x0301, "TLS1.1": 0x0302, "TLS1.2": 0x0303}
VERSION_NAMES = {v: k for k, v in VERSIONS.items()} | {0x0304: "TLS1.3"}

# SP 800-52r2 Sec 3.3.1.1 approved TLS 1.2 suites (code -> name).
APPROVED_TLS12: dict[int, str] = {
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", 0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xC0AC: "TLS_ECDHE_ECDSA_WITH_AES_128_CCM", 0xC0AD: "TLS_ECDHE_ECDSA_WITH_AES_256_CCM",
    0xC0AE: "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8", 0xC0AF: "TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8",
    0xC023: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", 0xC024: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
    0xC009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", 0xC00A: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", 0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0x009E: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", 0x009F: "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
    0xC09E: "TLS_DHE_RSA_WITH_AES_128_CCM", 0xC09F: "TLS_DHE_RSA_WITH_AES_256_CCM",
    0xC0A2: "TLS_DHE_RSA_WITH_AES_128_CCM_8", 0xC0A3: "TLS_DHE_RSA_WITH_AES_256_CCM_8",
    0xC027: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", 0xC028: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
    0x0067: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256", 0x006B: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
    0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", 0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    0x0033: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", 0x0039: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
    0x00A2: "TLS_DHE_DSS_WITH_AES_128_GCM_SHA256", 0x00A3: "TLS_DHE_DSS_WITH_AES_256_GCM_SHA384",
    0x0040: "TLS_DHE_DSS_WITH_AES_128_CBC_SHA256", 0x006A: "TLS_DHE_DSS_WITH_AES_256_CBC_SHA256",
    0x0032: "TLS_DHE_DSS_WITH_AES_128_CBC_SHA", 0x0038: "TLS_DHE_DSS_WITH_AES_256_CBC_SHA",
    0x00A4: "TLS_DH_DSS_WITH_AES_128_GCM_SHA256", 0x00A5: "TLS_DH_DSS_WITH_AES_256_GCM_SHA384",
    0x003E: "TLS_DH_DSS_WITH_AES_128_CBC_SHA256", 0x0068: "TLS_DH_DSS_WITH_AES_256_CBC_SHA256",
    0x0030: "TLS_DH_DSS_WITH_AES_128_CBC_SHA", 0x0036: "TLS_DH_DSS_WITH_AES_256_CBC_SHA",
    0x00A0: "TLS_DH_RSA_WITH_AES_128_GCM_SHA256", 0x00A1: "TLS_DH_RSA_WITH_AES_256_GCM_SHA384",
    0x003F: "TLS_DH_RSA_WITH_AES_128_CBC_SHA256", 0x0069: "TLS_DH_RSA_WITH_AES_256_CBC_SHA256",
    0x0031: "TLS_DH_RSA_WITH_AES_128_CBC_SHA", 0x0037: "TLS_DH_RSA_WITH_AES_256_CBC_SHA",
    0xC02D: "TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256", 0xC02E: "TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384",
    0xC025: "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256", 0xC026: "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384",
    0xC004: "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA", 0xC005: "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA",
    0xC031: "TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256", 0xC032: "TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384",
    0xC029: "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256", 0xC02A: "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384",
    0xC00E: "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA", 0xC00F: "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA",
}
# Common suites that are NOT on the approved list, offered so the probe can catch them.
NOT_APPROVED_TLS12: dict[int, str] = {
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256", 0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0x003C: "TLS_RSA_WITH_AES_128_CBC_SHA256", 0x003D: "TLS_RSA_WITH_AES_256_CBC_SHA256",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA", 0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", 0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCAA: "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xC012: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", 0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    0x0005: "TLS_RSA_WITH_RC4_128_SHA", 0xC011: "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
}
ALL_TLS12 = {**APPROVED_TLS12, **NOT_APPROVED_TLS12}
LEGACY_GROUPS = [0x001D, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101]
MAX_ROUNDS = 40


@dataclass
class TlsVersionResult:
    versions: dict[str, bool] = field(default_factory=dict)
    tls12_suites: list[dict] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)
    verdict: str = "FAIL"
    errors: list[str] = field(default_factory=list)


def build_legacy_hello(version: int, suites: list[int], server_name: str | None) -> bytes:
    body = struct.pack("!H", version) + os.urandom(32) + b"\x00"
    cs = b"".join(struct.pack("!H", s) for s in suites) + b"\x00\xff"  # + renegotiation SCSV
    body += struct.pack("!H", len(cs)) + cs + b"\x01\x00"
    exts = b""
    if server_name:
        name = server_name.encode("idna")
        entry = b"\x00" + struct.pack("!H", len(name)) + name
        exts += _ext(0x0000, struct.pack("!H", len(entry)) + entry)
    groups = b"".join(struct.pack("!H", g) for g in LEGACY_GROUPS)
    exts += _ext(0x000A, struct.pack("!H", len(groups)) + groups)
    exts += _ext(0x000B, b"\x01\x00")  # ec_point_formats: uncompressed
    if version >= 0x0303:
        sigs = b"".join(struct.pack("!H", s) for s in SIG_ALGS)
        exts += _ext(0x000D, struct.pack("!H", len(sigs)) + sigs)
    if version > 0x0300:
        body += struct.pack("!H", len(exts)) + exts
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    rec_ver = 0x0300 if version == 0x0300 else 0x0301
    return struct.pack("!BHH", 22, rec_ver, len(hs)) + hs


def parse_legacy_server_hello(ctype: int, payload: bytes) -> tuple[int | None, int | None, str]:
    """Return (server_version, cipher, detail)."""
    if ctype == 21:
        desc = payload[1] if len(payload) >= 2 else -1
        return None, None, f"alert:{ALERTS.get(desc, desc)}"
    if ctype != 22 or len(payload) < 4 or payload[0] != 2:
        return None, None, "unexpected handshake message"
    body = payload[4:]
    if len(body) < 38:
        return None, None, "short ServerHello"
    ver = struct.unpack("!H", body[:2])[0]
    sid_len = body[34]
    p = 35 + sid_len
    if p + 2 > len(body):
        return None, None, "short ServerHello"
    return ver, struct.unpack("!H", body[p:p + 2])[0], "server_hello"


class _ConnectError(OSError):
    """TCP connect failed (refused, unreachable, or connect-timeout)."""


def _exchange(host: str, port: int, hello: bytes, starttls: str | None, timeout: float) -> tuple[int, bytes]:
    deadline = Deadline.after(timeout)
    try:
        sock = socket.create_connection((host, port), timeout=deadline.remaining())
    except OSError as exc:
        raise _ConnectError(exc.errno or 0, exc.strerror or str(exc) or "timeout") from exc
    with sock:
        sock.settimeout(deadline.remaining())
        if starttls == "postgres":
            sock.sendall(POSTGRES_SSLREQUEST)
            if _recv_exact(sock, 1, deadline) != b"S":
                raise ProbeError("postgres refused SSLRequest (TLS off)")
        sock.sendall(hello)
        return _read_record(sock, deadline)


def _try_legacy(host, port, version, suites, sni, starttls, timeout) -> tuple[int | None, int | None, str]:
    try:
        ctype, payload = _exchange(host, port, build_legacy_hello(version, suites, sni), starttls, timeout)
    except ProbeError as exc:
        return None, None, f"no-answer:{exc}"
    except (DeadlineExceeded, TimeoutError, socket.timeout):
        return None, None, "timeout"
    return parse_legacy_server_hello(ctype, payload)


def _tls13(host, port, sni, starttls, timeout) -> tuple[bool, str]:
    try:
        ctype, payload = _exchange(host, port, build_client_hello(list(GROUPS.values()), sni), starttls, timeout)
    except ProbeError as exc:
        return False, f"no-answer:{exc}"
    except (DeadlineExceeded, TimeoutError, socket.timeout):
        return False, "timeout"
    ok, detail, _g, _c = parse_server_response(ctype, payload)
    return ok, detail


def _suite_row(code: int) -> dict:
    name = ALL_TLS12.get(code, f"0x{code:04X}")
    approved = code in APPROVED_TLS12
    ephemeral = "_ECDHE_" in name or "_DHE_" in name
    aead = "GCM" in name or "CCM" in name or "CHACHA20" in name
    return {"code": f"0x{code:04X}", "name": name, "sp800_52r2_approved": approved,
            "ephemeral": ephemeral, "aead": aead, "quantum_vulnerable_kex": True}


AUDIENCE_ALIASES = {"government": "government", "gov_only": "government", "gov": "government",
                    "general": "general", "citizen": "general", "public": "general"}


def normalize_audience(audience: str | None) -> str:
    """v1 says government/general, the v2 surface says gov_only/citizen: both reach the same profile.
    Unknown values fall back to the strict government profile."""
    return AUDIENCE_ALIASES.get(str(audience or "").strip().lower(), "government")


def assess(versions: dict[str, bool], suites: list[dict], audience: str) -> tuple[list[dict], str]:
    audience = normalize_audience(audience)
    f: list[dict] = []

    def add(sev, rule, msg, fix):
        f.append({"severity": sev, "rule": rule, "message": msg, "fix": fix})

    if not versions.get("TLS1.3"):
        add("high", "SP800-52r2-3.1/EO14306", "TLS 1.3 is not offered. SP 800-52r2 required it by Jan 1, 2024; "
            "EO 14306 and OMB M-26-15 set Jan 2, 2030. Post-quantum key exchange exists only in TLS 1.3.",
            "Enable TLS 1.3, then add a hybrid ML-KEM group.")
    if not versions.get("TLS1.2"):
        add("info", "SP800-52r2-3.1", "TLS 1.2 is not offered. SP 800-52r2 says servers shall support TLS 1.2; "
            "a TLS 1.3-only server is stronger but differs from the letter of the guideline.",
            "Document the TLS 1.3-only choice, or enable TLS 1.2 with approved suites.")
    if versions.get("SSL3.0"):
        add("high", "SP800-52r2-3.1", "SSL 3.0 is accepted. SP 800-52r2 forbids SSL for all servers.", "Disable SSL 3.0.")
    if versions.get("TLS1.0"):
        sev = "high" if audience == "government" else "medium"
        add(sev, "SP800-52r2-3.1", "TLS 1.0 is accepted. Not allowed for government-only clients; "
            "citizen-facing servers may allow it only when needed.", "Disable TLS 1.0.")
    if versions.get("TLS1.1"):
        add("medium", "SP800-52r2-3.1", "TLS 1.1 is accepted. Government-only servers should not use it.",
            "Disable TLS 1.1.")
    for s in suites:
        if not s["sp800_52r2_approved"]:
            add("high", "SP800-52r2-3.3.1", f"{s['name']} is not on the SP 800-52r2 approved list.",
                "Remove it from the TLS 1.2 cipher list.")
        elif not s["ephemeral"]:
            add("medium", "SP800-52r2-3.3.1", f"{s['name']} uses static (EC)DH: no forward secrecy.",
                "Prefer ECDHE suites.")
        elif not s["aead"]:
            add("low", "SP800-52r2-3.3.1", f"{s['name']} is CBC. Approved, but AEAD (GCM/CCM) is preferred.",
                "Order GCM suites first.")
    if suites:
        add("info", "M-26-15-AppA-Sec2", "Every TLS 1.2 key exchange is classical (RSA, DH or ECDH) and is "
            "harvest-now-decrypt-later exposed.", "Move clients to TLS 1.3 with hybrid ML-KEM.")
    worst = {"high": 3, "medium": 2, "low": 1, "info": 0}
    level = max((worst[x["severity"]] for x in f), default=0)
    verdict = "MEETS" if level <= 1 else ("PARTIAL" if level == 2 else "DOES_NOT_MEET")
    return f, verdict


def probe_versions(host: str, port: int = 443, *, sni: str | None = None, starttls: str | None = None,
                   timeout: float = 5.0, audience: str = "government",
                   enumerate_suites: bool = True) -> TlsVersionResult:
    res = TlsVersionResult()
    offer = list(ALL_TLS12)
    try:
        for name, code in VERSIONS.items():
            ver, _c, detail = _try_legacy(host, port, code, offer, sni, starttls, timeout)
            res.versions[name] = ver == code
            if detail == "timeout":
                res.errors.append(f"{name}: timeout")
        ok13, detail13 = _tls13(host, port, sni, starttls, timeout)
        res.versions["TLS1.3"] = ok13
        if res.versions["TLS1.2"] and enumerate_suites:
            remaining = list(offer)
            for _ in range(MAX_ROUNDS):
                ver, cipher, _d = _try_legacy(host, port, 0x0303, remaining, sni, starttls, timeout)
                if ver != 0x0303 or cipher is None or cipher not in remaining:
                    break
                res.tls12_suites.append(_suite_row(cipher))
                remaining.remove(cipher)
                if not remaining:
                    break
    except OSError as exc:
        raise ProbeError(f"cannot connect to {host}:{port}: {exc.strerror or exc}") from exc
    if not any(res.versions.values()):
        res.errors.append("no TLS version answered: not TLS, or filtered")
        res.verdict = "FAIL"
        return res
    res.findings, res.verdict = assess(res.versions, res.tls12_suites, audience)
    return res


def as_dict(r: TlsVersionResult) -> dict:
    return asdict(r)
