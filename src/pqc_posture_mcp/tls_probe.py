# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""TLS 1.3 key-exchange group probe.

Advertisement: a ClientHello with an empty key_share may elicit a
HelloRetryRequest naming the group. That is recorded as advertised, never as
a grade.

Grade: a group is credited only after a completed TLS 1.3 handshake that
negotiated it (the TLS stack verifies the key share, ServerHello and Finished).

Group codepoints: RFC 8446 / RFC 8422 (classical), RFC 10024 (hybrids),
draft-ietf-tls-mlkem (pure ML-KEM).
"""

from __future__ import annotations

import concurrent.futures
import ipaddress
import os
import re
import socket
import ssl
import struct
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

from pqc_posture_mcp.deadline import Deadline, DeadlineExceeded
from pqc_posture_mcp.tls_handshake import (
    HandshakeEvidence,
    can_restrict_tls13_ciphers,
    complete_handshake,
    group_needs_openssl35,
    is_classical_group,
    pq_handshake_possible,
)
from pqc_posture_mcp.untrusted import sanitize_text

Aes256Capability = bool | Literal["unknown"]


def pq_untestable_detail() -> str:
    return (
        "PQ groups untestable: need OpenSSL 3.5+ CLI or Python 3.15+ with set_groups "
        f"(this runner has {ssl.OPENSSL_VERSION})"
    )


def pq_untestable_note() -> str:
    return (
        "PQ groups untestable on this host (need OpenSSL 3.5+ CLI or Python 3.15+; "
        f"this runner has {ssl.OPENSSL_VERSION}); grade reflects classical groups only"
    )

HRR_RANDOM = bytes.fromhex(
    "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C"
)

GROUPS: dict[str, int] = {
    "MLKEM1024": 0x0202,
    "MLKEM768": 0x0201,
    "MLKEM512": 0x0200,
    "SecP384r1MLKEM1024": 0x11ED,
    "X25519MLKEM768": 0x11EC,
    "SecP256r1MLKEM768": 0x11EB,
    "x25519": 0x001D,
    "secp384r1": 0x0018,
    "secp256r1": 0x0017,
    "x448": 0x001E,
    "secp521r1": 0x0019,
}
GROUP_NAMES = {v: k for k, v in GROUPS.items()}

DEFAULT_ORDER = [
    "MLKEM1024",
    "SecP384r1MLKEM1024",
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "secp384r1",
    "x25519",
    "secp256r1",
]

GRADE_FOR_GROUP = {
    "MLKEM1024": "S",
    "SecP384r1MLKEM1024": "H1024",
    "X25519MLKEM768": "H768",
    "SecP256r1MLKEM768": "H768",
    "MLKEM768": "P768",  # pure ML-KEM-768: post-quantum only, not the H768 hybrid
    "MLKEM512": "P512",  # pure ML-KEM-512: NIST category 1, below the transition baseline
}

CIPHER_SUITES = {
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
}

SIG_ALGS = [
    0x0906, 0x0905, 0x0904,
    0x0503, 0x0403, 0x0603,
    0x0807, 0x0808,
    0x0805, 0x0804, 0x0806,
    0x0501, 0x0401, 0x0601,
]

ALERTS = {
    40: "handshake_failure",
    47: "illegal_parameter",
    70: "protocol_version",
    71: "insufficient_security",
    80: "internal_error",
    109: "missing_extension",
    112: "unrecognized_name",
}

POSTGRES_SSLREQUEST = struct.pack("!II", 8, 80877103)


class ProbeError(Exception):
    """Transport-level failure (connect refused, timeout, not TLS)."""


@dataclass
class GroupResult:
    group: str
    accepted: bool
    detail: str
    cipher_suite: str | None = None
    advertised: bool = False
    verification: str = "rejected"  # handshake_completed | advertised_unverified | rejected | timeout
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass
class TlsProbeResult:
    host: str
    port: int
    starttls: str | None
    grade: str
    tls13: bool
    accepted_groups: list[str]
    rejected_groups: list[str]
    advertised_groups: list[str]
    aes256_gcm_sha384: Aes256Capability
    results: list[GroupResult] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    elapsed_ms: int = 0
    certificates: list[dict[str, Any]] = field(default_factory=list)
    cert_downgrade_notes: list[str] = field(default_factory=list)
    handshake_method: str | None = None
    notes: list[str] = field(default_factory=list)
    sni: str | None = None
    sni_auto_discovered: bool = False
    # verified: grade from completed handshakes; unverified: PQ groups could not be tested on this
    # probe host, so the grade is UNVERIFIED (no verdict; ranked like FAIL) and classical_grade holds
    # what did complete.
    grade_status: str = "verified"
    pq_testable: bool = True
    classical_grade: str | None = None
    legacy_versions: list[str] = field(default_factory=list)
    peer_authentication: str = "not_performed"


def _ext(ext_type: int, data: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(data)) + data


def build_client_hello(group_code: int | list[int], server_name: str | None,
                       suites: list[int] | None = None) -> bytes:
    suites = suites or [0x1302, 0x1301, 0x1303]
    body = b"\x03\x03" + os.urandom(32)
    sid = os.urandom(32)
    body += bytes([len(sid)]) + sid
    cs = b"".join(struct.pack("!H", s) for s in suites)
    body += struct.pack("!H", len(cs)) + cs
    body += b"\x01\x00"

    exts = b""
    if server_name:
        try:
            name = server_name.encode("idna")
        except UnicodeError as exc:
            raise ProbeError("invalid SNI") from exc
        if len(name) > 253:
            raise ProbeError("SNI too long")
        entry = b"\x00" + struct.pack("!H", len(name)) + name
        exts += _ext(0x0000, struct.pack("!H", len(entry)) + entry)
    exts += _ext(0x002B, b"\x02\x03\x04")
    codes = [group_code] if isinstance(group_code, int) else list(group_code)
    groups = b"".join(struct.pack("!H", c) for c in codes)
    exts += _ext(0x000A, struct.pack("!H", len(groups)) + groups)
    exts += _ext(0x0033, struct.pack("!H", 0))  # empty key_share -> HRR advertisement only
    sigs = b"".join(struct.pack("!H", s) for s in SIG_ALGS)
    exts += _ext(0x000D, struct.pack("!H", len(sigs)) + sigs)
    exts += _ext(0x002D, b"\x01\x01")

    body += struct.pack("!H", len(exts)) + exts
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def _recv_exact(sock: socket.socket, n: int, deadline: Deadline) -> bytes:
    buf = b""
    while len(buf) < n:
        sock.settimeout(deadline.remaining())
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ProbeError("connection closed by server")
        buf += chunk
    return buf


def _read_record(sock: socket.socket, deadline: Deadline) -> tuple[int, bytes]:
    hdr = _recv_exact(sock, 5, deadline)
    ctype, _ver, length = struct.unpack("!BHH", hdr)
    if ctype not in (20, 21, 22, 23) or length > 18432:
        raise ProbeError("response is not TLS")
    return ctype, _recv_exact(sock, length, deadline)


def parse_server_response(ctype: int, payload: bytes) -> tuple[bool, str, int | None, int | None]:
    """Return (is_valid_hrr, detail, selected_group, cipher). Never raises on short bodies.

    The probe sends an empty key_share, so only a well-formed TLS 1.3 HelloRetryRequest that
    names a group is evidence the server advertises that group. Lengths must match exactly,
    extensions may not repeat, and a plain ServerHello is not accepted as evidence.
    """
    if ctype == 21:
        desc = payload[1] if len(payload) >= 2 else -1
        return False, f"alert:{ALERTS.get(desc, desc)}", None, None
    if ctype != 22 or not payload or payload[0] != 2:
        return False, "unexpected handshake message", None, None
    if len(payload) < 4:
        return False, "malformed ServerHello", None, None
    hs_len = int.from_bytes(payload[1:4], "big")
    if hs_len != len(payload) - 4:
        return False, "malformed handshake length", None, None
    body = payload[4:]
    if len(body) < 38:
        return False, "short ServerHello", None, None
    random = body[2:34]
    sid_len = body[34]
    if sid_len > 32:
        return False, "malformed ServerHello", None, None
    p = 35 + sid_len
    if p + 3 > len(body):
        return False, "malformed ServerHello: truncated session or cipher fields", None, None
    cipher = struct.unpack("!H", body[p:p + 2])[0]
    p += 3
    if p + 2 > len(body):
        return False, "ServerHello without extensions (TLS 1.2 or older)", None, cipher
    ext_len = struct.unpack("!H", body[p:p + 2])[0]
    p += 2
    end = p + ext_len
    if end != len(body) or ext_len > 16_384:
        return False, "malformed extensions length", None, cipher
    selected_group = None
    version = None
    seen: set[int] = set()
    while p < end:
        if p + 4 > end:
            return False, "malformed ServerHello: truncated extension header", None, cipher
        etype, elen = struct.unpack("!HH", body[p:p + 4])
        p += 4
        if p + elen > end:
            return False, "malformed ServerHello: truncated extension data", None, cipher
        data = body[p:p + elen]
        p += elen
        if etype in seen:
            return False, "malformed ServerHello: duplicate extension", None, cipher
        seen.add(etype)
        if etype == 0x0033:
            if len(data) < 2:
                return False, "malformed key_share extension", None, cipher
            selected_group = struct.unpack("!H", data[:2])[0]
        elif etype == 0x002B:
            if len(data) != 2:
                return False, "malformed supported_versions extension", None, cipher
            version = struct.unpack("!H", data)[0]
    if version != 0x0304:
        return False, "server did not negotiate TLS 1.3", None, cipher
    if random != HRR_RANDOM:
        return False, "server_hello_without_hello_retry_request", None, cipher
    if selected_group is None:
        return False, "hello_retry_request_without_selected_group", None, cipher
    return True, "hello_retry_request", selected_group, cipher


def _hrr_probe(host: str, port: int, group: str, *, sni: str | None,
               starttls: str | None, deadline: Deadline,
               suites: list[int] | None = None) -> tuple[bool, str, str | None]:
    """Return (advertised, detail, cipher_name). Advertisement only."""
    code = GROUPS[group]
    try:
        with socket.create_connection((host, port), timeout=deadline.remaining()) as sock:
            sock.settimeout(deadline.remaining())
            if starttls == "postgres":
                sock.sendall(POSTGRES_SSLREQUEST)
                answer = _recv_exact(sock, 1, deadline)
                if answer != b"S":
                    return False, "postgres refused SSLRequest (TLS off)", None
            sock.sendall(build_client_hello(code, sni, suites))
            ctype, payload = _read_record(sock, deadline)
            ok, detail, selected, cipher = parse_server_response(ctype, payload)
    except ProbeError as exc:
        return False, f"no-tls13:{exc}", None
    except (DeadlineExceeded, TimeoutError, socket.timeout):
        return False, "timeout", None
    except OSError as exc:
        raise ProbeError(f"cannot connect to {host}:{port}: {exc.strerror or exc}") from exc
    except (struct.error, ValueError, IndexError):
        return False, "malformed ServerHello", None
    suite_name = CIPHER_SUITES.get(cipher) if cipher is not None else None
    if ok and selected == code:
        return True, detail, suite_name
    if ok:
        other = GROUP_NAMES.get(selected, hex(selected)) if selected is not None else "none"
        return False, f"server picked {other}", suite_name
    return False, detail, suite_name


def probe_group(host: str, port: int, group: str, *, sni: str | None,
                starttls: str | None, timeout: float,
                suites: list[int] | None = None,
                ciphersuites: list[str] | None = None) -> GroupResult:
    if ciphersuites is None and suites == [0x1302]:
        ciphersuites = ["TLS_AES_256_GCM_SHA384"]
    deadline = Deadline.after(timeout)
    if group_needs_openssl35(group) and not pq_handshake_possible():
        return _untestable_group(host, port, group, sni=sni, starttls=starttls, deadline=deadline)
    try:
        hs = complete_handshake(host, port, group, sni=sni, starttls=starttls, deadline=deadline,
                                ciphersuites=ciphersuites)
    except ProbeError:
        raise
    except (DeadlineExceeded, TimeoutError, socket.timeout):
        hs = HandshakeEvidence(False, group, "python-ssl", "timeout")
    except OSError as exc:
        raise ProbeError(f"cannot connect to {host}:{port}: {exc.strerror or exc}") from exc
    except Exception as exc:
        hs = HandshakeEvidence(False, group, "python-ssl", f"handshake error: {type(exc).__name__}")

    if (hs.detail or "").startswith("connect failed"):
        raise ProbeError(f"cannot connect to {host}:{port}: {hs.detail.split(':', 1)[-1].strip()}")

    if hs.ok and hs.finished_verified:
        evidence = {
            "method": hs.method,
            "finished_verified": True,
            "peer_authentication": "not_performed",
            "cipher": hs.cipher,
            "protocol": hs.protocol,
            "certificates": hs.certificates,
            "cert_downgrade_notes": hs.downgrade_notes,
        }
        return GroupResult(
            group, True, hs.detail, hs.cipher, advertised=True,
            verification="handshake_completed", evidence=evidence,
        )

    # Handshake did not complete: record HRR advertisement, never credit the group.
    if deadline.expired():
        return GroupResult(group, False, "timeout", verification="timeout")
    try:
        advertised, detail, suite_name = _hrr_probe(
            host, port, group, sni=sni, starttls=starttls, deadline=deadline, suites=suites)
    except ProbeError:
        raise
    except (DeadlineExceeded, TimeoutError, socket.timeout):
        return GroupResult(group, False, "timeout", verification="timeout")
    except Exception as exc:
        return GroupResult(group, False, f"probe error: {type(exc).__name__}", verification="rejected")
    if advertised:
        return GroupResult(
            group, False, f"advertised, unverified ({detail})", suite_name,
            advertised=True, verification="advertised_unverified",
            evidence={"hrr": True, "handshake": hs.detail},
        )
    verification = "timeout" if detail == "timeout" else "rejected"
    return GroupResult(group, False, detail, suite_name, advertised=False, verification=verification)


def _untestable_group(host: str, port: int, group: str, *, sni: str | None,
                      starttls: str | None, deadline: Deadline) -> GroupResult:
    """This host cannot complete a PQ handshake. A raw ClientHello offering only `group` still
    tells "server declines it" (verified negative) from "server would use it" (unverified)."""
    try:
        advertised, detail, suite_name = _hrr_probe(
            host, port, group, sni=sni, starttls=starttls, deadline=deadline)
    except Exception:  # noqa: BLE001 - any doubt (incl. connect failure) keeps the group untestable (B-2)
        return GroupResult(group, False, pq_untestable_detail(), verification="untestable")
    if advertised:
        return GroupResult(
            group, False, f"advertised, unverified ({detail}); {pq_untestable_detail()}", suite_name,
            advertised=True, verification="untestable", evidence={"hrr": True})
    if detail == "timeout" or detail.startswith("no-tls13:") or detail == "malformed ServerHello":
        return GroupResult(group, False, pq_untestable_detail(), verification="untestable")
    # Alert, "server picked <other>", or no TLS 1.3: the server declined the group itself.
    return GroupResult(group, False, detail, suite_name, verification="rejected")


def grade_from(accepted: list[str]) -> str:
    for g in accepted:
        if g in GRADE_FOR_GROUP:
            return GRADE_FOR_GROUP[g]
    return "C" if accepted else "FAIL"


def _best(accepted: list[str]) -> str | None:
    order = {g: i for i, g in enumerate(DEFAULT_ORDER)}
    return min(accepted, key=lambda g: order.get(g, 99)) if accepted else None


def _aes256_from_restricted(extra: GroupResult) -> Aes256Capability:
    """True/False only after the AES-256-only offer actually ran. 'unknown' if it did not."""
    if extra.accepted and extra.cipher_suite == "TLS_AES_256_GCM_SHA384":
        return True
    if extra.verification == "handshake_completed":
        return False
    detail = (extra.detail or "").lower()
    if extra.verification in ("untestable", "timeout"):
        return "unknown"
    if "set_ciphersuites" in detail or "not on path" in detail:
        return "unknown"
    return False


def aes256_cipher_suites(flag: Aes256Capability) -> list[str]:
    """CBOM cipher list: only after a completed AES-256-only handshake (True), never for unknown."""
    return ["TLS_AES_256_GCM_SHA384"] if flag is True else []


_VALID_SNI_LABEL = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_SKIP_SNI = frozenset({"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"})


def _clean_sni_candidate(raw: str) -> str | None:
    """Validate and normalize a candidate SNI hostname (strict RFC 1123; never an IP or wildcard)."""
    name = raw.strip().rstrip(".").lower()
    if not name or len(name) > 253 or "*" in name or name in _SKIP_SNI:
        return None
    if name.endswith((".localhost", ".in-addr.arpa", ".ip6.arpa")):
        return None
    try:
        ipaddress.ip_address(name.strip("[]"))
        return None
    except ValueError:
        pass
    labels = name.split(".")
    if not all(_VALID_SNI_LABEL.match(lbl) for lbl in labels):
        return None
    return name


def _ptr_hostnames(host: str, timeout: float) -> list[tuple[str, str]]:
    """Bounded reverse-DNS (PTR) lookup for a non-loopback IP address."""
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return []
    if ip.is_loopback:
        return []
    ex = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    fut = ex.submit(socket.gethostbyaddr, host)
    try:
        primary, aliases, _ = fut.result(timeout=min(timeout, 1.5))
    except Exception:
        return []
    finally:
        ex.shutdown(wait=False, cancel_futures=True)
    out: list[tuple[str, str]] = []
    for raw in [primary, *aliases]:
        cleaned = _clean_sni_candidate(raw)
        if cleaned and not any(c == cleaned for c, _ in out):
            out.append((cleaned, "reverse-dns"))
    return out


def _cert_hostnames_without_sni(host: str, port: int, timeout: float) -> list[tuple[str, str]]:
    """Extract valid DNS SANs / CN from a default server certificate presented without SNI."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # NOSONAR - intentional unverified TLS probe to extract SAN/CN
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3  # project policy: TLS 1.3 floor (CNSA 2.0, NIST SP 800-52r2)
    ctx.check_hostname = False  # NOSONAR - intentional unverified TLS probe to extract SAN/CN
    ctx.verify_mode = ssl.CERT_NONE  # NOSONAR - intentional unverified TLS probe to extract SAN/CN
    der: bytes | None = None
    try:
        with socket.create_connection((host, port), timeout=min(timeout, 2.0)) as connection:
            connection.settimeout(min(timeout, 2.0))
            with ctx.wrap_socket(connection, server_hostname=None) as tls:
                der = tls.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError):
        return []
    if not der:
        return []
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        cert = x509.load_der_x509_certificate(der)
    except Exception:
        return []
    raw_names: list[tuple[str, str]] = []
    try:
        try:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        except x509.ExtensionNotFound:
            pass
        else:
            for dns in san.get_values_for_type(x509.DNSName):
                raw_names.append((dns, "cert-san"))
        for attr in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME):
            raw_names.append((str(attr.value), "cert-cn"))
    except (ValueError, x509.DuplicateExtension, x509.UnsupportedGeneralNameType):
        # X.509 decodes extensions lazily. Discard all hints from a malformed peer.
        return []
    out: list[tuple[str, str]] = []
    for candidate, src in raw_names:
        cleaned = _clean_sni_candidate(candidate)
        if cleaned and not any(c == cleaned for c, _ in out):
            out.append((cleaned, src))
    return out


def _discover_sni_candidates(host: str, port: int, timeout: float) -> list[tuple[str, str]]:
    """Discover candidate SNI hostnames via PTR and default-cert SAN/CN without leaving target IP."""
    seen: set[str] = set()
    cands: list[tuple[str, str]] = []
    for fn in (_ptr_hostnames, lambda h, t: _cert_hostnames_without_sni(h, port, t)):
        for name, src in fn(host, timeout):
            if name not in seen:
                seen.add(name)
                cands.append((name, src))
                if len(cands) >= 2:
                    return cands
    return cands


def probe_tls(host: str, port: int = 443, *, sni: str | None = None,
              starttls: str | None = None, groups: list[str] | None = None,
              timeout: float = 5.0, _allow_sni_discovery: bool = True) -> TlsProbeResult:
    start = time.monotonic()
    restricted_groups = groups is not None
    groups = groups or DEFAULT_ORDER
    results: list[GroupResult] = []
    errors: list[str] = []
    overall = Deadline.after(timeout * max(len(groups) + 1, 2))
    consecutive_timeouts = 0
    for g in groups:
        if overall.expired():
            errors.append("probe deadline exceeded")
            break
        per = min(timeout, overall.remaining())
        try:
            gr = probe_group(host, port, g, sni=sni, starttls=starttls, timeout=per)
            results.append(gr)
            if gr.verification == "timeout":
                consecutive_timeouts += 1
                # Fail fast when the host has never answered: avoid burning 7 x timeout_s on filtered/dead ports
                if consecutive_timeouts >= 2 and not any(r.accepted or r.advertised or r.verification == "rejected" for r in results):
                    errors.append(f"cannot connect to {host}:{port}: timeout (aborted remaining groups)")
                    break
            elif gr.verification != "untestable":
                consecutive_timeouts = 0
        except ProbeError as exc:
            errors.append(sanitize_text(str(exc), max_len=200))
            break
        except Exception as exc:
            results.append(GroupResult(g, False, f"probe error: {type(exc).__name__}", verification="rejected"))
    accepted = [r.group for r in results if r.accepted]
    advertised = [r.group for r in results if r.advertised]
    order = {g: i for i, g in enumerate(DEFAULT_ORDER)}
    accepted.sort(key=lambda g: order.get(g, 99))
    advertised.sort(key=lambda g: order.get(g, 99))
    aes256: Aes256Capability = "unknown"
    certs: list[dict[str, Any]] = []
    cert_notes: list[str] = []
    notes: list[str] = []
    notes.append(
        "TLS Finished verification confirms handshake key possession only; certificate trust and hostname "
        "are not validated, so peer identity is unauthenticated."
    )
    method: str | None = None
    best = _best(accepted)
    if best:
        hit = next(r for r in results if r.group == best and r.accepted)
        certs = list(hit.evidence.get("certificates") or [])
        cert_notes = list(hit.evidence.get("cert_downgrade_notes") or [])
        method = hit.evidence.get("method")
        # Unrestricted handshake may pick AES-128/ChaCha even when AES-256 is offered.
        # A completed AES-256-only handshake is the capability check. If that
        # check cannot run, leave "unknown" rather than False.
        if hit.cipher_suite == "TLS_AES_256_GCM_SHA384":
            aes256 = True
        elif overall.expired() or not can_restrict_tls13_ciphers():
            aes256 = "unknown"
        else:
            try:
                extra = probe_group(
                    host, port, best, sni=sni, starttls=starttls,
                    timeout=min(timeout, overall.remaining()),
                    suites=[0x1302],
                    ciphersuites=["TLS_AES_256_GCM_SHA384"],
                )
                aes256 = _aes256_from_restricted(extra)
            except ProbeError as exc:
                errors.append(sanitize_text(str(exc), max_len=200))
                aes256 = "unknown"
    untestable = [r.group for r in results if r.verification == "untestable"]
    if untestable:
        notes.append(pq_untestable_note())
    if any(g in GRADE_FOR_GROUP for g in accepted) and any(is_classical_group(g) for g in accepted):
        classical = [g for g in accepted if is_classical_group(g)]
        notes.append(
            "classical fallback still accepted ("
            + ", ".join(classical)
            + "): clients can negotiate a non-PQ group alongside the PQ handshake; grade is unchanged"
        )
    tls13 = bool(accepted) or any(
        r.detail.startswith("server picked") or r.advertised for r in results)
    grade = grade_from(accepted) if not errors or results else "FAIL"
    grade_status = "verified"
    classical_grade: str | None = None
    if untestable and not any(g in GRADE_FOR_GROUP for g in accepted) and (grade != "FAIL" or not errors):
        # The PQ groups could not be tested here. C would claim "classical only, fix first" about a
        # server that may well do ML-KEM, so no verdict is given; classical_grade keeps what completed.
        classical_grade = grade if grade != "FAIL" else None
        grade = "UNVERIFIED"
        grade_status = "unverified"
        claimed = [r.group for r in results if r.verification == "untestable" and r.advertised]
        done = (f"classical groups completed (would grade {classical_grade})" if classical_grade
                else "no classical group completed")
        errors.append(
            "post-quantum groups untestable on this probe host"
            + (f" (server advertised {', '.join(claimed)})" if claimed else "")
            + f"; {done}. No grade is given: install OpenSSL 3.5+ (or set PQC_HANDSHAKE_PYTHON to a "
            "Python linked to OpenSSL 3.5+) and retry")
    legacy: list[str] = []
    answered_no_tls13 = any(
        r.detail.startswith(("alert:", "server did not negotiate TLS 1.3", "ServerHello without extensions"))
        for r in results)
    if (grade == "FAIL" and not accepted and not tls13 and not untestable and answered_no_tls13
            and not restricted_groups and not errors and not overall.expired()):
        legacy = _legacy_versions(host, port, sni=sni, starttls=starttls,
                                  timeout=min(timeout, max(overall.remaining(), 0.5)))
    if legacy:
        # Verified: the server answered a TLS 1.2-or-older ClientHello and declined every TLS 1.3 offer.
        grade = "C"
        notes.append(
            f"legacy TLS only (accepts {', '.join(legacy)}; no TLS 1.3): post-quantum key exchange needs "
            "TLS 1.3, so this endpoint cannot do PQC. Enable TLS 1.3 with a hybrid ML-KEM group")
    tried_snis: list[str] = []
    if grade == "FAIL" and not errors and results and grade_status == "verified":
        alerts = sorted({r.detail for r in results if r.detail and r.detail.startswith("alert:")})
        if alerts and not sni and _allow_sni_discovery and starttls is None and not overall.expired():
            for cand_sni, src in _discover_sni_candidates(host, port, min(timeout, 2.0)):
                if overall.expired():
                    break
                tried_snis.append(f"{cand_sni} ({src})")
                retry = probe_tls(
                    host, port, sni=cand_sni, starttls=starttls, groups=groups,
                    timeout=min(timeout, max(overall.remaining(), 0.5)),
                    _allow_sni_discovery=False,
                )
                if retry.grade != "FAIL" or retry.accepted_groups or retry.advertised_groups:
                    retry.sni = cand_sni
                    retry.sni_auto_discovered = True
                    retry.elapsed_ms = int((time.monotonic() - start) * 1000)
                    retry.notes.insert(
                        0,
                        f"auto-discovered SNI '{cand_sni}' via {src} after bare-IP alert rejection "
                        f"({', '.join(alerts[:2])}) and completed scan against {host}:{port}",
                    )
                    return retry
        if alerts:
            if tried_snis:
                hint = f"; auto-discovered SNI retry ({', '.join(tried_snis)}) also failed - retry with explicit sni=<hostname>"
            elif not sni:
                hint = "; auto-SNI discovery found no hostname (no PTR/default cert SAN) - if this is a reverse proxy or virtual host, retry with sni=<hostname>"
            else:
                hint = ""
            errors.append(f"all TLS 1.3 group offers were rejected ({', '.join(alerts[:3])}){hint}")
    return TlsProbeResult(
        host=host, port=port, starttls=starttls,
        grade=grade,
        tls13=tls13, accepted_groups=accepted,
        rejected_groups=[r.group for r in results
                         if not r.accepted and r.verification != "untestable"],
        advertised_groups=advertised,
        aes256_gcm_sha384=aes256, results=results, errors=errors,
        elapsed_ms=int((time.monotonic() - start) * 1000),
        certificates=certs, cert_downgrade_notes=cert_notes, handshake_method=method,
        notes=notes, sni=sni, grade_status=grade_status, pq_testable=not untestable,
        classical_grade=classical_grade, legacy_versions=legacy,
    )


def _legacy_versions(host: str, port: int, *, sni: str | None, starttls: str | None,
                     timeout: float) -> list[str]:
    """TLS 1.2 / 1.1 / 1.0 versions the server completes a ServerHello for (raw, read-only)."""
    from pqc_posture_mcp import tls_versions  # local import: tls_versions imports this module

    found: list[str] = []
    offer = list(tls_versions.ALL_TLS12)
    for name in ("TLS1.2", "TLS1.1", "TLS1.0"):
        code = tls_versions.VERSIONS[name]
        try:
            ver, _cipher, _detail = tls_versions._try_legacy(host, port, code, offer, sni, starttls, timeout)
        except (OSError, ProbeError):
            break
        if ver == code:
            found.append(name)
    return found


def result_asdict(res: TlsProbeResult) -> dict[str, Any]:
    out = asdict(res)
    out["results"] = [asdict(r) for r in res.results]
    return out
