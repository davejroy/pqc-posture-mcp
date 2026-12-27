# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Complete a TLS 1.3 handshake for one group and capture the certificate chain.

A group is only 'negotiated' when a real TLS stack verified ServerHello, the
key share, and Finished. HelloRetryRequest alone is advertisement, not a grade.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
from dataclasses import dataclass, field
from typing import Any

from pqc_posture_mcp.deadline import Deadline, DeadlineExceeded
from pqc_posture_mcp.untrusted import sanitize_text, wrap_untrusted

POSTGRES_SSLREQUEST = struct.pack("!II", 8, 80877103)

# Names we pass to OpenSSL / ssl.SSLContext.set_groups for each probe group.
GROUP_OPENSSL_NAMES: dict[str, tuple[str, ...]] = {
    "MLKEM1024": ("MLKEM1024", "ML-KEM-1024", "mlkem1024"),
    "MLKEM768": ("MLKEM768", "ML-KEM-768", "mlkem768"),
    "MLKEM512": ("MLKEM512", "ML-KEM-512", "mlkem512"),
    "SecP384r1MLKEM1024": ("SecP384r1MLKEM1024", "secp384r1_mlkem1024", "P-384+MLKEM1024"),
    "X25519MLKEM768": ("X25519MLKEM768", "x25519_mlkem768", "X25519MLKEM768"),
    "SecP256r1MLKEM768": ("SecP256r1MLKEM768", "secp256r1_mlkem768", "P-256+MLKEM768"),
    "x25519": ("x25519", "X25519"),
    "secp384r1": ("secp384r1", "P-384"),
    "secp256r1": ("secp256r1", "P-256"),
    "x448": ("x448", "X448"),
    "secp521r1": ("secp521r1", "P-521"),
}

# TLS 1.3 groups that OpenSSL 3.0 s_client can complete. Everything else needs 3.5+.
# Canonical names only; aliases (prime256v1, P-256, …) go through canonical_group_name.
CLASSICAL_GROUPS = frozenset({"x25519", "x448", "secp256r1", "secp384r1", "secp521r1"})

# OpenSSL prints NIST P-256 as prime256v1 on the Peer/Server Temp Key line.
_GROUP_ALIASES = {
    "prime256v1": "secp256r1",
    "p-256": "secp256r1",
    "p-384": "secp384r1",
    "p-521": "secp521r1",
}
_CLASSICAL_CANONICAL = frozenset(g.lower() for g in CLASSICAL_GROUPS)


def canonical_group_name(name: str | None) -> str:
    """Map OpenSSL/IANA aliases (prime256v1, P-256, …) to the probe's canonical name."""
    text = (name or "").strip()
    if not text:
        return ""
    return _GROUP_ALIASES.get(text.lower(), text)


def group_names_equivalent(left: str | None, right: str | None) -> bool:
    a, b = canonical_group_name(left), canonical_group_name(right)
    return bool(a) and bool(b) and a.lower() == b.lower()


def is_classical_group(group: str | None) -> bool:
    """True only for the classical TLS 1.3 allowlist (aliases included). Unknown names are not classical."""
    canon = canonical_group_name(group)
    return bool(canon) and canon.lower() in _CLASSICAL_CANONICAL


_CIPHER_MAP = {
    "TLS_AES_256_GCM_SHA384": "TLS_AES_256_GCM_SHA384",
    "TLS_AES_128_GCM_SHA256": "TLS_AES_128_GCM_SHA256",
    "TLS_CHACHA20_POLY1305_SHA256": "TLS_CHACHA20_POLY1305_SHA256",
}


@dataclass
class HandshakeEvidence:
    ok: bool
    group: str
    method: str
    detail: str
    cipher: str | None = None
    protocol: str | None = None
    finished_verified: bool = False
    certificates: list[dict[str, Any]] = field(default_factory=list)
    downgrade_notes: list[str] = field(default_factory=list)


def _certificate_chain_item_der(item: object) -> bytes | None:
    """Return DER bytes from an SSL certificate-chain item when its API is available."""
    if isinstance(item, bytes):
        return item
    public_bytes = getattr(item, "public_bytes", None)
    if not callable(public_bytes):
        return None
    try:
        import _ssl
        encoded = public_bytes(_ssl.ENCODING_DER)
    except (AttributeError, OSError, TypeError, ValueError):
        return None
    return encoded if isinstance(encoded, bytes) else None


def parse_certificate_der(der: bytes) -> dict[str, Any]:
    """Extract signature algorithm, key type/size and identity from one cert."""
    info: dict[str, Any] = {
        "sha384": hashlib.sha384(der).hexdigest(),
        "sha512": hashlib.sha512(der).hexdigest(),
        "bytes": len(der),
    }
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, ed448, rsa

        cert = x509.load_der_x509_certificate(der)
        info["subject"] = wrap_untrusted(cert.subject.rfc4514_string(), kind="tls-cert-subject", max_len=200)
        info["issuer"] = wrap_untrusted(cert.issuer.rfc4514_string(), kind="tls-cert-issuer", max_len=200)
        info["not_before"] = cert.not_valid_before_utc.isoformat()
        info["not_after"] = cert.not_valid_after_utc.isoformat()
        info["signature_algorithm_oid"] = cert.signature_algorithm_oid.dotted_string
        info["signature_algorithm"] = sanitize_text(
            getattr(cert.signature_algorithm_oid, "_name", None) or cert.signature_algorithm_oid.dotted_string,
            max_len=80)
        h = cert.signature_hash_algorithm
        info["signature_hash"] = h.name if h is not None else None
        pub = cert.public_key()
        if isinstance(pub, rsa.RSAPublicKey):
            info["key_type"] = "RSA"
            info["key_size"] = pub.key_size
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            info["key_type"] = "EC"
            info["key_size"] = pub.curve.key_size
            info["key_curve"] = pub.curve.name
        elif isinstance(pub, ed25519.Ed25519PublicKey):
            info["key_type"] = "Ed25519"
            info["key_size"] = 256
        elif isinstance(pub, ed448.Ed448PublicKey):
            info["key_type"] = "Ed448"
            info["key_size"] = 456
        elif isinstance(pub, dsa.DSAPublicKey):
            info["key_type"] = "DSA"
            info["key_size"] = pub.key_size
        else:
            info["key_type"] = type(pub).__name__
            info["key_size"] = None
    except Exception as exc:
        info["parse_error"] = type(exc).__name__
    return info


def cert_downgrade_notes(certs: list[dict[str, Any]]) -> list[str]:
    notes: list[str] = []
    if not certs:
        return ["no server certificate captured"]
    leaf = certs[0]
    if leaf.get("parse_error"):
        notes.append(f"leaf certificate unparsed ({leaf['parse_error']})")
        return notes
    sig_h = (leaf.get("signature_hash") or "").lower()
    sig_a = (leaf.get("signature_algorithm") or "").lower()
    if sig_h in {"sha1", "md5"} or "sha1" in sig_a or "md5" in sig_a:
        notes.append(f"leaf signature hash is {leaf.get('signature_hash') or leaf.get('signature_algorithm')}")
    kt, ks = leaf.get("key_type"), leaf.get("key_size")
    if kt == "RSA" and isinstance(ks, int) and ks < 3072:
        notes.append(f"leaf RSA key is {ks} bits (below 3072)")
    if kt == "DSA":
        notes.append("leaf key is DSA")
    if kt == "EC" and leaf.get("key_curve") in {"secp256r1", "prime256v1"} and ks and ks < 384:
        notes.append(f"leaf EC curve is {leaf.get('key_curve')} (P-384 or larger is the reference profile)")
    return notes


def _starttls(sock: socket.socket, starttls: str | None, deadline: Deadline) -> None:
    if starttls != "postgres":
        return
    sock.settimeout(deadline.remaining())
    sock.sendall(POSTGRES_SSLREQUEST)
    answer = sock.recv(1)
    if answer != b"S":
        raise OSError("postgres refused SSLRequest (TLS off)")


def _connect(host: str, port: int, deadline: Deadline) -> socket.socket:
    sock = socket.create_connection((host, port), timeout=deadline.remaining())
    sock.settimeout(deadline.remaining())
    return sock


def _cipher_name(raw: str | None) -> str | None:
    if not raw:
        return None
    for name in _CIPHER_MAP:
        if name.lower() in raw.lower() or raw.lower() in name.lower():
            return name
    return sanitize_text(raw, max_len=64) or None


def _restrict_tls13_ciphers(ctx: ssl.SSLContext, ciphersuites: list[str] | None) -> str | None:
    """Limit TLS 1.3 ciphersuites. None = ok; a string is why restriction failed."""
    if not ciphersuites:
        return None
    setter = getattr(ctx, "set_ciphersuites", None)
    if not callable(setter):
        return "set_ciphersuites unavailable"
    try:
        setter(":".join(ciphersuites))
    except (ssl.SSLError, ValueError, OSError) as exc:
        return str(exc) or "set_ciphersuites rejected"
    return None


def handshake_ssl(host: str, port: int, group: str, *, sni: str | None,
                  starttls: str | None, deadline: Deadline,
                  openssl_name: str | None = None,
                  ciphersuites: list[str] | None = None) -> HandshakeEvidence:
    """In-process handshake via this interpreter's OpenSSL. Verifies Finished."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # NOSONAR - intentional unverified TLS probe for PQC KEX inspection
    ctx.check_hostname = False  # NOSONAR - intentional unverified TLS probe for PQC KEX inspection
    ctx.verify_mode = ssl.CERT_NONE  # NOSONAR - intentional unverified TLS probe for PQC KEX inspection
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    cipher_err = _restrict_tls13_ciphers(ctx, ciphersuites)
    if cipher_err:
        return HandshakeEvidence(False, group, "python-ssl", cipher_err)
    names = (openssl_name,) if openssl_name else GROUP_OPENSSL_NAMES.get(group, (group,))
    if not hasattr(ctx, "set_groups"):
        # Without set_groups the interpreter offers OpenSSL's default list and would
        # credit whichever group we asked for. Fall through to s_client -groups.
        return HandshakeEvidence(False, group, "python-ssl", "ssl.SSLContext.set_groups is unavailable")
    last_err = "set_groups rejected every alias"
    ok_set = False
    for n in names:
        try:
            ctx.set_groups(n)
            ok_set = True
            break
        except (ssl.SSLError, ValueError, OSError) as exc:
            last_err = str(exc) or last_err
    if not ok_set:
        return HandshakeEvidence(False, group, "python-ssl", f"local OpenSSL cannot offer {group}: {last_err}")
    sock = None
    ssock = None
    try:
        sock = _connect(host, port, deadline)
        _starttls(sock, starttls, deadline)
        ssock = ctx.wrap_socket(sock, server_hostname=sni, do_handshake_on_connect=False)
        ssock.settimeout(deadline.remaining())
        ssock.do_handshake()
        cipher = None
        proto = None
        try:
            c = ssock.cipher()
            if c:
                cipher = _cipher_name(c[0])
                proto = c[1] if len(c) > 1 else "TLSv1.3"
        except ssl.SSLError:
            proto = "TLSv1.3"
        ders: list[bytes] = []
        getter = getattr(ssock, "get_unverified_chain", None) or getattr(ssock, "getpeercert_chain", None)
        if callable(getter):
            chain = getter() or []
            for item in chain:
                der = _certificate_chain_item_der(item)
                if der is not None:
                    ders.append(der)
        if not ders:
            one = ssock.getpeercert(binary_form=True)
            if one:
                ders.append(one)
        certs = [parse_certificate_der(d) for d in ders]
        notes = cert_downgrade_notes(certs)
        return HandshakeEvidence(
            True, group, "python-ssl", "handshake completed (ServerHello + Finished verified)",
            cipher=cipher, protocol=proto or "TLSv1.3", finished_verified=True,
            certificates=certs, downgrade_notes=notes,
        )
    except (DeadlineExceeded, TimeoutError, socket.timeout):
        return HandshakeEvidence(False, group, "python-ssl", "timeout")
    except ssl.SSLError as exc:
        return HandshakeEvidence(False, group, "python-ssl", f"handshake failed: {getattr(exc, 'reason', None) or exc}")
    except OSError as exc:
        return HandshakeEvidence(False, group, "python-ssl", f"connect failed: {exc.strerror or exc}")
    finally:
        if ssock is not None:
            try:
                ssock.close()
            except OSError:
                pass
        elif sock is not None:
            try:
                sock.close()
            except OSError:
                pass


_HELPER = r'''
import json, ssl, socket, struct, sys
host, port, group, sni, timeout, starttls, openssl_name = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], float(sys.argv[5]), sys.argv[6], sys.argv[7]
ciphersuites = sys.argv[8] if len(sys.argv) > 8 else ""
sni = sni or None
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.maximum_version = ssl.TLSVersion.TLSv1_3
if ciphersuites:
    setter = getattr(ctx, "set_ciphersuites", None)
    if not callable(setter):
        print(json.dumps({"ok": False, "detail": "set_ciphersuites unavailable"}))
        raise SystemExit(0)
    try:
        setter(ciphersuites)
    except Exception as exc:
        print(json.dumps({"ok": False, "detail": "set_ciphersuites: " + type(exc).__name__}))
        raise SystemExit(0)
try:
    ctx.set_groups(openssl_name)
except Exception as exc:
    print(json.dumps({"ok": False, "detail": "set_groups: " + type(exc).__name__}))
    raise SystemExit(0)
sock = socket.create_connection((host, port), timeout=timeout)
sock.settimeout(timeout)
if starttls == "postgres":
    sock.sendall(struct.pack("!II", 8, 80877103))
    if sock.recv(1) != b"S":
        print(json.dumps({"ok": False, "detail": "postgres refused SSLRequest"}))
        raise SystemExit(0)
ss = ctx.wrap_socket(sock, server_hostname=sni, do_handshake_on_connect=False)
ss.settimeout(timeout)
ss.do_handshake()
ciph = ss.cipher()
ders = []
get = getattr(ss, "get_unverified_chain", None)
if callable(get):
    for item in get() or []:
        if isinstance(item, (bytes, bytearray)):
            ders.append(bytes(item).hex())
one = ss.getpeercert(binary_form=True)
if one and not ders:
    ders.append(one.hex())
print(json.dumps({"ok": True, "cipher": None if not ciph else ciph[0], "protocol": None if not ciph else ciph[1], "certs_hex": ders}))
ss.close()
'''


# Capability checks spawn a subprocess; cache the answer per binary (path + mtime + size) so one TLS
# probe does not re-run them for every group. A timed-out check is not cached.
_PY_CAPABLE: dict[tuple[str, int, int], bool] = {}
_OPENSSL_VERSIONS: dict[tuple[str, int, int], tuple[int, ...] | None] = {}
_CAPABILITY_TIMEOUT = 8.0


def _binary_key(path: str) -> tuple[str, int, int] | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (os.path.realpath(path), int(st.st_mtime_ns), int(st.st_size))


def clear_capability_cache() -> None:
    _PY_CAPABLE.clear()
    _OPENSSL_VERSIONS.clear()


def _capability_timeout(deadline: Deadline | None) -> float:
    if deadline is None:
        return _CAPABILITY_TIMEOUT
    # The time actually left, never a fixed floor: a floor would let the child outlive the
    # caller's budget. A tiny budget then ends as a timeout, which is the honest result.
    return min(_CAPABILITY_TIMEOUT, deadline.remaining())


def _openssl35_python(deadline: Deadline | None = None) -> str | None:
    cands = [
        os.environ.get("PQC_HANDSHAKE_PYTHON"),
        os.environ.get("PQC_TEST_PYTHON"),
        shutil.which("python3.15"),
        shutil.which("python3.14"),
        sys.executable,
    ]
    probe = (
        "import ssl,sys; sys.exit(0 if ssl.OPENSSL_VERSION_INFO >= (3,5) "
        "and hasattr(ssl.SSLContext,'set_groups') else 1)"
    )
    for c in cands:
        if not c or not os.path.isfile(c):
            continue
        key = _binary_key(c)
        if key is not None and key in _PY_CAPABLE:
            if _PY_CAPABLE[key]:
                return c
            continue
        # Raises DeadlineExceeded when the caller's budget is already gone: no process is started.
        limit = _capability_timeout(deadline)
        try:
            # Fixed probe script, no shell; c is an operator-set absolute interpreter path (isfile-checked above).
            ok = subprocess.run([c, "-c", probe], capture_output=True,  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-tainted-env-args.dangerous-subprocess-use-tainted-env-args
                                timeout=limit).returncode == 0
        except subprocess.TimeoutExpired:
            if limit < _CAPABILITY_TIMEOUT:
                # The probe was cut short by the caller's budget, not by a slow interpreter:
                # report the timeout instead of "no OpenSSL 3.5+ Python", and start no more probes.
                raise DeadlineExceeded("probe deadline exceeded") from None
            continue
        except OSError:
            continue
        if key is not None:
            _PY_CAPABLE[key] = ok
        if ok:
            return c
    return None


def handshake_helper_python(host: str, port: int, group: str, *, sni: str | None,
                            starttls: str | None, deadline: Deadline,
                            ciphersuites: list[str] | None = None) -> HandshakeEvidence:
    try:
        py = _openssl35_python(deadline)
    except DeadlineExceeded:
        return HandshakeEvidence(False, group, "helper-python", "timeout")
    if not py:
        return HandshakeEvidence(False, group, "helper-python", "no OpenSSL 3.5+ Python for handshake")
    names = GROUP_OPENSSL_NAMES.get(group, (group,))
    last = HandshakeEvidence(False, group, "helper-python", "helper could not offer the group")
    for n in names:
        try:
            left = deadline.remaining()
            args = [py, "-c", _HELPER, host, str(port), group, sni or "",
                    str(left), starttls or "", n]
            if ciphersuites:
                args.append(":".join(ciphersuites))
            proc = subprocess.run(
                args,
                capture_output=True, timeout=deadline.remaining(), check=False,
            )
        except (DeadlineExceeded, subprocess.TimeoutExpired):
            return HandshakeEvidence(False, group, "helper-python", "timeout")
        except OSError as exc:
            return HandshakeEvidence(False, group, "helper-python", f"helper failed: {exc}")
        if proc.returncode != 0:
            last = HandshakeEvidence(False, group, "helper-python", "helper handshake failed")
            continue
        try:
            data = json.loads(proc.stdout.decode("utf-8", "replace") or "{}")
        except json.JSONDecodeError:
            last = HandshakeEvidence(False, group, "helper-python", "helper returned invalid JSON")
            continue
        if not data.get("ok"):
            last = HandshakeEvidence(False, group, "helper-python", str(data.get("detail") or "helper declined"))
            continue
        certs = []
        for hx in data.get("certs_hex") or []:
            try:
                certs.append(parse_certificate_der(bytes.fromhex(hx)))
            except ValueError:
                continue
        return HandshakeEvidence(
            True, group, "helper-python", "handshake completed (ServerHello + Finished verified)",
            cipher=_cipher_name(data.get("cipher")), protocol=data.get("protocol") or "TLSv1.3",
            finished_verified=True, certificates=certs, downgrade_notes=cert_downgrade_notes(certs),
        )
    return last


def _openssl_version() -> tuple[int, ...] | None:
    """Installed `openssl version` numbers, or None if openssl is missing/unreadable (cached per binary)."""
    openssl = shutil.which("openssl")
    if not openssl:
        return None
    key = _binary_key(openssl)
    if key is not None and key in _OPENSSL_VERSIONS:
        return _OPENSSL_VERSIONS[key]
    ver = _read_openssl_version(openssl)
    if key is not None and ver is not _UNKNOWN:
        _OPENSSL_VERSIONS[key] = ver
    return None if ver is _UNKNOWN else ver


_UNKNOWN: Any = object()


def _read_openssl_version(openssl: str) -> Any:
    try:
        out = subprocess.run([openssl, "version"], capture_output=True, text=True, timeout=5)
    except subprocess.TimeoutExpired:
        return _UNKNOWN
    except OSError:
        return None
    # "OpenSSL 3.5.7 ..." / "OpenSSL 3.0.13 ..."
    parts = (out.stdout or "").split()
    if len(parts) < 2:
        return None
    ver = parts[1].split("-")[0]
    nums: list[int] = []
    for p in ver.split("."):
        try:
            nums.append(int(p))
        except ValueError:
            break
    return tuple(nums) if len(nums) >= 2 else None


def group_needs_openssl35(group: str) -> bool:
    """Non-classical groups need OpenSSL 3.5. Classical is an explicit allowlist (not a substring)."""
    return not is_classical_group(group)


def pq_handshake_possible() -> bool:
    """True when this host can complete an ML-KEM handshake (OpenSSL 3.5 CLI or Python 3.15+)."""
    if _openssl_version_ok():
        return True
    return _openssl35_python() is not None


def can_restrict_tls13_ciphers() -> bool:
    """True when a TLS 1.3 ciphersuite list can be offered (set_ciphersuites, helper, or s_client)."""
    if callable(getattr(ssl.SSLContext, "set_ciphersuites", None)):
        return True
    if _openssl35_python() is not None:
        return True
    ver = _openssl_version()
    return ver is not None and ver >= (3, 0)


def _openssl_cli_supports(group: str) -> bool:
    """s_client -groups: OpenSSL 3.5+ for ML-KEM, OpenSSL 3.0+ for classical TLS 1.3."""
    ver = _openssl_version()
    if ver is None:
        return False
    if group_needs_openssl35(group):
        return ver >= (3, 5)
    return ver >= (3, 0)


def _openssl_version_ok() -> bool:
    """True when openssl 3.5+ is on PATH (PQ s_client). Classical groups use `_openssl_cli_supports`."""
    ver = _openssl_version()
    return ver is not None and ver >= (3, 5)


def sclient_connect_arg(host: str, port: int) -> str:
    """Host:port for openssl s_client; IPv6 literals must be [addr]:port."""
    text = (host or "").strip()
    if text.startswith("["):
        return f"{text}:{port}"
    bare = text.split("%")[0]
    if ":" in bare:
        return f"[{text}]:{port}"
    return f"{text}:{port}"


# print_stuff() after SSL_connect returns success (Finished verified).
# `New, TLSv1.3, Cipher is TLS_` is printed earlier and is not used.
_SCLIENT_VERIFY_LINE = re.compile(r"(?m)^Verify return code:\s*\d+\s+\(")
_SCLIENT_HANDSHAKE_BYTES = re.compile(
    r"SSL handshake has read (\d+) bytes and written (\d+) bytes"
)
_SCLIENT_ALERT = re.compile(
    r"(?i)(?:bad record mac|decryption[_ ]failed|decrypt[_ ]error|"
    r"handshake failure|unexpected[_ ]eof|wrong version number|"
    r"sslv3 alert|tlsv1(?:3)? alert|alert fatal|SSL alert number|"
    r"packet length too long|ssl/tls alert)"
)
_SCLIENT_PEM_CERT = re.compile(
    r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.DOTALL,
)
_SCLIENT_DN_LINE = re.compile(
    r"(?m)^(?:depth=\d+|[ \t]*\d+[ \t]+s:|[ \t]*i:|subject=|issuer=)[^\n]*"
)
_SCLIENT_NONE_CIPHER = re.compile(r"Cipher is \(NONE\)|^Cipher\s*:\s*\(NONE\)", re.IGNORECASE | re.MULTILINE)
_SCLIENT_NULL_GROUPS = frozenset({"", "<null>", "none", "(none)", "(null)"})
_SCLIENT_MIN_READ = 64


def _sclient_status_text(text: str) -> str:
    """s_client status lines; PEM certs and DN/subject lines stripped (alerts in those ignored)."""
    return _SCLIENT_DN_LINE.sub("", _SCLIENT_PEM_CERT.sub("", text or ""))


def _sclient_group_ok(group: str | None) -> bool:
    if group is None:
        return False
    return group.strip().lower() not in _SCLIENT_NULL_GROUPS


def _sclient_handshake_completed(text: str, returncode: int) -> bool:
    """True only after s_client verifies Finished and a ServerHello was observed.

    `New, TLSv1.3, Cipher is TLS_` is printed before Finished and is not proof.
    A close_notify before ServerHello can exit 0 with Verify return code and a
    7-byte handshake: require a real read size, a non-null negotiated group,
    and reject `Cipher is (NONE)`.
    """
    if returncode != 0:
        return False
    blob = text or ""
    status = _sclient_status_text(blob)
    if _SCLIENT_ALERT.search(status):
        return False
    if _SCLIENT_NONE_CIPHER.search(status):
        return False
    if not _SCLIENT_VERIFY_LINE.search(status):
        return False
    sizes = _SCLIENT_HANDSHAKE_BYTES.search(status)
    if not sizes or int(sizes.group(1)) < _SCLIENT_MIN_READ:
        return False
    if not _sclient_group_ok(_sclient_negotiated_group(status)):
        return False
    return True


def _normalize_sclient_group(name: str | None) -> str | None:
    if not name:
        return None
    return canonical_group_name(name) or None


def _sclient_negotiated_group(text: str) -> str | None:
    """Group from s_client. PQ prints `Negotiated TLS1.3 group:`; classical prints `Peer Temp Key:`."""
    peer_key = None
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("Negotiated TLS1.3 group:"):
            return _normalize_sclient_group(stripped.split(":", 1)[1].strip())
        if stripped.startswith("Server Temp Key:") or stripped.startswith("Peer Temp Key:"):
            parts = [p.strip() for p in stripped.split(":", 1)[1].split(",") if p.strip()]
            if not parts:
                continue
            peer_key = parts[1] if parts[0].upper() == "ECDH" and len(parts) >= 2 else parts[0]
        elif re.match(r"(?i)^group\s*:", stripped):
            return _normalize_sclient_group(stripped.split(":", 1)[1].strip())
    return _normalize_sclient_group(peer_key)


def handshake_openssl_cli(host: str, port: int, group: str, *, sni: str | None,
                          starttls: str | None, deadline: Deadline,
                          ciphersuites: list[str] | None = None) -> HandshakeEvidence:
    if not _openssl_cli_supports(group):
        need = "openssl 3.5+" if group_needs_openssl35(group) else "openssl 3.0+"
        return HandshakeEvidence(False, group, "openssl-s_client", f"{need} not on PATH")
    names = GROUP_OPENSSL_NAMES.get(group, (group,))
    last = HandshakeEvidence(False, group, "openssl-s_client", "s_client could not offer the group")
    for n in names:
        # One group at a time. Do not pass -brief: it suppresses -showcerts.
        cmd = [
            "openssl", "s_client", "-connect", sclient_connect_arg(host, port),
            "-tls1_3", "-groups", n, "-showcerts",
        ]
        if ciphersuites:
            cmd += ["-ciphersuites", ":".join(ciphersuites)]
        if sni:
            cmd += ["-servername", sni]
        if starttls == "postgres":
            cmd += ["-starttls", "postgres"]
        try:
            # Q then EOF: after Finished, s_client sends the byte and SSL_shutdown.
            # Do not pass -ign_eof: that would hang until our timeout.
            proc = subprocess.run(
                cmd, input=b"Q\n", capture_output=True,
                timeout=deadline.remaining(), check=False,
            )
        except (DeadlineExceeded, subprocess.TimeoutExpired):
            return HandshakeEvidence(False, group, "openssl-s_client", "timeout")
        except OSError as exc:
            return HandshakeEvidence(False, group, "openssl-s_client", f"s_client failed: {exc}")
        blob = (proc.stdout or b"") + b"\n" + (proc.stderr or b"")
        text = blob.decode("utf-8", "replace")
        if not _sclient_handshake_completed(text, proc.returncode):
            last = HandshakeEvidence(False, group, "openssl-s_client", "handshake did not complete")
            if "SSL_CONF_cmd(-groups" in text:
                continue  # this OpenSSL spells the group differently: try the next alias
            break  # the server answered and declined: another alias would only repeat the handshake
        negotiated = _sclient_negotiated_group(text)
        if not _sclient_group_ok(negotiated) or not any(
            group_names_equivalent(negotiated, a) for a in (*names, group, n)
        ):
            last = HandshakeEvidence(
                False, group, "openssl-s_client",
                f"s_client finished but group was {negotiated}",
            )
            continue
        cipher = None
        for line in text.splitlines():
            if line.startswith("Ciphersuite:") or line.startswith("Cipher    :"):
                cipher = _cipher_name(line.split(":", 1)[1].strip())
            elif "Cipher is TLS_" in line:
                cipher = _cipher_name(line.split("Cipher is", 1)[-1].strip())
            elif _SCLIENT_NONE_CIPHER.search(line):
                cipher = None
        certs: list[dict[str, Any]] = []
        pem: list[str] = []
        inside = False
        for line in text.splitlines():
            if "BEGIN CERTIFICATE" in line:
                inside = True
                pem = [line]
            elif inside:
                pem.append(line)
                if "END CERTIFICATE" in line:
                    inside = False
                    block = "\n".join(pem)
                    try:
                        from cryptography import x509
                        from cryptography.hazmat.primitives.serialization import Encoding
                        der = x509.load_pem_x509_certificate(block.encode()).public_bytes(Encoding.DER)
                        certs.append(parse_certificate_der(der))
                    except Exception:
                        pass
        return HandshakeEvidence(
            True, group, "openssl-s_client", "handshake completed (ServerHello + Finished verified)",
            cipher=cipher, protocol="TLSv1.3", finished_verified=True,
            certificates=certs, downgrade_notes=cert_downgrade_notes(certs),
        )
    return last


def complete_handshake(host: str, port: int, group: str, *, sni: str | None = None,
                       starttls: str | None = None, deadline: Deadline | None = None,
                       ciphersuites: list[str] | None = None) -> HandshakeEvidence:
    """Try in-process ssl, then OpenSSL 3.5 Python, then openssl s_client.

    s_client requires OpenSSL 3.5+ only for ML-KEM groups. Classical TLS 1.3
    groups (x25519, secp384r1, …) use OpenSSL 3.0+ `s_client -groups`.
    """
    deadline = deadline or Deadline.after(5.0)
    first = handshake_ssl(host, port, group, sni=sni, starttls=starttls, deadline=deadline,
                          ciphersuites=ciphersuites)
    if first.ok and first.finished_verified:
        return first
    # Don't spend the budget retrying a host that is down or already timed out.
    if first.detail == "timeout" or (first.detail or "").startswith("connect failed"):
        return first
    if not deadline.expired():
        helper = handshake_helper_python(host, port, group, sni=sni, starttls=starttls,
                                         deadline=deadline, ciphersuites=ciphersuites)
        if helper.ok and helper.finished_verified:
            return helper
        if helper.detail == "timeout" or (helper.detail or "").startswith("connect failed"):
            return helper
    if not deadline.expired():
        cli = handshake_openssl_cli(host, port, group, sni=sni, starttls=starttls,
                                    deadline=deadline, ciphersuites=ciphersuites)
        if cli.ok and cli.finished_verified:
            return cli
        return cli
    return first
