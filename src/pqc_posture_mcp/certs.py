# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Certificate inspection: is the signature and key in a chain quantum-vulnerable or PQC?

Works on certificates fetched from an in-scope TLS endpoint or on PEM text the user
pastes. Only public certificates are read. Private keys are refused.

OIDs: NIST CSOR algorithm registration; RFC 9881 (ML-DSA), RFC 9909 (SLH-DSA),
RFC 9935 (ML-KEM), RFC 9802 (HSS/LMS, XMSS, XMSS^MT). Checked 2026-12-07.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import re
import select
import socket
import ssl
import subprocess
import time

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from pqc_posture_mcp.untrusted import sanitize_text, wrap_untrusted

NIST = "2.16.840.1.101.3.4.3."

# oid -> (name, family). Families: ML-DSA, HashML-DSA, SLH-DSA, HashSLH-DSA, ML-KEM, LMS, XMSS.
PQC_OIDS: dict[str, tuple[str, str]] = {
    NIST + "17": ("ML-DSA-44", "ML-DSA"), NIST + "18": ("ML-DSA-65", "ML-DSA"),
    NIST + "19": ("ML-DSA-87", "ML-DSA"),
    NIST + "32": ("HashML-DSA-44-SHA512", "HashML-DSA"), NIST + "33": ("HashML-DSA-65-SHA512", "HashML-DSA"),
    NIST + "34": ("HashML-DSA-87-SHA512", "HashML-DSA"),
    "2.16.840.1.101.3.4.4.1": ("ML-KEM-512", "ML-KEM"), "2.16.840.1.101.3.4.4.2": ("ML-KEM-768", "ML-KEM"),
    "2.16.840.1.101.3.4.4.3": ("ML-KEM-1024", "ML-KEM"),
    "1.2.840.113549.1.9.16.3.17": ("HSS/LMS", "LMS"),
    "1.3.6.1.5.5.7.6.34": ("XMSS", "XMSS"), "1.3.6.1.5.5.7.6.35": ("XMSS^MT", "XMSS"),
}
_SLH = ["sha2-128s", "sha2-128f", "sha2-192s", "sha2-192f", "sha2-256s", "sha2-256f",
        "shake-128s", "shake-128f", "shake-192s", "shake-192f", "shake-256s", "shake-256f"]
for _i, _p in enumerate(_SLH):
    PQC_OIDS[NIST + str(20 + _i)] = (f"SLH-DSA-{_p.upper()}", "SLH-DSA")
    PQC_OIDS[NIST + str(35 + _i)] = (f"HashSLH-DSA-{_p.upper()}", "HashSLH-DSA")

# CNSA 2.0 signature algorithms for certificates (ML-DSA-87; LMS/XMSS for firmware signing).
CNSA2_SIG = {"ML-DSA-87", "HSS/LMS", "XMSS", "XMSS^MT"}

CLASSICAL_OIDS: dict[str, tuple[str, str]] = {
    "1.2.840.113549.1.1.1": ("RSA", "RSA"), "1.2.840.113549.1.1.5": ("sha1WithRSA", "RSA"),
    "1.2.840.113549.1.1.10": ("RSASSA-PSS", "RSA"), "1.2.840.113549.1.1.11": ("sha256WithRSA", "RSA"),
    "1.2.840.113549.1.1.12": ("sha384WithRSA", "RSA"), "1.2.840.113549.1.1.13": ("sha512WithRSA", "RSA"),
    "1.2.840.10045.2.1": ("EC", "ECDSA"), "1.2.840.10045.4.1": ("ecdsa-with-SHA1", "ECDSA"),
    "1.2.840.10045.4.3.2": ("ecdsa-with-SHA256", "ECDSA"), "1.2.840.10045.4.3.3": ("ecdsa-with-SHA384", "ECDSA"),
    "1.2.840.10045.4.3.4": ("ecdsa-with-SHA512", "ECDSA"),
    "1.3.101.112": ("Ed25519", "EdDSA"), "1.3.101.113": ("Ed448", "EdDSA"),  # NOSONAR - X.509 OIDs, not IPs
    "1.3.101.110": ("X25519", "ECDH"), "1.3.101.111": ("X448", "ECDH"),  # NOSONAR - X.509 OIDs, not IPs
    "1.2.840.10040.4.1": ("DSA", "DSA"), "1.2.840.10040.4.3": ("dsa-with-SHA1", "DSA"),
}
WEAK_SIG = {"sha1WithRSA", "ecdsa-with-SHA1", "dsa-with-SHA1"}

MAX_CERTS = 10
_PEM = re.compile(r"-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\r\n \t]+?)-----END CERTIFICATE-----")


CLAIMED_BASIS = "claimed (signatures not verified)"
PQ_GROUP_LIST = "MLKEM1024:SecP384r1MLKEM1024:X25519MLKEM768:SecP256r1MLKEM768:x25519:secp384r1:secp256r1"


class CertError(Exception):
    pass


def classify_oid(oid: str) -> dict:
    if oid in PQC_OIDS:
        name, fam = PQC_OIDS[oid]
        return {"oid": oid, "name": name, "family": fam, "pqc": True, "quantum_vulnerable": False,
                "cnsa2": name in CNSA2_SIG}
    if oid in CLASSICAL_OIDS:
        name, fam = CLASSICAL_OIDS[oid]
        return {"oid": oid, "name": name, "family": fam, "pqc": False, "quantum_vulnerable": True,
                "cnsa2": False, "weak": name in WEAK_SIG}
    return {"oid": oid, "name": "unknown", "family": "unknown", "pqc": False, "quantum_vulnerable": None,
            "cnsa2": False, "note": "Unknown algorithm: treat as quantum-vulnerable until confirmed (M-26-15 App A Sec 2)."}


def _key_size(cert: x509.Certificate) -> tuple[int | None, str | None]:
    try:
        key = cert.public_key()
    except Exception:  # noqa: BLE001 - unsupported key types still have an OID
        return None, None
    if isinstance(key, rsa.RSAPublicKey):
        return key.key_size, None
    if isinstance(key, ec.EllipticCurvePublicKey):
        return key.curve.key_size, key.curve.name
    return None, None


def _name(n: x509.Name) -> str:
    return sanitize_text(n.rfc4514_string(), max_len=300)


def inspect_der(der: bytes, today: dt.datetime | None = None) -> dict:
    try:
        cert = x509.load_der_x509_certificate(der)
    except ValueError as exc:
        raise CertError(f"not a valid X.509 certificate: {exc}") from exc
    now = today or dt.datetime.now(dt.timezone.utc)
    sig = classify_oid(cert.signature_algorithm_oid.dotted_string)
    key = classify_oid(cert.public_key_algorithm_oid.dotted_string)
    size, curve = _key_size(cert)
    if size:
        key["size_bits"] = size
    if curve:
        key["curve"] = curve
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        is_ca = bool(bc.ca)
    except x509.ExtensionNotFound:
        is_ca = False
    nb, na = cert.not_valid_before_utc, cert.not_valid_after_utc
    issues = []
    if sig.get("weak"):
        issues.append(f"{sig['name']} is a SHA-1 signature: replace now, independent of PQC.")
    if key["family"] == "RSA" and size and size < 2048:
        issues.append(f"RSA-{size} is below the 2048-bit minimum.")
    if na < now:
        issues.append("Certificate has expired.")
    return {
        "subject": wrap_untrusted(cert.subject.rfc4514_string(), kind="tls-cert-subject", max_len=240),
        "issuer": wrap_untrusted(cert.issuer.rfc4514_string(), kind="tls-cert-issuer", max_len=240),
        "serial": format(cert.serial_number, "x"),
        "not_before": nb.isoformat(), "not_after": na.isoformat(),
        "days_left": (na - now).days, "self_signed": cert.subject == cert.issuer, "is_ca": is_ca,
        "signature": sig, "public_key": key,
        "sha512_fingerprint": hashlib.sha512(der).hexdigest(),
        "issues": issues,
    }


def chain_verdict(certs: list[dict]) -> dict:
    """Grade a chain by the signatures a relying party checks (the root's self-signature excluded)."""
    if not certs:
        return {"grade": "FAIL", "summary": "No certificates to inspect."}
    checked = [c for c in certs if not (c["self_signed"] and len(certs) > 1)] or certs
    pq = [c["signature"]["pqc"] for c in checked]
    keys_pq = [c["public_key"]["pqc"] for c in checked]
    if all(pq) and all(keys_pq):
        all_cnsa = all(c["signature"]["cnsa2"] for c in checked)
        grade = "PQ-CNSA2" if all_cnsa else "PQ"
        summary = ("Every signature in the chain is ML-DSA-87 (CNSA 2.0)." if all_cnsa else
                   "Every signature in the chain is post-quantum. CNSA 2.0 needs ML-DSA-87.")
    elif any(pq) or any(keys_pq):
        grade = "MIXED"
        summary = "Part of the chain is post-quantum and part is classical. The classical links are still forgeable by a quantum computer."
    else:
        grade = "CLASSICAL"
        summary = ("Every signature is classical (RSA, ECDSA or EdDSA). Not a harvest-now risk, but certificates "
                   "must move to ML-DSA before quantum computers can forge them.")
    return {
        "grade": grade, "summary": summary,
        # Algorithms are read from the certificates' own OID fields. Chains are fetched with
        # CERT_NONE and no signature is checked, so this grades what the chain claims.
        "basis": CLAIMED_BASIS,
        "deadlines": [
            "EO 14412 Sec 4(b): PQC signatures on HVA and high-impact systems by Dec 31, 2031.",
            "OMB M-26-15 phase 4 (2031): digital signatures.",
            "CNSA 2.0: ML-DSA-87 for NSS certificates.",
        ],
        "fact_ids": ["eo14412", "omb-m2615", "pqc-oids", "cnsa2-algorithms"],
    }


def inspect_pem(text: str, today: dt.datetime | None = None) -> dict:
    if "PRIVATE KEY" in text:
        raise CertError("This looks like it contains a private key. Paste only certificates (public). "
                        "Rotate that key if it was shared anywhere.")
    blocks = _PEM.findall(text)
    if not blocks:
        raise CertError("No PEM certificate found (expected -----BEGIN CERTIFICATE-----).")
    if len(blocks) > MAX_CERTS:
        raise CertError(f"At most {MAX_CERTS} certificates per call.")
    import base64
    certs = [inspect_der(base64.b64decode("".join(b.split())), today) for b in blocks]
    return {"source": "pem", "verification": CLAIMED_BASIS, "count": len(certs), "certificates": certs,
            "verdict": chain_verdict(certs)}


def _handshake_by(tls: ssl.SSLSocket, end: float) -> None:
    """Non-blocking handshake with one overall deadline (a byte-dripping server cannot stall it)."""
    tls.setblocking(False)
    while True:
        left = end - time.monotonic()
        if left <= 0:
            raise TimeoutError("TLS handshake deadline exceeded")
        try:
            tls.do_handshake()
            return
        except ssl.SSLWantReadError:
            select.select([tls], [], [], left)
        except ssl.SSLWantWriteError:
            select.select([], [tls], [], left)


def fetch_chain(addr: str, port: int, sni: str | None, timeout: float) -> list[bytes]:
    """Complete a TLS handshake without verification and return the DER chain the server sent.

    `timeout` bounds the whole connect + handshake, not each read.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # NOSONAR - intentional unverified TLS probe to inspect peer certs
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3  # project policy: TLS 1.3 floor (CNSA 2.0, NIST SP 800-52r2)
    ctx.check_hostname = False  # NOSONAR - intentional unverified TLS probe to inspect peer certs
    ctx.verify_mode = ssl.CERT_NONE  # NOSONAR - intentional unverified TLS probe to inspect peer certs
    end = time.monotonic() + timeout
    try:
        with socket.create_connection((addr, port), timeout=timeout) as raw, \
                ctx.wrap_socket(raw, server_hostname=sni, do_handshake_on_connect=False) as tls:
            _handshake_by(tls, end)
            chain = []
            getter = getattr(tls, "get_unverified_chain", None)
            if getter is not None:
                chain = list(getter() or [])
            if not chain:
                leaf = tls.getpeercert(binary_form=True)
                chain = [leaf] if leaf else []
    except (OSError, ssl.SSLError) as exc:
        raise CertError(f"TLS handshake failed: {exc.__class__.__name__}: {str(exc)[:200]}. This check only "
                        "speaks TLS 1.3, so a server without it fails here; run pqc_probe_tls_versions to confirm, "
                        "which is itself a CNSA 2.0 finding. If the server uses ML-DSA certificates, this host's "
                        "OpenSSL may be too old to complete the handshake. Either way, paste the PEM chain "
                        "instead.") from exc
    if not chain:
        raise CertError("The server sent no certificate.")
    return chain[:MAX_CERTS]


def fetch_chain_sclient(addr: str, port: int, sni: str | None, timeout: float) -> list[bytes]:
    """Fetch the chain with the probe's PQ-capable path: OpenSSL 3.5+ `s_client -showcerts`
    offering the ML-KEM groups (servers that only accept MLKEM1024 refuse Python's ssl)."""
    from pqc_posture_mcp.tls_handshake import _openssl_version_ok, sclient_connect_arg

    if not _openssl_version_ok():
        raise CertError("no OpenSSL 3.5+ CLI on PATH for a post-quantum handshake")
    cmd = ["openssl", "s_client", "-connect", sclient_connect_arg(addr, port), "-tls1_3",
           "-groups", PQ_GROUP_LIST, "-showcerts"]
    if sni:
        cmd += ["-servername", sni]
    if timeout <= 0:
        raise CertError("TLS handshake timed out (OpenSSL 3.5 s_client): no time left")
    try:
        proc = subprocess.run(cmd, input=b"Q\n", capture_output=True, timeout=timeout, check=False)  # noqa: S603
    except subprocess.TimeoutExpired as exc:
        raise CertError("TLS handshake timed out (OpenSSL 3.5 s_client)") from exc
    except OSError as exc:
        raise CertError(f"s_client failed: {type(exc).__name__}") from exc
    text = (proc.stdout or b"").decode("utf-8", "replace")
    import base64
    ders: list[bytes] = []
    for block in _PEM.findall(text)[:MAX_CERTS]:
        try:
            ders.append(base64.b64decode("".join(block.split())))
        except ValueError:
            continue
    if not ders:
        raise CertError("OpenSSL 3.5 s_client received no certificate")
    return ders


def inspect_endpoint(addr: str, port: int, sni: str | None, timeout: float) -> dict:
    method = "python-ssl"
    end = time.monotonic() + timeout
    try:
        chain = fetch_chain(addr, port, sni, timeout)
    except CertError as first:
        # Python's ssl may lack ML-KEM groups (and some servers offer nothing else). Reuse the
        # probe's capable handshake path before giving up; keep the original error if it fails too.
        left = end - time.monotonic()
        if "timed out" in str(first).lower() or "deadline" in str(first).lower() or left < 0.3:
            raise
        try:
            chain = fetch_chain_sclient(addr, port, sni, left)
            method = "openssl-s_client"
        except CertError:
            raise first from None
    certs = [inspect_der(d) for d in chain]
    return {"source": "tls", "fetch_method": method, "verification": CLAIMED_BASIS,
            "peer_authentication": "not_performed",
            "count": len(certs), "certificates": certs, "verdict": chain_verdict(certs)}
