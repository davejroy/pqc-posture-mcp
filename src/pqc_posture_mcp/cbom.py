# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""CycloneDX 1.6 cryptography bill of materials (CBOM) export.

Assets are stored by `store.Store`; this module turns them into a CycloneDX 1.6
BOM whose components have type `cryptographic-asset`. Algorithm components are
generated from the catalogue below and referenced by bom-ref from protocols,
certificates and key material. The export carries a SHA-512 digest of its
canonical JSON so a stored copy can be checked later.

OIDs: NIST CSOR (ML-KEM 2.16.840.1.101.3.4.4.x, ML-DSA 2.16.840.1.101.3.4.3.17-19,
AES/SHA 2.16.840.1.101.3.4.1/.2), RFC 8410 (X25519/Ed25519), SEC 2 (secp384r1),
RFC 8708 (HSS/LMS), RFC 8103 (ChaCha20-Poly1305), RFC 4231 (HMAC-SHA-2).
Hybrid TLS groups and SSH KEX names have no OIDs; they are modelled as
`combiner` components named by their IANA registry names.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import uuid
from collections import Counter
from datetime import UTC, datetime

from pqc_posture_mcp import __version__

# name -> algorithmProperties extras (+ oid). nist = NIST PQC security category (0 = none).
ALGORITHMS: dict[str, dict] = {
    "ML-KEM-1024": {"primitive": "kem", "parameterSetIdentifier": "1024", "oid": "2.16.840.1.101.3.4.4.3", "nist": 5, "classical": 256, "functions": ["keygen", "encapsulate", "decapsulate"]},
    "ML-KEM-768": {"primitive": "kem", "parameterSetIdentifier": "768", "oid": "2.16.840.1.101.3.4.4.2", "nist": 3, "classical": 192, "functions": ["keygen", "encapsulate", "decapsulate"]},
    "ML-KEM-512": {"primitive": "kem", "parameterSetIdentifier": "512", "oid": "2.16.840.1.101.3.4.4.1", "nist": 1, "classical": 128, "functions": ["keygen", "encapsulate", "decapsulate"]},
    "ML-DSA-87": {"primitive": "signature", "parameterSetIdentifier": "87", "oid": "2.16.840.1.101.3.4.3.19", "nist": 5, "classical": 256, "functions": ["keygen", "sign", "verify"]},
    "ML-DSA-65": {"primitive": "signature", "parameterSetIdentifier": "65", "oid": "2.16.840.1.101.3.4.3.18", "nist": 3, "classical": 192, "functions": ["keygen", "sign", "verify"]},
    "ML-DSA-44": {"primitive": "signature", "parameterSetIdentifier": "44", "oid": "2.16.840.1.101.3.4.3.17", "nist": 2, "classical": 128, "functions": ["keygen", "sign", "verify"]},
    "LMS": {"primitive": "signature", "oid": "1.2.840.113549.1.9.16.3.17", "functions": ["sign", "verify"]},
    "XMSS": {"primitive": "signature", "oid": "1.3.6.1.5.5.7.6.34", "functions": ["sign", "verify"]},
    "SLH-DSA-SHA2-128s": {"primitive": "signature", "parameterSetIdentifier": "128s", "oid": "2.16.840.1.101.3.4.3.20", "nist": 1, "classical": 128, "functions": ["keygen", "sign", "verify"]},
    "SLH-DSA-SHA2-256f": {"primitive": "signature", "parameterSetIdentifier": "256f", "oid": "2.16.840.1.101.3.4.3.25", "nist": 5, "classical": 256, "functions": ["keygen", "sign", "verify"]},
    "SecP384r1MLKEM1024": {"primitive": "combiner", "nist": 5, "classical": 192, "functions": ["keygen", "encapsulate", "decapsulate"]},
    "X25519MLKEM768": {"primitive": "combiner", "nist": 3, "classical": 128, "functions": ["keygen", "encapsulate", "decapsulate"]},
    "SecP256r1MLKEM768": {"primitive": "combiner", "nist": 3, "classical": 128, "functions": ["keygen", "encapsulate", "decapsulate"]},
    "mlkem1024-sha384": {"primitive": "kem", "parameterSetIdentifier": "1024", "nist": 5, "classical": 256, "functions": ["encapsulate", "decapsulate"]},
    "mlkem1024nistp384-sha384": {"primitive": "combiner", "nist": 5, "classical": 192, "functions": ["encapsulate", "decapsulate"]},
    "mlkem768x25519-sha256": {"primitive": "combiner", "nist": 3, "classical": 128, "functions": ["encapsulate", "decapsulate"]},
    "mlkem768nistp256-sha256": {"primitive": "combiner", "nist": 3, "classical": 128, "functions": ["encapsulate", "decapsulate"]},
    "sntrup761x25519-sha512": {"primitive": "combiner", "classical": 128, "functions": ["encapsulate", "decapsulate"]},
    "X25519": {"primitive": "key-agree", "curve": "Curve25519", "oid": "1.3.101.110", "nist": 0, "classical": 128, "functions": ["keygen", "keyderive"]},  # NOSONAR - X.509 OID, not IP
    "X448": {"primitive": "key-agree", "curve": "Curve448", "oid": "1.3.101.111", "nist": 0, "classical": 224, "functions": ["keygen", "keyderive"]},  # NOSONAR - X.509 OID, not IP
    "ECDH-P521": {"primitive": "key-agree", "curve": "secp521r1", "oid": "1.3.132.0.35", "nist": 0, "classical": 256, "functions": ["keygen", "keyderive"]},
    "ECDH-P384": {"primitive": "key-agree", "curve": "secp384r1", "oid": "1.3.132.0.34", "nist": 0, "classical": 192, "functions": ["keygen", "keyderive"]},
    "ECDH-P256": {"primitive": "key-agree", "curve": "secp256r1", "oid": "1.2.840.10045.3.1.7", "nist": 0, "classical": 128, "functions": ["keygen", "keyderive"]},
    "ECDSA-P521-SHA512": {"primitive": "signature", "curve": "secp521r1", "oid": "1.2.840.10045.4.3.4", "nist": 0, "classical": 256, "functions": ["sign", "verify"]},
    "ECDSA-P384-SHA384": {"primitive": "signature", "curve": "secp384r1", "oid": "1.2.840.10045.4.3.3", "nist": 0, "classical": 192, "functions": ["sign", "verify"]},
    "ECDSA-P256-SHA256": {"primitive": "signature", "curve": "secp256r1", "oid": "1.2.840.10045.4.3.2", "nist": 0, "classical": 128, "functions": ["sign", "verify"]},
    "Ed25519": {"primitive": "signature", "curve": "Edwards25519", "oid": "1.3.101.112", "nist": 0, "classical": 128, "functions": ["sign", "verify"]},  # NOSONAR - X.509 OID, not IP
    "Ed448": {"primitive": "signature", "curve": "Edwards448", "oid": "1.3.101.113", "nist": 0, "classical": 224, "functions": ["sign", "verify"]},  # NOSONAR - X.509 OID, not IP
    "DSA": {"primitive": "signature", "oid": "1.2.840.10040.4.1", "nist": 0, "classical": 0, "functions": ["sign", "verify"]},
    "RSA-1024": {"primitive": "signature", "parameterSetIdentifier": "1024", "oid": "1.2.840.113549.1.1.1", "nist": 0, "classical": 80, "functions": ["sign", "verify"]},
    "RSA-2048": {"primitive": "signature", "parameterSetIdentifier": "2048", "oid": "1.2.840.113549.1.1.1", "nist": 0, "classical": 112, "functions": ["sign", "verify"]},
    "RSA-3072": {"primitive": "signature", "parameterSetIdentifier": "3072", "oid": "1.2.840.113549.1.1.1", "nist": 0, "classical": 128, "functions": ["sign", "verify"]},
    "RSA-4096": {"primitive": "signature", "parameterSetIdentifier": "4096", "oid": "1.2.840.113549.1.1.1", "nist": 0, "classical": 152, "functions": ["sign", "verify"]},
    "AES-256-GCM": {"primitive": "ae", "parameterSetIdentifier": "256", "mode": "gcm", "oid": "2.16.840.1.101.3.4.1.46", "nist": 5, "classical": 256, "functions": ["encrypt", "decrypt"]},
    "AES-128-GCM": {"primitive": "ae", "parameterSetIdentifier": "128", "mode": "gcm", "oid": "2.16.840.1.101.3.4.1.6", "nist": 1, "classical": 128, "functions": ["encrypt", "decrypt"]},
    "AES-256-CBC": {"primitive": "block-cipher", "parameterSetIdentifier": "256", "mode": "cbc", "oid": "2.16.840.1.101.3.4.1.42", "nist": 5, "classical": 256, "functions": ["encrypt", "decrypt"]},
    "AES-128-CBC": {"primitive": "block-cipher", "parameterSetIdentifier": "128", "mode": "cbc", "oid": "2.16.840.1.101.3.4.1.2", "nist": 1, "classical": 128, "functions": ["encrypt", "decrypt"]},
    "AES-256-ECB": {"primitive": "block-cipher", "parameterSetIdentifier": "256", "mode": "ecb", "oid": "2.16.840.1.101.3.4.1.41", "nist": 0, "classical": 0, "functions": ["encrypt", "decrypt"]},
    "AES-128-ECB": {"primitive": "block-cipher", "parameterSetIdentifier": "128", "mode": "ecb", "oid": "2.16.840.1.101.3.4.1.1", "nist": 0, "classical": 0, "functions": ["encrypt", "decrypt"]},
    "AES-256-XTS": {"primitive": "block-cipher", "parameterSetIdentifier": "256", "mode": "other", "nist": 5, "classical": 256, "functions": ["encrypt", "decrypt"]},
    "ChaCha20-Poly1305": {"primitive": "ae", "oid": "1.2.840.113549.1.9.16.3.18", "classical": 256, "functions": ["encrypt", "decrypt"]},
    "3DES": {"primitive": "block-cipher", "mode": "cbc", "oid": "1.2.840.113549.3.7", "nist": 0, "classical": 112, "functions": ["encrypt", "decrypt"]},
    "DES": {"primitive": "block-cipher", "mode": "cbc", "oid": "1.3.14.3.2.7", "nist": 0, "classical": 56, "functions": ["encrypt", "decrypt"]},
    "RC4": {"primitive": "stream-cipher", "oid": "1.2.840.113549.3.4", "nist": 0, "classical": 0, "functions": ["encrypt", "decrypt"]},
    "Blowfish": {"primitive": "block-cipher", "nist": 0, "classical": 64, "functions": ["encrypt", "decrypt"]},
    "SHA-512": {"primitive": "hash", "oid": "2.16.840.1.101.3.4.2.3", "nist": 4, "classical": 256, "functions": ["digest"]},
    "SHA-384": {"primitive": "hash", "oid": "2.16.840.1.101.3.4.2.2", "nist": 4, "classical": 192, "functions": ["digest"]},
    "SHA-256": {"primitive": "hash", "oid": "2.16.840.1.101.3.4.2.1", "nist": 2, "classical": 128, "functions": ["digest"]},
    "SHA-1": {"primitive": "hash", "oid": "1.3.14.3.2.26", "nist": 0, "classical": 0, "functions": ["digest"]},
    "MD5": {"primitive": "hash", "oid": "1.2.840.113549.2.5", "nist": 0, "classical": 0, "functions": ["digest"]},
    "HMAC-SHA-512": {"primitive": "mac", "oid": "1.2.840.113549.2.11", "classical": 256, "functions": ["tag"]},
    "HMAC-SHA-384": {"primitive": "mac", "oid": "1.2.840.113549.2.10", "classical": 192, "functions": ["tag"]},
    "HMAC-SHA-256": {"primitive": "mac", "oid": "1.2.840.113549.2.9", "classical": 128, "functions": ["tag"]},
    "BLAKE2s": {"primitive": "hash", "classical": 128, "functions": ["digest"]},
}

# Names seen in probes and configs -> catalogue names
ALIASES: dict[str, list[str]] = {
    "mlkem1024": ["ML-KEM-1024"], "mlkem768": ["ML-KEM-768"], "mlkem512": ["ML-KEM-512"],
    "secp384r1mlkem1024": ["SecP384r1MLKEM1024"], "x25519mlkem768": ["X25519MLKEM768"],
    "secp256r1mlkem768": ["SecP256r1MLKEM768"],
    "x25519": ["X25519"], "curve25519": ["X25519"], "secp384r1": ["ECDH-P384"], "p-384": ["ECDH-P384"],
    "secp256r1": ["ECDH-P256"], "prime256v1": ["ECDH-P256"], "p-256": ["ECDH-P256"],
    "tls_aes_256_gcm_sha384": ["AES-256-GCM", "SHA-384"], "tls_aes_128_gcm_sha256": ["AES-128-GCM", "SHA-256"],
    "tls_chacha20_poly1305_sha256": ["ChaCha20-Poly1305", "SHA-256"],
    "aes256-gcm@openssh.com": ["AES-256-GCM"], "aes128-gcm@openssh.com": ["AES-128-GCM"],
    "chacha20-poly1305@openssh.com": ["ChaCha20-Poly1305"],
    "curve25519-sha256": ["X25519", "SHA-256"], "curve25519-sha256@libssh.org": ["X25519", "SHA-256"],
    "ecdh-sha2-nistp384": ["ECDH-P384", "SHA-384"], "ecdh-sha2-nistp256": ["ECDH-P256", "SHA-256"],
    "sntrup761x25519-sha512@openssh.com": ["sntrup761x25519-sha512"],
    "ssh-ed25519": ["Ed25519"], "ecdsa-sha2-nistp384": ["ECDSA-P384-SHA384"],
    "aes256gcm16": ["AES-256-GCM"], "prfsha384": ["HMAC-SHA-384"], "prfsha512": ["HMAC-SHA-512"],
    "ecp384": ["ECDH-P384"], "ke1_mlkem1024": ["ML-KEM-1024"], "mlkem1024_ke": ["ML-KEM-1024"],
    "wireguard-noise": ["X25519", "ChaCha20-Poly1305", "BLAKE2s"],
    "ecdsa-p384": ["ECDSA-P384-SHA384"], "es384": ["ECDSA-P384-SHA384"],
    "ecdsa-p256": ["ECDSA-P256-SHA256"], "es256": ["ECDSA-P256-SHA256"],
    "ecdsa-p521": ["ECDSA-P521-SHA512"], "es512": ["ECDSA-P521-SHA512"],
    "secp521r1": ["ECDH-P521"], "p-521": ["ECDH-P521"],
    "sha1": ["SHA-1"], "md5": ["MD5"], "tripledes": ["3DES"], "desede": ["3DES"],
    "arcfour": ["RC4"], "hs256": ["HMAC-SHA-256"], "hs384": ["HMAC-SHA-384"], "hs512": ["HMAC-SHA-512"],
}
_CANON = {k.lower(): k for k in ALGORITHMS}

PROTOCOL_TYPES = ("tls", "ssh", "ipsec", "ike", "wireguard", "other")
ASSET_TYPES = ("protocol", "algorithm", "certificate", "related-crypto-material")
MATERIAL_TYPES = ("private-key", "public-key", "secret-key", "key", "shared-secret", "token", "credential", "password", "other")
_HEX512 = re.compile(r"^[0-9a-fA-F]{128}$")


def canonical_algorithms(names: list[str]) -> tuple[list[str], list[str]]:
    """Map free names to catalogue names. Returns (known, unknown)."""
    known: list[str] = []
    unknown: list[str] = []
    for raw in names:
        n = raw.strip()
        if not n:
            continue
        hit = ALIASES.get(n.lower()) or ([_CANON[n.lower()]] if n.lower() in _CANON else None)
        if hit:
            known.extend(h for h in hit if h not in known)
        elif n not in unknown:
            unknown.append(n)
    return known, unknown


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def _alg_ref(name: str) -> str:
    return f"crypto/algorithm/{_slug(name)}"


def _alg_component(name: str) -> dict:
    meta = ALGORITHMS.get(name)
    props: dict = {}
    comp: dict = {"type": "cryptographic-asset", "bom-ref": _alg_ref(name), "name": name,
                  "cryptoProperties": {"assetType": "algorithm"}}
    if meta is None:
        props = {"primitive": "unknown"}
    else:
        props["primitive"] = meta["primitive"]
        for key in ("parameterSetIdentifier", "curve", "mode"):
            if key in meta:
                props[key] = meta[key]
        props["executionEnvironment"] = "software-plain-ram"
        props["implementationPlatform"] = "generic"
        props["cryptoFunctions"] = meta["functions"]
        if "classical" in meta:
            props["classicalSecurityLevel"] = meta["classical"]
        if "nist" in meta:
            props["nistQuantumSecurityLevel"] = meta["nist"]
        if "oid" in meta:
            comp["cryptoProperties"]["oid"] = meta["oid"]
    comp["cryptoProperties"]["algorithmProperties"] = props
    return comp


def _properties(asset: dict) -> list[dict]:
    out = []
    for key in ("grade", "location", "exception_id", "owner", "profile", "notes", "source"):
        if asset.get(key):
            out.append({"name": f"pqc:{key}", "value": str(asset[key])})
    if asset.get("identity_unparsed"):
        out.append({"name": "pqc:identity-unparsed", "value": "true"})
    if asset.get("legacy_location"):
        out.append({"name": "pqc:legacy-location", "value": "true"})
    if asset.get("backslide"):
        out.append({"name": "pqc:backslide", "value": "true"})
    if asset.get("previous_grade"):
        out.append({"name": "pqc:previous-grade", "value": str(asset["previous_grade"])})
    if asset.get("backslide_acks"):
        out.append({"name": "pqc:backslide-acks", "value": json.dumps(asset["backslide_acks"], sort_keys=True)})
    if asset.get("cert_label"):
        out.append({"name": "pqc:cert-label", "value": str(asset["cert_label"])})
    if asset.get("leaf_cert"):
        out.append({"name": "pqc:leaf-cert", "value": json.dumps(asset["leaf_cert"], sort_keys=True)})
    if asset.get("cert_downgrade_notes"):
        out.append({"name": "pqc:cert-downgrade-notes",
                    "value": json.dumps(asset["cert_downgrade_notes"], sort_keys=True)})
    if asset.get("pq_only") is True:
        out.append({"name": "pqc:pq-only", "value": "true"})
    elif asset.get("pq_only") is False:
        out.append({"name": "pqc:pq-only", "value": "false"})
    for name in asset.get("unknown_algorithms", []):
        out.append({"name": "pqc:unmapped-algorithm", "value": name})
    return out


def _asset_component(asset: dict) -> dict:
    atype = asset["asset_type"]
    refs = [_alg_ref(a) for a in asset.get("algorithms", [])]
    comp: dict = {"type": "cryptographic-asset", "bom-ref": f"crypto/{atype}/{asset['id']}",
                  "name": asset["name"], "cryptoProperties": {"assetType": atype}}
    if asset.get("description"):
        comp["description"] = asset["description"]
    cp = comp["cryptoProperties"]
    if atype == "protocol":
        ptype = asset.get("protocol") or "other"
        pp: dict = {"type": ptype if ptype in ("tls", "ssh", "ipsec", "ike") else "other"}
        if asset.get("version"):
            pp["version"] = asset["version"]
        suites = []
        for s in asset.get("cipher_suites", []):
            known, _ = canonical_algorithms([s])
            suites.append({"name": s, "algorithms": [_alg_ref(k) for k in known]})
        if suites:
            pp["cipherSuites"] = suites
        if refs:
            pp["cryptoRefArray"] = refs
        cp["protocolProperties"] = pp
        if ptype == "wireguard":
            comp.setdefault("properties", []).append({"name": "pqc:protocol", "value": "wireguard"})
    elif atype == "algorithm":
        # the asset *is* an algorithm instance: reuse the catalogue entry when possible
        base = asset.get("algorithms", [asset["name"]])[0] if asset.get("algorithms") else asset["name"]
        cp.update(_alg_component(base)["cryptoProperties"])
    elif atype == "certificate":
        cert: dict = {"certificateFormat": "X.509"}
        for src, dst in (("subject", "subjectName"), ("issuer", "issuerName"),
                         ("not_before", "notValidBefore"), ("not_after", "notValidAfter")):
            if asset.get(src):
                cert[dst] = asset[src]
        if refs:
            cert["signatureAlgorithmRef"] = refs[0]
        cp["certificateProperties"] = cert
        if asset.get("sha512_fingerprint"):
            comp["hashes"] = [{"alg": "SHA-512", "content": asset["sha512_fingerprint"].lower()}]
    else:
        rcm: dict = {"type": asset.get("material_type") or "other"}
        if asset.get("size_bits"):
            rcm["size"] = int(asset["size_bits"])
        if refs:
            rcm["algorithmRef"] = refs[0]
        if asset.get("storage"):
            rcm["securedBy"] = {"mechanism": asset["storage"]}
        cp["relatedCryptoMaterialProperties"] = rcm
    props = _properties(asset)
    if props:
        comp.setdefault("properties", []).extend(props)
    return comp


# Hybrid combiner -> constituent primitive algorithms (for CycloneDX dependencies & assumption diversity)
COMBINER_CONSTITUENTS: dict[str, tuple[str, ...]] = {
    "SecP384r1MLKEM1024": ("ECDH-P384", "ML-KEM-1024"),
    "X25519MLKEM768": ("X25519", "ML-KEM-768"),
    "SecP256r1MLKEM768": ("ECDH-P256", "ML-KEM-768"),
    "mlkem1024nistp384-sha384": ("ECDH-P384", "ML-KEM-1024", "SHA-384"),
    "mlkem768x25519-sha256": ("X25519", "ML-KEM-768", "SHA-256"),
    "mlkem768nistp256-sha256": ("ECDH-P256", "ML-KEM-768", "SHA-256"),
    "sntrup761x25519-sha512": ("X25519", "SHA-512"),
}

# Mathematical hard-problem assumption family per algorithm (for diversity & HAWK/HQC risk analysis)
ASSUMPTION_FAMILY: dict[str, str] = {
    "ML-KEM-1024": "module-lwe", "ML-KEM-768": "module-lwe", "ML-KEM-512": "module-lwe",
    "mlkem1024-sha384": "module-lwe",
    "ML-DSA-87": "module-lwe-sis", "ML-DSA-65": "module-lwe-sis", "ML-DSA-44": "module-lwe-sis",
    "LMS": "hash-based", "XMSS": "hash-based",
    "SLH-DSA-SHA2-128s": "hash-based", "SLH-DSA-SHA2-256f": "hash-based",
    "sntrup761x25519-sha512": "ntru-prime",
    "X25519": "ecdlp", "X448": "ecdlp", "ECDH-P521": "ecdlp", "ECDH-P384": "ecdlp", "ECDH-P256": "ecdlp",
    "ECDSA-P521-SHA512": "ecdlp", "ECDSA-P384-SHA384": "ecdlp", "ECDSA-P256-SHA256": "ecdlp",
    "Ed25519": "ecdlp", "Ed448": "ecdlp",
    "DSA": "dlp",
    "RSA-1024": "integer-factoring", "RSA-2048": "integer-factoring",
    "RSA-3072": "integer-factoring", "RSA-4096": "integer-factoring",
    "AES-256-GCM": "symmetric-block", "AES-128-GCM": "symmetric-block",
    "AES-256-CBC": "symmetric-block", "AES-128-CBC": "symmetric-block",
    "AES-256-ECB": "symmetric-block", "AES-128-ECB": "symmetric-block",
    "AES-256-XTS": "symmetric-block", "3DES": "symmetric-block", "DES": "symmetric-block", "Blowfish": "symmetric-block",
    "ChaCha20-Poly1305": "symmetric-stream", "RC4": "symmetric-stream",
    "SHA-512": "hash-function", "SHA-384": "hash-function", "SHA-256": "hash-function",
    "SHA-1": "hash-function", "MD5": "hash-function",
    "HMAC-SHA-512": "hash-function", "HMAC-SHA-384": "hash-function", "HMAC-SHA-256": "hash-function",
    "BLAKE2s": "hash-function",
}


# Name-pattern classifier used by assumption_diversity so lowercase, parameter-set and hybrid names
# (ml-kem-768, HQC-256, SLH-DSA-SHAKE-256s, sntrup761x25519-sha512, X25519MLKEM768) all resolve.
# Each pattern adds its family once per algorithm name; hybrids therefore count every constituent.
_FAMILY_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"ml-?kem|kyber"), "module-lwe"),
    (re.compile(r"ml-?dsa|dilithium"), "module-lwe-sis"),
    (re.compile(r"slh-?dsa|sphincs|xmss|(?<![a-z])(?:lms|hss)(?![a-z])"), "hash-based"),
    (re.compile(r"hqc|mceliece|(?<![a-z])bike(?![a-z])"), "code-based"),
    (re.compile(r"sntrup|ntru-?prime|ntrulpr"), "ntru-prime"),
    (re.compile(r"falcon|fn-?dsa"), "ntru-lattice"),
    (re.compile(r"frodo"), "plain-lwe"),
    (re.compile(r"x25519|x448|ed25519|ed448|ecdh|ecdsa|secp\d|nistp\d|prime256|(?<![a-z])p-?(?:256|384|521)(?![0-9])|brainpool"),
     "ecdlp"),
    (re.compile(r"(?<![a-z])rsa"), "integer-factoring"),
)
PQ_FAMILIES = frozenset({"module-lwe", "module-lwe-sis", "hash-based", "code-based", "ntru-prime", "ntru-lattice", "plain-lwe"})
# Single-family PQ concentration threshold for the monoculture warning (HHI over PQ families).
HHI_MONOCULTURE_THRESHOLD = 0.85


def algorithm_families(name: str) -> set[str]:
    """Hard-problem families an algorithm (or hybrid combiner) name relies on."""
    low = str(name or "").strip().lower()
    fams = {fam for pat, fam in _FAMILY_PATTERNS if pat.search(low)}
    if not fams:
        exact = ASSUMPTION_FAMILY.get(name) or next(
            (v for k, v in ASSUMPTION_FAMILY.items() if k.lower() == low), None)
        if exact:
            fams.add(exact)
    return fams


def assumption_diversity(assets: list[dict]) -> dict:
    """Compute cryptographic hard-problem assumption diversity across CBOM assets.

    Decomposes hybrid combiners into their constituent families (case-insensitive name patterns)
    and computes over asymmetric/PQ families:
    - Shannon entropy H = -sum(p_i * ln(p_i))
    - Effective number of independent assumptions N_eff = exp(H)
    - Herfindahl-Hirschman Concentration Index HHI = sum(p_i^2) in [0, 1]
    HHI >= 0.85 over the PQ families warns of single-assumption concentration (e.g., 100% lattice
    with no hash-based, code-based/HQC, or PSK hedge). Unclassified algorithm names are listed.
    """
    counts: Counter[str] = Counter()
    pq_counts: Counter[str] = Counter()
    asym_families = PQ_FAMILIES | {"ecdlp", "integer-factoring"}
    unclassified: set[str] = set()

    for a in assets:
        for alg in a.get("algorithms") or []:
            fams = algorithm_families(str(alg))
            if not fams and str(alg).strip() and not any(
                str(alg).lower().startswith(p) for p in ("aes", "sha", "hmac", "chacha", "blake", "3des", "des", "rc4",
                                                         "md5", "blowfish", "dsa", "hkdf", "poly1305")):
                unclassified.add(str(alg)[:80])
            for fam in fams:
                if fam in asym_families:
                    counts[fam] += 1
                if fam in PQ_FAMILIES:
                    pq_counts[fam] += 1

    def _metrics(c: Counter[str]) -> dict:
        tot = sum(c.values())
        if tot == 0:
            return {"total": 0, "families": {}, "shannon_entropy": 0.0, "effective_families": 0.0, "hhi": 0.0}
        probs = [v / tot for v in c.values()]
        h = -sum(p * math.log(p) for p in probs if p > 0)
        if abs(h) < 1e-12:
            h = 0.0
        hhi = sum(p * p for p in probs)
        return {
            "total": tot,
            "families": dict(sorted(c.items())),
            "shannon_entropy": round(h, 4),
            "effective_families": round(math.exp(h), 2),
            "hhi": round(hhi, 4),
        }

    overall = _metrics(counts)
    pq_only = _metrics(pq_counts)
    warnings: list[str] = []
    if pq_only["total"] > 0 and pq_only["hhi"] >= HHI_MONOCULTURE_THRESHOLD:
        warnings.append(
            f"Single PQ assumption concentration (HHI >= {HHI_MONOCULTURE_THRESHOLD}): PQ assets rely mostly on one mathematical family "
            "(e.g., Module-LWE). Maintain crypto-agility for non-lattice backups (HQC FIPS 207, LMS/XMSS, RFC 8784 PPK)."
        )
    if overall["total"] > 0 and pq_only["total"] == 0:
        warnings.append("Zero post-quantum hard-problem families present in CBOM (100% classical ECDLP/RSA).")
    return {
        "asymmetric": overall,
        "post_quantum": pq_only,
        "hhi_monoculture_threshold": HHI_MONOCULTURE_THRESHOLD,
        "unclassified_algorithms": sorted(unclassified)[:50],
        "warnings": warnings,
    }


def build_bom(assets: list[dict], system_name: str = "my-environment",
              high_water: list[dict] | None = None) -> dict:
    alg_names: list[str] = []

    def _add_alg(n: str) -> None:
        if n not in alg_names:
            alg_names.append(n)

    for a in assets:
        if a["asset_type"] == "algorithm":
            continue
        for n in a.get("algorithms", []):
            _add_alg(n)
            for sub in COMBINER_CONSTITUENTS.get(n, ()):
                _add_alg(sub)

    components = [_alg_component(n) for n in alg_names]
    components += [_asset_component(a) for a in assets]

    # CycloneDX 1.6 dependencies linking hybrid combiners to constituent algorithms
    dependencies: list[dict] = []
    for n in alg_names:
        subs = COMBINER_CONSTITUENTS.get(n)
        if subs:
            dependencies.append({"ref": _alg_ref(n), "dependsOn": [_alg_ref(s) for s in subs]})

    metadata: dict = {
        "timestamp": datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "tools": {"components": [{"type": "application", "name": "pqc-posture-mcp", "version": __version__}]},
        "component": {"type": "application", "bom-ref": "system/" + _slug(system_name), "name": system_name},
    }
    props: list[dict] = []
    div = assumption_diversity(assets)
    if div["asymmetric"]["total"] > 0:
        props.append({"name": "pqc:assumption-diversity", "value": json.dumps(div, sort_keys=True)})
    if high_water:
        props.append({"name": "pqc:high-water", "value": json.dumps(high_water, sort_keys=True)})
        acks: list[dict] = []
        for g in high_water:
            for ack in g.get("acks") or []:
                acks.append({
                    **ack,
                    "protocol": g.get("protocol"),
                    "addresses": list(g.get("addresses") or []),
                    "hostnames": list(g.get("hostnames") or []),
                })
        if acks:
            props.append({"name": "pqc:backslide-acks", "value": json.dumps(acks, sort_keys=True)})
    if props:
        metadata["properties"] = props
    bom: dict = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": metadata,
        "components": components,
    }
    if dependencies:
        bom["dependencies"] = dependencies
    return bom


def canonical_json(bom: dict) -> str:
    return json.dumps(bom, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha512_of(bom: dict) -> str:
    return hashlib.sha512(canonical_json(bom).encode("utf-8")).hexdigest()


def validate_bom(bom: dict) -> tuple[bool | None, str]:
    """Validate against the CycloneDX 1.6 JSON schema when the library is installed."""
    try:
        from cyclonedx.schema import SchemaVersion
        from cyclonedx.validation.json import JsonStrictValidator
    except ImportError:
        return None, "cyclonedx-python-lib not installed: schema validation skipped"
    err = JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(bom))
    if err is None:
        return True, "valid CycloneDX 1.6"
    return False, str(err)[:500]


def validate_fingerprint(fp: str | None) -> str | None:
    if fp is None:
        return None
    if not _HEX512.match(fp.replace(":", "")):
        raise ValueError("sha512_fingerprint must be 128 hex characters (openssl x509 -noout -fingerprint -sha512)")
    return fp.replace(":", "").lower()
