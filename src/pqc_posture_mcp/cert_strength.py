# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Ordered leaf-certificate strength for no-backsliding.

Higher rank is stronger. Unknown or unparseable leaves have rank None and are
treated as a possible downgrade against any prior observation (fail-safe).
The table is explicit so P-384 → RSA-2048 and P-384 → P-256 are drops, and a
later classical group on a PQ-only high-water is a fallback drop.

Ranking is O(1) on an already-parsed leaf dict. Callers still cap untrusted
input the same way as the rest of the probe path.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from pqc_posture_mcp.tls_handshake import is_classical_group
from pqc_posture_mcp.tls_probe import GRADE_FOR_GROUP

# Explicit total order. Index is the rank (higher = stronger).
# RSA-3072 sits just below P-384 so a CNSA-1 P-384 leaf dropping to RSA-3072
# is still a downgrade. PQ signatures sit above every classical row.
CERT_STRENGTH_TABLE: tuple[str, ...] = (
    "md5-or-sha1",
    "dsa",
    "rsa-1024",
    "rsa-2048",
    "p-256",
    "ed25519",
    "rsa-3072",
    "p-384",
    "rsa-4096",
    "ed448",
    "p-521",
    "mldsa-44",
    "mldsa-65",
    "mldsa-87",
    "slh-dsa",
)

_RANK = {name: i for i, name in enumerate(CERT_STRENGTH_TABLE)}

_P256 = frozenset({"secp256r1", "prime256v1", "p-256"})
_P384 = frozenset({"secp384r1", "p-384"})
_P521 = frozenset({"secp521r1", "p-521"})


def _sig_blob(leaf: dict[str, Any]) -> str:
    parts = (
        str(leaf.get("signature_hash") or ""),
        str(leaf.get("signature_algorithm") or ""),
        str(leaf.get("signature_algorithm_oid") or ""),
        str(leaf.get("key_type") or ""),
        str(leaf.get("key_curve") or ""),
    )
    return " ".join(parts).lower()


def cert_strength(leaf: dict[str, Any] | None) -> tuple[int | None, str]:
    """Return (rank, label). rank is None when the leaf cannot be classified."""
    if not leaf or leaf.get("parse_error"):
        return None, "unparsed"
    blob = _sig_blob(leaf)
    kt = str(leaf.get("key_type") or "")
    ks = leaf.get("key_size")
    curve = str(leaf.get("key_curve") or "").lower()

    # Weak hash outranks the key row so SHA-1-on-P-384 still flags.
    if "md5" in blob or "sha1" in blob:
        return _RANK["md5-or-sha1"], "md5-or-sha1"

    if "slh" in blob or "sphincs" in blob:
        return _RANK["slh-dsa"], "slh-dsa"
    if "mldsa87" in blob or "ml-dsa-87" in blob or "dilithium5" in blob:
        return _RANK["mldsa-87"], "mldsa-87"
    if "mldsa65" in blob or "ml-dsa-65" in blob or "dilithium3" in blob:
        return _RANK["mldsa-65"], "mldsa-65"
    if "mldsa44" in blob or "ml-dsa-44" in blob or "dilithium2" in blob:
        return _RANK["mldsa-44"], "mldsa-44"

    if kt == "DSA":
        return _RANK["dsa"], "dsa"
    if kt == "Ed448":
        return _RANK["ed448"], "ed448"
    if kt == "Ed25519":
        return _RANK["ed25519"], "ed25519"
    if kt == "EC":
        if curve in _P521 or (isinstance(ks, int) and ks >= 521):
            return _RANK["p-521"], "p-521"
        if curve in _P384 or (isinstance(ks, int) and ks >= 384):
            return _RANK["p-384"], "p-384"
        if curve in _P256 or (isinstance(ks, int) and ks >= 256):
            return _RANK["p-256"], "p-256"
        return None, "unknown-ec"
    if kt == "RSA":
        if not isinstance(ks, int):
            return None, "unknown-rsa"
        if ks >= 4096:
            return _RANK["rsa-4096"], "rsa-4096"
        if ks >= 3072:
            return _RANK["rsa-3072"], "rsa-3072"
        if ks >= 2048:
            return _RANK["rsa-2048"], "rsa-2048"
        return _RANK["rsa-1024"], "rsa-1024"
    return None, "unknown"


def cert_strength_from_chain(certs: list[dict[str, Any]] | None) -> tuple[int | None, str, dict[str, Any] | None]:
    """Classify the leaf. Empty/unparsed → (None, 'unparsed', None)."""
    if not certs:
        return None, "unparsed", None
    leaf = certs[0]
    rank, label = cert_strength(leaf)
    compact = leaf_cert_summary(leaf)
    return rank, label, compact


def leaf_cert_summary(leaf: dict[str, Any] | None) -> dict[str, Any]:
    """Small, bounded leaf view for history / CBOM (no huge wrapped DNs)."""
    if not leaf:
        return {"label": "unparsed"}
    out: dict[str, Any] = {}
    for key in ("key_type", "key_size", "key_curve", "signature_hash",
                "signature_algorithm", "parse_error"):
        if leaf.get(key) not in (None, ""):
            val = leaf[key]
            if isinstance(val, str):
                out[key] = val[:120]
            else:
                out[key] = val
    _, label = cert_strength(leaf)
    out["label"] = label
    return out


def groups_are_pq_only(groups: list[str] | None) -> bool | None:
    """True = PQ/hybrid only, False = at least one classical group, None = unknown."""
    names = [g for g in (groups or []) if g]
    if not names:
        return None
    has_pq = False
    has_classical = False
    for name in names:
        if is_classical_group(name):
            has_classical = True
        if name in GRADE_FOR_GROUP:
            has_pq = True
    if has_classical:
        return False
    if has_pq:
        return True
    return None


def cert_downgrade_note(prev_label: str | None, cur_label: str) -> str:
    prev = prev_label or "unknown"
    return f"PQ backslide: certificate {prev} -> {cur_label} (no-regression)"


def fallback_note(classical: list[str] | None = None) -> str:
    extra = f" ({', '.join(classical)})" if classical else ""
    return (
        "PQ backslide: classical key-exchange fallback newly accepted"
        f"{extra} on a PQ-only high-water (no-regression)"
    )


# ---------------------------------------------------------------------------
# Phase 2 Mathematical Upgrade: 6-Axis Product Lattice Posture Algebra
# ---------------------------------------------------------------------------
# Replaces forced 1D total orders (e.g., where SLH-DSA ranked above ML-DSA-87
# despite SLH-DSA being disallowed under CNSA 2.0) with a partially ordered
# product lattice L = L_kem x L_hedge x L_sig x L_sym x L_cnsa2 x L_cmvp.
# A transition v_old -> v_new is strictly non-regressing iff v_old <= v_new
# componentwise; incomparable moves are surfaced cleanly as Pareto trade-offs.

_KEM_AXIS = {"FAIL": 0, "UNVERIFIED": 0, "C": 1, "CPSK": 2, "HX": 3, "P512": 3, "H768": 4, "P768": 4, "H1024": 5, "S": 5}
# Pure ML-KEM grades (S, P768, P512) carry no classical hedge.
_HEDGE_AXIS = {"FAIL": 0, "UNVERIFIED": 0, "C": 1, "S": 1, "P768": 1, "P512": 1, "CPSK": 2, "HX": 2, "H768": 2, "H1024": 3}
_SIG_AXIS = {
    "unparsed": 0, "unknown": 0, "md5-or-sha1": 0, "dsa": 1, "rsa-1024": 1,
    "rsa-2048": 2, "p-256": 2, "ed25519": 2, "rsa-3072": 3, "p-384": 3,
    "rsa-4096": 3, "ed448": 3, "p-521": 3,
    "mldsa-44": 4, "mldsa-65": 5, "mldsa-87": 6, "slh-dsa": 6,
}


@dataclass(frozen=True)
class PostureVector:
    """Element of the 6-axis cryptographic posture product lattice."""
    kem_level: int         # 0=FAIL/UNVERIFIED .. 5=ML-KEM-1024
    classical_hedge: int   # 0=none .. 3=Cat-5 hybrid (dual assumption diversity)
    sig_level: int         # 0=weak .. 6=Cat-5 PQ signature
    sym_level: int         # 0=unknown/weak, 1=AES-128/ChaCha, 2=AES-256-GCM
    cnsa2_compliant: int   # 0=no, 1=exception/partial, 2=strict CNSA 2.0
    cmvp_validated: int    # 0=unverified, 1=FIPS 140-3 PQ validated

    def as_tuple(self) -> tuple[int, int, int, int, int, int]:
        return (
            self.kem_level, self.classical_hedge, self.sig_level,
            self.sym_level, self.cnsa2_compliant, self.cmvp_validated,
        )

    def as_dict(self) -> dict[str, int]:
        return {
            "kem_level": self.kem_level,
            "classical_hedge": self.classical_hedge,
            "sig_level": self.sig_level,
            "sym_level": self.sym_level,
            "cnsa2_compliant": self.cnsa2_compliant,
            "cmvp_validated": self.cmvp_validated,
        }

    def leq(self, other: PostureVector) -> bool:
        """Partial order: self <= other componentwise."""
        return all(a <= b for a, b in zip(self.as_tuple(), other.as_tuple(), strict=True))

    def join(self, other: PostureVector) -> PostureVector:
        """Lattice least upper bound (supremum / high-water mark)."""
        return PostureVector(*(max(a, b) for a, b in zip(self.as_tuple(), other.as_tuple(), strict=True)))

    def meet(self, other: PostureVector) -> PostureVector:
        """Lattice greatest lower bound (infimum / weakest-link composition)."""
        return PostureVector(*(min(a, b) for a, b in zip(self.as_tuple(), other.as_tuple(), strict=True)))


def posture_from_probe(
    grade: str,
    *,
    cert_label: str | None = None,
    aes256: bool | str | None = None,
    cmvp_validated: bool = False,
) -> PostureVector:
    """Map a probe grade + leaf certificate label + symmetric/CMVP signals into the product lattice."""
    g = (grade or "FAIL").upper()
    kem = _KEM_AXIS.get(g, 0)
    hedge = _HEDGE_AXIS.get(g, 0)
    lbl = (cert_label or "unparsed").lower()
    sig = _SIG_AXIS.get(lbl, 0)
    sym = 2 if aes256 is True else (1 if aes256 is False else 0)
    # CNSA 2.0 compliance axis (fail closed): strict compliance needs a pure ML-KEM-1024 grade, a
    # positively identified ML-DSA-87 leaf (sig level 6 and NOT SLH-DSA, which CNSA 2.0 does not
    # approve for NSS TLS), and AES-256 confirmed. Unknown/unparsed/weak certificates (sig level 0)
    # or unconfirmed AES-256 can only reach the partial level.
    if g == "S" and sig == 6 and lbl != "slh-dsa" and aes256 is True:
        cnsa2 = 2
    elif g in ("S", "H1024") and lbl != "slh-dsa":
        cnsa2 = 1
    else:
        cnsa2 = 0
    return PostureVector(
        kem_level=kem,
        classical_hedge=hedge,
        sig_level=sig,
        sym_level=sym,
        cnsa2_compliant=cnsa2,
        cmvp_validated=1 if cmvp_validated else 0,
    )


def compare_posture(previous: PostureVector, current: PostureVector) -> dict[str, Any]:
    """Compare two product-lattice posture vectors.

    Returns relation in ``{'equal', 'strict_upgrade', 'strict_regression', 'pareto_tradeoff'}``
    plus the exact axes improved and regressed.
    """
    axes = ("kem_level", "classical_hedge", "sig_level", "sym_level", "cnsa2_compliant", "cmvp_validated")
    improved: list[str] = []
    regressed: list[str] = []
    for name, a, b in zip(axes, previous.as_tuple(), current.as_tuple(), strict=True):
        if b > a:
            improved.append(name)
        elif b < a:
            regressed.append(name)
    if not improved and not regressed:
        relation = "equal"
    elif improved and not regressed:
        relation = "strict_upgrade"
    elif regressed and not improved:
        relation = "strict_regression"
    else:
        relation = "pareto_tradeoff"
    return {
        "relation": relation,
        "improved_axes": improved,
        "regressed_axes": regressed,
        "is_non_regressing": not regressed,
        "previous": previous.as_dict(),
        "current": current.as_dict(),
    }


# ---------------------------------------------------------------------------
# PQC Handshake Wire-Size & MTU Fragmentation Budget (FIPS 203/204/205 + RFC 10024)
# ---------------------------------------------------------------------------
# Approximate TLS 1.3 key_share sizes (ek + ct) and single-cert signature+pubkey
# sizes in bytes, plus 250 B baseline TLS ClientHello / 600 B ServerHello overhead.
_KEM_WIRE_BYTES: dict[str, tuple[int, int]] = {
    # grade -> (client_key_share_bytes, server_key_share_bytes)
    "S": (1568, 1568),       # ML-KEM-1024 (FIPS 203)
    "H1024": (1665, 1665),   # SecP384r1 (97 B) + ML-KEM-1024 (1568 B)
    "H768": (1216, 1120),    # X25519 (32 B) + ML-KEM-768 (1184 B ek / 1088 B ct)
    "P768": (1184, 1088),    # pure ML-KEM-768 (FIPS 203)
    "P512": (800, 768),      # pure ML-KEM-512 (FIPS 203)
    "HX": (1190, 1071),      # sntrup761 + X25519
    "CPSK": (65, 65),
    "C": (65, 65),           # ECDHE P-256/X25519 baseline
}
_CERT_WIRE_BYTES: dict[str, int] = {
    # cert_label -> approximate bytes per cert (pubkey + signature + ASN.1 overhead)
    "mldsa-87": 7600,        # ML-DSA-87: 2592 B pk + 4627 B sig + ASN.1
    "mldsa-65": 5600,        # ML-DSA-65: 1952 B pk + 3309 B sig + ASN.1
    "mldsa-44": 4100,        # ML-DSA-44: 1312 B pk + 2420 B sig + ASN.1
    "slh-dsa": 18000,        # SLH-DSA-SHA2-128f/256s typical chain leaf
    "lms": 3200,
    "p-384": 900,
    "p-256": 800,
    "ed25519": 700,
    "rsa-4096": 1500,
    "rsa-3072": 1300,
    "rsa-2048": 1100,
}


def estimate_mtu_budget(grade: str, cert_label: str | None = None, *, chain_depth: int = 2) -> dict[str, Any]:
    """Estimate TLS 1.3 handshake wire bytes and MTU fragmentation impact (1500 B / 1280 B)."""
    g = (grade or "C").upper()
    cli_ks, srv_ks = _KEM_WIRE_BYTES.get(g, (65, 65))
    lbl = (cert_label or "p-384").lower()
    per_cert = _CERT_WIRE_BYTES.get(lbl, 1100)
    client_hello_bytes = 280 + cli_ks
    server_flight_bytes = 600 + srv_ks + (max(1, chain_depth) * per_cert)
    tcp_mss = 1460
    ipv6_min_mtu = 1280
    warnings: list[str] = []
    if client_hello_bytes > tcp_mss:
        warnings.append(
            f"ClientHello (~{client_hello_bytes} B) exceeds 1460 B TCP MSS (spans "
            f"{(client_hello_bytes + tcp_mss - 1) // tcp_mss} TCP segments): test legacy "
            "middleboxes/DPI firewalls that expect single-packet ClientHello."
        )
    if cli_ks > ipv6_min_mtu - 200:
        warnings.append(
            "For IPsec/IKEv2 (UDP 500/4500), ML-KEM key shares exceed 1280 B IPv6/UDP safe MTU: "
            "enable RFC 7383 IKE fragmentation and RFC 9370 IKE_INTERMEDIATE."
        )
    if server_flight_bytes > 10 * tcp_mss:
        warnings.append(
            f"Server flight (~{server_flight_bytes} B across {chain_depth} certs) exceeds typical "
            "TCP IW10 (~14.6 KB), adding 1 RTT unless certificate compression (RFC 8879) or "
            "short chains are used."
        )
    return {
        "grade": g,
        "cert_label": lbl,
        "chain_depth": max(1, chain_depth),
        "client_hello_bytes": client_hello_bytes,
        "server_flight_bytes": server_flight_bytes,
        "exceeds_1500_mtu_client_hello": client_hello_bytes > tcp_mss,
        "exceeds_tcp_iw10_server_flight": server_flight_bytes > 10 * tcp_mss,
        "warnings": warnings,
    }
