# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""SBOM-to-CBOM bridge: evaluate CycloneDX or SPDX SBOMs for version-aware PQC & CNSA 2.0 readiness.

Maps OMB M-26-15 Appendix A Sec. 6 ("SCA on SBOMs ... feeding a central CBOM").
Pure stdlib, bounded component counts (OWASP LLM10), and sanitized untrusted fields (OWASP LLM01).

Standards References (see docs/MATHEMATICAL-FOUNDATIONS.md):
  - CycloneDX 1.6 CBOM & SPDX 2.x/3.x SBOM specifications, OMB M-26-15 App. A Sec. 6,
    NIST FIPS 203 (ML-KEM, DOI:10.6028/NIST.FIPS.203), FIPS 204 (ML-DSA, DOI:10.6028/NIST.FIPS.204),
    and NSA CNSA 2.0 minimum library capability thresholds.
"""

from __future__ import annotations

import gzip
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pqc_posture_mcp.untrusted import sanitize_text

MAX_SBOM_COMPONENTS = 5000
DEFAULT_MAX_SBOM_BYTES = 2_000_000
LOCAL_CLI_MAX_SBOM_BYTES = 25_000_000
MAX_GZIP_DECOMPRESSED_BYTES = 50_000_000


class SbomError(ValueError):
    pass


@dataclass(frozen=True)
class CapabilityRule:
    id: str
    match: re.Pattern[str]
    display: str
    min_pqc: tuple[int, ...] | None        # minimum version with FIPS 203/204 support
    min_cnsa2: tuple[int, ...] | None      # minimum version reaching ML-KEM-1024 / ML-DSA-87
    fact_id: str
    upgrade_hint: str
    research_only: bool = False
    classical_only: bool = False
    exception_id: str = ""


_CAP_RULES: tuple[CapabilityRule, ...] = (
    CapabilityRule("openssl", re.compile(r"(?i)(?:^|[/:])(?:openssl(?:-libs)?|libssl(?:\d+(?:\.\d+)*(?:t64)?)?|libssl-dev|libcrypto\d+(?:\.\d+)*)$"), "OpenSSL", (3, 5, 0), (3, 5, 0), "openssl-35",
                   "Upgrade to OpenSSL 3.5+ (Debian 13 / Ubuntu 26.04) and set Groups = MLKEM1024:SecP384r1MLKEM1024 explicitly."),
    CapabilityRule("go", re.compile(r"(?i)(?:^|[/:])(?:go|golang|golang/stdlib)$"), "Go toolchain", (1, 24, 0), (1, 27, 0), "go-tls",
                   "Go 1.24+ enables X25519MLKEM768 by default; upgrade to Go 1.26+ for SecP384r1MLKEM1024 and Go 1.27+ for tls.MLKEM1024 & crypto/mldsa."),
    CapabilityRule("node", re.compile(r"(?i)(?:^|[/:])node(?:js)?$"), "Node.js", (22, 20, 0), (22, 20, 0), "runtimes",
                   "Upgrade to Node 22.20+ (22.x LTS) or 24.5+ (24.x LTS), which bundle OpenSSL 3.5, and configure ecdhCurve for MLKEM1024. "
                   "Odd-numbered and pre-22 release lines are EOL without OpenSSL 3.5."),
    CapabilityRule("openssh", re.compile(r"(?i)(?:^|[/:])openssh(?:-server|-client)?$"), "OpenSSH", (9, 9, 0), None, "openssh-106",
                   "Upgrade to OpenSSH 10.x for mlkem768x25519-sha256 and keep SSH inside the IPsec ML-KEM-1024 core (exception E-04).",
                   exception_id="E-04"),
    CapabilityRule("traefik", re.compile(r"(?i)(?:^|[/:])traefik$"), "Traefik", (3, 7, 0), None, "traefik-37",
                   "Upgrade to Traefik v3.7+ for SecP384r1MLKEM1024 curvePreferences (H1024 ceiling until pure MLKEM1024 ships).",
                   exception_id="E-15"),
    CapabilityRule("strongswan", re.compile(r"(?i)(?:^|[/:])strongswan$"), "strongSwan", (6, 0, 2), (6, 0, 2), "strongswan-6",
                   "Upgrade to strongSwan 6.0.2+ and enable ke1_mlkem1024 + RFC 8784 ppk_required = yes."),
    CapabilityRule("postgres", re.compile(r"(?i)(?:^|[/:])postgres(?:ql)?$"), "PostgreSQL", (18, 0, 0), (18, 0, 0), "postgres-18",
                   "Upgrade to PostgreSQL 18+ (built with OpenSSL 3.5+) and set ssl_groups = 'MLKEM1024:SecP384r1MLKEM1024'."),
    CapabilityRule("openbao", re.compile(r"(?i)(?:^|[/:])openbao$"), "OpenBao", (2, 7, 0), (2, 7, 0), "openbao-27",
                   "Upgrade to OpenBao 2.7.0+ for ML-DSA-44/65/87 PKI/Transit and ML-KEM-1024 listeners."),
    CapabilityRule("cryptography", re.compile(r"(?i)(?:^|[/:])cryptography$"), "pyca/cryptography", (44, 0, 0), (46, 0, 0), "omb-m2615",
                   "Upgrade pyca/cryptography and linked OpenSSL to 3.5+ for ML-KEM / ML-DSA support."),
    CapabilityRule("bouncycastle", re.compile(r"(?i)(?:^|[/:])(?:bcprov.*|bouncycastle.*)$"), "Bouncy Castle", (1, 78, 0), (1, 79, 0), "omb-m2615",
                   "Upgrade Bouncy Castle to 1.79+ for finalized FIPS 203/204 ML-KEM and ML-DSA."),
    CapabilityRule("rustls", re.compile(r"(?i)(?:^|[/:])rustls(?:-post-quantum)?$"), "rustls", (0, 23, 0), (0, 23, 0), "omb-m2615",
                   "Upgrade rustls to 0.23+ with aws-lc-rs / rustls-post-quantum provider."),
    CapabilityRule("aws-lc", re.compile(r"(?i)(?:^|[/:])aws-lc(?:-rs|-fips)?$"), "AWS-LC", (1, 0, 0), (1, 0, 0), "cmvp-pqc",
                   "Verify FIPS 140-3 CMVP certificate coverage (e.g., #5314) for ML-KEM."),
    CapabilityRule("noble-pq", re.compile(r"(?i)@noble/post-quantum"), "@noble/post-quantum", (0, 1, 0), (0, 1, 0), "nist-fips203",
                   "Confirm ML-KEM-1024 and ML-DSA-87 parameter sets for CNSA 2.0."),
    CapabilityRule("circl", re.compile(r"(?i)cloudflare/circl"), "Cloudflare CIRCL", (1, 4, 0), (1, 5, 0), "nist-fips203",
                   "Verify finalized FIPS 203/204 parameter sets (not legacy Kyber/Dilithium drafts)."),
    CapabilityRule("liboqs", re.compile(r"(?i)(?:^|[/:])(?:liboqs|liboqs-python|oqs|oqs-sys)$"), "liboqs", None, None, "cmvp-pqc",
                   "liboqs is a research library; replace with a FIPS 140-3 validated module before production.",
                   research_only=True),
    CapabilityRule("pycrypto", re.compile(r"(?i)(?:^|[/:])(?:pycrypto|pycryptodome|pycryptodomex)$"), "PyCryptodome/PyCrypto", None, None, "omb-m2615",
                   "No FIPS 203/204 PQC support (pycrypto is unmaintained). Migrate to pyca/cryptography + OpenSSL 3.5+.",
                   classical_only=True),
    CapabilityRule("classical-jwt", re.compile(r"(?i)(?:^|[/:])(?:jsonwebtoken|pyjwt|python-jose|node-forge|elliptic|tweetnacl)$"), "Classical JWT/Crypto Lib", None, None, "omb-m2615",
                   "Classical-only crypto/JWT package unless release notes confirm RFC 9964 ML-DSA support; plan PQC-agile replacement.",
                   classical_only=True),
)


_EPOCH_RE = re.compile(r"^\d+:")
_PRERELEASE_RE = re.compile(r"(?i)(?<=[~\-._\d])(?:alpha|beta|rc|pre|preview|dev)(?=\d|[._-]|$)")

# Node.js bundles OpenSSL per release line: OpenSSL 3.5 landed in 22.20.0 (22.x LTS) and 24.5.0 (24.x LTS);
# 25+ ship it from the first release. Odd-numbered (21, 23) and pre-22 lines are EOL without OpenSSL 3.5.
_NODE_LINE_MIN: dict[int, tuple[int, ...]] = {22: (22, 20, 0), 24: (24, 5, 0)}
_NODE_FIRST_READY_MAJOR = 25


def _is_prerelease(raw: str) -> bool:
    """True for pre-release builds (`3.5.0~alpha1`, `3.5.0-rc1`, `1.24rc2`), which sort below the release."""
    return bool(_PRERELEASE_RE.search(_EPOCH_RE.sub("", (raw or "").strip())))


def _effective_min(rule: CapabilityRule, minimum: tuple[int, ...] | None, vtuple: tuple[int, ...]) -> tuple[int, ...] | None:
    """Per-release-line minimum: Node.js gets OpenSSL 3.5 at a different patch level on each LTS line."""
    if rule.id != "node" or minimum is None:
        return minimum
    major = vtuple[0]
    if major >= _NODE_FIRST_READY_MAJOR:
        return (major, 0, 0)
    return _NODE_LINE_MIN.get(major, (major + 1, 0, 0))  # unsupported line: never meets the minimum


def _below(vtuple: tuple[int, ...], minimum: tuple[int, ...], prerelease: bool) -> bool:
    return vtuple < minimum or (prerelease and vtuple[: len(minimum)] == minimum)


def _parse_version(raw: str) -> tuple[int, ...] | None:
    if not raw:
        return None
    # Strip Debian/Ubuntu/RPM epoch prefixes (e.g. "1:10.0p1-7+deb13u4" -> "10.0p1-7+deb13u4")
    cleaned = _EPOCH_RE.sub("", raw.strip())
    # Drop a pre-release suffix so `1.24rc2` parses as 1.24.0, not 1.24.2 (ordering handled by _is_prerelease)
    pre = _PRERELEASE_RE.search(cleaned)
    if pre:
        cleaned = cleaned[: pre.start()]
    nums = re.findall(r"\d+", cleaned)
    if not nums:
        return None
    return tuple(int(x) for x in nums[:3]) + (0,) * max(0, 3 - len(nums[:3]))


def _extract_components(doc: dict[str, Any]) -> tuple[str, list[dict[str, str]]]:
    """Extract normalized `[{name, version, purl}]` from CycloneDX or SPDX JSON."""
    out: list[dict[str, str]] = []
    if doc.get("bomFormat") == "CycloneDX" or isinstance(doc.get("components"), list):
        fmt = "cyclonedx"
        for c in (doc.get("components") or [])[:MAX_SBOM_COMPONENTS]:
            if not isinstance(c, dict):
                continue
            name = sanitize_text(str(c.get("name") or ""), max_len=160)
            ver = sanitize_text(str(c.get("version") or ""), max_len=64)
            purl = sanitize_text(str(c.get("purl") or ""), max_len=240)
            if name or purl:
                out.append({"name": name, "version": ver, "purl": purl})
        return fmt, out

    if "spdxVersion" in doc or isinstance(doc.get("packages"), list):
        fmt = "spdx"
        for p in (doc.get("packages") or [])[:MAX_SBOM_COMPONENTS]:
            if not isinstance(p, dict):
                continue
            name = sanitize_text(str(p.get("name") or ""), max_len=160)
            ver = sanitize_text(str(p.get("versionInfo") or ""), max_len=64)
            purl = ""
            for ref in (p.get("externalRefs") or [])[:10]:
                if isinstance(ref, dict) and ref.get("referenceType") == "purl":
                    purl = sanitize_text(str(ref.get("referenceLocator") or ""), max_len=240)
                    break
            if name or purl:
                out.append({"name": name, "version": ver, "purl": purl})
        return fmt, out

    raise SbomError("Unrecognized SBOM format: expected CycloneDX (bomFormat/components) or SPDX (spdxVersion/packages) JSON")


def analyze_sbom_file(path: Path, *, profile: str = "S", max_bytes: int = LOCAL_CLI_MAX_SBOM_BYTES) -> dict[str, Any]:
    """Read a CycloneDX/SPDX `.json` or gzip-compressed `.json.gz` SBOM safely (bounded against gzip bombs)."""
    if not path.is_file() or path.is_symlink():
        raise SbomError(f"SBOM file not found or symlink refused: {path}")
    if path.suffix.lower() == ".gz":
        with gzip.open(path, "rb") as gz:
            data = gz.read(min(max_bytes, MAX_GZIP_DECOMPRESSED_BYTES) + 1)
        if len(data) > max_bytes:
            raise SbomError(f"Decompressed SBOM exceeds {max_bytes // 1_000_000} MB limit")
        raw = data.decode("utf-8", errors="replace")
    else:
        if path.stat().st_size > max_bytes:
            raise SbomError(f"SBOM file exceeds {max_bytes // 1_000_000} MB limit")
        raw = path.read_text(encoding="utf-8", errors="replace")  # NOSONAR - local operator CLI path argument (symlink-checked above)
    return analyze_sbom(raw, profile=profile, max_bytes=max_bytes)


def analyze_sbom(sbom: str | dict[str, Any], *, profile: str = "S", max_bytes: int = DEFAULT_MAX_SBOM_BYTES) -> dict[str, Any]:
    """Evaluate a CycloneDX or SPDX SBOM for version-level PQC / CNSA 2.0 readiness and blockers."""
    if profile not in ("S", "T"):
        raise SbomError("profile must be 'S' or 'T'")
    if isinstance(sbom, str):
        if len(sbom) > max_bytes:
            raise SbomError(f"SBOM JSON exceeds {max_bytes // 1_000_000} MB limit")
        try:
            doc = json.loads(sbom)
        except ValueError as exc:
            raise SbomError(f"Invalid SBOM JSON: {exc}") from exc
    elif isinstance(sbom, dict):
        doc = sbom
    else:
        raise SbomError("sbom must be a JSON string or dict")
    if not isinstance(doc, dict):
        raise SbomError("SBOM root must be a JSON object")

    fmt, components = _extract_components(doc)
    assessed: list[dict[str, Any]] = []
    blockers: list[dict[str, Any]] = []
    cbom_candidates: list[dict[str, Any]] = []
    fact_ids: set[str] = {"omb-m2615"}
    seen_lib_ver: set[tuple[str, tuple[int, ...] | None, str]] = set()

    for comp in components:
        purl = comp["purl"]
        purl_l = purl.lower()
        hay = purl.split("@", 1)[0] if purl else comp["name"]
        for rule in _CAP_RULES:
            if not (rule.match.search(comp["name"]) or rule.match.search(hay)):
                continue
            # Avoid language-ecosystem wrapper false positives (e.g. cargo/openssl 0.10, github.com/*/go, npm/node)
            if rule.id == "openssl" and purl_l.startswith(("pkg:cargo/", "pkg:npm/", "pkg:pypi/", "pkg:gem/")):
                continue
            if rule.id == "go" and purl_l.startswith("pkg:golang/") and not purl_l.startswith(("pkg:golang/stdlib", "pkg:golang/go@")):
                continue
            if rule.id == "node" and purl_l.startswith(("pkg:npm/", "pkg:golang/", "pkg:cargo/", "pkg:pypi/")):
                continue
            if rule.id == "postgres" and purl_l.startswith(("pkg:npm/", "pkg:pypi/", "pkg:golang/", "pkg:cargo/")):
                continue
            fact_ids.add(rule.fact_id)
            vtuple = _parse_version(comp["version"])
            pre = _is_prerelease(comp["version"])
            dedup_key = (rule.id, vtuple, comp["version"] if (vtuple is None or pre) else "")
            if dedup_key in seen_lib_ver:
                break
            seen_lib_ver.add(dedup_key)
            if rule.research_only:
                status, sev = "RESEARCH_ONLY", "medium"
            elif rule.classical_only:
                status, sev = "BLOCKER", "high"
            elif vtuple is None:
                status, sev = "VERSION_UNKNOWN", "medium"
            elif (min_pqc := _effective_min(rule, rule.min_pqc, vtuple)) and _below(vtuple, min_pqc, pre):
                status, sev = "BLOCKER", "high"
            elif profile == "S" and rule.min_cnsa2 is None:
                status, sev = "ECOSYSTEM_CEILING", "medium"
            elif profile == "S" and (min_cnsa := _effective_min(rule, rule.min_cnsa2, vtuple)) and _below(vtuple, min_cnsa, pre):
                status, sev = "HYBRID_ONLY", "medium"
            else:
                status, sev = "PQC_READY", "info"

            row: dict[str, Any] = {
                "component": comp["name"],
                "version": comp["version"] or "unknown",
                "library": rule.display,
                "status": status,
                "severity": sev,
                "upgrade_hint": rule.upgrade_hint,
                "fact_id": rule.fact_id,
            }
            if rule.exception_id:
                row["exception_id"] = rule.exception_id
            assessed.append(row)
            if status in ("BLOCKER", "RESEARCH_ONLY"):
                blockers.append(row)
            cbom_candidates.append({
                "name": f"sbom: {comp['name']} {comp['version'] or ''}".strip(),
                "asset_type": "protocol" if rule.id in ("openssl", "openssh", "traefik", "strongswan", "postgres") else "algorithm",
                "location": comp["purl"] or comp["name"],
                "notes": f"{rule.display} ({status}): {rule.upgrade_hint}",
            })
            break

    pqc_ready = sum(1 for r in assessed if r["status"] == "PQC_READY")
    return {
        "sbom_format": fmt,
        "profile": profile,
        "summary": {
            "total_components": len(components),
            "crypto_components": len(assessed),
            "blocker_count": len(blockers),
            "pqc_ready_count": pqc_ready,
            "verdict": "BLOCKED" if blockers else ("READY" if pqc_ready else "NO_CRYPTO_COMPONENTS_FOUND"),
        },
        "components": assessed,
        "blockers": blockers,
        "cbom_candidates": cbom_candidates[:100],
        "fact_ids": sorted(fact_ids),
    }
