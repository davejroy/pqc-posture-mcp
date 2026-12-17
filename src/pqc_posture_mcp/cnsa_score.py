# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Deterministic CNSA 2.0 Readiness Scorecard, Deadline Risk Matrix, and MITRE ATT&CK / OWASP mapping.

Pure stdlib: computes a 0-100 readiness score and letter grade (A+..F) across the 5 CNSA 2.0
pillars (Key Establishment, Signatures, Symmetric/Hash, Protocol Floor, Agility/CMVP) from
code/IaC scan results, CBOM assets, or SBOM analyses, plus embeddable Shields.io JSON/SVG badges.

Scholarly & Standards References (see docs/MATHEMATICAL-FOUNDATIONS.md Sec. 0 & 9):
  - Weighted bounded pillar aggregation aligned to NSA CNSA 2.0 / CNSSP 15 milestones
    (Jan 1, 2027; Dec 31, 2030; Dec 31, 2031), EO 14412, EO 14306 (Jan 2, 2030 TLS 1.3),
    NIST FIPS 203/204/205, NIST IR 8547 (DOI:10.6028/NIST.IR.8547), and Mosca (2018,
    IEEE Security & Privacy 16(5):38-41, DOI:10.1109/msp.2018.3761723).
"""

from __future__ import annotations

import datetime as dt
import html
from typing import Any

from pqc_posture_mcp import standards

# MITRE ATT&CK + OWASP Top 10:2025 mapping by finding rule prefix / category.
RULE_THREAT_MAP: dict[str, dict[str, str]] = {
    "py-tls-noverify": {"attack": "T1557", "attack_name": "Adversary-in-the-Middle", "owasp": "A02:2025/A04:2025"},
    "cfg-tls-noverify": {"attack": "T1557", "attack_name": "Adversary-in-the-Middle", "owasp": "A02:2025/A04:2025"},
    "go-tls-noverify": {"attack": "T1557", "attack_name": "Adversary-in-the-Middle", "owasp": "A02:2025/A04:2025"},
    "node-tls-noverify": {"attack": "T1557", "attack_name": "Adversary-in-the-Middle", "owasp": "A02:2025/A04:2025"},
    "jwt-alg-none": {"attack": "T1528", "attack_name": "Steal Application Access Token", "owasp": "A07:2025"},
    "jwt-hs-hardcoded": {"attack": "T1552.001", "attack_name": "Credentials in Files", "owasp": "A04:2025/A07:2025"},
    "jwt-alg": {"attack": "T1600", "attack_name": "Weaken Encryption / Quantum Forgeable Token", "owasp": "A04:2025"},
    "gha-unpinned-action": {"attack": "T1195.002", "attack_name": "Compromise Software Supply Chain", "owasp": "A03:2025"},
    "docker-mutable-latest": {"attack": "T1195.002", "attack_name": "Compromise Software Supply Chain", "owasp": "A03:2025"},
    "iac-unencrypted-storage": {"attack": "T1530", "attack_name": "Data from Cloud Storage", "owasp": "A04:2025"},
    "openapi-http-server": {"attack": "T1040", "attack_name": "Network Sniffing", "owasp": "A04:2025"},
    "pqc-naive-combiner": {"attack": "T1600.001", "attack_name": "Reduce Key Space / Broken Hybrid Combiner", "owasp": "A04:2025"},
    "pqc-withdrawn-broken": {"attack": "T1600", "attack_name": "Weaken Encryption (Broken/Withdrawn PQC)", "owasp": "A04:2025"},
}

CATEGORY_THREAT_FALLBACK: dict[str, dict[str, str]] = {
    "quantum-vulnerable": {"attack": "T1040", "attack_name": "Network Sniffing (Harvest-Now-Decrypt-Later)", "owasp": "A04:2025"},
    "weak": {"attack": "T1600", "attack_name": "Weaken Encryption", "owasp": "A04:2025"},
    "cnsa-gap": {"attack": "T1040", "attack_name": "Network Sniffing (CNSA 2.0 Gap)", "owasp": "A04:2025"},
    "agility": {"attack": "T1195", "attack_name": "Supply Chain / Crypto Agility Debt", "owasp": "A03:2025"},
    "pqc-ready": {"attack": "M1041", "attack_name": "Encrypt Sensitive Information (PQC Mitigation)", "owasp": "A04:2025"},
}

# CNSA 2.0 / EO 14412 / EO 14306 / CNSSP 15 milestones.
DEADLINES: tuple[dict[str, str], ...] = (
    {"id": "CNSSP15-2027", "date": "2027-01-01", "label": "CNSA 2.0 required in new NSS acquisitions", "fact_id": "cnsa2-dates"},
    {"id": "EO14306-2030", "date": "2030-01-02", "label": "Federal TLS 1.3 or successor mandate", "fact_id": "eo14306"},
    {"id": "EO14412-KEX-2030", "date": "2030-12-31", "label": "HVA/high-impact PQC key establishment & non-CNSA phase-out", "fact_id": "eo14412"},
    {"id": "EO14412-SIG-2031", "date": "2031-12-31", "label": "HVA/high-impact PQC signatures & full CNSA 2.0 NSS mandate", "fact_id": "cnsa2-dates"},
)


def threat_mapping(rule_id: str, category: str) -> dict[str, str]:
    """Return MITRE ATT&CK and OWASP Top 10:2025 tags for a finding."""
    if rule_id in RULE_THREAT_MAP:
        return dict(RULE_THREAT_MAP[rule_id])
    return dict(CATEGORY_THREAT_FALLBACK.get(category, CATEGORY_THREAT_FALLBACK["weak"]))


def _letter_grade(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _badge_color(score: int) -> str:
    # Tyrvant palette & standard status hues
    if score >= 90:
        return "#C8A44D"  # Tyrvant Gold for top CNSA 2.0 readiness
    if score >= 75:
        return "#1E3A5F"  # Tyrvant Navy
    if score >= 60:
        return "#D97706"
    return "#B91C1C"


def score_posture(
    *,
    findings: list[dict[str, Any]] | None = None,
    secrets_found: list[dict[str, Any]] | None = None,
    cbom_assets: list[dict[str, Any]] | None = None,
    sbom_summary: dict[str, Any] | None = None,
    profile: str = "S",
    today: dt.date | None = None,
) -> dict[str, Any]:
    """Compute a deterministic 0-100 CNSA 2.0 readiness scorecard across 5 pillars.

    Each pillar is scored 0..20 (total 0..100). Test and doc-snippet findings are excluded
    from penalty deductions so repository fixtures do not distort production readiness.
    """
    today = today or standards._today()
    prod_findings = [
        f for f in (findings or [])
        if isinstance(f, dict) and f.get("context") not in ("test", "doc-snippet")
    ]
    secrets = list(secrets_found or [])
    assets = list(cbom_assets or [])

    # Start each 20-point pillar at 20 and deduct deterministically for observed gaps.
    pillars: dict[str, dict[str, Any]] = {
        "key_establishment": {"score": 20, "max": 20, "issues": [], "target": "ML-KEM-1024 (FIPS 203)"},
        "signatures": {"score": 20, "max": 20, "issues": [], "target": "Pure ML-DSA-87 (FIPS 204) / LMS-XMSS"},
        "symmetric_and_hash": {"score": 20, "max": 20, "issues": [], "target": "AES-256-GCM / SHA-384 or SHA-512"},
        "protocol_floor": {"score": 20, "max": 20, "issues": [], "target": "TLS 1.3, IKEv2+RFC 9370, verified certs"},
        "agility_and_hygiene": {"score": 20, "max": 20, "issues": [], "target": "Config-driven crypto, zero secrets, FIPS 140-3"},
    }

    def deduct(pillar: str, pts: int, reason: str) -> None:
        p = pillars[pillar]
        p["score"] = max(0, p["score"] - pts)
        if reason not in p["issues"] and len(p["issues"]) < 8:
            p["issues"].append(reason)

    for f in prod_findings:
        rule = str(f.get("rule") or "")
        cat = str(f.get("category") or "")
        alg = str(f.get("algorithm") or "")
        sev = str(f.get("severity") or "info")

        if cat == "pqc-ready":
            continue

        if any(k in rule for k in ("tls", "openapi-http", "docker-openssl30")):
            pts = 10 if sev == "high" else (5 if sev == "medium" else 2)
            deduct("protocol_floor", pts, f"{rule}: {alg}")
        elif any(k in rule for k in ("jwt", "sig", "ed25519", "ecdsa", "pem-classical", "pem-weak", "hashmldsa")):
            pts = 10 if sev == "high" else (5 if sev == "medium" else 2)
            deduct("signatures", pts, f"{rule}: {alg}")
        elif any(k in rule for k in ("md5", "sha1", "des", "rc4", "blowfish", "ecb", "cbc", "aes128", "kdf", "cipher", "unencrypted")):
            pts = 10 if sev == "high" else (5 if sev == "medium" else 2)
            deduct("symmetric_and_hash", pts, f"{rule}: {alg}")
        elif any(k in rule for k in ("rsa", "ec", "dh", "x25519", "kpg", "ka", "kms", "classical", "mlkem-512", "x25519-fips", "naive-combiner", "withdrawn", "unapproved")):
            pts = 10 if sev == "high" else (5 if sev == "medium" else 2)
            deduct("key_establishment", pts, f"{rule}: {alg}")
        else:
            pts = 8 if sev == "high" else (4 if sev == "medium" else 2)
            deduct("agility_and_hygiene", pts, f"{rule}: {alg}")

    # Committed private keys / hardcoded secrets are an immediate severe hygiene deduction.
    if secrets:
        deduct("agility_and_hygiene", min(20, 10 * len(secrets)), f"{len(secrets)} committed secret/private-key hit(s)")

    # Incorporate CBOM endpoint/certificate grades if provided.
    for a in assets:
        if not isinstance(a, dict):
            continue
        grade = str(a.get("grade") or "").upper()
        if grade == "C":
            deduct("key_establishment", 8, f"CBOM asset '{a.get('name', '?')}' graded C (classical)")
        elif grade in ("H768", "HX", "CPSK") and profile == "S":
            deduct("key_establishment", 4, f"CBOM asset '{a.get('name', '?')}' graded {grade} (below S)")
        elif grade in ("FAIL", "UNVERIFIED"):
            deduct("protocol_floor", 6, f"CBOM asset '{a.get('name', '?')}' graded {grade}")

    # Incorporate SBOM blocker count if provided.
    if isinstance(sbom_summary, dict):
        blockers = int(sbom_summary.get("blocker_count") or 0)
        if blockers:
            deduct("agility_and_hygiene", min(12, blockers * 4), f"{blockers} SBOM crypto library version blocker(s)")

    total = sum(p["score"] for p in pillars.values())
    grade = _letter_grade(total)

    deadlines = []
    for d in DEADLINES:
        target_date = dt.date.fromisoformat(d["date"])
        days_left = (target_date - today).days
        at_risk = total < (90 if profile == "S" else 75)
        deadlines.append({
            **d,
            "days_remaining": days_left,
            "status": "AT_RISK" if at_risk else "ON_TRACK",
        })

    return {
        "profile": profile,
        "score": total,
        "max_score": 100,
        "grade": grade,
        "pillars": pillars,
        "deadlines": deadlines,
        "shields_badge": {
            "schemaVersion": 1,
            "label": f"CNSA 2.0 ({profile})",
            "message": f"{total}/100 ({grade})",
            "color": _badge_color(total).lstrip("#"),
        },
        "fact_ids": ["cnsa2-algorithms", "cnsa2-dates", "eo14412", "eo14306", "omb-m2615"],
    }


def render_badge_svg(score_data: dict[str, Any]) -> str:
    """Render a self-contained, dark-mode-legible Tyrvant Navy & Gold SVG badge (XSS-safe)."""
    profile = html.escape(str(score_data.get("profile", "S")), quote=True)
    score = int(score_data.get("score", 0))
    grade = html.escape(str(score_data.get("grade", "F")), quote=True)
    right_bg = _badge_color(score)
    right_txt = f"{score}/100 ({grade})"
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" width="210" height="28" role="img" '
        f'aria-label="CNSA 2.0 Profile {profile}: {right_txt}">'
        '<rect width="108" height="28" rx="4" fill="#0F1F38"/>'
        f'<rect x="104" width="106" height="28" rx="4" fill="{right_bg}"/>'
        '<rect x="104" width="4" height="28" fill="#C8A44D"/>'
        '<g fill="#FFFFFF" font-family="Segoe UI,Arial,sans-serif" font-size="11" font-weight="700" text-anchor="middle">'
        f'<text x="52" y="18">CNSA 2.0 ({profile})</text>'
        f'<text x="157" y="18">{html.escape(right_txt, quote=True)}</text>'
        "</g></svg>"
    )
