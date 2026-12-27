# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Post-quantum touchpoints in a zero trust architecture.

Source: OMB M-26-15 Appendix A Sec. 7 ("Integrating PQC into a Zero Trust Architecture"), which
names four pillars: Devices, Networks, Applications and Workloads, Data. Identity is not named in
Sec. 7; its rows here rest on M-26-15 Sec. 3.C.3 (GSA FICAM working group on PQC) and on the five
pillars of OMB M-22-09. Requirements are paraphrased; read the memo for the exact words.

Each touchpoint names the check in these servers that produces evidence for it, so an assessor
can walk from a policy line to a measurement.
"""

from __future__ import annotations

from collections.abc import Mapping

PILLARS = ("Identity", "Devices", "Networks", "Applications and Workloads", "Data")
STATUSES = ("met", "partial", "not_met", "not_applicable", "unknown")

TOUCHPOINTS: tuple[dict, ...] = (
    {"id": "ZTPQ-ID-1", "pillar": "Identity",
     "requirement": "Plan PQC for identity, credential and access management (PIV, federation, SSO token signing).",
     "source": "M-26-15 Sec. 3.C.3 (GSA FICAM working group); M-22-09 Identity pillar", "source_kind": "added",
     "evidence": ["pqc_scan_code (JWT and signing algorithms)", "pqc_inspect_certs on the IdP endpoints",
                  "pqc_check_kms_agility on the token-signing keys"],
     "checks": ["PQ-09", "PQS-09"]},
    {"id": "ZTPQ-DV-1", "pillar": "Devices",
     "requirement": "Move cryptographic device attestation (often TPM-rooted) to PQC algorithms to stop device spoofing.",
     "source": "M-26-15 App. A Sec. 7 (Devices)", "source_kind": "memo",
     "evidence": ["Vendor statement of PQC attestation support", "pqc_inspect_certs on device identity certificates"],
     "checks": []},
    {"id": "ZTPQ-DV-2", "pillar": "Devices",
     "requirement": "Buy physical access control systems that are on the GSA-maintained Approved Products List (idmanagement.gov/fips201).",
     "source": "M-26-15 App. A Sec. 7 (Devices)", "source_kind": "memo",
     "evidence": ["APL listing for each PACS product"], "checks": []},
    {"id": "ZTPQ-NW-1", "pillar": "Networks",
     "requirement": "Every TLS or IPsec terminator (firewalls, VPN concentrators, cloud gateways, API proxies) supports PQC key exchange with NIST algorithms.",
     "source": "M-26-15 App. A Sec. 7 (Networks)", "source_kind": "memo",
     "evidence": ["pqc_probe_tls / pqc_probe_many (TLS terminators)", "pqc_probe_ike (IPsec gateways)",
                  "pqc_probe_ssh (management plane)"],
     "checks": ["PQ-04", "PQ-05", "PQ-06", "PQS-01", "PQS-02"]},
    {"id": "ZTPQ-NW-2", "pillar": "Networks",
     "requirement": "Place terminators as close to the endpoint as feasible.",
     "source": "M-26-15 App. A Sec. 7 (Networks)", "source_kind": "memo",
     "evidence": ["Flow register showing where TLS ends", "zt-network-assessor segmentation checks"], "checks": []},
    {"id": "ZTPQ-NW-3", "pillar": "Networks",
     "requirement": "Support TLS 1.3 by Jan 2, 2030; encrypt internal traffic too.",
     "source": "M-26-15 App. A Sec. 4; EO 14306 Sec. 2(d); M-22-09", "source_kind": "memo",
     "evidence": ["pqc_probe_tls_versions (TLS 1.3 present, legacy versions off)"], "checks": ["PQS-02"]},
    {"id": "ZTPQ-AW-1", "pillar": "Applications and Workloads",
     "requirement": "API gateways and workloads issue and validate PQC-signed tokens (e.g. JWTs).",
     "source": "M-26-15 App. A Sec. 7 (Applications and Workloads)", "source_kind": "memo",
     "evidence": ["pqc_scan_code (jwt-alg rule)", "pqc_check_kms_agility (ML-DSA signing keys)"], "checks": []},
    {"id": "ZTPQ-AW-2", "pillar": "Applications and Workloads",
     "requirement": "New applications use PQC-agile libraries; algorithm choice lives in configuration.",
     "source": "M-26-15 App. A Sec. 5 and 7", "source_kind": "memo",
     "evidence": ["pqc_scan_code (agility-hardcoded rule, dependency list)", "pqc_lint_config"], "checks": []},
    {"id": "ZTPQ-DA-1", "pillar": "Data",
     "requirement": "Find and re-encrypt long-lived sensitive data under keys protected by PQC mechanisms.",
     "source": "M-26-15 App. A Sec. 7 (Data)", "source_kind": "memo",
     "evidence": ["CBOM rows for data-at-rest keys", "pqc_check_kms_agility (ML-KEM / key wrapping)"], "checks": ["PQ-08", "PQS-07"]},
    {"id": "ZTPQ-DA-2", "pillar": "Data",
     "requirement": "Update DLP and other data-centric tools to recognise and handle PQC-protected data.",
     "source": "M-26-15 App. A Sec. 7 (Data)", "source_kind": "memo",
     "evidence": ["DLP vendor statement and test result"], "checks": []},
    {"id": "ZTPQ-KM-1", "pillar": "Data",
     "requirement": "KMS and HSMs generate, store and manage both ECC and PQC keys and support PQC natively.",
     "source": "M-26-15 App. A Sec. 5", "source_kind": "memo",
     "evidence": ["pqc_check_kms_agility", "pqc_cmvp_lookup for the HSM module"], "checks": ["PQS-14"]},
    {"id": "ZTPQ-VA-1", "pillar": "Networks",
     "requirement": "Automated, continuously updated crypto inventory (SCA, SAST/DAST, network scanners) feeding a central CBOM.",
     "source": "M-26-15 App. A Sec. 6", "source_kind": "memo",
     "evidence": ["pqc_cbom_record_probe", "pqc_scan_code cbom_candidates", "pqc_cbom_export"], "checks": ["PQ-01", "PQS-11"]},
)


def touchpoints(pillar: str | None = None) -> list[dict]:
    if pillar and pillar not in PILLARS:
        raise ValueError(f"pillar must be one of {', '.join(PILLARS)}")
    return [dict(t) for t in TOUCHPOINTS if not pillar or t["pillar"] == pillar]


def score(statuses: Mapping[str, str]) -> dict:
    """statuses: touchpoint id -> met | partial | not_met | not_applicable | unknown."""
    ids = {t["id"] for t in TOUCHPOINTS}
    bad_ids = sorted(set(statuses) - ids)
    bad_vals = sorted({v for v in statuses.values() if v not in STATUSES})
    if bad_ids or bad_vals:
        raise ValueError(f"unknown ids {bad_ids} or statuses {bad_vals}")
    rows, per = [], {p: {"met": 0, "partial": 0, "not_met": 0, "unknown": 0, "not_applicable": 0} for p in PILLARS}
    for t in TOUCHPOINTS:
        st = statuses.get(t["id"], "unknown")
        per[t["pillar"]][st] += 1
        rows.append({"id": t["id"], "pillar": t["pillar"], "status": st, "requirement": t["requirement"], "source": t["source"]})
    pts = {"met": 2, "partial": 1, "not_met": 0}
    counted = [r for r in rows if r["status"] in pts]
    pct = round(100 * sum(pts[r["status"]] for r in counted) / (2 * len(counted))) if counted else None
    gaps = [r for r in rows if r["status"] in ("not_met", "partial", "unknown")]
    return {"score_percent": pct, "counted": len(counted), "by_pillar": per, "rows": rows,
            "open_items": gaps,
            "note": "Score covers touchpoints with a known status only. 'unknown' rows are listed as open items."}
