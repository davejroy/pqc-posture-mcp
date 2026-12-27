# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Evidence pack: what this toolset measured, mapped to the federal PQC policy lines it bears on.

Output is engineering evidence, not a compliance attestation. Each requirement row says what the
tools saw (or that they saw nothing), never that a system "complies". The JSON form carries a
SHA-512 digest of its canonical body so a reviewer can tell if it changed after it was produced.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import json
import os
from collections.abc import Mapping

from pqc_mcp_common import governance
from pqc_mcp_common.brand import brand, brand_metadata, markdown_footer, markdown_intro_callout
from pqc_mcp_common.zt_pqc import score as zt_score
from pqc_posture_mcp import __version__, integrity, standards

DISCLAIMER = ("Engineering evidence produced by automated checks, not a compliance attestation. "
              "Policy text is paraphrased; the cited documents govern.")
PQ_GOOD = {"S", "H1024", "H768", "P768"}
KEX_PROTOCOLS = {"tls", "ssh", "ipsec", "ike", "wireguard"}

REQUIREMENTS: tuple[dict, ...] = (
    {"id": "M2615-INV", "source": "OMB M-26-15 Sec. 3.D Phase 1; App. A Sec. 6", "fact_id": "omb-m2615",
     "text": "Automated, continuously updated cryptographic inventory feeding a central CBOM.", "measure": "inventory"},
    {"id": "M2615-KEX", "source": "OMB M-26-15 Sec. 3.D Phase 3 (2028-2030); EO 14412 Sec. 4(b)", "fact_id": "eo14412",
     "text": "PQC key establishment on HVAs and high-impact systems (EO 14412: by Dec 31, 2030).", "measure": "kex"},
    {"id": "M2615-SIG", "source": "OMB M-26-15 Sec. 3.D Phase 4 (2031); EO 14412 Sec. 4(b)", "fact_id": "eo14412",
     "text": "PQC digital signatures on HVAs and high-impact systems (EO 14412: by Dec 31, 2031).", "measure": "sig"},
    {"id": "TLS13-2030", "source": "OMB M-26-15 App. A Sec. 4; EO 14306 Sec. 2(d)", "fact_id": "eo14306",
     "text": "Support TLS 1.3 or a successor by Jan 2, 2030.", "measure": "tls13"},
    {"id": "M2615-AGILITY", "source": "OMB M-26-15 App. A Sec. 5", "fact_id": "omb-m2615",
     "text": "Crypto agility: algorithms set in configuration; KMS/HSMs hold ECC and PQC keys and support PQC natively.", "measure": "agility"},
    {"id": "M2615-ZT", "source": "OMB M-26-15 App. A Sec. 7; OMB M-22-09", "fact_id": "omb-m2209",
     "text": "PQC at zero trust touchpoints: devices, networks, applications and workloads, data.", "measure": "zt"},
    {"id": "EO14412-CBOM", "source": "EO 14412 Sec. 5(d)", "fact_id": "eo14412",
     "text": "CISA/NIST minimum CBOM elements (this pack exports CycloneDX 1.6 until those are published).", "measure": "cbom"},
    {"id": "EO14412-FAR", "source": "EO 14412 Sec. 6(c)", "fact_id": "eo14412",
     "text": "FAR rule for contractors on FIPS crypto including PQC (rule text not yet checked).", "measure": "none"},
)


def _count(assets: list[dict], pred) -> int:
    return sum(1 for a in assets if pred(a))


def _row(req: dict, assets: list[dict], extra: list[dict], zt: dict | None) -> dict:
    m = req["measure"]
    seen, status = "", "no_evidence"
    kex = [a for a in assets if (a.get("protocol") or "").lower() in KEX_PROTOCOLS]
    if m == "inventory":
        seen = f"{len(assets)} CBOM asset(s) recorded."
        status = "evidence" if assets else "no_evidence"
    elif m == "kex" and kex:
        good = _count(kex, lambda a: a.get("grade") in PQ_GOOD)
        seen = f"{good} of {len(kex)} key-exchange endpoint(s) graded H768 or better."
        status = "evidence" if good == len(kex) else "gap"
    elif m == "sig":
        certs = [a for a in assets if a.get("asset_type") == "certificate"]
        if certs:
            pq = _count(certs, lambda a: any(n.startswith(("ML-DSA", "SLH-DSA", "LMS", "XMSS")) for n in a.get("algorithms", [])))
            seen = f"{pq} of {len(certs)} certificate asset(s) use a PQC signature."
            status = "evidence" if pq == len(certs) else "gap"
    elif m == "cbom":
        seen = "CycloneDX 1.6 CBOM available from pqc_cbom_export." if assets else ""
        status = "evidence" if assets else "no_evidence"
    elif m == "zt" and zt:
        seen = f"Touchpoint score {zt['score_percent']}% over {zt['counted']} rated item(s); {len(zt['open_items'])} open."
        status = "evidence" if not zt["open_items"] else "gap"
    measured = status != "no_evidence"
    caller = False
    for f in extra:
        if f.get("requirement") == req["id"]:
            caller = True
            seen = (seen + " " if seen else "") + "[caller-supplied, unverified] " + str(f.get("summary", ""))[:300]
            sev = str(f.get("status", "")).lower()
            if sev == "gap" or status == "gap":
                status = "gap"
            elif status == "no_evidence":
                # A caller's claim is not tool-measured evidence: it cannot turn "not measured"
                # into "evidence" on its own.
                status = "attested"
    provenance = (
        "measured+caller-supplied" if measured and caller
        else "measured" if measured else "caller-supplied" if caller else "none"
    )
    return {
        **{k: req[k] for k in ("id", "source", "text", "fact_id")},
        "status": status, "provenance": provenance, "seen": seen or "Nothing measured yet.",
    }


def build(assets: list[dict], *, system_name: str, extra_findings: list[dict] | None = None,
          zt_statuses: Mapping[str, str] | None = None, today: dt.date | None = None) -> dict:
    today = today or standards._today()
    extra = [f for f in (extra_findings or []) if isinstance(f, dict)][:200]
    zt = zt_score(zt_statuses) if zt_statuses else None
    rows = [_row(r, assets, extra, zt) for r in REQUIREMENTS]
    grades: dict[str, int] = {}
    for a in assets:
        if a.get("grade"):
            grades[a["grade"]] = grades.get(a["grade"], 0) + 1
    fresh = standards.facts_freshness(today=today.isoformat())
    body = {
        "title": f"PQC evidence pack: {system_name}",
        "prepared_by": brand(), "brand": brand_metadata(),
        "tool": f"pqc-posture-mcp {__version__}", "date": today.isoformat(),
        "system": system_name, "disclaimer": DISCLAIMER,
        "summary": {"assets": len(assets), "grades": grades,
                    "gaps": [r["id"] for r in rows if r["status"] == "gap"],
                    "no_evidence": [r["id"] for r in rows if r["status"] == "no_evidence"],
                    "attested": [r["id"] for r in rows if r["status"] == "attested"]},
        "requirements": rows,
        "zero_trust": zt,
        "facts": {"stale_count": fresh["stale_count"], "unverified": fresh["unverified"], "max_age_days": fresh["max_age_days"]},
        "sources": sorted({f["source"] for f in standards.FACTS if f["id"] in {r["fact_id"] for r in rows}}),
    }
    body = governance.sanitize(body)
    canon = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    digest = hashlib.sha512(canon.encode("utf-8")).hexdigest()
    integ = _integrity(canon.encode("utf-8"), digest)
    return {"json": body, "sha512": digest, "integrity": integ, "markdown": to_markdown(body, digest, integ)}


def _integrity(canon: bytes, digest: str) -> dict:
    """Integrity block for the pack: keyed HMAC-SHA-512 and/or a signature when configured.

    `PQC_EVIDENCE_HMAC_KEY` (>= 32 bytes) adds HMAC-SHA-512; a configured result-signing key
    (`PQC_RESULT_SIGNING_KEY` / `PQC_RESULT_PQ_SIGNING_KEY`) adds a signature. Without either,
    the SHA-512 is unkeyed and labelled as such: anyone can recompute it after an edit.
    """
    block: dict = {"alg": "SHA-512", "sha512": digest, "keyed": False}
    key = os.environ.get("PQC_EVIDENCE_HMAC_KEY", "")
    if key:
        kb = key.encode("utf-8")
        if len(kb) < 32:
            raise ValueError("PQC_EVIDENCE_HMAC_KEY must be at least 32 bytes")
        block["hmac_sha512"] = hmac.new(kb, canon, hashlib.sha512).hexdigest()
        block["keyed"] = True
    provider = integrity.cached_key_provider()
    if provider is not None:
        block["signature"] = {
            "alg": provider.algorithm(),
            "key_id": provider.key_id(),
            "sig_b64": base64.b64encode(provider.sign(canon)).decode("ascii"),
            "pq": bool(provider.is_pq()),
            "signed": "canonical JSON body (sorted keys, compact, UTF-8)",
        }
        block["keyed"] = True
    if not block["keyed"]:
        block["note"] = ("Unkeyed digest: detects accidental change only, not tampering. Set "
                         "PQC_EVIDENCE_HMAC_KEY or a result-signing key for authenticity.")
    return block


def _integrity_line(integ: dict | None) -> str:
    if not integ or not integ.get("keyed"):
        return ("This digest is unkeyed: it detects accidental change only. Anyone who edits the pack "
                "can recompute it, so it is not proof of origin.")
    parts = []
    if integ.get("hmac_sha512"):
        parts.append("HMAC-SHA-512 (keyed)")
    if integ.get("signature"):
        parts.append(f"signature {integ['signature'].get('alg')} key `{integ['signature'].get('key_id')}`")
    return "Authenticity: " + " and ".join(parts) + " over the same canonical body (see the JSON integrity block)."


_REQ_ACTIONS: dict[str, str] = {
    "M2615-INV": "Run `pqc_probe_many`, `pqc_scan_code`, and `pqc_cbom_record_probe` to populate a continuous CycloneDX 1.6 CBOM.",
    "M2615-KEX": "Upgrade TLS 1.3 endpoints to `MLKEM1024` / `SecP384r1MLKEM1024`, OpenSSH to `mlkem768x25519-sha256` (inside IPsec core), and IPsec gateways to RFC 9370 `ML-KEM-1024`.",
    "M2615-SIG": "Inspect X.509 chains with `pqc_inspect_certs` and stand up a parallel FIPS 204 `ML-DSA-87` CA hierarchy with short-lived service certs.",
    "TLS13-2030": "Run `pqc_probe_tls_versions` on every HTTPS/TLS endpoint, disable SSL 3.0/TLS 1.0/TLS 1.1, and enable TLS 1.3 with `TLS_AES_256_GCM_SHA384`.",
    "M2615-AGILITY": "Run `pqc_scan_code` to remove hard-coded algorithms and `pqc_check_kms_agility` to verify dual ECC + PQC KMS/HSM key capability.",
    "M2615-ZT": "Run `zt_analyze_topology`, `zt_optimize_segmentation`, and `zt_verify_firewall_rules` to isolate control planes and score `pqc_zt_touchpoints`.",
    "EO14412-CBOM": "Export your machine-readable inventory with `pqc_cbom_export` and check cryptographic monoculture with `pqc_cbom_diversity`.",
    "EO14412-FAR": "Track FIPS 140-3 CMVP validations via `pqc_cmvp_lookup` (all FIPS 140-2 modules moved to Historical status on Sep 21, 2026).",
}


def to_markdown(body: dict, digest: str, integ: dict | None = None) -> str:
    label = {"evidence": "[EVIDENCE]", "gap": "[GAP - ACTION REQUIRED]", "no_evidence": "[NOT MEASURED]",
             "attested": "[CALLER-ATTESTED, UNVERIFIED]"}
    ev_n = sum(1 for r in body["requirements"] if r["status"] == "evidence")
    gap_n = len(body["summary"]["gaps"])
    nm_n = len(body["summary"]["no_evidence"])
    grades_str = ", ".join(f"`{k}`: {v}" for k, v in sorted(body["summary"]["grades"].items())) or "none recorded"
    lines = [
        f"# {body['title']}",
        "",
        f"**Prepared by:** {body['prepared_by']} | **Tool:** `{body['tool']}` | **Date:** `{body['date']}`",
        "",
        markdown_intro_callout(),
        "",
        f"> **Notice:** {body['disclaimer']}",
        "",
        "## Executive Summary",
        "",
        "| Metric | Observed Value |",
        "| --- | --- |",
        f"| Assets in CBOM | **{body['summary']['assets']}** |",
        f"| Recorded Grades | {grades_str} |",
        f"| Requirements with Evidence | **{ev_n} of {len(body['requirements'])}** |",
        f"| Open Compliance Gaps | **{gap_n}** ({', '.join(body['summary']['gaps']) or 'none found'}) |",
        f"| Not Yet Measured | **{nm_n}** ({', '.join(body['summary']['no_evidence']) or 'none'}) |",
        f"| Caller-Attested (unverified) | {', '.join(body['summary'].get('attested') or []) or 'none'} |",
        "",
        "## Federal & CNSA 2.0 Requirements Matrix",
        "",
        "| ID | Source | Requirement (paraphrased) | Status | What the tools saw |",
        "| --- | --- | --- | --- | --- |",
    ]
    for r in body["requirements"]:
        lines.append(f"| **{r['id']}** | {r['source']} | {r['text']} | {label[r['status']]} | {r['seen'].replace('|', '/')} |")
    actionable = [r for r in body["requirements"] if r["status"] in ("gap", "no_evidence", "attested")]
    if actionable:
        lines += ["", "## Recommended Actions to Close Gaps", ""]
        for r in actionable:
            act = _REQ_ACTIONS.get(r["id"], "Collect evidence and verify remediation.")
            tag = {"gap": "GAP", "attested": "VERIFY"}.get(r["status"], "COLLECT")
            lines.append(f"- **[{tag}] {r['id']} ({r['source']}):** {act}")
    if body.get("zero_trust"):
        lines += ["", "## Zero Trust Touchpoints", "", "| ID | Pillar | Status |", "| --- | --- | --- |"]
        lines += [f"| {r['id']} | {r['pillar']} | {r['status']} |" for r in body["zero_trust"]["rows"]]
    f = body["facts"]
    lines += [
        "", "## Source Freshness", "",
        f"- Facts older than {f['max_age_days']} days: {f['stale_count']}",
        f"- Unverified facts (not quoted as fact): {', '.join(f['unverified']) or 'none'}",
        "", "## Primary Sources", "",
    ] + [f"- {s}" for s in body["sources"]] + [
        "", "## Cryptographic Integrity", "",
        f"SHA-512 of the canonical JSON body: `{digest}`",
        "",
        _integrity_line(integ),
        "", markdown_footer(), "",
    ]
    return "\n".join(lines)
