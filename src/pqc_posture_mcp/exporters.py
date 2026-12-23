# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Security-hardened SARIF 2.1.0, NIST OSCAL 1.1.2 Assessment Results, and Executive HTML exporters.

Security invariants:
  - Zero external CDN/script dependencies; strict CSP on HTML reports (`default-src 'none'`).
  - 100% `html.escape(..., quote=True)` on all untrusted fields (OWASP A05 / LLM05 XSS defense).
  - Never echoes private keys or secret values (OWASP LLM02).
  - Uses SHA-512 exclusively for fingerprints and integrity digests (CNSA 2.0 policy).

Standards References:
  - OASIS SARIF v2.1.0, NIST OSCAL v1.1.2 Assessment Results, OWASP Top 10:2025 / LLM Top 10 (2025),
    and NSA CNSA 2.0 SHA-384/SHA-512 hash policy (Grover 1996, DOI:10.1145/237814.237866).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import html
import json
import re
import uuid
from typing import Any

from pqc_mcp_common.brand import brand
from pqc_posture_mcp import __version__, cnsa_score
from pqc_posture_mcp.untrusted import unwrap_untrusted

_SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note", "info": "note"}
_SARIF_SEC_SCORE = {"high": "8.0", "medium": "5.5", "low": "3.0", "info": "1.0"}

_RULE_NIST_CONTROL: dict[str, str] = {
    "quantum-vulnerable": "sc-13",
    "weak": "sc-13",
    "cnsa-gap": "sc-8",
    "agility": "cm-6",
    "pqc-ready": "sc-13",
}


_NB_CELL_RE = re.compile(r"#cell\[(\d+)\]$")


def _split_cell(path: str) -> tuple[str, int | None]:
    """Split `nb.ipynb#cell[3]` into (`nb.ipynb`, 3); (path, None) otherwise."""
    m = _NB_CELL_RE.search(path)
    if not m:
        return path, None
    return path[: m.start()], int(m.group(1))


def _safe_uri(path: str) -> str:
    """Repository-relative SARIF URI: real path kept, control chars and `..`/absolute forms removed."""
    clean = str(path or "unknown").replace("\\", "/")
    # Strip any notebook cell anchor suffix for SARIF artifactLocation.uri
    clean, _cell = _split_cell(clean)
    clean = "".join(ch for ch in clean if ch.isprintable() and ch not in "\r\n\t")
    parts = [seg for seg in clean.split("/") if seg not in ("", ".", "..")]
    clean = "/".join(parts) or "unknown"
    return clean[:300]


def _plain(text: Any, limit: int = 300) -> str:
    """Single-line printable text for SARIF/OSCAL message strings (no control chars)."""
    out = "".join(ch if ch.isprintable() else " " for ch in str(text or ""))
    return " ".join(out.split())[:limit]


def _plain_finding(f: Any) -> dict[str, Any]:
    """Undo MCP-output fencing on string fields so exports carry real (sanitized) paths."""
    if not isinstance(f, dict):
        return {}
    return {k: (unwrap_untrusted(v) if isinstance(v, str) else v) for k, v in f.items()}


def _region(f: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """SARIF region + result properties. Notebook findings carry an in-cell line, so the region
    uses the mapped `file_line` when the scanner found one and records the cell coordinates."""
    path = str(f.get("file") or "")
    _base, cell = _split_cell(path.replace("\\", "/"))
    line = max(1, int(f.get("line") or 1))
    if cell is None:
        return {"startLine": line}, {}
    props: dict[str, Any] = {"notebookCell": cell, "cellLine": line}
    file_line = f.get("file_line")
    if isinstance(file_line, int) and file_line > 0:
        return {"startLine": file_line}, props
    props["regionApproximate"] = True
    return {"startLine": 1}, props


def normalized_snippet(excerpt: Any) -> str:
    """Whitespace-collapsed excerpt used in baseline keys (line-number independent)."""
    return " ".join(unwrap_untrusted(excerpt).split())


def baseline_key(f: dict[str, Any]) -> str:
    """Line-resilient SHA-512 finding key: file, rule, algorithm, context and a snippet hash.

    The snippet hash means a *new* call of the same rule in a file that already has a
    baselined finding is reported, instead of being hidden by the old (file, rule) key.
    """
    snip = hashlib.sha512(normalized_snippet(f.get("excerpt", "")).encode("utf-8", errors="replace")).hexdigest()[:32]
    file = unwrap_untrusted(f.get("file", "")).replace("\\", "/").lstrip("/")
    raw = f"v2|{file}|{f.get('rule', '')}|{f.get('algorithm', '')}|{f.get('context', '')}|{snip}"
    return hashlib.sha512(raw.encode("utf-8", errors="replace")).hexdigest()[:32]


def _fingerprint(file: str, line: int, rule: str) -> str:
    return hashlib.sha512(f"{file}:{line}:{rule}".encode("utf-8", errors="replace")).hexdigest()[:32]


def to_sarif(
    findings: list[dict[str, Any]],
    *,
    secrets_found: list[dict[str, Any]] | None = None,
    tool_version: str = __version__,
) -> dict[str, Any]:
    """Convert codescan findings and secret alerts into a GitHub Code Scanning SARIF 2.1.0 log."""
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    def _register_rule(rule_id: str, alg: str, cat: str, sev: str, advice: str, cwe: str = "") -> None:
        if rule_id in rules_map:
            return
        threat = cnsa_score.threat_mapping(rule_id, cat)
        tags = ["security", "cryptography", "pqc", "cnsa-2.0", f"owasp:{threat['owasp']}", f"attack:{threat['attack']}"]
        if cwe:
            tags.append(f"external/cwe/{cwe.lower()}")
        rules_map[rule_id] = {
            "id": rule_id,
            "name": rule_id.replace("-", "_"),
            "shortDescription": {"text": f"{alg} ({cat})"},
            "fullDescription": {"text": advice[:500]},
            "help": {"text": f"{advice}\n\nMITRE ATT&CK: {threat['attack']} ({threat['attack_name']}) | OWASP: {threat['owasp']}"},
            "properties": {
                "tags": tags,
                "security-severity": _SARIF_SEC_SCORE.get(sev, "3.0"),
                "precision": "high",
            },
        }

    for f in (_plain_finding(x) for x in findings):
        rule_id = str(f.get("rule") or "pqc-finding")
        alg = str(f.get("algorithm") or "crypto")
        cat = str(f.get("category") or "weak")
        sev = str(f.get("severity") or "medium")
        advice = str(f.get("advice") or "")
        cwe = str(f.get("cwe") or "")
        _register_rule(rule_id, alg, cat, sev, advice, cwe=cwe)

        uri = _safe_uri(str(f.get("file") or ""))
        region, extra_props = _region(f)
        line = int(region["startLine"])
        threat = cnsa_score.threat_mapping(rule_id, cat)
        cell_note = (
            f", notebook cell {extra_props['notebookCell']} line {extra_props['cellLine']}" if extra_props else ""
        )
        result: dict[str, Any] = {
            "ruleId": rule_id,
            "level": _SARIF_LEVEL.get(sev, "warning"),
            "message": {
                "text": _plain(
                    f"[{cat}] {alg}: {advice} (parser={f.get('parser', 'scan')}, "
                    f"context={f.get('context', 'code')}, ATT&CK={threat['attack']}{cell_note})",
                    600,
                )
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": region,
                }
            }],
            "partialFingerprints": {
                "primaryLocationLineHash": (
                    _fingerprint(f"{uri}#cell[{extra_props['notebookCell']}]", int(extra_props["cellLine"]), rule_id)
                    if extra_props else _fingerprint(uri, line, rule_id)
                )
            },
        }
        result["partialFingerprints"]["pqcFindingKey/v2"] = baseline_key(f)
        if extra_props:
            result["properties"] = extra_props
        results.append(result)

    for s in (_plain_finding(x) for x in (secrets_found or [])):
        rule_id = "pqc-secret-committed"
        _register_rule(
            rule_id,
            "Committed Private Key / Secret",
            "weak",
            "high",
            "Private key or hardcoded cryptographic secret detected. Rotate immediately and purge from git history.",
            cwe="CWE-798",
        )
        uri = _safe_uri(str(s.get("file") or ""))
        line = max(1, int(s.get("line") or 1))
        kind = _plain(s.get("kind") or "secret", 80)
        results.append({
            "ruleId": rule_id,
            "level": "error",
            "message": {"text": f"Committed {kind} detected (value redacted). Rotate key and remove from history (MITRE ATT&CK T1552.004)."},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": line},
                }
            }],
            "partialFingerprints": {"primaryLocationLineHash": _fingerprint(uri, line, rule_id)},
        })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "pqc-posture-mcp",
                    "version": tool_version,
                    "informationUri": "https://github.com/davejroy/pqc-posture-mcp",
                    "rules": list(rules_map.values()),
                }
            },
            "results": results,
        }],
    }


def _no_evidence(score_data: dict[str, Any]) -> bool:
    return str(score_data.get("grade")) == "N/A" or score_data.get("evidence_status") == "insufficient"


def _score_label(score_data: dict[str, Any]) -> str:
    if _no_evidence(score_data):
        return "N/A (insufficient evidence)"
    return f"{score_data.get('score', 0)}/100"


def to_oscal_assessment_results(
    score_data: dict[str, Any],
    findings: list[dict[str, Any]],
    *,
    system_name: str = "my-environment",
    secrets_found: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Export findings and CNSA 2.0 readiness posture as NIST OSCAL 1.1.2 Assessment Results JSON."""
    now = dt.datetime.now(dt.UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    oscal_findings: list[dict[str, Any]] = []

    for f in (_plain_finding(x) for x in findings[:250]):
        cat = str(f.get("category") or "weak")
        if cat == "pqc-ready":
            continue
        rule = str(f.get("rule") or "pqc-finding")
        threat = cnsa_score.threat_mapping(rule, cat)
        oscal_findings.append({
            "uuid": str(uuid.uuid4()),
            "title": _plain(f"{rule}: {f.get('algorithm', 'crypto')} in {f.get('file', '?')}:{f.get('line', 1)}", 400),
            "description": str(f.get("advice") or ""),
            "target": {
                "type": "objective-id",
                "target-id": f"{_RULE_NIST_CONTROL.get(cat, 'sc-13')}_obj",
                "status": {"state": "not-satisfied"},
            },
            "props": [
                {"name": "severity", "value": str(f.get("severity") or "medium")},
                {"name": "category", "value": cat},
                {"name": "mitre-attack", "value": threat["attack"]},
                {"name": "owasp-2025", "value": threat["owasp"]},
                {"name": "context", "value": str(f.get("context") or "code")},
            ],
        })

    for s in (_plain_finding(x) for x in (secrets_found or [])[:50]):
        oscal_findings.append({
            "uuid": str(uuid.uuid4()),
            "title": _plain(f"Committed secret ({s.get('kind', 'key')}) in {s.get('file', '?')}:{s.get('line', 1)}", 400),
            "description": "Private key or hardcoded secret detected (value never echoed). Rotate and remove from history.",
            "target": {"type": "objective-id", "target-id": "ia-5_obj", "status": {"state": "not-satisfied"}},
            "props": [
                {"name": "severity", "value": "high"},
                {"name": "mitre-attack", "value": "T1552.004"},
                {"name": "owasp-2025", "value": "A04:2025"},
            ],
        })

    doc: dict[str, Any] = {
        "assessment-results": {
            "uuid": str(uuid.uuid4()),
            "metadata": {
                "title": f"CNSA 2.0 & PQC Cryptographic Assessment Results — {system_name}",
                "last-modified": now,
                "version": __version__,
                "oscal-version": "1.1.2",
                "props": [
                    {"name": "prepared-by", "value": brand()},
                    {"name": "cnsa2-profile", "value": str(score_data.get("profile", "S"))},
                    {"name": "cnsa2-score", "value": _score_label(score_data)},
                    {"name": "cnsa2-grade", "value": str(score_data.get("grade", "F"))},
                    {"name": "cnsa2-evidence-status", "value": str(score_data.get("evidence_status", "complete"))},
                ],
            },
            "import-ap": {"href": "#cnsa-2.0-omb-m26-15-assessment-plan"},
            "results": [{
                "uuid": str(uuid.uuid4()),
                "title": (
                    f"Automated Cryptographic Audit ({_score_label(score_data)}, Grade {score_data.get('grade', 'F')})"
                ),
                "description": (
                    "Engineering evidence produced by pqc-posture-mcp covering OMB M-26-15, EO 14412, "
                    "NSA CNSA 2.0, NIST SP 800-53r5 (SC-8/SC-12/SC-13/CM-6/IA-5/SR-3), OWASP Top 10:2025, and MITRE ATT&CK."
                ),
                "start": now,
                "end": now,
                "reviewed-controls": {
                    "control-selections": [{
                        "include-controls": [
                            {"control-id": cid} for cid in ("sc-8", "sc-12", "sc-13", "cm-6", "ia-5", "sr-3")
                        ]
                    }]
                },
                "findings": oscal_findings,
            }],
        }
    }
    canon = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    digest = hashlib.sha512(canon.encode("utf-8")).hexdigest()
    return {"oscal": doc, "sha512": digest}


def to_html_report(
    score_data: dict[str, Any],
    findings: list[dict[str, Any]],
    *,
    system_name: str = "my-environment",
    secrets_found: list[dict[str, Any]] | None = None,
) -> str:
    """Render an offline, XSS-hardened, self-contained executive HTML report (Tyrvant Navy & Gold)."""
    esc = lambda v: html.escape(str(v or ""), quote=True)  # noqa: E731
    now = dt.datetime.now(dt.UTC).strftime("%Y-%m-%d %H:%M UTC")
    score_txt = esc(_score_label(score_data))
    grade = esc(score_data.get("grade", "F"))
    profile = esc(score_data.get("profile", "S"))

    pillar_rows = []
    for pname, pdata in (score_data.get("pillars") or {}).items():
        ps = int(pdata.get("score", 0))
        pmax = max(1, int(pdata.get("max", 20)))
        pct = int(round(100 * ps / pmax))
        issues = ", ".join(pdata.get("issues") or []) or "No issues detected"
        pillar_rows.append(
            f"<tr><td><strong>{esc(pname.replace('_', ' ').title())}</strong></td>"
            f"<td>{ps}/{pmax} ({pct}%)</td>"
            f"<td>{esc(pdata.get('target', ''))}</td>"
            f"<td>{esc(issues[:240])}</td></tr>"
        )

    deadline_rows = []
    for d in (score_data.get("deadlines") or []):
        st = esc(d.get("status", "AT_RISK"))
        cls = "badge-ok" if st == "ON_TRACK" else "badge-risk"
        deadline_rows.append(
            f"<tr><td><code>{esc(d.get('id'))}</code></td><td>{esc(d.get('date'))}</td>"
            f"<td>{esc(d.get('label'))}</td><td>{int(d.get('days_remaining', 0))}d</td>"
            f'<td><span class="badge {cls}">{st}</span></td></tr>'
        )

    finding_rows = []
    for f in (_plain_finding(x) for x in findings[:250]):
        rule = str(f.get("rule") or "")
        cat = str(f.get("category") or "")
        threat = cnsa_score.threat_mapping(rule, cat)
        sev = esc(f.get("severity", "info"))
        finding_rows.append(
            f"<tr><td><span class='sev sev-{sev}'>{sev.upper()}</span></td>"
            f"<td><code>{esc(f.get('file'))}:{int(f.get('line') or 1)}</code></td>"
            f"<td><code>{esc(rule)}</code></td>"
            f"<td>{esc(f.get('algorithm'))}</td>"
            f"<td><code>{esc(threat['attack'])}</code> / {esc(threat['owasp'])}</td>"
            f"<td>{esc(f.get('advice'))}</td></tr>"
        )

    secret_banner = ""
    if secrets_found:
        secret_banner = (
            f'<div class="alert"><strong>SECRET ALERT (MITRE ATT&amp;CK T1552.004):</strong> '
            f"{len(secrets_found)} committed private key or hardcoded secret hit(s) detected (values redacted). "
            "Rotate immediately and purge from git history.</div>"
        )

    body = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';">
<title>CNSA 2.0 Readiness Report — {esc(system_name)}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 0; background: #F4F6F9; color: #111827; }}
  header {{ background: #0F1F38; color: #FFFFFF; padding: 24px 32px; border-bottom: 4px solid #C8A44D; }}
  header h1 {{ margin: 0 0 6px 0; font-size: 22px; }}
  header p {{ margin: 0; color: #CBD5E1; font-size: 13px; }}
  main {{ max-width: 1120px; margin: 24px auto; padding: 0 20px 40px 20px; }}
  .kpi {{ display: flex; gap: 16px; flex-wrap: wrap; margin-bottom: 20px; }}
  .card {{ background: #FFFFFF; border: 1px solid #E2E8F0; border-radius: 8px; padding: 16px 20px; flex: 1; min-width: 180px; }}
  .card .val {{ font-size: 28px; font-weight: 700; color: #0F1F38; }}
  .card .lbl {{ font-size: 12px; color: #475569; text-transform: uppercase; letter-spacing: 0.04em; }}
  .alert {{ background: #FEF2F2; border-left: 4px solid #B91C1C; padding: 12px 16px; margin-bottom: 20px; color: #7F1D1D; border-radius: 4px; }}
  h2 {{ color: #0F1F38; border-bottom: 2px solid #C8A44D; padding-bottom: 4px; margin-top: 28px; font-size: 17px; }}
  table {{ width: 100%; border-collapse: collapse; background: #FFFFFF; border: 1px solid #E2E8F0; font-size: 13px; }}
  th, td {{ padding: 8px 10px; border-bottom: 1px solid #E2E8F0; text-align: left; vertical-align: top; }}
  th {{ background: #F8FAFC; color: #0F1F38; font-weight: 600; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }}
  .badge-ok {{ background: #DCFCE7; color: #166534; }}
  .badge-risk {{ background: #FEE2E2; color: #991B1B; }}
  .sev {{ display: inline-block; padding: 2px 6px; border-radius: 4px; font-size: 11px; font-weight: 700; }}
  .sev-high {{ background: #FEE2E2; color: #991B1B; }}
  .sev-medium {{ background: #FEF3C7; color: #92400E; }}
  .sev-low {{ background: #E0F2FE; color: #075985; }}
  .sev-info {{ background: #F1F5F9; color: #334155; }}
  footer {{ margin-top: 32px; font-size: 12px; color: #64748B; text-align: center; }}
</style>
</head>
<body>
<header>
  <h1>CNSA 2.0 &amp; Post-Quantum Readiness Report — {esc(system_name)}</h1>
  <p>Prepared by {esc(brand())} &middot; pqc-posture-mcp v{esc(__version__)} &middot; Profile {profile} &middot; {esc(now)}</p>
</header>
<main>
  {secret_banner}
  <div class="kpi">
    <div class="card"><div class="lbl">CNSA 2.0 Readiness</div><div class="val">{score_txt} ({grade})</div></div>
    <div class="card"><div class="lbl">Findings</div><div class="val">{len(findings)}</div></div>
    <div class="card"><div class="lbl">Committed Secrets</div><div class="val">{len(secrets_found or [])}</div></div>
    <div class="card"><div class="lbl">Target Profile</div><div class="val">Profile {profile}</div></div>
  </div>
  <h2>1. CNSA 2.0 Pillar Scorecard</h2>
  <table><thead><tr><th>Pillar</th><th>Score</th><th>CNSA 2.0 Target</th><th>Observed Gaps</th></tr></thead>
  <tbody>{''.join(pillar_rows)}</tbody></table>
  <h2>2. Federal &amp; CNSA 2.0 Deadline Risk Matrix</h2>
  <table><thead><tr><th>Milestone</th><th>Date</th><th>Mandate</th><th>Days Left</th><th>Status</th></tr></thead>
  <tbody>{''.join(deadline_rows)}</tbody></table>
  <h2>3. Cryptographic Findings (MITRE ATT&amp;CK &amp; OWASP Top 10:2025)</h2>
  <table><thead><tr><th>Severity</th><th>Location</th><th>Rule</th><th>Algorithm</th><th>ATT&amp;CK / OWASP</th><th>Remediation</th></tr></thead>
  <tbody>{''.join(finding_rows) or '<tr><td colspan="6">No findings recorded.</td></tr>'}</tbody></table>
  <footer>Engineering evidence produced by {esc(brand())} pqc-posture-mcp (Apache-2.0). Not a formal compliance attestation.</footer>
</main>
</body>
</html>"""
    return body


def with_score_export(
    score_data: dict[str, Any],
    findings: list[dict[str, Any]] | None,
    *,
    secrets_found: list[dict[str, Any]] | None,
    system_name: str,
    export_format: str,
) -> dict[str, Any]:
    """A CNSA 2.0 score result plus the export the caller asked for.

    `export_format` is none, sarif, oscal, html or badge; none (or any other value) adds nothing.
    Shared by the local and remote `pqc_cnsa_score` handlers so both always export the same way.
    """
    out: dict[str, Any] = dict(score_data)
    if export_format == "sarif":
        out["sarif"] = to_sarif(findings or [], secrets_found=secrets_found)
    elif export_format == "oscal":
        out["oscal_export"] = to_oscal_assessment_results(
            score_data, findings or [], system_name=system_name, secrets_found=secrets_found
        )
    elif export_format == "html":
        out["html"] = to_html_report(score_data, findings or [], system_name=system_name, secrets_found=secrets_found)
    elif export_format == "badge":
        out["badge_svg"] = cnsa_score.render_badge_svg(score_data)
    return out
