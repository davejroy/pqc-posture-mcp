# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Standalone zero-LLM CLI (`pqc-scan`) for local & CI/CD CNSA 2.0 cryptographic auditing.

Usage:
    pqc-scan . --profile S --format table
    pqc-scan . --format sarif --output pqc-results.sarif --fail-on high
    pqc-scan . --format html --output cnsa2-report.html
    pqc-scan . --format cbom --output cbom.json
    pqc-scan . --format oscal --output oscal-results.json
    pqc-scan . --format badge --output cnsa2-badge.svg
    pqc-scan . --format markdown --baseline baseline.json

References:
  - Uses SHA-512 finding fingerprints (CNSA 2.0 hash policy; Grover 1996,
    DOI:10.1145/237814.237866) for deterministic baseline diffing.
  - Full cryptographic & mathematical references: docs/MATHEMATICAL-FOUNDATIONS.md.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

from pqc_posture_mcp import cbom, cnsa_score, codescan, exporters, sbom_bridge


def _finding_key(f: dict) -> str:
    """Line-resilient SHA-512 fingerprint for baseline diffing (CNSA 2.0 hash hygiene)."""
    raw = f"{f.get('file', '')}|{f.get('rule', '')}|{f.get('algorithm', '')}|{f.get('context', '')}"
    return hashlib.sha512(raw.encode("utf-8", errors="replace")).hexdigest()[:32]


def _load_baseline_keys(path: Path) -> set[str]:
    """Load baseline finding keys from a previous `pqc-scan --format json` or `sarif` output."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise codescan.CodeScanError(f"Cannot read baseline file '{path}': {exc}") from exc
    if not isinstance(data, dict):
        raise codescan.CodeScanError("Baseline file must be a JSON object")
    keys: set[str] = set()
    if isinstance(data.get("findings"), list):
        for f in data["findings"]:
            if isinstance(f, dict):
                keys.add(_finding_key(f))
    elif isinstance(data.get("runs"), list):
        # SARIF 2.1.0 baseline support via (uri, ruleId)
        for run in data["runs"]:
            for r in (run.get("results") or []):
                if not isinstance(r, dict):
                    continue
                rid = str(r.get("ruleId") or "")
                locs = r.get("locations") or []
                uri = ""
                if locs and isinstance(locs[0], dict):
                    uri = str(((locs[0].get("physicalLocation") or {}).get("artifactLocation") or {}).get("uri") or "")
                if rid or uri:
                    keys.add(f"sarif:{uri}|{rid}")
    return keys


def _filter_against_baseline(findings: list[dict], baseline_keys: set[str]) -> tuple[list[dict], int]:
    if not baseline_keys:
        return findings, 0
    new_hits: list[dict] = []
    matched = 0
    for f in findings:
        k = _finding_key(f)
        sk = f"sarif:{str(f.get('file') or '').replace(chr(92), '/').lstrip('/')}|{f.get('rule', '')}"
        if k in baseline_keys or sk in baseline_keys:
            matched += 1
        else:
            new_hits.append(f)
    return new_hits, matched


def _collect_local(target: Path, *, exclude: set[Path] | None = None) -> list[dict]:
    """Safely collect files from a local file or directory without following symlinks."""
    excluded = exclude or set()
    resolved = target.resolve()
    if resolved.is_file():
        if resolved.is_symlink() or resolved in excluded or codescan.is_private_key_filename(resolved.name):
            return []
        return [{"path": resolved.name, "content": resolved.read_text(encoding="utf-8", errors="replace")}]
    if not resolved.is_dir():
        raise codescan.CodeScanError(f"Path not found: {target}")

    files: list[dict] = []
    total = 0
    for dirpath, dirnames, filenames in os.walk(resolved, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in codescan.SKIP_DIRS)
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            if p.is_symlink() or p.resolve() in excluded or codescan.is_private_key_filename(fn) or not codescan.is_scannable_file(fn):
                continue
            try:
                size = p.stat().st_size
                if size > 512_000 or total + size > codescan.MAX_TOTAL_BYTES:
                    continue
                files.append({
                    "path": p.relative_to(resolved).as_posix(),
                    "content": p.read_text(encoding="utf-8", errors="replace"),
                })
                total += size
            except OSError:
                continue
            if len(files) >= codescan.MAX_FILES:
                return files
    return files


def _should_fail(fail_on: str, findings: list[dict], secrets_found: list[dict], score: int) -> bool:
    mode = (fail_on or "none").strip().lower()
    if mode == "none":
        return False
    if mode.startswith("score:"):
        try:
            threshold = int(mode.split(":", 1)[1])
        except ValueError:
            return True
        return score < threshold
    prod = [f for f in findings if f.get("context") not in ("test", "doc-snippet") and f.get("category") != "pqc-ready"]
    if secrets_found:
        return True
    if mode == "high":
        return any(f.get("severity") == "high" for f in prod)
    if mode == "medium":
        return any(f.get("severity") in ("high", "medium") for f in prod)
    if mode == "any":
        return bool(prod)
    return False


def _render_table(summary: dict, score_data: dict, res: codescan.ScanResult) -> str:
    lines = [
        f"pqc-posture-mcp CNSA 2.0 Audit (Profile {score_data['profile']})",
        "=" * 64,
        f"CNSA 2.0 Readiness : {score_data['score']}/100 ({score_data['grade']})",
        f"Verdict            : {summary['verdict']}",
        f"Files Scanned      : {res.files_scanned} (submitted: {res.files_submitted}, skipped: {len(res.skipped)})",
        f"Findings           : {len(res.findings)} (suppressed: {res.suppressed_count}, secrets: {len(res.secrets_found)})",
        "",
        "Pillar Breakdown:",
    ]
    for pname, pdata in score_data["pillars"].items():
        lines.append(f"  - {pname.replace('_', ' ').title():22s}: {pdata['score']:2d}/{pdata['max']}  ({pdata['target']})")
    if res.secrets_found:
        lines.append("")
        lines.append(f"[SECRET ALERT] {len(res.secrets_found)} committed private key / secret hit(s) (values redacted):")
        for s in res.secrets_found[:20]:
            lines.append(f"  - {s['file']}:{s['line']} ({s['kind']})")
    if res.findings:
        lines.append("")
        lines.append("Top Findings:")
        for f in res.findings[:40]:
            threat = cnsa_score.threat_mapping(f["rule"], f["category"])
            lines.append(
                f"  [{f['severity'].upper():6s}] {f['file']}:{f['line']}  {f['rule']}  "
                f"({f['algorithm']} | {f['context']} | {threat['attack']})"
            )
    return "\n".join(lines) + "\n"


def _render_markdown(
    summary: dict,
    score_data: dict,
    res: codescan.ScanResult,
    *,
    baseline_matched: int = 0,
) -> str:
    """Render a GitHub-Flavored Markdown Job Summary for PRs and $GITHUB_STEP_SUMMARY."""
    lines = [
        f"## Tyrvant PQC & CNSA 2.0 Audit (Profile {score_data['profile']})",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| **CNSA 2.0 Readiness** | **{score_data['score']}/100 ({score_data['grade']})** |",
        f"| **Verdict** | `{summary['verdict']}` |",
        f"| **Files Scanned** | {res.files_scanned} (submitted: {res.files_submitted}, skipped: {len(res.skipped)}) |",
        f"| **Findings** | {len(res.findings)} (suppressed: {res.suppressed_count}, baseline-ignored: {baseline_matched}) |",
        f"| **Committed Secrets** | **{len(res.secrets_found)}** |",
        "",
        "### 5-Pillar CNSA 2.0 Breakdown",
        "",
        "| Pillar | Score | CNSA 2.0 Target |",
        "| --- | --- | --- |",
    ]
    for pname, pdata in score_data["pillars"].items():
        lines.append(f"| {pname.replace('_', ' ').title()} | **{pdata['score']}/{pdata['max']}** | {pdata['target']} |")
    if res.secrets_found:
        lines += [
            "",
            f"> **SECRET ALERT (MITRE ATT&CK T1552.004):** {len(res.secrets_found)} committed private key / secret hit(s) detected (values redacted). Rotate immediately.",
        ]
    if res.findings:
        lines += [
            "",
            "### Top Findings",
            "",
            "| Severity | Location | Rule | Algorithm | MITRE ATT&CK | Context |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for f in res.findings[:25]:
            threat = cnsa_score.threat_mapping(f["rule"], f["category"])
            loc = str(f["file"]).replace("|", "/")
            lines.append(
                f"| `{f['severity'].upper()}` | `{loc}:{f['line']}` | `{f['rule']}` | "
                f"{str(f['algorithm']).replace('|', '/')} | `{threat['attack']}` | `{f.get('context', 'code')}` |"
            )
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="pqc-scan",
        description="Zero-LLM CNSA 2.0 & Post-Quantum cryptographic auditor (code, IaC, YAML, containers, certs, docs).",
    )
    ap.add_argument("path", nargs="?", default=".", help="File or directory to scan (default: current directory)")
    ap.add_argument("--profile", choices=("S", "T"), default="S", help="Target PQC profile: S (CNSA 2.0) or T (transition)")
    ap.add_argument("--format", choices=("table", "markdown", "json", "sarif", "cbom", "oscal", "html", "badge"), default="table",
                    help="Output format (default: table)")
    ap.add_argument("--output", "-o", default="", help="Optional output file path (prints to stdout if omitted)")
    ap.add_argument("--system-name", default="repository", help="System label for CBOM/OSCAL/HTML exports")
    ap.add_argument("--sbom", default="", help="Optional CycloneDX/SPDX SBOM JSON path to include version blockers")
    ap.add_argument("--baseline", default="", help="Optional prior pqc-scan JSON/SARIF baseline file to report/gate only new regressions")
    ap.add_argument("--fail-on", default="none", help="CI gate: none | high | medium | any | score:<0-100> (default: none)")
    ap.add_argument("--no-docs", action="store_true", help="Skip Markdown and Jupyter notebook auditing")
    ap.add_argument("--no-tests", action="store_true", help="Exclude test files and fixtures")
    ap.add_argument("--no-pqc-ready", action="store_true", help="Omit informational PQC-ready hits")
    args = ap.parse_args(argv)

    target = Path(args.path)
    exclude_paths: set[Path] = set()
    for opt_path in (args.baseline, args.output, args.sbom):
        if opt_path:
            exclude_paths.add(Path(opt_path).resolve())
    try:
        batch = _collect_local(target, exclude=exclude_paths)
        if not batch:
            res = codescan.ScanResult(profile=args.profile)
        else:
            res = codescan.scan_files(
                batch,
                include_info=not args.no_pqc_ready,
                profile=args.profile,
                include_docs=not args.no_docs,
                include_tests=not args.no_tests,
            )
    except codescan.CodeScanError as exc:
        print(f"pqc-scan error: {exc}", file=sys.stderr)
        return 2

    baseline_matched = 0
    if args.baseline:
        try:
            bkeys = _load_baseline_keys(Path(args.baseline))
        except codescan.CodeScanError as exc:
            print(f"pqc-scan baseline error: {exc}", file=sys.stderr)
            return 2
        res.findings, baseline_matched = _filter_against_baseline(res.findings, bkeys)

    sbom_summary = None
    if args.sbom:
        try:
            sbom_res = sbom_bridge.analyze_sbom(Path(args.sbom).read_text(encoding="utf-8"), profile=args.profile)
            sbom_summary = sbom_res["summary"]
        except (OSError, sbom_bridge.SbomError) as exc:
            print(f"pqc-scan SBOM error: {exc}", file=sys.stderr)
            return 2

    summary = codescan.summarize(res)
    score_data = cnsa_score.score_posture(
        findings=res.findings,
        secrets_found=res.secrets_found,
        sbom_summary=sbom_summary,
        profile=args.profile,
    )

    if args.format == "table":
        rendered = _render_table(summary, score_data, res)
    elif args.format == "markdown":
        rendered = _render_markdown(summary, score_data, res, baseline_matched=baseline_matched)
    elif args.format == "json":
        rendered = json.dumps({
            "files_scanned": res.files_scanned,
            "bytes_scanned": res.bytes_scanned,
            "baseline_matched": baseline_matched,
            "readiness": score_data,
            **summary,
            "findings": res.findings,
            "dependencies": res.dependencies,
            "secrets_found": res.secrets_found,
            "skipped": res.skipped[:50],
            "truncated": res.truncated,
        }, indent=2) + "\n"
    elif args.format == "sarif":
        rendered = json.dumps(exporters.to_sarif(res.findings, secrets_found=res.secrets_found), indent=2) + "\n"
    elif args.format == "cbom":
        assets = [
            {"id": f"code-{i}", **cand}
            for i, cand in enumerate(summary["cbom_candidates"], 1)
        ]
        bom = cbom.build_bom(assets, system_name=args.system_name)
        rendered = json.dumps({"sha512": cbom.sha512_of(bom), "bom": bom}, indent=2) + "\n"
    elif args.format == "oscal":
        rendered = json.dumps(
            exporters.to_oscal_assessment_results(
                score_data, res.findings, system_name=args.system_name, secrets_found=res.secrets_found
            ),
            indent=2,
        ) + "\n"
    elif args.format == "html":
        rendered = exporters.to_html_report(
            score_data, res.findings, system_name=args.system_name, secrets_found=res.secrets_found
        )
    else:  # badge
        rendered = cnsa_score.render_badge_svg(score_data)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)

    return 1 if _should_fail(args.fail_on, res.findings, res.secrets_found, score_data["score"]) else 0


if __name__ == "__main__":
    raise SystemExit(main())
