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
import fnmatch
import hashlib
import json
import os
import sys
from pathlib import Path

from pqc_mcp_common import brand as brand_mod
from pqc_posture_mcp import cbom, cnsa_score, codescan, exporters, sbom_bridge


def _finding_key(f: dict) -> str:
    """Line-resilient SHA-512 fingerprint for baseline diffing (CNSA 2.0 hash hygiene)."""
    raw = f"{f.get('file', '')}|{f.get('rule', '')}|{f.get('algorithm', '')}|{f.get('context', '')}"
    return hashlib.sha512(raw.encode("utf-8", errors="replace")).hexdigest()[:32]


def _load_baseline_keys(path: Path) -> set[str]:
    """Load baseline finding keys from a previous `pqc-scan --format json` or `sarif` output."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))  # NOSONAR - local operator CLI --baseline path argument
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


_ONLY_KINDS: dict[str, set[str]] = {
    "code": {"python", "source", "manifest"},
    "iac": {"yaml", "json", "toml", "hcl", "dockerfile", "config", "dotenv", "pem"},
    "docs": {"markdown", "notebook"},
}

_EXAMPLES_TEXT = """pqc-scan — Copy-Paste Recipes (Tyrvant Technologies LLC)
========================================================
1. Full CNSA 2.0 terminal scorecard:
   pqc-scan . --profile S --format table

2. Run a single module only (code | iac | docs | secrets | sbom | all):
   pqc-scan . --only iac --profile S --format table
   pqc-scan . --only sbom --sbom sbom.cdx.json --format json

3. Exclude demo/fixture folders (or add globs to .pqcignore):
   pqc-scan . --exclude "examples/**" --exclude "vendor/**" --format table

4. CI/CD PR gate + GitHub Code Scanning SARIF:
   pqc-scan . --profile S --format sarif --output pqc-results.sarif --fail-on high

5. Baseline diff mode (fail ONLY on new regressions):
   pqc-scan . --baseline baseline.json --format markdown --fail-on high

6. Executive HTML + NIST OSCAL 1.1.2 + CycloneDX 1.6 CBOM + SVG badge:
   pqc-scan . --profile S --system-name "my-app" --format html  --output report.html
   pqc-scan . --profile S --system-name "my-app" --format oscal --output oscal-results.json
   pqc-scan . --profile S --system-name "my-app" --format cbom  --output cbom.json
   pqc-scan . --profile S --format badge --output cnsa2-badge.svg
"""


def _load_pqcignore(root: Path) -> list[str]:
    """Read optional .pqcignore glob patterns from the scanned directory."""
    ignore_file = root / ".pqcignore"
    if not ignore_file.is_file() or ignore_file.is_symlink():
        return []
    try:
        patterns: list[str] = []
        for raw in ignore_file.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.strip()
            if line and not line.startswith("#"):
                patterns.append(line.replace("\\", "/"))
        return patterns
    except OSError:
        return []


def _matches_exclude(rel: str, patterns: list[str]) -> bool:
    norm = rel.replace("\\", "/").lstrip("/")
    name = norm.rsplit("/", 1)[-1]
    for pat in patterns:
        p = pat.replace("\\", "/").lstrip("/")
        if p.endswith("/**") and (norm == p[:-3] or norm.startswith(p[:-2])):
            return True
        if p.endswith("/") and norm.startswith(p):
            return True
        if fnmatch.fnmatch(norm, p) or fnmatch.fnmatch(name, p):
            return True
    return False


def _collect_local(
    target: Path,
    *,
    exclude: set[Path] | None = None,
    exclude_globs: list[str] | None = None,
    only: str = "all",
) -> list[dict]:
    """Safely collect files from a local file or directory without following symlinks."""
    excluded = exclude or set()
    resolved = target.resolve()
    patterns = list(exclude_globs or [])
    if resolved.is_dir():
        patterns.extend(_load_pqcignore(resolved))
    allowed_kinds = _ONLY_KINDS.get(only)

    if resolved.is_file():
        if resolved.is_symlink() or resolved in excluded or codescan.is_private_key_filename(resolved.name):
            return []
        if patterns and _matches_exclude(resolved.name, patterns):
            return []
        if allowed_kinds is not None:
            classified = codescan.classify_file(resolved.name)
            if classified is None or classified[0] not in allowed_kinds:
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
            rel = p.relative_to(resolved).as_posix()
            if patterns and _matches_exclude(rel, patterns):
                continue
            if allowed_kinds is not None:
                classified = codescan.classify_file(rel)
                if classified is None or classified[0] not in allowed_kinds:
                    continue
            try:
                size = p.stat().st_size
                if size > 512_000 or total + size > codescan.MAX_TOTAL_BYTES:
                    continue
                files.append({
                    "path": rel,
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
    org = brand_mod.brand()
    if org and org.lower() != "none":
        lines.append("")
        lines.append("-" * 64)
        lines.append(f"{brand_mod.LEGAL_NAME} | {brand_mod.CONTACT_EMAIL} | {brand_mod.AUTHOR_URL} | Apache-2.0")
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
    org = brand_mod.brand()
    if org and org.lower() != "none":
        lines.append("")
        lines.append(f"*{brand_mod.LEGAL_NAME} | {brand_mod.CONTACT_EMAIL} | {brand_mod.AUTHOR_URL} | Apache-2.0*")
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
    ap.add_argument("--sbom", default="", help="Optional CycloneDX/SPDX SBOM JSON (.json or .json.gz) path to include version blockers")
    ap.add_argument("--sbom-dir", default="", help="Optional directory of CycloneDX/SPDX SBOMs (.json / .json.gz) for fleet-wide analysis")
    ap.add_argument("--baseline", default="", help="Optional prior pqc-scan JSON/SARIF baseline file to report/gate only new regressions")
    ap.add_argument("--fail-on", default="none", help="CI gate: none | high | medium | any | score:<0-100> (default: none)")
    ap.add_argument("--only", choices=("all", "code", "iac", "docs", "secrets", "sbom"), default="all",
                    help="Run a single module or all modules together (default: all)")
    ap.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                    help="Glob pattern to exclude (repeatable; also auto-loads .pqcignore)")
    ap.add_argument("--examples", action="store_true", help="Print copy-paste CLI recipes and exit")
    ap.add_argument("--no-docs", action="store_true", help="Skip Markdown and Jupyter notebook auditing")
    ap.add_argument("--no-tests", action="store_true", help="Exclude test files and fixtures")
    ap.add_argument("--no-pqc-ready", action="store_true", help="Omit informational PQC-ready hits")
    args = ap.parse_args(argv)

    if args.examples:
        sys.stdout.write(_EXAMPLES_TEXT)
        return 0

    if args.only == "sbom" and not (args.sbom or args.sbom_dir):
        print("pqc-scan error: --only sbom requires --sbom <path> or --sbom-dir <dir>", file=sys.stderr)
        return 2

    target = Path(args.path)
    exclude_paths: set[Path] = set()
    for opt_path in (args.baseline, args.output, args.sbom):
        if opt_path:
            exclude_paths.add(Path(opt_path).resolve())
    try:
        if args.only == "sbom":
            res = codescan.ScanResult(profile=args.profile)
        else:
            batch = _collect_local(target, exclude=exclude_paths, exclude_globs=args.exclude, only=args.only)
            if not batch:
                res = codescan.ScanResult(profile=args.profile)
            else:
                res = codescan.scan_files(
                    batch,
                    include_info=not args.no_pqc_ready,
                    profile=args.profile,
                    include_docs=(not args.no_docs) or args.only == "docs",
                    include_tests=not args.no_tests,
                )
                if args.only == "secrets":
                    res.findings = []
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
    sbom_files: list[Path] = []
    if args.sbom:
        sbom_files.append(Path(args.sbom))
    if args.sbom_dir:
        sdir = Path(args.sbom_dir)
        if not sdir.is_dir():
            print(f"pqc-scan SBOM error: not a directory: {sdir}", file=sys.stderr)
            return 2
        sbom_files.extend(
            sorted(p for p in sdir.rglob("*") if p.is_file() and (p.name.endswith(".json") or p.name.endswith(".json.gz")))
        )
    if sbom_files:
        total_comps = 0
        crypto_comps = 0
        blocker_cnt = 0
        pqc_ready_cnt = 0
        for sf in sbom_files:
            try:
                sbom_res = sbom_bridge.analyze_sbom_file(sf, profile=args.profile)
            except (OSError, sbom_bridge.SbomError) as exc:
                print(f"pqc-scan SBOM error ({sf.name}): {exc}", file=sys.stderr)
                return 2
            s = sbom_res["summary"]
            total_comps += s["total_components"]
            crypto_comps += s["crypto_components"]
            blocker_cnt += s["blocker_count"]
            pqc_ready_cnt += s["pqc_ready_count"]
            for blk in sbom_res.get("blockers", []):
                res.findings.append({
                    "file": sf.name,
                    "line": 1,
                    "rule": f"sbom-{blk['library'].lower().replace(' ', '-')}",
                    "category": "cnsa-gap" if blk["status"] == "BLOCKER" else "quantum-vulnerable",
                    "algorithm": f"{blk['library']} {blk['version']}",
                    "severity": blk["severity"],
                    "advice": blk["upgrade_hint"],
                    "context": "sbom",
                    "fact_id": blk.get("fact_id", ""),
                })
        sbom_summary = {
            "total_components": total_comps,
            "crypto_components": crypto_comps,
            "blocker_count": blocker_cnt,
            "pqc_ready_count": pqc_ready_cnt,
            "verdict": "BLOCKED" if blocker_cnt else ("READY" if pqc_ready_cnt else "NO_CRYPTO_COMPONENTS_FOUND"),
        }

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
        out_path.write_text(rendered, encoding="utf-8")  # NOSONAR - local operator CLI --output path argument
    else:
        sys.stdout.write(rendered)

    return 1 if _should_fail(args.fail_on, res.findings, res.secrets_found, score_data["score"]) else 0


if __name__ == "__main__":
    raise SystemExit(main())
