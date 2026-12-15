# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Multi-language and multi-format cryptographic auditor (SAST, SCA, IaC, configs, docs, notebooks).

OMB M-26-15 Appendix A asks agencies to find cryptographic functions in code with SAST and SCA
(Sec. 6) and to choose algorithms in configuration rather than in the binary (Sec. 5). This module
combines:
  - Pure-stdlib Python AST analysis with intra-scope constant propagation (`codescan_ast.py`)
  - Structured YAML, JSON, TOML, Terraform/HCL, Dockerfile, Nginx/HAProxy/OpenSSL/SSH/strongSwan,
    dotenv, X.509 PEM, and manifest dependency parsers (`codescan_structured.py`)
  - Markdown/RST fenced-snippet and Jupyter (.ipynb) notebook auditing (`codescan_docs.py`)
  - Comment-aware multi-language scanning for Go, JS/TS, Java/Kotlin, C/C++, Rust, C#, Ruby, PHP, Shell

Input is inline file content or a directory under operator-configured `PQC_CODE_SCAN_ROOTS`.
Lines containing private keys or secrets are never echoed.

Scholarly & Standards References (see docs/MATHEMATICAL-FOUNDATIONS.md):
  - Shor (1997), SIAM J. Comput. 26(5):1484-1509, DOI:10.1137/S0097539795293172 (RSA/ECDSA/DH vulnerability)
  - Grover (1996), STOC '96, DOI:10.1145/237814.237866 (quadratic symmetric/hash speedup -> 256-bit floor)
  - NIST FIPS 203 (ML-KEM, DOI:10.6028/NIST.FIPS.203), FIPS 204 (ML-DSA, DOI:10.6028/NIST.FIPS.204),
    FIPS 205 (SLH-DSA, DOI:10.6028/NIST.FIPS.205), SP 800-52r2, IR 8547, OMB M-26-15, NSA CNSA 2.0.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from pqc_posture_mcp.codescan_ast import scan_python_ast
from pqc_posture_mcp.codescan_docs import scan_markdown, scan_notebook
from pqc_posture_mcp.codescan_rules import (  # noqa: F401 - re-exported for callers/tests
    DEP_RULES,
    FIXED_CATALOGUE,
    LANG_BY_EXT,
    MANIFESTS,
    RULES,
    SEVERITY_RANK,
    SKIP_DIRS,
    Rule,
    _PARAM_RULES,
    catalogue_name,
    classify_context,
    classify_file,
    detect_line_secret,
    effective_severity,
    is_private_key_filename,
    is_rule_suppressed,
    is_scannable_file,
    make_finding,
    parse_inline_suppression,
    safe_excerpt,
    strip_comments_for_lang,
)
from pqc_posture_mcp.codescan_structured import (
    extract_dependencies,
    scan_dockerfile,
    scan_env,
    scan_hcl,
    scan_json,
    scan_pem,
    scan_service_config,
    scan_toml,
    scan_yaml,
)

MAX_FILES = 500
MAX_TOTAL_BYTES = 2_000_000
MAX_FINDINGS = 1000


class CodeScanError(ValueError):
    pass


@dataclass
class ScanResult:
    files_scanned: int = 0
    files_submitted: int = 0
    bytes_scanned: int = 0
    findings: list[dict] = field(default_factory=list)
    dependencies: list[dict] = field(default_factory=list)
    secrets_found: list[dict] = field(default_factory=list)
    skipped: list[dict] = field(default_factory=list)
    truncated: bool = False
    suppressed_count: int = 0
    by_format: dict[str, int] = field(default_factory=dict)
    profile: str = "S"


def _lang(path: str) -> str | None:
    return LANG_BY_EXT.get(Path(path).suffix.lower())


def _excerpt(line: str) -> str:
    return safe_excerpt(line)


def _scan_source_lexical(
    path: str,
    text: str,
    lang: str,
    *,
    profile: str = "S",
    context: str = "code",
    include_info: bool = True,
) -> tuple[list[dict], list[dict], int]:
    """Comment-stripped lexical rule scan for non-Python languages and Python SyntaxError fallback."""
    findings: list[dict] = []
    secrets_found: list[dict] = []
    suppressed = 0
    cleaned = strip_comments_for_lang(text, lang)

    for lineno, code_line, raw_line in cleaned:
        sk = detect_line_secret(raw_line)
        if sk:
            secrets_found.append({"file": path, "line": lineno, "kind": sk})
            continue
        if not code_line.strip():
            continue
        supp = parse_inline_suppression(raw_line)
        for rule in RULES:
            if rule.langs and lang not in rule.langs:
                continue
            sev = effective_severity(rule.severity, profile, rule.profile_s_severity)
            if not include_info and sev == "info":
                continue
            if rule.pattern.search(code_line):
                if is_rule_suppressed(supp, rule.id):
                    suppressed += 1
                    continue
                findings.append(
                    make_finding(
                        file=path,
                        line=lineno,
                        language=lang,
                        rule=rule.id,
                        category=rule.category,
                        algorithm=rule.algorithm,
                        severity=sev,
                        excerpt=raw_line,
                        advice=rule.advice,
                        parser="lexical",
                        context=context,
                        cwe=rule.cwe,
                        fact_id=rule.fact_id,
                    )
                )
    return findings, secrets_found, suppressed


def scan_files(
    files: list[dict],
    *,
    include_info: bool = True,
    profile: str = "S",
    include_docs: bool = True,
    include_tests: bool = True,
) -> ScanResult:
    """Scan inline files `[{"path": str, "content": str}]`. Never echoes secrets."""
    if not isinstance(files, list) or not files:
        raise CodeScanError("files must be a non-empty list of {path, content}")
    if len(files) > MAX_FILES:
        raise CodeScanError(f"at most {MAX_FILES} files per call")
    if profile not in ("S", "T"):
        raise CodeScanError("profile must be 'S' or 'T'")

    res = ScanResult(profile=profile)
    all_findings: list[dict] = []

    for f in files:
        res.files_submitted += 1
        if not isinstance(f, dict):
            res.skipped.append({"path": "?", "reason": "entry must be an object with path and content"})
            continue
        path = str(f.get("path") or "")[:300]
        text = f.get("content")
        if not path or not isinstance(text, str):
            res.skipped.append({"path": path or "?", "reason": "missing path or content"})
            continue
        if res.bytes_scanned + len(text) > MAX_TOTAL_BYTES:
            res.skipped.append({"path": path, "reason": f"over the {MAX_TOTAL_BYTES} byte limit"})
            res.truncated = True
            continue

        if is_private_key_filename(path):
            res.secrets_found.append({"file": path, "line": 1, "kind": "private key/keystore filename"})
            res.skipped.append({"path": path, "reason": "private key or keystore file not echoed"})
            continue

        classified = classify_file(path)
        if classified is None:
            res.skipped.append({"path": path, "reason": "not a recognised source, config, IaC, doc, or manifest file"})
            continue

        kind, lang = classified
        if not include_docs and kind in ("markdown", "notebook"):
            res.skipped.append({"path": path, "reason": "documentation/notebook scanning disabled"})
            continue

        default_ctx = {
            "python": "code", "source": "code", "manifest": "config",
            "yaml": "config", "json": "config", "toml": "config", "config": "config",
            "env": "config", "pem": "config", "hcl": "iac", "dockerfile": "iac",
            "markdown": "doc-snippet", "notebook": "notebook",
        }.get(kind, "code")
        ctx = classify_context(path, default=default_ctx)
        if not include_tests and ctx == "test":
            res.skipped.append({"path": path, "reason": "test file excluded (include_tests=false)"})
            continue

        res.files_scanned += 1
        res.bytes_scanned += len(text)
        res.by_format[lang] = res.by_format.get(lang, 0) + 1

        file_findings: list[dict] = []
        file_secrets: list[dict] = []
        file_suppressed = 0

        if kind == "manifest":
            for dep in dict.fromkeys(extract_dependencies(path, text)):
                for pat, label, cat, note in DEP_RULES:
                    if pat.match(dep):
                        res.dependencies.append({
                            "file": path, "dependency": dep, "family": label,
                            "category": cat, "note": note,
                        })
                        break
            # Also scan manifest raw lines for accidental secrets, and structured TOML/JSON if applicable.
            base = Path(path).name.lower()
            if base.endswith(".toml"):
                file_findings, file_secrets, file_suppressed = scan_toml(
                    path, text, profile=profile, context=ctx, include_info=include_info
                )
            elif base.endswith(".json"):
                file_findings, file_secrets, file_suppressed = scan_json(
                    path, text, profile=profile, context=ctx, include_info=include_info
                )
            else:
                for i, ln in enumerate(text.splitlines(), 1):
                    sk = detect_line_secret(ln)
                    if sk:
                        file_secrets.append({"file": path, "line": i, "kind": sk})
        elif kind == "python":
            ast_res = scan_python_ast(path, text, profile=profile, context=ctx, include_info=include_info)
            if ast_res is not None:
                file_findings, file_secrets, file_suppressed = ast_res
            else:
                file_findings, file_secrets, file_suppressed = _scan_source_lexical(
                    path, text, "python", profile=profile, context=ctx, include_info=include_info
                )
        elif kind == "source":
            file_findings, file_secrets, file_suppressed = _scan_source_lexical(
                path, text, lang, profile=profile, context=ctx, include_info=include_info
            )
        elif kind == "yaml":
            file_findings, file_secrets, file_suppressed = scan_yaml(
                path, text, profile=profile, context=ctx, include_info=include_info
            )
        elif kind == "json":
            file_findings, file_secrets, file_suppressed = scan_json(
                path, text, profile=profile, context=ctx, include_info=include_info
            )
        elif kind == "toml":
            file_findings, file_secrets, file_suppressed = scan_toml(
                path, text, profile=profile, context=ctx, include_info=include_info
            )
        elif kind == "hcl":
            file_findings, file_secrets, file_suppressed = scan_hcl(
                path, text, profile=profile, context=ctx, include_info=include_info
            )
        elif kind == "dockerfile":
            file_findings, file_secrets, file_suppressed = scan_dockerfile(
                path, text, profile=profile, context=ctx, include_info=include_info
            )
        elif kind == "config":
            file_findings, file_secrets, file_suppressed = scan_service_config(
                path, text, lang, profile=profile, context=ctx, include_info=include_info
            )
        elif kind == "env":
            file_findings, file_secrets, file_suppressed = scan_env(
                path, text, profile=profile, context=ctx, include_info=include_info
            )
        elif kind == "pem":
            file_findings, file_secrets, file_suppressed = scan_pem(
                path, text, profile=profile, context=ctx, include_info=include_info
            )
        elif kind == "markdown":
            file_findings, file_secrets, file_suppressed = scan_markdown(
                path, text, profile=profile, context="doc-snippet",
                include_info=include_info, source_scanner=_scan_source_lexical,
            )
        elif kind == "notebook":
            file_findings, file_secrets, file_suppressed = scan_notebook(
                path, text, profile=profile, include_info=include_info,
                source_scanner=_scan_source_lexical,
            )

        all_findings.extend(file_findings)
        res.secrets_found.extend(file_secrets)
        res.suppressed_count += file_suppressed

    if len(all_findings) > MAX_FINDINGS:
        # Prioritize higher severity findings when capping output size.
        all_findings.sort(key=lambda x: (SEVERITY_RANK.get(x.get("severity", "info"), 3), x["file"], x["line"]))
        res.findings = all_findings[:MAX_FINDINGS]
        res.truncated = True
    else:
        res.findings = all_findings
    return res


def _allowed_roots() -> list[Path]:
    raw = os.environ.get("PQC_CODE_SCAN_ROOTS", "")
    return [Path(p).resolve() for p in (x.strip() for x in raw.split(",")) if p]


def collect_dir(root: str) -> list[dict]:
    """Read supported source, config, IaC, manifest, and doc files under PQC_CODE_SCAN_ROOTS.

    Symlinks are never followed, and binary keystores / raw private-key filenames are skipped.
    """
    roots = _allowed_roots()
    if not roots:
        raise CodeScanError("directory scanning is off; the operator must set PQC_CODE_SCAN_ROOTS")
    target = Path(root).resolve()
    if not any(target == r or r in target.parents for r in roots):
        raise CodeScanError("path is outside PQC_CODE_SCAN_ROOTS")
    files: list[dict] = []
    total = 0
    for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            if p.is_symlink() or is_private_key_filename(fn) or not is_scannable_file(fn):
                continue
            try:
                size = p.stat().st_size
                if size > 512_000 or total + size > MAX_TOTAL_BYTES:
                    continue
                files.append({"path": p.relative_to(target).as_posix(), "content": p.read_text(errors="replace")})
                total += size
            except OSError:
                continue
            if len(files) >= MAX_FILES:
                return files
    return files


def summarize(res: ScanResult) -> dict:
    by_cat: dict[str, int] = {}
    by_alg: dict[str, int] = {}
    by_sev: dict[str, int] = {}
    by_ctx: dict[str, int] = {}
    prod_qv = 0
    prod_ready = 0

    for f in res.findings:
        cat = f["category"]
        ctx = f.get("context", "code")
        by_cat[cat] = by_cat.get(cat, 0) + 1
        by_alg[f["algorithm"]] = by_alg.get(f["algorithm"], 0) + 1
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        by_ctx[ctx] = by_ctx.get(ctx, 0) + 1
        if ctx not in ("test", "doc-snippet"):
            if cat == "quantum-vulnerable":
                prod_qv += 1
            elif cat == "pqc-ready":
                prod_ready += 1

    groups: dict[tuple[str, str | None], list[dict]] = {}
    for f in res.findings:
        if f.get("context") in ("test", "doc-snippet"):
            continue
        family = f["algorithm"].split("/")[0].split(" ")[0]
        explicit = f.get("parameter_set")
        if (
            not explicit
            and family not in FIXED_CATALOGUE
            and family not in {fam for fam, _r, _n in _PARAM_RULES}
        ):
            continue
        resolved = catalogue_name(family, f.get("excerpt", ""), explicit_param=explicit)
        groups.setdefault((f["algorithm"], resolved), []).append(f)

    candidates = []
    for (alg, name), hits in sorted(groups.items(), key=lambda kv: (kv[0][0], kv[0][1] or "")):
        files = sorted({h["file"] for h in hits})[:20]
        cand: dict[str, object] = {
            "name": f"code: {alg}" + (f" ({name})" if name else ""),
            "asset_type": "algorithm",
            "algorithms": [name] if name else [],
            "location": ", ".join(files),
            "note": f"{len(hits)} reference(s)",
        }
        if not name:
            cand["parameter_set"] = "unknown"
            cand["note"] = (
                f"{cand['note']}; the code/config does not state the parameter set, so confirm it before"
                " pqc_cbom_add_asset"
            )
        candidates.append(cand)

    if prod_qv and not prod_ready:
        verdict = "CLASSICAL_ONLY"
    elif prod_qv and prod_ready:
        verdict = "MIXED"
    elif prod_ready:
        verdict = "PQC_PRESENT"
    else:
        verdict = "NO_PUBLIC_KEY_CRYPTO_FOUND"

    return {
        "verdict": verdict,
        "profile": res.profile,
        "files_submitted": res.files_submitted,
        "by_category": by_cat,
        "by_algorithm": by_alg,
        "by_severity": by_sev,
        "by_format": dict(sorted(res.by_format.items())),
        "by_context": by_ctx,
        "suppressed_count": res.suppressed_count,
        "cbom_candidates": candidates,
        "notes": [
            "Combines Python AST, structured YAML/JSON/TOML/HCL/Dockerfile/proxy/PEM/notebook/Markdown parsers, and comment-aware multi-language rules.",
            "Findings in test files (context='test') and Markdown snippets (context='doc-snippet') are reported but excluded from production verdict escalation.",
            "Runtime reflection or external KMS/HSM defaults may still require live probes (pqc_probe_tls / pqc_check_kms_agility).",
        ],
    }
