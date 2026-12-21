# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Auditors for Markdown/RST documentation and Jupyter (.ipynb) notebooks.

Suppresses prose false positives in documentation while auditing fenced code/config
snippets and scanning all prose/cells/outputs for accidentally committed secrets or PEM keys.

Scholarly & Standards References (see docs/MATHEMATICAL-FOUNDATIONS.md Sec. 9):
  - Grammar-aware fenced-block extraction isolates executable snippets from prose before
    dispatching to AST (`codescan_ast.py`) and structured (`codescan_structured.py`) auditors.
  - Bounded cell counts (`MAX_NOTEBOOK_CELLS`) mitigate OWASP LLM10 / algorithmic DoS.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable

from pqc_mcp_common.secrets import contains_secret
from pqc_posture_mcp.codescan_ast import scan_python_ast
from pqc_posture_mcp.codescan_rules import detect_line_secret
from pqc_posture_mcp.codescan_structured import (
    scan_dockerfile,
    scan_hcl,
    scan_json,
    scan_service_config,
    scan_toml,
    scan_yaml,
)

MAX_NOTEBOOK_CELLS = 500
_MAP_WINDOW = 5000  # bounded per-line search when mapping cell lines to .ipynb file lines
_FENCE_OPEN_RE = re.compile(r"^\s*(`{3,}|~{3,})\s*([A-Za-z0-9_.+-]*)")

_FENCE_LANG_MAP: dict[str, tuple[str, str]] = {
    "py": ("python", "python"), "python": ("python", "python"), "python3": ("python", "python"),
    "yml": ("yaml", "yaml"), "yaml": ("yaml", "yaml"),
    "json": ("json", "json"), "jsonc": ("json", "json"),
    "toml": ("toml", "toml"),
    "tf": ("hcl", "terraform"), "hcl": ("hcl", "terraform"), "terraform": ("hcl", "terraform"),
    "dockerfile": ("dockerfile", "dockerfile"), "docker": ("dockerfile", "dockerfile"),
    "nginx": ("config", "nginx"), "haproxy": ("config", "haproxy"), "apache": ("config", "apache"),
    "conf": ("config", "conf"), "ini": ("config", "ini"),
    "go": ("source", "go"), "golang": ("source", "go"),
    "js": ("source", "js"), "javascript": ("source", "js"), "ts": ("source", "js"), "typescript": ("source", "js"),
    "java": ("source", "java"), "kotlin": ("source", "java"), "kt": ("source", "java"),
    "c": ("source", "c"), "cpp": ("source", "c"), "c++": ("source", "c"),
    "rs": ("source", "rust"), "rust": ("source", "rust"),
    "cs": ("source", "csharp"), "csharp": ("source", "csharp"),
    "rb": ("source", "ruby"), "ruby": ("source", "ruby"),
    "php": ("source", "php"),
    "sh": ("source", "shell"), "bash": ("source", "shell"), "shell": ("source", "shell"),
    "zsh": ("source", "shell"), "powershell": ("source", "shell"), "ps1": ("source", "shell"),
}


def _scan_snippet(
    path: str,
    snippet: str,
    start_line: int,
    kind: str,
    lang: str,
    *,
    profile: str,
    context: str,
    include_info: bool,
    source_scanner: Callable[..., tuple[list[dict], list[dict], int]],
) -> tuple[list[dict], list[dict], int]:
    if kind == "python":
        ast_res = scan_python_ast(path, snippet, profile=profile, context=context, include_info=include_info)
        if ast_res is not None:
            f, s, sup = ast_res
        else:
            f, s, sup = source_scanner(path, snippet, "python", profile=profile, context=context, include_info=include_info)
    elif kind == "yaml":
        f, s, sup = scan_yaml(path, snippet, profile=profile, context=context, include_info=include_info)
    elif kind == "json":
        f, s, sup = scan_json(path, snippet, profile=profile, context=context, include_info=include_info)
    elif kind == "toml":
        f, s, sup = scan_toml(path, snippet, profile=profile, context=context, include_info=include_info)
    elif kind == "hcl":
        f, s, sup = scan_hcl(path, snippet, profile=profile, context=context, include_info=include_info)
    elif kind == "dockerfile":
        f, s, sup = scan_dockerfile(path, snippet, profile=profile, context=context, include_info=include_info)
    elif kind == "config":
        f, s, sup = scan_service_config(path, snippet, lang, profile=profile, context=context, include_info=include_info)
    else:
        f, s, sup = source_scanner(path, snippet, lang, profile=profile, context=context, include_info=include_info)

    # Shift snippet-relative line numbers back to the enclosing document.
    for row in f:
        row["line"] = start_line + max(0, int(row.get("line", 1)) - 1)
    for row in s:
        row["line"] = start_line + max(0, int(row.get("line", 1)) - 1)
    return f, s, sup


def scan_markdown(
    path: str,
    text: str,
    *,
    profile: str = "S",
    context: str = "doc-snippet",
    include_info: bool = True,
    source_scanner: Callable[..., tuple[list[dict], list[dict], int]],
) -> tuple[list[dict], list[dict], int]:
    """Audit Markdown/RST files: prose is scanned for secrets only; fenced blocks are parsed by language."""
    lines = text.splitlines()
    findings: list[dict] = []
    secrets_found: list[dict] = []
    seen_secret_lines: set[int] = set()
    suppressed = 0

    for i, ln in enumerate(lines, 1):
        sk = detect_line_secret(ln)
        if sk:
            secrets_found.append({"file": path, "line": i, "kind": sk})
            seen_secret_lines.add(i)

    fence_marker: str | None = None
    fence_lang = ""
    block_start = 0
    block_lines: list[str] = []

    for i, raw in enumerate(lines, 1):
        if fence_marker is None:
            m = _FENCE_OPEN_RE.match(raw)
            if m:
                fence_marker = m.group(1)[0] * len(m.group(1))
                fence_lang = m.group(2).strip().lower()
                block_start = i + 1
                block_lines = []
        else:
            if raw.strip().startswith(fence_marker):
                mapped = _FENCE_LANG_MAP.get(fence_lang)
                if mapped and block_lines:
                    kind, lang = mapped
                    f, s, sup = _scan_snippet(
                        path, "\n".join(block_lines), block_start, kind, lang,
                        profile=profile, context=context, include_info=include_info,
                        source_scanner=source_scanner,
                    )
                    findings.extend(f)
                    for sec in s:
                        if sec["line"] not in seen_secret_lines:
                            secrets_found.append(sec)
                            seen_secret_lines.add(sec["line"])
                    suppressed += sup
                fence_marker = None
                block_lines = []
            else:
                block_lines.append(raw)

    return findings, secrets_found, suppressed


def _clean_ipython_cell(source_lines: list[str]) -> str:
    """Comment out IPython line/cell magics (`%...`, `!...`) so `ast.parse` succeeds cleanly."""
    cleaned: list[str] = []
    for ln in source_lines:
        s = ln.lstrip()
        if s.startswith(("%", "!", "?")):
            cleaned.append("# " + ln)
        else:
            cleaned.append(ln)
    return "\n".join(cleaned)


def scan_notebook(
    path: str,
    text: str,
    *,
    profile: str = "S",
    include_info: bool = True,
    source_scanner: Callable[..., tuple[list[dict], list[dict], int]],
) -> tuple[list[dict], list[dict], int]:
    """Audit Jupyter (.ipynb) notebooks: code cells via AST, markdown cells via doc scanner, outputs for secrets."""
    try:
        nb = json.loads(text)
    except ValueError:
        return [], [], 0
    if not isinstance(nb, dict) or not isinstance(nb.get("cells"), list):
        return [], [], 0

    findings: list[dict] = []
    secrets_found: list[dict] = []
    suppressed = 0
    file_lines = text.splitlines()
    cursor = 0

    def _map_lines(raw_lines: list[str]) -> dict[int, int]:
        """Best-effort map of in-cell line numbers to .ipynb file line numbers (bounded search)."""
        nonlocal cursor
        mapping: dict[int, int] = {}
        for cell_ln, src_line in enumerate(raw_lines[:2000], 1):
            if not src_line.strip():
                continue
            needle = json.dumps(src_line)[1:-1]
            for j in range(cursor, min(len(file_lines), cursor + _MAP_WINDOW)):
                if needle in file_lines[j]:
                    mapping[cell_ln] = j + 1
                    cursor = j
                    break
        return mapping

    def _annotate(rows: list[dict], idx: int, mapping: dict[int, int]) -> None:
        for row in rows:
            ln = int(row.get("line") or 1)
            row["notebook_cell"] = idx
            row["cell_line"] = ln
            if ln in mapping:
                row["file_line"] = mapping[ln]

    for idx, cell in enumerate(nb["cells"][:MAX_NOTEBOOK_CELLS]):
        if not isinstance(cell, dict):
            continue
        cell_path = f"{path}#cell[{idx}]"
        ctype = str(cell.get("cell_type") or "")
        src = cell.get("source")
        if isinstance(src, list):
            raw_lines = [str(x).rstrip("\r\n") for x in src]
        elif isinstance(src, str):
            raw_lines = src.splitlines()
        else:
            raw_lines = []

        if ctype == "code" and raw_lines:
            code_text = _clean_ipython_cell(raw_lines)
            ast_res = scan_python_ast(
                cell_path, code_text, profile=profile, context="notebook", include_info=include_info
            )
            if ast_res is not None:
                f, s, sup = ast_res
            else:
                f, s, sup = source_scanner(
                    cell_path, code_text, "python", profile=profile, context="notebook", include_info=include_info
                )
            _annotate(f, idx, _map_lines(raw_lines))
            findings.extend(f)
            secrets_found.extend(s)
            suppressed += sup
        elif ctype == "markdown" and raw_lines:
            f, s, sup = scan_markdown(
                cell_path, "\n".join(raw_lines), profile=profile, context="doc-snippet",
                include_info=include_info, source_scanner=source_scanner,
            )
            _annotate(f, idx, _map_lines(raw_lines))
            findings.extend(f)
            secrets_found.extend(s)
            suppressed += sup

        # Scan cell outputs strictly for accidentally committed secrets (never echoed).
        outputs = cell.get("outputs")
        if isinstance(outputs, list):
            for out in outputs[:50]:
                if not isinstance(out, dict):
                    continue
                chunks: list[str] = []
                if isinstance(out.get("text"), list):
                    chunks.extend(str(x) for x in out["text"])
                elif isinstance(out.get("text"), str):
                    chunks.append(out["text"])
                data = out.get("data")
                if isinstance(data, dict):
                    tp = data.get("text/plain")
                    if isinstance(tp, list):
                        chunks.extend(str(x) for x in tp)
                    elif isinstance(tp, str):
                        chunks.append(tp)
                for chunk in chunks[:200]:
                    if detect_line_secret(chunk) or contains_secret(chunk):
                        secrets_found.append({"file": cell_path, "line": 1, "kind": "notebook output secret"})
                        break

    return findings, secrets_found, suppressed
