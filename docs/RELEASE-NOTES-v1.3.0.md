# `pqc-posture-mcp` `v1.3.0` — Multi-Format CNSA 2.0 Auditor Platform, Zero-LLM `pqc-scan` CLI, Scholarly Citations & OpenSSF/Glama SDLC Gates

Built and open-sourced (Apache-2.0) by **David J. Roy, CISSP (`daveroythecyberguy`)** at **[Tyrvant Technologies LLC](https://tyrvant.com)** *(Veteran-Owned Small Business · Certified Texas VetHUB)*.

## What's New in `v1.3.0` (PR #24)
- **Multi-Format Cryptographic Auditor (`codescan_ast.py`, `codescan_structured.py`, `codescan_docs.py`, `codescan_rules.py`):**
  - Pure-stdlib **Python AST** analyzer with intra-scope constant propagation.
  - Guarded structured parsers for **YAML** (GitHub Actions, Kubernetes, Docker Compose, Helm, OpenAPI), **JSON/JWKS**, **TOML**, **Terraform/HCL**, **Dockerfiles**, **Nginx/HAProxy/OpenSSL/SSH/strongSwan**, **dotenv**, **X.509 PEM**, **Markdown** fenced snippets, and **Jupyter `.ipynb`** notebooks, with inline FP suppression and Hypothesis + ClusterFuzzLite fuzzing.
- **CNSA 2.0 Readiness Scorecard, Compliance Exporters, SBOM Bridge & Read-Only Remediation:**
  - Deterministic 0–100 5-pillar CNSA 2.0 score (`A+`–`F`), CNSSP 15 / EO 14412 deadline risk matrix, MITRE ATT&CK + OWASP Top 10:2025 mappings, and embeddable SVG badges (`cnsa_score.py`).
  - **OASIS SARIF 2.1.0**, **NIST OSCAL 1.1.2 Assessment Results**, **CycloneDX 1.6 CBOM**, and CSP-locked XSS-escaped **Executive HTML** exporters (`exporters.py`).
  - **CycloneDX / SPDX SBOM-to-CBOM** version capability bridge (`sbom_bridge.py`) and read-only unified-diff remediation generator (`remediate.py`).
  - **3 new read-only TDQS Grade A MCP tools** (`pqc_cnsa_score`, `pqc_ingest_sbom`, `pqc_generate_fix`) bringing tool counts to **50** (`pqc-all-mcp`), **35** (`pqc-posture-mcp`), **32** (`pqc-remote-mcp`), and **15** (`pqc-skills-mcp`).
- **Zero-LLM CLI (`pqc-scan`), GitHub Action (`action.yml`) & Gemini CLI Extension (`gemini-extension.json`):**
  - `pqc-scan` supports `--only <all|code|iac|docs|secrets|sbom>`, `--exclude <GLOB>` + automatic `.pqcignore`, `--baseline` SHA-512 regression diffing, `--examples`, and `--fail-on high|medium|any|score:<N>`.
  - Includes SHA-pinned composite GitHub Action (`action.yml`), self-dogfooding workflow (`.github/workflows/pqc-dogfood.yml`), and Before (`F`) → After (`A+`) `examples/cnsa2-migration-lab/`.
- **Scholarly & Legal Rigor + Complete CLI Manual & Unix Man Pages:**
  - Triple-verified DOIs across `docs/MATHEMATICAL-FOUNDATIONS.md`, `ARCHITECTURE.md`, and 14 source module docstrings.
  - Complete CLI & environment reference (`docs/CLI-REFERENCE.md`) and bundled Unix/POSIX man pages (`man pqc-posture-mcp`, `man pqc-scan`).
  - Explicit **Tyrvant Technologies LLC** Trademark Reservation (Apache-2.0 Sec. 6), DCO 1.1, and Authorized Use & Limitation of Liability notices.
- **Automated OpenSSF + Glama + NIST SSDF CI Gates:**
  - Added lockfile-pinned `ruff`, `mypy`, `pytest-cov`, `.github/CODEOWNERS`, and `.pre-commit-config.yaml`.

---
**Provided to you from daveroythecyberguy at Tyrvant Technologies LLC | [tyrvant.com](https://tyrvant.com) | [info@tyrvant.com](mailto:info@tyrvant.com) | [daveroythecyberguy.com](https://daveroythecyberguy.com)**
