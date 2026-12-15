<p align="center">
  <img src="docs/assets/tyrvant-pqc-banner.svg" alt="Tyrvant Technologies — pqc-posture-mcp" width="100%"/>
</p>

<p align="center">
  <a href="https://tyrvant.com"><img src="docs/assets/texas-vethub-certified.svg" alt="Certified Texas VetHUB — Tyrvant Technologies LLC" height="92"/></a>
  &nbsp;&nbsp;&nbsp;
  <a href="https://daveroythecyberguy.com"><img src="docs/assets/badges/isc2-cissp.png" alt="ISC2 CISSP Certified" height="92"/></a>
  &nbsp;&nbsp;&nbsp;
  <a href="https://daveroythecyberguy.com"><img src="docs/assets/badges/comptia-security-plus.png" alt="CompTIA Security+ Certified" height="92"/></a>
  &nbsp;&nbsp;&nbsp;
  <a href="https://daveroythecyberguy.com"><img src="docs/assets/badges/isc2-cc.png" alt="ISC2 Certified in Cybersecurity (CC)" height="92"/></a>
  &nbsp;&nbsp;&nbsp;
  <a href="https://www.bestpractices.dev/projects/18029"><img src="docs/assets/badges/openssf-best-practices-trophy.png" alt="OpenSSF Best Practices Passing — Project #18029" height="92"/></a>
</p>

<p align="center">
  <a href="https://daveroythecyberguy.com"><img src="docs/assets/cissp-credential-badge.svg" alt="David J. Roy, CISSP — daveroythecyberguy" height="92"/></a>
  &nbsp;&nbsp;&nbsp;
  <a href="https://www.bestpractices.dev/projects/18029"><img src="docs/assets/openssf-passing-badge.svg" alt="OpenSSF Best Practices Passing Badge — 100% (Project #18029)" height="92"/></a>
</p>

<p align="center">
  <a href="https://www.bestpractices.dev/projects/18029"><img src="https://www.bestpractices.dev/projects/18029/badge" alt="OpenSSF Best Practices"/></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/davejroy/pqc-posture-mcp"><img src="https://api.scorecard.dev/projects/github.com/davejroy/pqc-posture-mcp/badge" alt="OpenSSF Scorecard"/></a>
  <a href="https://huggingface.co/spaces/kilroyisalive/pqc-posture-mcp"><img src="https://img.shields.io/badge/🤗_Live_Demo-Hugging_Face_Space-C9A227?labelColor=0B1F3A&style=flat" alt="Try Live Interactive Demo on Hugging Face"/></a>
  <a href="https://pypi.org/project/pqc-posture-mcp/"><img src="https://img.shields.io/pypi/v/pqc-posture-mcp?color=0B1F3A&labelColor=C9A227&style=flat" alt="PyPI"/></a>
  <a href="https://github.com/davejroy/pqc-posture-mcp/actions/workflows/ci.yml"><img src="https://github.com/davejroy/pqc-posture-mcp/actions/workflows/ci.yml/badge.svg" alt="CI"/></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-2F6B4F.svg" alt="License: Apache-2.0"/></a>
</p>

# pqc-posture-mcp

**Post-Quantum Cryptography (PQC) & Zero-Trust Architecture MCP Servers** built and open-sourced for the security community by **David J. Roy, CISSP (`daveroythecyberguy`)** and **[Tyrvant Technologies LLC](https://tyrvant.com)** (Veteran-Owned · Certified Texas VetHUB).

> **Community Feedback & Contributions:** This toolkit is free and open-source (Apache-2.0) to help organizations move to **CNSA 2.0** and **Zero Trust** today. *Please let me know if there's anything I can do to make this program better, or if you find any gaps, errors, or omissions, please email me at [info@tyrvant.com](mailto:info@tyrvant.com).*

Run verified post-quantum cryptographic assessments, CycloneDX 1.6 CBOM inventories, OMB M-26-15 / EO 14412 evidence packs, and **formally checked Zero-Trust topology, firewall, and migration analyses** directly from **Claude Code, OpenAI Codex CLI, Google Gemini CLI / Antigravity, Claude Desktop, Cursor, VS Code, or local air-gapped LLMs**.

- **`pqc-all-mcp`** *(recommended default, 50 tools)* — Single-install combined server exposing every posture, math, remediation, SBOM, diagnostics, and skills tool.
- **`pqc-remote-mcp`** *(32 tools, zero-network read-only Streamable HTTP)* — Stateless public remote MCP server (hosted at `https://mcp.tyrvant.com/pqc/mcp`) exposing all 7 Zero-Trust/PQC math solvers, offline linting, PEM certificate inspection, multi-format inline code/IaC scanning, SBOM-to-CBOM blocker analysis, CNSA 2.0 readiness scoring & SARIF/OSCAL/HTML exports, read-only remediation diffs, offline FIPS 140-3 CMVP lookups, standards facts, and all 11 assessment skills with zero outbound network access or disk writes.
- **`pqc-posture-mcp`** *(35 tools)* — Verified TLS 1.3 ML-KEM handshakes, SSH wire-level KEX/NEWKEYS probes, live UDP IKEv2 ML-KEM probes, X.509 PQC certificate inspection, multi-language AST + YAML/IaC/Docker/Terraform/Nginx/PEM/Markdown/Jupyter cryptographic auditing, SBOM-to-CBOM version blocker analysis, CNSA 2.0 readiness scorecard + SARIF/OSCAL/HTML/SVG exports, read-only remediation diffs, FIPS 140-3 CMVP verification, KMS crypto-agility checks, CycloneDX 1.6 CBOM with assumption-diversity scoring, **7 formal Zero-Trust & PQC mathematical solvers**, and read-only `pqc_health_check` diagnostics.
- **`pqc-scan` CLI & Reusable GitHub Action (`action.yml`)** *(zero LLM required)* — Drop-in local terminal scanner and CI/CD PR gate outputting SARIF 2.1.0 (GitHub Code Scanning), CycloneDX 1.6 CBOM, NIST OSCAL 1.1.2, offline executive HTML reports, and CNSA 2.0 SVG badges.
- **`pqc-skills-mcp`** *(15 tools — 11 core + 4 compatibility views, zero network)* — Four citation-verified assessment skills (`zt-network-architect`, `zt-network-assessor`, `pqc-readiness`, `quantum-safe-builder`), 79 compliance checks, exception registers, fill-in templates, and **graph-aware BM25 + Personalized PageRank + RRF search**.

<!-- mcp-name: io.github.davejroy/pqc-posture-mcp -->

---

## Quick Install (Pick Your LLM & Platform)

> **Try It Live in Your Browser (Zero Install):** Launch our interactive **[Tyrvant PQC & Zero-Trust Demo on Hugging Face Spaces](https://huggingface.co/spaces/kilroyisalive/pqc-posture-mcp)** to test formal Zero-Trust firewall proofs, Mosca/Weibull CNSA 2.0 migration planning, offline config linting, and X.509 PQC certificate inspection right in your browser.

### Option 1: Install via `uv` from PyPI + Auto-Configure Your AI Client *(recommended)*
```bash
uv tool install pqc-posture-mcp

# Auto-detect and configure Claude Desktop, Claude Code, Codex CLI, Gemini CLI & Cursor:
pqc-setup install

# Or target a specific LLM client directly:
pqc-setup install --client code     # Claude Code
pqc-setup install --client codex    # OpenAI Codex CLI (~/.codex/config.toml)
pqc-setup install --client gemini   # Google Gemini CLI / Antigravity (~/.gemini/settings.json)
pqc-setup install --client desktop  # Claude Desktop
pqc-setup install --client cursor   # Cursor (~/.cursor/mcp.json)
pqc-setup install --client print    # Print copy-paste JSON / TOML / CLI snippets for all clients
```

### Option 2: Verified Release Installers, Bundles & Containers
| Client / Environment | Install Method |
|---|---|
| **Claude Desktop (`.mcpb`)** | Download `pqc-all-<version>.mcpb` from [Releases](https://github.com/davejroy/pqc-posture-mcp/releases/latest) and double-click to install. |
| **macOS / Linux One-Liner** | `curl -fsSL https://github.com/davejroy/pqc-posture-mcp/releases/latest/download/install-all.sh \| sh` *(add `-s -- --client codex` or `--client gemini` or `--fips`)* |
| **Windows PowerShell** | `irm https://github.com/davejroy/pqc-posture-mcp/releases/latest/download/install-all.ps1 \| iex` |
| **Claude Code Plugin** | `claude plugin marketplace add davejroy/pqc-posture-mcp` then `claude plugin install pqc-toolkit@pqc-toolkit-marketplace` *(requires [`uv`](https://docs.astral.sh/uv/getting-started/installation/): the plugin starts its MCP server with `uvx`)* |
| **FIPS 140-3 Host / VM** | `pqc-setup install --client <client> --fips --fips-strict` — see [`docs/FIPS-140-3-INSTALL.md`](docs/FIPS-140-3-INSTALL.md) |
| **Docker / Kubernetes / Air-Gapped** | `docker pull ghcr.io/davejroy/pqc-posture-mcp` — see [`DEPLOY.md`](DEPLOY.md) & [`docs/ENTERPRISE-INTEGRATION.md`](docs/ENTERPRISE-INTEGRATION.md) |

Verify any install with `pqc-setup doctor` (or `pqc-setup doctor --fips` on a FIPS 140-3 VM).

### Option 3: Zero-LLM CLI (`pqc-scan`) & GitHub Action (CI/CD SARIF + CBOM + CNSA 2.0 Score)
Run a complete CNSA 2.0 audit on any repository without an LLM, or try the included Before (`F`) → After (`A+`) [`examples/cnsa2-migration-lab/`](examples/cnsa2-migration-lab/README.md):
```bash
# Terminal CNSA 2.0 scorecard (Python AST, YAML/K8s/GHA/Helm, Terraform, Docker, Nginx, PEM, Notebooks):
uvx --from pqc-posture-mcp pqc-scan . --profile S --format table

# CI/CD PR gate + SARIF 2.1.0 + CycloneDX 1.6 CBOM + Executive HTML + OSCAL 1.1.2:
pqc-scan . --profile S --format sarif --output pqc-results.sarif --fail-on high
pqc-scan . --profile S --format html  --output cnsa2-report.html
pqc-scan . --profile S --format oscal --output oscal-results.json
pqc-scan . --profile S --format badge --output cnsa2-badge.svg
```
Drop into `.github/workflows/pqc-cnsa2.yml` for native GitHub Code Scanning:
```yaml
- uses: davejroy/pqc-posture-mcp@<40-char-commit-sha>
  with:
    profile: "S"
    fail-on: "high"
    upload-sarif: "true"
```

---

## Try It in Your First 60 Seconds

Once connected to **Claude Code, Codex, Gemini, or Claude Desktop**, paste any of these prompts (full cookbook in [`docs/QUICKSTART.md`](docs/QUICKSTART.md)):

1. **Zero-Network Firewall Math Proof:**
   > *"Use `zt_verify_firewall_rules` to check these rules for shadowed controls and leaks: (1) allow 10.10.0.0/24 -> 10.20.0.0/24 tcp 443; (2) deny 10.10.0.5/32 -> 10.20.0.0/24 tcp 443; (3) allow 0.0.0.0/0 -> 10.20.0.0/24 tcp 22."*
2. **Budgeted CNSA 2.0 Migration Plan:**
   > *"Use `pqc_plan_migration` with a 100-hour budget for `pki-root` (C, 15y data life, 40h), `edge-tls` (H768, 7y, 25h, depends on `pki-root`), and `vpn-core` (C, 10y, 30h)."*
3. **Live Lab Probe (RFC 1918 private ranges by default; requires your authorization):**
   > *"I am authorized to scan my lab. Run `pqc_probe_tls` on `192.168.1.10:443` and `pqc_probe_ssh` on `192.168.1.10:22`, explain the grades, and give me the fix order."*
   *(To probe public domains you own, pass `--targets "api.yourdomain.com"` to `pqc-setup install` or set `PQC_ALLOWED_TARGETS`.)*

---

## Tool Capabilities

### 1. Live Post-Quantum Probes & Inventory (`pqc-posture-mcp`)
| Tool | Purpose |
|---|---|
| `pqc_probe_tls` | Verifies TLS 1.3 ML-KEM groups with real handshake `Finished` verification (anti-spoofing), captures leaf cert chain, checks `TLS_AES_256_GCM_SHA384`. Postgres STARTTLS supported. |
| `pqc_probe_ssh` | Inspects SSH `KEXINIT` (and optional wire-level `SSH_MSG_NEWKEYS` verification), host keys, ciphers, and exception mapping (`E-04`). |
| `pqc_probe_ike` | Read-only UDP 500/4500 `IKE_SA_INIT` probe testing RFC 9370 `ADDKE1` ML-KEM-1024/768/512 support on IPsec gateways. |
| `pqc_probe_tls_versions` | Checks SSL 3.0 through TLS 1.3 support and TLS 1.2 cipher suites against NIST SP 800-52r2 & EO 14306. |
| `pqc_probe_many` | **Learning-augmented Gittins/SRPT scheduled** parallel sweeps with per-subnet AIMD concurrency governance (no Head-of-Line blocking behind firewalled hosts). |
| `pqc_inspect_certs` | Classifies X.509 chains (live or PEM) across ML-DSA, SLH-DSA, LMS/XMSS, RSA, and ECDSA OIDs. |
| `pqc_lint_config` | Static linter for `openssl`, `traefik`, `postgres`, `sshd`, `swanctl`, and `wireguard` configs against Profile S (CNSA 2.0) or T (transition). |
| `pqc_scan_code` | Multi-language Python AST + YAML/K8s/GHA/Helm/Compose/OpenAPI, JSON/TOML, Terraform/HCL, Dockerfile, Nginx/HAProxy, dotenv, PEM, Markdown, and Jupyter `.ipynb` crypto auditor with FP suppression and CBOM candidates. |
| `pqc_cnsa_score` | Computes deterministic 0–100 CNSA 2.0 readiness score (`A+`–`F`), 5-pillar breakdown, CNSSP 15 / EO 14412 deadline risk matrix, MITRE ATT&CK / OWASP 2025 mappings, and SARIF 2.1.0 / OSCAL 1.1.2 / HTML / SVG badge exports. |
| `pqc_ingest_sbom` | Ingests CycloneDX or SPDX SBOM JSON to flag version-level PQC/CNSA 2.0 library blockers (`OpenSSL <3.5`, `Go <1.26`, `Node <22.20`, `strongSwan <6.0.2`, `PostgreSQL <18`) and emit CBOM candidates. |
| `pqc_generate_fix` | Generates read-only CNSA 2.0 unified diffs, verification commands, and rollback checklists across OpenSSL, Traefik, Nginx, PostgreSQL, OpenSSH, strongSwan, Dockerfile, Terraform, and Python (refuses secrets). |
| `pqc_cmvp_lookup` | Checks FIPS 140-3 CMVP certificates (offline register incl. OpenSSL `#5586`, Chainguard `#5523`, AWS-LC `#5314`, Go `#5247` + optional redirect-pinned live lookup). |
| `pqc_check_kms_agility` | Evaluates KMS/HSM key metadata inventories against OMB M-26-15 App. A Sec. 5 (refuses key material). |
| `pqc_cbom_*` | Full CycloneDX 1.6 CBOM store & export with constituent combiner dependencies, SHA-512 digest, and monotonic high-water no-backsliding tracking. |
| `pqc_gap_report` / `pqc_evidence_pack` | 11-section PQC gap report & OMB M-26-15 / EO 14412 / M-22-09 evidence pack with Tyrvant Technologies report formatting (overridable via `PQC_BRAND`). |
| `pqc_search_facts` / `pqc_facts_freshness` | Dated primary-verified PQC fact register (`VP`/`VS`/`UV`), blocked claims list, and staleness alarm. |
| `pqc_health_check` | Zero-network read-only self-diagnostic checking OpenSSL 3.5+ ML-KEM readiness (`PQC-E401`), FIPS 140-3 posture, CBOM storage (`PQC-E104`), and allowlist scope. |

### 2. Executable Zero-Trust & PQC Mathematical Engine (v1.0)
Pure-Python, deterministic math tools with no external solver. They check Zero-Trust and PQC designs with exact calculations instead of checklists:

| Tool | Mathematical Foundation | What It Solves |
|---|---|---|
| `zt_analyze_topology` | **Tropical $(\min, +)$ & Bottleneck Semirings** | Computes exact end-to-end weakest-link PQC grade, SP 800-63B-4 AAL ceilings, control-plane isolation violations (`SP 800-207 Sec. 3.4.1`), and maximum-probability lateral attack paths. |
| `zt_optimize_segmentation` | **Gusfield / Gomory-Hu All-Pairs Min-Cut Tree & Dinic Max-Flow** | Computes exact minimum-cut blast-radius boundaries between every zone pair and optimal minimum-cardinality PEP / PQC-terminator placement (`ZTPQ-NW-2`). |
| `zt_verify_firewall_rules` | **Exact 4D Packet-Header Hyper-Rectangle Subtraction** | Deterministically proves shadowed rules, contradictory dead controls, any-any leaks, missing default-deny (`SC-7(5)`, checks `B2`/`B5`), and Flow Register drift (`A3`). |
| `pqc_plan_migration` | **Stochastic Mosca Inequality ($X+Y>Z$) + Monotone Submodular Knapsack/DAG Greedy** | Generates a budget-aware, dependency-ordered migration schedule maximizing HNDL risk retired per engineering hour against CNSA 2.0 / EO 14412 deadlines. |
| `pqc_drift_watch` | **Anytime-Valid Sequential E-Detectors (Ville's Inequality)** | Detects partial-fleet VIP downgrades and silent PQC drift over continuous probe streams with exact false-alarm bounds and guaranteed Average Run Length ($\text{ARL} \ge 1/\alpha$). |
| `pqc_cbom_diversity` | **Shannon Entropy & Herfindahl-Hirschman Index (HHI)** | Quantifies mathematical hard-problem concentration across your CBOM (Module-LWE vs hash-based/code-based/classical hedges). |
| `pqc_compare_posture` | **6-Axis Product Lattice Order Theory** | Compares posture transitions across `(KEM, hedge, signature, symmetric, CNSA 2.0, CMVP)` to distinguish strict upgrades, regressions, and Pareto trade-offs (e.g., ML-DSA-87 vs SLH-DSA). |

### 3. Zero-Trust & PQC Skills Library (`pqc-skills-mcp`)
- `skills_list`, `skills_get_section`, `skills_list_docs`, `skills_get_doc_section`
- `skills_search` — **Hybrid BM25 + 2-Step Personalized PageRank + Reciprocal Rank Fusion** traversing skills, checks, NIST/OWASP standards, exceptions, and MCP tools.
- `skills_list_checks`, `skills_get_check`, `skills_get_exception`, `skills_list_templates`, `skills_render_template`.

---

## Enterprise Security, Government Adoption & Scholarly Foundations

Runs **100% locally with zero telemetry** and is engineered for Federal, State & Local (SLTT / TX-RAMP / StateRAMP), CMMC 2.0, FedRAMP, and commercial Zero-Trust environments:

- **Guides, Manuals & Scholarly Citations:** [`docs/CLI-REFERENCE.md`](docs/CLI-REFERENCE.md) (complete CLI commands, flags, env vars & Unix `man pqc-posture-mcp` / `man pqc-scan` pages) · [`docs/QUICKSTART.md`](docs/QUICKSTART.md) (60-second prompt cookbook) · [`docs/ERROR-CODES.md`](docs/ERROR-CODES.md) (`PQC-E100`–`PQC-E599` diagnostics & `doctor --json`) · [`docs/GOVERNMENT-ADOPTION-GUIDE.md`](docs/GOVERNMENT-ADOPTION-GUIDE.md) (Federal, State, Local & Enterprise 5-step playbook) · [`docs/MATHEMATICAL-FOUNDATIONS.md`](docs/MATHEMATICAL-FOUNDATIONS.md) (quantum threat theory, Shor/Grover/Regev/Mosca/NIST FIPS 203–205 citations, formal models & DOI-verified bibliography) · [`docs/FIPS-140-3-INSTALL.md`](docs/FIPS-140-3-INSTALL.md) (FIPS 140-3 VM/container guide) · [`docs/COMPLIANCE-CONTROLS.md`](docs/COMPLIANCE-CONTROLS.md) · [`docs/ENTERPRISE-INTEGRATION.md`](docs/ENTERPRISE-INTEGRATION.md)

- **OWASP Top 10:2025 & OWASP LLM Top 10 (2025):** Dual-layer indirect prompt-injection defense ($O(n)$ 21-state NFA nonce-fenced evidence blocks + global `OutputGuardMiddleware`), secret redaction, `MCP_TOOL_SURFACE_SHA512` rug-pull pinning, per-tool RBAC scopes (`pqc:read`, `pqc:write`, `pqc:ack_backslide`), $O(1)$ GCRA + keyed HMAC-SHA384 Count-Min Sketch + Page spray e-detector HTTP throttling, and strict HTTP security headers.
- **FIPS 140-3 Mode:** `--fips` / `--fips-strict` installer & `pqc-setup` flags force OS system Python linkage (`--python-preference only-system`), validate kernel & OpenSSL FIPS providers via `pqc-setup doctor --fips`, and fail closed on non-FIPS hosts when `PQC_FIPS_STRICT=1`.
- **Post-Quantum Signed Evidence & Tamper-Evident Logs:** Optional **FIPS 204 ML-DSA-87** and **Hybrid Ed25519 + ML-DSA-87** result signing (`PQC_RESULT_PQ_SIGNING_KEY`) plus SHA-512 / keyed HMAC-SHA512 hash-chained JSONL audit logs (`verify_audit_chain`) for `AU-9` integrity.
- **Framework Alignment:** Mapped to **NIST SP 800-53 Rev 5**, **CMMC 2.0 / NIST SP 800-171 Rev 3**, **FedRAMP**, **OMB M-26-15**, **EO 14412**, and **NSA CNSA 2.0**.
- **Enterprise Ready:** Hardened Kubernetes Pod Security (`restricted`) + `NetworkPolicy` manifest in [`deploy/kubernetes/pqc-mcp.yaml`](deploy/kubernetes/pqc-mcp.yaml), FIPS container blueprint [`deploy/fips/Dockerfile.fips`](deploy/fips/Dockerfile.fips), Traefik TLS 1.3 ML-KEM config, LiteLLM air-gapped gateway config, and SIEM/Cribl/Splunk/Sentinel field mappings.

---

## Founder's Note — Why I Built This

My engineering roots began in the **United States Air Force** as a **B-1B Lancer avionics systems technician**, working on mission-critical systems where failure was never an option. From there, I moved into managing the design and build-out of large-scale cellular networks, and ultimately into enterprise networking and cybersecurity architecture.

For the past year—well before the late-November and early-December 2026 headlines surrounding AI-accelerated cryptographic research—I have been advising organizations that **we cannot afford to wait until 2035**. Enterprises and government agencies need to be actively driving toward **CNSA 2.0 readiness in 2027**. Given the velocity of AI advances in 2026 and the acceleration coming in 2027, the window for passive planning is closed. Because a real cryptographic and architectural transition requires **at least a full year of discovery, planning, testing, and disciplined implementation**, the time to become post-quantum ready and CNSA 2.0 aligned is **today**.

Two foundational truths drove the design of `pqc-posture-mcp`:
1. **You cannot have a secure network if your encryption can be harvested today and decrypted tomorrow.**
2. **You cannot have a secure network without rigorous Zero Trust architecture.**

I built and open-sourced this toolkit to give engineers, architects, and Federal, State, Local, and commercial security teams a clear, practical, mathematically grounded way to discover *where* they are exposed, prioritize *what* to fix first, and verify *how* to secure their networks in the post-AI modern era.

— **David J. Roy, CISSP (`daveroythecyberguy`)**, Founder, **[Tyrvant Technologies LLC](https://tyrvant.com)** | [daveroythecyberguy.com](https://daveroythecyberguy.com)

---

## <a href="https://tyrvant.com"><img src="docs/assets/tyrvant-logo.svg" alt="Tyrvant Technologies LLC" height="34" align="absmiddle"/></a> &nbsp;Built & Supported by Tyrvant Technologies LLC

### Additional Verified Cybersecurity, Zero-Trust & Critical Infrastructure Credentials

<p align="center">
  <img src="docs/assets/badges/ibm-compliance-sysadmin.jpg" alt="IBM Cybersecurity Compliance Framework &amp; System Administration" height="80"/>
  &nbsp;&nbsp;
  <img src="docs/assets/badges/ibm-network-db-vuln.jpg" alt="IBM Network Security &amp; Database Vulnerabilities" height="80"/>
  &nbsp;&nbsp;
  <img src="docs/assets/badges/ibm-roles-os-security.jpg" alt="IBM Cybersecurity Roles, Processes &amp; Operating System Security" height="80"/>
  &nbsp;&nbsp;
  <img src="docs/assets/badges/ibm-tools-cyber-attacks.jpg" alt="IBM Introduction to Cybersecurity Tools &amp; Cyber Attacks" height="80"/>
  &nbsp;&nbsp;
  <img src="docs/assets/badges/ibm-cybersecurity-fundamentals.png" alt="IBM SkillsBuild Cybersecurity Fundamentals" height="80"/>
</p>

<p align="center">
  <img src="docs/assets/badges/opswat-icip.png" alt="OPSWAT ICIP — Introduction to Critical Infrastructure Protection" height="80"/>
  &nbsp;&nbsp;
  <img src="docs/assets/badges/illumio-partner.png" alt="Illumio Partner Pre-Sales Technical Professional Certified" height="80"/>
  &nbsp;&nbsp;
  <img src="docs/assets/badges/palo-alto-pse.png" alt="Palo Alto Networks PSE Foundation" height="80"/>
  &nbsp;&nbsp;
  <img src="docs/assets/badges/nozomi-cyber-defender.png" alt="Nozomi Networks Cyber Defender Certified" height="80"/>
  &nbsp;&nbsp;
  <img src="docs/assets/badges/nozomi-tech-sales.png" alt="Nozomi Networks Technical Sales Professional Certified" height="80"/>
  &nbsp;&nbsp;
  <img src="docs/assets/badges/api-security-workshop.png" alt="Certified API Security Workshop" height="80"/>
</p>

**Tyrvant Technologies LLC** ([tyrvant.com](https://tyrvant.com)) is a Texas-based, **Veteran-Owned Small Business** and **Certified Texas VetHUB** founded by **David J. Roy, CISSP (`daveroythecyberguy`)** specializing in:
- **Post-Quantum Cryptography (PQC) Readiness & CNSA 2.0 / EO 14412 Migration Engineering**
- **Zero-Trust Network Architecture (NIST SP 800-207 / CISA ZTMM / OMB M-22-09)**
- **Governed AI & Enterprise MCP Security Deployments**
- **CMMC 2.0, FedRAMP, and NIST SP 800-53 / 800-171 Readiness**

Need a live PQC/Zero-Trust assessment, enterprise deployment, or custom MCP integration? Reach out at **[info@tyrvant.com](mailto:info@tyrvant.com)**, visit **[tyrvant.com](https://tyrvant.com)**, **[daveroythecyberguy.com](https://daveroythecyberguy.com)**, or **[aicyberpro.net](https://aicyberpro.net)**, or open a discussion in this repository.

## Official Packages, Registries & Verification

| Platform | Purpose | Verified Link |
|---|---|---|
| **Public Remote MCP Hub** | Hosted zero-network read-only Streamable HTTP connector & registry | [mcp.tyrvant.com](https://mcp.tyrvant.com) (`https://mcp.tyrvant.com/pqc/mcp`) |
| **Privacy Policy** | Stateless zero-retention data handling policy | [PRIVACY.md](PRIVACY.md) / [mcp.tyrvant.com/privacy](https://mcp.tyrvant.com/privacy) |
| **PyPI** | Official Python package (`uv tool install pqc-posture-mcp`) | [pypi.org/project/pqc-posture-mcp](https://pypi.org/project/pqc-posture-mcp/) |
| **GHCR Container** | Signed & SLSA-attested Docker image | [ghcr.io/davejroy/pqc-posture-mcp](https://github.com/davejroy/pqc-posture-mcp/pkgs/container/pqc-posture-mcp) |
| **Official MCP Registry** | Canonical `io.github.davejroy/pqc-posture-mcp` listing | [registry.modelcontextprotocol.io](https://registry.modelcontextprotocol.io/v0/servers?search=pqc-posture-mcp) |
| **Hugging Face Space** | Live zero-install browser interactive demo | [huggingface.co/spaces/kilroyisalive/pqc-posture-mcp](https://huggingface.co/spaces/kilroyisalive/pqc-posture-mcp) |
| **OpenSSF Best Practices** | 100% Passing Badge (67/67 criteria, Project `#18029`) | [bestpractices.dev/en/projects/18029](https://www.bestpractices.dev/en/projects/18029) |
| **OpenSSF Scorecard** | Automated continuous supply-chain security score | [scorecard.dev (davejroy/pqc-posture-mcp)](https://scorecard.dev/viewer/?uri=github.com/davejroy/pqc-posture-mcp) |
| **Glama MCP Directory** | Approved MCP directory listing & container inspection | [glama.ai/mcp/servers/@davejroy/pqc-posture-mcp](https://glama.ai/mcp/servers/@davejroy/pqc-posture-mcp) |
| **MCP.so Directory** | Community MCP server catalog listing | [mcp.so/servers/pqc-posture-mcp](https://mcp.so/servers/pqc-posture-mcp) |

## Authorized Use, License & Enterprise Support

> **Authorized & Lawful Use Only (Disclaimer & Limitation of Liability):** `pqc-posture-mcp` and `pqc-scan` are defensive cryptographic-readiness tools intended **solely for official, sanctioned, and authorized use** on systems, codebases, and networks you own or have **prior written permission** from the owner to assess. This toolkit is **not** intended for unauthorized scanning, reconnaissance, or malicious activity. You are solely responsible for complying with all applicable **federal, state, local, and international laws** (including the CFAA, 18 U.S.C. § 1030). Per **Apache-2.0 Sections 7–8**, this software is provided **"AS IS"** without warranty, and **Tyrvant Technologies LLC** assumes no legal liability for misuse or unauthorized use (see [`SECURITY.md`](SECURITY.md)).

`pqc-posture-mcp` is **Copyright © 2026 Tyrvant Technologies LLC** and is **100% free and open source under the [Apache-2.0 License](LICENSE)** (see [`NOTICE`](NOTICE)) — free for commercial, enterprise, federal, state, and local government use with zero per-seat or commercial-use licensing fees. Built on [FastMCP](https://github.com/PrefectHQ/fastmcp).

> **Trademarks & Ownership (Apache-2.0 Section 6):** *"Tyrvant"*, *"Tyrvant Technologies"*, *"daveroythecyberguy"*, and the Tyrvant Technologies logo/crest are trademarks of **Tyrvant Technologies LLC**. The Apache-2.0 license grants broad rights to use, modify, and distribute the software, but does not grant rights to use Tyrvant Technologies trademarks, trade names, or logos except as required for reasonable and customary attribution.

**Need hands-on CNSA 2.0 readiness, custom enterprise integration, or dedicated SLA support?** **Tyrvant Technologies LLC** (Veteran-Owned · Certified Texas VetHUB) offers commercial PQC/Zero-Trust assessments, architecture remediation, CMMC/FedRAMP/TX-RAMP advisory, and private enterprise deployment engineering — contact **[info@tyrvant.com](mailto:info@tyrvant.com)** or visit **[tyrvant.com](https://tyrvant.com)**.

---
**Provided to you from daveroythecyberguy at Tyrvant Technologies LLC | [tyrvant.com](https://tyrvant.com) | [info@tyrvant.com](mailto:info@tyrvant.com) | [daveroythecyberguy.com](https://daveroythecyberguy.com)**
