# Government & Enterprise Adoption Guide (Federal, State, Local & Commercial)

A clear, step-by-step operational playbook for **Federal agencies, State & Local governments (SLTT), Defense Industrial Base (DIB) contractors, and commercial engineering teams** using `pqc-posture-mcp` to discover, prioritize, implement, and prove **CNSA 2.0 Post-Quantum Cryptography** and **Zero-Trust Architecture**.

---

## Regulatory & Framework Alignment at a Glance

| Sector | Mandates & Frameworks Covered | Primary `pqc-posture-mcp` Tools |
|---|---|---|
| **Federal Civilian (FCEB)** | **OMB M-26-15**, **OMB M-23-02**, **EO 14412**, **EO 14306** (TLS 1.3 by Jan 2, 2030), **OMB M-22-09** (Zero Trust), **NIST SP 800-53r5**, **SP 800-207**, **FedRAMP** | `pqc_generate_report`, `pqc_audit_codebase`, `pqc_probe_network`, `pqc_verify_compliance` |
| **Defense & National Security (DoD / DIB)** | **NSA CNSA 2.0** (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512), **DoW PQC Strategy** (Dec 31, 2030 / 2031), **CMMC 2.0 / NIST SP 800-171r3** | `pqc_probe_network`, `pqc_inspect_certificates`, `pqc_lint_configuration`, `pqc_read_cbom`, `pqc_plan_migration` |
| **State & Local Government (SLTT)** | **TX-RAMP** (Texas DIR), **StateRAMP / GovRAMP**, **CISA ZTMM v2.0**, **FBI CJIS Security Policy**, **HIPAA** | `pqc_generate_report`, `pqc_verify_zero_trust` (`topology`, `segmentation`, `firewall`), `pqc_skills_read` (`kind=check`) |
| **Commercial & Critical Infrastructure** | **NIST CSF 2.0**, **ISO/IEC 27001:2022**, **OWASP Top 10:2025**, **OWASP LLM Top 10** | `pqc_probe_network` (`protocol=many`), `pqc_read_cbom` (`diversity`, `compare`), `pqc_watch_drift` |

---

## The 5-Step Adoption Playbook

Every organization — from a county IT team to a federal cabinet agency — follows the same five concrete stages. Each stage maps directly to simple prompts in **Claude Code, OpenAI Codex CLI, Google Gemini CLI / Antigravity, or a local air-gapped LLM**.

### Stage 1: Discover Where Cryptography & Trust Boundaries Live
*Goal: Find every application library, TLS/SSH/IPsec endpoint, certificate, KMS key, and FIPS 140-3 module.*

1. **Applications, IaC, Configs, Notebooks & SBOMs (OMB M-26-15 App. A Sec. 6):**
   - Run `pqc_audit_codebase` (or zero-LLM `pqc-scan . --profile S`) across source repos (Python AST + Go/JS/TS/Java/C/Rust/C#/Shell), YAML/K8s/GitHub Actions/Helm/Compose/OpenAPI, JSON/TOML, Terraform/HCL, Dockerfiles, Nginx/HAProxy, dotenv templates, X.509 PEMs, Markdown snippets, and Jupyter `.ipynb` notebooks.
   - Run `pqc_analyze_sbom` on CycloneDX or SPDX SBOMs to flag version-level PQC/CNSA 2.0 blockers (`OpenSSL <3.5`, `Go <1.26`, `Node <22.20`, `strongSwan <6.0.2`, `PostgreSQL <18`).
   - Flags quantum-vulnerable RSA/ECDH/ECDSA/X25519 calls (Shor 1997), hard-coded algorithms blocking crypto-agility, weak primitives (MD5/SHA-1/3DES/RC4/ECB/CBC), naive non-SP-800-227 hybrid KEM combiners (Giacon–Heuer–Poettering 2018), and `X25519MLKEM768` FIPS IG D.S caveats. See [`docs/MATHEMATICAL-FOUNDATIONS.md`](MATHEMATICAL-FOUNDATIONS.md) for the complete scholarly bibliography.
2. **Live Network Services (TLS, SSH, Postgres, IPsec/IKEv2):**
   - Run `pqc_probe_network(protocol="many", ...)` across allowlisted internal subnets (up to 32 endpoints per batch, Gittins/SRPT scheduled so dead/firewalled hosts never stall the sweep).
   - Run `pqc_probe_network(protocol="tls_versions", ...)` to detect prohibited SSL 3.0 / TLS 1.0 / TLS 1.1 and non-SP-800-52r2 TLS 1.2 ciphers.
   - Run `pqc_probe_network(protocol="ike", ...)` against VPN/IPsec gateways (UDP 500/4500) to verify RFC 9370 `ADDKE1` ML-KEM support.
3. **Certificates, KMS & FIPS 140-3 Modules:**
   - Run `pqc_inspect_certificates` on live endpoints or PEM chains to inventory RSA/ECDSA vs ML-DSA/SLH-DSA/LMS.
   - Run `pqc_verify_compliance(check="kms_agility", ...)` on exported KMS/HSM metadata (key names, specs, rotation — **never key material**).
   - Run `pqc_verify_compliance(check="cmvp", ...)` to verify active **FIPS 140-3** certificates (and flag **FIPS 140-2 Historical** modules moved to the Historical List on **September 21, 2026** that require POA&Ms).

---

### Stage 2: Build Your CycloneDX 1.6 CBOM & Audit Assumption Diversity
*Goal: Establish a single, machine-readable, tamper-evident Cryptographic Bill of Materials.*

1. Record discovered endpoints and manual assets (`pqc_write_cbom` with `action="record_probe"` / `action="add_asset"`).
2. Export a schema-validated **CycloneDX 1.6 CBOM** with its canonical **SHA-512 digest** (`pqc_read_cbom(action="export")`).
3. Run **`pqc_read_cbom(action="diversity")`** to measure whether your entire environment depends on a single mathematical assumption (e.g., Module-LWE lattice monoculture) vs. diverse classical/hash-based hedges.
4. Monotonic **high-water no-backsliding** automatically tracks your strongest verified grade per endpoint so accidental regressions during patching are flagged immediately.

---

### Stage 3: Prioritize Migration & Architect Zero-Trust Boundaries
*Goal: Stop guessing what to fix first. Compute a ranked migration sequence and segmentation plan.*

1. **CNSA 2.0 / EO 14412 Migration Roadmap (`pqc_plan_migration`):**
   - Inputs: your CBOM assets, data shelf-life ($X$), migration duration ($Y$), engineering budget (hours), and dependency graph (e.g., PKI before edge proxies).
   - Output: exact stochastic **Mosca Inequality** urgency ($X + Y > Z$) + budget-aware heuristic rollout sequence prioritizing Harvest-Now-Decrypt-Later (HNDL) risk retired per hour.
2. **Zero-Trust Topology & Attack-Path Analysis (`pqc_verify_zero_trust(mode="topology")`):**
   - Models zones, links, PQC grades, and NIST SP 800-63B-4 Authentication Assurance Levels (AAL1–AAL3).
   - Computes end-to-end weakest-link PQC grade, flags management/control-plane isolation violations (`SP 800-207 Sec. 3.4.1`), and finds highest-probability lateral paths.
3. **Minimum-Cut Micro-Segmentation & PEP Placement (`pqc_verify_zero_trust(mode="segmentation")`):**
   - Computes exact all-pairs minimum cuts (Gomory-Hu tree) between untrusted zones and crown jewels to identify the **minimum number of Policy Enforcement Points (PEPs) / PQC terminators** needed to choke lateral movement.
4. **Firewall Policy Check (`pqc_verify_zero_trust(mode="firewall")`):**
   - Deterministically and exhaustively checks (exact interval subtraction) for shadowed rules, dead deny controls, any-any leaks, missing default-deny (`SC-7(5)`), and Flow Register drift before any rule change touches production.

---

### Stage 4: Implement Safely (One Change at a Time)
*Goal: Upgrade applications, proxies, SSH, VPNs, and firewalls without breaking production or compliance.*

1. **Test Config Changes & Generate Reviewable Diffs Offline (`pqc_lint_configuration`, `pqc_generate_remediation`):**
   - Lint redacted `openssl`, `traefik`, `postgres`, `sshd`, `swanctl`, and `wireguard` snippets against **Profile S (CNSA 2.0)** or **Profile T (Transition)** before deploying, and generate read-only unified remediation diffs with rollback checklists via `pqc_generate_remediation`.
2. **Check Operational Wire-Size & MTU Impact (`pqc_read_cbom(action="compare")`):**
   - Verify whether moving to `ML-KEM-1024` + `ML-DSA-87` exceeds 1,500 B Ethernet MTU or TCP IW10 (~14.6 KB) and check whether legacy DPI firewalls or UDP 500/4500 IPsec gateways require RFC 7383 fragmentation.
3. **Avoid the Hybrid Combiner & FIPS 140-3 IG D.S Traps:**
   - Never roll custom `KDF(K1 || K2)` combiners — use standards-compliant transcript-bound combiners (TLS 1.3 RFC 10024, RFC 9370 IKEv2, or NIST SP 800-227 Sec. 4.6.2).
   - For FedRAMP / CNSA 2.0 hybrid deployments, prefer **`SecP384r1MLKEM1024`** (both legs FIPS-approved) or pure **`MLKEM1024`**, noting that `X25519MLKEM768` carries an IG D.S MIS Table 8 caveat.
4. **Follow Zero-Trust Change Discipline (from `pqc-skills-mcp`):**
   - Human approval before every firewall/policy change; one change at a time; maintain a tested break-glass path; never use `0.0.0.0/0` on site-to-site VPN peers; document unavoidable ecosystem gaps using the exception register (`E-01` to `E-15`) with compensating controls and exit triggers.

---

### Stage 5: Prove Compliance & Continuously Monitor Drift
*Goal: Deliver auditor-ready artifacts and detect silent downgrades before an audit or breach.*

1. **Executive, CI/CD & 3PAO Reports:**
   - `pqc_score_readiness` / `pqc-scan`: deterministic 0–100 5-pillar CNSA 2.0 scorecard (`A+`–`F`), MITRE ATT&CK / OWASP Top 10:2025 mappings, **SARIF 2.1.0** (GitHub Code Scanning), **NIST OSCAL 1.1.2 Assessment Results JSON**, offline CSP-locked executive HTML reports, and SVG readiness badges.
   - `pqc_generate_report(kind="gap_report")`: 11-section plain-English & technical gap report with exact fix order and cited primary sources.
   - `pqc_generate_report(kind="evidence_pack")`: OMB M-26-15, EO 14412, EO 14306, and OMB M-22-09 compliance evidence pack with SHA-512 digest.
   - Optional **FIPS 204 ML-DSA-87** or **Hybrid Ed25519+ML-DSA-87** signed probe attestations (`PQC_RESULT_PQ_SIGNING_KEY`).
2. **Continuous Monitoring & SIEM Integration:**
   - Schedule `pqc_probe_network(protocol="many")` + **`pqc_watch_drift`** (anytime-valid sequential e-detector) to catch partial-fleet VIP downgrades without alert fatigue.
   - Stream tamper-evident **SHA-512 Merkle hash-chained JSONL audit logs** (`MCP_AUDIT_FILE`) to Splunk, Microsoft Sentinel, Cribl, or Elastic (see [`deploy/siem/README.md`](../deploy/siem/README.md)).
3. **FIPS 140-3 & Air-Gapped Enclave Deployment:**
   - Deploy with `pqc-setup install --fips --fips-strict` on Ubuntu Pro FIPS 24.04 / RHEL 9 FIPS or [`deploy/fips/Dockerfile.fips`](../deploy/fips/Dockerfile.fips), optionally backed by air-gapped local LLMs via LiteLLM.

---

## Need Hands-On Government or Enterprise Implementation Support?

**Tyrvant Technologies LLC** is a **Veteran-Owned Small Business** and **Certified Texas VetHUB** helping Federal, State (including Texas DIR / TX-RAMP), Local, and Commercial organizations execute CNSA 2.0 PQC migrations, Zero-Trust architectures, and CMMC 2.0 / FedRAMP readiness.

Visit **[aicyberpro.net](https://aicyberpro.net)** for live assessments, enterprise deployments, and executive workshops.
