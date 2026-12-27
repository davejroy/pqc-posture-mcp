# Public Roadmap — `pqc-posture-mcp` (2026–2027)

This roadmap outlines intended work and explicit non-goals for **`pqc-posture-mcp`** over the next 12+ months (OpenSSF Best Practices `documentation_roadmap`).

## Completed Milestones
- **v1.0–v1.1:** Verified TLS 1.3 ML-KEM (`Finished`), SSH (`NEWKEYS`), UDP IKEv2 (`ADDKE1`), X.509 PQC inspection, CycloneDX 1.6 CBOM, 7 deterministic Zero-Trust & PQC mathematical solvers, OpenSSF Best Practices Passing (`#18029`), SLSA/Cosign release signing.
- **v1.2:** Dedicated stateless, zero-network read-only `pqc-remote-mcp` server (self-hostable; Tyrvant-hosted endpoint planned) and `PRIVACY.md`.
- **v1.3:** Multi-format cryptographic auditor (Python AST, YAML/K8s/GHA/Helm/Terraform/Docker/Nginx/PEM/Markdown/Jupyter), CNSA 2.0 5-pillar scorecard, SARIF 2.1.0 / NIST OSCAL 1.1.2 / CSP-locked HTML exports, SBOM-to-CBOM bridge, read-only remediation diffs, zero-LLM `pqc-scan` CLI (`--only`, `--exclude`, `.pqcignore`, `--baseline`), composite GitHub Action, Unix man pages, and DOI-verified scholarly documentation.

## Active & Upcoming Milestones (Next 12+ Months)
- **v2.0.0 (Q4 2026 — In Progress):**
  - Unified 15-tool `pqc_<verb>_<noun>` MCP surface (`5.0/5.0` Glama TDQS target, ~60% lower LLM context overhead) + `pqc_skills_*` prefix unification (closing `T-26`).
  - Enterprise fleet SBOM upgrades: Debian/RPM epoch version parsing, `.json.gz` gzip-safe SBOM ingestion (up to 25 MB local CLI), library deduplication, and `--sbom-dir` multi-host fleet mode.
  - OpenSSF Silver (`100%`) + Gold-ready technical criteria (`>= 85–90%` test coverage, `GOVERNANCE.md`, `ROADMAP.md`, `server.json` remote endpoint).
- **v2.1.0 (Q1 2027):**
  - Optional Tree-sitter multi-language AST extra (`pip install pqc-posture-mcp[treesitter]`) for deep Go, Java, TypeScript/JS, C/C++, and Rust call-graph auditing.
  - Pure-stdlib offline OCI container tarball layer inspector (`--oci-tar`) and Java Keystore (`.jks`/`.p12`) metadata auditing.
  - Shell tab-completion (`bash`, `zsh`, `PowerShell`) and CI templates for GitLab CI, Azure DevOps, and Bitbucket Pipelines.
- **v2.2.0 (Q2–Q3 2027):**
  - NIST FIPS 206 (FN-DSA) and HQC backup KEM OID/wire-probe support once finalized by NIST.
  - Expanded IETF CNSA 2.0 TLS/SSH/IPsec final RFC profile checks and automated `pqc-scan` SARIF-to-OSCAL federation.

- **Segmentation design review (follow-ups to the first version):**
  - Fill `kex_evidence` from stored probe results, so "probed" is checked and not only declared.
  - Read Cilium, Calico and Istio policy, AdminNetworkPolicy and cloud security-group exports.
  - Compare a design with exported flow logs, offline.
  - SARIF and OSCAL output for design findings.

## Explicit Non-Goals
- **No offensive exploitation or unauthorized scanning:** `pqc-posture-mcp` is strictly a defensive assessment, inventory, and compliance tool.
- **No telemetry or phone-home behavior:** Local CLI and MCP servers will always remain 100% offline-capable and zero-telemetry.
- **No silent file mutation in MCP tools:** Remediation tools remain strictly read-only unified diffs requiring explicit human review.
