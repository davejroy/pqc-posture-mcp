# Changelog

All notable changes to `pqc-posture-mcp` are documented here.

## 1.0.0 (2026-12-11) — Tyrvant Technologies Public Release

First public open-source release unifying the GSA/OMB M-26-15 compliance toolset, full adversarial/OWASP security hardening, multi-LLM setup, FIPS 140-3 deployment support, and the executable Zero-Trust & PQC mathematical engine.

### Executable Zero-Trust & PQC Mathematical Engine (7 New MCP Tools)
- `zt_analyze_topology`: Tropical $(\min, +)$ attack-path routing and bottleneck weakest-link PQC / NIST SP 800-63B-4 AAL analysis with control-plane isolation checks (`SP 800-207 Sec. 3.4.1`).
- `zt_optimize_segmentation`: Gusfield / Gomory-Hu all-pairs min-cut tree and Dinic max-flow solver for exact blast-radius boundaries and optimal PEP / PQC-terminator placement.
- `zt_verify_firewall_rules`: Exact 4D packet-header hyper-rectangle subtraction verifier detecting shadowed rules, contradictory dead rules, any-any leaks, missing default-deny (`SC-7(5)`), and Flow Register drift.
- `pqc_plan_migration`: Stochastic Mosca Inequality ($X + Y > Z$, Weibull CRQC hazard) combined with monotone submodular knapsack/DAG greedy scheduling against CNSA 2.0 / EO 14412 deadlines.
- `pqc_drift_watch`: Anytime-valid Mixture Likelihood-Ratio E-Detector (Ville's inequality) over probe history streams to catch partial-fleet VIP downgrades with guaranteed false-alarm control.
- `pqc_cbom_diversity`: CycloneDX 1.6 combiner dependency graphing plus Shannon entropy ($e^H$) and HHI monoculture concentration scoring across hard-problem families.
- `pqc_compare_posture`: 6-axis Product Lattice order-theoretic comparator across `(KEM, hedge, signature, symmetric, CNSA 2.0, CMVP)` resolving Pareto trade-offs (e.g., `ML-DSA-87` vs `SLH-DSA`).
- Learning-augmented Gittins/SRPT async batch scheduler + per-subnet AIMD concurrency governor in `pqc_probe_many`.
- Hybrid **BM25 + 2-Step Personalized PageRank + Reciprocal Rank Fusion** retrieval in `skills_search`.

### Multi-LLM Onboarding, FIPS 140-3 & Branding
- First-class `pqc-setup` & installer support for **Claude Code, Claude Desktop, OpenAI Codex CLI, Google Gemini CLI / Antigravity, Cursor, and VS Code** (`--client auto|code|desktop|codex|gemini|cursor|print`).
- Added **FIPS 140-3** runtime detection & strict fail-closed mode (`PQC_FIPS_MODE=1`, `PQC_FIPS_STRICT=1`), `--fips` / `--fips-strict` flags forcing OS system Python (`--python-preference only-system`), `pqc-setup doctor --fips`, `deploy/fips/Dockerfile.fips`, and `docs/FIPS-140-3-INSTALL.md`.
- Added root `AGENTS.md`, `docs/QUICKSTART.md`, `docs/COMPLIANCE-CONTROLS.md`, `docs/ENTERPRISE-INTEGRATION.md`, Kubernetes Pod Security `restricted` + `NetworkPolicy` manifests, and SIEM ingestion guides.
- Official **Tyrvant Technologies LLC** Navy & Gold visual identity (`PQC_BRAND` overridable).

### Security, OWASP & Compliance Hardening
- Hardened against **OWASP Top 10:2025**, **OWASP LLM Top 10 (2025)**, **OWASP Agentic Top 10 (2026)**, **OWASP MCP Top 10**, **NIST SP 800-53 Rev 5**, **CMMC 2.0 / SP 800-171r3**, **FedRAMP**, **OMB M-26-15**, and **NSA CNSA 2.0**.
- $O(1)$ GCRA leaky-bucket rate limiter + fixed-memory $4 \times 1024$ SHA-384 Count-Min Sketch + spray E-detector + OWASP HTTP security headers in `HttpGuardMiddleware`.
- Optional **FIPS 204 ML-DSA-87** and **Hybrid Ed25519 + ML-DSA-87** signed probe attestations (`integrity.py`) and tamper-evident **SHA-512 Merkle hash-chained** JSONL audit logs (`verify_audit_chain`).
- Explicit `authorized_to_scan=true` gate on live probes, 100% bounded MCP tool inputs, dual-layer indirect prompt-injection fencing (`untrusted.py` + `OutputGuardMiddleware`), HTTPS-pinned `csrc.nist.gov` CMVP redirect protection, and 100% CNSA 2.0 SHA-384/SHA-512 code hygiene.
- Cross-platform Windows/macOS/Linux support (fixed POSIX `store.py` startup crash, `msvcrt` file locking, and connect-timeout fail-fast).

### GSA RFI / OMB M-26-15 Posture Tools Included
- `pqc_inspect_certs`, `pqc_probe_tls_versions`, `pqc_scan_code`, `pqc_cmvp_lookup`, `pqc_probe_ike`, `pqc_check_kms_agility`, `pqc_facts_freshness`, `pqc_zt_touchpoints`, `skills_pqc_zt_touchpoints`, and `pqc_evidence_pack`.
- Updated verified fact register (`CHECKED = 2026-12-11`), including NIST IR 8547 final, CMVP `#5586`, OpenSSH 10.6p2, and late-2026 structured-lattice paper verification.

---

## 0.3.0 (Pre-Release Archive)
- Gap assessment (`gap` block), `pqc_gap_report`, FAIL diagnosis, and protocol-aware grade legend.

## 0.2.0 (Pre-Release Archive)
- Added `pqc-all-mcp`, `pqc-setup`, `.mcpb` bundles, one-line installers, and Claude Code plugin.

## 0.1.0 (Pre-Release Archive)
- Initial TLS/SSH probes, config linters, facts register, CycloneDX 1.6 CBOM, and offline skills server.
