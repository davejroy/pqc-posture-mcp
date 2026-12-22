# Architecture — pqc-posture-mcp

**Tyrvant Technologies LLC** · Clean-room Architecture Overview (MCP Servers, Multi-Format Auditor & Zero-LLM CLI)

```mermaid
flowchart TB
    subgraph Clients["MCP Clients, AI Gateways & CI/CD"]
        CD["Claude Desktop (.mcpb)"]
        CC["Claude Code / Codex / Gemini CLI"]
        GW["LiteLLM / Enterprise Gateway (HTTP)"]
        CI["pqc-scan CLI & GitHub Action (action.yml)"]
    end

    subgraph Runtime["pqc_mcp_common — Shared Defense-in-Depth Runtime"]
        HG["HttpGuardMiddleware<br/>O(1) GCRA · Count-Min Sketch · E-Detector · OWASP Headers"]
        AU["AuditMiddleware<br/>SHA-512 Merkle Hash Chain (AU-9)"]
        AUTH["HashedTokenVerifier<br/>Constant-time SHA-512 · Denylist · Scopes"]
        GOV["Governance Middleware<br/>Arg Cap · Rate Limit · OutputGuard · Tool-Surface Pin"]
    end

    subgraph Posture["pqc-posture-mcp (Port 8711 · 15 Unified v2 Tools)"]
        PR["Verified Probes<br/>TLS 1.3 Finished · SSH NEWKEYS · IKEv2 · Certs"]
        SC["Gittins/SRPT Async Scheduler<br/>AIMD Little's Law Concurrency"]
        AU2["Multi-Format Crypto Auditor & CNSA 2.0 Platform<br/>Python AST · YAML/IaC/Docker/TF/Nginx/PEM/MD/ipynb · SBOM · SARIF/OSCAL/HTML · Diffs"]
        CB["CycloneDX 1.6 CBOM & Store<br/>Combiner Deps · Assumption HHI · High-Water Backslide"]
        GSA["OMB M-26-15 / EO 14412 Tools<br/>CMVP · KMS Agility · Evidence Pack"]
        MATH["Zero-Trust & PQC Math Engine<br/>Semiring Routing · Gomory-Hu Min-Cut · 4D Firewall · Mosca Submodular · E-Detector"]
    end

    subgraph Skills["pqc-skills-mcp (Port 8712 · 4 Core Tools · Zero Network)"]
        LIB["SHA-512 Verified Skills & Docs<br/>4 Skills · 79 Checks · 15 Exceptions · Templates"]
        RET["Graph-Aware Retriever<br/>BM25 + 2-Step PPR + Reciprocal Rank Fusion"]
    end

    Clients --> Runtime
    CI --> AU2
    Runtime --> Posture
    Runtime --> Skills
```

## Module Map

- **`src/pqc_mcp_common/`**: Shared runtime (`runner.py`), hashed bearer auth (`auth.py`), O(1) GCRA + Count-Min Sketch + e-detector ASGI guard (`http_guard.py`), SHA-512 hash-chained audit trail (`audit.py`), OWASP LLM governance & tool-surface pinning (`governance.py`), secret detection (`secrets.py`), Zero-Trust PQC touchpoints (`zt_pqc.py`), and Tyrvant Technologies brand system (`brand.py`).
- **`src/pqc_posture_mcp/`**:
  - *Verified Network Probing:* `tls_probe.py`, `tls_handshake.py`, `tls_versions.py`, `ssh_probe.py`, `ike_probe.py`, `certs.py`, `scope.py`, `deadline.py`, `untrusted.py`, `scheduler.py`.
  - *Multi-Format Cryptographic Auditor & CNSA 2.0 Platform:* `codescan.py`, `codescan_rules.py`, `codescan_ast.py` (Python AST + constant propagation), `codescan_structured.py` (YAML/K8s/GHA/Helm/Compose/OpenAPI, JSON/JWKS, TOML, Terraform/HCL, Dockerfile, Nginx/HAProxy, dotenv, X.509 PEM), `codescan_docs.py` (Markdown fenced blocks, Jupyter `.ipynb`), `cnsa_score.py` (5-pillar CNSA 2.0 readiness scorecard + MITRE ATT&CK / OWASP 2025 mapper), `exporters.py` (SARIF 2.1.0, NIST OSCAL 1.1.2, CSP-locked HTML, SVG badge), `sbom_bridge.py` (CycloneDX/SPDX SBOM-to-CBOM version capability bridge), `remediate.py` (read-only unified-diff remediation generator), and `scan_cli.py` (zero-LLM `pqc-scan` CLI & `--baseline` diff engine).
  - *Unified MCP Surface & Inventory:* `tools_v2.py` (15 unified `pqc_<verb>_<noun>` tools), `cbom.py`, `store.py`, `cert_strength.py`, `integrity.py`, `lint.py`, `cmvp.py`, `kms_agility.py`, `standards.py`, `gap.py`, `evidence_pack.py`, `tools_gap.py`.
  - *Mathematical Solvers:* `zt_graph.py`, `fw_verify.py`, `migration_planner.py`, `drift.py`, `tools_math.py`.
- **`src/pqc_skills_mcp/`**: Read-only skills/docs server (`server.py`), SHA-512 manifest & BM25+PPR+RRF graph retriever (`content.py`), secret-refusing template renderer (`templates.py`), bundled verified content (`content/`).
- **`src/pqc_all_mcp/`**: Single-process combined server (`19` core unified tools; `23` including 4 compat aliases) mounting `pqc-posture-mcp` + `pqc-skills-mcp` with unified tool-surface pinning.
- **`src/pqc_remote_mcp/`**: Stateless, zero-network read-only Streamable HTTP server (`14` unified tools) for self-hosted public MCP deployment (a Tyrvant-hosted endpoint is planned; no public URL yet).
- **`src/pqc_setup/`**: Cross-platform installer & `pqc-setup doctor` CLI.
- **CI/CD & IDE Manifests:** Composite GitHub Action (`action.yml`), self-dogfooding workflow (`.github/workflows/pqc-dogfood.yml`), and Google Gemini CLI extension manifest (`gemini-extension.json`).

## Scholarly & Standards Foundations

Every cryptographic classification, static-analysis rule, mathematical solver, and runtime defense in this repository maps directly to peer-reviewed literature and primary NIST/NSA/IETF standards—including Shor (1997), Grover (1996), Mosca (2018), Regev (2009), Bos et al. (2018), Ducas et al. (2018), Bernstein et al. (2019), Giacon–Heuer–Poettering (2018), Dijkstra (1959), Gomory–Hu (1961), Gusfield (1990), Kazemian–Varghese–McKeown (2012), Khuller–Moss–Naor (1999), Shannon (1948), Little (1961), Cormode–Muthukrishnan (2005), Robertson–Zaragoza (2009), Cormack–Clarke–Büttcher (2009), Ramdas et al. (2023), Shin–Ramdas–Rinaldo (2024), and NIST FIPS 203/204/205, SP 800-207, SP 800-208, SP 800-52r2, and IR 8547. See [`docs/MATHEMATICAL-FOUNDATIONS.md`](docs/MATHEMATICAL-FOUNDATIONS.md) for full equations, scope notes, and DOI-verified citations.
