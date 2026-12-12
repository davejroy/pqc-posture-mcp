# Architecture — pqc-posture-mcp

**Tyrvant Technologies LLC** · Clean-room v1.0 Architecture Overview

```mermaid
flowchart TB
    subgraph Clients["MCP Clients & AI Gateways"]
        CD["Claude Desktop (.mcpb)"]
        CC["Claude Code (Plugin)"]
        GW["LiteLLM / Enterprise Gateway (HTTP)"]
    end

    subgraph Runtime["pqc_mcp_common — Shared Defense-in-Depth Runtime"]
        HG["HttpGuardMiddleware<br/>O(1) GCRA · Count-Min Sketch · E-Detector · OWASP Headers"]
        AU["AuditMiddleware<br/>SHA-512 Merkle Hash Chain (AU-9)"]
        AUTH["HashedTokenVerifier<br/>Constant-time SHA-512 · Denylist · Scopes"]
        GOV["Governance Middleware<br/>Arg Cap · Rate Limit · OutputGuard · Tool-Surface Pin"]
    end

    subgraph Posture["pqc-posture-mcp (Port 8711)"]
        PR["Verified Probes<br/>TLS 1.3 Finished · SSH NEWKEYS · IKEv2 · Certs"]
        SC["Gittins/SRPT Async Scheduler<br/>AIMD Little's Law Concurrency"]
        CB["CycloneDX 1.6 CBOM & Store<br/>Combiner Deps · Assumption HHI · High-Water Backslide"]
        GSA["OMB M-26-15 / EO 14412 Tools<br/>SAST/SCA · CMVP · KMS Agility · Evidence Pack"]
        MATH["Zero-Trust & PQC Math Engine<br/>Semiring Routing · Gomory-Hu Min-Cut · 4D Firewall · Mosca Submodular · E-Detector"]
    end

    subgraph Skills["pqc-skills-mcp (Port 8712 · Zero Network)"]
        LIB["SHA-512 Verified Skills & Docs<br/>4 Skills · 79 Checks · 15 Exceptions · Templates"]
        RET["Graph-Aware Retriever<br/>BM25 + 2-Step PPR + Reciprocal Rank Fusion"]
    end

    Clients --> Runtime
    Runtime --> Posture
    Runtime --> Skills
```

## Module Map

- **`src/pqc_mcp_common/`**: Shared runtime (`runner.py`), hashed bearer auth (`auth.py`), O(1) GCRA + Count-Min Sketch + e-detector ASGI guard (`http_guard.py`), SHA-512 hash-chained audit trail (`audit.py`), OWASP LLM governance & tool-surface pinning (`governance.py`), secret detection (`secrets.py`), Zero-Trust PQC touchpoints (`zt_pqc.py`), and Tyrvant Technologies brand system (`brand.py`).
- **`src/pqc_posture_mcp/`**:
  - *Verified Network Probing:* `tls_probe.py`, `tls_handshake.py`, `tls_versions.py`, `ssh_probe.py`, `ike_probe.py`, `certs.py`, `scope.py`, `deadline.py`, `untrusted.py`, `scheduler.py`.
  - *Inventory, Policy & Governance:* `cbom.py`, `store.py`, `cert_strength.py`, `integrity.py`, `lint.py`, `codescan.py`, `cmvp.py`, `kms_agility.py`, `standards.py`, `gap.py`, `evidence_pack.py`, `tools_gap.py`.
  - *Mathematical Solvers:* `zt_graph.py`, `fw_verify.py`, `migration_planner.py`, `drift.py`, `tools_math.py`.
- **`src/pqc_skills_mcp/`**: Read-only skills/docs server (`server.py`), SHA-512 manifest & BM25+PPR+RRF graph retriever (`content.py`), secret-refusing template renderer (`templates.py`), bundled verified content (`content/`).
- **`src/pqc_all_mcp/`**: Single-process combined server mounting `pqc-posture-mcp` + `pqc-skills-mcp` with unified tool-surface pinning.
- **`src/pqc_setup/`**: Cross-platform installer & `pqc-setup doctor` CLI.
