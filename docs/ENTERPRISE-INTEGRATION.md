# Enterprise & Regulated Environment Integration Guide

**Tyrvant Technologies LLC** · Integration blueprints for Kubernetes, mTLS service meshes, AI Gateways, SIEM pipelines, and FIPS 140-3 environments.

---

## 1. Defense-in-Depth Architecture for Regulated Networks

```mermaid
flowchart LR
    Agent["MCP Client / AI Gateway<br/>(Claude, LiteLLM, Enterprise Agent)"]
    Proxy["Zero-Trust PEP / Reverse Proxy<br/>(Traefik / Envoy / APIM)<br/>TLS 1.3 ML-KEM + mTLS + IP Allowlist"]
    MCP["pqc-posture-mcp / pqc-all-mcp<br/>Non-root UID 10001 · Read-only FS<br/>HttpGuard GCRA + SHA-512 Auth + Audit Chain"]
    SIEM["SIEM / Telemetry Pipeline<br/>(Cribl / Splunk / Sentinel / Elastic)"]
    Targets["In-Scope Internal Targets<br/>(PQC_ALLOWED_TARGETS CIDRs only)"]

    Agent -- "TLS 1.3 (ML-KEM) + Bearer / mTLS" --> Proxy
    Proxy -- "Internal Network Only" --> MCP
    MCP -- "Hash-Chained JSONL (AU-9)" --> SIEM
    MCP -- "Read-Only Probes (Strict Egress)" --> Targets
```

## 2. Kubernetes Deployment (Hardened Pod + NetworkPolicy)

A production-ready manifest is included at [`deploy/kubernetes/pqc-mcp.yaml`](../deploy/kubernetes/pqc-mcp.yaml):
- **Pod Security Standards (`restricted`):** `runAsNonRoot: true`, `runAsUser: 10001`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`.
- **NetworkPolicy:** Default-deny ingress/egress; ingress restricted strictly to the ingress/gateway namespace on port `8711`; egress restricted to internal RFC 1918 probe subnets + internal DNS (blocks cloud metadata `169.254.169.254` at both CNI and application `scope.py` layers).
- **Secrets Injection:** Mount `pqc-tokens.json` (hashes only!) and optional `PQC_RESULT_PQ_SIGNING_KEY` (ML-DSA-87 PEM) from your secrets operator (Vault / OpenBao / External Secrets Operator / AWS KMS / Azure Key Vault CSI).

## 3. FIPS 140-3 Approved-Mode Deployment (FedRAMP / CMMC / DoD)

To run inside a FedRAMP or CMMC 2.0 boundary requiring FIPS 140-3 validated cryptography:
1. Build the container image on a **FIPS 140-3 validated OpenSSL 3.5+ base** (e.g., Chainguard FIPS Provider for OpenSSL **CMVP #5523** or OpenSSL FIPS Provider **CMVP #5586**, both validated for ML-KEM and ML-DSA).
2. Enable OpenSSL FIPS provider mode (`OPENSSL_CONF=/etc/ssl/openssl-fips.cnf`) so all TLS handshakes, SHA-512 digests, and ML-DSA-87 attestations execute inside the validated boundary.
3. Verify your module certificate directly with `pqc_cmvp_lookup(certificate=5586, needed=["ML-KEM", "ML-DSA"])`.
4. Pin `MCP_TOOL_SURFACE_SHA512` from `governance://tool-surface` in your Helm/GitOps values so any unauthorized tool mutation fails container startup.

## 4. SIEM & Audit Log Integration (`AU-2` / `AU-9` / `AU-12`)

Every tool invocation emits a single canonical JSON line chained with `seq`, `prev_sha512`, and `entry_sha512`:
- Set `MCP_AUDIT_FILE=/var/log/pqc-mcp/audit.jsonl` (mounted volume) or ship `stderr` directly via Fluent Bit / Vector / Cribl Edge.
- Set `MCP_AUDIT_TARGETS=1` if your SOC wants `host`/`port`/`pillar` fields logged alongside `args_sha512`.
- Verify log integrity periodically (or in incident response) with:
  ```python
  from pqc_mcp_common.audit import verify_audit_chain
  ok, count, detail = verify_audit_chain("/var/log/pqc-mcp/audit.jsonl")
  ```
- See [`deploy/siem/README.md`](../deploy/siem/README.md) for Cribl, Splunk, and Microsoft Sentinel field mappings.

## 5. AI Gateway & Zero-Trust Policy Engine Integration

- **LiteLLM / Enterprise AI Gateways:** Ready-to-use config in [`deploy/clients/litellm-mcp.yaml`](../deploy/clients/litellm-mcp.yaml). Issue separate tokens per agent role (`pqc:read` for automated assessors; `pqc:write` for CBOM pipelines; `pqc:ack_backslide` strictly for human security engineers).
- **Reverse Proxy (Traefik / Envoy / NGINX / APIM):** Forward `Host` matching `MCP_ALLOWED_HOSTS`, configure `MCP_FORWARDED_ALLOW_IPS` strictly to your proxy CIDR (never `*` on multi-tenant networks), and terminate TLS 1.3 with `SecP384r1MLKEM1024` (or `MLKEM1024` on OpenSSL 3.5+).
- **Offline / Air-Gapped Enclaves:** Set `PQC_ENABLE_CMVP_LOOKUP=0` (default). All probes, linters, CBOM exports, skills, and mathematical solvers operate **100% offline** with zero external network calls or telemetry.
