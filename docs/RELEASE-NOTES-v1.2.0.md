# `pqc-posture-mcp` `v1.2.0` — Public Read-Only Streamable HTTP Server (`pqc-remote-mcp`) & Privacy Policy

Built and open-sourced (Apache-2.0) by **David J. Roy, CISSP (`daveroythecyberguy`)** at **[Tyrvant Technologies LLC](https://tyrvant.com)** *(Veteran-Owned Small Business · Certified Texas VetHUB)*.

## What's New in `v1.2.0`
- **Dedicated Public Read-Only Remote MCP Server (`pqc-remote-mcp`):**
  - Exposes **29 stateless, zero-network, read-only tools** over MCP Streamable HTTP (`stateless_http=True`, configurable `MCP_PATH`, plus `/healthz`): all 7 formal Zero-Trust & PQC math solvers, offline config linting, PEM certificate inspection, inline code scanning, offline NIST FIPS 140-3 CMVP lookups, KMS crypto-agility checks, standards/exceptions lookups, inline markdown gap reporting, and all 11 assessment skills/checks/docs/templates tools.
  - Strictly excludes live network probing, server filesystem access, and stateful disk CBOM writes so it can be hosted safely on public HTTPS endpoints (e.g., `https://mcp.tyrvant.com/pqc/mcp` and Claude.ai Connector Directory) with zero SSRF or multi-tenant state risk.
  - Every tool ships with `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`, explicit `title`, and 100% top-level parameter descriptions.
- **Fail-Closed Separation Preserved:** `pqc-posture-mcp`, `pqc-skills-mcp`, and `pqc-all-mcp` continue to require `MCP_TOKENS_FILE` on non-loopback HTTP; `MCP_PUBLIC_READONLY=1` is honored exclusively by `pqc-remote-mcp`.
- **Privacy Policy (`PRIVACY.md`):** Published transparent zero-telemetry (local) and stateless zero-retention (remote) privacy terms.

---
**Provided to you from daveroythecyberguy at Tyrvant Technologies LLC | [tyrvant.com](https://tyrvant.com) | [info@tyrvant.com](mailto:info@tyrvant.com) | [daveroythecyberguy.com](https://daveroythecyberguy.com)**
