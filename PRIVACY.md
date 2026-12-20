# Privacy Policy — Tyrvant Technologies PQC & Zero-Trust MCP Servers

**Effective Date:** December 13, 2026
**Operator:** Tyrvant Technologies LLC (`https://tyrvant.com`)
**Contact:** `info@tyrvant.com`

This Privacy Policy applies to the open-source **`pqc-posture-mcp`** software suite and to any public read-only remote MCP endpoint that Tyrvant Technologies LLC operates for `pqc-remote-mcp` (the "Remote MCP Service").

> **Status:** a Tyrvant-hosted Remote MCP Service is **planned but not live yet**; there is no public endpoint URL today. `pqc-remote-mcp` is self-hostable now (see [`DEPLOY.md`](DEPLOY.md)). Sections 2–4 describe how the hosted service will handle data once it launches; when you self-host, you are the operator and your own policy applies.

---

## 1. Local Installations (`pqc-all-mcp`, `pqc-posture-mcp`, `pqc-skills-mcp`)

When you run `pqc-posture-mcp` locally (via `uvx`, PyPI, Docker, Claude Desktop `.mcpb`, or the Claude Code plugin):
- **Zero telemetry:** The software contains no analytics, phone-home beacons, or usage tracking.
- **Local storage only:** Any CBOM or probe history you record is stored exclusively on your own machine under `PQC_DATA_DIR`.
- **Network traffic:** Live network probes (`pqc_probe_network`, live-mode `pqc_inspect_certificates`) connect only to targets you explicitly authorize and allowlist.

---

## 2. Public Remote Read-Only MCP Service (planned)

### What Data Is Processed
- **Tool inputs only:** The Remote MCP Service receives only the structured arguments sent in an MCP tool call (for example, firewall rules, network topology graphs, redacted configuration snippets, public X.509 PEM certificates, or standards search queries).
- **Stateless, in-memory processing:** All tool calls execute strictly in memory with **zero persistent database or disk storage**. Inputs and outputs are discarded immediately when the HTTP response completes.
- **No outbound network access:** The Remote MCP Service does not perform outbound network probes, fetch external URLs, or share your tool inputs with third parties.
- **No conversation harvesting or profiling:** We do not collect conversation histories, query user memory/files outside explicit tool arguments, or build cross-session user profiles.
- **Do not submit secrets or regulated personal data:** Do not submit private keys, passwords, API tokens, pre-shared keys, or Protected Health Information (PHI). The service automatically refuses PEM private-key headers and redacts common secret patterns from outputs and error logs.

### Operational & Security Logs
- To protect service availability and enforce rate limits, our reverse proxy and ASGI runtime may retain minimal transient operational metadata (request timestamp, HTTP status code, client IP address for rate-limiting, and generic error codes).
- Operational logs **do not** log MCP tool argument payloads or tool response bodies.
- Transient security/rate-limit logs are rotated and retained for no longer than 30 days.

---

## 3. Optional Release Notification Sign-Up (planned)

If a release notification list is offered and you voluntarily submit your email address to it:
- **Purpose:** We use your email address solely to notify you about new open-source MCP server releases, security advisories, and major updates from Tyrvant Technologies LLC.
- **No sale or sharing:** We never sell, rent, or share subscriber email addresses with third parties or advertisers.
- **Retention & Opt-Out:** You may unsubscribe or request immediate deletion at any time by using the opt-out link or emailing `info@tyrvant.com`.

---

## 4. Security & Disclosure

- All traffic to a Tyrvant-hosted Remote MCP Service will be encrypted in transit using HTTPS (TLS 1.3).
- Security vulnerabilities may be reported in accordance with [`SECURITY.md`](SECURITY.md) or by emailing `info@tyrvant.com`.

---

## 5. Changes to This Policy

We may update this Privacy Policy as hosted public MCP services are launched. Material changes will be reflected by updating the effective date above and committed publicly in this repository.
