# Install Guide

Three flavors, any major AI client (**Claude Code, OpenAI Codex CLI, Google Gemini CLI / Antigravity, Claude Desktop, Cursor, VS Code, or local LLMs via LiteLLM**), plus an optional **FIPS 140-3** install path.

## 1. Pick Your Flavor

- **`all`** *(default, 47 tools)*: Probes, CBOM, compliance evidence packs, 7 Zero-Trust/PQC math solvers, self-diagnostics, and assessment skills.
- **`posture`** *(32 tools)*: Live probes, linters, CBOM, compliance, math solvers & self-diagnostics only (smaller context footprint).
- **`skills`** *(11 tools)*: Offline Zero-Trust & PQC assessment skills, checks, docs, and templates only. **Zero network access.**

## 2. Install Methods

| # | Method | Best For | Command / Steps |
|---|---|---|---|
| 1 | **`uv` from PyPI + `pqc-setup`** | Fastest cross-platform install (Windows/macOS/Linux) with PyPI Trusted Publishing | `uv tool install pqc-posture-mcp` then `pqc-setup install --client <code\|codex\|gemini\|desktop\|cursor\|auto>` |
| 2 | **Verified One-Line Installer** | macOS/Linux/Windows terminal with SHA-512 + automatic SLSA provenance verification when `gh` is authenticated (add `--require-attestation` / `-RequireAttestation` to fail closed) | macOS/Linux: `curl -fsSL https://github.com/davejroy/pqc-posture-mcp/releases/latest/download/install-all.sh \| sh`<br>Windows: `irm https://github.com/davejroy/pqc-posture-mcp/releases/latest/download/install-all.ps1 \| iex` |
| 3 | **Claude Desktop Bundle (`.mcpb`)** | Double-click GUI install for Claude Desktop | Download `pqc-all-<version>.mcpb` from Releases and double-click. |
| 4 | **Claude Code Plugin** | Claude Code users wanting bundled skills + MCP | `claude plugin marketplace add davejroy/pqc-posture-mcp` then `claude plugin install pqc-toolkit@pqc-toolkit-marketplace` (requires `uv`: the plugin starts its MCP server with `uvx`) |
| 5 | **FIPS 140-3 Host / VM / Container** | FedRAMP, CMMC 2.0, DoD, and SC-13 workloads | Pass `--fips --fips-strict` and use OS system Python (`--python-preference only-system`). See [FIPS-140-3-INSTALL.md](FIPS-140-3-INSTALL.md). |
| 6 | **Docker / Kubernetes / Air-Gapped** | Shared team servers & SIEM/mTLS deployments | `docker pull ghcr.io/davejroy/pqc-posture-mcp:v2.0.2` — see [`DEPLOY.md`](../DEPLOY.md) & [`docs/ENTERPRISE-INTEGRATION.md`](ENTERPRISE-INTEGRATION.md). |

## 3. Connect Your Chosen AI Client

Run `pqc-setup install` with your client flag (it backs up existing config files first and never touches other servers):

```bash
pqc-setup install --client code     # Claude Code
pqc-setup install --client codex    # OpenAI Codex CLI (~/.codex/config.toml)
pqc-setup install --client gemini   # Google Gemini CLI / Antigravity (~/.gemini/settings.json)
pqc-setup install --client desktop  # Claude Desktop
pqc-setup install --client cursor   # Cursor (~/.cursor/mcp.json)
pqc-setup install --client auto     # Configure every installed client found
pqc-setup install --client print    # Print copy-paste JSON/TOML/CLI snippets without editing files
```

Allowlist public domains or CIDRs you own (private RFC 1918 ranges are allowed by default):
```bash
pqc-setup install --client codex --targets "api.yourdomain.com,203.0.113.0/24"
```

See [`deploy/clients/CLIENTS.md`](../deploy/clients/CLIENTS.md) for manual configs (including **VS Code / GitHub Copilot** and **LiteLLM / Ollama** local models) and [`docs/QUICKSTART.md`](QUICKSTART.md) for copy-paste starter prompts.

## 4. Verify Downloads & Installation

Verify release checksums by hand:
```bash
sha512sum -c --ignore-missing SHA512SUMS          # macOS: shasum -a 512 -c SHA512SUMS
gh attestation verify <file> --repo davejroy/pqc-posture-mcp
```
PowerShell:
```powershell
(Get-FileHash -Algorithm SHA512 .\file).Hash
```

Verify your installed servers, OpenSSL 3.5+ ML-KEM readiness, CBOM data directory, and SHA-512 skills manifest:
```bash
pqc-setup doctor          # Standard self-test (with PQC-E### diagnostics)
pqc-setup doctor --json   # Secret-free JSON diagnostic report for support
pqc-setup doctor --fips   # Self-test + host OS/OpenSSL FIPS 140-3 verification
pqc-setup status          # Show configured clients and FIPS posture
```
You can also ask your AI client to run **`pqc_check_health`** directly in chat. See [ERROR-CODES.md](ERROR-CODES.md) for the full `PQC-E100`–`PQC-E599` reference.

## 5. Uninstall

- One-line installers: re-run with `--uninstall` (PowerShell: `-Uninstall`).
- CLI: `pqc-setup uninstall` then `uv tool uninstall pqc-posture-mcp`.
- Claude Desktop bundle: Settings -> Extensions -> Remove.
- Claude Code plugin: `claude plugin uninstall pqc-toolkit`.

## Troubleshooting

- **"Stopped: SHA-512 does not match"**: the download was corrupted or modified; nothing was installed. Retry from Releases.
- **"Authenticated GitHub CLI (gh) is required for --require-attestation"**: install the [GitHub CLI](https://cli.github.com/) and run `gh auth login` (or set `GH_TOKEN`) so the installer can cryptographically verify the wheel's SLSA build provenance bound to `release.yml` and `refs/tags/v<version>`. Without `--require-attestation`, the installer verifies provenance automatically when `gh` is authenticated and falls back to SHA-512 verification (compatible with air-gapped `PQC_BASE_URL` mirrors).
- **Client does not show tools**: fully restart the client (for Claude Desktop, quit from the tray/menu bar, then reopen; for Codex/Gemini/Claude Code, open a new session).
- **Config file "is not valid JSON/TOML"**: `pqc-setup` refused to modify a malformed file. Fix it or run `pqc-setup install --client print` to paste manually.
- **WSL**: Claude Desktop on Windows cannot launch a Linux Python path. Run `install-all.ps1` or `pqc-setup` from Windows PowerShell for Claude Desktop, and use Linux `pqc-setup --client code|codex|gemini` inside WSL.
