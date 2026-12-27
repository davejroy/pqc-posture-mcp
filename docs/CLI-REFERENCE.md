# CLI Commands, Flags, Environment Variables & Man Pages Reference

Complete command-line manual for **Tyrvant Technologies `pqc-posture-mcp`**. Every command below works locally with **zero telemetry**.

---

## 1. Installed Command-Line Binaries

Installing `pqc-posture-mcp` (via `uv tool install pqc-posture-mcp` or `pip install pqc-posture-mcp`) provides **7 console scripts**:

| Command | Mode | Purpose |
|---|---|---|
| `pqc-scan` | Zero-LLM CLI | Local & CI/CD multi-format CNSA 2.0 cryptographic auditor, scorecard, SARIF/CBOM/OSCAL/HTML/Markdown/SVG exporter, and PR regression gate. |
| `pqc-review-segmentation` | Zero-LLM CLI | Offline review of a post-quantum micro-segmentation design. Flags and design format: [`SEGMENTATION-REVIEW.md`](SEGMENTATION-REVIEW.md). |
| `pqc-setup` | Setup & Diagnostics CLI | One-command MCP client installer (`install`, `uninstall`, `status`, `doctor`) for Claude, Codex, Gemini, Cursor, and FIPS 140-3 hosts. |
| `pqc-all-mcp` | MCP Server (19 core / 23 compat tools) | Combined single-process MCP server (15 unified `pqc_<verb>_<noun>` posture/auditor/math tools + 4 `pqc_skills_*` tools). Default recommended server. |
| `pqc-posture-mcp` | MCP Server (15 tools) | Unified 15-tool `pqc_<verb>_<noun>` server for live probes, multi-format auditor, CNSA 2.0 scorecard, SBOM bridge, remediation diffs, CBOM store, CMVP, KMS, and 7 math solvers. |
| `pqc-skills-mcp` | MCP Server (4 core / 8 compat tools) | Offline zero-network Zero-Trust & PQC assessment skills (`pqc_skills_*`), 79 checks, exception register, templates, and BM25+PPR+RRF search. |
| `pqc-remote-mcp` | MCP Server (14 tools) | Stateless, zero-network read-only Streamable HTTP server for public/hosted remote MCP deployments (self-hosted; a Tyrvant-hosted endpoint is planned). |

---

## 2. `pqc-scan` — Zero-LLM CNSA 2.0 Auditor & CI Gate

### Synopsis
```bash
pqc-scan [PATH] [OPTIONS]
```

### Flags & Options
| Flag | Values / Default | Description |
|---|---|---|
| `PATH` | default: `.` | Directory or single file to audit (Python AST, YAML/K8s/GHA/Helm/Compose/OpenAPI, JSON/JWKS, TOML, Terraform/HCL, Dockerfile, Nginx/HAProxy/OpenSSL/SSH/strongSwan, dotenv, X.509 PEM, Markdown, Jupyter `.ipynb`, manifests). |
| `--profile` | `S` (default) \| `T` | Compliance profile: `S` = strict NSA CNSA 2.0 (`ML-KEM-1024`, pure `ML-DSA-87`, `AES-256`, `SHA-384/512`); `T` = transition profile (permits hybrid ML-KEM during migration). |
| `--format` | `table` (default) \| `json` \| `markdown` \| `sarif` \| `cbom` \| `oscal` \| `html` \| `badge` | Output format. `sarif` outputs OASIS SARIF 2.1.0; `cbom` outputs CycloneDX 1.6 CBOM + SHA-512 digest; `oscal` outputs NIST OSCAL 1.1.2 Assessment Results; `html` outputs a CSP-locked standalone executive report; `badge` outputs an embeddable SVG badge; `markdown` is ideal for `$GITHUB_STEP_SUMMARY` and PR comments. |
| `--output` | path (default: stdout) | Write output to a file instead of stdout (parent directories created automatically; automatically excluded from being scanned). |
| `--system-name` | string (default: `target-repo`) | System or repository label embedded in CBOM, OSCAL, and HTML reports. |
| `--sbom` | path | Optional CycloneDX or SPDX SBOM file (`.json` or `.json.gz`, up to 25 MB local CLI) to include version-level PQC/CNSA 2.0 library blockers (`OpenSSL <3.5`, `Go <1.26`, `Node <22.20`, `strongSwan <6.0.2`, `PostgreSQL <18`). |
| `--sbom-dir` | dir | Optional directory of CycloneDX/SPDX SBOMs (`.json` / `.json.gz`) for unified multi-host fleet analysis (Executive HTML, CBOM, OSCAL, SARIF). |
| `--baseline` | path | Optional prior `pqc-scan --format json` or `sarif` file. Filters findings using line-resilient SHA-512 fingerprints so only **new regressions** are reported and gated in CI. |
| `--fail-on` | `none` (default) \| `high` \| `medium` \| `any` \| `score:<0-100>` | CI/CD exit gate. Exits with code `1` if findings meet the threshold, any committed secret is detected, or the CNSA 2.0 score falls below `score:<N>`. |
| `--only` | `all` (default) \| `code` \| `iac` \| `docs` \| `secrets` \| `sbom` | Run a single auditing module independently or `all` modules together under one command. |
| `--exclude` | `GLOB` (repeatable) | Exclude matching file or directory globs (e.g., `--exclude "examples/**"`). Automatically loads patterns from `.pqcignore` if present in the target directory. |
| `--examples` | flag | Print copy-paste CLI usage recipes right in the terminal and exit `0`. |
| `--no-docs` | flag | Skip Markdown (`.md`/`.rst`) fenced snippets and Jupyter (`.ipynb`) notebooks. |
| `--no-tests` | flag | Exclude test files and test fixtures. |
| `--no-pqc-ready` | flag | Omit informational (`info`) PQC-ready hits from output. |

### Exit Codes
- `0` — Scan completed and passed `--fail-on` threshold.
- `1` — Scan completed and violated `--fail-on` threshold (or committed secret detected when gating is active).
- `2` — Invalid arguments, unreadable path, invalid baseline, or invalid SBOM JSON.

### Copy-Paste Recipes
```bash
# 1. Quick terminal CNSA 2.0 scorecard
pqc-scan . --profile S --format table

# 2. CI/CD PR gate: upload SARIF + fail on high findings or score < 80
pqc-scan . --profile S --format sarif --output pqc-results.sarif --fail-on high
pqc-scan . --profile S --format json  --output baseline.json

# 3. PR diff mode: fail ONLY on newly introduced regressions since baseline.json
pqc-scan . --profile S --baseline baseline.json --format markdown --fail-on high

# 4. Full executive & compliance evidence bundle (HTML + OSCAL + CBOM + SVG badge)
pqc-scan . --profile S --system-name "payments-api" --sbom sbom.cdx.json --format html  --output report.html
pqc-scan . --profile S --system-name "payments-api" --sbom sbom.cdx.json --format oscal --output oscal-results.json
pqc-scan . --profile S --system-name "payments-api" --format cbom  --output cbom.json
pqc-scan . --profile S --format badge --output cnsa2-badge.svg
```

---

## 3. `pqc-setup` — AI Client Installer & Self-Diagnostics

### Subcommands & Flags
```bash
# Auto-detect and configure Claude Desktop, Claude Code, Codex CLI, Gemini CLI & Cursor
pqc-setup install [--client {auto,desktop,code,codex,gemini,cursor,print}] \
                  [--flavor {all,posture,skills}] \
                  [--targets "api.example.com,203.0.113.0/24"] \
                  [--fips] [--fips-strict] [--openssl-conf /path/to/openssl.cnf] \
                  [--config-path /custom/config.json] [--dry-run]

# Inspect installed clients and FIPS posture
pqc-setup status

# Run read-only self-diagnostics (machine-readable JSON or FIPS 140-3 check)
pqc-setup doctor [--fips] [--json]

# Remove pqc-posture-mcp entries from client configs
pqc-setup uninstall [--client {auto,desktop,code,codex,gemini,cursor}] [--dry-run]
```

---

## 4. MCP Server Environment Variables (`pqc-all-mcp`, `pqc-posture-mcp`, `pqc-skills-mcp`, `pqc-remote-mcp`)

All MCP servers default to **stdio** transport and **RFC 1918 / loopback private-only** probe scope. Configure behavior via environment variables:

### Transport, Auth & Governance (`MCP_*`)
| Variable | Default | Purpose |
|---|---|---|
| `MCP_TRANSPORT` | `stdio` | Transport mode: `stdio` or `http` (Streamable HTTP). |
| `MCP_HOST` | `127.0.0.1` | Bind host for `http` transport (`0.0.0.0` inside Docker). |
| `MCP_PORT` | `8711` / `8712` / `8710` | Listen port for `http` transport (`pqc-posture-mcp`: `8711`, `pqc-skills-mcp`: `8712`, `pqc-all-mcp`: `8710`). |
| `MCP_PATH` | `/mcp` | HTTP endpoint mount path. |
| `MCP_TOKENS_FILE` | *(required for http)* | Path to JSON file of **SHA-512 hashed** bearer tokens (`pqc:read`, `pqc:write`, `pqc:ack_backslide`). Plaintext tokens are rejected. |
| `MCP_TOKEN_DENYLIST_FILE` | unset | Optional JSON file of revoked SHA-512 token hashes (hot-reloaded). |
| `MCP_TOKENS_FAIL_CLOSED` | `1` | Treat missing token file as empty (fail closed). |
| `MCP_ALLOW_NO_AUTH` | `0` | Set `1` to allow unauthenticated `http` on **loopback only** (lab testing). |
| `MCP_PUBLIC_READONLY` | `0` | Set `1` ONLY on `pqc-remote-mcp` to serve unauthenticated read-only zero-network HTTP. |
| `MCP_ALLOWED_HOSTS` | unset | Comma-separated `Host` header allowlist behind reverse proxies (e.g., Traefik). |
| `MCP_FORWARDED_ALLOW_IPS` | `127.0.0.1` | Trusted proxy IPs for `X-Forwarded-For`. |
| `MCP_LOG_LEVEL` | `INFO` | Stderr log level (`DEBUG`, `INFO`, `WARNING`, `ERROR`). |
| `MCP_RATE_RPS` / `MCP_RATE_BURST` | `5` / `20` | Per-client token-bucket rate limits. |
| `MCP_MAX_RESPONSE` / `MCP_MAX_ARGS` / `MCP_MAX_STRING` | `400000` / `65536` / `20000` | Response/argument/string size caps (OWASP LLM10 defense). |
| `MCP_AUDIT_FILE` | unset | Path to append SHA-512 hash-chained JSONL audit log (`0600`, NIST `AU-9`). |
| `MCP_AUDIT_TARGETS` | `0` | Set `1` to log short non-secret target metadata (host/port) in audit lines. |
| `MCP_TOOL_SURFACE_SHA512` | unset | Pin expected SHA-512 of tool definitions; mismatch aborts startup (rug-pull defense). |

### PQC Probing, Compliance & Storage (`PQC_*` & `SKILLS_*`)
| Variable | Default | Purpose |
|---|---|---|
| `PQC_ALLOWED_TARGETS` | RFC 1918 + `localhost` | Comma-separated extra CIDRs or exact hostnames you own and authorize for live probes. Cloud metadata (`169.254.169.254`) and link-local ranges are always denied. |
| `PQC_DATA_DIR` | `~/.local/share/pqc-posture-mcp` | Directory for CBOM store, probe history, and high-water backslide tracking. |
| `PQC_CODE_SCAN_ROOTS` | unset | Comma-separated allowed root directories for `pqc_audit_codebase` filesystem scans. |
| `PQC_PROFILE_FILE` | built-in `S` / `T` | Path to custom YAML reference crypto profile & exception register. |
| `PQC_BRAND` | `Tyrvant Technologies LLC` | Report branding override (`none` to disable). |
| `PQC_FIPS_MODE` / `PQC_FIPS_STRICT` | `0` / `0` | Enable FIPS 140-3 posture checks (`PQC_FIPS_STRICT=1` fails closed on non-FIPS hosts). |
| `PQC_SSH_NEGOTIATE` / `PQC_SSH_NEGOTIATE_TIMEOUT` | `0` / `5` | Set `1` on Linux to perform wire-level `SSH_MSG_NEWKEYS` negotiation verification. |
| `PQC_ENABLE_ACK_BACKSLIDE` | `0` | Set `1` in stdio sessions to expose `pqc_acknowledge_backslide` (HTTP requires `pqc:ack_backslide` token scope). |
| `PQC_RESULT_SIGNING_KEY` | unset | Path to Ed25519 PEM private key for signing probe/CBOM results. |
| `PQC_RESULT_PQ_SIGNING_KEY` | unset | Path to FIPS 204 ML-DSA-87 key for post-quantum result signing. |
| `PQC_HANDSHAKE_PYTHON` | unset | Optional path to Python 3.15+ / OpenSSL 3.5+ binary for live ML-KEM TLS handshakes. |
| `SKILLS_REQUIRE_MANIFEST` | `0` | Set `1` to require strict SHA-512 manifest verification of skills content at startup. |

---

## 5. Unix / POSIX Man Pages (`man pqc-posture-mcp`, `man pqc-scan`)

Standard troff manual pages are bundled in [`man/pqc-posture-mcp.1`](../man/pqc-posture-mcp.1) and [`man/pqc-scan.1`](../man/pqc-scan.1) and installed automatically into `share/man/man1/` with the Python wheel.

```bash
# View directly from a cloned repo (Linux / macOS / WSL):
man ./man/pqc-posture-mcp.1
man ./man/pqc-scan.1

# Or install system-wide / user-local so `man pqc-posture-mcp` works anywhere:
mkdir -p ~/.local/share/man/man1
cp man/pqc-posture-mcp.1 man/pqc-scan.1 ~/.local/share/man/man1/
export MANPATH="$HOME/.local/share/man:${MANPATH:-}"
man pqc-posture-mcp
man pqc-scan
```

---

## 6. Authorized Use & Limitation of Liability

`pqc-posture-mcp` and `pqc-scan` are defensive assessment tools intended **strictly for official, sanctioned, and authorized use** on systems, repositories, and networks that you own or have **prior written authorization** from the owner to scan. They are **not** intended for unauthorized scanning, reconnaissance, exploitation, or unlawful use. Users must comply with all applicable **federal, state, local, and international laws** (including 18 U.S.C. § 1030 / CFAA). Provided **"AS IS"** under **Apache-2.0 Sections 7–8**; **Tyrvant Technologies LLC** assumes no legal liability for misuse or unauthorized operation.

---

*Copyright © 2026 **Tyrvant Technologies LLC** (Veteran-Owned Small Business · Certified Texas VetHUB) · Apache-2.0 · Trademarks reserved per Apache-2.0 Sec. 6 (`NOTICE`).*
