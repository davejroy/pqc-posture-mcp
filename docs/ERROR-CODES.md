# Error Codes & Diagnostics Reference

Every diagnostic warning or failure reported by `pqc-setup doctor`, the in-chat `pqc_check_health` MCP tool, and `pqc_probe_network` / `pqc_generate_report` `FAIL` and `UNVERIFIED` blocks maps to a stable **`PQC-E###`** error code.

---

## Quick Troubleshooting Workflow

1. **In your terminal (secret-free JSON support bundle):**
   ```bash
   pqc-setup doctor --json
   # Add --fips on FedRAMP / CMMC / FIPS 140-3 hosts:
   pqc-setup doctor --fips --json
   ```
2. **Directly inside your AI client (Claude Desktop, Claude Code, Codex, Gemini, Cursor):**
   Ask your assistant to call **`pqc_check_health`** — a zero-network, read-only tool that inspects Python, OpenSSL 3.5+ ML-KEM readiness, FIPS 140-3 posture, `PQC_DATA_DIR` writability, and `PQC_ALLOWED_TARGETS` scope without leaking secrets.

---

## 1xx — Environment, Setup & Storage

### `PQC-E101` — Unsupported Python version
- **Cause:** The active Python interpreter is older than Python 3.12.
- **Fix:** Install Python 3.12+ (Python 3.14 recommended) and reinstall with `uv tool install pqc-posture-mcp`.

### `PQC-E102` — Skills SHA-512 manifest mismatch
- **Cause:** One or more bundled skill/documentation files in `pqc_skills_mcp` differ from `content/manifest.sha512.json`.
- **Fix:** Reinstall from a verified signed release (`uv tool install --reinstall pqc-posture-mcp`) or restore the unmodified `SKILLS_CONTENT_DIR`.

### `PQC-E103` — Malformed client configuration file
- **Cause:** `pqc-setup` refused to edit an AI client's JSON or TOML configuration file because it contained a syntax error (safety guard prevents corrupting existing MCP servers).
- **Fix:** Correct the JSON/TOML syntax in the reported path, or run `pqc-setup install --client print` to copy-paste the snippet manually.

### `PQC-E104` — CBOM data directory not writable or unsafe
- **Cause:** `PQC_DATA_DIR` (default `~/.local/share/pqc-posture-mcp`, `/data` in containers) cannot be created, is not writable, is a symlink/junction, or has unsafe group/world-write permissions on Unix.
- **Fix:** Set `PQC_DATA_DIR` to a private, non-symlink directory owned by your user (`chmod 0700` on Unix) and re-run `pqc-setup doctor`.

---

## 2xx — Scope, Authorization & Governance

### `PQC-E201` — Scan not authorized (`not_authorized`)
- **Cause:** A live network probe (`pqc_probe_network` across `tls`, `tls_versions`, `ssh`, `ike`, or `many`) was invoked without `authorized_to_scan=true`.
- **Fix:** Set `authorized_to_scan=true` **only** for infrastructure you own or have written authorization to test.

### `PQC-E202` — Target outside probe allowlist (`not_allowlisted`)
- **Cause:** The target IP is outside the default RFC 1918 / loopback / ULA ranges, or the hostname is not explicitly listed in `PQC_ALLOWED_TARGETS`.
- **Fix:** If you own the target, add its CIDR or exact hostname to `PQC_ALLOWED_TARGETS` (for example `PQC_ALLOWED_TARGETS=203.0.113.10/32,vpn.example.com`) and restart your MCP client.

### `PQC-E203` — Address or request not valid (`invalid_target`)
- **Cause:** The target is malformed, failed DNS resolution, has an out-of-range port, or resolves to a permanently denied range (cloud metadata `169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`, link-local, multicast, or unspecified).
- **Fix:** Supply a bare hostname or IP literal (no scheme/path) resolving to a probeable target you own.

### `PQC-E204` — Insufficient authentication or RBAC scope
- **Cause:** An HTTP MCP request lacked a valid bearer token or the required scope (`pqc:read`, `pqc:write`, or `pqc:ack_backslide`).
- **Fix:** Provision a token with the necessary scope in `MCP_TOKENS_FILE` (or set `PQC_ENABLE_ACK_BACKSLIDE=1` on stdio when a human operator is present).

### `PQC-E205` — Tool arguments exceed safety limit
- **Cause:** Incoming tool arguments exceeded the `MCP_MAX_ARGS` byte cap (default 256 KiB).
- **Fix:** Split large batches or strip extraneous comments/logs before calling the tool.

---

## 3xx — Network & Protocol Probes

### `PQC-E301` — Connection refused (`refused`)
- **Cause:** The target host actively refused TCP connections on the requested port.
- **Fix:** Verify the service is listening on that port (e.g., `443`/`8443` for TLS, `5432` for PostgreSQL STARTTLS, `22` for SSH).

### `PQC-E302` — Timed out or filtered (`timeout_or_filtered`)
- **Cause:** Packets were dropped by a firewall/VLAN ACL, the host is unreachable, or the service did not answer within `timeout_s`.
- **Fix:** Confirm routing/firewall access from the probe host and retry with `timeout_s=15`.

### `PQC-E303` — No TLS 1.3 answer (`no_tls13_groups`)
- **Cause:** No TLS 1.3 key exchange group succeeded — the port may not speak TLS, may require an explicit `sni` hostname, or may offer TLS 1.2 only.
- **Fix:** Retry with `sni` set to the endpoint's FQDN, or run `pqc_probe_network(protocol='tls_versions', ...)` to check if the service is TLS 1.2 only.

### `PQC-E304` — SSH or IKEv2 protocol mismatch
- **Cause:** The target did not return a valid SSH identification string or IKEv2 `IKE_SA_INIT` response.
- **Fix:** Confirm the target port speaks SSH (`22`) or IKEv2 (`UDP 500`/`4500`) without NAT/firewall interference.

---

## 4xx — Cryptography, OpenSSL & FIPS 140-3

### `PQC-E401` — OpenSSL 3.5+ not detected for live ML-KEM TLS handshakes (`pq_unverified`)
- **Cause:** Neither `openssl` 3.5+ on `PATH` nor a Python linked against OpenSSL 3.5+ (`PQC_HANDSHAKE_PYTHON`) was detected on the local host.
- **Grade:** A TLS or SSH probe whose server *advertises* post-quantum key exchange that this host could not complete (OpenSSL < 3.5, or `PQC_SSH_NEGOTIATE` off for SSH) returns grade **`UNVERIFIED`** with `grade_status: "unverified"` and `fail_reason: pq_unverified`. `UNVERIFIED` is ranked and scored like `FAIL` (level 0, never meets a profile) but is reported separately.
- **Impact:** Offline tools (CBOM, config linting, certificate inspection, CNSA 2.0 compliance checks, all Zero-Trust / PQC math solvers, and SSH probes) work 100% normally. Only **live ML-KEM-768/1024 TLS 1.3 handshakes** require OpenSSL 3.5+.
- **Fix:** Install OpenSSL 3.5+ on `PATH`, set `PQC_HANDSHAKE_PYTHON` to a Python 3.15+ / OpenSSL 3.5+ binary, or run the official GHCR container image (`ghcr.io/davejroy/pqc-posture-mcp:v2.0.2`).

### `PQC-E402` — FIPS 140-3 host posture not active
- **Cause:** `PQC_FIPS_STRICT=1` or `pqc-setup doctor --fips` was requested on a host without an active OS/OpenSSL FIPS 140-3 provider.
- **Fix:** Deploy on a FIPS-enabled OS (Ubuntu Pro FIPS 24.04 or RHEL 9 FIPS) using system Python (`uv --python-preference only-system`), or see [docs/FIPS-140-3-INSTALL.md](FIPS-140-3-INSTALL.md).

### `PQC-E403` — Invalid certificate PEM or secret material rejected
- **Cause:** Input PEM did not contain valid public X.509 certificates or contained private key headers.
- **Fix:** Pass public certificate PEM blocks only (`-----BEGIN CERTIFICATE-----`) and always redact private keys, PSKs, and passwords.

---

## 5xx — Parsing, Input Validation & General

### `PQC-E501` — Config not parsed (`config_not_parsed`)
- **Cause:** `pqc_lint_configuration` did not find a recognisable crypto configuration section for the selected `kind`.
- **Fix:** Confirm the `kind` matches the config (`openssl`, `traefik`, `postgres`, `sshd`, `swanctl`, `wireguard`) and paste the complete crypto block with keys redacted.

### `PQC-E502` — Invalid parameter or schema
- **Cause:** One or more tool arguments failed schema or range validation (for example an unknown TLS group name or invalid profile letter).
- **Fix:** Check the tool parameter description and pass valid values.

### `PQC-E599` — Unclassified error (`unknown`)
- **Cause:** An unexpected failure occurred that did not match a specific diagnostic category.
- **Fix:** Capture the raw error message and run `pqc-setup doctor --json` (or `pqc_check_health`) when opening an issue at https://github.com/davejroy/pqc-posture-mcp/issues.

---

*Built and supported by **Tyrvant Technologies LLC** — Veteran-Owned Small Business · Certified Texas VetHUB.*
