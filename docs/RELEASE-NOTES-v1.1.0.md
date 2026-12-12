# `pqc-posture-mcp` `v1.1.0` — Enterprise Error Codes, Self-Diagnostics & Layered CI Security

Built and open-sourced (Apache-2.0) by **David J. Roy, CISSP (`daveroythecyberguy`)** at **[Tyrvant Technologies LLC](https://tyrvant.com)** *(Veteran-Owned Small Business · Certified Texas VetHUB)*.

## What's New in `v1.1.0`

### Enterprise Error Reporting & Self-Diagnostics
- **Standardized Error Code Catalog (`PQC-E100`–`PQC-E599`):** Added [`src/pqc_mcp_common/errors.py`](../src/pqc_mcp_common/errors.py) and [`docs/ERROR-CODES.md`](ERROR-CODES.md) covering environment/storage (`1xx`), scope/auth/governance (`2xx`), network/protocol probes (`3xx`), cryptography/OpenSSL/FIPS (`4xx`), and input/parsing (`5xx`) — wired directly into `gap.classify_fail`, `gap.build_gap`, and `gap_summary.fail_breakdown`.
- **Upgraded `pqc-setup doctor --json`:** Emits a secret-free JSON support bundle (and readable CLI summary) including non-fatal `WARN [PQC-E401]` detection when OpenSSL 3.5+ live ML-KEM TLS handshakes are unavailable locally, CBOM data directory writability (`PQC-E104`), `PQC_ALLOWED_TARGETS` allowlist validation (`PQC-E202`), SHA-512 skills manifest integrity (`PQC-E102`), and `--fips` validation (`PQC-E402`).
- **In-Chat Read-Only Diagnostic Tool (`pqc_health_check`):** Zero-network MCP tool available in both `pqc-posture-mcp` (32 tools) and `pqc-all-mcp` (47 tools) so AI clients can immediately troubleshoot OpenSSL 3.5+, FIPS 140-3, CBOM storage, and allowlist status inside chat without exposing secrets.

### Defense-in-Depth CI & Repository Security
- **Hash-Pinned `zizmor` (`1.33.1`):** Automated GitHub Actions security auditor in `oss-security-scan.yml` uploading SARIF to GitHub Security (caught and fixed `persist-credentials: false` on `facts-freshness.yml`).
- **Digest-Pinned `Gitleaks` (`v8.30.1@sha256:...`):** Automated secret and credential leak detection across git history with SARIF upload and minimal `.gitleaks.toml` allowlist for synthetic redaction unit tests.
- **Deterministic Repo Privacy & Hygiene Gate (`tests/test_privacy_hygiene.py`):** Runs on every PR across Ubuntu, Windows, and macOS to block private keys, live API tokens, unapproved emails, unverified business designations, and non-documentation CGNAT IPs.
- **Repository-Scoped `.agents/` Standards:** Checked-in static security, privacy, and OpenSSF Scorecard trust runbook so any contributor or AI coding agent working in the repository inherits the same Day-0 security bar.

---
**Provided to you from daveroythecyberguy at Tyrvant Technologies LLC | [tyrvant.com](https://tyrvant.com) | [info@tyrvant.com](mailto:info@tyrvant.com) | [daveroythecyberguy.com](https://daveroythecyberguy.com)**
