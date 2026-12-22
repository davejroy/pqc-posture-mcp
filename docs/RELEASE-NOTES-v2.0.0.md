# Release Notes — `pqc-posture-mcp` v2.0.0

**Release Date:** 2026-12-15  
**Publisher:** Tyrvant Technologies LLC · David J. Roy, CISSP (`@davejroy`)  
**License:** Apache-2.0 (see `NOTICE` for Tyrvant Technologies LLC trademark reservation)

---

## Highlights

1. **Unified `pqc_<verb>_<noun>` MCP Tool Surface (`v2.0.0`):**
   - **`pqc-posture-mcp`:** Consolidated into **15** high-signal, consistently named tools (`pqc_probe_network`, `pqc_inspect_certificates`, `pqc_audit_codebase`, `pqc_lint_configuration`, `pqc_score_readiness`, `pqc_analyze_sbom`, `pqc_generate_remediation`, `pqc_read_cbom`, `pqc_write_cbom`, `pqc_verify_compliance`, `pqc_generate_report`, `pqc_verify_zero_trust`, `pqc_plan_migration`, `pqc_watch_drift`, `pqc_check_health`).
   - **`pqc-skills-mcp`:** Consolidated into **4** core `pqc_skills_*` tools (`pqc_skills_list`, `pqc_skills_read`, `pqc_skills_search`, `pqc_skills_render_template`).
   - **`pqc-remote-mcp`:** **14** strictly read-only, zero-network Streamable HTTP tools (self-hostable; a Tyrvant-hosted endpoint is planned).
   - **100% Parameter Schema Coverage:** Every parameter carries explicit `Field(description=...)`, input caps, and `readOnlyHint`/`idempotentHint`/`destructiveHint` annotations.
2. **Real-World Multi-Host Fleet SBOM Engine:**
   - Added `--sbom-dir <DIR>` to `pqc-scan` to aggregate an entire fleet of CycloneDX/SPDX `.json` and `.json.gz` SBOMs into one CNSA 2.0 scorecard, HTML report, SARIF 2.1.0, OSCAL 1.1.2, or CycloneDX 1.6 CBOM.
   - Added Debian/RPM numeric epoch stripping (`^\d+:`), bounded 25 MB CLI / 50 MB gzip streaming reads, PURL-aware ecosystem guards (preventing Rust/Go/Node wrapper false positives), and `(library, version)` deduplication.
3. **OpenSSF Silver Governance & Official MCP Registry Remote Discovery:**
   - Published `GOVERNANCE.md`, `ROADMAP.md`, explicit `SECURITY.md` response SLAs, and `CONTRIBUTING.md` coding/test policies.
   - Added `remotes` Streamable HTTP metadata to `server.json`.

## Upgrade Guide (`v1.x` -> `v2.0.0`)

```bash
uv tool upgrade pqc-posture-mcp
# or
pip install --upgrade pqc-posture-mcp==2.0.0
```

See [`CHANGELOG.md`](../CHANGELOG.md) for the complete `v1.x -> v2.0.0` tool name mapping table.

## Integrity & Provenance

- **PyPI:** `pqc-posture-mcp==2.0.0` (OIDC Trusted Publisher + PEP 740 attestation)
- **Container:** `ghcr.io/davejroy/pqc-posture-mcp:v2.0.0` (GitHub build-provenance attestation; the image itself is not Cosign-signed)
- **Repository Manifest:** Verified via `python scripts/make_manifest.py --check .` against `MANIFEST.sha512`
