---
name: tyrvant-oss-release-trust
description: >-
  Repository-level Day-0 OpenSSF Scorecard (>= 8.0/10), SLSA/Cosign release hardening,
  zizmor/gitleaks/Trivy/Semgrep/ClusterFuzzLite verification, enterprise error-code diagnostics,
  and multi-registry release runbook for pqc-posture-mcp. Use when hardening CI workflows,
  preparing a release, auditing supply-chain security, or onboarding new MCP tools.
---

# Tyrvant Open-Source Release & Trust Runbook (`pqc-posture-mcp`)

## 1. Pre-Release Security & OpenSSF Scorecard Verification
Before opening a release PR or tagging `vX.Y.Z`:
1. **Privacy & Hygiene Gate:** Run `uv run --extra test pytest tests/test_privacy_hygiene.py -q` (blocks private keys, live tokens, personal emails, unapproved claims, and leaked CGNAT/private network docs).
2. **Full Test Suite & Snapshots:** Run `uv run --extra test pytest -q` and `uv run python scripts/build_plugin.py --check`.
3. **Supply-Chain Pinning Check:** Verify every Action uses a 40-char commit SHA, every Docker `FROM` uses `@sha256:`, and every `requirements/*.txt` tool file uses `--require-hashes`.
4. **CI Defense-in-Depth Gates:** Confirm ALL PR checks pass green:
   - OS matrix (`ubuntu-latest`, `windows-latest`, `macos-latest`) + live ML-KEM (`OpenSSL 3.5+`)
   - `trivy` (digest-pinned SCA/misconfig/secret)
   - `semgrep` (hash-pinned SAST)
   - `zizmor` (hash-pinned GitHub Actions security audit)
   - `gitleaks` (digest-pinned secret scanner)
   - `CodeQL` & `ClusterFuzzLite` (Atheris fuzzing)

## 2. Enterprise Error Codes & Diagnostics Contract
- Every diagnostic warning or failure must map to a stable `PQC-E100`–`PQC-E599` code in `src/pqc_mcp_common/errors.py` and be documented in `docs/ERROR-CODES.md`.
- Keep `pqc-setup doctor --json` and the read-only `pqc_health_check` MCP tool secret-free and non-destructive.

## 3. Release & Multi-Registry Checklist
1. Always update `CHANGELOG.md` (documenting notable changes and PR `#N` links) on every feature, security, or release PR, bump version across all 10 version locations + `uv lock`, and write `docs/RELEASE-NOTES-vX.Y.Z.md`.
2. Merge PR into protected `main`, tag `vX.Y.Z`, and push the tag.
3. Verify `release.yml` finishes 100% green: Immutable GitHub Release, Sigstore Cosign `.sig`/`.pem`/`.sigstore.json`, SLSA build & CycloneDX 1.6 SBOM attestations, PyPI Trusted Publishing, and GHCR image.
4. Update Official MCP Registry (`mcp-publisher publish server.json`), Hugging Face Docker Space (`sdk: docker` on `python:3.12-slim`), and re-run `scorecard.yml` to verify live Scorecard metrics.
