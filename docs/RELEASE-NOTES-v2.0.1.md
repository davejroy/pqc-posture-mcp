# Release Notes — `pqc-posture-mcp` v2.0.1

**Release Date:** 2026-12-16  
**Publisher:** Tyrvant Technologies LLC · David J. Roy, CISSP (`@davejroy`)  
**License:** Apache-2.0

---

## Highlights

- **SonarQube Cloud `A/A/A/A` & `Quality Gate: PASSED` (`0` open issues):** Eliminated super-linear regex backtracking across `remediate.py`, `codescan_structured.py`, `lint.py`, `certs.py`, `http_guard.py`, `secrets.py`, and `content.py`; replaced async sleep polling in `scheduler.py` with `asyncio.Condition`; hardened `deploy/fips/Dockerfile.fips` (`--only-binary :all:`), `.clusterfuzzlite/Dockerfile`, and `deploy/kubernetes/pqc-mcp.yaml`.
- **80% Statement Coverage & Live Codecov Integration:** Added 17 targeted unit tests for `scope.py`, `store.py`, `tls_handshake.py`, `ssh_probe.py`, `integrity.py`, `drift.py`, `cnsa_score.py`, and `exporters.py`, reaching **80% statement coverage** on Linux CI and uploading `coverage.xml` via SHA-pinned `codecov/codecov-action@v5`.
- **OpenSSF Silver (`98%` → `version_tags_signed` Met):** Added Contributor Covenant v2.1 `CODE_OF_CONDUCT.md`, documented cryptographic tag & provenance verification in `SECURITY.md`, and cryptographically signed the `v2.0.1` tag with Ed25519 SSH.

## Upgrade

```bash
uv tool upgrade pqc-posture-mcp
# or
pip install --upgrade pqc-posture-mcp==2.0.1
```

## Integrity & Verification

- **Git Tag:** SSH-signed (`git tag -v v2.0.1`)
- **PyPI:** `pqc-posture-mcp==2.0.1` (OIDC Trusted Publisher + PEP 740 attestation)
- **Container:** `ghcr.io/davejroy/pqc-posture-mcp:v2.0.1` (SLSA v1 provenance + CycloneDX SBOM)
- **Release Assets:** Keyless Sigstore Cosign signatures (`*.bundle`) + `SHA512SUMS` + `.mcpb` bundles
