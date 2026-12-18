# Release Notes: `pqc-posture-mcp` v2.0.2

**Release Date:** 2026-12-18  
**Publisher:** Tyrvant Technologies LLC · David J. Roy, CISSP (`@davejroy`)  
**License:** Apache-2.0

---

This is a patch release. It fixes two grading bugs found by running the tool against a synthetic network with known answers, two follow-up bugs found in review, and one flaky test. No tool names or arguments changed.

## Fixes

- **sshd lint, Profile T ([#47](https://github.com/davejroy/pqc-posture-mcp/pull/47)):** An `sshd_config` that left only classical key exchange used to pass Profile T. It now fails with `SSH-07`. `KexAlgorithms` modifiers (`+`, `-`, `^`) are resolved against the OpenSSH 10.x default list, and an empty result is graded `FAIL`.
- **Secret scan ([#48](https://github.com/davejroy/pqc-posture-mcp/pull/48)):** The stock Ubuntu `openssl.cnf` no longer raises a false secret hit. OpenSSL references are skipped only when the reference is the whole value, so real secrets are still caught.
- **Review follow-ups ([#57](https://github.com/davejroy/pqc-posture-mcp/pull/57)):** A `KexAlgorithms` wildcard used with `+` or `^` now fails, because sshd rejects that line. A `pass:` value with a backslash is no longer skipped as short, so an escaped passphrase is flagged.
- **README ratings ([#54](https://github.com/davejroy/pqc-posture-mcp/pull/54)):** Ratings rows refreshed from the Dec 18 re-score.
- **Test reliability ([#55](https://github.com/davejroy/pqc-posture-mcp/pull/55)):** The TLS test servers no longer race for a port.

## Upgrade

```bash
uv tool upgrade pqc-posture-mcp
# or
pip install --upgrade pqc-posture-mcp==2.0.2
```

## Integrity & Verification

- **Git Tag:** SSH-signed (Ed25519); verify with an allowed-signers file as shown in [`SECURITY.md`](../SECURITY.md#verifying-signed-tags-releases--provenance)
- **PyPI:** `pqc-posture-mcp==2.0.2` (OIDC Trusted Publisher + PEP 740 attestation)
- **Container:** `ghcr.io/davejroy/pqc-posture-mcp:v2.0.2` (GitHub build-provenance attestation; no Cosign signature on the image)
- **Release Assets:** Keyless Sigstore Cosign signatures (`*.sig`, `*.pem`, `*.sigstore.json`, e.g. `SHA512SUMS.sigstore.json`) + `SHA512SUMS` + `.mcpb` bundles
