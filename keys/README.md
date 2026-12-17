# Release signing public keys

This folder holds **public** keys only. Private keys never enter this repository, CI, or any cloud drive.

| File | Algorithm | Signs | Status |
|------|-----------|-------|--------|
| `pqc-release-mldsa87.pub` | ML-DSA-87 (FIPS 204, CNSA 2.0) | `SHA512SUMS` of each GitHub release, as `SHA512SUMS.mldsa87.sig` | **Not yet published** - placeholder until the maintainer generates the offline key |

## Maintainer: one-time key setup

```sh
scripts/pqc_sign.sh keygen /path/to/offline/volume      # writes release-mldsa87.key (AES-256 encrypted) + .pub
cp /path/to/offline/volume/release-mldsa87.pub keys/pqc-release-mldsa87.pub
sha512sum keys/pqc-release-mldsa87.pub                  # publish this fingerprint in SECURITY.md and the release notes
```

Commit only `keys/pqc-release-mldsa87.pub`. Rotate by adding a new file with a date suffix and noting the
switch-over release in SECURITY.md; keep old public keys so old releases stay verifiable.

## Maintainer: every release

The release workflow creates a **draft** GitHub release (immutable releases cannot take new assets once
published). Attach the ML-DSA-87 signature, then publish:

```sh
scripts/release_sign_publish.sh v2.0.1 /path/to/offline/volume/release-mldsa87.key
```

The script needs `gh`, `cosign` and OpenSSL 3.5+. It refuses to sign unless the Sigstore bundle on
SHA512SUMS was made by this repo's release workflow for that tag.

The PyPI and GHCR jobs wait on the `pypi` and `ghcr` GitHub environments. Give each a required reviewer
once (Settings > Environments), then approve both waiting deployments in the release run only after the
script has published the signed release. A PyPI upload cannot be taken back.

## Users: verify a release

```sh
scripts/pqc_sign.sh verify keys/pqc-release-mldsa87.pub SHA512SUMS SHA512SUMS.mldsa87.sig   # OpenSSL 3.5+
```
