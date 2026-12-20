#!/usr/bin/env bash
# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
#
# Maintainer step after the release workflow: add the ML-DSA-87 (CNSA 2.0) signature to the DRAFT
# GitHub release, then publish it. The workflow leaves the release as a draft because published
# (immutable) releases cannot take new assets.
#
#   scripts/release_sign_publish.sh TAG KEY [--no-publish]
#
#   TAG   release tag, for example v2.0.1
#   KEY   offline ML-DSA-87 private key (scripts/pqc_sign.sh keygen); never commit or upload it
#
# Steps: download SHA512SUMS (+ its Sigstore bundle) from the draft -> verify the Sigstore bundle was made
# by this repo's release workflow for TAG -> check every listed asset against SHA512SUMS -> sign with
# ML-DSA-87 -> verify with keys/pqc-release-mldsa87.pub -> upload the .sig and .pub -> publish.
# Needs: gh (authenticated), cosign, OpenSSL 3.5+, sha512sum. There is no skip: without the Sigstore check
# a swapped SHA512SUMS on the draft would get your offline signature.
set -euo pipefail

REPO="${PQC_REPO:-davejroy/pqc-posture-mcp}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PUB="$ROOT/keys/pqc-release-mldsa87.pub"
die() { echo "release_sign_publish: $*" >&2; exit 1; }

tag="${1:-}"; key="${2:-}"; publish=1
[[ "${3:-}" == "--no-publish" ]] && publish=0
[[ "$tag" =~ ^v[0-9A-Za-z._-]+$ ]] || die "usage: $0 TAG KEY [--no-publish]  (TAG like v2.0.1)"
[[ -f "$key" ]] || die "private key not found: $key"
[[ -f "$PUB" ]] || die "missing $PUB (see keys/README.md: commit the public key first)"
command -v gh >/dev/null || die "gh (GitHub CLI) is required"
command -v cosign >/dev/null || die "cosign is required to verify the release workflow's Sigstore bundle before signing"

draft="$(gh release view "$tag" --repo "$REPO" --json isDraft --jq .isDraft)" || die "release $tag not found"
[[ "$draft" == "true" ]] || die "release $tag is already published (immutable); cannot attach a signature"

work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
gh release download "$tag" --repo "$REPO" --dir "$work" --pattern 'SHA512SUMS' --pattern 'SHA512SUMS.sigstore.json'

cosign verify-blob "$work/SHA512SUMS" --bundle "$work/SHA512SUMS.sigstore.json" \
  --certificate-identity "https://github.com/$REPO/.github/workflows/release.yml@refs/tags/$tag" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  || die "Sigstore bundle for SHA512SUMS did not verify; not signing"

# Check every asset listed in SHA512SUMS before putting a signature over it.
gh release download "$tag" --repo "$REPO" --dir "$work" --skip-existing
( cd "$work" && sha512sum -c --quiet SHA512SUMS ) || die "an asset does not match SHA512SUMS; not signing"

"$ROOT/scripts/pqc_sign.sh" sign "$key" "$work/SHA512SUMS"
"$ROOT/scripts/pqc_sign.sh" verify "$PUB" "$work/SHA512SUMS" "$work/SHA512SUMS.mldsa87.sig"
cp "$PUB" "$work/pqc-release-mldsa87.pub"

gh release upload "$tag" --repo "$REPO" "$work/SHA512SUMS.mldsa87.sig" "$work/pqc-release-mldsa87.pub"
if [[ "$publish" == 1 ]]; then
  gh release edit "$tag" --repo "$REPO" --draft=false
  echo "published $tag with SHA512SUMS.mldsa87.sig"
  echo "next: approve the waiting pypi and ghcr deployments of the release run for $tag (Actions tab)"
else
  echo "uploaded SHA512SUMS.mldsa87.sig to draft $tag (not published: --no-publish)"
fi
