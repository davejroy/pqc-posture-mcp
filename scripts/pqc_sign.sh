#!/usr/bin/env bash
# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
#
# CNSA 2.0 release signature: ML-DSA-87 (FIPS 204) over the SHA-512 checksum file.
# NSA's CNSA 2.0 FAQ approves validated ML-DSA for software signing; LMS (SP 800-208) is NSA's
# first choice but needs hardware-backed state tracking, so ML-DSA-87 is the practical step now.
#
# Needs OpenSSL 3.5 or newer. Keep the private key offline (hardware token or an encrypted volume),
# never in CI, a repo, a chat or a cloud drive.
#
#   scripts/pqc_sign.sh keygen  DIR                 # DIR/release-mldsa87.key (AES-256 encrypted) + .pub
#   scripts/pqc_sign.sh sign    KEY  SHA512SUMS      # writes SHA512SUMS.mldsa87.sig
#   scripts/pqc_sign.sh verify  PUB  SHA512SUMS [SIG]
#
# OPENSSL=/path/to/openssl overrides the binary. The passphrase is read by OpenSSL from the terminal;
# this script never takes it as an argument, so it stays out of shell history and process lists.
set -euo pipefail

OPENSSL="${OPENSSL:-openssl}"
die() { echo "pqc_sign: $*" >&2; exit 1; }

need_35() {
  local v
  v="$("$OPENSSL" version | awk '{print $2}')"
  case "$v" in
    3.[5-9]*|3.[1-9][0-9]*|[4-9].*) ;;
    *) die "OpenSSL $v has no ML-DSA; need 3.5 or newer (set OPENSSL=...)";;
  esac
}

cmd="${1:-}"; shift || true
need_35
case "$cmd" in
  keygen)
    dir="${1:?usage: keygen DIR}"
    umask 077
    mkdir -p "$dir"
    [[ -e "$dir/release-mldsa87.key" ]] && die "$dir/release-mldsa87.key exists; refusing to overwrite"
    "$OPENSSL" genpkey -algorithm ML-DSA-87 -aes-256-cbc -out "$dir/release-mldsa87.key"
    "$OPENSSL" pkey -in "$dir/release-mldsa87.key" -pubout -out "$dir/release-mldsa87.pub"
    echo "public key: $dir/release-mldsa87.pub  sha512: $(sha512sum "$dir/release-mldsa87.pub" | cut -d' ' -f1)"
    ;;
  sign)
    key="${1:?usage: sign KEY SHA512SUMS}"; sums="${2:?usage: sign KEY SHA512SUMS}"
    grep -Eqv '^[0-9a-f]{128}  ' "$sums" && die "$sums has a line that is not a sha512sum line"
    "$OPENSSL" pkeyutl -sign -rawin -inkey "$key" -in "$sums" -out "$sums.mldsa87.sig"
    echo "wrote $sums.mldsa87.sig"
    ;;
  verify)
    pub="${1:?usage: verify PUB SHA512SUMS [SIG]}"; sums="${2:?usage: verify PUB SHA512SUMS [SIG]}"
    sig="${3:-$sums.mldsa87.sig}"
    keytext="$("$OPENSSL" pkey -pubin -in "$pub" -noout -text 2>/dev/null)" || die "$pub is not a readable public key"
    [[ "$keytext" == *"ML-DSA-87"* ]] || die "$pub is not an ML-DSA-87 public key"
    "$OPENSSL" pkeyutl -verify -rawin -pubin -inkey "$pub" -in "$sums" -sigfile "$sig"
    ( cd "$(dirname "$sums")" && sha512sum -c --quiet "$(basename "$sums")" )
    echo "ML-DSA-87 signature and every SHA-512 checksum verified"
    ;;
  *) die "usage: keygen DIR | sign KEY SHA512SUMS | verify PUB SHA512SUMS [SIG]";;
esac
