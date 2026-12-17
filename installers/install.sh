#!/bin/sh
# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
#
# PQC toolkit installer for macOS and Linux.
#
#   curl -fsSL https://github.com/davejroy/pqc-posture-mcp/releases/latest/download/install-all.sh | sh
#
# Prefer to read it first?  Download, open it in a text editor, then run:  sh install-all.sh
#
# What it does, in order (add --dry-run to see this list without changing anything):
#   1. Finds `uv` (a Python tool manager). If missing, downloads the uv installer for a pinned uv version
#      from uv's GitHub release, checks its SHA-512 against the value below, then runs it
#      (skip with --no-uv-install).
#   2. Downloads the program (one wheel file) and SHA512SUMS from this project's GitHub release.
#   3. Verifies the wheel's GitHub build provenance (when gh is authenticated, or fail-closed with
#      --require-attestation) and checks its SHA-512 checksum.
#   4. Installs it with `uv tool install` into its own private folder.
#   5. Runs `pqc-setup install`, which adds it to Claude Desktop and/or Claude Code. It backs up any config
#      file first and leaves your other servers alone.
# It does not need admin rights, does not use sudo, and sends no data anywhere.
#
# Options:  --flavor all|posture|skills   --client auto|desktop|code|codex|gemini|cursor|print
#           --targets a,b,c   --fips   --fips-strict   --require-attestation
#           --dry-run   --uninstall   --no-uv-install   --help

set -eu

FLAVOR="@FLAVOR@"
VERSION="@VERSION@"
REPO="davejroy/pqc-posture-mcp"

# An unstamped copy (run straight from the repo) has no flavor or version baked in.
case "$FLAVOR" in @*) FLAVOR="all" ;; esac
case "$VERSION" in @*) VERSION="${PQC_VERSION:-}" ;; esac
BASE_URL="${PQC_BASE_URL:-https://github.com/$REPO/releases/download/v$VERSION}"
# Pinned uv bootstrap: the version-specific installer from uv's GitHub release, checked by SHA-512.
# That installer in turn checks the SHA-256 of the uv archive it downloads.
UV_BOOTSTRAP_VERSION="0.13.17"
UV_BOOTSTRAP_URL="https://github.com/astral-sh/uv/releases/download/$UV_BOOTSTRAP_VERSION/uv-installer.sh"
UV_BOOTSTRAP_SHA512="e742d26f89455aa53ac50f9dd7ebec614e3ace590f88d77780a6b9fd3e18650cd1608eda49f57a8698c9afe8f543890d78fedcb5492a80d0e450894028e7e668"
CLIENT="auto"; TARGETS=""; FIPS=0; FIPS_STRICT=0; REQUIRE_ATTESTATION=0; DRY=0; UNINSTALL=0; UV_INSTALL=1

say() { printf '%s\n' "$*"; }
die() { printf 'Stopped: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'USAGE'
PQC toolkit installer (macOS and Linux)
  --flavor all|posture|skills                             which tools to install (default: installer flavor)
  --client auto|desktop|code|codex|gemini|cursor|print    which AI client to configure (default auto)
  --targets a,b,c                                         extra addresses you own that may be probed (optional)
  --fips                                                  FIPS 140-3 mode: use system Python/OpenSSL & PQC_FIPS_MODE=1
  --fips-strict                                           strict FIPS 140-3 mode (fail closed on non-FIPS hosts)
  --require-attestation                                   fail closed unless GitHub build provenance is verified via gh
  --dry-run                                               show the steps, change nothing
  --uninstall                                             remove client entries and uninstall the package
  --no-uv-install                                         stop instead of installing uv when it is missing
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    --flavor)      [ $# -ge 2 ] || die "--flavor needs a value"; FLAVOR="$2"; shift 2 ;;
    --client)      [ $# -ge 2 ] || die "--client needs a value"; CLIENT="$2"; shift 2 ;;
    --targets)     [ $# -ge 2 ] || die "--targets needs a value"; TARGETS="$2"; shift 2 ;;
    --fips)        FIPS=1; shift ;;
    --fips-strict) FIPS=1; FIPS_STRICT=1; shift ;;
    --require-attestation) REQUIRE_ATTESTATION=1; shift ;;
    --dry-run)     DRY=1; shift ;;
    --uninstall)   UNINSTALL=1; shift ;;
    --no-uv-install) UV_INSTALL=0; shift ;;
    -h|--help)     usage; exit 0 ;;
    *) die "unknown option: $1 (try --help)" ;;
  esac
done

case "$FLAVOR" in all|posture|skills) ;; *) die "--flavor must be all, posture or skills" ;; esac
case "$CLIENT" in auto|desktop|code|codex|gemini|cursor|print) ;; *) die "--client must be auto, desktop, code, codex, gemini, cursor or print" ;; esac
[ -n "$VERSION" ] || die "no version set. Use the installer from the GitHub release page (or set PQC_VERSION)."
case "$VERSION" in *[!0-9A-Za-z._-]*) die "version has odd characters" ;; esac
case "$BASE_URL" in
  https://*) ;;
  file://*) [ -n "${PQC_BASE_URL:-}" ] || die "downloads must use https" ;;  # local testing only
  *) die "downloads must use https (PQC_BASE_URL=$BASE_URL)" ;;
esac

WHEEL="pqc_posture_mcp-$VERSION-py3-none-any.whl"

run() { if [ "$DRY" = 1 ]; then say "  would run: $*"; else "$@"; fi; }

find_uv() {
  if command -v uv >/dev/null 2>&1; then command -v uv; return 0; fi
  for p in "$HOME/.local/bin/uv" "$HOME/.cargo/bin/uv"; do [ -x "$p" ] && { echo "$p"; return 0; }; done
  return 1
}

sha512_of() {
  if command -v sha512sum >/dev/null 2>&1; then sha512sum "$1" | cut -d' ' -f1
  elif command -v shasum >/dev/null 2>&1; then shasum -a 512 "$1" | cut -d' ' -f1
  elif command -v openssl >/dev/null 2>&1; then openssl dgst -sha512 -r "$1" | cut -d' ' -f1
  else die "no SHA-512 tool found (sha512sum, shasum or openssl)"; fi
}

fetch() { # url dest  (HTTPS only, TLS 1.3, redirects also HTTPS only; file:// only for PQC_BASE_URL tests)
  case "$1" in
    https://*) PROTO='=https' ;;
    file://*) PROTO='=file' ;;
    *) die "refusing non-HTTPS download: $1" ;;
  esac
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --proto "$PROTO" --proto-redir '=https' --tlsv1.3 -o "$2" "$1" || die "download failed: $1"
  elif command -v wget >/dev/null 2>&1; then
    [ "$PROTO" = '=https' ] || die "wget fallback supports https only; install curl"
    wget -q --https-only --secure-protocol=TLSv1_3 -O "$2" "$1" ||
      die "download failed: $1 (a wget without --https-only/TLS 1.3 support cannot be used; install curl)"
  else die "need curl or wget"; fi
}

say "PQC toolkit installer: flavor=$FLAVOR version=$VERSION client=$CLIENT"
[ "$DRY" = 1 ] && say "DRY RUN: nothing will be changed."

UV="$(find_uv || true)"

if [ "$UNINSTALL" = 1 ]; then
  say "Removing the PQC entries from Claude and the installed program."
  if [ -n "$UV" ]; then
    BIN="$("$UV" tool dir --bin 2>/dev/null || echo "$HOME/.local/bin")"
    if [ -x "$BIN/pqc-setup" ]; then run "$BIN/pqc-setup" uninstall --client "$CLIENT"; fi
    run "$UV" tool uninstall pqc-posture-mcp || true
  else
    say "uv is not installed, so there is nothing of ours to remove."
  fi
  say "Done."; exit 0
fi

# 1. uv
if [ -z "$UV" ]; then
  if [ "$UV_INSTALL" = 0 ]; then die "uv is not installed. Install it from https://docs.astral.sh/uv/ and run this again."; fi
  say "Step 1: uv is not installed. Installing uv $UV_BOOTSTRAP_VERSION with its official installer from"
  say "  $UV_BOOTSTRAP_URL (SHA-512 pinned in this script)."
  if [ "$DRY" = 1 ]; then say "  would download, verify the SHA-512 of, and run: $UV_BOOTSTRAP_URL"; UV="uv"
  else
    TMPUV="$(mktemp)"; fetch "$UV_BOOTSTRAP_URL" "$TMPUV"
    [ "$(sha512_of "$TMPUV")" = "$UV_BOOTSTRAP_SHA512" ] || { rm -f "$TMPUV"; die "SHA-512 of the uv installer does not match the pinned value. Nothing was run."; }
    sh "$TMPUV" >/dev/null; rm -f "$TMPUV"
    UV="$(find_uv)" || die "uv installed but was not found. Open a new terminal and run this again."
  fi
else
  say "Step 1: uv found at $UV"
fi

# 2 + 3. download and verify
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT INT TERM
say "Step 2: download $WHEEL and SHA512SUMS from $BASE_URL"
if [ "$DRY" = 1 ]; then
  say "  would verify GitHub build provenance and the SHA-512 of the wheel"
else
  fetch "$BASE_URL/SHA512SUMS" "$TMP/SHA512SUMS"
  fetch "$BASE_URL/$WHEEL" "$TMP/$WHEEL"
  WANT="$(grep " \**$WHEEL\$" "$TMP/SHA512SUMS" | head -n1 | cut -d' ' -f1)"
  [ -n "$WANT" ] || die "SHA512SUMS has no entry for $WHEEL"
  GOT="$(sha512_of "$TMP/$WHEEL")"
  [ "$WANT" = "$GOT" ] || die "SHA-512 does not match for $WHEEL. The download was not installed."
  if command -v gh >/dev/null 2>&1 && { [ -n "${GH_TOKEN:-}" ] || gh auth status >/dev/null 2>&1; }; then
    gh attestation verify "$TMP/$WHEEL" --repo "$REPO" --signer-workflow "$REPO/.github/workflows/release.yml" --source-ref "refs/tags/v$VERSION" ||
      die "GitHub build provenance verification failed for $WHEEL"
    say "Step 3: GitHub build provenance and SHA-512 verified: $(printf '%s' "$GOT" | cut -c1-24)..."
  elif [ "$REQUIRE_ATTESTATION" = 1 ]; then
    die "Authenticated GitHub CLI (gh) is required for --require-attestation. Install https://cli.github.com/, run 'gh auth login' (or set GH_TOKEN), and retry."
  else
    say "Step 3: SHA-512 verified: $(printf '%s' "$GOT" | cut -c1-24)..."
    say "  Note: GitHub CLI (gh) is not installed or authenticated; skipped online SLSA provenance check."
    say "  For fail-closed provenance verification, run 'gh auth login' and re-run with --require-attestation."
  fi
  say "  Trust: SHA512SUMS comes from the same GitHub release as the wheel, so on its own it only proves the"
  say "  download is intact (not corrupted). Proof that this repository's release workflow built the wheel"
  say "  comes from the GitHub/Sigstore build provenance check (gh attestation verify, --require-attestation)."
fi

# 4. install
if [ "$FIPS" = 1 ]; then
  say "Step 4: installing with uv using system Python (FIPS 140-3 mode)"
  run "$UV" tool install --force --python-preference only-system --python ">=3.12" "$TMP/$WHEEL"
else
  say "Step 4: installing with uv (dependencies come from PyPI)"
  run "$UV" tool install --force --python ">=3.12" "$TMP/$WHEEL"
fi

# 5. configure client(s)
if [ "$DRY" = 1 ]; then BIN="<uv tool bin>"; else BIN="$("$UV" tool dir --bin)"; fi
say "Step 5: connecting to your AI client"
set -- install --flavor "$FLAVOR" --client "$CLIENT"
[ -n "$TARGETS" ] && set -- "$@" --targets "$TARGETS"
[ "$FIPS" = 1 ] && set -- "$@" --fips
[ "$FIPS_STRICT" = 1 ] && set -- "$@" --fips-strict
run "$BIN/pqc-setup" "$@"

case ":$PATH:" in *":$BIN:"*) ;; *) [ "$DRY" = 1 ] || say "Tip: $BIN is not on your PATH. Run '$UV tool update-shell' if you want pqc-setup in your terminal." ;; esac
say ""
if [ "$FIPS" = 1 ]; then
  say "Finished (FIPS 140-3 mode). Verify host FIPS posture:  $BIN/pqc-setup doctor --fips"
else
  say "Finished. To check it any time:  $BIN/pqc-setup doctor"
fi
say "Bottom line: restart your AI client, then ask it to read the getting-started doc."
