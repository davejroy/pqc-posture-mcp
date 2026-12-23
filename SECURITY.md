# Security policy

## Responsible & Authorized Use (Legal Disclaimer)

- **Official, Sanctioned & Authorized Use Only:** `pqc-posture-mcp` and `pqc-scan` are defensive security, cryptographic-inventory, and compliance-readiness tools intended strictly for systems, networks, repositories, and infrastructure that **you own** or for which you hold **explicit, prior written authorization** from the legal owner. Live probe tools enforce `authorized_to_scan=true` and default to private RFC 1918 / loopback ranges.
- **Prohibited Uses:** This software is **not** intended for—and must **not** be used for—unauthorized network scanning, reconnaissance, exploitation, denial-of-service, credential harvesting, bypassing security controls, or any unlawful or malicious activity.
- **Compliance with Law:** Users are solely responsible for ensuring their use of this software complies with all applicable **federal, state, local, and international laws and regulations** (including, without limitation, the Computer Fraud and Abuse Act (CFAA), 18 U.S.C. § 1030, and equivalent statutes) as well as organizational security policies.
- **No Warranty & Limitation of Liability (Apache-2.0 Sections 7–8):** This software is provided **"AS IS"**, without warranty of any kind. **Tyrvant Technologies LLC**, David J. Roy, and contributors assume **no legal liability or responsibility** for any misuse, unauthorized scanning, misconfiguration, data loss, service disruption, or damages resulting from the use or misuse of this software.
- Only probe systems you own or are authorized in writing to test. Probe tools require `authorized_to_scan=true`.
- The probe server refuses public IP literals until an operator allowlists the CIDR. Hostnames must be listed exactly in `PQC_ALLOWED_TARGETS` (`localhost` is the only built-in name). An allowlisted hostname may resolve to a public address (that is how you name hosts you own outside the default private CIDRs). Every A/AAAA is still checked against the deny list; the probe then pins one address (preferring one in an allowlisted CIDR) so a later DNS answer cannot switch the target. Keep the hostname list tight. Metadata and link-local addresses are always denied, including IPv4-mapped, NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4, IPv4-compatible, IPv4-translated (`::ffff:0:a.b.c.d`), decimal, octal and hex forms. NAT64 and `::a.b.c.d` literals are probed over IPv4 after identity collapse; on an IPv6-only network that may differ from probing the original family.
- HTTP bearer tokens belong in the `Authorization` header. Query-string tokens (`access_token`, `token`, `api_key`, `apikey`, `id_token`, `key`, …) are rejected and stripped from access logs. Auth-failure throttling keys on a hash of the presented token plus a higher per-peer cap so rotating tokens cannot spray past the limit. Set `MCP_FORWARDED_ALLOW_IPS` if uvicorn should trust `X-Forwarded-For` from Traefik. `MCP_TOKENS_FAIL_CLOSED=1` (default) treats a missing tokens file as empty, so deleting it revokes every token. Put hashes in `MCP_TOKEN_DENYLIST_FILE` to revoke without rewriting the allow list.
- Never paste private keys, PSKs, passwords or tokens into an AI chat or into `pqc_lint_configuration`. Redact first. If you did paste one, rotate it. Optional result signing uses `PQC_RESULT_SIGNING_KEY` (PEM path); no key is bundled. If that variable is set, a missing, unreadable or non-Ed25519 key refuses to start. Ed25519 is classical, not post-quantum. Unkeyed SHA-512 on a result is not tamper evidence.
- PQ TLS grades need Python 3.15+ (`ssl.SSLContext.set_groups`) or the OpenSSL 3.5 CLI (`openssl s_client -groups`, one group per probe). Without that tooling, PQ groups are `untestable` rather than a confident classical-only grade. Classical TLS 1.3 groups (including P-256 / `prime256v1`) use OpenSSL 3.0+ s_client when `set_groups` is missing. The Docker image ships the CLI. s_client must exit 0 with a post-Finished `Verify return code` line, a non-null negotiated group, and a real handshake size. SSH negotiation is off unless `PQC_SSH_NEGOTIATE=1`; completion is the client's NEWKEYS on a unix-socket relay (Linux `SO_PEERCRED`), not ssh stderr. Off Linux, SSH probes stay `advertised_unverified`. `PQC_SSH_NEGOTIATE_TIMEOUT` (default 5s) caps the child.
- Acknowledging a PQ grade drop (`pqc_acknowledge_backslide`) requires the human-only `pqc:ack_backslide` scope. It is not granted to default `pqc:write` tokens. Over stdio the tool is hidden unless `PQC_ENABLE_ACK_BACKSLIDE=1`; that flag is off by default and means the stdio operator is asserting a human is present at this session — any local stdio client can then call ack. HTTP still needs `pqc:ack_backslide` on the token; the env flag does not grant HTTP ack. The actor is the token `client_id` (HTTP) or `local-stdio`, never a caller parameter or `$USER`. Acks are an audit trail: they do not suppress flags, clear high-water, or expire. They are never dropped (the log refuses new acks rather than evicting; each ack has a unique id; merging groups unions by id). An ack whose location matches more than one high-water group is refused. They appear in `pqc_read_cbom` (`action=list` and `action=export`). The tool cannot create or raise a high-water mark. Removing a CBOM row does not erase high-water history. A `pqc:write` token cannot overwrite a probe-sourced asset with a manual row claiming a better grade. Two processes sharing `PQC_DATA_DIR` serialize writes with an advisory flock on a sidecar lock file (Linux/Unix, 10s timeout, fail closed). Shared reader locks are not FIFO and can delay a writer. Windows has no cross-process lock — only the in-process thread lock. There is no persistent read cache: every locked section re-reads the file. Every path component of the data directory is opened with a traversal-only dirfd (`O_PATH|O_NOFOLLOW` on Linux, `O_RDONLY|O_NOFOLLOW` elsewhere) and re-checked on every lock; non-root (attacker-controllable) symlinks are refused; root-owned components such as `/var/run` or `/tmp` may be followed; a parent-directory symlink swap after startup is not followed. A group- or world-writable data dir is chmod `0700` when owned (`mode & 0022` only; 0755/0750 stay). Lock, store and temp files are opened with `O_NOFOLLOW` and `O_NONBLOCK` and must be regular files owned by this uid. Legacy stored locations that fail strict parse are kept on read (`identity_unparsed`) and still grouped. Target-supplied strings are fence-neutralized in linear time (one fold, then a 21-state NFA: letters advance, non-letters skip, each of 0/1/3/4/5/7 and `$ @ ! |` may be skipped or read as o/i/e/a/s/t/s/a/i/i); leftover non-ASCII letters are deleted; full-phrase lookalikes are replaced with `(x-escaped-untrusted-marker)` (idempotent), while `[untrusted]` and `(Untrusted publisher)` are not. Raw untrusted input is truncated at 8192 characters before sanitizing; the truncation marker stays fully visible. SSH KEX grade/CBOM use the full parsed name-list; displayed names are deduped and capped at 24, with `{total, distinct, truncated}` including unrecognized names and `grade` first. `pqc_write_cbom` (`action=add_asset`) always validates location (override or not); address and host must agree; an IP override always wins when location has no IP (free-text labels and URLs stay overridable); a dotted FQDN in location must match a hostname override; an IP in location must match an IP override; add does not resolve DNS. Location identity is the single embedded IP when one is present (surrounding words are a display label); hostname identity is used only when no IP is present. Probe-confirmed certificate downgrades (weaker leaf key or signature on the ordered cert-strength table, or an unparseable cert after a known one) and a classical key-exchange fallback on a PQ-only high-water are flagged as backslides even when the grade letter is unchanged; they are recorded in the probe history (`pqc_read_cbom` `action=history`) and the CBOM.

## Supported versions and security updates

| Version | Security fixes |
|---|---|
| 2.1.x (latest release) | Yes |
| Older than 2.1.0 | No. Upgrade to the latest release. |

- **How fixes ship:** security fixes are made on `main` and ship in the next release. There are no maintenance branches, so fixes are not backported to older versions. 2.0.2, for example, was never published on its own; its fixes shipped in 2.1.0.
- **When a version stops getting security updates:** today, a version stops getting security fixes when a newer release is published.
- **What support covers:** the code in `src/` and the release assets built from it (the PyPI wheel and sdist, the GHCR image, and the files on the GitHub release), on Python 3.12, 3.13 and 3.14 on Linux, macOS and Windows (the CI test matrix). Some probe features are narrower; for example, completed SSH key-exchange checks need Linux (see the notes above). Support means fixes in a new release and the response targets below. The software is provided under Apache-2.0 with no warranty.
- TODO (maintainer): decide the support window, for example whether the previous minor line keeps getting security fixes for a set time after a new minor or major release, and replace the "today" line above with it.

## Reporting a vulnerability & Response Process

Please use GitHub's private vulnerability reporting on this repository (Security tab, "Report a vulnerability") or email **info@tyrvant.com** directly. Do not open a public issue for a security bug.

Include the version or commit, steps to reproduce, and impact. Our vulnerability response process:
1. **Acknowledgement:** Within **72 hours** of receiving a report.
2. **Triage & Remediation:** Confirmed vulnerabilities receive a root-cause fix, regression test, and coordinated patch release (targeting **14 days** for High/Critical issues, **30 days** for Medium).
3. **Coordinated Disclosure & Credit:** Advisories are published via GitHub Security Advisories upon patch release, and reporters are credited by name/handle unless anonymity is requested.

## Scope

In scope: the code in `src/`, the scripts, the container image definition and the example deployment files.

Out of scope: the accuracy of third-party standards or product facts (open a normal issue with a source), and deployments that ignore the guidance in `DEPLOY.md`.

## Dependency and static analysis policy

The thresholds for dependency (SCA) and static analysis (SAST) findings, what blocks a pull request or a release, and how findings that do not affect the project are recorded, are in [docs/SECURITY-TESTING.md](docs/SECURITY-TESTING.md#policy-dependency-and-static-analysis-findings). The latest dated security review is [docs/SECURITY-REVIEW-2026-12.md](docs/SECURITY-REVIEW-2026-12.md).

## Project secrets and credentials

This policy covers the secrets and credentials the project itself uses to build, sign and publish. Operators' own server tokens are covered in [`secrets/README.md`](secrets/README.md) and the notes above.

What exists today:

- **CI:** the workflows use no stored repository secrets. The only token is the per-run `GITHUB_TOKEN`. Every workflow sets `permissions: contents: read` at the top, each job asks only for the extra permissions it needs, and checkout steps set `persist-credentials: false`.
- **PyPI:** publishing uses PyPI trusted publishing (OpenID Connect from the `pypi` job in `release.yml`). No PyPI token is stored anywhere.
- **GHCR:** the image is pushed with the run's `GITHUB_TOKEN` (`packages: write`, in the `docker` job only).
- **Sigstore Cosign and GitHub attestations:** keyless, using the run's OpenID Connect identity. No signing key is stored.
- **Codecov:** uploads are tokenless.
- **Release-signing keys:** the Ed25519 key that signs release tags and the offline ML-DSA-87 key (planned, see `keys/README.md`) are held by the Lead Maintainer. Private keys never enter this repository or CI. Only public keys are committed, in `keys/` and in this file.

Storing:

- Secrets never go in the repository, in issues or pull requests, or in an AI chat. `.gitignore` excludes `.env` files, `secrets/*`, key and certificate files and token files.
- Every pull request and push to `main` runs Gitleaks over the full git history and the Trivy secret scanner, and `tests/test_privacy_hygiene.py` fails the build on live token patterns and unexpected private-key headers.
- The Lead Maintainer keeps project secrets in a secrets manager outside the repository.

Accessing:

- Only the Lead Maintainer has access to project secrets and signing keys. The designated successors reach them only through the break-glass procedure in [GOVERNANCE.md](GOVERNANCE.md), section 4.
- Workflows get credentials only from GitHub at run time. The jobs that publish to PyPI and GHCR run in the `pypi` and `ghcr` deployment environments.

Rotating:

- A secret or key that is exposed, or may have been, is revoked and replaced at once, and the change is noted in the release notes when users must act. A leaked server bearer token is revoked by adding its hash to `MCP_TOKEN_DENYLIST_FILE`.
- A signing key is rotated by publishing the new public key, naming the first release it signs, and keeping the old public key so older releases stay verifiable (`keys/README.md`).
- TODO (maintainer): decide whether long-lived keys (the tag-signing key and the ML-DSA-87 release key) have a scheduled rotation interval, and write it here.


## Verifying Signed Tags, Releases & Provenance

What is signed or attested today (exactly what `.github/workflows/release.yml` produces):

| Artifact | Protection |
|---|---|
| Git tags `v2.0.1` and later | SSH-signed (Ed25519) by the maintainer. Earlier tags are unsigned. GitHub may show the tag as "Unverified" until the signing key/email is registered on the maintainer's account; verify locally with the allowed-signers file below. |
| PyPI wheel / sdist and `SHA512SUMS` | GitHub build-provenance (SLSA v1) and CycloneDX SBOM attestations; Sigstore Cosign keyless signatures (`*.sig`, `*.pem`, `*.sigstore.json`). |
| GHCR image `ghcr.io/davejroy/pqc-posture-mcp:v2.1.0` | GitHub build-provenance attestation, plus a Sigstore Cosign keyless signature and CycloneDX SBOM attestation on the image digest (from v2.1.0). |
| `SHA512SUMS.mldsa87.sig` | Planned: an ML-DSA-87 signature made offline by the maintainer with `scripts/release_sign_publish.sh` before the draft release is published. No release carries it yet; v2.1.0 shipped without it because the offline key had not been made. This row will name the first release that has it. Verify with `keys/pqc-release-mldsa87.pub`, see [`keys/README.md`](keys/README.md). |

```bash
# 1. Verify an SSH-signed release tag (v2.0.1+) against an allowed-signers file
cat > allowed_signers <<'SIGNERS'
info@tyrvant.com namespaces="git" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ39aIfCjT3vr4eN8QOmmk2OucIycZD9f0VnxFOT4Ula
SIGNERS
git -c gpg.format=ssh -c gpg.ssh.allowedSignersFile=allowed_signers tag -v v2.1.0

# 2. Verify GitHub SLSA build provenance and SBOM attestation (Python package)
gh attestation verify dist/pqc_posture_mcp-2.1.0-py3-none-any.whl --owner davejroy

# 3. Verify the Sigstore Cosign keyless signature on SHA512SUMS
cosign verify-blob --bundle SHA512SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/davejroy/pqc-posture-mcp/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  SHA512SUMS

# 4. Verify the container image's build provenance
gh attestation verify oci://ghcr.io/davejroy/pqc-posture-mcp:v2.1.0 --owner davejroy

# 5. Verify repository file manifest integrity (SHA-512)
python scripts/make_manifest.py --check .
```

The maintainer's SSH signing key (also listed on the maintainer's GitHub profile under *SSH signing keys*):

```text
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ39aIfCjT3vr4eN8QOmmk2OucIycZD9f0VnxFOT4Ula
```

Fingerprint: `SHA256:XfAqb8iw0GidIfgCGztkum0VycwMflnXgzVj4kYtXH0`. A good result reads
`Good "git" signature for info@tyrvant.com with ED25519 key SHA256:XfAqb8iw0GidIfgCGztkum0VycwMflnXgzVj4kYtXH0`.
