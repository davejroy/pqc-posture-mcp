# Release Notes: `pqc-posture-mcp` v2.1.0

**Release Date:** 2026-12-22  
**Publisher:** Tyrvant Technologies LLC · David J. Roy, CISSP (`@davejroy`)  
**License:** Apache-2.0

---

This release closes the findings from the v2.0.1 security and supply-chain review, and it carries the 2.0.2 fixes, which were never published on their own. Tool names and arguments are unchanged. Some defaults are stricter, so read **Upgrade notes** before you roll it out.

## Upgrade notes

- **Probe ports:** probes now go only to a default list of ports (22, 443, 465, 500, 587, 636, 853, 993, 995, 4500, 5432, 6443, 8006, 8443). Set `PQC_ALLOWED_PORTS` to change it, or `PQC_ALLOWED_PORTS='*'` for the old behaviour. Each process also has a probe budget (`PQC_PROBE_MAX_TARGETS`, `PQC_PROBE_MAX_CALLS`).
- **SSH grades:** with `PQC_SSH_NEGOTIATE` off, an SSH server that only advertises a PQ key exchange now returns `FAIL` with `grade_status: "unverified"`, not a PQ grade. Set `PQC_SSH_NEGOTIATE=1` on a host with an ssh client to get verified grades. The container image sets it by default.
- **HTTP servers:** a non-loopback bind with no `MCP_ALLOWED_HOSTS` now refuses to start. A plain `docker run` needs `MCP_ALLOWED_HOSTS`, or `MCP_ALLOW_ANY_HOST=1` to opt out. The shipped `compose.yaml` and Kubernetes manifest already set it.
- **Audit log:** the log is verified on start, and a broken chain stops the server by default. Set `MCP_AUDIT_ON_BROKEN_CHAIN=rotate` to start a new linked segment instead. Remote and pqc-all servers that already log to `MCP_AUDIT_FILE` will likely need this once.
- **Empty scans:** a scan with no evidence now scores `N/A`, not `A+`, and a partial or empty scan fails a `--fail-on` gate unless you pass `--allow-incomplete`.

- **Grades:** pure ML-KEM-768 now grades `P768` (it was reported as hybrid `H768`) and pure ML-KEM-512 grades `P512` (it was reported as classical `C`). Scale: `S > H1024 > H768 > P768 > HX > P512 > CPSK > C > FAIL / UNVERIFIED`. Update any gate or dashboard that matches on grade names.

## Security fixes

- **Remote server and auth ([#40](https://github.com/davejroy/pqc-posture-mcp/pull/40)):** Fixed a ReDoS in config linting that could stall the remote server. Rate limits now key on the verified client, not an unverified header. Mounted servers share one audit chain. An empty or broken tokens file now fails closed. Added a per-tool time budget (`MCP_TOOL_TIMEOUT_S`, default 300 s).
- **Scanner output and gates ([#44](https://github.com/davejroy/pqc-posture-mcp/pull/44)):** Text that comes from a scanned repository is now fenced as untrusted before it reaches the model. Large files are scanned in chunks, not skipped, and skipped files are reported. Repo-controlled ignore files are off by default on pull-request scans. New rules cover Java ECB defaults, Go classical curves and certificates, and Python classical key exchange.
- **Probes and grading ([#45](https://github.com/davejroy/pqc-posture-mcp/pull/45)):** Probes no longer block the server. Probe scope is tighter (port list, budget, generic `unreachable` errors). SSH PQ grades need a completed key exchange.
- **Math engine ([#43](https://github.com/davejroy/pqc-posture-mcp/pull/43)):** The firewall verifier now reports unauthorized exposure and admin-plane exposure. The zero-trust graph fails closed on unknown or invalid input. Planner and drift wording now match what the math guarantees.
- **Remediation ([#41](https://github.com/davejroy/pqc-posture-mcp/pull/41)):** Suggested fixes stay syntax-valid and come with `hazards` and a `validation` result. Dockerfile digests, swanctl blocks, Terraform replacements and sshd client compatibility are handled safely. SBOM and sshd/nginx detection gaps are closed.

## Grading changes

- **Pure ML-KEM grades and HelloRetryRequest evidence ([#21](https://github.com/davejroy/pqc-posture-mcp/pull/21)):** new `P768` and `P512` grades, wired through the legend, next-level steps, linter, gap report, evidence pack, migration planner, posture lattice and ZT graph. The HelloRetryRequest parser now needs exact lengths, rejects repeated extensions, and gives no credit for a plain ServerHello or an HRR without a selected group.

## Build and release

- **Signed releases ([#42](https://github.com/davejroy/pqc-posture-mcp/pull/42)):** The workflow now creates a draft release, and `scripts/release_sign_publish.sh` adds an offline ML-DSA-87 signature over `SHA512SUMS` before publishing. v2.1.0 shipped without that signature because the offline key had not been made yet; the first release that carries it will be named in `SECURITY.md`. PyPI and GHCR uploads run in the `pypi` and `ghcr` deployment environments, which can require a maintainer approval. The GHCR image is Cosign-signed by digest. Containers are built from the hash-locked `uv.lock`. `pqc-setup` is safer with unusual config layouts.
- **CI ([#50](https://github.com/davejroy/pqc-posture-mcp/pull/50)):** Every GitHub Action is pinned by SHA to its newest stable release, and every pull request builds both container images.
- **Dependencies ([#71](https://github.com/davejroy/pqc-posture-mcp/pull/71)):** Rolled up Dependabot updates #59 to #70 and aligned `uv` 0.14.0 everywhere.
- **Docs ([#58](https://github.com/davejroy/pqc-posture-mcp/pull/58)):** `SECURITY.md` now publishes the Ed25519 tag-signing key and its fingerprint.

## Fixes from 2.0.2

- **sshd lint, Profile T ([#47](https://github.com/davejroy/pqc-posture-mcp/pull/47), [#57](https://github.com/davejroy/pqc-posture-mcp/pull/57)):** An `sshd_config` that leaves only classical key exchange now fails Profile T with `SSH-07`. `KexAlgorithms` modifiers are resolved against the OpenSSH 10.x defaults, and a wildcard used with `+` or `^` fails, because sshd rejects that line.
- **Secret scan ([#48](https://github.com/davejroy/pqc-posture-mcp/pull/48), [#57](https://github.com/davejroy/pqc-posture-mcp/pull/57)):** The stock Ubuntu `openssl.cnf` no longer raises a false hit, and an escaped `pass:` passphrase is flagged.
- **README ratings ([#54](https://github.com/davejroy/pqc-posture-mcp/pull/54)) and test reliability ([#55](https://github.com/davejroy/pqc-posture-mcp/pull/55)).**

## Upgrade

```bash
uv tool upgrade pqc-posture-mcp
# or
pip install --upgrade pqc-posture-mcp==2.1.0
```

## Integrity & Verification

- **Git Tag:** SSH-signed (Ed25519); verify with the allowed-signers file in [`SECURITY.md`](../SECURITY.md#verifying-signed-tags-releases--provenance)
- **Release Assets:** `SHA512SUMS` with keyless Sigstore Cosign signatures (`*.sig`, `*.pem`, `*.sigstore.json`), plus `.mcpb` bundles
- **PyPI:** `pqc-posture-mcp==2.1.0` (OIDC Trusted Publisher + PEP 740 attestation)
- **Container:** `ghcr.io/davejroy/pqc-posture-mcp:v2.1.0` (build-provenance attestation, Cosign keyless signature and CycloneDX SBOM attestation on the digest)
