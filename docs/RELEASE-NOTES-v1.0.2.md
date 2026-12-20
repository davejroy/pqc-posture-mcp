# `pqc-posture-mcp` `v1.0.2` — Supply-Chain Hardening, Signed Immutable Release & OpenSSF Verification

Built and open-sourced (Apache-2.0) by **David J. Roy, CISSP (`daveroythecyberguy`)** at **[Tyrvant Technologies LLC](https://tyrvant.com)** *(Veteran-Owned Small Business · Certified Texas VetHUB)*.

## What's New in `v1.0.2`

### Cryptographic Supply-Chain & Release Hardening
- **Immutable Release + Keyless Sigstore Cosign Signatures:** Release artifacts (`SHA512SUMS`, `.whl`, `.tar.gz`) are now signed with keyless Sigstore Cosign (`.sig`, `.pem`, `.sigstore.json`) alongside GitHub SLSA Build Provenance, CycloneDX 1.6 SBOM Attestations, and GitHub Immutable Releases.
- **Hardened One-Line Installers (`install.sh` / `install.ps1`):** Automatically verify GitHub SLSA build provenance bound to `--signer-workflow "davejroy/pqc-posture-mcp/.github/workflows/release.yml"` and `--source-ref "refs/tags/v1.0.2"` whenever `gh` is authenticated, with a fail-closed `--require-attestation` / `-RequireAttestation` switch for federal/CMMC environments while preserving air-gapped `PQC_BASE_URL` mirror compatibility.
- **Pinned CI Tooling & Pure-Python Deterministic `.mcpb` Packaging:** Pinned Trivy (`0.77.0@sha256:...`), hash-pinned Semgrep CE (`1.188.0`), pinned UBI9 FIPS and Debian Trixie base-image digests, lockfile-verified `uv sync --frozen` CI/release workflows (hash-checked `uv.lock`), and replaced npm `@anthropic-ai/mcpb` with a zero-npm deterministic pure-Python ZIP packer. *(Accuracy note: CI and release builds use the hash-locked `uv.lock`; the container image installs the built wheel with `pip`, which resolves its runtime dependencies by version range, and the one-line installers use `uv tool install` without a lockfile, so not every install path is hash-pinned.)*
- **Continuous Fuzzing & OpenSSF Verification:** Added ClusterFuzzLite Atheris fuzzing for untrusted-input parsers and math solvers, achieved **OpenSSF Best Practices Passing (100%, 67/67 — Project `#18029`)**, and enabled **OpenSSF Scorecard** (`Pinned-Dependencies 10/10`, `Fuzzing 10/10`, `Vulnerabilities 10/10`).

### Official Ecosystem & Interactive Demo
- **PyPI:** `uv tool install pqc-posture-mcp` ([pypi.org/project/pqc-posture-mcp](https://pypi.org/project/pqc-posture-mcp/))
- **Live Zero-Install Browser Demo:** [Hugging Face Space (`kilroyisalive/pqc-posture-mcp`)](https://huggingface.co/spaces/kilroyisalive/pqc-posture-mcp)
- **Official MCP Registry:** `io.github.davejroy/pqc-posture-mcp` ([registry.modelcontextprotocol.io](https://registry.modelcontextprotocol.io/v0/servers?search=pqc-posture-mcp))
- **Directories:** [Glama](https://glama.ai/mcp/servers/@davejroy/pqc-posture-mcp) · [MCP.so](https://mcp.so/servers/pqc-posture-mcp)

---
**Provided to you from daveroythecyberguy at Tyrvant Technologies LLC | [tyrvant.com](https://tyrvant.com) | [info@tyrvant.com](mailto:info@tyrvant.com) | [daveroythecyberguy.com](https://daveroythecyberguy.com)**
