# Security testing and standards mapping

What runs, where it runs, and which standard each check answers to. The threat catalog with one
row per threat is in [THREAT-MODEL.md](THREAT-MODEL.md) and the full framework control matrix
(OWASP Top 10:2025, OWASP LLM Top 10, NIST SP 800-53 Rev 5, CMMC 2.0, FedRAMP) is in
[COMPLIANCE-CONTROLS.md](COMPLIANCE-CONTROLS.md).

## Where checks run

- **Pull requests, pushes, and manual runs**: `ci.yml` on fresh ephemeral GitHub-hosted runners
  (`ubuntu-latest`, `windows-latest`, `macos-latest`) plus an OpenSSL 3.5+ live ML-KEM container job.
- **Weekly and on demand**: `oss-security-scan.yml` (Trivy vulnerability/secret/misconfig scan,
  Semgrep CE static analysis, zizmor workflow auditing, and Gitleaks) plus `pqc-dogfood.yml`
  (running this repository's own `action.yml` to upload SARIF 2.1.0 and CycloneDX 1.6 CBOM) and
  `cflite.yml` (ClusterFuzzLite Atheris fuzzing of parsers and math solvers: 30-second code-change runs on PRs/pushes, plus a weekly scheduled run).
- **Facts freshness**: `facts-freshness.yml` checks that the verified PQC facts register stays
  current on a weekly schedule (Mondays).
- **Releases**: `release.yml` builds wheels/sdists from the hash-locked `uv.lock` (bit-for-bit reproducibility
  is not yet verified), SHA-512 checksums, CycloneDX SBOMs, SLSA build provenance attestations and
  Sigstore Cosign keyless signatures on GitHub-hosted runners; the ML-DSA-87 signature over
  `SHA512SUMS` is made offline by the maintainer (`scripts/pqc_sign.sh`) and attached afterwards.

## Test layers

| Layer | Tool or test | Gate | Standards |
|---|---|---|---|
| Unit and integration | pytest across Ubuntu, Windows, and macOS (Python 3.12-3.14) | Must pass | SSDF PW.8; ISO 27001 A.8.29; CIS 16.1 |
| Adversarial probe hardening | `tests/test_adversarial.py`, `tests/test_cert_backslide.py`, `tests/test_grade_identity.py` | Must pass | OWASP LLM01, LLM09, ASI06, ASI08 |
| Mathematical ZT/PQC engine | `tests/test_math_engine.py` (GCRA/CMS/E-detector, lattice, ML-DSA-87, tropical routing, min-cut, 4D firewall, Mosca/knapsack, drift) | Must pass | NIST SP 800-207; OMB M-26-15; CNSA 2.0 |
| Property-based fuzzing | Hypothesis (`tests/test_fuzz.py`), 300 examples on PRs, 20,000 deep profile + ClusterFuzzLite Atheris (`.clusterfuzzlite/fuzz_parsers.py`) covering scope, lint, firewall, topology, and multi-format `codescan` parsers | Must pass | SSDF PW.8; CIS 16.12; OWASP LLM05, LLM10 |
| MCP surface tests | hidden text, namespacing, annotations, input bounds, SHA-512 rug-pull snapshot | Must pass | OWASP MCP03, MCP09, LLM06, LLM10; ASI02, ASI04 |
| Crypto and code policy | AST scan: CNSA 2.0 hashes only, no eval, pickle, yaml.load or shell=True; TLS 1.3 floor | Must pass | CNSA 2.0; ISO 27001 A.8.24, A.8.28; CIS 16.10 |
| Runtime guards | SHA-512 hash-chained audit log, no tracebacks, GCRA/CMS rate limits, Host/Origin/CSP headers | Must pass | OWASP MCP07, MCP08; NIST AU-9; CIS 8.2, 8.5 |
| Threat model traceability | every T-01..T-50 row has a source, a status and verified evidence | Must pass | SSDF PW.1; CIS 16.14; ISO 27001 A.8.27 |
| SAST | Ruff (Bandit rule set `S`, bugbear, async), Semgrep CE (`--error`) | Must pass | SSDF PW.7; CIS 16.12; ISO 27001 A.8.28 |
| Workflow security | SHA-pinned actions, least-privilege `GITHUB_TOKEN`, no `pull_request_target` | Must pass | OWASP CICD-SEC-3, 4, 5, 8; SLSA |
| Dependencies | pip-audit (run in CI, `ci.yml`) / Dependabot weekly updates | Must pass | SSDF PW.4, RV.1; CIS 16.4, 16.5; OWASP LLM03, MCP04 |
| Secrets, vulns, misconfig | Trivy fs (`HIGH,CRITICAL`) | Must pass | SSDF RV.1; CIS 16.2 |
| SBOM | CycloneDX 1.6 on releases, attested | Recorded | SSDF PS.3; CIS 16.4; EO 14028 |
| Release integrity | SHA-512 checksums, SLSA provenance, SBOM attestation, Sigstore Cosign keyless signatures, offline ML-DSA-87 signature | Recorded | SSDF PS.2, PS.3; SLSA; CNSA 2.0 |

## CNSA 2.0 status

| Area | CNSA 2.0 requirement | This repo | Status |
|---|---|---|---|
| Hashing | SHA-384 or SHA-512 | SHA-512 for manifests, checksums, token hashes, audit Merkle chain. SHA-384 for Count-Min Sketch and certificate digests. SHA-256 only where an external spec fixes it (OCI digests, PyPI hashes). | Met, with documented exemptions |
| Software & result signing | LMS/XMSS (SP 800-208) preferred; ML-DSA-87 approved | FIPS 204 ML-DSA-87 (`scripts/pqc_sign.sh` and `PQC_RESULT_SIGNING_ALG=ml-dsa-87` or `hybrid-ed25519-ml-dsa-87`). | Met with ML-DSA-87 |
| Key establishment | ML-KEM-1024 | The probe confirms live ML-KEM-1024 handshakes via OpenSSL 3.5+ / Python 3.14+. Server TLS terminates at the reverse proxy. | Proxy config |
| TLS | ML-KEM key exchange exists only in TLS 1.3 | `minimum_version = TLSv1_3` enforced by AST policy test. | Met |
| Symmetric | AES-256 | AES-256-GCM-SHA384 verified via restricted TLS 1.3 capability handshake. | Met |

## Standards this maps to

- OWASP Top 10:2025, OWASP Top 10 for LLM Applications 2025, Top 10 for Agentic Applications 2026,
  MCP Top 10 2025, Top 10 CI/CD Security Risks, MITRE ATT&CK, and MITRE ATLAS.
- Scholarly & mathematical foundations verified with DOIs in [MATHEMATICAL-FOUNDATIONS.md](MATHEMATICAL-FOUNDATIONS.md).
- NIST SP 800-53 Rev 5, NIST SP 800-171 Rev 3 / CMMC 2.0, FedRAMP Rev 5 / 20x readiness.
- NIST SP 800-218 SSDF v1.1 / v1.2 draft, NIST SP 800-207 (Zero Trust Architecture), NIST CSF 2.0,
  and NIST AI 600-1 (Generative AI RMF).
- OMB M-26-15, EO 14306, EO 14412, and NSA CNSA 2.0.
- ISO/IEC 27001:2022 Annex A and CIS Critical Security Controls v8.
