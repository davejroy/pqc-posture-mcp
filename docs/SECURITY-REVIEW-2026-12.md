# Security review record: December 2026

| | |
|---|---|
| Date of this record | 2026-12-23 |
| Version reviewed | 2.1.0 (tag `v2.1.0`; `main` at commit `898af04`) |
| Also reviewed | The open fix pull requests listed under Findings: #76, #77, #79 and #81 |
| Previous review | The v2.0.1 security and supply-chain review, whose findings 2.1.0 closed ([release notes](RELEASE-NOTES-v2.1.0.md)) |
| Next review | TODO (maintainer): set when the next review is due (OpenSSF Gold needs one within the last 5 years) |

This record covers the security requirements, the trust boundary, what was examined and how, and
what was found and fixed. The human review sign-off at the end is still open.

## Scope

- The four MCP servers and the CLI in `src/`: `pqc_posture_mcp` (probes, code and config scanners,
  CBOM, reports), `pqc_skills_mcp`, `pqc_all_mcp`, `pqc_remote_mcp`, the shared runtime
  `pqc_mcp_common`, and the `pqc-setup` installer (`pqc_setup`).
- The container images (`Dockerfile`, `deploy/fips/Dockerfile.fips`), the installers, and the
  build and release workflows in `.github/workflows/`.
- Out of scope, as in [SECURITY.md](../SECURITY.md#scope): the accuracy of third-party standards
  facts, and deployments that ignore `DEPLOY.md`. The LLM client is outside this repository; the
  threat model marks those rows **Client**.

## Security requirements

Each requirement names where it is stated or enforced.

| ID | Requirement | Stated or enforced in |
|---|---|---|
| R-1 | Probe only systems the operator is authorized to test. Probes need `authorized_to_scan=true`, stay inside the scope allowlist, and never reach metadata or link-local addresses. | [SECURITY.md](../SECURITY.md); `src/pqc_posture_mcp/scope.py`; `tests/test_fuzz.py`, `tests/test_probe_hardening.py` |
| R-2 | Tools are read-only except CBOM writes. Remediation returns a diff and never changes a file. | [ROADMAP.md](../ROADMAP.md) non-goals; tool annotations, `tests/test_mcp_security.py` |
| R-3 | Text from probed targets and scanned repositories is untrusted. It is fenced before it reaches the model, and control characters and secrets are removed from tool output. | `src/pqc_mcp_common/governance.py`, `src/pqc_posture_mcp/untrusted.py`; `tests/test_governance.py`, `tests/test_adversarial.py` |
| R-4 | HTTP servers accept only hashed bearer tokens sent in the `Authorization` header, fail closed when the tokens file is missing, check `Host` and `Origin`, and rate-limit callers. | [SECURITY.md](../SECURITY.md); `src/pqc_mcp_common/auth.py`, `src/pqc_mcp_common/http_guard.py`, `src/pqc_mcp_common/runner.py`; `tests/test_auth.py`, `tests/test_runtime_guards.py`, `tests/test_sec_remote_hardening.py` |
| R-5 | Every request has bounded cost: input size limits, a per-tool time budget (`MCP_TOOL_TIMEOUT_S`), a probe budget and per-probe deadlines. | `src/pqc_posture_mcp/deadline.py`, tool `Field` limits; `tests/test_mcp_security.py` |
| R-6 | Integrity: SHA-512 manifests, a SHA-512 hash-chained audit log, and signed, attested releases. | [SECURITY.md](../SECURITY.md#verifying-signed-tags-releases--provenance); `scripts/make_manifest.py`; `tests/test_cnsa_policy.py` |
| R-7 | Cryptography in the project's own code follows CNSA 2.0 where it can: SHA-384 or SHA-512 only, and a TLS 1.3 floor. | [SECURITY-TESTING.md](SECURITY-TESTING.md#cnsa-20-status); `tests/test_cnsa_policy.py` |
| R-8 | No secrets in the repository, in tool output or in logs. | [SECURITY.md](../SECURITY.md#project-secrets-and-credentials); Gitleaks; `tests/test_privacy_hygiene.py` |
| R-9 | Supply chain: pinned actions and images, hash-locked dependencies, least-privilege workflow tokens. | [SECURITY-TESTING.md](SECURITY-TESTING.md#policy-dependency-and-static-analysis-findings); zizmor; `.agents/rules/tyrvant-security-and-privacy.md` |

## Trust boundary and attack surface

The trust boundaries and the full threat catalog (T-01 to T-50, each tied to a test or file) are in
[THREAT-MODEL.md](THREAT-MODEL.md#scope-and-trust-boundaries). In short, the boundaries are: client
to server (stdio, or HTTPS with bearer tokens), server to probe targets (the scope allowlist),
maintainers to users (signed, attested releases), and CI runner to repository (least-privilege
token, no `pull_request_target`).

The entry points reviewed were: the MCP tool arguments of each server (including the
`pqc_remote_mcp` HTTP server, which takes text from remote callers), files read by the
`pqc-scan` CLI and the code scanners, responses from probed TLS, SSH and IKE servers, client
config files read and written by `pqc-setup`, and the workflow inputs in `.github/workflows/`.

## What was examined and how

- **Automated checks on every pull request** (each fix below ran them): pytest on Ubuntu, Windows
  and macOS, including the adversarial, property-based fuzzing and live OpenSSL 3.5 tests;
  ClusterFuzzLite; Semgrep CE; Ruff with the bandit rules; mypy; zizmor; Gitleaks; Trivy;
  pip-audit; actionlint; shellcheck; the SHA-512 manifest check; both Docker builds with a
  non-root smoke test; and the project's own PQC self-scan. The gates are listed in
  [SECURITY-TESTING.md](SECURITY-TESTING.md).
- **SonarQube Cloud**, which reported four reliability findings of rule `python:S8786`
  (regular expressions whose running time can grow faster than linear) on `main` at 2.1.0.
- **Coverage-driven testing.** Tests were written for every package, with branch coverage, to
  reach lines no test had run. Ten of the bugs below were found this way (PR #81).
- **AI-assisted review.** The fixes were written with an AI coding assistant, and an independent AI
  model (OpenAI Codex) reviews the pull requests. AI review finds candidate problems; every fix
  below comes with a test that fails without it. AI review is not the human review that the
  sign-off below records.
- **Timing check of the regex findings.** On 2026-12-23 the long inputs from
  `tests/test_regex_backtracking.py` (PR #76) were run against the unpatched 2.1.0 code. At
  65,000 characters, under the 65,536-character limit of the `pqc_generate_remediation` tool, a
  single call to the nginx or Dockerfile fix generator ran for 11 to more than 60 seconds on the
  machine used. The remote server passes up to 100,000 characters to the same function. At about
  100,000 characters the `pqc-setup` Codex config scan ran for more than 20 seconds. PR #76's
  tests require each case to finish in under 1 second.

## Findings and fixes

Status is as of 2026-12-23. "Open PR" means the fix is written and tested but not merged or
released yet.

| # | Finding | Where | Impact | Fix | Status |
|---|---|---|---|---|---|
| 1 | Four regular expressions flagged by SonarQube (`python:S8786`), plus two similar ones, could backtrack on crafted input. | `src/pqc_posture_mcp/remediate.py` (nginx and Dockerfile fixers), `src/pqc_setup/cli.py` (Codex config scan) | Denial of service: one request can hold a CPU for a minute or more (see the timing check above). The remote server exposes the same fix generator. Breaks R-5. | Patterns rewritten to run in linear time with unchanged output; `tests/test_regex_backtracking.py` | Open PR #76 |
| 2 | The container image installed the project wheel by file name, without a hash. | `Dockerfile`, `deploy/fips/Dockerfile.fips` | Supply-chain hardening: the runtime stage did not verify the exact wheel the build stage made. OpenSSF Scorecard reported it under Pinned-Dependencies. Breaks R-9. | The wheel is installed through a SHA-512-pinned requirements line | Open PR #77 |
| 3 | Probe subprocesses got a fixed minimum time (0.2 s for the TLS capability check and handshakes, 0.5 s for the certificate `s_client` fallback) even when less of the budget was left. | `src/pqc_posture_mcp/tls_handshake.py`, `src/pqc_posture_mcp/certs.py` | A probe could run past its deadline (a 0.05 s budget ran about 0.2 s). Breaks R-5. | Each child gets exactly the time left; a fallback with no time left raises a timeout without starting a process; `tests/test_probe_timeout_budget.py` | Open PR #79 |
| 4 | An OpenSSL FIPS provider listed as `status: inactive` (a failed self-test) was read as active, because "active" is inside "inactive". | `src/pqc_mcp_common/fips.py` | A FIPS check could pass on a host whose FIPS provider had failed. | Needs an exact `status: active` | Open PR #81 |
| 5 | The MCP output guard passed values nested more than 40 levels deep in `structured_content` through without scanning them. | `src/pqc_mcp_common/governance.py` | Control characters or secrets in deep values could reach the client. Breaks R-3 and R-8. | Deep values are replaced with a marker and counted | Open PR #81 |
| 6 | `pqc-setup install`, `uninstall` and `status` crashed with `TypeError` on a Codex config written as `[[mcp_servers]]`. | `src/pqc_setup/cli.py` | Crash on a valid config layout. | Install and uninstall refuse cleanly and change nothing; status reports the format | Open PR #81 |
| 7 | `pqc-setup status` crashed when a client config's `mcpServers` is not an object. | `src/pqc_setup/cli.py` | Crash on unexpected input. | Status reports the format | Open PR #81 |
| 8 | JWT `alg: none` in YAML, JSON or TOML config was never flagged, because "none" was treated as a placeholder value. | `src/pqc_posture_mcp/codescan_structured.py` | Missed finding: unsigned tokens allowed in scanned config. | Reported as high | Open PR #81 |
| 9 | `JWT_ALG=none` in a `.env` file was never flagged, for the same reason. | `src/pqc_posture_mcp/codescan_structured.py` | Missed finding. | Reported as high | Open PR #81 |
| 10 | A `pyproject.toml` whose top-level `tool` is not a table crashed the whole code scan with `AttributeError`. | `src/pqc_posture_mcp/codescan_structured.py` | One crafted file in a scanned repository stops the scan. | Skipped like any other non-table value | Open PR #81 |
| 11 | A location with a run of digits longer than Python's 4,300-digit `int` limit crashed scope parsing with `ValueError`, including `iter_embedded_ips`, which is documented never to raise. | `src/pqc_posture_mcp/scope.py` | Crash on crafted input. | A run longer than 10 digits is no longer read as an IPv4 part | Open PR #81 |
| 12 | The drift watch (`pqc_watch_drift`) accepted an invalid `min_grade` when probe history was empty. | `src/pqc_posture_mcp/drift.py` | Bad input was accepted silently. | The value is checked first | Open PR #81 |
| 13 | The SSH negotiation path could leak `subprocess.TimeoutExpired` out of `probe_ssh` if a killed `ssh` child was not reaped within a second. | `src/pqc_posture_mcp/ssh_probe.py` | Unhandled exception from a probe. | The wait is guarded like the other two kill paths | Open PR #81 |

Rows 4 to 13 are the ten bugs fixed in PR #81, as listed in its `CHANGELOG.md` entry.

Fixes made earlier, in 2.1.0 itself (ReDoS in config linting, rate-limit keying, the audit chain,
fail-closed tokens, scanner output fencing, probe scope and others), are listed under "Security
fixes" in the [v2.1.0 release notes](RELEASE-NOTES-v2.1.0.md).

## Known open items

- The open items in [THREAT-MODEL.md](THREAT-MODEL.md#open-items) (T-40, T-43, T-50).
- v2.1.0 was not signed with ML-DSA-87; the offline key had not been made yet
  ([SECURITY.md](../SECURITY.md#verifying-signed-tags-releases--provenance)).
- The policy TODOs in [SECURITY.md](../SECURITY.md) and
  [SECURITY-TESTING.md](SECURITY-TESTING.md#policy-dependency-and-static-analysis-findings).

## Human review sign-off

OpenSSF Gold `security_review` requires human review, particularly of the design, that tools
cannot do. The automated checks and AI reviewers above cannot supply that part, so this review is
not complete until the fields below are filled in.

| Field | Entry |
|---|---|
| Reviewer name | |
| Date | |
| What was reviewed (requirements, trust boundary, design, findings, fixes) | |
| Result (accepted, accepted with changes, or not accepted) | |
| Notes | |
