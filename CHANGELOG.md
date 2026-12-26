# Changelog

All notable changes to `pqc-posture-mcp` are documented here, including pull-request and release provenance.

## Unreleased

- **The skip audit sees modules skipped at collection:** a module skipped with `pytest.importorskip()` or `pytest.skip(allow_module_level=True)` never reached the outcome log, so the "every test runs somewhere" audit could pass with that module run nowhere. The log now records such a module, and the audit fails if it is skipped in every job. No module in the suite does this today. Found by Codex review on [#80](https://github.com/davejroy/pqc-posture-mcp/pull/80). New test in `tests/test_check_skips.py`.
- **Builds use the pinned build backend:** `uv build` in CI and `release.yml` now passes `--build-constraints requirements/build-backend.txt`, so a rebuild from a tag uses the same Hatchling as the release. `docs/REPRODUCIBLE-BUILDS.md` said the backend was pinned in `pyproject.toml` and `uv.lock`; it was not. The rebuild command is updated. Rebuilding v2.1.0 with the constraints still matches its published SHA-512. Found by Codex review on [#83](https://github.com/davejroy/pqc-posture-mcp/pull/83).
- **Simpler regular expressions ([#76](https://github.com/davejroy/pqc-posture-mcp/pull/76)):** rewrites the four patterns SonarQube reported (`python:S8786`) in `pqc_posture_mcp/remediate.py` and `pqc_setup/cli.py`. Two similar patterns in the nginx and Dockerfile fixers get the same treatment, which also removes a `NOSONAR` comment. The patterns now run in linear time, and their output is unchanged. Added `tests/test_regex_backtracking.py`.
- **Probe deadlines never overstate the time left:** `Deadline.remaining()` now returns at most the budget `Deadline.after()` was given. On a coarse clock (Windows) both calls can read the same tick, and floating-point rounding can make the remaining time come out slightly above the budget. That can fail the timeout assertion in `test_capability_checks_are_cached_and_deadline_bound`; it is the likely cause of the Windows 3.12 failure in CI run 51185959882, whose log does not show the timeout value. `tests/test_deadline_budget.py` reproduces the same assertion failure with a frozen clock and fails without the fix.
- **Edit a CBOM asset in place ([#78](https://github.com/davejroy/pqc-posture-mcp/pull/78)):** `pqc_write_cbom` takes `action="update_asset"` with an `asset_id`. Only the fields passed change, and `clear` removes fields. The id, creation time and backslide history are kept. Grade, location and protocol are never edited this way. Probe-sourced assets accept only name, owner, notes and exception ID, so measured data stays as probed. A field can't be both set and cleared in one call. `pqc_write_cbom` also takes `cipher_suites` for `add_asset` and `update_asset`, matching the v1 tools. Updated the reviewed tool-surface snapshot.
- **Probe subprocesses get only the time left ([#79](https://github.com/davejroy/pqc-posture-mcp/pull/79)):** the capability check, the helper handshake and the `openssl s_client` handshake in `tls_handshake.py` gave a child process at least 0.2 s, and the certificate `s_client` fallback in `certs.py` at least 0.5 s, even when less time was left. With a hanging child, a 0.05 s budget ran about 0.2 s. Each now gets exactly the remaining budget, and a fallback with no time left raises a timeout without starting a process. New tests in `tests/test_probe_timeout_budget.py` cover budgets between 0 and 0.5 s.
- **Coverage measures every package, with branches ([#81](https://github.com/davejroy/pqc-posture-mcp/pull/81)):** CI measured 3 of 6 packages, lines only, on Linux only. It now measures all six (adding `pqc_mcp_common`, `pqc_setup`, `pqc_all_mcp`) with `--cov-branch`, once per OS. New tests bring `pqc_mcp_common`, `pqc_setup`, the SSH/IKE/TLS probes, the code scanners, the CBOM, scope, firewall and CLI modules and both other servers to 100% or within a few unreachable lines. All packages together: 97.3% statements and 95.3% branches, up from 88.0% and 79.4%.
- **Fixes found by those tests ([#81](https://github.com/davejroy/pqc-posture-mcp/pull/81)):**
  - The FIPS check reported an OpenSSL FIPS provider listed as `status: inactive` (a failed self-test) as active, because `"active"` is inside `"inactive"`. It now needs an exact `status: active`.
  - The MCP output guard passed values nested more than 40 levels deep in `structured_content` through without scanning them for control characters or secrets. It now replaces them with a marker and counts them.
  - JWT `alg: none` (in YAML, JSON or TOML) and `JWT_ALG=none` in a `.env` file were never flagged, because "none" was treated as a placeholder value. Both are now reported as high.
  - A `pyproject.toml` whose top-level `tool` is not a table crashed the whole code scan with `AttributeError`. It is now skipped like any other non-table value.
  - A location with a decimal run longer than Python's 4,300-digit `int` limit crashed scope parsing (`iter_embedded_ips`, documented never to raise, included) with `ValueError`. A run longer than 10 digits is no longer read as an IPv4 part.
  - `pqc_drift_watch` accepted an invalid `min_grade` when probe history was empty. It is now checked first.
  - The SSH negotiation path could leak `subprocess.TimeoutExpired` out of `probe_ssh` if a killed `ssh` child was not reaped within a second. That wait is now guarded like the other two.
  - `pqc-setup install`, `uninstall` and `status` crashed with a `TypeError` on a Codex config written as `[[mcp_servers]]`, and `status` crashed on a client config whose `mcpServers` is not an object. Install and uninstall now refuse cleanly and change nothing; status reports the format.
- **Every test now runs in CI ([#80](https://github.com/davejroy/pqc-posture-mcp/pull/80)):** two tests that need an OpenSSL 3.0 stack with no ML-KEM ran in no CI job. A new `legacy-openssl30` job (Debian bookworm, OpenSSL 3.0) runs the full suite there. The OpenSSL 3.5 container job now installs the OpenSSH client and runs the full suite, not six files. Every test job writes a test outcome log (`pytest --outcome-log`, added in `tests/conftest.py`), and a new `skip-audit` job runs `scripts/check_skips.py` on all of them, which fails if any test was skipped in every job. A test may still skip on one platform, for example a POSIX-only check on Windows, as long as it runs somewhere.
- **Reproducible build check and a blocking Trivy scan ([#83](https://github.com/davejroy/pqc-posture-mcp/pull/83)):** a new `reproducible-build` CI job builds the wheel and sdist twice from separate copies of the source and fails unless their SHA-512 values match. `docs/REPRODUCIBLE-BUILDS.md` shows how to rebuild a release; v2.1.0 rebuilt from its tag matches the published wheel and sdist. Trivy now runs with `--exit-code 1`, so a HIGH or CRITICAL finding fails the job instead of only reaching code scanning. A scan of a clean checkout of main finds none.
- **Review, security and policy docs for OpenSSF Gold and OSPS Baseline ([#82](https://github.com/davejroy/pqc-posture-mcp/pull/82)):** CONTRIBUTING.md documents when and how tests run, the tests-with-changes policy and the code review requirements. `docs/SECURITY-REVIEW-2026-12.md` records the December 2026 security review (requirements, trust boundary, what was examined, 13 findings and their fixes), with the human sign-off still open. SECURITY.md adds supported versions and the secrets policy, GOVERNANCE.md the review before escalated access, and `docs/SECURITY-TESTING.md` the SCA, SAST and VEX policy. It also corrects two claims there: Trivy reports findings but does not fail CI, and the security scans also run on every pull request. The two migration-lab example files and the Go test server now carry SPDX and copyright headers. Decisions only the maintainer can make are marked TODO.
- **v2 tool fixes and clearer tool descriptions ([#84](https://github.com/davejroy/pqc-posture-mcp/pull/84)):**
  - `pqc_score_readiness` failed on every call that left `export_format` at its default (`summary`), because the v1 handler it calls has no `summary` value. `summary` now returns the JSON summary with the SVG badge, as documented.
  - Several v2 arguments allowed values the v1 handler behind them rejects, so calls that looked valid failed with "invalid arguments": `asset_type` `key` and `service`, a free-text `material_type`, `source="cbom"` in `pqc_generate_report`, and longer `name`, `owner`, `location`, `host`, `system_name`, grade and certificate fields. The v2 schemas now match what the handlers accept. `tests/test_v2_v1_arg_contract.py` checks every forwarded argument so the two can't drift apart again.
  - The 15 v2 tool descriptions now state per-action and per-mode inputs, what profile S changes over T, limits, errors and return shapes, and no longer repeat the tool annotations. Several wrong statements were corrected (the CBOM store is a JSON file, not SQLite; `pqc_lint_configuration` flags secrets rather than refusing them; its `role` has no effect today).
- **One copy of the score export and the SBOM and fix wrappers ([#85](https://github.com/davejroy/pqc-posture-mcp/pull/85)):** the local and remote `pqc_cnsa_score` handlers each carried the same SARIF, OSCAL, HTML and badge export code, and the SBOM and remediation tools repeated the same argument definitions and error handling. They now share `exporters.with_score_export`, `tools_gap.analyze_sbom_tool`, `tools_gap.generate_fix_tool` and the `SBOM_JSON`, `FIX_KIND` and `FIX_TEXT` argument types. The published tool schemas are unchanged (the tool-surface snapshot still matches).
- **Segmentation design review ([#87](https://github.com/davejroy/pqc-posture-mcp/pull/87)):** `pqc_verify_zero_trust` gains `mode='design'`, which reviews a whole post-quantum zero trust micro-segmentation design against 35 fixed rules and returns a verdict, findings, open questions, reach per workload and an order of work. It can compare the design with Kubernetes NetworkPolicy objects or ordered firewall rules. The tool count does not change.
  - New offline command `pqc-review-segmentation` (no model, no network) with a `--fail-on` gate.
  - `design_path` keeps the file out of the chat and `alias_ids` replaces names with position labels.
  - Five new facts: NIST SP 800-207, SP 800-207A, CISA microsegmentation guidance, NSA zero trust network guidance and Kubernetes NetworkPolicy semantics.
  - Guide, rules and limits: [`docs/SEGMENTATION-REVIEW.md`](docs/SEGMENTATION-REVIEW.md). Example: [`examples/segmentation-review/`](examples/segmentation-review/).

## 2.1.0 (2026-12-22): Security Review Fixes, Signed Draft Releases, Stricter Defaults ([#21](https://github.com/davejroy/pqc-posture-mcp/pull/21), [#40](https://github.com/davejroy/pqc-posture-mcp/pull/40), [#41](https://github.com/davejroy/pqc-posture-mcp/pull/41), [#42](https://github.com/davejroy/pqc-posture-mcp/pull/42), [#43](https://github.com/davejroy/pqc-posture-mcp/pull/43), [#44](https://github.com/davejroy/pqc-posture-mcp/pull/44), [#45](https://github.com/davejroy/pqc-posture-mcp/pull/45), [#50](https://github.com/davejroy/pqc-posture-mcp/pull/50), [#58](https://github.com/davejroy/pqc-posture-mcp/pull/58), [#71](https://github.com/davejroy/pqc-posture-mcp/pull/71))

2.0.2 was never published. Its changes, listed in the next section, ship in 2.1.0.

- **Pure ML-KEM grades and strict HelloRetryRequest evidence ([#21](https://github.com/davejroy/pqc-posture-mcp/pull/21)):** in the `v2.1.0` tag.
  - Added `P768` (pure ML-KEM-768) and `P512` (pure ML-KEM-512) grades. They were previously reported as the hybrid `H768` grade and as classical `C`. Scale: `S > H1024 > H768 > P768 > HX > P512 > CPSK > C > FAIL / UNVERIFIED`, wired through the legend, next-level steps, linter, gap report, evidence pack, migration planner, posture lattice and ZT graph.
  - Tightened HelloRetryRequest parsing: exact handshake and extension lengths, no duplicate extensions, and no credit for a plain ServerHello or an HRR without a selected group.
  - Updated the reviewed tool-surface and gap-report snapshots, the generated reference profile and the skills manifest; added `docs/research/pqc-readiness-evidence-2026-12.md`.

- **Upgrade notes (stricter defaults):** probes are limited to a default port list (`PQC_ALLOWED_PORTS='*'` restores the old behaviour) and a per-process budget; SSH PQ grades need a completed key exchange (`PQC_SSH_NEGOTIATE=1`, on by default in the container); a non-loopback HTTP bind needs `MCP_ALLOWED_HOSTS` or `MCP_ALLOW_ANY_HOST=1`; a broken audit chain stops the server unless `MCP_AUDIT_ON_BROKEN_CHAIN=rotate`; an empty scan scores `N/A` and a partial scan fails a `--fail-on` gate unless `--allow-incomplete`.
- **Remote server and auth ([#40](https://github.com/davejroy/pqc-posture-mcp/pull/40)):** ReDoS in config linting fixed; rate limits key on the verified client; one audit chain across mounted servers; fail-closed tokens file; per-tool time budget `MCP_TOOL_TIMEOUT_S` (default 300 s).
- **Scanner output and gates ([#44](https://github.com/davejroy/pqc-posture-mcp/pull/44)):** repository text is fenced as untrusted; large files are chunked, not skipped; skips are reported; repo-controlled ignores are off on pull-request scans; new Java, Go and Python rules.
- **Probes and grading ([#45](https://github.com/davejroy/pqc-posture-mcp/pull/45)):** non-blocking probes with a server-wide concurrency cap; tighter default scope; SSH PQ grades only after a completed key exchange.
- **Math engine ([#43](https://github.com/davejroy/pqc-posture-mcp/pull/43)):** firewall verifier reports unauthorized and admin-plane exposure; zero-trust graph fails closed on bad input; wording matches what the math guarantees.
- **Remediation ([#41](https://github.com/davejroy/pqc-posture-mcp/pull/41)):** syntax-valid fixes with `hazards` and `validation`; safe Dockerfile, swanctl, Terraform and sshd handling; SBOM and sshd/nginx detection gaps closed.
- **Build and release ([#42](https://github.com/davejroy/pqc-posture-mcp/pull/42), [#50](https://github.com/davejroy/pqc-posture-mcp/pull/50), [#71](https://github.com/davejroy/pqc-posture-mcp/pull/71)):** draft releases with tooling for an offline ML-DSA-87 signature over `SHA512SUMS` (v2.1.0 itself shipped without one; the key had not been made yet); PyPI and GHCR uploads run in the `pypi` and `ghcr` deployment environments, which can require a maintainer approval; Cosign-signed GHCR image; containers built from the hash-locked `uv.lock`; all Actions SHA-pinned to newest stable; both images built on every PR; Dependabot roll-up and `uv` 0.14.0 everywhere.
- **Docs ([#58](https://github.com/davejroy/pqc-posture-mcp/pull/58)):** `SECURITY.md` publishes the Ed25519 tag-signing key.
- **Version:** bumped to `2.1.0` across the package, plugin manifests, `server.json`, man pages, compose and Kubernetes files, and container tags in the docs.

---

## 2.0.2 (2026-12-18, not published; ships in 2.1.0): Lint, Secret-Scan and Test Fixes from the Dogfood Run ([#47](https://github.com/davejroy/pqc-posture-mcp/pull/47), [#48](https://github.com/davejroy/pqc-posture-mcp/pull/48), [#54](https://github.com/davejroy/pqc-posture-mcp/pull/54), [#55](https://github.com/davejroy/pqc-posture-mcp/pull/55), [#57](https://github.com/davejroy/pqc-posture-mcp/pull/57))

- **sshd lint, Profile T ([#47](https://github.com/davejroy/pqc-posture-mcp/pull/47)):** An `sshd_config` whose `KexAlgorithms` left only classical key exchange used to pass Profile T. It now fails with `SSH-07`. The `+`, `-` and `^` modifiers are resolved against the OpenSSH 10.x default list, and a list that resolves to nothing is graded `FAIL` with a high `SSH-01` finding.
- **Secret scan ([#48](https://github.com/davejroy/pqc-posture-mcp/pull/48)):** The stock Ubuntu `openssl.cnf` no longer raises a false secret hit. OpenSSL references (`$section::name`, `env:`, `fd:`, `file:`, `stdin`, short `pass:` values) are skipped only when the reference is the whole value, so a real secret that starts with one of those words is still flagged.
- **Review follow-ups ([#57](https://github.com/davejroy/pqc-posture-mcp/pull/57)):** A `KexAlgorithms` line that uses a wildcard with `+` or `^` (for example `^curve*`) is now graded `FAIL` with a high `SSH-01` finding, because sshd rejects that line and will not start. Wildcards are still allowed with `-`. The secret scan no longer treats a `pass:` value with a backslash as short, so `pass:abc\#defghijk` is flagged again; OpenSSL reads an escaped space or `#` as part of the passphrase.
- **README ratings ([#54](https://github.com/davejroy/pqc-posture-mcp/pull/54)):** Ratings rows refreshed from the Dec 18 re-score.
- **Test reliability ([#55](https://github.com/davejroy/pqc-posture-mcp/pull/55)):** The TLS test servers no longer race for a port, which had made some grading tests flaky in CI.
- **Version:** bumped to `2.0.2` across the package, plugin manifests, `server.json`, man pages and container tags in the docs.

---

## 2.0.1 (2026-12-16) — SonarQube Cloud `A/A/A/A` Hardening, `80%` Coverage, Codecov, `CODE_OF_CONDUCT.md` & SSH-Signed Release Tags ([#27](https://github.com/davejroy/pqc-posture-mcp/pull/27), [#28](https://github.com/davejroy/pqc-posture-mcp/pull/28), [#29](https://github.com/davejroy/pqc-posture-mcp/pull/29), [#30](https://github.com/davejroy/pqc-posture-mcp/pull/30), [#31](https://github.com/davejroy/pqc-posture-mcp/pull/31))

- **SonarQube Cloud `A/A/A/A` & `Quality Gate: PASSED` (`0` open issues):** Hardened regexes across `remediate.py`, `codescan_structured.py`, `lint.py`, `certs.py`, `http_guard.py`, `secrets.py`, and `content.py` against super-linear backtracking; replaced sleep polling in `scheduler.py` with `asyncio.Condition`; removed dead branch in `tls_handshake.py`; escaped Trojan-Source bidi literals in `governance.py`; tightened `.clusterfuzzlite/Dockerfile`, `deploy/fips/Dockerfile.fips` (`--only-binary :all:`), and `deploy/kubernetes/pqc-mcp.yaml` (`ephemeral-storage` limits + pinned tag); added `.sonarcloud.properties`.
- **80% Statement Coverage & Codecov Integration:** Added `tests/test_scope_and_store_coverage.py` and `tests/test_parsers_coverage.py` reaching **80%** statement coverage on Linux CI (`517+` tests), wired SHA-pinned `codecov/codecov-action@v5` in `.github/workflows/ci.yml`, and added live SonarQube Cloud + Codecov badges to `README.md`.
- **OpenSSF Silver Governance & SSH-Signed Tags:** Added Contributor Covenant v2.1 [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md), documented SSH-signed tag & Sigstore Cosign/SLSA verification in [`SECURITY.md`](SECURITY.md), and signed the `v2.0.1` release tag with Ed25519 SSH.

---

## 2.0.0 (2026-12-15) — Unified `pqc_<verb>_<noun>` Tool Surface, Fleet SBOM Auditing & OpenSSF Silver Governance

### Breaking Changes — Unified v2.0.0 MCP Tool Surface
To eliminate LLM tool-selection ambiguity, shrink prompt context overhead, and align with Glama `5.0/5.0` TDQS best practices, `v2.0.0` consolidates the `v1.x` tool catalogue into a consistent `pqc_<verb>_<noun>` surface:
- **`pqc-posture-mcp`:** **15** unified tools (opt-in `pqc_acknowledge_backslide` when `PQC_ENABLE_ACK_BACKSLIDE=1`).
- **`pqc-skills-mcp`:** **4** core `pqc_skills_*` tools (`8` with FastMCP resource/prompt compatibility wrappers).
- **`pqc-all-mcp`:** **19** core unified tools (`23` with compat wrappers).
- **`pqc-remote-mcp`:** **14** strictly read-only, zero-network Streamable HTTP tools (`10` stateless posture tools + `4` `pqc_skills_*` tools).

| Legacy `v1.x` Tool(s) | New `v2.0.0` Unified Tool |
|---|---|
| `pqc_probe_tls`, `pqc_probe_tls_versions`, `pqc_probe_ssh`, `pqc_probe_ike`, `pqc_probe_many` | `pqc_probe_network(protocol='tls' \| 'tls_versions' \| 'ssh' \| 'ike' \| 'many')` |
| `pqc_inspect_certs` | `pqc_inspect_certificates` |
| `pqc_scan_code` | `pqc_audit_codebase(mode='files' \| 'repo')` |
| `pqc_lint_config` | `pqc_lint_configuration` |
| `pqc_cnsa_score` | `pqc_score_readiness` |
| `pqc_ingest_sbom` | `pqc_analyze_sbom` |
| `pqc_generate_fix` | `pqc_generate_remediation` |
| `pqc_cbom_export`, `pqc_cbom_history`, `pqc_cbom_diversity`, `pqc_compare_posture` | `pqc_read_cbom(action='export' \| 'history' \| 'diversity' \| 'compare')` |
| `pqc_cbom_record`, `pqc_cbom_add_asset` | `pqc_write_cbom` |
| `pqc_cmvp_lookup`, `pqc_check_kms_agility`, `pqc_get_profile`, `pqc_search_facts`, `pqc_facts_freshness`, `pqc_list_exceptions`, `pqc_get_exception`, `pqc_zt_touchpoints` | `pqc_verify_compliance(check='cmvp' \| 'kms_agility' \| 'profile' \| 'facts_search' \| 'facts_freshness' \| 'exceptions' \| 'zt_touchpoints')` |
| `pqc_gap_report`, `pqc_evidence_pack` | `pqc_generate_report(kind='gap_report' \| 'evidence_pack')` |
| `zt_analyze_topology`, `zt_optimize_segmentation`, `zt_verify_firewall_rules` | `pqc_verify_zero_trust(mode='topology' \| 'segmentation' \| 'firewall')` |
| `pqc_plan_migration` | `pqc_plan_migration` *(unchanged)* |
| `pqc_drift_watch` | `pqc_watch_drift` |
| `pqc_health_check`, `pqc_local_checks` | `pqc_check_health` |
| `skills_list`, `skills_list_docs`, `skills_list_checks`, `skills_list_templates` | `pqc_skills_list` |
| `skills_get_section`, `skills_get_doc_section`, `skills_get_check`, `skills_get_exception` | `pqc_skills_read` |
| `skills_search` | `pqc_skills_search` |
| `skills_render_template` | `pqc_skills_render_template` |

### Fleet Dogfood Upgrades (`sbom_bridge.py` & `scan_cli.py`)
- **Debian/RPM Epoch Version Stripping:** Strips numeric package epochs (`^\d+:`, e.g., `1:10.0p1` -> `10.0p1`) before semantic version comparison, eliminating false-positive OpenSSH/OpenSSL findings on Debian/Ubuntu/RHEL SBOMs.
- **Compressed & Large Fleet SBOM Support:** Added `analyze_sbom_file()` supporting `.json` and gzipped `.json.gz` / `.cdx.json.gz` files with bounded 25 MB CLI / 50 MB decompressed safety caps.
- **PURL-Aware Ecosystem Guards & Deduplication:** Prevents Rust crate bindings (`pkg:cargo/openssl`), non-stdlib Go third-party modules, and Node.js wrapper packages from triggering base-runtime version alerts, and deduplicates findings per `(library, version)`.
- **Multi-SBOM Fleet Directory Mode (`--sbom-dir <DIR>`):** `pqc-scan --only sbom --sbom-dir <DIR>` aggregates an entire multi-host Linux/container fleet's CycloneDX/SPDX SBOMs into a single CNSA 2.0 scorecard, HTML report, CBOM, SARIF, or OSCAL bundle.
- **Tyrvant Attribution Footer:** `pqc-scan` `table` and `markdown` outputs now include the Tyrvant Technologies LLC attribution, contact, and Apache-2.0 footer (respecting `PQC_BRAND=none`).

### OpenSSF Silver Governance & MCP Registry Metadata
- Added [`GOVERNANCE.md`](GOVERNANCE.md) (maintainer model, DCO 1.1, bus-factor roadmap) and [`ROADMAP.md`](ROADMAP.md) (public CNSA 2.0 & OpenSSF Gold milestones).
- Updated [`CONTRIBUTING.md`](CONTRIBUTING.md) with explicit coding standards (`ruff` / `mypy` / PEP 8) and mandatory unit-test policy; updated [`SECURITY.md`](SECURITY.md) with explicit 72-hour acknowledgment and 14–30 day remediation SLAs.
- Added `remotes` Streamable HTTP endpoint (`https://mcp.tyrvant.com/pqc/mcp`) to `server.json` for Official MCP Registry discovery.
- Closed Threat Model item `T-26` (`tests/test_v2_surface_and_remediation.py` + `docs/THREAT-MODEL.md`).

---

## 1.3.0 (2026-12-15) — Multi-Format CNSA 2.0 Auditor Platform, Zero-LLM `pqc-scan` CLI, Scholarly Citations, Unix Man Pages & OpenSSF/Glama SDLC Gates ([#24](https://github.com/davejroy/pqc-posture-mcp/pull/24))

- **CLI Module Selector, `.pqcignore` & Man Pages:** Added `--only <all|code|iac|docs|secrets|sbom>`, repeatable `--exclude <GLOB>`, automatic `.pqcignore`, `--examples`, complete CLI/env manual (`docs/CLI-REFERENCE.md`), and bundled Unix/POSIX man pages (`man/pqc-posture-mcp.1`, `man/pqc-scan.1`).
- **Scholarly Citations, Legal Ownership & OpenSSF/Glama SDLC Gates:** Added triple-verified DOIs across `docs/MATHEMATICAL-FOUNDATIONS.md`, `ARCHITECTURE.md`, and 14 source module docstrings; added Tyrvant Technologies LLC Trademark Reservation (Apache-2.0 Sec. 6), DCO 1.1, and Authorized Use & Limitation of Liability notices; added lockfile-pinned `ruff`, `mypy`, `pytest-cov`, `.github/CODEOWNERS`, and `.pre-commit-config.yaml`.

- **Multi-Language & Multi-Format Cryptographic Auditor (`codescan` upgrade):** Expanded `pqc_scan_code` beyond Python line-regex matching into a modular AST + structured-parser cryptographic auditor with zero new third-party dependencies:
  - **Python AST + Constant Propagation (`codescan_ast.py`):** Pure-stdlib `ast` analyzer resolving multi-line calls, key sizes (`RSA-1024`/`2048`/`3072`/`4096`), elliptic curves, weak hashes (`MD5`/`SHA-1`/`hashlib.new`/`hmac`, respecting `usedforsecurity=False`), weak ciphers/modes/padding (`ECB`, `CBC`, `3DES`, `RC4`, `Blowfish`, `PKCS1v15`), low-iteration/weak-hash KDFs, non-CSPRNG `random.*` in crypto contexts, `ssl` legacy TLS floors/`CERT_NONE`/`verify=False`/weak ciphers, JWT `alg="none"` / disabled signature checks / hardcoded `HS*` secrets / classical `RS*`/`ES*` / PQC `ML-DSA`, and NIST SP 800-227 naive hybrid KEM combiners, while suppressing docstrings, comments, and regex/rule definitions.
  - **Structured Config, IaC & Manifest Parsers (`codescan_structured.py`):** Bounded `yaml.safe_load_all` (YAML-bomb guarded) for GitHub Actions, Kubernetes, Helm (`{{ ... }}` aware), Docker Compose, Traefik, Envoy, and OpenAPI; `json` (including JWK private-key detection); stdlib `tomllib` (`pyproject.toml`, `Cargo.toml`, Traefik TOML); instruction-aware `Dockerfile` (OpenSSL 3.0 base-image & `curl -k` checks); pure-stdlib Terraform/HCL (`.tf`, `.tfvars`); Nginx/HAProxy/Apache/OpenSSL/SSH/strongSwan/PostgreSQL configs; placeholder-aware dotenv templates; and offline X.509 `.pem`/`.crt` certificate inspection via `certs.inspect_pem`.
  - **Markdown & Jupyter Notebook Auditing (`codescan_docs.py`):** Suppresses plain-prose false positives in `.md`/`.mdx`/`.rst` while auditing fenced code/config snippets (`context="doc-snippet"`), and audits `.ipynb` code cells via AST plus cell outputs strictly for leaked secrets (never echoed).
  - **False-Positive Suppression, CBOM Parity & MCP TDQS A:** Added inline `# pqc-scan: ignore[rule]` tracking (`suppressed_count`, never suppressing secrets), comment-stripped multi-language rules, `context="test"` / `"doc-snippet"` exclusion from production `verdict` escalation, fixed `files_scanned` accounting, expanded `cbom.py` algorithm catalogue, added optional `profile`, `include_docs`, and `include_tests` parameters to `pqc_scan_code` across both `pqc-posture-mcp` and `pqc-remote-mcp` with 100% `Field(description=...)` TDQS A coverage, updated `tests/snapshots/tool_surface.sha512.json`, and added Hypothesis + ClusterFuzzLite fuzzing targets.
- **CNSA 2.0 End-to-End Platform (`pqc-scan` CLI, Hardened GitHub Action, SBOM-to-CBOM, Auto-Remediation, SARIF/OSCAL/HTML):**
  - **Standalone `pqc-scan` CLI (`scan_cli.py`), SHA-Pinned Composite GitHub Action (`action.yml`) & Self-Dogfood Workflow (`.github/workflows/pqc-dogfood.yml`):** Zero-LLM local and CI/CD auditing with `--format table|markdown|json|sarif|cbom|oscal|html|badge`, `--baseline <file>` regression-only diff gating, `--fail-on high|medium|any|score:<N>` PR gates, `$GITHUB_STEP_SUMMARY` Markdown reports, native GitHub Code Scanning SARIF 2.1.0 upload, and env-scoped shell inputs immune to OWASP CICD-SEC-4 template injection.
  - **Google Gemini CLI Extension Manifest (`gemini-extension.json`):** Added standard extension manifest alongside Claude (`plugin/`) and OpenAI (`pqc-remote-mcp` / `pqc-setup install --client codex`) for multi-ecosystem submission.
  - **CNSA 2.0 Readiness Scorecard & Threat Exporters (`cnsa_score.py`, `exporters.py`):** Deterministic 0–100 5-pillar CNSA 2.0 score (`A+`..`F`), CNSSP 15 / EO 14412 / EO 14306 deadline risk matrix, MITRE ATT&CK + OWASP Top 10:2025 mappings, SARIF 2.1.0, NIST OSCAL 1.1.2 Assessment Results JSON (SHA-512), offline CSP-locked XSS-escaped executive HTML reports, and dark-mode Tyrvant Navy & Gold SVG badges.
  - **SBOM-to-CBOM Capability Engine (`sbom_bridge.py` / `pqc_ingest_sbom`):** Ingests CycloneDX and SPDX SBOM JSON to pinpoint exact version-level PQC/CNSA 2.0 library blockers (`OpenSSL <3.5`, `Go <1.26`, `Node <22.20`, `strongSwan <6.0.2`, `PostgreSQL <18`, `liboqs`, `pycrypto`) and emit CBOM candidates.
  - **Read-Only CNSA 2.0 Auto-Remediation Diffs (`remediate.py` / `pqc_generate_fix`):** Generates unified diffs, verification commands, and rollback checklists across OpenSSL, Traefik, Nginx, PostgreSQL, OpenSSH, strongSwan, Dockerfile, Terraform, and Python while refusing secret inputs.
  - **Migration Lab (`examples/cnsa2-migration-lab/`):** Before (`F`) → After (`A+`) demonstration fixtures.

---

## 1.2.0 (2026-12-13) — Public Zero-Network Read-Only Streamable HTTP Server (`pqc-remote-mcp`), Privacy Policy & Claude Plugin Icon ([#19](https://github.com/davejroy/pqc-posture-mcp/pull/19), [#20](https://github.com/davejroy/pqc-posture-mcp/pull/20))

- **New `pqc-remote-mcp` Entrypoint (`src/pqc_remote_mcp/server.py`):** Added a dedicated, stateless, zero-network, strictly read-only Streamable HTTP MCP server designed for safe public hosting (such as `https://mcp.tyrvant.com/pqc/mcp` and the Claude.ai Connector Directory).
  - Exposes **29 strictly read-only, closed-world tools** (`readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`, explicit `title`, and 100% parameter schema descriptions): all 7 Zero-Trust & PQC mathematical solvers, 11 offline auditing/linting/PEM cert/inline code-scan/offline CMVP/KMS/standards/reporting tools, and 11 citation-verified assessment skills/checks/docs/templates tools (mounted without unannotated `ResourcesAsTools`/`PromptsAsTools` compatibility wrappers).
  - Excludes all live network probes (`pqc_probe_*`), server-side filesystem scanning (`directory`), stateful CBOM writes (`pqc_cbom_*`), and host-local diagnostics (`pqc_health_check`, `pqc_local_checks`).
  - Adds a secret-free `/healthz` JSON healthcheck endpoint for reverse-proxy and container liveness monitoring.
- **Scoped Public Read-Only Runtime Mode (`runner.py`):** Added explicit opt-in `allow_public_readonly=True` + `MCP_PUBLIC_READONLY=1` exclusively for `pqc-remote-mcp`, while keeping `pqc-posture-mcp`, `pqc-skills-mcp`, and `pqc-all-mcp` strictly fail-closed on non-loopback HTTP without `MCP_TOKENS_FILE`.
- **100% Skills Parameter Descriptions (`src/pqc_skills_mcp/server.py`):** Added `Field(description=...)` to remaining skills parameters (`include_subsections`, `scope`, `limit`) for complete top-level JSON schema coverage.
- **Privacy Policy (`PRIVACY.md`):** Published a clear Privacy Policy covering local zero-telemetry installs, stateless zero-retention remote MCP processing, and optional release-alert sign-up.
- **Claude Plugin Directory Preparation ([#19](https://github.com/davejroy/pqc-posture-mcp/pull/19)):** Added a 1024×1024 listing icon at `plugin/.claude-plugin/icon.png` (preserved by `scripts/build_plugin.py`) and documented the `uv` requirement in `README.md` and `docs/INSTALL.md`.
- **Tests & Packaging:** Added `tests/test_remote_server.py` verifying tool annotations, 100% schema coverage, forbidden-tool exclusion, fail-closed auth invariants, and `/healthz`; updated `Dockerfile`, `pyproject.toml`, `server.json`, `plugin/`, and `tests/snapshots/tool_surface.sha512.json`.

---

## 1.1.1 (2026-12-12) — Glama TDQS Grade A Tool Definitions & 100% Parameter Schema Coverage ([#18](https://github.com/davejroy/pqc-posture-mcp/pull/18))

- **100% MCP Tool Definition Quality (`TDQS`) Upgrade across all 32 `pqc-posture-mcp` tools:** Rewrote tool docstrings in `server.py`, `tools_gap.py`, and `tools_math.py` with action-verb framing, explicit *"When to use vs. sibling tools"* agent routing, return-value shapes, authorization/overwrite/failure behavior consistent with `readOnlyHint`/`idempotentHint` annotations, and `Field(description=...)` on 100% of tool parameters.
- **Automated TDQS Regression Gate:** Added `tests/test_diagnostics.py::test_posture_tools_have_full_tdqs_parameter_descriptions` ensuring zero undocumented parameters or terse descriptions can ever be introduced in future PRs, and codified the Day-0 TDQS standard in `.agents/rules/tyrvant-security-and-privacy.md`.
- Updated `tests/snapshots/tool_surface.sha512.json` to pin the upgraded tool surface.

---

## 1.1.0 (2026-12-12) — Enterprise Diagnostics, Error Catalog & Layered CI Security ([#16](https://github.com/davejroy/pqc-posture-mcp/pull/16))

### Enterprise Error Codes & Self-Diagnostics
- Added standardized **`PQC-E100`–`PQC-E599`** error catalog (`src/pqc_mcp_common/errors.py`, `docs/ERROR-CODES.md`) covering environment/storage (`1xx`), scope/auth/governance (`2xx`), network/protocol (`3xx`), cryptography/OpenSSL/FIPS (`4xx`), and input/parsing (`5xx`), wired into `gap.classify_fail`, `build_gap`, and `gap_summary.fail_breakdown`.
- Upgraded `pqc-setup doctor` with **`--json`** secret-free diagnostic output, explicit non-fatal `WARN [PQC-E401]` detection for OpenSSL 3.5+ live ML-KEM TLS capability, CBOM data-directory writability (`PQC-E104`), `PQC_ALLOWED_TARGETS` allowlist validation (`PQC-E202`), SHA-512 skills manifest integrity (`PQC-E102`), and `--fips` validation (`PQC-E402`).
- Added zero-network, read-only **`pqc_health_check`** MCP tool (47 total tools in `pqc-all-mcp`, 32 in `pqc-posture-mcp`) and updated `tests/snapshots/tool_surface.sha512.json`.
- Stabilized `tests/test_adversarial.py::test_fence_neutralize_is_linear_and_fast` against shared CI runner CPU pauses.

### Defense-in-Depth CI & Repository Standards
- Added **Tier 2** repo-scoped `.agents/rules/tyrvant-security-and-privacy.md` and `.agents/skills/tyrvant-oss-release-trust/SKILL.md`.
- Added **Tier 3** CI security gates in `.github/workflows/oss-security-scan.yml` and enforced them on `main` Ruleset `#29343960` (8 required status checks):
  - Hash-pinned **`zizmor==1.33.1`** (`requirements/zizmor.txt`) GitHub Actions security auditor (fixed missing `persist-credentials: false` on `.github/workflows/facts-freshness.yml`).
  - Digest-pinned **`Gitleaks v8.30.1`** (`ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:...`) secret scanner with SARIF upload and minimal `.gitleaks.toml` `AND`-scoped allowlist for synthetic redaction unit tests.
  - Deterministic **`tests/test_privacy_hygiene.py`** blocking private keys, live tokens, unapproved emails, unverified designations, and non-documentation CGNAT host IPs on every PR across Ubuntu, Windows, and macOS.
- Achieved **OpenSSF Scorecard `7.8 / 10`** (`13/18` checks at `10/10`, including `Signed-Releases: 10/10`).

---

## 1.0.2 (2026-12-11) — Supply-Chain Hardening, Signed Immutable Release & Ecosystem Launch ([#6](https://github.com/davejroy/pqc-posture-mcp/pull/6), [#12](https://github.com/davejroy/pqc-posture-mcp/pull/12), [#13](https://github.com/davejroy/pqc-posture-mcp/pull/13), [#14](https://github.com/davejroy/pqc-posture-mcp/pull/14), [#15](https://github.com/davejroy/pqc-posture-mcp/pull/15))

### Cryptographic Supply-Chain & OpenSSF Hardening
- **Signed Immutable Releases ([#14](https://github.com/davejroy/pqc-posture-mcp/pull/14), [#15](https://github.com/davejroy/pqc-posture-mcp/pull/15)):** Enabled keyless **Sigstore Cosign** signing (`.sig`, `.pem`, `.sigstore.json`) on release packages and `SHA512SUMS`, GitHub **Immutable Releases**, SLSA Build Provenance, and CycloneDX 1.6 SBOM attestations.
- **Hardened Installers & Provenance Verification ([#6](https://github.com/davejroy/pqc-posture-mcp/pull/6)):** Updated `install.sh` and `install.ps1` to auto-verify GitHub SLSA attestations bound to `--signer-workflow` and `--source-ref "refs/tags/v$VERSION"` when `gh` is authenticated, with fail-closed `--require-attestation` / `-RequireAttestation` while preserving air-gapped `PQC_BASE_URL` mirrors.
- **100% Pinned Dependencies & Continuous Fuzzing ([#6](https://github.com/davejroy/pqc-posture-mcp/pull/6), [#14](https://github.com/davejroy/pqc-posture-mcp/pull/14)):** Digest-pinned Trivy (`0.77.0@sha256:...`), hash-pinned Semgrep CE (`1.188.0`) and release build tools (`requirements/release-tools.txt`), digest-pinned UBI9 FIPS and Debian Trixie containers, switched CI/release to `uv sync --frozen`, replaced npm `@anthropic-ai/mcpb` with deterministic pure-Python `.mcpb` packaging (`scripts/build_mcpb.py --python-pack`), added SHA-pinned **ClusterFuzzLite** Atheris fuzzing, and enabled **OpenSSF Scorecard** (`ossf/scorecard-action`).

### Ecosystem Distribution & Verification
- Published **OpenSSF Best Practices Passing Badge (100%, 67/67 — Project `#18029`)** and embedded it in `README.md` and report footers.
- Launched live **Hugging Face Spaces** 4-tab interactive demo (`kilroyisalive/pqc-posture-mcp`) ([#12](https://github.com/davejroy/pqc-posture-mcp/pull/12)) and added Official Registries table + `glama.json` maintainer claim for Glama, MCP.so, PyPI, GHCR, and the Official MCP Registry ([#13](https://github.com/davejroy/pqc-posture-mcp/pull/13)).

---

## 1.0.1 (2026-12-11) — Clean-History Re-Release & Official Registry Onboarding

- Standardized documentation IP fixtures strictly to RFC 5737 (`192.0.2.0/24`) and public contact `info@tyrvant.com`, updated `README.md` dark-mode-optimized credential badges (Texas VetHUB, ISC2 CISSP, CompTIA Security+, ISC2 CC, OpenSSF Best Practices), yanked `1.0.0` on PyPI, and published to PyPI Trusted Publishing, GHCR, and the Official MCP Registry (`io.github.davejroy/pqc-posture-mcp`). *(Legacy unsigned `v1.0.1` GitHub Release later retired in favor of Cosign-signed Immutable Releases `v1.0.2+`.)*

---

## 1.0.0 (2026-12-11) — Tyrvant Technologies Public Release

First public open-source release unifying the GSA/OMB M-26-15 compliance toolset, full adversarial/OWASP security hardening, multi-LLM setup, FIPS 140-3 deployment support, and the executable Zero-Trust & PQC mathematical engine.

### Executable Zero-Trust & PQC Mathematical Engine (7 New MCP Tools)
- `zt_analyze_topology`: Tropical $(\min, +)$ attack-path routing and bottleneck weakest-link PQC / NIST SP 800-63B-4 AAL analysis with control-plane isolation checks (`SP 800-207 Sec. 3.4.1`).
- `zt_optimize_segmentation`: Gusfield / Gomory-Hu all-pairs min-cut tree and Dinic max-flow solver for exact blast-radius boundaries and optimal PEP / PQC-terminator placement.
- `zt_verify_firewall_rules`: Exact 4D packet-header hyper-rectangle subtraction verifier detecting shadowed rules, contradictory dead rules, any-any leaks, missing default-deny (`SC-7(5)`), and Flow Register drift.
- `pqc_plan_migration`: Stochastic Mosca Inequality ($X + Y > Z$, Weibull CRQC hazard) combined with monotone submodular knapsack/DAG greedy scheduling against CNSA 2.0 / EO 14412 deadlines.
- `pqc_drift_watch`: Anytime-valid Mixture Likelihood-Ratio E-Detector (Ville's inequality) over probe history streams to catch partial-fleet VIP downgrades with guaranteed false-alarm control.
- `pqc_cbom_diversity`: CycloneDX 1.6 combiner dependency graphing plus Shannon entropy ($e^H$) and HHI monoculture concentration scoring across hard-problem families.
- `pqc_compare_posture`: 6-axis Product Lattice order-theoretic comparator across `(KEM, hedge, signature, symmetric, CNSA 2.0, CMVP)` resolving Pareto trade-offs (e.g., `ML-DSA-87` vs `SLH-DSA`).
- Learning-augmented Gittins/SRPT async batch scheduler + per-subnet AIMD concurrency governor in `pqc_probe_many`.
- Hybrid **BM25 + 2-Step Personalized PageRank + Reciprocal Rank Fusion** retrieval in `skills_search`.

### Multi-LLM Onboarding, FIPS 140-3 & Branding
- First-class `pqc-setup` & installer support for **Claude Code, Claude Desktop, OpenAI Codex CLI, Google Gemini CLI / Antigravity, Cursor, and VS Code** (`--client auto|code|desktop|codex|gemini|cursor|print`).
- Added **FIPS 140-3** runtime detection & strict fail-closed mode (`PQC_FIPS_MODE=1`, `PQC_FIPS_STRICT=1`), `--fips` / `--fips-strict` flags forcing OS system Python (`--python-preference only-system`), `pqc-setup doctor --fips`, `deploy/fips/Dockerfile.fips`, and `docs/FIPS-140-3-INSTALL.md`.
- Added root `AGENTS.md`, `docs/QUICKSTART.md`, `docs/COMPLIANCE-CONTROLS.md`, `docs/ENTERPRISE-INTEGRATION.md`, Kubernetes Pod Security `restricted` + `NetworkPolicy` manifests, and SIEM ingestion guides.
- Official **Tyrvant Technologies LLC** Navy & Gold visual identity (`PQC_BRAND` overridable).

### Security, OWASP & Compliance Hardening
- Hardened against **OWASP Top 10:2025**, **OWASP LLM Top 10 (2025)**, **OWASP Agentic Top 10 (2026)**, **OWASP MCP Top 10**, **NIST SP 800-53 Rev 5**, **CMMC 2.0 / SP 800-171r3**, **FedRAMP**, **OMB M-26-15**, and **NSA CNSA 2.0**.
- $O(1)$ GCRA leaky-bucket rate limiter + fixed-memory $4 \times 1024$ SHA-384 Count-Min Sketch + spray E-detector + OWASP HTTP security headers in `HttpGuardMiddleware`.
- Optional **FIPS 204 ML-DSA-87** and **Hybrid Ed25519 + ML-DSA-87** signed probe attestations (`integrity.py`) and tamper-evident **SHA-512 Merkle hash-chained** JSONL audit logs (`verify_audit_chain`).
- Explicit `authorized_to_scan=true` gate on live probes, 100% bounded MCP tool inputs, dual-layer indirect prompt-injection fencing (`untrusted.py` + `OutputGuardMiddleware`), HTTPS-pinned `csrc.nist.gov` CMVP redirect protection, and 100% CNSA 2.0 SHA-384/SHA-512 code hygiene.
- Cross-platform Windows/macOS/Linux support (fixed POSIX `store.py` startup crash, `msvcrt` file locking, and connect-timeout fail-fast).

### GSA RFI / OMB M-26-15 Posture Tools Included
- `pqc_inspect_certs`, `pqc_probe_tls_versions`, `pqc_scan_code`, `pqc_cmvp_lookup`, `pqc_probe_ike`, `pqc_check_kms_agility`, `pqc_facts_freshness`, `pqc_zt_touchpoints`, `skills_pqc_zt_touchpoints`, and `pqc_evidence_pack`.
- Updated verified fact register (`CHECKED = 2026-12-11`), including NIST IR 8547 final, CMVP `#5586`, OpenSSH 10.6p2, and late-2026 structured-lattice paper verification.

---

## 0.3.0 (Pre-Release Archive)
- Gap assessment (`gap` block), `pqc_gap_report`, FAIL diagnosis, and protocol-aware grade legend.

## 0.2.0 (Pre-Release Archive)
- Added `pqc-all-mcp`, `pqc-setup`, `.mcpb` bundles, one-line installers, and Claude Code plugin.

## 0.1.0 (Pre-Release Archive)
- Initial TLS/SSH probes, config linters, facts register, CycloneDX 1.6 CBOM, and offline skills server.
