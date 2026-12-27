# Internal CI acceptance policy

This policy keeps quality, documentation, and security as separate release gates. A pass in one area cannot compensate for a failure in another. Provider scores are external signals and never evidence that a release is free of functional or security defects.

## Reviewing a candidate

Record the commit, workflow run and attempt before comparing evidence. Seven OS and Python combinations plus two OpenSSL capability jobs supply nine distinct outcome logs. Each pytest invocation must pass both `--outcome-log` and `--outcome-job-id` explicitly. A local run defaults to `local`. Never relabel a receipt to satisfy the audit. Re-run the producer when its identity is wrong.

Check coverage in the three jobs that generate the JSON reports. Missing reports or duplicate JSON keys invalidate the evidence. The other four matrix jobs still run the full test suite. Keep the producer and threshold conditions identical when changing the matrix.

For Windows FIPS posture, only a registry DWORD of 0 or 1 supplies a known policy state. Missing or malformed policy data is unknown. This signal alone cannot establish module validation or approved-mode operation.

## Interpreting workflow results

Check the exact source commit, workflow, run and attempt for each receipt. The eight dependencies of release-readiness include the test matrix as one job. Its result alone cannot identify which matrix cells ran. Reconcile nine outcome logs and three coverage uploads separately. Treat missing or cancelled runs as unresolved. Never substitute a pull request head for a merge commit.

Review Trivy, Semgrep, zizmor and Gitleaks in the OSS workflow, ClusterFuzzLite in the fuzz workflow and cnsa2-audit in dogfood. Require both CodeQL jobs in oss-security-scan (Python and Actions, security-extended). Check processed analyses against the candidate SHA and review alerts separately. Successful analysis alone does not establish zero findings. A missing fuzz SARIF file gives no evidence of delivery. A dogfood score of 60 meets its numerical floor only. Review findings independently of that score. Unknown gate names, invalid score cutoffs and detected secrets fail enabled CLI gates.

## Required internal gates

| Gate | Required evidence | Pass condition |
| --- | --- | --- |
| Functional quality | Full supported Python and OS matrix, exact job-identified outcome logs, deterministic build comparison, lint and type checks | Every expected job reports success. Every collected test ID runs in at least one expected job. Duplicate, missing, malformed, or unexpected outcome evidence fails closed. Two wheel/sdist builds from separate source copies have identical SHA-512 manifests. Ruff reports zero findings. |
| Coverage | `coverage.py` JSON from one run on each supported OS. The performance-only `is_linear` tests are excluded from coverage runs and listed in the command. | Each OS run has at least 90% statement coverage and at least 90% branch coverage, checked as separate thresholds. No upload status can replace either threshold. |
| Cross-platform typing | Run mypy over every Python file under src on Ubuntu 3.13, Windows 3.14 and macOS 3.14, including unannotated function bodies. | Zero diagnostics. The enrollment test rejects missing or stale paths. Static platform selection alone cannot establish runtime compatibility. |
| Documentation | Tool registry/schema checks, generated plugin parity, manifest validation, runnable example validation, first-party link validation, and changelog review | Every public tool has a non-empty description and a valid input/output schema. All runnable examples pass. No broken first-party links. Generated plugin and content manifest match exactly. Claims about peer authentication, capabilities, and diagnostics match implementation and tests. |
| Security | Locked dependency audit, secret scan, SAST, workflow/action pin checks, runtime image scan, SBOM/provenance checks, and threat-aware negative tests | No new unadjudicated High or Critical findings. No secret findings. Actions use full commit pins. Runtime images are scanned. SBOM and provenance attestations are verified against the release digest. Negative tests fail closed. No broad suppressions are added. |
| Aggregate readiness | `release-readiness` consumes the exact expected internal job set | Every required job is present and successful. A skipped, missing, cancelled, malformed, or failed input fails readiness. |
| Collection inventory control | `scripts/check_collection.py` validates a reviewed inventory against pytest collection manifests and explicit run context | Every inventoried test is collected where expected and runs in at least one expected job. Duplicate, missing, deselected, malformed, stale, or spoofed evidence fails. |

The current `release-readiness` DAG covers the eight named jobs in this workflow only. It does not gate the separate OSS scan, fuzz, or dogfood workflow runs, nor provider-side processing and ratings. Those remain independent evidence and must be reviewed for the same source revision. The aggregate check has been added to CI, but repository branch protection has not been changed to require it.

The existing skip audit's test-ID universe currently comes from uploaded pytest outcome logs. It detects tests that were collected but never ran in any expected job. It cannot detect a test omitted from collection by every job. The local inventory validator closes that gap only when supplied a complete reviewed inventory and manifests from the full job matrix. Neither exists in hosted CI yet, so describe the active audit narrowly as checking collected test IDs.

### Collection inventory control — implemented locally, hosted activation blocked

`scripts/check_collection.py` validates the versioned inventory and its job-specific collection manifests. The pytest plugin in `tests/conftest.py` can emit those run-bound manifests. Synthetic tests cover ordinary and parametrized IDs, module-skip placeholders, explicit capability/platform exclusions, exact job sets, stale run or commit identity, spoofed job IDs, duplicates, malformed JSON, tests omitted from every job, tests that never execute, and unauthorized deselection. This control is not connected to hosted CI yet.

Activation requires a versioned inventory containing the complete test-ID set and an exact per-job partition into expected collection or a reasoned exclusion. Generate it from the full, unfiltered test collection on every supported platform/capability job. An inventoried ID absent from every job, any unlisted collected ID, an empty collection, a collection error, or any deselection fails. Do not infer the expected set from the same artifacts being audited. Review inventory updates with changes to tests and CI matrix identities.

Each full-suite job must emit a collection manifest and outcome record bound to `run_id`, `run_attempt`, `workflow_ref`, event commit SHA, pull-request head SHA when applicable, stable matrix `job_id`, and SHA-512 of the exact inventory bytes. The checker compares those values to trusted workflow context and requires exact agreement across every artifact. Keep artifacts scoped to the current run and attempt. Reject missing, duplicate, stale, replayed, or cross-run records. Platform/capability exclusions and module-skip placeholders must be explicit in the reviewed per-job inventory. A synthetic inventory is test evidence for the validator only. It cannot enroll the real repository matrix.

The current local machine provides Windows/Python 3.14 evidence only. Do not fabricate Ubuntu, macOS, OpenSSL 3.5, or OpenSSL 3.0 enrollment from that run. Until a human reviews a complete inventory generated from trusted collection on every expected job, the hosted check must remain inactive and the collection-omission limitation must remain visible.

Coverage floors are set at 90% for both measures. The initial Windows/Python 3.14 measurement on the #88 change was 95.78% statements and 93.62% branches, leaving a measurable margin above each floor. The floor applies independently to every supported OS coverage run.

## Provider signals and local controls

| External signal | Locally enforceable control | What remains provider-owned |
| --- | --- | --- |
| OpenSSF Scorecard | Full-SHA action pins, least permissions, dependency and secret checks, protected review flow, and a named aggregate readiness check | Scorecard's hosted analysis, repository metadata, and score refresh. A passing local check does not establish a particular Scorecard score. |
| OpenSSF Best Practices | License and contribution metadata, reproducible build evidence, documentation and test gates, vulnerability response information | Badge assessment and any external review or badge approval. |
| Sonar | Ruff security and correctness rules, configured mypy checks, deterministic and negative tests, line and branch thresholds, and complexity/duplication thresholds when measured | SonarCloud's analysis profile, hosted analysis result, and provider-specific score. Do not claim equivalence without matching the profile and report. |
| Codecov | Generate coverage reports locally and enforce both thresholds before upload | Upload receipt, hosted report processing, and Codecov's own status. Manual dispatch on branches beginning with `codex/internal-ci-` defers Codecov delivery. Both coverage floors still apply. Record delivery as pending on these runs. On other runs a Codecov action error blocks the matrix job. Classify delivery errors separately from measured coverage. Successful delivery does not prove ingestion or a provider grade. |
| Glama | Validate MCP metadata, public tool descriptions and schemas, local examples, and package smoke tests | Registry listing, external review, and provider rating. Local checks cannot promise a Glama score. |

External ratings must be described as unknown until the provider reports them for the exact revision. Do not submit external assessments until the internal gate is proven and human review requirements are met.

## Staged work

### Stage 1: close the observed audit false passes

Strictly validate boolean outcome values and JSON structure. Require the exact expected job identity set, reject repeated paths and identities, record unexecuted collected tests, and distinguish call-phase xfails from `xfail(run=False)`. Keep platform and collection skips eligible to pass only when the same ID runs in another expected job.

### Stage 2: make internal quality evidence fail closed

Use separate statement and branch thresholds, cross-platform type checks for changed platform-sensitive modules, and an aggregate readiness check. Preserve the test matrix, reproducible build check, manifest check, plugin parity check, and no-push image smoke tests. Add a reviewed, versioned pytest node-ID inventory so skip audit also detects tests omitted from every job's collection. Keep inventory changes reviewable alongside test additions and removals.

### Stage 3: close documentation and security evidence gaps

Enroll the reviewed per-platform inventory and run-bound manifests in hosted CI after trusted collection data is available. Add explicit runnable-example and link validation. Make MCP schema snapshots and tool descriptions part of CI. Add release-digest-bound SBOM and provenance verification and ensure image scans are mandatory. Review every suppression narrowly and keep findings with no disposition as gate failures.

### Stage 4: configure external enforcement after human review

The aggregate check is useful only when repository rules require it. Human review count, review age, contributor diversity, and provider-owned rescoring cannot be created by local tests. Confirm branch rules and human review requirements separately before external assessment. This change does not modify repository rules or submit scores.

## Fact register review

The 60-day freshness check measures review age. It cannot verify a claim. Before updating a review date, check each cited record and retain only supported claims. On 2026-12-27 the cmvp-pqc review used the approved algorithm lists on NIST certificates [5314](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5314), [5247](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5247), [5523](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5523) and [5586](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5586). The offline certificate register retains its own review dates for the additional fields it reports.
