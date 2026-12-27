# Internal CI acceptance policy

This policy keeps quality, documentation, and security as separate release gates. A pass in one area cannot compensate for a failure in another. Provider scores are external signals and never evidence that a release is free of functional or security defects.

## Required internal gates

| Gate | Required evidence | Pass condition |
| --- | --- | --- |
| Functional quality | Full supported Python and OS matrix, exact job-identified outcome logs, deterministic build comparison, lint and type checks | Every expected job reports success. Every collected test ID runs in at least one expected job. Duplicate, missing, malformed, or unexpected outcome evidence fails closed. Two wheel/sdist builds from separate source copies have identical SHA-512 manifests. Ruff reports zero findings. |
| Coverage | `coverage.py` JSON from one run on each supported OS. The performance-only `is_linear` tests are excluded from coverage runs and listed in the command. | Each OS run has at least 90% statement coverage and at least 90% branch coverage, checked as separate thresholds. No upload status can replace either threshold. |
| Cross-platform typing | The configured full mypy module list on Ubuntu, plus `ssh_probe.py` on Windows and macOS | Zero type errors in each required type-check job. Expand the cross-platform module set as platform-specific errors are fixed. Do not silence platform errors with broad ignores. |
| Documentation | Tool registry/schema checks, generated plugin parity, manifest validation, runnable example validation, first-party link validation, and changelog review | Every public tool has a non-empty description and a valid input/output schema. All runnable examples pass. No broken first-party links. Generated plugin and content manifest match exactly. Claims about peer authentication, capabilities, and diagnostics match implementation and tests. |
| Security | Locked dependency audit, secret scan, SAST, workflow/action pin checks, runtime image scan, SBOM/provenance checks, and threat-aware negative tests | No new unadjudicated High or Critical findings. No secret findings. Actions use full commit pins. Runtime images are scanned. SBOM and provenance attestations are verified against the release digest. Negative tests fail closed. No broad suppressions are added. |
| Aggregate readiness | `release-readiness` consumes the exact expected internal job set | Every required job is present and successful. A skipped, missing, cancelled, malformed, or failed input fails readiness. |

The current `release-readiness` DAG covers the eight named jobs in this workflow only. It does not gate the separate OSS scan, fuzz, or dogfood workflow runs, nor provider-owned uploads and ratings. Those remain independent evidence and must be reviewed for the same source revision. The aggregate check has been added to CI, but repository branch protection has not been changed to require it.

The skip audit's test-ID universe currently comes from the uploaded pytest outcome logs. It detects tests that were collected but never ran in any expected job. It cannot detect a test omitted from collection by every job. Closing that gap requires a reviewed, versioned expected-collection inventory and an exact comparison against the union of job logs. Until that inventory is implemented, describe the audit narrowly as checking collected test IDs.

### Collection inventory contract — follow-up, not yet implemented

Keep a versioned, sorted inventory of pytest node IDs in the repository. Generate it from the locked test environment with the full, unfiltered collection command. Updating it is required when tests are added or removed and receives ordinary human review. The audit must compare the exact inventory set with the union of collected node IDs from every expected full-suite job. An inventory ID absent from every job, any unlisted collected ID, an empty collection, a collection error, or an unapproved deselection fails the gate. Do not infer the expected set from the same uploaded logs being audited.

Each full-suite job must emit a collection manifest before execution and an outcome record after execution. Bind both to `run_id`, `run_attempt`, workflow identity, event commit SHA, pull-request head SHA when applicable, and stable matrix `job_id`. The audit must compare these values to the current workflow context and require exact agreement across every artifact. Keep artifact names scoped to the run and attempt, and reject missing, duplicate, stale, or cross-run records. Record explicit deselected IDs and fail unless a reviewed policy entry authorizes that exact selection. Platform and capability skips remain collected IDs and must be observed in the per-job records, then run successfully in at least one eligible job. Any platform/capability exception must be explicit in the reviewed inventory policy rather than silently disappearing from collection.

Coverage floors are set at 90% for both measures. The initial Windows/Python 3.14 measurement on the #88 change was 95.78% statements and 93.62% branches, leaving a measurable margin above each floor. The floor applies independently to every supported OS coverage run.

## Provider signals and local controls

| External signal | Locally enforceable control | What remains provider-owned |
| --- | --- | --- |
| OpenSSF Scorecard | Full-SHA action pins, least permissions, dependency and secret checks, protected review flow, and a named aggregate readiness check | Scorecard's hosted analysis, repository metadata, and score refresh. A passing local check does not establish a particular Scorecard score. |
| OpenSSF Best Practices | License and contribution metadata, reproducible build evidence, documentation and test gates, vulnerability response information | Badge assessment and any external review or badge approval. |
| Sonar | Ruff security and correctness rules, configured mypy checks, deterministic and negative tests, line and branch thresholds, and complexity/duplication thresholds when measured | SonarCloud's analysis profile, hosted analysis result, and provider-specific score. Do not claim equivalence without matching the profile and report. |
| Codecov | Generate coverage reports locally and enforce both thresholds before upload | Upload receipt, hosted report processing, and Codecov's own status. Current upload uses `fail_ci_if_error: false`, so upload success is informational. |
| Glama | Validate MCP metadata, public tool descriptions and schemas, local examples, and package smoke tests | Registry listing, external review, and provider rating. Local checks cannot promise a Glama score. |

External ratings must be described as unknown until the provider reports them for the exact revision. Do not submit external assessments until the internal gate is proven and human review requirements are met.

## Staged work

### Stage 1: close the observed audit false passes

Strictly validate boolean outcome values and JSON structure. Require the exact expected job identity set, reject repeated paths and identities, record unexecuted collected tests, and distinguish call-phase xfails from `xfail(run=False)`. Keep platform and collection skips eligible to pass only when the same ID runs in another expected job.

### Stage 2: make internal quality evidence fail closed

Use separate statement and branch thresholds, cross-platform type checks for changed platform-sensitive modules, and an aggregate readiness check. Preserve the test matrix, reproducible build check, manifest check, plugin parity check, and no-push image smoke tests. Add a reviewed, versioned pytest node-ID inventory so skip audit also detects tests omitted from every job's collection. Keep inventory changes reviewable alongside test additions and removals.

### Stage 3: close documentation and security evidence gaps

Implement the collection inventory contract above. Add explicit runnable-example and link validation. Make MCP schema snapshots and tool descriptions part of CI. Add release-digest-bound SBOM and provenance verification and ensure image scans are mandatory. Review every suppression narrowly and keep findings with no disposition as gate failures.

### Stage 4: configure external enforcement after human review

The aggregate check is useful only when repository rules require it. Human review count, review age, contributor diversity, and provider-owned rescoring cannot be created by local tests. Confirm branch rules and human review requirements separately before external assessment. This change does not modify repository rules or submit scores.
