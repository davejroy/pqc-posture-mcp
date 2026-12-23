# Contributing

- Open an issue first for anything larger than a small fix.
- Facts in `src/pqc_posture_mcp/standards.py` need a source URL and a status (VP primary, VS secondary). Update `CHECKED` when you re-verify. Then run `PYTHONPATH=src python3 scripts/gen_docs.py`.
- Probe changes need a test against a real server or the fake SSH server in `tests/conftest.py`.
- Never add hostnames, addresses, credentials or findings from a real environment, including your own.
- Run `uv run ruff check src/` and `uv run pytest -q` before you open a pull request.
- After editing anything under `src/pqc_skills_mcp/content/`, run `python3 scripts/make_manifest.py src/pqc_skills_mcp/content`.
- Before pushing any PR, refresh the repo manifest with `python3 scripts/make_manifest.py .` and verify `tests/test_privacy_hygiene.py`.

## Coding Standards & Mandatory Testing Policy
- **Style Guide:** Python code follows **PEP 8** (120-char line length, Python 3.12+ type annotations) and is automatically enforced in CI by **`ruff`** (`uv run ruff check src/`) and **`mypy`** (`[tool.mypy]` in `pyproject.toml`).
- **Mandatory Automated Tests:** Every new feature, rule, or bug fix **must** include automated unit/regression tests under `tests/` (`pytest`). Pull requests that reduce coverage or fail `ruff`, `mypy`, `Semgrep`, `Trivy`, `Gitleaks`, `zizmor`, or `MANIFEST.sha512` will not be merged.

## Tests: when and how they run

When tests run:

- On every pull request (opened, new commits pushed, or marked ready for review), on every push to `main`, and on manual runs: `.github/workflows/ci.yml`.
- Before every release: `.github/workflows/release.yml` calls the whole of `ci.yml` as its first job (`needs: ci`), so nothing is built, signed or published while a CI job fails.
- Weekly and on pull requests: the security scans in `oss-security-scan.yml`, the ClusterFuzzLite run in `cflite.yml` and the self-scan in `pqc-dogfood.yml`. `docs/SECURITY-TESTING.md` lists every check and its gate.

How CI runs them:

- `uv sync --frozen --extra test`, then `uv run pytest -q -rs`, on Ubuntu, Windows and macOS with Python 3.12, 3.13 and 3.14 (the matrix in `ci.yml` leaves out two combinations).
- The Ubuntu / Python 3.13 job also runs `ruff` and `mypy`, and a coverage run that is uploaded to Codecov.
- The `live-openssl35` job runs the live ML-KEM handshake tests in a container with OpenSSL 3.5 or later.
- The Hypothesis property tests in `tests/test_fuzz.py` use the `ci` profile (300 examples) unless `HYPOTHESIS_PROFILE` picks another.

How to run them yourself:

```bash
uv sync --frozen --extra test
uv run ruff check src/ tests/ scripts/
uv run mypy
uv run pytest -q -rs
python3 -I scripts/make_manifest.py --check .
```

Tests policy: every major change (a new or changed MCP tool, probe, parser, rule, grade, output format or security control) and every bug fix adds or updates automated tests under `tests/` in the same pull request. A bug fix adds a regression test that fails without the fix. A change to the MCP tool surface also updates the reviewed snapshot (`tests/snapshots/tool_surface.sha512.json`, see `AGENTS.md`).

## Code review

Who reviews:

- The Lead Maintainer named in [GOVERNANCE.md](GOVERNANCE.md) reviews every pull request and is the only person who merges. `.github/CODEOWNERS` assigns every path to the Lead Maintainer.
- Changes reach `main` only through a pull request. The main branch ruleset requires one, and requires the configured status checks to pass first.
- The goal is review by a human who is not the author on every change, and at least half of the changes in each release (OpenSSF Gold `two_person_review`). Today the project has one active maintainer, so that goal is not met yet.
- TODO (maintainer): name the second human reviewer, and decide whether the main branch ruleset should require one approving review.
- TODO (maintainer): list here the status checks that the main branch ruleset requires (they are set in the GitHub repository settings, not in this repository).

AI review tools such as OpenAI Codex, GitHub Copilot code review and gitar may comment on a pull request. Answer or fix each comment as you would a human one. AI review does not count as the human review, and an AI tool never approves a merge.

How review is done:

- On the GitHub pull request. The reviewer reads the full diff, the CI results and the code scanning results for the pull request.
- Comments are answered in the pull request, by a fix or a reply. The author pushes fixes as new commits so the review history stays readable.
- A finding from a reviewer or a tool is checked with a test, not accepted or dismissed on sight (`.agents/rules/tyrvant-security-and-privacy.md`, section 4).

What the reviewer checks:

- [ ] The change does what the pull request says, and nothing else.
- [ ] Tests are added or updated as the tests policy above asks, and a bug fix has a regression test.
- [ ] CI is green: the `ci.yml` jobs (pytest on every OS and Python version, `ruff`, `mypy`, pip-audit, actionlint, shellcheck, the content manifest, the plugin copy check, `MANIFEST.sha512`, the OpenSSL 3.5 live tests and both Docker builds), and the `oss-security-scan.yml` jobs (Semgrep, zizmor, Gitleaks, Trivy), ClusterFuzzLite and the PQC self-scan.
- [ ] No new Trivy HIGH or CRITICAL result in code scanning. The Trivy job reports to code scanning but does not fail on findings, so the reviewer checks it.
- [ ] Any new suppression (`nosemgrep`, `noqa`, a `per-file-ignores` entry in `pyproject.toml`, a `.trivyignore.yaml` entry or a Sonar exclusion) has a written reason and is limited to the lines or files that need it.
- [ ] `MANIFEST.sha512` is rebuilt with `python3 -I scripts/make_manifest.py .` and `python3 -I scripts/make_manifest.py --check .` passes.
- [ ] `CHANGELOG.md` has an entry with the pull request number.
- [ ] When the change adds or changes a control for a threat in `docs/THREAT-MODEL.md`, the matching row is updated (`tests/test_threat_model.py` checks that every row points at a real test).
- [ ] Facts in `src/pqc_posture_mcp/standards.py` have a source URL and a status, as listed at the top of this file.
- [ ] No secrets, private keys, tokens, real hostnames, real addresses or findings from a real environment (`tests/test_privacy_hygiene.py` and Gitleaks catch some of this; the reviewer checks the rest).
- [ ] Every commit carries a DCO `Signed-off-by` line (`git commit -s`), as the section below asks.

What makes a pull request acceptable:

- Every item in the checklist is met, or the pull request says why an item does not apply.
- Every review comment, human or AI, is resolved.
- The reviewer is satisfied that the change is a worthwhile change and free of known issues that argue against merging it.

## Licensing & Developer Certificate of Origin (DCO)

By contributing, you agree your contribution is licensed under the **Apache License, Version 2.0** (`LICENSE`), and certify under the [Developer Certificate of Origin (DCO 1.1)](https://developercertificate.org/) that you have the right to submit it (`git commit -s`). Copyright remains with each contributor and **Tyrvant Technologies LLC** for its authored code; trademarks remain reserved under Apache-2.0 Section 6 (see `NOTICE`).
