# Project Governance — `pqc-posture-mcp`

This document defines the governance model, roles, decision-making process, and continuity plan for **`pqc-posture-mcp`** (OpenSSF Best Practices Silver/Gold alignment).

## 1. Governance Model
`pqc-posture-mcp` is an open-source project governed under the **Apache License, Version 2.0** and sponsored by **Tyrvant Technologies LLC** (`https://tyrvant.com`). All architectural changes, security updates, and releases flow through public GitHub pull requests with mandatory automated CI, SAST, SCA, fuzzing, and manifest integrity checks.

## 2. Roles & Responsibilities

| Role | Current Holder | Responsibilities |
|---|---|---|
| **Lead Maintainer & Security Officer** | David J. Roy, CISSP (`@davejroy`, `info@tyrvant.com`) | Final merge authority, release signing (Sigstore Cosign + offline FIPS 204 ML-DSA-87), vulnerability triage, standards verification, and OpenSSF/Glama compliance. |
| **Reviewers & Contributors** | Community contributors (PR-based) | Submit DCO-signed pull requests (`git commit -s`), add regression tests, verify standards citations (`VP`/`VS`), and review security/cryptography changes. |

### Becoming a Co-Maintainer
Active contributors with a track record of reviewed, security-conscious pull requests (including DCO compliance and adherence to `AGENTS.md` and `.agents/rules/tyrvant-security-and-privacy.md`) may be invited by the Lead Maintainer to become Co-Maintainers with triage and review privileges.

## 3. Decision-Making & Release Policy
- **Minor & Patch Releases:** Require all automated CI checks (`pytest` across Linux/macOS/Windows, `ruff`, `mypy`, `Semgrep`, `Trivy`, `Gitleaks`, `zizmor`, `ClusterFuzzLite`, `MANIFEST.sha512`) to pass on a pull request.
- **Major Releases (e.g., `v2.0.0`):** Include a documented migration guide in `CHANGELOG.md` and `docs/RELEASE-NOTES-vX.Y.Z.md`, plus multi-model/independent security review.
- **Code of Conduct:** Enforced across all issues, PRs, and discussions per [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).

## 4. Access Continuity Plan
To ensure continuity of repository administration, PyPI/GHCR publishing, and vulnerability response if the Lead Maintainer is temporarily unavailable:
- **Repository & Package Access:** Protected by hardware-backed 2FA; PyPI and GHCR releases publish via GitHub Actions OIDC Trusted Publishing rather than static personal tokens.
- **Succession & Emergency Recovery:** Tyrvant Technologies LLC maintains an offline encrypted recovery procedure for repository administration and release-signing keys so a designated successor maintainer can resume issue triage, PR review, and security releases within 7 days.
