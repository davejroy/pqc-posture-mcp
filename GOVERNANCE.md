# Project Governance — `pqc-posture-mcp`

This document defines the governance model, roles, decision-making process, and continuity plan for **`pqc-posture-mcp`** (OpenSSF Best Practices Silver/Gold alignment).

## 1. Governance Model
`pqc-posture-mcp` is an open-source project governed under the **Apache License, Version 2.0** and sponsored by **Tyrvant Technologies LLC** (`https://tyrvant.com`). All architectural changes, security updates, and releases flow through public GitHub pull requests with mandatory automated CI, SAST, SCA, fuzzing, and manifest integrity checks.

## 2. Roles & Responsibilities

| Role | Current Holder | Responsibilities |
|---|---|---|
| **Lead Maintainer & Security Officer** | David J. Roy, CISSP (`@davejroy`, `info@tyrvant.com`) | Final merge authority, release signing (Ed25519 SSH-signed tags from `v2.0.1` + Sigstore Cosign on release files; offline FIPS 204 ML-DSA-87 over `SHA512SUMS` planned, see `SECURITY.md`), vulnerability triage, standards verification, and OpenSSF/Glama compliance. |
| **Designated Successor Maintainers** | David Roy & Richard Roy (`info@tyrvant.com`) | Backup repository administration, emergency access continuity, issue/PR triage, and release continuity if the Lead Maintainer is unavailable. |
| **Reviewers & Contributors** | Community contributors (PR-based) | Submit DCO-signed pull requests (`git commit -s`), add regression tests, verify standards citations (`VP`/`VS`), and review security/cryptography changes. |

### Becoming a Co-Maintainer
Active contributors with a track record of reviewed, security-conscious pull requests (including DCO compliance and adherence to `AGENTS.md` and `.agents/rules/tyrvant-security-and-privacy.md`) may be invited by the Lead Maintainer to become Co-Maintainers with triage and review privileges.

### Review before escalated access
No collaborator gets escalated access until the Lead Maintainer has reviewed them. Escalated access means any of: write, maintain or admin access to this repository; reviewer rights on the `pypi` or `ghcr` release environments; access to private vulnerability reports; or access to a release-signing key.

- **What is reviewed:** the person's record of reviewed pull requests in this project, their adherence to `CONTRIBUTING.md`, `AGENTS.md` and `.agents/rules/tyrvant-security-and-privacy.md`, and that their GitHub account uses hardware-backed two-factor authentication (the standard in section 4).
- **How access is given:** the Lead Maintainer adds each collaborator by hand. This repository belongs to a personal GitHub account, where an invited collaborator gets write access and there is no lower role, so an invitation is itself escalated access and is sent only after this review.
- **Record:** the roles table above lists everyone with escalated access.
- **Removal:** access is removed when it is no longer needed, and at once if the account may be compromised.
- TODO (maintainer): decide how often granted access is re-checked (for example once a year), and write the interval here.

## 3. Decision-Making & Release Policy
- **Minor & Patch Releases:** Require all automated CI checks (`pytest` across Linux/macOS/Windows, `ruff`, `mypy`, `Semgrep`, `Trivy`, `Gitleaks`, `zizmor`, `ClusterFuzzLite`, `MANIFEST.sha512`) to pass on a pull request.
- **Major Releases (e.g., `v2.0.0`):** Include a documented migration guide in `CHANGELOG.md` and `docs/RELEASE-NOTES-vX.Y.Z.md`, plus multi-model/independent security review.
- **Code of Conduct:** Enforced across all issues, PRs, and discussions per [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).

## 4. Access Continuity Plan
To ensure continuity of repository administration, PyPI/GHCR publishing, and vulnerability response if the Lead Maintainer is temporarily unavailable:
- **Repository & Package Access:** Protected by hardware-backed 2FA; PyPI and GHCR releases publish via GitHub Actions OIDC Trusted Publishing rather than static personal tokens.
- **Succession & Emergency Recovery:** **David Roy** and **Richard Roy** are designated as Backup / Successor Maintainers for **Tyrvant Technologies LLC**, with access to the offline encrypted break-glass recovery procedure for GitHub repository administration, PyPI/GHCR OIDC release workflows, and release-signing keys so issue triage, PR merging, and security releases can continue within 7 days if the Lead Maintainer becomes unavailable.
