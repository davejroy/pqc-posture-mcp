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

## Licensing & Developer Certificate of Origin (DCO)

By contributing, you agree your contribution is licensed under the **Apache License, Version 2.0** (`LICENSE`), and certify under the [Developer Certificate of Origin (DCO 1.1)](https://developercertificate.org/) that you have the right to submit it (`git commit -s`). Copyright remains with each contributor and **Tyrvant Technologies LLC** for its authored code; trademarks remain reserved under Apache-2.0 Section 6 (see `NOTICE`).
