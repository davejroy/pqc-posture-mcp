# Contributing

- Open an issue first for anything larger than a small fix.
- Facts in `src/pqc_posture_mcp/standards.py` need a source URL and a status (VP primary, VS secondary). Update `CHECKED` when you re-verify. Then run `PYTHONPATH=src python3 scripts/gen_docs.py`.
- Probe changes need a test against a real server or the fake SSH server in `tests/conftest.py`.
- Never add hostnames, addresses, credentials or findings from a real environment, including your own.
- Run `uv run ruff check src/` and `uv run pytest -q` before you open a pull request.
- After editing anything under `src/pqc_skills_mcp/content/`, run `python3 scripts/make_manifest.py src/pqc_skills_mcp/content`.
- Before pushing any PR, refresh the repo manifest with `python3 scripts/make_manifest.py .` and verify `tests/test_privacy_hygiene.py`.

## Licensing & Developer Certificate of Origin (DCO)

By contributing, you agree your contribution is licensed under the **Apache License, Version 2.0** (`LICENSE`), and certify under the [Developer Certificate of Origin (DCO 1.1)](https://developercertificate.org/) that you have the right to submit it (`git commit -s`). Copyright remains with each contributor and **Tyrvant Technologies LLC** for its authored code; trademarks remain reserved under Apache-2.0 Section 6 (see `NOTICE`).
