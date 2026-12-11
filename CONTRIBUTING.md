# Contributing

- Open an issue first for anything larger than a small fix.
- Facts in `src/pqc_posture_mcp/standards.py` need a source URL and a status (VP primary, VS secondary). Update `CHECKED` when you re-verify. Then run `PYTHONPATH=src python3 scripts/gen_docs.py`.
- Probe changes need a test against a real server or the fake SSH server in `tests/conftest.py`.
- Never add hostnames, addresses, credentials or findings from a real environment, including your own.
- Run `pytest -q` before you open a pull request. After editing anything under `src/pqc_skills_mcp/content/`, run `python3 scripts/make_manifest.py src/pqc_skills_mcp/content`.

By contributing you agree your contribution is licensed under Apache-2.0.
