#!/usr/bin/env python3
# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Regenerate the profile and exception-register docs from pqc_posture_mcp.standards.

    PYTHONPATH=src python3 scripts/gen_docs.py
    python3 scripts/make_manifest.py src/pqc_skills_mcp/content

Run it after editing standards.py so both servers say the same thing.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from pqc_posture_mcp import standards

DOCS = Path(__file__).resolve().parents[1] / "src" / "pqc_skills_mcp" / "content" / "docs"


def cell(text: str) -> str:
    return str(text).replace("|", "/").replace("\n", " ")


def profile_doc() -> str:
    out = [
        "---", "title: Reference crypto profile", f"checked: {standards.CHECKED}", "tags: [pqc, profile, cnsa2]", "---", "",
        "# Reference crypto profile", "",
        "Two profiles. Pick one per scope and say which.", "",
        "- **S (strict):** CNSA 2.0 algorithms applied now, plus hedges. Use it for new builds.",
        "- **T (transition):** hybrid key exchange everywhere you control, for existing systems.", "",
        "Override these rows with `PQC_PROFILE_FILE` (see the README).", "",
    ]
    for prof, title in (("S", "Profile S (strict)"), ("T", "Profile T (transition)")):
        out += [f"## {title}", "", "| Function | Required | Exception fallback |", "|---|---|---|"]
        out += [f"| {cell(r['function'])} | {cell(r['required'])} | {cell(r.get('exception', 'none'))} |"
                for r in standards.PROFILE_STANDARD[prof]]
        out.append("")
    out += ["## Probe grades", "", "| Grade | Meaning |", "|---|---|"]
    out += [f"| {g} | {cell(m)} |" for g, m in standards.GRADE_MEANING.items()]
    out += ["", "Use S for machine-to-machine traffic you control. Anything below S, including H1024 for human UIs, needs a numbered exception, because hybrids are not CNSA 2.0.", ""]
    return "\n".join(out)


def exceptions_doc() -> str:
    out = [
        "---", "title: Example exception register", f"checked: {standards.CHECKED}", "tags: [pqc, exceptions]", "---", "",
        "# Example exception register", "",
        "These are common, honest gaps when you hold an environment to profile S. Copy the ones that apply,",
        "add an owner and a review date, and delete the rest. Every exception needs a compensating control",
        "and a trigger that closes it.", "",
        "| ID | Exception | Compensating control | Trigger to close |", "|---|---|---|---|",
    ]
    out += [f"| {e['id']} | {cell(e['exception'])} | {cell(e['control'])} | {cell(e['trigger'])} |" for e in standards.EXCEPTIONS]
    out += ["", "An exception without a trigger to close it is a permanent weakness with paperwork.", ""]
    return "\n".join(out)


def main() -> int:
    DOCS.mkdir(parents=True, exist_ok=True)
    (DOCS / "reference-profile.md").write_text(profile_doc(), encoding="utf-8")
    (DOCS / "exception-register-example.md").write_text(exceptions_doc(), encoding="utf-8")
    print(f"wrote {DOCS / 'reference-profile.md'} and {DOCS / 'exception-register-example.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
