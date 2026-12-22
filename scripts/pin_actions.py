#!/usr/bin/env python3
# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Pin every `uses: owner/repo@tag` in .github/workflows to a commit SHA (the tag stays as a comment).

    gh auth status && python3 scripts/pin_actions.py          # rewrite in place
    python3 scripts/pin_actions.py --dry-run                  # only show

Needs the GitHub CLI logged in. A tag can move; a commit SHA cannot, so a compromised
action tag cannot change what your release job runs.
"""

import re
import subprocess
import sys
from pathlib import Path

USES = re.compile(r"^([ \t]*-?[ \t]*uses:[ \t]*)([\w.-]+/[\w.-]+)(/[\w./-]+)?@([\w./-]+)([ \t]*#[^\n]*)?$")


def sha_for(repo: str, ref: str) -> str:
    out = subprocess.run(["gh", "api", f"repos/{repo}/commits/{ref}", "--jq", ".sha"],
                         capture_output=True, text=True, check=True).stdout.strip()
    if not re.fullmatch(r"[0-9a-f]{40}", out):
        raise SystemExit(f"unexpected answer for {repo}@{ref}: {out!r}")
    return out


def main() -> None:
    dry = "--dry-run" in sys.argv
    cache: dict[tuple[str, str], str] = {}
    for f in sorted(Path(".github/workflows").glob("*.yml")):
        out = []
        for ln in f.read_text().splitlines():
            m = USES.match(ln)
            if m and not re.fullmatch(r"[0-9a-f]{40}", m.group(4)):
                lead, repo, sub, ref, _ = m.groups()
                key = (repo, ref)
                if key not in cache:
                    cache[key] = sha_for(repo, ref)
                print(f"{f.name}: {repo}{sub or ''}@{ref} -> {cache[key][:12]}")
                ln = f"{lead}{repo}{sub or ''}@{cache[key]} # {ref}"
            out.append(ln)
        if not dry:
            f.write_text("\n".join(out) + "\n")


if __name__ == "__main__":
    main()
