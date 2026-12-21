#!/usr/bin/env python3
# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Show how often each install method was downloaded, so you can keep the popular ones.

    python3 scripts/download_stats.py [--repo davejroy/pqc-posture-mcp]

Reads public data only: GitHub release asset download counts (via `gh api`), PyPI
downloads (pypistats.org) and GHCR is shown as a pointer (GitHub's package page has the count).
Counts are rough: bots, mirrors and CI also download. Compare methods against each other, not as user counts.
"""

import argparse
import json
import re
import subprocess
import urllib.request
from collections import defaultdict

METHODS = [
    (r"^pqc-all-.*\.mcpb$", "Desktop bundle: all"),
    (r"^pqc-posture-.*\.mcpb$", "Desktop bundle: posture"),
    (r"^pqc-skills-.*\.mcpb$", "Desktop bundle: skills"),
    (r"^install-all\.sh$", "One-line Mac/Linux: all"),
    (r"^install-posture\.sh$", "One-line Mac/Linux: posture"),
    (r"^install-skills\.sh$", "One-line Mac/Linux: skills"),
    (r"^install-all\.ps1$", "One-line Windows: all"),
    (r"^install-posture\.ps1$", "One-line Windows: posture"),
    (r"^install-skills\.ps1$", "One-line Windows: skills"),
    (r"\.whl$", "Wheel (also fetched by every installer)"),
    (r"\.tar\.gz$", "Source archive"),
]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default="davejroy/pqc-posture-mcp")
    a = ap.parse_args()
    raw = subprocess.run(["gh", "api", f"repos/{a.repo}/releases", "--paginate", "--jq",
                          ".[] | {assets: [.assets[] | {name, download_count}]}"],
                         capture_output=True, text=True, check=True).stdout
    releases = [json.loads(line) for line in raw.splitlines() if line.strip()]
    totals: dict[str, int] = defaultdict(int)
    for rel in releases:
        for asset in rel.get("assets", []):
            for pat, label in METHODS:
                if re.search(pat, asset["name"]):
                    totals[label] += asset["download_count"]
                    break
    print("GitHub release downloads (all versions)")
    for label, n in sorted(totals.items(), key=lambda kv: -kv[1]):
        print(f"  {n:6d}  {label}")
    try:
        # Constant https URL (no user input reaches urlopen).
        with urllib.request.urlopen(  # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
                "https://pypistats.org/api/packages/pqc-posture-mcp/recent", timeout=15) as r:  # noqa: S310
            d = json.load(r)["data"]
        print(f"PyPI (pip/uvx) last month: {d['last_month']}  last week: {d['last_week']}")
    except Exception as exc:  # noqa: BLE001
        print(f"PyPI stats not available yet ({type(exc).__name__}).")
    print("Docker (GHCR): see the package page under the repo's Packages tab.")
    print("Plugin and MCP Registry installs are not counted by GitHub or PyPI; the registry page and repo clone traffic are the only signals.")


if __name__ == "__main__":
    main()
