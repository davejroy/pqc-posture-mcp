#!/usr/bin/env python3
# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Write MANIFEST.sha512 (sha512sum format) for a content directory.

    python3 scripts/make_manifest.py src/pqc_skills_mcp/content   # skills content (server checks it)
    python3 scripts/make_manifest.py .                              # whole repo (release check)
    python3 scripts/make_manifest.py --check .                      # fail if MANIFEST.sha512 is stale (CI)
    sha512sum -c MANIFEST.sha512

Inside a git work tree only files git tracks, or would track (untracked but
not ignored), are listed. Ignored local files such as .env or secrets/* never
reach the manifest, and the result is the same on a dev box and in CI.

Sign the manifest (for example ML-DSA-87 from your CA or KMS, plus an
LMS signature) and keep the signatures next to it as MANIFEST.sha512.*.sig.
Set SKILLS_REQUIRE_MANIFEST=1 so the server refuses content that changed.
"""

from __future__ import annotations

import hashlib
import subprocess
import sys
from pathlib import Path

NAME = "MANIFEST.sha512"


def sha512_file(path: Path) -> str:
    h = hashlib.sha512()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


SKIP = {".venv", ".git", "__pycache__", ".pytest_cache", ".ruff_cache", ".hypothesis", "dist", "build", ".mypy_cache"}


def _candidates(root: Path) -> list[Path]:
    """Files under root: git-tracked or untracked-but-not-ignored when in a git work tree, else every file."""
    try:
        out = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", "."],
            check=True, capture_output=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError):
        return list(root.rglob("*"))
    return [root / rel for rel in out.decode("utf-8").split("\0") if rel]


def build_lines(root: Path) -> list[str]:
    files = sorted(
        {p for p in _candidates(root) if p.is_file() and not (SKIP & set(p.relative_to(root).parts))
         and not any(part.endswith(".egg-info") for part in p.parts)
         and not (p.name == NAME and p.parent == root) and not p.name.endswith(".sig")},
        key=lambda p: p.relative_to(root).as_posix(),
    )
    return [f"{sha512_file(p)}  {p.relative_to(root).as_posix()}" for p in files]


def main() -> int:
    args = sys.argv[1:]
    check = "--check" in args
    args = [a for a in args if a != "--check"]
    if len(args) != 1:
        print(__doc__)
        return 2
    root = Path(args[0])
    lines = build_lines(root)
    body = "\n".join(lines) + "\n"
    target = root / NAME
    if not check:
        target.write_text(body, encoding="utf-8", newline="\n")
        print(f"wrote {target} ({len(lines)} files)")
        return 0
    current = target.read_text(encoding="utf-8") if target.is_file() else ""
    if current == body:
        print(f"{target} is up to date ({len(lines)} files)")
        return 0
    want = {ln.split("  ", 1)[1]: ln for ln in lines}
    have = {ln.split("  ", 1)[1]: ln for ln in current.splitlines() if "  " in ln}
    for path in sorted(want.keys() - have.keys()):
        print(f"missing from manifest: {path}")
    for path in sorted(have.keys() - want.keys()):
        print(f"listed but not in repo: {path}")
    for path in sorted(k for k in want.keys() & have.keys() if want[k] != have[k]):
        print(f"hash changed: {path}")
    if want == have:
        print("same entries, different order or formatting")
    print(f"{target} is stale. Run: python3 scripts/make_manifest.py {args[0]}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
