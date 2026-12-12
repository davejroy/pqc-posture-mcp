#!/usr/bin/env python3
# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Write MANIFEST.sha512 (sha512sum format) for a content directory.

    python3 scripts/make_manifest.py src/pqc_skills_mcp/content   # skills content (server checks it)
    python3 scripts/make_manifest.py .                              # whole repo (release check)
    sha512sum -c MANIFEST.sha512

Sign the manifest (for example ML-DSA-87 from your CA or KMS, plus an
LMS signature) and keep the signatures next to it as MANIFEST.sha512.*.sig.
Set SKILLS_REQUIRE_MANIFEST=1 so the server refuses content that changed.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

NAME = "MANIFEST.sha512"


def sha512_file(path: Path) -> str:
    h = hashlib.sha512()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    root = Path(sys.argv[1])
    skip = {".venv", ".git", "__pycache__", ".pytest_cache", ".ruff_cache", ".hypothesis", "dist", "build", ".mypy_cache"}
    files = sorted(p for p in root.rglob("*") if p.is_file() and not (skip & set(p.parts))
                   and not any(part.endswith(".egg-info") for part in p.parts)
                   and not (p.name == NAME and p.parent == root) and not p.name.endswith(".sig"))
    lines = [f"{sha512_file(p)}  {p.relative_to(root).as_posix()}" for p in files]
    (root / NAME).write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {root / NAME} ({len(lines)} files)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
