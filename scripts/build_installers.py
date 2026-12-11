#!/usr/bin/env python3
# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Stamp the installers with a flavor and version: install-{all,posture,skills}.{sh,ps1}.

    python3 scripts/build_installers.py [--out dist]

One file per flavor and platform, so a release page download count tells you which
choice people made. The scripts are otherwise identical.
"""

import argparse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FLAVORS = ("all", "posture", "skills")


def project_version() -> str:
    for line in (ROOT / "pyproject.toml").read_text().splitlines():
        if line.startswith("version"):
            return line.split("=")[1].strip().strip('"')
    raise SystemExit("version not found")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="dist")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    v = project_version()
    for ext in ("sh", "ps1"):
        tpl = (ROOT / "installers" / f"install.{ext}").read_text(encoding="utf-8")
        for fl in FLAVORS:
            text = tpl.replace("@VERSION@", v).replace("@FLAVOR@", fl)
            dest = out / f"install-{fl}.{ext}"
            nl = "\r\n" if ext == "ps1" else "\n"
            dest.write_bytes(text.replace("\r\n", "\n").replace("\n", nl).encode("utf-8"))
            if ext == "sh":
                dest.chmod(0o755)
            print("wrote", dest)


if __name__ == "__main__":
    main()
