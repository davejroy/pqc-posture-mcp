# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""``pqc-review-segmentation``: review a segmentation design on this machine, with no model and no network.

    pqc-review-segmentation design.yaml
    pqc-review-segmentation design.yaml --profile S --format json
    pqc-review-segmentation design.yaml --alias-ids --format markdown
    pqc-review-segmentation design.yaml --fail-on high

Exit codes: 0 reviewed, 1 the --fail-on gate was hit, 2 the design could not be read.
"""

from __future__ import annotations

import argparse
import json
import sys

from pqc_posture_mcp import segmentation


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="pqc-review-segmentation",
                                 description="Review a post-quantum zero trust micro-segmentation design offline.")
    ap.add_argument("design", help="Design file (.yaml, .yml or .json), schema pqc-segmentation-design/1")
    ap.add_argument("--profile", choices=("S", "T"), help="S (strict CNSA 2.0) or T (transition); default: the design's own")
    ap.add_argument("--horizon-year", type=int, default=segmentation.DEFAULT_HORIZON_YEAR,
                    help="Assumed year recorded classical traffic becomes readable (default %(default)s)")
    ap.add_argument("--alias-ids", action="store_true", help="Replace every id with a position label such as S1, W3 or F2")
    ap.add_argument("--format", choices=("markdown", "json"), default="markdown")
    ap.add_argument("--fail-on", choices=("none", "high", "medium", "unknown"), default="none",
                    help="Exit 1 on open findings at this level or above; 'unknown' also fails on open questions")
    args = ap.parse_args(argv)
    try:
        res = segmentation.review_design(segmentation.load_design_file(args.design), profile=args.profile,
                                         horizon_year=args.horizon_year, alias_ids=args.alias_ids)
    except segmentation.DesignError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    sys.stdout.write(json.dumps(res, indent=2) + "\n" if args.format == "json" else segmentation.to_markdown(res))
    return int(_gate(res, args.fail_on))


def _gate(res: dict, level: str) -> bool:
    if level == "none":
        return False
    bad = {"high": ("critical", "high")}.get(level, ("critical", "high", "medium"))
    hit = any(f["status"] == "open" and f["severity"] in bad for f in res["findings"])
    return hit or (level == "unknown" and bool(res["questions"]))


if __name__ == "__main__":
    raise SystemExit(main())
