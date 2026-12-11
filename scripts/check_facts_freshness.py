# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Facts freshness alarm: exit 1 when any fact in the register is older than the window.

    PYTHONPATH=src python3 scripts/check_facts_freshness.py            # window from PQC_FACT_MAX_AGE_DAYS or 60
    PYTHONPATH=src python3 scripts/check_facts_freshness.py --days 30 --today 2027-01-15 --warn-only

Prints JSON. Run it weekly (see .github/workflows/facts-freshness.yml) so stale facts are
re-verified before anyone quotes them.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from pqc_posture_mcp import standards  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--days", type=int, default=None, help="freshness window in days")
    ap.add_argument("--today", default=None, help="YYYY-MM-DD, for testing")
    ap.add_argument("--warn-only", action="store_true", help="always exit 0")
    a = ap.parse_args(argv)
    r = standards.facts_freshness(today=a.today, max_age_days=a.days)
    print(json.dumps(r, indent=2))
    if not r["ok"]:
        print(f"STALE: {r['stale_count']} of {r['total']} facts are older than {r['max_age_days']} days",
              file=sys.stderr)
    return 0 if r["ok"] or a.warn_only else 1


if __name__ == "__main__":
    raise SystemExit(main())
