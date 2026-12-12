# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Tyrvant Technologies brand identity, official palette, and report attribution.

Set ``PQC_BRAND`` to print your own organization name on generated reports and
evidence packs instead of the default (``Tyrvant Technologies``).

Official Tyrvant Technologies visual palette (Navy & Gold institutional system):
  - Deep Navy:  #061525
  - Navy:       #0B1F3A
  - Mid Navy:   #163A5F
  - Gold:       #C9A227
  - Light Gold: #E8D48B
  - Dark Gold:  #8B7014
  - Slate:      #4A5568
  - Mist:       #F4F6F9
  - Pass Green: #2F6B4F
  - Fail Red:   #8B2E2E
"""

from __future__ import annotations

import os
import re

DEFAULT_BRAND = "Tyrvant Technologies"
LEGAL_NAME = "Tyrvant Technologies LLC"
AUTHOR_NAME = "David J. Roy, CISSP"
AUTHOR_HANDLE = "daveroythecyberguy"
CREDENTIALS = "CISSP | Veteran-Owned | Certified Texas VetHUB"
TAGLINE = "Post-Quantum Cryptography, Zero-Trust Architecture & Governed AI Engineering"
COMPANY_URL = "https://tyrvant.com"
AUTHOR_URL = "https://daveroythecyberguy.com"
CONSULTING_URL = "https://aicyberpro.net"
CONTACT_EMAIL = "info@tyrvant.com"
GITHUB_URL = "https://github.com/davejroy/pqc-posture-mcp"
PYPI_URL = "https://pypi.org/project/pqc-posture-mcp/"
OPENSSF_PROJECT_URL = "https://www.bestpractices.dev/projects/18029"
OPENSSF_BADGE_URL = "https://www.bestpractices.dev/projects/18029/badge"
FEEDBACK_CALLOUT = (
    "Please let me know if there's anything I can do to make this program better, "
    "or if you find any gaps, errors, or omissions, please email me at info@tyrvant.com."
)

COLORS: dict[str, str] = {
    "navy_deep": "#061525",
    "navy": "#0B1F3A",
    "navy_mid": "#163A5F",
    "gold": "#C9A227",
    "gold_light": "#E8D48B",
    "gold_dark": "#8B7014",
    "slate": "#4A5568",
    "mist": "#F4F6F9",
    "line": "#D8DEE8",
    "white": "#FFFFFF",
    "pass": "#2F6B4F",
    "fail": "#8B2E2E",
}

_SAFE = re.compile(r"^[A-Za-z0-9 .,&()'/-]{1,80}$")


def brand() -> str:
    """Publisher name for report headers. Falls back to the default if the override is unsafe."""
    value = os.environ.get("PQC_BRAND", "").strip()
    return value if value and _SAFE.match(value) else DEFAULT_BRAND


def brand_metadata() -> dict[str, object]:
    """Structured brand metadata for reports, evidence packs, and UI consumers."""
    return {
        "name": brand(),
        "maintainer": LEGAL_NAME,
        "author": AUTHOR_NAME,
        "handle": AUTHOR_HANDLE,
        "tagline": TAGLINE,
        "website": COMPANY_URL,
        "author_url": AUTHOR_URL,
        "contact_email": CONTACT_EMAIL,
        "services_url": CONSULTING_URL,
        "repository": GITHUB_URL,
        "pypi_url": PYPI_URL,
        "openssf_url": OPENSSF_PROJECT_URL,
        "openssf_badge_url": OPENSSF_BADGE_URL,
        "colors": dict(COLORS),
    }


def markdown_intro_callout() -> str:
    """Bold creator and community-feedback banner for the top of generated reports."""
    return (
        f"> **Built by {AUTHOR_NAME} (`{AUTHOR_HANDLE}`) at {LEGAL_NAME}** "
        f"([tyrvant.com]({COMPANY_URL}) | [daveroythecyberguy.com]({AUTHOR_URL})): "
        f"Provided free and open-source to help organizations accelerate **CNSA 2.0** and **Zero Trust** readiness. "
        f"{FEEDBACK_CALLOUT}"
    )


def markdown_footer() -> str:
    """Bold brand attribution footer appended to generated reports and evidence packs."""
    who = brand()
    tag = (
        f"**Provided to you from {AUTHOR_HANDLE} at {LEGAL_NAME} | "
        f"[tyrvant.com]({COMPANY_URL}) | "
        f"[info@tyrvant.com](mailto:{CONTACT_EMAIL}) | "
        f"[daveroythecyberguy.com]({AUTHOR_URL})**"
    )
    openssf_badge = f"[![OpenSSF Best Practices]({OPENSSF_BADGE_URL})]({OPENSSF_PROJECT_URL})"
    if who == DEFAULT_BRAND:
        return (
            f"---\n{tag}\n\n"
            f"{openssf_badge}\n\n"
            f"*Free, open-source Post-Quantum Cryptography & Zero-Trust engineering toolkit (Apache-2.0) "
            f"| [GitHub Repository]({GITHUB_URL}) | [PyPI]({PYPI_URL}) | [Enterprise Assessments]({CONSULTING_URL})*"
        )
    return (
        f"---\n*Prepared by **{who}** using **pqc-posture-mcp**.*\n\n{tag}\n\n{openssf_badge}"
    )
