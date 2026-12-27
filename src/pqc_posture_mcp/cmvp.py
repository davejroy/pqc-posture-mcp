# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""FIPS 140-3 (CMVP) certificate check for PQC algorithms.

Two sources:
- an offline register of certificates this project has checked by hand (fact id cmvp-pqc). Only the algorithms the register lists are claimed.
- an optional live lookup of the NIST CMVP certificate page, on only when the operator sets
  PQC_ENABLE_CMVP_LOOKUP=1. The page is parsed with tolerant text rules; if NIST changes the
  page layout, fields come back empty rather than wrong, and the result says so.

A CMVP certificate covers a module version and its tested operating environments. Running a
module that holds a certificate is not the same as running it in its approved mode.
"""

from __future__ import annotations

import html
import os
import re
import urllib.parse
import urllib.request
from typing import TypedDict

from pqc_posture_mcp.untrusted import sanitize_text

CERT_URL = "https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/{n}"
ALLOWED_CMVP_HOSTS = frozenset({"csrc.nist.gov"})
PQC_NAMES = ("ML-KEM", "ML-DSA", "SLH-DSA", "LMS", "XMSS")

# Each entry lists only what was checked. Fields left out were not checked.
REGISTER: dict[int, dict] = {
    5586: {"vendor": "OpenSSL Corporation", "module": "OpenSSL FIPS Provider", "standard": "FIPS 140-3",
           "status": "Active", "validated": "2026-11-13", "sunset": "2031-11-12",
           "pqc": ["ML-KEM", "ML-DSA", "SLH-DSA"], "not_listed": ["LMS", "XMSS"],
           "fact_id": "cmvp-pqc", "checked": "2026-12-07"},
    5523: {"module": "Chainguard FIPS Provider for OpenSSL", "standard": "FIPS 140-3",
           "validated": "2026-09-15", "pqc": ["ML-KEM", "ML-DSA", "SLH-DSA"],
           "fact_id": "cmvp-pqc", "checked": "2026-10-23"},
    5314: {"module": "AWS-LC Cryptographic Module (AWS-LC 3)", "standard": "FIPS 140-3",
           "pqc": ["ML-KEM"], "fact_id": "cmvp-pqc", "checked": "2026-10-23"},
    5247: {"module": "Go Cryptographic Module v1.0.0", "standard": "FIPS 140-3",
           "pqc": ["ML-KEM"], "fact_id": "cmvp-pqc", "checked": "2026-10-23"},
}


class CmvpError(ValueError):
    pass


class _ParsedCertificate(TypedDict):
    module: str | None
    standard: str | None
    status: str | None
    sunset: str | None
    validated: str | None
    lab: str | None
    pqc: list[str]
    parsed_fields: list[str]


def lookup_enabled() -> bool:
    return os.environ.get("PQC_ENABLE_CMVP_LOOKUP", "").strip() in ("1", "true", "yes")


def _text(page: str) -> str:
    page = re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", page)
    page = re.sub(r"(?s)<[^>]+>", " ", page)
    return re.sub(r"\s+", " ", html.unescape(page)).strip()


def _field(text: str, label: str, stop: str) -> str | None:
    m = re.search(rf"{label}\s*:?\s*(.+?)\s*(?:{stop})", text, re.I)
    return sanitize_text(m.group(1).strip(), max_len=200) if m else None


def parse_certificate_page(page: str) -> _ParsedCertificate:
    """Best effort parse of a CMVP certificate page. Unknown fields are None."""
    text = _text(page)
    stops = r"Validation Dates|Sunset Date|Standard|Status|Overall Level|Caveat|Security Level|Module Name|Module Type|Embodiment|Description|Tested Configuration|Approved Algorithms|Vendor|Lab|$"
    out: _ParsedCertificate = {
        "module": _field(text, r"Module Name", stops),
        "standard": _field(text, r"(?<!Sunset )Standard", stops),
        "status": _field(text, r"(?<!Overall )Status", stops),
        "sunset": _field(text, r"Sunset Date", stops),
        "validated": _field(text, r"Validation Dates", stops),
        "lab": _field(text, r"\bLab", stops),
        "pqc": [],
        "parsed_fields": [],
    }
    found: list[str] = []
    for name in PQC_NAMES:
        if re.search(rf"(?<![A-Za-z]){re.escape(name)}(?![A-Za-z])", text):
            found.append(name)
    out["pqc"] = found
    out["parsed_fields"] = [k for k, v in out.items() if v]
    return out


class _PinnedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Allow redirects only over HTTPS to csrc.nist.gov."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlparse(newurl)
        if parsed.scheme != "https" or (parsed.hostname or "").lower() not in ALLOWED_CMVP_HOSTS:
            raise CmvpError(f"refused redirect outside csrc.nist.gov: {parsed.scheme}://{parsed.hostname}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _fetch(n: int, timeout: float = 10.0) -> str:
    req = urllib.request.Request(CERT_URL.format(n=n), headers={"User-Agent": "pqc-posture-mcp"})
    opener = urllib.request.build_opener(_PinnedRedirectHandler())
    with opener.open(req, timeout=timeout) as resp:  # noqa: S310 - pinned https host
        return resp.read(2_000_000).decode("utf-8", "replace")


def check_certificate(cert: int, *, needed: list[str] | None = None, live: bool = False) -> dict:
    if not isinstance(cert, int) or not 1 <= cert <= 99999:
        raise CmvpError("certificate must be a number from 1 to 99999")
    needed = [a.upper() for a in (needed or ["ML-KEM", "ML-DSA"])]
    bad = [a for a in needed if a not in PQC_NAMES]
    if bad:
        raise CmvpError(f"unknown algorithm(s) {bad}; use {', '.join(PQC_NAMES)}")
    out: dict = {"certificate": cert, "url": CERT_URL.format(n=cert), "needed": needed}
    if cert in REGISTER:
        out.update(source="register", **REGISTER[cert])
    elif live:
        if not lookup_enabled():
            raise CmvpError("live lookup is off; the operator must set PQC_ENABLE_CMVP_LOOKUP=1")
        try:
            parsed = parse_certificate_page(_fetch(cert))
        except OSError as exc:
            raise CmvpError(f"could not read the CMVP page: {exc}") from exc
        out.update(source="live", **parsed)
        if len(parsed["parsed_fields"]) < 2:
            out["warning"] = "The page did not parse as expected. Open the URL and read it yourself."
    else:
        out.update(source="none", pqc=[],
                   note="Not in the offline register. Set live=true (operator must allow it) or open the URL.")
    have = set(out.get("pqc") or [])
    out["covered"] = [a for a in needed if a in have]
    out["missing"] = [a for a in needed if a not in have]
    if out["source"] == "none":
        out["verdict"] = "UNKNOWN"
    elif not out["missing"]:
        out["verdict"] = "COVERS_ALL"
    elif out["covered"]:
        out["verdict"] = "PARTIAL"
    else:
        out["verdict"] = "COVERS_NONE"
    std = str(out.get("standard") or "")
    status = str(out.get("status") or "")
    if "140-2" in std:
        out["fips_transition_status"] = "HISTORICAL_FIPS_140_2"
        out["fips_transition_note"] = (
            "All FIPS 140-2 certificates moved to the CMVP Historical List on 2026-09-21. "
            "Not eligible for new FedRAMP/CMMC deployments; track transition to an active FIPS 140-3 "
            "module (with SP 800-90B ESV) under a POA&M."
        )
    elif "140-3" in std and status.lower() == "historical":
        out["fips_transition_status"] = "HISTORICAL_FIPS_140_3"
        out["fips_transition_note"] = "Certificate is Historical; verify a current Active FIPS 140-3 validation."
    elif "140-3" in std:
        out["fips_transition_status"] = "ACTIVE_FIPS_140_3"
        out["fips_transition_note"] = (
            "FIPS 140-3 module. Confirm your exact OS/build matches the Tested Operational Environment, "
            "SP 800-90B ESV entropy source is active, and IG D.S applies for hybrid KEMs "
            "(SecP384r1MLKEM1024 approves both legs; X25519MLKEM768 carries MIS Table 8 caveat)."
        )
    out["caveat"] = ("A certificate covers one module version in its tested environments. Confirm your build "
                     "matches and runs in the approved mode.")
    return out


def register() -> list[dict]:
    return [{"certificate": n, **v} for n, v in sorted(REGISTER.items())]
