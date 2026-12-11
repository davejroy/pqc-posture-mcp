# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Fact register corrections from the Nov 2026 review (section 4)."""

from __future__ import annotations

from pathlib import Path

from pqc_posture_mcp import standards as st

SKILLS = Path(__file__).resolve().parents[1] / "src" / "pqc_skills_mcp" / "content"
FACTS = {f["id"]: f for f in st.FACTS}


def test_no_psk_preference_or_hybrid_compliance_claim():
    dates = FACTS["cnsa2-dates"]["statement"]
    assert "prefers" not in dates and "Hybrids allowed" not in dates
    assert "may be prohibited by policy" in dates and "Only hybrids NSA has identified" in dates
    assert FACTS["cnsa2-dates"]["source"].endswith("CSI_CNSA_2.0__FAQ_v2.2.PDF")


def test_ir8547_is_final():
    f = FACTS["nist-ir8547"]
    assert "final, Oct 27, 2026" in f["statement"] and "draft" not in f["statement"]
    assert f["source"] == "https://doi.org/10.6028/NIST.IR.8547"
    assert "IR 8547 dates are final" not in st.BLOCKED_CLAIMS
    assert "Hybrid TLS or SSH key exchange is CNSA 2.0 compliant" in st.BLOCKED_CLAIMS


def test_other_corrections():
    assert "FIPS 207" not in FACTS["nist-hqc"]["statement"]
    assert FACTS["dow-pqc"]["status"] == "VP" and FACTS["dow-pqc"]["source"].startswith("https://dodcio.defense.gov/")
    assert "PSK" in FACTS["dow-pqc"]["statement"]
    assert "in IESG review" not in FACTS["cnsa2-profiles"]["statement"]
    assert "draft-guthrie-cnsa2-ipsec-profile" in FACTS["cnsa2-profiles"]["statement"]
    assert FACTS["openssh-106"]["source"] == "https://www.openssh.org/releasenotes.html"
    assert "SLH-DSA" in FACTS["cmvp-pqc"]["statement"]
    assert FACTS["auth-gaps"]["status"] == "UV"
    assert all(f["status"] in ("VP", "VS", "UV") for f in st.FACTS)


def test_skill_content_matches_register():
    text = "\n".join(p.read_text(encoding="utf-8") for p in SKILLS.rglob("*.md"))
    for stale in ("Hybrids allowed, not required", "prefers standards-compliant PSKs",
                  "IR 8547 draft", "still draft", "Still the initial public draft", "planned FIPS 207",
                  "ML-KEM-1024 hybrid for CNSA", "ML-KEM-1024 hybrids for CNSA", "Jan 1, 2030 hard date",
                  "CNSA 2.0 level", "in IESG review"):
        assert stale not in text, stale
