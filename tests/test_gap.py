# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Gap assessment: next-level table, FAIL diagnosis, fix order, report.

Addresses are 192.0.2.x (RFC 5737) placeholders and are never probed: results are passed in directly.
Live probing (fake SSH server) uses 127.0.0.1.
"""

import copy
import os
import re
from pathlib import Path

import pytest
from fastmcp import Client

from pqc_posture_mcp import __version__, gap, standards
from pqc_posture_mcp.server import create_server

SNAP = Path(__file__).parent / "snapshots" / "gap_report.md"
OPENSSH = "SSH-2.0-OpenSSH_X"


def res(host, port, service, grade, **kw):
    base = {"host": host, "port": port, "protocol": "ssh" if service == "ssh" else "tls", "service": service,
            "grade": grade, "accepted_groups": [], "pq_kex": [], "errors": [], "notes": []}
    if service == "ssh":
        base["server_id"] = OPENSSH
    base.update(kw)
    return base


FIXTURE = [
    res("192.0.2.111", 22, "ssh", "C"),
    res("192.0.2.112", 22, "ssh", "HX", pq_kex=["sntrup761x25519-sha512"]),
    res("192.0.2.113", 22, "ssh", "H768", pq_kex=["mlkem768x25519-sha256"]),
    res("192.0.2.121", 443, "tls", "H768", accepted_groups=["X25519MLKEM768"]),
    res("192.0.2.122", 8443, "tls", "H1024", accepted_groups=["SecP384r1MLKEM1024"]),
    res("192.0.2.123", 9443, "tls", "FAIL", errors=["cannot connect to 192.0.2.123:9443: Connection refused"]),
]


@pytest.mark.parametrize("service,grade,nxt,blocked", [
    ("ssh", "C", "H768", False), ("ssh", "HX", "H768", False), ("ssh", "H768", None, True),
    ("tls", "C", "H768", False), ("tls", "H768", "H1024", False), ("tls", "H1024", "S", False),
    ("tls", "S", None, False), ("postgres", "C", "H1024", False), ("postgres", "H768", "H1024", False),
    ("ssh", "CPSK", None, False),
])
def test_next_level_rows(service, grade, nxt, blocked):
    g = gap.build_gap(res("192.0.2.10", 22, service, grade))
    assert g["next_grade"] == nxt and g["blocked"] is blocked
    assert g["sources"] or grade == "S"


def test_ssh_h768_is_blocked_and_never_says_h1024():
    g = gap.build_gap(FIXTURE[2])
    assert g["blocked"] and g["exception_id"] == "E-04" and g["blocker_fact_id"] == "openssh-106"
    assert "H1024" not in " ".join(g["fix_steps"]) + g.get("message", "")
    assert "H1024" not in standards.action_for("H768", "ssh")
    assert standards.action_for("H768", "ssh").startswith("Highest SSH offers today")
    assert "H1024" in standards.action_for("H768", "tls")
    md = standards.legend_markdown(pairs=[("ssh", "H768")])
    assert "Keep SSH inside the IPsec ML-KEM-1024 core (exception E-04)" in md and "H1024" not in md


def test_non_openssh_is_not_blocked():
    g = gap.build_gap(res("192.0.2.10", 22, "ssh", "H768", server_id="SSH-2.0-OtherSSH_1"))
    assert g["blocked"] is False and "vendor" in g["message"]


def test_legend_splits_when_both_protocols_present():
    md = standards.legend_markdown(pairs=[("ssh", "H768"), ("tls", "H768")])
    assert "H768 (SSH)" in md and "H768 (TLS)" in md


@pytest.mark.parametrize("errors,groups,service,reason", [
    (["'192.0.2.9' resolves to 192.0.2.9, outside the probe allowlist. Only systems you own may be probed"], [], "tls", "not_allowlisted"),
    (["cannot connect to 192.0.2.10:81: Connection refused"], [], "tls", "refused"),
    (["cannot connect to 192.0.2.10:22: timed out"], [], "ssh", "timeout_or_filtered"),
    (["timeout: no SSH identification string from 192.0.2.10:22 (is it SSH?)"], [], "ssh", "timeout_or_filtered"),
    ([], [], "tls", "no_tls13_groups"),
    (["response is not TLS"], [], "tls", "no_tls13_groups"),
    (["something odd"], [], "tls", "unknown"),
])
def test_fail_reasons(errors, groups, service, reason):
    d = gap.classify_fail(errors, groups, service)
    assert d["fail_reason"] == reason and d["next_step"]
    g = gap.build_gap(res("192.0.2.10", 1, service, "FAIL", errors=errors, accepted_groups=groups))
    assert g["fail_reason"] == reason and g["meets_profile_T"] is None and g["fix_steps"]
    if reason == "unknown":
        assert "something odd" in g["raw_error"]


def test_tls12_only_fail_gets_upgrade_path():
    g = gap.build_gap(res("192.0.2.10", 443, "tls", "FAIL"))
    assert g["fail_reason"] == "no_tls13_groups" and g["next_grade"] == "H768"
    assert any("TLS 1.3" in s for s in g["fix_steps"])


def test_meets_profile_follows_override(monkeypatch, tmp_path):
    monkeypatch.setattr(standards, "PROFILE_STANDARD", copy.deepcopy(standards.PROFILE_STANDARD))
    h768 = res("192.0.2.10", 443, "tls", "H768")
    assert gap.build_gap(h768)["meets_profile_T"] is True
    assert gap.build_gap(h768)["meets_profile_S"] is False
    f = tmp_path / "p.yaml"
    f.write_text("standard:\n  T:\n    - {function: tls, min_grade: H1024, required: 'TLS 1.3; hybrid-1024'}\n")
    standards.load_overrides(str(f))
    assert gap.build_gap(h768)["meets_profile_T"] is False
    # a row with no min_grade gives "unknown", never a guess
    f.write_text("standard:\n  T:\n    - {function: tls, required: 'TLS 1.3'}\n")
    standards.load_overrides(str(f))
    assert gap.build_gap(h768)["meets_profile_T"] is None
    f.write_text("standard:\n  T:\n    - {function: tls, min_grade: Z9, required: x}\n")
    with pytest.raises(ValueError):
        standards.load_overrides(str(f))


def test_fix_order():
    order = gap.gap_summary(FIXTURE)["fix_order"]
    rules = [o["rule"] for o in order]
    assert rules[0].startswith("Classical only") and rules[1].startswith("Not a NIST")
    assert rules[2].startswith("TLS hybrid-768")
    assert "192.0.2.121:443 (tls, H768)" in order[2]["targets"]
    assert not any("192.0.2.113" in t for o in order[:3] for t in o["targets"])  # blocked SSH H768 is not a fix item
    assert rules[3].startswith("FAIL") and rules[-1].startswith("Signature")
    assert [o["priority"] for o in order] == list(range(1, len(order) + 1))


def test_summary_blocks():
    s = gap.gap_summary(FIXTURE)
    assert s["counts_by_grade"] == {"C": 1, "HX": 1, "H768": 2, "H1024": 1, "FAIL": 1}
    assert s["counts_by_protocol"] == {"ssh": 3, "tls": 3}
    assert [n["grade"] for n in s["needs_attention"]] == ["C", "HX"]
    assert s["blocked_by_ecosystem"][0]["exception_id"] == "E-04"
    assert s["fail_breakdown"]["refused"]["count"] == 1


def test_no_unsourced_versions_in_fix_steps():
    known = " ".join(f["statement"] for f in standards.FACTS)
    for (svc, grade), row in standards.NEXT_LEVEL.items():
        for s in row["fix_steps"]:
            text = re.sub(r"TLS 1\.[23]", "", s["step"])
            for v in re.findall(r"\d+\.\d+(?:\.\d+)?", text):
                assert v in known, (svc, grade, v)
            assert not re.search(r"\b20\d\d\b", text), (svc, grade)
            assert s["fact"] is None or s["fact"] in {f["id"] for f in standards.FACTS}
    for g in (gap.build_gap(r) for r in FIXTURE):
        for s in g["fix_steps"]:
            assert re.search(r"checked 2\d{3}-\d\d-\d\d\]$", s) or "[" not in s


def render(**kw):
    return gap.render_report(FIXTURE, run_at="2026-10-17", **kw)


def test_report_has_all_sections_and_footers():
    md = render(title="Example")["markdown"]
    heads = re.findall(r"^## (\d+)\. (.+)$", md, re.MULTILINE)
    assert [int(n) for n, _ in heads] == list(range(1, 12))
    assert [t for _, t in heads] == gap.SECTIONS
    assert "The probe shows what a server offers, not what every client negotiates." in md
    assert "Engineering guidance, not a compliance attestation." in md
    assert "\u2014" not in md and "\u2013" not in md
    assert "nist-ir8547: NIST IR 8547 (final, Oct 27, 2026)" in md and "E-04" in md and "NEEDED" in md
    assert "not classical and not insecure" in md
    out = render(profile="S", include_sources=False)
    assert "Omitted" in out["markdown"] and out["summary"]["profile"] == "S"


def test_report_snapshot():
    # Bounded match: a bare replace would also hit 192.0.2.x (TEST-NET-1) when the
    # version is 2.0.2.
    md = re.sub(
        rf"(?<![\d.]){re.escape(__version__)}(?![\d.])",
        "{{VERSION}}",
        render(title="Example gap report")["markdown"],
    )
    if os.environ.get("UPDATE_SNAPSHOT") == "1" or not SNAP.exists():
        SNAP.write_text(md, encoding="utf-8")
    assert md == SNAP.read_text(encoding="utf-8")
    assert not re.search(r"\b(?!10\.0\.20\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)\d{1,3}(?:\.\d{1,3}){3}\b", md)


def test_lint_has_gap_block():
    from pqc_posture_mcp.lint import lint_config
    r = lint_config("sshd", "KexAlgorithms mlkem768x25519-sha256\n", profile="T")
    assert r["gap"]["grade"] == r["grade"] and "meets_profile_T" in r["gap"]
    r = lint_config("wireguard", "[Interface]\n[Peer]\nAllowedIPs = 192.0.2.2/32\n")
    assert r["grade"] == "C" and r["gap"]["next_grade"] == "CPSK"


async def test_probe_many_and_report_end_to_end(fake_ssh, store, ssh_negotiated):
    from conftest import free_port
    p1 = fake_ssh(["mlkem768x25519-sha256"], banner=b"SSH-2.0-OpenSSH_X\r\n")
    p2 = fake_ssh(["curve25519-sha256"])
    closed_port = free_port()
    async with Client(create_server(store=store)) as c:
        d = (await c.call_tool("pqc_probe_network", {"protocol": "many", "authorized_to_scan": True, "targets": [
            {"host": "127.0.0.1", "port": p1, "protocol": "ssh"},
            {"host": "127.0.0.1", "port": p2, "protocol": "ssh"},
            {"host": "127.0.0.1", "port": closed_port, "protocol": "tls"}]})).data
        assert all("gap" in r for r in d["results"]) and d["gap_summary"]["fix_order"]
        assert "pqc_gap_report" in d["note"] and "FAIL" in d["note"]
        h768 = next(r for r in d["results"] if r["grade"] == "H768")
        assert h768["gap"]["blocked"] and "H1024" not in h768["action"]
        assert next(r for r in d["results"] if r["grade"] == "FAIL")["gap"]["fail_reason"] in ("refused", "timeout_or_filtered")
        rep = (await c.call_tool("pqc_generate_report", {"kind": "gap_report"})).data
        assert len(re.findall(r"^## \d+\. ", rep["markdown"], re.MULTILINE)) == 11 and rep["summary"]["endpoints"] == 3
        rep = (await c.call_tool("pqc_generate_report", {"kind": "gap_report", "source": "history", "profile": "S"})).data
        assert rep["summary"]["profile"] == "S"
        got = (await c.call_tool("pqc_generate_report", {"kind": "gap_report", "source": "results", "results": FIXTURE})).data
        assert got["summary"]["endpoints"] == 6
        tpl = await c.read_resource("pqc://report-template")
        assert "Engineering guidance" in tpl[0].text
        prompts = {p.name for p in await c.list_prompts()}
        assert "pqc_assessment_report" in prompts


async def test_report_needs_data(store):
    async with Client(create_server(store=store)) as c:
        with pytest.raises(Exception, match="no last run"):
            await c.call_tool("pqc_generate_report", {"kind": "gap_report"})


# Review finding 3.2: profile S is CNSA 2.0, which allows only pure ML-KEM-1024 for TLS and SSH.
def test_profile_s_needs_pure_mlkem1024():
    assert gap.meets("S", "tls", "S") is True
    assert gap.meets("S", "tls", "H1024") is False
    assert gap.meets("S", "tls", "H768") is False
    assert gap.meets("S", "ssh", "H768") is False
    assert gap.meets("S", "postgres", "H1024") is False
    # profile T is unchanged
    assert gap.meets("T", "tls", "H768") is True and gap.meets("T", "ssh", "H768") is True


def test_profile_s_hybrid_is_exception_not_compliance():
    g = gap.build_gap({"host": "192.0.2.1", "port": 443, "protocol": "tls", "grade": "H1024"})
    assert g["meets_profile_S"] is False
    assert "E-15" in g["gap_to_S"] and "not compliance" in g["gap_to_S"]
    assert g["exception_id"] == "E-15"
    s = gap.build_gap({"host": "192.0.2.2", "port": 22, "protocol": "ssh", "grade": "H768",
                       "server_id": "SSH-2.0-OpenSSH_10.2"})
    assert s["meets_profile_S"] is False and "E-04" in s["gap_to_S"]
    c = gap.build_gap({"host": "192.0.2.3", "port": 443, "protocol": "tls", "grade": "C"})
    assert "exception" not in c["gap_to_S"]


def test_grade_s_wording_is_not_overclaimed():
    from pqc_posture_mcp import standards as st
    assert "CNSA 2.0 level" not in st.GRADE_MEANING["S"]
    assert "ML-DSA-87" in st.GRADE_MEANING["S"] and "completed handshake" in st.GRADE_MEANING["S"]
    assert "Nothing left to upgrade" not in st.GRADE_LEGEND["S"]["plain"]
    assert "Nothing left to upgrade" not in st.NEXT_LEVEL[("tls", "S")].get("message", "")
    assert "allowed under CNSA 2.0" not in st.NEXT_LEVEL[("tls", "H1024")]["message"]
    assert any(e["id"] == "E-15" for e in st.EXCEPTIONS)
