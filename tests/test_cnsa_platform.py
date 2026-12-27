# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Tests for CNSA 2.0 Readiness Scorecard, SARIF/OSCAL/HTML exporters, SBOM bridge, remediation, CLI, and GitHub Action."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
import yaml
from fastmcp import Client

from pqc_posture_mcp import cnsa_score, exporters, remediate, sbom_bridge, scan_cli
from pqc_posture_mcp.server import create_server as create_posture
from pqc_remote_mcp.server import create_server as create_remote

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("filename,template", [
    ("config.js", 'const signing_key = "MARKER";'),
    ("config.py", 'import hashlib; signing_key = "MARKER"; hashlib.md5(b"demo")'),
    ("config.json", '{"password":"MARKER","tls_verify":false}'),
])
def test_cli_reports_secret_metadata_only(tmp_path, capsys, filename, template):
    source = tmp_path / "input"
    source.mkdir()
    marker = "abcd1234fedc9876" * 3
    (source / filename).write_text(template.replace("MARKER", marker), encoding="utf-8")
    argv = [str(source), "--format", "json", "--fail-on", "high"]
    for fmt in scan_cli._EMIT_FORMATS:
        argv.extend(["--emit", f"{fmt}={tmp_path / fmt}"])
    assert scan_cli.main(argv) == 1
    streams = capsys.readouterr()
    hits = json.loads(streams.out)["secrets_found"]
    assert len(hits) == 1 and set(hits[0]) == {"file", "line", "kind"}
    assert marker not in streams.out + streams.err
    for fmt in scan_cli._EMIT_FORMATS:
        report = (tmp_path / fmt).read_text(encoding="utf-8")
        assert report and marker not in report
    saved = tmp_path / "saved"
    assert scan_cli.main([*argv, "--output", str(saved)]) == 1
    assert json.loads(saved.read_text(encoding="utf-8"))["secrets_found"] == hits
    assert marker not in saved.read_text(encoding="utf-8")


def test_cnsa_score_and_exporters_with_xss_and_secret_protection():
    findings = [
        {
            "file": "app/<script>alert(1)</script>.py",
            "line": 10,
            "language": "python",
            "rule": "weak-md5",
            "category": "weak",
            "algorithm": "MD5",
            "severity": "high",
            "excerpt": "hashlib.md5(b'x')",
            "advice": "Replace MD5 with SHA-512 <img src=x onerror=alert(1)>",
            "parser": "python-ast",
            "context": "code",
            "cwe": "CWE-328",
        },
        {
            "file": "tests/test_fixture.py",
            "line": 5,
            "language": "python",
            "rule": "py-rsa",
            "category": "quantum-vulnerable",
            "algorithm": "RSA",
            "severity": "high",
            "excerpt": "rsa.generate_private_key(65537, 2048)",
            "advice": "test fixture",
            "parser": "python-ast",
            "context": "test",
        },
    ]
    secrets = [{"file": "app/k.py", "line": 3, "kind": "private key block"}]
    score = cnsa_score.score_posture(findings=findings, secrets_found=secrets, profile="S")
    assert 0 <= score["score"] < 100
    assert score["grade"] in ("A+", "A", "B", "C", "D", "F")
    assert len(score["pillars"]) == 5
    assert len(score["deadlines"]) == 4
    # Test context finding did not deduct key_establishment pillar
    assert score["pillars"]["key_establishment"]["score"] == 20
    # Committed secret deducted agility_and_hygiene
    assert score["pillars"]["agility_and_hygiene"]["score"] <= 10

    # SARIF 2.1.0 output
    sarif = exporters.to_sarif(findings, secrets_found=secrets)
    assert sarif["version"] == "2.1.0"
    results = sarif["runs"][0]["results"]
    assert len(results) == 3  # 2 findings + 1 secret alert
    assert any(r["ruleId"] == "pqc-secret-committed" and r["level"] == "error" for r in results)

    # OSCAL 1.1.2 output
    oscal = exporters.to_oscal_assessment_results(score, findings, system_name="demo-sys", secrets_found=secrets)
    assert len(oscal["sha512"]) == 128
    assert oscal["oscal"]["assessment-results"]["metadata"]["oscal-version"] == "1.1.2"

    # Executive HTML report must neutralize XSS and enforce CSP
    html_doc = exporters.to_html_report(score, findings, system_name="<script>evil()</script>", secrets_found=secrets)
    assert "Content-Security-Policy" in html_doc
    assert "default-src 'none'" in html_doc
    assert "<script>alert(1)</script>" not in html_doc
    assert "<script>evil()</script>" not in html_doc
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_doc

    # SVG badge
    svg = cnsa_score.render_badge_svg(score)
    assert svg.startswith("<svg ") and "CNSA 2.0 (S)" in svg


def test_sbom_bridge_cyclonedx_and_spdx():
    cdx = json.dumps({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {"name": "openssl", "version": "3.0.13", "purl": "pkg:deb/ubuntu/openssl@3.0.13"},
            {"name": "go", "version": "1.27.0", "purl": "pkg:golang/go@1.27.0"},
            {"name": "openssh", "version": "10.6", "purl": "pkg:deb/debian/openssh@10.6"},
            {"name": "liboqs", "version": "0.12.0", "purl": "pkg:github/open-quantum-safe/liboqs@0.12.0"},
        ],
    })
    r = sbom_bridge.analyze_sbom(cdx, profile="S")
    assert r["sbom_format"] == "cyclonedx"
    assert r["summary"]["verdict"] == "BLOCKED"
    assert r["summary"]["blocker_count"] == 2  # openssl 3.0.13 + liboqs research_only
    by_name = {c["component"]: c for c in r["components"]}
    assert by_name["openssl"]["status"] == "BLOCKER"
    assert by_name["go"]["status"] == "PQC_READY"
    assert by_name["openssh"]["status"] == "ECOSYSTEM_CEILING" and by_name["openssh"]["exception_id"] == "E-04"

    spdx = json.dumps({
        "spdxVersion": "SPDX-2.3",
        "packages": [
            {"name": "openssl", "versionInfo": "3.5.2"},
            {"name": "pycrypto", "versionInfo": "2.6.1"},
        ],
    })
    r2 = sbom_bridge.analyze_sbom(spdx, profile="S")
    assert r2["sbom_format"] == "spdx"
    assert any(b["component"] == "pycrypto" for b in r2["blockers"])
    assert any(c["component"] == "openssl" and c["status"] == "PQC_READY" for c in r2["components"])


def test_remediate_generates_diffs_and_refuses_secrets():
    r_ossl = remediate.generate_fix("openssl", "MinProtocol = TLSv1.2\nGroups = X25519\n", profile="S")
    assert r_ossl["changed"] is True
    assert "MLKEM1024:SecP384r1MLKEM1024" in r_ossl["patched_text"]
    assert "TLSv1.3" in r_ossl["patched_text"]
    assert "--- a/openssl" in r_ossl["unified_diff"]

    r_tf = remediate.generate_fix(
        "terraform",
        'ssl_policy = "ELBSecurityPolicy-TLS-1-1-2017-01"\nstorage_encrypted = false\nkey_usage = "SIGN_VERIFY"\ncustomer_master_key_spec = "RSA_2048"\n',
    )
    assert "ELBSecurityPolicy-TLS13-1-3-2021-06" in r_tf["patched_text"]
    assert "storage_encrypted = true" in r_tf["patched_text"]
    assert "ML_DSA_87" in r_tf["patched_text"]

    r_py = remediate.generate_fix("python", "h = hashlib.md5(b'a')\nverify=False\n")
    assert "hashlib.sha512" in r_py["patched_text"] and "verify=True" in r_py["patched_text"]

    r_dk = remediate.generate_fix("dockerfile", "FROM ubuntu:24.04\nRUN curl -k https://example.com\n")
    assert "ubuntu:26.04" in r_dk["patched_text"] and "--tlsv1.3" in r_dk["patched_text"]

    # Refuses secrets
    fake_pem = "-----BEGIN " + "PRIVATE KEY-----\nAAAA\n-----END " + "PRIVATE KEY-----"
    with pytest.raises(remediate.RemediationError, match="Secret"):
        remediate.generate_fix("nginx", fake_pem)


def test_pqc_scan_cli_formats_and_ci_gates(tmp_path, capsys):
    (tmp_path / "app.py").write_text("import hashlib\nh = hashlib.md5(b'x')\n", encoding="utf-8")
    (tmp_path / "nginx.conf").write_text("ssl_protocols TLSv1.1;\n", encoding="utf-8")

    # Table + fail-on high -> exit 1
    rc = scan_cli.main([str(tmp_path), "--format", "table", "--fail-on", "high"])
    assert rc == 1
    assert "CNSA 2.0 Readiness" in capsys.readouterr().out

    # SARIF output to file
    sarif_out = tmp_path / "out.sarif"
    rc2 = scan_cli.main([str(tmp_path), "--format", "sarif", "--output", str(sarif_out)])
    assert rc2 == 0
    sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0" and len(sarif["runs"][0]["results"]) >= 2

    # HTML, OSCAL, CBOM, Markdown, and SVG badge
    for fmt, fn in (("html", "rep.html"), ("oscal", "oscal.json"), ("cbom", "cbom.json"), ("markdown", "summary.md"), ("badge", "badge.svg")):
        p = tmp_path / fn
        assert scan_cli.main([str(tmp_path), "--format", fmt, "--output", str(p)]) == 0
        assert p.exists() and p.stat().st_size > 50
    assert "5-Pillar CNSA 2.0 Breakdown" in (tmp_path / "summary.md").read_text(encoding="utf-8")

    # Baseline diff mode: existing findings suppressed, new regression triggers --fail-on high
    baseline = tmp_path / "baseline.json"
    assert scan_cli.main([str(tmp_path), "--format", "json", "--output", str(baseline)]) == 0
    assert scan_cli.main([str(tmp_path), "--baseline", str(baseline), "--fail-on", "high"]) == 0
    (tmp_path / "new_leak.py").write_text("import hashlib\nh = hashlib.sha1(b'new')\n", encoding="utf-8")
    assert scan_cli.main([str(tmp_path), "--baseline", str(baseline), "--fail-on", "high"]) == 1


def test_github_action_is_sha_pinned_and_injection_safe():
    action_path = ROOT / "action.yml"
    text = action_path.read_text(encoding="utf-8")
    doc = yaml.safe_load(text)
    steps = doc["runs"]["steps"]
    for step in steps:
        if "uses" in step:
            assert re.search(r"@[0-9a-f]{40}$", step["uses"]), f"Unpinned action in action.yml: {step['uses']}"
        if "run" in step:
            assert "${{ inputs." not in step["run"], "Direct ${{ inputs.* }} interpolation inside run: risks CICD-SEC-4 injection"


@pytest.mark.asyncio
async def test_new_mcp_tools_work_in_local_and_remote_servers(tmp_path, monkeypatch):
    monkeypatch.setenv("PQC_DATA_DIR", str(tmp_path / "cbom"))
    sbom_str = json.dumps({"bomFormat": "CycloneDX", "components": [{"name": "openssl", "version": "3.0.13"}]})
    for server_fn in (create_posture, create_remote):
        async with Client(server_fn()) as c:
            s = await c.call_tool("pqc_analyze_sbom", {"sbom_json": sbom_str, "profile": "S"})
            assert s.data["summary"]["blocker_count"] == 1

            fix = await c.call_tool("pqc_generate_remediation", {"kind": "nginx", "text": "ssl_protocols TLSv1.1;\n", "profile": "S"})
            assert "TLSv1.3" in fix.data["patched_text"]

            sc = await c.call_tool("pqc_score_readiness", {"profile": "S", "export_format": "badge"})
            # No findings, no files and an empty CBOM is "no evidence", never an A+.
            assert sc.data["grade"] == "N/A" and sc.data["evidence_status"] == "insufficient"
            assert "<svg " in sc.data["badge_svg"] and "N/A" in sc.data["badge_svg"]


def test_pqc_scan_cli_only_exclude_pqcignore_and_examples(tmp_path, capsys):
    # --examples prints recipes and exits 0
    assert scan_cli.main(["--examples"]) == 0
    assert "pqc-scan" in capsys.readouterr().out

    (tmp_path / "app.py").write_text("import hashlib\nhashlib.md5(b'x')\n", encoding="utf-8")
    (tmp_path / "nginx.conf").write_text("ssl_protocols TLSv1.2;\n", encoding="utf-8")
    demo = tmp_path / "examples" / "vuln"
    demo.mkdir(parents=True)
    (demo / "bad.py").write_text("import hashlib\nhashlib.sha1(b'y')\n", encoding="utf-8")

    # --only iac scans nginx.conf only (not app.py)
    out_iac = tmp_path / "iac.json"
    assert scan_cli.main([str(tmp_path), "--only", "iac", "--format", "json", "--output", str(out_iac)]) == 0
    iac_data = json.loads(out_iac.read_text(encoding="utf-8"))
    assert all(f["file"].endswith("nginx.conf") for f in iac_data["findings"])

    # --only code + --exclude examples/** scans app.py only
    out_code = tmp_path / "code.json"
    assert scan_cli.main([
        str(tmp_path), "--only", "code", "--exclude", "examples/**",
        "--format", "json", "--output", str(out_code),
    ]) == 0
    code_data = json.loads(out_code.read_text(encoding="utf-8"))
    assert {f["file"] for f in code_data["findings"]} == {"app.py"}

    # .pqcignore auto-excludes examples/**
    (tmp_path / ".pqcignore").write_text("# Ignore demo fixtures\nexamples/**\n", encoding="utf-8")
    out_ign = tmp_path / "ign.json"
    assert scan_cli.main([str(tmp_path), "--format", "json", "--output", str(out_ign)]) == 0
    ign_data = json.loads(out_ign.read_text(encoding="utf-8"))
    assert all("examples/" not in f["file"] for f in ign_data["findings"])

    # --only sbom without --sbom exits 2
    assert scan_cli.main([str(tmp_path), "--only", "sbom"]) == 2


def test_sbom_epoch_dedup_gzip_and_sbom_dir(tmp_path):
    import gzip
    sbom_dir = tmp_path / "sboms"
    sbom_dir.mkdir()
    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {"name": "openssh-server", "version": "1:10.0p1-7+deb13u4", "purl": "pkg:deb/debian/openssh-server@1:10.0p1-7+deb13u4"},
            {"name": "openssl", "version": "3.5.7-1~deb13u3", "purl": "pkg:deb/debian/openssl@3.5.7-1~deb13u3"},
            {"name": "openssl", "version": "3.5.7", "purl": "pkg:deb/debian/openssl@3.5.7"},
            {"name": "openssl", "version": "0.10.81", "purl": "pkg:cargo/openssl@0.10.81"},
        ],
    }
    gz_path = sbom_dir / "host-a.cdx.json.gz"
    gz_path.write_bytes(gzip.compress(json.dumps(doc).encode("utf-8")))
    res = sbom_bridge.analyze_sbom_file(gz_path, profile="S")
    assert res["summary"]["blocker_count"] == 0  # Epoch 1:10.0p1 -> 10.0 (not 1.0), cargo/openssl skipped
    assert res["summary"]["pqc_ready_count"] == 1  # Deduplicated OpenSSL 3.5.7

    out_html = tmp_path / "fleet.html"
    assert scan_cli.main([str(tmp_path), "--only", "sbom", "--sbom-dir", str(sbom_dir), "--format", "html", "--output", str(out_html)]) == 0
    assert out_html.exists() and "Tyrvant Technologies" in out_html.read_text(encoding="utf-8")

