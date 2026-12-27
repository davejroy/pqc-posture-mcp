# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Regression tests: remediation output is syntax-valid and carries hazards; SBOM and sshd/nginx detection gaps."""

from __future__ import annotations

import ast
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from pqc_posture_mcp import sbom_bridge
from pqc_posture_mcp.codescan_structured import scan_service_config
from pqc_posture_mcp.remediate import SUPPORTED_KINDS, generate_fix

# ---------------------------------------------------------------- remediation


def test_every_fixer_reports_hazards_and_validation() -> None:
    samples = {
        "openssl": "[system_default_sect]\nMinProtocol = TLSv1.2\n",
        "traefik": "tls:\n  options:\n    default:\n      minVersion: VersionTLS12\n",
        "nginx": "ssl_protocols TLSv1.2;\n",
        "postgres": "ssl = off\n",
        "sshd": "KexAlgorithms curve25519-sha256\n",
        "swanctl": "connections {\n  vpn {\n    proposals = aes128-sha256-modp2048\n  }\n}\n",
        "dockerfile": "FROM ubuntu:22.04\n",
        "terraform": 'ssl_policy = "ELBSecurityPolicy-2016-08"\n',
        "python": "import hashlib\nh = hashlib.md5(b'x')\n",
    }
    assert set(samples) == set(SUPPORTED_KINDS)
    for kind, text in samples.items():
        r = generate_fix(kind, text)
        assert r["changed"] is True, kind
        assert isinstance(r["hazards"], list) and r["hazards"], kind
        assert r["validation"]["ok"] is True, (kind, r["validation"])


@pytest.mark.parametrize(
    "src",
    [
        "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
        "enc = Cipher(algorithms.AES(k), modes.ECB()).encryptor()\n",
        "def f(k, iv):\n    return Cipher(\n        algorithms.AES(k),\n        modes.CBC(iv),\n    ).encryptor()\n",
        "x = [modes.ECB(), modes.CBC(b'0' * 16)]\n",
        'DOC = """\nmodes.ECB() is bad\n"""\ny = modes.ECB()\n',
    ],
)
def test_python_ecb_cbc_fix_is_syntax_valid(src: str) -> None:
    ast.parse(src)
    r = generate_fix("python", src)
    ast.parse(r["patched_text"])  # must not raise
    assert r["validation"]["ok"] is True
    assert "TODO(pqc-remediate)" in r["patched_text"]
    # Never inject a comment mid-expression: every original line survives verbatim.
    for line in src.splitlines():
        assert line in r["patched_text"].splitlines()
    assert any("ciphertext format" in h for h in r["hazards"])


def test_python_ecb_comment_not_inserted_inside_multiline_string() -> None:
    src = 'DOC = """\nmodes.ECB() is bad\n"""\n'
    r = generate_fix("python", src)
    assert ast.literal_eval(ast.parse(r["patched_text"]).body[0].value) == "\nmodes.ECB() is bad\n"  # type: ignore[attr-defined]


def _from_lines(text: str) -> list[str]:
    return [ln for ln in text.splitlines() if re.match(r"(?i)^\s*FROM\s", ln)]


def test_dockerfile_from_preserves_as_and_platform_and_flags_digest() -> None:
    src = "FROM --platform=linux/amd64 ubuntu:22.04@sha256:0123abcd AS build\nRUN make\nFROM debian:bookworm-slim\n"
    r = generate_fix("dockerfile", src)
    froms = _from_lines(r["patched_text"])
    assert froms == ["FROM --platform=linux/amd64 ubuntu:26.04 AS build", "FROM debian:13-slim"]
    for ln in froms:
        assert "#" not in ln
        assert re.fullmatch(r"FROM(?: --\S+)* \S+(?: AS \S+)?", ln)
    lines = r["patched_text"].splitlines()
    note = lines[lines.index(froms[0]) - 1]
    assert note.startswith("# NOTE(pqc-remediate)") and "digest" in note and "re-pin" in note
    assert any("digest" in c for c in r["changes"])
    assert any("@sha256" in h for h in r["hazards"])
    assert r["validation"]["ok"] is True


def test_dockerfile_env_only_removed_when_standalone() -> None:
    src = "FROM alpine\nENV NODE_TLS_REJECT_UNAUTHORIZED=0\nENV A=1 NODE_TLS_REJECT_UNAUTHORIZED=0\n"
    r = generate_fix("dockerfile", src)
    assert "ENV A=1 NODE_TLS_REJECT_UNAUTHORIZED=0" in r["patched_text"]
    assert "\nENV NODE_TLS_REJECT_UNAUTHORIZED=0\n" not in r["patched_text"]
    assert any("manually" in h for h in r["hazards"])


def _swanctl_blocks(text: str) -> dict[str, list[str]]:
    """Map connection name -> its direct body lines."""
    out: dict[str, list[str]] = {}
    stack: list[str] = []
    for ln in text.splitlines():
        code = ln.strip()
        m = re.match(r"^([\w.\-]+)\s*\{$", code)
        if m:
            stack.append(m.group(1))
            if len(stack) == 2 and stack[0] == "connections":
                out[stack[1]] = []
            continue
        if code == "}":
            stack.pop()
            continue
        if len(stack) == 2 and stack[0] == "connections":
            out[stack[1]].append(code)
    return out


def test_swanctl_fragmentation_inside_each_connection_and_no_forced_ppk() -> None:
    src = (
        "connections {\n  vpn {\n    version = 1\n    proposals = aes128-sha256-modp2048\n"
        "    children {\n      net {\n        esp_proposals = aes128-sha256\n      }\n    }\n  }\n"
        "  site2 {\n    ppk_id = site2-ppk\n    proposals = aes256-sha384-ecp384\n  }\n}\n"
        "secrets {\n  ppk-site2 {\n    id = site2-ppk\n  }\n}\n"
    )
    r = generate_fix("swanctl", src)
    out = r["patched_text"]
    assert "    fragmentation = yes" not in out.split("connections {", 1)[0]
    assert not re.search(r"\S[ \t]+fragmentation", out), "fragmentation glued onto another line"
    blocks = _swanctl_blocks(out)
    assert "fragmentation = yes" in blocks["vpn"] and "fragmentation = yes" in blocks["site2"]
    assert "ppk_required = yes" not in blocks["vpn"]  # no PPK configured: never force it
    assert "ppk_required = yes" in blocks["site2"]  # ppk_id present
    assert any("PPK not configured" in h for h in r["hazards"])
    assert r["validation"]["ok"] is True
    for ln in out.splitlines():
        code = ln.strip()
        assert code in ("}",) or code.endswith("{") or re.match(r"^[\w.\-]+ = \S", code), code


def test_terraform_storage_encrypted_warns_about_replacement() -> None:
    src = 'resource "aws_db_instance" "db" {\n  storage_encrypted = false\n}\n'
    r = generate_fix("terraform", src)
    assert "storage_encrypted = true" in r["patched_text"]
    assert "forces REPLACEMENT" in r["patched_text"]
    assert any("DATA LOSS" in h and "replace" in h.lower() for h in r["hazards"])


def test_terraform_kms_encrypt_key_not_switched_to_signing_spec() -> None:
    src = 'resource "aws_kms_key" "k" {\n  key_usage = "ENCRYPT_DECRYPT"\n  customer_master_key_spec = "RSA_4096"\n}\n'
    r = generate_fix("terraform", src)
    assert "ML_DSA_87" not in r["patched_text"]
    assert any("signing-only" in h for h in r["hazards"])


def test_terraform_kms_per_resource_scoping() -> None:
    src = (
        'resource "aws_kms_key" "signer" {\n'
        '  key_usage = "SIGN_VERIFY"\n'
        '  customer_master_key_spec = "RSA_4096"\n'
        '}\n\n'
        'resource "aws_kms_key" "encryptor" {\n'
        '  customer_master_key_spec = "RSA_4096"\n'
        '}\n'
    )
    r = generate_fix("terraform", src)
    out = r["patched_text"]
    signer_block, encryptor_block = out.split('resource "aws_kms_key" "encryptor"')
    assert 'customer_master_key_spec = "ML_DSA_87"' in signer_block
    assert 'customer_master_key_spec = "RSA_4096"' in encryptor_block
    assert "ML_DSA_87" not in encryptor_block
    assert any("signing-only" in h for h in r["hazards"])


def test_sshd_fix_keeps_compat_kex_and_sha512_and_respects_match() -> None:
    src = "Port 22\nKexAlgorithms curve25519-sha256\nHostKeyAlgorithms ssh-rsa,rsa-sha2-256\nMatch User backup\n  ForceCommand internal-sftp\n"
    r = generate_fix("sshd", src)
    out = r["patched_text"]
    kex = re.search(r"(?m)^KexAlgorithms (\S+)$", out)
    assert kex is not None
    algs = kex.group(1).split(",")
    # OQS OpenSSH 10.3 rejects the unsuffixed alias at config parse time.
    assert algs == ["mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com"]
    assert re.search(r"(?m)^MACs hmac-sha2-512-etm@openssh.com$", out)
    assert re.search(r"(?m)^HostKeyAlgorithms rsa-sha2-256$", out)
    # New global keywords must land before the Match block.
    match_at = out.index("Match User")
    assert out.index("MACs ") < match_at and out.index("Ciphers ") < match_at
    assert any("OpenSSH 9.9" in h and "8.5" in h for h in r["hazards"])
    assert r["validation"]["ok"] is True


def test_sshd_fix_drops_sha1_only_hostkey_list_to_sha512() -> None:
    r = generate_fix("sshd", "HostKeyAlgorithms ssh-rsa\n")
    assert re.search(r"(?m)^HostKeyAlgorithms ssh-ed25519,rsa-sha2-512$", r["patched_text"])


@pytest.mark.skipif(shutil.which("sshd") is None and not Path("/usr/sbin/sshd").exists(), reason="sshd not installed")
def test_sshd_fix_passes_sshd_t(tmp_path: Path) -> None:
    sshd = shutil.which("sshd") or "/usr/sbin/sshd"
    ver = subprocess.run([sshd, "-V"], capture_output=True, text=True, timeout=10)
    m = re.search(r"OpenSSH_(\d+)\.(\d+)", ver.stderr + ver.stdout)
    if not m or (int(m.group(1)), int(m.group(2))) < (9, 9):
        pytest.skip("sshd older than OpenSSH 9.9 cannot load mlkem768x25519-sha256")
    key = tmp_path / "hostkey"
    keygen = shutil.which("ssh-keygen")
    if not keygen:
        pytest.skip("ssh-keygen not installed")
    subprocess.run([keygen, "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True, timeout=30)
    r = generate_fix("sshd", f"HostKey {key}\nPidFile none\nKexAlgorithms curve25519-sha256\n")
    cfg = tmp_path / "sshd_config"
    cfg.write_text(r["patched_text"], encoding="utf-8")
    res = subprocess.run([sshd, "-t", "-f", str(cfg)], capture_output=True, text=True, timeout=30)
    if "Privilege separation user" in res.stderr or "must be owned by root" in res.stderr:
        pytest.skip("sshd -t needs a privileged environment")
    assert res.returncode == 0, res.stderr


def test_nginx_single_line_directives_replaced_in_place() -> None:
    r = generate_fix("nginx", "server { listen 443 ssl; ssl_protocols TLSv1 TLSv1.2; ssl_ecdh_curve prime256v1; }\n")
    out = r["patched_text"]
    assert "TLSv1.2" not in out and "prime256v1" not in out
    assert out.count("ssl_conf_command Groups") == 1
    assert r["validation"]["ok"] is True


# ---------------------------------------------------------------- SBOM bridge


def _status(comps: list[dict[str, str]], profile: str = "S") -> dict[tuple[str, str], str]:
    r = sbom_bridge.analyze_sbom(json.dumps({"bomFormat": "CycloneDX", "components": comps}), profile=profile)
    return {(c["component"], c["version"]): c["status"] for c in r["components"]}


def test_sbom_matches_distro_libssl_libcrypto_and_go_stdlib() -> None:
    comps = [
        {"name": "libssl3", "version": "3.0.13-0ubuntu3.4", "purl": "pkg:deb/ubuntu/libssl3@3.0.13-0ubuntu3.4?arch=amd64"},
        {"name": "libssl3t64", "version": "3.5.3-1ubuntu1", "purl": "pkg:deb/ubuntu/libssl3t64@3.5.3-1ubuntu1"},
        {"name": "libcrypto3", "version": "3.1.4-r5", "purl": "pkg:apk/alpine/libcrypto3@3.1.4-r5"},
        {"name": "libssl1.1", "version": "1.1.1w-0+deb11u1", "purl": "pkg:deb/debian/libssl1.1@1.1.1w-0+deb11u1"},
        {"name": "stdlib", "version": "go1.22.5", "purl": "pkg:golang/stdlib@go1.22.5"},
        {"name": "stdlib", "version": "go1.24.2", "purl": "pkg:golang/stdlib@go1.24.2"},
        {"name": "stdlib", "version": "1.0.0", "purl": "pkg:npm/stdlib@1.0.0"},
        {"name": "libcrypto++", "version": "8.9.0", "purl": "pkg:deb/debian/libcrypto++@8.9.0"},
    ]
    st = _status(comps, profile="T")
    assert st[("libssl3", "3.0.13-0ubuntu3.4")] == "BLOCKER"
    assert st[("libssl3t64", "3.5.3-1ubuntu1")] == "PQC_READY"
    assert st[("libcrypto3", "3.1.4-r5")] == "BLOCKER"
    assert st[("libssl1.1", "1.1.1w-0+deb11u1")] == "BLOCKER"
    assert st[("stdlib", "go1.22.5")] == "BLOCKER"
    assert st[("stdlib", "go1.24.2")] == "PQC_READY"
    assert ("stdlib", "1.0.0") not in st
    assert ("libcrypto++", "8.9.0") not in st


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("20.19.0", "BLOCKER"),
        ("v22.9.0", "BLOCKER"),
        ("22.19.0", "BLOCKER"),
        ("22.20.0", "PQC_READY"),
        ("23.11.0", "BLOCKER"),  # odd line, EOL, never shipped OpenSSL 3.5
        ("24.4.1", "BLOCKER"),
        ("24.5.0", "PQC_READY"),
        ("25.0.0", "PQC_READY"),
        ("26.1.0", "PQC_READY"),
    ],
)
def test_sbom_node_minimum_is_per_release_line(version: str, expected: str) -> None:
    st = _status([{"name": "node", "version": version, "purl": f"pkg:generic/node@{version}"}])
    assert st[("node", version)] == expected


@pytest.mark.parametrize(
    ("name", "version", "expected"),
    [
        ("openssl", "3.5.0~alpha1-1", "BLOCKER"),
        ("openssl", "3.5.0-rc1", "BLOCKER"),
        ("openssl", "3.5.0-1", "PQC_READY"),
        ("openssl", "1:3.5.1-1+deb13u1", "PQC_READY"),  # epoch stripped
        ("openssl", "1:3.0.7-27.el9", "BLOCKER"),
        ("go", "1.24rc2", "BLOCKER"),
        ("go", "1.24.0", "PQC_READY"),
    ],
)
def test_sbom_prerelease_sorts_below_release_and_epoch_stripped(name: str, version: str, expected: str) -> None:
    st = _status([{"name": name, "version": version, "purl": ""}], profile="T")
    assert st[(name, version)] == expected


def test_sbom_go_hint_matches_min_version() -> None:
    rule = next(r for r in sbom_bridge._CAP_RULES if r.id == "go")
    assert rule.min_pqc == (1, 24, 0)
    assert "1.24" in rule.upgrade_hint


# ---------------------------------------------------------------- service config scanning


def _rules(path: str, text: str, lang: str) -> dict[str, str]:
    findings, _, _ = scan_service_config(path, text, lang)
    return {f["rule"]: f["severity"] for f in findings}


def test_sshd_config_weak_algorithms_detected() -> None:
    text = (
        "KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1\n"
        "HostKeyAlgorithms ssh-rsa\n"
        "Ciphers aes128-cbc,3des-cbc\n"
        "MACs hmac-sha1,umac-64@openssh.com,hmac-sha2-256-etm@openssh.com\n"
        "HostKey /etc/ssh/ssh_host_rsa_key\n"
    )
    rules = _rules("sshd_config", text, "sshd")
    assert rules["cfg-ssh-weak-kex"] == "high"
    assert rules["cfg-ssh-classical-kex"] == "high"
    assert rules["cfg-ssh-sha1-signature"] == "high"
    assert rules["cfg-ssh-weak-cipher"] == "high"
    assert rules["cfg-ssh-weak-mac"] == "high"
    assert rules["cfg-ssh-sha256-mac"] == "info"
    assert rules["cfg-ssh-classical-hostkey"] == "medium"


def test_sshd_config_pq_kex_is_positive_evidence() -> None:
    text = "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,sntrup761x25519-sha512\n"
    findings, _, _ = scan_service_config("sshd_config", text, "sshd")
    assert {f["parameter_set"] for f in findings if f["rule"] == "pqc-hybrid"} == {
        "mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com", "sntrup761x25519-sha512",
    }
    assert not any(f["severity"] in ("high", "medium") for f in findings)


def test_sshd_config_removal_list_and_sha512_not_flagged() -> None:
    rules = _rules("sshd_config", "KexAlgorithms -diffie-hellman-group14-sha1\nMACs hmac-sha2-512-etm@openssh.com\n", "sshd")
    assert rules == {}


def test_nginx_single_line_config_tokenized_by_semicolon() -> None:
    rules = _rules("nginx.conf", "ssl_protocols TLSv1 TLSv1.2; ssl_ecdh_curve prime256v1;\n", "nginx")
    assert rules["cfg-tls-legacy"] == "high"
    assert rules["cfg-classical-groups"] == "high"


def test_ini_semicolon_comment_ignored() -> None:
    assert _rules("php.ini", "; ssl_protocols TLSv1;\n", "ini") == {}
