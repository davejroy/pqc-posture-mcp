# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Path tests for the code scanner, its structured/doc/AST parsers, and the SBOM bridge.

Each test feeds a small sample (a config, a source snippet, a notebook, an SBOM) and checks what
the scanner reports: the rule ids, algorithms, line numbers and parameter sets it emits, what it
ignores on purpose (placeholders, removal lists, references), and the errors it raises. Secret-like
sample values are built at runtime so this file never carries a literal credential pattern.
"""

from __future__ import annotations

import base64
import gzip
import json
import sys
from pathlib import Path

import pytest

from pqc_posture_mcp import (
    codescan,
    codescan_ast,
    codescan_docs,
    codescan_rules,
    codescan_structured,
    sbom_bridge,
)

# Runtime-built sample secrets (never literal in this file).
_PEM_PRIV = "-----BEGIN " + "PRIVATE KEY-----"
_HEX_KEY = "a1" * 16  # 32 hex chars
_SECRET_VAL = "q" + "r7" * 6  # 13 chars, not a placeholder


def _rules(rows: list[dict]) -> set[str]:
    return {r["rule"] for r in rows}


def _by_rule(rows: list[dict], rule: str) -> list[dict]:
    return [r for r in rows if r["rule"] == rule]


# =============================================================== codescan_structured: tree walk
def test_find_line_falls_back_for_empty_or_missing_needle():
    lines = ["alpha", "beta"]
    assert codescan_structured._find_line(lines, "", fallback=7) == 7
    assert codescan_structured._find_line(lines, "gamma", fallback=3) == 3
    assert codescan_structured._find_line(lines, "BETA") == 2


def test_json_key_written_as_unicode_escape_is_reported_on_line_one():
    # The parsed key is `ssl_protocols`, but the raw text spells it with an escape, so the
    # line lookup cannot find it and the finding falls back to line 1.
    text = '{\n  "\\u0073sl_protocols": "TLSv1"\n}\n'
    findings, _s, _n = codescan_structured.scan_json("app.json", text)
    hit = _by_rule(findings, "cfg-tls-legacy")
    assert hit and hit[0]["line"] == 1


def test_base64_private_key_check_rejects_short_bad_padding_and_accepts_encoded_pem():
    check = codescan_structured._check_base64_privkey
    assert check(123) is False  # not a string
    assert check("abc") is False  # too short
    assert check("A" * 41) is False  # base64 alphabet but invalid length -> decode error
    assert check(base64.b64encode(b"hello world, nothing secret in here at all").decode()) is False
    encoded = base64.b64encode((_PEM_PRIV + "\nMIIB\n").encode()).decode()
    assert check(encoded) is True


def test_kubernetes_secret_with_base64_private_key_is_a_secret_but_plain_data_is_not():
    encoded = base64.b64encode((_PEM_PRIV + "\nMIIB\n").encode()).decode()
    text = (
        "apiVersion: v1\nkind: Secret\nmetadata:\n  name: tls\n"
        f"data:\n  ca.crt: bm90LWEta2V5\n  tls.key: {encoded}\n"
    )
    findings, secrets, _n = codescan_structured.scan_yaml("k8s/secret.yaml", text)
    kinds = [s for s in secrets if s["kind"] == "Kubernetes embedded private key"]
    assert len(kinds) == 1 and kinds[0]["line"] == 7
    assert findings == []


def test_yaml_raw_private_key_line_is_a_secret_and_never_a_finding():
    text = f"config:\n  blob: |\n    {_PEM_PRIV}\n"
    findings, secrets, _n = codescan_structured.scan_yaml("c.yaml", text)
    assert {"file": "c.yaml", "line": 3, "kind": "private key block"} in secrets
    assert _PEM_PRIV not in json.dumps(findings)


def test_openapi_servers_skip_non_list_non_dict_https_and_local_entries():
    doc = {
        "openapi": "3.1.0",
        "servers": [
            "not-a-dict",
            {"url": "https://api.example.com"},
            {"url": "http://localhost:8080"},
            {"url": "http://api.prod.test/v1"},
        ],
    }
    findings, _s, _n = codescan_structured.scan_json("openapi.json", json.dumps(doc, indent=1))
    hits = _by_rule(findings, "openapi-http-server")
    assert [h["excerpt"] for h in hits] == ["http://api.prod.test/v1"]
    swagger = {"swagger": "2.0", "servers": "http://api.prod.test"}  # servers not a list
    f2, _s, _n = codescan_structured.scan_json("swagger.json", json.dumps(swagger))
    assert _by_rule(f2, "openapi-http-server") == []


def test_github_action_pinned_to_sha_is_quiet_and_tag_is_flagged():
    sha = "0123456789abcdef0123456789abcdef01234567"
    text = (
        "jobs:\n  build:\n    steps:\n"
        f"      - uses: actions/checkout@{sha}\n"
        "      - uses: actions/setup-python@v5\n"
        "      - uses: ./local-action\n"
    )
    findings, _s, _n = codescan_structured.scan_yaml("ci.yml", text)
    hits = _by_rule(findings, "gha-unpinned-action")
    assert len(hits) == 1 and hits[0]["line"] == 5


def test_tls_verify_flags_and_unencrypted_storage_in_yaml_tree():
    text = (
        "client:\n"
        "  insecureSkipVerify: true\n"
        "  verify_ssl: false\n"
        "  ssl_verify: true\n"
        "db:\n"
        "  storage_encrypted: false\n"
        "  encrypted: true\n"
        "env:\n"
        "  NODE_TLS_REJECT_UNAUTHORIZED: '0'\n"
    )
    findings, _s, _n = codescan_structured.scan_yaml("svc.yaml", text)
    noverify = _by_rule(findings, "cfg-tls-noverify")
    assert sorted(h["line"] for h in noverify) == [2, 3, 9]
    storage = _by_rule(findings, "iac-unencrypted-storage")
    assert [h["line"] for h in storage] == [6]
    assert storage[0]["cwe"] == "CWE-311"


def test_secret_keys_with_literal_values_are_secrets_but_references_are_not():
    text = (
        f"password: {_SECRET_VAL}\n"
        "api_key: short\n"
        "client_secret: /run/secrets/client\n"
        "signing_key: vault:kv/data/jwt\n"
    )
    findings, secrets, _n = codescan_structured.scan_yaml("app.yaml", text)
    assert [s for s in secrets if s["kind"] == "hardcoded password"] == [
        {"file": "app.yaml", "line": 1, "kind": "hardcoded password"}
    ]
    assert not any("client_secret" in s["kind"] or "signing_key" in s["kind"] for s in secrets)
    assert _SECRET_VAL not in json.dumps(findings)


def test_placeholder_values_on_tls_cipher_curve_and_alg_keys_are_ignored():
    text = (
        "min_tls_version: ${TLS_MIN}\n"
        "ssl_ciphers: <set-me>\n"
        "curves: changeme\n"
        "algorithm: '{{ alg }}'\n"
    )
    findings, _s, _n = codescan_structured.scan_yaml("p.yaml", text)
    assert findings == []


def test_cipher_values_aes128_only_is_cnsa_gap_and_aes256_alongside_is_not():
    f1, _s, _n = codescan_structured.scan_yaml("a.yaml", "cipher_suites: TLS_AES_128_GCM_SHA256 aes-128\n")
    gap = _by_rule(f1, "cnsa-aes128")
    assert gap and gap[0]["parameter_set"] == "AES-128-GCM" and gap[0]["severity"] == "medium"
    f_t, _s, _n = codescan_structured.scan_yaml("a.yaml", "ciphers: aes-128\n", profile="T")
    assert _by_rule(f_t, "cnsa-aes128")[0]["severity"] == "low"
    f2, _s, _n = codescan_structured.scan_yaml("b.yaml", "ciphers: aes_128 aes_256\n")
    assert _by_rule(f2, "cnsa-aes128") == []


def test_curve_values_mlkem512_hybrid_classical_only_and_profile_t_fallback():
    f512, _s, _n = codescan_structured.scan_yaml("g.yaml", "groups: mlkem512\n")
    hit = _by_rule(f512, "pqc-mlkem-512-gap")[0]
    assert hit["parameter_set"] == "ML-KEM-512" and hit["severity"] == "high"

    fhy, _s, _n = codescan_structured.scan_yaml("g.yaml", "curves: X25519MLKEM768\n")
    assert {"pqc-hybrid", "pqc-x25519-fips-caveat"} <= _rules(fhy)
    assert _by_rule(fhy, "pqc-hybrid")[0]["parameter_set"] == "X25519MLKEM768"

    fpure, _s, _n = codescan_structured.scan_yaml("g.yaml", "ssl_groups: ML-KEM-1024\n")
    assert _by_rule(fpure, "pqc-mlkem")[0]["parameter_set"] == "ML-KEM-1024"

    fcls, _s, _n = codescan_structured.scan_yaml("g.yaml", "curve_preferences: [x25519, secp384r1]\n")
    cls = _by_rule(fcls, "cfg-classical-groups")[0]
    assert "x25519" in cls["advice"] and "secp384r1" in cls["advice"]

    mixed = "groups: SecP384r1MLKEM1024 secp384r1\n"
    fs, _s, _n = codescan_structured.scan_yaml("g.yaml", mixed, profile="S")
    assert "cfg-classical-fallback" in _rules(fs)
    ft, _s, _n = codescan_structured.scan_yaml("g.yaml", mixed, profile="T")
    assert "cfg-classical-fallback" not in _rules(ft) and "cfg-classical-groups" not in _rules(ft)


@pytest.mark.parametrize(
    ("value", "rule", "algorithm"),
    [
        ("MD5", "weak-md5", "MD5"),
        ("sha1", "weak-sha1", "SHA-1"),
        ("rc4", "cfg-weak-cipher", "Weak cipher"),
        ("aes-256-cbc", "weak-cbc", "CBC mode"),
        ("RS256", "jwt-alg", "JWT RSA/ECDSA"),
        ("RSA_2048", "cfg-classical-key", "RSA/ECC"),
        ("ML_DSA_87", "pqc-mldsa", "ML-DSA"),
        ("ML_KEM_1024", "pqc-mlkem", "ML-KEM"),
    ],
)
def test_algorithm_key_values_map_to_one_rule_each(value, rule, algorithm):
    findings, _s, _n = codescan_structured.scan_yaml("alg.yaml", f"key_spec: {value}\n")
    assert [(f["rule"], f["algorithm"]) for f in findings] == [(rule, algorithm)]


def test_jwt_alg_none_in_structured_config_is_flagged():
    findings, _s, _n = codescan_structured.scan_json("jwt.json", '{"alg": "none"}')
    assert _rules(findings) == {"jwt-alg-none"}


def test_algorithm_key_with_unrelated_value_emits_nothing():
    findings, _s, _n = codescan_structured.scan_yaml("alg.yaml", "algorithm: AES256_GCM\n")
    assert findings == []


def test_tree_emit_drops_info_when_include_info_false_and_counts_inline_suppressions():
    text = (
        "groups: ML-KEM-1024\n"
        "ssl_protocols: TLSv1  # pqc-scan: ignore[cfg-tls-legacy]\n"
    )
    findings, _s, suppressed = codescan_structured.scan_yaml("s.yaml", text, include_info=False)
    assert findings == [] and suppressed == 1
    with_info, _s, _n = codescan_structured.scan_yaml("s.yaml", text)
    assert "pqc-mlkem" in _rules(with_info)


def test_tree_walk_stops_at_node_budget(monkeypatch):
    monkeypatch.setattr(codescan_structured, "MAX_STRUCT_NODES", 2)
    text = "a:\n  b:\n    c:\n      ssl_protocols: TLSv1\n"
    findings, _s, _n = codescan_structured.scan_yaml("deep.yaml", text)
    assert findings == []
    monkeypatch.setattr(codescan_structured, "MAX_STRUCT_NODES", 5000)
    findings, _s, _n = codescan_structured.scan_yaml("deep.yaml", text)
    assert _rules(findings) == {"cfg-tls-legacy"}


def test_scan_yaml_without_pyyaml_still_reports_raw_secrets(monkeypatch):
    monkeypatch.setitem(sys.modules, "yaml", None)  # `import yaml` now raises ImportError
    text = f"ssl_protocols: TLSv1\nkey: |\n  {_PEM_PRIV}\n"
    findings, secrets, n = codescan_structured.scan_yaml("x.yaml", text)
    assert findings == [] and n == 0
    assert [s["line"] for s in secrets] == [3]


def test_scan_yaml_stops_after_max_docs_and_skips_empty_docs(monkeypatch):
    monkeypatch.setattr(codescan_structured, "MAX_YAML_DOCS", 2)
    text = "---\n---\nssl_protocols: TLSv1\n---\nssl_protocols: TLSv1.2\n"
    findings, _s, _n = codescan_structured.scan_yaml("multi.yaml", text)
    # doc 0 is empty (skipped), doc 1 is legacy TLS, doc 2 is past the cap.
    assert _rules(findings) == {"cfg-tls-legacy"}


def test_scan_yaml_unparseable_input_returns_no_findings():
    f, s, n = codescan_structured.scan_yaml("bad.yaml", "a: [1, 2\nb: : :\n")
    assert (f, s, n) == ([], [], 0)


def test_scan_json_and_toml_invalid_documents_return_only_raw_secrets():
    f, s, n = codescan_structured.scan_json("bad.json", f'{{"k": "{_PEM_PRIV}"\n')
    assert f == [] and n == 0 and s[0]["kind"] == "private key block"
    f, s, n = codescan_structured.scan_toml("bad.toml", "a = = 1\n")
    assert (f, s, n) == ([], [], 0)


def test_scan_toml_reports_tls_floor_with_line():
    text = "[server]\nname = 'x'\nmin_tls_version = 'TLS1_2'\n"
    findings, _s, _n = codescan_structured.scan_toml("srv.toml", text)
    hit = _by_rule(findings, "cfg-tls-12-floor")[0]
    assert hit["line"] == 3 and hit["parser"] == "toml" and hit["language"] == "toml"


# =============================================================== codescan_structured: Dockerfile
def test_dockerfile_scratch_pinned_latest_and_continuation_at_eof():
    text = (
        "# comment\n"
        "\n"
        "FROM scratch\n"
        "FROM alpine:3.21\n"
        "FROM myorg/app:latest\n"
        "ENV TZ=UTC\n"
        "RUN openssl genrsa \\\n"
        "  -out k.pem 2048 \\\n"
    )
    findings, _s, _n = codescan_structured.scan_dockerfile("Dockerfile", text)
    latest = _by_rule(findings, "docker-mutable-latest")
    assert [f["line"] for f in latest] == [5]
    classical = _by_rule(findings, "cli-openssl-classical")
    assert [f["line"] for f in classical] == [7]  # continuation joined, start line kept
    assert "docker-openssl30-base" not in _rules(findings)


def test_dockerfile_env_secret_suppressed_rule_and_quiet_run():
    secret_env = "ENV TOK" + f"EN={_SECRET_VAL}abc\n"
    text = (
        "FROM debian:13\n"
        + secret_env
        + "ENV NODE_TLS_REJECT_UNAUTHORIZED=0 # pqc-scan: ignore[cfg-tls-noverify]\n"
        "RUN apt-get update\n"
        "WORKDIR /app\n"
        "MAINTAINER\n"
    )
    findings, secrets, suppressed = codescan_structured.scan_dockerfile("Dockerfile", text)
    assert suppressed == 1
    assert findings == []
    assert {"file": "Dockerfile", "line": 2, "kind": "Dockerfile ENV secret"} in secrets
    assert _SECRET_VAL not in json.dumps(findings)


def test_dockerfile_include_info_false_keeps_non_info_findings():
    findings, _s, _n = codescan_structured.scan_dockerfile(
        "Dockerfile", "FROM ubuntu:22.04\n", include_info=False
    )
    assert _rules(findings) == {"docker-openssl30-base"}


# =============================================================== codescan_structured: HCL
def test_hcl_policies_key_specs_and_secrets():
    text = (
        'resource "aws_lb_listener" "a" {\n'
        '  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"\n'
        '  min_tls_version = "TLS1_2"\n'
        '}\n'
        'resource "aws_kms_key" "k" {\n'
        '  customer_master_key_spec = "SYMMETRIC_DEFAULT"\n'
        '  key_spec = "ML_DSA_65"\n'
        '}\n'
        '  password = "short"\n'
        '  rsa_bits = 1024\n'
        '  algorithm = "ECDSA"\n'
        '  ssl_policy = var.policy\n'
        '  encrypted = false # pqc-scan: ignore[iac-unencrypted-storage]\n'
    )
    findings, secrets, suppressed = codescan_structured.scan_hcl("main.tf", text)
    rules = _rules(findings)
    # TLS13 policy string mentions 1-2 but also TLS13: not a 1.2 floor and not legacy.
    assert [f["line"] for f in _by_rule(findings, "tf-tls-12-floor")] == [3]
    assert "tf-tls-legacy" not in rules and "tf-kms-classical" not in rules
    assert _by_rule(findings, "pqc-mldsa")[0]["line"] == 7
    assert _by_rule(findings, "tf-rsa-weak-size")[0]["parameter_set"] == "RSA-1024"
    assert _by_rule(findings, "tf-tls-private-key")[0]["algorithm"] == "ECDSA"
    assert secrets == []  # 5-char password is below the 8-char threshold
    assert suppressed == 1


def test_hcl_include_info_false_drops_pqc_info_finding():
    text = 'key_spec = "ML_KEM_768"\n'
    with_info, _s, _n = codescan_structured.scan_hcl("k.tf", text)
    assert _rules(with_info) == {"pqc-mlkem"}
    without, _s, _n = codescan_structured.scan_hcl("k.tf", text, include_info=False)
    assert without == []


# =============================================================== codescan_structured: service configs
def test_ssh_hostkey_algorithms_sha256_signature_and_hostkey_files():
    text = (
        "HostKeyAlgorithms rsa-sha2-512,ssh-ed25519\n"
        "PubkeyAcceptedAlgorithms rsa-sha2-256,rsa-sha2-512\n"
        "HostKey /etc/ssh/ssh_host_dsa_key\n"
        "HostKey /etc/ssh/ssh_host_ecdsa_key\n"
        "HostKey /etc/ssh/custom_identity\n"
    )
    findings, _s, _n = codescan_structured.scan_service_config("sshd_config", text, "sshd")
    assert [f["line"] for f in _by_rule(findings, "cfg-ssh-sha256-signature")] == [2]
    assert "cfg-ssh-sha1-signature" in _rules(findings)
    dsa = [f for f in _by_rule(findings, "cfg-ssh-sha1-signature") if f["algorithm"] == "DSA host key"]
    assert [f["line"] for f in dsa] == [3]
    assert [f["line"] for f in _by_rule(findings, "cfg-ssh-classical-hostkey")] == [4]
    assert all(f["line"] != 5 for f in findings)


def test_ssh_cipher_removal_list_and_strong_ciphers_are_not_flagged():
    text = (
        "Ciphers -aes128-cbc\n"
        "Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com\n"
        "Ciphers aes128-cbc,3des-cbc\n"
    )
    findings, _s, _n = codescan_structured.scan_service_config("sshd_config", text, "sshd")
    weak = _by_rule(findings, "cfg-ssh-weak-cipher")
    assert [f["line"] for f in weak] == [3]
    assert "cfg-weak-cipher" not in _rules(findings)


def test_ssh_statement_helper_returns_false_for_unhandled_keys():
    calls: list[tuple] = []
    handled = codescan_structured._scan_ssh_statement(1, "Ciphers x", "ciphers", "x", lambda *a, **k: calls.append(a))
    assert handled is False and calls == []


def test_service_config_tls13_only_strong_ciphers_and_unknown_group_are_quiet():
    text = (
        "ssl_protocols TLSv1.3;\n"
        "ssl_ciphers TLS_AES_256_GCM_SHA384;\n"
        "groups = custom-group\n"
    )
    findings, _s, _n = codescan_structured.scan_service_config("nginx.conf", text, "nginx")
    assert findings == []


def test_service_config_include_info_false_drops_pqc_info():
    text = "ssl_ecdh_curve SecP384r1MLKEM1024;\n"
    with_info, _s, _n = codescan_structured.scan_service_config("nginx.conf", text, "nginx")
    assert _by_rule(with_info, "pqc-hybrid")[0]["parameter_set"] == "SecP384r1MLKEM1024"
    without, _s, _n = codescan_structured.scan_service_config("nginx.conf", text, "nginx", include_info=False)
    assert without == []


def test_service_config_inline_suppression_counts():
    text = "ssl_protocols TLSv1.2; # pqc-scan: ignore[cfg-tls-12-floor]\n"
    findings, _s, suppressed = codescan_structured.scan_service_config("nginx.conf", text, "nginx")
    assert findings == [] and suppressed == 1


# =============================================================== codescan_structured: dotenv
def test_dotenv_secret_lines_jwt_classical_and_ignored_values():
    key_line = "AES_" + f'KEY="{_HEX_KEY}"\n'
    text = (
        key_line
        + "JWT_ALG=ES256\n"
        "SIGNING_ALG=ML-DSA-87\n"
        f"SERVICE_TOKEN=https://{_SECRET_VAL}.example.com\n"
        "NODE_TLS_REJECT_UNAUTHORIZED=0 # pqc-scan: ignore[cfg-tls-noverify]\n"
        "JUST_TEXT\n"
        "LOG_LEVEL=debug-verbose-mode\n"
    )
    findings, secrets, suppressed = codescan_structured.scan_env(".env", text)
    assert secrets == [{"file": ".env", "line": 1, "kind": "hardcoded cryptographic key/secret"}]
    assert [(f["rule"], f["line"]) for f in findings] == [("jwt-alg", 2)]
    assert suppressed == 1


def test_dotenv_jwt_alg_none_is_flagged():
    findings, _s, _n = codescan_structured.scan_env(".env", "JWT_ALG=none\n")
    assert _rules(findings) == {"jwt-alg-none"}


def test_dotenv_weak_hash_and_long_token_secret():
    text = "HASH_ALG=sha1\n" + "DB_PASS" + f"WORD={_SECRET_VAL}\n"
    findings, secrets, _n = codescan_structured.scan_env(".env.prod", text)
    assert _by_rule(findings, "cfg-weak-cipher")[0]["line"] == 1
    assert secrets == [{"file": ".env.prod", "line": 2, "kind": "dotenv DB_PASSWORD secret"}]


# =============================================================== codescan_structured: PEM
def test_scan_pem_with_private_key_returns_secret_only():
    findings, secrets, _n = codescan_structured.scan_pem("bundle.pem", _PEM_PRIV + "\nMIIB\n")
    assert findings == [] and secrets[0]["kind"] == "private key block"


def test_scan_pem_maps_inspected_weak_small_and_pqc_certificates(monkeypatch):
    from pqc_posture_mcp import certs

    fake = {
        "certificates": [
            {"signature": {"name": "sha1WithRSAEncryption", "oid": "1.2.840.113549.1.1.5", "weak": True},
             "public_key": {"family": "RSA", "size_bits": 1024}},
            {"signature": {"name": "ML-DSA-87", "pqc": True}, "public_key": {"family": "ML-DSA"}},
            {"signature": None, "public_key": None},
        ]
    }
    monkeypatch.setattr(certs, "inspect_pem", lambda _t: fake)
    text = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
    findings, _s, _n = codescan_structured.scan_pem("chain.pem", text)
    assert _by_rule(findings, "pem-weak-sig")[0]["algorithm"] == "sha1WithRSAEncryption"
    assert _by_rule(findings, "pem-rsa-weak-size")[0]["parameter_set"] == "RSA-1024"
    pqc = _by_rule(findings, "pem-pqc-cert")
    assert len(pqc) == 1 and pqc[0]["parameter_set"] == "ML-DSA-87"
    classical = _by_rule(findings, "pem-classical-cert")
    assert [c["excerpt"].split(":")[0] for c in classical] == ["Certificate #1", "Certificate #3"]
    assert classical[0]["parameter_set"] == "RSA-1024" and "parameter_set" not in classical[1]

    quiet, _s, _n = codescan_structured.scan_pem("chain.pem", text, include_info=False)
    assert "pem-pqc-cert" not in _rules(quiet)


def test_scan_pem_without_certificate_or_with_unreadable_certificate(monkeypatch):
    from pqc_posture_mcp import certs

    assert codescan_structured.scan_pem("x.pem", "just text\n") == ([], [], 0)

    def boom(_t):
        raise ValueError("bad DER")

    monkeypatch.setattr(certs, "inspect_pem", boom)
    text = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
    assert codescan_structured.scan_pem("x.pem", text) == ([], [], 0)


# =============================================================== codescan_structured: manifests
def test_pyproject_dependencies_skip_non_strings_bad_groups_and_unparseable_items():
    text = (
        "[project]\n"
        'dependencies = ["cryptography>=44", 7, "==1.0"]\n'
        "[project.optional-dependencies]\n"
        'tls = ["pyopenssl"]\n'
        'bad = "not-a-list"\n'
        "[dependency-groups]\n"
        'dev = ["pytest", 3, "@@"]\n'
        'odd = "x"\n'
        "[tool.poetry.dependencies]\n"
        'python = "^3.12"\n'
        'pyjwt = "^2"\n'
        "[tool.poetry.group.lint]\n"
        'name = "no-dependencies-table"\n'
        "[tool.poetry.group.test.dependencies]\n"
        'python = "^3.12"\n'
        'hypothesis = "*"\n'
    )
    deps = codescan_structured.extract_dependencies("pyproject.toml", text)
    assert deps == ["cryptography", "pyopenssl", "pytest", "pyjwt", "hypothesis"]


def test_pyproject_with_non_table_optional_deps_or_poetry_and_invalid_toml():
    text = '[project]\noptional-dependencies = "x"\n[tool]\npoetry = "y"\n'
    assert codescan_structured.extract_dependencies("pyproject.toml", text) == []
    assert codescan_structured.extract_dependencies("pyproject.toml", "= broken") == []
    groups_str = '[tool.poetry]\ngroup = "z"\n'
    assert codescan_structured.extract_dependencies("pyproject.toml", groups_str) == []


def test_pyproject_with_scalar_tool_key_does_not_crash():
    text = 'tool = "x"\n[project]\ndependencies = ["cryptography"]\n'
    assert codescan_structured.extract_dependencies("pyproject.toml", text) == ["cryptography"]


def test_cargo_package_json_pipfile_and_requirements_edge_cases():
    cargo = 'dev-dependencies = "x"\n[dependencies]\nring = "0.17"\n[build-dependencies]\ncc = "1"\n'
    assert codescan_structured.extract_dependencies("Cargo.toml", cargo) == ["ring", "cc"]
    assert codescan_structured.extract_dependencies("Cargo.toml", "[[[") == []
    assert codescan_structured.extract_dependencies("package.json", "[1, 2]") == []
    assert codescan_structured.extract_dependencies("package.json", "{not json") == []
    pkg = json.dumps({"dependencies": {"jose": "^5"}, "devDependencies": "x"})
    assert codescan_structured.extract_dependencies("package.json", pkg) == ["jose"]
    composer = json.dumps({"require": {"phpseclib/phpseclib": "^3"}, "require-dev": {}})
    assert codescan_structured.extract_dependencies("composer.json", composer) == ["phpseclib/phpseclib"]
    pip = 'dev-packages = "none"\n[packages]\nrequests = "*"\n'
    assert codescan_structured.extract_dependencies("Pipfile", pip) == ["requests"]
    assert codescan_structured.extract_dependencies("Pipfile", "[[[") == []
    req = "# header\n-r base.txt\n@@ weird\npyjwt[crypto]==2.8 # pin\n\n"
    assert codescan_structured.extract_dependencies("requirements.txt", req) == ["pyjwt"]


# =============================================================== codescan: lexical scanner
def test_lang_and_excerpt_helpers():
    assert codescan._lang("svc/main.GO") == "go"
    assert codescan._lang("README") is None
    assert codescan._excerpt("  x = 1  ") == "x = 1"
    assert codescan._excerpt("AES_" + f'KEY = "{_HEX_KEY}"') == "[line hidden: looks like a secret]"


def test_string_spans_handle_escapes_backticks_and_unterminated_strings():
    assert codescan._string_spans('a = "x\\"y" + `z`') == [(5, 9), (14, 15)]
    assert codescan._string_spans("s = 'open") == [(5, 9)]


def test_weak_rule_inside_prose_string_is_lowered_and_noted():
    go = (
        'package main\n'
        'var msg = "please do not use \\"md5\\" for passwords here"\n'
        'var x = "a"; h := md5.New()\n'
        'var s = "md5 is only for these legacy checksums\n'
    )
    res = codescan.scan_files([{"path": "main.go", "content": go}])
    md5 = {f["line"]: f for f in _by_rule(res.findings, "weak-md5")}
    assert md5[2]["severity"] == "low" and "prose string" in md5[2]["note"]
    assert md5[3]["severity"] == "high" and "note" not in md5[3]
    assert md5[4]["severity"] == "low"  # unterminated string still reads as prose


def test_lexical_include_info_false_and_named_suppression():
    go = (
        'package main\n'
        'import "crypto/mlkem"\n'
        'h := md5.New() // pqc-scan: ignore[weak-md5, go-weak-hash]\n'
    )
    res = codescan.scan_files([{"path": "k.go", "content": go}], include_info=False)
    assert res.findings == [] and res.suppressed_count == 2
    loud = codescan.scan_files([{"path": "k.go", "content": go}])
    assert "pqc-mlkem" in _rules(loud.findings)


def test_scan_files_rejects_bad_profile_and_empty_input():
    with pytest.raises(codescan.CodeScanError, match="profile"):
        codescan.scan_files([{"path": "a.py", "content": "x = 1\n"}], profile="X")
    with pytest.raises(codescan.CodeScanError, match="non-empty"):
        codescan.scan_files([])


def test_scan_kind_unknown_kind_returns_nothing():
    assert codescan._scan_kind("manifest", "txt", "a", "md5", profile="S", ctx="code", include_info=True) == ([], [], 0)


def test_chunks_split_overlong_lines_and_keep_start_lines():
    chunks = list(codescan._chunks("ab\n" + "x" * 10 + "\ncd\n", 4))
    assert chunks == [(1, "ab\n"), (2, "xxxx"), (2, "xxxx"), (2, "xx\n"), (3, "cd\n")]
    assert list(codescan._chunks("", 4)) == []


def test_oversized_yaml_is_scanned_lexically_in_chunks(monkeypatch):
    monkeypatch.setattr(codescan, "MAX_FILE_BYTES", 40)
    text = "name: demo\nfiller: " + "y" * 30 + "\nhash: md5\n"
    res = codescan.scan_files([{"path": "big.yaml", "content": text}])
    hit = _by_rule(res.findings, "weak-md5")
    assert hit and hit[0]["line"] == 3 and hit[0]["parser"] == "lexical"
    assert any("structured parser replaced by lexical rules" in w["warning"] for w in res.warnings)


def test_scan_files_records_bad_entries_budget_and_key_files(monkeypatch):
    monkeypatch.setattr(codescan, "MAX_TOTAL_BYTES", 30)
    res = codescan.scan_files([
        "not-an-object",
        {"path": "", "content": "x"},
        {"path": "a.py", "content": 5},
        {"path": "server.key", "content": "x"},
        {"path": "big.py", "content": "x = 1\n" * 10},
        {"path": "ok.py", "content": "x = 1\n"},
    ])
    reasons = [s["reason"] for s in res.skipped]
    assert reasons[0] == "entry must be an object with path and content"
    assert reasons[1:3] == ["missing path or content", "missing path or content"]
    assert reasons[3] == "private key or keystore file not echoed"
    assert "byte limit" in reasons[4]
    assert res.truncated is True and res.files_submitted == 6 and res.files_scanned == 1
    assert res.secrets_found == [{"file": "server.key", "line": 1, "kind": "private key/keystore filename"}]


def test_manifest_json_is_parsed_and_other_manifests_are_checked_for_secrets():
    pkg = json.dumps({"dependencies": {"node-forge": "1.3.1"}, "ssl_protocols": "TLSv1"})
    req = "cryptography==44.0\n" + "AES_" + f'KEY="{_HEX_KEY}"\n'
    res = codescan.scan_files([
        {"path": "package.json", "content": pkg},
        {"path": "requirements.txt", "content": req},
    ])
    assert _by_rule(res.findings, "cfg-tls-legacy")[0]["file"] == "package.json"
    assert {"file": "requirements.txt", "line": 2, "kind": "hardcoded cryptographic key/secret"} in res.secrets_found
    assert {d["dependency"] for d in res.dependencies} >= {"node-forge", "cryptography"}


def test_findings_over_cap_keep_highest_severity_first(monkeypatch):
    monkeypatch.setattr(codescan, "MAX_FINDINGS", 2)
    go = 'import "crypto/mlkem"\nh := md5.New()\nc := des.NewCipher(k) // 3des\n'
    res = codescan.scan_files([{"path": "m.go", "content": go}])
    assert res.truncated is True and len(res.findings) == 2
    assert all(f["severity"] == "high" for f in res.findings)


# =============================================================== codescan: directory collection
def test_is_regular_file_and_read_regular_file_refuse_missing_and_directories(tmp_path):
    assert codescan.is_regular_file(tmp_path / "missing.py") is False
    with pytest.raises(OSError):
        codescan.read_regular_file(tmp_path)


def test_collect_tree_records_symlink_cap_and_read_failures(tmp_path, monkeypatch):
    for name in ("a.py", "b.py", "c.py", "link.py"):
        (tmp_path / name).write_bytes(b"x = 1\n")
    real_is_symlink = Path.is_symlink
    monkeypatch.setattr(Path, "is_symlink", lambda self: self.name == "link.py" or real_is_symlink(self))

    def fake_read(p):
        if p.name == "a.py":
            raise codescan.CodeScanError("too big")
        if p.name == "b.py":
            raise PermissionError("denied")
        return "x = 1\n"

    monkeypatch.setattr(codescan, "read_regular_file", fake_read)
    out = codescan.collect_tree(tmp_path)
    by_path = {r["path"]: r for r in out}
    assert by_path["link.py"]["skipped"] == "symlink not followed" and by_path["link.py"]["coverage"] is False
    assert "total limit" in by_path["a.py"]["skipped"] and by_path["a.py"]["coverage"] is True
    assert by_path["b.py"]["skipped"] == "unreadable: PermissionError"
    assert by_path["c.py"] == {"path": "c.py", "content": "x = 1\n"}


def test_collect_tree_file_cap_and_skip_record_overflow_summary(tmp_path, monkeypatch):
    for name in ("a.py", "b.py", "c.py"):
        (tmp_path / name).write_bytes(b"x = 1\n")
    monkeypatch.setattr(codescan, "MAX_FILES", 1)
    monkeypatch.setattr(codescan, "MAX_SKIP_RECORDS", 1)
    out = codescan.collect_tree(tmp_path)
    assert out[0] == {"path": "a.py", "content": "x = 1\n"}
    assert out[1]["path"] == "b.py" and "file limit" in out[1]["skipped"]
    assert out[2] == {"path": "(more)", "skipped": "1 further skip record(s) omitted", "coverage": True}
    res = codescan.scan_files(out)
    assert res.truncated is True and res.files_scanned == 1


def test_skip_overflow_from_deliberate_exclusions_is_not_a_coverage_gap(tmp_path, monkeypatch):
    for name in ("a.py", "b.py"):
        (tmp_path / name).write_bytes(b"x = 1\n")
    monkeypatch.setattr(codescan, "MAX_SKIP_RECORDS", 0)
    out = codescan.collect_tree(tmp_path, exclude=lambda rel, _p: "excluded by test" if rel == "b.py" else None)
    assert out == [
        {"path": "a.py", "content": "x = 1\n"},
        {"path": "(more)", "skipped": "1 further skip record(s) omitted", "coverage": False},
    ]
    assert codescan.scan_files(out).truncated is False


def test_mcp_payload_fences_free_text_secret_kinds_but_keeps_fixed_ones():
    res = codescan.scan_files([
        {"path": "app.yaml", "content": f"password: {_SECRET_VAL}\nblob: |\n  {_PEM_PRIV}\n"},
    ])
    out = codescan.mcp_payload(res)
    kinds = [s["kind"] for s in out["secrets_found"]]
    assert "private key block" in kinds
    fenced = [k for k in kinds if k != "private key block"]
    assert len(fenced) == 1 and fenced[0].startswith("[UNTRUSTED SCAN EVIDENCE ") and "hardcoded password" in fenced[0]


def test_collect_dir_refuses_a_file_target(tmp_path, monkeypatch):
    f = tmp_path / "x.py"
    f.write_bytes(b"x = 1\n")
    monkeypatch.setenv("PQC_CODE_SCAN_ROOTS", str(tmp_path))
    with pytest.raises(codescan.CodeScanError, match="directory not found"):
        codescan.collect_dir(str(f))


def test_fence_finding_keeps_empty_structured_text_and_rows_without_excerpt():
    row = codescan._fence_finding({"file": "a.yaml", "parser": "yaml", "advice": "", "algorithm": "Legacy TLS"})
    assert row["advice"] == "" and "excerpt" not in row
    assert row["algorithm"] != "Legacy TLS" and "Legacy TLS" in row["algorithm"]
    trusted = codescan._fence_finding({"file": "a.py", "parser": "python-ast", "algorithm": "RSA", "excerpt": "k"})
    assert trusted["algorithm"] == "RSA" and trusted["excerpt"] != "k"


# =============================================================== codescan_rules
def test_placeholder_detection_for_empty_and_embedded_template_values():
    assert codescan_rules.is_placeholder_value("") is True
    assert codescan_rules.is_placeholder_value("  ''  ") is True
    assert codescan_rules.is_placeholder_value("prefix-${HOME}-suffix") is True
    assert codescan_rules.is_placeholder_value("a{{b}}c") is True
    assert codescan_rules.is_placeholder_value("RSA_2048") is False


def test_safe_excerpt_hides_secret_lines_and_truncates_long_lines():
    assert codescan_rules.safe_excerpt(_PEM_PRIV) == "[line hidden: looks like a secret]"
    long_line = "x" * 200
    assert codescan_rules.safe_excerpt(long_line) == "x" * 160 + "..."


def test_detect_line_secret_hardcoded_key_but_not_placeholder_or_rule_definition():
    assert codescan_rules.detect_line_secret("hmac_" + f'secret = "{_HEX_KEY}"') == "hardcoded cryptographic key/secret"
    assert codescan_rules.detect_line_secret("hmac_" + 'secret = "' + "x" * 32 + '"') is None
    assert codescan_rules.detect_line_secret("PEM_RE = re.compile('" + _PEM_PRIV + "')") is None


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("src/App.csproj", ("manifest", "csproj")),
        ("requirements-dev.txt", ("manifest", "txt")),
        (str(Path("requirements") / "base.in"), ("manifest", "in")),
        ("deploy/app.conf", ("config", "conf")),
        ("conf/settings.properties", ("config", "properties")),
        ("notes.txt", None),
    ],
)
def test_classify_file_manifest_and_config_variants(path, expected):
    assert codescan_rules.classify_file(path) == expected


def test_private_key_filenames_by_extension_and_ssh_default_names():
    assert codescan_rules.is_private_key_filename("certs/server.KEY") is True
    assert codescan_rules.is_private_key_filename(str(Path(".ssh") / "id_ed25519")) is True
    assert codescan_rules.is_private_key_filename("id_rsa.pub") is False


def _code(text: str, lang: str) -> list[str]:
    return [code for _ln, code, _raw in codescan_rules.strip_comments_for_lang(text, lang)]


def test_js_regex_literals_division_and_comments():
    src = (
        "/a\\/b/.test(s) // md5\n"          # regex at line start, escaped slash
        "const r = /[/]x/gi; // rc4\n"      # slash inside a class, flags
        "return /\\/*/.source // sha1\n"   # regex after keyword
        "const q = a / b // des\n"          # division, not a regex
        "const z = /abc\n"                  # unterminated regex literal
        "x = /\n"                           # slash at end of line
    )
    code = _code(src, "js")
    assert code[0] == "/a\\/b/.test(s) "
    assert code[1] == "const r = /[/]x/gi; "
    assert code[2] == "return /\\/*/.source "
    assert code[3] == "const q = a / b "
    assert code[4] == "const z = /abc"
    assert code[5] == "x = /"


def test_languages_without_comment_syntax_pass_lines_through():
    assert _code("# md5 heading\nplain", "markdown") == ["# md5 heading", "plain"]


def test_strings_reset_per_line_and_escapes_keep_quotes_inside_string():
    src = 'char *s = "open\n// md5 comment\nchar *t = "a\\"b // not comment";\n'
    code = _code(src, "c")
    assert code == ['char *s = "open', "", 'char *t = "a\\"b // not comment";']


def test_rust_lifetimes_do_not_open_char_literals():
    src = "fn f<'a>(x: &'a str) -> &'a str { x } // md5\nlet c = 'z'; // rc4\n"
    code = _code(src, "rust")
    assert code[0] == "fn f<'a>(x: &'a str) -> &'a str { x } "
    assert code[1] == "let c = 'z'; "


# =============================================================== codescan_docs
def _lexical(path, text, lang, **kw):
    return codescan._scan_source_lexical(path, text, lang, **kw)


def test_markdown_fenced_blocks_dispatch_by_language_and_shift_lines():
    md = (
        "# Guide\n"                                   # 1
        "```yaml\n"                                   # 2
        "ssl_protocols: TLSv1\n"                      # 3
        "```\n"                                       # 4
        "```json\n"                                   # 5
        '{"ssl_protocols": "TLSv1.1"}\n'              # 6
        "```\n"                                       # 7
        "```toml\n"                                   # 8
        'min_tls_version = "TLS1_0"\n'                # 9
        "```\n"                                       # 10
        "```dockerfile\n"                             # 11
        "FROM ubuntu:22.04\n"                         # 12
        "```\n"                                       # 13
        "```go\n"                                     # 14
        "h := md5.New()\n"                            # 15
        "```\n"                                       # 16
        "```python\n"                                 # 17
        "def broken(:\n"                              # 18
        "    hashlib.sha1(b'x')\n"                    # 19
        "```\n"                                       # 20
        "```text\n"                                   # 21
        "md5 everywhere\n"                            # 22
        "```\n"                                       # 23
        "```yaml\n"                                   # 24
        "```\n"                                       # 25
    )
    findings, _s, _n = codescan_docs.scan_markdown("doc.md", md, source_scanner=_lexical)
    got = {(f["rule"], f["line"]) for f in findings}
    assert ("cfg-tls-legacy", 3) in got
    assert ("cfg-tls-legacy", 6) in got
    assert ("cfg-tls-legacy", 9) in got
    assert ("docker-openssl30-base", 12) in got
    assert ("weak-md5", 15) in got
    assert ("weak-sha1", 19) in got  # SyntaxError -> lexical fallback
    assert all(f["line"] != 22 for f in findings)  # unmapped language is not audited
    assert all(f["context"] == "doc-snippet" for f in findings)


def test_markdown_prose_secret_and_snippet_secret_are_reported_once_each():
    md = (
        f"Do not paste {_PEM_PRIV} here\n"          # 1: prose secret
        "```yaml\n"                                 # 2
        f"password: {_SECRET_VAL}\n"                # 3: structured snippet secret
        "key: |\n"                                  # 4
        f"  {_PEM_PRIV}\n"                          # 5: found by both passes, reported once
        "```\n"
    )
    _f, secrets, _n = codescan_docs.scan_markdown("doc.md", md, source_scanner=_lexical)
    assert {"file": "doc.md", "line": 1, "kind": "private key block"} in secrets
    assert {"file": "doc.md", "line": 3, "kind": "hardcoded password"} in secrets
    assert [s["line"] for s in secrets].count(5) == 1
    assert len(secrets) == 3


def test_notebook_rejects_invalid_or_cell_less_documents():
    assert codescan_docs.scan_notebook("n.ipynb", "{bad", source_scanner=_lexical) == ([], [], 0)
    assert codescan_docs.scan_notebook("n.ipynb", "[]", source_scanner=_lexical) == ([], [], 0)
    assert codescan_docs.scan_notebook("n.ipynb", '{"cells": {}}', source_scanner=_lexical) == ([], [], 0)


def test_notebook_cells_sources_outputs_and_line_mapping():
    nb = {
        "cells": [
            "not-a-cell",
            {"cell_type": "code", "source": "import hashlib\n\nhashlib.md5(b'x')\n"},
            {"cell_type": "code", "source": ["def broken(:\n", "    hashlib.sha1(b'x')\n"]},
            {"cell_type": "markdown", "source": ["```go\n", "h := md5.New()\n", "```\n"]},
            {"cell_type": "markdown", "source": None},
            {"cell_type": "raw", "source": ["md5"],
             "outputs": [
                 "bad-output",
                 {"text": "clean text"},
                 {"data": {"text/plain": ["value = 1"]}},
                 {"data": {"text/plain": "row " + _PEM_PRIV}},
             ]},
            {"cell_type": "code", "source": ["x = 1\n"],
             "outputs": [{"text": ["ok\n"], "data": {"text/plain": 5}}]},
        ]
    }
    text = json.dumps(nb, indent=1)
    findings, secrets, _n = codescan_docs.scan_notebook("nb.ipynb", text, source_scanner=_lexical)
    md5 = [f for f in findings if f["rule"] == "weak-md5" and f["notebook_cell"] == 1]
    assert md5 and md5[0]["cell_line"] == 3 and md5[0]["file_line"] > 1
    sha1 = [f for f in findings if f["rule"] == "weak-sha1"]
    assert sha1 and sha1[0]["notebook_cell"] == 2 and sha1[0]["parser"] == "lexical"
    go = [f for f in findings if f["notebook_cell"] == 3]
    assert "weak-md5" in _rules(go) and all(f["context"] == "doc-snippet" for f in go)
    assert not any(f["notebook_cell"] == 5 for f in findings)  # raw cells are not audited
    assert secrets == [{"file": "nb.ipynb#cell[5]", "line": 1, "kind": "notebook output secret"}]


def test_notebook_line_map_leaves_file_line_out_when_source_text_is_not_found():
    nb = {"cells": [{"cell_type": "code", "source": ["import hashlib\n", "hashlib.md5(b'x')\n"]}]}
    text = json.dumps(nb)
    # Rewrite the escaped quote so the mapped needle no longer appears verbatim in the file.
    text = text.replace("md5(b'x')", "md5(b\\u0027x\\u0027)")
    findings, _s, _n = codescan_docs.scan_notebook("nb.ipynb", text, source_scanner=_lexical)
    hit = _by_rule(findings, "weak-md5")[0]
    assert hit["cell_line"] == 2 and "file_line" not in hit


# =============================================================== codescan_ast
def _ast(src: str, **kw) -> list[dict]:
    res = codescan_ast.scan_python_ast("m.py", src, **kw)
    assert res is not None
    return res[0]


def test_resolve_and_dotted_helpers_on_unusual_nodes():
    import ast

    assert codescan_ast._dotted(ast.parse("f().x", mode="eval").body) == "x"
    assert codescan_ast._dotted(ast.parse("f()", mode="eval").body) == ""
    assert codescan_ast._resolve(ast.parse("(lambda: 1)()", mode="eval").body, {}) is None
    assert codescan_ast._resolve(ast.parse("[1, 'a', b]", mode="eval").body, {"b": 2}) == [1, "a", 2]
    assert codescan_ast._resolve(ast.parse("{'k': 1, None: 2, **o}", mode="eval").body, {}) == {"k": 1}
    assert codescan_ast._resolve(ast.parse("a + b", mode="eval").body, {}) is None
    assert codescan_ast._resolve(None, {}) is None


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("SecP256r1MLKEM768", ("Hybrid ML-KEM", "SecP256r1MLKEM768")),
        ("mlkem768nistp256", ("Hybrid ML-KEM", "SecP256r1MLKEM768")),
        ("slh-dsa-shake-256f", ("SLH-DSA", None)),
        ("ML_DSA_65", ("ML-DSA", "ML-DSA-65")),
        ("frodokem", None),
    ],
)
def test_extract_pqc_param_families(text, expected):
    assert codescan_ast._extract_pqc_param(text) == expected


def test_same_line_as_docstring_is_not_reported_and_duplicates_collapse():
    src = (
        "import hashlib\n"
        'def f(): "doc"; return hashlib.md5(b"")\n'
        "pair = (hashlib.md5(b''), hashlib.md5(b''))\n"
    )
    findings = _ast(src)
    assert [(f["rule"], f["line"]) for f in findings] == [("weak-md5", 3)]


def test_include_info_false_drops_pqc_info_findings():
    src = 'import jwt\ntok = jwt.encode({}, k, algorithm="ML-DSA-87")\n'
    assert _rules(_ast(src)) == {"pqc-mldsa"}
    assert _ast(src, include_info=False) == []


def test_function_aliases_follow_rebinding_and_ignore_non_dotted_values():
    src = (
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "gen = rsa.generate_private_key\n"
        "k1 = gen(65537, 1024)\n"
        "gen = 5\n"
        "k2 = gen(65537, 1024)\n"
        "other = make().attr\n"
        "plain = unknown_name\n"
        "total = a + b\n"
        "items[0] = rsa.generate_private_key(65537, 4096)\n"
    )
    findings = _ast(src)
    lines = sorted({f["line"] for f in _by_rule(findings, "py-rsa")})
    assert lines == [3, 9]
    weak = _by_rule(findings, "py-rsa-weak-size")
    assert [f["line"] for f in weak] == [3]


def test_annotated_assignments_and_conditions_are_audited():
    src = (
        "import ssl, hashlib\n"
        "total: int = a + b\n"
        "table['k']: bytes = hashlib.md5(b'')\n"
        "ctx.minimum_version: object = ssl.TLSVersion.TLSv1_1\n"
        "if hashlib.sha1(b'x').digest():\n"
        "    pass\n"
        "ctx.minimum_version = ssl.TLSVersion.TLSv1_3\n"
        "ctx.verify_mode = ssl.CERT_REQUIRED\n"
        "ctx.check_hostname = False\n"
    )
    findings = _ast(src)
    assert [(f["rule"], f["line"]) for f in findings] == [
        ("weak-md5", 3), ("py-tls-legacy", 4), ("weak-sha1", 5),
    ]


def test_pqcrypto_import_without_parameter_set_is_quiet():
    assert _ast("import pqcrypto\n") == []


def test_calls_that_fall_through_every_check_are_quiet():
    src = (
        "import hashlib, hmac, requests, oqs\n"
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "from cryptography.hazmat.primitives.ciphers import algorithms\n"
        "from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC\n"
        "from cryptography.hazmat.primitives import hashes\n"
        "(lambda: 0)()\n"
        "k = rsa.generate_private_key(public_exponent=65537)\n"
        "h = hashlib.new('sha256')\n"
        "m = hmac.new(b'k', b'm', 'sha256')\n"
        "c = algorithms.AES(b'0' * 32)\n"
        "c2 = algorithms.AES(key32)\n"
        "d = PBKDF2HMAC(algorithm=hashes.SHA512(), length=32, salt=s, iterations=600000)\n"
        "ctx.set_groups('')\n"
        "r = requests.get('https://example.com', verify=True)\n"
        "z = hkdf(info)\n"
        "z2 = hkdf(a_secret + b_secret)\n"
        "o = oqs.KeyEncapsulation()\n"
        "o2 = oqs.KeyEncapsulation('FrodoKEM-640-AES')\n"
    )
    findings = _ast(src)
    rules = [(f["rule"], f["line"]) for f in findings]
    rsa_hit = _by_rule(findings, "py-rsa")
    assert [f["line"] for f in rsa_hit] == [7] and "parameter_set" not in rsa_hit[0]  # size unknown
    assert [r for r in rules if r[1] in range(8, 17)] == []
    assert sorted(r for r in rules if r[1] >= 17) == [("pqc-liboqs", 17), ("pqc-liboqs", 18)]


def test_set_groups_pure_mlkem_has_no_x25519_caveat():
    findings = _ast("ctx.set_groups('MLKEM1024')\n")
    assert _rules(findings) == {"pqc-mlkem"}
    assert findings[0]["parameter_set"] == "ML-KEM-1024"


def test_jwt_decode_algorithms_list_classical_hmac_and_none():
    src = (
        "import jwt\n"
        "a = jwt.decode(t, k, algorithms=['RS256', 'ES384', 'HS256', 7])\n"
        "b = jwt.decode(t, k, algorithms=['none'])\n"
    )
    findings = _ast(src)
    jwt_alg = _by_rule(findings, "jwt-alg")
    assert [f["line"] for f in jwt_alg] == [2]  # deduplicated per line
    assert "parameter_set" not in jwt_alg[0]  # RS256 came first; later algs on the line collapse
    assert "jwt-hs-hardcoded" not in _rules(findings)  # decode, not encode
    assert _by_rule(findings, "jwt-alg-none")[0]["line"] == 3


def test_non_bound_hybrid_combiner_needs_pq_and_classical_operands():
    src = "k = hkdf(mlkem_ss + x25519_ss)\nk2 = hkdf(x25519_ss + mlkem_ss)\nk3 = hkdf(left + right)\n"
    findings = _ast(src)
    assert [f["line"] for f in _by_rule(findings, "pqc-naive-combiner")] == [1, 2]


# =============================================================== sbom_bridge
def _cdx(*components) -> dict:
    return {"bomFormat": "CycloneDX", "components": list(components)}


def test_parse_version_empty_and_digitless():
    assert sbom_bridge._parse_version("") is None
    assert sbom_bridge._parse_version("latest") is None
    assert sbom_bridge._parse_version("1:3.5") == (3, 5, 0)


def test_cyclonedx_skips_non_objects_and_nameless_components():
    doc = _cdx("junk", {"version": "1.0"}, {"name": "openssl", "version": "3.0.13"})
    out = sbom_bridge.analyze_sbom(doc)
    assert out["summary"]["total_components"] == 1
    assert out["components"][0]["status"] == "BLOCKER"


def test_spdx_packages_purl_lookup_and_skips():
    doc = {
        "spdxVersion": "SPDX-2.3",
        "packages": [
            "junk",
            {"versionInfo": "1"},
            {"name": "libssl3", "versionInfo": "3.5.1",
             "externalRefs": ["x", {"referenceType": "cpe23Type", "referenceLocator": "cpe:2.3:a"},
                              {"referenceType": "purl", "referenceLocator": "pkg:deb/debian/libssl3@3.5.1"}]},
            {"name": "zlib", "versionInfo": "1.3"},
        ],
    }
    out = sbom_bridge.analyze_sbom(doc)
    assert out["sbom_format"] == "spdx" and out["summary"]["total_components"] == 2
    assert out["components"][0]["status"] == "PQC_READY"
    assert out["cbom_candidates"][0]["location"] == "pkg:deb/debian/libssl3@3.5.1"


def test_unknown_version_and_hybrid_only_statuses():
    doc = _cdx(
        {"name": "openssl", "version": "unknown"},
        {"name": "go", "version": "1.25.3", "purl": "pkg:golang/stdlib@1.25.3"},
    )
    rows = {r["library"]: r["status"] for r in sbom_bridge.analyze_sbom(doc)["components"]}
    assert rows == {"OpenSSL": "VERSION_UNKNOWN", "Go toolchain": "HYBRID_ONLY"}
    rows_t = {r["library"]: r["status"] for r in sbom_bridge.analyze_sbom(doc, profile="T")["components"]}
    assert rows_t["Go toolchain"] == "PQC_READY"


def test_language_ecosystem_wrappers_do_not_match_runtime_rules():
    doc = _cdx(
        {"name": "go", "version": "1.0.0", "purl": "pkg:golang/github.com/acme/go@1.0.0"},
        {"name": "node", "version": "1.0.0", "purl": "pkg:npm/node@1.0.0"},
        {"name": "postgres", "version": "1.0.0", "purl": "pkg:pypi/postgres@1.0.0"},
    )
    out = sbom_bridge.analyze_sbom(doc)
    assert out["components"] == [] and out["summary"]["verdict"] == "NO_CRYPTO_COMPONENTS_FOUND"


def test_analyze_sbom_input_validation_errors():
    with pytest.raises(sbom_bridge.SbomError, match="profile"):
        sbom_bridge.analyze_sbom(_cdx(), profile="Z")
    with pytest.raises(sbom_bridge.SbomError, match="exceeds"):
        sbom_bridge.analyze_sbom('{"components": []}', max_bytes=5)
    with pytest.raises(sbom_bridge.SbomError, match="JSON string or dict"):
        sbom_bridge.analyze_sbom(42)  # type: ignore[arg-type]
    with pytest.raises(sbom_bridge.SbomError, match="root must be a JSON object"):
        sbom_bridge.analyze_sbom("[1, 2]")
    with pytest.raises(sbom_bridge.SbomError, match="Invalid SBOM JSON"):
        sbom_bridge.analyze_sbom("{nope")


def test_analyze_sbom_file_plain_gzip_size_limits_and_missing(tmp_path):
    doc = json.dumps(_cdx({"name": "openssl", "version": "3.5.0"}))
    plain = tmp_path / "bom.json"
    plain.write_bytes(doc.encode("utf-8"))
    assert sbom_bridge.analyze_sbom_file(plain)["summary"]["verdict"] == "READY"
    with pytest.raises(sbom_bridge.SbomError, match="exceeds"):
        sbom_bridge.analyze_sbom_file(plain, max_bytes=10)

    gz = tmp_path / "bom.json.gz"
    with gzip.open(gz, "wb") as fh:
        fh.write(doc.encode("utf-8"))
    assert sbom_bridge.analyze_sbom_file(gz)["summary"]["pqc_ready_count"] == 1
    with pytest.raises(sbom_bridge.SbomError, match="Decompressed SBOM exceeds"):
        sbom_bridge.analyze_sbom_file(gz, max_bytes=10)

    with pytest.raises(sbom_bridge.SbomError, match="not found"):
        sbom_bridge.analyze_sbom_file(tmp_path / "missing.json")


@pytest.mark.parametrize("line", ["JWT_ALG=none", "JWT_ALGORITHM=none", "TOKEN_ALG=none", "ALG=none"])
def test_dotenv_none_on_a_jwt_algorithm_key_is_flagged(line):
    findings, _s, _n = codescan_structured.scan_env(".env", line + "\n")
    assert _rules(findings) == {"jwt-alg-none"}


@pytest.mark.parametrize("line", ["PASSWORD_HASH=none", "SSL_CIPHER=none", "COMPRESSION_ALGORITHM=none",
                                  "HASH_ALGORITHM=none"])
def test_dotenv_none_on_a_non_jwt_key_is_not_called_an_unsigned_jwt(line):
    findings, _s, _n = codescan_structured.scan_env(".env", line + "\n")
    assert "jwt-alg-none" not in _rules(findings)


@pytest.mark.parametrize("doc", ['{"alg": "none"}', '{"jwt": {"algorithm": "none"}}',
                                 '{"jwt_algorithm": "none"}', '{"signing_algorithm": "none"}'])
def test_structured_none_on_a_jwt_algorithm_key_is_flagged(doc):
    findings, _s, _n = codescan_structured.scan_json("c.json", doc)
    assert "jwt-alg-none" in _rules(findings)


@pytest.mark.parametrize("doc", ['{"sse_algorithm": "none"}', '{"encryption_algorithm": "none"}',
                                 '{"compression_algorithm": "none"}', '{"hash_algorithm": "none"}'])
def test_structured_none_on_a_non_jwt_algorithm_key_is_not_called_an_unsigned_jwt(doc):
    findings, _s, _n = codescan_structured.scan_json("c.json", doc)
    assert "jwt-alg-none" not in _rules(findings)


@pytest.mark.parametrize("line", ["ALGORITHM=none", "TOKEN_ALGORITHM=none", "JWS_ALGORITHM=none",
                                  "JWT_ALGORITHMS=none"])
def test_dotenv_none_on_a_generic_algorithm_key_is_flagged(line):
    # FastAPI-style settings name the JWT algorithm plainly ALGORITHM; "none" there is unsigned JWTs.
    findings, _s, _n = codescan_structured.scan_env(".env", line + "\n")
    assert _rules(findings) == {"jwt-alg-none"}


@pytest.mark.parametrize("line", ["JWT_SECRET=none", "JWT_HASH_ALGORITHM=none", "LOAD_BALANCING_ALGORITHM=none"])
def test_dotenv_none_on_a_jwt_key_that_is_not_its_algorithm_is_not_flagged(line):
    findings, _s, _n = codescan_structured.scan_env(".env", line + "\n")
    assert "jwt-alg-none" not in _rules(findings)


@pytest.mark.parametrize("doc", ['{"jwt": {"encryption_algorithm": "none"}}',
                                 '{"jwt_cache": {"hash_algorithm": "none"}}',
                                 '{"jwt": {"sse_algorithm": "none"}}',
                                 '{"compression": {"algorithm": "none"}}'])
def test_structured_none_under_a_jwt_section_on_a_non_jwt_key_is_not_flagged(doc):
    findings, _s, _n = codescan_structured.scan_json("c.json", doc)
    assert "jwt-alg-none" not in _rules(findings)


@pytest.mark.parametrize("doc", ['{"auth": {"jwt": {"alg": "none"}}}', '{"jwtAlgorithm": "none"}',
                                 '{"token": {"algorithms": ["none"]}}'])
def test_structured_none_on_a_nested_jwt_algorithm_key_is_flagged(doc):
    findings, _s, _n = codescan_structured.scan_json("c.json", doc)
    assert "jwt-alg-none" in _rules(findings)


@pytest.mark.parametrize("doc", ['{"processes": {"jwt": {"alg": "none"}}}',
                                 '{"classes": {"auth": {"algorithm": "none"}}}'])
def test_structured_none_flagged_when_a_section_name_only_contains_a_non_jwt_word(doc):
    # "processes" and "classes" contain the letters "sse" but are not server-side encryption.
    findings, _s, _n = codescan_structured.scan_json("c.json", doc)
    assert "jwt-alg-none" in _rules(findings)
