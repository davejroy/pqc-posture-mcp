# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Comprehensive tests for the multi-language & multi-format cryptographic auditor."""

from __future__ import annotations

import base64
import datetime as dt
import json

import pytest
from fastmcp import Client

from pqc_posture_mcp import codescan
from pqc_posture_mcp.server import create_server as create_posture
from pqc_remote_mcp.server import create_server as create_remote


def _rule_ids(res: codescan.ScanResult) -> set[str]:
    return {f["rule"] for f in res.findings}


# ------------------------------------------------------------------ Python AST
def test_python_ast_multiline_and_constant_propagation():
    src = """
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.primitives.ciphers import modes
from cryptography.hazmat.primitives import hashes
import hashlib, hmac, random, ssl, jwt

BITS = 2048
k = rsa.generate_private_key(
    public_exponent=65537,
    key_size=BITS,
)
WEAK_BITS = 1024
k2 = rsa.generate_private_key(65537, WEAK_BITS)
CURVE = ec.SECP384R1()
ek = ec.generate_private_key(CURVE)

ALG = "md5"
h1 = hashlib.new(ALG, b"data")
h2 = hashlib.md5(b"nonsec", usedforsecurity=False)
m = hmac.new(b"k", b"msg", digestmod="sha1")
ecb = modes.ECB()
cbc = modes.CBC()
session_token = random.randint(1, 100000)
benign_roll = random.randint(1, 6)

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.minimum_version = ssl.TLSVersion.TLSv1_2
ctx.verify_mode = ssl.CERT_NONE
ctx.set_ciphers("RC4-SHA")

tok = jwt.decode("a.b.c", options={"verify_signature": False})
tok2 = jwt.encode({"sub": "1"}, "hardcoded-hmac-secret", algorithm="HS256")
"""
    res = codescan.scan_files([{"path": "app/crypto_svc.py", "content": src}])
    rules = _rule_ids(res)
    assert {
        "py-rsa", "py-rsa-weak-size", "py-ec", "weak-md5", "weak-sha1",
        "weak-ecb", "weak-cbc", "py-weak-prng", "py-tls-12-floor",
        "py-tls-noverify", "py-tls-weak-cipher", "jwt-alg-none", "jwt-hs-hardcoded",
    } <= rules

    # Constant propagation resolves RSA-2048 and ECDH-P384 parameter sets
    params = {f.get("parameter_set") for f in res.findings}
    assert "RSA-2048" in params
    assert "RSA-1024" in params
    assert "ECDH-P384" in params

    # usedforsecurity=False downgrades severity to low
    md5_hits = [f for f in res.findings if f["rule"] == "weak-md5"]
    assert any(f["severity"] == "high" for f in md5_hits)
    assert any(f["severity"] == "low" for f in md5_hits)

    # Non-crypto variable `benign_roll` must not trigger py-weak-prng
    prng_hits = [f for f in res.findings if f["rule"] == "py-weak-prng"]
    assert len(prng_hits) == 1
    assert "session_token" in prng_hits[0]["excerpt"]


def test_python_ast_suppresses_docstrings_comments_regex_rules_and_inline_ignore():
    src = '''"""Module discussing MD5, SHA-1, RSA-2048, and ML-KEM-1024."""
import hashlib
import re

# Comment mentioning rsa.generate_private_key and hashlib.md5(b"x")
PAT = re.compile(r"\\bmd5\\b|sha1|RSA|RC4|3DES")

def safe():
    h = hashlib.md5(b"legacy-etag")  # pqc-scan: ignore[weak-md5]
    return h
'''
    res = codescan.scan_files([{"path": "app/clean.py", "content": src}])
    assert res.findings == []
    assert res.suppressed_count == 1
    assert codescan.summarize(res)["verdict"] == "NO_PUBLIC_KEY_CRYPTO_FOUND"


def test_inline_suppression_never_hides_private_keys():
    pem_line = "-----BEGIN " + "PRIVATE KEY-----  # pqc-scan: ignore"
    res = codescan.scan_files([{"path": "app/leak.py", "content": f"k = '{pem_line}'\n"}])
    assert res.secrets_found
    assert "PRIVATE KEY" not in json.dumps(res.findings)


# ------------------------------------------------------------------ Multi-language & PQC precision
def test_multilang_comment_stripping_and_pqc_profile_severity():
    files = [
        {"path": "svc/tls.go", "content": (
            "// crypto/md5 is not used here\n"
            'import "crypto/sha1"\n'
            "cfg := &tls.Config{MinVersion: tls.VersionTLS11, InsecureSkipVerify: true}\n"
            "mode := cipher.NewCBCEncrypter(block, iv)\n"
        )},
        {"path": "web/auth.ts", "content": (
            "/* crypto.createHash('md5') commented out */\n"
            "const h = crypto.createHash('sha1').update(x).digest('hex');\n"
            "const c = crypto.createCipheriv('aes-128-ecb', k, null);\n"
            "const agent = new https.Agent({ rejectUnauthorized: false });\n"
        )},
        {"path": "src/Pqc.java", "content": (
            'MessageDigest md = MessageDigest.getInstance("MD5");\n'
            'SSLContext ctx = SSLContext.getInstance("TLSv1");\n'
            'String draft = "HashML-DSA-87";\n'
            'String broken = "HAWK-256";\n'
            'String cat1 = "ML-KEM-512";\n'
        )},
        {"path": "scripts/gen.sh", "content": (
            "# openssl genrsa 2048\n"
            "openssl genrsa 2048 > /tmp/out.txt\n"
            "curl -k https://api.example.com\n"
        )},
    ]
    res_s = codescan.scan_files(files, profile="S")
    rules_s = _rule_ids(res_s)
    assert {
        "go-weak-hash", "go-tls-legacy", "go-tls-noverify", "go-cbc",
        "node-weak-hash", "node-weak-cipher", "node-tls-noverify",
        "java-weak-hash", "java-weak-tls", "pqc-hashmldsa-cnsa",
        "pqc-withdrawn-broken", "pqc-mlkem-512-gap",
        "cli-openssl-classical", "cli-weak-hash-or-tls",
    } <= rules_s
    # Comments were stripped: no md5 finding from Go or TS comments
    assert not any(f["file"] == "svc/tls.go" and f["rule"] == "weak-md5" for f in res_s.findings)
    assert not any(f["file"] == "web/auth.ts" and f["rule"] == "weak-md5" for f in res_s.findings)
    # Profile S escalates ML-KEM-512 and HashML-DSA to high
    cat1_s = next(f for f in res_s.findings if f["rule"] == "pqc-mlkem-512-gap")
    assert cat1_s["severity"] == "high"
    res_t = codescan.scan_files(files, profile="T")
    cat1_t = next(f for f in res_t.findings if f["rule"] == "pqc-mlkem-512-gap")
    assert cat1_t["severity"] == "medium"


# ------------------------------------------------------------------ YAML, JSON, TOML, IaC, Proxy, Env, PEM
def test_yaml_gha_k8s_helm_traefik_openapi():
    fake_priv = base64.b64encode(("-----BEGIN " + "PRIVATE KEY-----\nAAAA\n").encode()).decode()
    files = [
        {"path": ".github/workflows/build.yml", "content": (
            "jobs:\n  build:\n    steps:\n      - uses: actions/checkout@v4\n"
        )},
        {"path": "k8s/ingress.yaml", "content": (
            "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n"
            "  annotations:\n"
            "    nginx.ingress.kubernetes.io/ssl-protocols: 'TLSv1.1 TLSv1.2'\n"
            "    nginx.ingress.kubernetes.io/ssl-ciphers: 'ECDHE-RSA-RC4-SHA'\n"
            "---\n"
            "apiVersion: v1\nkind: Secret\ndata:\n"
            f"  tls.key: {fake_priv}\n"
        )},
        {"path": "helm/values.yaml", "content": (
            "tls:\n  minVersion: {{ .Values.tls.minVersion }}\n  cipherSuites:\n    - TLS_RSA_WITH_AES_128_CBC_SHA\n"
        )},
        {"path": "traefik/dynamic.yml", "content": (
            "tls:\n  options:\n    m2m:\n      minVersion: VersionTLS12\n"
            "      curvePreferences: [SecP384r1MLKEM1024, X25519]\n"
        )},
        {"path": "api/openapi.yaml", "content": (
            "openapi: 3.1.0\nservers:\n  - url: http://prod-api.tyrvant-demo.invalid\n"
        )},
    ]
    res = codescan.scan_files(files, profile="S")
    rules = _rule_ids(res)
    assert {
        "gha-unpinned-action", "cfg-tls-legacy", "cfg-weak-cipher",
        "cfg-tls-12-floor", "pqc-hybrid", "cfg-classical-fallback", "openapi-http-server",
    } <= rules
    assert any(s["kind"] == "Kubernetes embedded private key" for s in res.secrets_found)
    assert fake_priv not in json.dumps(res.findings)


def test_yaml_anchor_bomb_is_bounded_and_safe():
    bomb = "\n".join(f"a{i}: &a{i} [1, 2]" for i in range(15)) + "\n" + "\n".join(f"b{i}: *a0" for i in range(250))
    res = codescan.scan_files([{"path": "bomb.yaml", "content": bomb}])
    assert res.files_scanned == 1


def test_json_jwk_and_toml_manifests():
    jwk = json.dumps({"kty": "RSA", "n": "abc", "e": "AQAB", "d": "super-secret-private-exponent-value"})
    pyproj = (
        '[project]\nname = "demo"\ndependencies = ["cryptography>=44", "pyjwt>=2.8"]\n'
        '[tool.poetry.dependencies]\npython = "^3.12"\nliboqs-python = "^0.10"\n'
    )
    cargo = '[dependencies]\nrustls-post-quantum = "0.2"\n'
    res = codescan.scan_files([
        {"path": "keys/jwks.json", "content": jwk},
        {"path": "pyproject.toml", "content": pyproj},
        {"path": "Cargo.toml", "content": cargo},
    ])
    assert any(s["kind"] == "JWK private key" for s in res.secrets_found)
    assert "super-secret-private-exponent" not in json.dumps(res.findings)
    deps = {d["dependency"] for d in res.dependencies}
    assert {"cryptography", "pyjwt", "liboqs-python", "rustls-post-quantum"} <= deps


def test_dockerfile_terraform_nginx_dotenv_and_pem():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import Encoding
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(65537, 2048)
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "demo.example")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "demo.example")]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    pub_pem = cert.public_bytes(Encoding.PEM).decode()

    files = [
        {"path": "Dockerfile", "content": (
            "FROM ubuntu:24.04\n"
            "ENV NODE_TLS_REJECT_UNAUTHORIZED=0\n"
            "RUN curl -k \\\n  https://example.com/install.sh\n"
        )},
        {"path": "infra/main.tf", "content": (
            '# ssl_policy = "ELBSecurityPolicy-TLS-1-0-2015-04"\n'
            'resource "aws_lb_listener" "https" {\n'
            '  ssl_policy = "ELBSecurityPolicy-TLS-1-1-2017-01"\n'
            '}\n'
            'resource "aws_kms_key" "k" {\n'
            '  customer_master_key_spec = "RSA_2048"\n'
            '}\n'
            'resource "aws_db_instance" "db" {\n'
            '  storage_encrypted = false\n'
            '}\n'
        )},
        {"path": "nginx.conf", "content": (
            "ssl_protocols TLSv1.1 TLSv1.2;\n"
            "ssl_ciphers HIGH:!aNULL:RC4-SHA;\n"
            "ssl_ecdh_curve X25519:prime256v1;\n"
        )},
        {"path": ".env.example", "content": (
            "API_KEY=<redacted>\n"
            "JWT_SECRET=${JWT_SECRET}\n"
            "JWT_ALG=RS256\n"
        )},
        {"path": "certs/leaf.pem", "content": pub_pem},
    ]
    res = codescan.scan_files(files)
    rules = _rule_ids(res)
    assert {
        "docker-openssl30-base", "cfg-tls-noverify", "cli-weak-hash-or-tls",
        "tf-tls-legacy", "tf-kms-classical", "iac-unencrypted-storage",
        "cfg-tls-legacy", "cfg-weak-cipher", "cfg-classical-groups",
        "jwt-alg", "pem-classical-cert",
    } <= rules
    # .env.example placeholders must not raise secret warnings
    assert res.secrets_found == []
    # X.509 PEM cert extracts RSA-2048 parameter set
    pem_hit = next(f for f in res.findings if f["rule"] == "pem-classical-cert")
    assert pem_hit["parameter_set"] == "RSA-2048"


# ------------------------------------------------------------------ Markdown & Jupyter Notebooks
def test_markdown_suppresses_prose_and_audits_fenced_blocks():
    md = (
        "# Crypto Migration Guide\n\n"
        "We replaced MD5, SHA-1, RC4, and RSA-2048 with SHA-512 and ML-KEM-1024.\n\n"
        "```python\n"
        "import hashlib\n"
        "digest = hashlib.md5(b'bad')\n"
        "```\n"
    )
    res = codescan.scan_files([{"path": "docs/guide.md", "content": md}])
    assert len(res.findings) == 1
    hit = res.findings[0]
    assert hit["rule"] == "weak-md5"
    assert hit["context"] == "doc-snippet"
    assert hit["line"] == 7
    # Doc snippets do not escalate production verdict
    assert codescan.summarize(res)["verdict"] == "NO_PUBLIC_KEY_CRYPTO_FOUND"

    # include_docs=False skips markdown cleanly
    res_off = codescan.scan_files([{"path": "docs/guide.md", "content": md}], include_docs=False)
    assert res_off.files_scanned == 0
    assert res_off.skipped


def test_jupyter_notebook_code_cells_and_output_secret_redaction():
    fake_tok = "ghp_" + "A" * 36
    nb = {
        "nbformat": 4,
        "cells": [
            {"cell_type": "markdown", "source": ["We migrated away from MD5 and RSA."]},
            {
                "cell_type": "code",
                "source": [
                    "%matplotlib inline\n",
                    "from cryptography.hazmat.primitives.asymmetric import rsa\n",
                    "k = rsa.generate_private_key(65537, 2048)\n",
                ],
                "outputs": [{"output_type": "stream", "text": [f"token={fake_tok}\n"]}],
            },
        ],
    }
    res = codescan.scan_files([{"path": "notebooks/experiment.ipynb", "content": json.dumps(nb)}])
    assert any(f["rule"] == "py-rsa" and f["file"] == "notebooks/experiment.ipynb#cell[1]" and f["context"] == "notebook" for f in res.findings)
    assert any(s["kind"] == "notebook output secret" for s in res.secrets_found)
    assert fake_tok not in json.dumps(res.findings)


# ------------------------------------------------------------------ Test-file filtering, accounting & MCP parity
def test_test_context_filtering_and_accurate_files_scanned():
    files = [
        {"path": "tests/test_sample.py", "content": "import hashlib\nhashlib.md5(b'x')\n"},
        {"path": "notes.bin", "content": "unrecognised"},
    ]
    res = codescan.scan_files(files, include_tests=True)
    assert res.files_submitted == 2
    assert res.files_scanned == 1
    assert res.findings[0]["context"] == "test"

    res_no_tests = codescan.scan_files(files, include_tests=False)
    assert res_no_tests.files_scanned == 0
    assert len(res_no_tests.skipped) == 2


@pytest.mark.asyncio
async def test_mcp_scan_code_parity_local_and_remote():
    payload = {
        "files": [
            {"path": "deploy/traefik.yml", "content": "tls:\n  options:\n    m2m:\n      minVersion: VersionTLS13\n      curvePreferences: [SecP384r1MLKEM1024]\n"},
            {"path": "app/hash.py", "content": "import hashlib\nhashlib.sha1(b'x')\n"},
        ],
        "profile": "S",
        "include_docs": True,
        "include_tests": False,
    }
    async with Client(create_posture()) as cp:
        r_local = await cp.call_tool("pqc_audit_codebase", payload)
    async with Client(create_remote()) as cr:
        r_remote = await cr.call_tool("pqc_audit_codebase", payload)

    for data in (r_local.data, r_remote.data):
        assert data["files_scanned"] == 2
        assert data["by_format"] == {"python": 1, "yaml": 1}
        rules = {f["rule"] for f in data["findings"]}
        assert {"weak-sha1", "pqc-hybrid"} <= rules
