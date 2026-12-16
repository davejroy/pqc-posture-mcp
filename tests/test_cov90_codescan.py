# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Targeted unit tests for codescan_ast, codescan_structured, and codescan_docs (90%+ coverage)."""

from __future__ import annotations

import datetime
import json

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from pqc_posture_mcp import codescan, codescan_ast, codescan_structured


def _make_pem_cert(bits: int = 2048) -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test.example.com")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subj)
        .issuer_name(subj)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def test_codescan_ast_comprehensive_branches():
    src = '''
import oqs
import pqcrypto.kem.ml_kem_512
import kyber_py
import random, ssl, hmac, hashlib, jwt, requests
from cryptography.hazmat.primitives.asymmetric import rsa, ec, x25519, ed25519, dh, padding
from cryptography.hazmat.primitives.ciphers import algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from Crypto.Cipher import AES

class CryptoDemo:
    def run(self):
        token_key = random.randbytes(16)
        tls_group: str = "ML-KEM-512"
        cipher_alg = "rsa-2048"
        jwt_alg = "RS256"
        hybrid_group = "X25519MLKEM768"
        cnsa_group = "SecP384r1MLKEM1024"
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_1
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.verify_mode = ssl.CERT_NONE
            ctx.set_ciphers("RC4-SHA:DES-CBC3-SHA")
            ctx.set_groups("X25519MLKEM768")
            ctx.set_groups("P-256:X25519")
            _m1 = AES.MODE_ECB
            _m2 = AES.MODE_CBC
            padding.OAEP(mgf=None, algorithm=hashes.SHA256(), label=None)
            padding.PKCS1v15()
            ec.generate_private_key(ec.SECP192R1())
            x25519.X25519PrivateKey.generate()
            ed25519.Ed25519PrivateKey.generate()
            dh.generate_parameters(generator=2, key_size=2048)
            hmac.new(b"k", b"m", "sha1")
            algorithms.TripleDES(b"0" * 16)
            algorithms.ARC4(b"0" * 16)
            algorithms.Blowfish(b"0" * 16)
            algorithms.AES(b"0123456789abcdef")
            PBKDF2HMAC(algorithm=hashes.SHA1(), length=32, salt=b"s", iterations=1000)
            requests.get("https://api.example.com", verify=False)
            jwt.encode({"sub": "1"}, "supersecret", algorithm="HS256")
            jwt.encode({"sub": "1"}, b"k", algorithm="ML-DSA-87")
            hkdf(mlkem_ss + x25519_ss)
            oqs.KeyEncapsulation("ML-KEM-1024")
        except Exception:
            with open("x") as _f:
                hashlib.md5(b"x", usedforsecurity=False)
        finally:
            hashlib.new("sha1", b"x")
'''
    findings, secrets_found, suppressed = codescan_ast.scan_python_ast("demo.py", src, profile="S")
    rules = {f["rule"] for f in findings}
    assert "pqc-liboqs" in rules
    assert "pqc-mlkem-512-gap" in rules
    assert "pqc-legacy-names" in rules
    assert "py-weak-prng" in rules
    assert "weak-ecb" in rules
    assert "weak-cbc" in rules
    assert "weak-pkcs1v15" in rules
    assert "py-ec-weak-curve" in rules
    assert "py-x25519" in rules
    assert "py-ed25519" in rules
    assert "py-dh" in rules
    assert "weak-des" in rules
    assert "weak-rc4" in rules
    assert "weak-blowfish" in rules
    assert "cnsa-aes128" in rules
    assert "weak-kdf-hash" in rules
    assert "weak-kdf-iterations" in rules
    assert "py-tls-legacy" in rules
    assert "py-tls-12-floor" in rules
    assert "py-tls-noverify" in rules
    assert "py-tls-classical-groups" in rules
    assert "pqc-x25519-fips-caveat" in rules
    assert "jwt-hs-hardcoded" in rules
    assert "pqc-mldsa" in rules
    assert "pqc-naive-combiner" in rules
    assert suppressed == 0
    assert isinstance(secrets_found, list)


def test_codescan_structured_terraform_service_env_and_pem():
    # Terraform
    tf = """
resource "aws_db" "x" {
  storage_encrypted = false
  ssl_policy = "ELBSecurityPolicy-2016-08"
  minimum_protocol_version = "ELBSecurityPolicy-TLS-1-2-2017-01"
  customer_master_key_spec = "RSA_2048"
  key_spec = "ML_DSA_87"
  algorithm = "RSA"
  rsa_bits = 1024
  api_key = "not_a_real_secret_value_12345"
  dynamic_val = var.something
  placeholder_val = "CHANGEME"
}
"""
    f_tf, s_tf, _ = codescan_structured.scan_hcl("main.tf", tf)
    tf_rules = {f["rule"] for f in f_tf}
    assert {"iac-unencrypted-storage", "tf-tls-legacy", "tf-tls-12-floor", "tf-kms-classical", "pqc-mldsa", "tf-tls-private-key", "tf-rsa-weak-size"} <= tf_rules
    assert len(s_tf) >= 1

    # Service config (Nginx/OpenSSL/SSH) with inline suppression
    cfg = """
ssl_protocols TLSv1.1;
ssl_protocols TLSv1.2;
ssl_ciphers RC4-SHA:DES-CBC3-SHA;
ssl_ecdh_curve MLKEM512:SecP384r1MLKEM1024:X25519MLKEM768;
ssl_ecdh_curve secp256r1; # pqc-scan: ignore[cfg-classical-groups]
ssl_ecdh_curve secp384r1;
"""
    f_cfg, _, sup = codescan_structured.scan_service_config("nginx.conf", cfg, "nginx")
    cfg_rules = {f["rule"] for f in f_cfg}
    assert {"cfg-tls-legacy", "cfg-tls-12-floor", "cfg-weak-cipher", "pqc-mlkem-512-gap", "pqc-hybrid", "cfg-classical-groups"} <= cfg_rules
    assert sup >= 1

    # Dotenv
    env_txt = """
NODE_TLS_REJECT_UNAUTHORIZED=0
TLS_MIN_VERSION=TLSv1.0
JWT_ALG=none
AUTH_JWT_ALG=RS256
CIPHER_NAME=RC4
APP_SECRET=superlongsecretvalue99999 # inline
PLACEHOLDER_KEY=<YOUR_API_KEY>
"""
    f_env, s_env, _ = codescan_structured.scan_env(".env", env_txt)
    env_rules = {f["rule"] for f in f_env}
    assert {"cfg-tls-noverify", "cfg-tls-legacy", "jwt-alg", "cfg-weak-cipher"} <= env_rules
    assert len(s_env) >= 1

    # PEM certs (weak RSA-1024, plus empty/invalid)
    pem_weak = _make_pem_cert(bits=1024)
    f_pem, _, _ = codescan_structured.scan_pem("weak.pem", pem_weak)
    pem_rules = {f["rule"] for f in f_pem}
    assert {"pem-rsa-weak-size", "pem-classical-cert"} <= pem_rules
    assert codescan_structured.scan_pem("empty.pem", "not a cert")[0] == []
    assert codescan_structured.scan_pem("bad.pem", "-----BEGIN CERTIFICATE-----\nBAD\n-----END CERTIFICATE-----")[0] == []


def test_codescan_structured_extract_dependencies_all_ecosystems():
    pyproj = """
[project]
dependencies = ["cryptography>=44.0", "httpx"]
[project.optional-dependencies]
dev = ["pytest>=8"]
[dependency-groups]
lint = ["ruff"]
[tool.poetry.dependencies]
python = "^3.12"
paramiko = "^3.4"
[tool.poetry.group.test.dependencies]
hypothesis = "^6.0"
"""
    deps = codescan_structured.extract_dependencies("pyproject.toml", pyproj)
    assert {"cryptography", "httpx", "pytest", "ruff", "paramiko", "hypothesis"} <= set(deps)
    assert codescan_structured.extract_dependencies("pyproject.toml", "[bad toml") == []

    cargo = '[dependencies]\nring = "0.17"\n[dev-dependencies]\nproptest = "1"\n'
    assert set(codescan_structured.extract_dependencies("Cargo.toml", cargo)) == {"ring", "proptest"}
    assert codescan_structured.extract_dependencies("Cargo.toml", "[bad") == []

    pkg = json.dumps({"dependencies": {"jsonwebtoken": "^9"}, "devDependencies": {"vitest": "^2"}})
    assert set(codescan_structured.extract_dependencies("package.json", pkg)) == {"jsonwebtoken", "vitest"}
    assert codescan_structured.extract_dependencies("package.json", "{bad") == []

    comp = json.dumps({"require": {"phpseclib/phpseclib": "^3"}, "require-dev": {"phpunit/phpunit": "^11"}})
    assert "phpseclib/phpseclib" in codescan_structured.extract_dependencies("composer.json", comp)

    gomod = "module example.com/app\nrequire golang.org/x/crypto v0.31.0\n"
    assert codescan_structured.extract_dependencies("go.mod", gomod) == ["golang.org/x/crypto"]

    pom = "<dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId></dependency>"
    assert codescan_structured.extract_dependencies("pom.xml", pom) == ["org.bouncycastle:bcprov-jdk18on"]

    gradle = 'implementation("org.bouncycastle:bcprov-jdk18on:1.78")'
    assert codescan_structured.extract_dependencies("build.gradle.kts", gradle) == ["org.bouncycastle:bcprov-jdk18on"]

    csproj = '<PackageReference Include="BouncyCastle.Cryptography" Version="2.4.0" />'
    assert codescan_structured.extract_dependencies("App.csproj", csproj) == ["BouncyCastle.Cryptography"]

    gemfile = "gem 'openssl'\ngem \"jwt\"\n"
    assert set(codescan_structured.extract_dependencies("Gemfile", gemfile)) == {"openssl", "jwt"}

    pipfile = '[packages]\ncryptography = "*"\n[dev-packages]\npytest = "*"\n'
    assert set(codescan_structured.extract_dependencies("Pipfile", pipfile)) == {"cryptography", "pytest"}
    assert codescan_structured.extract_dependencies("Pipfile", "[bad") == []

    reqs = "# comment\n-r base.txt\ncryptography[ssh]==44.0.0\n"
    assert codescan_structured.extract_dependencies("requirements.txt", reqs) == ["cryptography"]


def test_codescan_structured_yaml_json_toml_dockerfile():
    yml = """
tls:
  minVersion: VersionTLS11
  cipherSuites:
    - TLS_RSA_WITH_3DES_EDE_CBC_SHA
  curvePreferences:
    - CurveP256
  jwt_alg: RS256
  api_secret: superlongsecretvalue99999
"""
    f_y, s_y, _ = codescan_structured.scan_yaml("traefik.yml", yml)
    assert len(f_y) >= 2
    assert isinstance(s_y, list)
    assert codescan_structured.scan_yaml("bad.yml", ": [invalid")[0] == []

    js = json.dumps({"tls": {"minVersion": "TLSv1.0", "jwt_alg": "none", "cipher": "RC4"}})
    f_j, _, _ = codescan_structured.scan_json("config.json", js)
    assert len(f_j) >= 1
    assert codescan_structured.scan_json("bad.json", "{invalid")[0] == []

    tm = '[tls]\nmin_version = "TLSv1.2"\ncipher = "DES-CBC3-SHA"\n'
    f_t, _, _ = codescan_structured.scan_toml("config.toml", tm)
    assert len(f_t) >= 1
    assert codescan_structured.scan_toml("bad.toml", "[invalid")[0] == []

    df = """
FROM ubuntu:20.04
ENV NODE_TLS_REJECT_UNAUTHORIZED=0
RUN curl -k https://mirror.example/a.tgz && openssl genrsa 1024
"""
    f_d, _, _ = codescan_structured.scan_dockerfile("Dockerfile", df)
    assert len(f_d) >= 2


def test_codescan_docs_markdown_and_ipynb():
    md = """
# Security Guide
```python
import hashlib
hashlib.md5(b"demo")
```
```nginx
ssl_protocols TLSv1.1;
```
```terraform
resource "aws_db" "d" {
  storage_encrypted = false
}
```
"""
    nb = json.dumps({
        "cells": [
            {"cell_type": "markdown", "source": ["```python\nimport hashlib\nhashlib.sha1(b'x')\n```"]},
            {"cell_type": "code", "source": ["import hashlib\n", "hashlib.md5(b'y')\n"]},
        ]
    })
    res = codescan.scan_files([
        {"path": "GUIDE.md", "content": md},
        {"path": "demo.ipynb", "content": nb},
        {"path": "broken.ipynb", "content": "{not json"},
    ], include_docs=True)
    assert len(res.findings) >= 3
