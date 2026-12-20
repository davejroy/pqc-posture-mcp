# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Regression tests for the 2026-10-19 audit findings."""

import ipaddress
import time

import pytest

from pqc_mcp_common.secrets import contains_secret
from pqc_posture_mcp.scope import ScopeError, load_scope, resolve_target


@pytest.mark.parametrize("payload", ["\n" * 100_000, "secret\n" * 14_000, "token" + " \n" * 40_000])
def test_secret_scan_is_linear_on_blank_lines(payload):
    start = time.perf_counter()
    contains_secret(payload)
    assert time.perf_counter() - start < 1.0  # was minutes before the fix


@pytest.mark.parametrize("text", ["password = hunter2hunter2", "  token: abcdefgh12345", "api_key=abcdefgh1234"])
def test_secret_scan_still_detects(text):
    assert contains_secret(text)


@pytest.mark.parametrize("text", ["secret=<redacted>", "api_key=${API_KEY}", "token: ***",
                                  "secret = pass:insta # can be used for both client and server side",
                                  "secret = $insta::secret # pass:insta", "password = env:DB_PASSWORD",
                                  "secret = file:/run/secrets/cmp_secret", "passwd = stdin",
                                  "secret = pass:insta\r\n", "passwd = stdin\r\n", "password = env:DB_PASSWORD  # from vault",
                                  "secret = file:~/secrets/cmp.key\r\n", "[insta]\r\nsecret = pass:insta\r\nrecipient = x\r\n"])
def test_secret_scan_ignores_placeholders(text):
    assert not contains_secret(text)


@pytest.mark.parametrize("text", ["secret = pass:Sup3rLongRealPassphrase", "password = hunter2hunter2",
                                  "password = $ecretPassw0rd", "token: file:AbCdEf123456",
                                  "password = stdin-Hunter2Hunter2", "secret = $a::RealLongSecret!x",
                                  "token = env:abc/RealLongSecret", "secret = fd:3Hunter2Hunter2",
                                  "secret = pass:abc\\#defghijk", "secret = pass:abc\\ defghijk"])
def test_secret_scan_still_flags_literal_values(text):
    assert contains_secret(text)


def test_stock_openssl_cnf_cmp_demo_is_not_a_secret():
    from pqc_posture_mcp.lint import lint_config
    text = "[insta]\nsecret = pass:insta # demo\n\n[pbm]\nsecret = $insta::secret # pass:insta\n"
    r = lint_config("openssl", text, profile="T", role="server")
    assert not r["secrets_detected"]


def test_ipv6_loopback_is_still_allowed():
    addr, _ = resolve_target("::1", load_scope(""))
    assert addr == "::1"


@pytest.mark.parametrize("addr", ["100.100.100.200", "fd00:ec2::254", "169.254.169.254", "fe80::1"])
def test_metadata_addresses_are_always_denied(addr):
    scope = load_scope("")
    ip = ipaddress.ip_address(addr)
    assert any(ip in n for n in scope.denied)
    with pytest.raises(ScopeError):
        resolve_target(addr, scope)


def test_denied_even_when_operator_allowlists_the_range():
    scope = load_scope("100.64.0.0/10,fc00::/7")
    for addr in ("100.100.100.200", "fd00:ec2::254"):
        with pytest.raises(ScopeError):
            resolve_target(addr, scope)
    # a neighbour in the same range stays allowed
    assert resolve_target("100.100.100.201", scope)[0] == "100.100.100.201"


@pytest.mark.parametrize("value", [r"C:\new\temp", r"\1", r"\g<0>", r"web\01"])
def test_template_placeholder_values_are_literal(value):
    from pqc_skills_mcp import templates as T
    from pqc_skills_mcp.content import Library

    tpl = T.load_templates(Library())["build_card"]
    first_line = T.render(tpl, {"component": value}).splitlines()[0]
    assert first_line == f"# Build card: {value}  (date, owner)"
