# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Behaviour and running time of the simplified patterns in the fix generator and the Codex config editor.

Two kinds of test: the output the patterns must keep producing, and a long input for each one.
Timing tests are named ``is_linear`` so the coverage run in ci.yml skips them.
"""

import time

import pytest

from pqc_posture_mcp.remediate import generate_fix
from pqc_setup import cli

BUDGET_S = 1.0  # each case takes milliseconds; the margin is for slow CI runners


def _seconds(fn, *args):
    start = time.perf_counter()
    fn(*args)
    return time.perf_counter() - start


# ------------------------------------------------------------------------------- nginx `listen`

ADDED = "ssl_protocols TLSv1.3;"


@pytest.mark.parametrize("before,after", [
    # plain directive, indentation carried over
    ("server {\n    listen 443 ssl;\n}\n", "server {\n    listen 443 ssl;\n    @\n}\n"),
    ("server {\n\tlisten 443 quic reuseport;\n}\n", "server {\n\tlisten 443 quic reuseport;\n\t@\n}\n"),
    # one-line block: the indent is the line's, the insert goes after the listen statement
    ("  server { listen 443 ssl; root /x; }\n", "  server { listen 443 ssl;\n  @ root /x; }\n"),
    ("server {listen 443 ssl;}\n", "server {listen 443 ssl;\n@}\n"),
    # first TLS listen wins over a later line, non-TLS listens are passed over
    ("listen 80;\nlisten 443 ssl;\nlisten 444 ssl;\n", "listen 80;\nlisten 443 ssl;\n@\nlisten 444 ssl;\n"),
    ("server { listen 80; listen 443 ssl; }\n", "server { listen 80; listen 443 ssl;\n@ }\n"),
    # two on one line: a statement after `;` or `{` is preferred over the one that starts the line
    ("listen 443 ssl; listen 444 ssl;\n", "listen 443 ssl; listen 444 ssl;\n@\n"),
    ("a; listen 443 ssl; listen 444 ssl;\n", "a; listen 443 ssl;\n@ listen 444 ssl;\n"),
    # case-insensitive, whole words only
    ("LISTEN 443 SSL;\n", "LISTEN 443 SSL;\n@\n"),
    ("listen 443 sslx;\nlisten 444 ssl;\n", "listen 443 sslx;\nlisten 444 ssl;\n@\n"),
    # not a listen directive: other words, comments, no terminator, terminator on the next line
    ("xlisten 443 ssl;\nhttp {\n}\n", "xlisten 443 ssl;\nhttp {\n    @\n}\n"),
    ("# listen 443 ssl;\nhttp {\n}\n", "# listen 443 ssl;\nhttp {\n    @\n}\n"),
    ("listen 443 ssl\n;\nhttp {\n}\n", "listen 443 ssl\n;\nhttp {\n    @\n}\n"),
    ("listen 80; # ssl;\nhttp {\n}\n", "listen 80; # ssl;\nhttp {\n    @\n}\n"),
    ("listen 443 ssl;\r\nroot /x;\r\n", "listen 443 ssl;\n@\r\nroot /x;\r\n"),
])
def test_nginx_insert_point_is_unchanged(before, after):
    # ssl_conf_command is present already, so ssl_protocols is the only insertion.
    groups = "ssl_conf_command Groups MLKEM1024:SecP384r1MLKEM1024;\n"
    assert generate_fix("nginx", before + groups)["patched_text"] == after.replace("@", ADDED) + groups


@pytest.mark.parametrize("before,after", [
    ("ssl_protocols TLSv1.2 TLSv1.3;", "@"),
    ("\t SSL_Protocols\tTLSv1.2; # old", "\t @ # old"),
    ("server { ssl_protocols TLSv1.2; }", "server { @ }"),
    ("a b;ssl_protocols TLSv1.2;", "a b;@"),
    ("ssl_protocols  ;", "@"),
    ("a b; ssl_protocols TLSv1; c d; ssl_protocols TLSv1.1;", "a b; @ c d; @"),
    ("ssl_protocols TLSv1;ssl_protocols TLSv1.1;", "@ssl_protocols TLSv1.1;"),
    ("ssl_protocols TLSv1.2;\nssl_protocols TLSv1.1;", "@\n@"),
    ("ssl_protocols TLSv1.2;\r\nroot /x;\r", "@\r\nroot /x;\r"),
])
def test_nginx_directive_replacement_is_unchanged(before, after):
    groups = "\nssl_conf_command Groups MLKEM1024:SecP384r1MLKEM1024;\n"
    assert generate_fix("nginx", before + groups)["patched_text"] == after.replace("@", ADDED) + groups


@pytest.mark.parametrize("line", [
    "ssl_protocols ;", "ssl_protocols TLSv1.2", "xssl_protocols TLSv1.2;", "# ssl_protocols TLSv1.2;", "ssl_protocolsx a;",
])
def test_nginx_lines_that_are_not_the_directive_are_left_alone(line):
    patched = generate_fix("nginx", line + "\nlisten 443 ssl;\n")["patched_text"]
    assert patched.startswith(line + "\n") and patched.count(ADDED) == 1


def test_nginx_groups_directive_replacement_is_unchanged():
    text = f"{ADDED}\n  ssl_ecdh_curve X25519;\n  ssl_conf_command  \tGroups X25519;\n  ssl_conf_command Options KTLS;\n"
    new = "ssl_conf_command Groups MLKEM1024:SecP384r1MLKEM1024;"
    assert generate_fix("nginx", text)["patched_text"] == f"{ADDED}\n  {new}\n  {new}\n  ssl_conf_command Options KTLS;\n"


@pytest.mark.parametrize("unit", ["{listen ssl ", "{listen ", "listen ssl ", "{listen\t \t", "; listen 80", "{ ",
                                  "ssl_protocols" + " " * 98_000, "{ssl_protocols x", "{ssl_protocols ;",
                                  "{ssl_ecdh_curve ", "{ssl_conf_command "])
def test_nginx_fix_is_linear(unit):
    text = (unit * (99_000 // len(unit) + 1))[:99_000]
    assert _seconds(generate_fix, "nginx", text) < BUDGET_S


# ----------------------------------------------------------------------------------- Dockerfile

@pytest.mark.parametrize("before,image_line", [
    ("FROM ubuntu:22.04\n", "FROM ubuntu:26.04"),
    ("FROM --platform=linux/amd64 ubuntu:22.04 AS build\n", "FROM --platform=linux/amd64 ubuntu:26.04 AS build"),
    ("  from \t debian:12-slim   as  b  \n", "  FROM debian:13-slim   as  b  "),
    ("FROM ubuntu:22.04", "FROM ubuntu:26.04"),
    ("FROM ubuntu:22.04\r\n", "FROM ubuntu:26.04\r"),
])
def test_dockerfile_from_rewrite_is_unchanged(before, image_line):
    assert generate_fix("dockerfile", before)["patched_text"].split("\n")[1] == image_line


def test_dockerfile_from_trailing_text_is_still_validated():
    result = generate_fix("dockerfile", "FROM ubuntu:22.04 AS build # note\n")
    assert len(result["validation"]["errors"]) == 2


@pytest.mark.parametrize("assignment,flagged", [
    ("NODE_TLS_REJECT_UNAUTHORIZED=0", True),
    ("NODE_TLS_REJECT_UNAUTHORIZED = '0'", True),
    ('NODE_TLS_REJECT_UNAUTHORIZED="0"', True),
    ("NODE_TLS_REJECT_UNAUTHORIZED 0", True),
    ("NODE_TLS_REJECT_UNAUTHORIZED0", True),
    ("node_tls_reject_unauthorized \\t=\\t0".replace("\\t", "\t"), True),
    ("NODE_TLS_REJECT_UNAUTHORIZED=1", False),
    ("NODE_TLS_REJECT_UNAUTHORIZED==0", False),
    ("NODE_TLS_REJECT_UNAUTHORIZED = ' 0'", False),
])
def test_node_tls_leftover_hazard_is_unchanged(assignment, flagged):
    hazards = generate_fix("dockerfile", f"FROM scratch\nRUN export {assignment} && npm ci\n")["hazards"]
    assert any("multi-variable ENV or RUN line" in h for h in hazards) is flagged


@pytest.mark.parametrize("text", [
    "NODE_TLS_REJECT_UNAUTHORIZED" + " " * 90_000 + "1",
    "NODE_TLS_REJECT_UNAUTHORIZED" + "\n" * 90_000 + "1",
    "FROM" + " --a" * 24_000,
    "FROM --a" + " " * 90_000,
    "FROM " + "a" * 90_000,
    "FROM" + " " * 90_000,
    "RUN " + "curl " * 19_000,
    "RUN curl" + " " * 90_000 + "x",
    "RUN curl" + " -kx" * 22_000,
    "RUN " + "curl -k " * 12_000,
])
def test_dockerfile_fix_is_linear(text):
    assert _seconds(generate_fix, "dockerfile", text) < BUDGET_S


@pytest.mark.parametrize("before,after", [
    ("curl -k https://a", "curl@ https://a"),
    ("curl \t --insecure https://a", "curl@ https://a"),
    ("curl -fsSL  -k https://a -o b", "curl -fsSL@ https://a -o b"),
    ("curl -k a && curl --insecure b", "curl@ a && curl@ b"),
    ("curl -k a --insecure", "curl@ a --insecure"),
    ("curl a; curl b -k", "curl a; curl b@"),
    ("/usr/bin/curl -k a", "/usr/bin/curl@ a"),
    ("wget -k a && curl -k b", "wget -k a && curl@ b"),
    ("curl a\\\n -k", "curl a\\\n -k"),
    ("curl -kL a", "curl -kL a"),
    ("curl --insecurely a", "curl --insecurely a"),
    ("curl a-k", "curl a-k"),
    ("mycurl -k a", "mycurl -k a"),
    ("curlx -k a", "curlx -k a"),
    ("CURL -k a", "CURL -k a"),
])
def test_curl_flag_replacement_is_unchanged(before, after):
    result = generate_fix("dockerfile", f"FROM scratch\nRUN {before}\n")
    assert result["patched_text"] == "FROM scratch\nRUN " + after.replace("@", " --tlsv1.3") + "\n"
    assert any("curl" in c for c in result["changes"]) is (before != after)


# --------------------------------------------------------------------- Codex config.toml headers

MANAGED = '[mcp_servers."pqc-all"]'


@pytest.mark.parametrize("header", [
    MANAGED,
    '  [ mcp_servers . "pqc-all" ]  # ours',
    "\t[mcp_servers.'pqc-all']#ours",
    "[mcp_servers.pqc-all]\t",
    '[mcp_servers."pqc-all".env]',
])
def test_codex_managed_header_variants_are_still_removed(header):
    text = f'model = "x"\n{header}\ncommand = "old"\n[other]\na = 1\n'
    assert cli._strip_codex_managed_sections(text) == ('model = "x"\n[other]\na = 1\n', ["pqc-all"])


@pytest.mark.parametrize("line,ends_block", [
    ("[other]", True),
    ("[[profiles]]", True),
    (" [[ profiles ]] # note", True),
    ("[ ]", True),
    ("[]", False),
    ("[a", False),
    ("[[a]", False),
    ("[a]]", False),
    ("[a] b", False),
    ("[[[a]]]", False),
    ("[a[0]]", False),
    ('args = ["-m"]', False),
])
def test_codex_block_ends_at_the_same_lines(line, ends_block):
    kept, removed = cli._strip_codex_managed_sections(f"{MANAGED}\n{line}\n")
    assert removed == ["pqc-all"]
    assert kept == (f"{line}\n" if ends_block else "")


@pytest.mark.parametrize("line", [
    "[" + " " * 100_000,
    "[" + " " * 100_000 + "a",
    "[a" + " " * 100_000 + "b",
    "[a]" + " " * 100_000 + "b",
    "[" + "a " * 50_000,
])
def test_codex_header_scan_is_linear(line):
    assert _seconds(cli._strip_codex_managed_sections, line) < BUDGET_S
