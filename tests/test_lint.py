# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Config lint rules."""

import pytest

from pqc_posture_mcp.lint import lint_config


def rules(res):
    return {f["rule"] for f in res["findings"]}


def test_openssl_strict_pass():
    r = lint_config("openssl", "[system_default_sect]\nMinProtocol = TLSv1.3\nGroups = MLKEM1024:SecP384r1MLKEM1024\n")
    assert r["grade"] == "S" and r["verdict"] == "pass"


def test_openssl_classical_fallback_fails_strict():
    r = lint_config("openssl", "MinProtocol = TLSv1.3\nGroups = X25519MLKEM768:x25519\n")
    assert r["grade"] == "H768" and r["verdict"] == "fail"
    assert {"TLS-S-01", "TLS-S-03", "TLS-S-05"} <= rules(r)


def test_openssl_transition_profile_accepts_768():
    r = lint_config("openssl", "MinProtocol = TLSv1.3\nGroups = X25519MLKEM768\n", profile="T")
    assert r["verdict"] == "pass"


def test_traefik_h1024_ceiling_note():
    y = "tls:\n  options:\n    m2m:\n      minVersion: VersionTLS13\n      curvePreferences: [SecP384r1MLKEM1024]\n"
    r = lint_config("traefik", y)
    assert r["grade"] == "H1024" and "TRAEFIK-03" in rules(r)


def test_traefik_without_options():
    assert lint_config("traefik", "http: {}\n")["grade"] == "FAIL"


def test_postgres_default_groups():
    r = lint_config("postgres", "ssl = on\nssl_min_protocol_version = 'TLSv1.3'\n")
    assert r["grade"] == "C" and "PG-02" in rules(r)


def test_postgres_strict():
    r = lint_config("postgres", "ssl = on\nssl_groups = 'MLKEM1024:SecP384r1MLKEM1024'\nssl_min_protocol_version = 'TLSv1.3'\n")
    assert r["grade"] == "S" and r["verdict"] == "pass"


def test_sshd_classical_kex_flagged():
    r = lint_config("sshd", "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\nCiphers aes256-gcm@openssh.com\n")
    assert r["grade"] == "H768" and {"SSH-02", "SSH-04"} <= rules(r)


def test_sshd_classical_only_fails_profile_t():
    r = lint_config("sshd", "KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha256\n", profile="T")
    assert r["grade"] == "C" and "SSH-07" in rules(r) and r["verdict"] == "fail"


def test_sshd_hybrid_passes_profile_t_without_ssh07():
    r = lint_config("sshd", "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n", profile="T")
    assert r["grade"] == "H768" and "SSH-07" not in rules(r)


def test_swanctl_reference_form_is_s():
    cfg = """connections {
  core {
    version = 2
    fragmentation = yes
    proposals = aes256gcm16-prfsha384-ecp384-ke1_mlkem1024
    ppk_id = core-ppk
    ppk_required = yes
    children {
      net { esp_proposals = aes256gcm16-ecp384-ke1_mlkem1024 }
    }
  }
}"""
    r = lint_config("swanctl", cfg, role="site")
    assert r["grade"] == "S" and r["verdict"] == "pass", r["findings"]


def test_swanctl_classical_and_missing_ppk():
    r = lint_config("swanctl", "proposals = aes128-sha256-modp2048\n", role="site")
    assert r["grade"] == "C" and {"IPSEC-02", "IPSEC-06", "IPSEC-07"} <= rules(r)


def test_wireguard_psk():
    with_psk = "[Interface]\nPrivateKey = <redacted>\n[Peer]\nPublicKey = abc\nPresharedKey = <redacted>\nAllowedIPs = 192.0.2.2/32\n"
    no_psk = "[Interface]\nPrivateKey = <redacted>\n[Peer]\nPublicKey = abc\nAllowedIPs = 192.0.2.2/32\n"
    assert lint_config("wireguard", with_psk)["grade"] == "CPSK"
    r = lint_config("wireguard", no_psk)
    assert r["grade"] == "C" and "WG-01" in rules(r)


def test_secret_detected_and_not_echoed():
    key = "kHtPXy3+2s3d4f5g6h7j8k9l0zXcVbNmQwErTyUiOpA="
    r = lint_config("wireguard", f"[Interface]\nPrivateKey = {key}\n[Peer]\nPublicKey = abc\n")
    assert r["secrets_detected"] and r["findings"][0]["rule"] == "SECRET-00"
    assert key not in str(r)


@pytest.mark.parametrize("line", ["KexAlgorithms -diffie-hellman-group14-sha256",
                                  "KexAlgorithms +diffie-hellman-group14-sha256",
                                  "KexAlgorithms ^curve25519-sha256"])
def test_sshd_kex_modifiers_keep_default_pq(line):
    r = lint_config("sshd", line + "\n", profile="T", role="server")
    rules = {x["rule"] for x in r["findings"]}
    assert r["grade"] == "H768" and "SSH-07" not in rules and "SSH-01" in rules and r["verdict"] == "pass"


def test_sshd_kex_minus_removing_all_pq_fails_profile_t():
    r = lint_config("sshd", "KexAlgorithms -mlkem*,sntrup*\n", profile="T", role="server")
    assert r["grade"] == "C" and "SSH-07" in {x["rule"] for x in r["findings"]} and r["verdict"] == "fail"


def test_sshd_kex_minus_everything_is_flagged_not_graded():
    r = lint_config("sshd", "KexAlgorithms -*\n", profile="T", role="server")
    assert r["grade"] == "FAIL" and r["verdict"] == "fail"
    assert any(x["rule"] == "SSH-01" and x["severity"] == "high" and "empty" in x["message"] for x in r["findings"])


@pytest.mark.parametrize("line", ["KexAlgorithms ^curve*", "KexAlgorithms +diffie-hellman-group1*",
                                  "KexAlgorithms ^mlkem*", "KexAlgorithms +curve25519-sha256,ecdh-?ha2*"])
def test_sshd_kex_wildcard_with_plus_or_caret_is_invalid(line):
    # sshd only takes wildcards with '-'; with '+' or '^' it refuses the config and does not start.
    r = lint_config("sshd", line + "\n", profile="T", role="server")
    assert r["grade"] == "FAIL" and r["verdict"] == "fail"
    assert any(x["rule"] == "SSH-01" and x["severity"] == "high" and "wildcard" in x["message"] for x in r["findings"])
