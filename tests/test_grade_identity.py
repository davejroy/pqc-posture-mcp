# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Regression: grades on existing fixtures are identical after review follow-ups.

Grading must stay unchanged (SSH on the full parsed KEX list, no 64-name cap).
Backslide detection is not exercised here.
"""

from pqc_posture_mcp.lint import lint_config
from pqc_posture_mcp.ssh_probe import _grade_from_names, grade_kex
from pqc_posture_mcp.untrusted import partition_alg_list

_SWANCTL_S = """connections {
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

LINT_FIXTURES = (
    ("openssl",
     "[system_default_sect]\nMinProtocol = TLSv1.3\nGroups = MLKEM1024:SecP384r1MLKEM1024\n",
     {}, "S"),
    ("openssl", "MinProtocol = TLSv1.3\nGroups = X25519MLKEM768:x25519\n", {}, "H768"),
    ("openssl", "MinProtocol = TLSv1.3\nGroups = X25519MLKEM768\n", {"profile": "T"}, "H768"),
    ("traefik",
     "tls:\n  options:\n    m2m:\n      minVersion: VersionTLS13\n"
     "      curvePreferences: [SecP384r1MLKEM1024]\n",
     {}, "H1024"),
    ("traefik", "http: {}\n", {}, "FAIL"),
    ("postgres", "ssl = on\nssl_min_protocol_version = 'TLSv1.3'\n", {}, "C"),
    ("postgres",
     "ssl = on\nssl_groups = 'MLKEM1024:SecP384r1MLKEM1024'\n"
     "ssl_min_protocol_version = 'TLSv1.3'\n",
     {}, "S"),
    ("sshd",
     "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n"
     "Ciphers aes256-gcm@openssh.com\n",
     {}, "H768"),
    ("swanctl", _SWANCTL_S, {"role": "site"}, "S"),
    ("swanctl", "proposals = aes128-sha256-modp2048\n", {"role": "site"}, "C"),
    ("wireguard",
     "[Interface]\nPrivateKey = <redacted>\n[Peer]\nPublicKey = abc\n"
     "PresharedKey = <redacted>\nAllowedIPs = 192.0.2.2/32\n",
     {}, "CPSK"),
    ("wireguard",
     "[Interface]\nPrivateKey = <redacted>\n[Peer]\nPublicKey = abc\n"
     "AllowedIPs = 192.0.2.2/32\n",
     {}, "C"),
)

# Without a completed key exchange an advertised PQ KEX is a claim, not a grade (UNVERIFIED, advertised_grade
# keeps the claim); a classical-only list is a verified upper bound (C). v2.0.2 behaviour change.
SSH_KEX_FIXTURES = (
    (["mlkem1024-sha384", "mlkem768x25519-sha256"], "UNVERIFIED", "S"),
    (["mlkem1024-sha384"], "UNVERIFIED", "S"),
    (["mlkem1024nistp384-sha384"], "UNVERIFIED", "H1024"),
    (["mlkem768x25519-sha256", "curve25519-sha256"], "UNVERIFIED", "H768"),
    (["sntrup761x25519-sha512@openssh.com", "curve25519-sha256"], "UNVERIFIED", "HX"),
    (["curve25519-sha256", "ecdh-sha2-nistp384"], "C", "C"),
)


def test_lint_grades_on_existing_fixtures_unchanged():
    for kind, text, kwargs, expected in LINT_FIXTURES:
        assert lint_config(kind, text, **kwargs)["grade"] == expected, (kind, expected)


def test_ssh_grades_on_existing_kex_lists_unchanged():
    for kex, grade, advertised in SSH_KEX_FIXTURES:
        got_grade, got_adv = _grade_from_names(kex, negotiated=None)
        assert (got_grade, got_adv) == (grade, advertised), kex
        gk, _pq = grade_kex(kex)
        assert gk == advertised, kex


def test_ssh_grade_uses_full_kex_list_not_a_64_cap():
    names = [f"junk{i}" for i in range(64)] + ["mlkem768x25519-sha256"]
    known, unknown = partition_alg_list(names, cap=None)
    assert len(unknown) == 64
    assert "mlkem768x25519-sha256" in known
    grade, advertised = _grade_from_names(known, negotiated=None)
    assert grade == "UNVERIFIED" and advertised == "H768"
    known_capped, unknown_capped = partition_alg_list(names, cap=64)
    assert "mlkem768x25519-sha256" not in known_capped + unknown_capped
