# Copyright 2026 Tyrvant Technologies LLC / The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Comprehensive dispatch and remediation tests for the v2.0.0 unified tool surface."""

from __future__ import annotations

import pytest
from fastmcp import Client

from pqc_posture_mcp.remediate import SUPPORTED_KINDS, generate_fix
from pqc_posture_mcp.server import create_server
from pqc_posture_mcp.store import Store
from pqc_remote_mcp.server import create_server as create_remote_server


_SAMPLE_CONFIGS: dict[str, str] = {
    "openssl": "[system_default_sect]\nMinProtocol = TLSv1.2\nGroups = X25519:P-256\n",
    "nginx": "ssl_protocols TLSv1.2 TLSv1.3;\nssl_ciphers HIGH:!aNULL;\nssl_ecdh_curve X25519;\n",
    "traefik": "tls:\n  options:\n    default:\n      minVersion: VersionTLS12\n      curvePreferences:\n        - X25519\n",
    "postgres": "ssl = off\nssl_min_protocol_version = 'TLSv1.2'\nssl_groups = 'X25519'\n",
    "sshd": "KexAlgorithms curve25519-sha256\nCiphers aes128-ctr\n",
    "swanctl": "connections {\n  vpn {\n    proposals = aes128-sha256-modp2048\n  }\n}\n",
    "dockerfile": "FROM debian:bookworm-slim\nRUN apt-get update && apt-get install -y openssl\n",
    "terraform": 'resource "aws_lb_listener" "https" {\n  ssl_policy = "ELBSecurityPolicy-2016-08"\n}\n',
    "python": "import hashlib\nfrom cryptography.hazmat.primitives.asymmetric import rsa\nh = hashlib.md5(b'data').hexdigest()\n",
}


@pytest.mark.parametrize("kind", SUPPORTED_KINDS)
def test_remediate_all_supported_kinds(kind: str) -> None:
    res = generate_fix(kind=kind, text=_SAMPLE_CONFIGS[kind], profile="S")
    assert res["kind"] == kind
    assert res["profile"] == "S"
    assert isinstance(res["changes"], list)
    assert isinstance(res["unified_diff"], str)
    assert isinstance(res["verify_command"], str)


@pytest.mark.asyncio
async def test_v2_posture_and_remote_dispatch_matrix(tmp_path) -> None:
    flows = [
        {"src": "edge", "dst": "app", "pqc_grade": "H1024", "aal": "AAL3", "protocol": "TLS1.3"},
        {"src": "app", "dst": "db", "pqc_grade": "C", "aal": "AAL2", "protocol": "TLS1.2"},
    ]
    nodes = [
        {"id": "edge", "zone": "dmz"},
        {"id": "app", "zone": "app"},
        {"id": "db", "zone": "data"},
    ]
    rules = [
        {"id": "r1", "action": "allow", "src": "192.0.2.0/24", "dst": "198.51.100.0/24", "proto": "tcp", "dport": "443"},
        {"id": "r2", "action": "deny", "src": "0.0.0.0/0", "dst": "0.0.0.0/0", "proto": "any", "dport": "any"},
    ]
    assets = [
        {"id": "api-gw", "grade": "C", "effort_hours": 16.0, "shelf_life_years": 7.0, "criticality": "high", "algorithm": "RSA-2048"},
        {"id": "auth-svc", "grade": "H768", "effort_hours": 8.0, "shelf_life_years": 5.0, "criticality": "medium", "algorithm": "X25519MLKEM768"},
    ]
    observations = [
        {"grade": "H1024", "at": "2026-01-01T00:00:00Z"},
        {"grade": "H1024", "at": "2026-01-02T00:00:00Z"},
        {"grade": "C", "at": "2026-01-03T00:00:00Z"},
        {"grade": "C", "at": "2026-01-04T00:00:00Z"},
    ]
    keys = [
        {"key_id": "kms-1", "algorithm": "AES-256-GCM", "age_days": 30, "rotation_enabled": True, "hsm_backed": True},
        {"key_id": "kms-2", "algorithm": "RSA-2048", "age_days": 400, "rotation_enabled": False, "hsm_backed": False},
    ]

    for is_remote, srv in ((False, create_server(store=Store(tmp_path / "v2.db"))), (True, create_remote_server())):
        async with Client(srv) as c:
            # Zero-Trust verifier modes
            topo = (await c.call_tool("pqc_verify_zero_trust", {
                "mode": "topology", "flows": flows, "nodes": nodes,
                "untrusted_sources": ["edge"], "sensitive_targets": ["db"],
            })).data
            assert isinstance(topo, dict)

            seg = (await c.call_tool("pqc_verify_zero_trust", {
                "mode": "segmentation", "flows": flows, "nodes": nodes,
                "untrusted_sources": ["edge"], "sensitive_targets": ["db"],
            })).data
            assert isinstance(seg, dict)

            fw = (await c.call_tool("pqc_verify_zero_trust", {
                "mode": "firewall", "rules": rules,
            })).data
            assert isinstance(fw, dict)

            # Posture math modes
            if is_remote:
                for mode, extra in (
                    ("migration", {"assets": assets, "budget_hours": 40.0, "deadline_year": 2030}),
                    ("drift", {"observations": observations, "min_grade": "H768", "alpha": 0.01}),
                    ("diversity", {"assets": assets}),
                    ("compare", {"previous_grade": "H1024", "current_grade": "C"}),
                ):
                    res = (await c.call_tool("pqc_analyze_posture", {"mode": mode, **extra})).data
                    assert isinstance(res, dict)
            else:
                mig = (await c.call_tool("pqc_plan_migration", {
                    "assets": assets, "budget_hours": 40.0, "deadline_year": 2030,
                })).data
                assert isinstance(mig, dict)
                dr = (await c.call_tool("pqc_watch_drift", {
                    "observations": observations, "min_grade": "H768", "alpha": 0.01,
                })).data
                assert isinstance(dr, dict)
                hc = (await c.call_tool("pqc_check_health", {})).data
                assert isinstance(hc, dict)

            # Compliance checks
            for check, extra in (
                ("profile", {"profile": "S"}),
                ("facts_search", {"query": "ML-KEM-1024"}),
                ("facts_freshness", {"max_age_days": 365}),
                ("exceptions", {}),
                ("exceptions", {"query": "E-15"}),
                ("kms_agility", {"keys": keys, "max_age_days": 90}),
                ("cmvp", {"query": "#5586"}),
            ):
                res = (await c.call_tool("pqc_verify_compliance", {"check": check, **extra})).data
                assert isinstance(res, dict)

            # Remediation
            rem = (await c.call_tool("pqc_generate_remediation", {
                "kind": "nginx", "text": _SAMPLE_CONFIGS["nginx"], "profile": "S",
            })).data
            assert rem["kind"] == "nginx"
