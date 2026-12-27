# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Branch and error-path tests for the tools_gap tool bodies, called directly with fakes (no network)."""

from __future__ import annotations

import datetime as dt
import json
import socket
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastmcp.exceptions import ToolError

from pqc_posture_mcp import certs, cmvp, ike_probe, standards, tls_versions, tools_gap
from pqc_mcp_common.zt_pqc import PILLARS
from pqc_posture_mcp.scope import UNREACHABLE
from pqc_posture_mcp.tls_probe import ProbeError

PRIVATE_PEM = "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIBsecretbody\n-----END " + "RSA PRIVATE KEY-----\n"


class _Registrar:
    """Stands in for FastMCP: keeps each decorated tool function and its decorator arguments."""

    def __init__(self) -> None:
        self.tools: dict[str, object] = {}
        self.meta: dict[str, dict] = {}

    def tool(self, **kwargs):
        def deco(fn):
            self.tools[fn.__name__] = fn
            self.meta[fn.__name__] = kwargs
            return fn
        return deco


class _FakeStore:
    def __init__(self, assets: list[dict] | None = None) -> None:
        self.assets = assets or []
        self.calls = 0

    def list_assets(self) -> list[dict]:
        self.calls += 1
        return list(self.assets)


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch):
    for name in ("PQC_DEBUG_PROBE_ERRORS", "PQC_ALLOWED_TARGETS", "PQC_DEFAULT_ALLOWED",
                 "PQC_CODE_SCAN_ROOTS", "PQC_ENABLE_CMVP_LOOKUP"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("PQC_ALLOWED_PORTS", "*")
    return monkeypatch


@pytest.fixture
def tools(env):
    reg = _Registrar()
    store = _FakeStore()
    tools_gap.register(reg, store)
    return reg.tools, store, reg


def test_register_exposes_every_gap_tool_read_only(tools):
    fns, _store, reg = tools
    assert set(fns) == {
        "pqc_inspect_certs", "pqc_probe_tls_versions", "pqc_scan_code", "pqc_cmvp_lookup",
        "pqc_probe_ike", "pqc_check_kms_agility", "pqc_facts_freshness", "pqc_zt_touchpoints",
        "pqc_evidence_pack", "pqc_cnsa_score", "pqc_ingest_sbom", "pqc_generate_fix",
    }
    for name, meta in reg.meta.items():
        assert meta["annotations"]["readOnlyHint"] is True, name
        assert meta["annotations"]["destructiveHint"] is False, name
    assert reg.meta["pqc_probe_ike"]["annotations"]["openWorldHint"] is True
    assert reg.meta["pqc_scan_code"]["annotations"]["openWorldHint"] is False


def test_is_ip_helper():
    assert tools_gap._is_ip("127.0.0.1") is True
    assert tools_gap._is_ip("[::1]") is True
    assert tools_gap._is_ip("localhost") is False
    assert tools_gap._is_ip("example.internal") is False


# ---------------------------------------------------------------- pqc_inspect_certs
def _self_signed_pem() -> str:
    key = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "gap-test")])
    start = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(start).not_valid_after(start + dt.timedelta(days=3650))
            .sign(key, hashes.SHA384()))
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def test_inspect_certs_offline_pem_is_classical_with_integrity(tools, env):
    fns, _store, _reg = tools

    def no_network(*args, **kwargs):
        raise AssertionError("pem mode must not touch the network")

    env.setattr(certs, "inspect_endpoint", no_network)
    out = fns["pqc_inspect_certs"](pem=_self_signed_pem())
    assert out["count"] == 1
    assert out["verdict"]["grade"] == "CLASSICAL"
    assert out["integrity"]["alg"] == "SHA-512" and len(out["integrity"]["sha512"]) == 128
    assert "host" not in out


def _fake_endpoint(calls: list[tuple]):
    def fake(addr, port, sni, timeout):
        calls.append((addr, port, sni, timeout))
        return {"source": "tls", "count": 0, "certificates": [], "verdict": {"grade": "CLASSICAL"}}
    return fake


def test_inspect_certs_live_ip_has_no_sni(tools, env):
    fns, _store, _reg = tools
    calls: list[tuple] = []
    env.setattr(certs, "inspect_endpoint", _fake_endpoint(calls))
    out = fns["pqc_inspect_certs"](host="127.0.0.1", port=8443, authorized_to_scan=True, timeout=2.0)
    assert calls == [("127.0.0.1", 8443, None, 2.0)]
    assert out["host"] == "127.0.0.1" and out["port"] == 8443 and out["address"] == "127.0.0.1"
    assert out["verdict"] == {"grade": "CLASSICAL"}
    assert out["integrity"]["alg"] == "SHA-512" and len(out["integrity"]["sha512"]) == 128


def test_inspect_certs_live_hostname_uses_host_as_sni(tools, env):
    fns, _store, _reg = tools

    def fake_getaddrinfo(name, port, *args, **kwargs):
        assert name == "localhost"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))]

    env.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    calls: list[tuple] = []
    env.setattr(certs, "inspect_endpoint", _fake_endpoint(calls))
    out = fns["pqc_inspect_certs"](host="localhost", authorized_to_scan=True)
    assert calls == [("127.0.0.1", 443, "localhost", 5.0)]
    assert out["host"] == "localhost" and out["address"] == "127.0.0.1"

    calls.clear()
    fns["pqc_inspect_certs"](host="localhost", sni="svc.example", authorized_to_scan=True)
    assert calls[0][2] == "svc.example"


def test_inspect_certs_live_errors_are_collapsed(tools, env):
    fns, _store, _reg = tools

    def boom(addr, port, sni, timeout):
        raise certs.CertError("TLS handshake failed: ConnectionRefusedError: connection refused")

    env.setattr(certs, "inspect_endpoint", boom)
    with pytest.raises(ToolError) as exc:
        fns["pqc_inspect_certs"](host="127.0.0.1", authorized_to_scan=True)
    assert str(exc.value) == UNREACHABLE
    with pytest.raises(ToolError, match="authorized_to_scan must be true"):
        fns["pqc_inspect_certs"](host="127.0.0.1")
    with pytest.raises(ToolError, match="exactly one of host or pem"):
        fns["pqc_inspect_certs"](host="127.0.0.1", pem="x", authorized_to_scan=True)
    with pytest.raises(ToolError, match="outside the probe allowlist"):
        fns["pqc_inspect_certs"](host="8.8.8.8", authorized_to_scan=True)


# ---------------------------------------------------------------- pqc_probe_tls_versions
def test_probe_tls_versions_probe_error_is_tool_error(tools, env):
    fns, _store, _reg = tools

    def boom(*args, **kwargs):
        raise ProbeError("connect failed: timed out")

    env.setattr(tls_versions, "probe_versions", boom)
    with pytest.raises(ToolError) as exc:
        fns["pqc_probe_tls_versions"](host="127.0.0.1", authorized_to_scan=True)
    assert str(exc.value) == UNREACHABLE


def test_probe_tls_versions_maps_arguments_and_errors(tools, env):
    fns, _store, _reg = tools
    seen: dict = {}

    def fake(addr, port, **kwargs):
        seen.update(addr=addr, port=port, **kwargs)
        return tls_versions.TlsVersionResult(versions={"TLS1.2": True, "TLS1.3": True}, verdict="PASS",
                                             errors=["TLS1.0: connection reset by peer", "odd banner"])

    env.setattr(tls_versions, "probe_versions", fake)
    out = fns["pqc_probe_tls_versions"](host="127.0.0.1", port=5432, starttls="postgres", audience="general",
                                        enumerate_suites=False, authorized_to_scan=True, timeout=1.0)
    assert seen == {"addr": "127.0.0.1", "port": 5432, "sni": None, "starttls": "postgres", "timeout": 1.0,
                    "audience": "general", "enumerate_suites": False}
    assert out["errors"] == [UNREACHABLE, "odd banner"]
    assert out["fact_ids"] == ["nist-sp800-52r2", "eo14306", "omb-m2615"]
    assert out["verdict"] == "PASS" and "integrity" in out

    fns["pqc_probe_tls_versions"](host="127.0.0.1", authorized_to_scan=True)
    assert seen["starttls"] is None and seen["port"] == 443


# ---------------------------------------------------------------- pqc_scan_code
def test_scan_code_directory_gate_and_success(tools, env, tmp_path: Path):
    fns, _store, _reg = tools
    with pytest.raises(ToolError, match="directory scanning is off"):
        fns["pqc_scan_code"](directory=str(tmp_path))
    with pytest.raises(ToolError, match="exactly one of files or directory"):
        fns["pqc_scan_code"]()

    (tmp_path / "app.py").write_text("import hashlib\nhashlib.md5(b'x')\n", encoding="utf-8")
    env.setenv("PQC_CODE_SCAN_ROOTS", str(tmp_path))
    out = fns["pqc_scan_code"](directory=str(tmp_path))
    assert out["files_scanned"] == 1
    assert out["findings"]
    assert out["fact_ids"] == ["omb-m2615", "cnsa2-algorithms", "nist-sp800-52r2"]
    assert "secret_warning" not in out


def test_scan_code_secret_warning_without_echo(tools):
    fns, _store, _reg = tools
    out = fns["pqc_scan_code"](files=[{"path": "keys.py", "content": "x = 1\n" + PRIVATE_PEM}])
    assert out["secret_warning"].startswith("Private key or hardcoded secret material")
    assert "Their contents were not echoed" in out["secret_warning"]
    assert "MIIBsecretbody" not in json.dumps(out)


# ---------------------------------------------------------------- pqc_cmvp_lookup
def test_cmvp_live_lookup_disabled_is_tool_error(tools):
    fns, _store, _reg = tools
    cert = next(n for n in range(99999, 1, -1) if n not in cmvp.REGISTER)
    with pytest.raises(ToolError, match="live lookup is off"):
        fns["pqc_cmvp_lookup"](certificate=cert, live=True)
    offline = fns["pqc_cmvp_lookup"](certificate=cert, needed=["ML-KEM"])
    assert offline["source"] == "none" and offline["verdict"] == "UNKNOWN"
    assert offline["needed"] == ["ML-KEM"] and offline["missing"] == ["ML-KEM"]


# ---------------------------------------------------------------- pqc_probe_ike
def test_probe_ike_success_shapes_result(tools, env):
    fns, _store, _reg = tools
    seen: dict = {}

    def fake(addr, port, *, timeout):
        seen.update(addr=addr, port=port, timeout=timeout)
        return ike_probe.IkeProbeResult(port=port, grade="H1024", mlkem_accepted=["ML-KEM-1024"],
                                        errors=["no IKE answer from peer", "malformed SA"])

    env.setattr(ike_probe, "probe_ike", fake)
    out = fns["pqc_probe_ike"](host="127.0.0.1", port=4500, timeout=1.5, authorized_to_scan=True)
    assert seen == {"addr": "127.0.0.1", "port": 4500, "timeout": 1.5}
    assert out["grade"] == "H1024" and out["mlkem_accepted"] == ["ML-KEM-1024"]
    assert out["errors"] == [UNREACHABLE, "malformed SA"]
    assert out["host"] == "127.0.0.1" and out["address"] == "127.0.0.1" and out["protocol"] == "ipsec"
    assert out["plain"] == standards.GRADE_LEGEND["H1024"]["plain"]
    assert out["fact_ids"] == ["ikev2-mlkem", "strongswan-6", "omb-m2615"]
    assert out["measurement_scope"] == "ike_sa_init_offer_selection"
    assert out["peer_authenticated"] is False and out["ike_intermediate_completed"] is False
    assert out["child_sa_negotiated"] is False and out["tunnel_established"] is False
    assert out["integrity"]["alg"] == "SHA-512"


def test_probe_ike_unknown_grade_has_empty_plain(tools, env):
    fns, _store, _reg = tools
    env.setattr(ike_probe, "probe_ike", lambda addr, port, *, timeout: ike_probe.IkeProbeResult(port=port, grade="ZZZ"))
    out = fns["pqc_probe_ike"](host="127.0.0.1", authorized_to_scan=True)
    assert out["plain"] == "" and out["errors"] == []


def test_ike_result_preserves_legacy_positional_constructor_order():
    result = ike_probe.IkeProbeResult(500, "H768", ["ML-KEM-768"])
    assert result.grade == "H768" and result.mlkem_accepted == ["ML-KEM-768"]
    assert result.measurement_scope == "ike_sa_init_offer_selection"
    assert result.peer_authenticated is False


@pytest.mark.parametrize("err", [ike_probe.IkeProbeError("bad cookie from responder"), OSError("network is down")])
def test_probe_ike_failures_become_tool_errors(tools, env, err):
    fns, _store, _reg = tools

    def boom(addr, port, *, timeout):
        raise err

    env.setattr(ike_probe, "probe_ike", boom)
    with pytest.raises(ToolError) as exc:
        fns["pqc_probe_ike"](host="127.0.0.1", authorized_to_scan=True)
    expected = UNREACHABLE if isinstance(err, OSError) else "bad cookie from responder"
    assert str(exc.value) == f"IKE probe failed: {expected}"


def test_probe_ike_requires_authorization(tools):
    fns, _store, _reg = tools
    with pytest.raises(ToolError, match="authorized_to_scan must be true"):
        fns["pqc_probe_ike"](host="127.0.0.1")


# ---------------------------------------------------------------- facts and zero trust
def test_facts_freshness_threshold_is_passed_through(tools):
    fns, _store, _reg = tools
    out = fns["pqc_facts_freshness"](max_age_days=3650)
    assert out["max_age_days"] == 3650 and out["total"] == len(standards.FACTS)
    assert out == standards.facts_freshness(max_age_days=3650)


def test_zt_touchpoints_all_and_by_pillar(tools):
    fns, _store, _reg = tools
    every = fns["pqc_zt_touchpoints"]()["touchpoints"]
    assert {t["pillar"] for t in every} <= set(PILLARS) and every
    pillar = every[0]["pillar"]
    some = fns["pqc_zt_touchpoints"](pillar=pillar)["touchpoints"]
    assert some and all(t["pillar"] == pillar for t in some)
    assert len(some) <= len(every)


# ---------------------------------------------------------------- KMS, evidence, SBOM, fix
def test_kms_agility_errors_become_tool_errors(tools):
    fns, _store, _reg = tools
    with pytest.raises(ToolError, match="non-empty list"):
        fns["pqc_check_kms_agility"](keys=[])
    with pytest.raises(ToolError, match="looks like key material"):
        fns["pqc_check_kms_agility"](keys=[{"id": "k1", "key_spec": "RSA_2048", "private_key": PRIVATE_PEM}])


def test_evidence_pack_unknown_zero_trust_id_is_tool_error(tools):
    fns, store, _reg = tools
    with pytest.raises(ToolError, match="unknown ids"):
        fns["pqc_evidence_pack"](zt_statuses={"ZTPQ-NOT-REAL": "met"})
    assert store.calls == 1


def test_ingest_sbom_invalid_json_is_tool_error(tools):
    fns, _store, _reg = tools
    with pytest.raises(ToolError, match="Invalid SBOM JSON"):
        fns["pqc_ingest_sbom"](sbom_json="{not json")
    with pytest.raises(ToolError, match="Unrecognized SBOM format"):
        fns["pqc_ingest_sbom"](sbom_json='{"hello": "world"}')


def test_generate_fix_refuses_secrets(tools):
    fns, _store, _reg = tools
    with pytest.raises(ToolError, match="Secret or private key material detected"):
        fns["pqc_generate_fix"](kind="nginx", text="ssl_protocols TLSv1.2;\n" + PRIVATE_PEM)
    with pytest.raises(ToolError, match="Unknown kind"):
        fns["pqc_generate_fix"](kind="apache", text="SSLProtocol all")


# ---------------------------------------------------------------- pqc_cnsa_score exports
@pytest.fixture
def findings(tools):
    fns, _store, _reg = tools
    scan = fns["pqc_scan_code"](files=[{"path": "app.py", "content": "import hashlib\nhashlib.md5(b'x')\n"}])
    assert scan["findings"]
    return scan["findings"]


def test_cnsa_score_none_export_has_no_artifacts(tools, findings):
    fns, store, _reg = tools
    out = fns["pqc_cnsa_score"](findings=findings, files_scanned=1)
    assert store.calls == 1
    for key in ("sarif", "oscal_export", "html", "badge_svg"):
        assert key not in out
    assert isinstance(out["score"], int) and out["grade"]

    skipped = fns["pqc_cnsa_score"](findings=findings, files_scanned=1, include_stored_cbom=False)
    assert store.calls == 1
    assert skipped["score"] == out["score"]


def test_cnsa_score_sarif_export(tools, findings):
    fns, _store, _reg = tools
    out = fns["pqc_cnsa_score"](findings=findings, files_scanned=1, export_format="sarif")
    sarif = out["sarif"]
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) >= 1
    empty = fns["pqc_cnsa_score"](export_format="sarif")
    assert empty["sarif"]["runs"][0]["results"] == []


def test_cnsa_score_oscal_export(tools, findings):
    fns, _store, _reg = tools
    out = fns["pqc_cnsa_score"](findings=findings, files_scanned=1, export_format="oscal", system_name="lab-a")
    oscal = out["oscal_export"]
    assert set(oscal) == {"oscal", "sha512"} and len(oscal["sha512"]) == 128
    assert "lab-a" in json.dumps(oscal["oscal"])


def test_cnsa_score_html_export(tools, findings):
    fns, _store, _reg = tools
    out = fns["pqc_cnsa_score"](findings=findings, files_scanned=1, export_format="html", system_name="lab-b")
    assert isinstance(out["html"], str) and "<html" in out["html"].lower()
    assert "lab-b" in out["html"]


def test_cnsa_score_badge_export(tools, findings):
    fns, _store, _reg = tools
    out = fns["pqc_cnsa_score"](findings=findings, files_scanned=1, export_format="badge")
    assert out["badge_svg"].lstrip().startswith("<svg")
