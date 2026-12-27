# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Posture server through the in-memory FastMCP client."""

import hashlib
import json

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

from pqc_posture_mcp import cbom
from pqc_posture_mcp.scope import ScopeError, load_scope, resolve_target
from pqc_posture_mcp.server import create_server
from pqc_mcp_common.governance import tool_surface


@pytest.fixture
async def client(store):
    async with Client(create_server(store=store)) as c:
        yield c


async def test_tool_inventory_and_annotations(client):
    tools = {t.name: t for t in await client.list_tools()}
    assert len(tools) == 15
    assert {"pqc_probe_network", "pqc_lint_configuration", "pqc_read_cbom",
            "pqc_write_cbom", "pqc_verify_compliance", "pqc_verify_zero_trust"} <= set(tools)
    assert tools["pqc_probe_network"].annotations.read_only_hint is True
    assert tools["pqc_probe_network"].annotations.open_world_hint is True
    assert tools["pqc_write_cbom"].annotations.read_only_hint is False
    assert "pqc_local_checks" not in tools


async def test_posture_tool_surface_hash_is_unchanged(store):
    surface = await tool_surface(create_server(store=store))
    assert surface["tool_count"] == 15
    assert surface["sha512"] == "4718463899fbfe3c42dd66a034db373df7b07f8bdc746376a4f9c173ce9c83b65bb63f0f81330dd1b697d3a5b544cb557b2bfd9f210daf6fe40287733860c3ee"


async def test_probe_tls_tool_and_history(client, tls_servers):
    r = await client.call_tool("pqc_probe_network", {"protocol": "tls", "host": "127.0.0.1", "port": tls_servers["S"],
                                                     "authorized_to_scan": True})
    assert r.data["grade"] == "S" and r.data["address"] == "127.0.0.1"
    h = await client.call_tool("pqc_read_cbom", {"action": "history"})
    assert h.data["items"][0]["grade"] == "S"


async def test_probe_many_mixed(client, tls_servers, fake_ssh, ssh_negotiated):
    ssh_port = fake_ssh(["mlkem768x25519-sha256"])
    targets = [{"host": "127.0.0.1", "port": p} for p in tls_servers.values()]
    targets += [{"host": "127.0.0.1", "port": ssh_port, "protocol": "ssh"}, {"host": "8.8.8.8", "port": 443}]
    r = await client.call_tool("pqc_probe_network", {"protocol": "many", "targets": targets, "timeout_s": 3, "authorized_to_scan": True})
    assert r.data["grades"] == {"S": 1, "H1024": 1, "H768": 2, "C": 1, "FAIL": 1}
    assert "outside the probe allowlist" in r.data["results"][-1]["errors"][0]


async def test_probe_refused_without_authorization(client):
    with pytest.raises(ToolError, match="authorized_to_scan"):
        await client.call_tool("pqc_probe_network", {"protocol": "tls", "host": "127.0.0.1", "port": 443})


async def test_public_target_refused(client):
    with pytest.raises(ToolError, match="allowlist"):
        await client.call_tool("pqc_probe_network", {"protocol": "tls", "host": "1.1.1.1", "port": 443, "authorized_to_scan": True})


async def test_probe_many_limit(client):
    with pytest.raises(ToolError, match="at most 32|too_long"):
        await client.call_tool("pqc_probe_network", {"protocol": "many", "targets": [{"host": "127.0.0.1"}] * 33, "authorized_to_scan": True})


def test_scope_rules(monkeypatch):
    with pytest.raises(ScopeError):
        resolve_target("https://192.0.2.1/")
    with pytest.raises(ScopeError, match="never probed"):
        resolve_target("169.254.169.254", load_scope("0.0.0.0/0"))
    assert resolve_target("8.8.8.8", load_scope("8.8.8.8/32"))[0] == "8.8.8.8"
    assert resolve_target("localhost")[0] in ("127.0.0.1", "::1")
    with pytest.raises(ScopeError):
        load_scope("not a host!")


async def test_lint_and_standards_tools(client):
    r = await client.call_tool("pqc_lint_configuration", {"kind": "openssl", "text": "MinProtocol = TLSv1.3\nGroups = MLKEM1024\n"})
    assert r.data["grade"] == "S"
    r = await client.call_tool("pqc_verify_compliance", {"check": "profile", "profile": "S"})
    assert any("SHA-512" in row["required"] for row in r.data["rows"])
    r = await client.call_tool("pqc_verify_compliance", {"check": "exceptions", "query": "E-04"})
    assert r.data["id"] == "E-04"
    r = await client.call_tool("pqc_verify_compliance", {"check": "facts_search", "query": "openssh mlkem"})
    assert r.data["count"] >= 1 and all("status" in f for f in r.data["facts"])


async def test_cbom_lifecycle_and_validation(client, tls_servers):
    rec = await client.call_tool("pqc_write_cbom", {"action": "record_probe", "host": "127.0.0.1", "port": tls_servers["H1024"],
                                                    "protocol": "tls", "exception_id": "E-09",
                                                    "authorized_to_scan": True})
    assert rec.data["asset"]["grade"] == "H1024"
    again = await client.call_tool("pqc_write_cbom", {"action": "record_probe", "host": "127.0.0.1", "port": tls_servers["H1024"],
                                                      "protocol": "tls", "authorized_to_scan": True})
    assert again.data["asset"]["id"] == rec.data["asset"]["id"]  # upsert, not duplicate
    await client.call_tool("pqc_write_cbom", {
        "action": "add_asset",
        "name": "proxy01 leaf cert", "asset_type": "certificate", "location": "proxy01:443",
        "algorithms": ["ecdsa-p384"], "subject": "CN=proxy01", "issuer": "CN=Example Intermediate",
        "not_after": "2027-01-15T00:00:00Z", "sha512_fingerprint": "AB:" * 63 + "AB", "exception_id": "E-10"})
    await client.call_tool("pqc_write_cbom", {
        "action": "add_asset",
        "name": "WG PSK laptop", "asset_type": "related-crypto-material", "material_type": "secret-key",
        "size_bits": 256, "storage": "secrets manager", "exception_id": "E-01"})
    lst = await client.call_tool("pqc_read_cbom", {"action": "list"})
    assert lst.data["count"] == 3
    exp = await client.call_tool("pqc_read_cbom", {"action": "export"})
    assert exp.data["valid"] is True, exp.data["validation"]
    bom = exp.data["bom"]
    assert exp.data["sha512"] == hashlib.sha512(cbom.canonical_json(bom).encode()).hexdigest()
    oids = {c["cryptoProperties"].get("oid") for c in bom["components"]}
    assert "1.2.840.10045.4.3.3" in oids  # ECDSA with SHA-384
    cert = next(c for c in bom["components"] if c["cryptoProperties"]["assetType"] == "certificate")
    assert cert["hashes"][0]["alg"] == "SHA-512" and len(cert["hashes"][0]["content"]) == 128
    res = await client.read_resource("pqc://cbom.json")
    assert json.loads(res[0].text)["specVersion"] == "1.6"
    rm = await client.call_tool("pqc_write_cbom", {"action": "remove_asset", "asset_id": rec.data["asset"]["id"]})
    assert rm.data["removed"] == rec.data["asset"]["id"]


async def test_cbom_rejects_bad_fingerprint_and_exception(client):
    with pytest.raises(ToolError, match="128 hex"):
        await client.call_tool("pqc_write_cbom", {"action": "add_asset", "name": "x cert", "asset_type": "certificate", "sha512_fingerprint": "abcd"})
    with pytest.raises(ToolError, match="unknown exception"):
        await client.call_tool("pqc_write_cbom", {"action": "add_asset", "name": "xx asset", "asset_type": "protocol", "exception_id": "E-99"})


async def test_resources_and_prompts(client):
    uris = {str(r.uri) for r in await client.list_resources()}
    assert {"pqc://facts", "pqc://exceptions", "pqc://watchlist", "pqc://grades", "pqc://cbom.json"} <= uris
    s = await client.read_resource("pqc://standard/S")
    assert json.loads(s[0].text)["profile"] == "S"
    p = await client.get_prompt("pqc_assess_endpoint", {"host": "192.0.2.5", "port": "443"})
    assert "never ask for keys" in p.messages[0].content.text


def test_profile_overrides(tmp_path):
    import copy

    from pqc_posture_mcp import standards
    saved_std, saved_exc = copy.deepcopy(standards.PROFILE_STANDARD), copy.deepcopy(standards.EXCEPTIONS)
    f = tmp_path / "profile.yaml"
    f.write_text("standard:\n  T:\n    - {function: tls, required: 'TLS 1.3 + X25519MLKEM768'}\n"
                 "exceptions:\n  - {id: ACME-001, exception: legacy VPN, control: isolated VLAN, trigger: replacement}\n")
    try:
        assert standards.load_overrides(str(f)) == str(f)
        assert standards.PROFILE_STANDARD["T"] == [{"function": "tls", "required": "TLS 1.3 + X25519MLKEM768", "exception": "none"}]
        assert standards.PROFILE_STANDARD["S"] == saved_std["S"]  # untouched
        assert [e["id"] for e in standards.EXCEPTIONS] == ["ACME-001"]
        bad = tmp_path / "bad.yaml"
        bad.write_text("exceptions:\n  - {id: X-1}\n")
        with pytest.raises(ValueError):
            standards.load_overrides(str(bad))
    finally:
        standards.PROFILE_STANDARD.clear()
        standards.PROFILE_STANDARD.update(saved_std)
        standards.EXCEPTIONS[:] = saved_exc


async def test_grade_legend_in_probe_many(fake_ssh, store, ssh_negotiated):
    from pqc_posture_mcp import standards
    for g in standards.GRADE_MEANING:
        row = standards.GRADE_LEGEND[g]
        assert row["plain"] and row["action"] and row["level"]
    assert list(standards.GRADE_LEGEND) == list(standards.GRADE_MEANING)
    port = fake_ssh(["sntrup761x25519-sha512"])
    port2 = fake_ssh(["curve25519-sha256"])
    from fastmcp import Client

    from pqc_posture_mcp.server import create_server
    async with Client(create_server(store=store)) as c:
        r = await c.call_tool("pqc_probe_network", {"protocol": "many", "authorized_to_scan": True, "targets": [
            {"host": "127.0.0.1", "port": port, "protocol": "ssh"},
            {"host": "127.0.0.1", "port": port2, "protocol": "ssh"}]})
        d = r.data
        assert {x["grade"] for x in d["legend"]} == {"HX", "C"}
        assert all(x.get("plain") for x in d["results"])
        assert "harvest now" in d["legend_markdown"] and "| **HX** |" in d["legend_markdown"]
        res = await c.read_resource("pqc://grades")
        assert "legend_markdown" in res[0].text
