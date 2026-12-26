# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Editing CBOM asset metadata in place (pqc_write_cbom action='update_asset')."""

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

from pqc_posture_mcp.server import create_server

FP = "AB:" * 63 + "AB"


@pytest.fixture
async def client(store):
    async with Client(create_server(store=store)) as c:
        yield c


async def _add(client, **kw):
    args = {"action": "add_asset", "name": "proxy01 leaf cert", "asset_type": "certificate",
            "location": "proxy01:443", "algorithms": ["ecdsa-p384"], "owner": "net team", **kw}
    return (await client.call_tool("pqc_write_cbom", args)).data


async def _update(client, **kw):
    return (await client.call_tool("pqc_write_cbom", {"action": "update_asset", **kw})).data


async def test_update_changes_only_given_fields_and_keeps_id(client, store):
    a = await _add(client, notes="old note", subject="CN=proxy01")
    b = await _update(client, asset_id=a["id"], owner="platform team", exception_id="E-10",
                      algorithms=["ML-DSA-87"], sha512_fingerprint=FP)
    assert b["id"] == a["id"] and b["created"] == a["created"]
    assert b["owner"] == "platform team" and b["exception_id"] == "E-10"
    assert b["notes"] == "old note" and b["subject"] == "CN=proxy01"
    assert b["location"] == a["location"] and b.get("grade") == a.get("grade")
    assert b["algorithms"] and not b.get("unknown_algorithms")
    assert store.get_asset(a["id"])["owner"] == "platform team"
    lst = (await client.call_tool("pqc_read_cbom", {"action": "list"})).data
    assert lst["count"] == 1


async def test_update_clear_and_rename(client):
    a = await _add(client, notes="temporary", exception_id="E-10", algorithms=["not-a-real-alg"])
    assert a["unknown_algorithms"]
    b = await _update(client, asset_id=a["id"], name="proxy01 cert", clear=["notes", "exception_id", "algorithms"])
    assert b["name"] == "proxy01 cert"
    for gone in ("notes", "exception_id", "algorithms", "unknown_algorithms"):
        assert gone not in b


async def test_update_rejects_bad_input(client):
    a = await _add(client)
    other = await _add(client, name="proxy01 other cert")
    with pytest.raises(ToolError, match="asset_id is required"):
        await _update(client, owner="x")
    with pytest.raises(ToolError, match="not found"):
        await _update(client, asset_id="00000000-0000-0000-0000-000000000000", owner="x")
    with pytest.raises(ToolError, match="unknown exception"):
        await _update(client, asset_id=a["id"], exception_id="E-99")
    with pytest.raises(ToolError, match="128 hex"):
        await _update(client, asset_id=a["id"], sha512_fingerprint="abcd")
    with pytest.raises(ToolError, match="nothing to update"):
        await _update(client, asset_id=a["id"])
    with pytest.raises(ToolError, match="both set and clear"):
        await _update(client, asset_id=a["id"], notes="n", clear=["notes"])
    with pytest.raises(ToolError, match="already has this name"):
        await _update(client, asset_id=other["id"], name="proxy01 leaf cert")


async def test_probe_row_keeps_measured_fields(client, store):
    probe = store.upsert_asset({"name": "edge-gw", "location": "192.0.2.50:443", "protocol": "tls",
                                "source": "probe", "grade": "H1024", "algorithms": ["X25519MLKEM768"]})
    b = await _update(client, asset_id=probe["id"], owner="edge team", notes="behind the WAF")
    assert b["grade"] == "H1024" and b["owner"] == "edge team" and b["source"] == "probe"
    with pytest.raises(ToolError, match="measured fields"):
        await _update(client, asset_id=probe["id"], algorithms=["ML-KEM-1024"])
    with pytest.raises(ToolError, match="measured fields"):
        await _update(client, asset_id=probe["id"], clear=["algorithms"])
    assert store.get_asset(probe["id"])["algorithms"] == ["X25519MLKEM768"]


def test_store_refuses_identity_fields_and_name_clear(store):
    a = store.upsert_asset({"name": "manual one", "location": "192.0.2.9:443", "source": "manual"})
    with pytest.raises(ValueError, match="not editable in place: grade, location"):
        store.update_asset(a["id"], {"grade": "S", "location": "192.0.2.10:443"})
    with pytest.raises(ValueError, match="name cannot be cleared"):
        store.update_asset(a["id"], {}, ["name"])
    assert store.update_asset("missing-id-000", {"owner": "x"}) is None


async def test_v2_update_sets_and_clears_cipher_suites(client):
    """Regression: the v2 tool must expose every field the v1 update handler edits."""
    a = await _add(client)
    b = await _update(client, asset_id=a["id"], cipher_suites=["TLS_AES_256_GCM_SHA384"])
    assert b["cipher_suites"] == ["TLS_AES_256_GCM_SHA384"]
    c = await _update(client, asset_id=a["id"], clear=["cipher_suites"])
    assert "cipher_suites" not in c


async def test_v2_clear_options_match_v1(client):
    """Regression: v2 clear choices and v1 clear choices stay the same list."""
    from typing import get_args

    from pqc_posture_mcp.server import CbomClearable

    tool = next(t for t in await client.list_tools() if t.name == "pqc_write_cbom")
    props = tool.input_schema["properties"]
    enum = next(s for s in props["clear"]["anyOf"] if s.get("type") == "array")["items"]["enum"]
    assert set(enum) == set(get_args(CbomClearable))
    assert "cipher_suites" in props


def test_store_rejects_set_and_clear_of_the_same_field(store):
    """Regression: the store refuses a field that is both set and cleared, like the v1 handler."""
    a = store.upsert_asset({"name": "manual two", "location": "192.0.2.11:443", "source": "manual", "notes": "orig"})
    with pytest.raises(ValueError, match="both set and clear: notes"):
        store.update_asset(a["id"], {"notes": "new"}, ["notes"])
    assert store.get_asset(a["id"])["notes"] == "orig"


async def test_v2_add_asset_stores_cipher_suites(client):
    a = await _add(client, cipher_suites=["TLS_AES_256_GCM_SHA384"])
    assert a["cipher_suites"] == ["TLS_AES_256_GCM_SHA384"]
