# SIEM & Telemetry Pipeline Integration (Cribl / Splunk / Sentinel / Elastic)

`pqc-posture-mcp` emits one canonical JSON object per tool invocation to `stderr` (logger `pqc_mcp.audit`) and optionally appends to `MCP_AUDIT_FILE` (mode `0600`).

## Audit Record Schema (NIST SP 800-53 AU-2 / AU-3 / AU-9 / AU-12)

```json
{
  "seq": 42,
  "ts": "2026-12-11T18:30:00Z",
  "event": "tool_call",
  "tool": "pqc_probe_tls",
  "caller": "ai-gateway",
  "arg_keys": ["authorized_to_scan", "host", "port"],
  "args_sha512": "<128-hex-chars>",
  "outcome": "ok",
  "ms": 148,
  "prev_sha512": "<128-hex-chars>",
  "entry_sha512": "<128-hex-chars>"
}
```

### Field Mapping

| Field | Cribl / OCSF | Splunk CIM | Microsoft Sentinel | Purpose |
|---|---|---|---|---|
| `ts` | `time` | `_time` | `TimeGenerated` | UTC ISO-8601 timestamp (SC-45) |
| `caller` | `actor.user.uid` | `user` | `ActorId` | Non-person identity `client_id` (M-19-17) |
| `tool` | `api.operation` | `action` | `OperationName` | Invoked MCP tool |
| `outcome` | `status` | `status` | `ResultType` | `ok` or `error` |
| `args_sha512` | `metadata.correlation_uid` | `signature_id` | `CorrelationId` | Secret-free canonical argument hash |
| `guard` | `enrichments` | `tag` | `ExtendedProperties` | OutputGuard redaction / prompt-injection counters |
| `seq` / `prev_sha512` / `entry_sha512` | `metadata.extensions` | `hash_chain` | `IntegrityChain` | Tamper-evident audit chain (`AU-9`) |

## Chain Integrity Verification

```bash
python -c "from pqc_mcp_common.audit import verify_audit_chain; print(verify_audit_chain('/data/audit.jsonl'))"
```
