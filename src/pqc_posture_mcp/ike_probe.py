# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Read-only IKEv2 probe: which ML-KEM additional key exchange will an IPsec gateway accept?

It sends IKE_SA_INIT requests only (RFC 7296) and reads the answer. It never sends IKE_AUTH, so
no tunnel and no credentials are involved; the gateway drops the half-open state on its own timer.

ML-KEM in IKEv2 rides as an RFC 9370 additional key exchange (ADDKE1, transform type 6) next to
a classical group. Transform IDs 35/36/37 (ML-KEM-512/768/1024) come from IANA, assigned for
draft-ietf-ipsecme-ikev2-mlkem, which is still an Internet-Draft. The ML-KEM exchange itself
happens later, in IKE_INTERMEDIATE (RFC 9242); this probe sees the negotiated choice, not the
exchange.

Rounds: ML-KEM-1024, then 768, then 512, each offered alone as mandatory ADDKE1, then a classical
round to tell "no PQC" from "no answer". COOKIE and INVALID_KE_PAYLOAD answers are followed once.
"""

from __future__ import annotations

import os
import socket
import struct
from dataclasses import dataclass, field

from pqc_posture_mcp.untrusted import sanitize_text

# IANA IKEv2 registries
EXCH_IKE_SA_INIT = 34
PL_NONE, PL_SA, PL_KE, PL_NONCE, PL_NOTIFY, PL_VID = 0, 33, 34, 40, 41, 43
T_ENCR, T_PRF, T_INTEG, T_KE, T_ADDKE1 = 1, 2, 3, 4, 6
ENCR_AES_CBC, ENCR_AES_GCM_16 = 12, 20
PRF_SHA2_256, PRF_SHA2_384, PRF_SHA2_512 = 5, 6, 7
AUTH_SHA2_256_128, AUTH_SHA2_384_192, AUTH_SHA2_512_256 = 12, 13, 14
ATTR_KEY_LENGTH = 0x800E
N_NO_PROPOSAL_CHOSEN, N_INVALID_KE_PAYLOAD, N_COOKIE = 14, 17, 16390
N_FRAGMENTATION_SUPPORTED, N_USE_PPK, N_INTERMEDIATE_SUPPORTED = 16430, 16435, 16438
MLKEM = {37: "ML-KEM-1024", 36: "ML-KEM-768", 35: "ML-KEM-512"}
GROUPS = {20: "ECP-384", 19: "ECP-256", 21: "ECP-521", 31: "Curve25519", 14: "MODP-2048",
          15: "MODP-3072", 16: "MODP-4096", 2: "MODP-1024"}
OFFER_GROUPS = (20, 19, 31)
ENCR_NAMES = {ENCR_AES_GCM_16: "AES-GCM-16", ENCR_AES_CBC: "AES-CBC"}
PRF_NAMES = {PRF_SHA2_256: "PRF-HMAC-SHA2-256", PRF_SHA2_384: "PRF-HMAC-SHA2-384", PRF_SHA2_512: "PRF-HMAC-SHA2-512"}
NOTIFY_NAMES = {N_NO_PROPOSAL_CHOSEN: "NO_PROPOSAL_CHOSEN", N_INVALID_KE_PAYLOAD: "INVALID_KE_PAYLOAD",
                N_COOKIE: "COOKIE", N_FRAGMENTATION_SUPPORTED: "IKEV2_FRAGMENTATION_SUPPORTED",
                N_USE_PPK: "USE_PPK", N_INTERMEDIATE_SUPPORTED: "INTERMEDIATE_EXCHANGE_SUPPORTED",
                16388: "NAT_DETECTION_SOURCE_IP", 16389: "NAT_DETECTION_DESTINATION_IP",
                16404: "MULTIPLE_AUTH_SUPPORTED", 16431: "SIGNATURE_HASH_ALGORITHMS",
                16441: "IKEV2_USE_PPK_INT" , 24: "AUTHENTICATION_FAILED", 7: "INVALID_SYNTAX"}
NON_ESP_MARKER = b"\x00\x00\x00\x00"
MAX_SEND = 12


class IkeProbeError(Exception):
    pass


# ------------------------------------------------------------------ build
def _payload(next_pl: int, body: bytes) -> bytes:
    return struct.pack("!BBH", next_pl, 0, 4 + len(body)) + body


def _transform(last: bool, ttype: int, tid: int, keylen: int | None = None) -> bytes:
    attrs = struct.pack("!HH", ATTR_KEY_LENGTH, keylen) if keylen else b""
    return struct.pack("!BBHBBH", 0 if last else 3, 0, 8 + len(attrs), ttype, 0, tid) + attrs


def _proposal(num: int, last: bool, transforms: list[tuple[int, int, int | None]]) -> bytes:
    body = b"".join(_transform(i == len(transforms) - 1, *t) for i, t in enumerate(transforms))
    return struct.pack("!BBHBBBB", 0 if last else 2, 0, 8 + len(body), num, 1, 0, len(transforms)) + body


def build_sa(addke: int | None, groups: tuple[int, ...] = OFFER_GROUPS) -> bytes:
    """Two proposals: AES-GCM-256 (AEAD) and AES-CBC-256 with HMAC-SHA2. Same KE and ADDKE in both."""
    ke: list[tuple[int, int, int | None]] = [(T_KE, g, None) for g in groups]
    add: list[tuple[int, int, int | None]] = [(T_ADDKE1, addke, None)] if addke else []
    prf: list[tuple[int, int, int | None]] = [
        (T_PRF, PRF_SHA2_384, None), (T_PRF, PRF_SHA2_256, None), (T_PRF, PRF_SHA2_512, None),
    ]
    p1: list[tuple[int, int, int | None]] = [(T_ENCR, ENCR_AES_GCM_16, 256)] + prf + ke + add
    p2: list[tuple[int, int, int | None]] = ([(T_ENCR, ENCR_AES_CBC, 256)] + prf
          + [(T_INTEG, AUTH_SHA2_384_192, None), (T_INTEG, AUTH_SHA2_256_128, None), (T_INTEG, AUTH_SHA2_512_256, None)]
          + ke + add)
    return _proposal(1, False, p1) + _proposal(2, True, p2)


def ke_public(group: int) -> bytes:
    """A fresh public value for the group. The private half is thrown away: no exchange is completed."""
    from cryptography.hazmat.primitives.asymmetric import ec, x25519
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    if group == 31:
        return x25519.X25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    curve, size = {20: (ec.SECP384R1(), 48), 19: (ec.SECP256R1(), 32), 21: (ec.SECP521R1(), 66)}.get(group, (None, 0))
    if curve is None:
        raise IkeProbeError(f"group {group} not supported by the probe")
    nums = ec.generate_private_key(curve).public_key().public_numbers()
    return nums.x.to_bytes(size, "big") + nums.y.to_bytes(size, "big")


def build_init(spi_i: bytes, addke: int | None, group: int = 20, cookie: bytes | None = None,
               nonce: bytes | None = None, groups: tuple[int, ...] = OFFER_GROUPS) -> bytes:
    nonce = nonce or os.urandom(32)
    parts: list[tuple[int, bytes]] = []
    if cookie is not None:
        parts.append((PL_NOTIFY, struct.pack("!BBH", 0, 0, N_COOKIE) + cookie))
    parts.append((PL_SA, build_sa(addke, groups)))
    parts.append((PL_KE, struct.pack("!HH", group, 0) + ke_public(group)))
    parts.append((PL_NONCE, nonce))
    parts.append((PL_NOTIFY, struct.pack("!BBH", 0, 0, N_FRAGMENTATION_SUPPORTED)))
    if addke:
        parts.append((PL_NOTIFY, struct.pack("!BBH", 0, 0, N_INTERMEDIATE_SUPPORTED)))
    body = b""
    for i, (_, data) in enumerate(parts):
        nxt = parts[i + 1][0] if i + 1 < len(parts) else PL_NONE
        body += _payload(nxt, data)
    header = spi_i + b"\x00" * 8 + struct.pack("!BBBBII", parts[0][0], 0x20, EXCH_IKE_SA_INIT, 0x08, 0, 28 + len(body))
    return header + body


# ------------------------------------------------------------------ parse
@dataclass
class IkeReply:
    spi_r: bytes = b""
    is_response: bool = False
    chosen: dict[int, list[tuple[int, int | None]]] = field(default_factory=dict)  # transform type -> [(id, keylen)]
    ke_group: int | None = None
    has_nonce: bool = False
    notifies: list[tuple[int, bytes]] = field(default_factory=list)
    vendor_ids: list[str] = field(default_factory=list)


MAX_TRANSFORMS = 64
MAX_ATTRS = 16


def _parse_sa(data: bytes) -> dict[int, list[tuple[int, int | None]]]:
    """First proposal of an SA payload. Every length is bounds-checked: malformed -> IkeProbeError."""
    out: dict[int, list[tuple[int, int | None]]] = {}
    if len(data) < 8:
        raise IkeProbeError("malformed SA payload (short proposal)")
    _, _, plen, _, _, spi_size, ntrans = struct.unpack("!BBHBBBB", data[:8])
    if plen < 8 or plen > len(data):
        raise IkeProbeError("malformed SA payload (proposal length)")
    if ntrans > MAX_TRANSFORMS:
        raise IkeProbeError("malformed SA payload (too many transforms)")
    pos = 8 + spi_size
    end = plen
    for _ in range(ntrans):
        if pos + 8 > end:
            raise IkeProbeError("malformed SA payload (truncated transform)")
        _, _, tlen, ttype, _, tid = struct.unpack("!BBHBBH", data[pos:pos + 8])
        if tlen < 8 or pos + tlen > end:
            raise IkeProbeError("malformed SA payload (transform length)")
        keylen = None
        apos = pos + 8
        for _attr in range(MAX_ATTRS):
            if apos + 4 > pos + tlen:
                break
            atype, aval = struct.unpack("!HH", data[apos:apos + 4])
            if atype == ATTR_KEY_LENGTH:
                keylen = aval
            step = 4 if atype & 0x8000 else 4 + aval
            if apos + step > pos + tlen:
                raise IkeProbeError("malformed SA payload (attribute length)")
            apos += step
        out.setdefault(ttype, []).append((tid, keylen))
        pos += tlen
    return out


def parse_reply(data: bytes, spi_i: bytes) -> IkeReply:
    """Parse an IKE_SA_INIT reply. Any structural problem raises IkeProbeError (never struct.error)."""
    try:
        return _parse_reply(data, spi_i)
    except (struct.error, IndexError, ValueError) as exc:
        raise IkeProbeError(f"malformed IKE reply ({type(exc).__name__})") from None


def _parse_reply(data: bytes, spi_i: bytes) -> IkeReply:
    if len(data) < 28:
        raise IkeProbeError("short IKE reply")
    if data[:8] != spi_i:
        raise IkeProbeError("reply SPI does not match the request")
    first, ver, exch, flags, _, length = struct.unpack("!BBBBII", data[16:28])
    if ver >> 4 != 2:
        raise IkeProbeError(f"not IKEv2 (version byte 0x{ver:02x})")
    if exch != EXCH_IKE_SA_INIT:
        raise IkeProbeError(f"unexpected exchange type {exch}")
    rep = IkeReply(spi_r=data[8:16], is_response=bool(flags & 0x20))
    pos, nxt = 28, first
    end = min(length, len(data))
    while nxt != PL_NONE and pos + 4 <= end:
        nn, _, plen = struct.unpack("!BBH", data[pos:pos + 4])
        if plen < 4 or pos + plen > end:
            raise IkeProbeError("malformed payload length")
        body = data[pos + 4:pos + plen]
        if nxt == PL_SA:
            rep.chosen = _parse_sa(body)
        elif nxt == PL_KE and len(body) >= 2:
            rep.ke_group = struct.unpack("!H", body[:2])[0]
        elif nxt == PL_NONCE:
            rep.has_nonce = 16 <= len(body) <= 256
        elif nxt == PL_NOTIFY and len(body) >= 4:
            spi_size = body[1]
            ntype = struct.unpack("!H", body[2:4])[0]
            rep.notifies.append((ntype, body[4 + spi_size:]))
        elif nxt == PL_VID:
            text = body[:32]
            raw = text.decode("ascii") if all(32 <= b < 127 for b in text) else text.hex()
            rep.vendor_ids.append(sanitize_text(raw, max_len=64))
        pos += plen
        nxt = nn
    return rep


# ------------------------------------------------------------------ probe
@dataclass
class IkeProbeResult:
    port: int
    grade: str = "FAIL"
    mlkem_accepted: list[str] = field(default_factory=list)
    mlkem_refused: list[str] = field(default_factory=list)
    classical_group: str | None = None
    encryption: str | None = None
    prf: str | None = None
    intermediate_supported: bool = False
    fragmentation_supported: bool = False
    ppk_offered: bool = False
    vendor_ids: list[str] = field(default_factory=list)
    rounds: list[dict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    measurement_scope: str = "ike_sa_init_offer_selection"
    peer_authenticated: bool = False
    ike_intermediate_completed: bool = False
    child_sa_negotiated: bool = False
    tunnel_established: bool = False


def _exchange(sock: socket.socket, dest: tuple, pkt: bytes, natt: bool, timeout: float) -> bytes | None:
    """Send on a connect()ed UDP socket: the kernel drops datagrams from any other source."""
    sock.connect(dest)
    sock.settimeout(timeout)
    wire = (NON_ESP_MARKER + pkt) if natt else pkt
    for _ in range(2):  # one retransmit, as RFC 7296 expects of initiators
        sock.send(wire)
        try:
            data = sock.recv(65535)
        except (socket.timeout, TimeoutError):
            continue
        if natt:
            if data[:4] != NON_ESP_MARKER:
                raise IkeProbeError("NAT-T reply without the non-ESP marker")
            data = data[4:]
        return data
    return None


def _one_round(sock, dest, natt, addke: int | None, timeout: float, budget: list[int],
               pref: list[int] | None = None) -> tuple[str, IkeReply | None, str]:
    """Returns (outcome, reply, detail). Follows COOKIE and INVALID_KE_PAYLOAD once each.
    pref[0] carries the group the gateway asked for into later rounds, so each round costs fewer packets."""
    spi = os.urandom(8)
    pref = pref if pref is not None else [20]
    group, cookie = pref[0], None
    tried_cookie = tried_group = False
    while budget[0] > 0:
        budget[0] -= 1
        data = _exchange(sock, dest, build_init(spi, addke, group, cookie), natt, timeout)
        if data is None:
            return "timeout", None, "no answer"
        rep = parse_reply(data, spi)
        if not rep.is_response or (data[19] & 0x08):
            return "invalid", rep, "reply is not an IKE_SA_INIT response (Response flag missing or Initiator flag set)"
        codes = {n for n, _ in rep.notifies}
        if N_COOKIE in codes and not tried_cookie:
            cookie = next(d for n, d in rep.notifies if n == N_COOKIE)[:64]
            tried_cookie = True
            continue
        if N_INVALID_KE_PAYLOAD in codes and not tried_group:
            want = next(d for n, d in rep.notifies if n == N_INVALID_KE_PAYLOAD)
            g = struct.unpack("!H", want[:2])[0] if len(want) >= 2 else None
            if g in (19, 20, 21, 31):
                group, tried_group = g, True
                pref[0] = g
                continue
            group_name = GROUPS.get(g, "unknown") if g is not None else "unknown"
            return "refused", rep, f"wants group {g} ({group_name}), which the probe does not offer"
        if N_NO_PROPOSAL_CHOSEN in codes:
            return "refused", rep, "NO_PROPOSAL_CHOSEN"
        if rep.chosen:
            problem = _validate_accept(rep, addke, group)
            if problem:
                return "invalid", rep, problem
            return "accepted", rep, ""
        err = [NOTIFY_NAMES.get(n, str(n)) for n in codes if n < 16384]
        return "refused", rep, ("error notify " + ", ".join(err)) if err else "answer without an SA"
    return "refused", None, "send budget used up"


_OFFERED_ENCR = {(ENCR_AES_GCM_16, 256), (ENCR_AES_CBC, 256)}
_OFFERED_PRF = {PRF_SHA2_256, PRF_SHA2_384, PRF_SHA2_512}
_OFFERED_INTEG = {AUTH_SHA2_256_128, AUTH_SHA2_384_192, AUTH_SHA2_512_256}


def _validate_accept(rep: IkeReply, addke: int | None, group: int) -> str | None:
    """An accepting IKE_SA_INIT response must pick exactly one offered transform per type,
    carry a non-zero responder SPI, a KE payload for the chosen group and a Nonce (RFC 7296 1.2)."""
    if rep.spi_r == b"\x00" * 8:
        return "accepting response with a zero responder SPI"
    for ttype, items in rep.chosen.items():
        if len(items) != 1:
            return f"response chose {len(items)} transforms of type {ttype}"
    enc = rep.chosen.get(T_ENCR, [])
    if not enc or (enc[0][0], enc[0][1]) not in _OFFERED_ENCR:
        return "response chose an encryption transform that was not offered"
    prf = rep.chosen.get(T_PRF, [])
    if not prf or prf[0][0] not in _OFFERED_PRF:
        return "response chose a PRF that was not offered"
    integ = rep.chosen.get(T_INTEG, [])
    if enc[0][0] == ENCR_AES_GCM_16:
        if integ:
            return "response paired AES-GCM with an integrity transform"
    elif not integ or integ[0][0] not in _OFFERED_INTEG:
        return "response chose an integrity transform that was not offered"
    ke = rep.chosen.get(T_KE, [])
    if not ke or ke[0][0] not in OFFER_GROUPS:
        name = GROUPS.get(ke[0][0], str(ke[0][0])) if ke else "none"
        return f"response chose key exchange group {name}, which was not offered"
    if ke[0][0] != group or rep.ke_group != group:
        return "response KE payload does not match the offered group"
    add = rep.chosen.get(T_ADDKE1, [])
    if add and (addke is None or add[0][0] != addke):
        return "response chose an additional key exchange that was not offered"
    unknown = set(rep.chosen) - {T_ENCR, T_PRF, T_INTEG, T_KE, T_ADDKE1}
    if unknown:
        return "response chose a transform type that was not offered"
    if not rep.has_nonce:
        return "accepting response without a Nonce payload"
    return None


def probe_ike(addr: str, port: int = 500, *, timeout: float = 3.0) -> IkeProbeResult:
    res = IkeProbeResult(port=port)
    natt = port == 4500
    fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
    dest = (addr, port, 0, 0) if fam == socket.AF_INET6 else (addr, port)
    budget = [MAX_SEND]
    pref = [20]
    with socket.socket(fam, socket.SOCK_DGRAM) as sock:
        best: IkeReply | None = None
        for tid in (37, 36, 35):
            outcome, rep, detail = _one_round(sock, dest, natt, tid, timeout, budget, pref)
            res.rounds.append({"offer": f"{GROUPS[20]} + {MLKEM[tid]}", "outcome": outcome, "detail": detail})
            if outcome == "timeout":
                res.errors.append(f"no IKE answer on UDP {port} within {timeout}s (x2)")
                break
            if outcome == "invalid":
                res.errors.append(f"invalid IKE answer, not graded: {detail}")
                break
            if outcome == "accepted" and rep:
                got = [t for t, _ in rep.chosen.get(T_ADDKE1, [])]
                if tid in got:
                    res.mlkem_accepted.append(MLKEM[tid])
                    best = best or rep
                    break  # strongest first: stop at the first accepted
                res.notes.append(f"Gateway answered the {MLKEM[tid]} offer without ADDKE1; RFC 9370 says it must not.")
            else:
                res.mlkem_refused.append(MLKEM[tid])
        if best is None and not res.errors:
            outcome, rep, detail = _one_round(sock, dest, natt, None, timeout, budget, pref)
            res.rounds.append({"offer": "classical only (ECP-384 / ECP-256 / Curve25519)", "outcome": outcome, "detail": detail})
            if outcome == "accepted":
                best = rep
            elif outcome == "invalid":
                res.errors.append(f"invalid IKE answer, not graded: {detail}")
            elif outcome == "timeout":
                res.errors.append(f"no IKE answer on UDP {port} to the classical offer")
            else:
                res.errors.append(f"classical offer refused: {detail}")
    if best is not None:
        ke = best.chosen.get(T_KE, [(best.ke_group, None)])[0][0]
        res.classical_group = GROUPS.get(ke, str(ke)) if ke is not None else None
        enc = best.chosen.get(T_ENCR, [])
        if enc:
            eid, klen = enc[0]
            res.encryption = f"{ENCR_NAMES.get(eid, str(eid))}-{klen}" if klen else ENCR_NAMES.get(eid, str(eid))
        prf = best.chosen.get(T_PRF, [])
        res.prf = PRF_NAMES.get(prf[0][0], str(prf[0][0])) if prf else None
        codes = {n for n, _ in best.notifies}
        res.intermediate_supported = N_INTERMEDIATE_SUPPORTED in codes
        res.fragmentation_supported = N_FRAGMENTATION_SUPPORTED in codes
        res.ppk_offered = N_USE_PPK in codes
        res.vendor_ids = best.vendor_ids[:6]
    res.grade = grade(res)
    res.notes += notes_for(res)
    return res


def grade(res: IkeProbeResult) -> str:
    if "ML-KEM-1024" in res.mlkem_accepted:
        return "H1024"
    if "ML-KEM-768" in res.mlkem_accepted:
        return "H768"
    if res.classical_group or res.mlkem_accepted:
        # ML-KEM-512 sits below the reference floor: graded as classical on purpose.
        return "C"
    return "FAIL"


def notes_for(res: IkeProbeResult) -> list[str]:
    out = ["IKEv2 ML-KEM uses IANA IDs from draft-ietf-ipsecme-ikev2-mlkem, still an Internet-Draft.",
           "This probe sees the IKE_SA_INIT choice only. The ML-KEM exchange itself runs in IKE_INTERMEDIATE and "
           "child SAs (ESP) are not inspected. The peer is unauthenticated; no IKE_AUTH, completed additional "
           "key exchange, child SA, or tunnel is established."]
    if "ML-KEM-512" in res.mlkem_accepted:
        out.append("ML-KEM-512 accepted but graded C: it is below the ML-KEM-768 floor of the reference profile.")
    if res.encryption and not res.encryption.startswith("AES-GCM-16-256") and not res.encryption.endswith("-256"):
        out.append(f"IKE encryption {res.encryption} is short of AES-256 (CNSA 2.0).")
    if res.classical_group and res.classical_group != "ECP-384":
        out.append(f"Classical group {res.classical_group}: CNSA 1.0/2.0 hybrids pair ML-KEM with ECP-384.")
    if res.mlkem_accepted and not res.intermediate_supported:
        out.append("ADDKE accepted but INTERMEDIATE_EXCHANGE_SUPPORTED not echoed: check the gateway logs.")
    if res.grade == "FAIL":
        out.append("FAIL means the check did not finish (no answer or every offer refused), not that IPsec is insecure.")
    return out
