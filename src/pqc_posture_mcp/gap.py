# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
"""Gap assessment: where a result stands against profile S and T, and the next step up.

Pure functions over probe or lint results. No network, no state. The pass marks come from
PROFILE_STANDARD (`min_grade` on each row), so a PQC_PROFILE_FILE override changes them too.
Next steps come from standards.NEXT_LEVEL; product versions and dates only ever appear through
the fact register (`sources`), never inside a step.
"""

from __future__ import annotations

from datetime import UTC, datetime

from pqc_mcp_common.brand import brand, markdown_footer, markdown_intro_callout
from pqc_mcp_common.errors import error_code_for_fail_reason
from pqc_posture_mcp import standards as st

GRADE_ORDER = list(st.GRADE_LEGEND)  # best to worst
RANK = {g: i for i, g in enumerate(GRADE_ORDER)}

# Which profile function covers each service.
FUNCTIONS = {
    "tls": ["tls"], "postgres": ["tls"], "ssh": ["ssh"], "ipsec": ["ipsec"],
    "wireguard": ["wireguard", "vpn-roadwarrior"],
}
LINT_SERVICE = {"openssl": "tls", "traefik": "tls", "postgres": "postgres", "sshd": "ssh",
                "swanctl": "ipsec", "wireguard": "wireguard"}

FAIL_NEXT = {
    "not_authorized": "Set authorized_to_scan=true only for systems you own or are authorized in writing to test.",
    "not_allowlisted": "If you own this target, add its CIDR or exact hostname to PQC_ALLOWED_TARGETS on the server, then retry. Do not add systems you do not own.",
    "invalid_target": "Check the address: it must be a bare hostname or IP that resolves to a probeable private address.",
    "refused": "Nothing is listening on that port. Probe the right port (for example 443 or 8443 for TLS, 22 for SSH).",
    "timeout_or_filtered": "A firewall or VLAN rule is probably dropping the connection, or this is not the expected service. Check the path from the probe host, then retry with timeout_s 15.",
    "no_tls13_groups": "No TLS 1.3 key exchange answered. The port may not be TLS, the host may need SNI, or it may offer TLS 1.2 only. Retry with sni set to the hostname; if it is TLS 1.2 only, enable TLS 1.3 first.",
    "config_not_parsed": "The config text had no recognisable crypto section. Paste the full block with keys redacted.",
    "pq_unverified": "Post-quantum key exchange is advertised but this probe host could not complete it. For TLS, re-run from a host with OpenSSL 3.5+ (or set PQC_HANDSHAKE_PYTHON); for SSH, set PQC_SSH_NEGOTIATE=1 with an OpenSSH client that supports the advertised KEX. Counts as not meeting any profile until verified.",
    "unknown": "Show the raw error to the user and check the address, port and protocol.",
}
FAIL_TITLES = {
    "not_authorized": "Scan not authorized",
    "not_allowlisted": "Not on the probe allowlist",
    "invalid_target": "Address or request not valid",
    "refused": "Connection refused",
    "timeout_or_filtered": "Timed out or filtered",
    "no_tls13_groups": "No TLS 1.3 answer",
    "config_not_parsed": "Config not parsed",
    "pq_unverified": "Post-quantum advertised, not verified (UNVERIFIED)",
    "unknown": "Unclassified error",
}


def _checked(fact_id: str) -> str:
    f = next((x for x in st.FACTS if x["id"] == fact_id), None)
    return (f or {}).get("checked", st.CHECKED)


def service_of(r: dict) -> str:
    if r.get("service"):
        return str(r["service"])
    if r.get("kind") in LINT_SERVICE:
        return LINT_SERVICE[r["kind"]]
    return str(r.get("protocol", "tls")).lower()


def classify_fail(errors: list[str] | None, accepted_groups: list[str] | None = None,
                  service: str = "tls", lint: bool = False, unverified: bool = False) -> dict:
    """Turn the errors text of a FAIL or UNVERIFIED result into a reason and a next step."""
    errors = [str(e) for e in (errors or [])]
    text = " ".join(errors).lower()
    if unverified:
        reason = "pq_unverified"
    elif lint:
        reason = "config_not_parsed"
    elif "authorized_to_scan" in text:
        reason = "not_authorized"
    elif "outside the probe allowlist" in text or "hostname allowlist" in text:
        reason = "not_allowlisted"
    elif any(k in text for k in ("never probed", "cannot resolve", "not a valid hostname", "bare hostname",
                                 "resolved to no addresses", "out of range", "protocol must be")):
        reason = "invalid_target"
    elif "refused" in text:
        reason = "refused"
    elif any(k in text for k in ("timed out", "timeout", "unreachable", "no route")):
        reason = "timeout_or_filtered"
    elif (
        not errors and not accepted_groups and service in ("tls", "postgres")
        or service in ("tls", "postgres") and any(
            k in text for k in (
                "response is not tls", "connection closed by server",
                "all tls 1.3 group offers were rejected", "alert:",
            )
        )
    ):
        reason = "no_tls13_groups"
    else:
        reason = "unknown"
    return {
        "fail_reason": reason,
        "error_code": error_code_for_fail_reason(reason),
        "title": FAIL_TITLES[reason],
        "next_step": FAIL_NEXT[reason],
        "raw_error": "; ".join(errors)[:300],
    }


def _row(profile: str, service: str) -> dict | None:
    rows = st.PROFILE_STANDARD.get(profile, [])
    for fn in FUNCTIONS.get(service, [service]):
        for r in rows:
            if r.get("function") == fn:
                return r
    return None


def meets(profile: str, service: str, grade: str) -> bool | None:
    """True/False against the profile row's min_grade; None when unknown (FAIL/UNVERIFIED, or no pass mark).

    None never counts as meeting a profile, so a no-verdict grade fails closed in every tally.
    """
    if grade not in RANK or grade in st.NO_VERDICT_GRADES:
        return None
    row = _row(profile, service)
    if not row or row.get("min_grade") not in RANK:
        return None
    return RANK[grade] <= RANK[row["min_grade"]]


def _gap_to(profile: str, service: str, grade: str) -> str:
    ok = meets(profile, service, grade)
    row = _row(profile, service)
    if ok is None:
        if grade == "UNVERIFIED":
            return "unknown (post-quantum advertised, not verified; does not count as meeting)"
        return "unknown (no result)" if grade == "FAIL" else "unknown (profile row has no min_grade)"
    if ok:
        tg = (row or {}).get("target_grade")
        if tg and RANK.get(grade, 0) > RANK[tg]:
            return f"none (meets via the documented exception; strict target is {tg})"
        return "none"
    eg, eid = (row or {}).get("exception_grade"), (row or {}).get("exception_id")
    min_grade = row.get("min_grade") if row is not None else None
    if min_grade is None:
        return "unknown (profile row has no min_grade)"
    if row is not None and eg in RANK and RANK[grade] <= RANK[eg]:
        return (f"needs {min_grade}; now {grade}. Allowed only under exception {eid or 'n/a'}, "
                "which is not compliance")
    return f"needs {min_grade} or better; now {grade}"


def sources_for(fact_ids) -> list[dict]:
    by_id = {f["id"]: f for f in st.FACTS}
    out, seen = [], set()
    for fid in fact_ids:
        if fid in by_id and fid not in seen:
            seen.add(fid)
            out.append({"fact": fid, "url": by_id[fid]["source"], "checked": by_id[fid].get("checked", st.CHECKED)})
    return out


def build_gap(r: dict) -> dict:
    """The `gap` block for one probe or lint result."""
    grade = r.get("grade", "FAIL")
    service = service_of(r)
    block: dict = {
        "grade": grade,
        "meets_profile_T": meets("T", service, grade),
        "meets_profile_S": meets("S", service, grade),
        "gap_to_T": _gap_to("T", service, grade),
        "gap_to_S": _gap_to("S", service, grade),
    }
    steps: list[dict] = []
    fact_ids: list[str] = []
    row = st.NEXT_LEVEL.get((service, grade))
    nxt, blocked, extra = None, False, {}
    if grade in st.NO_VERDICT_GRADES:
        diag = classify_fail(r.get("errors"), r.get("accepted_groups"), service, lint="kind" in r,
                             unverified=grade == "UNVERIFIED")
        block["fail_reason"] = diag["fail_reason"]
        block["error_code"] = diag["error_code"]
        block["fail_next_step"] = diag["next_step"]
        if diag["raw_error"]:
            block["raw_error"] = diag["raw_error"]
        steps.append({"step": diag["next_step"], "fact": None})
        if diag["fail_reason"] != "no_tls13_groups":
            row = None
    if row:
        nxt, blocked = row.get("next_grade"), bool(row.get("blocked"))
        steps += row.get("fix_steps", [])
        fact_ids += row.get("fact_ids", [])
        if row.get("blocker_fact_id"):
            fact_ids.append(row["blocker_fact_id"])
        for k in ("exception_id", "revisit", "message"):
            if row.get(k):
                extra[k] = row[k]
        if row.get("practical") is False:
            extra["practical"] = False
        block["verify"] = row.get("verify", "")
        # Blocked only means something for OpenSSH; another SSH implementation may be ahead of it.
        if blocked and service == "ssh":
            sid = str(r.get("server_id", ""))
            if sid and "openssh" not in sid.lower():
                blocked = False
                nxt = "H1024"
                extra.pop("exception_id", None)
                extra["message"] = "This is not OpenSSH. Ask the vendor whether a higher ML-KEM SSH key exchange is available."
                steps = [{"step": "Ask the vendor or check its documentation for a higher ML-KEM SSH key exchange.", "fact": None}]
    block["next_grade"] = nxt
    block["blocked"] = blocked
    if blocked and row is not None:
        block["blocker_fact_id"] = row.get("blocker_fact_id")
    block.update(extra)
    block["fix_steps"] = [
        f"{s['step']} [{s['fact']}, checked {_checked(s['fact'])}]" if s.get("fact") else s["step"] for s in steps
    ]
    fact_ids += [s["fact"] for s in steps if s.get("fact")]
    block.setdefault("verify", "")
    block["sources"] = sources_for(fact_ids)
    return block


def with_gap(r: dict) -> dict:
    return {**r, "gap": build_gap(r)}


# --------------------------------------------------------------------------- summary
def _label(r: dict) -> str:
    port = f":{r['port']}" if r.get("port") else ""
    return f"{r.get('host', '?')}{port}"


def _tag(r: dict) -> dict:
    return {"host": r.get("host"), "port": r.get("port"), "service": service_of(r), "grade": r.get("grade")}


def open_exceptions(results: list[dict]) -> list[dict]:
    """Exceptions that apply to these results, with owner and close-by date (or NEEDED)."""
    ids = []
    for r in results:
        g = r.get("gap") or build_gap(r)
        if g.get("exception_id") and g["exception_id"] not in ids:
            ids.append(g["exception_id"])
    out = []
    for e in st.EXCEPTIONS:
        if e["id"] in ids:
            out.append({**e, "owner": e.get("owner") or "NEEDED", "close_by": e.get("close_by") or "NEEDED"})
    return out


def gap_summary(results: list[dict]) -> dict:
    rs = [r if "gap" in r else with_gap(r) for r in results]
    by_grade: dict[str, int] = {}
    by_service: dict[str, int] = {}
    by_both: dict[str, dict[str, int]] = {}
    for r in rs:
        by_grade[r["grade"]] = by_grade.get(r["grade"], 0) + 1
        sv = service_of(r)
        by_service[sv] = by_service.get(sv, 0) + 1
        by_both.setdefault(sv, {}).setdefault(r["grade"], 0)
        by_both[sv][r["grade"]] += 1

    why = {"C": "classical only", "HX": "not a NIST algorithm",
           "P512": "pure ML-KEM-512, below the category 3 baseline",
           "P768": "pure ML-KEM-768 without a hybrid; check client support and profile"}
    needs = [{**_tag(r), "why": why[g]} for g in ("C", "HX", "P512", "P768") for r in rs if r["grade"] == g]
    blocked = [{**_tag(r), "blocker_fact_id": r["gap"].get("blocker_fact_id"),
                "exception_id": r["gap"].get("exception_id"), "revisit": r["gap"].get("revisit")}
               for r in rs if r["gap"]["blocked"]]
    fails: dict[str, list[dict]] = {}
    for r in rs:
        if r["grade"] in st.NO_VERDICT_GRADES:
            fails.setdefault(r["gap"].get("fail_reason", "unknown"), []).append(
                {**_tag(r), "next_step": r["gap"].get("fail_next_step", "")})

    order: list[dict] = []

    def add(rule: str, targets: list[dict], action: str) -> None:
        if targets:
            order.append({"priority": len(order) + 1, "rule": rule,
                          "targets": [f"{_label(t)} ({t['service']}, {t['grade']})" for t in targets], "action": action})

    add("Classical only (C) on any protocol", [_tag(r) for r in rs if r["grade"] == "C"],
        "Fix first: recorded traffic can be decrypted later. Use the fix_steps in each gap block.")
    add("Not a NIST algorithm (HX)", [_tag(r) for r in rs if r["grade"] == "HX"],
        "Add the ML-KEM option first and keep the old one as a fallback.")
    add("Pure ML-KEM groups below the profile (P768 / P512)",
        [_tag(r) for r in rs if r["grade"] in ("P768", "P512") and r["gap"].get("meets_profile_T") is False],
        "Use a standardized hybrid group (X25519MLKEM768 or stronger) where the profile requires one; remove MLKEM512.")
    add("TLS hybrid-768 that can reach hybrid-1024", [_tag(r) for r in rs
        if r["grade"] == "H768" and service_of(r) in ("tls", "postgres") and r["gap"]["next_grade"] == "H1024"
        and not r["gap"]["blocked"]],
        "Add SecP384r1MLKEM1024 to the group list (per-stack steps in each gap block).")
    fail_t = [t for ts in fails.values() for t in ts]
    add("FAIL / UNVERIFIED hosts needing a retest or an allowlist change", fail_t,
        "See fail_breakdown for the reason and step per host. A FAIL or UNVERIFIED is not a verdict on the host's "
        "security, and neither counts as meeting a profile.")
    exc = open_exceptions(rs)
    add("Open exceptions without a close-by date", [{"host": e["id"], "port": None, "service": "exception", "grade": e["exception"]}
                                                    for e in exc if e["close_by"] == "NEEDED"],
        "Name an owner and a close-by date for each, or record them in the exception register.")
    if rs:
        order.append({"priority": len(order) + 1, "rule": "Signature and host-key migration (ML-DSA roadmap)",
                      "targets": ["all certificates, SSH host keys, code and firmware signing"],
                      "action": "Probes cover key exchange only. Plan the ML-DSA move for signatures; timelines are in nist-ir8547 and cnsa2-dates."})

    return {"counts_by_grade": by_grade, "counts_by_protocol": by_service, "counts_by_protocol_and_grade": by_both,
            "needs_attention": needs, "blocked_by_ecosystem": blocked,
            "fail_breakdown": {
                k: {"title": FAIL_TITLES[k], "error_code": error_code_for_fail_reason(k), "count": len(v), "hosts": v}
                for k, v in fails.items()
            },
            "fix_order": order}


# --------------------------------------------------------------------------- report
SECTIONS = ["Summary", "What the grades mean", "Results by grade", "Gap to the profile, by grade",
            "FAIL breakdown", "Fix order", "Exceptions in effect", "Timeline context", "Not covered",
            "Sources", "Limits and bottom line"]

NOT_COVERED = [
    "What each client negotiates. Browsers, agents and libraries may choose a weaker group than the server offers.",
    "Certificates, signatures and SSH host keys (ML-DSA migration). The probes grade key exchange only.",
    "Live IPsec and WireGuard tunnels. Only configs you paste into the linter are checked.",
    "Data at rest, application-layer encryption, tokens and secrets handling.",
    "Systems outside the probe allowlist, and anything not in this run.",
]
FOOTER = ("The probe shows what a server offers, not what every client negotiates.",
          "Engineering guidance, not a compliance attestation.")


def _cell(x) -> str:
    from pqc_posture_mcp.untrusted import strip_controls
    s = strip_controls(str(x)).replace("<", "‹").replace(">", "›").replace("|", "\\|").replace("\n", " ")
    return s[:2000]


def _table(head: list[str], rows: list[list]) -> list[str]:
    out = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    out += ["| " + " | ".join(_cell(c) for c in r) + " |" for r in rows]
    return out


def _bottom_line(rs: list[dict], profile: str) -> str:
    n = len(rs)
    if not n:
        return "No results to assess."
    c = sum(r["grade"] == "C" for r in rs)
    hx = sum(r["grade"] == "HX" for r in rs)
    f = sum(r["grade"] == "FAIL" for r in rs)
    u = sum(r["grade"] == "UNVERIFIED" for r in rs)
    ok = sum(r["gap"][f"meets_profile_{profile}"] is True for r in rs)
    if c:
        return f"{c} of {n} endpoints {'is' if c == 1 else 'are'} classical only: fix {'it' if c == 1 else 'those'} first. {ok} of {n} meet profile {profile}."
    if hx:
        return f"{hx} of {n} endpoints {'uses' if hx == 1 else 'use'} a non-NIST post-quantum algorithm. {ok} of {n} meet profile {profile}."
    pure = sum(r["grade"] in ("P768", "P512") and r["gap"].get(f"meets_profile_{profile}") is False for r in rs)
    if pure:
        return f"{pure} of {n} endpoints {'uses' if pure == 1 else 'use'} a pure ML-KEM group below profile {profile}. {ok} of {n} meet profile {profile}."
    if f or u:
        parts = []
        if f:
            parts.append(f"{f} of {n} endpoints {'was' if f == 1 else 'were'} not graded")
        if u:
            parts.append(f"{u} of {n} advertise post-quantum key exchange that could not be verified")
        return f"{'; '.join(parts)}: retest {'it' if f + u == 1 else 'them'}. {ok} of {n} meet profile {profile}."
    return f"No endpoint is classical only. {ok} of {n} meet profile {profile}."


def _progress_bar(part: int, total: int, width: int = 12) -> str:
    if total <= 0:
        return "[" + "." * width + "] 0%"
    pct = round((part / total) * 100)
    filled = round((part / total) * width)
    return f"[{'#' * filled}{'.' * (width - filled)}] {pct}%"


def _cnsa_playbook_lines(rs: list[dict]) -> list[str]:
    """Generate targeted, copy-pasteable CNSA 2.0 remediation guidance for the services observed."""
    if not rs:
        return []
    services = {service_of(r) for r in rs}
    lines = [
        "### CNSA 2.0 Concrete Remediation Playbook (Where, What & How to Configure)",
        "",
        "Use the targeted engineering actions below to move observed services toward **NSA CNSA 2.0** "
        "(ML-KEM-1024, ML-DSA-87, AES-256-GCM, SHA-384/512) and **NIST SP 800-207 Zero Trust**:",
        "",
    ]
    step = 1
    if "tls" in services:
        lines += [
            f"**{step}. TLS 1.3 / HTTPS Reverse Proxies & Web Servers (Target: `H1024` -> `S`)**",
            "- **Where:** Edge reverse proxies (nginx, HAProxy, Envoy, Traefik, Apache), load balancers, and internal API gateways.",
            "- **What to configure:** Enforce TLS 1.3 only, require `TLS_AES_256_GCM_SHA384`, and enable `MLKEM1024` + `SecP384r1MLKEM1024` on OpenSSL 3.5+ (keep `X25519MLKEM768` only on browser-facing edges under exception `E-09`).",
            "  ```nginx",
            "  ssl_protocols TLSv1.3;",
            "  ssl_ecdh_curve MLKEM1024:SecP384r1MLKEM1024:X25519MLKEM768;",
            "  ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;",
            "  ```",
            "- **Verify:** `openssl s_client -connect <host>:443 -servername <fqdn> -tls1_3 -groups MLKEM1024:SecP384r1MLKEM1024` and re-run `pqc_probe_tls`.",
            "",
        ]
        step += 1
    if "postgres" in services:
        lines += [
            f"**{step}. PostgreSQL Database TLS (Target: `H1024` -> `S`)**",
            "- **Where:** `postgresql.conf` on every database primary and replica (linked against OpenSSL 3.5+).",
            "- **What to configure:** Set `ssl = on`, `ssl_min_protocol_version = 'TLSv1.3'`, and `ssl_groups = 'MLKEM1024:SecP384r1MLKEM1024:X25519MLKEM768'`.",
            "- **Verify:** Re-run `pqc_probe_tls` with `starttls='postgres'` and verify `TLS_AES_256_GCM_SHA384`.",
            "",
        ]
        step += 1
    if "ssh" in services:
        lines += [
            f"**{step}. OpenSSH Administrative Access (Target: `H768` inside IPsec Core under `E-04`)**",
            "- **Where:** `/etc/ssh/sshd_config.d/99-pqc.conf` on bastion hosts, hypervisors, and Linux servers (OpenSSH 10+).",
            "- **What to configure:** Pin hybrid ML-KEM key exchange and AES-256-GCM; restrict SSH reachability to an ML-KEM-1024 IPsec or segmented Zero-Trust management plane until OpenSSH ships `ML-KEM-1024` and `ML-DSA-87`.",
            "  ```text",
            "  KexAlgorithms mlkem768x25519-sha256",
            "  Ciphers aes256-gcm@openssh.com",
            "  ```",
            "- **Verify:** `ssh -vv -o KexAlgorithms=mlkem768x25519-sha256 <host>` and re-run `pqc_probe_ssh`.",
            "",
        ]
        step += 1
    if "ipsec" in services or "wireguard" in services:
        lines += [
            f"**{step}. Site-to-Site VPN & Tunnel Core (Target: IPsec IKEv2 ML-KEM-1024 + RFC 8784 PPK)**",
            "- **Where:** strongSwan 6+ / firewall IPsec head-ends (`swanctl.conf`) and road-warrior WireGuard peers.",
            "- **What to configure:** Enable RFC 9370 `ADDKE1` ML-KEM-1024 (`proposals = aes256gcm16-prfsha384-ecp384-ke1_mlkem1024`), RFC 8784 PPK, and IKE fragmentation. For WireGuard road-warriors, provision unique 256-bit `PresharedKey` values per peer rotated quarterly (`E-01`).",
            "- **Verify:** Run `pqc_probe_ike` against UDP 500/4500 and `pqc_lint_config` on `swanctl`/`wireguard` configs.",
            "",
        ]
        step += 1
    lines += [
        f"**{step}. Certificates, FIPS 140-3 Modules & Zero-Trust Isolation (Cross-Cutting CNSA 2.0 Controls)**",
        "- **PKI & Signatures:** Inventory all X.509 chains with `pqc_inspect_certs` and build a parallel **FIPS 204 ML-DSA-87** CA hierarchy (`E-10`) with 90-day service leaves and 24-hour workload/agent leaves.",
        "- **FIPS 140-3 Validation:** Check module certificates with `pqc_cmvp_lookup` (e.g., OpenSSL `#5586`, Chainguard `#5523`, AWS-LC `#5314`, Go `#5247`); FIPS 140-2 modules moved to Historical status on Sep 21, 2026.",
        "- **Zero-Trust Architecture:** Run `zt_analyze_topology`, `zt_optimize_segmentation`, and `zt_verify_firewall_rules` to isolate management/control planes (`SP 800-207 Sec. 3.4.1`), eliminate shadowed rules, and enforce default-deny (`SC-7(5)`).",
        "",
    ]
    return lines


def render_report(results: list[dict], *, profile: str = "T", title: str | None = None,
                  include_sources: bool = True, run_at: str | None = None) -> dict:
    from pqc_posture_mcp import __version__

    if profile not in ("S", "T"):
        raise ValueError("profile must be S or T")
    rs = [with_gap(r) if "gap" not in r else r for r in results]
    rs.sort(key=lambda r: (RANK.get(r["grade"], 99), str(r.get("host")), r.get("port") or 0))
    summ = gap_summary(rs)
    run_at = run_at or datetime.now(UTC).strftime("%Y-%m-%d")
    pairs = [(service_of(r), r["grade"]) for r in rs]
    meets_n = sum(r["gap"][f"meets_profile_{profile}"] is True for r in rs)
    pq_n = sum(r["grade"] in ("S", "H1024", "H768", "P768") for r in rs)
    urgent_n = sum(r["grade"] in ("C", "HX") for r in rs)
    blocked_n = len(summ["blocked_by_ecosystem"])
    fail_n = sum(r["grade"] == "FAIL" for r in rs)
    unv_n = sum(r["grade"] == "UNVERIFIED" for r in rs)
    bottom = _bottom_line(rs, profile)
    prof_label = "Transition (Profile T)" if profile == "T" else "Strict CNSA 2.0 (Profile S)"

    L: list[str] = [
        f"# {title or 'Post-Quantum Cryptography & Zero-Trust Posture Report'}",
        "",
        f"**Prepared by:** {brand()} | **Profile:** {prof_label} | **Run Date:** `{run_at}` | **Engine:** `pqc-posture-mcp {__version__}`",
        "",
        markdown_intro_callout(),
        "",
    ]

    def head(i: int) -> None:
        L.extend([f"## {i}. {SECTIONS[i - 1]}", ""])

    head(1)
    scope = ", ".join(f"{n} {k}" for k, n in sorted(summ["counts_by_protocol"].items())) or "none"
    L += [
        f"> **Executive Bottom Line:** {bottom}",
        "",
    ]
    scorecard = [
        ["Endpoints Assessed", f"{len(rs)} ({scope})", "IN SCOPE"],
        [f"Meets Profile {profile}", f"{meets_n} of {len(rs)} {_progress_bar(meets_n, len(rs))}",
         "PASS" if len(rs) and meets_n == len(rs) else ("ACTION REQUIRED" if len(rs) else "NO DATA")],
        ["Post-Quantum Key Exchange (S / H1024 / H768 / P768)", f"{pq_n} of {len(rs)} {_progress_bar(pq_n, len(rs))}",
         "STRONG" if len(rs) and pq_n == len(rs) else ("MIXED" if pq_n else "EXPOSED")],
        ["Immediate Remediation (Classical C / Non-NIST HX)", str(urgent_n),
         "CLEAR" if urgent_n == 0 else "URGENT - FIX FIRST"],
        ["Ecosystem Blocked / Needs Retest (FAIL / UNVERIFIED)",
         f"{blocked_n} blocked | {fail_n} FAIL" + (f" | {unv_n} UNVERIFIED" if unv_n else ""),
         "TRACK EXCEPTIONS" if blocked_n or fail_n or unv_n else "CLEAR"],
    ]
    L += _table(["Posture Metric", "Measurement", "Status"], scorecard)
    L += [
        "",
        f"- Run date: {run_at}",
        f"- Tool version: pqc-posture-mcp {__version__}",
        f"- Facts checked: {st.CHECKED}",
        f"- Scope: {len(rs)} endpoints ({scope})",
        f"- Profile: {profile} ({'transition' if profile == 'T' else 'strict'})",
        f"- Bottom line: {bottom}",
        "",
    ]

    head(2)
    legend = [[f"**{r.get('label', r['grade'])}**", r["level"], r["plain"], r["action"]]
              for r in st.legend_rows(pairs) if r["grade"] not in st.NO_VERDICT_GRADES]
    legend.append(["**FAIL**", st.GRADE_LEGEND["FAIL"]["level"], st.GRADE_LEGEND["FAIL"]["plain"],
                   "See the FAIL breakdown. A FAIL is not classical and not insecure; the check did not finish."])
    if unv_n:
        legend.append(["**UNVERIFIED**", st.GRADE_LEGEND["UNVERIFIED"]["level"], st.GRADE_LEGEND["UNVERIFIED"]["plain"],
                       st.GRADE_LEGEND["UNVERIFIED"]["action"]])
    L += _table(["Grade", "Level", "What it means", "What to do"], legend)
    L.append("")

    head(3)
    if not rs:
        L += ["No results.", ""]
    for g in GRADE_ORDER:
        grp = [r for r in rs if r["grade"] == g]
        if not grp:
            continue
        L += [f"### {g} ({st.GRADE_LEGEND[g]['level']}), {len(grp)}", ""]
        detail_rows = []
        for r in grp:
            det = ", ".join(r.get("accepted_groups") or r.get("pq_kex") or []) or ("; ".join(r.get("errors") or []) or "none offered")
            if r.get("sni"):
                tag = "auto-SNI" if r.get("sni_auto_discovered") else "SNI"
                det = f"{det} ({tag}: {r['sni']})"
            detail_rows.append([r.get("host"), r.get("port", ""), service_of(r), det])
        L += _table(["Host", "Port", "Service", "Detail"], detail_rows)
        L.append("")

    head(4)
    for g in GRADE_ORDER:
        grp = [r for r in rs if r["grade"] == g and g not in st.NO_VERDICT_GRADES]
        if not grp:
            continue
        L += [f"### {g}", ""]
        rows = []
        for r in grp:
            gp = r["gap"]
            todo = (f"Blocked. {gp.get('message', '')} Control: {gp.get('exception_id', 'n/a')}." if gp["blocked"]
                    else (gp.get("message") or "; ".join(gp["fix_steps"]) or "None"))
            def yn(v, text):
                if v and text.startswith("none (meets via"):
                    return "yes, via exception"
                if v is False and "Allowed only under exception" in text:
                    return "no (exception only)"
                return {True: "yes", False: "no", None: "n/a"}[v]

            ver = f"`{gp['verify']}`" if gp["verify"].startswith("ssh ") else (gp["verify"] or "n/a")
            rows.append([_label(r), service_of(r), yn(gp["meets_profile_T"], gp["gap_to_T"]),
                         yn(gp["meets_profile_S"], gp["gap_to_S"]), gp["next_grade"] or "none", todo, ver])
        L += _table(["Endpoint", "Service", "Meets T", "Meets S", "Next grade", "What to do", "Verify"], rows)
        L.append("")
    if not any(r["grade"] not in st.NO_VERDICT_GRADES for r in rs):
        L += ["No graded results.", ""]

    head(5)
    if summ["fail_breakdown"]:
        for reason, d in summ["fail_breakdown"].items():
            L += [f"### {d['title']} ({d['count']})", "", f"Next step: {FAIL_NEXT[reason]}", ""]
            L += [f"- {_cell(_label(h))} ({_cell(h['service'])})" for h in d["hosts"]] + [""]
    else:
        L += ["No FAIL or UNVERIFIED results.", ""]

    head(6)
    if summ["fix_order"]:
        for o in summ["fix_order"]:
            L += [f"{o['priority']}. **{_cell(o['rule'])}**: {', '.join(_cell(t) for t in o['targets'])}. {_cell(o['action'])}"]
        L.append("")
        L += _cnsa_playbook_lines(rs)
    else:
        L += ["Nothing to fix.", ""]

    head(7)
    exc = open_exceptions(rs)
    if exc:
        L += _table(["ID", "Exception", "Control", "Exit trigger", "Owner", "Close by"],
                    [[e["id"], e["exception"], e["control"], e["trigger"], e["owner"], e["close_by"]] for e in exc])
        L += ["", "Owner and close-by date are required for every exception. NEEDED means none is recorded yet.", ""]
    else:
        L += ["No exceptions apply to these results.", ""]

    head(8)
    by_id = {f["id"]: f for f in st.FACTS}
    L += [f"- nist-ir8547: {by_id['nist-ir8547']['statement']}",
          f"- cnsa2-dates: {by_id['cnsa2-dates']['statement']}", ""]

    head(9)
    L += [f"- {x}" for x in NOT_COVERED] + [""]

    head(10)
    if include_sources:
        ids = [s["fact"] for r in rs for s in r["gap"]["sources"]] + ["nist-ir8547", "cnsa2-dates"]
        src = sources_for(ids)
        L += _table(["Fact", "URL", "Checked"], [[s["fact"], s["url"], s["checked"]] for s in src]) + [""]
    else:
        L += ["Omitted (include_sources is false).", ""]

    head(11)
    L += ["- Probes use a handshake-level check with an empty key share; no data is exchanged and nothing is authenticated.",
          "- A grade describes one port at one moment.", ""]
    L += [FOOTER[0], "", FOOTER[1], "", f"**Bottom line:** {bottom}", "", markdown_footer(), ""]

    md = "\n".join(L)
    return {"markdown": md,
            "summary": {"profile": profile, "run_at": run_at, "tool_version": __version__, "facts_checked": st.CHECKED,
                        "endpoints": len(rs), "meets_profile": meets_n, "counts_by_grade": summ["counts_by_grade"],
                        "fix_order_count": len(summ["fix_order"]), "bottom_line": bottom}}
