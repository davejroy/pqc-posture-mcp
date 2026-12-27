# Review of 16 High findings

Reviewed against [68d24ef](https://github.com/davejroy/pqc-posture-mcp/tree/68d24ef1d94a11b1a55bd11794538eeebb331746) on the internal CI branch. The [dogfood job](https://github.com/davejroy/pqc-posture-mcp/actions/runs/52087759334) and [CodeQL jobs](https://github.com/davejroy/pqc-posture-mcp/actions/runs/52087754171) establish the baseline. Alert numbers and locations below refer to that revision. These are engineering dispositions. No rule exclusions, alert dismissals or score adjustments are authorized by this review.

## Diagnostic capabilities

The five dogfood matches accurately identify operations. Treating those operations as evidence of insecure application transport or a completed tunnel would be a false positive. Observations can be spoofed. Never use a probe grade to authenticate an endpoint, authorize a request or certify compliance.

| Alert | Evidence and boundary | Regression in tests/ |
| --- | --- | --- |
| #77 certs.py:214 | fetch_chain observes even expired or self-signed chains. inspect_endpoint reports claimed algorithms and peer_authentication=not_performed on both backends. | test_cov_certs_paths.py checks the Python path and OpenSSL fallback. |
| #94 tls_handshake.py:227 | The handshake measures a negotiated group and cipher. Completing it establishes no hostname or trust-chain validation. | test_cov_probe_paths.py checks group evidence and serialized TLS results even for an H768 grade. |
| #95 tls_probe.py:486 | The default certificate supplies untrusted SNI hints only. Retries pass the original host and port and change the SNI argument. Invalid extensions discard all certificate hints. | test_cov_probe_paths.py checks malformed extensions and candidate filtering. test_gap_closure.py checks loopback retry destination and unauthenticated status. |
| #92 ike_probe.py:91 | Group 31 produces a fresh X25519 public value. No shared secret is derived. | test_ike_init_uses_only_public_encoding checks raw public bytes with a key object exposing only public_key(). |
| #93 ike_probe.py:95 | Groups 19, 20 and 21 produce public coordinates. IKE_SA_INIT selections do not prove IKE_AUTH, IKE_INTERMEDIATE or an established tunnel. | The same test compares all three encodings with the library's public point representation. test_ike_notes_flag_short_keys_non_p384_groups_and_missing_intermediate checks the result flags. |

## CodeQL findings

| Alerts | Disposition and evidence |
| --- | --- |
| #96 test_build_release.py:114 | Test assertion on a checked-in workflow. No URL is accepted or fetched. The test now requires the entire GHCR tag expression, including repository and ref. |
| #97 test_cov90_store_scope.py:93 | Membership in a frozen set of whole hostnames. The assertion now compares the complete set including the localhost default. |
| #98 test_cov_probe_paths.py:135 | Binary ClientHello serialization test. It checks one name occurrence, the type and length bytes, and absence when omitted. No authorization decision uses a substring. |
| #99 and #100 test_gap_closure.py:724 | Two attribution strings in generated Markdown. The test now requires both full HTTPS links with their labels. It does not navigate to either site. |
| #101 and #102 scan_cli.py:579 and :577 | Likely false positives for detected secret values. codescan_rules.detect_line_secret returns labels. codescan_ast and codescan_structured record file, line and kind. safe_excerpt hides matching lines. test_cli_reports_secret_metadata_only requires a positive detection and nonzero gate, checks stdout, stderr, saved JSON and eight emitted formats with synthetic JavaScript, Python and JSON values. The Python case also produces a finding on the same line. This evidence covers those fixtures only. Paths, labels and other report metadata can still be sensitive. Restrict report access. |
| #104 and #105 test_cov_store_paths.py:479 and :482 | Empty temporary directories exercise tightening 0777 to 0700 and retaining allowed 0750. The fixture now checks that its parent is private before changing permissions. |
| #106 test_cov_store_paths.py:491 | The temporary 0777 fixture exposed a real fail-open condition. A missing getuid previously bypassed the directory guard. Store construction and regular-file checks now reject missing POSIX ownership support. The regression verifies rejection without creating files or changing the directory mode. Windows continues to use its existing platform-specific checks. |
| #107 test_setup_hardening.py:66 | A synthetic empty JSON object tests preservation of mode 0640 across an atomic write through a symlink. The private temporary parent is checked before setting the mode. No real configuration is used. |

## Recheck on every change

Run the normal full matrix and both CodeQL languages, then compare dogfood and processed CodeQL results with the exact candidate SHA. Match rule, path and operation because alert IDs can change. Reopen review for any new data flow, changed permission policy, destination change, private-key use or authentication claim. A green workflow or unchanged numerical score alone cannot resolve a High alert.
