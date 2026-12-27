# Diagnostic evidence limits

Network probe results describe protocol behavior observed during a bounded diagnostic exchange. They do not establish that the remote peer is trusted or authorized unless a result explicitly says peer authentication was performed.

## TLS

The TLS 1.3 PQ group probe credits a group only after the handshake reaches Finished and verifies the handshake transcript/key possession. The probe disables certificate trust and hostname validation so it can inspect the negotiation independently of PKI configuration. A `handshake_completed` result therefore means the TLS handshake completed, not that the endpoint identity was authenticated. Result objects expose `peer_authentication: "not_performed"` and include the same limitation in `notes`.

## X.509 certificate inspection

Endpoint certificate retrieval is performed without validating trust or hostname, and certificate signature chains are not verified. Algorithm and validity findings are graded from certificate fields as claims. Live endpoint inspection returns `verification: "claimed (signatures not verified)"` and `peer_authentication: "not_performed"`. PEM inspection has no live peer to authenticate and retains the claim-based verification label.

## IKEv2

The IKE probe sends IKE_SA_INIT offers and validates the responder's selected transforms, key exchange group, nonce, and ADDKE1 choice. It does not perform IKE_AUTH or IKE_INTERMEDIATE, authenticate a peer, negotiate a child SA, or establish a tunnel. An accepted ML-KEM ADDKE1 offer is negotiation/capability evidence only. Results identify the scope as `ike_sa_init_offer_selection` and expose false values for peer authentication, IKE_INTERMEDIATE completion, child-SA negotiation, and tunnel establishment.

## Interpretation

Treat these results as diagnostic inputs to an assessment. Do not use a successful negotiation or an algorithm claim as proof of authenticated identity, certificate-path validity, complete hybrid key establishment, or an operational post-quantum-protected application session.
