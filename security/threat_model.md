# Threat model — pqhs-v0 (research prototype)

## Assets
Confidentiality and integrity of application messages; authenticity of the server; protection of
session keys against (a) today's network attackers and (b) "harvest now, decrypt later" attackers
who may have a cryptographically relevant quantum computer in the future.

## Adversaries
| Adversary | Capabilities |
|---|---|
| Passive network eavesdropper (classical) | records all traffic |
| Passive harvest-now-decrypt-later (quantum, future) | records traffic today; can break X25519 / Ed25519 later |
| Active network attacker (MITM) | modifies, drops, injects, replays any handshake or application message |
| Rogue / impersonating server | presents its own keys |

Not modelled: endpoint compromise, side channels, malicious clients, DoS resistance, traffic analysis.

## Assumptions
- The server's long-term public keys (Ed25519 and ML-DSA-65) are distributed to clients out of band
  and **pinned** (demo: a key file). There is no PKI, no revocation, no key rotation.
- Server-authenticated only; clients are unauthenticated.
- Hybrid mode is secure if EITHER X25519 OR ML-KEM-768 remains secure, and a forged signature
  would require breaking BOTH Ed25519 and ML-DSA-65 (both signatures are verified).
- Libraries are trusted but unaudited: `cryptography` (OpenSSL) and liboqs (a prototyping library).

## Mechanisms and the threats they address
| Threat | Mechanism | Test |
|---|---|---|
| Eavesdropping, HNDL | hybrid KEM, HKDF, AES-256-GCM | test_roundtrip_all_modes |
| Impersonation | pinned signatures over the transcript hash | test_wrong_pinned_key_impersonation_rejected |
| Negotiation tampering | negotiation fields inside the signed transcript; client checks selected == offered | test_modified_{supported_list,offered_mode,selected_mode}_detected |
| Key-share / ciphertext tampering | transcript signature | test_tampered_kem_ciphertext_in_server_hello_rejected |
| Handshake replay | server rejects reused client random; fresh ephemeral keys; client random bound in transcript | test_replayed_{client_hello,server_hello}_* |
| Message tampering / replay / reflection | AEAD tag, strictly increasing sequence numbers, direction byte in AAD | test_modified_ciphertext_*, test_replayed_application_*, test_reflection_* |
| Invalid key material | length checks, low-order X25519 rejected, ML-KEM implicit rejection | test_invalid_key_shares_rejected, test_mlkem_implicit_rejection_* |
| Policy downgrade | client `min_mode`, no silent fallback | test_strict_client_*, test_server_policy_change_* |

## Known limitations / findings
1. **Unauthenticated error messages.** The `unsupported_mode` error precedes key establishment and is
   not signed. An active attacker can inject it; a client configured with fallbacks then
   downgrades (test_error_injection_forces_downgrade_on_permissive_client). Strict clients
   (`min_mode = hybrid`, no fallbacks) are immune. Migration policies must be explicit about this.
2. The canonical JSON transcript encoding is not a production wire format (no versioned binary TLV).
3. ML-KEM encapsulation keys are length-checked, not FIPS 203 modulus-checked, by this code.
4. No client authentication, no forward secrecy for the long-term signature keys' compromise
   beyond ephemeral key shares, no session resumption, no rekeying; AES-GCM nonce = sequence number
   (sessions must be rekeyed long before 2^63 messages; not implemented).
5. The server keeps sessions and seen randoms in memory without expiry beyond a size cap.
6. `liboqs` 0.18.0-dev (commit f555bd2) with `liboqs-python` 0.17.0 (6cdf588): versions differ
   slightly; results are for that exact combination.
