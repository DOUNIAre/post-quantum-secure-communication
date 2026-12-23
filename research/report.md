# Design and Experimental Evaluation of a Hybrid Post-Quantum Secure Communication Framework

**Author:** Rehab Dounia-Fatma Zohra · **Date:** December 2026 · **Code:** `post-quantum-secure-communication`
**Status:** independent research prototype. All experiments reported here were run on the author's machine; see the limitations section.

## Abstract
Organisations migrating from RSA/ECC to post-quantum cryptography must weigh performance, message size,
compatibility and the risk of downgrade attacks. We built a small authenticated key-establishment protocol
with three modes — classical (X25519 + Ed25519), post-quantum (ML-KEM-768 + ML-DSA-65) and hybrid (both,
combined with HKDF over a signed transcript) — plus an AES-256-GCM channel with replay protection, and
evaluated it with micro-benchmarks, handshake measurements and 23 security tests. On one machine a
complete handshake takes 0.573 ms (classical), 0.672 ms (post-quantum) and 1.200 ms (hybrid), but the
handshake payload grows from 528 bytes to 7,782 (post-quantum) and 8,010 bytes (hybrid), about 15×:
post-quantum cost is mainly a bandwidth problem. Hybrid mode adds only 228 bytes over post-quantum-only.
The tests show that tampering, replay, reflection, impersonation and negotiation manipulation are
rejected, and expose a policy-level weakness: unauthenticated error messages let an active attacker force a
fallback on clients that allow it. On emulated networks (round-trip times of 1 to 100 ms, up to about 2 % round-trip loss) every handshake completed and latency was dominated by two round trips; the post-quantum penalty ranged from about -1 ms to +8 ms, and bytes on the wire grew about 4x rather than 15x because transport overhead dominates small classical handshakes.
The protocol is a prototype and is not production-ready.

## 1. Introduction and research questions
"Harvest now, decrypt later" attackers can store encrypted traffic today and decrypt it once a capable
quantum computer exists, so key establishment needs to migrate early. NIST has standardised ML-KEM (FIPS 203)
for key encapsulation and ML-DSA (FIPS 204) for signatures. Hybrid constructions keep a classical algorithm
alongside the new one, so the session stays secure if either holds. We ask:

- **RQ1** What overhead does ML-KEM introduce compared with classical key establishment?
- **RQ2** Can hybrid classical/PQC key establishment provide a practical migration path?
- **RQ3** How do latency, bandwidth and packet loss affect PQC communication?
- **RQ4** How do the sizes of post-quantum keys, ciphertexts and signatures affect communication overhead?
- **RQ5** What vulnerabilities can arise from incorrect hybrid negotiation or downgrade handling?
- **RQ6** Can cryptographic agility be implemented without weakening the protocol?

## 2. Background
**ML-KEM-768** (FIPS 203, NIST category 3): encapsulation key 1,184 B, ciphertext 1,088 B, shared secret
32 B. **ML-DSA-65** (FIPS 204): signature 3,309 B as measured with liboqs. **X25519** and **Ed25519** produce
32-byte public keys and a 64-byte signature. Hybrid key establishment combines the shared secrets of two
mechanisms through a key-derivation function; we follow the common "concatenate then KDF" approach
and bind the whole transcript into the derivation.

## 3. Design
### 3.1 Protocol (pqhs-v0)
1. **ClientHello:** version, random (32 B), `supported` modes, `offered` mode, and key shares for that
   mode (X25519 public key and/or ML-KEM encapsulation key).
2. **ServerHello:** `selected` mode, random, session id, server key shares (X25519 public key and/or
   ML-KEM ciphertext) and signatures over the SHA-256 transcript hash of both hellos (Ed25519 for classical,
   ML-DSA-65 for pqc, **both** for hybrid).
3. **Client:** rejects if `selected` ≠ `offered`, if the mode is below its policy minimum, or if any required
   signature fails against the **pinned** server public keys. Only then are the key shares used.
4. **Key schedule:** `HKDF-SHA256(ikm = len‖secret₁ ‖ len‖secret₂, salt = transcript hash,
   info = "pqhs-v0|mode|direction")` yields one 256-bit key per direction.
5. **Channel:** AES-256-GCM, nonce = 96-bit sequence number, AAD = session id ‖ direction ‖ sequence; the
   receiver requires strictly increasing sequence numbers.

### 3.2 Policy and agility
Servers have `supported` and `min_mode`; clients have `mode`, `min_mode` and optional `fallbacks`.
Modes are ranked classical < pqc < hybrid. There is no silent fallback: the client either connects in a mode at
or above its minimum, or fails with an explicit error.

### 3.3 Implementation
Python; `cryptography` (OpenSSL) for X25519, Ed25519, HKDF and AES-GCM; liboqs 0.18.0-dev (commit f555bd2)
through liboqs-python 0.17.0 (commit 6cdf588) for ML-KEM and ML-DSA; FastAPI/uvicorn for the HTTP server;
Docker with `tc netem` for network emulation. Software versions: Python 3.12.16; cryptography==51.0.1, fastapi==0.168.1, httpx==0.29.0, pytest==9.2.0, uvicorn==0.57.0.

## 4. Threat model
Summarised from `security/threat_model.md`: passive and active network attackers, harvest-now-decrypt-later
adversaries and impersonating servers. Out of scope: endpoint compromise, side channels, DoS, client
authentication, traffic analysis. Server public keys are pinned out of band.

## 5. Evaluation methodology
- **Primitives:** 500 timed calls per operation after 20 warm-ups; mean and median in microseconds
  (`experiments/crypto_benchmark.csv`, which also holds standard deviations).
- **Handshakes:** 200 in-process handshakes per mode after 10 warm-ups; client and server time, CPU time
  per handshake, memory growth and payload bytes (`experiments/handshake_inprocess.csv`).
- **Network:** Docker containers (server, client, attacker); `tc netem` on both egress interfaces;
  30 handshakes per mode per scenario; wire bytes and packets from the client NIC. Each handshake opens a new TCP connection (so it includes connection setup), and modes were run in a fixed order (classical, pqc, hybrid) rather than interleaved.
- **Security:** 23 pytest tests with an in-process man-in-the-middle, plus 10 live attacks through the attacker container.
- **Environment:** Intel(R) Core(TM) i5-4300U CPU @ 1.90GHz, 3.7Gi RAM; Linux; Python 3.12.16. Frequency scaling and background load were not
  controlled, so absolute timings are indicative.

## 6. Results

### 6.1 Primitive performance (RQ1)
Mean time per operation in microseconds (median in brackets where it differs notably):

| Primitive | keygen | encaps / sign | decaps / verify / exchange |
|---|---|---|---|
| X25519 | 50.9 | — | exchange 63.1 |
| Ed25519 | 52.1 | sign 52.5 | verify 149.9 |
| ML-KEM-512 | 14.6 | encaps 18.1 | decaps 18.3 |
| ML-KEM-768 | 21.7 | encaps 25.0 | decaps 27.1 |
| ML-KEM-1024 | 33.5 | encaps 40.7 | decaps 37.4 |
| ML-DSA-44 | 47.1 | sign 133.9 (105.4) | verify 48.6 |
| ML-DSA-65 | 70.2 | sign 204.9 (164.8) | verify 76.1 |
| ML-DSA-87 | 112.0 | sign 253.3 (207.6) | verify 112.7 |
| X25519 + ML-KEM-768 (composite) | 79.4 | encaps 146.4 | decaps 91.7 |

ML-KEM-768 key generation was 2.3× faster than X25519's, and ML-DSA-65 verification 2.0× faster than
Ed25519's; ML-DSA-65 signing was 3.9× slower than Ed25519 signing, with a median well below the mean
(signing uses rejection sampling, so its time varies: ML-DSA-65 sign mean 205.0 us, standard deviation 125.4 us, median 164.8 us). The comparison is **not like-for-like**: X25519/Ed25519
run through OpenSSL via the `cryptography` package, ML-KEM/ML-DSA through liboqs via a Python wrapper, and
each call includes interpreter overhead. The composite costs are close to the sum of their parts
(X25519 keygen + exchange + ML-KEM encaps = 139 µs versus 146 µs measured).
![Primitive timings](../analysis/figures/crypto_timings.png)

### 6.2 Sizes (RQ4)
Sizes (bytes), from FIPS 203/204 and `experiments/crypto_sizes.csv`:

| Object | X25519 / Ed25519 | ML-KEM-512 / 768 / 1024 | ML-DSA-44 / 65 / 87 |
|---|---|---|---|
| public / encapsulation key | 32 | 800 / 1,184 / 1,568 | 1,312 / 1,952 / 2,592 |
| ciphertext | 32 (X25519 share) | 768 / 1,088 / 1,568 | — |
| signature | 64 | — | 2,420 / 3,309 / 4,627 |

The hybrid composite key share is 1,216 bytes (32 + 1,184) and its ciphertext share 1,120 bytes (32 + 1,088).

![Sizes](../analysis/figures/crypto_sizes.png)

### 6.3 Handshake cost, in-process (RQ1, RQ2, RQ4)
200 handshakes per mode:

| Mode | total (ms) | client (ms) | server (ms) | CPU per handshake (ms) | payload out | payload in | payload total |
|---|---|---|---|---|---|---|---|
| classical | 0.573 ± 0.011 | 0.349 | 0.224 | 0.573 | 197 | 331 | 528 |
| pqc | 0.672 ± 0.117 | 0.320 | 0.352 | 0.671 | 1,723 | 6,059 | 7,782 |
| hybrid | 1.200 ± 0.130 | 0.635 | 0.565 | 1.194 | 1,787 | 6,223 | 8,010 |

Time: pqc +17 %, hybrid +109 % over classical (hybrid +79 % over pqc). Bytes: pqc 14.7×, hybrid 15.2×
(hybrid +2.9 % over pqc). Hybrid time is roughly the sum of the classical and post-quantum paths because
both signatures are verified and both key exchanges run. Payload counts are JSON with base64 inside, so the
binary fields are inflated by about a third; a binary encoding would shrink the totals proportionally but not
change the ratios by much. The variance of the pqc and hybrid rows is about ten times that of classical,
consistent with ML-DSA's variable-time signing. Memory growth per handshake was negligible (≤ 0.07 MB).
![In-process handshakes](../analysis/figures/handshake_inprocess.png)

### 6.4 Network conditions (RQ3)
Four scenarios were emulated with `tc netem` on both containers' egress (delay split evenly, so the quoted value
is the round-trip time). The "unstable" scenario drops 1 % of packets per direction (about 2 % per round trip).
Each cell is 30 handshakes (after 3 warm-ups). `handshake` includes TCP connection setup plus one request/response;
wire bytes and packets are the client NIC's sent + received counters per handshake plus one application message.

| Scenario | Mode | handshake mean ± std (ms) | median | p95 | success | wire bytes | packets |
|---|---|---|---|---|---|---|---|
| local (RTT ≈ 1 ms) | classical | 7.53 ± 3.95 | 6.33 | 11.74 | 100 % | 2,450 | 16.9 |
| | pqc | 7.55 ± 2.79 | 6.48 | 14.63 | 100 % | 9,708 | 17.0 |
| | hybrid | 8.69 ± 3.42 | 7.28 | 16.33 | 100 % | 9,934 | 17.0 |
| normal (30 ms) | classical | 65.67 ± 2.75 | 64.66 | 70.97 | 100 % | 2,645 | 19.9 |
| | pqc | 73.79 ± 9.46 | 70.65 | 89.18 | 100 % | 10,053 | 22.2 |
| | hybrid | 70.98 ± 5.89 | 69.47 | 83.22 | 100 % | 10,353 | 23.1 |
| high latency (100 ms) | classical | 209.61 ± 6.48 | 207.36 | 219.94 | 100 % | 2,652 | 20.0 |
| | pqc | 208.78 ± 4.34 | 207.22 | 218.93 | 100 % | 10,163 | 23.9 |
| | hybrid | 211.44 ± 6.44 | 210.18 | 222.08 | 100 % | 10,383 | 23.8 |
| unstable (100 ms, ≈2 % loss) | classical | 249.41 ± 123.50 | 207.24 | 612.45 | 100 % | 2,650 | 20.0 |
| | pqc | 216.10 ± 38.80 | 208.57 | 220.63 | 100 % | 10,147 | 23.6 |
| | hybrid | 252.57 ± 194.53 | 209.07 | 327.37 | 100 % | 10,388 | 23.9 |

![Network latency](../analysis/figures/network_latency.png)
![Wire bytes](../analysis/figures/network_wire_bytes.png)

**Latency is dominated by round trips.** Handshake time is close to two round trips plus a fixed overhead of
roughly 6 to 10 ms (HTTP, Python and the container bridge): 65.7 ms at a 30 ms RTT and 209.6 ms at a 100 ms RTT for
the classical mode. On the local network the same handshake takes about 7.5 ms, against 0.57 ms in-process (section 6.3):
the transport and HTTP stack, not the cryptography, set the cost.

**The post-quantum penalty is small and not consistent.** Relative to classical, the mean handshake time differed
by +0.0 ms (pqc) and +1.2 ms (hybrid) locally, +8.1 ms (+12 %) and +5.3 ms (+8 %) at 30 ms, and -0.8 ms and +1.8 ms
at 100 ms. The +8 ms at 30 ms was not reproduced at 100 ms, each cell has only 30 samples, and modes were run in a fixed
order, so we do not attribute it to payload size; a larger interleaved experiment would be needed to tell.

**Wire traffic grows about 4x, not 15x.** Per handshake plus one message the client exchanged 2.5 kB (classical) against
9.7 kB (pqc) and 9.9 to 10.4 kB (hybrid): a ratio of 3.8 to 4.1 in every scenario. The handshake payloads differ by about
15x (section 6.3), but TCP, HTTP headers and acknowledgements add a fixed cost that dominates the small classical exchange.
The post-quantum modes needed about 2 to 4 more packets (22 to 24 versus about 20 in the shaped scenarios); locally the counts
were equal, probably because of segmentation offload on the virtual interface (not verified).

**Loss affected the tail, not the median or the success rate.** All 360 handshakes succeeded, TCP retransmission hid every loss,
and the median in the unstable scenario (207 to 209 ms) equals the loss-free 100 ms median. The tails differ: classical
p95 612 ms, hybrid p95 327 ms with a standard deviation of 195 ms (so a few outliers above the p95), pqc p95 221 ms. With
30 samples per cell and a loss probability of about one percent per packet, these tail differences are dominated by which
packets happened to be dropped; they do not show that one mode handles loss better. In expectation the post-quantum modes send
12 to 20 % more packets and are exposed to slightly more loss events.

**Bandwidth was not emulated.** As a calculation (not a measurement), serialising the handshake payload on a 1 Mbit/s link
takes about 4 ms for classical (528 B) and 62 to 64 ms for pqc and hybrid (7.8 to 8.0 kB); at 256 kbit/s the hybrid
handshake would need about 250 ms for serialisation alone. This is where the size overhead should matter most.

### 6.5 Security tests (RQ5, RQ6)
All 23 tests pass (real liboqs):

| Threat | Result | Tests |
|---|---|---|
| Round trip in all three modes | succeed | `test_roundtrip_all_modes` ×3 |
| Hybrid KDF depends on both secrets, transcript and mode | yes | `test_hybrid_kdf_depends_on_every_input` |
| Modified application ciphertext / reply | rejected (AEAD) | `test_modified_ciphertext_*`, `test_modified_reply_*` |
| Replayed application message | rejected | `test_replayed_application_message_rejected` |
| Reflected message | rejected | `test_reflection_attack_rejected` |
| Replayed ClientHello / old ServerHello | rejected | `test_replayed_client_hello_*`, `test_replayed_server_hello_*` |
| Wrong pinned key (impersonation) | rejected | `test_wrong_pinned_key_impersonation_rejected` |
| Tampered KEM ciphertext in ServerHello | rejected | `test_tampered_kem_ciphertext_*` |
| ML-KEM implicit rejection of garbage ciphertext | yes | `test_mlkem_implicit_rejection_*` |
| Invalid key shares (short, low-order, missing) | rejected | `test_invalid_key_shares_rejected` |
| Modified `supported` / `offered` / `selected` | detected | `test_modified_*_detected` |
| Strict client vs classical-only server; server requiring PQC; policy change | refused; old sessions unaffected | `test_strict_*`, `test_server_*`, `test_client_*` |
| Error injection vs **strict** client | refused | `test_error_injection_fails_against_strict_client` |
| Error injection vs **permissive** client | **downgrade succeeds** | `test_error_injection_forces_downgrade_on_permissive_client` |

The last row is a finding, not a failure of the test suite. Signed transcripts protect every negotiated
field, but the `unsupported_mode` error arrives before any key is established and cannot be authenticated.
A client that permits fallback therefore lets an attacker pick the weakest mode it accepts. Migration
policies should disable fallbacks once the server is known to support the stronger mode.

### 6.6 Live attacks through the attacker container
Ten cases were run over real HTTP through an active man-in-the-middle proxy in a separate container
(`security/mitm_proxy.py`, `security/live_attacks.py`, `experiments/live_attacks.csv`). All 10 behaved as expected.

| Attack | What the attacker does | Client policy | Observed outcome |
|---|---|---|---|
| pass-through | nothing | strict | connected in hybrid; message echoed |
| strip `supported` | rewrites the capability list in the ClientHello | strict | AuthenticationError (transcript signature fails) |
| downgrade `offered` | rewrites the offered mode to classical | strict | DowngradeError |
| tamper `selected` | rewrites the selected mode in the ServerHello | strict | DowngradeError |
| flip KEM ciphertext | flips one bit of the ML-KEM ciphertext | strict | AuthenticationError |
| inject error | injects an unauthenticated `unsupported_mode` | strict | ServerRefused: no connection |
| inject error | same | permissive (minimum classical, fallbacks pqc, classical) | **connected in classical: downgrade succeeded** |
| flip application ciphertext | flips one bit of an encrypted message | strict | server answered `auth_failed` |
| replay message | sends a captured message twice | strict | server answered `replay` |
| replay ClientHello | resends the ClientHello | strict | original session worked; replayed hello answered `replay` |

These results confirm the in-process tests over a real network path. The single successful attack is the
documented policy weakness (section 6.5): an attacker can inject the unauthenticated error and force a client
that permits fallback to downgrade, while a strict client is immune.

## 7. Discussion
1. **Post-quantum cost is mostly bandwidth.** CPU time rose 17 % (pqc) while payload rose almost 15×.
   On the emulated networks (section 6.4) round trips, not size, dominated latency, and TCP hid packet loss from the application; size should matter on bandwidth-limited links, which we did not emulate.
2. **Hybrid is cheap in bytes, not in time.** It adds 228 bytes to PQC-only but about 79 % handshake time here,
   because the implementation verifies two signatures and runs two key exchanges.
3. **Agility is a security surface.** The ability to negotiate modes created the downgrade path in §6.5;
   the defence is policy (minimum mode, no fallbacks), not cryptography.
4. **Timings are indicative.** Different libraries, Python overhead and a single uncontrolled machine
   limit absolute claims; ratios and byte counts are the robust results.
5. **Transport overhead hides part of the cost.** In-process, the post-quantum payload is 15x larger; on the wire the difference is about 4x, and in latency it is within noise at 30 to 100 ms RTT. Conclusions about migration cost depend on the link: constrained or lossy links are where it will show.
6. **Tail behaviour needs larger samples.** 30 handshakes per cell cannot rank modes by tail latency under 2 % loss.

## 8. Limitations
Custom protocol (not TLS 1.3 with the `X25519MLKEM768` hybrid group); server authentication only; pinned keys
without PKI or rotation; no rekeying or resumption (nonce = sequence number); canonical-JSON transcript
encoding; ML-KEM keys are not modulus-checked; no side-channel analysis; small network sample (30 handshakes per mode per scenario, modes run in fixed order, no bandwidth limit emulated);
`liboqs` is a prototyping library at a development version.

## 9. Future work
Binary wire format; mutual authentication; integration with TLS 1.3 hybrid groups via OpenSSL/oqs-provider;
formal modelling of the handshake (e.g. in Tamarin or ProVerif); authenticated error handling or
signed server capability advertisements; larger network matrices and constrained devices.

## Appendix — reproduction
See README. Raw data: `experiments/*.csv`; figures: `analysis/figures/`; summary tables: `experiments/summary.md`.

## References
1. NIST FIPS 203, *Module-Lattice-Based Key-Encapsulation Mechanism Standard* (2024).
2. NIST FIPS 204, *Module-Lattice-Based Digital Signature Standard* (2024).
3. Open Quantum Safe project, liboqs and liboqs-python.
4. NIST CSWP 39, *Considerations for Achieving Cryptographic Agility*.
5. RFC 5869 (HKDF); RFC 7748 (X25519); RFC 8032 (Ed25519); NIST SP 800-38D (GCM).
6. IETF draft-ietf-tls-hybrid-design, *Hybrid key exchange in TLS 1.3*.
