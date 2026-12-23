# Post-Quantum Secure Communication Framework

A research prototype that compares **classical**, **post-quantum** and **hybrid** key establishment in a
small client/server system, and tests it against active attackers (downgrade, replay, tampering,
impersonation).

| Mode | Key establishment | Server authentication |
|---|---|---|
| `classical` | X25519 | Ed25519 |
| `pqc` | ML-KEM-768 | ML-DSA-65 |
| `hybrid` | X25519 + ML-KEM-768 (HKDF over both secrets) | Ed25519 **and** ML-DSA-65 |

Session traffic: AES-256-GCM with directional keys, sequence-number nonces and replay protection.
Negotiation is covered by a signed transcript and clients enforce a minimum mode (no silent fallback).

> **Security notice.** This is a research prototype. The protocol is custom (not TLS), unreviewed and
> unaudited; it uses liboqs, a prototyping library. Do not use it to protect real data.

Full write-up: [`research/report.md`](research/report.md) · Threat model: [`security/threat_model.md`](security/threat_model.md)

## Key results (single machine, in-process, 200 handshakes per mode)
| Mode | Handshake time (mean ± std) | Payload bytes (hello messages) | vs classical |
|---|---|---|---|
| classical | 0.573 ± 0.011 ms | 528 | 1× time, 1× bytes |
| pqc | 0.672 ± 0.117 ms | 7,782 | 1.17× time, 14.7× bytes |
| hybrid | 1.200 ± 0.130 ms | 8,010 | 2.09× time, 15.2× bytes |

- The cost of post-quantum authentication and key exchange is dominated by **bytes** (ML-DSA signatures
  3,309 B, ML-KEM keys/ciphertexts 1,184/1,088 B), not CPU.
- Hybrid adds only 228 bytes (+2.9 %) over PQC-only, but about +79 % handshake time in this implementation
  (both signatures are verified).
- 23 security tests pass (tampering, replay, reflection, downgrade, impersonation, invalid key material).
- **Finding:** the `unsupported_mode` error is unauthenticated; an active attacker can inject it and force a
  client that permits fallback down to classical. Strict clients (`min_mode = hybrid`, no fallbacks) are immune.
- Network (netem) and live-attack results: see the report, section 6.4/6.6.

## Layout
```
crypto/primitives.py        X25519, Ed25519, ML-KEM-768, ML-DSA-65 (liboqs), transcript hash, hybrid KDF
communication/protocol.py   handshake (client/server messages), secure channel, errors
communication/client.py     client + transports (in-process with attacker hooks, HTTP)
communication/server.py     FastAPI server
security/                   threat model, MITM proxy, live attack runner
tests/test_security.py      23 security tests
benchmarks/                 primitive, handshake and network benchmarks, netem scenario script
analysis/results.py         plots and summary tables
experiments/                raw CSV results
Dockerfile, docker-compose.yml   server / client / attacker containers (liboqs pinned)
```

## Setup (Linux)
Build liboqs from source (no distribution package on Arch):
```bash
git clone https://github.com/open-quantum-safe/liboqs.git && cd liboqs && git checkout f555bd2
cmake -S . -B build -GNinja -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON -DCMAKE_INSTALL_PREFIX=$HOME/.local
cmake --build build -j"$(nproc)" && cmake --build build --target install
export LD_LIBRARY_PATH=$HOME/.local/lib:$LD_LIBRARY_PATH
```
Then:
```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```
(Reported results use liboqs 0.18.0-dev at commit f555bd2 with liboqs-python 0.17.0 at commit 6cdf588;
liboqs warns about the minor-version difference.)

## Run
```bash
python -m pytest -v tests/                       # security tests
uvicorn communication.server:app --port 8000     # terminal 1 (single worker)
python -m communication.demo_client              # terminal 2
python -m benchmarks.crypto_benchmark 500
python -m benchmarks.handshake_benchmark 200
docker compose up -d --build                     # server, client, attacker containers
benchmarks/run_netem_scenarios.sh 30             # 1 / 30 / 100 ms RTT, 100 ms + loss
docker compose exec -T client python -m security.live_attacks
python -m analysis.results                       # figures + experiments/summary.md
```

## Limitations
Server-authenticated only; pinned keys, no PKI or rotation; JSON/base64 wire format inflates payload by
about a third; no rekeying or session resumption; ML-KEM keys are length-checked but not FIPS 203
modulus-checked; timings are from one machine and include Python overhead.
