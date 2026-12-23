### Primitive timings (microseconds)

| scheme | op | mean_us | std_us | median_us |
|---|---|---|---|---|
| X25519 | keygen | 50.86 | 5.41 | 48.07 |
| X25519 | exchange | 63.05 | 6.37 | 60.15 |
| Ed25519 | keygen | 52.08 | 6.85 | 48.60 |
| Ed25519 | sign | 52.48 | 8.06 | 48.83 |
| Ed25519 | verify | 149.86 | 11.45 | 145.33 |
| ML-KEM-512 | keygen | 14.55 | 1.37 | 14.30 |
| ML-KEM-512 | encaps | 18.07 | 2.62 | 18.33 |
| ML-KEM-512 | decaps | 18.26 | 3.58 | 17.24 |
| ML-KEM-768 | keygen | 21.74 | 2.93 | 20.76 |
| ML-KEM-768 | encaps | 25.04 | 3.93 | 23.24 |
| ML-KEM-768 | decaps | 27.12 | 3.70 | 27.62 |
| ML-KEM-1024 | keygen | 33.54 | 11.80 | 30.74 |
| ML-KEM-1024 | encaps | 40.65 | 12.68 | 34.49 |
| ML-KEM-1024 | decaps | 37.42 | 5.84 | 34.22 |
| ML-DSA-44 | keygen | 47.10 | 7.58 | 43.16 |
| ML-DSA-44 | sign | 133.86 | 80.42 | 105.43 |
| ML-DSA-44 | verify | 48.55 | 5.29 | 45.79 |
| ML-DSA-65 | keygen | 70.24 | 8.20 | 66.63 |
| ML-DSA-65 | sign | 204.95 | 125.42 | 164.78 |
| ML-DSA-65 | verify | 76.08 | 15.81 | 69.09 |
| ML-DSA-87 | keygen | 111.99 | 21.65 | 104.79 |
| ML-DSA-87 | sign | 253.27 | 141.68 | 207.55 |
| ML-DSA-87 | verify | 112.70 | 21.00 | 104.93 |
| X25519+ML-KEM-768 | keygen | 79.44 | 7.82 | 76.04 |
| X25519+ML-KEM-768 | encaps | 146.36 | 11.91 | 141.46 |
| X25519+ML-KEM-768 | decaps | 91.68 | 8.09 | 88.16 |

### Object sizes (bytes)

| scheme | object | bytes |
|---|---|---|
| X25519 | public_key | 32 |
| X25519 | shared_secret | 32 |
| Ed25519 | public_key | 32 |
| Ed25519 | signature | 64 |
| ML-KEM-512 | public_key | 800 |
| ML-KEM-512 | ciphertext | 768 |
| ML-KEM-512 | shared_secret | 32 |
| ML-KEM-768 | public_key | 1184 |
| ML-KEM-768 | ciphertext | 1088 |
| ML-KEM-768 | shared_secret | 32 |
| ML-KEM-1024 | public_key | 1568 |
| ML-KEM-1024 | ciphertext | 1568 |
| ML-KEM-1024 | shared_secret | 32 |
| ML-DSA-44 | public_key | 1312 |
| ML-DSA-44 | signature | 2420 |
| ML-DSA-65 | public_key | 1952 |
| ML-DSA-65 | signature | 3309 |
| ML-DSA-87 | public_key | 2592 |
| ML-DSA-87 | signature | 4627 |
| X25519+ML-KEM-768 | public_key | 1216 |
| X25519+ML-KEM-768 | ciphertext | 1120 |

### In-process handshake cost

| mode | n | total_ms | total_std_ms | client_ms | server_ms | cpu_ms_per_handshake | rss_delta_mb | payload_bytes_out | payload_bytes_in | payload_bytes_total | time_overhead_vs_classical_% | bytes_overhead_vs_classical_% |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| classical | 200 | 0.57 | 0.01 | 0.35 | 0.22 | 0.57 | 0.07 | 197 | 331 | 528 | 0.00 | 0.00 |
| pqc | 200 | 0.67 | 0.12 | 0.32 | 0.35 | 0.67 | 0.03 | 1723 | 6059 | 7782 | 17.28 | 1373.86 |
| hybrid | 200 | 1.20 | 0.13 | 0.64 | 0.56 | 1.19 | 0.02 | 1787 | 6223 | 8010 | 109.42 | 1417.05 |

### Network results (handshake_ms: mean/std/median/p95; wire counters per handshake+message)

| scenario | mode | mean | std | median | p95 | success_% | wire_sent | wire_recv | pkts_sent | pkts_recv |
|---|---|---|---|---|---|---|---|---|---|---|
| high_latency | classical | 209.61 | 6.48 | 207.36 | 219.94 | 100.00 | 1427.00 | 1225.00 | 11.00 | 9.00 |
| high_latency | hybrid | 211.44 | 6.44 | 210.18 | 222.08 | 100.00 | 3136.80 | 7246.00 | 12.80 | 11.00 |
| high_latency | pqc | 208.78 | 4.34 | 207.22 | 218.93 | 100.00 | 3075.00 | 7088.33 | 12.83 | 11.03 |
| local | classical | 7.53 | 3.95 | 6.33 | 11.74 | 100.00 | 1290.60 | 1159.00 | 8.93 | 8.00 |
| local | hybrid | 8.69 | 3.42 | 7.28 | 16.33 | 100.00 | 2886.00 | 7048.00 | 9.00 | 8.00 |
| local | pqc | 7.55 | 2.79 | 6.48 | 14.63 | 100.00 | 2819.80 | 6888.00 | 8.97 | 8.00 |
| normal | classical | 65.67 | 2.75 | 64.66 | 70.97 | 100.00 | 1420.40 | 1225.00 | 10.90 | 9.00 |
| normal | hybrid | 70.98 | 5.89 | 69.47 | 83.22 | 100.00 | 3086.20 | 7266.90 | 12.03 | 11.10 |
| normal | pqc | 73.79 | 9.46 | 70.65 | 89.18 | 100.00 | 2982.60 | 7070.60 | 11.43 | 10.77 |
| unstable | classical | 249.41 | 123.50 | 207.24 | 612.45 | 100.00 | 1425.20 | 1225.00 | 10.97 | 9.00 |
| unstable | hybrid | 252.57 | 194.53 | 209.07 | 327.37 | 100.00 | 3142.40 | 7246.00 | 12.87 | 11.00 |
| unstable | pqc | 216.10 | 38.80 | 208.57 | 220.63 | 100.00 | 3056.40 | 7090.80 | 12.53 | 11.07 |

### Live attacks

| attack | client_policy | expected | observed | result |
|---|---|---|---|---|
| passthrough | strict | OK:hybrid | OK:hybrid | PASS |
| strip_supported | strict | AuthenticationError | AuthenticationError | PASS |
| downgrade_offer | strict | DowngradeError | DowngradeError | PASS |
| tamper_selected | strict | DowngradeError | DowngradeError | PASS |
| flip_kem_ct | strict | AuthenticationError | AuthenticationError | PASS |
| inject_error | strict | ServerRefused | ServerRefused | PASS |
| inject_error | permissive | OK:classical | OK:classical | PASS |
| flip_app_ct | strict | ServerRefused | ServerRefused | PASS |
| replay_message | strict | ServerRefused | ServerRefused | PASS |
| replay_client_hello | strict | OK:hybrid | OK:hybrid | PASS |
