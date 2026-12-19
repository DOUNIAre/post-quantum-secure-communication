### Primitive timings (microseconds)

| scheme | op | mean_us | std_us | median_us |
|---|---|---|---|---|
| X25519 | keygen | 51.40 | 9.64 | 48.10 |
| X25519 | exchange | 64.78 | 7.18 | 60.20 |
| Ed25519 | keygen | 55.75 | 13.51 | 53.95 |
| Ed25519 | sign | 54.18 | 22.02 | 51.91 |
| Ed25519 | verify | 151.89 | 14.76 | 145.46 |
| ML-KEM-512 | keygen | 15.10 | 1.31 | 14.88 |
| ML-KEM-512 | encaps | 20.04 | 2.33 | 19.41 |
| ML-KEM-512 | decaps | 17.77 | 3.54 | 17.08 |
| ML-KEM-768 | keygen | 23.86 | 6.24 | 23.71 |
| ML-KEM-768 | encaps | 26.70 | 4.89 | 26.34 |
| ML-KEM-768 | decaps | 28.05 | 7.13 | 27.84 |
| ML-KEM-1024 | keygen | 32.36 | 8.78 | 31.67 |
| ML-KEM-1024 | encaps | 33.91 | 5.43 | 31.63 |
| ML-KEM-1024 | decaps | 38.29 | 5.74 | 37.88 |
| ML-DSA-44 | keygen | 45.17 | 7.85 | 41.84 |
| ML-DSA-44 | sign | 130.03 | 68.43 | 106.46 |
| ML-DSA-44 | verify | 49.14 | 5.70 | 46.33 |
| ML-DSA-65 | keygen | 72.43 | 10.52 | 67.61 |
| ML-DSA-65 | sign | 210.38 | 119.67 | 170.58 |
| ML-DSA-65 | verify | 73.80 | 7.68 | 69.51 |
| ML-DSA-87 | keygen | 111.85 | 13.89 | 106.04 |
| ML-DSA-87 | sign | 249.84 | 124.85 | 211.05 |
| ML-DSA-87 | verify | 115.96 | 16.89 | 110.39 |
| X25519+ML-KEM-768 | keygen | 81.45 | 9.77 | 76.81 |
| X25519+ML-KEM-768 | encaps | 147.73 | 11.64 | 142.02 |
| X25519+ML-KEM-768 | decaps | 93.50 | 10.14 | 88.34 |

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
| classical | 20 | 0.59 | 0.02 | 0.36 | 0.23 | 0.58 | 0.01 | 197 | 331 | 528 | 0.00 | 0.00 |
| pqc | 20 | 0.77 | 0.21 | 0.35 | 0.41 | 0.77 | 0.00 | 1723 | 6059 | 7782 | 30.83 | 1373.86 |
| hybrid | 20 | 1.27 | 0.16 | 0.69 | 0.57 | 1.25 | 0.00 | 1787 | 6223 | 8010 | 115.84 | 1417.05 |

### Network results (handshake_ms: mean/std/median/p95; wire counters per handshake+message)

| scenario | mode | mean | std | median | p95 | success_% | wire_sent | wire_recv | pkts_sent | pkts_recv |
|---|---|---|---|---|---|---|---|---|---|---|
| high_latency | classical | 206.96 | 3.02 | 205.86 | 212.86 | 100.00 | 1427.00 | 1225.00 | 11.00 | 9.00 |
| high_latency | hybrid | 209.45 | 4.44 | 208.57 | 216.98 | 100.00 | 3143.40 | 7246.00 | 12.90 | 11.00 |
| high_latency | pqc | 208.26 | 4.59 | 207.00 | 217.45 | 100.00 | 3077.20 | 7086.00 | 12.87 | 11.00 |
| local | classical | 6.52 | 1.84 | 6.00 | 11.01 | 100.00 | 1290.60 | 1159.00 | 8.93 | 8.00 |
| local | hybrid | 7.98 | 2.39 | 7.16 | 14.38 | 100.00 | 2883.80 | 7054.97 | 8.97 | 8.03 |
| local | pqc | 7.26 | 2.47 | 6.34 | 13.56 | 100.00 | 2822.00 | 6894.97 | 9.00 | 8.03 |
| normal | classical | 68.32 | 4.66 | 67.58 | 79.25 | 100.00 | 1427.00 | 1225.00 | 11.00 | 9.00 |
| normal | hybrid | 68.64 | 3.45 | 67.79 | 75.98 | 100.00 | 3136.80 | 7248.33 | 12.80 | 11.03 |
| normal | pqc | 66.56 | 3.05 | 65.22 | 73.74 | 100.00 | 3081.60 | 7086.00 | 12.93 | 11.00 |
| unstable | classical | 219.90 | 74.41 | 205.72 | 213.38 | 100.00 | 1424.80 | 1222.80 | 10.97 | 8.97 |
| unstable | hybrid | 244.06 | 110.06 | 209.30 | 537.38 | 100.00 | 3138.00 | 7251.20 | 12.80 | 11.07 |
| unstable | pqc | 215.22 | 36.75 | 207.63 | 223.32 | 100.00 | 3082.80 | 7088.20 | 12.93 | 11.03 |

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
