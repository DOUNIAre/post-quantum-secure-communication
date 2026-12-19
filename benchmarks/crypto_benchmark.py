"""Micro-benchmarks of the primitives. python -m benchmarks.crypto_benchmark [N]"""
import csv
import json
import os
import platform
import statistics
import sys
import time

import oqs

from crypto import primitives as P

N = int(sys.argv[1]) if len(sys.argv) > 1 else 500
EXP = "experiments"
os.makedirs(EXP, exist_ok=True)
MSG = os.urandom(1024)


def timeit(fn, n=N, warmup=20):
    for _ in range(warmup):
        fn()
    ts = []
    for _ in range(n):
        t0 = time.perf_counter_ns()
        fn()
        ts.append((time.perf_counter_ns() - t0) / 1e3)           # microseconds
    return statistics.mean(ts), statistics.stdev(ts), statistics.median(ts)


rows, sizes = [], []


def rec(scheme, op, fn):
    m, s, med = timeit(fn)
    rows.append([scheme, op, round(m, 2), round(s, 2), round(med, 2), N])
    print(f"{scheme:22s} {op:10s} mean={m:10.1f} us  median={med:10.1f} us")


def size(scheme, what, nbytes):
    sizes.append([scheme, what, nbytes])


# ---- classical
sk_a, pk_a = P.x25519_keypair()
sk_b, pk_b = P.x25519_keypair()
rec("X25519", "keygen", P.x25519_keypair)
rec("X25519", "exchange", lambda: P.x25519_shared(sk_a, pk_b))
size("X25519", "public_key", len(pk_a))
size("X25519", "shared_secret", 32)

esk, epk = P.ed25519_keypair()
esig = P.ed25519_sign(esk, MSG)
rec("Ed25519", "keygen", P.ed25519_keypair)
rec("Ed25519", "sign", lambda: P.ed25519_sign(esk, MSG))
rec("Ed25519", "verify", lambda: P.ed25519_verify(epk, MSG, esig))
size("Ed25519", "public_key", len(epk))
size("Ed25519", "signature", len(esig))

# ---- ML-KEM
for alg in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"):
    kg, owner, enc = oqs.KeyEncapsulation(alg), oqs.KeyEncapsulation(alg), oqs.KeyEncapsulation(alg)
    pk = owner.generate_keypair()
    ct, ss = enc.encap_secret(pk)
    rec(alg, "keygen", kg.generate_keypair)
    rec(alg, "encaps", lambda: enc.encap_secret(pk))
    rec(alg, "decaps", lambda: owner.decap_secret(ct))
    size(alg, "public_key", len(pk))
    size(alg, "ciphertext", len(ct))
    size(alg, "shared_secret", len(ss))

# ---- ML-DSA
for alg in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
    kg, signer, ver = oqs.Signature(alg), oqs.Signature(alg), oqs.Signature(alg)
    pk = signer.generate_keypair()
    sig = signer.sign(MSG)
    rec(alg, "keygen", kg.generate_keypair)
    rec(alg, "sign", lambda: signer.sign(MSG))
    rec(alg, "verify", lambda: ver.verify(MSG, sig, pk))
    size(alg, "public_key", len(pk))
    size(alg, "signature", len(sig))

# ---- composite hybrid (X25519 + ML-KEM-768)
kem_owner, kem_enc = oqs.KeyEncapsulation("ML-KEM-768"), oqs.KeyEncapsulation("ML-KEM-768")
kem_kg = oqs.KeyEncapsulation("ML-KEM-768")
kpk = kem_owner.generate_keypair()
kct, _ = kem_enc.encap_secret(kpk)


def hybrid_keygen():
    P.x25519_keypair(); kem_kg.generate_keypair()


def hybrid_encaps():
    s, _ = P.x25519_keypair(); P.x25519_shared(s, pk_b); kem_enc.encap_secret(kpk)


def hybrid_decaps():
    P.x25519_shared(sk_a, pk_b); kem_owner.decap_secret(kct)


rec("X25519+ML-KEM-768", "keygen", hybrid_keygen)
rec("X25519+ML-KEM-768", "encaps", hybrid_encaps)
rec("X25519+ML-KEM-768", "decaps", hybrid_decaps)
size("X25519+ML-KEM-768", "public_key", 32 + 1184)
size("X25519+ML-KEM-768", "ciphertext", 32 + 1088)

with open(f"{EXP}/crypto_benchmark.csv", "w", newline="") as f:
    w = csv.writer(f); w.writerow(["scheme", "op", "mean_us", "std_us", "median_us", "n"]); w.writerows(rows)
with open(f"{EXP}/crypto_sizes.csv", "w", newline="") as f:
    w = csv.writer(f); w.writerow(["scheme", "object", "bytes"]); w.writerows(sizes)

cpu = "unknown"
try:
    cpu = next(l.split(":", 1)[1].strip() for l in open("/proc/cpuinfo") if l.startswith("model name"))
except Exception:
    pass
json.dump({"python": platform.python_version(), "platform": platform.platform(), "cpu": cpu,
           "liboqs": oqs.oqs_version(), "liboqs_python": oqs.oqs_python_version(), "n_per_op": N},
          open(f"{EXP}/environment.json", "w"), indent=2)
print("saved experiments/crypto_benchmark.csv, crypto_sizes.csv, environment.json")
