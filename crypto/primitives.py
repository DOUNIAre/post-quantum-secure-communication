"""Cryptographic building blocks: classical (X25519/Ed25519), post-quantum (ML-KEM-768 /
ML-DSA-65 via liboqs) and the hybrid key-derivation function.
"""
import hashlib
import json

import oqs
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEM_ALG = "ML-KEM-768"
SIG_ALG = "ML-DSA-65"
MLKEM_EK_LEN = 1184      # FIPS 203, ML-KEM-768 encapsulation key
MLKEM_CT_LEN = 1088      # FIPS 203, ML-KEM-768 ciphertext
X25519_LEN = 32

_RAW = dict(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)


# ---------------------------------------------------------------- classical
def x25519_keypair():
    sk = X25519PrivateKey.generate()
    return sk, sk.public_key().public_bytes(**_RAW)


def x25519_shared(sk, peer_pub: bytes) -> bytes:
    """Raises ValueError on malformed / low-order public keys."""
    return sk.exchange(X25519PublicKey.from_public_bytes(peer_pub))


def ed25519_keypair():
    sk = Ed25519PrivateKey.generate()
    return sk, sk.public_key().public_bytes(**_RAW)


def ed25519_sign(sk, msg: bytes) -> bytes:
    return sk.sign(msg)


def ed25519_verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg)
        return True
    except (InvalidSignature, ValueError):
        return False


# ------------------------------------------------------------ post-quantum
def kem_keypair():
    """Returns (kem_object_holding_secret_key, encapsulation_key_bytes)."""
    kem = oqs.KeyEncapsulation(KEM_ALG)
    return kem, kem.generate_keypair()


def kem_encaps(ek: bytes):
    if len(ek) != MLKEM_EK_LEN:
        raise ValueError("bad ML-KEM encapsulation key length")
    with oqs.KeyEncapsulation(KEM_ALG) as k:
        ct, ss = k.encap_secret(ek)
    return ct, ss


def kem_decaps(kem, ct: bytes) -> bytes:
    if len(ct) != MLKEM_CT_LEN:
        raise ValueError("bad ML-KEM ciphertext length")
    return kem.decap_secret(ct)


def mldsa_keypair():
    sig = oqs.Signature(SIG_ALG)
    return sig, sig.generate_keypair()


def mldsa_sign(sig_obj, msg: bytes) -> bytes:
    return sig_obj.sign(msg)


def mldsa_verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
    try:
        with oqs.Signature(SIG_ALG) as v:
            return bool(v.verify(msg, sig, pk))
    except Exception:          # malformed lengths etc. -> reject
        return False


# ------------------------------------------------------- transcript and KDF
def canon(obj) -> bytes:
    """Canonical JSON bytes (sorted keys, no whitespace). Prototype encoding."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def transcript_hash(client_hello: dict, server_hello_unsigned: dict) -> bytes:
    h = hashlib.sha256()
    h.update(b"pqhs-v0 transcript")
    for part in (canon(client_hello), canon(server_hello_unsigned)):
        h.update(len(part).to_bytes(4, "big"))
        h.update(part)
    return h.digest()


def derive_keys(secrets: list, th: bytes, mode: str) -> dict:
    """Hybrid combiner: HKDF-SHA256 over the length-prefixed concatenation of all
    shared secrets (classical first, then PQ), salted with the transcript hash and
    domain-separated by mode and direction. Two directional 256-bit keys."""
    ikm = b"".join(len(s).to_bytes(2, "big") + s for s in secrets)

    def expand(label: bytes) -> bytes:
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=th,
                    info=b"pqhs-v0|" + mode.encode() + b"|" + label).derive(ikm)
    return {"c2s": expand(b"c2s"), "s2c": expand(b"s2c")}
