import warnings
warnings.filterwarnings("ignore")
import oqs
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

print("KEMs available:", [k for k in oqs.get_enabled_kem_mechanisms() if "ML-KEM" in k])
print("Sigs available:", [s for s in oqs.get_enabled_sig_mechanisms() if "ML-DSA" in s])

with oqs.KeyEncapsulation("ML-KEM-768") as server, \
     oqs.KeyEncapsulation("ML-KEM-768") as client:
    pk = server.generate_keypair()
    ct, ss_client = client.encap_secret(pk)
    ss_server = server.decap_secret(ct)
    print("ML-KEM-768 OK:", ss_client == ss_server, "pk bytes:", len(pk), "ct bytes:", len(ct))

with oqs.Signature("ML-DSA-65") as signer, oqs.Signature("ML-DSA-65") as verifier:
    pk = signer.generate_keypair()
    sig = signer.sign(b"hello")
    print("ML-DSA-65 OK:", verifier.verify(b"hello", sig, pk), "sig bytes:", len(sig))

a, b = X25519PrivateKey.generate(), X25519PrivateKey.generate()
print("X25519 OK:", a.exchange(b.public_key()) == b.exchange(a.public_key()))
