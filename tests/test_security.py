
import copy
import os

import pytest

from communication.client import Client, InProcessTransport
from communication.protocol import (MODES, AuthenticationError, DowngradeError, ReplayError, Server,
                                    ServerIdentity, ServerRefused, b64, unb64)
from crypto import primitives as P

IDENT = ServerIdentity()
PINNED = IDENT.public()


def make(supported=None, min_mode="classical", **hooks):
    server = Server(IDENT, supported, min_mode)
    return server, InProcessTransport(server, **hooks)


def client(t, mode="hybrid", min_mode="hybrid", fallbacks=(), pinned=PINNED):
    return Client(t, pinned, mode, min_mode, fallbacks)


def flip(b64s):
    raw = bytearray(unb64(b64s))
    raw[len(raw) // 2] ^= 1
    return b64(bytes(raw))


# ------------------------------------------------------------- functionality
@pytest.mark.parametrize("mode", MODES)
def test_roundtrip_all_modes(mode):
    _, t = make()
    c = client(t, mode, mode).connect()
    assert c.send(b"hello") == b"echo:hello"
    assert c.send(b"again") == b"echo:again"


def test_hybrid_kdf_depends_on_every_input():
    th, a, b = os.urandom(32), os.urandom(32), os.urandom(32)
    base = P.derive_keys([a, b], th, "hybrid")
    assert P.derive_keys([os.urandom(32), b], th, "hybrid") != base      # classical secret
    assert P.derive_keys([a, os.urandom(32)], th, "hybrid") != base      # PQ secret
    assert P.derive_keys([a, b], os.urandom(32), "hybrid") != base       # transcript
    assert P.derive_keys([a, b], th, "pqc") != base                      # mode label


# --------------------------------------------------- tampering (application)
def test_modified_ciphertext_rejected_by_server():
    server, t = make()
    c = client(t).connect()
    sealed = c.channel.seal(b"pay 1 EUR")
    sealed["ct"] = flip(sealed["ct"])
    assert server.handle_message(c.session_id, sealed) == {"error": "auth_failed"}


def test_modified_reply_rejected_by_client():
    _, t = make(on_reply=lambda r: {**r, "ct": flip(r["ct"])} if "ct" in r else r)
    c = client(t).connect()
    with pytest.raises(AuthenticationError):
        c.send(b"hello")


def test_replayed_application_message_rejected():
    server, t = make()
    c = client(t).connect()
    sealed = c.channel.seal(b"x")
    assert "ct" in server.handle_message(c.session_id, sealed)
    assert server.handle_message(c.session_id, sealed) == {"error": "replay"}


def test_reflection_attack_rejected():
    _, t = make()
    c = client(t).connect()
    with pytest.raises(AuthenticationError):
        c.channel.open(c.channel.seal(b"x"))      # client's own message reflected back


# ------------------------------------------------------ handshake replay/MITM
def test_replayed_client_hello_rejected():
    captured = {}

    def spy(ch):
        captured["ch"] = copy.deepcopy(ch)
        return ch
    server, t = make(on_hello=spy)
    client(t).connect()
    assert server.handle_hello(captured["ch"])["error"] == "replay"


def test_replayed_server_hello_rejected_by_new_client():
    captured = {}

    def spy(r):
        captured["sh"] = copy.deepcopy(r)
        return r
    server, t1 = make(on_server_hello=spy)
    client(t1).connect()
    t2 = InProcessTransport(server, on_server_hello=lambda r: captured["sh"])   # attacker replays
    with pytest.raises(AuthenticationError):
        client(t2).connect()


def test_wrong_pinned_key_impersonation_rejected():
    _, t = make()
    with pytest.raises(AuthenticationError):
        client(t, pinned=ServerIdentity().public()).connect()


def test_tampered_kem_ciphertext_in_server_hello_rejected():
    _, t = make(on_server_hello=lambda r: {**r, "mlkem_ct": flip(r["mlkem_ct"])} if "mlkem_ct" in r else r)
    with pytest.raises(AuthenticationError):
        client(t).connect()


def test_mlkem_implicit_rejection_on_garbage_ciphertext():
    kem, ek = P.kem_keypair()
    ct, ss = P.kem_encaps(ek)
    assert P.kem_decaps(kem, os.urandom(P.MLKEM_CT_LEN)) != ss


# ----------------------------------------------------------- invalid material
def test_invalid_key_shares_rejected():
    server, _ = make()
    hello = lambda **kw: {"version": "pqhs-v0", "client_random": b64(os.urandom(32)),
                          "supported": ["hybrid"], "offered": "hybrid", **kw}
    good_x = b64(P.x25519_keypair()[1])
    assert server.handle_hello(hello(x25519=good_x, mlkem_ek=b64(b"short")))["error"] == "bad_key_share"
    assert server.handle_hello(hello(x25519=b64(bytes(32)), mlkem_ek=b64(os.urandom(P.MLKEM_EK_LEN))))["error"] == "bad_key_share"
    assert server.handle_hello(hello(x25519=good_x))["error"] == "malformed"       # missing ML-KEM key


# ------------------------------------------------------ negotiation/downgrade
def test_modified_supported_list_detected():
    _, t = make(on_hello=lambda ch: {**ch, "supported": ["classical"]})
    with pytest.raises(AuthenticationError):
        client(t).connect()


def test_modified_offered_mode_detected():
    _, t = make(on_hello=lambda ch: {**ch, "offered": "classical"})
    with pytest.raises(DowngradeError):
        client(t).connect()


def test_modified_selected_mode_detected():
    _, t = make(on_server_hello=lambda r: {**r, "selected": "classical"} if "selected" in r else r)
    with pytest.raises(DowngradeError):
        client(t).connect()


def test_strict_client_refuses_classical_only_server():
    _, t = make(supported=["classical"])
    with pytest.raises(ServerRefused) as e:
        client(t, "hybrid", "hybrid").connect()
    assert e.value.code == "unsupported_mode"


def test_server_requiring_pqc_refuses_classical_client():
    _, t = make(min_mode="pqc")
    with pytest.raises(ServerRefused):
        client(t, "classical", "classical").connect()


def test_client_requiring_pqc_refuses_classical_only_server():
    _, t = make(supported=["classical"])
    with pytest.raises(ServerRefused):
        client(t, "pqc", "pqc").connect()


def test_server_policy_change_blocks_new_classical_but_not_existing():
    server, t = make()
    old = client(t, "classical", "classical").connect()
    server.min_mode = "hybrid"
    with pytest.raises(ServerRefused):
        client(t, "classical", "classical").connect()
    assert old.send(b"still ok") == b"echo:still ok"


# Documented POLICY weakness (finding for RQ5): the error message is unauthenticated, so an
# attacker can inject 'unsupported_mode'. A permissive client falls back; a strict one does not.
def _inject(r):
    return {"error": "unsupported_mode"} if r.get("selected") in ("hybrid", "pqc") else r


def test_error_injection_forces_downgrade_on_permissive_client():
    _, t = make(on_server_hello=_inject)
    c = client(t, "hybrid", "classical", fallbacks=["pqc", "classical"]).connect()
    assert c.mode_used == "classical"          # attack succeeds against a permissive policy


def test_error_injection_fails_against_strict_client():
    _, t = make(on_server_hello=_inject)
    with pytest.raises(ServerRefused):
        client(t, "hybrid", "hybrid").connect()
