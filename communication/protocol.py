"""Authenticated hybrid key-establishment protocol "pqhs-v0" + secure channel.

Modes:   classical = X25519 + Ed25519 | pqc = ML-KEM-768 + ML-DSA-65 | hybrid = both.
Flow:    ClientHello (offered mode, key shares) -> ServerHello (selected mode, key shares,
         session id, signatures over the transcript hash of BOTH hellos).
Security properties targeted (see security/threat_model.md):
  * server authentication via pinned long-term keys (hybrid mode: both signatures required)
  * downgrade protection: negotiation fields are covered by the signed transcript, and the
    client refuses any mode below its policy minimum -- no silent fallback
  * replay protection: server rejects reused client randoms; channel uses strictly
    increasing sequence numbers bound into the AEAD nonce and AAD
"""
import base64
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from crypto import primitives as P

VERSION = "pqhs-v0"
MODES = ["classical", "pqc", "hybrid"]
RANK = {"classical": 0, "pqc": 1, "hybrid": 2}


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def unb64(s) -> bytes:
    return base64.b64decode(s, validate=True)


def uses_x25519(mode): return mode in ("classical", "hybrid")
def uses_mlkem(mode): return mode in ("pqc", "hybrid")


class ProtocolError(Exception): pass
class AuthenticationError(ProtocolError): pass     # bad signature / AEAD tag / wrong transcript
class DowngradeError(ProtocolError): pass          # mode mismatch or below policy minimum
class ReplayError(ProtocolError): pass
class ServerRefused(ProtocolError):
    def __init__(self, code): super().__init__(code); self.code = code


# -------------------------------------------------------------- secure channel
class Channel:
    """AES-256-GCM, directional keys, nonce = sequence number, AAD = session|direction|seq."""

    def __init__(self, session_id: bytes, send_key: bytes, recv_key: bytes, role: str):
        self.sid = session_id
        self._send, self._recv = AESGCM(send_key), AESGCM(recv_key)
        self._dir_send = b"C" if role == "client" else b"S"
        self._dir_recv = b"S" if role == "client" else b"C"
        self.send_seq, self.recv_seq = 0, -1

    def _aad(self, direction, seq): return self.sid + direction + seq.to_bytes(8, "big")

    def seal(self, plaintext: bytes) -> dict:
        seq, self.send_seq = self.send_seq, self.send_seq + 1
        ct = self._send.encrypt(seq.to_bytes(12, "big"), plaintext, self._aad(self._dir_send, seq))
        return {"seq": seq, "ct": b64(ct)}

    def open(self, msg: dict) -> bytes:
        try:
            seq, ct = int(msg["seq"]), unb64(msg["ct"])
        except Exception:
            raise AuthenticationError("malformed message")
        if not 0 <= seq < 2 ** 63:
            raise AuthenticationError("bad sequence number")
        if seq <= self.recv_seq:
            raise ReplayError(f"seq {seq} <= {self.recv_seq}")
        try:
            pt = self._recv.decrypt(seq.to_bytes(12, "big"), ct, self._aad(self._dir_recv, seq))
        except InvalidTag:
            raise AuthenticationError("AEAD tag mismatch")
        self.recv_seq = seq
        return pt


# ---------------------------------------------------------------------- server
class ServerIdentity:
    """Long-term signing keys; the public halves are pinned by clients out of band."""

    def __init__(self):
        self.ed_sk, self.ed_pk = P.ed25519_keypair()
        self.dsa, self.dsa_pk = P.mldsa_keypair()

    def public(self) -> dict:
        return {"ed25519": b64(self.ed_pk), "mldsa65": b64(self.dsa_pk)}


class Server:
    def __init__(self, identity: ServerIdentity, supported=None, min_mode="classical"):
        self.identity = identity
        self.supported = list(supported or MODES)
        self.min_mode = min_mode            # may be changed at runtime (policy change)
        self.sessions = {}
        self.seen_randoms = set()

    def _err(self, code):
        return {"error": code, "supported": self.supported, "min_mode": self.min_mode}

    def handle_hello(self, ch: dict) -> dict:
        try:
            if ch.get("version") != VERSION:
                return self._err("bad_version")
            mode = ch.get("offered")
            if mode not in MODES:
                return self._err("bad_mode")
            cr = unb64(ch["client_random"])
            if len(cr) != 32:
                return self._err("bad_random")
            if cr in self.seen_randoms:
                return self._err("replay")
            if mode not in self.supported or RANK[mode] < RANK[self.min_mode]:
                return self._err("unsupported_mode")

            sh = {"version": VERSION, "server_random": b64(os.urandom(32)), "selected": mode,
                  "session_id": b64(os.urandom(16))}
            secrets = []
            if uses_x25519(mode):
                peer = unb64(ch["x25519"])
                if len(peer) != P.X25519_LEN:
                    return self._err("bad_key_share")
                sk, pk = P.x25519_keypair()
                try:
                    secrets.append(P.x25519_shared(sk, peer))
                except ValueError:
                    return self._err("bad_key_share")
                sh["x25519"] = b64(pk)
            if uses_mlkem(mode):
                ek = unb64(ch["mlkem_ek"])
                if len(ek) != P.MLKEM_EK_LEN:
                    return self._err("bad_key_share")
                ct, ss = P.kem_encaps(ek)
                secrets.append(ss)
                sh["mlkem_ct"] = b64(ct)
        except (KeyError, ValueError, TypeError):
            return self._err("malformed")

        th = P.transcript_hash(ch, sh)
        sigs = {}
        if mode in ("classical", "hybrid"):
            sigs["ed25519"] = b64(P.ed25519_sign(self.identity.ed_sk, th))
        if mode in ("pqc", "hybrid"):
            sigs["mldsa65"] = b64(P.mldsa_sign(self.identity.dsa, th))
        keys = P.derive_keys(secrets, th, mode)
        sid = sh["session_id"]
        self.sessions[sid] = Channel(unb64(sid), keys["s2c"], keys["c2s"], "server")
        if len(self.seen_randoms) > 100_000:
            self.seen_randoms.clear()
        self.seen_randoms.add(cr)
        return {**sh, "signatures": sigs}

    def handle_message(self, session_id: str, msg: dict) -> dict:
        chan = self.sessions.get(session_id)
        if chan is None:
            return {"error": "unknown_session"}
        try:
            pt = chan.open(msg)
        except ReplayError:
            return {"error": "replay"}
        except AuthenticationError:
            return {"error": "auth_failed"}
        return chan.seal(b"echo:" + pt)
