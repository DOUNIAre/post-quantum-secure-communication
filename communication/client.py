
import copy
import json
import os

from crypto import primitives as P
from communication.protocol import (RANK, AuthenticationError, Channel, DowngradeError,
                                    ServerRefused, b64, unb64, uses_mlkem, uses_x25519)


class InProcessTransport:
    """Calls a Server object directly. Hooks (dict -> dict) let tests play man-in-the-middle."""

    def __init__(self, server, on_hello=None, on_server_hello=None, on_message=None, on_reply=None):
        self.server = server
        self.on_hello, self.on_server_hello = on_hello, on_server_hello
        self.on_message, self.on_reply = on_message, on_reply
        self.bytes_out = self.bytes_in = 0

    def hello(self, ch):
        self.bytes_out += len(json.dumps(ch))
        sent = self.on_hello(copy.deepcopy(ch)) if self.on_hello else ch
        resp = self.server.handle_hello(sent)
        if self.on_server_hello:
            resp = self.on_server_hello(copy.deepcopy(resp))
        self.bytes_in += len(json.dumps(resp))
        return resp

    def message(self, session_id, msg):
        self.bytes_out += len(json.dumps(msg))
        sent = self.on_message(copy.deepcopy(msg)) if self.on_message else msg
        resp = self.server.handle_message(session_id, sent)
        if self.on_reply:
            resp = self.on_reply(copy.deepcopy(resp))
        self.bytes_in += len(json.dumps(resp))
        return resp


class HttpTransport:
    """JSON over HTTP (FastAPI server). Byte counters = application payload only."""

    def __init__(self, base_url, timeout=30.0):
        import httpx
        self.http = httpx.Client(base_url=base_url, timeout=timeout)
        self.bytes_out = self.bytes_in = 0

    def _post(self, path, obj):
        data = json.dumps(obj).encode()
        self.bytes_out += len(data)
        r = self.http.post(path, content=data, headers={"content-type": "application/json"})
        self.bytes_in += len(r.content)
        return r.json()

    def hello(self, ch): return self._post("/hello", ch)
    def message(self, session_id, msg): return self._post("/message", {"session_id": session_id, "msg": msg})
    def close(self): self.http.close()


class Client:
    """mode: what we offer. min_mode: policy floor (never accept below it).
    fallbacks: modes to retry with if the server answers 'unsupported_mode' (empty = strict)."""

    def __init__(self, transport, pinned: dict, mode="hybrid", min_mode="hybrid", fallbacks=()):
        self.transport, self.pinned = transport, pinned
        self.mode, self.min_mode, self.fallbacks = mode, min_mode, list(fallbacks)
        self.channel, self.session_id, self.mode_used = None, None, None

    def connect(self):
        if RANK[self.mode] < RANK[self.min_mode]:
            raise DowngradeError("requested mode is below the policy minimum")
        candidates = [self.mode] + [m for m in self.fallbacks if RANK[m] >= RANK[self.min_mode]]
        last = None
        for m in candidates:
            try:
                self._handshake(m)
                return self
            except ServerRefused as e:
                last = e
                if e.code != "unsupported_mode":
                    raise
        raise last

    def _verify_signatures(self, mode, th, sigs):
        def check(ok):
            if not ok:
                raise AuthenticationError("server signature invalid (wrong key or modified transcript)")
        try:
            if mode in ("classical", "hybrid"):
                check(P.ed25519_verify(unb64(self.pinned["ed25519"]), th, unb64(sigs.get("ed25519", ""))))
            if mode in ("pqc", "hybrid"):
                check(P.mldsa_verify(unb64(self.pinned["mldsa65"]), th, unb64(sigs.get("mldsa65", ""))))
        except (ValueError, TypeError):
            raise AuthenticationError("malformed signature")

    def _handshake(self, m):
        ch = {"version": "pqhs-v0", "client_random": b64(os.urandom(32)),
              "supported": [m] + [x for x in self.fallbacks if RANK[x] >= RANK[self.min_mode]],
              "offered": m}
        x_sk, kem = None, None
        if uses_x25519(m):
            x_sk, x_pk = P.x25519_keypair()
            ch["x25519"] = b64(x_pk)
        if uses_mlkem(m):
            kem, ek = P.kem_keypair()
            ch["mlkem_ek"] = b64(ek)
        resp = self.transport.hello(ch)
        if "error" in resp:
            raise ServerRefused(resp["error"])
        sh = {k: v for k, v in resp.items() if k != "signatures"}
        if sh.get("selected") != m:
            raise DowngradeError(f"server selected {sh.get('selected')!r}, client offered {m!r}")
        th = P.transcript_hash(ch, sh)
        self._verify_signatures(m, th, resp.get("signatures", {}))   # BEFORE using key shares
        secrets = []
        try:
            if uses_x25519(m):
                peer = unb64(sh["x25519"])
                if len(peer) != P.X25519_LEN:
                    raise AuthenticationError("bad server key share")
                secrets.append(P.x25519_shared(x_sk, peer))
            if uses_mlkem(m):
                secrets.append(P.kem_decaps(kem, unb64(sh["mlkem_ct"])))
        except (KeyError, ValueError, TypeError):
            raise AuthenticationError("malformed server key share")
        keys = P.derive_keys(secrets, th, m)
        self.session_id = sh["session_id"]
        self.channel = Channel(unb64(self.session_id), keys["c2s"], keys["s2c"], "client")
        self.mode_used = m

    def send(self, plaintext: bytes) -> bytes:
        reply = self.transport.message(self.session_id, self.channel.seal(plaintext))
        if "error" in reply:
            raise ServerRefused(reply["error"])
        return self.channel.open(reply)
