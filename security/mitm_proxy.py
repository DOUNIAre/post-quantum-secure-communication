"""Active man-in-the-middle proxy (attacker container). Sits between client and server and
applies the attack selected via POST /_attack.  FOR LOCAL SECURITY EXPERIMENTS ONLY."""
import base64
import os

import httpx
from fastapi import FastAPI

UPSTREAM = os.environ.get("UPSTREAM", "http://server:8000")
up = httpx.Client(base_url=UPSTREAM, timeout=30)
STATE = {"attack": "passthrough", "log": []}
app = FastAPI(title="pqhs MITM proxy")


def flip(b64s):
    raw = bytearray(base64.b64decode(b64s))
    raw[len(raw) // 2] ^= 1
    return base64.b64encode(bytes(raw)).decode()


@app.post("/_attack")
def set_attack(body: dict):
    STATE["attack"], STATE["log"] = body["attack"], []
    return {"attack": STATE["attack"]}


@app.get("/_log")
def get_log():
    return STATE["log"]


@app.post("/hello")
def hello(ch: dict):
    a = STATE["attack"]
    if a == "strip_supported":
        ch["supported"] = ["classical"]
    if a == "downgrade_offer":
        ch["offered"] = "classical"
    r = up.post("/hello", json=ch).json()
    if a == "tamper_selected" and "selected" in r:
        r["selected"] = "classical"
    if a == "flip_kem_ct" and "mlkem_ct" in r:
        r["mlkem_ct"] = flip(r["mlkem_ct"])
    if a == "inject_error" and r.get("selected") in ("hybrid", "pqc"):
        return {"error": "unsupported_mode"}
    if a == "replay_client_hello":
        STATE["log"].append(["replayed_hello_server_answer", up.post("/hello", json=ch).json().get("error")])
    return r


@app.post("/message")
def message(body: dict):
    a, msg = STATE["attack"], body["msg"]
    if a == "flip_app_ct":
        msg = {**msg, "ct": flip(msg["ct"])}
    r = up.post("/message", json={**body, "msg": msg}).json()
    if a == "replay_message":
        r2 = up.post("/message", json={**body, "msg": msg}).json()
        STATE["log"].append(["replayed_message_server_answer", r2.get("error")])
        return r2
    return r
