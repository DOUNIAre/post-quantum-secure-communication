"""Live attacks through the attacker container.
   docker compose exec -T client python -m security.live_attacks"""
import csv
import json
import os

import httpx

from communication.client import Client, HttpTransport

PROXY = os.environ.get("PQHS_PROXY", "http://attacker:8001")
pinned = json.load(open(os.environ.get("PQHS_KEYFILE", "keys/server_pub.json")))
STRICT = dict(mode="hybrid", min_mode="hybrid", fallbacks=())
PERMISSIVE = dict(mode="hybrid", min_mode="classical", fallbacks=("pqc", "classical"))

# (attack, client policy name, policy, expected outcome)
CASES = [
    ("passthrough", "strict", STRICT, "OK:hybrid"),
    ("strip_supported", "strict", STRICT, "AuthenticationError"),
    ("downgrade_offer", "strict", STRICT, "DowngradeError"),
    ("tamper_selected", "strict", STRICT, "DowngradeError"),
    ("flip_kem_ct", "strict", STRICT, "AuthenticationError"),
    ("inject_error", "strict", STRICT, "ServerRefused"),
    ("inject_error", "permissive", PERMISSIVE, "OK:classical"),     # documented policy weakness
    ("flip_app_ct", "strict", STRICT, "ServerRefused"),               # server answers auth_failed
    ("replay_message", "strict", STRICT, "ServerRefused"),            # server answers replay
    ("replay_client_hello", "strict", STRICT, "OK:hybrid"),           # + server must answer 'replay'
]

rows = []
for attack, pname, pol, expected in CASES:
    httpx.post(f"{PROXY}/_attack", json={"attack": attack})
    t = HttpTransport(PROXY)
    try:
        c = Client(t, pinned, **pol).connect()
        c.send(b"payload")
        observed = f"OK:{c.mode_used}"
    except Exception as e:                                         # noqa: BLE001
        observed = type(e).__name__
    finally:
        t.close()
    log = httpx.get(f"{PROXY}/_log").json()
    ok = observed == expected
    if attack == "replay_client_hello":
        ok = ok and any(x[1] == "replay" for x in log)
    rows.append([attack, pname, expected, observed, "PASS" if ok else "FAIL", json.dumps(log)])
    print(f"{attack:22s} {pname:10s} expected={expected:22s} observed={observed:22s} {'PASS' if ok else 'FAIL'} {log}")

os.makedirs("experiments", exist_ok=True)
with open("experiments/live_attacks.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["attack", "client_policy", "expected", "observed", "result", "proxy_log"])
    w.writerows(rows)
httpx.post(f"{PROXY}/_attack", json={"attack": "passthrough"})
