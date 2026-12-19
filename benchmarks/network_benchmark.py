"""End-to-end handshake over HTTP. Run inside the client container.
   python -m benchmarks.network_benchmark --scenario local --n 30 --iface eth0 --out experiments/network_results.csv
Wire counters come from the NIC (include TCP/IP headers and retransmissions)."""
import argparse
import csv
import json
import os
import time

import psutil

from communication.client import Client, HttpTransport
from communication.protocol import MODES

ap = argparse.ArgumentParser()
ap.add_argument("--scenario", required=True)
ap.add_argument("--n", type=int, default=30)
ap.add_argument("--iface", default="eth0")
ap.add_argument("--url", default=os.environ.get("PQHS_URL", "http://server:8000"))
ap.add_argument("--keyfile", default=os.environ.get("PQHS_KEYFILE", "keys/server_pub.json"))
ap.add_argument("--timeout", type=float, default=15.0)
ap.add_argument("--out", default="experiments/network_results.csv")
a = ap.parse_args()

for _ in range(60):                                       # wait for the server's key file
    if os.path.exists(a.keyfile):
        break
    time.sleep(1)
pinned = json.load(open(a.keyfile))
os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
new = not os.path.exists(a.out)


def nic():
    c = psutil.net_io_counters(pernic=True)[a.iface]
    return c.bytes_sent, c.bytes_recv, c.packets_sent, c.packets_recv


def one(mode):
    t = HttpTransport(a.url, timeout=a.timeout)
    try:
        n0 = nic(); t0 = time.perf_counter()
        c = Client(t, pinned, mode, mode).connect()
        t1 = time.perf_counter()
        c.send(b"ping")
        t2 = time.perf_counter(); n1 = nic()
        return True, "", (t1 - t0) * 1e3, (t2 - t1) * 1e3, t.bytes_out, t.bytes_in, [y - x for x, y in zip(n0, n1)]
    except Exception as e:                                # noqa: BLE001 (counted as a failed connection)
        n1 = nic()
        return False, type(e).__name__, float("nan"), float("nan"), t.bytes_out, t.bytes_in, [y - x for x, y in zip(n0, n1)]
    finally:
        t.close()


with open(a.out, "a", newline="") as f:
    w = csv.writer(f)
    if new:
        w.writerow(["scenario", "mode", "iter", "ok", "error", "handshake_ms", "first_msg_ms",
                    "payload_out", "payload_in", "wire_sent", "wire_recv", "pkts_sent", "pkts_recv"])
    for mode in MODES:
        for _ in range(3):                                # warm-up, not recorded
            one(mode)
        for i in range(a.n):
            ok, err, hs, fm, po, pi, wire = one(mode)
            w.writerow([a.scenario, mode, i, int(ok), err, round(hs, 3), round(fm, 3), po, pi, *wire])
        f.flush()
        print(f"[{a.scenario}] {mode} done")
