"""In-process handshake cost (no network): bytes, client/server time, CPU, memory.
   python -m benchmarks.handshake_benchmark [N]"""
import csv
import os
import statistics
import sys
import time

import psutil

from communication.client import Client, InProcessTransport
from communication.protocol import MODES, Server, ServerIdentity

N = int(sys.argv[1]) if len(sys.argv) > 1 else 200
os.makedirs("experiments", exist_ok=True)


class TimedServer(Server):
    last_ns = 0

    def handle_hello(self, ch):
        t0 = time.perf_counter_ns()
        r = super().handle_hello(ch)
        self.last_ns = time.perf_counter_ns() - t0
        return r


ident = ServerIdentity()
pinned = ident.public()
proc = psutil.Process()
rows = []
for mode in MODES:
    srv = TimedServer(ident)
    for _ in range(10):                                   # warm-up
        Client(InProcessTransport(srv), pinned, mode, mode).connect()
    srv.sessions.clear()
    tot, cli, ser, bo, bi = [], [], [], [], []
    rss0, cpu0 = proc.memory_info().rss, time.process_time()
    for _ in range(N):
        t = InProcessTransport(srv)
        t0 = time.perf_counter_ns()
        Client(t, pinned, mode, mode).connect()
        total = time.perf_counter_ns() - t0
        tot.append(total / 1e6); ser.append(srv.last_ns / 1e6); cli.append((total - srv.last_ns) / 1e6)
        bo.append(t.bytes_out); bi.append(t.bytes_in)
        srv.sessions.clear()
    cpu_ms = (time.process_time() - cpu0) / N * 1e3
    rss_mb = (proc.memory_info().rss - rss0) / 1e6
    rows.append([mode, N, round(statistics.mean(tot), 3), round(statistics.stdev(tot), 3),
                 round(statistics.mean(cli), 3), round(statistics.mean(ser), 3), round(cpu_ms, 3),
                 round(rss_mb, 2), int(statistics.mean(bo)), int(statistics.mean(bi)),
                 int(statistics.mean(bo)) + int(statistics.mean(bi))])
    print(rows[-1])
with open("experiments/handshake_inprocess.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["mode", "n", "total_ms", "total_std_ms", "client_ms", "server_ms", "cpu_ms_per_handshake",
                "rss_delta_mb", "payload_bytes_out", "payload_bytes_in", "payload_bytes_total"])
    w.writerows(rows)
print("saved experiments/handshake_inprocess.csv (payload bytes = JSON/base64 application bytes)")
