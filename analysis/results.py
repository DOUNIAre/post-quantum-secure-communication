"""Plots + markdown summary tables from experiments/*.csv.   python -m analysis.results"""
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

EXP, FIG = "experiments", os.path.join("analysis", "figures")
os.makedirs(FIG, exist_ok=True)
summary = []


def md(df, title):
    cols = list(df.columns)
    lines = [f"### {title}", "", "| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    for _, r in df.iterrows():
        lines.append("| " + " | ".join(f"{v:.2f}" if isinstance(v, float) else str(v) for v in r) + " |")
    summary.append("\n".join(lines) + "\n")


def crypto():
    p = f"{EXP}/crypto_benchmark.csv"
    if not os.path.exists(p):
        return
    df = pd.read_csv(p)
    pv = df.pivot(index="scheme", columns="op", values="mean_us")
    ax = pv.plot(kind="bar", logy=True, figsize=(12, 5))
    ax.set_ylabel("mean time per operation (us, log)"); ax.set_title("Primitive benchmarks")
    plt.xticks(rotation=45, ha="right"); plt.tight_layout()
    plt.savefig(f"{FIG}/crypto_timings.png", dpi=150); plt.close()
    md(df[["scheme", "op", "mean_us", "std_us", "median_us"]], "Primitive timings (microseconds)")
    s = pd.read_csv(f"{EXP}/crypto_sizes.csv")
    sp = s.pivot(index="scheme", columns="object", values="bytes")
    ax = sp.plot(kind="bar", logy=True, figsize=(12, 5))
    ax.set_ylabel("bytes (log)"); ax.set_title("Key, ciphertext and signature sizes")
    plt.xticks(rotation=45, ha="right"); plt.tight_layout()
    plt.savefig(f"{FIG}/crypto_sizes.png", dpi=150); plt.close()
    md(s, "Object sizes (bytes)")


def inprocess():
    p = f"{EXP}/handshake_inprocess.csv"
    if not os.path.exists(p):
        return
    df = pd.read_csv(p)
    fig, ax = plt.subplots(1, 2, figsize=(10, 4))
    ax[0].bar(df["mode"], df["total_ms"], yerr=df["total_std_ms"], capsize=3)
    ax[0].set_ylabel("handshake CPU time (ms)"); ax[0].set_title("In-process handshake time")
    ax[1].bar(df["mode"], df["payload_bytes_total"])
    ax[1].set_ylabel("payload bytes"); ax[1].set_title("Handshake payload (JSON/base64)")
    plt.tight_layout(); plt.savefig(f"{FIG}/handshake_inprocess.png", dpi=150); plt.close()
    base = df.set_index("mode")
    df["time_overhead_vs_classical_%"] = (df["total_ms"] / base.loc["classical", "total_ms"] - 1) * 100
    df["bytes_overhead_vs_classical_%"] = (df["payload_bytes_total"] / base.loc["classical", "payload_bytes_total"] - 1) * 100
    md(df, "In-process handshake cost")


def network():
    p = f"{EXP}/network_results.csv"
    if not os.path.exists(p):
        return
    d = pd.read_csv(p)
    order = [s for s in ["local", "normal", "high_latency", "unstable"] if s in set(d.scenario)]
    ok = d[d.ok == 1]
    g = ok.groupby(["scenario", "mode"]).handshake_ms.agg(["mean", "std", "median"]).reset_index()
    g["p95"] = ok.groupby(["scenario", "mode"]).handshake_ms.quantile(0.95).values
    g["success_%"] = (d.groupby(["scenario", "mode"]).ok.mean().values * 100)
    w = ok.groupby(["scenario", "mode"])[["wire_sent", "wire_recv", "pkts_sent", "pkts_recv"]].mean().reset_index()
    g = g.merge(w, on=["scenario", "mode"])
    fig, ax = plt.subplots(figsize=(9, 4.5))
    width = 0.25
    for i, mode in enumerate(["classical", "pqc", "hybrid"]):
        s = g[g["mode"] == mode].set_index("scenario").reindex(order)
        ax.bar([x + i * width for x in range(len(order))], s["mean"], width, yerr=s["std"], capsize=3, label=mode)
    ax.set_xticks([x + width for x in range(len(order))]); ax.set_xticklabels(order)
    ax.set_ylabel("handshake latency (ms)"); ax.set_title("Handshake latency under emulated networks")
    ax.legend(); plt.tight_layout(); plt.savefig(f"{FIG}/network_latency.png", dpi=150); plt.close()
    fig, ax = plt.subplots(figsize=(7, 4))
    loc = g[g.scenario == order[0]].set_index("mode")
    ax.bar(loc.index, loc["wire_sent"] + loc["wire_recv"]); ax.set_ylabel("bytes on the wire per handshake + 1 message")
    ax.set_title("Wire bytes incl. TCP/IP headers (client NIC)")
    plt.tight_layout(); plt.savefig(f"{FIG}/network_wire_bytes.png", dpi=150); plt.close()
    md(g.round(2), "Network results (handshake_ms: mean/std/median/p95; wire counters per handshake+message)")


crypto(); inprocess(); network()
live = f"{EXP}/live_attacks.csv"
if os.path.exists(live):
    md(pd.read_csv(live)[["attack", "client_policy", "expected", "observed", "result"]], "Live attacks")
open(f"{EXP}/summary.md", "w").write("\n".join(summary))
print("saved figures to analysis/figures and tables to experiments/summary.md")
