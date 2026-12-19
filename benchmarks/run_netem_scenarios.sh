#!/usr/bin/env bash
# Run on the HOST after `docker compose up -d --build`.  Usage: benchmarks/run_netem_scenarios.sh [N]
# Scenario latency = round-trip time: delay is applied on BOTH containers' egress (RTT/2 each).
# 'unstable' = 100 ms RTT + 1% loss per direction (~2% round-trip).
set -euo pipefail
N=${1:-30}
OUT=experiments/network_results.csv
mkdir -p experiments && rm -f "$OUT"
declare -A DELAY=( [local]=0.5 [normal]=15 [high_latency]=50 [unstable]=50 )
declare -A LOSS=(  [local]=0   [normal]=0  [high_latency]=0  [unstable]=1 )
apply() { for s in server client; do docker compose exec -T "$s" tc qdisc replace dev eth0 root netem delay "${DELAY[$1]}ms" loss "${LOSS[$1]}%"; done; }
clear_netem() { for s in server client; do docker compose exec -T "$s" tc qdisc del dev eth0 root 2>/dev/null || true; done; }
trap clear_netem EXIT
for sc in local normal high_latency unstable; do
  echo "=== scenario: $sc (RTT ~ $(echo "${DELAY[$sc]}*2" | bc) ms, loss/dir ${LOSS[$sc]}%)"
  apply "$sc"
  docker compose exec -T client python -m benchmarks.network_benchmark --scenario "$sc" --n "$N" --iface eth0 --out "$OUT"
done
echo "done -> $OUT"
