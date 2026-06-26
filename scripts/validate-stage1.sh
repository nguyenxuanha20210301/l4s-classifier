#!/usr/bin/env bash
#
# validate-stage1.sh
#
# Stage-1 validation for the L4S testbed. Over an identical workload it contrasts
# two conditions — without the ECT(1) marker and with it — and records DualPI2
# queue and marking statistics as CSV. This demonstrates that the tc-bpf marker
# steers traffic from the classic C-queue into the low-latency L-queue, the
# mechanism underlying classifier-driven L4S steering.
#
# Run as root. CSV columns:
#   condition, pkts_in_c, pkts_in_l, ecn_mark, maxq, throughput_bps
#
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DUMBBELL="$ROOT/scripts/l4s-dumbbell.sh"
BPF_OBJ="$ROOT/build/mark_ect1.o"
OUT="${1:-$ROOT/results/phase0-environment}"
DUR="${DUR:-5}"
mkdir -p "$OUT"
csv="$OUT/stage1-queue-stats.csv"

[ -f "$BPF_OBJ" ] || { echo "missing $BPF_OBJ — run scripts/build-bpf.sh first" >&2; exit 1; }

field() {  # field-name  (reads current dualpi2 stats on midh2)
  ip netns exec mid tc -s qdisc show dev midh2 | grep -oP "$1 \K[0-9]+" | head -n1
}

run_case() {  # label  marker(on|off)
  local label="$1" marker="$2"
  "$DUMBBELL" up >/dev/null
  if [ "$marker" = on ]; then
    ip netns exec mid tc qdisc add dev midh2 clsact
    ip netns exec mid tc filter add dev midh2 egress bpf da obj "$BPF_OBJ" sec tc
  fi
  pkill -x iperf3 2>/dev/null || true; sleep 0.3
  ip netns exec h2 iperf3 -s -D >/dev/null 2>&1; sleep 0.5
  local thr
  thr=$(ip netns exec h1 iperf3 -c 10.0.2.1 -t "$DUR" -J \
        | grep -oP '"bits_per_second":\s*\K[0-9.]+' | tail -n1)
  pkill -x iperf3 2>/dev/null || true
  local pc pl em mq
  pc=$(field pkts_in_c); pl=$(field pkts_in_l); em=$(field ecn_mark); mq=$(field maxq)
  printf '%s,%s,%s,%s,%s,%.0f\n' \
    "$label" "${pc:-0}" "${pl:-0}" "${em:-0}" "${mq:-0}" "${thr:-0}" | tee -a "$csv"
}

echo "condition,pkts_in_c,pkts_in_l,ecn_mark,maxq,throughput_bps" > "$csv"
run_case without_marker off
run_case with_marker    on
"$DUMBBELL" down >/dev/null
[ -n "${SUDO_USER:-}" ] && chown "$SUDO_USER:$SUDO_USER" "$csv" 2>/dev/null || true
echo "[validate-stage1] wrote $csv"
