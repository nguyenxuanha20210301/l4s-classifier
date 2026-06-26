#!/usr/bin/env bash
#
# experiment-fct.sh
#
# Phase-1b FCT measurement: flow-completion-time benefit of L4S steering for a
# short latency-sensitive flow. A bulk CUBIC flow saturates the bottleneck
# (C-queue); a short flow on a target port is steered into the L-queue by a
# port-based tc-bpf marker. The short flow's data-transfer completion time is
# measured with a dedicated TCP probe (scripts/fct_probe.py, which excludes
# connection-setup and control-channel overhead) with and without the marker
# across the rate/RTT grid, repeated, and summarised by median. The short flow
# uses DCTCP when available so it responds correctly to L-queue marking.
#
# Run as root.
#
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DUMBBELL="$ROOT/scripts/l4s-dumbbell.sh"
BPF_OBJ="$ROOT/build/mark_port_ect1.o"
PROBE="$ROOT/scripts/fct_probe.py"
OUT="${1:-$ROOT/results/phase1b-sweep}"
NBYTES="${NBYTES:-262144}"
CC="${CC:-dctcp}"
BULK_T="${BULK_T:-12}"
REPS="${REPS:-3}"
PORT=5202
read -ra RATES <<< "${RATES:-20 50 100 200}"
read -ra RTTS  <<< "${RTTS:-10 20 50}"
mkdir -p "$OUT"
csv="$OUT/fct-runs.csv"; summary="$OUT/fct-summary.csv"
[ -f "$BPF_OBJ" ] || { echo "missing $BPF_OBJ — run scripts/build-bpf.sh first" >&2; exit 1; }
[ -f "$PROBE" ]   || { echo "missing $PROBE" >&2; exit 1; }

cleanup_procs() { pkill -x iperf3 2>/dev/null || true; pkill -f fct_probe.py 2>/dev/null || true; }

run_point() {  # rate rtt marker rep
  local rate="$1" rtt="$2" marker="$3" rep="$4"
  RATE="${rate}mbit" BASE_RTT_MS="$rtt" "$DUMBBELL" up >/dev/null
  if [ "$marker" = on ]; then
    ip netns exec mid tc qdisc add dev midh2 clsact
    ip netns exec mid tc filter add dev midh2 egress bpf da obj "$BPF_OBJ" sec tc
  fi
  cleanup_procs; sleep 0.3
  ip netns exec h2 iperf3 -s -p 5201 -D >/dev/null 2>&1
  ip netns exec h2 python3 "$PROBE" server "$PORT" >/dev/null 2>&1 &
  sleep 0.6
  ip netns exec h1 iperf3 -c 10.0.2.1 -p 5201 -t "$BULK_T" >/dev/null 2>&1 &
  local bulk=$!
  sleep 1
  local fct
  fct=$(ip netns exec h1 python3 "$PROBE" client 10.0.2.1 "$PORT" "$NBYTES" "$CC" 2>/dev/null)
  kill "$bulk" 2>/dev/null || true; wait "$bulk" 2>/dev/null || true
  cleanup_procs
  printf '%s,%s,%s,%s,%s\n' "$rate" "$rtt" "$marker" "$rep" "${fct:-0}" >> "$csv"
}

echo "rate_mbit,rtt_ms,marker,rep,fct_ms" > "$csv"
total=$(( ${#RATES[@]} * ${#RTTS[@]} )); i=0
for rate in "${RATES[@]}"; do
  for rtt in "${RTTS[@]}"; do
    i=$((i+1)); echo "=== point $i/$total: rate=${rate}mbit rtt=${rtt}ms (size=${NBYTES}B cc=${CC}) ==="
    for rep in $(seq 1 "$REPS"); do
      run_point "$rate" "$rtt" off "$rep"
      run_point "$rate" "$rtt" on  "$rep"
    done
  done
done
"$DUMBBELL" down >/dev/null

python3 - "$csv" <<'PY' | tee "$summary"
import sys, csv, statistics, collections
rows=list(csv.DictReader(open(sys.argv[1])))
g=collections.defaultdict(list)
for x in rows:
    g[(int(x['rate_mbit']),int(x['rtt_ms']),x['marker'])].append(float(x['fct_ms']))
print("rate_mbit,rtt_ms,fct_off_ms,fct_on_ms,fct_reduction_pct")
for rate,rtt in sorted({(int(x['rate_mbit']),int(x['rtt_ms'])) for x in rows}):
    fo=statistics.median(g[(rate,rtt,'off')]); fn=statistics.median(g[(rate,rtt,'on')])
    red=100*(fo-fn)/fo if fo else 0
    print(f"{rate},{rtt},{fo:.1f},{fn:.1f},{red:.0f}")
PY
[ -n "${SUDO_USER:-}" ] && chown -R "$SUDO_USER:$SUDO_USER" "$OUT" 2>/dev/null || true
echo "[fct] wrote $csv and $summary"
