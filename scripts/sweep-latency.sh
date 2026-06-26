#!/usr/bin/env bash
#
# sweep-latency.sh
#
# Phase-1b sweep: repeats the with/without-marker latency comparison across a
# grid of bottleneck rates and base RTTs, showing that the tail-latency benefit
# of L4S steering holds across operating regimes. Probe RTT percentiles and bulk
# throughput are recorded per run; a per-point summary (median p99 and reduction)
# is derived.
#
# Run as root.
#
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DUMBBELL="$ROOT/scripts/l4s-dumbbell.sh"
BPF_OBJ="$ROOT/build/mark_icmp_ect1.o"
OUT="${1:-$ROOT/results/phase1b-sweep}"
DUR="${DUR:-10}"
REPS="${REPS:-3}"
read -ra RATES <<< "${RATES:-20 50 100 200}"   # Mbit/s
read -ra RTTS  <<< "${RTTS:-10 20 50}"          # ms
mkdir -p "$OUT"
csv="$OUT/sweep-runs.csv"
summary="$OUT/sweep-summary.csv"
[ -f "$BPF_OBJ" ] || { echo "missing $BPF_OBJ — run scripts/build-bpf.sh first" >&2; exit 1; }

pctl() {  # <rtt-file> -> "p50 p99 max count"
  python3 - "$1" <<'PY'
import sys, re
r = sorted(float(x) for x in re.findall(r'time=([\d.]+)', open(sys.argv[1]).read()))
def q(p):
    if not r: return 0.0
    k = (len(r)-1)*p/100.0
    f = int(k); c = min(f+1, len(r)-1)
    return r[f] + (r[c]-r[f])*(k-f)
print(f"{q(50):.3f} {q(99):.3f} {(r[-1] if r else 0):.3f} {len(r)}")
PY
}

run_point() {  # rate_mbit rtt_ms marker(on|off) rep
  local rate="$1" rtt="$2" marker="$3" rep="$4"
  RATE="${rate}mbit" BASE_RTT_MS="$rtt" "$DUMBBELL" up >/dev/null
  if [ "$marker" = on ]; then
    ip netns exec mid tc qdisc add dev midh2 clsact
    ip netns exec mid tc filter add dev midh2 egress bpf da obj "$BPF_OBJ" sec tc
  fi
  pkill -x iperf3 2>/dev/null || true; sleep 0.3
  ip netns exec h2 iperf3 -s -D >/dev/null 2>&1; sleep 0.5
  local jf="$OUT/_iperf.json" pf="$OUT/_rtt.txt"
  ip netns exec h1 iperf3 -c 10.0.2.1 -t "$DUR" -J > "$jf" 2>/dev/null &
  local bulk=$!
  sleep 1
  ip netns exec h1 ping -i 0.01 -w "$((DUR-2))" 10.0.2.1 > "$pf" 2>/dev/null || true
  wait "$bulk" 2>/dev/null || true
  pkill -x iperf3 2>/dev/null || true
  local thr_mbps
  thr_mbps=$(grep -oP '"bits_per_second":\s*\K[0-9.]+' "$jf" | tail -n1 | awk '{printf "%.1f",$1/1e6}')
  local p50 p99 mx n; read -r p50 p99 mx n < <(pctl "$pf")
  rm -f "$jf" "$pf"
  printf '%s,%s,%s,%s,%s,%s,%s\n' "$rate" "$rtt" "$marker" "$rep" "$p50" "$p99" "${thr_mbps:-0}" >> "$csv"
}

echo "rate_mbit,rtt_ms,marker,rep,rtt_p50_ms,rtt_p99_ms,bulk_mbps" > "$csv"
total=$(( ${#RATES[@]} * ${#RTTS[@]} )); i=0
for rate in "${RATES[@]}"; do
  for rtt in "${RTTS[@]}"; do
    i=$((i+1)); echo "=== point $i/$total: rate=${rate}mbit rtt=${rtt}ms (x$REPS reps) ==="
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
g=collections.defaultdict(lambda: collections.defaultdict(list))
for x in rows:
    key=(int(x['rate_mbit']), int(x['rtt_ms']), x['marker'])
    g[key]['p99'].append(float(x['rtt_p99_ms']))
    g[key]['bulk'].append(float(x['bulk_mbps']))
print("rate_mbit,rtt_ms,p99_off_ms,p99_on_ms,p99_reduction_pct,bulk_off_mbps,bulk_on_mbps")
pts=sorted({(int(x['rate_mbit']),int(x['rtt_ms'])) for x in rows})
for rate,rtt in pts:
    off=g[(rate,rtt,'off')]; on=g[(rate,rtt,'on')]
    po=statistics.median(off['p99']); pn=statistics.median(on['p99'])
    bo=statistics.median(off['bulk']); bn=statistics.median(on['bulk'])
    red=100*(po-pn)/po if po else 0
    print(f"{rate},{rtt},{po:.1f},{pn:.1f},{red:.0f},{bo:.1f},{bn:.1f}")
PY
[ -n "${SUDO_USER:-}" ] && chown -R "$SUDO_USER:$SUDO_USER" "$OUT" 2>/dev/null || true
echo "[sweep] wrote $csv and $summary"
