#!/usr/bin/env bash
#
# experiment-latency.sh
#
# Phase-1 measurement: latency benefit and throughput cost of classifier-driven
# L4S steering. A bulk CUBIC flow saturates the bottleneck (classic C-queue); a
# concurrent ICMP probe (a latency-sensitive flow) is steered into the L-queue by
# the tc-bpf marker. Each condition (without/with marker) is repeated several
# times, interleaved, to average out virtualization jitter. Per-run probe RTT
# percentiles and bulk throughput are recorded as CSV; a per-condition summary
# (median and range) is derived.
#
# Run as root.
#
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DUMBBELL="$ROOT/scripts/l4s-dumbbell.sh"
BPF_OBJ="$ROOT/build/mark_icmp_ect1.o"
OUT="${1:-$ROOT/results/phase1-baseline}"
DUR="${DUR:-10}"
REPS="${REPS:-5}"
mkdir -p "$OUT"
csv="$OUT/latency-runs.csv"
summary="$OUT/latency-summary.txt"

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

run_case() {  # label marker(on|off) rep
  local label="$1" marker="$2" rep="$3"
  "$DUMBBELL" up >/dev/null
  if [ "$marker" = on ]; then
    ip netns exec mid tc qdisc add dev midh2 clsact
    ip netns exec mid tc filter add dev midh2 egress bpf da obj "$BPF_OBJ" sec tc
  fi
  pkill -x iperf3 2>/dev/null || true; sleep 0.3
  ip netns exec h2 iperf3 -s -D >/dev/null 2>&1; sleep 0.5

  local jf="$OUT/_iperf.json" pf="$OUT/rtt_$label.txt"
  ip netns exec h1 iperf3 -c 10.0.2.1 -t "$DUR" -J > "$jf" 2>/dev/null &
  local bulk=$!
  sleep 1
  ip netns exec h1 ping -i 0.01 -w "$((DUR-2))" 10.0.2.1 > "$pf" 2>/dev/null || true
  wait "$bulk" 2>/dev/null || true
  pkill -x iperf3 2>/dev/null || true

  local thr_bps thr_mbps
  thr_bps=$(grep -oP '"bits_per_second":\s*\K[0-9.]+' "$jf" | tail -n1)
  thr_mbps=$(awk -v b="${thr_bps:-0}" 'BEGIN{printf "%.1f", b/1e6}')
  read -r p50 p99 mx n < <(pctl "$pf")
  rm -f "$jf"
  printf '%s,%s,%s,%s,%s,%s,%s\n' "$label" "$rep" "$p50" "$p99" "$mx" "$thr_mbps" "$n" >> "$csv"
  echo "  [rep $rep] $label: p50=$p50 p99=$p99 bulk=${thr_mbps}Mbit"
}

echo "condition,rep,rtt_p50_ms,rtt_p99_ms,rtt_max_ms,bulk_mbps,probe_count" > "$csv"
for r in $(seq 1 "$REPS"); do
  echo "=== repetition $r/$REPS ==="
  run_case without_marker off "$r"
  run_case with_marker    on  "$r"
done
"$DUMBBELL" down >/dev/null

python3 - "$csv" <<'PY' | tee "$summary"
import sys, csv, statistics, collections
rows = list(csv.DictReader(open(sys.argv[1])))
agg = collections.defaultdict(lambda: collections.defaultdict(list))
for x in rows:
    for k in ('rtt_p50_ms','rtt_p99_ms','bulk_mbps'):
        agg[x['condition']][k].append(float(x[k]))
hdr = f"{'condition':16}{'p50_med':>9}{'p99_med':>9}{'p99_range':>16}{'bulk_med':>10}{'bulk_range':>16}"
print(hdr)
for c in ('without_marker','with_marker'):
    p50=agg[c]['rtt_p50_ms']; p99=agg[c]['rtt_p99_ms']; bk=agg[c]['bulk_mbps']
    rng99=f"[{min(p99):.1f},{max(p99):.1f}]"; rngbk=f"[{min(bk):.1f},{max(bk):.1f}]"
    print(f"{c:16}{statistics.median(p50):9.1f}{statistics.median(p99):9.1f}{rng99:>16}{statistics.median(bk):10.1f}{rngbk:>16}")
PY

[ -n "${SUDO_USER:-}" ] && chown -R "$SUDO_USER:$SUDO_USER" "$OUT" 2>/dev/null || true
echo "[experiment-latency] wrote $csv and $summary"
