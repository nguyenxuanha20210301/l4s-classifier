#!/usr/bin/env bash
#
# experiment-classifier.sh
#
# Phase-2 evaluation: does the in-kernel feature-based classifier deliver the
# same latency benefit as an ideal (oracle) marker? A bulk CUBIC flow loads the
# bottleneck; a thin TCP probe (lat_probe.py) is the latency-sensitive flow. Its
# round-trip-time distribution is measured under three conditions — no steering,
# an ideal port marker that steers the probe directly, and the trained classifier
# that must recognise the probe from its features — repeated and summarised by
# median. The first samples (during which the classifier is still accumulating
# its feature window) are excluded so the comparison reflects steady state.
#
# Run as root.
#
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DUMBBELL="$ROOT/scripts/l4s-dumbbell.sh"
PORT_OBJ="$ROOT/build/mark_port_ect1.o"
CLF_OBJ="$ROOT/build/classify_mark.o"
PROBE="$ROOT/scripts/lat_probe.py"
LOADER="$ROOT/scripts/load_tree.py"
PARAMS="$ROOT/data/tree_params.json"
OUT="${1:-$ROOT/results/phase2-classifier}"
COUNT="${COUNT:-200}"
INTERVAL="${INTERVAL:-3}"
SKIP="${SKIP:-15}"
BULK_T="${BULK_T:-14}"
REPS="${REPS:-3}"
PPORT=5202
BPORT=5201
mkdir -p "$OUT"
csv="$OUT/classifier-runs.csv"
summary="$OUT/classifier-summary.csv"
for f in "$PORT_OBJ" "$CLF_OBJ" "$PROBE" "$LOADER" "$PARAMS"; do
  [ -f "$f" ] || { echo "missing $f" >&2; exit 1; }
done

pctl() {  # <rtt-file> <skip> -> "p50 p99 count"
  python3 - "$1" "$2" <<'PY'
import sys
vals=[float(x) for x in open(sys.argv[1]).read().split() if x.strip()]
skip=int(sys.argv[2])
r=sorted(vals[skip:]) if len(vals) > skip else sorted(vals)
def q(p):
    if not r: return 0.0
    k=(len(r)-1)*p/100.0; f=int(k); c=min(f+1,len(r)-1)
    return r[f]+(r[c]-r[f])*(k-f)
print(f"{q(50):.3f} {q(99):.3f} {len(r)}")
PY
}

run_case() {  # label  marker(none|port|classify)  rep
  local label="$1" marker="$2" rep="$3"
  "$DUMBBELL" up >/dev/null
  [ "$marker" != none ] && ip netns exec mid tc qdisc add dev midh2 clsact
  case "$marker" in
    port)     ip netns exec mid tc filter add dev midh2 egress bpf da obj "$PORT_OBJ" sec tc ;;
    classify) ip netns exec mid tc filter add dev midh2 egress bpf da obj "$CLF_OBJ" sec tc
              python3 "$LOADER" "$PARAMS" >/dev/null ;;
  esac
  pkill -x iperf3 2>/dev/null || true; pkill -f lat_probe.py 2>/dev/null || true; sleep 0.3
  ip netns exec h2 iperf3 -s -p "$BPORT" -D >/dev/null 2>&1
  ip netns exec h2 python3 "$PROBE" server "$PPORT" >/dev/null 2>&1 &
  sleep 0.5
  ip netns exec h1 iperf3 -c 10.0.2.1 -p "$BPORT" -t "$BULK_T" >/dev/null 2>&1 &
  local bulk=$!
  sleep 1
  local pf="$OUT/_rtt.txt"
  ip netns exec h1 python3 "$PROBE" client 10.0.2.1 "$PPORT" "$COUNT" "$INTERVAL" > "$pf" 2>/dev/null || true
  kill "$bulk" 2>/dev/null || true; wait "$bulk" 2>/dev/null || true
  pkill -x iperf3 2>/dev/null || true; pkill -f lat_probe.py 2>/dev/null || true
  local p50 p99 n; read -r p50 p99 n < <(pctl "$pf" "$SKIP")
  rm -f "$pf"
  printf '%s,%s,%s,%s,%s\n' "$label" "$rep" "$p50" "$p99" "$n" >> "$csv"
  echo "  [rep $rep] $label: p50=$p50 p99=$p99 (n=$n)"
}

echo "condition,rep,rtt_p50_ms,rtt_p99_ms,probe_count" > "$csv"
for r in $(seq 1 "$REPS"); do
  echo "=== repetition $r/$REPS ==="
  run_case baseline        none     "$r"
  run_case ideal_marker    port     "$r"
  run_case real_classifier classify "$r"
done
"$DUMBBELL" down >/dev/null

python3 - "$csv" <<'PY' | tee "$summary"
import sys, csv, statistics, collections
rows=list(csv.DictReader(open(sys.argv[1])))
agg=collections.defaultdict(lambda: collections.defaultdict(list))
for x in rows:
    agg[x['condition']]['p50'].append(float(x['rtt_p50_ms']))
    agg[x['condition']]['p99'].append(float(x['rtt_p99_ms']))
print("condition,p50_med_ms,p99_med_ms,p99_range_ms")
for c in ('baseline','ideal_marker','real_classifier'):
    p99=agg[c]['p99']
    if not p99: continue
    print(f"{c},{statistics.median(agg[c]['p50']):.1f},{statistics.median(p99):.1f},[{min(p99):.1f}-{max(p99):.1f}]")
PY
[ -n "${SUDO_USER:-}" ] && chown -R "$SUDO_USER:$SUDO_USER" "$OUT" 2>/dev/null || true
echo "[classifier] wrote $csv and $summary"
