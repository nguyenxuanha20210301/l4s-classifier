#!/usr/bin/env bash
#
# collect-dataset.sh
#
# Generates labelled flows of each traffic class and extracts their
# first-N-packet features from the flow_feat BPF map into a CSV for offline
# classifier training. Each class is collected on a freshly attached map (the
# testbed is re-created per class) so the samples are clean.
#
# Run as root.
#
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DUMBBELL="$ROOT/scripts/l4s-dumbbell.sh"
GEN="$ROOT/scripts/gen_traffic.py"
FEAT_OBJ="$ROOT/build/flow_feat.o"
OUT="${1:-$ROOT/data}"
PER_CLASS="${PER_CLASS:-20}"
PORT=5301
mkdir -p "$OUT"
csv="$OUT/flows.csv"
[ -f "$FEAT_OBJ" ] || { echo "missing $FEAT_OBJ — run scripts/build-bpf.sh first" >&2; exit 1; }
[ -f "$GEN" ]      || { echo "missing $GEN" >&2; exit 1; }

extract() {  # label
  bpftool map dump name flows 2>/dev/null > "$OUT/_map.json" || true
  python3 - "$OUT/_map.json" "$1" >> "$csv" <<'PY'
import sys, json
try:
    data = json.load(open(sys.argv[1]))
except Exception:
    sys.exit(0)
label = sys.argv[2]
for e in data:
    v = e.get("value", {})
    if not v:
        continue
    print(f"{v['count']},{v['total_bytes']},{v['min_size']},{v['max_size']},{v['sum_iat_ns']},{label}")
PY
  rm -f "$OUT/_map.json"
}

run_class() {  # class label
  local cls="$1" label="$2"
  "$DUMBBELL" up >/dev/null
  ip netns exec mid tc qdisc add dev midh2 clsact
  ip netns exec mid tc filter add dev midh2 egress bpf da obj "$FEAT_OBJ" sec tc
  pkill -f gen_traffic.py 2>/dev/null || true; sleep 0.2
  ip netns exec h2 python3 "$GEN" server "$PORT" >/dev/null 2>&1 &
  sleep 0.4
  echo "[collect] class=$cls label=$label: $PER_CLASS flows"
  for _ in $(seq 1 "$PER_CLASS"); do
    ip netns exec h1 python3 "$GEN" client 10.0.2.1 "$PORT" "$cls" >/dev/null 2>&1 || true
  done
  sleep 0.3
  extract "$label"
  pkill -f gen_traffic.py 2>/dev/null || true
}

echo "count,total_bytes,min_size,max_size,sum_iat_ns,label" > "$csv"
run_class bulk 0
run_class thin 1
"$DUMBBELL" down >/dev/null
[ -n "${SUDO_USER:-}" ] && chown -R "$SUDO_USER:$SUDO_USER" "$OUT" 2>/dev/null || true
echo "[collect] wrote $csv"; wc -l "$csv"
