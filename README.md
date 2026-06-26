# Classifier-Driven L4S Queue Steering

An eBPF/XDP traffic classifier that steers latency-sensitive flows into the L4S
low-latency queue via ECN marking, evaluated on a DualPI2 bottleneck in a
network-namespace testbed.

## Environment
Ubuntu 25.10, Linux 6.17 (DualPI2 / RFC 9332 mainline). A DualPI2-capable `tc`
(iproute2 7.1) is built from upstream; clang/bpftool for eBPF. Recorded versions:
`results/phase0-environment/env-manifest.txt`.

## Setup
```bash
sudo scripts/build-iproute2.sh     # DualPI2-capable tc into /usr/local
scripts/capture-env.sh             # record environment
scripts/build-bpf.sh               # compile eBPF objects -> build/
```

## Testbed
Three-namespace dumbbell (client — bottleneck — server); the bottleneck applies
HTB rate limiting with DualPI2 as the leaf AQM and netem for base RTT.
```bash
sudo scripts/l4s-dumbbell.sh up    # RATE=… BASE_RTT_MS=… to override
sudo scripts/l4s-dumbbell.sh down
```

## Phases

### Phase 0 — Testbed validation
```bash
sudo scripts/validate-stage1.sh
```
Without marker: pkts_in_c=40136, pkts_in_l=0. With marker: pkts_in_c=6,
pkts_in_l=40915; throughput unchanged. Data: `results/phase0-environment/`.

### Phase 1 — Latency benefit
```bash
sudo scripts/experiment-latency.sh
```
Probe p99 RTT 41.6 → 21.8 ms (~48%) under bulk load, no throughput cost.
Data: `results/phase1-baseline/`.

### Phase 1b — Sweep + flow-completion time
```bash
sudo scripts/sweep-latency.sh
sudo scripts/experiment-fct.sh
```
p99 reduced 22–74% across 12 points (rates 20/50/100/200 Mbit/s, RTT 10/20/50 ms);
short-flow FCT reduced up to 56%. Data: `results/phase1b-sweep/`.

### Phase 2 — In-kernel classifier
```bash
sudo scripts/collect-dataset.sh         # labelled flows -> data/flows.csv
python3 scripts/train_tree.py           # integer decision tree -> data/tree_params.json
sudo scripts/experiment-classifier.sh
```
Per-flow features (BPF hash map) feed an integer decision tree (BPF array map)
that marks latency-sensitive flows in-kernel. Probe p99 RTT: baseline 39.1 ms,
ideal marker 22.0 ms, classifier 21.5 ms. Data: `results/phase2-classifier/`.

## Layout
- `scripts/` — testbed, build, experiment, training
- `src/` — eBPF/XDP and tc-bpf sources
- `data/` — generated dataset and exported tree
- `results/` — per-phase result data (CSV)
