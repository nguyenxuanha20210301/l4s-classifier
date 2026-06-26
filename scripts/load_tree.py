#!/usr/bin/env python3
#
# load_tree.py — loads the exported integer decision tree (data/tree_params.json)
# into the classifier's BPF array map 'tree', one node per array slot, so the
# in-kernel program can walk it. Run as root.
#
import json, struct, subprocess, sys

PARAMS = sys.argv[1] if len(sys.argv) > 1 else "data/tree_params.json"
MAP    = sys.argv[2] if len(sys.argv) > 2 else "tree"

params = json.load(open(PARAMS))
nodes = params["nodes"]
for i, n in enumerate(nodes):
    key = struct.pack("<I", i)
    val = struct.pack("<qiiII",
                      int(n.get("threshold", 0)),
                      int(n["feature"]),
                      int(n.get("value", 0)),
                      int(n.get("left", 0)),
                      int(n.get("right", 0)))
    kb = " ".join(f"0x{b:02x}" for b in key)
    vb = " ".join(f"0x{b:02x}" for b in val)
    subprocess.run(f"bpftool map update name {MAP} key {kb} value {vb}",
                   shell=True, check=True)
print(f"loaded {len(nodes)} tree nodes into map '{MAP}'")
