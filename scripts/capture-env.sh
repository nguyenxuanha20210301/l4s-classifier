#!/usr/bin/env bash
#
# capture-env.sh
#
# Records the exact software environment (distribution, kernel, traffic-control
# tooling, compiler/eBPF toolchain) and checks the kernel-module and congestion-
# control prerequisites. Output is written under results/phase0-environment for
# reproducibility and report traceability.
#
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${1:-$ROOT/results/phase0-environment}"
mkdir -p "$OUT"

manifest="$OUT/env-manifest.txt"
{
  echo "Environment manifest"
  echo "generated_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo
  echo "[host]"
  echo "distro:  $(. /etc/os-release && echo "$PRETTY_NAME")"
  echo "kernel:  $(uname -r)"
  echo "arch:    $(uname -m)"
  echo
  echo "[toolchain]"
  echo "tc:       $(tc -V 2>&1)"
  echo "tc_path:  $(command -v tc)"
  echo "ip:       $(ip -V 2>&1 | head -n1)"
  echo "clang:    $(clang --version 2>/dev/null | head -n1)"
  echo "bpftool:  $(bpftool version 2>&1 | head -n1)"
  echo "gcc:      $(gcc --version 2>/dev/null | head -n1)"
  echo "python3:  $(python3 --version 2>&1)"
  echo
  echo "[kernel modules]"
  for m in sch_dualpi2 tcp_dctcp; do
    if modinfo "$m" >/dev/null 2>&1; then
      echo "$m: present"
    else
      echo "$m: MISSING"
    fi
  done
  echo
  echo "[congestion control available]"
  sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null || echo "n/a"
} > "$manifest"

pip freeze 2>/dev/null | grep -iE '^(scikit-learn|numpy|pandas|matplotlib)=' \
  > "$OUT/python-packages.txt" || true

echo "[capture-env] wrote $manifest"
