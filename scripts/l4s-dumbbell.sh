#!/usr/bin/env bash
#
# l4s-dumbbell.sh
#
# Network-namespace dumbbell testbed for classifier-driven L4S queue steering.
# Three namespaces emulate a client, an edge/bottleneck node, and a server,
# connected by veth links. The bottleneck applies a rate limit (HTB) with the
# DualPI2 dual-queue coupled AQM (RFC 9332) as the leaf qdisc; base RTT is
# emulated with netem. Hardware offloads are disabled on every interface so
# per-packet queueing behaviour is observed faithfully.
#
# Requires Linux >= 6.17 (mainline DualPI2), iproute2, ethtool.
# Usage: sudo ./l4s-dumbbell.sh {up|down|status}
#
# Environment overrides:
#   RATE         bottleneck rate            (default 100mbit)
#   BASE_RTT_MS  emulated base RTT, ms      (default 20)
#   AQM_MODE     DualPI2 ECN mode           (default: kernel default)
#
set -euo pipefail

RATE="${RATE:-100mbit}"
BASE_RTT_MS="${BASE_RTT_MS:-20}"
AQM_MODE="${AQM_MODE:-}"
HALF_RTT=$(( BASE_RTT_MS / 2 ))

require_root() { [ "$(id -u)" -eq 0 ] || { echo "Must run as root." >&2; exit 1; }; }

disable_offloads() {   # namespace, interface
  ip netns exec "$1" ethtool -K "$2" tso off gso off gro off lro off >/dev/null 2>&1 || true
}

up() {
  require_root
  down >/dev/null 2>&1 || true

  ip netns add h1
  ip netns add mid
  ip netns add h2

  ip link add h1mid type veth peer name midh1
  ip link add midh2 type veth peer name h2mid
  ip link set h1mid netns h1
  ip link set midh1 netns mid
  ip link set midh2 netns mid
  ip link set h2mid netns h2

  ip -n h1  addr add 10.0.1.1/24   dev h1mid
  ip -n mid addr add 10.0.1.254/24 dev midh1
  ip -n mid addr add 10.0.2.254/24 dev midh2
  ip -n h2  addr add 10.0.2.1/24   dev h2mid

  for entry in "h1 lo" "h1 h1mid" "mid lo" "mid midh1" "mid midh2" "h2 lo" "h2 h2mid"; do
    set -- $entry
    ip -n "$1" link set "$2" up
  done

  ip -n h1 route add default via 10.0.1.254
  ip -n h2 route add default via 10.0.2.254
  ip netns exec mid sysctl -qw net.ipv4.ip_forward=1

  disable_offloads h1 h1mid
  disable_offloads mid midh1
  disable_offloads mid midh2
  disable_offloads h2 h2mid

  # Emulated propagation delay, split across both directions.
  ip netns exec h1 tc qdisc add dev h1mid root netem delay "${HALF_RTT}ms"
  ip netns exec h2 tc qdisc add dev h2mid root netem delay "${HALF_RTT}ms"

  # Forward-path bottleneck: HTB rate limiter with DualPI2 as the leaf AQM.
  ip netns exec mid tc qdisc add dev midh2 root handle 1: htb default 10
  ip netns exec mid tc class add dev midh2 parent 1: classid 1:10 htb rate "$RATE" quantum 1514
  ip netns exec mid tc qdisc add dev midh2 parent 1:10 handle 10: dualpi2 ${AQM_MODE}

  # Allow ECN negotiation; per-flow congestion control is set per experiment.
  ip netns exec h1 sysctl -qw net.ipv4.tcp_ecn=1
  ip netns exec h2 sysctl -qw net.ipv4.tcp_ecn=1

  echo "[up] topology ready: h1(10.0.1.1) -- mid -- h2(10.0.2.1)"
  echo "     bottleneck=${RATE}  base_rtt=${BASE_RTT_MS}ms  dualpi2_mode=${AQM_MODE:-default}"
}

down() {
  require_root
  for ns in h1 mid h2; do ip netns del "$ns" 2>/dev/null || true; done
  echo "[down] topology removed"
}

status() {
  echo "=== bottleneck qdisc (mid: midh2) ==="
  ip netns exec mid tc -s qdisc show dev midh2 || true
  echo
  echo "=== client congestion control / ECN (h1) ==="
  ip netns exec h1 sysctl net.ipv4.tcp_congestion_control net.ipv4.tcp_ecn || true
}

case "${1:-}" in
  up)     up ;;
  down)   down ;;
  status) status ;;
  *) echo "usage: $0 {up|down|status}" >&2; exit 1 ;;
esac
