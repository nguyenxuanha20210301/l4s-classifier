#!/usr/bin/env bash
#
# build-iproute2.sh
#
# Builds and installs a current iproute2 from upstream stable into /usr/local.
# The distribution package on this system (iproute2 6.16) predates the DualPI2
# tc module, so its `tc` can neither encode DualPI2 options nor decode DualPI2
# statistics (L-/C-queue occupancy, ECN/step marks). A current iproute2 adds the
# dualpi2 qdisc module and remains backward compatible with the running kernel.
# The distribution package is left in place; the new binaries take precedence
# through /usr/local/sbin in PATH.
#
set -euo pipefail

SRC_DIR="${SRC_DIR:-$HOME/build}"
PREFIX="${PREFIX:-/usr/local}"
REPO="https://git.kernel.org/pub/scm/network/iproute2/iproute2.git"

sudo apt-get install -y libmnl-dev libelf-dev libbpf-dev bison flex pkg-config gcc make git

mkdir -p "$SRC_DIR"
cd "$SRC_DIR"
[ -d iproute2 ] || git clone "$REPO"
cd iproute2
git fetch --tags --quiet || true
tag="$(git tag | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -1)"
git checkout --quiet "$tag"
echo "[build] iproute2 $tag ($(git rev-parse --short HEAD))"

make PREFIX="$PREFIX" SBINDIR="$PREFIX/sbin" -j"$(nproc)"
sudo make PREFIX="$PREFIX" SBINDIR="$PREFIX/sbin" install
sudo ldconfig
echo "[build] installed: $(command -v tc)"
