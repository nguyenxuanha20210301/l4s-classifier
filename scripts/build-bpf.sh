#!/usr/bin/env bash
#
# build-bpf.sh
#
# Compiles the project's eBPF/XDP and tc-bpf C sources (src/*.c) into object
# files under build/, using clang's BPF target. The architecture-specific uapi
# include directory is added explicitly because the bpf target does not search
# the Debian/Ubuntu multiarch path, where <asm/*.h> lives.
#
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="$ROOT/src"
OUT="$ROOT/build"
CLANG="${CLANG:-clang}"

ARCH_INC="$(gcc -print-multiarch 2>/dev/null || true)"
[ -n "$ARCH_INC" ] || ARCH_INC="$(uname -m)-linux-gnu"

CFLAGS=(-O2 -g -Wall -target bpf -I"/usr/include/$ARCH_INC")

mkdir -p "$OUT"
shopt -s nullglob
count=0
for f in "$SRC"/*.c; do
  obj="$OUT/$(basename "${f%.c}").o"
  echo "[build-bpf] $f -> $obj"
  "$CLANG" "${CFLAGS[@]}" -c "$f" -o "$obj"
  count=$((count + 1))
done
[ "$count" -gt 0 ] || echo "[build-bpf] warning: no sources found in $SRC"
echo "[build-bpf] compiled $count object(s)"
