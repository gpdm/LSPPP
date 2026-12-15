#!/usr/bin/env bash
set -euo pipefail

case "${1:-}" in
    TASM|WATCOM) ;;
    *)
        echo "Usage: $0 TASM|WATCOM" >&2
        exit 1
        ;;
esac

ROOT=$(cd "$(dirname "$0")" && pwd)
SRC="$ROOT/build/$1"
OUT="$ROOT/build/$1-UPX"

if ! command -v upx >/dev/null 2>&1; then
    echo "Error: UPX not found in PATH." >&2
    exit 1
fi

for file in LSPPP.EXE README.TXT COPYING; do
    if [[ ! -s "$SRC/$file" ]]; then
        echo "Error: Missing or empty $SRC/$file" >&2
        exit 1
    fi
done

mkdir -p "$OUT"
cp "$SRC/LSPPP.EXE" "$SRC/README.TXT" "$SRC/COPYING" "$OUT/"

# Keep the decompression routine compatible with 8086/8088 CPUs.
upx --best --8086 "$OUT/LSPPP.EXE"
upx -t "$OUT/LSPPP.EXE"

echo "Compressed build complete: $OUT"
