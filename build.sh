#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
SRC="$ROOT/src"
BUILD="$ROOT/build"
DIST="$ROOT/build/WATCOM"
PATCH="$ROOT/patches/openwatcom.patch"

# Open Watcom must already be installed and configured in PATH.
# The system patch utility is also required.
for tool in wasm wlink patch; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        printf 'Error: Required tool %s not found in PATH.\n' "$tool" >&2
        exit 1
    fi
done

if [[ ! -f "$PATCH" ]]; then
    printf 'Error: Compatibility patch not found: %s\n' "$PATCH" >&2
    exit 1
fi

# Keep the module order from the original Borland MAKEFILE.
modules=(tsr arp bootp cmdline connect dialer ipcp lcp log md5
         papchap pkt portfol ppp statem vjcomp)

mkdir -p "$DIST"
WORK=$(mktemp -d "$DIST/work.XXXXXXXX")
trap 'rm -rf "$WORK"' EXIT

# Stage lowercase filenames to match the DOS include directives on Linux.
# Do not modify the original source or create case aliases in src/.
for source in "$SRC"/*.ASM "$SRC"/*.ASI; do
    name=$(basename "$source" | tr '[:upper:]' '[:lower:]')
    # Normalize DOS line endings for the unified diff.
    tr -d '\r' < "$source" > "$WORK/$name"
done

cd "$WORK"

# Apply the Open Watcom compatibility patch only to staged sources.
printf 'Applying Open Watcom compatibility patch\n'
patch -p1 -F 0 -f < "$PATCH"

# Start in 8086 mode; retain the original CPU directives in the sources.
# EXE selects the original DOS executable configuration.
for module in "${modules[@]}"; do
    printf 'Assembling %s.asm\n' "$module"
    wasm -0 -zcm=tasm -dEXE -fo="$module.obj" "$module.asm"
done

# Keep resident code first, followed by its boundary and transient code.
# The stack follows the code, as required by the original EXE startup.
{
    printf '%s\n' 'format dos' 'name LSPPP.EXE' 'option map=LSPPP.MAP' 'option nocaseexact'
    printf '%s\n' 'order clname CODE segment TSR segment RESFLAG segment CONFIG clname STACK'
    for module in "${modules[@]}"; do
        printf 'file %s.obj\n' "$module"
    done
} > lsppp.lnk

printf 'Linking LSPPP.EXE\n'
wlink @lsppp.lnk

# Publish only after both tools have completed successfully.
test -s LSPPP.EXE
test -s LSPPP.MAP
cp LSPPP.EXE LSPPP.MAP "$DIST/"
cp $SRC/README.TXT "$DIST/"
cp $SRC/COPYING "$DIST/"
printf 'Build complete: %s/LSPPP.EXE\n' "$DIST"
