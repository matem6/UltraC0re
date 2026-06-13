#!/usr/bin/env bash
# Build poops shellcode with zig (clang+lld+objcopy) -> poops.bin, then print the Lua hex blob.
# gcc inlines mem* as rep stosq; clang emits calls, so rt.c supplies freestanding mem* (see -fno-builtin).
# Usage: ./build_zig.sh [path-to-lua-to-patch]
#   no arg  -> just builds poops.bin and prints the hex string
#   with arg-> also rewrites the `shellcode = "..."` field in that .lua file
set -euo pipefail
cd "$(dirname "$0")"

ZIG="${ZIG:-$(command -v zig || true)}"
if [ -z "$ZIG" ]; then
  ZIG=$(find "$LOCALAPPDATA/Microsoft/WinGet/Packages" -iname zig.exe 2>/dev/null | head -1 || true)
fi
[ -n "$ZIG" ] || { echo "zig not found (set ZIG=...)"; exit 1; }

NAME=poops
# -fpic (RIP-relative, position-independent): clang -no-pie emits ABSOLUTE refs to the link base
# (0x1000000) for .rodata, which crash when the blob is loaded at SHELLCODE_BASE. gcc -no-pie used
# RIP-relative; clang needs -fpic to match. The shellcode must run at an arbitrary load address.
"$ZIG" cc -target x86_64-linux-none -O3 -std=gnu11 -Wno-int-conversion -masm=intel \
  -nostdlib -fpic -fno-plt -fno-jump-tables -fcf-protection=none -fno-stack-protector \
  -ffreestanding -fno-builtin -Wl,-T,script.ld -Wl,-e,main \
  $NAME.c rt.c -o $NAME.elf
"$ZIG" objcopy -O binary --only-section=.text $NAME.elf $NAME.bin
rm -f $NAME.elf

echo "built $NAME.bin ($(wc -c < $NAME.bin) bytes)" >&2

HEX=$(python3 - "$NAME.bin" <<'PY'
import sys
print(open(sys.argv[1],'rb').read().hex().upper())
PY
)

if [ "${1:-}" != "" ]; then
  python3 - "$1" "$HEX" <<'PY'
import sys,re
path,hex_=sys.argv[1],sys.argv[2]
t=open(path,encoding='utf-8').read()
t2=re.sub(r'(shellcode\s*=\s*")[0-9A-Fa-f]+(")', lambda m:m.group(1)+hex_+m.group(2), t, count=1)
open(path,'w',encoding='utf-8',newline='').write(t2)
print("patched shellcode in",path,file=sys.stderr)
PY
else
  echo "$HEX"
fi
