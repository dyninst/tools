#!/bin/bash
# Build the rewrite mutatees into $1 (default: ./mut-out). $CC (default gcc), -O1, frame pointers kept.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-$PWD/mut-out}
mkdir -p "$out"
CC=${CC:-gcc}
F="-O1 -g -fno-omit-frame-pointer"
$CC $F -o "$out/m1" "$here/m1.c"
$CC $F -no-pie -o "$out/m1.nopie" "$here/m1.c"
$CC $F -fPIC -shared -o "$out/libcheck.so" "$here/libcheck.c"
$CC $F -fPIC -shared -o "$out/libfar.so" "$here/libfar.c"
# RUNPATH, not RPATH: LD_LIBRARY_PATH must be able to put a rewritten libfar.so first.
$CC $F -o "$out/far_main" "$here/far_main.c" -L"$out" -lfar -Wl,--enable-new-dtags
if [ "$(uname -m)" = x86_64 ]; then  # x86_64-only layouts and inline asm
  # #2577 A: -O0 leaf with red-zone locals and its data at 8 GiB; the C runtime stays low.
  $CC -O0 -g -fno-pie -fno-asynchronous-unwind-tables -fno-unwind-tables -c -o "$out/rz_hi.o" "$here/rz_hi.c"
  $CC -O0 -g -fno-pie -mcmodel=large -c -o "$out/rz_main.o" "$here/rz_main.c"
  $CC -no-pie -o "$out/redzone" "$out/rz_main.o" "$out/rz_hi.o" \
      -Wl,--section-start=.hitext=0x200000000,--section-start=.hidata=0x200100000,--section-start=.hibss=0x200200000
  rm -f "$out/rz_hi.o" "$out/rz_main.o"
  # A short xmm-only callee, and a function with live xmm arguments.
  $CC -O2 -fomit-frame-pointer -fPIC -shared -o "$out/libclob.so" "$here/libclob.c"
  $CC $F -o "$out/fpr" "$here/fpr.c"
fi
if [ "$(uname -m)" = aarch64 ]; then
  # #2534: fpcr/nzcv saves in an all-registers tramp.
  # -rdynamic: an aarch64 rewrite of a PIE calls record() through a JUMP_SLOT against its own
  # symbol, so it must be in .dynsym (#2654, tracked upstream).
  $CC $F -rdynamic -o "$out/spr" "$here/spr.c"
fi
echo "$out"
