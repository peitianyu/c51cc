#!/bin/sh
# 构建全部产物到 build/。源文件列表在各工程目录内 (@list 响应文件):
#   compiler/c51cc.list   -> build/c51cc        (8051 后端编译器)
#   compiler/c251cc.list  -> build/c251cc       (MCS-251 后端编译器)
#   sim/simcli.list       -> build/c51sim       (统一仿真器 CLI: 8051/251/RISC-V)
#   sim/sim.list          -> build/libc51sim.so (仿真器共享库, sim8051.py 使用)
#
# 用法:
#   scripts/build.sh                    # 构建全部
#   scripts/build.sh c51cc c251cc       # 只构建指定目标
#   CC=tcc scripts/build.sh             # 用 tcc 构建 (libc51sim 需 gcc/clang)
#   OPT=-O2 scripts/build.sh            # 优化级别 (默认 -O1)
set -e
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

CC=${CC:-gcc}
OPT=${OPT:--O1}
OUTDIR=${OUTDIR:-build}
case "$OUTDIR" in
  /*) ;;
  *) OUTDIR="$ROOT/$OUTDIR" ;;
esac
mkdir -p "$OUTDIR"

UNAME_S=$(uname -s 2>/dev/null || echo unknown)
case "$UNAME_S" in
  MINGW*|MSYS*)
    PICFLAG=""; LIBNAME="c51sim.dll"; LIBFLAGS="-shared -Wl,--export-all-symbols" ;;
  Darwin)
    PICFLAG="-fPIC"; LIBNAME="libc51sim.dylib"; LIBFLAGS="-dynamiclib" ;;
  *)
    PICFLAG="-fPIC"; LIBNAME="libc51sim.so"; LIBFLAGS="-shared" ;;
esac

targets="$*"
[ -z "$targets" ] && targets="c51cc c251cc c51sim libc51sim"

for t in $targets; do
  case "$t" in
    c51cc)
      (cd compiler && $CC $OPT @c51cc.list -o "$OUTDIR/c51cc")
      echo "built $OUTDIR/c51cc" ;;
    c251cc)
      (cd compiler && $CC $OPT @c251cc.list -o "$OUTDIR/c251cc")
      echo "built $OUTDIR/c251cc" ;;
    c51sim)
      (cd sim && $CC $OPT @simcli.list -o "$OUTDIR/c51sim")
      echo "built $OUTDIR/c51sim" ;;
    libc51sim)
      (cd sim && $CC $OPT $PICFLAG @sim.list $LIBFLAGS -o "$OUTDIR/$LIBNAME")
      echo "built $OUTDIR/$LIBNAME" ;;
    *)
      echo "unknown target: $t (expected: c51cc c251cc c51sim libc51sim)" >&2
      exit 1 ;;
  esac
done
