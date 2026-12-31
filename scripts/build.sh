#!/bin/sh
# 构建 c51cc (8051 后端) 与 c251cc (MCS-251 后端) 到 .tmp/build/。
# 源文件列表在 scripts/c51cc.list / scripts/c251cc.list (gcc / clang / tcc 均支持 @list)。
#   CC=gcc scripts/build.sh          # 默认 gcc
#   CC=tcc scripts/build.sh          # tcc
#   scripts/build.sh c51cc           # 只构建指定后端
set -e
cd "$(dirname "$0")/.."

CC=${CC:-gcc}
OPT=${OPT:--O1}
OUTDIR=${OUTDIR:-.tmp/build}
mkdir -p "$OUTDIR"

want="${1:-all}"
if [ "$want" = "all" ] || [ "$want" = "c51cc" ]; then
    $CC $OPT @scripts/c51cc.list -o "$OUTDIR/c51cc"
    echo "built $OUTDIR/c51cc"
fi
if [ "$want" = "all" ] || [ "$want" = "c251cc" ]; then
    $CC $OPT @scripts/c251cc.list -o "$OUTDIR/c251cc"
    echo "built $OUTDIR/c251cc"
fi
