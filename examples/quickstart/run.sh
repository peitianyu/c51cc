#!/bin/sh
# 一键编译并运行 quickstart 示例 (c251 + c51)
# 自动定位二进制: 发布包 ../../bin, 仓库构建 ../../build
set -e
cd "$(dirname "$0")"

BIN=../../bin
[ -x "$BIN/c251cc" ] || BIN=../../build
C251="$BIN/c251cc"
C51="$BIN/c51cc"
SIM="$BIN/c51sim"
if [ ! -x "$C251" ] || [ ! -x "$C51" ] || [ ! -x "$SIM" ]; then
    echo "error: 找不到 c251cc/c51cc/c51sim (期望在 ../../bin 或 ../../build)" >&2
    echo "       请先运行 scripts/build.sh 或使用发布包" >&2
    exit 1
fi

"$C251" @c251.list
"$C51" @c51.list

echo "== c251 =="
"$SIM" -bios quickstart_c251.hex -d cpu --cycles 200000 2>&1 | grep -E "RETVAL" || true
echo "== c51 =="
"$SIM" --arch 8051 -bios quickstart_c51.hex \
    --steps 200000 --dump-every 0 --dump-ram quickstart_c51.dump 2>&1 | grep -E "R6:R7" || true
