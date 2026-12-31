# quickstart — c251 / c51 通用示例

一个同时适用于 `c251cc`（MCS-251）与 `c51cc`（8051）的最小程序：
SFR 端口读写、`sbit` 位操作、局部数组与循环、函数调用与返回值。

```
examples/quickstart/
  main.c        示例源码（c51 / c251 通用）
  c251.list     c251cc 的 @list 构建参数
  c51.list      c51cc  的 @list 构建参数
  README.md     本文档
```

## 期望结果

`main` 返回 `92` (`0x5C`)，同时 `P0 = 0x5C`、`P1.0 (LED) = 1`。

## 1. 构建编译器

在仓库根目录执行（产物输出到 `build/`）：

```bash
scripts/build.sh
# 或只构建需要的目标:
scripts/build.sh c251cc c51sim
scripts/build.sh c51cc  c51sim
```

（Windows: `scripts\build_compiler.bat c251cc.exe` / `c51cc.exe`，产物在 `build\`。）

## 2. 编译示例

`@list` 文件里的路径相对当前目录，因此在示例目录内执行：

```bash
cd examples/quickstart

../../build/c251cc @c251.list      # -> quickstart_c251.hex
../../build/c51cc  @c51.list       # -> quickstart_c51.hex
```

`c251.list` / `c51.list` 内容就是普通命令行参数（可自行加 `-O0/-O2`、`-asm`、`-ssa`）：

```
-O1
-hex
-o quickstart_c251.hex
main.c
```

## 3. 运行仿真并查看返回值

### MCS-251 (`c251cc` 的 hex)

```bash
../../build/c51sim -bios quickstart_c251.hex -d cpu --cycles 200000
```

输出末尾会打印 CPU 状态与返回值（返回值在 `WR6 = R6:R7` 大端）：

```
RETVAL: 0x005C
```

即返回 `0x005C = 92`。

### 8051 (`c51cc` 的 hex)

8051 后端需要 `--arch 8051`：

```bash
../../build/c51sim --arch 8051 -bios quickstart_c51.hex \
    --steps 200000 --dump-every 0 --dump-ram quickstart_c51.dump
```

输出中会打印 `R6:R7=005c`（返回 `0x5C = 92`）；
dump 文件中可进一步核对返回寄存器与端口：

```bash
grep -E '^R0[67]=' quickstart_c51.dump    # R06=00, R07=5C
sed -n '/^\[SFR\]/,/^\[/p' quickstart_c51.dump | grep -E '^(80|90)='
#   80=5C  (P0 = 0x5C)
#   90=01  (P1 = 0x01, 即 LED = 1)
```

## 4. 代码要点

| 片段 | 说明 |
|------|------|
| `sfr P0 = 0x80;` / `sfr P1 = 0x90;` | SFR 定义（与 Keil C51/C251 语法一致） |
| `sbit LED = P1^0;` | 位寻址变量，可直接 `LED = 1;` 赋值/读取 |
| `static int sum_to(int n)` | 普通函数调用（验证寄存器分配跨调用正确性） |
| `u8 buf[8]; for (...) buf[i] = ...` | 局部数组 + 循环（数组下标/累加） |
| `return total;` | 返回值放在 `WR6`（c251）/ `R6:R7`（c51） |

## 5. 进一步使用

- 查看汇编 / 中间表示：`../../build/c251cc -O1 -asm main.c`、`-ssa`、`-ast`
- 多文件编译与链接：`../../build/c251cc -hex -o app.hex main.c util.c`
- 回归测试（仓库内）：`python scripts/run.py suite`、`python scripts/run.py execute`、
  `python scripts/run.py --arch c51 execute`
- 与 Keil 对比（本机安装 Keil 时）：`python scripts/keil_compare.py --arch c51 --limit 5`
- 语言支持与限制见仓库根目录 `README.md`（已知限制一节）。
