# quickstart — c251 / c51 通用多文件示例

一个同时适用于 `c251cc`（MCS-251）与 `c51cc`（8051）的最小**多文件**程序：
SFR 端口读写、`sbit` 位操作、局部数组与循环、跨文件函数调用与跨文件全局变量。

```
examples/quickstart/
  main.c        主程序（含 main）
  util.c        第二翻译单元：sum_to() 函数与 g_base 全局变量
  util.h        跨文件声明（extern 全局变量 + 函数原型）
  c251.list     c251cc 的 @list 构建参数（main.c + util.c）
  c51.list      c51cc  的 @list 构建参数（main.c + util.c）
  run.sh        一键编译并运行 (Linux/macOS)
  run.bat       一键编译并运行 (Windows)
  README.md     本文档
```

发布包 (Release) 目录: `bin/` (可执行文件) + `examples/quickstart/` (本示例) +
`README.md` + `version.txt`，解压后直接运行 `examples/quickstart/run.sh` 或 `run.bat`
即可看到 c251/c51 两种后端的编译与仿真结果。

## 期望结果

`main` 返回 `92` (`0x5C`)，同时 `P0 = 0x5C`、`P1.0 (LED) = 1`。

## 一键运行

使用发布包（`bin/` 内已有 `c251cc`、`c51cc`、`c51sim`）或已构建好的仓库时：

```bash
cd examples/quickstart
./run.sh            # Linux/macOS
run.bat             # Windows
```

脚本会自动定位 `../../bin`（发布包）或 `../../build`（仓库构建）下的可执行文件，
编译 `main.c + util.c` 并用 `c51sim` 运行，输出：

```
== c251 ==
RETVAL: 0x005C
== c51 ==
R6:R7=005c
```

下面的步骤是等价的显式命令。

## 1. 构建编译器

在仓库根目录执行（产物输出到 `build/`）：

```bash
scripts/build.sh
# 或只构建需要的目标:
scripts/build.sh c251cc c51sim
scripts/build.sh c51cc  c51sim
```

（Windows: `scripts\build_compiler.bat c251cc.exe` / `c51cc.exe`，产物在 `build\`。）

## 2. 编译示例（多文件）

`@list` 文件里的路径相对当前目录，因此在示例目录内执行：

```bash
cd examples/quickstart

../../build/c251cc @c251.list      # main.c + util.c -> quickstart_c251.hex
../../build/c51cc  @c51.list       # main.c + util.c -> quickstart_c51.hex
```

`c251.list` / `c51.list` 内容就是普通命令行参数，多文件直接并列源文件名：

```
-O1
-hex
-o quickstart_c251.hex
main.c
util.c
```

等价的显式命令行（不用 @list）：

```bash
../../build/c251cc -O1 -hex -o quickstart_c251.hex main.c util.c
```

> 编译器会把多个输入文件分别编译成目标文件并在内部链接成单个 HEX：
> 函数/全局变量通过符号表解析（`main.c` 引用 `util.c` 的 `sum_to` 与 `g_base`）。
> 想分别查看汇编可加 `-asm`（同时输出 `.asm`/`.hex`）。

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
| `util.h` 的 `extern int g_base;` | 跨文件全局变量声明（定义在 `util.c`） |
| `util.c` 的 `sum_to()` / `g_base` | 跨文件函数调用与跨文件全局变量（验证多文件链接） |
| `u8 buf[8]; for (...) buf[i] = ...` | 局部数组 + 循环（数组下标/累加） |
| `return total;` | 返回值放在 `WR6`（c251）/ `R6:R7`（c51） |

## 5. 进一步使用

- 查看汇编 / 中间表示：`../../build/c251cc -O1 -asm main.c util.c`、`-ssa`、`-ast`
- 单文件与多文件混用：`../../build/c251cc -hex -o app.hex main.c util.c extra.c`
- 回归测试（仓库内）：`python scripts/run.py suite`、`python scripts/run.py execute`、
  `python scripts/run.py --arch c51 execute`
- 与 Keil 对比（本机安装 Keil 时）：`python scripts/keil_compare.py --arch c51 --limit 5`
- 语言支持与限制见仓库根目录 `README.md`（已知限制一节）。
