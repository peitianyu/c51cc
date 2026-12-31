# c51cc — 8051 / MCS-251 C 编译器

`c51cc` 是一个用 C 语言编写的开源 **8051 / MCS-251 (Intel 251 Source Mode)** C 编译器，包含完整前端、SSA 中间表示与优化器、两个代码生成后端（`c51cc` 8051 后端、`c251cc` MCS-251 后端）、对象文件链接、Intel HEX 输出，以及配套的统一指令级仿真器 `sim/c51sim`（8051 / MCS-251 / RISC-V）。

项目以 **可执行语义正确性** 为最高优先级：`sim/c51sim` 的行为断言是唯一真值；Keil C251 (`OPTIMIZE(9,SIZE)`) 的代码尺寸仅用于优化对标。Keil 工具链不可用时以自身基线对比：0.3.5 后 240 个 suite+execute 用例代码+数据字节合计 **24753B**（0.3.4 为 25977B，-1224B / -4.7%）；0.3.4 时在 106 个可比用例上合计 10794B vs Keil 13838B (78.0%)，其中 2 个用例略超标（`130_xdata_spill_ops` / `60_bubble_sort`，0.3.5 后 `60_bubble_sort` 175B→154B）。

## 特性

- **双后端共用一套前端与 SSA 优化流水线**（`src/core/arch.h` 用 `CC_ARCH_C51` / `CC_ARCH_C251` 选择后端，后续可扩展 arm / riscv）
  - `c51cc`：8051 后端（默认 `CC_ARCH_C51`）
  - `c251cc`：MCS-251 Source Mode 后端（`-DCC_ARCH_C251`，兼容旧宏 `-DC251CC_BUILD`），语法兼容 Keil C251（`sfr`/`sbit`、`interrupt N`、存储类型限定符、`far` 指针等）
- **完整编译流水线**：预处理器 → 词法/语法分析 → AST → SSA 构造 → SSA 优化 → 指令选择与寄存器分配 → 窥孔优化 → 汇编/目标文件/链接 → Intel HEX
- **SSA 优化**：常量折叠/传播、全局值编号 (GVN/CSE)、phi 折叠与 phi-store 下沉、循环旋转、地址计算下沉、跨块 load CSE、DFS 块布局、死代码/死溢出槽删除等
- **C251 后端**
  - long (32 位) 全链路：`DR0/DR4/DR8/DR12` 寄存器对、`?C?LMUL`/`?C?SLDIV`/`?C?ULDIV` 库例程、long ABI 对齐 Keil C251
  - 跨块固定寄存器分配 (pinned WR/DR) 与寄存器延续，按 callee clobber 裁剪调用保存集
  - 完整中断支持：按实际写入寄存器集合保存/恢复、向量表、ISR 标志保存
  - 存储模型：`data`/`idata`/`xdata`/`edata`/`far`，`sfr`/`sbit` 与普通 `bit` 全局变量
  - 丰富的编码器与窥孔优化：SFR 直接寻址 RMW、位操作链抑制、分支/尾合并、far 地址重载消除等
- **8051 后端 (`c51cc`)**
  - 完整 8051 代码生成: `data`/`idata`/`xdata`/`code` 存储模型, `sfr`/`sbit`/`bit`,
    `interrupt N using M` ISR (寄存器组切换 + R0-R7/共享 scratch 保护), 函数指针/间接调用
  - long (32 位) 全链路 (含 `?C?LMUL`/`?C?SLDIV`/`?C?ULDIV` 运行时 helper) 与 16/32 位
    select、比较、移位、乘除取模
  - 递归/互递归: 共享 `_swcall` 软件返回地址栈 + 按函数隔离的 XRAM 局部栈帧
  - IRAM 溢出自动降级 XDATA (溢出槽/局部数组/参数/phi 临时) 与 XDATA 全局初值复制
- **输出格式**：AST、SSA IR、汇编、Intel HEX；支持多文件编译与链接
- **统一仿真器 `sim/c51sim`**：公共内核 `sim/core` + 独立架构后端（`mcs251` / `8051` / `riscv`）+ 设备/机器层（`sim/devices`、`sim/soc`）；STC32G 外设拆分为独立设备（Timer/UART/WDT/ADC/SPI/I2C/RTC/PWM/DMA/CMP/IAP/EXTI+LVD），RISC-V 支持 RV32I+RV32C/CSR/trap/Sv32 MMIO/ELF；`scripts/sim8051.py` 自动优先 `libc51sim` 原生后端（详见 [sim/README.md](sim/README.md)）

## 当前状态

| 项目 | 结果 |
|------|------|
| `test/suite` 回归 | **133 OK / 0 FAIL** |
| `test/execute` 功能测试 | **106/106 PASS**（C251 侧，含系统库自动补链）；`--include-slow` 107/107 |
| 尺寸（240 个 suite+execute 用例，代码+数据字节） | 0.3.4 25977B → 0.3.5 **24753B (-4.7%)**；Keil 106 用例对比（0.3.4 基线）10794B vs 13838B (78.0%) |
| 8051 后端 | `test/suite` 133/133；`test/execute` 除慢基线 0041/0042 外 103 通过 |
| 统一仿真器 `sim/c51sim` | 251 functional 103 PASS、suite 133 OK、execute 106 PASS；8051 差分 133/133 + 104/104；IR oracle 240 用例 0 差异；RISC-V 16/16；外设模型 14/14 |

> 尺寸与测试数据基线见 [version.txt](version.txt)，各轮优化与设计记录见 [docs/2026-08-18-c251-long-32bit-support.md](docs/2026-08-18-c251-long-32bit-support.md)。

## 目录结构

```
src/
  main.c                 CLI 入口：参数（含 @list.txt 响应文件）、预处理、解析、SSA、优化、后端、链接、输出
  core/                  多后端共用的前端 / SSA / 目标文件模块（arch.h 选择后端架构）
    pp.c                 C 预处理器 (#include/#define/条件编译等)
    lexer.c parser.c     词法与语法分析、类型系统、AST
    ssa.c ssa.h          AST → SSA 构造
    ssa_pass.c           SSA 优化 pass 流水线
    obj.c obj.h          段/符号/重定位/对象链接（含 vector gap 记录）
    builtin_libc.c       由 src/libc/libc.c 生成的内嵌字符串（按需自动补链）
    c51/                 8051 后端（isel / 编码 / 窥孔 / 全局变量 / 目标输出）
    c251/                MCS-251 后端（isel / 编码 / 窥孔 / 库例程 / 启动与 HEX）
  libc/libc.c            通用系统库源码（c51cc / c251cc 共用；独立编译或按需内嵌）
  minitest_end.c, core/minitest.h   内置单元测试框架
sim/                     统一指令级仿真器（8051 / MCS-251 / RISC-V，C99）
test/
  suite/                 131 个 C 语言回归用例（返回值断言）
  execute/               107 个 C 功能测试（main 返回 0 = 通过）
  ssa/                   多文件/SSA 专项测试
  stc32g/                STC32G 硬件相关测试
scripts/
  c51cc.list c251cc.list 编译器源文件列表（@list 响应文件）
  build_compiler.bat     Windows 构建脚本（TCC，使用 scripts\*.list）
  build.sh               Linux 构建脚本（gcc/tcc，使用 scripts/*.list）
  run.py                 统一测试运行器（suite/execute × c51/c251）
  keil_compare.py        统一 Keil 对比（--arch c51|c251，尺寸/指令数，--size）
  c251_simdis.py         C251 source-mode 反汇编器（调试辅助）
  gen_builtin_libc.py    由 src/libc/libc.c 生成 src/core/builtin_libc.c
  sim8051.py sim8051_native.py   旧 8051 Python 解释器（差分 oracle / 回退）
docs/                    设计文档、Keil golden 记录、寄存器分配参考
version.txt              版本与各轮优化记录
```

## 构建

编译器本体只依赖标准 C99 库，没有第三方依赖。源文件列表在
`scripts/c51cc.list` / `scripts/c251cc.list`（`@list` 响应文件，gcc / clang / tcc
以及本编译器自身都支持），新增源文件只需改列表。

### Windows（TCC）

```bat
scripts\build_compiler.bat c251cc.exe
scripts\build_compiler.bat c51cc.exe
```

> 后端分支按输出文件名判定：含 `c251cc.exe` 时用 `scripts\c251cc.list`（`-DCC_ARCH_C251`），
> 其他（如 `c51cc.exe`）用 `scripts\c51cc.list`。旧宏 `-DC251CC_BUILD` 仍被兼容。

### Linux（gcc）

```bash
scripts/build.sh                       # 构建 .tmp/build/c51cc 与 .tmp/build/c251cc
CC=tcc scripts/build.sh                # 用 tcc 构建
scripts/build.sh c251cc                # 只构建 C251 编译器

# 等价的手工命令（仓库根目录）
gcc -O1 @scripts/c51cc.list  -o c51cc
gcc -O1 @scripts/c251cc.list -o c251cc
```

> `src/libc/libc.c` 是 c51cc / c251cc 共用的系统库源码（未定义 `NEED_*` 时启用常用函数，
> 既可独立编译链接，也被 `scripts/gen_builtin_libc.py` 内嵌进编译器按需补链），
> 不链接进编译器二进制。修改后需重新运行 `python scripts/gen_builtin_libc.py`。
> 编译多个源文件时，若某个文件引用了标准函数而另一个输入文件（如 `src/libc/libc.c`）
> 已定义它，编译器不会再重复内嵌内置 libc。c51 因 2 字节指针无法区分 DATA/CODE/XDATA，
> 推荐依赖自动补链（同 TU 合并编译）而不是独立传入 `libc.c`。

### 仿真器

```bash
cd sim
make            # 生成统一仿真器 ./c51sim 与共享库 libc51sim.so
make test-251   # 251 functional + suite + execute
make test-8051  # 8051 C 后端差分 (vs 旧 Python 解释器)
make test-ir    # IR/SSA 仿真与跨层 oracle
make test-riscv # RISC-V 后端验证
make test-periph # STC32G 外设模型测试
```

## 快速开始

编写一个 C 文件 `main.c`：

```c
typedef unsigned char u8;
sfr P0 = 0x80;

int main(void) {
    P0 = 0x5A;
    return 42;   /* EXPECT 42 */
}
```

编译并生成 Intel HEX：

```bash
c251cc -O1 -hex -o app.hex main.c          # 默认 -O1
c251cc -O1 -asm -hex -o out/main.c         # 同时输出 out/main.asm 与 out/main.hex
c251cc -O1 -asm main.c                     # 汇编打印到 stdout
c251cc -ssa main.c                         # 优化前后 SSA
c251cc -ast main.c                         # AST
c251cc -O0 -O1 -O2 ...                     # 优化级别（默认 O1）
c251cc -Iinclude -O1 -hex -o app.hex main.c util.c   # 多文件编译与链接
c251cc @project.list                                  # 从响应文件读参数（见下）
```

### 响应文件 `@list.txt`

参数以 `@<file>` 开头时，编译器把该文件内容按空白分隔展开成命令行参数（类似 tcc/gcc 的
`@file`），文件内路径相对当前工作目录：

```
# project.list — '#' 到行尾为注释，支持 "带空格 路径" 引号，@ 可嵌套
-O1
-Isrc/core
-o out/app.hex
src/main.c
src/util.c
```

```bash
c251cc @project.list
c251cc @scripts/c251cc.list -o c251cc     # 自举: 用本编译器构建自身源文件列表
```

运行 HEX 并查看 CPU 状态：

```bash
sim/c51sim -bios app.hex -d cpu -D dump.log --cycles 5000000
```

其他选项：

- `-reg`：向 stderr 打印寄存器分配调试信息
- `-I<path>`：添加头文件搜索路径
- 不带输出模式参数时默认等价于 `-hex`；`-asm` 为显式汇编输出

## 测试

统一测试运行器 `scripts/run.py`（suite / execute × c51 / c251 双后端）：

- `test/suite`：源码注释 `/* EXPECT N */` 或 `return EXPR; /* N */` 断言返回值，
  返回寄存器默认 WR6 (`R6:R7` 大端)，硬件测试风格默认期望返回 0
- `test/execute`：`main` 返回 0 表示通过
- c251 用 `sim/c51sim` (MCS-251) 仿真，c51 用 `sim/c51sim --arch 8051` 仿真
- 工具自动探测 `.tmp/build/{c51cc,c251cc}` 与 `sim/c51sim`，
  可用 `C51CC` / `C251CC` / `MCS251` 环境变量覆盖

```bash
python scripts/run.py                          # c251 suite（默认）
python scripts/run.py execute                  # c251 execute 功能测试
python scripts/run.py --arch c51 suite         # 8051 后端 suite
python scripts/run.py --arch c51 execute       # 8051 后端 execute
python scripts/run.py 112_long_stress          # 按名字过滤（子串）
python scripts/run.py --filter "1[0-2]"        # 正则过滤
python scripts/run.py --ret-reg A              # 断言 8 位返回值 (A 寄存器, c251)
python scripts/run.py execute 0001 --O0 --limit 20 --report
python scripts/run.py --include-slow           # 包含慢基线 (0041-queen 等)
```

### Keil 对比

需要本机安装 Keil C251 / C51；脚本自动探测 Windows `C:\Keil_v5\{C251,C51}\BIN`
与 WSL `/mnt/c/Keil_v5/...`（可用 `KEIL_C251` / `KEIL_L251` / `KEIL_OH251` /
`KEIL_C51` / `KEIL_A51` / `KEIL_BL51` / `KEIL_OH51` 覆盖路径）；
Keil 不可用时优雅跳过：

```bash
python scripts/keil_compare.py                     # c251 suite + execute (尺寸 + 指令数 + 返回值)
python scripts/keil_compare.py suite --limit 20
python scripts/keil_compare.py --arch c51          # 8051 后端 vs Keil C51
python scripts/keil_compare.py --arch c51 suite --limit 20
python scripts/keil_compare.py --size              # 只比代码尺寸 (cc -O1/-O2 vs Keil code)
python scripts/keil_compare.py 127 0042            # 按名字过滤
python scripts/keil_compare.py --no-cache          # 忽略 .tmp/c251_keil_cache.json
```

仿真器测试见 [sim/README.md](sim/README.md)（`make -C sim test-all`）。

## 可选：硬件安全与启动模式

以下模式默认关闭，不影响代码尺寸，通过环境变量按需启用：

| 环境变量 | 作用 |
|----------|------|
| `C251_SFR_STRICT=port` / `=1` | SFR 直接寻址 RMW 严格模式：`port` 只保留端口 SFR (P0-P7) 的读-改-写序列；`1` 全部 SFR 禁用折叠 |
| `C251_STARTUP_INIT=1` | 生成 `?C?INIT` 启动初始化：清零并初始化 IRAM 位区、用 `DB`/`MOVC` 表把 EDATA 全局初值拷入 RAM、`LJMP main`；真实硬件不依赖 HEX EDATA 记录 |
| `C251_VECTOR_SAFE=1` | 未使用的中断向量槽填 `RETI` 并补齐标准 32 个向量槽（至 0x0100），防止跑飞 |
| `C251_HEX_FILL_GAPS=1` | HEX 输出填满向量表间隙字节（默认稀疏跳过，与 Keil L251 `code=` 口径一致） |

## 文档

- [docs/2026-08-18-c251-long-32bit-support.md](docs/2026-08-18-c251-long-32bit-support.md) — C251 32 位 (long) 全链路设计、第 2-13 轮尺寸优化与风险加固记录
- [docs/keil-c251-long-golden.md](docs/keil-c251-long-golden.md) — Keil C251 32 位指令/ABI golden 核对
- [docs/c251-寄存器分配参考-keil.md](docs/c251-寄存器分配参考-keil.md) — 寄存器分配与 Keil 参考
- [version.txt](version.txt) — 各版本特性与优化记录
- [sim/README.md](sim/README.md) — 统一仿真器（8051 / MCS-251 / RISC-V）说明

## 已知限制

- `test/execute/0041-queen`（C251）已修复并通过，但约需 1.04G cycles（~50s），默认从 execute runner 跳过，`--include-slow` 可跑（107/107）；c51 `0041-queen`/`0042-prime` 仍为慢基线
- `c251cc` 的 32 位库例程为对象内本地定义（与 Keil `?C?` 同名），与 Keil C 库混链可能重复定义
- 部分寄存器分配策略比 Keil 保守；普通 `bit` 全局变量超过 128 位会报错
- 默认 sparse HEX 跳过向量表间隙（烧录真实硬件时使用 `C251_HEX_FILL_GAPS=1` 或 `C251_VECTOR_SAFE=1`）
- 内置标准头与按需 libc（`stdio.h`/`stdlib.h`/`string.h`/`stdarg.h`/`stdint.h`/`stddef.h`/`intrins.h`；`printf`/`sprintf` 需用户提供 `putchar`）；c51 指针为 2 字节，无法在运行时区分 DATA/CODE/XDATA，同一函数参数在程序内同时接收 DATA 与 CODE 指针时空间推断会回退 DATA
- 不支持 float/double（明确报错）；c251 `far` 指针内部按 4 字节保存（Keil 为 3 字节，`sizeof` 口径不同）
- `long long` 按 32 位 `long` 处理（C251 无 64 位）
- c51cc 递归帧 64 字节/深度上限（槽位按递归函数数自适应，避免与软件返回栈重叠）
