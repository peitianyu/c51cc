# c51cc — 8051 / MCS-251 C 编译器

用 C99 编写的开源 **8051 / MCS-251 (Intel 251 Source Mode)** C 编译器：完整前端、SSA 中间表示与优化器、两个代码生成后端（`c51cc` 8051 后端、`c251cc` MCS-251 后端）、对象文件链接、Intel HEX 输出，以及配套的统一指令级仿真器 `c51sim`（8051 / MCS-251 / RISC-V）。

项目以 **可执行语义正确性** 为最高优先级：`build/c51sim` 的行为断言是唯一真值；Keil C251 (`OPTIMIZE(9,SIZE)`) 的代码尺寸仅用于优化对标。

## 特性

- **双后端共用一套前端与 SSA 优化流水线**（`compiler/core/arch.h` 用 `CC_ARCH_C51` / `CC_ARCH_C251` 选择后端，后续可扩展 arm / riscv）
  - `c51cc`：8051 后端（默认 `CC_ARCH_C51`）
  - `c251cc`：MCS-251 Source Mode 后端（`-DCC_ARCH_C251`，兼容旧宏 `-DC251CC_BUILD`），语法兼容 Keil C251（`sfr`/`sbit`、`interrupt N`、存储类型限定符、`far` 指针等）
- **完整编译流水线**：预处理器 → 词法/语法分析 → AST → SSA 构造 → SSA 优化 → 指令选择与寄存器分配 → 窥孔优化 → 汇编/目标文件/链接 → Intel HEX
- **全程序（whole-program）IR 汇聚**：一次编译的多个源文件全部汇聚到**同一个 SSAUnit**，单次优化 + 单次代码生成，不再经过跨目标文件的汇编层链接；跨 TU 的函数/全局直接可见，各 TU 的 file-scope `static` 符号按 TU 序号重命名（`__tuN_xxx`）避免撞名，同名函数/带初值全局的重复定义在汇聚后显式报错
- **SSA 优化**：常量折叠/传播、全局值编号 (GVN/CSE)、phi 折叠与 phi-store 下沉、循环旋转、地址计算下沉、跨块 load CSE、DFS 块布局、死代码/死溢出槽删除等
- **C251 后端**
  - long (32 位) 全链路：`DR0/DR4/DR8/DR12` 寄存器对、`?C?LMUL`/`?C?SLDIV`/`?C?ULDIV` 库例程、long ABI 对齐 Keil C251
  - 跨块固定寄存器分配 (pinned WR/DR) 与寄存器延续，按 callee clobber 裁剪调用保存集
  - 完整中断支持：按实际写入寄存器集合保存/恢复、向量表、ISR 标志保存
  - 存储模型：`data`/`idata`/`xdata`/`edata`/`far`，`sfr`/`sbit` 与普通 `bit` 全局变量
  - 编码器与窥孔优化：SFR 直接寻址 RMW、位操作链抑制、分支/尾合并、far 地址重载消除等
- **8051 后端 (`c51cc`)**
  - 完整 8051 代码生成：`data`/`idata`/`xdata`/`code` 存储模型，`sfr`/`sbit`/`bit`，`interrupt N using M` ISR（寄存器组切换 + R0-R7/共享 scratch 保护），函数指针/间接调用
  - long (32 位) 全链路（含 `?C?LMUL`/`?C?SLDIV`/`?C?ULDIV` 运行时 helper）与 16/32 位 select、比较、移位、乘除取模
  - 递归/互递归：共享 `_swcall` 软件返回地址栈 + 按函数隔离的 XRAM 局部栈帧
  - IRAM 溢出自动降级 XDATA（溢出槽/局部数组/参数/phi 临时）与 XDATA 全局初值复制
- **输出格式**：AST、SSA IR、汇编、Intel HEX；支持多文件编译（统一 IR）；支持 `@list.txt` 响应文件
- **统一仿真器 `c51sim`**：公共内核 `sim/core` + 独立架构后端（`mcs251` / `8051` / `riscv`）+ 设备/机器层（`sim/devices`、`sim/soc`）；STC32G 外设拆分为独立设备（Timer/UART/WDT/ADC/SPI/I2C/RTC/PWM/DMA/CMP/IAP/EXTI+LVD），RISC-V 支持 RV32I+RV32C/CSR/trap/Sv32 MMIO/ELF（详见 [sim/README.md](sim/README.md)）

## 当前状态

| 项目 | 结果 |
|------|------|
| `test/suite` 回归 | **133 OK / 0 FAIL**（c251 / c51 均通过） |
| `test/execute` 功能测试 | **c251 106/106 PASS**（含系统库自动补链；`--include-slow` 107/107）；**c51 105/105 PASS**（2 个慢基线默认跳过） |
| 仿真器 `c51sim` | functional 103 PASS、suite 133 OK、execute 106 PASS；8051 差分 133+104；IR oracle 240 用例 0 差异；RISC-V 16/16；外设模型 14/14 |
| Keil 对比 | `scripts/keil_compare.py`（`--arch c51\|c251`，尺寸/指令数/`--size`）；历史尺寸与优化记录见 [version.txt](version.txt) |

## 目录结构

```
compiler/                编译器工程（C99，无第三方依赖）
  c51cc.list c251cc.list 编译器源文件列表 (@list 响应文件, 路径相对 compiler/)
  main.c                 CLI 入口：参数（含 @list 响应文件）、预处理、解析、SSA、优化、后端、链接、输出
  core/                  多后端共用的前端 / SSA / 目标文件模块（arch.h 选择后端架构）
    pp.c                 C 预处理器 (#include/#define/条件编译等)
    lexer.c parser.c     词法与语法分析、类型系统、AST
    ssa.c ssa.h          AST → SSA 构造
    ssa_pass.c           SSA 优化 pass 流水线
    obj.c obj.h          段/符号/重定位/对象链接（含 vector gap 记录）
    builtin_libc.c       由 compiler/libc/libc.c 生成的内嵌字符串（按需自动补链）
    c51/                 8051 后端（isel / 编码 / 窥孔 / 全局变量 / 目标输出）
    c251/                MCS-251 后端（isel / 编码 / 窥孔 / 库例程 / 启动与 HEX）
  libc/libc.c            通用系统库源码（c51cc / c251cc 共用；独立编译或按需内嵌）
  minitest_end.c, core/minitest.h   内置单元测试框架
sim/                     统一指令级仿真器工程（8051 / MCS-251 / RISC-V）
  sim.list simcli.list   仿真器源文件列表 (@list 响应文件, 路径相对 sim/)
  include/ core/ arch/ devices/ soc/ cli/   C 源码（详见 sim/README.md）
  README.md              仿真器说明
examples/
  quickstart/            最小 c51 / c251 通用多文件示例 (main.c + util.c + @list) + 说明
test/
  suite/                 133 个 C 语言回归用例（返回值断言）
  execute/               107 个 C 功能测试（main 返回 0 = 通过）
  sim/                   仿真器测试数据（periph/*/*.c 外设测试、stc32g_led.c）
scripts/
  build.sh               Linux/macOS 构建脚本（gcc/tcc，@list 构建全部产物到 build/）
  build_compiler.bat     Windows 构建脚本（TCC，@compiler\*.list）
  run.py                 统一测试运行器（suite/execute × c51/c251 + sim 仿真器测试）
  keil_compare.py        统一 Keil 对比（--arch c51|c251，尺寸/指令数，--size）
  gen_builtin_libc.py    由 compiler/libc/libc.c 生成 compiler/core/builtin_libc.c
  c251_simdis.py         C251 source-mode 反汇编器（调试辅助）
  sim8051.py             旧 8051 Python 解释器（差分 oracle / 回退；优先 build/libc51sim.so）
  sim/                   仿真器测试/工具脚本（irsim/functional/diff_8051/diff_ir/test_riscv/run_periph）
docs/                    设计文档、Keil golden 记录、寄存器分配参考
build/                   构建产物（已 gitignore；脚本自动生成）
version.txt              版本与各轮优化记录
```

## 构建

源文件列表是各工程目录下的 `@list` 响应文件（gcc / clang / tcc 以及本编译器自身都支持），新增源文件只需改列表。所有产物输出到 `build/`：

```
build/
  c51cc c251cc (或 .exe)   编译器
  c51sim libc51sim.so      仿真器 CLI 与共享库
  tmp/                     测试/对比脚本的临时文件、缓存与报告
```

### Linux / macOS

```bash
scripts/build.sh                    # 构建全部: c51cc c251cc c51sim libc51sim
scripts/build.sh c251cc             # 只构建指定目标 (c51cc|c251cc|c51sim|libc51sim)
CC=tcc scripts/build.sh             # 用 tcc 构建 (libc51sim 需 gcc/clang)
OPT=-O2 scripts/build.sh            # 优化级别 (默认 -O1)
```

等价的手工命令（在各工程目录内执行）：

```bash
(cd compiler && gcc -O1 @c51cc.list  -o ../build/c51cc)
(cd compiler && gcc -O1 @c251cc.list -o ../build/c251cc)
(cd sim      && gcc -O1 @simcli.list -o ../build/c51sim)
(cd sim      && gcc -O1 -fPIC @sim.list -shared -o ../build/libc51sim.so)
```

### Windows（TCC）

```bat
scripts\build_compiler.bat c251cc.exe     REM -> build\c251cc.exe
scripts\build_compiler.bat c51cc.exe      REM -> build\c51cc.exe
```

> 后端按输出文件名判定：含 `c251cc.exe` 时用 `compiler\c251cc.list`（`-DCC_ARCH_C251`），
> 其他（如 `c51cc.exe`）用 `compiler\c51cc.list`。旧宏 `-DC251CC_BUILD` 仍被兼容。

> `compiler/libc/libc.c` 是 c51cc / c251cc 共用的系统库源码（未定义 `NEED_*` 时启用常用函数，
> 既可独立编译链接，也被 `scripts/gen_builtin_libc.py` 内嵌进编译器按需补链），
> 不链接进编译器二进制。修改后需重新运行 `python scripts/gen_builtin_libc.py`。
> 编译多个源文件时，若某个文件引用了标准函数而另一个输入文件（如 `compiler/libc/libc.c`）
> 已定义它，编译器不会再重复内嵌内置 libc。c51 因 2 字节指针无法区分 DATA/CODE/XDATA，
> 推荐依赖自动补链（同 TU 合并编译）而不是独立传入 `libc.c`。

## 快速开始

完整可运行示例见 [examples/quickstart/](examples/quickstart/)（c251 / c51 通用，含编译、仿真与期望输出说明）。

编写一个 C 文件 `main.c`：

```c
sfr P0 = 0x80;

int main(void) {
    P0 = 0x5A;
    return 42;   /* EXPECT 42 */
}
```

编译并生成 Intel HEX：

```bash
build/c251cc -O1 -hex -o app.hex main.c          # 默认 -O1
build/c251cc -O1 -asm -hex -o out/main.c         # 同时输出 out/main.asm 与 out/main.hex
build/c251cc -O1 -asm main.c                     # 汇编打印到 stdout
build/c251cc -ssa main.c                         # 优化前后 SSA
build/c251cc -ast main.c                         # AST
build/c251cc -O0 -O1 -O2 ...                     # 优化级别（默认 O1）
build/c251cc -Iinclude -O1 -hex -o app.hex main.c util.c   # 多文件编译（汇聚为单一 IR）
build/c251cc @project.list                       # 从响应文件读参数（见下）
```

其他选项：`-reg`（stderr 输出寄存器分配调试信息）、`-I<path>`（头文件搜索路径）；
不带输出模式参数时默认等价于 `-hex`。

### 响应文件 `@list.txt`

参数以 `@<file>` 开头时，编译器把该文件内容按空白分隔展开成命令行参数（类似 tcc/gcc 的
`@file`），文件内路径相对当前工作目录：

```
# project.list — '#' 到行尾为注释，支持 "带空格 路径" 引号，@ 可嵌套
-O1
-Iinclude
-o out/app.hex
main.c
util.c
```

```bash
build/c251cc @project.list
```

运行 HEX 并查看 CPU 状态：

```bash
build/c51sim -bios app.hex -d cpu -D dump.log --cycles 5000000
```

## 测试

统一测试运行器 `scripts/run.py`（编译器 suite/execute × c51/c251 + 仿真器 sim）：

- `test/suite`：源码注释 `/* EXPECT N */` 或 `return EXPR; /* N */` 断言返回值，
  返回寄存器默认 WR6 (`R6:R7` 大端)，硬件测试风格默认期望返回 0
- `test/execute`：`main` 返回 0 表示通过
- c251 用 `build/c51sim` (MCS-251) 仿真，c51 用 `build/c51sim --arch 8051` 仿真
- 工具默认使用 `build/{c51cc,c251cc,c51sim}`，可用 `C51CC` / `C251CC` / `MCS251` 覆盖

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

### 仿真器测试

```bash
python scripts/run.py sim              # 全部: functional / diff8051 / ir / riscv / periph
python scripts/run.py sim periph       # 只跑某一组
```

| 组 | 脚本 | 内容 |
|----|------|------|
| functional | `scripts/sim/functional.py` | MCS-251 指令/CPU/内存/外设/CLI 功能测试（103 项） |
| diff8051 | `scripts/sim/diff_8051.py` | 8051 后端 vs 纯 Python 解释器全状态差分（suite 133 + execute 104） |
| ir | `scripts/sim/irsim.py` / `diff_ir.py` | IR/SSA 层仿真 + IR vs 机器仿真跨层 oracle（240 用例 0 差异） |
| riscv | `scripts/sim/test_riscv.py` | RISC-V 后端验证（16 项） |
| periph | `scripts/sim/run_periph.py` | STC32G 外设模型测试（14 项，源在 `test/sim/periph/`） |

仿真器本身说明见 [sim/README.md](sim/README.md)。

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
python scripts/keil_compare.py --no-cache          # 忽略 build/tmp/c251_keil_cache.json
```

## 可选：硬件安全与启动模式

以下模式默认关闭，不影响代码尺寸，通过环境变量按需启用：

| 环境变量 | 作用 |
|----------|------|
| `C251_SFR_STRICT=port` / `=1` | SFR 直接寻址 RMW 严格模式：`port` 只保留端口 SFR (P0-P7) 的读-改-写序列；`1` 全部 SFR 禁用折叠 |
| `C251_STARTUP_INIT=1` | 生成 `?C?INIT` 启动初始化：清零并初始化 IRAM 位区、用 `DB`/`MOVC` 表把 EDATA 全局初值拷入 RAM、`LJMP main`；真实硬件不依赖 HEX EDATA 记录 |
| `C251_VECTOR_SAFE=1` | 未使用的中断向量槽填 `RETI` 并补齐标准 32 个向量槽（至 0x0100），防止跑飞 |
| `C251_HEX_FILL_GAPS=1` | HEX 输出填满向量表间隙字节（默认稀疏跳过，与 Keil L251 `code=` 口径一致） |

## 已知限制

- `test/execute/0041-queen`（C251）可运行但约需 1.04G cycles（~50s），默认跳过，`--include-slow` 可跑（107/107）；c51 `0041-queen`/`0042-prime` 为慢基线
- `c251cc` 的 32 位库例程为对象内本地定义（与 Keil `?C?` 同名），与 Keil C 库混链可能重复定义
- 部分寄存器分配策略比 Keil 保守；普通 `bit` 全局变量超过 128 位会报错
- 默认 sparse HEX 跳过向量表间隙（烧录真实硬件时使用 `C251_HEX_FILL_GAPS=1` 或 `C251_VECTOR_SAFE=1`）
- 内置标准头与按需 libc（`stdio.h`/`stdlib.h`/`string.h`/`stdarg.h`/`stdint.h`/`stddef.h`/`intrins.h`；`printf`/`sprintf` 需用户提供 `putchar`）；c51 指针为 2 字节，无法在运行时区分 DATA/CODE/XDATA，同一函数参数在程序内同时接收 DATA 与 CODE 指针时空间推断会回退 DATA
- 不支持 float/double（明确报错）；c251 `far` 指针内部按 4 字节保存（Keil 为 3 字节，`sizeof` 口径不同）
- `long long` 按 32 位 `long` 处理（C251 无 64 位）
- c51cc 递归帧 64 字节/深度上限（槽位按递归函数数自适应，避免与软件返回栈重叠）

## 文档

- [sim/README.md](sim/README.md) — 统一仿真器（8051 / MCS-251 / RISC-V）说明
- [docs/2026-08-18-c251-long-32bit-support.md](docs/2026-08-18-c251-long-32bit-support.md) — C251 32 位 (long) 全链路设计、第 2-13 轮尺寸优化与风险加固记录
- [docs/keil-c251-long-golden.md](docs/keil-c251-long-golden.md) — Keil C251 32 位指令/ABI golden 核对
- [docs/c251-寄存器分配参考-keil.md](docs/c251-寄存器分配参考-keil.md) — 寄存器分配与 Keil 参考
- [version.txt](version.txt) — 各版本特性与优化记录
