# 统一仿真器架构设计：公共底层 + 架构后端（8051 / MCS-251 / 未来 RISC-V）

> 2026-12-29。方案阶段，暂不实现。
>
> 设计原则对齐 `src/core`：编译器侧是「公共前端/SSA/IR (`src/core`) + 独立后端目录
> (`src/core/c51`、`src/core/c251`，未来 `src/core/riscv`)」，通过共享的 `obj.h`
> (ObjFile/Section/Symbol) 交互；仿真器侧同样拆成
> 「公共仿真内核 (`sim/core`) + 独立架构后端 (`sim/arch/<isa>`) + 机器/外设组合
> (`sim/soc/<machine>`)」，新增 RISC-V 等架构时只增加后端目录与注册项，不改公共内核。

## 0. 实现进度

- [x] Phase 0/1（2026-12-29）：统一骨架 `sim/` 落地——`include/sim.h`、
  `src/core`（sim/bus/device/load/trace）、`src/arch/mcs251`（适配层 + 现有实现）、
  `src/soc/stc32g`、`src/cli/main.c`、`src/arch/registry.c`、`sim/Makefile`。
  新二进制 `sim/c51sim` 通过 251 全部基线：functional 103 PASS、suite 133 OK、
  execute 106 PASS，dump/cycles/退出码与旧 `sim251/mcs251` 一致。
- [x] Phase 2（2026-12-29）：`sim/arch/8051` + `sim/soc/plain8051`（C 实现）；
  与 `scripts/sim8051.py` 差分：suite 133/133、execute 104/104（排除 c51 已知
  不适用 `0106-bnot` 与慢基线 `0041/0042`），retval/timeout/PC/SP/PSW/IRAM/SFR/XRAM
  逐项一致。
- [x] Phase 3（2026-12-29）：core 设备表 (`sim_machine_add_device`/
  `sim_machine_find_device`/`sim_find_device`/设备 reset/tick 分派) +
  `sim/src/devices/timer8051.c`（8051 T0/T1，接入 `plain8051`/`arch/8051`）+
  STC32G 外设全部拆为 `sim/devices/stc32g_*.c` 独立设备（timer T0-T4、uart1-4、
  wdt、adc、spi、i2c、rtc、pwm、dma、cmp、iap、exti+lvd），按原
  `mcs251_soc_cycle` 顺序注册到 `stc32g` 机器，各自 reset/tick；
  `stc32g_soc.c` 仅保留机器胶水（设备绑定、XFR 副作用、中断控制器）。
  251 functional 103 PASS、suite 133 OK、execute 106 PASS；8051 差分
  133/133、execute 104/104 与 IR/oracle 回归全部保持不变。
- [x] Phase 4（2026-12-29）：`libc51sim.so` + `scripts/sim8051_native.py`
  ctypes 兼容层；`scripts/sim8051.py` 原 API 自动优先原生后端（可回退 python）；
  c51 suite 133/133；2M 步 0.039s vs 7.35s（~188x）。兼容层补齐
  `CPU8051` 位/栈/取指/标志辅助方法 (`_read_bit`/`_write_bit`/`_push`/
  `_pop`/`_push16`/`_pop16`/`_fetch`/`_fetch16`/`_set_ac`/`_set_ov`/`_set_p`/
  `_add8`/`_sub8`)；统一 CLI 增加 `--serial` 通用设备重定向
  (`sim_set_serial`) 与 ELF 固件自动识别 (`sim_load_elf`)。
- [x] Phase 5（首版 + 收尾，2026-12-29）：`sim/target/target.py` TargetModel（8051/mcs251/
  riscv32/riscv64）+ `sim/ir/irsim.py`（由 simssa 演进：`--target`、`@xdata/@code`、
  `@mem=N` 内存宽度、SFR/sbit、常量按操作数类型归一化、端序/指针宽度参数化）；
  旧 `simssa/` 已合并进 `sim/ir/irsim.py` 并移除。编译器 `-ssa` 输出补全 sfr/sbit 声明与
  `@mem=N` 注解，`-ssa` 打印后直接退出（不再误报 undefined main）。
  收尾：更新根 `README.md`、`sim/README.md`、`sim251/README.md`、`version.txt`；
  记录性能/已知限制；旧纯 Python 8051 解释器保留作差分 oracle/回退（`diff_8051.py`
  强制 `SIM8051_BACKEND=python` 作真值对照），旧 `sim251/` 保留为兼容入口。
  - IR suite（mcs251/8051）：85 OK / 0 FAIL（46 无 EXPECT + 2 硬件中断 SKIP）
  - IR execute：mcs251 106 OK / 0 FAIL（0041 慢基线 SKIP）；8051 104 OK
  - 跨层 oracle `sim/tests/diff_ir.py`：mcs251 240 用例 0 差异；8051 240 用例
    0 差异（oracle 暴露的 `26_ptr_param`/`66_ptr_to_struct` c51 后端 bug 已修复）
- [x] Phase 6（2026-12-29）：`sim/arch/riscv`（RV32IM + RV32C 压缩指令整数子集、
  Zicsr/CSR、M/S/U 特权级、trap/mret、ECALL/EBREAK、Sv32 两级页表翻译、
  UART16550/CLINT MMIO）+ `sim/soc/riscv_virt`（RAM 0x10000000 / CLINT
  0x02000000 / UART16550 0x20000000，经 `SimBus` Region 注册）+ core
  ELF32/ELF64 加载 (`sim_load_elf`，`sim_load_firmware` 自动识别)；
  `tests/test_riscv.py` 16 项验证通过（ALU/循环/内存/调用/分支/CSR/trap/RVC/
  UART loopback/CLINT mtime/定时器中断/Sv32 MMU/RV32M 乘除/ELF32/ELF64）。

## 1. 目标与非目标

### 目标

1. **公共底层与架构实现分离**：`sim/core` 不出现任何 8051/251/RISC-V 专有语义；
   所有 ISA 相关行为（解码、寄存器模型、标志/比较、栈、异常/中断入口、返回值 ABI、
   终止判定、dump/disasm）都在 `sim/arch/<isa>/` 内实现。
2. **可扩展**：未来加入 RISC-V（或 ARM/RISC-V 变体）只需新增
   `sim/arch/riscv/`、`sim/soc/<board>/` 与注册表条目；`sim/core` 的接口按通用
   计算机体系结构抽象（可变字长、32/64 位寄存器、平坦地址空间、异常/CSR、MMU hook），
   不预先假设「8 位 CPU + SFR 窗口」。
3. **行为兼容**：现有 `sim251/mcs251` CLI/输出/dump 与 `scripts/sim8051.py` 的
   Python API 全部保持；c51/c251 全部回归基线不变。
4. **性能与体积**：251 吞吐不退化（数十 Mcy/s 量级）；8051 从 Python 迁到 C 内核后
   明显加速（目标 ≥10x）；零外部依赖，二进制百 KB 量级。

### 非目标

- 不做逐周期精确时序（保留每指令 cycle 计数的 hook，后续可接真实时序表）。
- 不实现完整 RISC-V 特权级/MMU/向量扩展（本阶段只保证接口能容纳，未来按需实现）。
- 不做 GDB stub / 多核 / 系统级外设总线模型。
- 不改变编译器侧接口（仍通过 Intel HEX / bin 解耦）。

## 2. 对照 `src/core` 的分层映射

| 编译器侧 (`src/`) | 仿真器侧 (`sim/`) | 说明 |
|---|---|---|
| `src/core/*.c/h`（pp/lexer/parser/ssa/ssa_pass/obj） | `sim/core/*`（cpu/bus/machine/run/load/trace/api） | 公共底座，不含具体架构语义 |
| `src/core/obj.h`（ObjFile/Section/Symbol 通用中间表示） | `sim/core/sim.h`（Sim/Bus/Region/Device/ArchOps/Trap/StopReason 通用抽象） | 后端之间共享的契约 |
| `src/core/c51/`（c51_gen/isel/encode/output） | `sim/arch/8051/`（decode/alu/regs/mem/stop/dump） | 独立架构后端，自包含 |
| `src/core/c251/`（c251_gen/isel/encode/output） | `sim/arch/mcs251/`（同上，Source Mode） | 独立架构后端 |
| 未来 `src/core/riscv/` | 未来 `sim/arch/riscv/` | 只新增目录 + 注册项 |
| `src/main.c`（`BACKEND_*` 选择、公共 CLI） | `sim/cli/main.c`（`--arch` 选择、公共 CLI） | 入口只做装配与分派 |
| 外设/机器差异（编译器侧无对应） | `sim/soc/<machine>/`（plain8051、stc32g、未来 riscv 板） | 机器描述：内存映射 + 设备实例 + 中断连线 |
| 共享 C 库/工具 | `sim/lib/sim_api.c` + `scripts/sim8051.py` 兼容层 | 对外 API/ctypes/CLI 复用同一内核 |

核心约束：**依赖方向单向**，`sim/arch/*` 与 `sim/soc/*` 可以依赖 `sim/core`，
`sim/core` 不 include 任何 `sim/arch/*` 或 `sim/soc/*` 头文件；架构通过注册表
（`SimArchDesc` 数组）被 core/CLI 发现，类似编译器 `main.c` 选择 `BACKEND_GEN`，
但改为运行期可选择的描述符表，便于同一二进制支持多架构与测试对比。

## 3. 总体架构

```
                 ┌─────────────────────────────────────────────────────┐
                 │ sim/cli/main.c  (公共 CLI + --arch/--machine 分派)    │
                 │ 单次运行 / --run-list 批处理 / dump/trace 选项        │
                 └───────────────┬─────────────────────────────────────┘
                                 │
        ┌────────────────────────▼────────────────────────────────────┐
        │ sim/core/                                                    │
        │  sim.c        Sim 生命周期、arch/machine 绑定、reset/step/run │
        │  bus.c        通用内存总线：Region 映射 + 读写回调 + 端序     │
        │  machine.c    机器描述装配（CPU + bus + devices + tick/irq）  │
        │  run.c        run_loop、cycles/icount、停止原因、批处理        │
        │  load.c       HEX/BIN（未来 ELF）加载，按机器内存映射放置      │
        │  trace.c      dump/snapshot/watch/opstats/coverage 框架       │
        │  device.c     通用设备接口（read/write/tick/irq 线）          │
        └───────┬───────────────────────┬───────────────────────┬─────┘
                │ ArchOps vtable        │ SimMachineDesc         │ SimDevice
   ┌────────────▼───────────┐  ┌────────▼───────────┐  ┌────────▼─────────────┐
   │ sim/arch/8051/         │  │ sim/soc/plain8051/ │  │ sim/devices/         │
   │  decode/alu/regs/      │  │  mem map + IRQ 接线 │  │  timer/uart/gpio/    │
   │  stack/irq/retval/     │  │  + 基础外设实例     │  │  intc/wdt/adc/spi/   │
   │  stop/dump             │  └────────────────────┘  │  i2c/pwm/rtc/eeprom  │
   ├────────────────────────┤                          └──────────────────────┘
   │ sim/arch/mcs251/       │  ┌────────────────────┐
   │  Source Mode 解码/     │  │ sim/soc/stc32g/    │
   │  WR/DR/PSW1/far/…      │  │  8051/251 风格     │
   ├────────────────────────┤  │  SFR/XFR 窗口 +    │
   │ sim/arch/riscv/ (未来) │  │  STC32G 外设组合   │
   │  RV32/64, CSR, trap,   │  └────────────────────┘
   │  MMU hook, 变长取指…   │
   └────────────────────────┘
```

对外产物（同一套源码）：

1. `c51sim`（或沿用 `mcs251` 名称）：统一 CLI，`--arch 8051|mcs251|riscv`
   `--machine plain8051|stc32g|...`，按注册表分派。
2. `libc51sim.so/.dll`：C ABI 共享库，供 `scripts/sim8051.py`（ctypes）与其他工具嵌入。
3. 保留 `sim251/mcs251` 兼容入口/构建路径，现有测试脚本无需立刻改动。

### 源码目录（实现阶段迁移，方案阶段不动文件）

```
sim/
  include/sim.h            公共 C API + 通用类型（Sim/Bus/Region/Device/ArchOps/Trap…）
  src/core/                sim.c bus.c machine.c run.c load.c trace.c device.c
  src/arch/8051/           8051 后端（自包含）
  src/arch/mcs251/         MCS-251 Source Mode 后端（自包含）
  src/arch/riscv/          未来 RISC-V 后端（先留空/仅接口文档）
  src/ir/                  通用 IR/SSA 仿真层（IR VM：解析/构建、执行、虚拟内存）
  src/target/              目标模型/ABI 契约（数据布局、指针/类型大小、端序、调用约定）
  src/soc/plain8051/       最小 8051 机器
  src/soc/stc32g/          STC32G 机器（8051 风格 SFR/XFR + 外设）
  src/devices/             与架构无关的设备模型（timer/uart/adc/...）
  src/lib/sim_api.c        对外 C API（ctypes/嵌入）
  src/cli/main.c           公共 CLI
  tests/                   公共框架单测 + 各 arch 单测/差分测试 + 跨层 oracle
```

## 4. 公共底层接口（`sim/core` 与 `sim/include/sim.h`）

### 4.1 通用类型

```c
typedef struct Sim Sim;
typedef struct SimCpu SimCpu;            /* 不透明：具体结构由 arch 后端定义 */
typedef struct SimBus SimBus;
typedef struct SimMachine SimMachine;

typedef enum {
    SIM_STOP_NONE = 0,
    SIM_STOP_CYCLE_LIMIT,      /* 达到 --cycles */
    SIM_STOP_STEP_LIMIT,       /* 达到 --steps / max_steps */
    SIM_STOP_HALTED,           /* 架构定义的自然停机（如 SJMP $ / WFI） */
    SIM_STOP_RET_ESCAPE,       /* 251: main RET 弹到代码外（restart） */
    SIM_STOP_RET_BELOW_SP,     /* 8051: baseline-SP 判定 main 返回 */
    SIM_STOP_ESCAPED,          /* 取指越界/执行到非法地址 */
    SIM_STOP_ILLEGAL_OPCODE,
    SIM_STOP_WATCHDOG,
    SIM_STOP_BREAKPOINT,
    SIM_STOP_EXCEPTION,        /* 未来 RISC-V 未处理异常/trap */
} SimStopReason;

typedef struct {
    uint64_t cycles;           /* 时序/外设 tick 计数 */
    uint64_t icount;           /* 已执行指令数（兼容 max_steps/统计） */
    uint16_t pc;
    SimStopReason stop;
} SimRunState;
```

地址空间不写死为 8051 枚举，改为**通用总线 + 区域**；`SimSpace` 仅作为
8051/251 兼容视图：

```c
typedef enum {
    SIM_ACCESS_R  = 1, SIM_ACCESS_W = 2, SIM_ACCESS_X = 4,
} SimAccess;

typedef struct SimRegion {
    uint64_t base, size;
    int      access;                       /* R/W/X 位图 */
    void    *owner;
    /* 读写回调：addr 为区域内偏移或全局地址（由 bus 约定），默认 RAM/ROM 走快路径 */
    uint64_t (*read)(void *owner, SimCpu *cpu, uint64_t addr, int width);
    void     (*write)(void *owner, SimCpu *cpu, uint64_t addr, uint64_t val, int width);
} SimRegion;
```

- `sim_bus_read(cpu, addr, width)` / `sim_bus_write(...)` 是**唯一**物理访问入口；
  `width` 支持 1/2/4/8 字节与端序参数，供 8 位 MCU 与 32/64 位 RISC-V 共用。
- 8051/251 的 `CODE/IRAM/EDATA/XRAM/SFR/XFR/EEPROM` 在各自 arch/soc 中注册为
  Region 或由 arch 的地址翻译函数映射到总线地址；`sim_read8(Sim*, SimSpace, addr)`
  兼容接口作为视图保留在 API 层。
- RISC-V 的 RAM/ROM/MMIO 直接注册为平坦物理地址 Region；可选 MMU 翻译由
  `ArchOps.translate` 或专用 Region 回调实现。

### 4.2 架构后端契约 `SimArchOps`

每个 `sim/arch/<isa>/` 提供一份 `const SimArchOps`，类似编译器后端提供的
`*_gen / *_link / *_write_asm / *_write_hex` 函数集合：

```c
typedef struct SimArchOps {
    const char *name;                 /* "8051" / "mcs251" / "riscv" */
    uint32_t    default_machine;      /* 默认机器 id */
    size_t      state_size;           /* SimCpu 具体结构大小 */

    /* 生命周期 */
    int  (*init)(SimCpu *cpu, Sim *sim);          /* 分配/初始化架构状态 */
    void (*reset)(SimCpu *cpu);
    void (*destroy)(SimCpu *cpu);

    /* 执行：取指+译码+执行一条指令；返回 0 成功，<0 非法指令/异常 */
    int  (*step)(SimCpu *cpu);

    /* 时序/外设/中断 */
    int  (*tick)(SimCpu *cpu, uint32_t cycles);   /* 返回是否触发停机/异常 */
    int  (*poll_interrupt)(SimCpu *cpu);          /* 采样 IRQ 线并进入入口 */
    void (*raise_irq)(SimCpu *cpu, int irq, int level);

    /* 调试/通用寄存器访问（供 dump、ctypes、trace、调试器） */
    int  (*get_pc)(SimCpu *cpu, uint64_t *pc);
    int  (*set_pc)(SimCpu *cpu, uint64_t pc);
    int  (*reg_count)(SimCpu *cpu);
    int  (*reg_read)(SimCpu *cpu, int idx, uint64_t *val);
    int  (*reg_write)(SimCpu *cpu, int idx, uint64_t val);
    void (*dump_state)(SimCpu *cpu, FILE *out, int qemu_compat);

    /* 终止判定与返回值 ABI */
    int  (*stop_check)(SimCpu *cpu, uint64_t prev_pc, uint32_t op0,
                       SimStopReason *out);
    int  (*retval)(SimCpu *cpu, uint64_t *val, int *width);

    /* 可选：反汇编（disasm 工具/调试），不支持则 NULL */
    int  (*disasm)(SimCpu *cpu, uint64_t addr, char *buf, size_t n);
} SimArchOps;

typedef struct SimArchDesc {
    const char   *name;               /* CLI --arch 名称 */
    const SimArchOps *ops;
    const SimMachineDesc *machines;   /* 支持的机器列表 */
    int           nmachines;
} SimArchDesc;
```

设计要点（为未来 RISC-V 留口）：

- `SimCpu` 不透明：8051/251 沿用现有紧凑结构；RISC-V 可以是 32/64 位通用寄存器
  文件 + CSR + 特权状态，互不影响。
- `step` 返回一条指令；变长指令（RISC-V RVC 16/32 位）由 arch 自己处理取指与
  PC 递增；core 不假设指令长度。
- `tick`/`poll_interrupt` 把「周期推进」与「异常/中断入口」分开；RISC-V 的
  trap/CSR/ECALL 在 arch 内实现，通过 `SimStopReason` 与 IRQ 接口与 core 交互。
- `stop_check` 返回通用 `SimStopReason`：8051 映射 baseline-SP/RET 检测，251 映射
  RET 越界 restart，RISC-V 映射 WFI/ecall/非法指令/trap。
- `retval` 由架构决定 ABI：8051 R6:R7，251 u16→WR6/u8→A/u32→DR4，未来 RISC-V a0。

### 4.3 机器/SoC 描述 `SimMachineDesc`

机器 = CPU 架构实例 + 总线 + 设备集合 + 内存映射 + 时钟/中断接线，与 ISA 解耦：

```c
typedef struct SimMachineDesc {
    const char *name;                  /* "plain8051" / "stc32g" / "riscv-virt" */
    const char *arch_name;             /* 默认绑定的架构 */
    void (*build)(SimMachine *m);      /* 注册 Regions、实例化 Devices、接线 IRQ */
    void (*reset)(SimMachine *m);
    void (*tick)(SimMachine *m, uint32_t cycles);
} SimMachineDesc;
```

- **通用设备**（`sim/devices/`）只依赖 `SimBus`/`SimDevice` 接口：
  `timer`、`uart`、`gpio`、`intc`、`wdt`、`adc`、`spi`、`i2c`、`pwm`、`rtc`、
  `eeprom/iap` 等；设备读写回调挂在 Region 或 8051 风格 SFR/XFR 窗口上，
  `tick(cycles)` 推进内部状态，中断通过 `sim_raise_irq(machine, line, level)` 上报。
- **8051 风格外设窗口**：SFR(0x80-0xFF)/XFR(0xFA00-0xFFFF) 只是
  `sim/soc/stc32g` 注册的特殊 Region/回调，不影响 core；SFR 别名（ACC/B/PSW/DPTR）
  由 arch 提供 `sfr_read/write` 钩子或设备回调处理。
- **机器差异**：`plain8051` 仅挂 T0/T1/UART/基础 IRQ；`stc32g` 挂 STC32G 全套；
  未来 RISC-V 板挂 MMIO 定时器/UART/CLINT/PLIC，无需改动 core/arch 契约。
- 中断控制器抽象：设备只产生 IRQ 线号/电平；由机器/架构的中断控制器（8051 IE/IP/
  TCON 逻辑在 arch/机器适配层；RISC-V 用 CLINT/PLIC 设备）决定是否进入入口与向量。

## 5. 两个现有架构后端

### 5.1 `sim/arch/8051/`

- 状态：R0-R7（IRAM bank 0x00-0x1F，PSW.RS1:RS0 选 bank）、A/B/SP/PSW/DPTR
  （SFR 窗口规范存储）、IRAM 256B、XRAM 64KB、CODE 64KB、SFR 128B。
- 解码：纯 8051 opcode 表（`0xA5` 等非法）；ALU/标志按 8051 PSW（CY/AC/F0/RS/OV/P，
  A 写入/逻辑后更新 P）。
- 内存：直接寻址 `<0x80`→IRAM，`>=0x80`→SFR；`@Ri`→IRAM 256B（含高 128 间接区）；
  `MOVX/DPTR`→XRAM；`MOVC`/取指→CODE；位寻址映射 IRAM 0x20-0x2F 与 SFR 位区。
- 栈/终止：8 位 SP、1 字节 PUSH/POP、2 字节 CALL/RET；终止策略复刻
  `sim8051.run_until_halt_or_sjmp_self`（首个 CALL 记录 baseline SP，RET 后 SP 回落
  视为 main 返回；`SJMP $`、非法 opcode 兜底）；返回 R6:R7。
- 外设：通过 `sim/soc/plain8051` 绑定基础 T0/T1/UART/IRQ。

### 5.2 `sim/arch/mcs251/`

- 状态/语义保持现 `sim251/src` 不变：R0-R15 + WR/DR（大端，DR60=SPX 小端例外）、
  PSW+PSW1(N/Z)、DPTR0/1+DPXL、EDATA 64KB、XRAM 64KB、XFR、EEPROM、far 24 位路由。
- 解码：现有 `decode_8051/decode_a5/decode_bit(A9)/decode_251` 混合分派整体迁入
  `sim/arch/mcs251/`，不污染 core 与 8051 后端。
- 终止/返回值：RET 目标在代码外→restart、escaped、cycle 上限、watchdog 等；
  u16→WR6、u8→A(R11)、u32→DR4；`-d cpu` dump 与现有 QEMU 兼容文本逐字节一致。
- 外设：`sim/soc/stc32g` 组合现有 STC32G 外设（T2-T4、UART2-4、ADC、SPI、I2C、
  PWM、WDT、LVD、RTC、EEPROM/IAP、比较器、DMA 等）。

### 5.3 未来 `sim/arch/riscv/`（接口验证目标，不在本轮实现）

接口预留能力：

- 32/64 位通用寄存器文件、PC 与 CSR 独立状态；`reg_read/reg_write` 按通用索引暴露；
- 变长取指（RV32I + C 扩展 16/32 位），PC 由 arch 递增；
- 无标志位（分支直接比较），ALU 不依赖 PSW；
- 异常/trap/ECALL/EBREAK/CSR 指令、特权模式、可选 MMU 翻译 hook
  （`translate(addr, access, mode)` 或专用 Region 回调）；
- 内存为平坦物理地址 + Region 映射（RAM/ROM/MMIO），ELF 加载器按段映射；
- 中断：CLINT/PLIC 作为 `sim/devices/` 中的设备，经 IRQ 线接 arch；
- 返回值 ABI：a0 (x10)；终止：WFI/ecall 退出约定；
- 最小验证：未来实现 RV32I + 一个 UART/定时器板，只新增
  `sim/arch/riscv/` + `sim/soc/riscv_virt/` + 注册表条目，`sim/core` 零修改即通过
  指令级测试（含 C 扩展/CSR 子集用例）。

## 6. 公共运行层、加载器与工具

- **运行循环**（`sim/core/run.c`）：统一维护 `cycles` 与 `icount`；每步调用
  `arch->step` → `arch->tick` → `machine->tick` → `arch->poll_interrupt` →
  `arch->stop_check`；支持 `max_cycles`、`max_steps`、`dump_every`、批处理
  `--run-list`；停止原因与 `SimRunState` 统一输出。
- **加载器**（`sim/core/load.c`）：Intel HEX（类型 00/01/02/04 + 校验和）与裸 bin；
  按机器内存映射放置（8051/251 的 CODE/EDATA 约定保持；未来支持 ELF32/64 段表）。
  现有 `C251_HEX_FILL_GAPS` 等环境变量行为保留。
- **trace/dump**（`sim/core/trace.c` + 各 arch 的 `dump_state`）：
  `-d cpu`、`-d in_asm`、`--dump-ram`、`--trace-stack`、`--trace-watch`、
  `--op-stats`、`--coverage`、`-sym`、`--trace-sfr/xfr` 等保持现有选项与输出格式；
  通用部分（文件输出、批处理、格式框架）在 core，架构专属字段由 arch 的
  `dump_state`/`disasm` 提供。
- **C API**（`sim/include/sim.h` + `sim/lib/sim_api.c`）：
  `sim_new(arch, machine)` / `sim_load_hex/bin` / `sim_reset` / `sim_step` /
  `sim_run` / `sim_state` / `sim_read_mem` / `sim_write_mem` / `sim_retval` /
  `sim_snapshot`；供 CLI、ctypes 与嵌入使用。
- **CLI**（`sim/cli/main.c`）：
  `c51sim [--arch 8051|mcs251|riscv] [--machine plain8051|stc32g|...] -bios FILE ...`
  公共选项统一；架构/机器可通过 `SimArchDesc`/`SimMachineDesc` 注册额外选项或
  dump 格式。`mcs251` 兼容入口默认 `--arch mcs251 --machine stc32g`，现有
  输出/选项/退出码逐字节保持。

## 7. Python 兼容层（`scripts/sim8051.py`）

保留原文件名与公开 API：

```python
def load_hex(path) -> bytearray
class CPU8051:
    # 兼容属性：code / iram / xram / sfr / pc / halted / _icount
    def step(self) -> bool: ...
    def run(self, max_steps=200_000) -> bool: ...
    def get_return_val(self) -> int: ...
    def get_return_signed(self) -> int: ...
    def run_until_halt_or_sjmp_self(self, max_steps=500_000) -> bool: ...
def run_hex(path, max_steps=500_000) -> (ret_signed, icount, timed_out): ...
```

实现首选 `ctypes + libc51sim`（`CPU8051` 内部持有一个 `Sim*`，arch=8051），
`code/iram/xram/sfr` 属性按需通过 `sim_read_mem/sim_write_mem` 同步；
`run_until_halt_or_sjmp_self` 映射为 8051 的 stop 策略与 `SIM_STOP_RET_BELOW_SP`/
`SIM_STOP_HALTED`；`run_hex` 也可在批量脚本中走子进程 batch。迁移期间保留
`SIM8051_BACKEND=python` 回退旧实现，全部脚本切换并回归通过后再移除。

## 8. 迁移阶段与验收

### Phase 0：冻结基线与接口
- 保存 251 侧黄金输出（103 functional、133 suite、106/107 execute 的
  retval/cycles/dump/stop reason）与 8051 侧基线（133 suite + 103 execute 的
  retval/icount/timed_out 与关键用例 trace）。
- 定稿 `sim/include/sim.h` 的 `SimArchOps`/`SimBus`/`SimDevice`/`SimMachineDesc`/
  `SimStopReason`。

### Phase 1：把 sim251 抽成 `sim/core` + `sim/arch/mcs251` + `sim/soc/stc32g`
- 只做目录/符号迁移与通用接口包装，保持 `mcs251` CLI 输出、dump、cycles 逐字节一致；
  外设暂保留在 stc32g 机器内（先不强行通用化）。
- 验收：103 functional / 133 suite / 106 execute（`--include-slow` 107）全绿，
  吞吐不退化，dump diff 为空。

### Phase 2：实现 `sim/arch/8051` + `sim/soc/plain8051`
- 移植纯 8051 opcode/ALU/内存/栈/中断/终止/返回 ABI；差分测试对照旧
  `scripts/sim8051.py`（全部 c51 suite 133 + execute 103 的 retval/icount/timed_out，
  加随机指令流逐步状态对比：PC/A/B/R0-R7/SP/PSW/内存）。
- 验收：100% 一致；8051 侧性能 ≥10x Python 实现。

### Phase 3：设备/机器通用化
- 将 STC32G 外设拆为 `sim/devices/` 通用设备 + `sim/soc/stc32g` 机器描述；
  `sim/soc/plain8051` 仅挂基础设备；跑通 `functional.py` 外设组与
  `sim251/tests/periph/*`，251 行为不变。

### Phase 4：C API / CLI / Python 兼容层
- 产出 `libc51sim` 与统一 CLI；保留 `mcs251` 入口；`scripts/sim8051.py` 切到
  ctypes 后端并保留原 API/属性；所有现有脚本不改调用方式即可运行。
- 验收：`run_suite.py`、`suite_check.py`、`compare_output.py`、`compare_sdcc.py`、
  `run_sdcc_tests.py`、`debug_trace.py`、`disasm.py` 全部通过；c51/c251 回归全绿。

### Phase 5：清理与文档
- 移除或归档旧 Python 解释器实现；更新 `README.md`、`sim251/README.md`、
  `version.txt`；记录性能数据与已知限制。

### Phase 6（未来）：RISC-V 后端验证
- 新增 `sim/arch/riscv/`（RV32I + CSR/trap 子集）与 `sim/soc/riscv_virt/`
  （RAM/ROM/MMIO 定时器/UART），不改 `sim/core` 即接入 CLI/API；用最小固件与
  指令级测试验证接口通用性（变长取指、32 位寄存器、平坦内存、ELF 加载、a0 返回）。

## 9. 新增架构检查清单（保证扩展不侵入 core）

1. 新建 `sim/arch/<isa>/`：实现 `SimArchOps`（init/reset/step/tick/poll_interrupt/
   reg 访问/dump/stop_check/retval），定义架构状态结构。
2. 新建 `sim/soc/<machine>/`：用 `SimBus`/`SimRegion` 注册内存映射，实例化
   `sim/devices/` 设备并接线 IRQ。
3. 在 `sim/src/arch/registry.c` 注册 `SimArchDesc` 与机器列表；CLI/API 自动发现。
4. 不需要修改 `sim/core/*` 或其它 arch 目录；若确需新能力，只在 `SimArchOps`/
   `SimBus` 增加**可选**钩子（NULL = 默认行为），并补公共单测。

## 10. 通用 IR/SSA 仿真层与目标模型层（讨论稿）

> 仓库已有 `simssa/simssa.py`（~1200 行 Python）：解析 `c251cc -ssa` 文本、解释执行
> SSA、合并 `c251_libc.c`、按 EXPECT 跑 suite/execute/ssa，并支持 `--before/--stats`。
> 它验证了「通用层单独仿真」的可行性，但当前硬编码了 c251cc/c251_libc.c、小端内存、
> 16 位虚拟地址布局（DATA_BASE/LOCAL_BASE/FUNC_BASE）、固定局部槽等，需要正式
> 纳入统一架构并参数化。

### 10.1 为什么需要独立的通用层仿真

1. **语义参考 (oracle)**：SSA 是前端 + 类型/布局 + 优化器的共同产物，与目标 ISA
   无关；IR 仿真可以直接验证「C 语义 → SSA」是否正确，不需要先经过后端/编码器。
2. **故障分层**：
   - 同程序 O0/O1/O2 的 IR 仿真结果不一致 → 优化器 bug；
   - IR 结果正确但机器仿真结果错 → 后端/编码器/机器仿真 bug；
   - 多目标（8051/251/RISC-V）IR 结果一致但某目标机器结果错 → 该目标后端/ABI/仿真器。
3. **新架构前置验证**：未来 RISC-V 可先用 IR 仿真 + TargetModel 验证前端/优化/ABI，
   不必等完整 ISA/外设就绪。
4. **测试效率与 fuzz**：IR 指令语义密度高、无周期/外设噪声，适合随机程序差分测试；
   `--before/--stats` 可量化优化 pass。

### 10.2 层次划分（建议）

- **L0 机器/ISA 仿真**：`sim/arch/<isa>/` + `sim/soc/<machine>/`（§3–§9），
  执行机器码，有寄存器/总线/外设/周期/中断。
- **L1 通用 IR/SSA 仿真**：`sim/ir/`，执行结构化 SSA（基本块/phi/类型化值/
  类型化内存），不依赖具体 ISA；复用 `sim/core` 的运行循环、停止原因、trace、
  snapshot、结果读取框架，但**执行契约不同**（无取指/无物理寄存器文件/无周期外设）。
- **L1.5 目标模型/ABI 契约层**（可称 `sim/target`，即中间抽象层）：
  描述目标数据布局与调用约定，供 IR 仿真与机器仿真共享：
  - 端序（8051/251 大端；RISC-V 小端）、指针宽度（8051/251=2，c251 far=4，
    RISC-V RV32=4/RV64=8）、int/long/short/char 大小、对齐与结构体布局；
  - 全局/局部/栈/函数指针的虚拟地址布局规则；
  - 参数传递/返回值/varargs ABI（8051 R6:R7；251 WR6/A/DR4；RISC-V a0）；
  - `volatile`/MMIO 语义、未定义行为/越界策略（`--strict`）。
  TargetModel 可由编译器按目标导出 descriptor（与 `-ssa` 同源），避免仿真器与
  编译器类型系统漂移。
- **L2 差分编排/oracle 层**（测试框架，可理解为「大脑/调度层」）：
  同一源码分别走 IR（O0/O1/O2）与机器码（各目标），比较返回值、内存副作用、
  MMIO/volatile trace，并在不一致时定位到优化器/后端/仿真器。

### 10.3 接口取舍

- 不建议把 IR 仿真硬塞进 `SimArchOps`（机器码取指、寄存器文件、总线模型不适合 SSA）。
  建议在 `sim/core` 抽象更上层的执行契约 `SimExecOps`：
  `load/reset/step/run/stop_reason/retval/snapshot/trace`，由两类引擎实现：
  - `MachineEngine`（`sim/arch/*` + `sim/soc/*`）
  - `IrEngine`（`sim/ir/*`）
  公共 run loop/CLI/停止原因/结果读取复用 `sim/core`；IR 的“步”可以是一条 IR 指令
  或一个基本块，虚拟内存用 `SimBus` 的简化 Region 实现或独立 `IrMemory`。
- IR 来源两种方案：
  1. 继续解析 `-ssa` 文本（解耦、易调试），加版本号与 `target` descriptor 行；
  2. 直接复用 `src/core/ssa.h` 的 IR 结构/序列化（C 版 IR VM 链接 `src/core/ssa.c`
     或读二进制 IR），避免文本格式漂移。
  建议近期保留文本解析（`simssa.py` 作为参考实现/回退），中期定义稳定 IR 描述并
  迁到 C 内核，Python 只保留兼容 CLI/API。
- CLI 草案：`c51sim --level ir --target mcs251 [-O1] file.ssa`（或 `--ir`）；
  兼容 `simssa.py --suite/--execute/--ssa/--before/--stats`。

### 10.4 语义边界

- **应模拟**：标量/指针算术、类型转换/截断/扩展、phi 并行语义、分支/switch、
  函数调用/返回/递归/间接调用、全局初始化与局部/栈/堆内存、结构体按字节拷贝、
  按值传参/返回、varargs、32 位 long、指针与整数互转（受 TargetModel 约束）。
- **不模拟/仅插桩**：周期/外设/中断/DMA/SFR 时序、未定义行为的具体结果
  （`--strict` 报错或固定策略）、代码在真实硬件上的竞态/volatile 时序。
  硬件相关测试仍由 ISA 仿真负责；IR 层可对 MMIO/SFR 访问做记录/桩函数以支持简单
  可观测用例。
- **当前 `simssa` 待补齐**：支持 c51 目标（2 字节指针/大端/16 位地址）、
  TargetModel 参数化（端序/指针宽度/地址布局/ABI）、c251 far 指针 4 字节与
  地址空间语义、结构体/全局初始化数据字节序、与编译器类型系统一致的布局。

### 10.5 Braun SSA 构造层与 IR 仿真层的关系

- **构造算法**：`src/core/ssa.c` 采用 Braun et al. 2013
  *Simple and Efficient Construction of Static Single Assignment Form* 的
  on-the-fly 风格：
  - 每块 `var_map`（变量→当前值）、`sealed` 标志、`incomplete` 未完成 phi 列表；
  - `ssa_build_read` / `ssa_read_recursive`：当前块查找 → 单前驱递归读取 →
    多前驱且未密封时插入 incomplete phi → 已密封时插入 phi 并
    `ssa_add_phi_operands` 填充前驱操作数；
  - `ssa_build_write`：在当前块写入变量当前值；
  - `ssa_build_seal`：在结构化控制流汇合点（if/while/do/for/switch/goto 标签）
    密封块并回填 incomplete phi；
  - `ssa_try_remove_trivial_phi`：消除只含一个不同值的平凡 phi（置 NOP），并用
    `PendingReplace` 延迟应用替换（避免 phi 的 use 在 seal 之后才发射导致悬空引用）。
- **它不是仿真层**：Braun 算法负责 AST → SSA（编译期构造）；IR 仿真层执行构造出的
  SSA（`simssa.py` / 未来 `sim/ir`）。两者之间是 IR 契约（Block/Phi/Value/类型）。
- **给 IR 仿真的约束**：
  - phi 必须按并行语义求值（前驱边同时读旧值），并支持循环自引用/`undef`
    （当前实现以值 0 作 undef 哨兵）；
  - incomplete phi / trivial phi 是构造期中间态，最终 IR 中不应再被引用（NOP phi
    的 use 必须已替换），IR 仿真/校验器应检查并拒绝悬空引用；
  - `--strict` 下对 undef、越界、未知符号报错，普通模式按固定策略处理。
- **建议补充的通用层验证**：一个 SSA verifier（与仿真器共享 IR 契约）：
  支配关系（use 被 def 支配）、phi 操作数数量/标签与 CFG 前驱一致、值类型一致、
  无 NOP/悬空 phi 引用、全局初始化字节序/布局与 TargetModel 一致。这比“仿真 Braun
  算法”更有价值：Braun 层本身用构造不变量 + verifier + 差分测试验证即可。

### 10.6 是否要“转成 Braun 语法/形式化重写”构造器

Braun 论文本身给的是伪代码/算法（`readVariable/writeVariable/sealBlock` +
incomplete phi + trivial phi 消除），并没有独立语法。若“转成 Braun 语法”指：

1. **重写整个 SSA 构造器为论文的规范形式**：不必要。现有 `ssa.c` 已是该算法，
   且带 `PendingReplace` 等针对“边构造边发射”的工程修正；整体重写风险高、收益低。
2. **改成 block-argument / 结构化 IR 语法（类似 MLIR/SIL）**：不必要。会牵动所有
   SSA pass、两个后端、`simssa` 与文本格式；当前 phi+前驱标签已足够表达，且
   IR 仿真/verifier 只需要稳定契约（CFG 前驱、phi 标签、类型、TargetModel）。
3. **补齐 Braun 的关键工程要素**：值得做，且低风险：
   - 引入 use list（`value -> uses`），把 `replace_uses` 从全函数扫描改为 O(1)，
     平凡 phi 消除可用 worklist 迭代；可保留 `PendingReplace` 作安全网；
   - 明确任意 CFG（含 goto/不可约）的 seal 策略，并用 fuzz/verifier 验证
     incomplete phi 全部解析、无 NOP 悬空引用；
   - SSA verifier（支配、phi 操作数/标签与 CFG 一致、类型、undef 策略）；
   - 若觉得有趣：写一个 Python 参考版 Braun 构造器（直接照论文伪代码），对随机
     CFG/小程序与 C 构造器做差分测试，作为测试 oracle；不进入生产路径。

## 11. 风险与对策

| 风险 | 说明 | 对策 |
|---|---|---|
| 抽象泄漏架构细节 | 把 8051 SFR/PSW/8 位栈等假设写进 core，未来 RISC-V 无法复用 | core 只保留总线 Region、设备、运行循环、stop 原因、通用寄存器访问；架构语义全部在 `sim/arch/*` |
| 内存模型差异 | 8051 `@Ri` 256B IRAM vs 251 EDATA 64KB vs RISC-V 平坦 32/64 位地址 | 统一 `SimBus` + Region/翻译钩子；8051/251 用地址翻译/特殊 Region 适配，兼容视图 `SimSpace` 留在 API 层 |
| 标志/异常模型差异 | 8051/251 有 PSW/PSW1，RISC-V 无标志且有 trap/CSR | 标志留在各 arch 状态；core 只暴露 `SimStopReason`/IRQ 接口；trap 在 arch 内处理 |
| opcode 语义冲突 | 8051 与 251 Source Mode 共用 opcode 但部分含义不同 | 每个 arch 独立解码分派与覆盖表；两模式分别全 opcode 单测 + 差分测试 |
| 栈/终止/ABI 差异 | 8051 baseline-SP + R6:R7；251 RET 越界 restart + WR6/A/DR4；RISC-V WFI/ecall + a0 | 由 `ArchOps.stop_check`/`retval` 提供；core 统一输出 stop reason，兼容层按旧语义映射 |
| Python API 兼容 | 脚本直接访问 `cpu.iram/sfr/pc/halted/_icount` 与 `step()` | ctypes 兼容类按需同步；保留旧实现回退开关；逐脚本回归 |
| 性能回退 | 统一抽象引入每指令间接调用/状态拷贝 | `step` 以函数指针每指令调用一次；热路径内联；`SimCpu` 由 arch 定义保持紧凑；Phase 1 设吞吐门槛 |
| Windows/Linux 构建 | 仓库有 Makefile/Make.bat，零外部依赖 | 仅 C99+libc；Makefile/Make.bat 同步；WSL/MinGW 双端验证 |
| 测试时间 | 251 已有 0041-queen ~50s 慢用例 | 默认 runner 继续跳过慢用例，保留 `--include-slow`；差分测试用 `--run-list` 批处理降低开销 |
