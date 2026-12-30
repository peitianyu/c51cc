# sim — 统一 8051 / MCS-251 仿真器

公共内核 (`src/core`) + 独立架构后端 (`src/arch/<isa>`) + 机器/外设组合
(`src/soc/<machine>`)。设计与迁移计划见
[`docs/2026-12-29-unified-sim-design.md`](../docs/2026-12-29-unified-sim-design.md)。

## 当前进度

- **Phase 0/1 已完成**：统一骨架 + `mcs251` 后端 + `stc32g` 机器；行为与旧独立 MCS-251 解释器
  逐字节一致（`-d cpu` dump / `--dump-ram` / `--run-list` /
  cycles / 退出码）。
- **Phase 2 已完成**：`arch/8051` + `soc/plain8051`（C 实现）；与旧
  `scripts/sim8051.py` 差分测试：suite 133/133、execute 104/104（排除 c51
  已知不适用 `0106-bnot` 与慢基线 `0041/0042`）返回值/超时/全状态逐项一致。
- **Phase 4 已完成**：`libc51sim.so` + `scripts/sim8051_native.py`
  ctypes 兼容层；`scripts/sim8051.py` 保持原 API，自动优先原生后端
  （`SIM8051_BACKEND=python` 可回退）；2M 步耗时 0.039s vs 7.35s（~188x）。
  `CPU8051` 兼容层补齐位/栈/取指/标志辅助方法；统一 CLI 增加 `--serial`
  通用设备重定向（`sim_set_serial`）与 ELF 固件自动识别（`sim_load_elf`）。
- **Phase 5（首版）已完成**：`sim/target/target.py` TargetModel（8051/mcs251/
  riscv32/riscv64）+ `sim/ir/irsim.py`（由 simssa 演进，支持 `--target`、
  `@xdata/@code`、`@mem=N` 内存宽度、SFR/sbit、端序/指针宽度参数化）；
  `sim/ir/irsim.py` 为唯一 IR/SSA 仿真入口（旧 `simssa/` 已合并移除）。
  - IR suite（mcs251/8051）：85 OK / 0 FAIL（46 无 EXPECT + 2 硬件中断 SKIP）
  - IR execute：mcs251 106 OK / 0 FAIL（0041 慢基线 SKIP）；8051 104 OK
    （0039-sizeof/0106-bnot 为 c51 已知不适用项）
  - 跨层 oracle `sim/tests/diff_ir.py`：mcs251 240 用例 **0 差异**；
    8051 240 用例 **0 差异**（oracle 曾暴露 c51 指针参数/结构体指针两处 bug，
    已修复：`c51_isel_mem.c` 仅对 load_size>=3 做 scratch 目标迁移；
    `c51_optimize.c` 识别 `PUSH/POP 0..7` 为 R0..R7 别名，避免误删 `MOV R0,A`）。
- **Phase 3（已完成）**：`sim/src/devices/` 设备框架落地——core 机器设备表
  (`sim_machine_add_device`/`find_device`/reset/tick 分派) +
  `devices/timer8051.c`（8051 T0/T1，接入 `plain8051`/`arch/8051`）+
  STC32G 外设全部拆为独立设备并接入 `stc32g` 机器：
  `stc32g_timer`（T0-T4）、`stc32g_uart`（UART1-4）、`stc32g_wdt`、
  `stc32g_adc`、`stc32g_spi`、`stc32g_i2c`、`stc32g_rtc`、
  `stc32g_pwm`（PWMA/PWMB）、`stc32g_dma`、`stc32g_cmp`、`stc32g_iap`、
  `stc32g_exti`（INT0/2/3 脉冲 + LVD）；各设备自带 reset/tick，按原
  `mcs251_soc_cycle` 顺序注册到机器，行为与回归逐项一致（251 functional
  103 PASS、suite 133 OK、execute 106 PASS；8051 差分 133/133、104/104）。
  `devices/stc32g_soc.c` 仅保留机器胶水（设备绑定、XFR 写副作用、中断控制器）。
- **Phase 6 已完成（最小验证 + 扩展）**：`sim/arch/riscv` 支持 RV32IM 基础整数
  与乘除指令、RV32C 压缩指令整数子集、Zicsr/CSR、M/S/U 特权级、trap/mret、
  ECALL/EBREAK、Sv32 两级页表翻译；`sim/soc/riscv_virt` 挂接 RAM
  @ 0x10000000、CLINT @ 0x02000000、UART16550 @ 0x20000000（经 `SimBus`
  Region 注册）；core 新增 ELF32/ELF64 加载（`sim_load_elf`，`sim_load_firmware`
  自动识别）；`tests/test_riscv.py` 16 项验证全部通过（含 CSR/trap/RVC/UART
  loopback/CLINT 定时器中断/Sv32 MMU/RV32M 乘除/ELF32/ELF64）。
- **已知限制**：
  - RISC-V 仅 RV32（无 RV64/F/D/PMP/PLIC/AMO），RV32C 仅整数子集，ELF 仅加载
    `PT_LOAD` 段（无重定位/符号/共享库），`disasm` 未实现；CLINT `mtime` 每指令 +1
    （非真实周期表）。
  - 8051/251 为逐指令周期计数模型，不做逐周期精确时序；SFR/XFR 设备通过寄存器
    窗口指针接线（非完整 MMIO Region）。
  - 旧纯 Python 8051 解释器保留在 `scripts/sim8051.py` 作差分 oracle/回退
    （`SIM8051_BACKEND=python`）；旧 `sim251/` 目录已移除，测试集并入 `sim/tests/`。

## 构建

```bash
cd sim
make            # -> ./c51sim
make debug      # -> ./c51sim_o0
make test-251   # 用 ./c51sim 跑现有 251 functional + suite + execute
make test-8051  # C 8051 后端 vs 旧 scripts/sim8051.py 全状态差分
make test-ir    # IR/SSA 仿真 (mcs251) + IR vs 机器仿真 oracle
make test-riscv # RV32IM(+C/CSR/trap/Sv32/ELF/MMIO) 后端验证
make test-periph # STC32G 外设模型测试 (sim/tests/periph/*)
make test-all   # 上述全部回归
```

## 目录

```
include/sim.h          公共 C API + SimArchOps/SimBus/SimDevice/SimMachineDesc
src/core/              公共内核（sim/bus/device/load/trace）
src/arch/mcs251/       MCS-251 Source Mode 后端（自包含）
src/devices/8051/       8051 设备（T0/T1）
src/devices/stc32g/     STC32G 外设设备（Timer/UART/WDT/ADC/SPI/I2C/RTC/PWM/DMA/CMP/IAP/EXTI+LVD）
src/devices/riscv/      RISC-V virt 设备（CLINT/UART16550）
src/soc/stc32g/        STC32G 机器描述（实例化/注册设备）
src/cli/main.c         统一 CLI（默认 mcs251/stc32g）
tests/                 functional/periph/diff/oracle/riscv 测试
```

## 新增架构

1. `src/arch/<isa>/`：定义架构状态结构（`struct SimCpu`）并实现 `SimArchOps`。
2. `src/soc/<machine>/`：定义 `SimMachineDesc`（内存映射/设备/中断接线）。
3. `src/arch/registry.c`：加入 `SimArchDesc`/`SimMachineDesc` 表项。
4. `src/core` 不需要修改；新架构应通过公共接口接入 CLI/API。
