# sim — 统一 8051 / MCS-251 仿真器

公共内核 (`src/core`) + 独立架构后端 (`src/arch/<isa>`) + 机器/外设组合
(`src/soc/<machine>`)。设计与迁移计划见
[`docs/2026-12-29-unified-sim-design.md`](../docs/2026-12-29-unified-sim-design.md)。

## 当前进度

- **Phase 0/1 已完成**：统一骨架 + `mcs251` 后端 + `stc32g` 机器；行为与旧
  `sim251/mcs251` 逐字节一致（`-d cpu` dump / `--dump-ram` / `--run-list` /
  cycles / 退出码）。
- **Phase 2 已完成**：`arch/8051` + `soc/plain8051`（C 实现）；与旧
  `scripts/sim8051.py` 差分测试：suite 133/133、execute 104/104（排除 c51
  已知不适用 `0106-bnot` 与慢基线 `0041/0042`）返回值/超时/全状态逐项一致。
- **Phase 4（8051 部分）已完成**：`libc51sim.so` + `scripts/sim8051_native.py`
  ctypes 兼容层；`scripts/sim8051.py` 保持原 API，自动优先原生后端
  （`SIM8051_BACKEND=python` 可回退）；2M 步耗时 0.039s vs 7.35s（~188x）。
- **Phase 5（首版）已完成**：`sim/target/target.py` TargetModel（8051/mcs251/
  riscv32/riscv64）+ `sim/ir/irsim.py`（由 simssa 演进，支持 `--target`、
  `@xdata/@code`、`@mem=N` 内存宽度、SFR/sbit、端序/指针宽度参数化）；
  `simssa/simssa.py` 保留为兼容入口。
  - IR suite（mcs251/8051）：85 OK / 0 FAIL（46 无 EXPECT + 2 硬件中断 SKIP）
  - IR execute：mcs251 106 OK / 0 FAIL（0041 慢基线 SKIP）；8051 104 OK
    （0039-sizeof/0106-bnot 为 c51 已知不适用项）
  - 跨层 oracle `sim/tests/diff_ir.py`：mcs251 240 用例 **0 差异**；
    8051 240 用例 **0 差异**（oracle 曾暴露 c51 指针参数/结构体指针两处 bug，
    已修复：`c51_isel_mem.c` 仅对 load_size>=3 做 scratch 目标迁移；
    `c51_optimize.c` 识别 `PUSH/POP 0..7` 为 R0..R7 别名，避免误删 `MOV R0,A`）。
- **Phase 3（进行中）**：`sim/src/devices/` 设备框架落地——core 机器设备表
  (`sim_machine_add_device`/`find_device`/reset/tick 分派) +
  `devices/timer8051.c`（8051 T0/T1，接入 `plain8051`/`arch/8051`）+
  `devices/stc32g_timer.c`（STC32G T0-T4，状态从 MCS251 移入设备，接入
  `stc32g` 机器）；8051 差分 133/133、execute 104/104 与 251 回归全部保持不变。
  其余 STC32G 外设仍在 `soc/stc32g/soc.c`，后续继续拆为通用设备。
- **Phase 6（最小验证）**：新增 `sim/arch/riscv`（RV32I 基础整数指令：LUI/AUIPC/
  JAL/JALR/BRANCH/LOAD/STORE/OP-IMM/OP/FENCE/ECALL/EBREAK；小端取指/访存、32 位
  通用寄存器、无标志分支）+ `sim/soc/riscv_virt`（RAM @ 0x10000000，64KB，经
  `SimBus` Region 注册）；`tests/test_riscv.py` 5 项接口验证全部通过
  （ALU/循环/内存/函数调用/有符号无符号分支）。未实现 C 扩展/CSR/trap/MMU/ELF。
- 后续：STC32G 外设拆分为 `sim/devices/`、完整 C API/CLI 兼容层（Phase 4 剩余）、
  RISC-V 扩展（C 扩展/CSR/trap/MMU/ELF/设备）。

## 构建

```bash
cd sim
make            # -> ./c51sim
make debug      # -> ./c51sim_o0
make test-251   # 用 ./c51sim 跑现有 251 functional + suite + execute
make test-8051  # C 8051 后端 vs 旧 scripts/sim8051.py 全状态差分
make test-ir    # IR/SSA 仿真 (mcs251) + IR vs 机器仿真 oracle
make test-riscv # RV32I 最小后端接口验证
```

## 目录

```
include/sim.h          公共 C API + SimArchOps/SimBus/SimDevice/SimMachineDesc
src/core/              公共内核（sim/bus/device/load/trace）
src/arch/mcs251/       MCS-251 Source Mode 后端（自包含）
src/soc/stc32g/        STC32G 机器（当前与 mcs251 状态共置）
src/cli/main.c         统一 CLI（当前默认 mcs251/stc32g，保留 sim251 选项）
```

## 新增架构

1. `src/arch/<isa>/`：定义架构状态结构（`struct SimCpu`）并实现 `SimArchOps`。
2. `src/soc/<machine>/`：定义 `SimMachineDesc`（内存映射/设备/中断接线）。
3. `src/arch/registry.c`：加入 `SimArchDesc`/`SimMachineDesc` 表项。
4. `src/core` 不需要修改；新架构应通过公共接口接入 CLI/API。
