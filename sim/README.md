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
- 后续：外设拆分 `sim/devices/`（Phase 3）、完整 C API/CLI 兼容层（Phase 4 剩余）、
  `sim/ir` IR/SSA 仿真层 + TargetModel（Phase 5）、未来 `arch/riscv`（Phase 6）。

## 构建

```bash
cd sim
make            # -> ./c51sim
make debug      # -> ./c51sim_o0
make test-251   # 用 ./c51sim 跑现有 251 functional + suite + execute
make test-8051  # C 8051 后端 vs 旧 scripts/sim8051.py 全状态差分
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
