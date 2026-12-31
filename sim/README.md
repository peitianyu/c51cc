# sim — 统一指令级仿真器 (8051 / MCS-251 / RISC-V)

公共内核 (`core/`) + 独立架构后端 (`arch/<isa>/`) + 设备/机器组合 (`devices/`、`soc/`)，
统一 CLI (`cli/main.c`) 与共享库 (`libc51sim`)。设计与迁移计划见
[`docs/2026-12-29-unified-sim-design.md`](../docs/2026-12-29-unified-sim-design.md)。

## 目录

```
sim/
  sim.list               共享库源列表 (build/libc51sim.so)
  simcli.list            CLI 源列表 (@sim.list + cli/main.c -> build/c51sim)
  include/sim.h          公共 C API + SimArchOps/SimBus/SimDevice/SimMachineDesc
  core/                  公共内核 (sim/bus/device/load/trace)
  arch/mcs251/           MCS-251 Source Mode 后端
  arch/8051/             8051 后端 (语义与 scripts/sim8051.py 逐条对齐)
  arch/riscv/            RV32IM (+RV32C/CSR/trap/Sv32) 后端
  arch/registry.c        架构/机器注册表
  devices/8051/          8051 设备 (T0/T1)
  devices/stc32g/        STC32G 外设 (Timer/UART/WDT/ADC/SPI/I2C/RTC/PWM/DMA/CMP/IAP/EXTI+LVD)
  devices/riscv/         RISC-V virt 设备 (CLINT/UART16550)
  soc/stc32g/            STC32G 机器
  soc/plain8051/         plain8051 机器
  soc/riscv_virt/        riscv_virt 机器
  cli/main.c             统一 CLI (默认 mcs251/stc32g)
```

测试数据在 `test/sim/`（`periph/*/*.c` 外设测试、`stc32g_led.c`）；
Python 测试/工具脚本在 `scripts/sim/`。

## 构建

全部产物输出到仓库根目录 `build/`（源文件列表用 `@list`，见 `sim.list` / `simcli.list`）：

```bash
scripts/build.sh                    # 构建全部 (编译器 + 仿真器)
scripts/build.sh c51sim libc51sim   # 只构建仿真器 CLI / 共享库

# 等价的手工命令 (在 sim/ 目录内)
(cd sim && gcc -O1 @simcli.list -o ../build/c51sim)
(cd sim && gcc -O1 -fPIC @sim.list -shared -o ../build/libc51sim.so)
```

## 测试

```bash
python scripts/run.py sim              # 全部仿真器测试
python scripts/run.py sim periph       # 只跑某一组
```

| 组 | 脚本 | 内容 |
|----|------|------|
| functional | `scripts/sim/functional.py` | MCS-251 指令解码 / CPU / 内存模型 / 外设 / CLI 功能测试 (103 项) |
| diff8051 | `scripts/sim/diff_8051.py` | 8051 后端 vs 纯 Python 解释器 (`scripts/sim8051.py`) 全状态差分：suite 133 + execute 104 |
| ir | `scripts/sim/irsim.py` / `scripts/sim/diff_ir.py` | IR/SSA 层仿真 (`--target 8051\|mcs251\|riscv32\|riscv64`) + IR vs 机器仿真跨层 oracle (240 用例 0 差异) |
| riscv | `scripts/sim/test_riscv.py` | RV32IM(+C/CSR/trap/Sv32/ELF/MMIO) 后端验证 (16 项) |
| periph | `scripts/sim/run_periph.py` | STC32G 外设模型测试 (14 项，源在 `test/sim/periph/`) |

也可直接运行单个脚本，例如：

```bash
build/c51sim -bios app.hex -d cpu -D dump.log --cycles 5000000
python scripts/sim/irsim.py test/suite/01_const_expr.c
python scripts/sim/run_periph.py uart
```

## 特性与实现要点

- **统一 CLI**：`--arch` / `--machine` 运行期选择架构与机器；`--dump-ram` 全状态导出、
  `--serial` 通用设备重定向、`--run-list` 批处理、`--run-state` (cycles/icount/stop)、
  `--input`/`--int0`/`--int2`/`--int3`/`--lvd` 激励注入、`--coverage`、ELF 固件自动识别。
- **MCS-251**：Source Mode 全指令集、位寻址、WR/DR 寄存器对、中断控制器；
  STC32G 外设拆为独立设备 (`devices/stc32g/*`)，`stc32g_soc.c` 仅保留机器胶水
  (设备绑定、XFR 写副作用、中断控制器)。
- **8051**：`arch/8051` + `soc/plain8051` + `devices/8051/timer8051.c`；
  与 `scripts/sim8051.py` 差分测试返回值/超时/全状态逐项一致。
- **RISC-V**：RV32IM 整数与乘除、RV32C 压缩指令整数子集、Zicsr/CSR、M/S/U 特权级、
  trap/mret、ECALL/EBREAK、Sv32 两级页表；`soc/riscv_virt` 挂接 RAM @0x10000000、
  CLINT @0x02000000、UART16550 @0x20000000；ELF32/ELF64 `PT_LOAD` 加载。
- **兼容层**：`scripts/sim8051.py` 保持旧 `CPU8051`/`run_hex` API，默认优先
  `build/libc51sim.so` (ctypes)，`SIM8051_BACKEND=python` 回退到纯 Python 实现
  (用作差分 oracle)。

## 新增架构

1. `arch/<isa>/`：定义架构状态结构 (`struct SimCpu`) 并实现 `SimArchOps`。
2. `soc/<machine>/`：定义 `SimMachineDesc` (内存映射/设备/中断接线)。
3. `arch/registry.c`：加入 `SimArchDesc`/`SimMachineDesc` 表项。
4. `core/` 不需要修改；新架构通过公共接口接入 CLI/API。
5. 把新源文件加入 `sim.list`（若只给 CLI 用则加到 `simcli.list`）。

## 已知限制

- RISC-V 仅 RV32 (无 RV64/F/D/PMP/PLIC/AMO)，RV32C 仅整数子集，ELF 仅加载
  `PT_LOAD` 段 (无重定位/符号/共享库)，`disasm` 未实现；CLINT `mtime` 每指令 +1。
- 8051/251 为逐指令周期计数模型，不做逐周期精确时序；SFR/XFR 设备通过寄存器
  窗口指针接线 (非完整 MMIO Region)。
