# sim251 — MCS-251 兼容入口与测试集

> 统一仿真器已迁移到 [`sim/`](../sim/README.md)（`sim/c51sim`，覆盖 8051 / MCS-251 /
> RISC-V，含 `libc51sim`、STC32G 外设设备层、RISC-V C/CSR/trap/Sv32/ELF/MMIO）。
> 旧独立 C 解释器源码（原 `sim251/src`）已合并进 `sim/arch/mcs251` 并移除；
> 本目录保留 `mcs251` 兼容入口、功能/外设测试集与历史说明入口。

## 兼容入口

```bash
cd sim251
make            # 构建 ../sim/c51sim 并复制为 ./mcs251（兼容旧脚本路径）
make test       # 转调 sim: test-251 + test-periph
make clean
```

## 测试集

- `tests/functional.py` — MCS-251 功能测试（103 PASS）
- `tests/periph/` — STC32G 外设模型测试（`run_periph.py`，14/14 PASS）
- 也可直接：`cd sim && make test-251 test-periph`

## 工具

- `../scripts/c251/c251_simdis.py` — C251 source-mode 反汇编器
  （映射来源 `sim/src/arch/mcs251/decode_impl.inc`）
- 旧纯 Python 8051 解释器保留在 `../scripts/sim8051.py` 作差分 oracle/回退
  （`SIM8051_BACKEND=python`）。

## 说明

`mcs251` 行为与 `sim/c51sim` 一致；`-d cpu` dump / `--dump-ram` / `--run-list` /
cycles / 退出码与旧实现逐字节兼容。
