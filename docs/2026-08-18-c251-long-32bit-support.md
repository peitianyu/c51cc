# c251 32 位 (long) 全链路支持设计

> 2026-08-18. 目标: 消除 "long 是 16 位假象" — 让 32 位运算/比较/传参/存储真正按 32 位执行。
>
> 2026-08-18 修订: 按评审结论重写 — 寄存器模型/宽度归一化/溢出规则/ABI/诊断策略/编码验证状态。
> 实现与本文不一致处以本文为准; 未验证项已显式标注。

## 现状根因（原始问题）

- `c251_isel.c value_size_of`: `t->size > 1 ? 2 : 1` 把所有值钳到 16 位 → 32 位运算全按低 16 位做
- `abi_param_reg`: u32 返回 -2 (注释 "M3 支持" 是死代码, sz 永不超过 2)
- lexer `read_number`: `long ival` 32 位溢出 → `0x80000000` 变 "-2147483648" → "Malformed number"
- parser 字面量定型: `val >= 32768 → unsigned int (16 位)` 对 0x10000-0x7FFFFFFF 截断 (应为 long)
- sim251 `mcs251_addw/subw/shiftw/logicw_flags`: N/CY/OV/Z 按 16 位算 (bit15/bit16/low16)
- 编码器无 DRk dword ALU 形态

## 寄存器模型（修订）

- DRk = WRk:WR(k+2) 对, 大端: WRk = 高字, WR(k+2) = 低字 (与内存布局一致: sym[0]=MSB)
- 32 位值占 `reg_val[k/2]` 和 `reg_val[(k+2)/2]` 两槽 (两槽同值), `value_to_reg` 存 k (DR 基址)
- **可用 DR 基址集合 = {DR0, DR4, DR12}** (`c251_dr_bases`)
  - 排除 **DR8** (= WR8:WR10 = R8..R11): **A = R11 在 DR8 内**, 而 SFR 访问 / u8 返回值 /
    位操作 / 除法符号判断都会隐式写 A → 会静默破坏活着的 32 位值。排除后 A 可自由使用。
  - 排除后 3 对足够: 二元运算 / CMP 用 2 对, 除法用 3 对 (见下)。
  - 16 位分配天然避让: 32 位值两槽均登记, 16 位 WR 分配只在 `reg_val[i] < 0` 时取槽。
  - **R0/R1 不再用作任何标志** (DR0 = R0..R3): 16 位有符号 DIV 的符号标志改存 2 字节槽。
- 不变量: 32 位值的寄存器绑定必须是 4 的倍数 DR 基址 (`value_dr_base()` 统一校验,
  非 0/4/12 一律视为未绑定 → 走槽/常量加载)。曾经 WR 索引被当 DR 基址使用 (编码器报
  `unsupported instruction: ADD (DR12,DR2)`)。

## 宽度归一化（新增 — 设计前置条件）

后端用 `value_size_of(v) = value_type[v]->size` 决定宽度, 因此 **SSA 层的值类型必须符合 C 语义**:

- **比较运算 (`== != < > <= >=`) 结果恒为 `int`** (`ssa.c: ast_is_compare_op`)。
  此前沿用操作数类型 (long 比较 → long 结果), 32 位化后下游把布尔值当 32 位 DR 值消费,
  而比较物化只写 16 位 → 高字垃圾 (106_long_cmp 根因)。
- **PHI 结果类型推断** (`ssa_pass.c: ssa_infer_phi_types`): `ssa_read_recursive` 建的 PHI 不带
  类型 (`phi->type = NULL`), 会退化为 16 位默认 → long phi 被按 16 位拷贝/比较。
- **`value_type` 预填**: isel_function 开始时把全部 instr/phi 的 dest 类型入表 —
  否则边缘拷贝 (`emit_phi_copies` 在块末执行) 为 phi dest 分配溢出槽时还没类型, 32 位 phi
  只拿到 2 字节槽, `slot+2` 与下一槽互相覆盖。
- `!x` (LNOT) 结果维持 `char` (0/1), 其余位运算/移位取提升后的操作数类型。

## 32 位溢出与分配（重写）

- **溢出槽宽度由调用点值宽度决定**: `alloc_spill_w(isel, v)` = `c251_alloc_spill_sz(ctx, v,
  value_is_32(v) ? 4 : 2)`。不再依赖 `value_type` 默认推断 (缺类型时默认 2 字节会越界)。
  槽布局: `slot` = 高字, `slot+2` = 低字。
- **32 位值溢出必须原子两字**: 统一经 `spill_store32` / `dr_pair_force` / `spill_partner_if_live`
  (后者对 32 位值同样写两字并解绑两槽 — 旧实现只存一个 partner 字)。
- **DR 临时取用永不失败**: `dr_pair_take` (空闲/死值回收) → `dr_pair_force` (把占用值写槽并解绑)。
  `isel_temp_dr` / `isel_temp_dr_avoid` / `isel_take_dr` 都带强制溢出兜底 (旧实现只在
  dest 分配时兜底, 操作数临时耗尽就静默错码)。
- 强制溢出/回收必须同时清 `value_to_reg` 绑定, 保证 `load_*` 自动走槽路径。

## 指令 (编码器, sim251 已支持)

| 指令 | 编码 | 验证状态 |
|------|------|----------|
| ADD/SUB/CMP/MOV DRk,DRk | 2F/9F/BF/7F | 指令参考表明确列出 DRk,DRk |
| INC/DEC DRk,#short | 0B/1B (k/4)C | 参考表列 "INC reg,#short Rm/WRj/DRk" |
| ORL/ANL/XRL DRk,DRk | 4F/5F/6F | **参考表未列 DRk,DRk 形态** (仅 4E/5E/6E reg,op2) |
| SLL/SRL/SRA DRk | 3E/1E/0E (k/4)C | **参考表只写 Rm 或 WRj** |
| MOV DRk,SYM / MOV DRk,#imm32 | 2× 16 位 MOV (7E 7 / 7E 4) | 16 位形态已验证 |
| MUL (32×32→低32) | 3× 16 位 MUL + 16 位 ADD | 16 位 MUL 已验证 |
| DIV/MOD (32) | 移位-减法展开 (无计数器) | 纯 16 位/已验证形态 |

> 说明: 编码器与 sim251 是同一次改动一起做的 — 两者自洽**不等于**与 Keil/硬件一致。
> 上表 "未列" 的形态在拿到 Keil golden 反汇编或硬件验证前不应作为唯一实现手段;
> 当前 ORL/ANL/XRL/NEG/NOT 同时有 2×16 位实现 (NEG/NOT 即走 16 位), 移位/逻辑若需
> 去掉 DRk 形态依赖可改成 2×16 位 + 进位传递。

### 运算降级

- MUL (32×32→低32): `dest = aL*bL; dest.hi += aL*bH_lo; dest.hi += aH*bL_lo`
  — **只用 2 个 DR** (dest + 1 个部分积临时, 复用 3 次), 操作数字经单个临时 WR。
- DIV/MOD (32): 经典恢复式移位-减法, **3 个 DR**: kq (被除数→商) / kb (除数) / kr (余数)。
  每轮: `SLL kr; SLL kq; JNC; INC kr; CMP kr,kb; JC; SUB kr,kb; INC kq`。
  32 轮展开 (无计数器 — 8 个 WR 槽都被 3 对 DR + 临时占满); 标签用 `isel_new_label` (唯一)。
  符号: fa/fb 存 2 字节槽, 负数取绝对值后按 C99 截断向零修符号; **A 已自由** (DR8 排除)。
  有符号商符号修正必须三段分离 (fa<0 分支不得落进 fa>=0 分支 — 否则双负被二次取反)。
- NEG: XRL 两字 #FFFF + INC DRk; NOT: XRL 两字 #FFFF。
- 32 位比较: CMP DRk,DRk (BF); 比较结果物化为 16 位 0/1 (类型 int)。
- 32 位存储: 符号直接写 / 指针间接写都按 `mem_type` 宽度 4 → 高字 + `+2` 低字两写。
- 32 位 LOAD: 高字 → WRk, 低字 → WR(k+2)。

## 标志 (sim251)

- dword ADD/SUB/CMP: CY=bit31 进位/借位, OV=32 位符号溢出, N=bit31, Z=全 32 位零
- dword 移位/逻辑/INC/DEC: N=bit31, Z=全 32 位 (INC/DEC DRk 与 regop2_shift DRk 已修)
- 内存模型: WRj 大端 (Rj=高字节), DRk 也大端 (Rk=高字节); 例外 DR60=SPX 16 位小端
  (sim251/README.md 已同步)

## ABI (修订: 本编译器内部约定, 未做 Keil golden 核对)

- u8: `{A(R11), R7, R6, R5, R4}` (Keil 实测)
- u16: `{WR6, WR4, WR2, WR0}` (Keil 实测)
- **u32 (long): `{DR4, DR0, DR12}`**, 返回 `DR4` (高字 WR4, 低字 WR6)
  - 设计原写 `{DR4, DR0}` 只有 2 槽, 3 个 long 形参就放不下 (109 add3); 第 3 槽用 DR12
    (DR8 因 A 冲突不可用)。
  - 与 u16 槽 (WR6/WR4/WR2/WR0) 重叠由 `used[]` 位图按声明序互斥消费
    (如 `mix(int n, long v)`: n→WR6, v→DR4 冲突 → v→DR0)。
  - **未验证**: u16 ABI 有 `c251-lib.inc` 实测依据, u32 ABI 尚无 Keil golden。
    与 Keil 目标码 (库/多模块) 互操作前必须先拿 Keil 清单核对。
  - 调用方: 源寄存器命中其他实参 ABI 字节槽 (u32 占 4 字节) → 预转存两字到槽并解绑;
    返回值在 DR4 → 暂存 4 字节槽 → 恢复活值后物化回 dest DR。

## 诊断策略（新增）

- **后端无法降级的情况一律 `c251_error()`** (计数 `c251_backend_errors`), `main` 非零退出并
  删除已写出的 asm/hex 半成品。禁止 "打印告警 + 退出码 0" 的静默错码。
- 历史教训: 12 个 32 位用例里 6 个在旧实现下编译退出码 0 但返回错值; 新增用例
  (105-110) 的失败被 `fprintf(stderr)` + rc=0 掩盖。

## 其他修正（同批）

- 编码器 `MOV A,Rn` / `MOV Rn,A`: `0xE8+r` / `0xF8+r` 只覆盖 R0-R7 (1 字节);
  R8-R15 走通用 `MOV Rm,Rn` (0x7C)。旧实现 R12 时 `0xE8+12=0xF4=CPL A` →
  32 位除法符号判断读到假负数。
- ISR 保存范围 R0-R7 → **R0-R15** (DR12 = R12..R15 与 16 位 WR8-WR14 也要保存)。
- 16 位有符号 DIV 符号标志从 R0/R1 改到 2 字节槽 (R0/R1 ∈ DR0)。
- 常量折叠: 比较结果类型归一 int 后, 比较折叠加宽符号性由操作数类型决定 (已有逻辑保留)。

## 测试计划 (test/suite)

- 103_long_basic: long 全局/局部/常量/加减
- 104_long_mul: 32 位乘法
- 105_long_div: 32 位除/模 (有符号/无符号)
- 106_long_cmp: 32 位比较 (EQ/NE/LT/GT/LE/GE, 有符号/无符号)
- 107_long_shift: 32 位移位
- 108_long_conv: int→long / long→int / 32 位常量
- 109_long_param: long 参数与返回
- 110_long_array: long 数组/指针
- 111_ulong_ops: unsigned long (0x80000000 类字面量)
- **112_long_stress**: 多 long 同时保活 + 反复 DIV/MOD/MUL; 32 位活值跨越 16 位有符号除法;
  同函数多次 DIV/MOD; long 比较结果参与逻辑运算
- **113_long_abi**: 非内联 call 的 long 形参 (DR4/DR0/DR12) 与 long 返回值 (DR4)、
  long+int 混合形参 (WR6 与 DR4 重叠 → DR0)

## 验收状态 (2026-08-18 修订时实测, gcc 构建 + Linux sim251)

- `test/suite` 113/113 通过 (含 103-113 全部 32 位用例)
- `test/execute` 未重跑 (脚本在 Windows 环境; 建议在 Windows 上再跑一遍)
- c51cc (8051 后端) 无回归 (同批 ssa.c 改动使 13 个历史失败用例转为通过)
- 已知遗留:
  - 32 位 MUL/DIV 为内联展开 (每次 DIV ≈ 330 条指令), 尺寸约 keil 193% 的基准会受影响;
    后续可改为 out-of-line 库例程 (需给 c251 后端加 runtime helper 发射/链接机制)
  - `4F/5F/6F` / `3E/1E/0E (k/4)C` 编码未做 Keil/硬件验证
  - u32 ABI 未做 Keil golden 核对
  - 32 位变量移位量 (运行期移位) 仍发射 0 兜底 (原有限制)
  - sim251 `tests/functional.py` 8 项外设用例失败为环境/基线既有 (HEAD 同样失败)
