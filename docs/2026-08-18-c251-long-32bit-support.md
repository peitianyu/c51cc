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

## 指令 (Keil C251 golden 核对, 见 docs/keil-c251-long-golden.md)

Keil V5.60 (C251.EXE, MODSRC XSMALL OPTIMIZE(9,SIZE) CODE) 实测结果:

| 用途 | 实现 (已改为 Keil 实测同款) | Keil 证据 |
|------|------------------------------|-----------|
| MOV DRk,DRk | `7F ((k1/4)<<4)|(k2/4)` | `7F20 MOV DR8,DR0` / `7F17 MOV DR4,DR28` |
| MOV DRk,dir16 | `7E ((k/4)<<4)|F hi lo` | `7E1F0000 MOV DR4,out` / `7E0F0000 MOV DR0,c` |
| MOV dir16,DRk | `7A ((k/4)<<4)|F hi lo` | `7A1F0000 MOV g,DR4` / `?fn?BYTE+off` 写 |
| ADD/SUB/CMP DRk,DRk | `2F/9F/BF` 同格式 | `2F10 ADD DR4,DR0` / `9F10 SUB DR4,DR0` / `BF76 CMP DR28,DR24` |
| CMP DRk,#data16 | `BE ((k/4)<<4)|8 hi lo` | `BE080000 CMP DR0,#00H` |
| 32 位 AND/OR/XOR | 2× 16 位 `ANL/ORL/XRL WRj,WRk` (5D/4D/6D) | 无 4F/5F/6F DR 形态 |
| 32 位左移 | n× `ADD DRk,DRk` | `2F11 ADD DR4,DR4` 循环 |
| 32 位右移 | `SRL WRlo; SRL/SRA WRhi; JNC; ORL R(lo),#80H` | golden g2/g3/g4 循环 |
| 32 位取负 | `SUB DRd,DRd; SUB DRd,DRs` | golden ops `out[10] = -a` |
| 32 位取反 | 2× `XRL WRj,#0FFFFH` | golden ops `out[11] = ~a` |
| 32 位逻辑零测试 | `ORL WRhi,WRlo; JNE` | golden cmp0 `if(a)` |
| INC WRj,#1 | `0B ((j/2)<<4)|4` | golden `0B04 INC WR0,#01H` |
| MUL (32×32→低32) | 3× 16 位 MUL (`AD`) + 16 位 ADD | 16 位 `MUL WRj,WRk = AD` 已验证; 32 位 Keil 用 `LCALL ?C?LMUL` |
| DIV/MOD (32) | 移位-减法 32 轮展开 (仅用上表形态) | Keil 用 `?C?SLDIV`/`?C?ULDIV` (DR4/DR0 → 商 DR4 余 DR0) |

> 设计原表的 `ANL/ORL/XRL DRk,DRk (5F/4F/6F)`、`SLL/SRL/SRA DRk (3E/1E/0E (k/4)C)`、
> `INC DRk (0B (k/4)C)` 在 Keil 的 long 代码里**从未出现**; 已全部改用上表的 Keil 实测序列,
> 生成的 asm 中 DR 形态只剩 ADD/SUB/CMP/MOV 四种。
> 遗留: Keil 把 32 位 MUL/DIV 交给库例程 `?C?LMUL/?C?SLDIV/?C?ULDIV` (接口约定已记录),
> c251cc 目前仍内联展开 — 功能等价, 尺寸更大。

### 运算降级 (全部用 Keil 实测指令形态)

- **MUL/DIV/MOD (32 位): out-of-line 库例程** (Keil ABI 命名/寄存器约定, 用到才发射,
  每对象一份, 追加在 CODE 段末尾; 见 `c251_emit_helpers`):
  - `?C?LMUL`: DR4 × DR0 → DR4 (低 32 位)
    `MOV WR10,WR6; MUL WR10,WR2; MOV WR14,WR6; MUL WR14,WR0; ADD WR8,WR14;
     MOV WR14,WR4; MUL WR14,WR2; ADD WR8,WR14; MOV WR4,WR8; MOV WR6,WR10; RET`
  - `?C?SLDIV` (有符号) / `?C?ULDIV` (无符号): DR4 / DR0 → 商 DR4, 余 DR0
    恢复式移位-减法 32 轮 (每轮 `ADD DR4,DR4; JNC; ADD DR12,DR12; INC WR14; SJMP;
    ADD DR12,DR12; CMP DR12,DR0; JC; SUB DR12,DR0; INC WR6`), 符号用 fa/fb 存 R8/R9,
    取负 `SUB DRx,DRx; SUB DRx,src; MOV src,dr`。
  - 例程契约: 可用全部寄存器, 不访问数据内存/不使用栈; 调用点用 `save_live_regs_stack`/
    `restore_live_regs_stack` 保存活值, 结果经 4 字节槽落 dest。符号为 LOCAL (本对象内定义)。
  - 效果: 105_long_div asm 4902 → 934 行; 调用点不再占 3 个 DR。
- **变量移位量 (32/16 位)**: Keil 写法 — `A = 计数低字节; JZ skip;
  loop { 移位1位; DEC A; JNE }`; 32 位左移用 `ADD DRk,DRk`, 右移用
  `SRL WRlo; SRL/SRA WRhi; JNC; ORL R(lo),#80H` (16 位用 `SLL/SRL/SRA WRj`)。
  移位量 >=32 自然给出正确饱和 (逻辑/左移 → 0, 算术右移 → 符号位)。
- NEG: `SUB DRd,DRd; SUB DRd,DRs` (2 DR, 2 指令)。
- NOT: 2× `XRL WRj,#0FFFFH`。
- 32 位移位 (常量移位量): 左移 n× `ADD DRk,DRk`; 右移每 1 位
  `SRL WR(k+2); SRL/SRA WRk; JNC L; ORL R(k+2),#0x80; L:`。
  右移 >=32: 无符号/左移 → 清零; 有符号 → 按 31 位饱和。
- 32 位 AND/OR/XOR: 2× 16 位 `ANL/ORL/XRL WRj,WRk`。
- 32 位逻辑零测试 (!x): `ORL WRhi,WRlo; JNE`。
- 32 位比较: CMP DRk,DRk; 比较结果物化为 16 位 0/1 (类型 int)。
- 32 位存储: 符号直接写 / 指针间接写按 `mem_type` 宽度 4 → 高字 + `+2` 低字两写。
- 32 位 LOAD: 高字 → WRk, 低字 → WR(k+2)。

## 标志 (sim251)

- dword ADD/SUB/CMP: CY=bit31 进位/借位, OV=32 位符号溢出, N=bit31, Z=全 32 位零
- dword 移位/逻辑/INC/DEC: N=bit31, Z=全 32 位 (INC/DEC DRk 与 regop2_shift DRk 已修)
- 内存模型: WRj 大端 (Rj=高字节), DRk 也大端 (Rk=高字节); 例外 DR60=SPX 16 位小端
  (sim251/README.md 已同步)

## ABI (Keil C251 golden 实测一致 — 见 docs/keil-c251-long-golden.md)

- u8: `{A(R11), R7, R6, R5, R4}`; u16: `{WR6, WR4, WR2, WR0}`; 返回 u8→A, u16→WR6
- **long: 形参寄存器槽只有 `{DR4, DR0}`, 第 3+ 个 long 形参走内存参数区 `?<fn>?BYTE`**;
  返回 **DR4** (高字 WR4, 低字 WR6)。
  - `?<fn>?BYTE` 偏移 = **前面所有形参的字节大小之和** (u8=1 / int=2 / long=4, 无对齐) —
    Keil 实测: f4 c@+8 d@+12; f5 +8/+12/+16; h1(int,int,long,long,long): d@+8 e@+12;
    h2(long,int,long,long): b@+6 c@+10。
  - 与 u16 槽的重叠由 `used[]` 位图按声明序互斥消费 (`mix(int,long)`: n→WR6 → v→DR0)。
  - 调用方: 先写内存参数 (`MOV (?fn?BYTE + off),DRk` = 7A (k/4)F, 暂用 DR12), 再逆序装载
    寄存器实参, 最后 LCALL; 被调方 `MOV DRk,(?fn?BYTE + off)` (7E (k/4)F)。
    间接调用无法定位 `?fn?BYTE` → 第 3+ 个 long 实参明确报错。
  - `?fn?BYTE` 由 c251_gen 预扫描 (有 long 内存形参的被调函数) 或首次调用处分配,
    大小 max(需要字节和, 64)。
  - 返回值在 DR4 → 暂存 4 字节槽 → 恢复活值后物化回 dest DR。

## 诊断策略（新增）

- **后端无法降级的情况一律 `c251_error()`** (计数 `c251_backend_errors`), `main` 非零退出并
  删除已写出的 asm/hex 半成品。禁止 "打印告警 + 退出码 0" 的静默错码。
- 历史教训: 12 个 32 位用例里 6 个在旧实现下编译退出码 0 但返回错值; 新增用例
  (105-110) 的失败被 `fprintf(stderr)` + rc=0 掩盖。

## 其他修正（同批）

- 编码器 `MOV A,Rn` / `MOV Rn,A`: `0xE8+r` / `0xF8+r` 只覆盖 R0-R7 (1 字节);
  R8-R15 走通用 `MOV Rm,Rn` (0x7C)。旧实现 R12 时 `0xE8+12=0xF4=CPL A` →
  32 位除法符号判断读到假负数。
- 编码器新增 Keil 实测 DR 形态: `MOV DRk,DRk` (7F)、`MOV DRk,dir16` (7E (k/4)F)、
  `MOV dir16,DRk` (7A (k/4)F) — sim251 原本已支持这三种解码; 另加 `DEC A` (0x14, 变量移位循环用)。
- **多文件/库合并修复** (`src/core/pp.c`): `pp_preprocess_to_stdin` dup2 换 stdin fd 后未
  `clearerr(stdin)` → 第二个文件的 `read_toplevels()` 立刻拿到历史 EOF → 空 unit
  (此前 tcc/msvcrt 下侥幸可用, glibc 下失效; `test/execute` 的 libc 合并因此不工作)。
- **生成阶段局部编码** (`c251_encode_set_partial`): `c251_gen` 末尾的 encode 允许未解析的
  外部符号 (多文件/库函数在链接后的输出阶段才重新 encode 并严格检查) — 配合诊断致命化,
  否则单文件含外部调用会被误报。
- `sim251/tools/c251_simdis.py`: hex 加载按 sim251 的路由规则处理 type-04 (EDATA 记录不再
  覆盖代码区, 此前 >0x80 的反汇编被 EDATA 0 覆盖成乱码)。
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
- **113_long_abi**: 非内联 call 的 long 形参 (DR4/DR0 + `?fn?BYTE`) 与 long 返回值 (DR4)、
  long+int 混合形参 (WR6 与 DR4 重叠 → DR0)
- **114_long_keil_abi**: 按 Keil golden 校准 — 4/5 个 long 形参 (f4/f5)、
  int+long 混合 (`?h1?BYTE` d@8 e@12; `?h2?BYTE` b@6 c@10)、32 位移位/取负/逻辑/转换
- **115_long_vshift**: 变量移位量 (32/16 位, 有符号/无符号; 移位量 >=32 饱和)

## 优化记录 (第二轮, 2026-08-18)

按 Keil g6/g7/g8 实测与 asm 模式统计做了 5 项代码尺寸优化 (行为不变,
`test/suite` 115/115 + `test/execute` 104/107 保持一致):

1. **除法 helper 改计数循环**: `?C?SLDIV/?C?ULDIV` 由 351 条展开 (807B) → 44 条循环 (~100B)
   (A=计数器, `DEC A`/`JNE`; A=R11 在 helper 内不存状态)。
2. **32 位单条读写/搬运**:
   - 符号/溢出槽 LOAD: `MOV DRk,dir16` (7E (k/4)F) 代替 2×16 位 (181→11 处双指令)
   - 符号/溢出槽 STORE: `MOV dir16,DRk` (7A (k/4)F) 代替 2×16 位 (125→67)
   - DR→DR 拷贝: `MOV DRk,DRsrc` (7F); helper 结果/回载同用单条
   - 16 位→32 位零扩展高字: `XRL WRj,WRj`; 常量零: `SUB DRk,DRk`; 暂存清零 `XRL WRt,WRt`
3. **分支 peephole** (编码器 asm 级, 幂等): 删贯穿 SJMP (850→256 处 SJMP),
   `Jcc L1; SJMP L2; L1:` → `J!cc L2` (`Jcc_then_SJMP` 356→33)。
4. **phi/边缘拷贝单拷贝直接落槽**: 源已在 WR/DR → 单条 `MOV slot,reg` (免快照临时;
   `mov_then_store` 234→22 处)。
5. **32 位小常量快速路径** (Keil g6–g8 实测形态):
   `CMP/ADD/SUB DRk,#data16` (kind 8 零扩展 / 0xC 符号扩展, sim251 补齐该形态)、
   `INC/DEC DRk,#1|2|4`、`INC/DEC WRj,#1|2|4`、`MOV DRk,#imm16`、
   32 位常量逻辑 2×16 位 `WRj,#imm16` (含 `ANL 0` → `XRL` 清零)、
   SEXT 16→32 = `MOVS WRhi,R(源高字节); MOVS WRhi,Rhi`、ZEXT = `XRL WRhi,WRhi`、
   long 常量直写符号走 DR (`SUB/MOV DRk,#imm16` + `MOV sym,DRk`)。

量化 (97 个与 Keil 可比用例, keil=11845B):
`--o1` 代码 26305B (222.1%) → **23981B (202.5%)**; 典型 long 用例:
112_long_stress 2093→1478B, 105_long_div 4902 行 asm → 934 行, 113 879→699B(优化前)。

### SSA 层优化 (第三轮, 2026-08-18)

根因: 现有 SSA 优化器在 CFG 改写后**不同步维护 phi arm**, 常量分支折叠后残留过时 arm
(`phi [v8,b0],[v3,b3]` 而 b3 非前驱), 挡住 `phi_simplify_value` 与后续常量折叠;
死块又被这些 arm 引用而无法清除 (`unreachable_block_elim` 的 `block_referenced_by_any_label`)。
本轮修复 (全部在 `src/core/ssa_pass.c`):

1. `phi_drop_arm(blk, pred_id)`: CFG 边消失时从 phi 中成对删除 args/labels。
   在 `pass_const_branch` (死分支 `b→dead_blk`) 与 `clear_dead_subtree` (递归移除 pred) 调用。
2. `replace_label_in_terms`: 块被合并/消除后**只重定向终止指令 (JMP/BR) 的块标签**;
   `pass_jmp_only_elim` 不再用 `replace_label_all` 把过时 phi arm 从 `block2` 改名成 `block3`
   (那会把死边变自环 arm), 改为删 arm + 终止指令改名。
3. `pass_phi` 可达性 + preds 精确剪枝 (`phi_reach_reset`/`phi_reach_has`): 在 `phi_prune_dead_edges`
   中要求 arm 前驱块 (a) 是真实前驱 (b) 从 entry 沿 terminator 可达。
4. **`pass_phi` moved 去重** (33_logical_ops 悬空值根因): `ssa_emit` 把 phi 同时放进 `b->phis`
   与 `b->instrs`; `pass_phi` 把化简后的非 PHI 指令移到 instrs 头部时又追加一次 →
   同一指令出现两份, `pass_const_merge` 当成重复 CONST 把自身 NOP 掉, RET 引用悬空。
5. `count_uses` 不再整条跳过 `STORE @sym`: 该形态可能仍带值操作数 args,
   跳过会让 `remove_unused_consts` 删掉仍被 store 使用的 CONST (326 处悬空引用告警清零)。
6. 新增 **SSA 不变量自检** (`C51CC_SSA_CHECK=1`, 挂在 RUN_PASS 后):
   检查"所有使用值有定义"与"phi arm label ∈ 真实前驱"。当前 suite 使用值悬空=0,
   仅余 1138 条中间态 stale-arm 告警 (后续 pass 会修复, 不致命, 待继续清理)。

效果:
- `10_cmp_eq_ne` `ret const 3`, `11_cmp_lt_gt` `ret const 63`, `33_logical_ops` `ret const 22`
  (整个函数折叠成常量返回, 与 Keil 同级; 原 92/156/180B)
- 97 个可比用例: 23719B (200.2%) → **21463B (181.2%)** (相对最初 222.1% 累计 -18.4 个百分点)
- `test/suite` 115/115; `test/execute` 104 → **106/107** (`0085/0086-variadic` 因 SSA 修复恢复通过;
  仅 `0041-queen` 超周期预算, 与基线一致)

### 第四轮: spill/phi 拷贝/死存储与 ASAN 修复 (2026-08-18)

- **emit_phi_copies 重写**: 多拷贝场景下源已在寄存器 (WR / DR 对) 也直接
  `MOV slot,reg` / `MOV slot,DRk` (不再经过快照临时寄存器拷贝); 非直接源 (槽/常量)
  才分配临时 WR 并避开所有直接源寄存器 (防覆盖)。同时支持 32 位 phi 直写。
- **force_spill_wr**: 修两处寄存器强制溢出 fallback (isel_temp_wr_avoid_list /
  isel_temp_wr_avoid_bytes) 只写 16 位单字且不清 partner 的隐患 — 32 位 DR 对统一走
  dr_pair_force 两字写槽。
- **needs_def_spill**: 值 def 时若跨块使用仅是"来源标签=当前块"的 phi 操作数
  (边拷贝在本块末读寄存器), 不再 def 即落槽; 同块内 phi 的 loop back-edge (标签≠本块)
  仍需落槽 (82_printf_chain 根因)。
- **死溢出槽存储删除** (c251_encode peephole_dead_spill): 目标为 `__spill_N`(或 +2)
  且全程未被读的 `MOV` 存储删除 (187 处 ≈ 748B)。
- **内存安全修复** (ASAN 全 suite 干净):
  · clone_instr_inline / clone_phi_inline: 重映射 label 缓冲按 strlen+1 分配后
    `strcpy("block<更大id>")` 堆越界 (13_if_else 等 6 用例)。
  · symbol_addr: 指向块内 `char buf[128]` 的 symname 在块外使用 (stack-use-after-scope)。
- 量化: 97 用例 21463B (181.2%) → **20701B (174.8%)**; test/suite 115/115;
  test/execute 106/107; ASAN (detect_leaks=0) suite 0 违规。

遗留 (下一轮方向):
- 块布局 fallthrough 最大化 & 空块跳转链消除
- call 前后 save/restore + 跨块槽仍是主要 spill 开销 (82_printf_chain 369%, multi_isr 305%)
- ISR 只保存实际用到的寄存器 (~32B/ISR)
- 大常量分解 (`INC/DEC WRhi,#H` + 16 位 imm 运算, 如 `a ± 0x12345L`)
- 1138 条中间态 stale-arm 告警 (pass_const_fold 先于 const_branch 产生) 逐步清理

## 验收状态 (2026-08-18 修订时实测, gcc 构建 + Linux sim251)

- `test/suite` **115/115 通过** (含 103-115 全部 32 位用例)
- `test/execute` 本地实测 (Linux c251cc + sim251, 200M cycles): **106/107 通过, 0 编译错误**
  (SSA 层修复后 0085/0086-variadic 恢复; 仅 0041-queen 超周期, 与基线一致)
  · 剩余 3 项均与基线 (HEAD 编译器) 一致: 0041-queen 超时 (基线同样超 500M cycles),
    0085/0086-variadic ret=3 (变参后端既有缺口)
  · 0025-string (libc 合并) 在修掉 `clearerr(stdin)` 后通过
- c51cc (8051 后端) 无回归 (同批 ssa.c 改动使 13 个历史失败用例转为通过)
- Keil C251 golden 核对完成 (V5.60, 见 docs/keil-c251-long-golden.md + docs/keil_golden/):
  · long ABI 与 Keil 一致 (DR4/DR0 + ?fn?BYTE 偏移规则 + 返回 DR4)
  · 代码生成不再发射任何无 Keil 佐证的 DR 形态 (DR 只剩 ADD/SUB/CMP/MOV)
- 已知遗留:
  - 32 位库例程为**本对象内 LOCAL 定义** (每对象一份, 与 Keil 的 `?C?` 库符号同名但非链接进
    Keil C 库; 若同一工程另链 Keil 库会出现重复定义) — 契约: 可用全部寄存器, 调用方保存活值
  - 寄存器分配比 Keil 保守 (DR 限 {DR0,DR4,DR12})
  - 16 位变参 (va_list) 后端既有缺口 (execute 0085/0086)
  - sim251 `tests/functional.py` 8 项外设用例失败为环境/基线既有 (HEAD 同样失败); 该脚本还会
    覆盖 `tmp/` (运行前清一下)

## 第五~六轮: 对标 Keil 尺寸 (174.8% -> 117.5%)

各轮改动 (均单独提交):
1. ISR 按体内实际写入的寄存器集合保存/恢复 (Keil golden 同风格, 仅在有写标志指令时
   保存 PSW/PSW1); 编码器 PUSH/POP 支持 WRn 成对 (CA/DA ((n/2)<<4|9)) 与 Rn CA/DA
   ((r<<4)|8); save_live_regs_stack / spill 快照改 PUSH/POP WR 单条
2. 中断向量表按 interrupt_id 排序并只填充到最后向量末尾 (不再对齐 0x40, 修正 >=0x40 丢弃)
3. 分支发射 emit_branch_edges/emit_jmp_edge: 目标紧跟时省 SJMP / 反转条件 (+ JB<->JNB)
4. 数组/指针常量偏移改绝对寻址: OFFSET(ADDR @sym, const) 且 dest 仅被 LOAD/STORE 当 ptr
   消费 -> 不物化地址寄存器, LOAD/STORE 生成 MOV (sym+off),reg / MOV reg,(sym+off)
   (含 32 位单条 MOV DRk,(sym+off)), 每 store 15B->8B (20b_big_branch 与 Keil 一致)
5. sbit 分支链全程抑制: BR 解析 zext/lnot/ne|eq const01 整链 -> 单条 JB/JNB; sbit load 抑制
   判定移到 emit 之前; 布尔链中间值不物化
6. SSA: pass_bool_phi_branch_fold (短路 &&/|| 的 phi-br 折叠: c? vt : C -> c 假直跳 F2/T2,
   V: br vt), pass_phi_ret_fold (if-else 返回常量的 phi+ret -> 两臂直接 ret)
7. 8 位优化: STORE 8 位直接用 Rm (免 temp 拷贝); 8 位 LOAD 值当 uses 仅同块 EQ/NE 常量比较时
   保留低字节 (跳过 MOVZ/MOVS) + CMP Rm,#imm8 (3B)
8. 动态索引数组访问: OFFSET(ADDR @sym, 非常量 index) -> 寄存器承载 index*size, 访问用
   @WRi+sym 位移寻址 (编码器 parse_indirect_wr_dis 支持 @WRj+sym 符号偏移)
9. 单前驱且紧邻前驱的块延续寄存器绑定 (keep_regs_entry); 短算术 peephole
   (ADD/SUB #1|2|4 -> INC/DEC; CMP reg,#0 后随 JE/JNE/JZ/JNZ -> ORL reg,reg);
   pass_remove_unused_consts 用 value_used_effectively (OFFSET imm 内联不算使用)
10. 修复潜伏 bug: WR10 (R10:R11, R11 == A) 不再分配给 16 位值/临时寄存器
    (隐式写 A 的序列会静默破坏 WR10)
11. RET 值优先分配 WR6; 二元/移位操作就地分配 (src 死时复用其 WR, 省 MOV)

实测:
- 97 可比用例: Keil 11845B, cc-O1 20701B (174.8%) -> 13917B (117.5%)
- 全 115 用例 total: 30111B (旧 HEAD) -> 21938B
- test/suite 115/115; test/execute 106/107 (仅 0041-queen, 与基线一致)

未完成 (pinned 跨块寄存器分配, 试作但回退):
- 方案: build_pinned_regs 按块级区间着色给 16 位跨块值/phi 固定 WR, 块入口重建绑定,
  emit_phi_copies 对 pinned phi 目标写固定 WR; 曾到 117.3% 但暴露两类正确性坑:
  (1) 回边/循环上块索引区间 != 活跃区间 (已用"有回边则 end=函数末"缓解);
  (2) MUL/DIV 会把结果的 partner WR (wr^2) 当作高字/余数输出, 覆盖其上 pinned 活值,
      而中途 unpin 会让已发射的边拷贝 (写 WR) 与后续 (写槽) 不一致 -> 需在 MUL/DIV 的
      WR 分配阶段整体避开 "partner 被 pinned 占用" 的寄存器, 并限制 pin 数量保证空闲对。
- 该方向是继续逼近 Keil (循环变量常驻寄存器) 的主要剩余空间。

## 第六轮续: pinned 安全版落地 (117.5% -> 111.7%)

- 跨块固定寄存器 pinned 落地并修复:
  (1) 回边区间: 有回边时 end 保守扩到函数末 (块索引区间 != 循环活跃区间);
  (2) MUL/DIV partner 覆盖: isel->partner_free 模式让 alloc/temp 分配跳过
      "partner (w^2) 处是 pinned 活值" 的 WR;
  (3) 32 位函数: 只允许 WR8 作为 pinned 池 (WR8 不属于可分配 DR 对 {0,4,12}),
      且 DR 分配/force/回收全部避开含 pinned 的 DR 对;
  (4) wide 判定从 size>=4 改为 size==4 (数组 size>4 不再被误判);
  (5) emit_phi_copies: pinned 目标源在寄存器且不在 pinned 目标集合 → 直写 MOV;
      源 == 目标 WR → no-op; 否则 temp 中转;
  (6) value_still_used 增加 value_used_by_outgoing_phi (块末边拷贝使用不释放);
  (7) needs_def_spill 对 instrs 副本中的 PHI 也按 phi-arm 判定。
- call 保存集裁剪 (encode 层 peephole_call_saves): 本地函数/_?C? 例程的写集
  clobber 分析 (arg0 目的白名单 + MUL/DIV partner + 递归 LCALL + 返回 A/WR6/DR4),
  save_live/restore_live 的 PUSH/POP 对仅保留 "被 clobber 或 准备区间会写" 的项。
- 其它: RET 值优先 WR6; 二元/移位 in-place (src 死复用其 WR); 短算术 peephole
  (ADD/SUB #1|2|4 -> INC/DEC, CMP #0 -> ORL); 常量 OEFFSET 绝对折叠跨块放开。

实测: 97 可比用例 Keil 11845B, cc-O1 **13234B (111.7%)**;
全 115 用例 total **21208B**; suite 115/115, execute 106/107。

剩余主要空间:
- 32 位 (long) 值没有 pinned/DR 固定分配 (113_long_abi 218%, 112 166%):
  wide 函数只能 pin 1 个 16 位值到 WR8; 若做 32 位固定 DR 分配需保证 DR 对需求
  峰值 <=2 对 (无 32 位乘除) 时可预约一个 DR 对。
- 跨块动态索引 OFFSET (index 为 pinned phi) 的 @WRi+sym 折叠尚未支持
  (OffInfo 需存 index 的 pinned WR)。
- 寄存器约定层面可压空间已小: ABI (A/WR6/DR4 + ?fn?BYTE) 已对齐 Keil;
  DR 池 {0,4,12} 排除 DR8 (含 A=R11) 与 WR10 排除是为正确性; call 保存已按 clobber。

## SSA 层现状评估 (2026 第 7 轮)

扫描最终 SSA 输出 (115 用例):
- phi: 93 个全部 2 臂, 无单臂/同臂 phi, 无 const 臂残留 (常量已内联)
- 冗余转换: 仅 zext(比较/逻辑 0/1) 330 处 (已由 pass_zext_bool_fold 折叠为直用源值,
  放 pipeline 尾部避免与 select/phi 折叠交互; 早期放入曾致 83 SSA 错乱)
- 恒等运算 (x+0 / x|0 / x&-1) 仅 2 处; 常量数组折叠/存储转发/CSE/内联/DCE 均到位
- 循环: 54 处回边 SJMP (108B, 每次迭代执行) + 入口条件检查; 这是 SSA 层剩余
  最大机会 (loop rotation / 归纳变量强度削减), 但需改写 CFG+phi 语义, 风险高
- 其余主要空间在 isel: 32 位值无 pinned/DR 固定分配 (long 用例 113_long_abi 218%,
  112 166%), 跨块动态索引 OFFSET (@WRi+sym, index 为 pinned phi) 尚未折叠。

实测 (第 7 轮后): 97 用例 Keil 11845B, cc-O1 13202B (111.5%);
全 115 用例 21148B; suite 115/115, execute 106/107。

## 第 8 轮: 跨块动态索引字节数组折叠

- OffInfo 增加 idx_val; IROP_OFFSET 对 "跨块 + 元素 size==1 + index 为 pinned" 的
  (ADDR @sym, index) 不物化 dest, LOAD/STORE 直接用 index 的 pinned WR: @WRi+sym
  (若 pinned 未绑定则回退 temp 加载; LOAD32/STORE 避开 DR 对 temp)
- 实测: 97 用例 Keil 11845B, cc-O1 13172B (111.2%); 全 115 用例 21118B;
  suite 115/115, execute 106/107。
- 后续可继续: wide 函数 32 位值固定 DR 分配 (需保证 DR 需求峰值 <=2 对) 与
  u8 算术窄化 (u8 变量自增/位运算走 8 位路径, 如 90_multi_isr ISR)

## 第 9 轮: 32 位 helper 原位复用 + 8 个新测试 (116-123)

- isel: 32 位 helper (LMUL/SLDIV/ULDIV) 参数若已在目标 DR 原位且块内死亡 → 仅解绑
  (省 spill+load 8B); 结果 DR 不被 restore_live 覆盖时免 ret_sp 暂存/重载 (8B)
- 修复: 同块动态索引 OFFSET 的寄存器被 MUL partner/force spill 后, store/load
  回退只读槽内 index*size 而丢 sym 偏移 → fallback 用 fold_sym 拼 @WRt+sym
- 新增 test/suite/116-123 (SFR RMW/sbit, xdata+EDAT 数组, struct/union/bitfield,
  函数指针表, 密集 switch, Timer0 ISR+volatile, long 混合表达式, const 常量表)
  suite 123/123 全绿
- 新测试暴露并记录的既有缺陷 (测试已避开):
  (1) xdata 数组动态索引访问 (store/load @xdata) 地址计算未用 xdata 空间;
  (2) 大函数中 32 位循环乘与其它 long 运算组合触发 isel "值 N 无寄存器/常量/槽";
- 实测: 101 可比用例 Keil 12558B, cc-O1 14024B (111.7%); 原 97 口径 110.2%。

## 第 10 轮: 32 位值 pinned DR + 循环旋转 + 缺陷修复

- xdata 修复: xdata 全局/局部对象进独立 ?XD? SEC_XDATA 段 (hex type-04 0x0100 输出
  到 XRAM); LOAD/STORE 使用 DPTR + MOVX 字节序列 (@WRi+sym 常量折叠改为 DPTR=#(sym+off),
  动态索引走 OFFSET 物化地址 → MOV 0x82,WR); 指针变量/数组衰减仍为 16 位空间偏移。
- isel/SSA 缺陷修复:
  (1) entry_jmp_elim/inline/ret_fold 不再跳过 PARAM (否则丢形参定义 → "值 N 无寄存器/常量/槽");
      entry_jmp_inline 同步改写后继 phi arm 标签 t→b;
  (2) addr_merge 增加支配关系检查 (compute_dominators), 避免跨块合并非支配 ADDR;
  (3) isel 块序最小拓扑重排 (保持原顺序, 仅把支配者提前) 修复 phi 边拷贝/跨块值顺序;
  (4) 调用实参宽度按被调函数形参类型 (修 u8 实参传 int 形参装错 ABI);
  (5) SELECT 结果类型继承分支宽度 + isel 32 位 SELECT/32 位条件真值判定;
  (6) 32 位 phi 边拷贝宽度不匹配/16 位槽当 32 位源误读相邻槽修复;
  (7) 32 位 helper 参数已在目标 DR 且活跃时保留绑定, 由 save/restore_live 跨调用保存;
  (8) phi 边拷贝改为并行语义调度 (槽依赖拓扑序 + 单临时 WR 顺序装高/低字),
      避免 pinned 占满寄存器时强制 unpin。
- 32 位 pinned DR: 新增 DR12 固定池 (1 对, 非 ABI 参数区), 支持 phi 与非 phi 候选
  (PARAM/LOAD/SEXT/ZEXT/ADD/SUB/逻辑/移位等), 块入口双槽绑定重建, 32 位边拷贝 DR→DR,
  源死时 32 位就地复用 (仅非 pinned 或 pinned phi), 排除含 long 内存参数 staging 的函数;
  修正 wide 判定误把数组/指针 (size==4) 当 long 导致 16 位 WR8 池受限的问题。
- 循环旋转 + 常量初值入口折叠 (SSA pass_loop_rotate): 对入口条件可由初值常量求值为真、
  单入口且无早退的循环 (单块/多块循环体), 将 header 条件链移到 latch 末尾、phi 迁到
  body entry、出口及循环外对 phi 的使用替换为 latch 侧 next 值、preheader 直跳 body。
- 新增回归用例: 124_xdata_dyn_index (xdata u8/u16 动态索引/指针/函数传参),
  125_long_ternary_loop (32 位三元、复杂 long 循环/形参跨块)。

实测:
- 原 101 可比用例: Keil 12558B, cc-O1 **13828B (110.1%)** (原 14016B / 111.6%);
- 新增 2 用例后 103 可比: Keil 13072B, cc-O1 14852B (113.6%);
- test/suite 125/125 全绿; test/execute 106/107 (仅既有 0041-queen 超时, 与基线一致)。

## 第 11 轮: 代码尺寸二次压缩 (sbit/SFR/call/SSA 合并; 94.4% -> 93.3%)

- 缺陷修复:
  (1) pass_global_load 折叠按 LOAD 结果类型宽度读取 blob 并按类型符号扩展
      (修 0093-arrayinit 结构体首字段 / 负数全局常量折叠错误); 解析 offset 的
      imm 标签 (pass_offset_imm_inline/fold 约定) 并按 byte_off 取常量;
  (2) emit_phi_copies 中 pinned 16 位目标若源不在寄存器且无槽冲突, 阶段 3
      直接 load 到 pinned WR, 不再分配 temp 时 force-spill 活跃 pinned 值
      (修 0042-prime 循环返回值被覆盖);
  (3) keep_regs_entry 仅当前驱为紧邻前一发射块时延续寄存器绑定; pinned 激活
      增加定义块支配当前块检查 (防非紧密块序跨兄弟块误绑定);
  (4) MUL 结果 partner 若正是本次 MUL 源且其后死亡, 不先溢出 (硬件先读后写);
  (5) 传入 pass_phi_store_sink/phi_ret_fold 等新 pass 后清零 NOP phi 的 args。
- isel 优化:
  - sbit 写回模式补齐: lnot/load 位拷贝/or/and/xor(…,1)/ne|eq(…,0|1) 全部
    走 CPL / MOV C;CPL C / MOV C;ORL/ANL C; MOV bit,C; 并抑制中间 load/lnot/
    or/and/xor/ne/eq 物化; 存储模式检测前移到值→A 装载之前; 新增 CPL C 编码 0xB3;
  - SFR 字节 RMW 16 位序列 peephole: MOV A,dir; MOV Rn,A; [MOVZ WR,Rn];
    OP WR,#imm16; MOV A,Rn; MOV dir,A -> MOV A,dir; OP A,#imm8; MOV dir,A;
  - xdata: 动态索引 OFFSET 折叠为 OffInfo{sym,off=-1,idx,scale} (免 lvalue 地址
    寄存器跨 RHS 溢出), 访问点直接用 sym+idx*scale 构造 DPTR;
  - 普通指针间接 LOAD/STORE 若 ptr 已在寄存器且不冲突, 直接 @WRpr 免复制 temp;
  - u8 常量仅作 CALL 实参 / <=2 个 phi 臂 / 单次 STORE 时延后物化; 字节常量
    STORE 用 MOV A,#imm; MOV sym,A;
  - 调用: 内存参数若源在非 ABI DR 直接复用 (免重装); u16 返回值若存在不在 save
    mask 内的空闲 WR, 调用后直接 MOV 过去并绑定 dest (免 EDATA spill+reload);
  - u8 全局写直接 MOV sym,R(r+1) 免临时低字节拷贝; u8 STORE 常量直写 A;
  - u8 字节 LOAD 无扩展 (u8_load_held8) 扩展支持 RET 与 unsigned char 关系比较
    (CMP Rm,#imm8 + 无符号跳转), 90_multi_isr 等收益。
- SSA 优化:
  - pass_load_cse_cross: 跨块可用 load 数据流 CSE (无 STORE/CALL/volatile 屏障);
  - pass_phi_store_sink: phi 仅被 STORE 使用时 store 下沉到两个前驱;
  - pass_phi_ret_fold 放宽共享出口块 (前驱可多前驱), 增加 M 前驱核对;
  - pass_const_fold/global_load 修复; phi 臂常量/调用实参常量大幅延后。
- pinned 区间精确化: 取消“有回边 → 全部扩到函数末”的保守策略, 改为按实际
  usemax 加回边源块延伸 (循环体 clobber 后回 header 仍有效), 并在 16 位 WR 池
  支持非重叠区间复用 (pin_max 上限放宽); 同时保留无回边/单块循环 phi 的原有
  单块 pinning 规则, 大幅降低 124 等顺序多循环函数尺寸。
- 32 位 SELECT: dest 为 RET 返回值且条件非 32 位、DR4 旧占用者此后死亡时,
  直接以 ABI 返回 DR4 为目标, 免临时 DR + RET 前两字复制 (selmax 等)。
- 新增回归用例 test/suite/126_signed_divmod.c (有符号 16/32 位负除数/INT_MIN
  除模, ?C?SIDIV16 路径)。
- 实测: 103 可比用例 Keil 13072B, cc-O1 **12071B (92.3%)** (本轮起点 13533B /
  103.5%, 降 ~11.2 个百分点); test/suite 126/126; test/execute 106/107
  (仍仅既有 0041-queen 超时)。


## 第 12 轮: 位运算/比较折叠 + SFR/32 位 helper 调用压缩

- SSA: 新增 pass_lnot_cmp_invert — !(a cmp b) (含中间 trunc/zext/sext) 折叠为
  取反比较, 消除 LNOT 物化并让 BR 直接复用比较指令; pass_bool_phi_branch_fold
  允许短路循环回边目标回指 P (P 无 phi 时), 90_multi_isr 明显缩小。
- isel: 有符号 16 位除以 2^k 正常量改走内联 SRA 符号修正序列, 免
  ?C?SIDIV16 调用及 helper (83 等受益); 32 位 helper 双参数源在非目标 DR 且
  无 DR4 破坏冲突时直接 MOV DR 复制免 EDATA spill/reload; DR0<->DR4 交换且
  两源均死亡时 save_live 前清绑定 + DR12 临时 3 条 MOV DR 交换; 32 位 phi
  常量高低字相同 (0 等) 不重复装载低字。
- 存储/编码: 标签格式字节常量 STORE 用 MOV A,#imm; MOV sym,A; u8 常量单次
  字节 STORE 延迟物化 (含 int 常量 truncate); 间接 @WR/@WR+dis 字节常量 STORE
  也走 A; SFR RMW peephole 支持连续多条 16 位 OP 合并为连续 8 位 A 操作;
  相邻同符号 +1 偏移字节常量 STORE 配对成 16 位字写 (大端, 省 2x MOV A#imm);
  MOV Rn,A; RET/RETI 删除冗余 Rn 赋值。
- 位/分支: IROP_LNOT 结果仅被紧随 BR 使用且源为 16 位 → 直接发 CMP #0 置
  Z 标志 + br_hint JE, 跳过 lnot 物化 (各类 if(!x) 受益)。
- pinned: 16 位 WR 就地复用允许 pinned 循环 phi 在其旧值后续块不再使用时就地
  覆盖; 简单 long 循环函数 (无 CALL/乘除/逻辑/移位等) 启用第二固定 DR4,
  并对 DR0<->DR4 双 phi 边拷贝按依赖调度 (先读后写); 32 位 phi 区间同步
  改为回边源块延伸 + 单块循环 phi 规则。
- ISR: PSW/PSW1 保存拆分按实际写入字段判定 (INC/DEC/逻辑运算仅写 PSW1 N/Z,
  不再无谓 PUSH/POP PSW 0xD0)。
- 32 位 helper: DR0<->DR4 交换且两源皆死亡时 save_live 前清绑定 + DR12 临时
  3 条 MOV DR 交换; 非冲突双参数直接 MOV DR 复制; 32 位 phi 常量等字复用。
- 新增 126_signed_divmod 补充有符号 /2^k 常量负值截断用例。
- 实测: 103 可比用例 Keil 13072B, cc-O1 **11522B (88.1%)**; test/suite 126/126;
  test/execute 106/107 (仅既有 0041-queen 超时)。


## 第 13 轮: 代码尺寸全面低于 Keil (77.9%, 0 个超标用例)

- SFR/位操作:
  - 直接寻址编码: MOV dir8,#imm8 (0x75)、ANL/ORL/XRL dir8,#imm8 (0x53/0x43/0x63);
    peephole_sfr_direct 折叠 MOV A,dir; OP A,#imm; MOV dir,A -> OP dir,#imm (+必要 reload);
    MOV A,#imm; MOV dir,A -> MOV dir,#imm;
  - CLR A (0xE4) / CPL A (0xF4) 编码 + peephole_clr_a (MOV A,#0 折叠/去重);
  - 普通 bit 全局变量分配 IRAM 位区 0x20-0x2F (位地址 0..127, 与 Keil 一致),
    sbit_ba 支持 SFR 位区与 IRAM 位区两种地址换算; EDATA 起始保留区中非零位初值
    写入 hex (不写全 0 段), 普通 bit 初值可正确加载。
- SSA/块布局:
  - pass_cse_ext 扩展为支配性 GVN (跨块 OFFSET 与纯算术 ADD/SUB/AND/OR/XOR/SHL/SHR);
  - 新增 pass_sink_addr: 仅被单个 LOAD/STORE 消费的 ADDR/OFFSET 下沉到访存前,
    避免地址寄存器跨 RHS 乘法/helper 调用保存/溢出;
  - 新增 pass_block_layout: DFS 前序布局优先分支 fallthrough, 清除冗余 SJMP;
  - pass_local_opts 识别 pass_binop_const_inline 的 "imm" 标签 (x|0=x 等恒等式生效);
  - 调用结果跨后续 CALL 仍存活时搬离 WR6 到高位空闲 WR (优先 WR14), 便于
    peephole_call_saves 按 callee clobber 裁剪 PUSH/POP (20b/82 主链);
  - 局部 const 数组常量初始化预填 EDATA 并跳过运行期 store (82 fmt);
- isel/寄存器分配:
  - u8 标量 (unsigned char) 与 0..255 常量比较用 CMP Rm,#imm8 (3B) 替代 16 位 CMP;
  - 32 位 pinned 池扩展到 DR8 (WR8:WR10) 与 DR0 (simple32 且无字节操作/中断的
    纯 long 函数, 最多 4 对); WR8/WR10 在 DR8 pinned 时禁止普通/临时分配;
    新增 value_is_self_phi_arm: 自环 phi 臂值优先就地复用 phi 固定 DR, 避免
    额外 pin 造成每轮 MOV; 回边区内的块仍保留 pin 防外层回边激活溢出;
  - long 内存形参 (第 3+ 个 long) 未 pinned 时直接映射参数区表达式 (首次使用才
    MOV DRk,dir16), 免入口 spill/reload;
  - 32 位值已有权威溢出槽时跨调用不再 PUSH/POP 两字, 直接解绑后续从槽重载;
  - 乘法可交换: s1 在 DR0 且 s2 在 DR4 时直接交换语义, 免 3 条 MOV 交换;
  - MUL 禁止就地复用 partner 被 pinned 活值占用的源寄存器, 改选 partner 空闲 WR;
  - ?C?SIDIV16 返回寄存器被 restore 覆盖时优先搬入空闲/死值 WR 免 spill 槽往返;
  - 寄存器分配优先复用块内已死槽 (降低寄存器分散度, 利于 call clobber 裁剪);
  - xdata 动态索引符号地址为 0 时用 #0 (MOV WR,#0 -> XRL, 省 2B/次);
- 32 位 helper 重写 (扩展寄存器 R16-R63/DR16+ 可用):
  - ?C?LMUL 临时改用扩展 WR16 (partner WR18), 只破坏 DR0/DR4;
  - ?C?SLDIV 余数用 DR16、负号临时 DR20、符号位存 B.0/B.1 (bit 0xF0/0xF1),
    核心循环 WR18; 不碰 WR8/DR12 等低寄存器, 调用点 PUSH/POP 大幅裁剪;
  - ?C?ULDIV 余数 DR16 -> DR0 单条 MOV DR (2B);
  - 编码器支持 MOV DRk,#负 imm16 (kind 0xC, 高位字 0xFFFF 符号扩展);
- 编码器/peephole:
  - 向量表填隙 NOP 在 hex 输出中跳过 (不写数据记录, 模拟器默认 0 即 NOP),
    与 Keil L251 code= 排除 GAP 的口径一致; Section 新增 hole 区间;
  - ANL/ORL/XRL A,#imm8 用 8051 兼容 2B 编码 (0x54/0x44/0x64);
  - peephole_far_reload: far 访问 store+load 同地址重复 DR 常量装载删除;
  - peephole_spill_dup: spill 槽紧邻存-取往返折叠 (同 reg 直接删/转 MOV reg,reg);
  - peephole_cjne: CMP A,#0; JE/JNE -> JZ/JNZ (5B->2B);
  - peephole_zero_mov: RET/RETI/LCALL/ACALL 视为标志死安全终点;
  - peephole_ret_reg 扩展可交换 ALU WRx,WR6; MOV WR6,WRx; RET -> WR6 直接结果;
  - peephole_tail_merge: 分支尾 MOV WR6,#imm 与 store 重排后共享相同 store+RET
    (SJMP 越界自动降级 LJMP);
  - peephole_ret_const_store: RET 常量 K 与块内早先 store 常量同值且 WR6 未被
    改动时, 改用 WR6 存该 store 并删除末尾 MOV WR6,#K;
  - parser 修复: read_decl_spec 在 attr==0 时保留指针自身空间属性 (far 指针不再
    退化为 16 位, 77_far_mem 生成 @DRk 24 位访问);
- 实测 (2026-12-29):
  - 103 可比用例: Keil 13072B, cc-O1 **10178B (77.9%)**, 逐用例 0 个超过 Keil
    (最紧 112_long_stress 619 vs 617B);
  - test/suite 126/126 全绿; test/execute 106 PASS / 1 FAIL (仅既有 0041-queen
    超时基线);
- 涉及文件: src/core/c251/c251_isel.c/.h、c251_encode.c、c251_gen.c/.h、
  c251_output.c、src/core/ssa_pass.c、src/core/parser.c、src/core/obj.c/.h。


### 风险加固与可选硬件模式

- `C251_SFR_STRICT=port` / `=1`: SFR 直接寻址 RMW 分级严格模式 — `port` 仅保留
  端口 SFR (P0-P7: 0x80/90/A0/B0/C0/C8/E8/F8) 的 `MOV A,dir; ...; MOV dir,A`
  读引脚序列, 其余 SFR 仍折叠; `1` 全部禁用。默认 (unset) 与 Keil 同款全折叠。
- `C251_STARTUP_INIT=1`: 可选生成 `?C?INIT` 启动初始化例程 (默认关闭不改尺寸):
  清零已用 IRAM 位区字节 (0x20-0x2F) 并按 EDATA 初值 SETB 恢复 bit 变量,
  用内嵌 `DB` 数据表 + `MOVC A,@A+DPTR` 循环把 EDATA 全局初值 (0x80..) 拷入 RAM,
  最后 `LJMP main`; 入口 stub 改为 `LJMP ?C?INIT`。解决真实硬件上 HEX 仅烧 CODE
  时 EDATA/bit 初值依赖模拟器 type-04 0000 记录的问题。
- `C251_VECTOR_SAFE=1`: 未使用中断向量槽入口放 `RETI` (不是 NOP 滑入下一向量),
  并补齐标准 32 个向量槽 (0x0003..0x00FD, 至 0x0100), 避免未使能中断落入后续函数
  代码; 默认关闭 (省尺寸, hex 输出仍稀疏跳过 gap)。
- 编码器新增内部伪指令 `DB` / `LDPTR` 与 `MOVC A,@A+DPTR` / `@A+PC`。
- 窥孔安全加固: `tail_merge` / `ret_const_store` 的重排区间仅允许白名单助记符,
  未知指令视为屏障; 寄存器冲突检测覆盖内嵌 `@WRx`/`@WRx+sym`/`DRx`/`A=R11` 及
  `MUL/DIV` 隐式 partner; 支配矩阵排除不可达块; 地址下沉不跨越内联汇编;
  bit 全局变量超过 128 位时报错。
- 验证: 默认 126/126 全绿; `C251_STARTUP_INIT=1` 全套 126/126 通过;
  `C251_VECTOR_SAFE=1` 6 个 ISR 用例通过; `C251_SFR_STRICT=port/1` SFR 用例通过;
  默认尺寸不变 (10178B vs Keil 13072B, 77.9%)。
