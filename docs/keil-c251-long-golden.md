# Keil C251 long(32 位) 编码与 ABI 实证

> 2026-08-18. 用本机 Keil `C:\Keil_v5\C251\BIN\C251.EXE` (V5.60.0.0) 生成汇编清单,
> 核对 c251 后端对 long 使用的指令编码与参数/返回值 ABI。
> 源文件: `docs/keil_golden/{t,g2,g3,g4,g5}.c`。

## 复现方法

```
C251 <src>.c MODSRC XSMALL OPTIMIZE(9,SIZE) CODE OBJECT(x.obj) PRINT(x.lst)
```
`CODE` 指令让 .lst 含 "ASSEMBLY LISTING OF GENERATED OBJECT CODE"
(地址、机器码字节、Keil 助记符、寄存器分配注释、`?fn?BYTE` 参数区重定位)。

## 1. long 参数 / 返回值 ABI (实测)

| 场景 | 形参落点 | 返回 |
|------|----------|------|
| `long f(long a, long b)` | a → DR4, b → DR0 | DR4 |
| `long add3(long a, long b, long c)` | a → DR4, b → DR0, **c → `?add3?BYTE+8`** | DR4 |
| `long f4(long a, long b, long c, long d)` | a → DR4, b → DR0, c → `?f4?BYTE+8`, d → `+12` | DR4 |
| `long f5(..., long e)` | c → +8, d → +12, e → +16 | DR4 |
| `long h1(int a, int b, long c, long d, long e)` | a→WR6, b→WR4, c→DR0, **d → `?h1?BYTE+8`, e → `+12`** | DR4 |
| `long h2(long a, int n, long b, long c)` | a→DR4, n→WR2, **b → `?h2?BYTE+6`, c → `+10`** | DR4 |
| `long mix(int n, long v)` | n→WR6, v→DR0 (DR4 与 WR6 冲突) | DR4 |

**规则**:
- long 形参寄存器槽只有 `{DR4, DR0}` (DR4=R4..R7 被 u16 的 WR6/WR4 占用时不可用, 同 u16 槽由位图按声明序互斥)
- **第 3+ 个 long 形参走内存参数区 `?<fn>?BYTE`**, 偏移 = **前面所有形参的字节大小之和**
  (u8=1, int=2, long=4; 无对齐填充), 如 h2: a(4)+n(2)=6 → b@+6, c@+10。
- 调用方: 先把内存参数写 `?fn?BYTE+off` (`MOV ?h1?BYTE+8,DR4` = `7A 1F addr16`), 再装载寄存器实参
  (`MOV DR4,#imm16` / `MOV DR0,#imm16` / `MOV WR6,#imm16`), 最后 `LCALL`。
- 被调方: 内存参数读 `MOV DRk,dir16` (`7E (k/4)F addr16`, 例 `7E0F0000 MOV DR0,c`)。
- 返回: `DR4` (高字 WR4, 低字 WR6); 调用方 `MOV g,DR4` (`7A 1F addr16`)。

## 2. 指令编码 (Keil golden 实测)

| 形态 | Keil 字节/助记符 | 例子 |
|------|------------------|------|
| `MOV DRk,DRk` | `7F ((k1/4)<<4)|(k2/4)` | `7F20 MOV DR8,DR0`; `7F17 MOV DR4,DR28` |
| `MOV DRk,#imm16` | `7E ((k/4)<<4)|8 hi lo` | `7E180001 MOV DR4,#1`; `7E08012C MOV DR0,#012CH` |
| `MOV DRk,dir16` | `7E ((k/4)<<4)|F hi lo` | `7E1F0000 MOV DR4,out`; `7E0F0000 MOV DR0,c` |
| `MOV dir16,DRk` | `7A ((k/4)<<4)|F hi lo` | `7A1F0000 MOV g,DR4`; `7A1F0000 MOV ?f5?BYTE+8,DR4` |
| `ADD DRk,DRk` | `2F ((k1/4)<<4)|(k2/4)` | `2F10 ADD DR4,DR0`; `2F11 ADD DR4,DR4` |
| `SUB DRk,DRk` | `9F` 同格式 | `9F10 SUB DR4,DR0`; `9F11 SUB DR4,DR4` (=0); 取负 `SUB d,d; SUB d,x` |
| `CMP DRk,DRk` | `BF` 同格式 | `BF76 CMP DR28,DR24` |
| `CMP DRk,#data16` | `BE ((k/4)<<4)|8 hi lo` | `BE080000 CMP DR0,#00H` |
| `MOVS WRj,Rm` | `1A ((j/2)<<4)|m` | int→long 符号扩展: `1A26 MOVS WR4,R6; 1A24 MOVS WR4,R4` |
| `MOV WRj,#imm16` | `7E ((j/2)<<4)|4 hi lo` | `7E3486A0 MOV WR6,#086A0H` |
| `MOV dir16,WRj` | `7A ((j/2)<<4)|7 hi lo` | `7A370000 MOV g,WR6` |
| `MUL WRj,WRk` | `AD ((j/2)<<4)|(k/2)` | `AD32 MUL WR6,WR4` |
| `DIV WRj,WRk` | `8D` 同格式 | `8D32 DIV WR6,WR4` |
| `INC WRj,#1` | `0B ((j/2)<<4)|4` | `0B04 INC WR0,#01H`; `0B34 INC WR6,#01H` |
| `SRL/SRA/SLL WRj` | `1E/0E/3E ((j/2)<<4)|4` | `1E34 SRL WR6`; `0E24 SRA WR4` |
| `ORL/ANL/XRL WRj,WRk` | `4D/5D/6D ((j1/2)<<4)|(j2/2)` | `4D01 ORL WR0,WR2`; `6D3F XRL WR6,WR30` |
| `XRL WRj,#imm16` | `6E ((j/2)<<4)|4 hi lo` | `6E34FFFF XRL WR6,#0FFFFH` |
| `ORL Rm,#data8` | `4E (m<<4)|0 data` | `4E6080 ORL R6,#080H` |
| `MOV @WRj+dis16,WRj` | `59` 家族 | `59120000 MOV @WR4+garr+0x2,WR2` |
| `MOV WRj,@WR2+dis16` | `49` 家族 | `49310000 MOV WR6,@WR2+garr+0x6` |

**Keil 不发射的形态** (设计原表曾列为方案, 实测从未出现, 已改用下列验证序列):

| 目标 | 未在 Keil 出现 | Keil 实际做法 (已验证) |
|------|----------------|------------------------|
| 32 位 ANL/ORL/XRL | `5F/4F/6F DRk,DRk` | 2× 16 位 `ANL/ORL/XRL WRj,WRk` (`5D/4D/6D`) |
| 32 位 SLL | `3E (k/4)C` | `ADD DRk,DRk` 循环 (`2F`) |
| 32 位 SRL/SRA | `1E/0E (k/4)C` | `SRL WRlo; SRL/SRA WRhi; JNC +; ORL R(lo),#80H` 循环 |
| 32 位 INC | `0B (k/4)C` | `INC WRlo,#1` (低字 bit0 置位, 配合 ADD DRk,DRk) |
| 32 位 NEG | — | `SUB DRd,DRd; SUB DRd,DRs` |
| 32 位 NOT | — | 2× 16 位 `XRL WRj,#0FFFFH` |
| 32 位逻辑零测试 | `ORL DRk,DRk` | `ORL WRhi,WRlo; JNE/JE` 或 `CMP DRk,#00H` |
| 32 位 MUL | — | 库 `LCALL ?C?LMUL` (DR4 × DR0 → DR4) |
| 32 位 DIV/MOD | — | 库 `LCALL ?C?SLDIV` (有符号) / `?C?ULDIV` (无符号): DR4/DR0 → 商 DR4, 余 DR0 |
| 16 位有符号 DIV/MOD | — | 库 `LCALL ?C?SIDIV` |
| 变量移位量 | — | A 计数循环 (`MOV R11,Rn; JZ; loop: 移位1位; DEC A; JNE`) |

## 3. 常量形态 (g6/g7/g8, 与 32 位运算降级直接相关)

| 形态 | 编码 / 助记符 | 例子 |
|------|----------------|------|
| `MOV DRk,#imm16` | `7E ((k/4)<<4)|8 hi lo` (高位 0, 零扩展) | `7E180001 MOV DR4,#01H` |
| `ADD/SUB DRk,#data16` | `2E/9E ((k/4)<<4)|kind hi lo`; kind 8 = 高位 0, kind C = 高位 0xFFFF | `2E1803E8 ADD DR4,#03E8H`; `9E182345 SUB DR4,#02345H` |
| `CMP DRk,#data16` | `BE` 同格式 | `BE0803E8 CMP DR0,#1000`; `BE0CFFFF CMP DR0,#0FFFFFFFFH`(-1) |
| `INC/INC2/INC4 DRk` | `0B ((k/4)<<4)|(3<<2)|ss`, ss: 0→1, 1→2, 2→4 | `0B1C INC DR4,#01H`; `0B1D INC DR4,#02H` |
| `DEC DRk,#1|2|4` | `1B` 同格式 | `1B1C DEC DR4,#01H` |
| `INC/DEC WRj,#1` | `0B/1B ((j/2)<<4)|(1<<2)|ss` | `0B24 INC WR4,#01H`; `1B24 DEC WR4,#01H` |
| 32 位清零 | `SUB DRk,DRk` (9F 同 reg) / 16 位 `XRL WRj,WRj` | `9F22 SUB DR8,DR8`; `6D22 XRL WR4,WR4` |
| int→long (SEXT) | `MOVS WRhi,R(源高字节); MOVS WRhi,Rhi` | `MOVS WR4,R6; MOVS WR4,R4` (第一条把源高字节 sext 到高字 → 其高字节成符号掩码; 第二条扩成 0x0000/0xFFFF) |
| unsigned→long (ZEXT) | `XRL WRhi,WRhi` | `6D22 XRL WR4,WR4` |
| 32 位常量逻辑 | 2× 16 位 `ORL/ANL/XRL WRj,#imm16` (4E/5E/6E (j/2)4 hi lo) 或字节 `ORL Rm,#data8` (4E m0 data) | `4E341234 ORL WR6,#01234H`; `5E341234 ANL WR6,#01234H`; `4E4080 ORL R4,#080H`; `ANL 低字 0` → `XRL WR6,WR6` |
| 大常量分解 | 高位小: `INC/DEC WRhi` + 16 位 imm 运算 | `a - 0x12345L` → `DEC WR4,#01H; SUB DR4,#02345H` |
| 变量移位量 | A = 计数低字节; `JZ`; loop{移位1位; `DEC A`(0x14); `JNE`} | g4 lsh/lshr |

g6 里 `a & 0xFFFF0000L` → `XRL WR6,WR6`(低字清零) 等也说明 Keil 从不发射 `4F/5F/6F DRk,#imm16` 形态
(32 位逻辑常量都走 16 位 WRj,#imm16 或字节 Rm,#data)。

## 4. 与 c251cc 的对照结论

- 已按上表把 c251cc 的 32 位代码生成改为 Keil 验证序列 (`c251_isel.c`: `emit_dr_op` /
  32 位移位 / `emit_neg32` / LNOT / helper 例程),
  生成的 asm 中 DR 形态只剩 `ADD/SUB/CMP DRk,DRk`、`MOV DRk,DRk` (7F)、`MOV DRk,dir16` (7E …F)、
  `MOV dir16,DRk` (7A …F)。
- 32 位 MUL/DIV/MOD 已改成 out-of-line 例程, 命名/寄存器约定沿用上表 Keil 的
  `?C?LMUL` / `?C?SLDIV` / `?C?ULDIV` (DR4/DR0 入, 商 DR4 余 DR0)。
  差异: c251cc 把例程作为**本对象 LOCAL 符号**发射在 CODE 段末尾 (仅用到时),
  且 clobber 契约是"可用全部寄存器, 调用方保存活值"; Keil 是从 C251 库链接的独立目标文件,
  其保存/破坏寄存器清单未在清单中体现。若要和 Keil 目标码混链, 需改为引用 Keil 库而不是本地发射。
- ABI 已改为 Keil 一致: long 形参 `{DR4, DR0}` + 第 3+ 个走 `?fn?BYTE+声明序字节和`, 返回 `DR4`
  (调用方/被调方实测偏移与 Keil 相同: f4 8/12, f5 8/12/16, h1 d@8 e@12, h2 b@6 c@10)。
- 32 位常量形态已按上表全部对齐 (c251cc: `CMP/ADD/SUB DRk,#data16`、`INC/DEC DRk,#1|2|4`、
  `MOV DRk,#imm16`、`SUB DRk,DRk` 清零、`MOVS` 双条符号扩展、`XRL WRj,WRj` 零扩展、
  32 位常量逻辑 2×16 位 WRj,#imm16、`MOV DRk,dir16`/`MOV dir16,DRk` 单条 32 位读写)。
- 未跟随 Keil 的一点 (功能等价、非编码问题):
  Keil 的寄存器分配会用 DR8/DR24/DR28 等 (它知道 A 活跃期); c251cc 保守限制 DR 基址为
  `{DR0,DR4,DR12}` (避开含 A=R11 的 DR8)。
- 16 位乘法/除法编码 `AD`/`8D` 与 Keil 相同 (`MUL/DIV WRj,WRk`)。
- 注意: Keil 的 `MOV A,Rn` 用 `7C Bn` (source 模式通用 MOV Rm,Rn); 8051 的 `E8+n` 在 sim251 里也
  可用, 两者并存 (c251cc 对 R0-R7 用 `E8+n`, R8-R15 用 `7C`)。


## 5. MUL / DIV 结果寄存器布局（对齐 DR 对）— 2026-12-31 复核

对比 Keil 编译/链接后的实际库代码（`C2SXS.LIB`: `?C?LMUL` / `?C?LIMUL` / `?C?SIDIV` /
`?C?ULDIV` / `?C?SLDIV`）发现 sim251 原实现把 `MUL/DIV WRj,WRk` 的结果"低字→目标 WRj、
高字/余数→partner (j^2)"，**只对奇字目标偶然成立**。硬件/Keil 的真实规则是：

> `MUL/DIV WRj,WRk` 的结果写入 **WRj 所在的对齐 DR 对** `DR(j & ~2)`（大端）：
> - `MUL`: 偶字 = 高字，奇字 = 低字
> - `DIV`: 偶字 = 余数，奇字 = 商

证据（Keil 实测反汇编）：

| 库例程 | 关键序列 | 说明 |
|--------|----------|------|
| `?C?LMUL` | `MOV WR10,WR2; MUL WR0,WR6; MOV WR0,WR4; MOV WR4,WR2; MUL WR0,WR10; ADD WR2,WR4; MUL WR6,WR10; ADD WR4,WR2` | 交叉项必须取 **LOW 字 (WR2)**：`MUL WR0,WR6` 的低字落在 WR2（偶字 WR0 是高字） |
| `?C?LIMUL` | `MOV WR0,WR4; MUL WR6,WR2; MUL WR2,WR0; ADD WR4,WR2` | `MUL WR2,WR0` → 偶字 WR0 高 / 奇字 WR2 低 |
| `long g(unsigned a,unsigned b){return (long)a*b;}` | `MUL WR6,WR4; RET` | 目标奇字 WR6 → 低字在 WR6、高字在 WR4 = DR4 正确 |
| `?C?SIDIV` | `DIV WR6,WR4; ... XRL WR4,#FFFF; INC WR4` | 目标奇字：商 WR6、余 WR4（余数取负） |
| `?C?ULDIV` | `DIV WR6,WR2; MOV WR2,WR4; XRL WR4,WR4` | 余数在偶字 WR4 → 搬到 WR2；`DIV WR4,WR8; MOV WR0,WR4` 中 `MOV WR0,WR4` 读的是**余数** → 商在奇字 WR6 |

随此修正的 sim / 编译器改动（均在本次一起落地）：

- `sim/src/arch/mcs251/decode_impl.inc`: `OP_MUL` / `OP_DIV` 改为对齐 DR 对布局。
- `src/core/c251/c251_isel.c`: `?C?LMUL` 临时改用奇字 `WR18`；16 位 `MUL` 目标优先分配奇字
  WR（`want_odd_word`，偶字目标兜底补 `MOV wr,wr^2`）；16 位无符号 `DIV` 的商/余按
  `(t1 & 2) ? t1 : t1^2` 取；`?C?SIDIV16` 重写为 Keil 风格（F0 存商符号，正数快路径 8 条）。
- `sim`: 补齐 `0x29/0x39`（`MOV Rm,@DRk+dis16` / `MOV @DRk+dis16,Rm` far 字节位移读写）、
  `@DR56 = DPTR` 的 far 有效地址（`DPXL:DPH:DPL`）、far 段路由（`0x00xxxx`=EDATA/IRAM、
  `0x01xxxx`=XDATA，见 Keil map: EDATA@000000 / XDATA@010000）。
- `sim`: 实现 8051 "RETI 后至少执行 1 条指令才响应下一个中断" 语义。
- `src/core/c251/c251_encode.c` + `c251_isel.c`: 非位寻址 SFR 的 `sbit`（STC32G `AUXR=0x8E`
  `T0x12=AUXR^7`、`P_SW2=0xBA` `EAXFR=P_SW2^7`）改用 251 源模式 `0xA9` 前缀位指令
  （显式 byte+bit，Keil 实证 `A9 D7 8E SETB T0x12`）。旧实现按 8051 位地址 `saddr|bit`
  编码，把 `AUXR.7` 错落到 `TCON.7(TF1)`、`P_SW2.7` 错落到 `IP.7`。
