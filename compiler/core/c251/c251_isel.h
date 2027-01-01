#ifndef C251_ISEL_H
#define C251_ISEL_H

#include "c251_gen.h"

/* 可追踪的 WR 槽数: WR0..WR30 (16 个 WR 对) */
#define C251_N_WR 16

/* 指令选择上下文（M2：块指令视图 + 寄存器占用表，支持死值释放/溢出） */
typedef struct ISelContext {
    C251GenContext* ctx;
    Section* sec;
    int label_counter;
    int next_wr;            /* 下一个可分配 WR 索引: 0/2/4/6 */

    /* 寄存器占用表：reg_val[w/2] = 占用 WRw 的值名，-1 空闲（w = 0..30 偶）。
     * WR0..WR14 是通用/临时池; WR16..WR30 只由 32 位参数"家寄存器"或 pinned 使用。 */
    int reg_val[C251_N_WR];

    /* 当前块的指令数组视图（isel_block 构建，isel_instr 内只读） */
    Instr** block_instrs;
    int block_instr_count;
    int block_instr_pos;    /* 当前指令在数组中的位置 */

    /* 跨块活值集合（isel_function 预扫描）：value -> int* (块计数)；>=2 块或 PHI 参数 → 永不释放 */
    Dict* global_live;

    /* 当前块 id（phi 拷贝需要知道来源块） */
    int current_block_id;

    /* 下一发射块的 id（fallthrough 优化：目标块紧跟时省 SJMP / 反转条件） */
    int next_block_id;

    /* 块入口是否延续前驱寄存器状态（单前驱且前驱已发射）:
     * 1 = 不清空 value_to_reg/reg_val（省下槽 load）; 0 = 原行为清空 */
    int keep_regs_entry;

    /* RET 直接返回值集合 (值 → 1): 分配寄存器时优先 WR6 (返回 ABI 寄存器),
     * 省掉 RET 前的 MOV WR6,WRx */
    Dict* ret_vals;

    /* 跨块值固定寄存器分配 (Pinned*): key = 值名, val = Pinned{wr,start,end,is_phi} */
    Dict* pinned_wr;
    int cur_block_index;
    /* 块支配矩阵 dom_blk[block * dom_n + def_block] (1 = def 支配 block);
     * pinned 值只在其定义块支配的块入口激活, 防线性布局跨兄弟块误绑定 */
    unsigned char *dom_blk;
    int dom_n;
    /* 1 = 接下来的分配/临时选择须保证 partner (w^2) 处不是 pinned 活值 (MUL/DIV 用) */
    int partner_free;

    /* 1 = 分配偏好 DR 对的奇字 WR (WR2/WR6/WR10/WR14): C251 硬件把 MUL 低字 /
     * DIV 商放在奇字 (对齐偶字放高字/余数), 16 位 MUL 结果拥有者必须拿到奇字.
     * 仅当奇数槽全被占时才会拿到偶字, 调用方自行补 MOV. */
    int want_odd_word;

    /* 1 = 本函数使用 DR8 (WR8:WR10, 含 A=R11) 作为 32 位 pinned 槽
     * (仅无字节操作/调用/乘除的 simple32 函数): WR8/WR10 禁止普通分配/临时。 */
    int dr8_pinned;

    /* 32 位值的一般分配顺序 (build_pinned_regs 按函数定):
     * 含 helper 调用 (?C?LMUL/?C?SLDIV/?C?ULDIV) 或用户调用时, 跨调用活值优先放
     * DR12/DR8 (helper 只破坏 DR0/DR4/DR16/DR20) → 调用点免 PUSH/POP。
     * 否则保持 {0, 4, 12}。n 为可用对数量。 */
    int dr_alloc_order[4];
    int dr_alloc_n;
    /* 1 = 32 位参数该搬进高寄存器家槽 (DR24/DR28): 函数有 helper/用户调用
     * (DR0/DR4 会被破坏) 或有回边 (循环内需要空闲 DR 做累加器) */
    int param_home_ok;

    /* 块 id → Block* 映射（phi 拷贝查找目标块，isel_function 建立） */
    Dict* block_map;

    /* save_live_regs_stack 实际压栈的槽位掩码 (restore 对称 POP, 按活跃过滤) */
    unsigned live_save_mask;

    /* 本函数分配过溢出槽的值列表 (ValueName 转 long): 调用点快照只保存
     * 本函数且跨调用仍活跃的槽, 不再保存全程序所有函数的槽。 */
    List* spill_vals;

    /* 临时寄存器 PUSH/POP 保护: 极端寄存器压力下借用 pinned/活值 WR,
     * 本 SSA 指令结束后 POP 恢复 (避免强制溢出改变绑定破坏已发射前驱/回边代码) */
    int temp_protect[8];
    int temp_protect_cnt;
    unsigned char temp_busy[8];

    /* Keil C251 ABI 参数寄存器分配状态（每函数重置）：
     * 被调函数侧: isel_function 预计算全部参数的 ABI 寄存器表（param_abi_*），
     *   PARAM 指令按声明序查表消费；物化目标避开其他参数的 ABI 槽（防覆写）。
     * 调用方侧: 实参装载用 abi_param_reg 计算目标寄存器（每次 CALL 重置）。 */
    int param_counter;      /* 被调函数已消费的参数个数 */
    int param_used[16];     /* 字节寄存器占用位图 (0-15) */
    int param_u8i;          /* u8 候选序列游标 {11,7,6,5,4} */
    int param_u16i;         /* u16 候选序列游标 {6,4,2,0} */
    int param_u32i;         /* u32 候选序列游标 {DR4, DR0} (设计 ABI, 未做 Keil golden 核对) */
    /* 参数 ABI 预计算表（isel_function 建立；PARAM 查表消费，避免重复分配） */
    int param_abi_reg[16];  /* 参数 i → ABI 寄存器 (u8: 字节号 / u16: WR 索引), -2 宽度不支持, -1 不足 */
    int param_abi_sz[16];   /* 参数 i → 宽度 (1/2/4) */
    int param_abi_off[16];  /* 参数 i → 声明序字节偏移 (long 内存参数 ?fn?BYTE+off 用) */
    int param_abi_count;    /* 参数总数 */
    int param_abi_bytes[32]; /* 全部参数 ABI 字节槽集（物化冲突检查用） */
    int param_abi_nbytes;   /* param_abi_bytes 长度 */

    /* BR 免物化 hint（比较指令 → BR 直接复用 CMP 标志，跳过 0/1 物化）：
     * 比较指令处理时前瞻（可选 NE X,0 后）发现结果仅被 BR 使用 → 只发 CMP，
     * 记录 br_hint_jump（结果为真时的条件跳转）；BR 命中时直接跳转。
     * br_hint_ne_skip = 模式中被消费的 NE 指令 dest（NE 处理时跳过），-1 = 无。 */
    int br_hint_cond;        /* 免物化比较结果值名, -1 = 无 */
    char br_hint_jump[8];    /* 结果为真时的条件跳转助记符 (如 "JE"/"JSL") */
    int br_hint_ne_skip;     /* 被消费的 NE 指令 dest 值名, -1 = 无 */

    /* sbit load 抑制集: 值由 CPL/JNB/JB 位操作直接重读, 不发 load 物化序列 */
    int sbit_sup[32];
    int sbit_sup_n;

    /* 本块内已由前一条指令成对合并消费的 STORE 指令 (跳过发射) */
    Instr* skip_instrs[16];
    int skip_n;

    /* 当前块 phis 数组视图 (use 扫描需含 phi — sbit 抑制误判根因) */
    Instr **block_phis;
    int block_phi_count;

    /* 就地覆盖 pinned 非 phi 源后待解除绑定的值 (本指令发射完毕后清理;
     * 指令内部仍需要 src 的寄存器绑定才能免拷贝地读它) */
    int inplace_dead_src;
} ISelContext;

/* 指令选择主入口 */
void isel_function(C251GenContext* ctx, Func* func);
void isel_block(ISelContext* isel, Block* block);
void isel_instr(ISelContext* isel, Instr* ins, Instr* next);

/* 发射汇编指令 */
void isel_emit(ISelContext* isel, const char* op, const char* arg1, const char* arg2);

/* Keil C251 ABI 参数槽选择 (c251_gen 预扫描也用):
 * 返回 >=0 寄存器; -1 无槽; -2 不支持宽度; -3 u32 第 3+ 个形参 → 内存参数区 (?fn?BYTE) */
int c251_abi_param_reg(int *used, int sz, int *u8i, int *u16i, int *u32i);

/* 值 → 寄存器分配：空闲优先 → 块内死值释放 → 返回 -1（调用方走溢出路径） */
int isel_alloc_wr(ISelContext* isel, ValueName val);
int isel_value_reg(C251GenContext* ctx, ValueName val);

#endif
