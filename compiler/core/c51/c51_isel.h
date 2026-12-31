#ifndef C51_ISEL_H
#define C51_ISEL_H

#include "c51_gen.h"
#include "../obj.h"

/* C51参数寄存器约定 */
/* char: R7→R5→R3→R2→R4→R6 */
/* int:  R6:R7→R4:R5→R2:R3 (大端) */
extern const int param_regs_char[];
extern const int param_regs_int_h[];
extern const int param_regs_int_l[];

/* 计算类型在 C51 ABI 下参与寄存器传参/返回时的字节数 */
int c51_abi_type_size(const Ctype* type);

/* 辅助函数：将整数键转换为字符串 */
char* int_to_key(int n);

/* 指令选择上下文 */
/* 自动补链的内置 libc 对象: 强制溢出槽/影子槽走 XDATA, 避免与主对象 IDATA 叠加超 128B */

typedef struct ISelContext {
    C51GenContext* ctx;
    Section* sec;
    int current_block_id;
    
    /* 寄存器分配状态 */
    bool reg_busy[8];       /* R0-R7 占用状态 */
    ValueName reg_val[8];   /* 每个寄存器存储的值 */
    
    /* 累加器状态 */
    bool acc_busy;
    ValueName acc_val;
    /* 最近加载的立即数缓存（用于常量短期重用） */
    int last_const_reg; /* 寄存器编号，-100 表示无效 */
    int last_const_val; /* 立即数值 */
    int last_const_size; /* 大小（字节） */
    
    /* 标签计数器 */
    int label_counter;

    /* 当前块的线性指令视图，用于前瞻保护短生命周期寄存器值 */
    Instr** block_instrs;
    int block_instr_count;
    int block_instr_pos;

    /* 全局指令序号 (含 phi 槽位), 与 linscan 的 instr_idx 对齐,
     * 供 alloc_temp_reg 查询活跃区间 */
    int global_instr_idx;

    /* 额外前瞻，用于保护短生命周期但跨过少量指令仍然活跃的寄存器值 */
    Instr* lookahead_next2;
    Instr* lookahead_next3;
    Instr* lookahead_next4;

    /* 记录可用的 sbit 分支信息（用于优化 JB/JNB） */
    Dict* br_bitinfo; /* key: Instr* ptr string, value: BrBitInfo* */

    /* 记录可用的条件取反信息（用于优化 JZ/JNZ） */
    Dict* br_invert; /* key: Instr* ptr string, value: bool* */

    /* 记录 sbit = !sbit 模式的 STORE 指令对应的 bit 名（用于优化 CPL） */
    Dict* sbit_cpl_stores; /* key: Instr* ptr string, value: char* (bit name) */
    Dict* sfr_rmw_stores;  /* key: Instr* ptr string, value: SfrRmwInfo* */

    /* 当前指令期间分配的临时寄存器 (指令结束统一释放, 避免溢出重载泄漏) */
    int temp_alloc_regs[32];
    int temp_alloc_sizes[32];
    int temp_alloc_count;
    int xdata_scratch_next;

    /* 递归函数参数/溢出槽保存 (重入): 符号范围 + XDATA 深度计数符号 */
    int rec_sym_start, rec_sym_end;
    const char* rec_depth_sym;
    int rec_slot;
} ISelContext;

/* 指令选择主入口 */
void isel_function(C51GenContext* ctx, Func* func);

/* 基本块指令选择 */
void isel_block(ISelContext* isel, Block* block);

/* 单条指令选择 */
void isel_instr(ISelContext* isel, Instr* ins, Instr* next);

/* 辅助函数：发射汇编指令 */
void isel_emit(ISelContext* isel, const char* op, const char* arg1, const char* arg2, const char* ssa);
void isel_emit3(ISelContext* isel, const char* op, const char* arg1, const char* arg2, const char* arg3, const char* ssa);
void c51_emit_asm_text(Section* sec, const char* asm_text);

void isel_emit_label(ISelContext* isel, const char* label);

/* 辅助函数：生成标签 */
char* isel_new_label(ISelContext* isel, const char* prefix);

/* 寄存器分配查询 */
int isel_get_value_reg(ISelContext* isel, ValueName val);
const char* isel_reg_name(int reg);
const char* isel_get_value_reg_at(ISelContext* isel, ValueName val, int offset);
const char* isel_get_lo_reg(ISelContext* isel, ValueName val);
const char* isel_get_hi_reg(ISelContext* isel, ValueName val);

/* 值位置管理 */
void isel_ensure_in_acc(ISelContext* isel, ValueName val);
bool isel_can_keep_in_acc(ISelContext* isel, Instr* ins, Instr* next);

/* SSA指令转字符串（用于注释） */
char* instr_to_ssa_str(Instr* ins);

#endif
