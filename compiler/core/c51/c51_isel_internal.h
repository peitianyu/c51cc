#ifndef C51_ISEL_INTERNAL_H
#define C51_ISEL_INTERNAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "c51_isel.h"

/* 特殊寄存器编号约定（非真实寄存器索引） */
#define ACC_REG   (-2)  /* 值当前在累加器 A 中 */
#define SPILL_REG (-3)  /* 值已溢出到内存 */
#define IMM_REG   (-4)  /* RegMove 立即数源 (值在 imm) */
#define OPND_REG  (-5)  /* RegMove 操作数字符串源 (在 opnd) */
#define XSYM_REG  (-6)  /* RegMove 符号字节加载源 (符号在 opnd, 字节偏移在 imm) */

typedef struct BrBitInfo {
    char *bit;
    bool invert;
} BrBitInfo;

typedef struct {
    int dst;
    int src; /* -2 表示 A, -4 立即数 imm, -5 操作数字符串 opnd */
    int imm;
    char opnd[64];
} RegMove;

void free_br_bitinfo(void* p);
void br_invert_put(ISelContext* isel, Instr* br, bool invert);
bool br_invert_get(ISelContext* isel, Instr* br, bool* out_invert);
void br_bitinfo_put(ISelContext* isel, Instr* br, const char* bit, bool invert);
BrBitInfo* br_bitinfo_get(ISelContext* isel, Instr* br);
void sbit_cpl_store_put(ISelContext* isel, Instr* store, const char* bit);
const char* sbit_cpl_store_get(ISelContext* isel, Instr* store);
typedef struct SfrRmwInfo {
    char op[4];
    char sym[128];
    int imm;
} SfrRmwInfo;
void sfr_rmw_store_put(ISelContext* isel, Instr* store, const char* op, const char* sym, int imm);
SfrRmwInfo* sfr_rmw_store_get(ISelContext* isel, Instr* store);
void precompute_sfr_rmw(ISelContext* isel, Instr** instrs, int n);

int reg_index_from_name(const char* s);
int alloc_temp_reg(ISelContext* isel, ValueName val, int size);
void free_temp_reg(ISelContext* isel, int reg, int size);
void emit_parallel_reg_moves(ISelContext* isel, RegMove* moves, int n, Instr* ins);

void emit_mov(ISelContext* isel, const char* dst, const char* src, Instr* ins);
void emit_set_bool_result(ISelContext* isel, Instr* ins, int dst_reg, int size, bool one);
void emit_store_spilled_result(ISelContext* isel, ValueName val, int reg, int size, Instr* ins);
void emit_copy_value(ISelContext* isel, Instr* ins, ValueName src, int dst_reg, int size);
void emit_add16_regs(ISelContext* isel,
                     const char* dst_hi, const char* dst_lo,
                     const char* src_hi, const char* src_lo,
                     Instr* ins);
void emit_sub16_regs(ISelContext* isel,
                     const char* dst_hi, const char* dst_lo,
                     const char* src_hi, const char* src_lo,
                     Instr* ins);

bool is_memory_operand_local(const char* op);
SectionKind get_symbol_section_kind(ISelContext* isel, const char* var_name);
const char* lookup_value_addr_symbol(ISelContext* isel, ValueName val);
bool resolve_direct_mem_symbol(ISelContext* isel, Instr* ins, ValueName ptr, const char** out_sym, int* out_off);
bool c51_value_used_only_by_long_divmod(ISelContext* isel, ValueName v);
void emit_load_symbol_byte(ISelContext* isel, const char* sym, int offset, const char* dst, Instr* ins);
void emit_store_symbol_byte(ISelContext* isel, const char* sym, int offset, const char* src, Instr* ins);
void emit_store_symbol_imm_byte(ISelContext* isel, const char* sym, int offset, int value, Instr* ins);
int isel_reload_spill(ISelContext* isel, ValueName val, int size, Instr* ins);
bool isel_value_is_spilled(ISelContext* isel, ValueName val);
void isel_store_spill_from_reg(ISelContext* isel, ValueName val, int reg, int size, Instr* ins);

int get_value_size(ISelContext* isel, ValueName val);
Ctype* get_value_type(ISelContext* isel, ValueName val);
const char* isel_get_extended_lo_reg(ISelContext* isel, ValueName val, int width);
const char* isel_get_extended_hi_reg(ISelContext* isel, ValueName val, int width);
int get_mem_space(Ctype* mem_type);
bool is_sbit_type(Ctype* mem_type);
const char* get_sbit_var_name(ISelContext* isel, Instr* ins);

const char* resolve_addr_symbol_in_block(Instr** instrs, int n, ValueName ptr);
bool instr_uses_value(Instr* ins, ValueName v);
bool value_used_besides(ISelContext* isel, ValueName v, Instr* except);
int count_value_uses(Instr** instrs, int n, ValueName v);
bool find_const_in_block(Instr** instrs, int n, ValueName v, int64_t* out_val);
bool ne_is_compare_zero(Instr** instrs, int n, Instr* ne, ValueName* out_other);
Instr* find_def_instr_in_func(Func* f, ValueName v);

/* 指针目标空间推断 (c51_isel_mem.c): 1=DATA 2=IDATA 3=PDATA 4=XDATA 6=CODE, 0=未知 */
int c51_infer_ptr_space(C51GenContext* ctx, Func* func, ValueName v, int depth);
int c51_space_from_sym_name(C51GenContext* ctx, const char* sym);
/* 互递归/返回指针空间细化预扫描 (c51_isel.c) */
void c51_refine_pointer_spaces(C51GenContext* ctx);
bool try_get_value_const(ISelContext* isel, ValueName val, int64_t* out_val);
bool offset_imm_const(ISelContext* isel, Instr* def, int64_t* out_val);
void resolve_value_byte_operand(ISelContext* isel, ValueName v, int byte_idx, char* out, size_t n);
/* XDATA 溢出槽字节 -> IDATA scratch (轮转 4 槽, 每指令复位), 返回可直接使用的操作数 */
const char* c51_xdata_byte_operand(ISelContext* isel, const char* sym, int byte_idx);
bool is_const_zero_def(Func* f, ValueName v);
bool ne_is_compare_zero_def(Func* f, Instr* ne, ValueName* out_other);

int parse_block_id(const char* label);
void block_label_name(char* out, size_t out_len, int id);

/* 32-bit long 支持 */
int c51_iram_used(C51GenContext* ctx);
void c51_long_reserve_scratch(C51GenContext* ctx, bool need_swsp);
void c51_long_ensure_scratch(ISelContext* isel);
void c51_long_copy_imm_to_dest(ISelContext* isel, Instr* ins, Instr* next, int64_t imm, int width);
void c51_long_scratch_ref(int offset, char* out, size_t n);
void c51_long_read_byte_a(ISelContext* isel, ValueName v, int byte_idx, int width, Instr* ins);
void c51_long_store_a_to_loc(ISelContext* isel, ValueName dest, int width, int byte_idx, Instr* ins);
int c51_long_prepare_dest_width(ISelContext* isel, Instr* ins, Instr* next, int width);
int c51_long_prepare_dest(ISelContext* isel, Instr* ins, Instr* next);
void c51_long_stage_value(ISelContext* isel, ValueName v, int width, int scratch_base, Instr* ins);
void c51_long_stage_imm(ISelContext* isel, int64_t imm, int width, int scratch_base, Instr* ins);
void c51_long_stage_rhs(ISelContext* isel, Instr* ins, ValueName rhs, int width,
                        int scratch_base, Instr* ann);
void c51_long_store_scratch_to_dest(ISelContext* isel, ValueName dest, int width,
                                    int scratch_base, Instr* ins);
void c51_long_copy_to_dest(ISelContext* isel, Instr* ins, Instr* next, ValueName src, int width);
void c51_long_store_value_to_symbol(ISelContext* isel, ValueName val, const char* sym,
                                    int base_off, int size, Instr* ins);
void c51_long_load_symbol_to_dest(ISelContext* isel, Instr* ins, Instr* next,
                                  const char* sym, int base_off, int size);
void c51_long_emit_binop(ISelContext* isel, Instr* ins, Instr* next, int op);
void c51_long_emit_not(ISelContext* isel, Instr* ins, Instr* next);
void c51_long_emit_neg(ISelContext* isel, Instr* ins, Instr* next);
void c51_long_emit_shift(ISelContext* isel, Instr* ins, Instr* next, bool is_shr);
void c51_long_emit_mul(ISelContext* isel, Instr* ins, Instr* next);
void c51_long_emit_divmod(ISelContext* isel, Instr* ins, Instr* next, bool want_mod, bool is_unsigned);
void c51_long_emit_cmp(ISelContext* isel, Instr* ins, Instr* next,
                       ValueName lhs, ValueName rhs, int kind, bool is_unsigned);
int c51_isr_scratch_flags(ISelContext* isel, Func* func);
void c51_isr_emit_scratch_save(ISelContext* isel, Func* func, int flags, bool save);
bool c51_call_edge_is_recursive(ISelContext* isel, Func* caller, const char* callee_name);
bool c51_unit_has_recursion(SSAUnit* unit);
bool c51_func_is_recursive(ISelContext* isel, Func* func);
bool c51_name_is_recursive(ISelContext* isel, const char* fname);
int c51_rec_slot_for_func(ISelContext* isel, Func* func);

enum {
    C51_LONG_OP_ADD = 0,
    C51_LONG_OP_SUB,
    C51_LONG_OP_AND,
    C51_LONG_OP_OR,
    C51_LONG_OP_XOR,
};

enum {
    C51_LONG_CMP_EQ = 0,
    C51_LONG_CMP_NE,
    C51_LONG_CMP_LT,
    C51_LONG_CMP_GT,
    C51_LONG_CMP_LE,
    C51_LONG_CMP_GE,
};

ValueName get_src1_value(Instr* ins);
ValueName get_src2_value(Instr* ins);
bool is_imm_operand(Instr* ins, int64_t* out_val);

int safe_alloc_reg_for_value(ISelContext* isel, ValueName val, int size);
int alloc_dest_reg(ISelContext* isel, Instr* ins, Instr* next, int size, bool try_bind);

Block* find_block_by_id(Func* f, int id);
int try_bind_result_to_phi_target(ISelContext* isel, Instr* ins, Instr* next, int size);
void emit_phi_copies_for_edge(ISelContext* isel, int pred_id, int succ_id, Instr* ins);
const char* isel_alloc_phi_temp_symbol(ISelContext* isel, int size);
void precompute_sbit_br(ISelContext* isel, Instr** instrs, int n);
void precompute_sbit_cpl(ISelContext* isel, Instr** instrs, int n);
void precompute_br_simplify(ISelContext* isel, Instr** instrs, int n);

void emit_const(ISelContext* isel, Instr* ins, Instr* next);
void emit_add(ISelContext* isel, Instr* ins, Instr* next);
void emit_sub(ISelContext* isel, Instr* ins, Instr* next);
void emit_bitwise(ISelContext* isel, Instr* ins, Instr* next, const char* op_mnem);
void emit_not(ISelContext* isel, Instr* ins, Instr* next);
void emit_ne(ISelContext* isel, Instr* ins, Instr* next);
void emit_lnot(ISelContext* isel, Instr* ins, Instr* next);
void emit_land(ISelContext* isel, Instr* ins, Instr* next);
void emit_lor(ISelContext* isel, Instr* ins, Instr* next);
void emit_cmp_eq(ISelContext* isel, Instr* ins, Instr* next);
void emit_cmp_lt_gt(ISelContext* isel, Instr* ins, Instr* next, bool is_gt);
void emit_cmp_le_ge(ISelContext* isel, Instr* ins, Instr* next, bool is_ge);

/* Signed compare helper codes used by C51 isel */
enum {
    SIGNED_CMP_LT = 0,
    SIGNED_CMP_GT = 1,
    SIGNED_CMP_LE = 2,
    SIGNED_CMP_GE = 3,
};

void emit_signed_cmp8_result(ISelContext* isel, Instr* ins, int dst_reg, int size, ValueName lhs, ValueName rhs, int cmp_type);
bool is_unsigned_compare(ISelContext* isel, ValueName a, ValueName b);
void emit_neg(ISelContext* isel, Instr* ins);
void emit_shift(ISelContext* isel, Instr* ins, Instr* next, bool is_shr);
void emit_mul(ISelContext* isel, Instr* ins, Instr* next);
void emit_div_mod(ISelContext* isel, Instr* ins, bool want_mod);
void emit_select(ISelContext* isel, Instr* ins, Instr* next);
void emit_simple_cast(ISelContext* isel, Instr* ins, bool sign_extend);
void emit_trunc(ISelContext* isel, Instr* ins);

void emit_offset(ISelContext* isel, Instr* ins);
void emit_store(ISelContext* isel, Instr* ins);
void emit_addr(ISelContext* isel, Instr* ins);
void emit_load(ISelContext* isel, Instr* ins);

void emit_ret(ISelContext* isel, Instr* ins);
void emit_jmp(ISelContext* isel, Instr* ins);
void emit_br(ISelContext* isel, Instr* ins);
void emit_inline_asm_instr(ISelContext* isel, Instr* ins);
void emit_call_instr(ISelContext* isel, Instr* ins, Instr* next);

#endif
