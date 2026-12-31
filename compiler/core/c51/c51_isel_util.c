#include "c51_isel_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* no debug */

#include "c51_isel_regalloc.h"

static char* instr_ptr_key(const Instr* ins) {
    char buf[32];
    snprintf(buf, sizeof(buf), "%p", (const void*)ins);
    return strdup(buf);
}

void free_br_bitinfo(void* p) {
    BrBitInfo* info = (BrBitInfo*)p;
    if (!info) return;
    free(info->bit);
    free(info);
}

void br_invert_put(ISelContext* isel, Instr* br, bool invert) {
    if (!isel || !isel->br_invert || !br) return;
    bool* v = malloc(sizeof(bool));
    if (!v) return;
    *v = invert;
    char* key = instr_ptr_key(br);
    dict_put(isel->br_invert, key, v);
}

bool br_invert_get(ISelContext* isel, Instr* br, bool* out_invert) {
    if (!isel || !isel->br_invert || !br) return false;
    char* key = instr_ptr_key(br);
    bool* v = (bool*)dict_get(isel->br_invert, key);
    free(key);
    if (!v) return false;
    if (out_invert) *out_invert = *v;
    return true;
}

void br_bitinfo_put(ISelContext* isel, Instr* br, const char* bit, bool invert) {
    if (!isel || !isel->br_bitinfo || !br || !bit) return;
    BrBitInfo* info = malloc(sizeof(BrBitInfo));
    if (!info) return;
    info->bit = strdup(bit);
    info->invert = invert;
    char* key = instr_ptr_key(br);
    dict_put(isel->br_bitinfo, key, info);
}

BrBitInfo* br_bitinfo_get(ISelContext* isel, Instr* br) {
    if (!isel || !isel->br_bitinfo || !br) return NULL;
    char buf[32];
    snprintf(buf, sizeof(buf), "%p", (const void*)br);
    return (BrBitInfo*)dict_get(isel->br_bitinfo, buf);
}

/* sbit_cpl_store_put: record STORE instr -> bit name for CPL optimisation */
void sbit_cpl_store_put(ISelContext* isel, Instr* store, const char* bit) {
    if (!isel || !isel->sbit_cpl_stores || !store || !bit) return;
    char* key = instr_ptr_key(store);
    dict_put(isel->sbit_cpl_stores, key, strdup(bit));
}

/* sbit_cpl_store_get: look up bit name for a STORE instr (NULL if not recorded) */
const char* sbit_cpl_store_get(ISelContext* isel, Instr* store) {
    if (!isel || !isel->sbit_cpl_stores || !store) return NULL;
    char buf[32];
    snprintf(buf, sizeof(buf), "%p", (const void*)store);
    return (const char*)dict_get(isel->sbit_cpl_stores, buf);
}

void sfr_rmw_store_put(ISelContext* isel, Instr* store, const char* op, const char* sym, int imm) {
    if (!isel || !isel->sfr_rmw_stores || !store || !op || !sym) return;
    SfrRmwInfo* info = malloc(sizeof(*info));
    if (!info) return;
    snprintf(info->op, sizeof(info->op), "%s", op);
    snprintf(info->sym, sizeof(info->sym), "%s", sym);
    info->imm = imm & 0xFF;
    char* key = instr_ptr_key(store);
    dict_put(isel->sfr_rmw_stores, key, info);
}

SfrRmwInfo* sfr_rmw_store_get(ISelContext* isel, Instr* store) {
    if (!isel || !isel->sfr_rmw_stores || !store) return NULL;
    char buf[32];
    snprintf(buf, sizeof(buf), "%p", (const void*)store);
    return (SfrRmwInfo*)dict_get(isel->sfr_rmw_stores, buf);
}

int reg_index_from_name(const char* s) {
    if (!s) return -1;
    if (s[0] == 'R' && s[1] >= '0' && s[1] <= '7' && s[2] == '\0') {
        return s[1] - '0';
    }
    return -1;
}

int alloc_temp_reg(ISelContext* isel, ValueName val, int size) {
    if (!isel) return ACC_REG;
    /* Prefer R0-R5 for scratch temps, but allow a fallback into R6/R7 when
     * lower registers are all live. This avoids clobbering an actually-live
     * allocated value by collapsing back to the hardcoded R0/R1 fallback. */
    const int temp_reg_pref_max = 5;
    const int temp_reg_hard_max = C51_ALLOCATABLE_REG_MAX;

    /* 检查该寄存器是否被 linscan 持久分配的活跃区间占用。
     * 临时值绝不能覆盖跨指令/跨块仍活跃的值 (如循环中的 phi 源/结果)。 */
    int cur_idx = isel->global_instr_idx > 0 ? isel->global_instr_idx - 1 : 0;
    C51GenContext* ctx = isel->ctx;

    for (int pass = 0; pass < 2; pass++) {
        int reg_min = C51_ALLOCATABLE_REG_MIN;
        int reg_max = (pass == 0) ? temp_reg_pref_max : temp_reg_hard_max;
        if (pass == 1) reg_min = temp_reg_pref_max + 1;
        for (int r = reg_min; r <= reg_max; r++) {
            if (r + size - 1 > reg_max) continue;
            bool ok = true;
            for (int j = 0; j < size; j++) {
                if (isel->reg_busy[r + j]) { ok = false; break; }
            }
            if (!ok) continue;
            /* 避开 linscan 活跃区间 */
            if (ctx && ctx->linscan_iv_count > 0) {
                for (int k = 0; k < ctx->linscan_iv_count; k++) {
                    int iv_reg = ctx->linscan_iv_reg[k];
                    if (iv_reg < 0 || iv_reg == ACC_REG || iv_reg == SPILL_REG) continue;
                    if (iv_reg + ctx->linscan_iv_size[k] - 1 < r) continue;
                    if (iv_reg > r + size - 1) continue;
                    if (cur_idx >= ctx->linscan_iv_start[k] && cur_idx <= ctx->linscan_iv_end[k]) {
                        ok = false;
                        break;
                    }
                }
                if (!ok) continue;
            }
            for (int j = 0; j < size; j++) {
                isel->reg_busy[r + j] = true;
                isel->reg_val[r + j] = val;
            }
            if (isel->temp_alloc_count < 32) {
                isel->temp_alloc_regs[isel->temp_alloc_count] = r;
                isel->temp_alloc_sizes[isel->temp_alloc_count] = size;
                isel->temp_alloc_count++;
            }
            return r;
        }
    }
    return ACC_REG;
}

void free_temp_reg(ISelContext* isel, int reg, int size) {
    if (!isel || reg < 0) return;
    for (int j = 0; j < size; j++) {
        if (reg + j >= 0 && reg + j < 8) {
            isel->reg_busy[reg + j] = false;
            isel->reg_val[reg + j] = -1;
        }
    }
}

/* 直接用立即数写 IDATA/DATA spill（不需要通过 A 和 Rn 中转）
 * 用于 emit_set_bool_result 的优化路径：避免多余的 MOV A,#imm + MOV Rn,A + MOV A,Rn + MOV spill,A
 */
static void emit_store_spill_imm(ISelContext* isel, ValueName val, int size,
                                  const char* lo_imm, const char* hi_imm, Instr* ins) {
    if (!isel || !isel->ctx || val < 0 || !isel_value_is_spilled(isel, val)) return;
    char* key = int_to_key(val);
    /* Check value_to_spill first (regalloc writes spill slots there),
     * then fall back to value_to_addr (used for named variables). */
    const char* var_name = NULL;
    if (isel->ctx->value_to_spill)
        var_name = (const char*)dict_get(isel->ctx->value_to_spill, key);
    if (!var_name && isel->ctx->value_to_addr)
        var_name = (const char*)dict_get(isel->ctx->value_to_addr, key);
    free(key);
    if (!var_name) return;

    SectionKind sym_sec = get_symbol_section_kind(isel, var_name);
    if (sym_sec == SEC_IDATA) {
        /* MOV direct, #imm: 合法 8051 指令，直接写 IDATA，不需要 A */
        char* ssa = instr_to_ssa_str(ins);
        isel_emit(isel, "MOV", var_name, lo_imm, ssa);
        if (size == 2) {
            char off1[256];
            snprintf(off1, sizeof(off1), "(%s + 1)", var_name);
            isel_emit(isel, "MOV", off1, hi_imm, NULL);
        }
        free(ssa);
    } else if (sym_sec == SEC_DATA) {
        /* DATA section: 直接 MOV direct, #imm */
        char* ssa = instr_to_ssa_str(ins);
        isel_emit(isel, "MOV", var_name, lo_imm, ssa);
        if (size == 2) {
            char off1[256];
            snprintf(off1, sizeof(off1), "(%s + 1)", var_name);
            isel_emit(isel, "MOV", off1, hi_imm, NULL);
        }
        free(ssa);
    } else {
        /* XDATA 或其他：退回到用立即数通过 A 写，比 Rn 中转少一条 */
        /* 先设 A = lo_imm，再走通常路径；这里直接用 isel_store_spill_from_reg 的逻辑 */
        /* 简单起见：这里不处理 XDATA，让调用方 fallback 到老路径 */
    }
}

void emit_set_bool_result(ISelContext* isel, Instr* ins, int dst_reg, int size, bool one) {
    const char* imm_val = one ? "#1" : "#0";
    ValueName dest_val = ins ? ins->dest : -1;

    /* 溢出目标: 直接写符号字节 (DATA/IDATA/XDATA)，不经过任何 R0-R7 临时寄存器，
     * 避免破坏同时活跃的其他值。 */
    if (dest_val >= 0 && isel_value_is_spilled(isel, dest_val)) {
        const char* var_name2 = NULL;
        if (isel && isel->ctx && isel->ctx->value_to_spill) {
            char* key2 = int_to_key(dest_val);
            var_name2 = (const char*)dict_get(isel->ctx->value_to_spill, key2);
            free(key2);
        }
        if (!var_name2) var_name2 = lookup_value_addr_symbol(isel, dest_val);
        if (var_name2) {
            int n = size < 1 ? 1 : size;
            for (int bi = 0; bi < n; bi++) {
                int bval = (bi == 0 && one) ? 1 : 0;
                emit_store_symbol_imm_byte(isel, var_name2, bi, bval,
                                           (bi == 0) ? ins : NULL);
            }
            return;
        }
    }

    int phys_reg = dst_reg;
    if (phys_reg < 0 && ins) {
        phys_reg = alloc_temp_reg(isel, ins->dest, size);
    }
    if (phys_reg < 0) {
        phys_reg = 0;
    }

    const char* dst_lo = isel_reg_name(phys_reg + (size == 2 ? 1 : 0));
    const char* dst_hi = isel_reg_name(phys_reg);

    /* 直接用立即数写寄存器，不通过 A（省去 MOV A,#imm + MOV Rn,A = 1条） */
    emit_mov(isel, dst_lo, imm_val, ins);
    if (size == 2) {
        emit_mov(isel, dst_hi, "#0", ins);
    }

    /* 非 IDATA/DATA spill（XDATA 等）：退回到通过 A 中转的老路 */
    if (dest_val >= 0 && isel_value_is_spilled(isel, dest_val)) {
        isel_emit(isel, "MOV", "A", imm_val, NULL);
        emit_store_spilled_result(isel, dest_val, phys_reg, size, ins);
    }
}

void emit_store_spilled_result(ISelContext* isel, ValueName val, int reg, int size, Instr* ins) {
    if (reg < 0 || size < 1 || !ins || val < 0) return;
    isel_store_spill_from_reg(isel, val, reg, size, ins);
}

void emit_copy_value(ISelContext* isel, Instr* ins, ValueName src, int dst_reg, int size) {
    const char* src_lo = isel_get_lo_reg(isel, src);
    const char* dst_lo = isel_reg_name(dst_reg + (size == 2 ? 1 : 0));
    if (size == 2) {
        int src_size = get_value_size(isel, src);
        const char* src_hi = (src_size == 1) ? "#0" : isel_get_hi_reg(isel, src);
        if (src_size == 1) {
            Ctype* type = get_value_type(isel, src);
            if (type && !get_attr(type->attr).ctype_unsigned && type->type != CTYPE_BOOL) {
                /* Sign extension */
                const char* dst_hi = isel_reg_name(dst_reg);
                emit_mov(isel, "A", src_lo, ins);
                isel_emit(isel, "RLC", "A", NULL, NULL);
                isel_emit(isel, "SUBB", "A", "ACC", NULL);
                emit_mov(isel, dst_hi, "A", NULL);
                emit_mov(isel, dst_lo, src_lo, NULL);
                return;
            }
        }
        
        const char* dst_hi = isel_reg_name(dst_reg);
        int src_hi_tmp = -1;
        const char* src_hi_safe = src_hi;

        if (src_hi && dst_lo && strcmp(dst_lo, src_hi) == 0 && strcmp(dst_hi, src_hi) != 0) {
            src_hi_tmp = alloc_temp_reg(isel, -1, 1);
            if (src_hi_tmp >= 0) {
                src_hi_safe = isel_reg_name(src_hi_tmp);
                emit_mov(isel, src_hi_safe, src_hi, NULL);
            }
        }

        emit_mov(isel, dst_lo, src_lo, ins);
        emit_mov(isel, dst_hi, src_hi_safe, ins);

        if (src_hi_tmp >= 0) {
            free_temp_reg(isel, src_hi_tmp, 1);
        }
        return;
    }

    emit_mov(isel, dst_lo, src_lo, ins);
}

void emit_add16_regs(ISelContext* isel,
                     const char* dst_hi, const char* dst_lo,
                     const char* src_hi, const char* src_lo,
                     Instr* ins) {
    emit_mov(isel, "A", dst_lo, ins);
    isel_emit(isel, "ADD", "A", src_lo, NULL);
    emit_mov(isel, dst_lo, "A", NULL);
    emit_mov(isel, "A", dst_hi, NULL);
    isel_emit(isel, "ADDC", "A", src_hi, NULL);
    emit_mov(isel, dst_hi, "A", NULL);
}

void emit_sub16_regs(ISelContext* isel,
                     const char* dst_hi, const char* dst_lo,
                     const char* src_hi, const char* src_lo,
                     Instr* ins) {
    isel_emit(isel, "CLR", "C", NULL, NULL);
    emit_mov(isel, "A", dst_lo, ins);
    isel_emit(isel, "SUBB", "A", src_lo, NULL);
    emit_mov(isel, dst_lo, "A", NULL);
    emit_mov(isel, "A", dst_hi, NULL);
    isel_emit(isel, "SUBB", "A", src_hi, NULL);
    emit_mov(isel, dst_hi, "A", NULL);
}

bool is_memory_operand_local(const char* op) {
    if (!op) return false;
    if (strcmp(op, "A") == 0) return false;
    if (op[0] == 'R' && op[1] >= '0' && op[1] <= '7' && op[2] == '\0') return false;
    if (op[0] == '#') return false;
    return true;
}

SectionKind get_symbol_section_kind(ISelContext* isel, const char* var_name) {
    if (!isel || !isel->ctx || !isel->ctx->obj || !var_name) return SEC_DATA;
    for (Iter it = list_iter(isel->ctx->obj->symbols); !iter_end(it);) {
        Symbol *sym = iter_next(&it);
        if (sym && sym->name && strcmp(sym->name, var_name) == 0) {
            Section *s = obj_get_section(isel->ctx->obj, sym->section);
            if (s) return s->kind;
            break;
        }
    }
    return SEC_DATA;
}

const char* lookup_value_addr_symbol(ISelContext* isel, ValueName val) {
    if (!isel || !isel->ctx || val <= 0) return NULL;
    char* key = int_to_key(val);
    /* Check value_to_spill first (regalloc writes spill slots there),
     * then fall back to value_to_addr (used for named variables). */
    const char* sym = NULL;
    if (isel->ctx->value_to_spill)
        sym = (const char*)dict_get(isel->ctx->value_to_spill, key);
    if (!sym && isel->ctx->value_to_addr)
        sym = (const char*)dict_get(isel->ctx->value_to_addr, key);
    free(key);
    return sym;
}

static void format_symbol_byte_ref(char* out, size_t out_size, const char* sym, int offset) {
    if (!out || out_size == 0 || !sym) return;
    if (offset <= 0) snprintf(out, out_size, "%s", sym);
    else snprintf(out, out_size, "(%s + %d)", sym, offset);
}

void emit_load_symbol_byte(ISelContext* isel, const char* sym, int offset, const char* dst, Instr* ins) {
    if (!isel || !sym || !dst) return;

    SectionKind sym_sec = get_symbol_section_kind(isel, sym);
    char ref[256];
    char* ssa = instr_to_ssa_str(ins);
    format_symbol_byte_ref(ref, sizeof(ref), sym, offset);

    if (cc_getenv("REGDEBUG") && strstr(sym, "spill"))
        fprintf(stderr, "[emit_load_sym] sym=%s off=%d dst=%s sec=%d ref=%s\n",
                sym, offset, dst, (int)sym_sec, ref);

    if (sym_sec == SEC_XDATA) {
        char dptr_val[256];
        snprintf(dptr_val, sizeof(dptr_val), "#%s", ref);
        isel_emit(isel, "MOV", "DPTR", dptr_val, NULL);
        isel_emit(isel, "MOVX", "A", "@DPTR", ssa);
        if (strcmp(dst, "A") != 0) {
            isel_emit(isel, "MOV", dst, "A", NULL);
        }
        free(ssa);
        return;
    }

    if (sym_sec == SEC_IDATA) {
        if (strcmp(dst, "A") == 0) {
            isel_emit(isel, "MOV", "A", ref, ssa);
        } else {
            free(ssa);
            ssa = NULL;
            emit_mov(isel, dst, ref, ins);
        }
        free(ssa);
        return;
    }

    if (sym_sec == SEC_CODE) {
        char dptr_val[256];
        snprintf(dptr_val, sizeof(dptr_val), "#%s", ref);
        isel_emit(isel, "MOV", "DPTR", dptr_val, NULL);
        isel_emit(isel, "CLR", "A", NULL, NULL);
        isel_emit(isel, "MOVC", "A", "@A+DPTR", ssa);
        if (strcmp(dst, "A") != 0) {
            isel_emit(isel, "MOV", dst, "A", NULL);
        }
        free(ssa);
        return;
    }

    if (strcmp(dst, "A") == 0) {
        isel_emit(isel, "MOV", "A", ref, ssa);
        free(ssa);
        return;
    }

    emit_mov(isel, dst, ref, ins);
    free(ssa);
}

void emit_store_symbol_byte(ISelContext* isel, const char* sym, int offset, const char* src, Instr* ins) {
    if (!isel || !sym || !src) return;

    SectionKind sym_sec = get_symbol_section_kind(isel, sym);
    char ref[256];
    format_symbol_byte_ref(ref, sizeof(ref), sym, offset);

    if (sym_sec == SEC_XDATA) {
        char dptr_val[256];
        snprintf(dptr_val, sizeof(dptr_val), "#%s", ref);
        isel_emit(isel, "MOV", "DPTR", dptr_val, NULL);
        if (strcmp(src, "A") != 0) emit_mov(isel, "A", src, ins);
        else {
            char* ssa = instr_to_ssa_str(ins);
            free(ssa);
        }
        isel_emit(isel, "MOVX", "@DPTR", "A", NULL);
        return;
    }

    if (sym_sec == SEC_IDATA) {
        if (strcmp(src, "A") == 0) {
            char* ssa = instr_to_ssa_str(ins);
            isel_emit(isel, "MOV", ref, "A", ssa);
            free(ssa);
        } else {
            emit_mov(isel, ref, src, ins);
        }
        return;
    }

    if (strcmp(src, "A") == 0) {
        char* ssa = instr_to_ssa_str(ins);
        isel_emit(isel, "MOV", ref, "A", ssa);
        free(ssa);
        return;
    }

    emit_mov(isel, ref, src, ins);
}

void emit_store_symbol_imm_byte(ISelContext* isel, const char* sym, int offset, int value, Instr* ins) {
    char imm[32];
    snprintf(imm, sizeof(imm), "#%d", value & 0xFF);
    emit_store_symbol_byte(isel, sym, offset, imm, ins);
}

/* 分配一个代码生成期临时 IDATA 符号 (用于并行 phi 拷贝快照) */
const char* isel_alloc_phi_temp_symbol(ISelContext* isel, int size) {
    if (!isel || !isel->ctx || !isel->ctx->obj || size <= 0) return NULL;
    C51GenContext* g = isel->ctx;
    char name[64];
    snprintf(name, sizeof(name), "__phi_%d", g->next_spill_id++);
    SectionKind use_kind = SEC_IDATA;
    const char* sec_name = "?ID?";
    if (c51_iram_used(g) + size > 80) {
        use_kind = SEC_XDATA;
        sec_name = "?XD?";
    }
    int sec_idx = obj_find_or_add_section(g->obj, sec_name, use_kind, 1);
    Section* sec = obj_get_section(g->obj, sec_idx);
    if (!sec) return NULL;
    int off = sec->size;
    section_append_zeros(sec, size);
    obj_add_symbol(g->obj, name, SYM_DATA, sec_idx, off, size, SYM_FLAG_LOCAL);
    return strdup(name);
}

int isel_reload_spill(ISelContext* isel, ValueName val, int size, Instr* ins) {
    if (!isel || !isel->ctx) return -2;
    char* key = int_to_key(val);
    char* var_name = NULL;
    /* Prefer value_to_spill to get the spill slot symbol (avoids using a
     * sbit/ADDR name that may share the same value_to_addr entry). */
    if (isel->ctx->value_to_spill) {
        var_name = (char*)dict_get(isel->ctx->value_to_spill, key);
    }
    if (!var_name && isel->ctx->value_to_addr) {
        var_name = (char*)dict_get(isel->ctx->value_to_addr, key);
    }
    free(key);

    if (!var_name) return -2;

    if (isel->acc_busy && isel->acc_val == val) {
        return -2;
    }

    if (isel->ctx && isel->ctx->value_to_reg) {
        char* k = int_to_key(val);
        int* existing = (int*)dict_get(isel->ctx->value_to_reg, k);
        free(k);
        if (existing && *existing != SPILL_REG) {
            int reg = *existing;
            if (reg == ACC_REG) return reg;
            if (reg >= 0 && reg < 8 && isel->reg_val[reg] == val) return reg;
        }
    }

    int reg = alloc_temp_reg(isel, val, size);

    const char* ssa = ins ? instr_to_ssa_str(ins) : NULL;

    if (reg >= 0) {
        int out_size = size;
        for (int i = 0; i < out_size; i++) {
            int r;
            if (size == 2) r = (i == 0) ? reg + 1 : reg;
            else if (size >= 3) r = reg + i;
            else r = reg;
            if (r < 0 || r >= 8) r = reg;
            emit_load_symbol_byte(isel, var_name, i, isel_reg_name(r),
                                  (i == 0) ? ins : NULL);
        }
        if (ssa) free((void*)ssa);
        return reg;
    } else {
        if (isel->acc_busy && isel->acc_val == val) {
            if (ssa) free((void*)ssa);
            return -2;
        }
        if (ssa) free((void*)ssa);
        return -2;
    }
}

bool isel_value_is_spilled(ISelContext* isel, ValueName val) {
    if (!isel || !isel->ctx || !isel->ctx->value_to_reg) return false;
    char* key = int_to_key(val);
    int* reg_ptr = (int*)dict_get(isel->ctx->value_to_reg, key);
    free(key);
    return reg_ptr && *reg_ptr == SPILL_REG;
}

void isel_store_spill_from_reg(ISelContext* isel, ValueName val, int reg, int size, Instr* ins) {
    if (!isel || !isel->ctx || reg < 0 || !isel_value_is_spilled(isel, val)) return;

    char* key = int_to_key(val);
    const char* var_name = NULL;
    if (isel->ctx->value_to_spill) {
        var_name = (const char*)dict_get(isel->ctx->value_to_spill, key);
    }
    if (!var_name && isel->ctx->value_to_addr) {
        var_name = (const char*)dict_get(isel->ctx->value_to_addr, key);
    }
    free(key);
    if (!var_name) return;

    (void)ins;
    SectionKind sym_sec = get_symbol_section_kind(isel, var_name);
    for (int i = 0; i < size; i++) {
        int r;
        if (size == 2) r = (i == 0) ? reg + 1 : reg;
        else if (size >= 3) r = reg + i;
        else r = reg;
        if (r < 0 || r >= 8) r = reg;
        const char* src = isel_reg_name(r);
        char ref[256];
        if (i == 0) snprintf(ref, sizeof(ref), "%s", var_name);
        else snprintf(ref, sizeof(ref), "(%s + %d)", var_name, i);
        if (sym_sec == SEC_XDATA) {
            char dptr_val[256];
            snprintf(dptr_val, sizeof(dptr_val), "#%s", ref);
            isel_emit(isel, "MOV", "DPTR", dptr_val, NULL);
            emit_mov(isel, "A", src, NULL);
            isel_emit(isel, "MOVX", "@DPTR", "A", NULL);
        } else if (sym_sec == SEC_IDATA) {
            emit_mov(isel, "A", src, NULL);
            isel_emit(isel, "MOV", ref, "A", NULL);
        } else {
            emit_mov(isel, ref, src, NULL);
        }
    }
}

#define SAVED_B_SRC (-7)

void emit_parallel_reg_moves(ISelContext* isel, RegMove* moves, int n, Instr* ins) {
    if (!isel || !moves || n <= 0) return;

    bool done[64] = {0};
    bool deferred[64] = {0};
    int remaining = n;

    while (remaining > 0) {
        bool progressed = false;

        for (int i = 0; i < n; i++) {
            if (done[i]) continue;

            /* 立即数/操作数字符串源不读寄存器, 推迟到所有寄存器搬运之后执行,
             * 避免提前覆盖仍被其他参数搬运读取的源寄存器 (memcmp 3 参数等)。 */
            if (moves[i].src == IMM_REG || moves[i].src == OPND_REG || moves[i].src == XSYM_REG) {
                deferred[i] = true;
                done[i] = true;
                remaining--;
                progressed = true;
                continue;
            }

            if (moves[i].dst == moves[i].src) {
                done[i] = true;
                remaining--;
                progressed = true;
                continue;
            }

            bool dst_used_as_src = false;
            for (int j = 0; j < n; j++) {
                if (j == i || done[j]) continue;
                if (moves[j].src == moves[i].dst) {
                    dst_used_as_src = true;
                    break;
                }
            }

            if (!dst_used_as_src) {
                const char* dst = isel_reg_name(moves[i].dst);
                const char* src = (moves[i].src == ACC_REG) ? "A" :
                                  (moves[i].src == SAVED_B_SRC) ? "B" : isel_reg_name(moves[i].src);
                emit_mov(isel, dst, src, ins);
                done[i] = true;
                remaining--;
                progressed = true;
            }
        }

        if (progressed) continue;

        int cyc = -1;
        for (int i = 0; i < n; i++) {
            if (!done[i] && (moves[i].src >= 0 || moves[i].src == ACC_REG)) {
                cyc = i;
                break;
            }
        }
        if (cyc < 0) break;

        int saved_src = moves[cyc].src;
        if (saved_src == ACC_REG)
            emit_mov(isel, "B", "A", ins);
        else
            emit_mov(isel, "B", isel_reg_name(saved_src), ins);

        for (int j = 0; j < n; j++) {
            if (!done[j] && moves[j].src == saved_src) {
                moves[j].src = SAVED_B_SRC;
            }
        }
    }

    for (int i = 0; i < n; i++) {
        if (!deferred[i]) continue;
        const char* dst = isel_reg_name(moves[i].dst);
        if (moves[i].src == IMM_REG) {
            char imm[32];
            snprintf(imm, sizeof(imm), "#%d", moves[i].imm & 0xFF);
            emit_mov(isel, dst, imm, ins);
        } else if (moves[i].src == XSYM_REG) {
            emit_load_symbol_byte(isel, moves[i].opnd, moves[i].imm, dst, ins);
        } else {
            emit_mov(isel, dst, moves[i].opnd, ins);
        }
    }
}

int get_value_size(ISelContext* isel, ValueName val) {
    if (!isel || !isel->ctx || !isel->ctx->value_type) return 1;
    char* key = int_to_key(val);
    Ctype* type = (Ctype*)dict_get(isel->ctx->value_type, key);
    free(key);
    if (type) return c51_abi_type_size(type);
    return 1;
}

/* XDATA 溢出槽字节: MOVX 读入 A 后存入轮转 IDATA scratch (12..15), 返回操作数。
 * 每指令复位轮转计数, 避免同指令内多个操作数相互覆盖。 */
const char* c51_xdata_byte_operand(ISelContext* isel, const char* sym, int byte_idx) {
    if (!isel || !sym) return "#0";
    c51_long_ensure_scratch(isel);
    static char refs[8][64];
    static int ref_idx = 0;
    int slot = 12 + (isel->xdata_scratch_next++ & 3);
    char* ref = refs[ref_idx++ & 7];
    c51_long_scratch_ref(slot, ref, 64);
    /* 保护 A: 调用方可能已把另一个操作数装入 A 并等待后续使用 */
    isel_emit(isel, "PUSH", "ACC", NULL, NULL);
    emit_load_symbol_byte(isel, sym, byte_idx, "A", NULL);
    isel_emit(isel, "MOV", ref, "A", NULL);
    isel_emit(isel, "POP", "ACC", NULL, NULL);
    return ref;
}

/* 解析值的一个字节为 8051 操作数 (寄存器/直接内存/立即数), 不发射代码。
 * 寄存器布局: size2 -> high=base, low=base+1; size>=3 -> base+byte_idx;
 * 内存(spill/变量)布局: offset byte_idx (offset0=low, offset1=high, offset2=tag)。 */
void resolve_value_byte_operand(ISelContext* isel, ValueName v, int byte_idx,
                                char* out, size_t n) {
    if (!out || n == 0) return;
    out[0] = 0;
    int64_t imm = 0;
    if (try_get_value_const(isel, v, &imm)) {
        snprintf(out, n, "#%d", (int)((imm >> (byte_idx * 8)) & 0xFF));
        return;
    }
    int size = get_value_size(isel, v);
    if (size <= 1 && byte_idx >= 1) {
        snprintf(out, n, "#0");
        return;
    }
    int reg = isel_get_value_reg(isel, v);
    if (reg >= 0 && reg < 8) {
        int r = reg;
        if (size == 2 && byte_idx == 0) r = reg + 1;
        else if (size >= 3 && byte_idx >= 1) r = reg + byte_idx;
        if (r < 0 || r >= 8) r = reg;
        snprintf(out, n, "R%d", r);
        return;
    }
    if (reg == ACC_REG) { snprintf(out, n, "A"); return; }
    const char* sym = NULL;
    if (isel && isel->ctx && isel->ctx->value_to_spill) {
        char* k = int_to_key(v);
        sym = (const char*)dict_get(isel->ctx->value_to_spill, k);
        free(k);
    }
    if (!sym) sym = lookup_value_addr_symbol(isel, v);
    if (sym) {
        if (isel && get_symbol_section_kind(isel, sym) == SEC_XDATA) {
            /* XDATA 溢出槽不能直接寻址: 用 MOVX 读入 IDATA scratch 再作为操作数 */
            snprintf(out, n, "%s", c51_xdata_byte_operand(isel, sym, byte_idx));
            return;
        }
        if (byte_idx == 0) snprintf(out, n, "%s", sym);
        else snprintf(out, n, "(%s + %d)", sym, byte_idx);
        return;
    }
    snprintf(out, n, "#0");
}

const char* isel_get_extended_lo_reg(ISelContext* isel, ValueName val, int width) {
    /* Fast-path for compile-time constants: extract low byte directly */
    {
        int64_t imm_val = 0;
        if (try_get_value_const(isel, val, &imm_val)) {
            static char imm_bufs[4][20];
            static int  imm_buf_idx = 0;
            char* buf = imm_bufs[imm_buf_idx & 3];
            imm_buf_idx++;
            snprintf(buf, 20, "#%d", (int)(imm_val & 0xFF));
            return buf;
        }
    }
    int actual_size = get_value_size(isel, val);
    if (width <= 1 || actual_size <= 1) return isel_get_lo_reg(isel, val);

    int base_reg = isel_get_value_reg(isel, val);
    if (base_reg == ACC_REG) return "A";
    if (base_reg == SPILL_REG) {
        int reg = isel_reload_spill(isel, val, width, NULL);
        if (reg >= 0) return isel_reg_name(reg + 1);
        {
            const char* sym = lookup_value_addr_symbol(isel, val);
            if (sym) {
                if (get_symbol_section_kind(isel, sym) == SEC_XDATA)
                    return c51_xdata_byte_operand(isel, sym, 0);
                return sym;
            }
        }
        return "A";
    }
    if (base_reg < 0) return "R7";
    /* 3 字节对象 (generic/function pointer) 布局: base=low, base+1=high, base+2=tag */
    if (actual_size >= 3) return isel_reg_name(base_reg);
    return isel_reg_name(base_reg + 1);
}

const char* isel_get_extended_hi_reg(ISelContext* isel, ValueName val, int width) {
    /* Fast-path for compile-time constants: extract high byte directly */
    {
        int64_t imm_val = 0;
        if (try_get_value_const(isel, val, &imm_val)) {
            static char imm_bufs[4][20];
            static int  imm_buf_idx = 0;
            char* buf = imm_bufs[imm_buf_idx & 3];
            imm_buf_idx++;
            snprintf(buf, 20, "#%d", (int)((imm_val >> 8) & 0xFF));
            return buf;
        }
    }
    int actual_size = get_value_size(isel, val);
    if (width <= 1) return isel_get_hi_reg(isel, val);

    if (actual_size <= 1) {
        Ctype* type = get_value_type(isel, val);
        if (type) {
            CtypeAttr attr = get_attr(type->attr);
            if (attr.ctype_unsigned || type->type == CTYPE_BOOL) return "#0";
        }
        return "#0";
    }

    int base_reg = isel_get_value_reg(isel, val);
    if (base_reg == ACC_REG) return "A";
    if (base_reg == SPILL_REG) {
        int reg = isel_reload_spill(isel, val, width, NULL);
        if (reg >= 0) return isel_reg_name(reg);
        {
            const char* sym = lookup_value_addr_symbol(isel, val);
            if (sym) {
                if (get_symbol_section_kind(isel, sym) == SEC_XDATA)
                    return c51_xdata_byte_operand(isel, sym, 1);
                static char hi_bufs2[4][128];
                static int hi_buf_idx2 = 0;
                char* buf = hi_bufs2[hi_buf_idx2++ & 3];
                snprintf(buf, 128, "(%s + 1)", sym);
                return buf;
            }
        }
        return "A";
    }
    if (base_reg < 0) return "R6";
    if (actual_size >= 3) return isel_reg_name(base_reg + 1);
    return isel_reg_name(base_reg);
}

Ctype* get_value_type(ISelContext* isel, ValueName val) {
    if (!isel || !isel->ctx || !isel->ctx->value_type) return NULL;
    char* key = int_to_key(val);
    Ctype* type = (Ctype*)dict_get(isel->ctx->value_type, key);
    free(key);
    return type;
}

int get_mem_space(Ctype* mem_type) {
    if (!mem_type) return 0;
    return (mem_type->attr >> 7) & 0x7;
}

bool is_sbit_type(Ctype* mem_type) {
    if (!mem_type) return false;
    CtypeAttr a = get_attr(mem_type->attr);
    if (!a.ctype_register) return false;
    /* 新 parser 表示: sfr: bit_offset>=0 && bit_size==-1;
     * sbit: bit_offset>=0 && bit_size>=0; 普通 bit: bit_offset<0 */
    return mem_type->bit_offset >= 0 && mem_type->bit_size >= 0;
}

const char* get_sbit_var_name(ISelContext* isel, Instr* ins) {
    if (!isel || !ins) return NULL;
    ValueName ptr = -1;
    if (ins->args && ins->args->len > 0) {
        ptr = *(ValueName*)list_get(ins->args, 0);
    }

    const char* var_name = NULL;
    if (isel->ctx && isel->ctx->value_to_addr && ptr > 0) {
        char* key = int_to_key(ptr);
        var_name = (const char*)dict_get(isel->ctx->value_to_addr, key);
        free(key);
    }

    if (!var_name && ins->labels && ins->labels->len > 0) {
        const char* label = list_get(ins->labels, 0);
        if (label && label[0] == '@') var_name = label + 1;
        else var_name = label;
    }

    return var_name;
}

const char* resolve_addr_symbol_in_block(Instr** instrs, int n, ValueName ptr) {
    if (!instrs || n <= 0 || ptr <= 0) return NULL;
    for (int i = 0; i < n; i++) {
        Instr* ins = instrs[i];
        if (!ins || ins->op != IROP_ADDR || ins->dest != ptr) continue;
        if (ins->labels && ins->labels->len > 0) {
            const char* label = list_get(ins->labels, 0);
            if (label && label[0] == '@') return label + 1;
            return label;
        }
    }
    return NULL;
}

bool instr_uses_value(Instr* ins, ValueName v) {
    if (!ins || !ins->args) return false;
    for (int i = 0; i < ins->args->len; i++) {
        ValueName* p = list_get(ins->args, i);
        if (p && *p == v) return true;
    }
    return false;
}

/* 值 v 除 except 指令外是否还有其它使用 (同块或跨块)。
 * compare→branch/select 融合会跳过 dest 的物化, 只有当 dest 仅被该消费者使用时
 * 才安全 (37_ternary: 比较结果既喂 br 又被另一块的 select 读取)。 */
bool value_used_besides(ISelContext* isel, ValueName v, Instr* except) {
    if (!isel || !isel->ctx || !isel->ctx->current_func || v < 0) return false;
    Func* f = isel->ctx->current_func;
    for (Iter bit = list_iter(f->blocks); !iter_end(bit);) {
        Block* b = iter_next(&bit);
        if (!b) continue;
        List* ls[2];
        ls[0] = b->instrs;
        ls[1] = b->phis;
        for (int li = 0; li < 2; li++) {
            if (!ls[li]) continue;
            for (Iter iit = list_iter(ls[li]); !iter_end(iit);) {
                Instr* u = iter_next(&iit);
                if (!u || u == except || !u->args) continue;
                if (instr_uses_value(u, v)) return true;
            }
        }
    }
    return false;
}

int count_value_uses(Instr** instrs, int n, ValueName v) {
    int count = 0;
    for (int i = 0; i < n; i++) {
        if (!instrs[i]) continue;
        if (instr_uses_value(instrs[i], v)) count++;
    }
    return count;
}

bool find_const_in_block(Instr** instrs, int n, ValueName v, int64_t* out_val) {
    bool found = false;
    int64_t val = 0;
    for (int i = 0; i < n; i++) {
        Instr* ins = instrs[i];
        if (!ins || ins->op != IROP_CONST) continue;
        if (ins->dest == v) {
            if (found) return false;
            found = true;
            val = ins->imm.ival;
        }
    }
    if (found && out_val) *out_val = val;
    return found;
}

bool ne_is_compare_zero(Instr** instrs, int n, Instr* ne, ValueName* out_other) {
    if (!ne) return false;
    int64_t imm = 0;
    if (is_imm_operand(ne, &imm)) {
        if (imm == 0) {
            if (out_other) *out_other = get_src1_value(ne);
            return true;
        }
        return false;
    }

    ValueName a = get_src1_value(ne);
    ValueName b = get_src2_value(ne);
    int64_t v = 0;
    if (find_const_in_block(instrs, n, b, &v) && v == 0) {
        if (out_other) *out_other = a;
        return true;
    }
    if (find_const_in_block(instrs, n, a, &v) && v == 0) {
        if (out_other) *out_other = b;
        return true;
    }
    return false;
}

Instr* find_def_instr_in_func(Func* f, ValueName v) {
    if (!f || v <= 0) return NULL;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block* b = iter_next(&it);
        if (!b) continue;
        for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
            Instr* ins = iter_next(&jt);
            if (ins && ins->dest == v) return ins;
        }
        for (Iter jt = list_iter(b->phis); !iter_end(jt);) {
            Instr* ins = iter_next(&jt);
            if (ins && ins->dest == v) return ins;
        }
    }
    return NULL;
}

bool try_get_value_const(ISelContext* isel, ValueName val, int64_t* out_val) {
    if (!isel || !isel->ctx || !isel->ctx->current_func || val <= 0) return false;

    Func* func = isel->ctx->current_func;
    int depth = 0;
    ValueName current = val;

    while (current > 0 && depth++ < 8) {
        Instr* def = find_def_instr_in_func(func, current);
        if (!def) return false;

        if (def->op == IROP_CONST) {
            if (out_val) *out_val = def->imm.ival;
            return true;
        }

        if (!def->args || def->args->len < 1) return false;

        ValueName src = get_src1_value(def);
        int64_t src_val = 0;
        int src_bits = get_value_size(isel, src) * 8;
        if (src_bits <= 0) src_bits = 8;

        switch (def->op) {
        case IROP_TRUNC:
            if (!try_get_value_const(isel, src, &src_val)) return false;
            if (out_val) {
                int dst_bits = get_value_size(isel, def->dest) * 8;
                if (dst_bits <= 0) dst_bits = 8;
                if (dst_bits >= 64) {
                    *out_val = src_val;
                } else {
                    uint64_t mask = (1ULL << dst_bits) - 1ULL;
                    *out_val = (int64_t)((uint64_t)src_val & mask);
                }
            }
            return true;

        case IROP_ZEXT:
            if (!try_get_value_const(isel, src, &src_val)) return false;
            if (out_val) {
                if (src_bits >= 64) {
                    *out_val = src_val;
                } else {
                    uint64_t mask = (1ULL << src_bits) - 1ULL;
                    *out_val = (int64_t)((uint64_t)src_val & mask);
                }
            }
            return true;

        case IROP_SEXT:
            if (!try_get_value_const(isel, src, &src_val)) return false;
            if (out_val) {
                if (src_bits >= 64) {
                    *out_val = src_val;
                } else {
                    uint64_t mask = (1ULL << src_bits) - 1ULL;
                    uint64_t bits = (uint64_t)src_val & mask;
                    uint64_t sign = 1ULL << (src_bits - 1);
                    if (bits & sign) bits |= ~mask;
                    *out_val = (int64_t)bits;
                }
            }
            return true;

        case IROP_BITCAST:
            current = src;
            continue;

        default:
            return false;
        }
    }

    return false;
}

bool is_const_zero_def(Func* f, ValueName v) {
    Instr* def = find_def_instr_in_func(f, v);
    return def && def->op == IROP_CONST && def->imm.ival == 0;
}

bool ne_is_compare_zero_def(Func* f, Instr* ne, ValueName* out_other) {
    if (!ne) return false;
    int64_t imm = 0;
    if (is_imm_operand(ne, &imm)) {
        if (imm == 0) {
            if (out_other) *out_other = get_src1_value(ne);
            return true;
        }
        return false;
    }

    ValueName a = get_src1_value(ne);
    ValueName b = get_src2_value(ne);
    if (is_const_zero_def(f, b)) {
        if (out_other) *out_other = a;
        return true;
    }
    if (is_const_zero_def(f, a)) {
        if (out_other) *out_other = b;
        return true;
    }
    return false;
}

int parse_block_id(const char* label) {
    if (!label) return -1;
    int id = -1;
    if (sscanf(label, "block%d", &id) == 1) return id;
    return -1;
}

void block_label_name(char* out, size_t out_len, int id) {
    snprintf(out, out_len, "L%d", id);
}

int safe_alloc_reg_for_value(ISelContext* isel, ValueName val, int size) {
    int reg = alloc_reg_for_value(isel, val, size);
    /* SPILL_REG (-3) 是有效状态: 不能覆盖为 -2 (ACC), 否则后续 spill 检查失效 */
    if (reg == SPILL_REG) return SPILL_REG;
    if (reg < 0) {
        if (isel->ctx && isel->ctx->value_to_reg) {
            int* reg_num = malloc(sizeof(int));
            *reg_num = -2;
            char* key = int_to_key(val);
            dict_put(isel->ctx->value_to_reg, key, reg_num);
        }
        return -2;
    }
    return reg;
}

void emit_mov(ISelContext* isel, const char* dst, const char* src, Instr* ins) {
    if (!dst || !src || strcmp(dst, src) == 0) return;
    if (isel && isel->ctx && isel->ctx->obj) {
        SectionKind sym_sec = get_symbol_section_kind(isel, src);
        if (sym_sec == SEC_XDATA || sym_sec == SEC_CODE) {
            char* ssa = instr_to_ssa_str(ins);
            if (sym_sec == SEC_XDATA) {
                char dptr_val[256];
                snprintf(dptr_val, sizeof(dptr_val), "#%s", src);
                isel_emit(isel, "MOV", "DPTR", dptr_val, NULL);
                isel_emit(isel, "MOVX", "A", "@DPTR", NULL);
                isel_emit(isel, "MOV", dst, "A", ssa);
            } else {
                char dptr_val[256];
                snprintf(dptr_val, sizeof(dptr_val), "#%s", src);
                isel_emit(isel, "MOV", "DPTR", dptr_val, NULL);
                isel_emit(isel, "CLR", "A", NULL, NULL);
                isel_emit(isel, "MOVC", "A", "@A+DPTR", NULL);
                isel_emit(isel, "MOV", dst, "A", ssa);
            }
            free(ssa);
            return;
        }
    }

    char* ssa = instr_to_ssa_str(ins);
    isel_emit(isel, "MOV", dst, src, ssa);
    free(ssa);
}

/* OFFSET 指令的常量下标: 支持两种 SSA pass 约定:
 *  1) labels = ["imm", "<idx>"] + args[1]=0 (pass_offset_imm_inline / offset_fold)
 *  2) args[1] 仍指向 CONST 值 (未内联) */
bool offset_imm_const(ISelContext* isel, Instr* def, int64_t* out_val) {
    if (!def || def->op != IROP_OFFSET) return false;
    if (def->labels && def->labels->len >= 2) {
        char* tag = (char*)list_get(def->labels, 0);
        char* val = (char*)list_get(def->labels, 1);
        if (tag && strcmp(tag, "imm") == 0 && val && val[0]) {
            char* end = NULL;
            long v = strtol(val, &end, 10);
            if (end && end != val) {
                if (out_val) *out_val = (int64_t)v;
                return true;
            }
        }
    }
    if (def->args && def->args->len >= 2) {
        ValueName idx = *(ValueName*)list_get(def->args, 1);
        if (idx > 0 && try_get_value_const(isel, idx, out_val)) return true;
    }
    return false;
}

ValueName get_src1_value(Instr* ins) {
    if (ins && ins->args && ins->args->len > 0) {
        ValueName* p = list_get(ins->args, 0);
        if (p) return *p;
    }
    return -1;
}

ValueName get_src2_value(Instr* ins) {
    if (ins && ins->args && ins->args->len > 1) {
        ValueName* p = list_get(ins->args, 1);
        if (p) return *p;
    }
    return -1;
}

bool is_imm_operand(Instr* ins, int64_t* out_val) {
    if (ins->labels && ins->labels->len > 0) {
        char* tag = (char*)list_get(ins->labels, 0);
        if (tag && strcmp(tag, "imm") == 0) {
            if (out_val) *out_val = ins->imm.ival;
            return true;
        }
    }
    return false;
}
