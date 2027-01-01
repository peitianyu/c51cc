#include "c51_isel_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "c51_isel_regalloc.h"

static void store_spilled_dest_if_needed(ISelContext* isel, ValueName val, int reg, int size, Instr* ins) {
    if (!isel || val <= 0 || reg < 0) return;
    if (isel_value_is_spilled(isel, val)) {
        isel_store_spill_from_reg(isel, val, reg, size, ins);
    }
}

static void store_acc_to_spilled_dest_if_needed(ISelContext* isel, ValueName val, int offset, Instr* ins) {
    const char* spill_sym;
    char ref[256];
    SectionKind sym_sec;

    if (!isel || val <= 0 || !isel_value_is_spilled(isel, val)) return;
    spill_sym = lookup_value_addr_symbol(isel, val);
    if (!spill_sym) return;
    if (offset == 0) {
        snprintf(ref, sizeof(ref), "%s", spill_sym);
    } else {
        snprintf(ref, sizeof(ref), "(%s + %d)", spill_sym, offset);
    }
    sym_sec = get_symbol_section_kind(isel, spill_sym);

    if (sym_sec == SEC_XDATA) {
        char dptr_val[256];
        snprintf(dptr_val, sizeof(dptr_val), "#%s", ref);
        isel_emit(isel, "MOV", "DPTR", dptr_val, NULL);
        isel_emit(isel, "MOVX", "@DPTR", "A", NULL);
        return;
    }

    isel_emit(isel, "MOV", ref, "A", NULL);
}

static int get_raw_assigned_dest_reg(ISelContext* isel, ValueName val) {
    if (!isel || !isel->ctx || !isel->ctx->value_to_reg) return -1;
    char* key = int_to_key(val);
    int* reg_ptr = (int*)dict_get(isel->ctx->value_to_reg, key);
    free(key);
    return reg_ptr ? *reg_ptr : -1;
}

static bool value_is_zero_extended_byte_in_func(Func* func, ValueName value, ValueName* seen, int seen_count) {
    Instr* def;

    if (!func || value <= 0) return false;
    for (int i = 0; i < seen_count; i++) {
        if (seen[i] == value) return true;
    }

    def = find_def_instr_in_func(func, value);
    if (!def) return false;
    if (def->op == IROP_CONST) {
        return (def->imm.ival & ~0xFFLL) == 0;
    }
    if (def->op == IROP_TRUNC) {
        return true;
    }
    if (def->op == IROP_PHI && def->args) {
        ValueName next_seen[16];
        int next_count = seen_count;

        if (next_count >= 16) return false;
        memcpy(next_seen, seen, sizeof(ValueName) * seen_count);
        next_seen[next_count++] = value;

        for (int i = 0; i < def->args->len; i++) {
            ValueName arg = *(ValueName*)list_get(def->args, i);
            if (!value_is_zero_extended_byte_in_func(func, arg, next_seen, next_count)) {
                return false;
            }
        }
        return true;
    }
    return false;
}

void emit_const(ISelContext* isel, Instr* ins, Instr* next) {
    /* 优先使用 value_type 字典中推断的类型大小（可能比 ins->type 更窄） */
    int size = get_value_size(isel, ins->dest);
    if (size <= 0) size = ins->type ? c51_abi_type_size(ins->type) : 1;
    int val = (int)(ins->imm.ival & 0xFFFF);
    uint32_t val32 = (uint32_t)ins->imm.ival;

    if (size == 4) {
        if (isel_value_is_spilled(isel, ins->dest)) {
            const char* dsym = lookup_value_addr_symbol(isel, ins->dest);
            if (dsym) {
                for (int i = 0; i < 4; i++)
                    emit_store_symbol_imm_byte(isel, dsym, i, (int)((val32 >> (8 * i)) & 0xFF),
                                               (i == 0) ? ins : NULL);
            }
            return;
        }
        int dreg = alloc_dest_reg(isel, ins, next, size, true);
        if (dreg == -1) return;
        if (dreg < 0 || dreg + size - 1 > 7) dreg = 0;
        int phys_reg = dreg;
        for (int i = 0; i < 4; i++) {
            char imm_str[16];
            snprintf(imm_str, sizeof(imm_str), "#%d", (int)((val32 >> (8 * i)) & 0xFF));
            emit_mov(isel, isel_reg_name(phys_reg + i), imm_str, (i == 0) ? ins : NULL);
        }
        store_spilled_dest_if_needed(isel, ins->dest, phys_reg, size, ins);
        if (isel) {
            isel->last_const_reg = dreg;
            isel->last_const_val = val;
            isel->last_const_size = size;
        }
        return;
    }

    /* Try to bind to PHI target if the next instruction is a JMP,
     * so that no extra MOV copies are needed at the loop back edge.
     * alloc_dest_reg internally calls alloc_reg_for_value as fallback. */
    int reg = alloc_dest_reg(isel, ins, next, size, true);
    /* reg == -1 means this CONST is rematerializable (no physical register assigned).
     * It will be inlined as an immediate operand wherever it is used. Skip materializing. */
    if (reg == -1) return;
    int phys_reg = reg;
    if (phys_reg < 0) phys_reg = 0;

    if (size == 1) {
        char imm_str[16];
        snprintf(imm_str, sizeof(imm_str), "#%d", val & 0xFF);
        emit_mov(isel, isel_reg_name(phys_reg), imm_str, ins);
    } else if (size == 2) {
        char imm_high[16], imm_low[16];
        snprintf(imm_high, sizeof(imm_high), "#%d", (val >> 8) & 0xFF);
        snprintf(imm_low, sizeof(imm_low), "#%d", val & 0xFF);

        emit_mov(isel, isel_reg_name(phys_reg), imm_high, ins);
        emit_mov(isel, isel_reg_name(phys_reg + 1), imm_low, ins);
    }

    store_spilled_dest_if_needed(isel, ins->dest, phys_reg, size, ins);

    if (isel) {
        isel->last_const_reg = reg;
        isel->last_const_val = val;
        isel->last_const_size = size;
    }
}

static bool c51_add_only_byte_store(ISelContext* isel, Instr* ins, Instr* next) {
    if (!isel || !isel->ctx || !isel->ctx->current_func || !ins || !next) return false;
    if (next->op != IROP_STORE || !next->args || next->args->len < 2) return false;
    if (!next->mem_type || c51_abi_type_size(next->mem_type) != 1) return false;
    ValueName sv = *(ValueName*)list_get(next->args, 1);
    if (sv != ins->dest) return false;
    Func* f = isel->ctx->current_func;
    int uses = 0;
    for (Iter bit = list_iter(f->blocks); !iter_end(bit);) {
        Block* b = iter_next(&bit);
        if (!b) continue;
        for (int pass = 0; pass < 2; pass++) {
            List* lst = (pass == 0) ? b->phis : b->instrs;
            if (!lst) continue;
            for (Iter it = list_iter(lst); !iter_end(it);) {
                Instr* u = iter_next(&it);
                if (!u || !u->args) continue;
                for (int ai = 0; ai < u->args->len; ai++) {
                    ValueName av = *(ValueName*)list_get(u->args, ai);
                    if (av == ins->dest) uses++;
                }
            }
        }
    }
    return uses == 1;
}

void emit_add(ISelContext* isel, Instr* ins, Instr* next) {
    ValueName src1 = get_src1_value(ins);
    Ctype* src1_type = get_value_type(isel, src1);
    int size = ins->type ? c51_abi_type_size(ins->type) : 1;
    if (size == 4) {
        c51_long_emit_binop(isel, ins, next, C51_LONG_OP_ADD);
        return;
    }
    int src1_size = get_value_size(isel, src1);
    int64_t imm_val;
    bool src2_is_imm = is_imm_operand(ins, &imm_val);
    ValueName src2 = get_src2_value(ins);
    if (!src2_is_imm && src2 > 0 && try_get_value_const(isel, src2, &imm_val)) {
        src2_is_imm = true;
    }
    if (src2_is_imm) src2 = -1;
    const char* src2_sym = (!src2_is_imm) ? lookup_value_addr_symbol(isel, src2) : NULL;
    bool src2_spilled_mem = (!src2_is_imm) && src2_sym && isel_get_value_reg(isel, src2) == SPILL_REG;
    int src1_base_reg = isel_get_value_reg(isel, src1);
    int src2_base_reg = src2_is_imm ? -1 : isel_get_value_reg(isel, src2);

    int dst_reg = alloc_dest_reg(isel, ins, next, size, true);
    if (dst_reg >= 0 && src1_base_reg >= 0 && src1 != ins->dest) {
        int src1_begin = src1_base_reg;
        int src1_end = src1_base_reg + src1_size - 1;
        int dst_begin = dst_reg;
        int dst_end = dst_reg + size - 1;
        bool overlaps = !(dst_end < src1_begin || dst_begin > src1_end);
        int src2_size_local = src2_is_imm ? 0 : get_value_size(isel, src2);
        bool src2_overlaps_dst = false;
        if (src2_base_reg >= 0 && src2_size_local > 0) {
            int src2_begin = src2_base_reg;
            int src2_end = src2_base_reg + src2_size_local - 1;
            src2_overlaps_dst = !(dst_end < src2_begin || dst_begin > src2_end);
        }
        /* In-place add into src1 is safe as long as src2 does not share the same
         * destination registers. This keeps loop-carried values in place and avoids
         * allocating scratch pairs that may clobber unrelated live values. */
        bool safe_inplace = (dst_reg == src1_base_reg) && !src2_overlaps_dst;
        if (overlaps && !safe_inplace) {
            int alt_reg = alloc_temp_reg(isel, ins->dest, size);
            if (alt_reg >= 0) {
                dst_reg = alt_reg;
                if (isel && isel->ctx && isel->ctx->value_to_reg) {
                    int* reg_num = malloc(sizeof(int));
                    if (reg_num) {
                        *reg_num = dst_reg;
                        char* key = int_to_key(ins->dest);
                        dict_put(isel->ctx->value_to_reg, key, reg_num);
                    }
                }
            }
        }
    }

    if (isel && isel->ctx && isel->ctx->value_to_addr) {
        char* k = int_to_key(src1);
        const char* addrname = (const char*)dict_get(isel->ctx->value_to_addr, k);
        free(k);
        if (addrname && src2_is_imm && src1_type && src1_type->type == CTYPE_PTR) {
            int addr_dst = alloc_reg_for_value(isel, ins->dest, 2);
            int phys_addr_dst = addr_dst;
            if (phys_addr_dst < 0) phys_addr_dst = 0;
            const char* dst_hi = isel_reg_name(phys_addr_dst);
            const char* dst_lo = isel_reg_name(phys_addr_dst + 1);
            emit_mov(isel, dst_hi, isel_get_hi_reg(isel, src1), ins);
            emit_mov(isel, dst_lo, isel_get_lo_reg(isel, src1), NULL);

            char* ssa = instr_to_ssa_str(ins);
            emit_mov(isel, "A", dst_lo, NULL);
            int imm_low = (int)(imm_val & 0xFF);
            if (imm_low == 1) {
                isel_emit(isel, "INC", "A", NULL, ssa);
            } else if (imm_low == 2) {
                isel_emit(isel, "INC", "A", NULL, ssa);
                isel_emit(isel, "INC", "A", NULL, NULL);
            } else {
                char imm_str[16]; snprintf(imm_str, sizeof(imm_str), "#%d", imm_low);
                isel_emit(isel, "ADD", "A", imm_str, ssa);
            }
            if (ssa) free(ssa);
            emit_mov(isel, dst_lo, "A", NULL);

            emit_mov(isel, "A", dst_hi, NULL);
            int imm_high = (int)((imm_val >> 8) & 0xFF);
            if (imm_high == 0) {
                isel_emit(isel, "ADDC", "A", "#0", NULL);
            } else {
                char imm_hs[16]; snprintf(imm_hs, sizeof(imm_hs), "#%d", imm_high);
                isel_emit(isel, "ADDC", "A", imm_hs, NULL);
            }
            emit_mov(isel, dst_hi, "A", NULL);

            if (isel->ctx && isel->ctx->value_to_reg) {
                int* regp = malloc(sizeof(int)); *regp = addr_dst;
                char* key = int_to_key(ins->dest);
                dict_put(isel->ctx->value_to_reg, key, regp);
            }
            store_spilled_dest_if_needed(isel, ins->dest, phys_addr_dst, 2, ins);
            return;
        }
    }
    bool spill_dest = isel_value_is_spilled(isel, ins->dest);
    int phys_dst_reg = dst_reg;
    bool temp_result = false;
    if (!spill_dest && (phys_dst_reg < 0 || phys_dst_reg + size - 1 > 7)) {
        phys_dst_reg = alloc_temp_reg(isel, ins->dest, size);
        temp_result = phys_dst_reg >= 0;
    }
    bool direct_spill_write = spill_dest;
    const char* direct_spill_sym = direct_spill_write ? lookup_value_addr_symbol(isel, ins->dest) : NULL;
    if (direct_spill_write && !direct_spill_sym) {
        direct_spill_write = false;
        phys_dst_reg = alloc_temp_reg(isel, ins->dest, size);
        temp_result = phys_dst_reg >= 0;
    }
    if (direct_spill_write) phys_dst_reg = -1;
    if (!direct_spill_write && phys_dst_reg < 0) phys_dst_reg = 0;

    /* If next instruction is RET, write result directly into return registers R7/R6
     * to avoid an extra MOV copy after the addition. */
    bool add_direct_to_ret = false;
    if (next && next->op == IROP_RET && !spill_dest && !temp_result) {
        int ret_phys_add = (size == 2) ? 6 : 7;
        if (phys_dst_reg != ret_phys_add) {
            /* Safety: don't redirect if src1 or src2 overlaps R6/R7.
             * Also block if src1 is a spill: isel_reload_spill may allocate
             * R6:R7 as the reload target, which would clobber the just-written
             * add result when we do the hi-byte load afterwards. */
            int s1_base = isel_get_value_reg(isel, src1);
            int s1_sz = src1_size;
            bool s1_spill = (s1_base == SPILL_REG);
            bool s1_safe = !s1_spill && ((s1_base < 0) || (s1_base + s1_sz - 1 < 6));
            int s2_base = src2_is_imm ? -1 : isel_get_value_reg(isel, src2);
            int s2_sz = src2_is_imm ? 0 : get_value_size(isel, src2);
            bool s2_safe = (s2_base < 0) || (s2_base + s2_sz - 1 < 6);
            if (s1_safe && s2_safe) {
                phys_dst_reg = ret_phys_add;
                add_direct_to_ret = true;
            }
        }
    }

    const char* dst_lo = direct_spill_write ? NULL : isel_reg_name(phys_dst_reg + (size == 2 ? 1 : 0));
    const char* src1_hi_preserved = NULL;
    const char* src2_hi_preserved = NULL;
    int src1_hi_tmp = -1;
    int src2_hi_tmp = -1;
    int src2_size = (!src2_is_imm) ? get_value_size(isel, src2) : 0;
    /* 检�?src2 是否�?IDATA spill: 如果是，可以直接�?ADD A, sym 避免中转 B */
    bool src2_idata_direct = false;
    if (src2_spilled_mem && src2_sym) {
        SectionKind src2_sec = get_symbol_section_kind(isel, src2_sym);
        src2_idata_direct = (src2_sec == SEC_IDATA);
    }
    if (src2_spilled_mem && !src2_idata_direct) {
        emit_load_symbol_byte(isel, src2_sym, 0, "B", NULL);
    }

    if (size == 2) {
        if (src1_size == 2) {
            int src1_base_reg = isel_get_value_reg(isel, src1);
            const char* src1_hi = (src1_base_reg >= 0) ? isel_reg_name(src1_base_reg) : NULL;
            if (dst_lo && src1_hi && strcmp(dst_lo, src1_hi) == 0) {
                src1_hi_tmp = alloc_temp_reg(isel, -1, 1);
                src1_hi_preserved = (src1_hi_tmp >= 0) ? isel_reg_name(src1_hi_tmp) : "B";
                emit_mov(isel, src1_hi_preserved, src1_hi, NULL);
            }
        }
        if (!src2_is_imm && !src2_spilled_mem && src2_size == 2) {
            int src2_base_reg = isel_get_value_reg(isel, src2);
            const char* src2_hi = (src2_base_reg >= 0) ? isel_reg_name(src2_base_reg) : NULL;
            if (dst_lo && src2_hi && strcmp(dst_lo, src2_hi) == 0) {
                src2_hi_tmp = alloc_temp_reg(isel, -1, 1);
                src2_hi_preserved = (src2_hi_tmp >= 0) ? isel_reg_name(src2_hi_tmp) : "B";
                emit_mov(isel, src2_hi_preserved, src2_hi, NULL);
            }
        }
    }

    /* 16-bit += 1 optimization: use INC Rlo; CJNE Rlo, #0, skip; INC Rhi
     * This avoids loading through A and saves 3 instructions vs ADD+ADDC path. */
    if (size == 2 && src1_size == 2 && src2_is_imm && imm_val == 1 &&
        !src1_hi_preserved && !direct_spill_write && phys_dst_reg >= 0 &&
        phys_dst_reg + 1 <= 7) {
        int src1_base_reg2 = isel_get_value_reg(isel, src1);
        const char* s1_hi = (src1_base_reg2 >= 0) ? isel_reg_name(src1_base_reg2) : NULL;
        const char* s1_lo = (src1_base_reg2 >= 0) ? isel_reg_name(src1_base_reg2 + 1) : NULL;
        const char* d_hi  = isel_reg_name(phys_dst_reg);
        const char* d_lo  = isel_reg_name(phys_dst_reg + 1);

        if (s1_lo && s1_hi && d_lo && d_hi) {
            char* ssa = instr_to_ssa_str(ins);

            /* If not in-place, copy src to dst first */
            if (phys_dst_reg != src1_base_reg2) {
                RegMove copy_moves[2] = {
                    {.dst = phys_dst_reg, .src = src1_base_reg2},
                    {.dst = phys_dst_reg + 1, .src = src1_base_reg2 + 1},
                };
                emit_parallel_reg_moves(isel, copy_moves, 2, ins);
                if (ssa) { /* already annotated above */ free(ssa); ssa = NULL; }
            }

            /* INC lo; CJNE lo, #0, skip_inc_hi; INC hi */
            char* skip_lbl = isel_new_label(isel, "Linc16_skip");
            isel_emit(isel, "INC", d_lo, NULL, ssa);
            if (ssa) { free(ssa); ssa = NULL; }
            {
                char arg2[64];
                snprintf(arg2, sizeof(arg2), "#0, %s", skip_lbl);
                isel_emit(isel, "CJNE", d_lo, arg2, NULL);
            }
            isel_emit(isel, "INC", d_hi, NULL, NULL);
            isel_emit_label(isel, skip_lbl);
            free(skip_lbl);

            store_spilled_dest_if_needed(isel, ins->dest, phys_dst_reg, size, ins);
            /* 结果可能被重定向到 R6/R7 (direct_to_ret): 同步 value_to_reg,
             * 否则紧随的 RET 会按 linscan 旧绑定从错误寄存器取值 */
            if (!direct_spill_write && isel && isel->ctx && isel->ctx->value_to_reg) {
                int* reg_num = malloc(sizeof(int));
                if (reg_num) {
                    *reg_num = phys_dst_reg;
                    char* key = int_to_key(ins->dest);
                    dict_put(isel->ctx->value_to_reg, key, reg_num);
                }
            }
            if (src1_hi_tmp >= 0) free_temp_reg(isel, src1_hi_tmp, 1);
            if (src2_hi_tmp >= 0) free_temp_reg(isel, src2_hi_tmp, 1);
            if (temp_result) free_temp_reg(isel, phys_dst_reg, size);
            return;
        }
    }

    /* 8-bit +/-1 常量: 直接用 INC/DEC Rn, 避免 MOV A,Rn; INC A; MOV Rn,A 三步 */
    if (!direct_spill_write && !(next && next->op == IROP_RET) &&
        size == 1 && src2_is_imm && phys_dst_reg >= 0 &&
        (((int)(imm_val & 0xFF)) == 1 || ((int)(imm_val & 0xFF)) == 255)) {
        int imm_low = (int)(imm_val & 0xFF);
        const char* d = isel_reg_name(phys_dst_reg);
        const char* s1 = isel_get_lo_reg(isel, src1);
        if (!s1 || strcmp(s1, d) != 0) emit_mov(isel, d, s1, ins);
        isel_emit(isel, imm_low == 1 ? "INC" : "DEC", d, NULL, NULL);
        store_spilled_dest_if_needed(isel, ins->dest, phys_dst_reg, size, ins);
        if (temp_result) free_temp_reg(isel, phys_dst_reg, size);
        return;
    }

    /* 延迟解析 src1_lo: 若 src1 是 XDATA 溢出槽, isel_get_lo_reg 会发射 MOVX
     * 载入 A; 必须在 src2->B 预载之后执行, 否则 A 会被覆盖。 */
    const char* src1_lo = isel_get_lo_reg(isel, src1);
    emit_mov(isel, "A", src1_lo, ins);

    if (src2_is_imm) {
        int imm_low = (int)(imm_val & 0xFF);
        if (imm_low == 1 && size == 1) {
            char* ssa = instr_to_ssa_str(ins);
            isel_emit(isel, "INC", "A", NULL, ssa);
            free(ssa);
        } else if (imm_low == 2 && size == 1) {
            char* ssa = instr_to_ssa_str(ins);
            isel_emit(isel, "INC", "A", NULL, ssa);
            free(ssa);
            isel_emit(isel, "INC", "A", NULL, NULL);
        } else {
            char imm_str[16];
            snprintf(imm_str, sizeof(imm_str), "#%d", imm_low);
            char* ssa = instr_to_ssa_str(ins);
            isel_emit(isel, "ADD", "A", imm_str, ssa);
            free(ssa);
        }
    } else {
        if (src2_spilled_mem) {
            if (src2_idata_direct) {
                /* IDATA 直接地址：ADD A, sym  (节省通过 B 的中�? */
                isel_emit(isel, "ADD", "A", src2_sym, NULL);
            } else {
                isel_emit(isel, "ADD", "A", "B", NULL);
            }
        } else {
            const char* src2_lo = isel_get_lo_reg(isel, src2);
            isel_emit(isel, "ADD", "A", src2_lo, NULL);
        }
    }

    if (direct_spill_write) {
        emit_store_symbol_byte(isel, direct_spill_sym, 0, "A", ins);
    } else {
        emit_mov(isel, dst_lo, "A", NULL);
    }

    bool add_low_only = (size == 2) && c51_add_only_byte_store(isel, ins, next);
    if (size == 2 && !add_low_only) {
        const char* dst_hi = direct_spill_write ? NULL : isel_reg_name(phys_dst_reg);

        if (src1_size == 2) {
            const char* src1_hi = src1_hi_preserved ? src1_hi_preserved : isel_get_hi_reg(isel, src1);
            emit_mov(isel, "A", src1_hi, NULL);
        } else {
            emit_mov(isel, "A", "#0", NULL);
        }

        if (src2_is_imm) {
            char imm_str[16];
            snprintf(imm_str, sizeof(imm_str), "#%d", (int)((imm_val >> 8) & 0xFF));
            isel_emit(isel, "ADDC", "A", imm_str, NULL);
        } else {
            if (src2_size == 2) {
                if (src2_spilled_mem) {
                    if (src2_idata_direct) {
                        /* IDATA 直接：ADDC A, (sym+1) �?节省 save/load/B 中转�?4 条指�?*/
                        char ref[256];
                        snprintf(ref, sizeof(ref), "(%s + 1)", src2_sym);
                        isel_emit(isel, "ADDC", "A", ref, NULL);
                    } else if (direct_spill_write) {
                        isel_emit(isel, "PUSH", "ACC", NULL, NULL);
                        emit_load_symbol_byte(isel, src2_sym, 1, "B", NULL);
                        isel_emit(isel, "POP", "ACC", NULL, NULL);
                        isel_emit(isel, "ADDC", "A", "B", NULL);
                    } else {
                        emit_mov(isel, dst_hi, "A", NULL);
                        emit_load_symbol_byte(isel, src2_sym, 1, "B", NULL);
                        emit_mov(isel, "A", dst_hi, NULL);
                        isel_emit(isel, "ADDC", "A", "B", NULL);
                    }
                } else {
                    const char* src2_hi = src2_hi_preserved ? src2_hi_preserved : isel_get_hi_reg(isel, src2);
                    isel_emit(isel, "ADDC", "A", src2_hi, NULL);
                }
            } else {
                isel_emit(isel, "ADDC", "A", "#0", NULL);
            }
        }

        if (direct_spill_write) {
            emit_store_symbol_byte(isel, direct_spill_sym, 1, "A", NULL);
        } else {
            emit_mov(isel, dst_hi, "A", NULL);
        }
    }

    if (!direct_spill_write) {
        store_spilled_dest_if_needed(isel, ins->dest, phys_dst_reg, add_low_only ? 1 : size, ins);
    }

    if (src1_hi_tmp >= 0) free_temp_reg(isel, src1_hi_tmp, 1);
    if (src2_hi_tmp >= 0) free_temp_reg(isel, src2_hi_tmp, 1);
    if (temp_result) free_temp_reg(isel, phys_dst_reg, size);

    if (next && next->op == IROP_RET) {
        int ret_size = next->type ? c51_abi_type_size(next->type) : 1;
        if (direct_spill_write) {
            emit_load_symbol_byte(isel, direct_spill_sym, 0, "R7", ins);
            if (ret_size == 2) {
                if (size == 2) emit_load_symbol_byte(isel, direct_spill_sym, 1, "R6", NULL);
                else emit_mov(isel, "R6", "#0", NULL);
            }
        } else if (!add_direct_to_ret) {
            /* Fallback: result is in dst_reg, emit copy if needed */
            const char* ret_lo = isel_reg_name(phys_dst_reg + (size == 2 ? 1 : 0));
            const char* ret_hi = isel_reg_name(phys_dst_reg);

            if (strcmp(ret_lo, "R7") != 0) {
                emit_mov(isel, "R7", ret_lo, NULL);
            }
            if (ret_size == 2) {
                if (size == 2) {
                    if (strcmp(ret_hi, "R6") != 0) {
                        emit_mov(isel, "R6", ret_hi, NULL);
                    }
                } else {
                    emit_mov(isel, "R6", "#0", NULL);
                }
            }
        }
        /* add_direct_to_ret: result was written directly to R7/R6, no copy needed */
        if (isel->ctx && isel->ctx->value_to_reg) {
            int* reg_num = malloc(sizeof(int));
            *reg_num = (size == 2) ? 6 : 7;
            char* key = int_to_key(ins->dest);
            dict_put(isel->ctx->value_to_reg, key, reg_num);
        }
        if (size == 2) {
            isel->reg_busy[6] = true;
            isel->reg_busy[7] = true;
            isel->reg_val[6] = ins->dest;
            isel->reg_val[7] = ins->dest;
        } else {
            isel->reg_busy[7] = true;
            isel->reg_val[7] = ins->dest;
        }
    }
}





/* 判断一个 SHL/SHR 指令是否是 rotate8 idiom 的一部分。
 * rotate8 idiom: (v << n) | (v >> (8-n))，其中 v 是 8-bit 值。
 * 如果是，则 emit_shift 应该跳过代码生成（由 emit_bitwise 的 ORL 路径统一处理）。
 * 条件：
 *   1. 该 shift 的结果 dest 在函数里有且仅有一个使用者，是一个 IROP_OR 指令
 *   2. 该 OR 的另一个操作数也是一个 shift（SHL 或 SHR）
 *   3. 两个 shift 的源操作数相同
 *   4. 两个 shift 的移位量之和 == 8（mod 8 == 0，且都非 0）
 *   5. 两个 shift 的类型都是 size==1（或者源操作数是 size==1）
 */
static bool shift_is_rotate8_part(ISelContext* isel, Instr* ins) {
    if (!isel || !isel->ctx || !isel->ctx->current_func) return false;
    Func* func = isel->ctx->current_func;
    if (!ins) return false;
    ValueName my_dest = ins->dest;
    if (my_dest <= 0) return false;

    /* ins 本身必须是 size==1 shift */
    int my_size = ins->type ? c51_abi_type_size(ins->type) : 1;
    if (my_size != 1) return false;

    /* 获取移位量 */
    int64_t my_cnt = 0;
    if (!is_imm_operand(ins, &my_cnt) && !try_get_value_const(isel, get_src2_value(ins), &my_cnt))
        return false;
    my_cnt &= 7;
    if (my_cnt == 0) return false;

    /* 查找 func 中使用 my_dest 的所有指令，必须恰好只有一个 OR */
    Instr* or_ins = NULL;
    for (Iter it = list_iter(func->blocks); !iter_end(it);) {
        Block* b = iter_next(&it);
        if (!b) continue;
        for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
            Instr* candidate = iter_next(&jt);
            if (!candidate || candidate->op == IROP_NOP) continue;
            if (!candidate->args) continue;
            bool uses_me = false;
            for (int i = 0; i < candidate->args->len; i++) {
                ValueName* pv = list_get(candidate->args, i);
                if (pv && *pv == my_dest) { uses_me = true; break; }
            }
            if (uses_me) {
                if (or_ins != NULL) return false; /* 多个使用者，不确定 */
                or_ins = candidate;
            }
        }
    }
    if (!or_ins || or_ins->op != IROP_OR) return false;

    /* OR 的另一个操作数必须也是一个 shift */
    ValueName or_lhs = get_src1_value(or_ins);
    ValueName or_rhs = get_src2_value(or_ins);
    ValueName other_val = (or_lhs == my_dest) ? or_rhs : or_lhs;
    if (other_val <= 0) return false;
    Instr* other_def = find_def_instr_in_func(func, other_val);
    if (!other_def) return false;
    if (other_def->op != IROP_SHL && other_def->op != IROP_SHR) return false;

    /* 两个 shift 必须方向相反 */
    if (ins->op == other_def->op) return false;

    /* 两个 shift 的源操作数必须相同 */
    ValueName my_src = get_src1_value(ins);
    ValueName other_src = get_src1_value(other_def);
    if (my_src != other_src) return false;

    /* 源操作数必须是 8-bit */
    if (get_value_size(isel, my_src) != 1) return false;

    /* 移位量之和必须 == 8 */
    int64_t other_cnt = 0;
    if (!is_imm_operand(other_def, &other_cnt) && !try_get_value_const(isel, get_src2_value(other_def), &other_cnt))
        return false;
    other_cnt &= 7;
    if (other_cnt == 0) return false;
    if (((my_cnt + other_cnt) & 7) != 0) return false;

    return true;
}

void emit_neg(ISelContext* isel, Instr* ins) {
    ValueName src = get_src1_value(ins);
    int size = ins->type ? c51_abi_type_size(ins->type) : 1;
    if (size == 4) {
        c51_long_emit_neg(isel, ins, NULL);
        return;
    }
    int dst_reg = alloc_reg_for_value(isel, ins->dest, size);
    const char* dst_lo = isel_reg_name(dst_reg + (size == 2 ? 1 : 0));
    const char* src_lo = isel_get_lo_reg(isel, src);

    isel_emit(isel, "CLR", "C", NULL, NULL);
    isel_emit(isel, "MOV", "A", "#0", NULL);
    isel_emit(isel, "SUBB", "A", src_lo, NULL);
    emit_mov(isel, dst_lo, "A", ins);

    if (size == 2) {
        const char* dst_hi = isel_reg_name(dst_reg);
        const char* src_hi = isel_get_hi_reg(isel, src);
        isel_emit(isel, "MOV", "A", "#0", NULL);
        isel_emit(isel, "SUBB", "A", src_hi, NULL);
        emit_mov(isel, dst_hi, "A", NULL);
    }

    store_spilled_dest_if_needed(isel, ins->dest, dst_reg, size, ins);
}

void emit_shift(ISelContext* isel, Instr* ins, Instr* next, bool is_shr) {
    ValueName src = get_src1_value(ins);
    int size = ins->type ? c51_abi_type_size(ins->type) : 1;
    if (size == 4) {
        c51_long_emit_shift(isel, ins, next, is_shr);
        return;
    }
    int dst_reg = alloc_dest_reg(isel, ins, next, size, true);

    /* 如果这个 shift 是 rotate8 idiom 的一部分（由 ORL 统一处理），跳过代码生成 */
    if (size == 1 && shift_is_rotate8_part(isel, ins)) {
        return;
    }

    int phys_dst_reg = dst_reg;
    bool temp_result = false;

    /* 如果下一条指令是 RET，且结果寄存器不�?R6/R7�?
     * 直接将结果写入返回寄存器，避免移位后�?MOV R7/R6, Rx 的冗余拷�?*/
    if (next && next->op == IROP_RET && size == 2) {
        int ret_base = 6; /* R6:R7 */
        int src_base = isel_get_value_reg(isel, src);
        bool src_safe = (src_base < 0) || (src_base >= ret_base);
        if (src_safe && phys_dst_reg != ret_base) {
            phys_dst_reg = ret_base;
            dst_reg = ret_base;
            if (isel && isel->ctx && isel->ctx->value_to_reg) {
                int* reg_num = malloc(sizeof(int));
                if (reg_num) {
                    *reg_num = ret_base;
                    char* k = int_to_key(ins->dest);
                    dict_put(isel->ctx->value_to_reg, k, reg_num);
                }
            }
        }
    }

    if (phys_dst_reg < 0 || phys_dst_reg + size - 1 > 7) {
        phys_dst_reg = alloc_temp_reg(isel, ins->dest, size);
        temp_result = phys_dst_reg >= 0;
    }
    if (phys_dst_reg < 0) phys_dst_reg = 0;

    const char* dst_lo = isel_reg_name(phys_dst_reg + (size == 2 ? 1 : 0));
    const char* dst_hi = isel_reg_name(phys_dst_reg);
    emit_copy_value(isel, ins, src, phys_dst_reg, size);

    int64_t imm = 0;
    if (size == 1) {
        if (is_imm_operand(ins, &imm)) {
            int cnt = (int)(imm & 0x1F);
            if (cnt == 0) return;
            /* ---- 8-bit shift 特殊情况优化 ---- */
            bool is_unsigned = false;
            if (ins && ins->type) {
                is_unsigned = get_attr(ins->type->attr).ctype_unsigned;
            }
            if (cnt >= 8) {
                /* 移位�?>= 8: 结果�?0 (无符�?/ 左移) 或符号扩�?(有符号右�? */
                emit_mov(isel, "A", dst_lo, ins);
                if (is_shr && !is_unsigned) {
                    /* 算术右移 >=8: 结果�?0x00 �?0xFF */
                    isel_emit(isel, "MOV", "C", "ACC.7", NULL);
                    isel_emit(isel, "MOV", "A", "#0", NULL);
                    isel_emit(isel, "SUBB", "A", "#0", NULL); /* A = 0 or 0xFF */
                } else {
                    isel_emit(isel, "MOV", "A", "#0", NULL);
                }
                emit_mov(isel, dst_lo, "A", NULL);
                return;
            }
            if (is_shr && cnt == 7) {
                /* shr x, 7: 取最高位 */
                emit_mov(isel, "A", dst_lo, ins);
                if (is_unsigned) {
                    /* 逻辑右移7: A = (old_A >> 7) = bit7 �?RL A; ANL A, #1 */
                    isel_emit(isel, "RL", "A", NULL, NULL);
                    isel_emit(isel, "ANL", "A", "#1", NULL);
                } else {
                    /* 算术右移7: 结果 0x00 �?0xFF */
                    isel_emit(isel, "MOV", "C", "ACC.7", NULL);
                    isel_emit(isel, "MOV", "A", "#0", NULL);
                    isel_emit(isel, "SUBB", "A", "#0", NULL);
                }
                emit_mov(isel, dst_lo, "A", NULL);
                return;
            }
            if (!is_shr && cnt == 7) {
                /* shl x, 7: 取最低位放到 bit7 �?RR A; ANL A, #0x80 */
                emit_mov(isel, "A", dst_lo, ins);
                isel_emit(isel, "RR", "A", NULL, NULL);
                isel_emit(isel, "ANL", "A", "#128", NULL);
                emit_mov(isel, dst_lo, "A", NULL);
                return;
            }
            if (cnt == 4) {
                /* 移位4: �?SWAP + 掩码 */
                emit_mov(isel, "A", dst_lo, ins);
                isel_emit(isel, "SWAP", "A", NULL, NULL);
                if (is_shr) {
                    if (is_unsigned) {
                        isel_emit(isel, "ANL", "A", "#0FH", NULL);
                    } else {
                        /* 算术右移4: SWAP 后高4位是符号扩展 */
                        char* l_pos = isel_new_label(isel, "Lshr4_pos");
                        char lb_pos[64];
                        snprintf(lb_pos, sizeof(lb_pos), "%s:", l_pos);
                        isel_emit(isel, "ANL", "A", "#0FH", NULL);
                        isel_emit(isel, "JNB", "ACC.3", l_pos, NULL);
                        isel_emit(isel, "ORL", "A", "#0F0H", NULL);
                        isel_emit(isel, lb_pos, NULL, NULL, NULL);
                        free(l_pos);
                    }
                } else {
                    isel_emit(isel, "ANL", "A", "#0F0H", NULL);
                }
                emit_mov(isel, dst_lo, "A", NULL);
                return;
            }
            if (is_shr && is_unsigned && cnt >= 5) {
                /* 无符号右�?-6: 用左旋转 (8-cnt) �?+ 掩码更高�?*/
                int rot = 8 - cnt;
                emit_mov(isel, "A", dst_lo, ins);
                for (int i = 0; i < rot; i++) {
                    isel_emit(isel, "RL", "A", NULL, NULL);
                }
                char mask_str[16];
                snprintf(mask_str, sizeof(mask_str), "#%d", (1 << (8 - cnt)) - 1);
                isel_emit(isel, "ANL", "A", mask_str, NULL);
                emit_mov(isel, dst_lo, "A", NULL);
                return;
            }
            if (!is_shr && cnt >= 5) {
                /* 左移5-6: 用右旋转 (8-cnt) �?+ 掩码更高�?*/
                int rot = 8 - cnt;
                emit_mov(isel, "A", dst_lo, ins);
                for (int i = 0; i < rot; i++) {
                    isel_emit(isel, "RR", "A", NULL, NULL);
                }
                char mask_str[16];
                snprintf(mask_str, sizeof(mask_str), "#%d", (0xFF << cnt) & 0xFF);
                isel_emit(isel, "ANL", "A", mask_str, NULL);
                emit_mov(isel, dst_lo, "A", NULL);
                return;
            }
            /* 一般情�? 1-3 次移位，逐次生成 */
            for (int i = 0; i < cnt; i++) {
                emit_mov(isel, "A", dst_lo, ins);
                if (is_shr) {
                    if (is_unsigned) {
                        isel_emit(isel, "CLR", "C", NULL, NULL);
                    } else {
                        isel_emit(isel, "MOV", "C", "ACC.7", NULL);
                    }
                    isel_emit(isel, "RRC", "A", NULL, NULL);
                } else {
                    isel_emit(isel, "CLR", "C", NULL, NULL);
                    isel_emit(isel, "RLC", "A", NULL, NULL);
                }
                emit_mov(isel, dst_lo, "A", NULL);
            }
            return;
        }

        ValueName cntv = get_src2_value(ins);
        const char* tcnt = isel_get_lo_reg(isel, cntv);

        /* 为计数分配临时寄存器，避免在第一个循环中破坏原始计数 */
        int tcnt_tmp = alloc_temp_reg(isel, -1, 1);
        const char* tcnt_reg = (tcnt_tmp >= 0) ? isel_reg_name(tcnt_tmp) : tcnt;
        if (tcnt_tmp >= 0) {
            emit_mov(isel, tcnt_reg, tcnt, NULL);
        }

        char* l_loop = isel_new_label(isel, "Lsh_loop");
        char* l_end = isel_new_label(isel, "Lsh_end");
        char lb_loop[64], lb_end[64];
        snprintf(lb_loop, sizeof(lb_loop), "%s:", l_loop);
        snprintf(lb_end, sizeof(lb_end), "%s:", l_end);

        isel_emit(isel, lb_loop, NULL, NULL, NULL);
        emit_mov(isel, "A", tcnt_reg, NULL);
        isel_emit(isel, "JZ", l_end, NULL, NULL);

        emit_mov(isel, "A", dst_lo, NULL);
        if (is_shr) {
            bool is_unsigned = false;
            if (ins && ins->type) is_unsigned = get_attr(ins->type->attr).ctype_unsigned;
            if (is_unsigned) {
                isel_emit(isel, "CLR", "C", NULL, NULL);
            } else {
                isel_emit(isel, "MOV", "C", "ACC.7", NULL);
            }
            isel_emit(isel, "RRC", "A", NULL, NULL);
        } else {
            isel_emit(isel, "CLR", "C", NULL, NULL);
            isel_emit(isel, "RLC", "A", NULL, NULL);
        }
        emit_mov(isel, dst_lo, "A", NULL);

        isel_emit(isel, "DEC", tcnt_reg, NULL, NULL);
        isel_emit(isel, "SJMP", l_loop, NULL, NULL);
        isel_emit(isel, lb_end, NULL, NULL, NULL);

        free(l_loop); free(l_end);

        if (tcnt_tmp >= 0) free_temp_reg(isel, tcnt_tmp, 1);
        store_spilled_dest_if_needed(isel, ins->dest, phys_dst_reg, size, ins);
        if (temp_result) free_temp_reg(isel, phys_dst_reg, size);
        return;
    } else if (size == 2) {
        /* 16-bit shift: handle immediate and variable counts */
        if (is_imm_operand(ins, &imm)) {
            int cnt = (int)(imm & 0x1F);
            bool is_unsigned = false;
            if (ins && ins->type) is_unsigned = get_attr(ins->type->attr).ctype_unsigned;

            /* ---- 16-bit shift 特殊情况优化 ---- */
            if (cnt == 0) {
                store_spilled_dest_if_needed(isel, ins->dest, phys_dst_reg, size, ins);
                if (temp_result) free_temp_reg(isel, phys_dst_reg, size);
                return;
            }
            if (cnt >= 16) {
                /* 移位 >= 16: 结果为 0 (无符号/左移) 或符号扩展 (有符号右移) */
                if (is_shr && !is_unsigned) {
                    emit_mov(isel, "A", dst_hi, NULL);
                    isel_emit(isel, "MOV", "C", "ACC.7", NULL);
                    isel_emit(isel, "MOV", "A", "#0", NULL);
                    isel_emit(isel, "SUBB", "A", "#0", NULL);
                    emit_mov(isel, dst_lo, "A", NULL);
                    emit_mov(isel, dst_hi, "A", NULL);
                } else {
                    emit_mov(isel, dst_lo, "#0", NULL);
                    emit_mov(isel, dst_hi, "#0", NULL);
                }
                store_spilled_dest_if_needed(isel, ins->dest, phys_dst_reg, size, ins);
                if (temp_result) free_temp_reg(isel, phys_dst_reg, size);
                return;
            }
            if (cnt == 8) {
                /* 移位 8 位: lo/hi 字节交换 + 其中一半清零/符号扩展 */
                if (is_shr) {
                    if (is_unsigned) {
                        /* unsigned >>8: result_lo = src_hi, result_hi = 0 */
                        emit_mov(isel, "A", dst_hi, NULL);
                        emit_mov(isel, dst_lo, "A", NULL);
                        emit_mov(isel, dst_hi, "#0", NULL);
                    } else {
                        /* signed >>8: result_lo = src_hi, result_hi = sign(src_hi) */
                        emit_mov(isel, "A", dst_hi, NULL);
                        emit_mov(isel, dst_lo, "A", NULL);
                        isel_emit(isel, "MOV", "C", "ACC.7", NULL);
                        isel_emit(isel, "MOV", "A", "#0", NULL);
                        isel_emit(isel, "SUBB", "A", "#0", NULL);
                        emit_mov(isel, dst_hi, "A", NULL);
                    }
                } else {
                    /* <<8: result_hi = src_lo, result_lo = 0 */
                    emit_mov(isel, "A", dst_lo, NULL);
                    emit_mov(isel, dst_hi, "A", NULL);
                    emit_mov(isel, dst_lo, "#0", NULL);
                }
                store_spilled_dest_if_needed(isel, ins->dest, phys_dst_reg, size, ins);
                if (temp_result) free_temp_reg(isel, phys_dst_reg, size);
                return;
            }
            for (int i = 0; i < cnt; i++) {
                if (is_shr) {
                    if (is_unsigned) {
                        /* logical right shift */
                        emit_mov(isel, "A", dst_hi, NULL);
                        isel_emit(isel, "CLR", "C", NULL, NULL);
                        isel_emit(isel, "RRC", "A", NULL, NULL);
                        emit_mov(isel, dst_hi, "A", NULL);
                        emit_mov(isel, "A", dst_lo, NULL);
                        isel_emit(isel, "RRC", "A", NULL, NULL);
                        emit_mov(isel, dst_lo, "A", NULL);
                    } else {
                        /* arithmetic right shift */
                        emit_mov(isel, "A", dst_hi, NULL);
                        isel_emit(isel, "MOV", "C", "ACC.7", NULL);
                        isel_emit(isel, "RRC", "A", NULL, NULL);
                        emit_mov(isel, dst_hi, "A", NULL);
                        emit_mov(isel, "A", dst_lo, NULL);
                        isel_emit(isel, "RRC", "A", NULL, NULL);
                        emit_mov(isel, dst_lo, "A", NULL);
                    }
                } else {
                    /* left shift */
                    emit_mov(isel, "A", dst_lo, NULL);
                    isel_emit(isel, "CLR", "C", NULL, NULL);
                    isel_emit(isel, "RLC", "A", NULL, NULL);
                    emit_mov(isel, dst_lo, "A", NULL);
                    emit_mov(isel, "A", dst_hi, NULL);
                    isel_emit(isel, "RLC", "A", NULL, NULL);
                    emit_mov(isel, dst_hi, "A", NULL);
                }
            }
            store_spilled_dest_if_needed(isel, ins->dest, phys_dst_reg, size, ins);
            if (temp_result) free_temp_reg(isel, phys_dst_reg, size);
            return;
        }

        ValueName cntv = get_src2_value(ins);
        const char* tcnt = isel_get_lo_reg(isel, cntv);
        int tcnt_tmp = alloc_temp_reg(isel, -1, 1);
        const char* tcnt_reg = (tcnt_tmp >= 0) ? isel_reg_name(tcnt_tmp) : tcnt;
        if (tcnt_tmp >= 0) emit_mov(isel, tcnt_reg, tcnt, NULL);

        char* l_loop = isel_new_label(isel, "Lsh_loop16");
        char* l_end = isel_new_label(isel, "Lsh_end16");
        char lb_loop[64], lb_end[64];
        snprintf(lb_loop, sizeof(lb_loop), "%s:", l_loop);
        snprintf(lb_end, sizeof(lb_end), "%s:", l_end);

        isel_emit(isel, lb_loop, NULL, NULL, NULL);
        emit_mov(isel, "A", tcnt_reg, NULL);
        isel_emit(isel, "JZ", l_end, NULL, NULL);

        bool is_unsigned = false;
        if (ins && ins->type) is_unsigned = get_attr(ins->type->attr).ctype_unsigned;

        if (is_shr) {
            if (is_unsigned) {
                emit_mov(isel, "A", dst_hi, NULL);
                isel_emit(isel, "CLR", "C", NULL, NULL);
                isel_emit(isel, "RRC", "A", NULL, NULL);
                emit_mov(isel, dst_hi, "A", NULL);
                emit_mov(isel, "A", dst_lo, NULL);
                isel_emit(isel, "RRC", "A", NULL, NULL);
                emit_mov(isel, dst_lo, "A", NULL);
            } else {
                emit_mov(isel, "A", dst_hi, NULL);
                isel_emit(isel, "MOV", "C", "ACC.7", NULL);
                isel_emit(isel, "RRC", "A", NULL, NULL);
                emit_mov(isel, dst_hi, "A", NULL);
                emit_mov(isel, "A", dst_lo, NULL);
                isel_emit(isel, "RRC", "A", NULL, NULL);
                emit_mov(isel, dst_lo, "A", NULL);
            }
        } else {
            emit_mov(isel, "A", dst_lo, NULL);
            isel_emit(isel, "CLR", "C", NULL, NULL);
            isel_emit(isel, "RLC", "A", NULL, NULL);
            emit_mov(isel, dst_lo, "A", NULL);
            emit_mov(isel, "A", dst_hi, NULL);
            isel_emit(isel, "RLC", "A", NULL, NULL);
            emit_mov(isel, dst_hi, "A", NULL);
        }

        isel_emit(isel, "DEC", tcnt_reg, NULL, NULL);
        isel_emit(isel, "SJMP", l_loop, NULL, NULL);
        isel_emit(isel, lb_end, NULL, NULL, NULL);

        free(l_loop); free(l_end);
        if (tcnt_tmp >= 0) free_temp_reg(isel, tcnt_tmp, 1);
        store_spilled_dest_if_needed(isel, ins->dest, phys_dst_reg, size, ins);
        if (temp_result) free_temp_reg(isel, phys_dst_reg, size);
        return;
    }

    /* other sizes unsupported */
    fprintf(stderr, "c51 backend: unsupported SHIFT size %d\n", size);
    exit(1);
}

void emit_mul(ISelContext* isel, Instr* ins, Instr* next) {
    ValueName a = get_src1_value(ins);
    ValueName b = get_src2_value(ins);
    int size = ins->type ? c51_abi_type_size(ins->type) : 1;

    if (size == 4) {
        c51_long_emit_mul(isel, ins, next);
        return;
    }

    if (size == 1) {
        int dst_reg = alloc_dest_reg(isel, ins, next, size, true);
        bool dst_spilled = (dst_reg == SPILL_REG);
        const char* dst_lo = dst_spilled ? "A" : isel_reg_name(dst_reg);
        if (!dst_spilled) emit_mov(isel, dst_lo, "#0", ins);
        int64_t imm_b = 0;
        bool b_inline_imm = is_imm_operand(ins, &imm_b);
        if (!b_inline_imm && b > 0) b_inline_imm = try_get_value_const(isel, b, &imm_b);
        if (b_inline_imm) {
            char imm_buf[16];
            snprintf(imm_buf, sizeof(imm_buf), "#%d", (int)(imm_b & 0xFF));
            emit_mov(isel, "B", imm_buf, ins);
        } else {
            int t = alloc_temp_reg(isel, -1, 1);
            const char* t_lo = (t >= 0) ? isel_reg_name(t) : "B";
            if (t >= 0) {
                emit_mov(isel, t_lo, isel_get_lo_reg(isel, b), NULL);
                emit_mov(isel, "B", t_lo, NULL);
                free_temp_reg(isel, t, 1);
            } else {
                emit_mov(isel, "B", isel_get_lo_reg(isel, b), NULL);
            }
        }
        emit_mov(isel, "A", isel_get_lo_reg(isel, a), ins);
        isel_emit(isel, "MUL", "AB", NULL, NULL);
        if (dst_spilled) {
            store_acc_to_spilled_dest_if_needed(isel, ins->dest, 0, ins);
        } else {
            emit_mov(isel, dst_lo, "A", ins);
            store_spilled_dest_if_needed(isel, ins->dest, dst_reg, size, ins);
        }
        return;
    } else if (size == 2) {
        // Use Keil runtime ?C?IMUL: arg0 in R6:R7, arg1 in R4:R5 -> result in R6:R7
        // Low 16 bits of product are the same for signed/unsigned.

        int64_t a_imm = 0;
        int64_t b_imm = 0;
        bool inline_imm = is_imm_operand(ins, &b_imm);
        bool a_is_const = try_get_value_const(isel, a, &a_imm);
        bool b_is_const = inline_imm || try_get_value_const(isel, b, &b_imm);

        // Reload operands first (before allocating dst, to avoid register pressure issues)
        int a_reg = a_is_const ? -1 : isel_get_value_reg(isel, a);
        int b_reg = b_is_const ? -1 : ((b == a) ? a_reg : isel_get_value_reg(isel, b));

        if (!a_is_const && a_reg < 0) {
            a_reg = isel_reload_spill(isel, a, 2, ins);
            if (a_reg < 0) a_reg = 0;
        }
        if (!b_is_const && b_reg < 0) {
            b_reg = (b == a) ? a_reg : isel_reload_spill(isel, b, 2, ins);
            if (b_reg < 0) b_reg = a_reg;
        }

        // Now allocate dst (result lands in R6:R7 after LCALL, move to dst if different)
        int dst_reg = alloc_dest_reg(isel, ins, next, size, true);
        // alloc_dest_reg may return a single-byte reg index; ensure it's the hi byte of a pair
        if (dst_reg > 6) dst_reg = 6;  // clamp to valid 16-bit pair start

        /* 16 位乘法满足交换律: 可选择把 a 或 b 放到 R6:R7, 另一个放 R4:R5,
         * 以最少搬运次数为准 (例如乘积 phi 已在 R4:R5 时保留原地)。 */
        bool swap_ab = false;
        if (!a_is_const && !b_is_const) {
            int cost_a6 = ((a_reg != 6) ? 2 : 0) + ((b_reg != 4) ? 2 : 0);
            int cost_b6 = ((b_reg != 6) ? 2 : 0) + ((a_reg != 4) ? 2 : 0);
            if (cost_b6 < cost_a6) swap_ab = true;
        }
        ValueName op_hi = swap_ab ? b : a;
        ValueName op_lo = swap_ab ? a : b;
        bool hi_is_const = swap_ab ? b_is_const : a_is_const;
        bool lo_is_const = swap_ab ? a_is_const : b_is_const;
        int hi_reg = swap_ab ? b_reg : a_reg;
        int lo_reg = swap_ab ? a_reg : b_reg;
        int64_t hi_imm = swap_ab ? b_imm : a_imm;
        int64_t lo_imm = swap_ab ? a_imm : b_imm;
        (void)op_hi; (void)op_lo;

        RegMove mulmoves[4];
        int nmv = 0;
        if (!hi_is_const) {
            mulmoves[nmv++] = (RegMove){.dst = 6, .src = hi_reg};
            mulmoves[nmv++] = (RegMove){.dst = 7, .src = hi_reg + 1};
        }
        if (!lo_is_const) {
            mulmoves[nmv++] = (RegMove){.dst = 4, .src = lo_reg};
            mulmoves[nmv++] = (RegMove){.dst = 5, .src = lo_reg + 1};
        }
        if (nmv > 0) emit_parallel_reg_moves(isel, mulmoves, nmv, ins);
        if (hi_is_const) {
            char imm_hi[20], imm_lo[20];
            snprintf(imm_hi, sizeof(imm_hi), "#%d", (int)((hi_imm >> 8) & 0xFF));
            snprintf(imm_lo, sizeof(imm_lo), "#%d", (int)(hi_imm & 0xFF));
            emit_mov(isel, "R6", imm_hi, ins);
            emit_mov(isel, "R7", imm_lo, NULL);
        }
        if (lo_is_const) {
            char imm_hi[20], imm_lo[20];
            snprintf(imm_hi, sizeof(imm_hi), "#%d", (int)((lo_imm >> 8) & 0xFF));
            snprintf(imm_lo, sizeof(imm_lo), "#%d", (int)(lo_imm & 0xFF));
            emit_mov(isel, "R4", imm_hi, NULL);
            emit_mov(isel, "R5", imm_lo, NULL);
        }

        isel_emit(isel, "LCALL", "?C?IMUL", NULL, instr_to_ssa_str(ins));

        // Result in R6:R7 -> dst
        if (dst_reg == SPILL_REG) {
            /* 目标溢出: 直接把 R6(hi)/R7(lo) 写入溢出槽 (offset0=lo, offset1=hi) */
            const char* dsym = lookup_value_addr_symbol(isel, ins->dest);
            if (dsym) {
                emit_store_symbol_byte(isel, dsym, 0, "R7", ins);
                emit_store_symbol_byte(isel, dsym, 1, "R6", NULL);
            }
        } else if (dst_reg != 6) {
            RegMove rmov[2] = {{.dst = dst_reg, .src = 6}, {.dst = dst_reg + 1, .src = 7}};
            emit_parallel_reg_moves(isel, rmov, 2, ins);
        }
        store_spilled_dest_if_needed(isel, ins->dest, dst_reg, size, ins);
        return;
    }
}


/* 收集把一个 16 位值装入目标寄存器对 (hi_dst, lo_dst) 的搬运。
 * 供 div/mul 等 ABI 调用把多个操作数合并为一次并行搬运, 避免
 * 一个操作数的目标寄存器覆盖另一个操作数尚待读取的源寄存器。 */
static void div_collect_load16(ISelContext* isel, ValueName val, int hi_dst, int lo_dst,
                               bool force_imm, int64_t force_imm_val,
                               RegMove* mv, int* nmv, Instr* ins) {
    int64_t imm = 0;
    bool is_const = force_imm || (val > 0 && try_get_value_const(isel, val, &imm));
    if (force_imm) imm = force_imm_val;
    if (is_const) {
        mv[*nmv].dst = hi_dst; mv[*nmv].src = IMM_REG;
        mv[*nmv].imm = (int)((imm >> 8) & 0xFF);
        (*nmv)++;
        mv[*nmv].dst = lo_dst; mv[*nmv].src = IMM_REG;
        mv[*nmv].imm = (int)(imm & 0xFF);
        (*nmv)++;
        return;
    }
    if (val > 0 && isel_value_is_spilled(isel, val) && isel->ctx) {
        char* key = int_to_key(val);
        const char* sym = NULL;
        if (isel->ctx->value_to_spill)
            sym = (const char*)dict_get(isel->ctx->value_to_spill, key);
        if (!sym && isel->ctx->value_to_addr)
            sym = (const char*)dict_get(isel->ctx->value_to_addr, key);
        free(key);
        if (sym) {
            mv[*nmv].dst = hi_dst; mv[*nmv].src = XSYM_REG;
            mv[*nmv].imm = 1;
            snprintf(mv[*nmv].opnd, sizeof(mv[*nmv].opnd), "%s", sym);
            (*nmv)++;
            mv[*nmv].dst = lo_dst; mv[*nmv].src = XSYM_REG;
            mv[*nmv].imm = 0;
            snprintf(mv[*nmv].opnd, sizeof(mv[*nmv].opnd), "%s", sym);
            (*nmv)++;
            return;
        }
    }
    int reg = (val > 0) ? isel_get_value_reg(isel, val) : -1;
    if (reg < 0) {
        reg = isel_reload_spill(isel, val, 2, ins);
        if (reg < 0) reg = 0;
    }
    mv[*nmv].dst = hi_dst; mv[*nmv].src = reg; mv[*nmv].imm = 0;
    (*nmv)++;
    mv[*nmv].dst = lo_dst; mv[*nmv].src = reg + 1; mv[*nmv].imm = 0;
    (*nmv)++;
}

void emit_div_mod(ISelContext* isel, Instr* ins, bool want_mod) {
    ValueName num = get_src1_value(ins);
    ValueName den = get_src2_value(ins);
    int size = ins->type ? c51_abi_type_size(ins->type) : 1;
    if (size == 4) {
        bool is_unsigned = ins->type ? get_attr(ins->type->attr).ctype_unsigned : false;
        Ctype* tn = get_value_type(isel, num);
        Ctype* td = get_value_type(isel, den);
        if (tn && tn->type != CTYPE_PTR && get_attr(tn->attr).ctype_unsigned) is_unsigned = true;
        if (td && td->type != CTYPE_PTR && get_attr(td->attr).ctype_unsigned) is_unsigned = true;
        c51_long_emit_divmod(isel, ins, NULL, want_mod, is_unsigned);
        return;
    }

    int dst_reg = alloc_reg_for_value(isel, ins->dest, size);
    const char* dst_lo = isel_reg_name(dst_reg + (size == 2 ? 1 : 0));
    const char* dst_hi = isel_reg_name(dst_reg);

    bool is_unsigned = get_attr(ins->type->attr).ctype_unsigned;
    {
        Ctype* tn2 = get_value_type(isel, num);
        Ctype* td2 = get_value_type(isel, den);
        if (tn2 && tn2->type != CTYPE_PTR && get_attr(tn2->attr).ctype_unsigned) is_unsigned = true;
        if (td2 && td2->type != CTYPE_PTR && get_attr(td2->attr).ctype_unsigned) is_unsigned = true;
    }

    if (size == 2 && dst_reg >= 0 && dst_reg + 1 <= 7) {
        int64_t dconst = 0;
        bool d_ok = is_imm_operand(ins, &dconst) ||
                    (den > 0 && try_get_value_const(isel, den, &dconst));
        if (d_ok && dconst != 0) {
            if (is_unsigned) {
                uint64_t du = (uint64_t)dconst & 0xFFFF;
                if (du > 0 && du <= 32768 && (du & (du - 1)) == 0) {
                    int k = 0;
                    while ((1ULL << k) < du) k++;
                    if (want_mod) {
                        emit_copy_value(isel, ins, num, dst_reg, 2);
                        int mask = (int)(du - 1);
                        if ((mask & 0xFF) != 0xFF) {
                            char imm[16];
                            snprintf(imm, sizeof(imm), "#%d", mask & 0xFF);
                            isel_emit(isel, "ANL", dst_lo, imm, NULL);
                        }
                        int him = (mask >> 8) & 0xFF;
                        if (him == 0) emit_mov(isel, dst_hi, "#0", NULL);
                        else if (him != 0xFF) {
                            char imm[16];
                            snprintf(imm, sizeof(imm), "#%d", him);
                            isel_emit(isel, "ANL", dst_hi, imm, NULL);
                        }
                    } else {
                        emit_copy_value(isel, ins, num, dst_reg, 2);
                        for (int s = 0; s < k; s++) {
                            isel_emit(isel, "CLR", "C", NULL, NULL);
                            emit_mov(isel, "A", dst_hi, NULL);
                            isel_emit(isel, "RRC", "A", NULL, NULL);
                            emit_mov(isel, dst_hi, "A", NULL);
                            emit_mov(isel, "A", dst_lo, NULL);
                            isel_emit(isel, "RRC", "A", NULL, NULL);
                            emit_mov(isel, dst_lo, "A", NULL);
                        }
                    }
                    return;
                }
            } else if (!want_mod && dconst > 0 && dconst <= 16384 &&
                       (((uint64_t)dconst) & ((uint64_t)dconst - 1)) == 0) {
                int k = 0;
                while ((1LL << k) < dconst) k++;
                emit_copy_value(isel, ins, num, dst_reg, 2);
                char* l_pos = isel_new_label(isel, "Ldiv_pow2_pos");
                emit_mov(isel, "A", dst_hi, NULL);
                isel_emit(isel, "JNB", "ACC.7", l_pos, NULL);
                int mask = (int)(dconst - 1);
                if (mask != 0) {
                    char lo[16], hi[16];
                    snprintf(lo, sizeof(lo), "#%d", mask & 0xFF);
                    snprintf(hi, sizeof(hi), "#%d", (mask >> 8) & 0xFF);
                    emit_mov(isel, "A", dst_lo, NULL);
                    isel_emit(isel, "ADD", "A", lo, NULL);
                    emit_mov(isel, dst_lo, "A", NULL);
                    emit_mov(isel, "A", dst_hi, NULL);
                    isel_emit(isel, "ADDC", "A", hi, NULL);
                    emit_mov(isel, dst_hi, "A", NULL);
                }
                isel_emit_label(isel, l_pos);
                for (int s = 0; s < k; s++) {
                    emit_mov(isel, "A", dst_hi, NULL);
                    isel_emit(isel, "MOV", "C", "ACC.7", NULL);
                    isel_emit(isel, "RRC", "A", NULL, NULL);
                    emit_mov(isel, dst_hi, "A", NULL);
                    emit_mov(isel, "A", dst_lo, NULL);
                    isel_emit(isel, "RRC", "A", NULL, NULL);
                    emit_mov(isel, dst_lo, "A", NULL);
                }
                free(l_pos);
                return;
            }
        }
    }

    if (size == 1) {
        if (is_unsigned) {
            // unsigned 8-bit: use DIV AB
            char num_imm_buf[16], den_imm_buf[16];
            int64_t num_imm_val = 0, den_imm_val = 0;
            bool num_is_const = try_get_value_const(isel, num, &num_imm_val);
            bool den_is_const = try_get_value_const(isel, den, &den_imm_val);
            const char* num_src = num_is_const
                ? (snprintf(num_imm_buf, sizeof(num_imm_buf), "#%d", (int)(num_imm_val & 0xFF)), num_imm_buf)
                : isel_get_lo_reg(isel, num);
            const char* den_src = den_is_const
                ? (snprintf(den_imm_buf, sizeof(den_imm_buf), "#%d", (int)(den_imm_val & 0xFF)), den_imm_buf)
                : isel_get_lo_reg(isel, den);
            int tnum = -1;
            const char* safe_num = num_src;

            if (!num_is_const && (strcmp(num_src, "A") == 0 || (!den_is_const && strcmp(den_src, "A") == 0))) {
                tnum = alloc_temp_reg(isel, -1, 1);
                if (tnum >= 0) {
                    safe_num = isel_reg_name(tnum);
                    emit_mov(isel, safe_num, num_src, NULL);
                }
            }

            emit_mov(isel, "A", safe_num, ins);
            emit_mov(isel, "B", den_src, NULL);
            isel_emit(isel, "DIV", "AB", NULL, NULL);
            if (want_mod)
                emit_mov(isel, dst_lo, "B", ins);
            else
                emit_mov(isel, dst_lo, "A", ins);
            store_spilled_dest_if_needed(isel, ins->dest, dst_reg, size, ins);
            if (tnum >= 0) free_temp_reg(isel, tnum, 1);
            return;
        }

        // signed 8-bit: use Keil runtime ?C?SCDIV
        // Convention: A = num, B = den -> LCALL ?C?SCDIV -> A = quotient, B = remainder
        {
            char snum_imm_buf[16], sden_imm_buf[16];
            int64_t snum_imm_val = 0, sden_imm_val = 0;
            bool snum_is_const = try_get_value_const(isel, num, &snum_imm_val);
            bool sden_is_const = try_get_value_const(isel, den, &sden_imm_val);
            const char* num_src = snum_is_const
                ? (snprintf(snum_imm_buf, sizeof(snum_imm_buf), "#%d", (int)(int8_t)(snum_imm_val & 0xFF)), snum_imm_buf)
                : isel_get_lo_reg(isel, num);
            const char* den_src = sden_is_const
                ? (snprintf(sden_imm_buf, sizeof(sden_imm_buf), "#%d", (int)(int8_t)(sden_imm_val & 0xFF)), sden_imm_buf)
                : isel_get_lo_reg(isel, den);

            // If den is in A, save it to a temp first to avoid clobbering
            int tden = -1;
            if (!sden_is_const && strcmp(den_src, "A") == 0) {
                tden = alloc_temp_reg(isel, -1, 1);
                const char* tmp = (tden >= 0) ? isel_reg_name(tden) : "R7";
                emit_mov(isel, tmp, den_src, NULL);
                den_src = (tden >= 0) ? isel_reg_name(tden) : "R7";
            }
            emit_mov(isel, "A", num_src, ins);
            emit_mov(isel, "B", den_src, NULL);
            if (tden >= 0) free_temp_reg(isel, tden, 1);
            isel_emit(isel, "LCALL", "?C?SCDIV", NULL, instr_to_ssa_str(ins));
            // quotient in A, remainder in B
            if (want_mod)
                emit_mov(isel, dst_lo, "B", ins);
            else
                emit_mov(isel, dst_lo, "A", ins);
        }
        store_spilled_dest_if_needed(isel, ins->dest, dst_reg, size, ins);
        return;
    } else if (size == 2) {
        // 16-bit div/mod: num -> R6:R7, den -> R4:R5 (一次并行搬运)
        {
            int64_t den_imm = 0;
            bool den_is_const = try_get_value_const(isel, den, &den_imm)
                             || is_imm_operand(ins, &den_imm);
            RegMove dmv[8];
            int dnmv = 0;
            div_collect_load16(isel, num, 6, 7, false, 0, dmv, &dnmv, ins);
            div_collect_load16(isel, den, 4, 5, den_is_const, den_imm, dmv, &dnmv, ins);
            emit_parallel_reg_moves(isel, dmv, dnmv, ins);

            isel_emit(isel, "LCALL", is_unsigned ? "?C?UIDIV" : "?C?SIDIV",
                      NULL, instr_to_ssa_str(ins));

            // quotient in R6:R7, remainder in R4:R5
            int result_base = want_mod ? 4 : 6;
            if (dst_reg == SPILL_REG || dst_reg < 0) {
                isel_store_spill_from_reg(isel, ins->dest, result_base, size, ins);
            } else {
                if (dst_reg != result_base) {
                    RegMove rmov[2] = {{.dst = dst_reg, .src = result_base},
                                       {.dst = dst_reg + 1, .src = result_base + 1}};
                    emit_parallel_reg_moves(isel, rmov, 2, ins);
                }
                store_spilled_dest_if_needed(isel, ins->dest, dst_reg, size, ins);
            }
            return;
        }
    }

    /* 32-bit (4-byte) DIV/MOD via Keil runtime:
     * unsigned: ?C?ULDIV  -- R4:R5:R6:R7 / R0:R1:R2:R3 -> quotient R4:R5:R6:R7, remainder R0:R1:R2:R3
     * signed:   ?C?SLDIV  -- same convention
     *
     * For larger types we fall back to the unsigned 32-bit path (truncate to 4 bytes).
     */
    if (size >= 3 && size <= 4) {
        /* Reload operands into register pairs */
        int num_reg = isel_get_value_reg(isel, num);
        int den_reg = (den == num) ? num_reg : isel_get_value_reg(isel, den);

        if (num_reg < 0) {
            num_reg = isel_reload_spill(isel, num, 4, ins);
            if (num_reg < 0) num_reg = 4;
        }
        if (den_reg < 0) {
            den_reg = (den == num) ? num_reg : isel_reload_spill(isel, den, 4, ins);
            if (den_reg < 0) den_reg = 0;
        }

        /* Convention: dividend -> R4:R5:R6:R7, divisor -> R0:R1:R2:R3 */
        RegMove moves[8] = {
            {.dst = 4, .src = num_reg},
            {.dst = 5, .src = num_reg + 1},
            {.dst = 6, .src = num_reg + 2},
            {.dst = 7, .src = num_reg + 3},
            {.dst = 0, .src = den_reg},
            {.dst = 1, .src = den_reg + 1},
            {.dst = 2, .src = den_reg + 2},
            {.dst = 3, .src = den_reg + 3},
        };
        emit_parallel_reg_moves(isel, moves, 8, ins);

        const char *runtime = is_unsigned ? "?C?ULDIV" : "?C?SLDIV";
        isel_emit(isel, "LCALL", runtime, NULL, instr_to_ssa_str(ins));

        /* quotient in R4:R5:R6:R7, remainder in R0:R1:R2:R3 */
        int result_base = want_mod ? 0 : 4;
        int out_size = (size < 4) ? size : 4;

        if (dst_reg < 0) dst_reg = result_base;
        if (dst_reg != result_base) {
            RegMove rm[4];
            for (int k = 0; k < out_size; k++) {
                rm[k].dst = dst_reg + k;
                rm[k].src = result_base + k;
                rm[k].imm = 0;
            }
            emit_parallel_reg_moves(isel, rm, out_size, ins);
        }
        store_spilled_dest_if_needed(isel, ins->dest, dst_reg, out_size, ins);
        return;
    }

    fprintf(stderr, "c51 backend: only 8/16/32-bit DIV/MOD supported (got size=%d)\n", size);
    exit(1);
}

/* select 的 16 位取值: 返回可直接作为指令操作数使用的 lo/hi 字符串。
 * 溢出值在 XDATA 时无法直接寻址 (需 DPTR/MOVX + A), 先暂存到固定 scratch
 * 区 (slot 0..2 -> __c51_lscr + 8..13), 避免多个操作数都占用 A 相互覆盖。 */
static void select_operand_pair(ISelContext* isel, ValueName v, int slot,
                                char* lo, size_t lon, char* hi, size_t hin,
                                Instr* ins) {
    if (!lo || lon == 0 || !hi || hin == 0) return;
    lo[0] = 0; hi[0] = 0;
    int64_t imm = 0;
    if (try_get_value_const(isel, v, &imm)) {
        snprintf(lo, lon, "#%d", (int)(imm & 0xFF));
        snprintf(hi, hin, "#%d", (int)((imm >> 8) & 0xFF));
        return;
    }
    int actual = get_value_size(isel, v);
    if (actual <= 1) {
        const char* l = isel_get_lo_reg(isel, v);
        snprintf(lo, lon, "%s", l ? l : "#0");
        snprintf(hi, hin, "#0");
        return;
    }
    int reg = isel_get_value_reg(isel, v);
    if (reg >= 0 && reg < 8) {
        if (actual >= 3) {
            snprintf(lo, lon, "%s", isel_reg_name(reg));
            snprintf(hi, hin, "%s", isel_reg_name(reg + 1));
        } else {
            snprintf(lo, lon, "%s", isel_reg_name(reg + 1));
            snprintf(hi, hin, "%s", isel_reg_name(reg));
        }
        return;
    }
    if (reg == ACC_REG) {
        snprintf(lo, lon, "A");
        snprintf(hi, hin, "A");
        return;
    }
    const char* sym = NULL;
    if (isel && isel->ctx && isel->ctx->value_to_spill) {
        char* k = int_to_key(v);
        sym = (const char*)dict_get(isel->ctx->value_to_spill, k);
        free(k);
    }
    if (!sym) sym = lookup_value_addr_symbol(isel, v);
    if (!sym) {
        snprintf(lo, lon, "#0");
        snprintf(hi, hin, "#0");
        return;
    }
    if (get_symbol_section_kind(isel, sym) == SEC_XDATA) {
        c51_long_ensure_scratch(isel);
        char ref[64];
        for (int b = 0; b < 2; b++) {
            emit_load_symbol_byte(isel, sym, b, "A", (b == 0) ? ins : NULL);
            c51_long_scratch_ref(8 + slot * 2 + b, ref, sizeof(ref));
            isel_emit(isel, "MOV", ref, "A", NULL);
        }
        c51_long_scratch_ref(8 + slot * 2, lo, lon);
        c51_long_scratch_ref(8 + slot * 2 + 1, hi, hin);
        return;
    }
    snprintf(lo, lon, "%s", sym);
    snprintf(hi, hin, "(%s + 1)", sym);
}

/* select 内联常量 (ssa_pass pass_inline_consts_into_instrs): labels "imm1="/"imm2=" */
static bool select_inline_imm(Instr* ins, int idx, int64_t* out) {
    if (!ins || !ins->labels) return false;
    char key[16];
    snprintf(key, sizeof(key), "imm%d=", idx);
    size_t klen = strlen(key);
    for (Iter it = list_iter(ins->labels); !iter_end(it);) {
        const char* l = (const char*)iter_next(&it);
        if (l && strncmp(l, key, klen) == 0) {
            if (out) *out = strtoll(l + klen, NULL, 10);
            return true;
        }
    }
    return false;
}

void emit_select(ISelContext* isel, Instr* ins, Instr* next) {
    if (!ins->args || ins->args->len < 3) return;
    ValueName cond = *(ValueName*)list_get(ins->args, 0);
    ValueName tv = *(ValueName*)list_get(ins->args, 1);
    ValueName fv = *(ValueName*)list_get(ins->args, 2);

    int64_t tv_inline = 0, fv_inline = 0;
    bool tv_has_inline = select_inline_imm(ins, 1, &tv_inline);
    bool fv_has_inline = select_inline_imm(ins, 2, &fv_inline);
    int size = ins->type ? c51_abi_type_size(ins->type) : get_value_size(isel, ins->dest);
    int tv_size = tv_has_inline ? size : get_value_size(isel, tv);
    int fv_size = fv_has_inline ? size : get_value_size(isel, fv);
    if (tv_size > size) size = tv_size;
    if (fv_size > size) size = fv_size;
    if (size < 1) size = 1;
    if (size == 4) {
        c51_long_ensure_scratch(isel);
        c51_long_prepare_dest(isel, ins, next);
        /* 条件测试: 4 字节按位或 */
        int cond_size = get_value_size(isel, cond);
        if (cond_size == 4) {
            c51_long_read_byte_a(isel, cond, 0, 4, ins);
            c51_long_scratch_ref(12, NULL, 0);
            isel_emit(isel, "MOV", "(" "__c51_lscr" " + 12)", "A", NULL);
            for (int i = 1; i < 4; i++) {
                c51_long_read_byte_a(isel, cond, i, 4, NULL);
                isel_emit(isel, "ORL", "A", "(" "__c51_lscr" " + 12)", NULL);
                isel_emit(isel, "MOV", "(" "__c51_lscr" " + 12)", "A", NULL);
            }
            isel_emit(isel, "MOV", "A", "(" "__c51_lscr" " + 12)", NULL);
        } else if (cond_size == 2) {
            char clo[64], chi[64];
            select_operand_pair(isel, cond, 0, clo, sizeof(clo), chi, sizeof(chi), ins);
            emit_mov(isel, "A", chi, NULL);
            isel_emit(isel, "ORL", "A", clo, NULL);
        } else {
            isel_ensure_in_acc(isel, cond);
        }
        char* l_true = isel_new_label(isel, "Llsel_true");
        char* l_end = isel_new_label(isel, "Llsel_end");
        char lb_true[64], lb_end[64];
        snprintf(lb_true, sizeof(lb_true), "%s:", l_true);
        snprintf(lb_end, sizeof(lb_end), "%s:", l_end);
        isel_emit(isel, "JNZ", l_true, NULL, NULL);
        /* false: dst = fv */
        if (fv_has_inline) c51_long_copy_imm_to_dest(isel, ins, next, fv_inline, 4);
        else c51_long_copy_to_dest(isel, ins, next, fv, 4);
        isel_emit(isel, "SJMP", l_end, NULL, NULL);
        isel_emit(isel, lb_true, NULL, NULL, NULL);
        /* true: dst = tv */
        if (tv_has_inline) c51_long_copy_imm_to_dest(isel, ins, next, tv_inline, 4);
        else c51_long_copy_to_dest(isel, ins, next, tv, 4);
        isel_emit(isel, lb_end, NULL, NULL, NULL);
        free(l_true);
        free(l_end);
        return;
    }
    int dst_reg = alloc_reg_for_value(isel, ins->dest, size);
    int phys_dst_reg = dst_reg;
    bool temp_result = false;
    if (phys_dst_reg < 0 || phys_dst_reg + size - 1 > 7) {
        phys_dst_reg = alloc_temp_reg(isel, ins->dest, size);
        temp_result = phys_dst_reg >= 0;
    }
    if (phys_dst_reg < 0) phys_dst_reg = 0;

    /* �?select 结果直接�?RET 使用时，强制分配�?R6/R7，避�?RET 前额外拷�?*/
    if (next && next->op == IROP_RET && size == 2 && phys_dst_reg != 6) {
        int tv_reg = isel_get_value_reg(isel, tv);
        int fv_reg = isel_get_value_reg(isel, fv);
        /* 确保 tv/fv 的源寄存器不�?R6/R7 范围内（避免覆盖源） */
        bool tv_safe = (tv_reg < 0) || (tv_reg + size - 1 < 6);
        bool fv_safe = (fv_reg < 0) || (fv_reg + size - 1 < 6);
        if (tv_safe && fv_safe) {
            /* 释放旧分配，重新绑定�?R6 */
            if (phys_dst_reg >= 0 && phys_dst_reg <= 7) {
                for (int j = 0; j < size; j++) {
                    if (isel->reg_val[phys_dst_reg + j] == ins->dest)
                        isel->reg_val[phys_dst_reg + j] = 0;
                    isel->reg_busy[phys_dst_reg + j] = false;
                }
            }
            phys_dst_reg = 6;
            dst_reg = 6;
            temp_result = false;
            /* 更新 value_to_reg */
            int* rptr = malloc(sizeof(int));
            *rptr = 6;
            char* key = int_to_key(ins->dest);
            dict_put(isel->ctx->value_to_reg, key, rptr);
            isel->reg_busy[6] = true; isel->reg_val[6] = ins->dest;
            isel->reg_busy[7] = true; isel->reg_val[7] = ins->dest;
        }
    }

    const char* dst_lo = isel_reg_name(phys_dst_reg + (size == 2 ? 1 : 0));
    const char* dst_hi = isel_reg_name(phys_dst_reg);

    char* l_true = isel_new_label(isel, "Lsel_true");
    char* l_end = isel_new_label(isel, "Lsel_end");
    char lb_true[64], lb_end[64];
    snprintf(lb_true, sizeof(lb_true), "%s:", l_true);
    snprintf(lb_end, sizeof(lb_end), "%s:", l_end);

    /* 先准备三个操作数 (XDATA 溢出值暂存到 scratch), 再做条件测试, 避免
     * 取值时的 MOVX 载入覆盖条件结果 A。 */
    char c_lo[64], c_hi[64], t_lo[64], t_hi[64], f_lo[64], f_hi[64];
    select_operand_pair(isel, cond, 0, c_lo, sizeof(c_lo), c_hi, sizeof(c_hi), ins);
    select_operand_pair(isel, tv, 1, t_lo, sizeof(t_lo), t_hi, sizeof(t_hi), NULL);
    select_operand_pair(isel, fv, 2, f_lo, sizeof(f_lo), f_hi, sizeof(f_hi), NULL);
    if (tv_has_inline) {
        snprintf(t_lo, sizeof(t_lo), "#%d", (int)(tv_inline & 0xFF));
        snprintf(t_hi, sizeof(t_hi), "#%d", (int)((tv_inline >> 8) & 0xFF));
    }
    if (fv_has_inline) {
        snprintf(f_lo, sizeof(f_lo), "#%d", (int)(fv_inline & 0xFF));
        snprintf(f_hi, sizeof(f_hi), "#%d", (int)((fv_inline >> 8) & 0xFF));
    }

    if (get_value_size(isel, cond) >= 2) {
        if (strcmp(c_hi, "A") != 0) emit_mov(isel, "A", c_hi, NULL);
        isel_emit(isel, "ORL", "A", c_lo, NULL);
    } else if (strcmp(c_lo, "A") != 0) {
        emit_mov(isel, "A", c_lo, NULL);
    }

    const char* src_tv_lo = t_lo;
    const char* src_tv_hi = t_hi;
    const char* src_fv_lo = f_lo;
    const char* src_fv_hi = f_hi;

    bool need_temp_tv = (strcmp(src_tv_lo, "A") == 0) || (strcmp(src_tv_lo, dst_lo) == 0);
    bool need_temp_fv = (strcmp(src_fv_lo, "A") == 0) || (strcmp(src_fv_lo, dst_lo) == 0);
    if (size == 2) {
        need_temp_tv = need_temp_tv || (strcmp(src_tv_hi, "A") == 0) || (strcmp(src_tv_hi, dst_hi) == 0) ||
                       (strcmp(src_tv_lo, dst_hi) == 0) || (strcmp(src_tv_hi, dst_lo) == 0);
        need_temp_fv = need_temp_fv || (strcmp(src_fv_hi, "A") == 0) || (strcmp(src_fv_hi, dst_hi) == 0) ||
                       (strcmp(src_fv_lo, dst_hi) == 0) || (strcmp(src_fv_hi, dst_lo) == 0);
    }

    int tr_tv = -1, tr_fv = -1;
    const char* tv_lo_src = src_tv_lo;
    const char* tv_hi_src = src_tv_hi;
    const char* fv_lo_src = src_fv_lo;
    const char* fv_hi_src = src_fv_hi;

    if (need_temp_tv) {
        tr_tv = alloc_temp_reg(isel, tv, size);
        if (tr_tv >= 0) {
            tv_lo_src = isel_reg_name(tr_tv + (size == 2 ? 1 : 0));
            tv_hi_src = isel_reg_name(tr_tv);
            if (size == 2) isel_emit(isel, "MOV", tv_hi_src, src_tv_hi, NULL);
            isel_emit(isel, "MOV", tv_lo_src, src_tv_lo, NULL);
        }
    }
    if (need_temp_fv) {
        tr_fv = alloc_temp_reg(isel, fv, size);
        if (tr_fv >= 0) {
            fv_lo_src = isel_reg_name(tr_fv + (size == 2 ? 1 : 0));
            fv_hi_src = isel_reg_name(tr_fv);
            if (size == 2) isel_emit(isel, "MOV", fv_hi_src, src_fv_hi, NULL);
            isel_emit(isel, "MOV", fv_lo_src, src_fv_lo, NULL);
        }
    }

    isel_emit(isel, "JNZ", l_true, NULL, NULL);
    emit_mov(isel, dst_lo, fv_lo_src, ins);
    if (size == 2) emit_mov(isel, dst_hi, fv_hi_src, NULL);
    isel_emit(isel, "SJMP", l_end, NULL, NULL);
    isel_emit(isel, lb_true, NULL, NULL, NULL);
    emit_mov(isel, dst_lo, tv_lo_src, ins);
    if (size == 2) emit_mov(isel, dst_hi, tv_hi_src, NULL);
    isel_emit(isel, lb_end, NULL, NULL, NULL);

    store_spilled_dest_if_needed(isel, ins->dest, phys_dst_reg, size, ins);

    if (tr_tv >= 0) free_temp_reg(isel, tr_tv, size);
    if (tr_fv >= 0) free_temp_reg(isel, tr_fv, size);
    if (temp_result) free_temp_reg(isel, phys_dst_reg, size);

    free(l_true); free(l_end);
}

/* 直接 4 字节转换: 源在内存/寄存器/常量时直接搬到目标，避免 scratch 往返 */
static bool emit_long_cast_direct4(ISelContext* isel, Instr* ins, ValueName src,
                                   int src_size, bool sign_extend) {
    int64_t imm = 0;
    if (try_get_value_const(isel, src, &imm)) {
        uint64_t v = (uint64_t)imm;
        uint64_t mask = (src_size >= 4) ? 0xFFFFFFFFULL : ((1ULL << (src_size * 8)) - 1);
        v &= mask;
        if (sign_extend && src_size < 4 && (v & (1ULL << (src_size * 8 - 1))))
            v |= ~mask;
        c51_long_copy_imm_to_dest(isel, ins, NULL, (int64_t)v, 4);
        return true;
    }
    int sreg = isel_get_value_reg(isel, src);
    bool src_is_reg = (sreg >= 0 && sreg < 8);
    char ops[4][192];
    if (!src_is_reg) {
        if (sreg == ACC_REG) return false;
        if (sreg != SPILL_REG && !lookup_value_addr_symbol(isel, src)) return false;
        for (int i = 0; i < src_size; i++) {
            resolve_value_byte_operand(isel, src, i, ops[i], sizeof(ops[i]));
            if (!ops[i][0] || strcmp(ops[i], "A") == 0) return false;
        }
    }
    int dreg = c51_long_prepare_dest_width(isel, ins, NULL, 4);
    if (dreg == SPILL_REG) {
        /* ok */
    } else if (dreg >= 0 && dreg + 3 <= 7) {
        if (src_is_reg) return false; /* 寄存器->寄存器由上面的并行搬运处理 */
    } else {
        return false;
    }
    const char* dsym = NULL;
    if (dreg == SPILL_REG) {
        dsym = lookup_value_addr_symbol(isel, ins->dest);
        if (!dsym) return false;
    }
    if (src_is_reg) {
        for (int i = 0; i < src_size; i++) {
            int r;
            if (src_size == 2) r = (i == 0) ? sreg + 1 : sreg;
            else if (src_size >= 3) r = sreg + i;
            else r = sreg;
            if (r < 0 || r >= 8) return false;
            const char* rn = isel_reg_name(r);
            if (dreg == SPILL_REG)
                emit_store_symbol_byte(isel, dsym, i, rn, (i == 0) ? ins : NULL);
            else
                emit_mov(isel, isel_reg_name(dreg + i), rn, (i == 0) ? ins : NULL);
        }
    } else {
        for (int i = 0; i < src_size; i++) {
            if (dreg == SPILL_REG)
                emit_store_symbol_byte(isel, dsym, i, ops[i], (i == 0) ? ins : NULL);
            else
                emit_mov(isel, isel_reg_name(dreg + i), ops[i], (i == 0) ? ins : NULL);
        }
    }
    if (src_size < 4) {
        if (sign_extend) {
            char top[192];
            if (src_is_reg) {
                int r;
                if (src_size == 2) r = sreg;
                else if (src_size >= 3) r = sreg + (src_size - 1);
                else r = sreg;
                snprintf(top, sizeof(top), "%s", isel_reg_name(r));
            } else {
                snprintf(top, sizeof(top), "%s", ops[src_size - 1]);
            }
            emit_mov(isel, "A", top, NULL);
            isel_emit(isel, "RLC", "A", NULL, NULL);   /* C = A.7 (1B); SUBB A,ACC 得 0/0xFF */
            isel_emit(isel, "SUBB", "A", "ACC", NULL);
            for (int i = src_size; i < 4; i++) {
                if (dreg == SPILL_REG)
                    emit_store_symbol_byte(isel, dsym, i, "A", NULL);
                else
                    emit_mov(isel, isel_reg_name(dreg + i), "A", NULL);
            }
        } else {
            for (int i = src_size; i < 4; i++) {
                if (dreg == SPILL_REG)
                    emit_store_symbol_imm_byte(isel, dsym, i, 0, (i == src_size) ? ins : NULL);
                else
                    emit_mov(isel, isel_reg_name(dreg + i), "#0",
                             (i == src_size) ? ins : NULL);
            }
        }
    }
    if (dreg >= 0 && dreg < 8)
        for (int j = 0; j < 4; j++) isel->reg_val[dreg + j] = ins->dest;
    return true;
}

/* long -> 窄类型截断: 直接取低 dst_size 字节, 避免 scratch 往返 */
static bool emit_long_trunc_direct(ISelContext* isel, Instr* ins, ValueName src, int dst_size) {
    int sreg = isel_get_value_reg(isel, src);
    bool src_is_reg = (sreg >= 0 && sreg < 8);
    char ops[2][192];
    if (!src_is_reg) {
        if (sreg == ACC_REG) return false;
        if (sreg != SPILL_REG && !lookup_value_addr_symbol(isel, src)) return false;
        for (int i = 0; i < dst_size; i++) {
            resolve_value_byte_operand(isel, src, i, ops[i], sizeof(ops[i]));
            if (!ops[i][0] || strcmp(ops[i], "A") == 0) return false;
        }
    }
    int dreg = c51_long_prepare_dest_width(isel, ins, NULL, dst_size);
    if (dreg != SPILL_REG && !(dreg >= 0 && dreg + dst_size - 1 <= 7)) return false;
    const char* dsym = NULL;
    if (dreg == SPILL_REG) {
        dsym = lookup_value_addr_symbol(isel, ins->dest);
        if (!dsym) return false;
    }
    for (int i = 0; i < dst_size; i++) {
        char tmp[192];
        const char* src_op;
        if (src_is_reg) {
            int r = sreg + i;
            if (r >= 8) return false;
            snprintf(tmp, sizeof(tmp), "%s", isel_reg_name(r));
            src_op = tmp;
        } else {
            src_op = ops[i];
        }
        if (dreg == SPILL_REG) {
            emit_store_symbol_byte(isel, dsym, i, src_op, (i == 0) ? ins : NULL);
        } else {
            int dr = (dst_size == 2) ? ((i == 0) ? dreg + 1 : dreg) : dreg;
            emit_mov(isel, isel_reg_name(dr), src_op, (i == 0) ? ins : NULL);
        }
    }
    if (dreg >= 0 && dreg < 8)
        for (int j = 0; j < dst_size; j++) isel->reg_val[dreg + j] = ins->dest;
    return true;
}

static void emit_long_cast(ISelContext* isel, Instr* ins, ValueName src,
                           int src_size, int dst_size, bool sign_extend) {
    if (dst_size > 4) dst_size = 4;
    if (dst_size < 1) dst_size = 1;
    if (src_size < 1) src_size = 1;
    if (src_size > 4) src_size = 4;

    /* 寄存器源 -> 4 字节目标: 并行寄存器搬运 (处理重叠并避免暂存转发) */
    {
        int64_t imm = 0;
        bool is_const = try_get_value_const(isel, src, &imm);
        if (!is_const && dst_size == 4) {
            int sreg = isel_get_value_reg(isel, src);
            if (sreg >= 0 && sreg < 8) {
                int dreg = c51_long_prepare_dest_width(isel, ins, NULL, 4);
                if (dreg >= 0 && dreg + 3 <= 7) {
                    RegMove moves[4];
                    int nmv = 0;
                    bool ok = true;
                    for (int i = 0; i < src_size; i++) {
                        int r;
                        if (src_size == 2) r = (i == 0) ? sreg + 1 : sreg;
                        else if (src_size >= 3) r = sreg + i;
                        else r = sreg;
                        if (r < 0 || r >= 8) { ok = false; break; }
                        moves[nmv++] = (RegMove){ .dst = dreg + i, .src = r };
                    }
                    if (ok) {
                        emit_parallel_reg_moves(isel, moves, nmv, ins);
                        if (src_size < 4) {
                            if (sign_extend) {
                                const char* top = isel_reg_name(dreg + (src_size - 1));
                                emit_mov(isel, "A", top, NULL);
                                isel_emit(isel, "MOV", "C", "ACC.7", NULL);
                                isel_emit(isel, "MOV", "A", "#0", NULL);
                                isel_emit(isel, "SUBB", "A", "#0", NULL);
                                for (int i = src_size; i < 4; i++) {
                                    emit_mov(isel, isel_reg_name(dreg + i), "A", NULL);
                                }
                            } else {
                                for (int i = src_size; i < 4; i++) {
                                    emit_mov(isel, isel_reg_name(dreg + i), "#0",
                                             (i == src_size) ? ins : NULL);
                                }
                            }
                        }
                        for (int j = 0; j < 4; j++) isel->reg_val[dreg + j] = ins->dest;
                        return;
                    }
                }
            }
        }
    }

    if (dst_size == 4 && emit_long_cast_direct4(isel, ins, src, src_size, sign_extend))
        return;
    if (src_size == 4 && dst_size <= 2 && emit_long_trunc_direct(isel, ins, src, dst_size))
        return;

    c51_long_ensure_scratch(isel);
    for (int i = 0; i < dst_size; i++) {
        c51_long_read_byte_a(isel, src, i, dst_size, (i == 0) ? ins : NULL);
        char ref[64];
        c51_long_scratch_ref(i, ref, sizeof(ref));
        isel_emit(isel, "MOV", ref, "A", NULL);
    }
    c51_long_prepare_dest_width(isel, ins, NULL, dst_size);
    for (int i = 0; i < dst_size; i++) {
        char ref[64];
        c51_long_scratch_ref(i, ref, sizeof(ref));
        isel_emit(isel, "MOV", "A", ref, NULL);
        c51_long_store_a_to_loc(isel, ins->dest, dst_size, i, NULL);
    }
}

void emit_simple_cast(ISelContext* isel, Instr* ins, bool sign_extend) {
    ValueName src = get_src1_value(ins);
    int src_size = get_value_size(isel, src);
    int dst_size = ins->type ? c51_abi_type_size(ins->type) : src_size;
    if (dst_size == 4 || src_size == 4) {
        emit_long_cast(isel, ins, src, src_size, dst_size, sign_extend);
        return;
    }
    int assigned = get_raw_assigned_dest_reg(isel, ins->dest);
    int dst_reg = -1;
    if (assigned >= 0 && assigned + dst_size - 1 < 8) {
        dst_reg = assigned;
    } else {
        dst_reg = alloc_reg_for_value(isel, ins->dest, dst_size);
        if (dst_reg < 0 && assigned >= 0) {
            dst_reg = assigned;
        }
    }

    if (dst_reg >= 0 && dst_reg + dst_size - 1 < 8) {
        for (int j = 0; j < dst_size; j++) {
            isel->reg_busy[dst_reg + j] = true;
        }
    }

    /* When dst is spilled, isel_reg_name(SPILL_REG) falls back to "R7" which
     * corrupts live registers. For spilled dst, write directly to the spill
     * symbol address using only the A register as scratch (avoids temp-reg
     * conflicts with live phi variables). */
    if (dst_reg < 0 || dst_reg + dst_size - 1 > 7) {
        const char* spill_sym = lookup_value_addr_symbol(isel, ins->dest);
        if (spill_sym && dst_size == 2) {
            const char* src_lo = isel_get_lo_reg(isel, src);

            if (src_size == 2 && sign_extend) {
                const char* src_hi = isel_get_hi_reg(isel, src);
                emit_store_symbol_byte(isel, spill_sym, 0, src_lo, ins);
                emit_store_symbol_byte(isel, spill_sym, 1, src_hi, NULL);
            } else if (src_size == 2) {
                emit_store_symbol_byte(isel, spill_sym, 0, src_lo, ins);
                if (ins->op == IROP_ZEXT) {
                    emit_store_symbol_imm_byte(isel, spill_sym, 1, 0, NULL);
                } else {
                    const char* src_hi = isel_get_hi_reg(isel, src);
                    emit_store_symbol_byte(isel, spill_sym, 1, src_hi, NULL);
                }
            } else if (sign_extend) {
                emit_mov(isel, "A", src_lo, ins);
                emit_store_symbol_byte(isel, spill_sym, 0, "A", NULL);
                isel_emit(isel, "RLC", "A", NULL, NULL);   /* C = A.7 (1B); SUBB A,ACC 得 0/0xFF */
                isel_emit(isel, "SUBB", "A", "ACC", NULL);
                emit_store_symbol_byte(isel, spill_sym, 1, "A", NULL);
            } else {
                emit_store_symbol_byte(isel, spill_sym, 0, src_lo, ins);
                emit_store_symbol_imm_byte(isel, spill_sym, 1, 0, NULL);
            }
            return;
        }
        /* Fallback: use a temp reg (not ideal but prevents isel_reg_name crash) */
        int phys_dst_reg = alloc_temp_reg(isel, ins->dest, dst_size);
        bool temp_result = phys_dst_reg >= 0;
        if (phys_dst_reg < 0) phys_dst_reg = 0;

        const char* dst_lo = isel_reg_name(phys_dst_reg + (dst_size == 2 ? 1 : 0));
        const char* dst_hi = isel_reg_name(phys_dst_reg);
        const char* src_lo = isel_get_lo_reg(isel, src);

        emit_mov(isel, dst_lo, src_lo, ins);
        if (dst_size == 2) {
            if (src_size == 2) {
                emit_mov(isel, dst_hi, isel_get_hi_reg(isel, src), NULL);
            } else if (sign_extend) {
                emit_mov(isel, "A", dst_lo, NULL);
                isel_emit(isel, "RLC", "A", NULL, NULL);   /* C = A.7 (1B); SUBB A,ACC 得 0/0xFF */
                isel_emit(isel, "SUBB", "A", "ACC", NULL);
                emit_mov(isel, dst_hi, "A", NULL);
            } else {
                emit_mov(isel, dst_hi, "#0", NULL);
            }
        }
        if (phys_dst_reg >= 0 && phys_dst_reg + dst_size - 1 < 8) {
            for (int j = 0; j < dst_size; j++) {
                isel->reg_val[phys_dst_reg + j] = ins->dest;
            }
        }
        store_spilled_dest_if_needed(isel, ins->dest, phys_dst_reg, dst_size, ins);
        if (temp_result) free_temp_reg(isel, phys_dst_reg, dst_size);
        return;
    }

    /* Normal case: dst is in a physical register pair */
    const char* dst_lo = isel_reg_name(dst_reg + (dst_size == 2 ? 1 : 0));
    const char* dst_hi = isel_reg_name(dst_reg);
    const char* src_lo = isel_get_lo_reg(isel, src);

    emit_mov(isel, dst_lo, src_lo, ins);
    if (dst_size == 2) {
        if (src_size == 2 && sign_extend) {
            /* SEXT 2→2: propagate hi byte as-is (sign already in place) */
            const char* src_hi = isel_get_hi_reg(isel, src);
            /* Guard: if dst_lo overwrote src_hi, use dst_lo instead */
            const char* safe_src_hi = (src_hi && dst_lo && strcmp(dst_lo, src_hi) == 0)
                                      ? dst_lo : src_hi;
            emit_mov(isel, dst_hi, safe_src_hi, NULL);
        } else if (src_size == 2 && !sign_extend) {
            if (ins->op == IROP_ZEXT) {
                /* ZEXT 2→2: hi byte is always 0 (zero-extension semantic).
                 * We cannot rely on the source's hi-reg being correct when
                 * the source value's linscan size differs from its inferred
                 * type size (e.g. phi-of-uchar typed as int). */
                emit_mov(isel, dst_hi, "#0", NULL);
            } else {
                /* BITCAST/INTTOPTR/PTRTOINT 2→2: 复制完整 16 位 (高字节保留) */
                const char* src_hi = isel_get_hi_reg(isel, src);
                const char* safe_src_hi = (src_hi && dst_lo && strcmp(dst_lo, src_hi) == 0)
                                          ? dst_lo : src_hi;
                emit_mov(isel, dst_hi, safe_src_hi, NULL);
            }
        } else if (sign_extend) {
            /* Use dst_lo (already a copy of src_lo) so sign check is safe
             * even when dst_hi == src_lo (original src value not clobbered). */
            emit_mov(isel, "A", dst_lo, NULL);
            isel_emit(isel, "RLC", "A", NULL, NULL);   /* C = A.7 (1B); SUBB A,ACC 得 0/0xFF */
            isel_emit(isel, "SUBB", "A", "ACC", NULL);
            emit_mov(isel, dst_hi, "A", NULL);
        } else {
            emit_mov(isel, dst_hi, "#0", NULL);
        }
    }

    if (dst_reg >= 0 && dst_reg + dst_size - 1 < 8) {
        for (int j = 0; j < dst_size; j++) {
            isel->reg_val[dst_reg + j] = ins->dest;
        }
    }

    store_spilled_dest_if_needed(isel, ins->dest, dst_reg, dst_size, ins);
}

void emit_sub(ISelContext* isel, Instr* ins, Instr* next) {
    ValueName src1 = get_src1_value(ins);
    int size = ins->type ? c51_abi_type_size(ins->type) : 1;
    if (size == 4) {
        c51_long_emit_binop(isel, ins, next, C51_LONG_OP_SUB);
        return;
    }
    int src1_size = get_value_size(isel, src1);
    int64_t imm_val;
    bool src2_is_imm = is_imm_operand(ins, &imm_val);
    ValueName src2 = src2_is_imm ? -1 : get_src2_value(ins);
    const char* src2_sym = (!src2_is_imm) ? lookup_value_addr_symbol(isel, src2) : NULL;
    bool src2_spilled_mem = (!src2_is_imm) && src2_sym && isel_get_value_reg(isel, src2) == SPILL_REG;

    int dst_reg = alloc_dest_reg(isel, ins, next, size, true);
    bool spill_dest = isel_value_is_spilled(isel, ins->dest);
    int phys_dst_reg = dst_reg;
    bool temp_result = false;
    if (!spill_dest && (phys_dst_reg < 0 || phys_dst_reg + size - 1 > 7)) {
        phys_dst_reg = alloc_temp_reg(isel, ins->dest, size);
        temp_result = phys_dst_reg >= 0;
    }

    /* If next instruction is RET, write result directly into return registers R7/R6
     * to avoid an extra MOV copy after the subtraction. */
    int ret_size_sub = (next && next->op == IROP_RET && next->type)
                       ? c51_abi_type_size(next->type) : 0;
    bool direct_to_ret = false;
    if (next && next->op == IROP_RET && !temp_result) {
        int ret_phys = (ret_size_sub == 2 || size == 2) ? 6 : 7;
        if (phys_dst_reg != ret_phys) {
            /* Safety: don't redirect if src1 overlaps R6/R7 (would corrupt read) */
            int src1_base = isel_get_value_reg(isel, src1);
            bool src1_safe = (src1_base < 0) || (src1_base + src1_size - 1 < 6);
            if (src1_safe) {
                phys_dst_reg = ret_phys;
                direct_to_ret = true;
            }
        }
    }

    bool direct_spill_write = spill_dest && !direct_to_ret && !temp_result;
    const char* direct_spill_sym = direct_spill_write ? lookup_value_addr_symbol(isel, ins->dest) : NULL;
    if (!direct_spill_write && phys_dst_reg < 0) phys_dst_reg = 0;

    const char* dst_lo = direct_spill_write ? NULL : isel_reg_name(phys_dst_reg + (size == 2 ? 1 : 0));
    const char* src1_hi_preserved = NULL;
    const char* src2_hi_preserved = NULL;
    int src1_hi_tmp = -1;
    int src2_hi_tmp = -1;
    int src2_size = (!src2_is_imm) ? get_value_size(isel, src2) : 0;

    if (size == 2) {
        if (src1_size == 2) {
            int src1_base_reg = isel_get_value_reg(isel, src1);
            const char* src1_hi = (src1_base_reg >= 0) ? isel_reg_name(src1_base_reg) : NULL;
            if (dst_lo && src1_hi && strcmp(dst_lo, src1_hi) == 0) {
                src1_hi_tmp = alloc_temp_reg(isel, -1, 1);
                src1_hi_preserved = (src1_hi_tmp >= 0) ? isel_reg_name(src1_hi_tmp) : "B";
                emit_mov(isel, src1_hi_preserved, src1_hi, NULL);
            }
        }
        if (!src2_is_imm && !src2_spilled_mem && src2_size == 2) {
            int src2_base_reg = isel_get_value_reg(isel, src2);
            const char* src2_hi = (src2_base_reg >= 0) ? isel_reg_name(src2_base_reg) : NULL;
            if (dst_lo && src2_hi && strcmp(dst_lo, src2_hi) == 0) {
                src2_hi_tmp = alloc_temp_reg(isel, -1, 1);
                src2_hi_preserved = (src2_hi_tmp >= 0) ? isel_reg_name(src2_hi_tmp) : "B";
                emit_mov(isel, src2_hi_preserved, src2_hi, NULL);
            }
        }
    }

    /* 检�?src2 是否�?IDATA spill: 如果是，可以直接�?SUBB A, sym 避免中转 B */
    bool src2_idata_direct_sub = false;
    if (src2_spilled_mem && src2_sym) {
        SectionKind src2_sec_sub = get_symbol_section_kind(isel, src2_sym);
        src2_idata_direct_sub = (src2_sec_sub == SEC_IDATA);
    }
    /* 16-bit sub-1 special case: use DEC Rlo; JNZ skip; DEC Rhi; skip:
     * This matches the compact pattern keil generates and avoids CLR C + SUBB pair. */
    if (!direct_spill_write && size == 2 && src2_is_imm && imm_val == 1 && src1_size == 2 && !src2_spilled_mem) {
        char s1lo_buf[192], s1hi_buf[192];
        resolve_value_byte_operand(isel, src1, 0, s1lo_buf, sizeof(s1lo_buf));
        resolve_value_byte_operand(isel, src1, 1, s1hi_buf, sizeof(s1hi_buf));
        const char* src1_hi = src1_hi_preserved ? src1_hi_preserved : s1hi_buf;
        const char* dst_hi = isel_reg_name(phys_dst_reg);

        /* Copy src to dst first (in-place DEC is safe when dst == src) */
        if (strcmp(dst_lo, s1lo_buf) != 0) {
            emit_mov(isel, dst_lo, s1lo_buf, ins);
        }
        if (strcmp(dst_hi, src1_hi) != 0) {
            emit_mov(isel, dst_hi, src1_hi, ins);
        }

        char* l_skip = isel_new_label(isel, "Ldec16_skip");
        char lb_skip[64];
        snprintf(lb_skip, sizeof(lb_skip), "%s:", l_skip);

        char* ssa = instr_to_ssa_str(ins);
        /* DEC low byte */
        isel_emit(isel, "DEC", dst_lo, NULL, ssa);
        free(ssa);
        /* If dst_lo wrapped from 0x00 to 0xFF, borrow occurred �?DEC high byte
         * CJNE Rlo, #255, skip  �?jumps to skip if Rlo != 0xFF, falls through if Rlo == 0xFF */
        {
            char cjne_arg2[64];
            snprintf(cjne_arg2, sizeof(cjne_arg2), "#255,%s", l_skip);
            isel_emit(isel, "CJNE", dst_lo, cjne_arg2, NULL);
        }
        isel_emit(isel, "DEC", dst_hi, NULL, NULL);
        isel_emit(isel, lb_skip, NULL, NULL, NULL);
        free(l_skip);

        store_spilled_dest_if_needed(isel, ins->dest, phys_dst_reg, size, ins);
        if (src1_hi_tmp >= 0) free_temp_reg(isel, src1_hi_tmp, 1);
        if (src2_hi_tmp >= 0) free_temp_reg(isel, src2_hi_tmp, 1);
        if (next && next->op == IROP_RET) {
            int ret_size = next->type ? c51_abi_type_size(next->type) : 1;
            if (!direct_to_ret) {
                const char* ret_lo = isel_reg_name(phys_dst_reg + 1);
                const char* ret_hi = isel_reg_name(phys_dst_reg);
                if (strcmp(ret_lo, "R7") != 0) emit_mov(isel, "R7", ret_lo, ins);
                if (ret_size == 2 && strcmp(ret_hi, "R6") != 0) emit_mov(isel, "R6", ret_hi, ins);
            }
            if (isel->ctx && isel->ctx->value_to_reg) {
                int* reg_num = malloc(sizeof(int));
                *reg_num = 6;
                char* key = int_to_key(ins->dest);
                dict_put(isel->ctx->value_to_reg, key, reg_num);
            }
            isel->reg_busy[6] = true;
            isel->reg_busy[7] = true;
            isel->reg_val[6] = ins->dest;
            isel->reg_val[7] = ins->dest;
        }
        if (temp_result) free_temp_reg(isel, phys_dst_reg, size);
        return;
    }

    /* 8-bit -1 常量: DEC Rn 直接写回 */
    if (!direct_spill_write && !direct_to_ret && !(next && next->op == IROP_RET) &&
        size == 1 && src2_is_imm && phys_dst_reg >= 0 &&
        (((int)(imm_val & 0xFF)) == 1 || ((int)(imm_val & 0xFF)) == 255)) {
        int imm_low = (int)(imm_val & 0xFF);
        const char* d = isel_reg_name(phys_dst_reg);
        const char* s1 = isel_get_lo_reg(isel, src1);
        if (!s1 || strcmp(s1, d) != 0) emit_mov(isel, d, s1, ins);
        isel_emit(isel, imm_low == 1 ? "DEC" : "INC", d, NULL, NULL);
        store_spilled_dest_if_needed(isel, ins->dest, phys_dst_reg, size, ins);
        if (temp_result) free_temp_reg(isel, phys_dst_reg, size);
        return;
    }

    /* src2_spilled_mem 且非 IDATA 直接：预加载 B (IDATA 直接时在 SUBB 指令中使�?sym 字面�? */
    if (src2_spilled_mem && !src2_idata_direct_sub) {
        emit_load_symbol_byte(isel, src2_sym, 0, "B", NULL);
    }
    /* 延迟解析 src1_lo (XDATA 溢出槽需 MOVX 载入 A, 必须在 B 预载之后) */
    const char* src1_lo = isel_get_lo_reg(isel, src1);
    emit_mov(isel, "A", src1_lo, ins);

    if (src2_is_imm) {
        int imm_low = (int)(imm_val & 0xFF);
        if (imm_low == 1 && size == 1) {
            char* ssa = instr_to_ssa_str(ins);
            isel_emit(isel, "DEC", "A", NULL, ssa);
            free(ssa);
        } else if (imm_low == 2 && size == 1) {
            char* ssa = instr_to_ssa_str(ins);
            isel_emit(isel, "DEC", "A", NULL, ssa);
            free(ssa);
            isel_emit(isel, "DEC", "A", NULL, NULL);
        } else {
            isel_emit(isel, "CLR", "C", NULL, NULL);
            char imm_str[16];
            snprintf(imm_str, sizeof(imm_str), "#%d", imm_low);
            char* ssa = instr_to_ssa_str(ins);
            isel_emit(isel, "SUBB", "A", imm_str, ssa);
            free(ssa);
        }
    } else {
        isel_emit(isel, "CLR", "C", NULL, NULL);
        char* ssa = instr_to_ssa_str(ins);
        if (src2_spilled_mem) {
            if (src2_idata_direct_sub) {
                /* IDATA 直接地址：SUBB A, sym */
                isel_emit(isel, "SUBB", "A", src2_sym, ssa);
            } else {
                isel_emit(isel, "SUBB", "A", "B", ssa);
            }
        } else {
            const char* src2_lo = isel_get_lo_reg(isel, src2);
            isel_emit(isel, "SUBB", "A", src2_lo, ssa);
        }
        free(ssa);
    }

    if (direct_spill_write) {
        store_acc_to_spilled_dest_if_needed(isel, ins->dest, 0, ins);
    } else {
        emit_mov(isel, dst_lo, "A", ins);
    }

    if (size == 2) {
        const char* dst_hi = direct_spill_write ? NULL : isel_reg_name(phys_dst_reg);

        if (src1_size == 2) {
            const char* src1_hi = src1_hi_preserved ? src1_hi_preserved : isel_get_hi_reg(isel, src1);
            emit_mov(isel, "A", src1_hi, ins);
        } else {
            emit_mov(isel, "A", "#0", ins);
        }

        if (src2_is_imm) {
            char imm_str[16];
            snprintf(imm_str, sizeof(imm_str), "#%d", (int)((imm_val >> 8) & 0xFF));
            isel_emit(isel, "SUBB", "A", imm_str, NULL);
        } else {
            if (src2_size == 2) {
                if (src2_spilled_mem) {
                    if (src2_idata_direct_sub) {
                        /* IDATA 直接：SUBB A, (sym+1) */
                        char ref[256];
                        snprintf(ref, sizeof(ref), "(%s + 1)", src2_sym);
                        isel_emit(isel, "SUBB", "A", ref, NULL);
                    } else {
                        if (dst_hi) {
                            emit_mov(isel, dst_hi, "A", NULL);
                        } else if (direct_spill_sym) {
                            store_acc_to_spilled_dest_if_needed(isel, ins->dest, 1, NULL);
                        }
                        emit_load_symbol_byte(isel, src2_sym, 1, "B", NULL);
                        if (dst_hi) {
                            emit_mov(isel, "A", dst_hi, NULL);
                        } else if (direct_spill_sym) {
                            emit_load_symbol_byte(isel, direct_spill_sym, 1, "A", NULL);
                        }
                        isel_emit(isel, "SUBB", "A", "B", NULL);
                    }
                } else {
                    const char* src2_hi = src2_hi_preserved ? src2_hi_preserved : isel_get_hi_reg(isel, src2);
                    isel_emit(isel, "SUBB", "A", src2_hi, NULL);
                }
            } else {
                isel_emit(isel, "SUBB", "A", "#0", NULL);
            }
        }

        if (direct_spill_write) {
            store_acc_to_spilled_dest_if_needed(isel, ins->dest, 1, ins);
        } else {
            emit_mov(isel, dst_hi, "A", ins);
        }
    }

    if (!direct_spill_write) {
        store_spilled_dest_if_needed(isel, ins->dest, phys_dst_reg, size, ins);
    }

    if (src1_hi_tmp >= 0) free_temp_reg(isel, src1_hi_tmp, 1);
    if (src2_hi_tmp >= 0) free_temp_reg(isel, src2_hi_tmp, 1);

    if (next && next->op == IROP_RET) {
        int ret_size = next->type ? c51_abi_type_size(next->type) : 1;
        if (!direct_to_ret) {
            /* Fallback: result is already in phys_dst_reg, emit copy if needed */
            const char* ret_lo = NULL;
            const char* ret_hi = NULL;
            if (phys_dst_reg >= 0) {
                ret_lo = isel_reg_name(phys_dst_reg + (size == 2 ? 1 : 0));
                ret_hi = isel_reg_name(phys_dst_reg);
            } else {
                ret_lo = isel_get_lo_reg(isel, ins->dest);
                ret_hi = isel_get_hi_reg(isel, ins->dest);
            }
            if (ret_lo && strcmp(ret_lo, "R7") != 0) {
                emit_mov(isel, "R7", ret_lo, ins);
            }
            if (ret_size == 2) {
                if (size == 2) {
                    if (ret_hi && strcmp(ret_hi, "R6") != 0) {
                        emit_mov(isel, "R6", ret_hi, ins);
                    }
                } else {
                    emit_mov(isel, "R6", "#00H", ins);
                }
            }
        }
        /* direct_to_ret: result was written directly to R7/R6, no copy needed */
        if (isel->ctx && isel->ctx->value_to_reg) {
            int* reg_num = malloc(sizeof(int));
            *reg_num = (size == 2) ? 6 : 7;
            char* key = int_to_key(ins->dest);
            dict_put(isel->ctx->value_to_reg, key, reg_num);
        }
        if (size == 2) {
            isel->reg_busy[6] = true;
            isel->reg_busy[7] = true;
            isel->reg_val[6] = ins->dest;
            isel->reg_val[7] = ins->dest;
        } else {
            isel->reg_busy[7] = true;
            isel->reg_val[7] = ins->dest;
        }
    }

    if (temp_result) {
        free_temp_reg(isel, phys_dst_reg, size);
    }
}

void emit_trunc(ISelContext* isel, Instr* ins) {
    ValueName src = get_src1_value(ins);
    int src_size = get_value_size(isel, src);

    {
        Func* func = (isel && isel->ctx) ? isel->ctx->current_func : NULL;
        ValueName seen_values[16];
        Instr* src_def = func ? find_def_instr_in_func(func, src) : NULL;
        if (src_def && src_def->op == IROP_OR) {
            ValueName lhs = get_src1_value(src_def);
            ValueName rhs = get_src2_value(src_def);
            Instr* lhs_def = find_def_instr_in_func(func, lhs);
            Instr* rhs_def = find_def_instr_in_func(func, rhs);
            if (lhs_def && rhs_def &&
                ((lhs_def->op == IROP_SHL && rhs_def->op == IROP_SHR) ||
                 (lhs_def->op == IROP_SHR && rhs_def->op == IROP_SHL))) {
                ValueName rot_src_l = get_src1_value(lhs_def);
                ValueName rot_src_r = get_src1_value(rhs_def);
                int64_t lhs_cnt = 0;
                int64_t rhs_cnt = 0;

                if (rot_src_l == rot_src_r && rot_src_l > 0 &&
                    (is_imm_operand(lhs_def, &lhs_cnt) || try_get_value_const(isel, get_src2_value(lhs_def), &lhs_cnt)) &&
                    (is_imm_operand(rhs_def, &rhs_cnt) || try_get_value_const(isel, get_src2_value(rhs_def), &rhs_cnt))) {
                    lhs_cnt &= 7;
                    rhs_cnt &= 7;
                    if (((lhs_cnt + rhs_cnt) & 7) == 0 && lhs_cnt != 0 && rhs_cnt != 0) {
                        if (value_is_zero_extended_byte_in_func(func, rot_src_l, seen_values, 0)) {
                            int dst_reg = safe_alloc_reg_for_value(isel, ins->dest, 1);
                            int rot_count = (lhs_def->op == IROP_SHL) ? (int)lhs_cnt : (int)rhs_cnt;
                            bool rot_left = lhs_def->op == IROP_SHL;
                            const char* src_lo = isel_get_lo_reg(isel, rot_src_l);

                            if (dst_reg >= 0) {
                                emit_mov(isel, "A", src_lo, ins);
                                if (rot_count > 4) {
                                    rot_count = 8 - rot_count;
                                    rot_left = !rot_left;
                                }
                                for (int i = 0; i < rot_count; i++) {
                                    isel_emit(isel, rot_left ? "RL" : "RR", "A", NULL, NULL);
                                }
                                emit_mov(isel, isel_reg_name(dst_reg), "A", NULL);
                                store_spilled_dest_if_needed(isel, ins->dest, dst_reg, 1, ins);
                                return;
                            }
                        }
                    }
                }
            }
        }
    }

    if (src_size == 4 || src_size == 3) {
        int dst_size = ins->type ? c51_abi_type_size(ins->type) : get_value_size(isel, ins->dest);
        if (dst_size <= 0 || dst_size > 4) dst_size = 1;
        if (dst_size < src_size) {
            c51_long_ensure_scratch(isel);
            for (int i = 0; i < dst_size; i++) {
                c51_long_read_byte_a(isel, src, i, src_size, (i == 0) ? ins : NULL);
                char ref[64];
                c51_long_scratch_ref(i, ref, sizeof(ref));
                isel_emit(isel, "MOV", ref, "A", NULL);
            }
            c51_long_prepare_dest_width(isel, ins, NULL, dst_size);
            for (int i = 0; i < dst_size; i++) {
                char ref[64];
                c51_long_scratch_ref(i, ref, sizeof(ref));
                isel_emit(isel, "MOV", "A", ref, NULL);
                c51_long_store_a_to_loc(isel, ins->dest, dst_size, i, NULL);
            }
            return;
        }
    }

    if (src_size == 2) {
        int src_base = isel_get_value_reg(isel, src);
        /* 目标溢出且源溢出/寄存器: 直接把低字节写入目标槽 (避免原路径静默无代码) */
        if (isel_value_is_spilled(isel, ins->dest)) {
            const char* dsym = lookup_value_addr_symbol(isel, ins->dest);
            if (dsym) {
                if (src_base == SPILL_REG) {
                    const char* ssym = lookup_value_addr_symbol(isel, src);
                    if (ssym) {
                        emit_load_symbol_byte(isel, ssym, 0, "A", ins);
                        emit_store_symbol_byte(isel, dsym, 0, "A", ins);
                        return;
                    }
                }
                if (src_base >= 0 && src_base + 1 < 8) {
                    emit_store_symbol_byte(isel, dsym, 0, isel_reg_name(src_base + 1), ins);
                    return;
                }
            }
        }
        int dst_reg = get_raw_assigned_dest_reg(isel, ins->dest);
        if (dst_reg < 0) dst_reg = safe_alloc_reg_for_value(isel, ins->dest, 1);
        if (dst_reg >= 0 && dst_reg < 8) {
            isel->reg_busy[dst_reg] = true;
            isel->reg_val[dst_reg] = ins->dest;
        }
        if (src_base >= 0) {
            int lo_reg = src_base + 1;
            if (dst_reg >= 0 && lo_reg < 8) {
                if (dst_reg != lo_reg) {
                    emit_mov(isel, isel_reg_name(dst_reg), isel_reg_name(lo_reg), ins);
                }
                store_spilled_dest_if_needed(isel, ins->dest, dst_reg, 1, ins);
            }
        } else if (src_base == ACC_REG) {
            if (dst_reg >= 0) {
                emit_mov(isel, isel_reg_name(dst_reg), "A", ins);
                store_spilled_dest_if_needed(isel, ins->dest, dst_reg, 1, ins);
            } else if (isel->ctx && isel->ctx->value_to_reg) {
                int* reg_num = malloc(sizeof(int));
                *reg_num = ACC_REG;
                char* key = int_to_key(ins->dest);
                dict_put(isel->ctx->value_to_reg, key, reg_num);
            }
        } else {
            if (dst_reg >= 0) {
                const char* src_lo = isel_get_lo_reg(isel, src);
                emit_mov(isel, isel_reg_name(dst_reg), src_lo, ins);
                store_spilled_dest_if_needed(isel, ins->dest, dst_reg, 1, ins);
            }
        }
    } else {
        int* reg_num = malloc(sizeof(int));
        *reg_num = isel_get_value_reg(isel, src);
        char* key = int_to_key(ins->dest);
        dict_put(isel->ctx->value_to_reg, key, reg_num);
    }
}
