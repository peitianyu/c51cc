#include "c51_isel_internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "c51_isel_regalloc.h"

Block* find_block_by_id(Func* f, int id) {
    if (!f || id < 0) return NULL;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block* b = iter_next(&it);
        if (b && (int)b->id == id) return b;
    }
    return NULL;
}

static bool reg_range_used_by_moves(RegMove* moves, int move_count, int reg) {
    for (int i = 0; i < move_count; i++) {
        if (moves[i].dst == reg) return true;
    }
    return false;
}

static int rebind_phi_dest_reg(ISelContext* isel, ValueName val, int size, RegMove* moves, int move_count) {
    if (!isel || !isel->ctx || !isel->ctx->value_to_reg) return -1;
    for (int base = 7 - size + 1; base >= 0; base--) {
        bool ok = true;
        for (int offset = 0; offset < size; offset++) {
            if (reg_range_used_by_moves(moves, move_count, base + offset)) {
                ok = false;
                break;
            }
        }
        if (!ok) continue;

        int* reg_num = malloc(sizeof(int));
        if (!reg_num) return -1;
        *reg_num = base;
        char* key = int_to_key(val);
        dict_put(isel->ctx->value_to_reg, key, reg_num);
        return base;
    }
    return -1;
}

int try_bind_result_to_phi_target(ISelContext* isel, Instr* ins, Instr* next, int size) {
    if (!isel || !ins || !next || next->op != IROP_JMP || !next->labels || next->labels->len == 0) return -1;
    const char* lbl = list_get(next->labels, 0);
    int succ_id = parse_block_id(lbl);
    if (succ_id < 0 || !isel->ctx || !isel->ctx->current_func) return -1;

    Func* f = isel->ctx->current_func;
    Block* succ = find_block_by_id(f, succ_id);
    if (!succ || !succ->phis) return -1;

    char pred_lbl[32]; snprintf(pred_lbl, sizeof(pred_lbl), "block%d", isel->current_block_id);

    for (Iter it = list_iter(succ->phis); !iter_end(it);) {
        Instr* phi = iter_next(&it);
        if (!phi || phi->op != IROP_PHI || !phi->args || !phi->labels) continue;
        int n = phi->labels->len;
        for (int i = 0; i < n; i++) {
            const char* l = (const char*)list_get(phi->labels, i);
            if (!l || strcmp(l, pred_lbl) != 0) continue;
            if (i >= phi->args->len) continue;
            ValueName arg = *(ValueName*)list_get(phi->args, i);
            if (arg != ins->dest) continue;
            int phi_dst_reg = isel_get_value_reg(isel, phi->dest);
            int phi_size = phi->type ? c51_abi_type_size(phi->type) : get_value_size(isel, phi->dest);
            if (phi_size < size) phi_size = size;
            /* If PHI target not yet allocated, eagerly allocate it now so that
               the init value can be placed directly in the PHI target register.
               This avoids the MOV copy at the entry edge of a loop. */
            if (phi_dst_reg < 0) {
                phi_dst_reg = alloc_reg_for_value(isel, phi->dest, phi_size);
            }
            if (phi_dst_reg >= 0 && phi_dst_reg + phi_size - 1 < 8) {
                if (isel->ctx && isel->ctx->value_to_reg) {
                    int* reg_num = malloc(sizeof(int));
                    *reg_num = phi_dst_reg;
                    char* k = int_to_key(ins->dest);
                    dict_put(isel->ctx->value_to_reg, k, reg_num);
                }
                /* Also update reg_val[] so that isel_get_value_reg() can
                 * find ins->dest in the physical register.  Without this,
                 * emit_phi_copies_for_edge looks up ins->dest via
                 * isel_get_lo_reg which falls back to "R7" when reg_val
                 * doesn't map the register, causing wrong phi copies and
                 * the peephole optimizer to delete the real store. */
                for (int j = 0; j < size; j++) {
                    if (phi_dst_reg + j < 8) {
                        isel->reg_val[phi_dst_reg + j] = ins->dest;
                        isel->reg_busy[phi_dst_reg + j] = true;
                    }
                }
                return phi_dst_reg;
            }
        }
    }
    return -1;
}

static void phi_format_ref(char* out, size_t n, const char* sym, int off) {
    if (!out || n == 0 || !sym) return;
    if (off <= 0) snprintf(out, n, "%s", sym);
    else snprintf(out, n, "(%s + %d)", sym, off);
}

typedef struct {
    int src_kind;          /* 0=const/imm, 1=register, 2=memory symbol */
    int src_reg;           /* 0..7 or ACC_REG */
    char src_op[192];      /* operand or immediate; for mem: formatted ref */
    char src_sym[128];     /* mem symbol */
    int src_off;           /* mem byte offset */
    char src_ref[192];     /* mem canonical ref for conflict detection */

    int dst_kind;          /* 0=register, 1=memory symbol */
    int dst_reg;           /* 0..7 or ACC_REG */
    char dst_sym[128];
    int dst_off;
    char dst_ref[192];
} PhiByteCopy;

static void phi_resolve_src_byte(ISelContext* isel, ValueName src, int byte_idx,
                                 int copy_size, int src_size, PhiByteCopy* c) {
    memset(c, 0, sizeof(*c));
    c->src_reg = -1;
    int64_t imm = 0;
    bool is_const = try_get_value_const(isel, src, &imm);
    if (is_const && byte_idx == 1 && copy_size == 2) {
        /* 16 位结果高字节: 来自常量的高字节 */
        snprintf(c->src_op, sizeof(c->src_op), "#%d", (int)((imm >> 8) & 0xFF));
        c->src_kind = 0;
        return;
    }
    if (is_const) {
        int shift = byte_idx * 8;
        snprintf(c->src_op, sizeof(c->src_op), "#%d", (int)((imm >> shift) & 0xFF));
        c->src_kind = 0;
        return;
    }
    if (byte_idx >= src_size && src_size > 0) {
        snprintf(c->src_op, sizeof(c->src_op), "#0");
        c->src_kind = 0;
        return;
    }

    int base_reg = isel_get_value_reg(isel, src);
    if (base_reg >= 0 && base_reg < 8) {
        int r = base_reg;
        if (src_size == 2 && byte_idx == 0) r = base_reg + 1;
        else if (src_size >= 3 && byte_idx >= 1) r = base_reg + byte_idx;
        if (r < 0 || r >= 8) r = base_reg;
        c->src_kind = 1;
        c->src_reg = r;
        snprintf(c->src_op, sizeof(c->src_op), "%s", isel_reg_name(r));
        return;
    }
    if (base_reg == ACC_REG) {
        c->src_kind = 1;
        c->src_reg = ACC_REG;
        snprintf(c->src_op, sizeof(c->src_op), "A");
        return;
    }

    const char* sym = NULL;
    if (isel->ctx && isel->ctx->value_to_spill) {
        char* k = int_to_key(src);
        sym = (const char*)dict_get(isel->ctx->value_to_spill, k);
        free(k);
    }
    if (!sym) sym = lookup_value_addr_symbol(isel, src);
    if (sym) {
        c->src_kind = 2;
        snprintf(c->src_sym, sizeof(c->src_sym), "%s", sym);
        c->src_off = byte_idx;
        phi_format_ref(c->src_ref, sizeof(c->src_ref), c->src_sym, c->src_off);
        snprintf(c->src_op, sizeof(c->src_op), "%s", c->src_ref);
        return;
    }

    /* 兜底: 让旧路径尝试 reload (此时尚未写任何目标，读先于写是安全的) */
    const char* op = (byte_idx == 0) ? isel_get_lo_reg(isel, src)
                                     : isel_get_hi_reg(isel, src);
    if (op && op[0] == 'R' && op[1] >= '0' && op[1] <= '7' && op[2] == '\0') {
        c->src_kind = 1;
        c->src_reg = op[1] - '0';
        snprintf(c->src_op, sizeof(c->src_op), "%s", op);
    } else if (op && strcmp(op, "A") == 0) {
        c->src_kind = 1;
        c->src_reg = ACC_REG;
        snprintf(c->src_op, sizeof(c->src_op), "A");
    } else if (op && op[0] == '#') {
        c->src_kind = 0;
        snprintf(c->src_op, sizeof(c->src_op), "%s", op);
    } else if (op && is_memory_operand_local(op)) {
        /* 原始内存引用串: 没有符号名可分解，按 symbol 名直接处理 */
        c->src_kind = 2;
        snprintf(c->src_sym, sizeof(c->src_sym), "%s", op);
        c->src_off = 0;
        snprintf(c->src_ref, sizeof(c->src_ref), "%s", op);
        snprintf(c->src_op, sizeof(c->src_op), "%s", op);
    } else {
        c->src_kind = 0;
        snprintf(c->src_op, sizeof(c->src_op), "%s", op ? op : "#0");
    }
}

static void phi_emit_load_byte(ISelContext* isel, const char* sym, int off,
                               const char* dst, Instr* ins) {
    if (!sym || !dst) return;
    SectionKind sec = get_symbol_section_kind(isel, sym);
    if (sec == SEC_IDATA || sec == SEC_DATA) {
        char ref[256];
        phi_format_ref(ref, sizeof(ref), sym, off);
        isel_emit(isel, "MOV", dst, ref, NULL);
        return;
    }
    emit_load_symbol_byte(isel, sym, off, dst, ins);
}

static void phi_emit_store_byte(ISelContext* isel, const char* sym, int off,
                                const PhiByteCopy* c, Instr* ins) {
    if (!sym) return;
    SectionKind sec = get_symbol_section_kind(isel, sym);
    char ref[256];
    phi_format_ref(ref, sizeof(ref), sym, off);
    if ((sec == SEC_IDATA || sec == SEC_DATA) && c->src_kind != 2) {
        isel_emit(isel, "MOV", ref, c->src_op, NULL);
        return;
    }
    if (sec == SEC_IDATA || sec == SEC_DATA) {
        phi_emit_load_byte(isel, c->src_sym, c->src_off, "A", ins);
        isel_emit(isel, "MOV", ref, "A", NULL);
        return;
    }
    if (c->src_kind == 2) {
        phi_emit_load_byte(isel, c->src_sym, c->src_off, "A", ins);
        emit_store_symbol_byte(isel, sym, off, "A", ins);
    } else {
        emit_store_symbol_byte(isel, sym, off, c->src_op, ins);
    }
}

static void phi_emit_load_to_reg(ISelContext* isel, const PhiByteCopy* c,
                                 const char* dst_op, Instr* ins) {
    if (c->src_kind == 2) {
        phi_emit_load_byte(isel, c->src_sym, c->src_off, dst_op, ins);
    } else {
        emit_mov(isel, dst_op, c->src_op, ins);
    }
}

void emit_phi_copies_for_edge(ISelContext* isel, int pred_id, int succ_id, Instr* ins) {
    if (!isel || !isel->ctx || !isel->ctx->current_func) return;
    Func* f = isel->ctx->current_func;
    Block* succ = find_block_by_id(f, succ_id);
    if (!succ || !succ->phis) return;

    typedef struct { int base; ValueName val; int size; } PhiDst;
    PhiDst phi_dsts[64];
    int phi_dst_count = 0;

    PhiByteCopy copies[128];
    int copy_count = 0;
    RegMove used_dst_moves[128];
    int used_dst_count = 0;

    char pred_label[32];
    snprintf(pred_label, sizeof(pred_label), "block%d", pred_id);

    for (Iter it = list_iter(succ->phis); !iter_end(it);) {
        Instr* phi = iter_next(&it);
        if (!phi || phi->op != IROP_PHI || !phi->args || !phi->labels) continue;
        int idx = -1;
        int n = phi->labels->len;
        for (int i = 0; i < n; i++) {
            const char* lbl = (const char*)list_get(phi->labels, i);
            if (lbl && strcmp(lbl, pred_label) == 0) { idx = i; break; }
        }
        if (idx < 0) {
            char succ_label[32];
            snprintf(succ_label, sizeof(succ_label), "block%d", succ_id);
            for (int i = 0; i < n; i++) {
                const char* lbl = (const char*)list_get(phi->labels, i);
                if (lbl && strcmp(lbl, succ_label) == 0) { idx = i; break; }
            }
        }
        if (idx < 0 || idx >= phi->args->len) {
            continue;
        }

        ValueName src = *(ValueName*)list_get(phi->args, idx);
        ValueName dst = phi->dest;

        if (isel->ctx && isel->ctx->value_to_reg) {
            char* src_k = int_to_key(src);
            char* dst_k = int_to_key(dst);
            int* src_rp = (int*)dict_get(isel->ctx->value_to_reg, src_k);
            int* dst_rp = (int*)dict_get(isel->ctx->value_to_reg, dst_k);
            free(src_k);
            free(dst_k);
            if (src_rp && dst_rp && *src_rp >= 0 && *dst_rp >= 0 && *src_rp == *dst_rp) {
                int coal_base = *dst_rp;
                int coal_size = phi->type ? c51_abi_type_size(phi->type) : get_value_size(isel, dst);
                if (coal_size < 1) coal_size = 1;
                for (int j = 0; j < coal_size && coal_base + j < 8; j++)
                    isel->reg_val[coal_base + j] = dst;
                continue;
            }
        }
        if (src == dst) continue;

        int size = phi->type ? c51_abi_type_size(phi->type) : get_value_size(isel, dst);
        int src_size = get_value_size(isel, src);
        int dst_size = get_value_size(isel, dst);
        if (src_size > size) size = src_size;
        if (dst_size > size) size = dst_size;
        if (size < 1) size = 1;

        int copy_size = size;
        if (dst_size > 0 && dst_size < copy_size) copy_size = dst_size;
        if (src_size > copy_size) copy_size = src_size;
        if (copy_size < 1) copy_size = 1;

        int dst_base = isel_get_value_reg(isel, dst);
        if (dst_base >= 0 && dst_base + copy_size - 1 > 7) {
            dst_base = rebind_phi_dest_reg(isel, dst, copy_size, used_dst_moves, used_dst_count);
        }

        const char* dst_sym = NULL;
        if (dst_base < 0) {
            dst_sym = lookup_value_addr_symbol(isel, dst);
            if (!dst_sym && isel->ctx && isel->ctx->value_to_spill) {
                char* spill_key = int_to_key(dst);
                dst_sym = (const char*)dict_get(isel->ctx->value_to_spill, spill_key);
                free(spill_key);
            }
            if (!dst_sym) {
                int alloc_size = dst_size > 0 ? dst_size : copy_size;
                dst_base = alloc_reg_for_value(isel, dst, alloc_size);
            }
            if (dst_base < 0 && !dst_sym) continue;
        }

        if (dst_base >= 0) {
            if (phi_dst_count < 64) {
                phi_dsts[phi_dst_count++] = (PhiDst){ dst_base, dst, copy_size };
            }
            for (int b = 0; b < copy_size && b < 4; b++) {
                int r = dst_base;
                if (copy_size == 2 && b == 0) r = dst_base + 1;
                else if (copy_size >= 3 && b >= 1) r = dst_base + b;
                if (r < 0 || r >= 8) r = dst_base;
                used_dst_moves[used_dst_count++] = (RegMove){ .dst = r, .src = r };
            }
        }

        for (int b = 0; b < copy_size && b < 4; b++) {
            if (copy_count >= 128) break;
            PhiByteCopy* c = &copies[copy_count];
            phi_resolve_src_byte(isel, src, b, copy_size, src_size, c);

            if (dst_base >= 0) {
                int r = dst_base;
                if (copy_size == 2 && b == 0) r = dst_base + 1;
                else if (copy_size >= 3 && b >= 1) r = dst_base + b;
                if (r < 0 || r >= 8) r = dst_base;
                c->dst_kind = 0;
                c->dst_reg = r;
                snprintf(c->dst_ref, sizeof(c->dst_ref), "R%d", r);
            } else {
                c->dst_kind = 1;
                snprintf(c->dst_sym, sizeof(c->dst_sym), "%s", dst_sym);
                c->dst_off = b;
                phi_format_ref(c->dst_ref, sizeof(c->dst_ref), c->dst_sym, c->dst_off);
            }

            /* 同位置拷贝直接丢弃 */
            if (c->src_kind == 1 && c->dst_kind == 0 && c->src_reg == c->dst_reg) continue;
            if (c->src_kind == 2 && c->dst_kind == 1 &&
                strcmp(c->src_ref, c->dst_ref) == 0) continue;
            copy_count++;
        }
    }

    if (copy_count == 0) {
        for (int i = 0; i < phi_dst_count; i++) {
            int base = phi_dsts[i].base;
            for (int j = 0; j < phi_dsts[i].size && base + j < 8; j++)
                isel->reg_val[base + j] = phi_dsts[i].val;
        }
        return;
    }

    /* 检测需要快照的源 (并行语义: 任何源若被本次其它拷贝写覆盖, 必须先读出) */
    bool need_snap[128] = {0};
    bool any_snap = false;
    for (int i = 0; i < copy_count; i++) {
        if (copies[i].src_kind == 1 && copies[i].src_reg == ACC_REG) {
            /* A 作为源: 其它拷贝可能通过 A 中转或写 A */
            if (copy_count > 1) { need_snap[i] = true; any_snap = true; }
            continue;
        }
        if (copies[i].src_kind == 1 && copies[i].src_reg >= 0 && copies[i].src_reg < 8) {
            for (int j = 0; j < copy_count; j++) {
                if (j == i) continue;
                if (copies[j].dst_kind == 0 && copies[j].dst_reg == copies[i].src_reg) {
                    need_snap[i] = true; any_snap = true; break;
                }
            }
        } else if (copies[i].src_kind == 2) {
            for (int j = 0; j < copy_count; j++) {
                if (j == i) continue;
                if (copies[j].dst_kind == 1 && strcmp(copies[j].dst_ref, copies[i].src_ref) == 0) {
                    need_snap[i] = true; any_snap = true; break;
                }
            }
        }
    }

    const char* tmp_sym = NULL;
    int snap_off[128];
    int snap_count = 0;
    if (any_snap) {
        for (int i = 0; i < copy_count; i++) if (need_snap[i]) snap_count++;
        tmp_sym = isel_alloc_phi_temp_symbol(isel, snap_count);
        if (!tmp_sym) {
            /* 无法分配临时槽时退回逐条直接写 (尽力而为) */
            for (int i = 0; i < copy_count; i++) need_snap[i] = false;
            any_snap = false;
        } else {
            int off = 0;
            for (int i = 0; i < copy_count; i++) snap_off[i] = need_snap[i] ? off++ : -1;
        }
    }

    if (any_snap) {
        /* A 源快照最先执行 (后续内存读写会经由 A) */
        for (int i = 0; i < copy_count; i++) {
            if (!need_snap[i]) continue;
            if (copies[i].src_kind == 1 && copies[i].src_reg == ACC_REG) {
                emit_store_symbol_byte(isel, tmp_sym, snap_off[i], "A", NULL);
                copies[i].src_kind = 2;
                snprintf(copies[i].src_sym, sizeof(copies[i].src_sym), "%s", tmp_sym);
                copies[i].src_off = snap_off[i];
                phi_format_ref(copies[i].src_ref, sizeof(copies[i].src_ref),
                               copies[i].src_sym, copies[i].src_off);
                snprintf(copies[i].src_op, sizeof(copies[i].src_op), "%s", copies[i].src_ref);
            }
        }
        for (int i = 0; i < copy_count; i++) {
            if (!need_snap[i]) continue;
            if (copies[i].src_kind == 1 && copies[i].src_reg == ACC_REG) continue;
            if (copies[i].src_kind == 1) {
                emit_store_symbol_byte(isel, tmp_sym, snap_off[i], copies[i].src_op, NULL);
            } else if (copies[i].src_kind == 2) {
                phi_emit_load_byte(isel, copies[i].src_sym, copies[i].src_off, "A", ins);
                emit_store_symbol_byte(isel, tmp_sym, snap_off[i], "A", NULL);
            }
            copies[i].src_kind = 2;
            snprintf(copies[i].src_sym, sizeof(copies[i].src_sym), "%s", tmp_sym);
            copies[i].src_off = snap_off[i];
            phi_format_ref(copies[i].src_ref, sizeof(copies[i].src_ref),
                           copies[i].src_sym, copies[i].src_off);
            snprintf(copies[i].src_op, sizeof(copies[i].src_op), "%s", copies[i].src_ref);
        }
    }

    /* 写内存目标 (无寄存器覆盖风险; 源经 A 的指令之间互不依赖) */
    for (int i = 0; i < copy_count; i++) {
        if (copies[i].dst_kind != 1) continue;
        phi_emit_store_byte(isel, copies[i].dst_sym, copies[i].dst_off, &copies[i], ins);
    }

    /* 写非 A 寄存器目标 */
    for (int i = 0; i < copy_count; i++) {
        if (copies[i].dst_kind != 0 || copies[i].dst_reg == ACC_REG) continue;
        const char* dst_op = isel_reg_name(copies[i].dst_reg);
        phi_emit_load_to_reg(isel, &copies[i], dst_op, ins);
    }

    /* 写 A 目标放最后 */
    for (int i = 0; i < copy_count; i++) {
        if (copies[i].dst_kind != 0 || copies[i].dst_reg != ACC_REG) continue;
        phi_emit_load_to_reg(isel, &copies[i], "A", ins);
    }

    for (int i = 0; i < phi_dst_count; i++) {
        int base = phi_dsts[i].base;
        ValueName val = phi_dsts[i].val;
        int sz = phi_dsts[i].size;
        for (int j = 0; j < sz && base + j < 8; j++)
            isel->reg_val[base + j] = val;
    }
    if (tmp_sym) free((void*)tmp_sym);
}

void emit_jmp(ISelContext* isel, Instr* ins) {
    if (!ins->labels || ins->labels->len < 1) return;
    const char* lbl = (const char*)list_get(ins->labels, 0);
    int id = parse_block_id(lbl);
    if (id < 0) return;
    char target[32];
    block_label_name(target, sizeof(target), id);

    emit_phi_copies_for_edge(isel, isel->current_block_id, id, ins);
    isel_emit(isel, "LJMP", target, NULL, instr_to_ssa_str(ins));
}

void emit_br(ISelContext* isel, Instr* ins) {
    if (!ins->args || ins->args->len < 1) return;
    if (!ins->labels || ins->labels->len < 2) return;

    if (isel && isel->ctx && isel->ctx->current_func) {
        ValueName cond0 = *(ValueName*)list_get(ins->args, 0);
        ValueName base = cond0;
        bool invert = false;

        Instr* def = find_def_instr_in_func(isel->ctx->current_func, base);
        if (def && def->op == IROP_NE) {
            ValueName other = -1;
            if (ne_is_compare_zero_def(isel->ctx->current_func, def, &other)) {
                base = other;
                def = find_def_instr_in_func(isel->ctx->current_func, base);
            }
        }

        /* EQ(sbit, 0) or EQ(sbit, 1) used directly as branch condition.
         * eq(sbit_load, 0): true when bit==0 -> invert=true (JB skips true)
         * eq(sbit_load, 1): true when bit==1 -> invert unchanged (JNB skips true) */
        if (def && def->op == IROP_EQ) {
            ValueName eq_src1 = get_src1_value(def);
            ValueName eq_src2 = get_src2_value(def);
            Func* cur_func = isel->ctx->current_func;
            int64_t eq_cst = 0;
            bool eq_has_const = false;
            if (is_imm_operand(def, &eq_cst)) {
                eq_has_const = true;
            } else if (is_const_zero_def(cur_func, eq_src2)) {
                eq_cst = 0;
                eq_has_const = true;
            } else {
                Instr* cdef2 = find_def_instr_in_func(cur_func, eq_src2);
                if (cdef2 && cdef2->op == IROP_CONST) {
                    eq_cst = cdef2->imm.ival;
                    eq_has_const = true;
                }
            }
            if (eq_has_const && (eq_cst == 0 || eq_cst == 1)) {
                Instr* eq_def = find_def_instr_in_func(cur_func, eq_src1);
                if (eq_def && eq_def->op == IROP_LOAD && is_sbit_type(eq_def->mem_type)) {
                    base = eq_src1;
                    def = eq_def;
                    if (eq_cst == 0) {
                        invert = !invert;
                    }
                }
            }
        }

        if (def && def->op == IROP_LNOT) {
            base = get_src1_value(def);
            invert = !invert;
            def = find_def_instr_in_func(isel->ctx->current_func, base);
        }

        if (def && def->op == IROP_LOAD && is_sbit_type(def->mem_type)) {
            const char* bit = get_sbit_var_name(isel, def);
            if (!bit && def->args && def->args->len > 0) {
                ValueName ptr = *(ValueName*)list_get(def->args, 0);
                Instr* addr = find_def_instr_in_func(isel->ctx->current_func, ptr);
                if (addr && addr->op == IROP_ADDR && addr->labels && addr->labels->len > 0) {
                    const char* label = list_get(addr->labels, 0);
                    if (label && label[0] == '@') bit = label + 1;
                    else bit = label;
                }
            }

            if (bit) {
                const char* lbl_t = (const char*)list_get(ins->labels, 0);
                const char* lbl_f = (const char*)list_get(ins->labels, 1);
                int id_t = parse_block_id(lbl_t);
                int id_f = parse_block_id(lbl_f);
                if (id_t >= 0 && id_f >= 0) {
                    char target_t[32];
                    char target_f[32];
                    char* l_skip_true = isel_new_label(isel, "Lbr_skip_true");
                    char lb_skip_true[64];
                    snprintf(lb_skip_true, sizeof(lb_skip_true), "%s:", l_skip_true);
                    block_label_name(target_t, sizeof(target_t), id_t);
                    block_label_name(target_f, sizeof(target_f), id_f);

                    if (invert) {
                        isel_emit(isel, "JB", bit, l_skip_true, instr_to_ssa_str(ins));
                    } else {
                        isel_emit(isel, "JNB", bit, l_skip_true, instr_to_ssa_str(ins));
                    }
                    emit_phi_copies_for_edge(isel, isel->current_block_id, id_t, ins);
                    isel_emit(isel, "LJMP", target_t, NULL, NULL);
                    isel_emit_label(isel, l_skip_true);
                    emit_phi_copies_for_edge(isel, isel->current_block_id, id_f, ins);
                    isel_emit(isel, "LJMP", target_f, NULL, NULL);
                    free(l_skip_true);
                    return;
                }
            }
        }
    }

    BrBitInfo* bitinfo = br_bitinfo_get(isel, ins);
    if (bitinfo && bitinfo->bit) {
        const char* lbl_t = (const char*)list_get(ins->labels, 0);
        const char* lbl_f = (const char*)list_get(ins->labels, 1);
        int id_t = parse_block_id(lbl_t);
        int id_f = parse_block_id(lbl_f);
        if (id_t < 0 || id_f < 0) return;

        char target_t[32];
        char target_f[32];
        char* l_skip_true = isel_new_label(isel, "Lbr_skip_true");
        char lb_skip_true[64];
        snprintf(lb_skip_true, sizeof(lb_skip_true), "%s:", l_skip_true);
        block_label_name(target_t, sizeof(target_t), id_t);
        block_label_name(target_f, sizeof(target_f), id_f);

        if (bitinfo->invert) {
            isel_emit(isel, "JB", bitinfo->bit, l_skip_true, instr_to_ssa_str(ins));
        } else {
            isel_emit(isel, "JNB", bitinfo->bit, l_skip_true, instr_to_ssa_str(ins));
        }
        emit_phi_copies_for_edge(isel, isel->current_block_id, id_t, ins);
        isel_emit(isel, "LJMP", target_t, NULL, NULL);
        isel_emit_label(isel, l_skip_true);
        emit_phi_copies_for_edge(isel, isel->current_block_id, id_f, ins);
        isel_emit(isel, "LJMP", target_f, NULL, NULL);
        free(l_skip_true);
        return;
    }

    ValueName cond = *(ValueName*)list_get(ins->args, 0);
    const char* lbl_t = (const char*)list_get(ins->labels, 0);
    const char* lbl_f = (const char*)list_get(ins->labels, 1);
    int id_t = parse_block_id(lbl_t);
    int id_f = parse_block_id(lbl_f);
    if (id_t < 0 || id_f < 0) return;

    char target_t[32];
    char target_f[32];
    block_label_name(target_t, sizeof(target_t), id_t);
    block_label_name(target_f, sizeof(target_f), id_f);

    if (isel && isel->ctx && isel->ctx->current_func) {
        Instr* cond_def = find_def_instr_in_func(isel->ctx->current_func, cond);
        if (cond_def && cond_def->op == IROP_ZEXT) {
            ValueName zsrc = get_src1_value(cond_def);
            int zsrc_size = get_value_size(isel, zsrc);
            if (zsrc_size == 1) {
                cond = zsrc;
            }
        }
    }

    /* Fuse BR with preceding NE/EQ compare: emit XRL+ORL+JNZ/JZ directly
     * instead of reading the bool value materialized by emit_ne/emit_eq.
     * Only applies when src1 is 16-bit, src2 is a small constant (hi==0),
     * and both operands are in registers. */
    if (isel && isel->ctx && isel->ctx->current_func) {
        Func* br_func = isel->ctx->current_func;
        Instr* cond_def = find_def_instr_in_func(br_func, cond);
        if (cond_def && (cond_def->op == IROP_NE || cond_def->op == IROP_EQ)) {
            ValueName csrc1 = get_src1_value(cond_def);
            ValueName csrc2 = get_src2_value(cond_def);
            int64_t cst = 0;
            bool csrc2_is_const = try_get_value_const(isel, csrc2, &cst);
            int csrc1_size = get_value_size(isel, csrc1);
            if (csrc2_is_const && csrc1_size == 2 && ((cst >> 8) & 0xFF) == 0) {
                const char* s1_lo = isel_get_lo_reg(isel, csrc1);
                const char* s1_hi = isel_get_hi_reg(isel, csrc1);
                /* 重新比较要求 csrc1 的寄存器仍然有效: 若 compare 结果的寄存器与
                 * csrc1 重叠 (结果物化覆盖了操作数), 再比较会读到结果本身
                 * (128_xdata_init: ne 结果落在操作数寄存器上) */
                int res_r = isel_get_value_reg(isel, cond);
                int s1_r = isel_get_value_reg(isel, csrc1);
                bool overlap = (res_r >= 0 && s1_r >= 0
                                && (res_r == s1_r || res_r == s1_r + 1 || res_r + 1 == s1_r));
                if (s1_lo && s1_hi && strcmp(s1_lo, "A") != 0 && !overlap) {
                    char imm_lo[16];
                    snprintf(imm_lo, sizeof(imm_lo), "#%d", (int)(cst & 0xFF));

                    char* ssa = instr_to_ssa_str(cond_def);
                    emit_mov(isel, "A", s1_lo, ins);
                    isel_emit(isel, "XRL", "A", imm_lo, ssa);
                    free(ssa);
                    isel_emit(isel, "ORL", "A", s1_hi, NULL);

                    /* NE: JNZ �?true, fall �?false
                     * EQ: JNZ �?false, fall �?true (JNZ goes to l_ne, then false path) */
                    char* l_skip_true_fuse = isel_new_label(isel, "Lbr_skip_true");
                    if (cond_def->op == IROP_NE) {
                        /* JNZ �?true (NE = true means not-equal) */
                        isel_emit(isel, "JZ", l_skip_true_fuse, NULL, instr_to_ssa_str(ins));
                        emit_phi_copies_for_edge(isel, isel->current_block_id, id_t, ins);
                        isel_emit(isel, "LJMP", target_t, NULL, NULL);
                        isel_emit_label(isel, l_skip_true_fuse);
                        emit_phi_copies_for_edge(isel, isel->current_block_id, id_f, ins);
                        isel_emit(isel, "LJMP", target_f, NULL, NULL);
                    } else {
                        /* EQ: JNZ �?false (not equal means EQ=false) */
                        isel_emit(isel, "JNZ", l_skip_true_fuse, NULL, instr_to_ssa_str(ins));
                        emit_phi_copies_for_edge(isel, isel->current_block_id, id_t, ins);
                        isel_emit(isel, "LJMP", target_t, NULL, NULL);
                        isel_emit_label(isel, l_skip_true_fuse);
                        emit_phi_copies_for_edge(isel, isel->current_block_id, id_f, ins);
                        isel_emit(isel, "LJMP", target_f, NULL, NULL);
                    }
                    free(l_skip_true_fuse);
                    return;
                }
            }
        }
    }

    int size = get_value_size(isel, cond);
    if (cc_getenv("REGDEBUG"))
        fprintf(stderr, "[emit_br] general path: cond=v%d size=%d id_t=%d id_f=%d block=%d\n",
                (int)cond, size, id_t, id_f, isel->current_block_id);
    if (size == 4) {
        c51_long_ensure_scratch(isel);
        c51_long_read_byte_a(isel, cond, 0, 4, NULL);
        isel_emit(isel, "MOV", "(" "__c51_lscr" " + 12)", "A", NULL);
        for (int i = 1; i < 4; i++) {
            c51_long_read_byte_a(isel, cond, i, 4, NULL);
            isel_emit(isel, "ORL", "A", "(" "__c51_lscr" " + 12)", NULL);
            isel_emit(isel, "MOV", "(" "__c51_lscr" " + 12)", "A", NULL);
        }
        isel_emit(isel, "MOV", "A", "(" "__c51_lscr" " + 12)", NULL);
    } else if (size == 2) {
        if (isel_get_value_reg(isel, cond) == SPILL_REG) {
            const char* sym = NULL;
            if (isel && isel->ctx && isel->ctx->value_to_spill) {
                char* k = int_to_key(cond);
                sym = (const char*)dict_get(isel->ctx->value_to_spill, k);
                free(k);
            }
            if (!sym) sym = lookup_value_addr_symbol(isel, cond);
            SectionKind ssec = sym ? get_symbol_section_kind(isel, sym) : SEC_IDATA;
            if (sym && ssec == SEC_XDATA) {
                emit_load_symbol_byte(isel, sym, 0, "B", NULL);
                emit_load_symbol_byte(isel, sym, 1, "A", NULL);
                isel_emit(isel, "ORL", "A", "B", NULL);
            } else {
                char lo[192], hi[192];
                resolve_value_byte_operand(isel, cond, 0, lo, sizeof(lo));
                resolve_value_byte_operand(isel, cond, 1, hi, sizeof(hi));
                const char* hi_op = hi;
                const char* lo_op = lo;
                if (strcmp(hi_op, "A") == 0) {
                    isel_emit(isel, "MOV", "B", "A", NULL);
                    hi_op = "B";
                }
                if (strcmp(lo_op, "A") != 0) {
                    if (strcmp(hi_op, "A") != 0) isel_emit(isel, "MOV", "A", hi_op, NULL);
                    isel_emit(isel, "ORL", "A", lo_op, NULL);
                }
            }
        } else {
            const char* hi = isel_get_hi_reg(isel, cond);
            const char* lo = isel_get_lo_reg(isel, cond);
            if (hi && strcmp(hi, "A") != 0) isel_emit(isel, "MOV", "A", hi, NULL);
            if (lo) isel_emit(isel, "ORL", "A", lo, NULL);
        }
    } else {
        isel_ensure_in_acc(isel, cond);
    }

    bool invert = false;
    bool has_invert = br_invert_get(isel, ins, &invert);
    char* l_skip_true = isel_new_label(isel, "Lbr_skip_true");
    char lb_skip_true[64];
    snprintf(lb_skip_true, sizeof(lb_skip_true), "%s:", l_skip_true);
    if (cc_getenv("REGDEBUG"))
        fprintf(stderr, "[emit_br] emitting JZ/JNZ %s then LJMP %s, LJMP %s\n",
                l_skip_true, target_t, target_f);
    if (has_invert && invert) {
        isel_emit(isel, "JNZ", l_skip_true, NULL, instr_to_ssa_str(ins));
    } else {
        isel_emit(isel, "JZ", l_skip_true, NULL, instr_to_ssa_str(ins));
    }
    emit_phi_copies_for_edge(isel, isel->current_block_id, id_t, ins);
    isel_emit(isel, "LJMP", target_t, NULL, NULL);
    isel_emit_label(isel, l_skip_true);
    emit_phi_copies_for_edge(isel, isel->current_block_id, id_f, ins);
    isel_emit(isel, "LJMP", target_f, NULL, NULL);
    free(l_skip_true);
}

static int count_uses_in_func(Func* f, ValueName v) {
    int cnt = 0;
    if (!f || v <= 0) return 0;
    for (Iter bit = list_iter(f->blocks); !iter_end(bit);) {
        Block* blk = iter_next(&bit);
        if (!blk) continue;
        for (int pass = 0; pass < 2; pass++) {
            List* lst = pass == 0 ? blk->phis : blk->instrs;
            if (!lst) continue;
            for (Iter it = list_iter(lst); !iter_end(it);) {
                Instr* ins = iter_next(&it);
                if (ins && instr_uses_value(ins, v)) cnt++;
            }
        }
    }
    return cnt;
}

static Instr* find_def_in_block_instrs(Instr** instrs, int n, ValueName v) {
    if (!instrs || v <= 0) return NULL;
    for (int i = 0; i < n; i++) {
        Instr* ins = instrs[i];
        if (ins && ins->dest == v) return ins;
    }
    return NULL;
}

/* 识别 SFR/direct 变量读改写: x = x op const; store x, v -> ANL/ORL/XRL direct,#imm */
void precompute_sfr_rmw(ISelContext* isel, Instr** instrs, int n) {
    if (!isel || !isel->ctx || !isel->ctx->current_func || !instrs) return;
    Func* f = isel->ctx->current_func;
    for (int i = 0; i < n; i++) {
        Instr* st = instrs[i];
        if (!st || st->op != IROP_STORE || !st->args || st->args->len < 2) continue;
        ValueName ptr = *(ValueName*)list_get(st->args, 0);
        ValueName val = *(ValueName*)list_get(st->args, 1);
        if (ptr <= 0 || val <= 0) continue;
        int ssz = st->mem_type ? c51_abi_type_size(st->mem_type) : 1;
        if (ssz != 1) continue;
        Instr* dval = find_def_in_block_instrs(instrs, n, val);
        if (!dval || (dval->op != IROP_AND && dval->op != IROP_OR && dval->op != IROP_XOR))
            continue;
        if (count_uses_in_func(f, val) != 1) continue;
        int64_t imm = 0;
        ValueName load_val = 0;
        bool have = false;
        if (dval->labels && dval->labels->len > 0) {
            const char* tag = (const char*)list_get(dval->labels, 0);
            if (tag && strcmp(tag, "imm") == 0) {
                imm = dval->imm.ival;
                if (dval->args && dval->args->len >= 1)
                    load_val = *(ValueName*)list_get(dval->args, 0);
                have = (load_val > 0);
            }
        } else if (dval->args && dval->args->len >= 2) {
            ValueName a0 = *(ValueName*)list_get(dval->args, 0);
            ValueName a1 = *(ValueName*)list_get(dval->args, 1);
            Instr* d0 = find_def_in_block_instrs(instrs, n, a0);
            Instr* d1 = find_def_in_block_instrs(instrs, n, a1);
            if (d0 && d0->op == IROP_CONST) { imm = d0->imm.ival; load_val = a1; have = true; }
            else if (d1 && d1->op == IROP_CONST) { imm = d1->imm.ival; load_val = a0; have = true; }
        }
        if (!have || load_val <= 0) continue;
        Instr* ldef = find_def_in_block_instrs(instrs, n, load_val);
        if (!ldef || ldef->op != IROP_LOAD || !ldef->args || ldef->args->len < 1) continue;
        if (*(ValueName*)list_get(ldef->args, 0) != ptr) continue;
        if (count_uses_in_func(f, load_val) != 1) continue;

        const char* sym = NULL;
        Instr* pdef = find_def_instr_in_func(f, ptr);
        if (pdef && pdef->op == IROP_ADDR && pdef->labels && pdef->labels->len > 0) {
            sym = (const char*)list_get(pdef->labels, 0);
        }
        if (!sym && st->labels && st->labels->len > 0) {
            sym = (const char*)list_get(st->labels, 0);
        }
        if (!sym) continue;
        if (sym[0] == '@') sym++;
        SectionKind sec = get_symbol_section_kind(isel, sym);
        if (sec == SEC_XDATA || sec == SEC_CODE) continue;

        const char* opname = (dval->op == IROP_AND) ? "ANL" :
                             (dval->op == IROP_OR) ? "ORL" : "XRL";
        sfr_rmw_store_put(isel, st, opname, sym, (int)(imm & 0xFF));
        dval->op = IROP_NOP;
        ldef->op = IROP_NOP;
    }
}

void precompute_sbit_br(ISelContext* isel, Instr** instrs, int n) {
    if (!isel || !instrs || n <= 0) return;
    for (int i = 0; i < n; i++) {
        Instr* ld = instrs[i];
        if (!ld || ld->op != IROP_LOAD || !is_sbit_type(ld->mem_type)) continue;

        ValueName v0 = ld->dest;
        if (v0 <= 0) continue;

        const char* bit = get_sbit_var_name(isel, ld);
        if (!bit) {
            ValueName ptr = -1;
            if (ld->args && ld->args->len > 0) ptr = *(ValueName*)list_get(ld->args, 0);
            bit = resolve_addr_symbol_in_block(instrs, n, ptr);
        }
        if (!bit) continue;

        if (i + 1 < n) {
            Instr* br = instrs[i + 1];
            if (br && br->op == IROP_BR && instr_uses_value(br, v0)) {
                int uses = count_value_uses(instrs, n, v0);
                br_bitinfo_put(isel, br, bit, false);
                if (uses == 1) ld->op = IROP_NOP;
                continue;
            }
        }

        if (i + 2 < n) {
            Instr* lnot = instrs[i + 1];
            Instr* br = instrs[i + 2];
            if (lnot && br && lnot->op == IROP_LNOT && br->op == IROP_BR) {
                ValueName v1 = lnot->dest;
                if (get_src1_value(lnot) == v0 && instr_uses_value(br, v1)) {
                    int uses0 = count_value_uses(instrs, n, v0);
                    int uses1 = count_value_uses(instrs, n, v1);
                    br_bitinfo_put(isel, br, bit, true);
                    if (uses0 == 1) ld->op = IROP_NOP;
                    if (uses1 == 1) lnot->op = IROP_NOP;
                    continue;
                }
            }
        }

        if (i + 2 < n) {
            Instr* ne = instrs[i + 1];
            Instr* br = instrs[i + 2];
            if (ne && br && ne->op == IROP_NE && br->op == IROP_BR) {
                ValueName other = -1;
                if (ne_is_compare_zero(instrs, n, ne, &other) && other == v0) {
                    ValueName v1 = ne->dest;
                    if (instr_uses_value(br, v1)) {
                        int uses0 = count_value_uses(instrs, n, v0);
                        int uses1 = count_value_uses(instrs, n, v1);
                        br_bitinfo_put(isel, br, bit, false);
                        if (uses0 == 1) ld->op = IROP_NOP;
                        if (uses1 == 1) ne->op = IROP_NOP;
                        continue;
                    }
                }
                int64_t ncst = 0;
                bool nhasc = false;
                ValueName nother = 0;
                if (is_imm_operand(ne, &ncst)) { nhasc = true; nother = get_src1_value(ne); }
                else {
                    ValueName a = get_src1_value(ne);
                    ValueName b = get_src2_value(ne);
                    if (find_const_in_block(instrs, n, b, &ncst)) { nhasc = true; nother = a; }
                    else if (find_const_in_block(instrs, n, a, &ncst)) { nhasc = true; nother = b; }
                }
                if (nhasc && ncst == 1 && nother == v0) {
                    ValueName v1 = ne->dest;
                    if (instr_uses_value(br, v1)) {
                        int uses0 = count_value_uses(instrs, n, v0);
                        int uses1 = count_value_uses(instrs, n, v1);
                        br_bitinfo_put(isel, br, bit, true);  /* NE(bit,1): true when bit==0 */
                        if (uses0 == 1) ld->op = IROP_NOP;
                        if (uses1 == 1) ne->op = IROP_NOP;
                        continue;
                    }
                }
            }
            /* LOAD(sbit) -> EQ(sbit, 0) -> BR: eq(sbit,0) is true when bit==0, use JNB (invert=true) */
            if (ne && br && ne->op == IROP_EQ && br->op == IROP_BR) {
                ValueName other = -1;
                if (ne_is_compare_zero(instrs, n, ne, &other) && other == v0) {
                    ValueName v1 = ne->dest;
                    if (instr_uses_value(br, v1)) {
                        int uses0 = count_value_uses(instrs, n, v0);
                        int uses1 = count_value_uses(instrs, n, v1);
                        br_bitinfo_put(isel, br, bit, true);
                        if (uses0 == 1) ld->op = IROP_NOP;
                        if (uses1 == 1) ne->op = IROP_NOP;
                        continue;
                    }
                }
            }
            /* LOAD(sbit) -> EQ(sbit, 1) -> BR: eq(sbit,1) is true when bit==1, use JB (invert=false) */
            if (ne && br && ne->op == IROP_EQ && br->op == IROP_BR) {
                ValueName other = -1;
                int64_t cst = 0;
                bool has_cst = false;
                /* 检查内联立即数 */
                if (is_imm_operand(ne, &cst)) {
                    has_cst = true; other = get_src1_value(ne);
                } else {
                    /* 检查 args 里的常量 */
                    ValueName a = get_src1_value(ne);
                    ValueName b = get_src2_value(ne);
                    if (find_const_in_block(instrs, n, b, &cst)) { has_cst = true; other = a; }
                    else if (find_const_in_block(instrs, n, a, &cst)) { has_cst = true; other = b; }
                }
                if (has_cst && cst == 1 && other == v0) {
                    ValueName v1 = ne->dest;
                    if (instr_uses_value(br, v1)) {
                        int uses0 = count_value_uses(instrs, n, v0);
                        int uses1 = count_value_uses(instrs, n, v1);
                        br_bitinfo_put(isel, br, bit, false);  /* EQ(bit,1): true when bit==1, no invert */
                        if (uses0 == 1) ld->op = IROP_NOP;
                        if (uses1 == 1) ne->op = IROP_NOP;
                        continue;
                    }
                }
            }
        }

        if (i + 3 < n) {
            Instr* lnot = instrs[i + 1];
            Instr* ne = instrs[i + 2];
            Instr* br = instrs[i + 3];
            if (lnot && ne && br && lnot->op == IROP_LNOT && ne->op == IROP_NE && br->op == IROP_BR) {
                ValueName v1 = lnot->dest;
                ValueName other = -1;
                if (get_src1_value(lnot) == v0 && ne_is_compare_zero(instrs, n, ne, &other) && other == v1) {
                    ValueName v2 = ne->dest;
                    if (instr_uses_value(br, v2)) {
                        int uses0 = count_value_uses(instrs, n, v0);
                        int uses1 = count_value_uses(instrs, n, v1);
                        int uses2 = count_value_uses(instrs, n, v2);
                        br_bitinfo_put(isel, br, bit, true);
                        if (uses0 == 1) ld->op = IROP_NOP;
                        if (uses1 == 1) lnot->op = IROP_NOP;
                        if (uses2 == 1) ne->op = IROP_NOP;
                        continue;
                    }
                }
            }
        }
    }

    for (int i = 0; i < n; i++) {
        Instr* br = instrs[i];
        if (!br || br->op != IROP_BR || !br->args || br->args->len < 1) continue;

        ValueName cond = *(ValueName*)list_get(br->args, 0);
        Instr* def_ne = NULL;
        Instr* def_lnot = NULL;
        Instr* def_load = NULL;
        bool invert = false;

        Instr* def = find_def_instr_in_func(isel->ctx->current_func, cond);
        if (def && def->op == IROP_NE) {
            ValueName other = -1;
            if (ne_is_compare_zero_def(isel->ctx->current_func, def, &other)) {
                def_ne = def;
                cond = other;
                def = find_def_instr_in_func(isel->ctx->current_func, cond);
            }
        }
        /* EQ(sbit, 0): eq(x,0) is true when x==0, equivalent to LNOT of the sbit (invert) */
        if (def && def->op == IROP_EQ) {
            ValueName other = -1;
            if (ne_is_compare_zero_def(isel->ctx->current_func, def, &other)) {
                def_ne = def;  /* reuse def_ne slot to NOP this instruction */
                cond = other;
                invert = !invert;
                def = find_def_instr_in_func(isel->ctx->current_func, cond);
            }
        }
        /* EQ(sbit, 1): eq(x,1) is true when x==1, no invert needed */
        if (def && def->op == IROP_EQ) {
            int64_t eq_cst = 0;
            bool eq_has_const = false;
            if (is_imm_operand(def, &eq_cst)) {
                eq_has_const = true;
            } else {
                ValueName eq_src2 = get_src2_value(def);
                Instr* cdef2 = find_def_instr_in_func(isel->ctx->current_func, eq_src2);
                if (cdef2 && cdef2->op == IROP_CONST) {
                    eq_cst = cdef2->imm.ival; eq_has_const = true;
                }
            }
            if (eq_has_const && eq_cst == 1) {
                def_ne = def;  /* NOP this EQ instruction if use_count==1 */
                cond = get_src1_value(def);
                /* invert unchanged: EQ(sbit,1) is true when bit==1, same as direct sbit check */
                def = find_def_instr_in_func(isel->ctx->current_func, cond);
            }
        }

        if (def && def->op == IROP_LNOT) {
            def_lnot = def;
            cond = get_src1_value(def);
            invert = !invert;
            def = find_def_instr_in_func(isel->ctx->current_func, cond);
        }

        if (def && def->op == IROP_LOAD && is_sbit_type(def->mem_type)) {
            def_load = def;
            const char* bit = get_sbit_var_name(isel, def_load);
            if (!bit && def_load->args && def_load->args->len > 0) {
                ValueName ptr = *(ValueName*)list_get(def_load->args, 0);
                bit = resolve_addr_symbol_in_block(instrs, n, ptr);
            }
            if (!bit) continue;

            bool ok = true;
            if (def_ne && count_value_uses(instrs, n, def_ne->dest) != 1) ok = false;
            if (def_lnot && count_value_uses(instrs, n, def_lnot->dest) != 1) ok = false;
            /* Note: def_load use_count may be > 1 (e.g. loop with backedge PHI).
             * JB/JNB reads the hardware bit directly so it is always safe. */
            if (!ok) continue;

            br_bitinfo_put(isel, br, bit, invert);
            if (def_ne && count_value_uses(instrs, n, def_ne->dest) == 1) def_ne->op = IROP_NOP;
            if (def_lnot && count_value_uses(instrs, n, def_lnot->dest) == 1) def_lnot->op = IROP_NOP;
            if (def_load && count_value_uses(instrs, n, def_load->dest) == 1) def_load->op = IROP_NOP;
        }
    }
}

/* precompute_sbit_cpl: detect "sbit = !sbit" pattern and record it in the
 * sbit_cpl_stores dict.  All intermediate instructions (LNOT / TRUNC / NE /
 * EQ wrappers) plus the source LOAD are NOP'd so they produce no code.
 * emit_store() checks sbit_cpl_stores first and emits a single CPL. */
void precompute_sbit_cpl(ISelContext* isel, Instr** instrs, int n) {
    if (!isel || !instrs || n <= 0 || !isel->ctx || !isel->ctx->current_func) return;
    if (!isel->sbit_cpl_stores) return;
    Func* func = isel->ctx->current_func;

    for (int i = 0; i < n; i++) {
        Instr* store = instrs[i];
        if (!store || store->op != IROP_STORE) continue;
        if (!is_sbit_type(store->mem_type)) continue;
        if (!store->args || store->args->len < 2) continue;

        ValueName ptr = *(ValueName*)list_get(store->args, 0);
        ValueName val = *(ValueName*)list_get(store->args, 1);

        /* Resolve the sbit name for the destination pointer.
         * At precompute time value_to_addr is not yet populated (it is filled
         * by emit_addr during code generation).  Try three sources in order:
         *  1. ADDR instr in current block (fast)
         *  2. ADDR instr anywhere in function (handles cross-block ADDR)
         *  3. STORE labels */
        const char* store_name = resolve_addr_symbol_in_block(instrs, n, ptr);
        if (!store_name) {
            Instr* addr_def = find_def_instr_in_func(func, ptr);
            if (addr_def && addr_def->op == IROP_ADDR &&
                addr_def->labels && addr_def->labels->len > 0) {
                const char* lbl = (const char*)list_get(addr_def->labels, 0);
                if (lbl && lbl[0] == '@') lbl++;
                store_name = lbl;
            }
        }
        if (!store_name && store->labels && store->labels->len > 0) {
            const char* lbl = (const char*)list_get(store->labels, 0);
            if (lbl && lbl[0] == '@') lbl++;
            store_name = lbl;
        }
        if (!store_name) continue;

        /* Walk def chain through LNOT / TRUNC / NE / EQ to reach LOAD sbit */
        ValueName chain = val;
        bool found_not = false;
        Instr* chain_instrs[8];
        int chain_len = 0;

        for (int depth = 0; depth < 8; depth++) {
            Instr* def = find_def_instr_in_func(func, chain);
            if (!def) break;
            if (def->op == IROP_LNOT) {
                found_not = !found_not;
                chain_instrs[chain_len++] = def;
                chain = get_src1_value(def);
            } else if (def->op == IROP_TRUNC || def->op == IROP_ZEXT || def->op == IROP_SEXT) {
                chain_instrs[chain_len++] = def;
                chain = get_src1_value(def);
            } else if (def->op == IROP_NE || def->op == IROP_EQ) {
                ValueName other = -1;
                if (ne_is_compare_zero_def(func, def, &other)) {
                    if (def->op == IROP_EQ) found_not = !found_not;
                    chain_instrs[chain_len++] = def;
                    chain = other;
                } else break;
            } else if (def->op == IROP_XOR) {
                ValueName xa = get_src1_value(def);
                ValueName xb = get_src2_value(def);
                int64_t cv = 0;
                bool has = false;
                ValueName other = 0;
                if (is_imm_operand(def, &cv)) { other = xa; has = true; }
                else if (xb > 0 && try_get_value_const(isel, xb, &cv)) { other = xa; has = true; }
                else if (xa > 0 && try_get_value_const(isel, xa, &cv)) { other = xb; has = true; }
                if (has && (cv & 0xFF) == 1) {
                    found_not = !found_not;
                    chain_instrs[chain_len++] = def;
                    chain = other;
                } else break;
            } else {
                break;
            }
        }

        /* chain must now point to a LOAD sbit */
        Instr* src_load = find_def_instr_in_func(func, chain);
        if (!src_load || src_load->op != IROP_LOAD || !is_sbit_type(src_load->mem_type)) continue;
        if (!src_load->args || src_load->args->len < 1) continue;

        /* Resolve source sbit name */
        ValueName src_ptr = *(ValueName*)list_get(src_load->args, 0);
        const char* src_name = resolve_addr_symbol_in_block(instrs, n, src_ptr);
        if (!src_name) {
            Instr* src_addr_def = find_def_instr_in_func(func, src_ptr);
            if (src_addr_def && src_addr_def->op == IROP_ADDR &&
                src_addr_def->labels && src_addr_def->labels->len > 0) {
                const char* lbl = (const char*)list_get(src_addr_def->labels, 0);
                if (lbl && lbl[0] == '@') lbl++;
                src_name = lbl;
            }
        }
        if (src_name && src_name[0] == '@') src_name++;
        if (!src_name) continue;
        bool same_sbit = (src_ptr == ptr) ||
                         (src_name && store_name && strcmp(src_name, store_name) == 0);
        if (same_sbit && !found_not) continue;

        /* All intermediate values and the src_load must be single-use in this
         * block so it is safe to NOP them. */
        bool all_single_use = true;
        for (int ci = 0; ci < chain_len; ci++) {
            if (chain_instrs[ci]->dest > 0 &&
                count_value_uses(instrs, n, chain_instrs[ci]->dest) > 1) {
                all_single_use = false;
                break;
            }
        }
        if (all_single_use && src_load->dest > 0 &&
            count_value_uses(instrs, n, src_load->dest) > 1)
            all_single_use = false;

        if (!all_single_use) continue;

        /* Record this STORE in the dict so emit_store can emit CPL/bit copy */
        if (same_sbit) {
            sbit_cpl_store_put(isel, store, store_name);
        } else {
            char rec[160];
            snprintf(rec, sizeof(rec), "%c:%s", found_not ? 'I' : 'C', src_name);
            sbit_cpl_store_put(isel, store, rec);
        }

        /* NOP all intermediate chain instructions (they produce no useful code
         * after CPL optimisation – the sbit is read and written atomically). */
        for (int ci = 0; ci < chain_len; ci++) {
            chain_instrs[ci]->op = IROP_NOP;
        }

        /* NOP the src_load (no longer needed – CPL reads+writes the bit) */
        src_load->op = IROP_NOP;
    }
}


void precompute_br_simplify(ISelContext* isel, Instr** instrs, int n) {
    if (!isel || !instrs || n <= 0) return;
    for (int i = 0; i < n; i++) {
        Instr* ins = instrs[i];
        if (!ins) continue;

        if (ins->op == IROP_LNOT && i + 1 < n) {
            Instr* br = instrs[i + 1];
            if (br && br->op == IROP_BR && instr_uses_value(br, ins->dest)) {
                ValueName v0 = get_src1_value(ins);
                if (count_value_uses(instrs, n, ins->dest) == 1) {
                    ValueName* p = list_get(br->args, 0);
                    if (p) *p = v0;
                    br_invert_put(isel, br, true);
                    ins->op = IROP_NOP;
                    continue;
                }
            }
        }

        if (ins->op == IROP_NE && i + 1 < n) {
            Instr* br = instrs[i + 1];
            ValueName other = -1;
            if (br && br->op == IROP_BR && ne_is_compare_zero(instrs, n, ins, &other)) {
                if (instr_uses_value(br, ins->dest) && count_value_uses(instrs, n, ins->dest) == 1) {
                    ValueName* p = list_get(br->args, 0);
                    if (p) *p = other;
                    ins->op = IROP_NOP;
                    continue;
                }
            }
        }

        if (ins->op == IROP_LNOT && i + 2 < n) {
            Instr* ne = instrs[i + 1];
            Instr* br = instrs[i + 2];
            ValueName other = -1;
            if (ne && br && ne->op == IROP_NE && br->op == IROP_BR && ne_is_compare_zero(instrs, n, ne, &other)) {
                ValueName v1 = ne->dest;
                if (other == ins->dest && instr_uses_value(br, v1)) {
                    if (count_value_uses(instrs, n, ins->dest) == 1 && count_value_uses(instrs, n, v1) == 1) {
                        ValueName v0 = get_src1_value(ins);
                        ValueName* p = list_get(br->args, 0);
                        if (p) *p = v0;
                        br_invert_put(isel, br, true);
                        ins->op = IROP_NOP;
                        ne->op = IROP_NOP;
                        continue;
                    }
                }
            }
        }
    }
}

void emit_inline_asm_instr(ISelContext* isel, Instr* ins) {
    if (!isel || !ins || !ins->labels || ins->labels->len <= 0) return;

    char* asm_text = list_get(ins->labels, 0);
    if (!asm_text) return;
    c51_emit_asm_text(isel->sec, asm_text);
}

static void setup_call_param_u8(ISelContext* isel, Instr* ins, const char* callee_name, int param_pos, int class_index, ValueName v, RegMove* moves, int* move_count) {
    if (class_index >= 6) {
        if (callee_name && isel) {
            char sym[128];
            snprintf(sym, sizeof(sym), "__param_%s_%d", callee_name, param_pos);
            int64_t imm_val = 0;
            if (try_get_value_const(isel, v, &imm_val)) {
                emit_store_symbol_imm_byte(isel, sym, 0, (int)imm_val, ins);
                return;
            }
            const char* src_sym = lookup_value_addr_symbol(isel, v);
            if (src_sym && isel_get_value_reg(isel, v) == SPILL_REG) {
                emit_load_symbol_byte(isel, src_sym, 0, "A", ins);
                emit_store_symbol_byte(isel, sym, 0, "A", NULL);
                return;
            }
            const char* src_lo = isel_get_lo_reg(isel, v);
            if (src_lo) emit_store_symbol_byte(isel, sym, 0, src_lo, ins);
        }
        return;
    }
    int targ = param_regs_char[class_index];
    const char* dst = isel_reg_name(targ);
    int64_t imm_val = 0;
    if (try_get_value_const(isel, v, &imm_val)) {
        if (*move_count < 64) {
            moves[(*move_count)++] = (RegMove){.dst = targ, .src = IMM_REG, .imm = (int)(imm_val & 0xFF)};
        } else {
            char imm_str[32];
            snprintf(imm_str, sizeof(imm_str), "#%d", (int)(imm_val & 0xFF));
            emit_mov(isel, dst, imm_str, ins);
        }
        return;
    }
    const char* src_sym_u8 = lookup_value_addr_symbol(isel, v);
    if (src_sym_u8 && isel_get_value_reg(isel, v) == SPILL_REG) {
        if (*move_count < 64) {
            RegMove mv; memset(&mv, 0, sizeof(mv));
            mv.dst = targ; mv.src = XSYM_REG; mv.imm = 0;
            snprintf(mv.opnd, sizeof(mv.opnd), "%s", src_sym_u8);
            moves[(*move_count)++] = mv;
        } else {
            emit_load_symbol_byte(isel, src_sym_u8, 0, dst, ins);
        }
        return;
    }
    const char* src_lo = isel_get_lo_reg(isel, v);

    if (isel_get_value_reg(isel, v) == SPILL_REG) {
        int r = isel_reload_spill(isel, v, 1, ins);
        if (r >= 0) src_lo = isel_reg_name(r);
        else {
            /* No temp reg – defer symbol load to after parallel reg moves */
            if (src_sym_u8) {
                if (*move_count < 64) {
                    RegMove mv; memset(&mv, 0, sizeof(mv));
                    mv.dst = targ; mv.src = XSYM_REG; mv.imm = 0;
                    snprintf(mv.opnd, sizeof(mv.opnd), "%s", src_sym_u8);
                    moves[(*move_count)++] = mv;
                } else {
                    emit_load_symbol_byte(isel, src_sym_u8, 0, dst, ins);
                }
            }
            return;
        }
    } else if (isel->ctx && isel->ctx->value_to_addr) {
        char* ktmp = int_to_key(v);
        const char* sym2 = (const char*)dict_get(isel->ctx->value_to_addr, ktmp);
        free(ktmp);
        if (sym2) {
            int r = isel_reload_spill(isel, v, 1, ins);
            if (r >= 0) src_lo = isel_reg_name(r);
            else {
                if (*move_count < 64) {
                    RegMove mv; memset(&mv, 0, sizeof(mv));
                    mv.dst = targ; mv.src = XSYM_REG; mv.imm = 0;
                    snprintf(mv.opnd, sizeof(mv.opnd), "%s", sym2);
                    moves[(*move_count)++] = mv;
                } else {
                    emit_load_symbol_byte(isel, sym2, 0, dst, ins);
                }
                return;
            }
        }
    }

    int src_reg = reg_index_from_name(src_lo);
    if (src_reg < 0 && src_lo && is_memory_operand_local(src_lo)) {
        int r = isel_reload_spill(isel, v, 1, ins);
        if (r >= 0) {
            src_lo = isel_reg_name(r);
            src_reg = r;
        } else {
            /* No temp reg available – emit MOV dst, mem directly */
            emit_mov(isel, dst, src_lo, ins);
            return;
        }
    }

    if (src_reg >= 0) {
        if (*move_count < 64) {
            moves[(*move_count)++] = (RegMove){.dst = targ, .src = src_reg};
        }
    } else if (src_lo && strcmp(src_lo, dst) != 0) {
        emit_mov(isel, dst, src_lo, ins);
    }
}

static void setup_call_param_u16(ISelContext* isel, Instr* ins, const char* callee_name, int param_pos, int class_index, ValueName v, RegMove* moves, int* move_count) {
    if (class_index >= 3) {
        if (callee_name && isel) {
            char sym[128];
            snprintf(sym, sizeof(sym), "__param_%s_%d", callee_name, param_pos);
            int64_t imm_val = 0;
            if (try_get_value_const(isel, v, &imm_val)) {
                emit_store_symbol_imm_byte(isel, sym, 0, (int)(imm_val & 0xFF), ins);
                emit_store_symbol_imm_byte(isel, sym, 1, (int)((imm_val >> 8) & 0xFF), NULL);
                return;
            }
            const char* src_lo = isel_get_extended_lo_reg(isel, v, 2);
            const char* src_hi = isel_get_extended_hi_reg(isel, v, 2);
            if (src_lo) emit_store_symbol_byte(isel, sym, 0, src_lo, ins);
            if (src_hi) emit_store_symbol_byte(isel, sym, 1, src_hi, NULL);
        }
        return;
    }

    int targ_hi = param_regs_int_h[class_index];
    int targ_lo = param_regs_int_l[class_index];
    const char* dst_hi = isel_reg_name(targ_hi);
    const char* dst_lo = isel_reg_name(targ_lo);
    int64_t imm_val = 0;
    if (try_get_value_const(isel, v, &imm_val)) {
        if (*move_count + 2 <= 64) {
            moves[(*move_count)++] = (RegMove){.dst = targ_hi, .src = IMM_REG, .imm = (int)((imm_val >> 8) & 0xFF)};
            moves[(*move_count)++] = (RegMove){.dst = targ_lo, .src = IMM_REG, .imm = (int)(imm_val & 0xFF)};
        } else {
            char imm_hi[32], imm_lo[32];
            snprintf(imm_hi, sizeof(imm_hi), "#%d", (int)((imm_val >> 8) & 0xFF));
            snprintf(imm_lo, sizeof(imm_lo), "#%d", (int)(imm_val & 0xFF));
            emit_mov(isel, dst_hi, imm_hi, ins);
            emit_mov(isel, dst_lo, imm_lo, NULL);
        }
        return;
    }
    /* For spilled values, isel_get_extended_hi_reg and isel_get_extended_lo_reg
     * both emit load-to-A and return "A", clobbering each other.  Instead, detect
     * a spill up-front and use the IDATA symbol address directly so we can emit
     *   MOV dst_hi, (__spill_N + 1)
     *   MOV dst_lo, __spill_N
     * which are valid 8051 direct-addressing MOV instructions.
     * Note: the memory layout for a 16-bit spill is:
     *   sym+0 = lo byte, sym+1 = hi byte  (matches Keil ABI lo/hi convention) */
    {
        int base_reg = isel_get_value_reg(isel, v);
        if (base_reg == SPILL_REG) {
            const char* sym = lookup_value_addr_symbol(isel, v);
            if (sym) {
                int vsize = get_value_size(isel, v);
                if (*move_count + 2 <= 64) {
                    RegMove mh; memset(&mh, 0, sizeof(mh));
                    mh.dst = targ_hi;
                    if (vsize <= 1) {
                        mh.src = IMM_REG; mh.imm = 0;
                    } else {
                        mh.src = XSYM_REG; mh.imm = 1;
                        snprintf(mh.opnd, sizeof(mh.opnd), "%s", sym);
                    }
                    moves[(*move_count)++] = mh;
                    RegMove ml; memset(&ml, 0, sizeof(ml));
                    ml.dst = targ_lo; ml.src = XSYM_REG; ml.imm = 0;
                    snprintf(ml.opnd, sizeof(ml.opnd), "%s", sym);
                    moves[(*move_count)++] = ml;
                } else {
                    if (vsize <= 1) emit_mov(isel, dst_hi, "#0", ins);
                    else emit_load_symbol_byte(isel, sym, 1, dst_hi, ins);
                    emit_load_symbol_byte(isel, sym, 0, dst_lo, NULL);
                }
            } else {
                /* sym lookup failed: load via A as fallback */
                int r = isel_reload_spill(isel, v, 2, ins);
                if (r >= 0) {
                    if (*move_count < 64)
                        moves[(*move_count)++] = (RegMove){.dst = targ_hi, .src = r};
                    if (*move_count < 64)
                        moves[(*move_count)++] = (RegMove){.dst = targ_lo, .src = r + 1};
                } else {
                    emit_mov(isel, dst_hi, "A", ins); /* last resort */
                    emit_mov(isel, dst_lo, "A", NULL);
                }
            }
            return;
        }
    }

    const char* src_hi = isel_get_extended_hi_reg(isel, v, 2);
    const char* src_lo = isel_get_extended_lo_reg(isel, v, 2);

    int src_hi_reg = reg_index_from_name(src_hi);
    int src_lo_reg = reg_index_from_name(src_lo);

    if ((src_hi_reg < 0 && src_hi && is_memory_operand_local(src_hi)) ||
        (src_lo_reg < 0 && src_lo && is_memory_operand_local(src_lo))) {
        int r = isel_reload_spill(isel, v, 2, ins);
        if (r >= 0) {
            src_hi = isel_reg_name(r);
            src_lo = isel_reg_name(r + 1);
            src_hi_reg = r;
            src_lo_reg = r + 1;
        } else {
            const char* sym = lookup_value_addr_symbol(isel, v);
            if (!sym && isel->ctx && isel->ctx->value_to_spill) {
                char* spk = int_to_key(v);
                sym = (const char*)dict_get(isel->ctx->value_to_spill, spk);
                free(spk);
            }
            if (sym) {
                int vsize2 = get_value_size(isel, v);
                if (*move_count + 2 <= 64) {
                    RegMove mh; memset(&mh, 0, sizeof(mh));
                    mh.dst = targ_hi;
                    if (vsize2 <= 1) {
                        mh.src = IMM_REG; mh.imm = 0;
                    } else {
                        mh.src = XSYM_REG; mh.imm = 1;
                        snprintf(mh.opnd, sizeof(mh.opnd), "%s", sym);
                    }
                    moves[(*move_count)++] = mh;
                    RegMove ml; memset(&ml, 0, sizeof(ml));
                    ml.dst = targ_lo; ml.src = XSYM_REG; ml.imm = 0;
                    snprintf(ml.opnd, sizeof(ml.opnd), "%s", sym);
                    moves[(*move_count)++] = ml;
                } else {
                    if (vsize2 <= 1) emit_mov(isel, dst_hi, "#0", ins);
                    else emit_load_symbol_byte(isel, sym, 1, dst_hi, ins);
                    emit_load_symbol_byte(isel, sym, 0, dst_lo, NULL);
                }
            }
            return;
        }
    }

    if (src_hi_reg >= 0) {
        if (*move_count < 64) {
            moves[(*move_count)++] = (RegMove){.dst = targ_hi, .src = src_hi_reg};
        }
    } else if (src_hi && strcmp(src_hi, dst_hi) != 0) {
        emit_mov(isel, dst_hi, src_hi, ins);
    }

    if (src_lo_reg >= 0) {
        if (*move_count < 64) {
            moves[(*move_count)++] = (RegMove){.dst = targ_lo, .src = src_lo_reg};
        }
    } else if (src_lo && strcmp(src_lo, dst_lo) != 0) {
        emit_mov(isel, dst_lo, src_lo, ins);
    }
}

static void setup_call_param_u24(ISelContext* isel, Instr* ins, const char* callee_name, int param_pos, int class_index, ValueName v, RegMove* moves, int* move_count) {
    if (class_index != 0) {
        if (callee_name && isel) {
            char sym[128];
            snprintf(sym, sizeof(sym), "__param_%s_%d", callee_name, param_pos);
            char sym1[192], sym2[192];
            snprintf(sym1, sizeof(sym1), "(%s + 1)", sym);
            snprintf(sym2, sizeof(sym2), "(%s + 2)", sym);
            const char* lo = isel_get_lo_reg(isel, v);
            const char* hi = isel_get_hi_reg(isel, v);
            if (lo) emit_mov(isel, sym, lo, ins);
            if (hi) emit_mov(isel, sym1, hi, NULL);
            int base = isel_get_value_reg(isel, v);
            if (base >= 0 && base + 2 < 8) emit_mov(isel, sym2, isel_reg_name(base + 2), NULL);
        }
        return;
    }

    int64_t imm_val = 0;
    if (try_get_value_const(isel, v, &imm_val)) {
        if (*move_count + 3 <= 64) {
            moves[(*move_count)++] = (RegMove){.dst = 1, .src = IMM_REG, .imm = (int)((imm_val >> 16) & 0xFF)};
            moves[(*move_count)++] = (RegMove){.dst = 2, .src = IMM_REG, .imm = (int)((imm_val >> 8) & 0xFF)};
            moves[(*move_count)++] = (RegMove){.dst = 3, .src = IMM_REG, .imm = (int)(imm_val & 0xFF)};
        } else {
            char imm0[32], imm1[32], imm2[32];
            snprintf(imm0, sizeof(imm0), "#%d", (int)((imm_val >> 16) & 0xFF));
            snprintf(imm1, sizeof(imm1), "#%d", (int)((imm_val >> 8) & 0xFF));
            snprintf(imm2, sizeof(imm2), "#%d", (int)(imm_val & 0xFF));
            emit_mov(isel, "R1", imm0, ins);
            emit_mov(isel, "R2", imm1, NULL);
            emit_mov(isel, "R3", imm2, NULL);
        }
        return;
    }

    int base = isel_get_value_reg(isel, v);
    if (base >= 0 && base + 2 < 8) {
        if (*move_count < 64) moves[(*move_count)++] = (RegMove){.dst = 1, .src = base};
        if (*move_count < 64) moves[(*move_count)++] = (RegMove){.dst = 2, .src = base + 1};
        if (*move_count < 64) moves[(*move_count)++] = (RegMove){.dst = 3, .src = base + 2};
        return;
    }

    if (base == SPILL_REG) {
        int r = isel_reload_spill(isel, v, 3, ins);
        if (r >= 0 && r + 2 < 8) {
            if (*move_count < 64) moves[(*move_count)++] = (RegMove){.dst = 1, .src = r};
            if (*move_count < 64) moves[(*move_count)++] = (RegMove){.dst = 2, .src = r + 1};
            if (*move_count < 64) moves[(*move_count)++] = (RegMove){.dst = 3, .src = r + 2};
        }
    }
}

static void setup_call_param_u32(ISelContext* isel, Instr* ins, const char* callee_name,
                                 int param_pos, int class_index, ValueName v,
                                 RegMove* moves, int* move_count) {
    if (class_index != 0) {
        if (callee_name && isel) {
            char sym[128];
            snprintf(sym, sizeof(sym), "__param_%s_%d", callee_name, param_pos);
            c51_long_store_value_to_symbol(isel, v, sym, 0, 4, ins);
        }
        return;
    }
    int64_t imm_val = 0;
    if (is_imm_operand(ins, &imm_val) || try_get_value_const(isel, v, &imm_val)) {
        if (*move_count + 4 <= 64) {
            for (int i = 0; i < 4; i++) {
                moves[(*move_count)++] = (RegMove){.dst = 4 + i, .src = IMM_REG,
                                                   .imm = (int)(((uint64_t)imm_val >> (8 * i)) & 0xFF)};
            }
        } else {
            for (int i = 0; i < 4; i++) {
                char buf[16];
                snprintf(buf, sizeof(buf), "#%d", (int)(((uint64_t)imm_val >> (8 * i)) & 0xFF));
                emit_mov(isel, isel_reg_name(4 + i), buf, (i == 0) ? ins : NULL);
            }
        }
        return;
    }
    int base = isel_get_value_reg(isel, v);
    if (base >= 0 && base + 3 < 8) {
        for (int i = 0; i < 4; i++) {
            if (*move_count < 64)
                moves[(*move_count)++] = (RegMove){ .dst = 4 + i, .src = base + i };
        }
        return;
    }
    const char* sym = lookup_value_addr_symbol(isel, v);
    if (sym) {
        for (int i = 0; i < 4; i++) {
            emit_load_symbol_byte(isel, sym, i, isel_reg_name(4 + i),
                                  (i == 0) ? ins : NULL);
        }
        return;
    }
    c51_long_ensure_scratch(isel);
    c51_long_stage_value(isel, v, 4, 0, ins);
    for (int i = 0; i < 4; i++) {
        char ref[64];
        c51_long_scratch_ref(i, ref, sizeof(ref));
        isel_emit(isel, "MOV", "A", ref, NULL);
        emit_mov(isel, isel_reg_name(4 + i), "A", NULL);
    }
}

static void emit_indirect_callee_to_dptr(ISelContext* isel, Instr* ins, ValueName callee) {
    if (!isel || callee <= 0) return;
    int reg = isel_get_value_reg(isel, callee);
    if (reg == SPILL_REG) {
        const char* sym = NULL;
        if (isel->ctx && isel->ctx->value_to_spill) {
            char* k = int_to_key(callee);
            sym = (const char*)dict_get(isel->ctx->value_to_spill, k);
            free(k);
        }
        if (!sym) sym = lookup_value_addr_symbol(isel, callee);
        if (sym) {
            SectionKind sec = get_symbol_section_kind(isel, sym);
            if (sec == SEC_IDATA || sec == SEC_DATA) {
                char lo[192], hi[192];
                snprintf(lo, sizeof(lo), "%s", sym);
                snprintf(hi, sizeof(hi), "(%s + 1)", sym);
                isel_emit(isel, "MOV", "A", lo, NULL);
                isel_emit(isel, "MOV", "DPL", "A", NULL);
                isel_emit(isel, "MOV", "A", hi, NULL);
                isel_emit(isel, "MOV", "DPH", "A", NULL);
                return;
            }
        }
    }
    const char* lo = isel_get_lo_reg(isel, callee);
    char lob[32]; snprintf(lob, sizeof(lob), "%s", lo ? lo : "R7");
    const char* hi = isel_get_hi_reg(isel, callee);
    char hib[32]; snprintf(hib, sizeof(hib), "%s", hi ? hi : "R6");
    if (strcmp(lob, "A") == 0 && strcmp(hib, "A") == 0) {
        /* 拒绝同时依赖 A: 尽量回退到寄存器读 */
        isel_emit(isel, "MOV", "DPH", "R6", NULL);
        isel_emit(isel, "MOV", "DPL", "R7", NULL);
        return;
    }
    if (strcmp(lob, "A") == 0) {
        isel_emit(isel, "MOV", "DPL", "A", NULL);
        emit_mov(isel, "DPH", hib, NULL);
    } else if (strcmp(hib, "A") == 0) {
        isel_emit(isel, "MOV", "DPH", "A", NULL);
        emit_mov(isel, "DPL", lob, ins);
    } else {
        emit_mov(isel, "DPL", lob, ins);
        emit_mov(isel, "DPH", hib, NULL);
    }
}

static Func* find_unit_func_name(SSAUnit* unit, const char* name) {
    if (!unit || !unit->funcs || !name) return NULL;
    for (Iter it = list_iter(unit->funcs); !iter_end(it);) {
        Func* f = iter_next(&it);
        if (f && f->name && strcmp(f->name, name) == 0) return f;
    }
    return NULL;
}

static bool func_reaches_name_vis(SSAUnit* unit, const char* from, const char* target,
                                 const char* visited[], int vcount) {
    if (!from || !target) return false;
    if (strcmp(from, target) == 0) return true;
    for (int i = 0; i < vcount; i++) {
        if (visited[i] && strcmp(visited[i], from) == 0) return false;
    }
    if (vcount >= 32) return false;
    visited[vcount++] = from;
    Func* f = find_unit_func_name(unit, from);
    if (!f) return false;
    for (Iter bit = list_iter(f->blocks); !iter_end(bit);) {
        Block* blk = iter_next(&bit);
        if (!blk || !blk->instrs) continue;
        for (Iter iit = list_iter(blk->instrs); !iter_end(iit);) {
            Instr* ins = iter_next(&iit);
            if (!ins || ins->op != IROP_CALL || !ins->labels || ins->labels->len < 1) continue;
            if (ins->labels->len > 1 &&
                strcmp((const char*)list_get(ins->labels, 1), "indirect") == 0) continue;
            const char* callee = (const char*)list_get(ins->labels, 0);
            if (!callee) continue;
            if (strcmp(callee, target) == 0) return true;
            if (func_reaches_name_vis(unit, callee, target, visited, vcount)) return true;
        }
    }
    return false;
}

static bool func_reaches_name(SSAUnit* unit, const char* from, const char* target, int depth) {
    (void)depth;
    const char* visited[32];
    memset(visited, 0, sizeof(visited));
    return func_reaches_name_vis(unit, from, target, visited, 0);
}

bool c51_call_edge_is_recursive(ISelContext* isel, Func* caller, const char* callee_name) {
    if (!isel || !isel->ctx || !isel->ctx->unit || !caller || !caller->name || !callee_name)
        return false;
    if (strcmp(callee_name, caller->name) == 0) return true;
    return func_reaches_name(isel->ctx->unit, callee_name, caller->name, 0);
}

bool c51_func_is_recursive(ISelContext* isel, Func* func) {
    if (!isel || !isel->ctx || !func) return false;
    for (Iter bit = list_iter(func->blocks); !iter_end(bit);) {
        Block* blk = iter_next(&bit);
        if (!blk || !blk->instrs) continue;
        for (Iter iit = list_iter(blk->instrs); !iter_end(iit);) {
            Instr* ins = iter_next(&iit);
            if (!ins || ins->op != IROP_CALL || !ins->labels || ins->labels->len < 1) continue;
            if (ins->labels->len > 1 &&
                strcmp((const char*)list_get(ins->labels, 1), "indirect") == 0) continue;
            const char* callee = (const char*)list_get(ins->labels, 0);
            if (callee && c51_call_edge_is_recursive(isel, func, callee)) return true;
        }
    }
    return false;
}

bool c51_unit_has_recursion(SSAUnit* unit) {
    if (!unit || !unit->funcs) return false;
    for (Iter fit = list_iter(unit->funcs); !iter_end(fit);) {
        Func* f = iter_next(&fit);
        if (!f || !f->name || !f->blocks) continue;
        for (Iter bit = list_iter(f->blocks); !iter_end(bit);) {
            Block* blk = iter_next(&bit);
            if (!blk || !blk->instrs) continue;
            for (Iter iit = list_iter(blk->instrs); !iter_end(iit);) {
                Instr* ins = iter_next(&iit);
                if (!ins || ins->op != IROP_CALL || !ins->labels || ins->labels->len < 1) continue;
                if (ins->labels->len > 1 &&
                    strcmp((const char*)list_get(ins->labels, 1), "indirect") == 0) continue;
                const char* callee = (const char*)list_get(ins->labels, 0);
                if (!callee) continue;
                if (strcmp(callee, f->name) == 0) return true;
                const char* visited[32];
                memset(visited, 0, sizeof(visited));
                if (func_reaches_name_vis(unit, callee, f->name, visited, 0)) return true;
            }
        }
    }
    return false;
}

bool c51_name_is_recursive(ISelContext* isel, const char* fname) {
    if (!isel || !isel->ctx || !isel->ctx->unit || !fname) return false;
    Func* f = find_unit_func_name(isel->ctx->unit, fname);
    if (!f) return false;
    return c51_func_is_recursive(isel, f);
}

/* 递归函数总数与槽步长: XRAM 0x2000..0xFBFF 可用 (0xFC00 起为软件返回栈)。
 *   <=3 个递归函数: 步长 0x4000 (64B/帧 × 256 层)
 *   <=6 个:         步长 0x2000 (64B/帧 × 128 层)
 *   <=12 个:        步长 0x1000 (64B/帧 × 64 层) */
static int c51_rec_func_count(ISelContext* isel) {
    int n = 0;
    if (!isel || !isel->ctx || !isel->ctx->unit || !isel->ctx->unit->funcs) return 0;
    for (Iter it = list_iter(isel->ctx->unit->funcs); !iter_end(it);) {
        Func* f = iter_next(&it);
        if (f && c51_func_is_recursive(isel, f)) n++;
    }
    return n;
}

static int c51_rec_slot_stride(int nrec) {
    if (nrec <= 3) return 0x4000;
    if (nrec <= 6) return 0x2000;
    return 0x1000;
}

int c51_rec_slot_for_func(ISelContext* isel, Func* func) {
    if (!isel || !isel->ctx || !isel->ctx->unit || !isel->ctx->unit->funcs || !func) return 0;
    int slot = 0;
    for (Iter it = list_iter(isel->ctx->unit->funcs); !iter_end(it);) {
        Func* f = iter_next(&it);
        if (!f) continue;
        if (f == func) break;
        if (c51_func_is_recursive(isel, f)) slot++;
    }
    int nrec = c51_rec_func_count(isel);
    int max_slots = (nrec <= 3) ? 3 : ((nrec <= 6) ? 6 : 12);
    return slot % (max_slots > 0 ? max_slots : 1);
}

static void rec_emit_addr(ISelContext* isel, const char* depth, int off) {
    /* XRAM 递归保存区: 0x2000 + slot*stride + depth*64 + off */
    int nrec = c51_rec_func_count(isel);
    int stride = c51_rec_slot_stride(nrec);
    int base = 0x2000 + (isel ? isel->rec_slot * stride : 0);
    int addv = base + off;
    char loimm[16], hiimm[16];
    snprintf(loimm, sizeof(loimm), "#%d", addv & 0xFF);
    snprintf(hiimm, sizeof(hiimm), "#%d", (addv >> 8) & 0xFF);
    emit_load_symbol_byte(isel, depth, 0, "A", NULL);
    isel_emit(isel, "MOV", "B", "#64", NULL);
    isel_emit(isel, "MUL", "AB", NULL, NULL);
    isel_emit(isel, "ADD", "A", loimm, NULL);
    isel_emit(isel, "MOV", "DPL", "A", NULL);
    isel_emit(isel, "MOV", "A", "B", NULL);
    isel_emit(isel, "ADDC", "A", hiimm, NULL);
    isel_emit(isel, "MOV", "DPH", "A", NULL);
}

static void rec_save_restore_locals(ISelContext* isel, bool save) {
    if (!isel || !isel->ctx || !isel->ctx->obj || !isel->rec_depth_sym) return;
    const char* depth = isel->rec_depth_sym;
    ObjFile* obj = isel->ctx->obj;
    typedef struct { const char* name; int size; int off; int sec_kind; } RSym;
    RSym syms[64];
    int ns = 0, total = 0;
    int count = (int)obj->symbols->len;
    int start = isel->rec_sym_start;
    if (start < 0) start = 0;
    for (int i = start; i < count && ns < 64; i++) {
        Symbol* s = (Symbol*)list_get(obj->symbols, i);
        if (!s || !s->name || s->kind != SYM_DATA || s->section < 0) continue;
        if (!(s->flags & SYM_FLAG_LOCAL)) continue;
        if (strncmp(s->name, "__phi_", 6) == 0) continue;
        if (strcmp(s->name, "__c51_lscr") == 0) continue;
        if (strcmp(s->name, "__c51_swsp") == 0) continue;
        Section* sec = obj_get_section(obj, s->section);
        if (!sec || (sec->kind != SEC_DATA && sec->kind != SEC_IDATA &&
                     sec->kind != SEC_XDATA)) continue;
        if (s->size <= 0) continue;
        if (total + s->size > 64) continue;
        syms[ns].name = s->name;
        syms[ns].size = s->size;
        syms[ns].off = total;
        syms[ns].sec_kind = (int)sec->kind;
        total += s->size;
        ns++;
    }
    if (save) {
        int off = 0;
        c51_long_ensure_scratch(isel);
        char tmp_ref[64];
        c51_long_scratch_ref(14, tmp_ref, sizeof(tmp_ref));
        for (int k = 0; k < ns; k++) {
            for (int b = 0; b < syms[k].size; b++, off++) {
                if (syms[k].sec_kind == (int)SEC_XDATA) {
                    emit_load_symbol_byte(isel, syms[k].name, b, "A", NULL);
                    isel_emit(isel, "MOV", tmp_ref, "A", NULL);
                    rec_emit_addr(isel, depth, off);
                    isel_emit(isel, "MOV", "A", tmp_ref, NULL);
                    isel_emit(isel, "MOVX", "@DPTR", "A", NULL);
                } else {
                    rec_emit_addr(isel, depth, off);
                    emit_load_symbol_byte(isel, syms[k].name, b, "A", NULL);
                    isel_emit(isel, "MOVX", "@DPTR", "A", NULL);
                }
            }
        }
        emit_load_symbol_byte(isel, depth, 0, "A", NULL);
        isel_emit(isel, "INC", "A", NULL, NULL);
        emit_store_symbol_byte(isel, depth, 0, "A", NULL);
    } else {
        emit_load_symbol_byte(isel, depth, 0, "A", NULL);
        isel_emit(isel, "DEC", "A", NULL, NULL);
        emit_store_symbol_byte(isel, depth, 0, "A", NULL);
        int off = total - 1;
        for (int k = ns - 1; k >= 0; k--) {
            for (int b = syms[k].size - 1; b >= 0; b--, off--) {
                rec_emit_addr(isel, depth, off);
                isel_emit(isel, "MOVX", "A", "@DPTR", NULL);
                emit_store_symbol_byte(isel, syms[k].name, b, "A", NULL);
            }
        }
    }
}

static void emit_indirect_call_prepare(ISelContext* isel, Instr* ins, ValueName callee) {
    /* 间接调用使用共享跳板 _icall_tramp:
     *   LCALL _icall_tramp 自动把下一条指令地址压栈作为返回地址;
     *   跳板 CLR A; JMP @A+DPTR 跳到函数指针, callee RET 返回调用点之后。
     * 这样无需把局部 continuation 标签地址装入 DPTR (避免段基址移位问题)。 */
    if (isel && isel->ctx) isel->ctx->needs_icall_tramp = 1;
    emit_indirect_callee_to_dptr(isel, ins, callee);
}

static void bind_call_result_to_return_regs(ISelContext* isel, ValueName dest, int size) {
    if (!isel || !isel->ctx || !isel->ctx->value_to_reg || dest <= 0) return;

    int base_reg = -1;
    if (size == 1) base_reg = 7;
    else if (size == 2) base_reg = 6;
    else if (size == 4) base_reg = 4;
    else return;

    int* reg_num = malloc(sizeof(int));
    if (!reg_num) return;
    *reg_num = base_reg;

    char* key = int_to_key(dest);
    dict_put(isel->ctx->value_to_reg, key, reg_num);

    for (int offset = 0; offset < size; offset++) {
        if (base_reg + offset < 8) {
            isel->reg_val[base_reg + offset] = dest;
        }
    }
}

static Func* find_direct_callee(ISelContext* isel, const char* name) {
    if (!isel || !isel->ctx || !isel->ctx->unit || !isel->ctx->unit->funcs || !name) return NULL;
    for (Iter it = list_iter(isel->ctx->unit->funcs); !iter_end(it);) {
        Func* func = iter_next(&it);
        if (func && func->name && strcmp(func->name, name) == 0) return func;
    }
    return NULL;
}

/* 变参调用: 将 named_count 之后的额外实参打包到 XRAM 0xF000 起的缓冲区。
 * 每个实参按整数提升后的宽度打包: char/short -> 2B (符号扩展), int/ptr -> 2B,
 * long -> 4B; 小端布局 (与 c51 内存布局/va_arg 解引用一致)。 */
static void c51_pack_varargs(ISelContext* isel, Instr* ins, int arg_start, int named_count) {
    if (!isel || !ins || !ins->args) return;
    int nargs = (int)ins->args->len;
    if (arg_start + named_count >= nargs) return;
    isel_emit(isel, "PUSH", "ACC", NULL, NULL);
    int off = 0;
    for (int k = arg_start + named_count; k < nargs; k++) {
        ValueName v = *(ValueName*)list_get(ins->args, k);
        int sz = get_value_size(isel, v);
        int pw = (sz >= 4) ? 4 : 2;
        for (int b = 0; b < pw; b++) {
            c51_long_read_byte_a(isel, v, b, pw, NULL);
            char imm[24];
            snprintf(imm, sizeof(imm), "#%d", (0xF000 + off + b) & 0xFFFF);
            isel_emit(isel, "MOV", "DPTR", imm, NULL);
            isel_emit(isel, "MOVX", "@DPTR", "A", NULL);
        }
        off += pw;
    }
    isel_emit(isel, "POP", "ACC", NULL, NULL);
}

void emit_call_instr(ISelContext* isel, Instr* ins, Instr* next) {
    if (!isel || !ins || !ins->labels || ins->labels->len < 1) return;
    const char* fname = list_get(ins->labels, 0);
    if (!fname) return;

    bool indirect = ins->labels->len > 1 && strcmp((const char*)list_get(ins->labels, 1), "indirect") == 0;
    int arg_start = indirect ? 1 : 0;
    ValueName callee_val = (indirect && ins->args && ins->args->len > 0)
        ? *(ValueName*)list_get(ins->args, 0)
        : -1;
    Func* callee_func = indirect ? NULL : find_direct_callee(isel, fname);

    /* 变参调用: 具名形参走正常 ABI, 额外实参打包到 0xF000 缓冲区 */
    bool call_is_variadic = ins->is_variadic ? true : false;
    int call_named_count = ins->args ? (int)ins->args->len - arg_start : 0;
    if (call_is_variadic) {
        int fixed_named = ins->fixed_params;
        if (callee_func && callee_func->param_types)
            fixed_named = (int)callee_func->param_types->len;
        if (fixed_named < 0) fixed_named = 0;
        if (fixed_named > call_named_count) fixed_named = call_named_count;
        call_named_count = fixed_named;
    }

    /* ── Pre-pass: simulate callee's alloc_param_regs to detect which params
       will be spilled to memory (__param_<fname>_<pos>) due to register
       conflicts.  The caller must mirror that decision so it passes those
       arguments via memory rather than the (conflicting) register pair. ── */
    int total_args = ins->args ? (ins->args->len - arg_start) : 0;
#define MAX_CALL_PARAMS 32
    bool param_should_spill[MAX_CALL_PARAMS];
    int  param_size_arr[MAX_CALL_PARAMS];
    for (int i = 0; i < MAX_CALL_PARAMS; i++) { param_should_spill[i] = false; param_size_arr[i] = 1; }

    if (callee_func && callee_func->param_types && total_args > 0) {
        bool sim_used[8] = {false};
        int sim_s1 = 0, sim_s2 = 0, sim_s3 = 0, sim_s4 = 0;
        int n_params = callee_func->param_types->len;
        for (int pi = 0; pi < n_params && pi < MAX_CALL_PARAMS; pi++) {
            Ctype* pt = list_get(callee_func->param_types, pi);
            if (!pt) continue;
            int sz = c51_abi_type_size(pt);
            param_size_arr[pi] = sz;
            int ci = 0;
            if      (sz == 1) ci = sim_s1;
            else if (sz == 2) ci = sim_s2;
            else if (sz == 3) ci = sim_s3;
            else if (sz == 4) ci = sim_s4;

            /* Get the register set this param would occupy */
            int regs[4]; int rcnt = 0;
            bool has = (sz == 1 && ci < 3) || (sz == 2 && ci < 3) || (sz == 3 && ci == 0) || (sz == 4 && ci == 0);
            if (has) {
                if (sz == 1) {
                    /* regs_size1 = {7,5,3} */
                    static const int rs1[] = {7,5,3};
                    regs[0] = rs1[ci]; rcnt = 1;
                } else if (sz == 2) {
                    /* regs_size2_high={6,4,2}, regs_size2_low={7,5,3} */
                    static const int rsh[] = {6,4,2};
                    static const int rsl[] = {7,5,3};
                    regs[0] = rsh[ci]; regs[1] = rsl[ci]; rcnt = 2;
                } else if (sz == 3) {
                    /* regs_size3 = {4,5,6,7} first 3 */
                    regs[0]=4; regs[1]=5; regs[2]=6; rcnt=3;
                } else if (sz == 4) {
                    regs[0]=4; regs[1]=5; regs[2]=6; regs[3]=7; rcnt=4;
                }
            }

            bool conflict = !has;
            for (int ri = 0; ri < rcnt && !conflict; ri++) {
                if (sim_used[regs[ri]]) conflict = true;
            }

            if (conflict) {
                param_should_spill[pi] = true;
            } else {
                for (int ri = 0; ri < rcnt; ri++) sim_used[regs[ri]] = true;
            }

            if      (sz == 1) sim_s1++;
            else if (sz == 2) sim_s2++;
            else if (sz == 3) sim_s3++;
            else if (sz == 4) sim_s4++;
        }
    }

    /* 变参额外实参打包 (在参数搬移之前读取源值; 使用 A/DPTR 不影响 R2-R7 形参寄存器) */
    if (call_is_variadic && call_named_count < total_args) {
        c51_pack_varargs(isel, ins, arg_start, call_named_count);
    }

    /* 间接调用: 必须在参数搬移 (可能直接写参数寄存器) 之前把函数指针装入 DPTR */
    if (indirect && callee_val > 0) {
        emit_indirect_call_prepare(isel, ins, callee_val);
    }

    int size1_index = 0;
    int size2_index = 0;
    int size3_index = 0;
    int size4_index = 0;

    RegMove moves[64];
    int move_count = 0;
    int arg_limit = arg_start + call_named_count;
    for (int k = arg_start; ins->args && k < arg_limit; k++) {
        ValueName v = *(ValueName*)list_get(ins->args, k);
        char* key = int_to_key(v);
        Ctype* t = NULL;
        if (isel->ctx && isel->ctx->value_type) {
            t = (Ctype*)dict_get(isel->ctx->value_type, key);
        }
        free(key);

        int param_pos = k - arg_start;
        int size = 0;
        if (callee_func && callee_func->param_types && param_pos < callee_func->param_types->len) {
            Ctype* param_type = list_get(callee_func->param_types, param_pos);
            if (param_type) size = c51_abi_type_size(param_type);
        }
        if (size <= 0) {
            size = t ? c51_abi_type_size(t) : 1;
        }

        /* If the callee will receive this param via memory, the caller must
           store it to __param_<fname>_<param_pos> directly, bypassing the
           normal register-class assignment. */
        if (param_pos < MAX_CALL_PARAMS && param_should_spill[param_pos]) {
            /* Store directly to the callee's memory slot */
            char sym[128];
            snprintf(sym, sizeof(sym), "__param_%s_%d", fname, param_pos);
            int64_t imm_val = 0;
            if (size == 1) {
                if (try_get_value_const(isel, v, &imm_val)) {
                    emit_store_symbol_imm_byte(isel, sym, 0, (int)(imm_val & 0xFF), ins);
                } else {
                    const char* src_lo = isel_get_lo_reg(isel, v);
                    if (src_lo) emit_store_symbol_byte(isel, sym, 0, src_lo, ins);
                }
            } else if (size == 2) {
                if (try_get_value_const(isel, v, &imm_val)) {
                    emit_store_symbol_imm_byte(isel, sym, 0, (int)(imm_val & 0xFF), ins);
                    emit_store_symbol_imm_byte(isel, sym, 1, (int)((imm_val >> 8) & 0xFF), NULL);
                } else {
                    const char* src_lo = isel_get_extended_lo_reg(isel, v, 2);
                    const char* src_hi = isel_get_extended_hi_reg(isel, v, 2);
                    if (src_lo) emit_store_symbol_byte(isel, sym, 0, src_lo, ins);
                    if (src_hi) emit_store_symbol_byte(isel, sym, 1, src_hi, NULL);
                }
            } else if (size == 4) {
                c51_long_store_value_to_symbol(isel, v, sym, 0, 4, ins);
            }
            /* Intentionally skip incrementing size*_index since this slot
               was not assigned a register in the callee. */
            continue;
        }

        int class_index = 0;
        if (size == 1) {
            class_index = size1_index++;
        } else if (size == 2) {
            class_index = size2_index++;
        } else if (size == 3) {
            class_index = size3_index++;
        } else if (size == 4) {
            class_index = size4_index++;
        }

        if (size == 1) {
            setup_call_param_u8(isel, ins, fname, param_pos, class_index, v, moves, &move_count);
        } else if (size == 2) {
            setup_call_param_u16(isel, ins, fname, param_pos, class_index, v, moves, &move_count);
        } else if (size == 3) {
            setup_call_param_u24(isel, ins, fname, param_pos, class_index, v, moves, &move_count);
        } else if (size == 4) {
            setup_call_param_u32(isel, ins, fname, param_pos, class_index, v, moves, &move_count);
        }
    }

    emit_parallel_reg_moves(isel, moves, move_count, ins);

    if (indirect && callee_val > 0) {
        isel_emit(isel, "LCALL", "_icall_tramp", NULL, instr_to_ssa_str(ins));
    } else {
        bool rec_call = isel->ctx && isel->ctx->current_func &&
                        c51_call_edge_is_recursive(isel, isel->ctx->current_func, fname);
        bool sw_callee = c51_name_is_recursive(isel, fname);
        if (rec_call) rec_save_restore_locals(isel, true);
        if (sw_callee) {
            if (isel->ctx) isel->ctx->needs_swcall = 1;
            char dptr_op[256];
            snprintf(dptr_op, sizeof(dptr_op), "#_%s", fname);
            isel_emit(isel, "MOV", "DPTR", dptr_op, NULL);
            isel_emit(isel, "LCALL", "_swcall", NULL, instr_to_ssa_str(ins));
        } else {
            char callee[256];
            snprintf(callee, sizeof(callee), "_%s", fname);
            isel_emit(isel, "LCALL", callee, NULL, instr_to_ssa_str(ins));
        }
        if (rec_call) rec_save_restore_locals(isel, false);
    }

    if (ins->dest > 0) {
        int size = ins->type ? c51_abi_type_size(ins->type) : 1;
        if (!ins->type && callee_func && callee_func->ret_type)
            size = c51_abi_type_size(callee_func->ret_type);
        bool spill_dest = isel_value_is_spilled(isel, ins->dest);
        bool skip_copy_back = false;
        if (next && next->op == IROP_RET && next->args && next->args->len > 0) {
            ValueName ret_arg = *(ValueName*)list_get(next->args, 0);
            if (ret_arg == ins->dest) {
                skip_copy_back = true;
            }
        }

        if (skip_copy_back) {
            bind_call_result_to_return_regs(isel, ins->dest, size);
        } else if (spill_dest) {
            /* 溢出目标: 直接把返回值 R7/R6 存入溢出槽, 避免用 R0/R1 中转
             * 覆盖仍在使用的函数指针/跨调用值。 */
            const char* dsym = lookup_value_addr_symbol(isel, ins->dest);
            if (dsym) {
                if (size == 1) {
                    emit_store_symbol_byte(isel, dsym, 0, "R7", ins);
                } else if (size == 2) {
                    emit_store_symbol_byte(isel, dsym, 0, "R7", ins);
                    emit_store_symbol_byte(isel, dsym, 1, "R6", NULL);
                } else if (size == 4) {
                    for (int bi = 0; bi < 4; bi++)
                        emit_store_symbol_byte(isel, dsym, bi, isel_reg_name(4 + bi),
                                               (bi == 0) ? ins : NULL);
                }
            } else {
                int reg = alloc_reg_for_value(isel, ins->dest, size);
                int phys_reg = reg < 0 ? 0 : reg;
                if (size == 1) emit_mov(isel, isel_reg_name(phys_reg + 1), "R7", ins);
                else if (size == 2) {
                    RegMove rmov[2] = {{.dst = phys_reg, .src = 6},
                                       {.dst = phys_reg + 1, .src = 7}};
                    emit_parallel_reg_moves(isel, rmov, 2, ins);
                } else if (size == 4) {
                    RegMove rmov[4];
                    for (int bi = 0; bi < 4; bi++) {
                        rmov[bi].dst = phys_reg + bi;
                        rmov[bi].src = 4 + bi;
                    }
                    emit_parallel_reg_moves(isel, rmov, 4, ins);
                }
                isel_store_spill_from_reg(isel, ins->dest, phys_reg, size, ins);
            }
        } else {
            int reg = alloc_reg_for_value(isel, ins->dest, size);
            int phys_reg = reg;
            if (phys_reg < 0) phys_reg = 0;
            if (size == 1) {
                const char* lo = isel_reg_name(phys_reg + (size == 2 ? 1 : 0));
                if (strcmp("R7", lo) != 0) emit_mov(isel, lo, "R7", ins);
            } else if (size == 2) {
                RegMove rmov[2] = {{.dst = phys_reg, .src = 6},
                                   {.dst = phys_reg + 1, .src = 7}};
                emit_parallel_reg_moves(isel, rmov, 2, ins);
            } else if (size == 4) {
                if (phys_reg != 4) {
                    RegMove rmov[4];
                    for (int bi = 0; bi < 4; bi++) {
                        rmov[bi].dst = phys_reg + bi;
                        rmov[bi].src = 4 + bi;
                    }
                    emit_parallel_reg_moves(isel, rmov, 4, ins);
                }
            }
        }
    }
}

static void emit_sw_return(ISelContext* isel, Instr* ins) {
    char* ssa = instr_to_ssa_str(ins);
    isel_emit(isel, "MOV", "A", "__c51_swsp", ssa);
    if (ssa) free(ssa);
    isel_emit(isel, "DEC", "A", NULL, NULL);
    isel_emit(isel, "MOV", "__c51_swsp", "A", NULL);
    isel_emit(isel, "MOV", "B", "A", NULL);
    isel_emit(isel, "ADD", "A", "B", NULL);
    isel_emit(isel, "MOV", "DPL", "A", NULL);
    isel_emit(isel, "MOV", "A", "#0FCH", NULL);
    isel_emit(isel, "ADDC", "A", "#0", NULL);
    isel_emit(isel, "MOV", "DPH", "A", NULL);
    isel_emit(isel, "MOVX", "A", "@DPTR", NULL);
    isel_emit(isel, "MOV", "B", "A", NULL);
    isel_emit(isel, "INC", "DPTR", NULL, NULL);
    isel_emit(isel, "MOVX", "A", "@DPTR", NULL);
    isel_emit(isel, "MOV", "DPH", "A", NULL);
    isel_emit(isel, "MOV", "A", "B", NULL);
    isel_emit(isel, "MOV", "DPL", "A", NULL);
    isel_emit(isel, "CLR", "A", NULL, NULL);
    isel_emit(isel, "JMP", "@A+DPTR", NULL, NULL);
}

static void c51_mark_last_ret_width(ISelContext* isel, int width) {
    if (!isel || !isel->sec || !isel->sec->asminstrs || isel->sec->asminstrs->len <= 0) return;
    AsmInstr* a = (AsmInstr*)list_get(isel->sec->asminstrs, isel->sec->asminstrs->len - 1);
    if (a && a->op && (strcmp(a->op, "RET") == 0 || strcmp(a->op, "RETI") == 0))
        a->ret_width = width;
}

static void emit_function_ret(ISelContext* isel, Instr* ins) {
    if (isel && isel->ctx && isel->ctx->current_func &&
        c51_func_is_recursive(isel, isel->ctx->current_func)) {
        emit_sw_return(isel, ins);
        return;
    }
    isel_emit(isel, "RET", NULL, NULL, instr_to_ssa_str(ins));
}

void emit_ret(ISelContext* isel, Instr* ins) {
    if (isel && isel->ctx && isel->ctx->current_func && isel->ctx->current_func->is_interrupt) {
        Func* ifunc = isel->ctx->current_func;
        int isr_flags = c51_isr_scratch_flags(isel, ifunc);
        c51_isr_emit_scratch_save(isel, ifunc, isr_flags, false);
        for (int r = 7; r >= 0; r--) {
            char rbuf[8];
            snprintf(rbuf, sizeof(rbuf), "%d", r);
            isel_emit(isel, "POP", rbuf, NULL, NULL);
        }
        isel_emit(isel, "POP", "DPH", NULL, NULL);
        isel_emit(isel, "POP", "DPL", NULL, NULL);
        isel_emit(isel, "POP", "B", NULL, NULL);
        isel_emit(isel, "POP", "ACC", NULL, NULL);
        isel_emit(isel, "POP", "PSW", NULL, NULL);
        isel_emit(isel, "RETI", NULL, NULL, instr_to_ssa_str(ins));
        return;
    }

    int64_t imm_val = 0;
    if (is_imm_operand(ins, &imm_val)) {
        int ret_size = ins->type ? c51_abi_type_size(ins->type) : 1;
        if (!ins->type && isel && isel->ctx && isel->ctx->current_func &&
            isel->ctx->current_func->ret_type)
            ret_size = c51_abi_type_size(isel->ctx->current_func->ret_type);
        int lo = (int)(imm_val & 0xFF);
        char imm_lo[32]; snprintf(imm_lo, sizeof(imm_lo), "#%d", lo);
        char* ssa = instr_to_ssa_str(ins);
        isel_emit(isel, "MOV", "R7", imm_lo, ssa);
        if (ret_size == 2) {
            int hi = (int)((imm_val >> 8) & 0xFF);
            char imm_hi[32]; snprintf(imm_hi, sizeof(imm_hi), "#%d", hi);
            isel_emit(isel, "MOV", "R6", imm_hi, NULL);
        } else if (ret_size == 4) {
            for (int i = 0; i < 4; i++) {
                char ib[32];
                snprintf(ib, sizeof(ib), "#%d", (int)(((uint64_t)imm_val >> (8 * i)) & 0xFF));
                isel_emit(isel, "MOV", isel_reg_name(4 + i), ib, NULL);
            }
        }
        if (isel && isel->ctx && isel->ctx->current_func &&
            c51_func_is_recursive(isel, isel->ctx->current_func))
            emit_sw_return(isel, ins);
        else {
            isel_emit(isel, "RET", NULL, NULL, ssa);
            c51_mark_last_ret_width(isel, ret_size);
        }
        if (ssa) free(ssa);
        return;
    }

    if (ins->args && ins->args->len > 0) {
        ValueName ret_val = *(ValueName*)list_get(ins->args, 0);
        int ret_size = ins->type ? c51_abi_type_size(ins->type) : 1;
        if (!ins->type && isel && isel->ctx && isel->ctx->current_func &&
            isel->ctx->current_func->ret_type)
            ret_size = c51_abi_type_size(isel->ctx->current_func->ret_type);
        if (ret_size == 4) {
            c51_long_ensure_scratch(isel);
            c51_long_stage_value(isel, ret_val, 4, 0, ins);
            for (int i = 0; i < 4; i++) {
                char ref[64];
                c51_long_scratch_ref(i, ref, sizeof(ref));
                isel_emit(isel, "MOV", "A", ref, NULL);
                isel_emit(isel, "MOV", isel_reg_name(4 + i), "A", NULL);
            }
            emit_function_ret(isel, ins);
            c51_mark_last_ret_width(isel, 4);
            return;
        }
        const char* ret_lo = isel_get_extended_lo_reg(isel, ret_val, ret_size);
        if (ret_lo && strcmp(ret_lo, "R7") != 0) {
            emit_mov(isel, "R7", ret_lo, ins);
        }

        if (ret_size == 2) {
            int actual_size = get_value_size(isel, ret_val);
            Ctype* ret_ty = get_value_type(isel, ret_val);
            bool need_sign_ext = false;
            if (actual_size == 1 && ret_ty) {
                CtypeAttr attr = get_attr(ret_ty->attr);
                need_sign_ext = (!attr.ctype_unsigned && ret_ty->type != CTYPE_BOOL);
            }

            if (need_sign_ext) {
                isel_emit(isel, "MOV", "A", "R7", NULL);
                isel_emit(isel, "MOV", "C", "ACC.7", NULL);
                isel_emit(isel, "CLR", "A", NULL, NULL);
                isel_emit(isel, "SUBB", "A", "A", NULL);
                emit_mov(isel, "R6", "A", NULL);
            } else {
                const char* ret_hi = isel_get_extended_hi_reg(isel, ret_val, ret_size);
                if (ret_hi && strcmp(ret_hi, "R6") != 0) {
                    emit_mov(isel, "R6", ret_hi, ins);
                }
            }
        }
    }

    emit_function_ret(isel, ins);
    c51_mark_last_ret_width(isel, (ins->type ? c51_abi_type_size(ins->type) : 0));
}
