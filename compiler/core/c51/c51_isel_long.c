#include "c51_isel_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "c51_isel_regalloc.h"

/* 8051 32-bit (long) 支持辅助函数。
 *
 * 寄存器布局 (size>=3): base+0=byte0(LSB), base+1=byte1, base+2=byte2,
 * base+3=byte3(MSB)。内存/溢出槽布局相同: offset i = byte i (小端字节序)。
 * size==2 保持既有布局: base=高字节, base+1=低字节。
 *
 * 固定共享 IDATA scratch 符号 __c51_lscr (16 字节):
 *   0..3   : 操作数 A (byte0..3)
 *   4..7   : 操作数 B (byte0..3)
 *   8..11  : 结果临时
 *   12..15 : 通用临时
 * 运算本身不调用递归函数，ISR 与主程序可能共享 scratch 但只影响正在进行
 * 的长整数运算 (无跨调用存活)，足够满足当前后端模型。
 */

#define LONG_SCRATCH_SYM "__c51_lscr"

int c51_iram_used(C51GenContext* ctx) {
    int total = 0;
    if (!ctx || !ctx->obj) return 0;
    for (Iter it = list_iter(ctx->obj->sections); !iter_end(it);) {
        Section* s = iter_next(&it);
        if (s && (s->kind == SEC_DATA || s->kind == SEC_IDATA)) {
            int sz = s->bytes_len > 0 ? s->bytes_len : s->size;
            total += sz;
        }
    }
    return total;
}

/* 递归软件栈指针 (1 字节 IDATA)。与 long scratch 分开按需预留:
 * 不需要 long 运算的程序不再白占 16 字节 IDATA (HEX 里的 DB 数据也算尺寸)。 */
/* 该程序是否可能出现 4 字节 (long) 运算 → 需要 16 字节 __c51_lscr。
 * 保守扫描: 任一指令/全局的类型或内存类型宽度 >= 4 即认为需要。 */
bool c51_unit_needs_lscr(SSAUnit* unit) {
    if (!unit) return true;
    if (unit->globals) {
        for (Iter git = list_iter(unit->globals); !iter_end(git);) {
            GlobalVar* g = iter_next(&git);
            if (g && g->type && g->type->size >= 4) return true;
        }
    }
    if (unit->funcs) {
        for (Iter fit = list_iter(unit->funcs); !iter_end(fit);) {
            Func* f = iter_next(&fit);
            if (!f) continue;
            if (f->ret_type && f->ret_type->size >= 4) return true;
            if (f->param_types) {
                for (Iter pit = list_iter(f->param_types); !iter_end(pit);) {
                    Ctype* pt = iter_next(&pit);
                    if (pt && pt->size >= 4) return true;
                }
            }
            if (!f->blocks) continue;
            for (Iter bit = list_iter(f->blocks); !iter_end(bit);) {
                Block* b = iter_next(&bit);
                if (!b) continue;
                for (int pass = 0; pass < 2; pass++) {
                    List* L = (pass == 0) ? b->phis : b->instrs;
                    if (!L) continue;
                    for (Iter iit = list_iter(L); !iter_end(iit);) {
                        Instr* ii = iter_next(&iit);
                        if (!ii) continue;
                        if (ii->type && ii->type->size >= 4) return true;
                        if (ii->mem_type && ii->mem_type->size >= 4) return true;
                    }
                }
            }
        }
    }
    return false;
}

void c51_long_reserve_swsp(C51GenContext* ctx) {
    if (!ctx || !ctx->obj) return;
    ObjFile* obj = ctx->obj;
    for (Iter it = list_iter(obj->symbols); !iter_end(it);) {
        Symbol* s = iter_next(&it);
        if (s && s->name && strcmp(s->name, "__c51_swsp") == 0) return;
    }
    int sec_idx = obj_find_or_add_section(obj, "?ID?", SEC_IDATA, 1);
    Section* sec = obj_get_section(obj, sec_idx);
    if (!sec) return;
    int off = sec->size;
    section_append_zeros(sec, 1);
    obj_add_symbol(obj, "__c51_swsp", SYM_DATA, sec_idx, off, 1, SYM_FLAG_LOCAL);
}

void c51_long_reserve_scratch(C51GenContext* ctx, bool need_swsp) {
    if (!ctx || !ctx->obj) return;
    ObjFile* obj = ctx->obj;
    bool has_lscr = false;
    for (Iter it = list_iter(obj->symbols); !iter_end(it);) {
        Symbol* s = iter_next(&it);
        if (s && s->name && strcmp(s->name, LONG_SCRATCH_SYM) == 0) { has_lscr = true; break; }
    }
    if (!has_lscr) {
        int sec_idx = obj_find_or_add_section(obj, "?ID?", SEC_IDATA, 1);
        Section* sec = obj_get_section(obj, sec_idx);
        if (sec) {
            int off = sec->size;
            section_append_zeros(sec, 16);
            obj_add_symbol(obj, LONG_SCRATCH_SYM, SYM_DATA, sec_idx, off, 16, SYM_FLAG_LOCAL);
        }
    }
    if (need_swsp) c51_long_reserve_swsp(ctx);
}

void c51_long_ensure_scratch(ISelContext* isel) {
    if (!isel || !isel->ctx) return;
    c51_long_reserve_scratch(isel->ctx, false);
}

/* 判断中断函数是否使用共享暂存资源:
 *   bit0 (1): long 运算使用 __c51_lscr
 *   bit1 (2): 乘/除/取模/CALL 使用固定 IDATA 0x20..0x2F 或可能调用 helper
 */
int c51_isr_scratch_flags(ISelContext* isel, Func* func) {
    if (!isel || !func) return 0;
    int flags = 0;
    for (Iter bit = list_iter(func->blocks); !iter_end(bit);) {
        Block* blk = iter_next(&bit);
        if (!blk) continue;
        for (int pass = 0; pass < 2; pass++) {
            List* lst = (pass == 0) ? blk->phis : blk->instrs;
            if (!lst) continue;
            for (Iter it = list_iter(lst); !iter_end(it);) {
                Instr* ins = iter_next(&it);
                if (!ins) continue;
                if (ins->op == IROP_CALL) flags |= 3;
                if (ins->op == IROP_MUL || ins->op == IROP_DIV || ins->op == IROP_MOD)
                    flags |= 2;
                if (ins->type && c51_abi_type_size(ins->type) == 4) flags |= 1;
                if (ins->dest > 0 && get_value_size(isel, ins->dest) == 4) flags |= 1;
                if (ins->args) {
                    for (int i = 0; i < ins->args->len; i++) {
                        ValueName* pv = list_get(ins->args, i);
                        if (pv && *pv > 0 && get_value_size(isel, *pv) == 4) flags |= 1;
                    }
                }
            }
        }
    }
    return flags;
}

/* ISR 入口保存 / 出口恢复共享 scratch 到 XRAM 按中断号隔离区域。
 * base = 0x1000 + interrupt_id*64: +0..15 固定 helper scratch (0x20..0x2F),
 * +16..31 __c51_lscr。 */
void c51_isr_emit_scratch_save(ISelContext* isel, Func* func, int flags, bool save) {
    if (!isel || !func || flags == 0) return;
    int id = func->interrupt_id;
    if (id < 0) id = 0;
    int base = 0x1000 + ((id & 0x3F) * 64);
    if (save) {
        if (flags & 2) {
            char addr[32];
            snprintf(addr, sizeof(addr), "#%d", base);
            isel_emit(isel, "MOV", "DPTR", addr, NULL);
            isel_emit(isel, "MOV", "R0", "#32", NULL);
            isel_emit(isel, "MOV", "R1", "#16", NULL);
            char* l_loop = isel_new_label(isel, "Lisrsav");
            char lb_loop[64];
            snprintf(lb_loop, sizeof(lb_loop), "%s:", l_loop);
            isel_emit(isel, lb_loop, NULL, NULL, NULL);
            isel_emit(isel, "MOV", "A", "@R0", NULL);
            isel_emit(isel, "MOVX", "@DPTR", "A", NULL);
            isel_emit(isel, "INC", "R0", NULL, NULL);
            isel_emit(isel, "INC", "DPTR", NULL, NULL);
            isel_emit(isel, "DJNZ", "R1", l_loop, NULL);
            free(l_loop);
        }
        if (flags & 1) {
            char addr[32];
            snprintf(addr, sizeof(addr), "#%d", base + 16);
            isel_emit(isel, "MOV", "DPTR", addr, NULL);
            for (int i = 0; i < 16; i++) {
                char ref[64];
                c51_long_scratch_ref(i, ref, sizeof(ref));
                isel_emit(isel, "MOV", "A", ref, NULL);
                if (i > 0) isel_emit(isel, "INC", "DPTR", NULL, NULL);
                isel_emit(isel, "MOVX", "@DPTR", "A", NULL);
            }
        }
    } else {
        if (flags & 1) {
            char addr[32];
            snprintf(addr, sizeof(addr), "#%d", base + 16);
            isel_emit(isel, "MOV", "DPTR", addr, NULL);
            for (int i = 0; i < 16; i++) {
                char ref[64];
                c51_long_scratch_ref(i, ref, sizeof(ref));
                if (i > 0) isel_emit(isel, "INC", "DPTR", NULL, NULL);
                isel_emit(isel, "MOVX", "A", "@DPTR", NULL);
                isel_emit(isel, "MOV", ref, "A", NULL);
            }
        }
        if (flags & 2) {
            char addr[32];
            snprintf(addr, sizeof(addr), "#%d", base);
            isel_emit(isel, "MOV", "DPTR", addr, NULL);
            isel_emit(isel, "MOV", "R0", "#32", NULL);
            isel_emit(isel, "MOV", "R1", "#16", NULL);
            char* l_loop = isel_new_label(isel, "Lisrres");
            char lb_loop[64];
            snprintf(lb_loop, sizeof(lb_loop), "%s:", l_loop);
            isel_emit(isel, lb_loop, NULL, NULL, NULL);
            isel_emit(isel, "MOVX", "A", "@DPTR", NULL);
            isel_emit(isel, "MOV", "@R0", "A", NULL);
            isel_emit(isel, "INC", "R0", NULL, NULL);
            isel_emit(isel, "INC", "DPTR", NULL, NULL);
            isel_emit(isel, "DJNZ", "R1", l_loop, NULL);
            free(l_loop);
        }
    }
}

void c51_long_scratch_ref(int offset, char* out, size_t n) {
    if (!out || n == 0) return;
    if (offset <= 0) snprintf(out, n, "%s", LONG_SCRATCH_SYM);
    else snprintf(out, n, "(%s + %d)", LONG_SCRATCH_SYM, offset);
}

static void long_scratch_load_a(ISelContext* isel, int off, Instr* ins) {
    char ref[64];
    c51_long_scratch_ref(off, ref, sizeof(ref));
    if (ins) {
        char* ssa = instr_to_ssa_str(ins);
        isel_emit(isel, "MOV", "A", ref, ssa);
        free(ssa);
    } else {
        isel_emit(isel, "MOV", "A", ref, NULL);
    }
}

static void long_scratch_store_a(ISelContext* isel, int off) {
    char ref[64];
    c51_long_scratch_ref(off, ref, sizeof(ref));
    isel_emit(isel, "MOV", ref, "A", NULL);
}

/* 解析值的一个字节为可直接用于 MOV 的操作数 (寄存器/直接内存/立即数) */
static bool long_direct_byte_operand(ISelContext* isel, ValueName v, int byte_idx,
                                     char* out, size_t n) {
    if (!isel || !out || n == 0) return false;
    out[0] = '\0';
    int64_t imm = 0;
    if (try_get_value_const(isel, v, &imm)) {
        int b = (int)(((uint64_t)imm >> (byte_idx * 8)) & 0xFF);
        snprintf(out, n, "#%d", b);
        return true;
    }
    if (v <= 0) return false;
    int size = get_value_size(isel, v);
    if (size <= 0 || byte_idx >= size) return false;
    int reg = isel_get_value_reg(isel, v);
    if (reg >= 0 && reg < 8) {
        int r;
        if (size == 2) r = (byte_idx == 0) ? reg + 1 : reg;
        else if (size >= 3) r = reg + byte_idx;
        else r = reg;
        if (r < 0 || r >= 8) return false;
        snprintf(out, n, "%s", isel_reg_name(r));
        return true;
    }
    if (reg == ACC_REG) return false;
    const char* sym = NULL;
    if (isel->ctx && isel->ctx->value_to_spill) {
        char* k = int_to_key(v);
        sym = (const char*)dict_get(isel->ctx->value_to_spill, k);
        free(k);
    }
    if (!sym) sym = lookup_value_addr_symbol(isel, v);
    if (!sym) return false;
    SectionKind sec = get_symbol_section_kind(isel, sym);
    if (sec != SEC_IDATA && sec != SEC_DATA) return false;
    if (byte_idx == 0) snprintf(out, n, "%s", sym);
    else snprintf(out, n, "(%s + %d)", sym, byte_idx);
    return true;
}

void c51_long_stage_imm(ISelContext* isel, int64_t imm, int width, int scratch_base, Instr* ins) {
    c51_long_ensure_scratch(isel);
    for (int i = 0; i < width; i++) {
        char buf[16];
        snprintf(buf, sizeof(buf), "#%d", (int)(((uint64_t)imm >> (8 * i)) & 0xFF));
        char ref[64];
        c51_long_scratch_ref(scratch_base + i, ref, sizeof(ref));
        char* ssa = (i == 0 && ins) ? instr_to_ssa_str(ins) : NULL;
        isel_emit(isel, "MOV", ref, buf, ssa);
        free(ssa);
    }
}

void c51_long_stage_value(ISelContext* isel, ValueName v, int width, int scratch_base, Instr* ins) {
    c51_long_ensure_scratch(isel);
    for (int i = 0; i < width; i++) {
        char ref[64];
        c51_long_scratch_ref(scratch_base + i, ref, sizeof(ref));
        char op[192];
        if (long_direct_byte_operand(isel, v, i, op, sizeof(op))) {
            char* ssa = (i == 0 && ins) ? instr_to_ssa_str(ins) : NULL;
            isel_emit(isel, "MOV", ref, op, ssa);
            free(ssa);
        } else {
            c51_long_read_byte_a(isel, v, i, width, (i == 0) ? ins : NULL);
            isel_emit(isel, "MOV", ref, "A", NULL);
        }
    }
}

/* stage ins 的 rhs: 支持 inline 立即数 (is_imm_operand) 或 SSA 值 */
void c51_long_stage_rhs(ISelContext* isel, Instr* ins, ValueName rhs, int width,
                        int scratch_base, Instr* ann) {
    int64_t imm = 0;
    if (is_imm_operand(ins, &imm)) {
        c51_long_stage_imm(isel, imm, width, scratch_base, ann);
        return;
    }
    if (rhs > 0 && try_get_value_const(isel, rhs, &imm)) {
        c51_long_stage_imm(isel, imm, width, scratch_base, ann);
        return;
    }
    c51_long_stage_value(isel, rhs, width, scratch_base, ann);
}

/* 读取 SSA 值 v 的第 byte_idx 个字节到 A，必要时按 width 做符号/零扩展。 */
void c51_long_read_byte_a(ISelContext* isel, ValueName v, int byte_idx, int width, Instr* ins) {
    if (!isel) return;
    if (v <= 0) {
        isel_emit(isel, "MOV", "A", "#0", ins ? instr_to_ssa_str(ins) : NULL);
        if (ins) free(instr_to_ssa_str(ins));
        return;
    }
    int64_t imm = 0;
    if (try_get_value_const(isel, v, &imm)) {
        int b = (int)(((uint64_t)imm >> (byte_idx * 8)) & 0xFF);
        char buf[16];
        snprintf(buf, sizeof(buf), "#%d", b);
        if (ins) {
            char* ssa = instr_to_ssa_str(ins);
            isel_emit(isel, "MOV", "A", buf, ssa);
            free(ssa);
        } else {
            isel_emit(isel, "MOV", "A", buf, NULL);
        }
        return;
    }

    int size = get_value_size(isel, v);
    if (size <= 0) size = width;
    if (byte_idx >= size) {
        Ctype* t = get_value_type(isel, v);
        bool is_signed = false;
        if (t && t->type != CTYPE_PTR && t->type != CTYPE_BOOL) {
            is_signed = !get_attr(t->attr).ctype_unsigned;
        }
        if (!is_signed || size <= 0) {
            isel_emit(isel, "MOV", "A", "#0", NULL);
            return;
        }
        c51_long_read_byte_a(isel, v, size - 1, width, NULL);
        isel_emit(isel, "MOV", "C", "ACC.7", NULL);
        isel_emit(isel, "MOV", "A", "#0", NULL);
        isel_emit(isel, "SUBB", "A", "#0", NULL);
        return;
    }

    int reg = isel_get_value_reg(isel, v);
    if (reg >= 0 && reg < 8) {
        int r;
        if (size == 2) r = (byte_idx == 0) ? reg + 1 : reg;
        else if (size >= 3) r = reg + byte_idx;
        else r = reg;
        if (r < 0 || r >= 8) r = reg;
        const char* rn = isel_reg_name(r);
        if (ins) {
            char* ssa = instr_to_ssa_str(ins);
            isel_emit(isel, "MOV", "A", rn, ssa);
            free(ssa);
        } else {
            isel_emit(isel, "MOV", "A", rn, NULL);
        }
        return;
    }
    if (reg == ACC_REG) {
        if (byte_idx == 0) {
            /* 值在 A 中: 无需发射指令 */
            return;
        }
        c51_long_read_byte_a(isel, v, size - 1, width, NULL);
        isel_emit(isel, "MOV", "C", "ACC.7", NULL);
        isel_emit(isel, "MOV", "A", "#0", NULL);
        isel_emit(isel, "SUBB", "A", "#0", NULL);
        return;
    }

    const char* sym = NULL;
    if (isel->ctx && isel->ctx->value_to_spill) {
        char* k = int_to_key(v);
        sym = (const char*)dict_get(isel->ctx->value_to_spill, k);
        free(k);
    }
    if (!sym) sym = lookup_value_addr_symbol(isel, v);
    if (sym) {
        emit_load_symbol_byte(isel, sym, byte_idx, "A", ins);
        return;
    }
    isel_emit(isel, "MOV", "A", "#0", NULL);
}

/* 将 A 写入目标值 dest 的第 byte_idx 字节 (width 决定寄存器/内存布局) */
void c51_long_store_a_to_loc(ISelContext* isel, ValueName dest, int width, int byte_idx, Instr* ins) {
    if (!isel || dest <= 0) return;
    int reg = isel_get_value_reg(isel, dest);
    if (reg >= 0 && reg < 8) {
        int r;
        if (width == 2) r = (byte_idx == 0) ? reg + 1 : reg;
        else if (width >= 3) r = reg + byte_idx;
        else r = reg;
        if (r < 0 || r >= 8) r = reg;
        const char* dst = isel_reg_name(r);
        if (strcmp(dst, "A") != 0) {
            if (ins) {
                char* ssa = instr_to_ssa_str(ins);
                isel_emit(isel, "MOV", dst, "A", ssa);
                free(ssa);
            } else {
                isel_emit(isel, "MOV", dst, "A", NULL);
            }
        }
        return;
    }
    const char* sym = NULL;
    if (isel->ctx && isel->ctx->value_to_spill) {
        char* k = int_to_key(dest);
        sym = (const char*)dict_get(isel->ctx->value_to_spill, k);
        free(k);
    }
    if (!sym) sym = lookup_value_addr_symbol(isel, dest);
    if (sym) emit_store_symbol_byte(isel, sym, byte_idx, "A", ins);
}

/* 准备 4 字节目标位置: 返回寄存器基址、SPILL_REG 或 -1 */
int c51_long_prepare_dest_width(ISelContext* isel, Instr* ins, Instr* next, int width) {
    if (!isel || !ins || ins->dest <= 0) return 0;
    ValueName dest = ins->dest;
    if (isel_value_is_spilled(isel, dest)) return SPILL_REG;
    int reg = alloc_dest_reg(isel, ins, next, width, true);
    if (reg == SPILL_REG) return SPILL_REG;
    if (reg >= 0 && reg + width - 1 <= 7) {
        for (int j = 0; j < width; j++) {
            isel->reg_busy[reg + j] = true;
            isel->reg_val[reg + j] = dest;
        }
        return reg;
    }
    int tr = alloc_temp_reg(isel, dest, width);
    if (tr >= 0 && tr + width - 1 <= 7) {
        if (isel->ctx && isel->ctx->value_to_reg) {
            int* rp = malloc(sizeof(int));
            *rp = tr;
            char* key = int_to_key(dest);
            dict_put(isel->ctx->value_to_reg, key, rp);
        }
        for (int j = 0; j < width; j++) {
            isel->reg_busy[tr + j] = true;
            isel->reg_val[tr + j] = dest;
        }
        return tr;
    }
    const char* sym = isel_alloc_phi_temp_symbol(isel, width);
    if (sym && isel->ctx) {
        if (isel->ctx->value_to_spill) {
            char* k = int_to_key(dest);
            dict_put(isel->ctx->value_to_spill, k, strdup(sym));
        }
        if (isel->ctx->value_to_reg) {
            int* rp = malloc(sizeof(int));
            *rp = SPILL_REG;
            char* k = int_to_key(dest);
            dict_put(isel->ctx->value_to_reg, k, rp);
        }
        free((void*)sym);
        return SPILL_REG;
    }
    return 0;
}

int c51_long_prepare_dest(ISelContext* isel, Instr* ins, Instr* next) {
    return c51_long_prepare_dest_width(isel, ins, next, 4);
}

void c51_long_store_scratch_to_dest(ISelContext* isel, ValueName dest, int width,
                                    int scratch_base, Instr* ins) {
    int reg = isel_get_value_reg(isel, dest);
    const char* dsym = NULL;
    if (reg < 0 || reg >= 8) {
        dsym = lookup_value_addr_symbol(isel, dest);
    }
    for (int i = 0; i < width; i++) {
        c51_long_ensure_scratch(isel);
        char ref[64];
        c51_long_scratch_ref(scratch_base + i, ref, sizeof(ref));
        if (reg >= 0 && reg < 8) {
            int r;
            if (width == 2) r = (i == 0) ? reg + 1 : reg;
            else if (width >= 3) r = reg + i;
            else r = reg;
            if (r >= 0 && r < 8) {
                emit_mov(isel, isel_reg_name(r), ref, (i == 0) ? ins : NULL);
                continue;
            }
        }
        if (dsym) {
            emit_store_symbol_byte(isel, dsym, i, ref, (i == 0) ? ins : NULL);
            continue;
        }
        long_scratch_load_a(isel, scratch_base + i, (i == 0) ? ins : NULL);
        c51_long_store_a_to_loc(isel, dest, width, i, NULL);
    }
}

/* 复制 SSA 值 src 到目标 ins->dest (宽度 width)，处理重叠与窄值扩展 */
/* 将 32 位/宽常量写入 dest (供 select 内联立即数等使用) */
void c51_long_copy_imm_to_dest(ISelContext* isel, Instr* ins, Instr* next,
                               int64_t imm, int width) {
    if (!isel || !ins) return;
    int dreg = c51_long_prepare_dest_width(isel, ins, next, width);
    if (dreg == SPILL_REG) {
        const char* sym = lookup_value_addr_symbol(isel, ins->dest);
        if (sym) {
            for (int i = 0; i < width; i++)
                emit_store_symbol_imm_byte(isel, sym, i,
                    (int)(((uint64_t)imm >> (8 * i)) & 0xFF), (i == 0) ? ins : NULL);
            return;
        }
    } else if (dreg >= 0 && dreg + width - 1 <= 7) {
        for (int i = 0; i < width; i++) {
            char buf[16];
            snprintf(buf, sizeof(buf), "#%d", (int)(((uint64_t)imm >> (8 * i)) & 0xFF));
            emit_mov(isel, isel_reg_name(dreg + i), buf, (i == 0) ? ins : NULL);
        }
        return;
    }
}

void c51_long_copy_to_dest(ISelContext* isel, Instr* ins, Instr* next, ValueName src, int width) {
    if (!isel || !ins) return;
    int64_t imm = 0;
    bool is_const = try_get_value_const(isel, src, &imm);
    if (is_const) {
        c51_long_copy_imm_to_dest(isel, ins, next, imm, width);
        return;
    }
    int src_size = get_value_size(isel, src);
    int sreg = is_const ? -1 : isel_get_value_reg(isel, src);
    if (sreg >= 0 && sreg < 8 && src_size >= width && width <= 4) {
        int dreg = c51_long_prepare_dest_width(isel, ins, next, width);
        if (dreg >= 0 && dreg + width - 1 <= 7) {
            RegMove moves[4];
            int nmv = 0;
            bool ok = true;
            for (int i = 0; i < width; i++) {
                int r;
                if (src_size == 2) r = (i == 0) ? sreg + 1 : sreg;
                else if (src_size >= 3) r = sreg + i;
                else r = sreg;
                if (r < 0 || r >= 8) { ok = false; break; }
                moves[nmv++] = (RegMove){ .dst = dreg + i, .src = r };
            }
            if (ok) {
                emit_parallel_reg_moves(isel, moves, nmv, ins);
                return;
            }
        } else if (dreg == SPILL_REG) {
            const char* dsym = lookup_value_addr_symbol(isel, ins->dest);
            if (dsym) {
                for (int i = 0; i < width; i++) {
                    int r;
                    if (src_size == 2) r = (i == 0) ? sreg + 1 : sreg;
                    else if (src_size >= 3) r = sreg + i;
                    else r = sreg;
                    if (r < 0 || r >= 8) break;
                    emit_store_symbol_byte(isel, dsym, i, isel_reg_name(r),
                                           (i == 0) ? ins : NULL);
                }
                return;
            }
        }
    }
    if (!is_const && sreg == SPILL_REG) {
        const char* ssym = lookup_value_addr_symbol(isel, src);
        int dreg = c51_long_prepare_dest_width(isel, ins, next, width);
        if (ssym && dreg >= 0 && dreg + width - 1 <= 7) {
            for (int i = 0; i < width; i++) {
                int r;
                if (width == 2) r = (i == 0) ? dreg + 1 : dreg;
                else if (width >= 3) r = dreg + i;
                else r = dreg;
                emit_load_symbol_byte(isel, ssym, i, isel_reg_name(r),
                                      (i == 0) ? ins : NULL);
            }
            return;
        }
        if (ssym && dreg == SPILL_REG && src_size >= width) {
            const char* dsym = lookup_value_addr_symbol(isel, ins->dest);
            if (dsym) {
                for (int i = 0; i < width; i++) {
                    char op[192];
                    resolve_value_byte_operand(isel, src, i, op, sizeof(op));
                    if (!op[0]) break;
                    emit_store_symbol_byte(isel, dsym, i, op, (i == 0) ? ins : NULL);
                }
                return;
            }
        }
    }
    c51_long_ensure_scratch(isel);
    /* 回退: 先暂存到 scratch 再写目标 */
    for (int i = 0; i < width; i++) {
        c51_long_read_byte_a(isel, src, i, width, NULL);
        long_scratch_store_a(isel, i);
    }
    c51_long_prepare_dest_width(isel, ins, next, width);
    c51_long_store_scratch_to_dest(isel, ins->dest, width, 0, ins);
}

/* 向符号 (sym + base_off) 写入 SSA 值 val 的 size 个字节 (小端) */
void c51_long_store_value_to_symbol(ISelContext* isel, ValueName val, const char* sym,
                                    int base_off, int size, Instr* ins) {
    if (!isel || !sym || size <= 0) return;
    for (int i = 0; i < size; i++) {
        c51_long_read_byte_a(isel, val, i, size, (i == 0) ? ins : NULL);
        emit_store_symbol_byte(isel, sym, base_off + i, "A", NULL);
    }
}

/* 从符号 (sym + base_off) 读取 size 个字节到 ins->dest */
void c51_long_load_symbol_to_dest(ISelContext* isel, Instr* ins, Instr* next,
                                  const char* sym, int base_off, int size) {
    if (!isel || !ins || !sym || size <= 0) return;
    int dreg = c51_long_prepare_dest_width(isel, ins, next, size);
    if (dreg >= 0 && dreg + size - 1 <= 7) {
        for (int i = 0; i < size; i++) {
            int r;
            if (size == 2) r = (i == 0) ? dreg + 1 : dreg;
            else if (size >= 3) r = dreg + i;
            else r = dreg;
            emit_load_symbol_byte(isel, sym, base_off + i, isel_reg_name(r),
                                  (i == 0) ? ins : NULL);
        }
        return;
    }
    if (dreg == SPILL_REG) {
        const char* dsym = lookup_value_addr_symbol(isel, ins->dest);
        if (dsym) {
            for (int i = 0; i < size; i++) {
                emit_load_symbol_byte(isel, sym, base_off + i, "A", (i == 0) ? ins : NULL);
                emit_store_symbol_byte(isel, dsym, i, "A", NULL);
            }
            return;
        }
    }
    c51_long_ensure_scratch(isel);
    for (int i = 0; i < size; i++) {
        emit_load_symbol_byte(isel, sym, base_off + i, "A", (i == 0) ? ins : NULL);
        long_scratch_store_a(isel, 8 + i);
    }
    c51_long_prepare_dest_width(isel, ins, next, size);
    c51_long_store_scratch_to_dest(isel, ins->dest, size, 8, ins);
}

/* ---------- 算术 / 位运算 ---------- */

enum {
    LOP_ADD = 0,
    LOP_SUB,
    LOP_AND,
    LOP_OR,
    LOP_XOR,
};

/* 尝试把值的一个字节解析为无需暂存的 8051 操作数:
 * 立即数/Rn/IDATA/DATA 直接符号。失败(如 XDATA 溢出/窄值扩展)返回 false。 */
/* 4 字节值 v 若只被 32 位 div/mod 当作操作数使用 (没有其它消费者):
 * 它的 LOAD 不必物化到寄存器 —— div/mod 的 helper 装载阶段直接从符号读
 * (?C?SLDIV 要求操作数字节逆序, 直接按逆序装载可省掉 4 寄存器搬运)。 */
bool c51_value_used_only_by_long_divmod(ISelContext* isel, ValueName v) {
    if (!isel || !isel->ctx || !isel->ctx->current_func || v <= 0) return false;
    Func* f = isel->ctx->current_func;
    bool used = false;
    for (Iter bit = list_iter(f->blocks); !iter_end(bit);) {
        Block* b = iter_next(&bit);
        if (!b || !b->instrs) continue;
        for (Iter iit = list_iter(b->instrs); !iter_end(iit);) {
            Instr* ins = iter_next(&iit);
            if (!ins || !ins->args) continue;
            bool uses = false;
            for (int k = 0; k < ins->args->len; k++)
                if (*(ValueName*)list_get(ins->args, k) == v) { uses = true; break; }
            if (!uses) continue;
            used = true;
            if (ins->op != IROP_DIV && ins->op != IROP_MOD) return false;
            int sz = (ins->type && ins->type->size > 0) ? ins->type->size : 2;
            if (sz < 4) return false;
            if (!ins->args || ins->args->len < 2) return false;
            ValueName a0 = *(ValueName*)list_get(ins->args, 0);
            ValueName a1 = *(ValueName*)list_get(ins->args, 1);
            if (a0 != v && a1 != v) return false;
        }
    }
    return used;
}

/* v 若由 4 字节 LOAD(直接符号) 定义, 返回 (符号, 偏移); 供 helper 装载直接读内存 */
static bool long_operand_load_sym(ISelContext* isel, ValueName v,
                                  const char** out_sym, int* out_off) {
    if (!isel || !isel->ctx || !isel->ctx->current_func || v <= 0) return false;
    Func* f = isel->ctx->current_func;
    Instr* def = find_def_instr_in_func(f, v);
    if (!def || def->op != IROP_LOAD) return false;
    if (!def->args || def->args->len < 1) return false;
    ValueName p = *(ValueName*)list_get(def->args, 0);
    if (p <= 0) return false;
    const char* sym = NULL;
    int off = 0;
    if (!resolve_direct_mem_symbol(isel, def, p, &sym, &off) || !sym) return false;
    SectionKind sec = get_symbol_section_kind(isel, sym);
    if (sec != SEC_DATA && sec != SEC_IDATA) return false;
    if (out_sym) *out_sym = sym;
    if (out_off) *out_off = off;
    return true;
}

static bool long_byte_operand_fast(ISelContext* isel, ValueName v, int idx, int width,
                                   char* out, size_t n) {
    if (!isel || !out || n == 0) return false;
    out[0] = '\0';
    int64_t imm = 0;
    if (try_get_value_const(isel, v, &imm)) {
        int b = (int)(((uint64_t)imm >> (idx * 8)) & 0xFF);
        snprintf(out, n, "#%d", b);
        return true;
    }
    if (v <= 0) return false;
    int size = get_value_size(isel, v);
    if (size <= 0 || size > 4 || idx >= size) return false;
    /* 只被 32 位 div/mod 使用的 4 字节 LOAD 不物化到寄存器 (emit_load 已跳过):
     * 必须走符号直接读, 不能按 linscan 的寄存器绑定取 (那里是过期值)。 */
    if (size == 4 && c51_value_used_only_by_long_divmod(isel, v)) {
        const char* lsym = NULL; int loff = 0;
        if (long_operand_load_sym(isel, v, &lsym, &loff)) {
            if (idx == 0 && loff == 0) snprintf(out, n, "%s", lsym);
            else snprintf(out, n, "(%s + %d)", lsym, loff + idx);
            (void)width;
            return true;
        }
    }
    int reg = isel_get_value_reg(isel, v);
    if (reg >= 0 && reg < 8) {
        int r;
        if (size == 2) r = (idx == 0) ? reg + 1 : reg;
        else if (size >= 3) r = reg + idx;
        else r = reg;
        if (r < 0 || r >= 8) return false;
        snprintf(out, n, "%s", isel_reg_name(r));
        return true;
    }
    if (reg == ACC_REG) return false;
    const char* sym = NULL;
    if (isel->ctx && isel->ctx->value_to_spill) {
        char* k = int_to_key(v);
        sym = (const char*)dict_get(isel->ctx->value_to_spill, k);
        free(k);
    }
    if (!sym) sym = lookup_value_addr_symbol(isel, v);
    if (!sym) {
        /* 未物化的 4 字节 LOAD: 直接按符号读 (div/mod 操作数走这条路) */
        const char* lsym = NULL; int loff = 0;
        if (!long_operand_load_sym(isel, v, &lsym, &loff)) return false;
        if (idx == 0 && loff == 0) snprintf(out, n, "%s", lsym);
        else snprintf(out, n, "(%s + %d)", lsym, loff + idx);
        (void)width;
        return true;
    }
    SectionKind sec = get_symbol_section_kind(isel, sym);
    if (sec != SEC_IDATA && sec != SEC_DATA) return false;
    if (idx == 0) snprintf(out, n, "%s", sym);
    else snprintf(out, n, "(%s + %d)", sym, idx);
    (void)width;
    return true;
}

static bool long_fill_operand_bytes_fast(ISelContext* isel, Instr* ins, ValueName v,
                                         bool is_rhs, char bytes[4][192]) {
    int64_t imm = 0;
    if (is_rhs && ins && is_imm_operand(ins, &imm)) {
        for (int i = 0; i < 4; i++) {
            int b = (int)(((uint64_t)imm >> (i * 8)) & 0xFF);
            snprintf(bytes[i], 192, "#%d", b);
        }
        return true;
    }
    for (int i = 0; i < 4; i++) {
        if (!long_byte_operand_fast(isel, v, i, 4, bytes[i], 192)) return false;
        if (strcmp(bytes[i], "A") == 0) return false;
    }
    return true;
}

static bool long_dest_overlap_ok_fast(ISelContext* isel, ValueName dest, int dreg,
                                      ValueName a, ValueName b, bool b_is_imm) {
    int64_t dummy = 0;
    ValueName ops[2] = { a, b };
    int nops = b_is_imm ? 1 : 2;
    const char* dsym = NULL;
    if (dreg == SPILL_REG) dsym = lookup_value_addr_symbol(isel, dest);
    for (int k = 0; k < nops; k++) {
        ValueName v = ops[k];
        if (v <= 0) continue;
        if (try_get_value_const(isel, v, &dummy)) continue;
        int s = get_value_size(isel, v);
        if (s <= 0 || s > 4) return false;
        int r = isel_get_value_reg(isel, v);
        if (r >= 0 && r < 8 && dreg >= 0 && dreg < 8) {
            if (r == dreg) {
                if (s != 4) return false;
            } else {
                int vend = r + (s == 2 ? 2 : s) - 1;
                if (!(vend < dreg || r > dreg + 3)) return false;
            }
        } else if (dsym || (r < 0 && s > 0)) {
            const char* osym = lookup_value_addr_symbol(isel, v);
            if (dsym && osym && strcmp(dsym, osym) == 0 && s != 4) return false;
        }
    }
    return true;
}

static bool long_emit_binop_fast(ISelContext* isel, Instr* ins, Instr* next, int op) {
    ValueName lhs = get_src1_value(ins);
    ValueName rhs = get_src2_value(ins);
    int64_t imm = 0;
    bool rhs_imm = ins && is_imm_operand(ins, &imm);
    bool rhs_const = rhs_imm;
    if (!rhs_const && rhs > 0 && try_get_value_const(isel, rhs, &imm)) rhs_const = true;
    char lb[4][192], rb[4][192];
    if (!long_fill_operand_bytes_fast(isel, ins, lhs, false, lb)) return false;
    if (rhs_const) {
        for (int i = 0; i < 4; i++) {
            int b = (int)(((uint64_t)imm >> (i * 8)) & 0xFF);
            snprintf(rb[i], 192, "#%d", b);
        }
    } else if (!long_fill_operand_bytes_fast(isel, ins, rhs, true, rb)) {
        return false;
    }
    int dreg = c51_long_prepare_dest(isel, ins, next);
    if (!long_dest_overlap_ok_fast(isel, ins->dest, dreg, lhs, rhs, rhs_const)) return false;
    if (op == LOP_ADD || op == LOP_SUB) isel_emit(isel, "CLR", "C", NULL, NULL);
    for (int i = 0; i < 4; i++) {
        if (strcmp(lb[i], "A") != 0) {
            char* ssa = (i == 0) ? instr_to_ssa_str(ins) : NULL;
            isel_emit(isel, "MOV", "A", lb[i], ssa);
            if (ssa) free(ssa);
        }
        const char* mn = "ANL";
        if (op == LOP_ADD) mn = "ADDC";
        else if (op == LOP_SUB) mn = "SUBB";
        else if (op == LOP_OR) mn = "ORL";
        else if (op == LOP_XOR) mn = "XRL";
        isel_emit(isel, mn, "A", rb[i], NULL);
        c51_long_store_a_to_loc(isel, ins->dest, 4, i, NULL);
    }
    return true;
}

static bool long_emit_unary_fast(ISelContext* isel, Instr* ins, Instr* next, bool is_neg) {
    ValueName src = get_src1_value(ins);
    char b[4][192];
    if (!long_fill_operand_bytes_fast(isel, ins, src, false, b)) return false;
    int dreg = c51_long_prepare_dest(isel, ins, next);
    if (!long_dest_overlap_ok_fast(isel, ins->dest, dreg, src, -1, true)) return false;
    if (is_neg) isel_emit(isel, "CLR", "C", NULL, NULL);
    for (int i = 0; i < 4; i++) {
        char* ssa = (i == 0) ? instr_to_ssa_str(ins) : NULL;
        if (is_neg) {
            isel_emit(isel, "MOV", "A", "#0", ssa);
            if (ssa) { free(ssa); ssa = NULL; }
            isel_emit(isel, "SUBB", "A", b[i], NULL);
        } else {
            isel_emit(isel, "MOV", "A", b[i], ssa);
            if (ssa) { free(ssa); ssa = NULL; }
            isel_emit(isel, "CPL", "A", NULL, NULL);
        }
        c51_long_store_a_to_loc(isel, ins->dest, 4, i, NULL);
    }
    return true;
}

void c51_long_emit_binop(ISelContext* isel, Instr* ins, Instr* next, int op) {
    if (long_emit_binop_fast(isel, ins, next, op)) return;
    ValueName lhs = get_src1_value(ins);
    ValueName rhs = get_src2_value(ins);
    c51_long_ensure_scratch(isel);
    c51_long_stage_value(isel, lhs, 4, 0, ins);
    c51_long_stage_rhs(isel, ins, rhs, 4, 4, NULL);
    c51_long_prepare_dest(isel, ins, next);

    char la[64], lb[64];
    if (op == LOP_ADD || op == LOP_SUB) {
        isel_emit(isel, "CLR", "C", NULL, NULL);
    }
    for (int i = 0; i < 4; i++) {
        c51_long_scratch_ref(i, la, sizeof(la));
        c51_long_scratch_ref(4 + i, lb, sizeof(lb));
        long_scratch_load_a(isel, i, (i == 0) ? ins : NULL);
        if (op == LOP_ADD) {
            isel_emit(isel, "ADDC", "A", lb, NULL);
        } else if (op == LOP_SUB) {
            isel_emit(isel, "SUBB", "A", lb, NULL);
        } else if (op == LOP_AND) {
            isel_emit(isel, "ANL", "A", lb, NULL);
        } else if (op == LOP_OR) {
            isel_emit(isel, "ORL", "A", lb, NULL);
        } else {
            isel_emit(isel, "XRL", "A", lb, NULL);
        }
        c51_long_store_a_to_loc(isel, ins->dest, 4, i, NULL);
    }
    (void)la;
}

void c51_long_emit_not(ISelContext* isel, Instr* ins, Instr* next) {
    if (long_emit_unary_fast(isel, ins, next, false)) return;
    ValueName src = get_src1_value(ins);
    c51_long_ensure_scratch(isel);
    c51_long_stage_value(isel, src, 4, 0, ins);
    c51_long_prepare_dest(isel, ins, next);
    for (int i = 0; i < 4; i++) {
        long_scratch_load_a(isel, i, (i == 0) ? ins : NULL);
        isel_emit(isel, "CPL", "A", NULL, NULL);
        c51_long_store_a_to_loc(isel, ins->dest, 4, i, NULL);
    }
}

void c51_long_emit_neg(ISelContext* isel, Instr* ins, Instr* next) {
    if (long_emit_unary_fast(isel, ins, next, true)) return;
    ValueName src = get_src1_value(ins);
    c51_long_ensure_scratch(isel);
    c51_long_stage_value(isel, src, 4, 0, ins);
    c51_long_prepare_dest(isel, ins, next);
    char ref[64];
    isel_emit(isel, "CLR", "C", NULL, NULL);
    for (int i = 0; i < 4; i++) {
        c51_long_scratch_ref(i, ref, sizeof(ref));
        isel_emit(isel, "MOV", "A", "#0", NULL);
        isel_emit(isel, "SUBB", "A", ref, NULL);
        c51_long_store_a_to_loc(isel, ins->dest, 4, i, NULL);
    }
}

/* ---------- 移位 ---------- */

void c51_long_emit_shift(ISelContext* isel, Instr* ins, Instr* next, bool is_shr) {
    ValueName src = get_src1_value(ins);
    ValueName cntv = get_src2_value(ins);
    bool is_unsigned = false;
    if (ins->type) is_unsigned = get_attr(ins->type->attr).ctype_unsigned;

    c51_long_copy_to_dest(isel, ins, next, src, 4);

    int64_t cnt_imm = 0;
    bool cnt_is_imm = is_imm_operand(ins, &cnt_imm);
    if (!cnt_is_imm) cnt_is_imm = try_get_value_const(isel, cntv, &cnt_imm);

    if (cnt_is_imm) {
        int cnt = (int)(cnt_imm & 0xFF);
        if (cnt == 0) return;
        if (cnt == 1) {
            if (!is_shr) {
                isel_emit(isel, "CLR", "C", NULL, NULL);
                for (int i = 0; i < 4; i++) {
                    c51_long_read_byte_a(isel, ins->dest, i, 4, NULL);
                    isel_emit(isel, "RLC", "A", NULL, NULL);
                    c51_long_store_a_to_loc(isel, ins->dest, 4, i, NULL);
                }
            } else {
                if (!is_unsigned) {
                    c51_long_read_byte_a(isel, ins->dest, 3, 4, NULL);
                    isel_emit(isel, "MOV", "C", "ACC.7", NULL);
                } else {
                    isel_emit(isel, "CLR", "C", NULL, NULL);
                }
                for (int i = 3; i >= 0; i--) {
                    c51_long_read_byte_a(isel, ins->dest, i, 4, NULL);
                    isel_emit(isel, "RRC", "A", NULL, NULL);
                    c51_long_store_a_to_loc(isel, ins->dest, 4, i, NULL);
                }
            }
            return;
        }
    }

    if (cnt_is_imm) {
        char buf[16];
        snprintf(buf, sizeof(buf), "#%d", (int)(cnt_imm & 0xFF));
        isel_emit(isel, "MOV", "B", buf, NULL);
    } else {
        c51_long_read_byte_a(isel, cntv, 0, 1, NULL);
        isel_emit(isel, "MOV", "B", "A", NULL);
    }

    char* l_loop = isel_new_label(isel, "Llsh_loop");
    char* l_end = isel_new_label(isel, "Llsh_end");
    char lb_loop[64], lb_end[64];
    snprintf(lb_loop, sizeof(lb_loop), "%s:", l_loop);
    snprintf(lb_end, sizeof(lb_end), "%s:", l_end);
    isel_emit(isel, lb_loop, NULL, NULL, NULL);
    isel_emit(isel, "MOV", "A", "B", NULL);
    isel_emit(isel, "JZ", l_end, NULL, NULL);

    if (!is_shr) {
        isel_emit(isel, "CLR", "C", NULL, NULL);
        for (int i = 0; i < 4; i++) {
            c51_long_read_byte_a(isel, ins->dest, i, 4, NULL);
            isel_emit(isel, "RLC", "A", NULL, NULL);
            c51_long_store_a_to_loc(isel, ins->dest, 4, i, NULL);
        }
    } else {
        if (!is_unsigned) {
            c51_long_read_byte_a(isel, ins->dest, 3, 4, NULL);
            isel_emit(isel, "MOV", "C", "ACC.7", NULL);
        } else {
            isel_emit(isel, "CLR", "C", NULL, NULL);
        }
        for (int i = 3; i >= 0; i--) {
            c51_long_read_byte_a(isel, ins->dest, i, 4, NULL);
            isel_emit(isel, "RRC", "A", NULL, NULL);
            c51_long_store_a_to_loc(isel, ins->dest, 4, i, NULL);
        }
    }

    isel_emit(isel, "DJNZ", "B", l_loop, NULL);
    isel_emit(isel, lb_end, NULL, NULL, NULL);

    free(l_loop);
    free(l_end);

    /* 如果 dest 是溢出槽，直接写了符号；若 dest 没有寄存器映射但被 spill 符号
     * 覆盖也是直接写入，无需额外存储。 */
}

/* ---------- 乘 / 除 ---------- */

static void long_load_helper_reg_from_scratch(ISelContext* isel, const char* reg, int off) {
    char ref[64];
    c51_long_scratch_ref(off, ref, sizeof(ref));
    isel_emit(isel, "MOV", reg, ref, NULL);
}

static void long_snapshot_reg_to_scratch(ISelContext* isel, const char* reg, int off) {
    char ref[64];
    c51_long_scratch_ref(off, ref, sizeof(ref));
    /* 通过 A 中转写入 scratch 直接地址，避免依赖 MOV direct,Rn 之外的路径 */
    isel_emit(isel, "MOV", "A", reg, NULL);
    isel_emit(isel, "MOV", ref, "A", NULL);
}

static bool long_helper_parse_move(const char* op, int dst, RegMove* m) {
    if (!op || !op[0] || !m) return false;
    int r = reg_index_from_name(op);
    if (r >= 0) {
        m->dst = dst;
        m->src = r;
        return true;
    }
    if (op[0] == '#') {
        m->dst = dst;
        m->src = IMM_REG;
        m->imm = atoi(op + 1);
        return true;
    }
    if (strlen(op) >= sizeof(m->opnd)) return false;
    m->dst = dst;
    m->src = OPND_REG;
    snprintf(m->opnd, sizeof(m->opnd), "%s", op);
    return true;
}

/* 快速装载 long helper 参数: R4..R7 = lhs(MSB..LSB), R0..R3 = rhs(MSB..LSB) */
static bool long_helper_load_operands_fast(ISelContext* isel, Instr* ins,
                                           ValueName lhs, ValueName rhs,
                                           bool rhs_const, int64_t rhs_imm,
                                           bool lsb_first) {
    char lb[4][192], rb[4][192];
    if (!long_fill_operand_bytes_fast(isel, ins, lhs, false, lb)) return false;
    for (int i = 0; i < 4; i++)
        if (strcmp(lb[i], "A") == 0) return false;
    if (rhs_const) {
        for (int i = 0; i < 4; i++) {
            int b = (int)(((uint64_t)rhs_imm >> (8 * i)) & 0xFF);
            snprintf(rb[i], 192, "#%d", b);
        }
    } else {
        if (!long_fill_operand_bytes_fast(isel, ins, rhs, true, rb)) return false;
        for (int i = 0; i < 4; i++)
            if (strcmp(rb[i], "A") == 0) return false;
    }
    RegMove moves[8];
    int nmv = 0;
    if (lsb_first) {
        if (!long_helper_parse_move(lb[0], 4, &moves[nmv++])) return false;
        if (!long_helper_parse_move(lb[1], 5, &moves[nmv++])) return false;
        if (!long_helper_parse_move(lb[2], 6, &moves[nmv++])) return false;
        if (!long_helper_parse_move(lb[3], 7, &moves[nmv++])) return false;
        if (!long_helper_parse_move(rb[0], 0, &moves[nmv++])) return false;
        if (!long_helper_parse_move(rb[1], 1, &moves[nmv++])) return false;
        if (!long_helper_parse_move(rb[2], 2, &moves[nmv++])) return false;
        if (!long_helper_parse_move(rb[3], 3, &moves[nmv++])) return false;
    } else {
        if (!long_helper_parse_move(lb[3], 4, &moves[nmv++])) return false;
        if (!long_helper_parse_move(lb[2], 5, &moves[nmv++])) return false;
        if (!long_helper_parse_move(lb[1], 6, &moves[nmv++])) return false;
        if (!long_helper_parse_move(lb[0], 7, &moves[nmv++])) return false;
        if (!long_helper_parse_move(rb[3], 0, &moves[nmv++])) return false;
        if (!long_helper_parse_move(rb[2], 1, &moves[nmv++])) return false;
        if (!long_helper_parse_move(rb[1], 2, &moves[nmv++])) return false;
        if (!long_helper_parse_move(rb[0], 3, &moves[nmv++])) return false;
    }
    emit_parallel_reg_moves(isel, moves, nmv, ins);
    return true;
}

/* 把 helper 返回寄存器 (src_regs[0..3] = 结果 byte0..3) 写到 ins->dest */
static void long_store_helper_result(ISelContext* isel, Instr* ins, int dreg,
                                     const char* dsym, const int src_regs[4]) {
    if (dreg == SPILL_REG) {
        for (int i = 0; i < 4; i++)
            emit_store_symbol_byte(isel, dsym, i, isel_reg_name(src_regs[i]),
                                   (i == 0) ? ins : NULL);
        return;
    }
    bool overlap = false;
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 4; j++)
            if (dreg + i == src_regs[j]) overlap = true;
    (void)overlap;
    {
        RegMove mv[4];
        for (int i = 0; i < 4; i++) {
            mv[i].dst = dreg + i;
            mv[i].src = src_regs[i];
            mv[i].imm = 0;
        }
        emit_parallel_reg_moves(isel, mv, 4, ins);
    }
    for (int j = 0; j < 4; j++) isel->reg_val[dreg + j] = ins->dest;
}

static bool long_emit_mul_fast(ISelContext* isel, Instr* ins, Instr* next) {
    ValueName a = get_src1_value(ins);
    ValueName b = get_src2_value(ins);
    int64_t imm = 0;
    bool b_const = ins && is_imm_operand(ins, &imm);
    if (!b_const && b > 0 && try_get_value_const(isel, b, &imm)) b_const = true;
    int dreg = c51_long_prepare_dest(isel, ins, next);
    if (dreg != SPILL_REG && !(dreg >= 0 && dreg + 3 <= 7)) return false;
    const char* dsym = NULL;
    if (dreg == SPILL_REG) {
        dsym = lookup_value_addr_symbol(isel, ins->dest);
        if (!dsym) return false;
    }
    if (!long_helper_load_operands_fast(isel, ins, a, b, b_const, imm, true)) return false;
    char* ssa = instr_to_ssa_str(ins);
    isel_emit(isel, "LCALL", "?C?LMUL", NULL, ssa);
    free(ssa);
    static const int map[4] = { 4, 5, 6, 7 };
    long_store_helper_result(isel, ins, dreg, dsym, map);
    return true;
}

void c51_long_emit_mul(ISelContext* isel, Instr* ins, Instr* next) {
    if (long_emit_mul_fast(isel, ins, next)) return;
    ValueName a = get_src1_value(ins);
    ValueName b = get_src2_value(ins);
    c51_long_ensure_scratch(isel);
    c51_long_stage_value(isel, a, 4, 0, ins);
    c51_long_stage_rhs(isel, ins, b, 4, 4, NULL);

    /* helper 约定 (新): R4:R5:R6:R7 = a (R4=LSB..R7=MSB), R0:R1:R2:R3 = b (LSB..MSB) */
    long_load_helper_reg_from_scratch(isel, "R4", 0);
    long_load_helper_reg_from_scratch(isel, "R5", 1);
    long_load_helper_reg_from_scratch(isel, "R6", 2);
    long_load_helper_reg_from_scratch(isel, "R7", 3);
    long_load_helper_reg_from_scratch(isel, "R0", 4);
    long_load_helper_reg_from_scratch(isel, "R1", 5);
    long_load_helper_reg_from_scratch(isel, "R2", 6);
    long_load_helper_reg_from_scratch(isel, "R3", 7);
    isel_emit(isel, "LCALL", "?C?LMUL", NULL, instr_to_ssa_str(ins));

    /* 结果 R4:R5:R6:R7 (R4=LSB..R7=MSB) -> scratch 8..11 (LE byte0..3) */
    long_snapshot_reg_to_scratch(isel, "R4", 8);
    long_snapshot_reg_to_scratch(isel, "R5", 9);
    long_snapshot_reg_to_scratch(isel, "R6", 10);
    long_snapshot_reg_to_scratch(isel, "R7", 11);

    c51_long_prepare_dest(isel, ins, next);
    c51_long_store_scratch_to_dest(isel, ins->dest, 4, 8, ins);
}

static bool long_emit_divmod_fast(ISelContext* isel, Instr* ins, Instr* next,
                                  bool want_mod, bool is_unsigned) {
    ValueName num = get_src1_value(ins);
    ValueName den = get_src2_value(ins);
    int64_t imm = 0;
    bool den_const = ins && is_imm_operand(ins, &imm);
    if (!den_const && den > 0 && try_get_value_const(isel, den, &imm)) den_const = true;
    int dreg = c51_long_prepare_dest(isel, ins, next);
    if (dreg != SPILL_REG && !(dreg >= 0 && dreg + 3 <= 7)) return false;
    const char* dsym = NULL;
    if (dreg == SPILL_REG) {
        dsym = lookup_value_addr_symbol(isel, ins->dest);
        if (!dsym) return false;
    }
    if (!long_helper_load_operands_fast(isel, ins, num, den, den_const, imm, false)) return false;
    char* ssa = instr_to_ssa_str(ins);
    isel_emit(isel, "LCALL", is_unsigned ? "?C?ULDIV" : "?C?SLDIV", NULL, ssa);
    free(ssa);
    const int qmap[4] = { 7, 6, 5, 4 };
    const int rmap[4] = { 3, 2, 1, 0 };
    long_store_helper_result(isel, ins, dreg, dsym, want_mod ? rmap : qmap);
    return true;
}

void c51_long_emit_divmod(ISelContext* isel, Instr* ins, Instr* next, bool want_mod, bool is_unsigned) {
    if (long_emit_divmod_fast(isel, ins, next, want_mod, is_unsigned)) return;
    ValueName num = get_src1_value(ins);
    ValueName den = get_src2_value(ins);
    c51_long_ensure_scratch(isel);
    c51_long_stage_value(isel, num, 4, 0, ins);
    c51_long_stage_rhs(isel, ins, den, 4, 4, NULL);

    long_load_helper_reg_from_scratch(isel, "R4", 3);
    long_load_helper_reg_from_scratch(isel, "R5", 2);
    long_load_helper_reg_from_scratch(isel, "R6", 1);
    long_load_helper_reg_from_scratch(isel, "R7", 0);
    long_load_helper_reg_from_scratch(isel, "R0", 7);
    long_load_helper_reg_from_scratch(isel, "R1", 6);
    long_load_helper_reg_from_scratch(isel, "R2", 5);
    long_load_helper_reg_from_scratch(isel, "R3", 4);

    isel_emit(isel, "LCALL", is_unsigned ? "?C?ULDIV" : "?C?SLDIV", NULL,
              instr_to_ssa_str(ins));

    if (!want_mod) {
        long_snapshot_reg_to_scratch(isel, "R7", 8);
        long_snapshot_reg_to_scratch(isel, "R6", 9);
        long_snapshot_reg_to_scratch(isel, "R5", 10);
        long_snapshot_reg_to_scratch(isel, "R4", 11);
    } else {
        long_snapshot_reg_to_scratch(isel, "R3", 8);
        long_snapshot_reg_to_scratch(isel, "R2", 9);
        long_snapshot_reg_to_scratch(isel, "R1", 10);
        long_snapshot_reg_to_scratch(isel, "R0", 11);
    }
    c51_long_prepare_dest(isel, ins, next);
    c51_long_store_scratch_to_dest(isel, ins->dest, 4, 8, ins);
}

/* ---------- 比较 ---------- */

enum {
    LCMP_EQ = 0,
    LCMP_NE,
    LCMP_LT,
    LCMP_GT,
    LCMP_LE,
    LCMP_GE,
};

/* long 比较结果仅被紧随的 BR 使用时可跳过 bool 物化 */
static bool long_cmp_only_br_use(ISelContext* isel, Instr* cmp, Instr* br) {
    if (!isel || !isel->ctx || !isel->ctx->current_func) return false;
    if (!cmp || !br || br->op != IROP_BR) return false;
    if (!br->args || br->args->len < 1 || !br->labels || br->labels->len < 2) return false;
    ValueName cond = *(ValueName*)list_get(br->args, 0);
    if (cond != cmp->dest) return false;
    Func* f = isel->ctx->current_func;
    for (Iter bit = list_iter(f->blocks); !iter_end(bit);) {
        Block* blk = iter_next(&bit);
        if (!blk || !blk->instrs) continue;
        for (Iter it = list_iter(blk->instrs); !iter_end(it);) {
            Instr* t = iter_next(&it);
            if (!t || t == br || t == cmp) continue;
            if (t->op == IROP_NOP || t->op == IROP_CONST) continue;
            if (instr_uses_value(t, cmp->dest)) return false;
        }
    }
    return true;
}

static bool long_emit_cmp_fast(ISelContext* isel, Instr* ins, Instr* next,
                               ValueName lhs, ValueName rhs, int kind, bool is_unsigned) {
    int64_t imm = 0;
    bool rhs_imm = ins && is_imm_operand(ins, &imm);
    bool rhs_const = rhs_imm;
    if (!rhs_const && rhs > 0 && try_get_value_const(isel, rhs, &imm)) rhs_const = true;
    char lb[4][192], rb[4][192];
    if (!long_fill_operand_bytes_fast(isel, ins, lhs, false, lb)) return false;
    if (rhs_const) {
        for (int i = 0; i < 4; i++) {
            int b = (int)(((uint64_t)imm >> (i * 8)) & 0xFF);
            snprintf(rb[i], 192, "#%d", b);
        }
    } else if (!long_fill_operand_bytes_fast(isel, ins, rhs, true, rb)) {
        return false;
    }

    c51_long_ensure_scratch(isel);
    char s14[64], s15[64];
    c51_long_scratch_ref(14, s14, sizeof(s14));
    c51_long_scratch_ref(15, s15, sizeof(s15));

    bool is_eq = (kind == LCMP_EQ || kind == LCMP_NE);
    if (is_eq) {
        for (int i = 0; i < 4; i++) {
            char* ssa = (i == 0) ? instr_to_ssa_str(ins) : NULL;
            isel_emit(isel, "MOV", "A", lb[i], ssa);
            if (ssa) free(ssa);
            isel_emit(isel, "XRL", "A", rb[i], NULL);
            if (i == 0)
                isel_emit(isel, "MOV", "B", "A", NULL);
            else
                isel_emit(isel, "ORL", "B", "A", NULL);
        }
        isel_emit(isel, "MOV", "A", "B", NULL);
    } else {
        bool swap = (kind == LCMP_GT || kind == LCMP_LE);
        char (*minb)[192] = swap ? rb : lb;
        char (*subb)[192] = swap ? lb : rb;
        isel_emit(isel, "CLR", "C", NULL, NULL);
        for (int i = 0; i < 3; i++) {
            char* ssa = (i == 0) ? instr_to_ssa_str(ins) : NULL;
            isel_emit(isel, "MOV", "A", minb[i], ssa);
            if (ssa) free(ssa);
            isel_emit(isel, "SUBB", "A", subb[i], NULL);
        }
        if (!is_unsigned) {
            /* 最高字节就地 XOR #128 偏置到无符号域: 减数偏置 → B, 被减数偏置 → A,
             * 再 SUBB A,B (省掉两次 scratch 往返 6 条指令) */
            isel_emit(isel, "MOV", "A", subb[3], NULL);
            isel_emit(isel, "XRL", "A", "#128", NULL);
            isel_emit(isel, "MOV", "B", "A", NULL);
            isel_emit(isel, "MOV", "A", minb[3], NULL);
            isel_emit(isel, "XRL", "A", "#128", NULL);
            isel_emit(isel, "SUBB", "A", "B", NULL);
        } else {
            isel_emit(isel, "MOV", "A", minb[3], NULL);
            isel_emit(isel, "SUBB", "A", subb[3], NULL);
        }
    }

    bool taken_on_carry = false;
    if (long_cmp_only_br_use(isel, ins, next)) {
        const char* lbl_t = (const char*)list_get(next->labels, 0);
        const char* lbl_f = (const char*)list_get(next->labels, 1);
        int id_t = parse_block_id(lbl_t);
        int id_f = parse_block_id(lbl_f);
        if (id_t >= 0 && id_f >= 0) {
            char target_t[32], target_f[32];
            block_label_name(target_t, sizeof(target_t), id_t);
            block_label_name(target_f, sizeof(target_f), id_f);
            char* l_taken = isel_new_label(isel, "Llcmp_br_taken");
            const char* jcc;
            if (is_eq) {
                jcc = (kind == LCMP_EQ) ? "JZ" : "JNZ";
            } else {
                taken_on_carry = (kind == LCMP_LT || kind == LCMP_GT);
                jcc = taken_on_carry ? "JC" : "JNC";
            }
            isel_emit(isel, jcc, l_taken, NULL, NULL);
            emit_phi_copies_for_edge(isel, isel->current_block_id, id_f, ins);
            isel_emit(isel, "LJMP", target_f, NULL, NULL);
            isel_emit_label(isel, l_taken);
            emit_phi_copies_for_edge(isel, isel->current_block_id, id_t, ins);
            isel_emit(isel, "LJMP", target_t, NULL, NULL);
            free(l_taken);
            next->op = IROP_NOP;
            return true;
        }
    }

    int dsize = ins->type ? c51_abi_type_size(ins->type) : get_value_size(isel, ins->dest);
    if (dsize < 1) dsize = 1;
    bool dest_spilled = isel_value_is_spilled(isel, ins->dest);
    int dst_reg = 0;
    bool temp_result = false;
    if (!dest_spilled) {
        dst_reg = alloc_reg_for_value(isel, ins->dest, dsize);
        if (dst_reg < 0 || dst_reg + dsize - 1 > 7) {
            dst_reg = alloc_temp_reg(isel, ins->dest, dsize);
            temp_result = dst_reg >= 0;
        }
        if (dst_reg < 0) dst_reg = 0;
    }

    char* l_true = isel_new_label(isel, "Llcmp_true");
    char* l_end = isel_new_label(isel, "Llcmp_end");
    char lb_true[64], lb_end[64];
    snprintf(lb_true, sizeof(lb_true), "%s:", l_true);
    snprintf(lb_end, sizeof(lb_end), "%s:", l_end);
    if (is_eq) {
        if (kind == LCMP_EQ) isel_emit(isel, "JZ", l_true, NULL, NULL);
        else isel_emit(isel, "JNZ", l_true, NULL, NULL);
    } else {
        taken_on_carry = (kind == LCMP_LT || kind == LCMP_GT);
        isel_emit(isel, taken_on_carry ? "JC" : "JNC", l_true, NULL, NULL);
    }
    emit_set_bool_result(isel, ins, dst_reg, dsize, false);
    isel_emit(isel, "SJMP", l_end, NULL, NULL);
    isel_emit(isel, lb_true, NULL, NULL, NULL);
    emit_set_bool_result(isel, ins, dst_reg, dsize, true);
    isel_emit(isel, lb_end, NULL, NULL, NULL);
    free(l_true);
    free(l_end);
    if (temp_result) free_temp_reg(isel, dst_reg, dsize);
    return true;
}

void c51_long_emit_cmp(ISelContext* isel, Instr* ins, Instr* next,
                       ValueName lhs, ValueName rhs, int kind, bool is_unsigned) {
    if (long_emit_cmp_fast(isel, ins, next, lhs, rhs, kind, is_unsigned)) return;
    c51_long_ensure_scratch(isel);
    c51_long_stage_value(isel, lhs, 4, 0, ins);
    c51_long_stage_rhs(isel, ins, rhs, 4, 4, NULL);

    int dsize = ins->type ? c51_abi_type_size(ins->type) : get_value_size(isel, ins->dest);
    if (dsize < 1) dsize = 1;
    bool dest_spilled = isel_value_is_spilled(isel, ins->dest);
    int dst_reg = 0;
    bool temp_result = false;
    if (!dest_spilled) {
        dst_reg = alloc_reg_for_value(isel, ins->dest, dsize);
        if (dst_reg < 0 || dst_reg + dsize - 1 > 7) {
            dst_reg = alloc_temp_reg(isel, ins->dest, dsize);
            temp_result = dst_reg >= 0;
        }
        if (dst_reg < 0) dst_reg = 0;
    }

    char* l_true = isel_new_label(isel, "Llcmp_true");
    char* l_end = isel_new_label(isel, "Llcmp_end");
    char lb_true[64], lb_end[64];
    snprintf(lb_true, sizeof(lb_true), "%s:", l_true);
    snprintf(lb_end, sizeof(lb_end), "%s:", l_end);

    if (kind == LCMP_EQ || kind == LCMP_NE) {
        for (int i = 0; i < 4; i++) {
            char rb[64];
            c51_long_scratch_ref(4 + i, rb, sizeof(rb));
            long_scratch_load_a(isel, i, (i == 0) ? ins : NULL);
            isel_emit(isel, "XRL", "A", rb, NULL);
            if (i == 0) {
                long_scratch_store_a(isel, 8);
            } else {
                isel_emit(isel, "MOV", "B", "A", NULL);
                long_scratch_load_a(isel, 8, NULL);
                isel_emit(isel, "ORL", "A", "B", NULL);
                long_scratch_store_a(isel, 8);
            }
        }
        long_scratch_load_a(isel, 8, NULL);
        if (kind == LCMP_EQ) {
            isel_emit(isel, "JZ", l_true, NULL, NULL);
        } else {
            isel_emit(isel, "JNZ", l_true, NULL, NULL);
        }
    } else {
        bool swap = (kind == LCMP_GT || kind == LCMP_LE);
        int min_base = swap ? 4 : 0;
        int sub_base = swap ? 0 : 4;
        isel_emit(isel, "CLR", "C", NULL, NULL);
        if (is_unsigned) {
            for (int i = 0; i < 4; i++) {
                char sb[64];
                c51_long_scratch_ref(sub_base + i, sb, sizeof(sb));
                long_scratch_load_a(isel, min_base + i, NULL);
                isel_emit(isel, "SUBB", "A", sb, NULL);
            }
        } else {
            /* 有符号: 低 3 字节照常相减; 最高字节就地 XOR #128 偏置到无符号域
             * (用 B 暂存被减数, 免掉"写回 scratch 再读"的 6 条指令) */
            for (int i = 0; i < 3; i++) {
                char sb[64];
                c51_long_scratch_ref(sub_base + i, sb, sizeof(sb));
                long_scratch_load_a(isel, min_base + i, NULL);
                isel_emit(isel, "SUBB", "A", sb, NULL);
            }
            {
                char sb[64];
                c51_long_scratch_ref(sub_base + 3, sb, sizeof(sb));
                long_scratch_load_a(isel, sub_base + 3, NULL);
                isel_emit(isel, "XRL", "A", "#128", NULL);
                isel_emit(isel, "MOV", "B", "A", NULL);
                long_scratch_load_a(isel, min_base + 3, NULL);
                isel_emit(isel, "XRL", "A", "#128", NULL);
                isel_emit(isel, "SUBB", "A", "B", NULL);
            }
        }
        bool jump_on_carry = (kind == LCMP_LT || kind == LCMP_GT);
        isel_emit(isel, jump_on_carry ? "JC" : "JNC", l_true, NULL, NULL);
    }

    emit_set_bool_result(isel, ins, dst_reg, dsize, false);
    isel_emit(isel, "SJMP", l_end, NULL, NULL);
    isel_emit(isel, lb_true, NULL, NULL, NULL);
    emit_set_bool_result(isel, ins, dst_reg, dsize, true);
    isel_emit(isel, lb_end, NULL, NULL, NULL);

    free(l_true);
    free(l_end);
    if (temp_result) free_temp_reg(isel, dst_reg, dsize);
}
