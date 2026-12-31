#include "c51_isel_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "c51_isel_regalloc.h"
#include "c51_gen_global_var.h"

static void emit_load_save_byte(ISelContext* isel, int dst_reg, int size, bool high_byte, const char* ssa) {
    if (!isel || dst_reg < 0) return;
    const char* dst = NULL;
    if (size == 2) {
        dst = high_byte ? isel_reg_name(dst_reg) : isel_reg_name(dst_reg + 1);
    } else {
        dst = isel_reg_name(dst_reg);
    }
    if (dst && strcmp(dst, "A") != 0) {
        isel_emit(isel, "MOV", dst, "A", ssa);
    }
}

static void emit_ptr_load_save_byte(ISelContext* isel, Instr* ins, const char* dst_sym,
                                    int dst_reg, int size, int byte_idx, const char* ssa) {
    if (dst_sym) {
        emit_store_symbol_byte(isel, dst_sym, byte_idx, "A", ins);
        return;
    }
    if (!isel || dst_reg < 0) return;
    const char* dst = NULL;
    if (size == 2) {
        dst = (byte_idx == 0) ? isel_reg_name(dst_reg + 1) : isel_reg_name(dst_reg);
    } else if (size >= 3) {
        dst = isel_reg_name(dst_reg + byte_idx);
    } else {
        dst = isel_reg_name(dst_reg);
    }
    if (dst && strcmp(dst, "A") != 0) {
        isel_emit(isel, "MOV", dst, "A", ssa);
    }
}

/* 通过 OFFSET(value, const) / LOAD(ADDR(sym)) 链解析出 (符号, 累计偏移).
 * 用于 emit_offset/emit_store/emit_load 的折叠检查: 嵌套的
 * offset(offset(offset(addr gWindow,0),0),0) 必须能解析到 gWindow+0,
 * 否则内层 OFFSET 折叠后值未进寄存器, 外层按寄存器复制会拿到残留值
 * (bug-2582: mpStyle 写完后 R2:R3 残留 gWindowRenderStyle 地址被当 gWindow). */
static bool resolve_offset_chain(ISelContext* isel, ValueName value, const char **out_sym, int64_t *out_off, int depth) {
    if (!isel || !isel->ctx || !isel->ctx->current_func || value <= 0) return false;
    if (depth > 16) return false;
    Func *f = isel->ctx->current_func;
    Instr *def = find_def_instr_in_func(f, value);
    if (!def) return false;
    if (def->op == IROP_ADDR) {
        const char *sym = NULL;
        if (isel->ctx->value_to_addr) {
            char *bk = int_to_key(def->dest);
            sym = (const char *)dict_get(isel->ctx->value_to_addr, bk);
            free(bk);
        }
        if (!sym && def->labels && def->labels->len > 0) {
            const char *lbl = (const char *)list_get(def->labels, 0);
            if (lbl) sym = (lbl[0] == '@') ? lbl + 1 : lbl;
        }
        if (!sym) return false;
        *out_sym = sym;
        *out_off = 0;
        return true;
    }
    if (def->op == IROP_OFFSET && def->args && def->args->len >= 2) {
        ValueName base = *(ValueName*)list_get(def->args, 0);
        int64_t idxv = 0;
        if (!offset_imm_const(isel, def, &idxv)) return false;
        int64_t scale = def->imm.ival ? def->imm.ival : 1;
        if (!resolve_offset_chain(isel, base, out_sym, out_off, depth + 1)) return false;
        *out_off += idxv * scale;
        return true;
    }
    return false;
}

static void store_spilled_mem_result(ISelContext* isel, Instr* ins, int reg, int size) {
    if (!ins) return;
    emit_store_spilled_result(isel, ins->dest, reg, size, ins);
}

static const char* addr_def_symbol(ISelContext* isel, ValueName v);

static bool addr_value_needs_materialization(ISelContext* isel, ValueName value) {
    if (!isel || !isel->ctx || !isel->ctx->current_func || value <= 0) return true;
    bool has_use = false;
    Func *func = isel->ctx->current_func;
    for (Iter bit = list_iter(func->blocks); !iter_end(bit);) {
        Block *block = iter_next(&bit);
        if (!block || !block->instrs) continue;
        for (Iter iit = list_iter(block->instrs); !iter_end(iit);) {
            Instr *user = iter_next(&iit);
            if (!user || !user->args) continue;
            bool uses_value = false;
            for (int index = 0; index < user->args->len; index++) {
                ValueName *arg = list_get(user->args, index);
                if (arg && *arg == value) {
                    uses_value = true;
                    has_use = true;
                    if ((user->op == IROP_LOAD || user->op == IROP_STORE) && index == 0) {
                        /* Direct load/store use: OK, no materialization needed for this use */
                    } else if (user->op == IROP_OFFSET && index == 0
                               && user->args->len >= 2) {
                        /* OFFSET(value, idx, scale): foldable if OFFSET result
                           is only used by LOAD/STORE pointer; dynamic idx also OK
                           when value is ADDR(sym) (emit_offset resolves symbol). */
                        int64_t dummy = 0;
                        bool idx_const = offset_imm_const(isel, user, &dummy);
                        if (!addr_value_needs_materialization(isel, user->dest) &&
                            (idx_const || addr_def_symbol(isel, value))) {
                            /* foldable */
                        } else {
                            return true;
                        }
                    } else {
                        return true;
                    }
                }
            }
            if (uses_value) continue;
        }
    }
    return !has_use;
}

static const char* preserve_offset_operand(ISelContext* isel, const char* src) {
    if (src && strcmp(src, "A") == 0) {
        isel_emit(isel, "MOV", "B", "A", NULL);
        return "B";
    }
    return src;
}

static bool linscan_reg_live_at(ISelContext* isel, int reg) {
    if (!isel || !isel->ctx) return false;
    C51GenContext* ctx = isel->ctx;
    if (ctx->linscan_iv_count <= 0) return false;
    int idx = isel->global_instr_idx > 0 ? isel->global_instr_idx - 1 : 0;
    for (int k = 0; k < ctx->linscan_iv_count; k++) {
        int iv_reg = ctx->linscan_iv_reg[k];
        if (iv_reg < 0 || iv_reg == ACC_REG || iv_reg == SPILL_REG) continue;
        if (reg < iv_reg || reg >= iv_reg + ctx->linscan_iv_size[k]) continue;
        if (idx >= ctx->linscan_iv_start[k] && idx <= ctx->linscan_iv_end[k]) return true;
    }
    return false;
}

/* 分配 @R0/@R1 间接寻址 scratch 寄存器。
 * 若 R0/R1 正被 linscan 活跃值占用, 选择一个非 busy 的并用 PUSH/POP 保护,
 * 避免覆盖跨块/循环活跃值 (如 79/80/81 的循环变量)。 */
static int alloc_indirect_scratch_reg_avoid(ISelContext* isel, const char** out_restore,
                                            int avoid_lo, int avoid_hi) {
    if (out_restore) *out_restore = NULL;
    if (!isel) return -1;
    for (int reg = 0; reg <= 1; reg++) {
        if (avoid_lo >= 0 && reg >= avoid_lo && reg <= avoid_hi) continue;
        if (isel->reg_busy[reg]) continue;
        if (linscan_reg_live_at(isel, reg)) continue;
        isel->reg_busy[reg] = true;
        isel->reg_val[reg] = -1;
        return reg;
    }
    for (int reg = 0; reg <= 1; reg++) {
        if (avoid_lo >= 0 && reg >= avoid_lo && reg <= avoid_hi) continue;
        /* 即使 reg_busy 也允许借用: PUSH/POP 保护后归还 (80/81 等) */
        isel->reg_busy[reg] = true;
        if (out_restore) {
            *out_restore = (reg == 0) ? "0" : "1";
            isel_emit(isel, "PUSH", *out_restore, NULL, NULL);
        } else {
            isel->reg_val[reg] = -1;
        }
        return reg;
    }
    /* 目标寄存器覆盖 R0/R1 且无其他可用: 退化旧行为 (调用方应已避开) */
    for (int reg = 0; reg <= 1; reg++) {
        if (isel->reg_busy[reg]) continue;
        if (linscan_reg_live_at(isel, reg)) continue;
        isel->reg_busy[reg] = true;
        isel->reg_val[reg] = -1;
        return reg;
    }
    return -1;
}

static int alloc_indirect_scratch_reg(ISelContext* isel, const char** out_restore) {
    return alloc_indirect_scratch_reg_avoid(isel, out_restore, -1, -1);
}

static void free_indirect_scratch_reg(ISelContext* isel, int reg, const char* restore) {
    if (!isel || reg < 0) return;
    if (restore) {
        isel_emit(isel, "POP", restore, NULL, NULL);
        if (reg >= 0 && reg < 8) isel->reg_busy[reg] = false;
        return;
    }
    free_temp_reg(isel, reg, 1);
}

static int mem_space_from_section_kind(SectionKind kind) {
    switch (kind) {
        case SEC_DATA:  return 1;
        case SEC_IDATA: return 2;
        case SEC_PDATA: return 3;
        case SEC_XDATA: return 4;
        case SEC_CODE:  return 6;
        default:        return 0;
    }
}

/* ── 指针目标空间推断 (1=DATA 2=IDATA 3=PDATA 4=XDATA 6=CODE, 0=未知) ──
 * 8051 指针为 2 字节地址, 解引用方式 (@R0/@Ri 或 MOVX @DPTR) 取决于目标空间。
 * 通过定义链推断: ADDR(符号所在段) / OFFSET/ADD/SUB / PARAM(已细化类型) /
 * CALL(返回类型) / PHI/SELECT / LOAD(全局初值重定位或对符号的 STORE)。 */

int c51_space_from_sym_name(C51GenContext* ctx, const char* sym) {
    if (!ctx || !ctx->obj || !sym) return 0;
    for (Iter it = list_iter(ctx->obj->symbols); !iter_end(it);) {
        Symbol* s = iter_next(&it);
        if (s && s->name && strcmp(s->name, sym) == 0) {
            if (s->section < 0) return 0;
            Section* sec = obj_get_section(ctx->obj, s->section);
            if (!sec) return 0;
            return mem_space_from_section_kind(sec->kind);
        }
    }
    return 0;
}

static bool c51_addr_value_to_sym(C51GenContext* ctx, Func* f, ValueName v,
                                  const char** out_sym, int* out_off,
                                  Instr** out_addr, int depth) {
    if (!f || v <= 0 || depth > 8) return false;
    Instr* def = find_def_instr_in_func(f, v);
    if (!def) return false;
    if (def->op == IROP_ADDR) {
        const char* sym = NULL;
        if (def->labels && def->labels->len > 0) {
            const char* lbl = (const char*)list_get(def->labels, 0);
            if (lbl) sym = (lbl[0] == '@') ? lbl + 1 : lbl;
        }
        if (!sym && ctx && ctx->value_to_addr) {
            char* k = int_to_key(def->dest);
            sym = (const char*)dict_get(ctx->value_to_addr, k);
            free(k);
        }
        if (!sym) return false;
        if (out_sym) *out_sym = sym;
        if (out_off) *out_off = 0;
        if (out_addr) *out_addr = def;
        return true;
    }
    if (def->op == IROP_OFFSET && def->args && def->args->len >= 2) {
        int64_t idx = 0;
        bool have_idx = false;
        if (def->labels && def->labels->len >= 2) {
            const char* tag = (const char*)list_get(def->labels, 0);
            const char* val = (const char*)list_get(def->labels, 1);
            if (tag && strcmp(tag, "imm") == 0 && val && val[0]) {
                idx = strtol(val, NULL, 10);
                have_idx = true;
            }
        }
        if (!have_idx) {
            ValueName idxv = *(ValueName*)list_get(def->args, 1);
            Instr* idef = find_def_instr_in_func(f, idxv);
            if (idef && idef->op == IROP_CONST) {
                idx = idef->imm.ival;
                have_idx = true;
            }
        }
        if (!have_idx) return false;
        int64_t scale = def->imm.ival ? def->imm.ival : 1;
        ValueName base = *(ValueName*)list_get(def->args, 0);
        if (!c51_addr_value_to_sym(ctx, f, base, out_sym, out_off, out_addr, depth + 1))
            return false;
        if (out_off) *out_off += (int)(idx * scale);
        return true;
    }
    return false;
}

static int infer_addr_sym_space(C51GenContext* ctx, Instr* addr_def, const char* sym) {
    int sp = c51_space_from_sym_name(ctx, sym);
    if (sp) return sp;
    /* 符号尚未创建 (本地数组/结构体在 isel 期间才分配, 预扫描阶段也不存在):
     * 依据对象类型显式空间或 IRAM 容量规则估计 (与 emit_addr 分配规则一致)。 */
    if (addr_def && addr_def->mem_type) {
        Ctype* mt = addr_def->mem_type;
        int explicit_sp = get_mem_space(mt);
        if (explicit_sp) return explicit_sp;
        int sz = c51_abi_type_size(mt);
        int iram = 0;
        if (ctx && ctx->obj) {
            for (Iter it = list_iter(ctx->obj->sections); !iter_end(it);) {
                Section* s = iter_next(&it);
                if (s && (s->kind == SEC_DATA || s->kind == SEC_IDATA)) {
                    int b = s->bytes_len > 0 ? s->bytes_len : s->size;
                    iram += b;
                }
            }
        }
        if (sz > 0 && iram + sz > 80) return 4; /* XDATA */
        return 1; /* DATA */
    }
    if (addr_def && addr_def->type) {
        int t = get_mem_space(addr_def->type);
        if (t) return t;
    }
    return 0;
}

static int global_init_target_space(C51GenContext* ctx, const char* sym_name, int off) {
    if (!ctx || !ctx->unit || !sym_name) return 0;
    for (Iter it = list_iter(ctx->unit->globals); !iter_end(it);) {
        GlobalVar* g = iter_next(&it);
        if (!g || !g->name || strcmp(g->name, sym_name) != 0) continue;
        if (!g->has_init || !g->init_instr) return 0;
        Instr* init = g->init_instr;
        if (init->op != IROP_CONST) return 0;
        if (off == 0 && init->labels && list_len(init->labels) > 0 &&
            g->type && g->type->type == CTYPE_PTR) {
            const char* tgt = (const char*)list_get(init->labels, 0);
            if (tgt) {
                if (tgt[0] == '@') tgt++;
                return c51_space_from_sym_name(ctx, tgt);
            }
        }
        if (init->imm.blob.relocs) {
            for (Iter rit = list_iter(init->imm.blob.relocs); !iter_end(rit);) {
                InitReloc* r = iter_next(&rit);
                if (r && r->symbol && r->offset == off) {
                    const char* tgt = r->symbol;
                    if (tgt[0] == '@') tgt++;
                    return c51_space_from_sym_name(ctx, tgt);
                }
            }
        }
        return 0;
    }
    return 0;
}

static int scan_stores_ptr_space_in_func(C51GenContext* ctx, Func* f, const char* sym,
                                         int off, int depth, bool* conflict) {
    int found = 0;
    if (!f || !f->blocks) return 0;
    for (Iter bit = list_iter(f->blocks); !iter_end(bit);) {
        Block* blk = iter_next(&bit);
        if (!blk || !blk->instrs) continue;
        for (Iter iit = list_iter(blk->instrs); !iter_end(iit);) {
            Instr* ins = iter_next(&iit);
            if (!ins || ins->op != IROP_STORE || !ins->args || ins->args->len < 2) continue;
            ValueName addr = *(ValueName*)list_get(ins->args, 0);
            ValueName val  = *(ValueName*)list_get(ins->args, 1);
            const char* s2 = NULL;
            int o2 = 0;
            if (!c51_addr_value_to_sym(ctx, f, addr, &s2, &o2, NULL, 0)) continue;
            if (o2 != off || strcmp(s2, sym) != 0) continue;
            int sp = c51_infer_ptr_space(ctx, f, val, depth + 1);
            if (sp) {
                if (found && found != sp) { *conflict = true; return 0; }
                found = sp;
            }
        }
    }
    return found;
}

/* 扫描对指针符号 (全局指针变量) 的所有 STORE, 推断其目标空间。
 * 全局指针可能在一个函数赋值、另一个函数解引用 (如 libc __libc_out),
 * 因此需要扫描整个编译单元而不只是当前函数。 */
static int scan_stores_ptr_space(C51GenContext* ctx, Func* f, const char* sym,
                                 int off, int depth) {
    bool conflict = false;
    int found = 0;
    if (ctx && ctx->unit && ctx->unit->funcs) {
        for (Iter fit = list_iter(ctx->unit->funcs); !iter_end(fit);) {
            Func* cur = iter_next(&fit);
            if (!cur || !cur->blocks) continue;
            int sp = scan_stores_ptr_space_in_func(ctx, cur, sym, off, depth, &conflict);
            if (conflict) return 0;
            if (sp) {
                if (found && found != sp) return 0;
                found = sp;
            }
        }
        return found;
    }
    if (!f || !f->blocks) return 0;
    return scan_stores_ptr_space_in_func(ctx, f, sym, off, depth, &conflict);
}

static Func* c51_find_unit_func(C51GenContext* ctx, const char* name) {
    if (!ctx || !ctx->unit || !ctx->unit->funcs || !name) return NULL;
    for (Iter it = list_iter(ctx->unit->funcs); !iter_end(it);) {
        Func* f = iter_next(&it);
        if (f && f->name && strcmp(f->name, name) == 0) return f;
    }
    return NULL;
}

static int c51_infer_fnptr_targets_space(C51GenContext* ctx, Func* func, ValueName v,
                                         int depth);

/* 函数返回值 (指针) 的目标空间: 优先已细化 ret_type; 否则扫描 RET 值推断 */
static int c51_func_ret_ptr_space(C51GenContext* ctx, Func* fn, int depth) {
    if (!ctx || !fn || !fn->ret_type || fn->ret_type->type != CTYPE_PTR) return 0;
    if (depth > 10) return 0;
    int sp = get_mem_space(fn->ret_type);
    if (sp) return sp;
    int found = 0;
    if (!fn->blocks) return 0;
    for (Iter bit = list_iter(fn->blocks); !iter_end(bit);) {
        Block* blk = iter_next(&bit);
        if (!blk || !blk->instrs) continue;
        for (Iter iit = list_iter(blk->instrs); !iter_end(iit);) {
            Instr* ins = iter_next(&iit);
            if (!ins || ins->op != IROP_RET || !ins->args || ins->args->len < 1) continue;
            ValueName rv = *(ValueName*)list_get(ins->args, 0);
            int s2 = c51_infer_ptr_space(ctx, fn, rv, depth + 1);
            if (!s2) return 0;
            if (found && found != s2) return 0;
            found = s2;
        }
    }
    return found;
}

/* 函数指针值 v 指向的函数返回值空间 (所有候选一致时返回非 0) */
static int c51_infer_fnptr_targets_space(C51GenContext* ctx, Func* func, ValueName v,
                                         int depth) {
    if (!ctx || !func || v <= 0 || depth > 8) return 0;
    Instr* def = find_def_instr_in_func(func, v);
    if (!def) return 0;
    if (def->op == IROP_ADDR) {
        const char* sym = NULL;
        if (def->labels && def->labels->len > 0) {
            const char* lbl = (const char*)list_get(def->labels, 0);
            if (lbl) sym = (lbl[0] == '@') ? lbl + 1 : lbl;
        }
        if (!sym) return 0;
        Func* tgt = c51_find_unit_func(ctx, sym);
        if (!tgt) return 0;
        return c51_func_ret_ptr_space(ctx, tgt, depth + 1);
    }
    if (def->op == IROP_CALL) {
        if (!def->labels || def->labels->len < 1) return 0;
        bool indirect = def->labels->len > 1 &&
                        strcmp((const char*)list_get(def->labels, 1), "indirect") == 0;
        if (indirect) return 0;
        const char* callee = (const char*)list_get(def->labels, 0);
        Func* f = c51_find_unit_func(ctx, callee);
        if (!f || !f->blocks) return 0;
        int found = 0;
        for (Iter bit = list_iter(f->blocks); !iter_end(bit);) {
            Block* blk = iter_next(&bit);
            if (!blk || !blk->instrs) continue;
            for (Iter iit = list_iter(blk->instrs); !iter_end(iit);) {
                Instr* ins = iter_next(&iit);
                if (!ins || ins->op != IROP_RET || !ins->args || ins->args->len < 1) continue;
                ValueName rv = *(ValueName*)list_get(ins->args, 0);
                int s2 = c51_infer_fnptr_targets_space(ctx, f, rv, depth + 1);
                if (!s2) return 0;
                if (found && found != s2) return 0;
                found = s2;
            }
        }
        return found;
    }
    if (def->op == IROP_SELECT || def->op == IROP_PHI) {
        int found = 0;
        int start = (def->op == IROP_SELECT) ? 1 : 0;
        if (def->args) {
            for (int i = start; i < def->args->len; i++) {
                ValueName a = *(ValueName*)list_get(def->args, i);
                int s2 = c51_infer_fnptr_targets_space(ctx, func, a, depth + 1);
                if (!s2) return 0;
                if (found && found != s2) return 0;
                found = s2;
            }
        }
        return found;
    }
    if (def->op == IROP_LOAD && def->args && def->args->len >= 1) {
        ValueName addr = *(ValueName*)list_get(def->args, 0);
        const char* sym = NULL;
        int off = 0;
        if (!c51_addr_value_to_sym(ctx, func, addr, &sym, &off, NULL, 0)) return 0;
        /* 全局结构体/数组字段中的函数指针: 从初值重定位取目标函数名 */
        if (ctx && ctx->unit) {
            for (Iter it = list_iter(ctx->unit->globals); !iter_end(it);) {
                GlobalVar* g = iter_next(&it);
                if (!g || !g->name || strcmp(g->name, sym) != 0) continue;
                if (!g->has_init || !g->init_instr) return 0;
                Instr* init = g->init_instr;
                if (init->op != IROP_CONST) return 0;
                if (init->imm.blob.relocs) {
                    for (Iter rit = list_iter(init->imm.blob.relocs); !iter_end(rit);) {
                        InitReloc* r = iter_next(&rit);
                        if (r && r->symbol && r->offset == off) {
                            const char* tgt = r->symbol;
                            if (tgt[0] == '@') tgt++;
                            Func* tf = c51_find_unit_func(ctx, tgt);
                            if (!tf) return 0;
                            return c51_func_ret_ptr_space(ctx, tf, depth + 1);
                        }
                    }
                }
                return 0;
            }
        }
        return 0;
    }
    return 0;
}

int c51_infer_ptr_space(C51GenContext* ctx, Func* func, ValueName v, int depth) {
    if (!ctx || !func || v <= 0 || depth > 12) return 0;
    Instr* def = find_def_instr_in_func(func, v);
    if (!def) return 0;
    switch (def->op) {
    case IROP_ADDR: {
        const char* sym = NULL;
        int off = 0;
        Instr* ad = NULL;
        if (!c51_addr_value_to_sym(ctx, func, v, &sym, &off, &ad, 0)) return 0;
        return infer_addr_sym_space(ctx, ad, sym);
    }
    case IROP_OFFSET:
    case IROP_ADD:
    case IROP_SUB: {
        if (def->args && def->args->len > 0) {
            ValueName base = *(ValueName*)list_get(def->args, 0);
            return c51_infer_ptr_space(ctx, func, base, depth + 1);
        }
        return 0;
    }
    case IROP_PARAM:
        return def->type ? get_mem_space(def->type) : 0;
    case IROP_CALL: {
        int sp = def->type ? get_mem_space(def->type) : 0;
        if (sp) return sp;
        /* 间接调用: 沿函数指针值推断目标函数返回值空间 */
        if (def->labels && def->labels->len > 1 &&
            strcmp((const char*)list_get(def->labels, 1), "indirect") == 0 &&
            def->args && def->args->len > 0) {
            ValueName callee = *(ValueName*)list_get(def->args, 0);
            int sp2 = c51_infer_fnptr_targets_space(ctx, func, callee, depth + 1);
            if (sp2) return sp2;
        }
        return 0;
    }
    case IROP_SELECT: {
        if (def->args && def->args->len >= 3) {
            ValueName tv = *(ValueName*)list_get(def->args, 1);
            ValueName fv = *(ValueName*)list_get(def->args, 2);
            int s1 = c51_infer_ptr_space(ctx, func, tv, depth + 1);
            int s2 = c51_infer_ptr_space(ctx, func, fv, depth + 1);
            if (s1 && s2) return s1 == s2 ? s1 : 0;
            return s1 ? s1 : s2;
        }
        return 0;
    }
    case IROP_PHI: {
        int found = 0;
        if (def->args) {
            for (int i = 0; i < def->args->len; i++) {
                ValueName a = *(ValueName*)list_get(def->args, i);
                int sp = c51_infer_ptr_space(ctx, func, a, depth + 1);
                if (!sp) continue;
                if (found && found != sp) return 0;
                found = sp;
            }
        }
        return found;
    }
    case IROP_LOAD: {
        if (!def->args || def->args->len < 1) return 0;
        ValueName addr = *(ValueName*)list_get(def->args, 0);
        const char* sym = NULL;
        int off = 0;
        if (c51_addr_value_to_sym(ctx, func, addr, &sym, &off, NULL, 0)) {
            int sp = global_init_target_space(ctx, sym, off);
            if (sp) return sp;
            sp = scan_stores_ptr_space(ctx, func, sym, off, depth + 1);
            if (sp) return sp;
        }
        return 0;
    }
    default:
        break;
    }
    if (def->type) return get_mem_space(def->type);
    return 0;
}

static int resolve_ptr_space(ISelContext* isel, ValueName ptr, Ctype* ptr_type) {
    int sp = get_mem_space(ptr_type);
    if (isel && isel->ctx && isel->ctx->current_func && ptr > 0) {
        int inferred = c51_infer_ptr_space(isel->ctx, isel->ctx->current_func, ptr, 0);
        if (inferred) return inferred;
    }
    /* 未限定且无法推断的指针: 按 C51 small 模型默认指向 DATA/IDATA,
     * 避免误用 MOVX (跨编译单元/库函数参数常见此情形)。 */
    return sp ? sp : 1;
}

static void emit_materialize_pointer_symbol(ISelContext* isel, const char* sym,
                                            int ptr_size,
                                            const char* dst_lo,
                                            const char* dst_hi,
                                            const char* dst_tag,
                                            Instr* ins) {
    if (!isel || !sym || !dst_lo) return;

    SectionKind sym_sec = get_symbol_section_kind(isel, sym);
    if (ptr_size == 1) {
        char imm[256];
        snprintf(imm, sizeof(imm), "#%s", sym);
        emit_mov(isel, dst_lo, imm, ins);
        return;
    }

    char dptr_val[256];
    snprintf(dptr_val, sizeof(dptr_val), "#%s", sym);
    isel_emit(isel, "MOV", "DPTR", dptr_val, NULL);

    if (dst_lo) emit_mov(isel, dst_lo, "DPL", ins);
    if (dst_hi) emit_mov(isel, dst_hi, "DPH", NULL);
    if (ptr_size >= 3 && dst_tag) {
        const char* tag_imm = "#0";
        if (sym_sec == SEC_XDATA) tag_imm = "#1";
        else if (sym_sec == SEC_CODE) tag_imm = "#255";
        emit_mov(isel, dst_tag, tag_imm, NULL);
    }
}

static void c51_fmt_ref(char* out, size_t n, const char* sym, int off);
static void spilled_fallback_operand(ISelContext* isel, ValueName v, int byte_idx,
                                     char* out, size_t n);
static bool offset_scale_pow2(int scale, int* out_k);

static bool emit_offset_spilled_fallback(ISelContext* isel, Instr* ins,
                                         ValueName base, ValueName idx,
                                         bool idx_is_imm, int64_t idx_imm,
                                         int scale, const char* dst_sym);

static void long_scratch_ld_a(ISelContext* isel, int off) {
    char ref[64];
    c51_long_scratch_ref(off, ref, sizeof(ref));
    isel_emit(isel, "MOV", "A", ref, NULL);
}

static void long_scratch_st_a(ISelContext* isel, int off) {
    char ref[64];
    c51_long_scratch_ref(off, ref, sizeof(ref));
    isel_emit(isel, "MOV", ref, "A", NULL);
}

/* 4 字节 (long) 经指针加载: 指针和结果都先放固定 scratch, 避免读写目标寄存器
 * 与间接寻址 scratch/指针寄存器重叠。结果字节在 scratch 8..11 (低字节在前)。 */
static void format_ptr_spill_operand_xdata(ISelContext* isel, const char* psym, int idx,
                                            char* out, size_t out_size, Instr* ins);

/* long 指针直接读取: 尽量直接从指针寄存器/DPTR 读入目标寄存器或溢出槽 */
static bool resolve_const_offset_ptr_mem(ISelContext* isel, ValueName ptr,
                                         ValueName* out_base, int* out_space, int* out_off);

static bool emit_long_ptr_load_direct(ISelContext* isel, Instr* ins, ValueName ptr,
                                      Ctype* ptr_type, int ptr_size, int space) {
    if (!isel || !ins || ptr_size < 1 || ptr_size > 2) return false;
    int ptr_reg = isel_get_value_reg(isel, ptr);
    char ptr_spill_lo[192], ptr_spill_hi[192];
    const char* ptr_mem_lo = NULL;
    const char* ptr_mem_hi = NULL;
    if (ptr_reg == SPILL_REG) {
        const char* psym = NULL;
        if (isel->ctx && isel->ctx->value_to_spill) {
            char* k = int_to_key(ptr);
            psym = (const char*)dict_get(isel->ctx->value_to_spill, k);
            free(k);
        }
        if (!psym) psym = lookup_value_addr_symbol(isel, ptr);
        if (!psym) return false;
        format_ptr_spill_operand_xdata(isel, psym, 0, ptr_spill_lo, sizeof(ptr_spill_lo), ins);
        format_ptr_spill_operand_xdata(isel, psym, 1, ptr_spill_hi, sizeof(ptr_spill_hi), NULL);
        ptr_mem_lo = ptr_spill_lo;
        ptr_mem_hi = ptr_spill_hi;
        ptr_reg = -2;
    }
    if (ptr_reg < 0 && !ptr_mem_lo) return false;
    const char* ptr_lo = ptr_mem_lo ? ptr_mem_lo :
        (ptr_size == 1 ? (ptr_reg >= 0 ? isel_reg_name(ptr_reg) : NULL) : isel_get_lo_reg(isel, ptr));
    const char* ptr_hi = ptr_mem_hi ? ptr_mem_hi :
        (ptr_size == 2 ? isel_get_hi_reg(isel, ptr) : NULL);
    if (!ptr_lo) return false;
    if (ptr_size == 2 && !ptr_hi) return false;

    int dreg = c51_long_prepare_dest_width(isel, ins, NULL, 4);
    const char* dsym = NULL;
    bool dest_regs = (dreg >= 0 && dreg + 3 <= 7);
    if (dreg == SPILL_REG) {
        dsym = lookup_value_addr_symbol(isel, ins->dest);
        if (!dsym) return false;
    } else if (!dest_regs) {
        return false;
    }

    if (ptr_size <= 2 && (space == 1 || space == 2 || space == 3)) {
        int scratch_reg = -1;
        const char* scratch_restore = NULL;
        if (dest_regs)
            scratch_reg = alloc_indirect_scratch_reg_avoid(isel, &scratch_restore, dreg, dreg + 3);
        else
            scratch_reg = alloc_indirect_scratch_reg(isel, &scratch_restore);
        int scratch_idx = (scratch_reg >= 0) ? scratch_reg : 0;
        const char* scratch = isel_reg_name(scratch_idx);
        bool direct_ok = (!dest_regs) ||
            (scratch_idx < dreg || scratch_idx > dreg + 3);
        if (!direct_ok) c51_long_ensure_scratch(isel);
        if (strcmp(scratch, ptr_lo) != 0)
            emit_mov(isel, scratch, ptr_lo, ins);
        for (int b = 0; b < 4; b++) {
            if (b > 0) isel_emit(isel, "INC", scratch, NULL, NULL);
            char ref[16];
            snprintf(ref, sizeof(ref), "@%s", scratch);
            if (space == 3) isel_emit(isel, "MOVX", "A", ref, (b == 0) ? NULL : NULL);
            else isel_emit(isel, "MOV", "A", ref, NULL);
            if (direct_ok && dest_regs) {
                emit_mov(isel, isel_reg_name(dreg + b), "A", (b == 0) ? NULL : NULL);
            } else if (direct_ok && dsym) {
                emit_store_symbol_byte(isel, dsym, b, "A", (b == 0) ? ins : NULL);
            } else {
                c51_long_ensure_scratch(isel);
                char sref[64];
                c51_long_scratch_ref(8 + b, sref, sizeof(sref));
                isel_emit(isel, "MOV", sref, "A", NULL);
            }
        }
        if (scratch_reg >= 0) free_indirect_scratch_reg(isel, scratch_reg, scratch_restore);
        if (!direct_ok) c51_long_store_scratch_to_dest(isel, ins->dest, 4, 8, ins);
        if (dest_regs)
            for (int j = 0; j < 4; j++) isel->reg_val[dreg + j] = ins->dest;
        return true;
    }

    if (ptr_size == 2 && (space == 4 || space == 6)) {
        emit_mov(isel, "DPL", ptr_lo, ins);
        emit_mov(isel, "DPH", ptr_hi, NULL);
        for (int b = 0; b < 4; b++) {
            if (b > 0) isel_emit(isel, "INC", "DPTR", NULL, NULL);
            if (space == 6) {
                isel_emit(isel, "CLR", "A", NULL, NULL);
                isel_emit(isel, "MOVC", "A", "@A+DPTR", NULL);
            } else {
                isel_emit(isel, "MOVX", "A", "@DPTR", NULL);
            }
            if (dest_regs) {
                emit_mov(isel, isel_reg_name(dreg + b), "A", NULL);
            } else {
                emit_store_symbol_byte(isel, dsym, b, "A", (b == 0) ? ins : NULL);
            }
        }
        if (dest_regs)
            for (int j = 0; j < 4; j++) isel->reg_val[dreg + j] = ins->dest;
        return true;
    }
    return false;
}

static bool emit_long_ptr_load(ISelContext* isel, Instr* ins, ValueName ptr,
                               Ctype* ptr_type, int load_size) {
    if (!isel || !ins || load_size != 4) return false;
    int ptr_size = c51_abi_type_size(ptr_type);
    if (ptr_size <= 0 || ptr_size > 3) ptr_size = 2;
    int space = resolve_ptr_space(isel, ptr, ptr_type);
    /* OFFSET(ptr, const) 链: 4 字节路径按 ptr 逐字节读, 而 OFFSET 结果常被折叠
     * (无寄存器/槽) → 读出来是 0 (132_struct_value)。先解析到基指针, 偏移后加。 */
    int chain_off = 0;
    {
        ValueName cb = 0; int cs = 0, co = 0;
        if (resolve_const_offset_ptr_mem(isel, ptr, &cb, &cs, &co) && cb > 0) {
            ptr = cb;
            chain_off = co;
        }
    }
    if (chain_off == 0 && emit_long_ptr_load_direct(isel, ins, ptr, ptr_type, ptr_size, space))
        return true;
    c51_long_ensure_scratch(isel);
    for (int i = 0; i < ptr_size; i++) {
        c51_long_read_byte_a(isel, ptr, i, ptr_size, (i == 0) ? ins : NULL);
        long_scratch_st_a(isel, i);
    }
    if (chain_off != 0 && ptr_size == 2) {
        /* 指针 += chain_off (带进位) */
        char ref0[64], ref1[64], imm[16];
        c51_long_scratch_ref(0, ref0, sizeof(ref0));
        c51_long_scratch_ref(1, ref1, sizeof(ref1));
        snprintf(imm, sizeof(imm), "#%d", chain_off & 0xFF);
        isel_emit(isel, "MOV", "A", ref0, NULL);
        isel_emit(isel, "ADD", "A", imm, NULL);
        isel_emit(isel, "MOV", ref0, "A", NULL);
        snprintf(imm, sizeof(imm), "#%d", (chain_off >> 8) & 0xFF);
        isel_emit(isel, "MOV", "A", ref1, NULL);
        isel_emit(isel, "ADDC", "A", imm, NULL);
        isel_emit(isel, "MOV", ref1, "A", NULL);
    }

    bool need_indirect = false;
    if (ptr_size == 1) need_indirect = true;
    else if (ptr_size == 3) need_indirect = true;
    else if (ptr_size == 2 && (space == 1 || space == 2 || space == 3)) need_indirect = true;
    int scratch_reg = -1;
    const char* scratch = NULL;
    const char* scratch_restore = NULL;
    if (need_indirect) {
        scratch_reg = alloc_indirect_scratch_reg(isel, &scratch_restore);
        scratch = (scratch_reg >= 0) ? isel_reg_name(scratch_reg) : "R0";
    }

    if (ptr_size == 1) {
        long_scratch_ld_a(isel, 0);
        emit_mov(isel, scratch, "A", NULL);
        for (int b = 0; b < 4; b++) {
            if (b > 0) isel_emit(isel, "INC", scratch, NULL, NULL);
            char ref[16];
            snprintf(ref, sizeof(ref), "@%s", scratch);
            if (space == 3) isel_emit(isel, "MOVX", "A", ref, NULL);
            else isel_emit(isel, "MOV", "A", ref, NULL);
            long_scratch_st_a(isel, 8 + b);
        }
    } else if (ptr_size == 2 && (space == 1 || space == 2 || space == 3)) {
        long_scratch_ld_a(isel, 0);
        emit_mov(isel, scratch, "A", NULL);
        for (int b = 0; b < 4; b++) {
            if (b > 0) isel_emit(isel, "INC", scratch, NULL, NULL);
            char ref[16];
            snprintf(ref, sizeof(ref), "@%s", scratch);
            if (space == 3) isel_emit(isel, "MOVX", "A", ref, NULL);
            else isel_emit(isel, "MOV", "A", ref, NULL);
            long_scratch_st_a(isel, 8 + b);
        }
    } else if (ptr_size == 2) {
        if (space == 6) {
            long_scratch_ld_a(isel, 0); isel_emit(isel, "MOV", "DPL", "A", NULL);
            long_scratch_ld_a(isel, 1); isel_emit(isel, "MOV", "DPH", "A", NULL);
            for (int b = 0; b < 4; b++) {
                if (b > 0) isel_emit(isel, "INC", "DPTR", NULL, NULL);
                isel_emit(isel, "CLR", "A", NULL, NULL);
                isel_emit(isel, "MOVC", "A", "@A+DPTR", NULL);
                long_scratch_st_a(isel, 8 + b);
            }
        } else {
            long_scratch_ld_a(isel, 0); isel_emit(isel, "MOV", "DPL", "A", NULL);
            long_scratch_ld_a(isel, 1); isel_emit(isel, "MOV", "DPH", "A", NULL);
            for (int b = 0; b < 4; b++) {
                if (b > 0) isel_emit(isel, "INC", "DPTR", NULL, NULL);
                isel_emit(isel, "MOVX", "A", "@DPTR", NULL);
                long_scratch_st_a(isel, 8 + b);
            }
        }
    } else if (ptr_size == 3) {
        char *l_data = isel_new_label(isel, "Lgl_data");
        char *l_xdata = isel_new_label(isel, "Lgl_xdata");
        char *l_pdata = isel_new_label(isel, "Lgl_pdata");
        char *l_code = isel_new_label(isel, "Lgl_code");
        char *l_done = isel_new_label(isel, "Lgl_done");
        char lb_data[64], lb_xdata[64], lb_pdata[64], lb_code[64], lb_done[64];
        snprintf(lb_data, sizeof(lb_data), "%s:", l_data);
        snprintf(lb_xdata, sizeof(lb_xdata), "%s:", l_xdata);
        snprintf(lb_pdata, sizeof(lb_pdata), "%s:", l_pdata);
        snprintf(lb_code, sizeof(lb_code), "%s:", l_code);
        snprintf(lb_done, sizeof(lb_done), "%s:", l_done);

        long_scratch_ld_a(isel, 2);
        isel_emit(isel, "JZ", l_data, NULL, NULL);
        long_scratch_ld_a(isel, 2);
        isel_emit(isel, "XRL", "A", "#1", NULL);
        isel_emit(isel, "JZ", l_xdata, NULL, NULL);
        long_scratch_ld_a(isel, 2);
        isel_emit(isel, "XRL", "A", "#254", NULL);
        isel_emit(isel, "JZ", l_pdata, NULL, NULL);
        long_scratch_ld_a(isel, 2);
        isel_emit(isel, "XRL", "A", "#255", NULL);
        isel_emit(isel, "JZ", l_code, NULL, NULL);
        isel_emit(isel, "SJMP", l_data, NULL, NULL);

        isel_emit(isel, lb_data, NULL, NULL, NULL);
        long_scratch_ld_a(isel, 0);
        emit_mov(isel, scratch, "A", NULL);
        for (int b = 0; b < 4; b++) {
            if (b > 0) isel_emit(isel, "INC", scratch, NULL, NULL);
            char ref[16];
            snprintf(ref, sizeof(ref), "@%s", scratch);
            isel_emit(isel, "MOV", "A", ref, NULL);
            long_scratch_st_a(isel, 8 + b);
        }
        isel_emit(isel, "SJMP", l_done, NULL, NULL);

        isel_emit(isel, lb_xdata, NULL, NULL, NULL);
        long_scratch_ld_a(isel, 0); isel_emit(isel, "MOV", "DPL", "A", NULL);
        long_scratch_ld_a(isel, 1); isel_emit(isel, "MOV", "DPH", "A", NULL);
        for (int b = 0; b < 4; b++) {
            if (b > 0) isel_emit(isel, "INC", "DPTR", NULL, NULL);
            isel_emit(isel, "MOVX", "A", "@DPTR", NULL);
            long_scratch_st_a(isel, 8 + b);
        }
        isel_emit(isel, "SJMP", l_done, NULL, NULL);

        isel_emit(isel, lb_pdata, NULL, NULL, NULL);
        long_scratch_ld_a(isel, 0);
        emit_mov(isel, scratch, "A", NULL);
        for (int b = 0; b < 4; b++) {
            if (b > 0) isel_emit(isel, "INC", scratch, NULL, NULL);
            char ref[16];
            snprintf(ref, sizeof(ref), "@%s", scratch);
            isel_emit(isel, "MOVX", "A", ref, NULL);
            long_scratch_st_a(isel, 8 + b);
        }
        isel_emit(isel, "SJMP", l_done, NULL, NULL);

        isel_emit(isel, lb_code, NULL, NULL, NULL);
        long_scratch_ld_a(isel, 0); isel_emit(isel, "MOV", "DPL", "A", NULL);
        long_scratch_ld_a(isel, 1); isel_emit(isel, "MOV", "DPH", "A", NULL);
        for (int b = 0; b < 4; b++) {
            if (b > 0) isel_emit(isel, "INC", "DPTR", NULL, NULL);
            isel_emit(isel, "CLR", "A", NULL, NULL);
            isel_emit(isel, "MOVC", "A", "@A+DPTR", NULL);
            long_scratch_st_a(isel, 8 + b);
        }
        isel_emit(isel, lb_done, NULL, NULL, NULL);
        free(l_data); free(l_xdata); free(l_pdata); free(l_code); free(l_done);
    }

    if (scratch_reg >= 0) free_indirect_scratch_reg(isel, scratch_reg, scratch_restore);
    c51_long_prepare_dest_width(isel, ins, NULL, 4);
    c51_long_store_scratch_to_dest(isel, ins->dest, 4, 8, ins);
    return true;
}

static void format_ptr_spill_operand_xdata(ISelContext* isel, const char* psym, int idx,
                                            char* out, size_t out_size, Instr* ins) {
    if (!isel || !psym || !out || out_size == 0) return;
    if (get_symbol_section_kind(isel, psym) == SEC_XDATA) {
        c51_long_ensure_scratch(isel);
        emit_load_symbol_byte(isel, psym, idx, "A", ins);
        char ref[64];
        c51_long_scratch_ref(12 + idx, ref, sizeof(ref));
        isel_emit(isel, "MOV", ref, "A", NULL);
        snprintf(out, out_size, "%s", ref);
        return;
    }
    c51_fmt_ref(out, out_size, psym, idx);
}

static bool resolve_dyn_offset_sym(ISelContext* isel, ValueName ptr,
                                   const char** out_sym, ValueName* out_idx, int* out_scale);
static bool resolve_const_offset_ptr_mem(ISelContext* isel, ValueName ptr,
                                         ValueName* out_base, int* out_space, int* out_off);
static void c51_mark_value_no_reg(ISelContext* isel, ValueName dest);

static bool emit_load_from_pointer_value(ISelContext* isel, Instr* ins, ValueName ptr) {
    Ctype* ptr_type = get_value_type(isel, ptr);
    if (!ptr_type || ptr_type->type != CTYPE_PTR) return false;

    int ptr_abi_size = c51_abi_type_size(ptr_type);
    int load_size = ins->type ? c51_abi_type_size(ins->type) : 1;
    if (load_size == 4) return emit_long_ptr_load(isel, ins, ptr, ptr_type, load_size);
    const char* dyn_sym = NULL;
    ValueName dyn_idx = 0;
    int dyn_scale = 1;
    bool dyn_mode = resolve_dyn_offset_sym(isel, ptr, &dyn_sym, &dyn_idx, &dyn_scale);
    ValueName cbase = 0; int cspace = 0, coff = 0;
    bool const_mode = !dyn_mode && resolve_const_offset_ptr_mem(isel, ptr, &cbase, &cspace, &coff);
    int ptr_reg = (dyn_mode || const_mode) ? -2 : isel_get_value_reg(isel, ptr);
    char ptr_spill_lo[192], ptr_spill_hi[192];
    const char* ptr_mem_lo = NULL;
    const char* ptr_mem_hi = NULL;
    if (!dyn_mode && !const_mode && ptr_reg == SPILL_REG) {
        const char* psym = NULL;
        if (isel->ctx && isel->ctx->value_to_spill) {
            char* k = int_to_key(ptr);
            psym = (const char*)dict_get(isel->ctx->value_to_spill, k);
            free(k);
        }
        if (!psym) psym = lookup_value_addr_symbol(isel, ptr);
        if (psym && ptr_abi_size <= 2) {
            format_ptr_spill_operand_xdata(isel, psym, 0, ptr_spill_lo, sizeof(ptr_spill_lo), ins);
            format_ptr_spill_operand_xdata(isel, psym, 1, ptr_spill_hi, sizeof(ptr_spill_hi), NULL);
            ptr_mem_lo = ptr_spill_lo;
            ptr_mem_hi = ptr_spill_hi;
            ptr_reg = -2;
        } else {
            ptr_reg = isel_reload_spill(isel, ptr, ptr_abi_size, ins);
        }
    }
    if (!dyn_mode && !const_mode && (ptr_reg < 0 && !ptr_mem_lo)) return false;
    if (load_size < 1 || load_size > 4) return false;

    int ptr_space = dyn_mode
        ? (get_symbol_section_kind(isel, dyn_sym) == SEC_IDATA ? 2 : 1)
        : const_mode ? cspace : resolve_ptr_space(isel, ptr, ptr_type);
    if (const_mode) ptr_abi_size = 2;
    int dst_reg = alloc_reg_for_value(isel, ins->dest, load_size);
    int phys_dst_reg = dst_reg;
    const char* dst_spill_sym = NULL;
    if (dst_reg == SPILL_REG && load_size >= 1 && load_size <= 4) {
        const char* ds = lookup_value_addr_symbol(isel, ins->dest);
        if (ds) {
            SectionKind dsec = get_symbol_section_kind(isel, ds);
            if (dsec == SEC_IDATA || dsec == SEC_DATA || dsec == SEC_XDATA) dst_spill_sym = ds;
        }
    }
    if (phys_dst_reg < 0 && !dst_spill_sym) {
        phys_dst_reg = alloc_temp_reg(isel, ins->dest, load_size);
    }
    if (dst_spill_sym) phys_dst_reg = -1;
    if (ptr_reg >= 0 && phys_dst_reg >= 0) {
        int ptr_begin = ptr_reg;
        int ptr_end = ptr_reg + ptr_abi_size - 1;
        int dst_begin = phys_dst_reg;
        int dst_end = phys_dst_reg + load_size - 1;
        bool overlaps = !(dst_end < ptr_begin || dst_begin > ptr_end);
        if (overlaps) {
            int alt_reg = alloc_temp_reg(isel, ins->dest, load_size);
            if (alt_reg >= 0) {
                phys_dst_reg = alt_reg;
                dst_reg = alt_reg;
            }
        }
    }
    if (phys_dst_reg < 0 && !dst_spill_sym) {
        phys_dst_reg = 0;
    }
    /* @R0/@R1 间接寻址 scratch 路径: 目标寄存器不能与 R0/R1 重叠
     * (scratch 的 PUSH/POP 保护无法挽救结果写入 scratch 后被 POP 覆盖) */
    {
        bool needs_ri_scratch = (ptr_abi_size == 1 || ptr_abi_size == 3 ||
                                 ((ptr_space == 1 || ptr_space == 2 || ptr_space == 3) &&
                                  ptr_abi_size == 2));
        if (needs_ri_scratch && !dst_spill_sym && phys_dst_reg >= 0 &&
            phys_dst_reg <= 1 && load_size >= 3) {
            int alt_reg = alloc_temp_reg(isel, ins->dest, load_size);
            if (alt_reg >= 2) {
                phys_dst_reg = alt_reg;
                dst_reg = alt_reg;
            }
        }
    }
    if (isel && isel->ctx && isel->ctx->value_to_reg && ins && ins->dest > 0 && phys_dst_reg >= 0) {
        int* reg_num = malloc(sizeof(int));
        if (reg_num) {
            *reg_num = phys_dst_reg;
            char* key = int_to_key(ins->dest);
            dict_put(isel->ctx->value_to_reg, key, reg_num);
        }
        dst_reg = phys_dst_reg;
    }
    if (dst_reg < 0 && dst_reg != SPILL_REG && isel && isel->ctx && isel->ctx->value_to_reg) {
        int* reg_num = malloc(sizeof(int));
        *reg_num = phys_dst_reg;
        char* key = int_to_key(ins->dest);
        dict_put(isel->ctx->value_to_reg, key, reg_num);
        dst_reg = phys_dst_reg;
    }
    /* 标记目标寄存器占用, 避免间接寻址 scratch (R0/R1) 选中同一寄存器 */
    if (phys_dst_reg >= 0 && !dst_spill_sym && ins && ins->dest > 0) {
        for (int j = 0; j < load_size && phys_dst_reg + j < 8; j++) {
            isel->reg_busy[phys_dst_reg + j] = true;
            isel->reg_val[phys_dst_reg + j] = ins->dest;
        }
    }
    char* ssa = instr_to_ssa_str(ins);
    int scratch_reg = -1;
    const char* scratch = NULL;
    const char* scratch_restore = NULL;

    if (ptr_abi_size == 1 || ptr_abi_size == 3 || ((ptr_space == 1 || ptr_space == 2 || ptr_space == 3) && ptr_abi_size == 2)) {
        int av_lo = (!dst_spill_sym && phys_dst_reg >= 0) ? phys_dst_reg : -1;
        int av_hi = (av_lo >= 0) ? (av_lo + (load_size > 0 ? load_size : 1) - 1) : -1;
        if (dyn_mode && av_lo < 0) {
            char idx_lo_tmp[192];
            idx_lo_tmp[0] = 0;
            resolve_value_byte_operand(isel, dyn_idx, 0, idx_lo_tmp, sizeof(idx_lo_tmp));
            if (strcmp(idx_lo_tmp, "R0") == 0) { av_lo = 0; av_hi = 0; }
            else if (strcmp(idx_lo_tmp, "R1") == 0) { av_lo = 1; av_hi = 1; }
        }
        scratch_reg = alloc_indirect_scratch_reg_avoid(isel, &scratch_restore, av_lo, av_hi);
        scratch = (scratch_reg >= 0) ? isel_reg_name(scratch_reg) : "R0";
    }

    if (ptr_abi_size == 1) {
        const char* ptr_lo = ptr_mem_lo ? ptr_mem_lo : isel_reg_name(ptr_reg);
        isel_emit(isel, "MOV", scratch, ptr_lo, NULL);
        for (int b = 0; b < load_size; b++) {
            if (b > 0) isel_emit(isel, "INC", scratch, NULL, NULL);
            char ref[16];
            snprintf(ref, sizeof(ref), "@%s", scratch);
            if (ptr_space == 3) isel_emit(isel, "MOVX", "A", ref, (b == 0) ? ssa : NULL);
            else isel_emit(isel, "MOV", "A", ref, (b == 0) ? ssa : NULL);
            emit_ptr_load_save_byte(isel, ins, dst_spill_sym, phys_dst_reg, load_size, b, NULL);
        }
        if (!dst_spill_sym) store_spilled_mem_result(isel, ins, phys_dst_reg, load_size);
        if (scratch_reg >= 0) free_indirect_scratch_reg(isel, scratch_reg, scratch_restore);
        free(ssa);
        return true;
    }

    if (ptr_abi_size == 2) {
        const char* ptr_lo = ptr_mem_lo ? ptr_mem_lo : isel_get_lo_reg(isel, ptr);
        const char* ptr_hi = ptr_mem_hi ? ptr_mem_hi : isel_get_hi_reg(isel, ptr);
        if (ptr_space == 1 || ptr_space == 2 || ptr_space == 3) {
            char ref[16];
            if (const_mode) {
                char base_lo_buf[192];
                base_lo_buf[0] = 0;
                resolve_value_byte_operand(isel, cbase, 0, base_lo_buf, sizeof(base_lo_buf));
                if (coff == 0) {
                    emit_mov(isel, scratch, base_lo_buf, ins);
                } else {
                    emit_mov(isel, "A", base_lo_buf, ins);
                    char imm_buf[16];
                    snprintf(imm_buf, sizeof(imm_buf), "#%d", coff);
                    isel_emit(isel, "ADD", "A", imm_buf, NULL);
                    emit_mov(isel, scratch, "A", NULL);
                }
            } else if (dyn_mode) {
                char idx_lo_buf[192];
                idx_lo_buf[0] = 0;
                resolve_value_byte_operand(isel, dyn_idx, 0, idx_lo_buf, sizeof(idx_lo_buf));
                char imm_buf[256];
                snprintf(imm_buf, sizeof(imm_buf), "#%s", dyn_sym);
                emit_mov(isel, "A", imm_buf, ins);
                isel_emit(isel, "ADD", "A", idx_lo_buf, NULL);
                emit_mov(isel, scratch, "A", NULL);
            } else {
                isel_emit(isel, "MOV", scratch, ptr_lo, NULL);
            }
            for (int b = 0; b < load_size; b++) {
                if (b > 0) isel_emit(isel, "INC", scratch, NULL, NULL);
                snprintf(ref, sizeof(ref), "@%s", scratch);
                if (ptr_space == 3) isel_emit(isel, "MOVX", "A", ref, (b == 0) ? ssa : NULL);
                else isel_emit(isel, "MOV", "A", ref, (b == 0) ? ssa : NULL);
                emit_ptr_load_save_byte(isel, ins, dst_spill_sym, phys_dst_reg, load_size, b, NULL);
            }
            if (!dst_spill_sym) store_spilled_mem_result(isel, ins, phys_dst_reg, load_size);
            if (scratch_reg >= 0) free_indirect_scratch_reg(isel, scratch_reg, scratch_restore);
            free(ssa);
            return true;
        }

        if (ptr_mem_lo) {
            isel_emit(isel, "MOV", "A", ptr_lo, NULL);
            isel_emit(isel, "MOV", "DPL", "A", NULL);
            isel_emit(isel, "MOV", "A", ptr_hi, NULL);
            isel_emit(isel, "MOV", "DPH", "A", NULL);
        } else {
            isel_emit(isel, "MOV", "DPL", ptr_lo, NULL);
            isel_emit(isel, "MOV", "DPH", ptr_hi, NULL);
        }
        for (int b = 0; b < load_size; b++) {
            if (b > 0) isel_emit(isel, "INC", "DPTR", NULL, NULL);
            if (ptr_space == 6) {
                isel_emit(isel, "CLR", "A", NULL, NULL);
                isel_emit(isel, "MOVC", "A", "@A+DPTR", (b == 0) ? ssa : NULL);
            } else {
                isel_emit(isel, "MOVX", "A", "@DPTR", (b == 0) ? ssa : NULL);
            }
            emit_ptr_load_save_byte(isel, ins, dst_spill_sym, phys_dst_reg, load_size, b, NULL);
        }
        if (!dst_spill_sym) store_spilled_mem_result(isel, ins, phys_dst_reg, load_size);
        free(ssa);
        return true;
    }

    if (ptr_abi_size == 3 && ptr_reg + 2 < 8) {
        const char* ptr_lo = isel_reg_name(ptr_reg);
        const char* ptr_hi = isel_reg_name(ptr_reg + 1);
        const char* ptr_tag = isel_reg_name(ptr_reg + 2);
        char *l_data = isel_new_label(isel, "Lgptr_data");
        char *l_xdata = isel_new_label(isel, "Lgptr_xdata");
        char *l_pdata = isel_new_label(isel, "Lgptr_pdata");
        char *l_code = isel_new_label(isel, "Lgptr_code");
        char *l_done = isel_new_label(isel, "Lgptr_done");
        char lb_data[64], lb_xdata[64], lb_pdata[64], lb_code[64], lb_done[64];
        snprintf(lb_data, sizeof(lb_data), "%s:", l_data);
        snprintf(lb_xdata, sizeof(lb_xdata), "%s:", l_xdata);
        snprintf(lb_pdata, sizeof(lb_pdata), "%s:", l_pdata);
        snprintf(lb_code, sizeof(lb_code), "%s:", l_code);
        snprintf(lb_done, sizeof(lb_done), "%s:", l_done);

        isel_emit(isel, "MOV", "A", ptr_tag, NULL);
        isel_emit(isel, "JZ", l_data, NULL, NULL);
        isel_emit(isel, "MOV", "A", ptr_tag, NULL);
        isel_emit(isel, "XRL", "A", "#1", NULL);
        isel_emit(isel, "JZ", l_xdata, NULL, NULL);
        isel_emit(isel, "MOV", "A", ptr_tag, NULL);
        isel_emit(isel, "XRL", "A", "#254", NULL);
        isel_emit(isel, "JZ", l_pdata, NULL, NULL);
        isel_emit(isel, "MOV", "A", ptr_tag, NULL);
        isel_emit(isel, "XRL", "A", "#255", NULL);
        isel_emit(isel, "JZ", l_code, NULL, NULL);
        isel_emit(isel, "SJMP", l_data, NULL, NULL);

        isel_emit(isel, lb_data, NULL, NULL, NULL);
        isel_emit(isel, "MOV", scratch, ptr_lo, NULL);
        for (int b = 0; b < load_size; b++) {
            if (b > 0) isel_emit(isel, "INC", scratch, NULL, NULL);
            char ref[16];
            snprintf(ref, sizeof(ref), "@%s", scratch);
            isel_emit(isel, "MOV", "A", ref, (b == 0) ? ssa : NULL);
            emit_ptr_load_save_byte(isel, ins, dst_spill_sym, phys_dst_reg, load_size, b, NULL);
        }
        isel_emit(isel, "SJMP", l_done, NULL, NULL);

        isel_emit(isel, lb_xdata, NULL, NULL, NULL);
        isel_emit(isel, "MOV", "DPL", ptr_lo, NULL);
        isel_emit(isel, "MOV", "DPH", ptr_hi, NULL);
        for (int b = 0; b < load_size; b++) {
            if (b > 0) isel_emit(isel, "INC", "DPTR", NULL, NULL);
            isel_emit(isel, "MOVX", "A", "@DPTR", (b == 0) ? ssa : NULL);
            emit_ptr_load_save_byte(isel, ins, dst_spill_sym, phys_dst_reg, load_size, b, NULL);
        }
        isel_emit(isel, "SJMP", l_done, NULL, NULL);

        isel_emit(isel, lb_pdata, NULL, NULL, NULL);
        isel_emit(isel, "MOV", scratch, ptr_lo, NULL);
        for (int b = 0; b < load_size; b++) {
            if (b > 0) isel_emit(isel, "INC", scratch, NULL, NULL);
            char ref[16];
            snprintf(ref, sizeof(ref), "@%s", scratch);
            isel_emit(isel, "MOVX", "A", ref, (b == 0) ? ssa : NULL);
            emit_ptr_load_save_byte(isel, ins, dst_spill_sym, phys_dst_reg, load_size, b, NULL);
        }
        isel_emit(isel, "SJMP", l_done, NULL, NULL);

        isel_emit(isel, lb_code, NULL, NULL, NULL);
        isel_emit(isel, "MOV", "DPL", ptr_lo, NULL);
        isel_emit(isel, "MOV", "DPH", ptr_hi, NULL);
        for (int b = 0; b < load_size; b++) {
            if (b > 0) isel_emit(isel, "INC", "DPTR", NULL, NULL);
            isel_emit(isel, "CLR", "A", NULL, NULL);
            isel_emit(isel, "MOVC", "A", "@A+DPTR", (b == 0) ? ssa : NULL);
            emit_ptr_load_save_byte(isel, ins, dst_spill_sym, phys_dst_reg, load_size, b, NULL);
        }

        isel_emit(isel, lb_done, NULL, NULL, NULL);
        if (!dst_spill_sym) store_spilled_mem_result(isel, ins, phys_dst_reg, load_size);
        if (scratch_reg >= 0) free_indirect_scratch_reg(isel, scratch_reg, scratch_restore);
        free(l_data);
        free(l_xdata);
        free(l_pdata);
        free(l_code);
        free(l_done);
        free(ssa);
        return true;
    }

    if (scratch_reg >= 0) free_indirect_scratch_reg(isel, scratch_reg, scratch_restore);

    free(ssa);
    return false;
}

static void store_ptr_emit_byte(ISelContext* isel, const char* scratch, const char* space_kind,
                                const char* voperand, bool first, const char* ssa) {
    if (strcmp(space_kind, "data") == 0) {
        char ref[16];
        snprintf(ref, sizeof(ref), "@%s", scratch);
        bool is_reg = (voperand && voperand[0] == 'R' && voperand[1] >= '0' && voperand[1] <= '7' && voperand[2] == '\0');
        if (voperand && (voperand[0] == '#' || (!is_reg && strcmp(voperand, "A") != 0))) {
            /* MOV @Ri,#imm 或 MOV @Ri,direct 均为单指令 */
            isel_emit(isel, "MOV", ref, voperand, first ? ssa : NULL);
            return;
        }
        if (strcmp(voperand, "A") != 0) emit_mov(isel, "A", voperand, NULL);
        isel_emit(isel, "MOV", ref, "A", first ? ssa : NULL);
        return;
    }
    if (strcmp(voperand, "A") != 0) emit_mov(isel, "A", voperand, first ? NULL : NULL);
    if (strcmp(space_kind, "xdata") == 0) {
        isel_emit(isel, "MOVX", "@DPTR", "A", first ? ssa : NULL);
    } else if (strcmp(space_kind, "pdata") == 0) {
        char ref[16];
        snprintf(ref, sizeof(ref), "@%s", scratch);
        isel_emit(isel, "MOVX", ref, "A", first ? ssa : NULL);
    } else {
        char ref[16];
        snprintf(ref, sizeof(ref), "@%s", scratch);
        isel_emit(isel, "MOV", ref, "A", first ? ssa : NULL);
    }
}

static bool emit_store_to_pointer_value(ISelContext* isel, Instr* ins, ValueName ptr, ValueName val) {
    Ctype* ptr_type = get_value_type(isel, ptr);
    if (!ptr_type || ptr_type->type != CTYPE_PTR) return false;
    const char* dyn_sym = NULL;
    ValueName dyn_idx = 0;
    int dyn_scale = 1;
    bool dyn_mode = resolve_dyn_offset_sym(isel, ptr, &dyn_sym, &dyn_idx, &dyn_scale);
    ValueName cbase = 0; int cspace = 0, coff = 0;
    bool const_mode = !dyn_mode && resolve_const_offset_ptr_mem(isel, ptr, &cbase, &cspace, &coff);

    int ptr_abi_size = c51_abi_type_size(ptr_type);
    int store_size = ins->mem_type ? c51_abi_type_size(ins->mem_type)
                                   : (ptr_type->ptr ? c51_abi_type_size(ptr_type->ptr) : get_value_size(isel, val));
    if (store_size < 1) store_size = 1;
    if (store_size > 4) store_size = 4;

    int ptr_reg = (dyn_mode || const_mode) ? -2 : isel_get_value_reg(isel, ptr);
    char ptr_spill_lo[192], ptr_spill_hi[192];
    const char* ptr_mem_lo = NULL;
    const char* ptr_mem_hi = NULL;
    if (!dyn_mode && !const_mode && ptr_reg == SPILL_REG) {
        const char* psym = NULL;
        if (isel->ctx && isel->ctx->value_to_spill) {
            char* k = int_to_key(ptr);
            psym = (const char*)dict_get(isel->ctx->value_to_spill, k);
            free(k);
        }
        if (!psym) psym = lookup_value_addr_symbol(isel, ptr);
        if (psym && ptr_abi_size <= 2) {
            format_ptr_spill_operand_xdata(isel, psym, 0, ptr_spill_lo, sizeof(ptr_spill_lo), ins);
            format_ptr_spill_operand_xdata(isel, psym, 1, ptr_spill_hi, sizeof(ptr_spill_hi), NULL);
            ptr_mem_lo = ptr_spill_lo;
            ptr_mem_hi = ptr_spill_hi;
            ptr_reg = -2;
        } else {
            ptr_reg = isel_reload_spill(isel, ptr, ptr_abi_size, ins);
        }
    }
    if (!dyn_mode && !const_mode && ptr_reg < 0 && !ptr_mem_lo) return false;

    int ptr_space = dyn_mode
        ? (get_symbol_section_kind(isel, dyn_sym) == SEC_IDATA ? 2 : 1)
        : const_mode ? cspace : resolve_ptr_space(isel, ptr, ptr_type);
    if (const_mode) ptr_abi_size = 2;

    char vbytes[4][192];
    bool direct_byte = false;
    {
        int64_t immv = 0;
        if (try_get_value_const(isel, val, &immv)) {
            for (int b = 0; b < store_size; b++)
                snprintf(vbytes[b], sizeof(vbytes[b]), "#%d", (int)((immv >> (8 * b)) & 0xFF));
            direct_byte = true;
        } else {
            int vr = isel_get_value_reg(isel, val);
            int vsize = get_value_size(isel, val);
            bool uses_indirect = (ptr_abi_size == 1 || ptr_abi_size == 3 ||
                (ptr_abi_size == 2 && (ptr_space == 1 || ptr_space == 2 || ptr_space == 3)));
            if (vr >= 0 && vr < 8 && vsize >= store_size) {
                int regs[4];
                bool ok = true;
                int pbegin = (ptr_reg >= 0) ? ptr_reg : 99;
                int pend = (ptr_reg >= 0) ? ptr_reg + ptr_abi_size - 1 : 99;
                for (int b = 0; b < store_size; b++) {
                    int r;
                    if (vsize == 2) r = (b == 0) ? vr + 1 : vr;
                    else if (vsize >= 3) r = vr + b;
                    else r = vr;
                    if (r < 0 || r >= 8) { ok = false; break; }
                    if (r >= pbegin && r <= pend) { ok = false; break; }
                    if (uses_indirect && (r == 0 || r == 1)) { ok = false; break; }
                    regs[b] = r;
                }
                if (ok) {
                    for (int b = 0; b < store_size; b++)
                        snprintf(vbytes[b], sizeof(vbytes[b]), "R%d", regs[b]);
                    direct_byte = true;
                }
            } else if (vr == SPILL_REG) {
                const char* vsym = lookup_value_addr_symbol(isel, val);
                if (vsym && get_symbol_section_kind(isel, vsym) != SEC_XDATA) {
                    for (int b = 0; b < store_size; b++) {
                        if (b == 0) snprintf(vbytes[b], sizeof(vbytes[b]), "%s", vsym);
                        else snprintf(vbytes[b], sizeof(vbytes[b]), "(%s + %d)", vsym, b);
                    }
                    direct_byte = true;
                }
            }
        }
    }
    if (!direct_byte) {
        /* 暂存值字节到固定暂存区, 兼容 XDATA 溢出值及指针 scratch 重叠 */
        c51_long_ensure_scratch(isel);
        c51_long_stage_value(isel, val, store_size, 0, ins);
        for (int b = 0; b < store_size; b++)
            c51_long_scratch_ref(b, vbytes[b], sizeof(vbytes[b]));
    }

    int scratch_reg = -1;
    const char* scratch = NULL;
    const char* scratch_restore = NULL;
    if (ptr_abi_size == 1 || ptr_abi_size == 3 ||
        ((ptr_space == 1 || ptr_space == 2 || ptr_space == 3) && ptr_abi_size == 2)) {
        int avoid_lo = -1, avoid_hi = -1;
        if (dyn_mode) {
            char idx_lo_tmp[192];
            idx_lo_tmp[0] = 0;
            resolve_value_byte_operand(isel, dyn_idx, 0, idx_lo_tmp, sizeof(idx_lo_tmp));
            if (strcmp(idx_lo_tmp, "R0") == 0) { avoid_lo = 0; avoid_hi = 0; }
            else if (strcmp(idx_lo_tmp, "R1") == 0) { avoid_lo = 1; avoid_hi = 1; }
        }
        scratch_reg = alloc_indirect_scratch_reg_avoid(isel, &scratch_restore, avoid_lo, avoid_hi);
        scratch = (scratch_reg >= 0) ? isel_reg_name(scratch_reg) : "R0";
    }
    char* ssa = instr_to_ssa_str(ins);

    if (ptr_abi_size == 1) {
        const char* ptr_lo = ptr_mem_lo ? ptr_mem_lo : isel_reg_name(ptr_reg);
        isel_emit(isel, "MOV", scratch, ptr_lo, NULL);
        for (int b = 0; b < store_size; b++) {
            if (b > 0) isel_emit(isel, "INC", scratch, NULL, NULL);
            store_ptr_emit_byte(isel, scratch, (ptr_space == 3) ? "pdata" : "data",
                                vbytes[b], b == 0, (b == 0) ? ssa : NULL);
        }
        if (scratch_reg >= 0) free_indirect_scratch_reg(isel, scratch_reg, scratch_restore);
        free(ssa);
        return true;
    }

    if (ptr_abi_size == 2) {
        const char* ptr_lo = ptr_mem_lo ? ptr_mem_lo : isel_get_lo_reg(isel, ptr);
        const char* ptr_hi = ptr_mem_hi ? ptr_mem_hi : isel_get_hi_reg(isel, ptr);
        if (ptr_space == 6) { free(ssa); return false; }

        if (ptr_space == 1 || ptr_space == 2 || ptr_space == 3) {
            if (const_mode) {
                char base_lo_buf[192];
                base_lo_buf[0] = 0;
                resolve_value_byte_operand(isel, cbase, 0, base_lo_buf, sizeof(base_lo_buf));
                if (coff == 0) {
                    emit_mov(isel, scratch, base_lo_buf, ins);
                } else {
                    emit_mov(isel, "A", base_lo_buf, ins);
                    char imm_buf[16];
                    snprintf(imm_buf, sizeof(imm_buf), "#%d", coff);
                    isel_emit(isel, "ADD", "A", imm_buf, NULL);
                    emit_mov(isel, scratch, "A", NULL);
                }
            } else if (dyn_mode) {
                char idx_lo_buf[192];
                idx_lo_buf[0] = 0;
                resolve_value_byte_operand(isel, dyn_idx, 0, idx_lo_buf, sizeof(idx_lo_buf));
                char imm_buf[256];
                snprintf(imm_buf, sizeof(imm_buf), "#%s", dyn_sym);
                emit_mov(isel, "A", imm_buf, ins);
                isel_emit(isel, "ADD", "A", idx_lo_buf, NULL);
                emit_mov(isel, scratch, "A", NULL);
            } else {
                isel_emit(isel, "MOV", scratch, ptr_lo, NULL);
            }
            for (int b = 0; b < store_size; b++) {
                if (b > 0) isel_emit(isel, "INC", scratch, NULL, NULL);
                store_ptr_emit_byte(isel, scratch, (ptr_space == 3) ? "pdata" : "data",
                                    vbytes[b], b == 0, (b == 0) ? ssa : NULL);
            }
            if (scratch_reg >= 0) free_indirect_scratch_reg(isel, scratch_reg, scratch_restore);
            free(ssa);
            return true;
        }

        if (ptr_mem_lo) {
            isel_emit(isel, "MOV", "A", ptr_lo, NULL);
            isel_emit(isel, "MOV", "DPL", "A", NULL);
            isel_emit(isel, "MOV", "A", ptr_hi, NULL);
            isel_emit(isel, "MOV", "DPH", "A", NULL);
        } else {
            isel_emit(isel, "MOV", "DPL", ptr_lo, NULL);
            isel_emit(isel, "MOV", "DPH", ptr_hi, NULL);
        }
        for (int b = 0; b < store_size; b++) {
            if (b > 0) isel_emit(isel, "INC", "DPTR", NULL, NULL);
            store_ptr_emit_byte(isel, scratch, "xdata", vbytes[b], b == 0, (b == 0) ? ssa : NULL);
        }
        free(ssa);
        return true;
    }

    if (ptr_abi_size == 3 && ptr_reg + 2 < 8) {
        const char* ptr_lo = isel_reg_name(ptr_reg);
        const char* ptr_hi = isel_reg_name(ptr_reg + 1);
        const char* ptr_tag = isel_reg_name(ptr_reg + 2);
        char *l_data = isel_new_label(isel, "Lsgptr_data");
        char *l_xdata = isel_new_label(isel, "Lsgptr_xdata");
        char *l_pdata = isel_new_label(isel, "Lsgptr_pdata");
        char *l_done = isel_new_label(isel, "Lsgptr_done");
        char lb_data[64], lb_xdata[64], lb_pdata[64], lb_done[64];
        snprintf(lb_data, sizeof(lb_data), "%s:", l_data);
        snprintf(lb_xdata, sizeof(lb_xdata), "%s:", l_xdata);
        snprintf(lb_pdata, sizeof(lb_pdata), "%s:", l_pdata);
        snprintf(lb_done, sizeof(lb_done), "%s:", l_done);

        isel_emit(isel, "MOV", "A", ptr_tag, NULL);
        isel_emit(isel, "JZ", l_data, NULL, NULL);
        isel_emit(isel, "MOV", "A", ptr_tag, NULL);
        isel_emit(isel, "XRL", "A", "#1", NULL);
        isel_emit(isel, "JZ", l_xdata, NULL, NULL);
        isel_emit(isel, "MOV", "A", ptr_tag, NULL);
        isel_emit(isel, "XRL", "A", "#254", NULL);
        isel_emit(isel, "JZ", l_pdata, NULL, NULL);
        isel_emit(isel, "SJMP", l_done, NULL, NULL);

        isel_emit(isel, lb_data, NULL, NULL, NULL);
        isel_emit(isel, "MOV", scratch, ptr_lo, NULL);
        for (int b = 0; b < store_size; b++) {
            if (b > 0) isel_emit(isel, "INC", scratch, NULL, NULL);
            store_ptr_emit_byte(isel, scratch, "data", vbytes[b], b == 0, (b == 0) ? ssa : NULL);
        }
        isel_emit(isel, "SJMP", l_done, NULL, NULL);

        isel_emit(isel, lb_xdata, NULL, NULL, NULL);
        isel_emit(isel, "MOV", "DPL", ptr_lo, NULL);
        isel_emit(isel, "MOV", "DPH", ptr_hi, NULL);
        for (int b = 0; b < store_size; b++) {
            if (b > 0) isel_emit(isel, "INC", "DPTR", NULL, NULL);
            store_ptr_emit_byte(isel, scratch, "xdata", vbytes[b], b == 0, (b == 0) ? ssa : NULL);
        }
        isel_emit(isel, "SJMP", l_done, NULL, NULL);

        isel_emit(isel, lb_pdata, NULL, NULL, NULL);
        isel_emit(isel, "MOV", scratch, ptr_lo, NULL);
        for (int b = 0; b < store_size; b++) {
            if (b > 0) isel_emit(isel, "INC", scratch, NULL, NULL);
            store_ptr_emit_byte(isel, scratch, "pdata", vbytes[b], b == 0, (b == 0) ? ssa : NULL);
        }

        isel_emit(isel, lb_done, NULL, NULL, NULL);
        if (scratch_reg >= 0) free_indirect_scratch_reg(isel, scratch_reg, scratch_restore);
        free(l_data);
        free(l_xdata);
        free(l_pdata);
        free(l_done);
        free(ssa);
        return true;
    }

    if (scratch_reg >= 0) free_indirect_scratch_reg(isel, scratch_reg, scratch_restore);
    free(ssa);
    return false;
}

static void c51_fmt_ref(char* out, size_t n, const char* sym, int off) {
    if (!out || n == 0 || !sym) return;
    if (off <= 0) snprintf(out, n, "%s", sym);
    else snprintf(out, n, "(%s + %d)", sym, off);
}

/* 解析值的一个字节为可直接用于 MOV/ADD 的操作数 (寄存器/直接内存/立即数) */
static void spilled_fallback_operand(ISelContext* isel, ValueName v, int byte_idx,
                                     char* out, size_t n) {
    if (!out || n == 0) return;
    out[0] = 0;
    int64_t imm = 0;
    if (try_get_value_const(isel, v, &imm)) {
        snprintf(out, n, "#%d", (int)((imm >> (byte_idx * 8)) & 0xFF));
        return;
    }
    int size = get_value_size(isel, v);
    int reg = isel_get_value_reg(isel, v);
    if (reg >= 0 && reg < 8) {
        int r = reg;
        if (size == 2 && byte_idx == 0) r = reg + 1;
        else if (size >= 3 && byte_idx >= 1) r = reg + byte_idx;
        if (r < 0 || r >= 8) r = reg;
        snprintf(out, n, "R%d", r);
        return;
    }
    if (reg == ACC_REG) {
        snprintf(out, n, "A");
        return;
    }
    const char* sym = lookup_value_addr_symbol(isel, v);
    if (sym) {
        int off = byte_idx;
        char ref[192];
        c51_fmt_ref(ref, sizeof(ref), sym, off);
        snprintf(out, n, "%s", ref);
        return;
    }
    snprintf(out, n, "#0");
}

/* 无空闲临时寄存器且目标溢出时: 用 A + 临时 IDATA 槽完成 16 位指针偏移计算,
 * 结果直接写入目标溢出槽。避免 alloc_temp_reg 返回 ACC_REG 时静默丢代码。 */
static bool emit_offset_spilled_fallback(ISelContext* isel, Instr* ins,
                                         ValueName base, ValueName idx,
                                         bool idx_is_imm, int64_t idx_imm,
                                         int scale, const char* dst_sym) {
    if (!isel || !dst_sym) return false;
    if (scale <= 0) scale = 1;
    /* 快速路径: base=ADDR(sym), 动态 idx, scale=1 且目标溢出槽非 XDATA:
     * 直接用 DPTR 取符号地址，加 idx 后写回溢出槽，避免 lscr 暂存。 */
    if (scale == 1 && get_symbol_section_kind(isel, dst_sym) != SEC_XDATA) {
        const char* bsym = addr_def_symbol(isel, base);
        if (bsym) {
            char ilo[192], ihi[192];
            resolve_value_byte_operand(isel, idx, 0, ilo, sizeof(ilo));
            resolve_value_byte_operand(isel, idx, 1, ihi, sizeof(ihi));
            if (ilo[0] && ihi[0] && strcmp(ilo, "A") != 0 && strcmp(ihi, "A") != 0) {
                char dptr_val[256];
                snprintf(dptr_val, sizeof(dptr_val), "#%s", bsym);
                isel_emit(isel, "MOV", "DPTR", dptr_val, NULL);
                isel_emit(isel, "MOV", "A", "DPL", NULL);
                isel_emit(isel, "ADD", "A", ilo, NULL);
                emit_store_symbol_byte(isel, dst_sym, 0, "A", ins);
                isel_emit(isel, "MOV", "A", "DPH", NULL);
                isel_emit(isel, "ADDC", "A", ihi, NULL);
                emit_store_symbol_byte(isel, dst_sym, 1, "A", NULL);
                return true;
            }
        }
    }
    c51_long_ensure_scratch(isel);
    char r12[64], r13[64], r14[64], r15[64];
    c51_long_scratch_ref(12, r12, sizeof(r12));
    c51_long_scratch_ref(13, r13, sizeof(r13));
    c51_long_scratch_ref(14, r14, sizeof(r14));
    c51_long_scratch_ref(15, r15, sizeof(r15));

    /* 1. base 低/高字节 -> scratch12/13 (兼容寄存器/常量/XDATA 溢出/符号地址) */
    int64_t bimm = 0;
    bool bconst = try_get_value_const(isel, base, &bimm);
    int base_reg = bconst ? -1 : isel_get_value_reg(isel, base);
    const char* bsym_direct = bconst ? NULL : addr_def_symbol(isel, base);
    if (bsym_direct) {
        char dptr[256];
        snprintf(dptr, sizeof(dptr), "#%s", bsym_direct);
        isel_emit(isel, "MOV", "DPTR", dptr, NULL);
        isel_emit(isel, "MOV", "A", "DPL", NULL);
        isel_emit(isel, "MOV", r12, "A", NULL);
        isel_emit(isel, "MOV", "A", "DPH", NULL);
        isel_emit(isel, "MOV", r13, "A", NULL);
    } else if (bconst) {
        char lo[16], hi[16];
        snprintf(lo, sizeof(lo), "#%d", (int)(bimm & 0xFF));
        snprintf(hi, sizeof(hi), "#%d", (int)((bimm >> 8) & 0xFF));
        isel_emit(isel, "MOV", "A", lo, NULL);
        isel_emit(isel, "MOV", r12, "A", NULL);
        isel_emit(isel, "MOV", "A", hi, NULL);
        isel_emit(isel, "MOV", r13, "A", NULL);
    } else if (base_reg >= 0 && base_reg < 8) {
        int bsize = get_value_size(isel, base);
        int rlo = (bsize == 2) ? base_reg + 1 : base_reg;
        int rhi = (bsize == 2) ? base_reg : (base_reg + 1 < 8 ? base_reg + 1 : base_reg);
        isel_emit(isel, "MOV", "A", isel_reg_name(rlo), NULL);
        isel_emit(isel, "MOV", r12, "A", NULL);
        isel_emit(isel, "MOV", "A", isel_reg_name(rhi), NULL);
        isel_emit(isel, "MOV", r13, "A", NULL);
    } else if (base_reg == SPILL_REG) {
        const char* bsym = NULL;
        if (isel->ctx && isel->ctx->value_to_spill) {
            char* k = int_to_key(base);
            bsym = (const char*)dict_get(isel->ctx->value_to_spill, k);
            free(k);
        }
        if (!bsym) bsym = lookup_value_addr_symbol(isel, base);
        if (!bsym) return false;
        emit_load_symbol_byte(isel, bsym, 0, "A", NULL);
        isel_emit(isel, "MOV", r12, "A", NULL);
        emit_load_symbol_byte(isel, bsym, 1, "A", NULL);
        isel_emit(isel, "MOV", r13, "A", NULL);
    } else {
        const char* bsym = lookup_value_addr_symbol(isel, base);
        if (!bsym) return false;
        char dptr[256];
        snprintf(dptr, sizeof(dptr), "#%s", bsym);
        isel_emit(isel, "MOV", "DPTR", dptr, NULL);
        isel_emit(isel, "MOV", "A", "DPL", NULL);
        isel_emit(isel, "MOV", r12, "A", NULL);
        isel_emit(isel, "MOV", "A", "DPH", NULL);
        isel_emit(isel, "MOV", r13, "A", NULL);
    }

    /* 2. 加上 idx * scale */
    int64_t cidx = 0;
    bool idx_const = idx_is_imm || try_get_value_const(isel, idx, &cidx);
    if (idx_is_imm) cidx = idx_imm;
    if (idx_const) {
        int total = (int)(cidx * scale);
        int lo = total & 0xFF, hi = (total >> 8) & 0xFF;
        if (lo != 0) {
            char slo[16];
            snprintf(slo, sizeof(slo), "#%d", lo);
            isel_emit(isel, "MOV", "A", r12, NULL);
            isel_emit(isel, "ADD", "A", slo, NULL);
            isel_emit(isel, "MOV", r12, "A", NULL);
        }
        if (hi != 0 || lo != 0) {
            char shi[16];
            snprintf(shi, sizeof(shi), "#%d", hi);
            isel_emit(isel, "MOV", "A", r13, NULL);
            if (lo != 0) isel_emit(isel, "ADDC", "A", shi, NULL);
            else isel_emit(isel, "ADD", "A", shi, NULL);
            isel_emit(isel, "MOV", r13, "A", NULL);
        }
    } else {
        c51_long_read_byte_a(isel, idx, 0, 2, NULL);
        isel_emit(isel, "MOV", r14, "A", NULL);
        c51_long_read_byte_a(isel, idx, 1, 2, NULL);
        isel_emit(isel, "MOV", r15, "A", NULL);
        int scale_k = 0;
        if (offset_scale_pow2(scale, &scale_k)) {
            for (int s = 0; s < scale_k; s++) {
                isel_emit(isel, "MOV", "A", r14, NULL);
                isel_emit(isel, "ADD", "A", r14, NULL);
                isel_emit(isel, "MOV", r14, "A", NULL);
                isel_emit(isel, "MOV", "A", r15, NULL);
                isel_emit(isel, "ADDC", "A", r15, NULL);
                isel_emit(isel, "MOV", r15, "A", NULL);
            }
            isel_emit(isel, "MOV", "A", r12, NULL);
            isel_emit(isel, "ADD", "A", r14, NULL);
            isel_emit(isel, "MOV", r12, "A", NULL);
            isel_emit(isel, "MOV", "A", r13, NULL);
            isel_emit(isel, "ADDC", "A", r15, NULL);
            isel_emit(isel, "MOV", r13, "A", NULL);
        } else {
            for (int k = 0; k < scale; k++) {
                isel_emit(isel, "MOV", "A", r12, NULL);
                isel_emit(isel, "ADD", "A", r14, NULL);
                isel_emit(isel, "MOV", r12, "A", NULL);
                isel_emit(isel, "MOV", "A", r13, NULL);
                isel_emit(isel, "ADDC", "A", r15, NULL);
                isel_emit(isel, "MOV", r13, "A", NULL);
            }
        }
    }

    /* 3. 写回 dst 溢出槽 (支持 XDATA) */
    isel_emit(isel, "MOV", "A", r12, NULL);
    emit_store_symbol_byte(isel, dst_sym, 0, "A", ins);
    isel_emit(isel, "MOV", "A", r13, NULL);
    emit_store_symbol_byte(isel, dst_sym, 1, "A", NULL);
    return true;
}

/* base 定义若是 ADDR(sym), 返回符号名 (用于直接由符号地址+下标计算, 避免
 * 把 ADDR 值溢出后再 MOVX 重载)。 */
static const char* addr_def_symbol(ISelContext* isel, ValueName v) {
    if (!isel || !isel->ctx || !isel->ctx->current_func || v <= 0) return NULL;
    Instr* def = find_def_instr_in_func(isel->ctx->current_func, v);
    if (!def || def->op != IROP_ADDR) return NULL;
    if (!def->labels || def->labels->len <= 0) return NULL;
    const char* lbl = (const char*)list_get(def->labels, 0);
    if (!lbl) return NULL;
    if (lbl[0] == '@') lbl++;
    return lbl;
}

/* 指针下标缩放: scale 为 2 的幂且 >=4 时用左移替代 scale 次 16 位加法 */
static bool offset_scale_pow2(int scale, int* out_k) {
    if (scale < 4 || (scale & (scale - 1)) != 0) return false;
    int k = 0, v = 1;
    while (v < scale) { v <<= 1; k++; }
    *out_k = k;
    return true;
}

static void emit_scale_idx_16(ISelContext* isel, const char* dst_lo, const char* dst_hi,
                              const char* idx_lo, const char* idx_hi, int k, Instr* ins) {
    emit_mov(isel, "A", idx_lo, ins);
    isel_emit(isel, "ADD", "A", idx_lo, NULL);
    emit_mov(isel, dst_lo, "A", NULL);
    emit_mov(isel, "A", idx_hi, NULL);
    isel_emit(isel, "ADDC", "A", idx_hi, NULL);
    emit_mov(isel, dst_hi, "A", NULL);
    for (int s = 1; s < k; s++) {
        emit_mov(isel, "A", dst_lo, NULL);
        isel_emit(isel, "ADD", "A", dst_lo, NULL);
        emit_mov(isel, dst_lo, "A", NULL);
        emit_mov(isel, "A", dst_hi, NULL);
        isel_emit(isel, "ADDC", "A", dst_hi, NULL);
        emit_mov(isel, dst_hi, "A", NULL);
    }
}

/* 指针值是否只被 LOAD/STORE 作为地址使用（此时 DATA/IDATA 目标只需低字节） */
static bool offset_result_only_mem_use(ISelContext* isel, ValueName dest) {
    if (!isel || !isel->ctx || !isel->ctx->current_func || dest <= 0) return false;
    Func* f = isel->ctx->current_func;
    bool used = false;
    for (Iter bit = list_iter(f->blocks); !iter_end(bit);) {
        Block* blk = iter_next(&bit);
        if (!blk || !blk->instrs) continue;
        for (Iter it = list_iter(blk->instrs); !iter_end(it);) {
            Instr* u = iter_next(&it);
            if (!u || !u->args) continue;
            for (int j = 0; j < u->args->len; j++) {
                ValueName* pv = list_get(u->args, j);
                if (!pv || *pv != dest) continue;
                if ((u->op == IROP_LOAD || u->op == IROP_STORE) && j == 0) {
                    used = true;
                } else {
                    return false;
                }
            }
        }
    }
    return used;
}

void emit_offset(ISelContext* isel, Instr* ins) {
    if (!ins->args || ins->args->len < 2) return;
    ValueName base = *(ValueName*)list_get(ins->args, 0);
    ValueName idx = *(ValueName*)list_get(ins->args, 1);

    /* Optimization: OFFSET(ADDR(sym)/direct-DATA-sym, const) where result only
       used as ptr in LOAD/STORE �?skip code generation entirely.
       emit_load/emit_store already handle OFFSET(ADDR(sym), const) via their
       look-through logic, so the pointer value never needs to be in a register. */
    if (isel && isel->ctx && isel->ctx->current_func) {
        int64_t idx_imm = 0;
        bool idx_is_imm_early = offset_imm_const(isel, ins, &idx_imm);
        if (idx_is_imm_early) {
            /* Resolve (sym, total_off) through nested OFFSET chains */
            const char *osym = NULL;
            int64_t total_off = 0;
            if (resolve_offset_chain(isel, ins->dest, &osym, &total_off, 0)) {
                SectionKind osec = get_symbol_section_kind(isel, osym);
                if (osec == SEC_DATA || osec == SEC_IDATA || osec == SEC_XDATA) {
                    /* Result value only used as LOAD/STORE pointer - no register needed */
                    if (!addr_value_needs_materialization(isel, ins->dest)) {
                        return;
                    }
                }
                /* CODE segment with constant offset <= 255: emit_load handles this via
                 * MOV DPTR,#sym; MOV A,#off; MOVC A,@A+DPTR directly, so no register
                 * materialization is needed. */
                if (osec == SEC_CODE) {
                    if (total_off >= 0 && total_off <= 255 && !addr_value_needs_materialization(isel, ins->dest)) {
                        return;
                    }
                }
            }
        }
    }

    /* 动态下标的 DATA/IDATA 数组指针: 若只用于 LOAD/STORE, 不物化指针值,
     * 由 emit_load/emit_store 直接用 base+idx 计算低 8 位地址。 */
    if (isel && isel->ctx && isel->ctx->current_func &&
        offset_result_only_mem_use(isel, ins->dest)) {
        const char* dsym = NULL;
        ValueName didx = 0;
        int dscale = 0;
        if (resolve_dyn_offset_sym(isel, ins->dest, &dsym, &didx, &dscale)) {
            c51_mark_value_no_reg(isel, ins->dest);
            return;
        }
    }

    if (isel && isel->ctx && isel->ctx->current_func &&
        offset_result_only_mem_use(isel, ins->dest)) {
        ValueName cbase = 0; int cspace = 0, coff = 0;
        if (resolve_const_offset_ptr_mem(isel, ins->dest, &cbase, &cspace, &coff)) {
            c51_mark_value_no_reg(isel, ins->dest);
            return;
        }
    }

    int ptr_size = get_value_size(isel, ins->dest);
    if (ptr_size < 2) ptr_size = 2;

    int dst_reg = alloc_reg_for_value(isel, ins->dest, ptr_size);
    bool temp_dst = false;
    bool temp_failed = false;
    if (dst_reg < 0) {
        dst_reg = alloc_temp_reg(isel, ins->dest, ptr_size);
        temp_dst = dst_reg >= 0;
    }
    if (dst_reg < 0) temp_failed = true;

    const char* dst_regs[3] = {
        isel_reg_name(dst_reg),
        isel_reg_name(dst_reg + 1),
        (ptr_size >= 3) ? isel_reg_name(dst_reg + 2) : NULL
    };
    const char* dst_lo = (ptr_size == 2) ? isel_reg_name(dst_reg + 1) : isel_reg_name(dst_reg);
    const char* dst_hi = isel_reg_name(dst_reg + (ptr_size == 2 ? 0 : 1));
    const char* dst_tag = (ptr_size >= 3) ? isel_reg_name(dst_reg + 2) : NULL;

    int scale = (int)(ins->imm.ival ? ins->imm.ival : 1);
    int64_t idx_imm = 0;
    bool idx_is_imm = offset_imm_const(isel, ins, &idx_imm);
    if (!idx_is_imm) idx_is_imm = try_get_value_const(isel, idx, &idx_imm);
    if (temp_failed) {
        if (ptr_size == 2) {
            const char* dsym = NULL;
            if (isel->ctx && isel->ctx->value_to_spill) {
                char* dk = int_to_key(ins->dest);
                dsym = (const char*)dict_get(isel->ctx->value_to_spill, dk);
                free(dk);
            }
            if (!dsym) dsym = lookup_value_addr_symbol(isel, ins->dest);
            if (dsym) {
                emit_offset_spilled_fallback(isel, ins, base, idx, idx_is_imm,
                                             idx_imm, scale, dsym);
            }
        }
        return;
    }
    char idx_lo_buf[192];
    char idx_hi_buf[192];
    idx_lo_buf[0] = 0;
    idx_hi_buf[0] = 0;
    if (!idx_is_imm) {
        resolve_value_byte_operand(isel, idx, 0, idx_lo_buf, sizeof(idx_lo_buf));
        resolve_value_byte_operand(isel, idx, 1, idx_hi_buf, sizeof(idx_hi_buf));
        /* 若 idx 所在寄存器与目标 dst 重叠, 先把 idx 两个字节保存到临时槽 */
        bool overlap_dst = (strcmp(idx_lo_buf, dst_lo) == 0) || (strcmp(idx_lo_buf, dst_hi) == 0) ||
                           (strcmp(idx_hi_buf, dst_lo) == 0) || (strcmp(idx_hi_buf, dst_hi) == 0);
        if (overlap_dst) {
            const char* tmp = isel_alloc_phi_temp_symbol(isel, 2);
            if (tmp) {
                char tlo[192], thi[192];
                c51_fmt_ref(tlo, sizeof(tlo), tmp, 0);
                c51_fmt_ref(thi, sizeof(thi), tmp, 1);
                emit_mov(isel, "A", idx_lo_buf, ins);
                isel_emit(isel, "MOV", tlo, "A", NULL);
                emit_mov(isel, "A", idx_hi_buf, NULL);
                isel_emit(isel, "MOV", thi, "A", NULL);
                snprintf(idx_lo_buf, sizeof(idx_lo_buf), "%s", tlo);
                snprintf(idx_hi_buf, sizeof(idx_hi_buf), "%s", thi);
                free((void*)tmp);
            }
        }
    }

    /* 优化: base 是 ADDR(sym) 且下标动态 -> 直接 MOV DPTR,#sym 并加下标,
     * 省去 ADDR 值物化/溢出重载 (数组下标热循环)。 */
    if (ptr_size == 2 && !idx_is_imm) {
        const char* bsym = addr_def_symbol(isel, base);
        if (bsym && idx_lo_buf[0] && idx_hi_buf[0]
            && strcmp(idx_lo_buf, "A") != 0 && strcmp(idx_hi_buf, "A") != 0) {
            SectionKind bsec = get_symbol_section_kind(isel, bsym);
            int low_k = 0;
            bool scale_pow2_any = scale > 0 && (scale & (scale - 1)) == 0;
            if (scale_pow2_any) {
                int v = 1; while (v < scale) { v <<= 1; low_k++; }
            }
            if ((bsec == SEC_DATA || bsec == SEC_IDATA || bsec == SEC_PDATA)
                && scale_pow2_any && offset_result_only_mem_use(isel, ins->dest)) {
                bool dest_spilled = temp_dst || isel_value_is_spilled(isel, ins->dest);
                const char* dsym = NULL;
                if (dest_spilled) {
                    dsym = lookup_value_addr_symbol(isel, ins->dest);
                    if (!dsym) goto offset_normal_path;
                }
                char dptr_val[256];
                snprintf(dptr_val, sizeof(dptr_val), "#%s", bsym);
                isel_emit(isel, "MOV", "DPTR", dptr_val, NULL);
                emit_mov(isel, "A", idx_lo_buf, ins);
                for (int s = 0; s < low_k; s++)
                    isel_emit(isel, "ADD", "A", "A", NULL);
                isel_emit(isel, "ADD", "A", "DPL", NULL);
                if (dest_spilled) emit_store_symbol_byte(isel, dsym, 0, "A", ins);
                else emit_mov(isel, dst_lo, "A", ins);
                if (temp_dst) free_temp_reg(isel, dst_reg, ptr_size);
                return;
            }
offset_normal_path: ;
            int scale_k = 0;
            if (offset_scale_pow2(scale, &scale_k)) {
                emit_scale_idx_16(isel, dst_lo, dst_hi, idx_lo_buf, idx_hi_buf, scale_k, ins);
                char dptr_val[256];
                snprintf(dptr_val, sizeof(dptr_val), "#%s", bsym);
                isel_emit(isel, "MOV", "DPTR", dptr_val, NULL);
                emit_mov(isel, "A", "DPL", NULL);
                isel_emit(isel, "ADD", "A", dst_lo, NULL);
                emit_mov(isel, dst_lo, "A", NULL);
                emit_mov(isel, "A", "DPH", NULL);
                isel_emit(isel, "ADDC", "A", dst_hi, NULL);
                emit_mov(isel, dst_hi, "A", NULL);
                store_spilled_mem_result(isel, ins, dst_reg, ptr_size);
                if (temp_dst) free_temp_reg(isel, dst_reg, ptr_size);
                return;
            }
            char dptr_val[256];
            snprintf(dptr_val, sizeof(dptr_val), "#%s", bsym);
            isel_emit(isel, "MOV", "DPTR", dptr_val, NULL);
            emit_mov(isel, "A", "DPL", ins);
            isel_emit(isel, "ADD", "A", idx_lo_buf, NULL);
            emit_mov(isel, dst_lo, "A", NULL);
            emit_mov(isel, "A", "DPH", NULL);
            isel_emit(isel, "ADDC", "A", idx_hi_buf, NULL);
            emit_mov(isel, dst_hi, "A", NULL);
            int reps = scale > 0 ? scale : 1;
            for (int k = 1; k < reps; k++) {
                emit_mov(isel, "A", dst_lo, NULL);
                isel_emit(isel, "ADD", "A", idx_lo_buf, NULL);
                emit_mov(isel, dst_lo, "A", NULL);
                emit_mov(isel, "A", dst_hi, NULL);
                isel_emit(isel, "ADDC", "A", idx_hi_buf, NULL);
                emit_mov(isel, dst_hi, "A", NULL);
            }
            store_spilled_mem_result(isel, ins, dst_reg, ptr_size);
            if (temp_dst) free_temp_reg(isel, dst_reg, ptr_size);
            return;
        }
    }
    int base_reg = isel_get_value_reg(isel, base);
    bool base_was_spill = (base_reg == SPILL_REG);
    if (base_was_spill) {
        base_reg = isel_reload_spill(isel, base, ptr_size, ins);
    }
    if (base_reg >= 0) {
        if (ptr_size == 2) {
            emit_mov(isel, dst_hi, isel_reg_name(base_reg), ins);
            emit_mov(isel, dst_lo, isel_reg_name(base_reg + 1), NULL);
        } else {
            emit_mov(isel, dst_lo, isel_reg_name(base_reg), ins);
            emit_mov(isel, dst_hi, isel_reg_name(base_reg + 1), NULL);
            emit_mov(isel, dst_tag, isel_reg_name(base_reg + 2), NULL);
        }
    } else if (base_was_spill) {
        /* 溢出指针值: 从溢出槽读取指针本身 (不能把槽符号当地址) */
        const char* sym = lookup_value_addr_symbol(isel, base);
        if (!sym) {
            if (temp_dst) free_temp_reg(isel, dst_reg, ptr_size);
            return;
        }
        if (ptr_size == 2) {
            emit_load_symbol_byte(isel, sym, 0, dst_lo, ins);
            emit_load_symbol_byte(isel, sym, 1, dst_hi, NULL);
        } else {
            emit_load_symbol_byte(isel, sym, 0, dst_lo, ins);
            emit_load_symbol_byte(isel, sym, 1, dst_hi, NULL);
            emit_load_symbol_byte(isel, sym, 2, dst_tag, NULL);
        }
    } else {
        const char* sym = lookup_value_addr_symbol(isel, base);
        if (!sym) {
            if (temp_dst) free_temp_reg(isel, dst_reg, ptr_size);
            return;
        }
        emit_materialize_pointer_symbol(isel, sym, ptr_size, dst_lo, dst_hi, dst_tag, ins);
    }

    if (idx_is_imm) {
        int total = (int)(idx_imm * scale);
        if (total != 0) {
            char imm_lo[32], imm_hi[32];
            snprintf(imm_lo, sizeof(imm_lo), "#%d", total & 0xFF);
            snprintf(imm_hi, sizeof(imm_hi), "#%d", (total >> 8) & 0xFF);
            if ((total & 0xFF) != 0) {
                /* low byte: MOV A, dst_lo; ADD A, #lo; MOV dst_lo, A */
                emit_mov(isel, "A", dst_lo, NULL);
                isel_emit(isel, "ADD", "A", imm_lo, NULL);
                emit_mov(isel, dst_lo, "A", NULL);
            }
            /* high byte: MOV A, dst_hi; ADDC A, #hi; MOV dst_hi, A
             * When low byte was 0 we skipped the ADD, so carry is clear �?
             * use ADD instead of ADDC to avoid spurious carry dependency. */
            int hi_byte = (total >> 8) & 0xFF;
            bool low_was_skipped = ((total & 0xFF) == 0);
            if (hi_byte != 0) {
                emit_mov(isel, "A", dst_hi, NULL);
                if (low_was_skipped) {
                    isel_emit(isel, "ADD", "A", imm_hi, NULL);
                } else {
                    isel_emit(isel, "ADDC", "A", imm_hi, NULL);
                }
                emit_mov(isel, dst_hi, "A", NULL);
            } else if (!low_was_skipped) {
                /* hi imm == 0 but low was non-zero: still need ADDC A, #0 to
                 * propagate carry into the high byte */
                emit_mov(isel, "A", dst_hi, NULL);
                isel_emit(isel, "ADDC", "A", "#0", NULL);
                emit_mov(isel, dst_hi, "A", NULL);
            }
        }
    } else {
        int scale_k = 0;
        bool scaled = false;
        if (offset_scale_pow2(scale, &scale_k) && idx_lo_buf[0] && idx_hi_buf[0]
            && strcmp(idx_lo_buf, "A") != 0 && strcmp(idx_hi_buf, "A") != 0) {
            char b_lo[192], b_hi[192];
            b_lo[0] = b_hi[0] = 0;
            bool base_ok = false;
            int64_t bimm = 0;
            if (try_get_value_const(isel, base, &bimm)) {
                snprintf(b_lo, sizeof(b_lo), "#%d", (int)(bimm & 0xFF));
                snprintf(b_hi, sizeof(b_hi), "#%d", (int)((bimm >> 8) & 0xFF));
                base_ok = true;
            } else {
                int br = isel_get_value_reg(isel, base);
                int bsize = get_value_size(isel, base);
                if (br >= 0 && br < 8 && br + 1 < 8 && bsize >= 2) {
                    const char* lo = (bsize == 2) ? isel_reg_name(br + 1) : isel_reg_name(br);
                    const char* hi = (bsize == 2) ? isel_reg_name(br) : isel_reg_name(br + 1);
                    snprintf(b_lo, sizeof(b_lo), "%s", lo);
                    snprintf(b_hi, sizeof(b_hi), "%s", hi);
                    base_ok = true;
                } else if (br == SPILL_REG) {
                    const char* bsym = lookup_value_addr_symbol(isel, base);
                    if (bsym && get_symbol_section_kind(isel, bsym) != SEC_XDATA) {
                        snprintf(b_lo, sizeof(b_lo), "%s", bsym);
                        snprintf(b_hi, sizeof(b_hi), "(%s + 1)", bsym);
                        base_ok = true;
                    }
                }
            }
            if (base_ok && strcmp(b_lo, "A") != 0 && strcmp(b_hi, "A") != 0
                && strcmp(b_lo, dst_lo) != 0 && strcmp(b_hi, dst_lo) != 0
                && strcmp(b_lo, dst_hi) != 0 && strcmp(b_hi, dst_hi) != 0) {
                emit_scale_idx_16(isel, dst_lo, dst_hi, idx_lo_buf, idx_hi_buf, scale_k, NULL);
                emit_mov(isel, "A", dst_lo, NULL);
                isel_emit(isel, "ADD", "A", b_lo, NULL);
                emit_mov(isel, dst_lo, "A", NULL);
                emit_mov(isel, "A", dst_hi, NULL);
                isel_emit(isel, "ADDC", "A", b_hi, NULL);
                emit_mov(isel, dst_hi, "A", NULL);
                scaled = true;
            }
        }
        if (!scaled) {
            /* 动态 index: 直接在 dst 上累加 scale 次 idx (无需额外 temp 寄存器) */
            int reps = scale > 0 ? scale : 1;
            for (int k = 0; k < reps; k++) {
                emit_mov(isel, "A", dst_lo, NULL);
                isel_emit(isel, "ADD", "A", idx_lo_buf, NULL);
                emit_mov(isel, dst_lo, "A", NULL);
                emit_mov(isel, "A", dst_hi, NULL);
                isel_emit(isel, "ADDC", "A", idx_hi_buf, NULL);
                emit_mov(isel, dst_hi, "A", NULL);
            }
        }
    }

    store_spilled_mem_result(isel, ins, dst_reg, ptr_size);
    if (temp_dst) free_temp_reg(isel, dst_reg, ptr_size);

}

static bool resolve_direct_mem_symbol(ISelContext* isel, Instr* ins, ValueName ptr,
                                      const char** out_sym, int* out_off) {
    if (!isel || !out_sym || !out_off) return false;
    *out_sym = NULL;
    *out_off = 0;
    if (ptr > 0 && isel->ctx && isel->ctx->current_func) {
        Func* f = isel->ctx->current_func;
        Instr* def = find_def_instr_in_func(f, ptr);
        if (def && def->op == IROP_ADDR) {
            const char* lbl = NULL;
            if (def->labels && def->labels->len > 0) {
                lbl = (const char*)list_get(def->labels, 0);
            }
            if (!lbl && isel->ctx->value_to_addr) {
                char* k = int_to_key(def->dest);
                lbl = (const char*)dict_get(isel->ctx->value_to_addr, k);
                free(k);
            }
            if (lbl) {
                if (lbl[0] == '@') lbl++;
                *out_sym = lbl;
                *out_off = 0;
                return true;
            }
        }
        if (def && def->op == IROP_OFFSET) {
            const char* sym = NULL;
            int64_t off = 0;
            if (resolve_offset_chain(isel, ptr, &sym, &off, 0)) {
                *out_sym = sym;
                *out_off = (int)off;
                return true;
            }
        }
    }
    if (ins && ins->labels && ins->labels->len > 0) {
        const char* lbl = (const char*)list_get(ins->labels, 0);
        if (lbl) {
            if (lbl[0] == '@') lbl++;
            *out_sym = lbl;
            *out_off = 0;
            return true;
        }
    }
    return false;
}


static int c51_instr_global_index(Func* f, Instr* target) {
    if (!f || !f->blocks || !target) return -1;
    int idx = 0;
    for (Iter bit = list_iter(f->blocks); !iter_end(bit);) {
        Block* b = iter_next(&bit);
        if (!b) continue;
        for (int pass = 0; pass < 2; pass++) {
            List* lst = (pass == 0) ? b->phis : b->instrs;
            if (!lst) continue;
            for (Iter it = list_iter(lst); !iter_end(it);) {
                Instr* ins = iter_next(&it);
                if (ins == target) return idx;
                idx++;
            }
        }
    }
    return -1;
}

static void c51_mark_value_no_reg(ISelContext* isel, ValueName dest) {
    if (!isel || !isel->ctx) return;
    if (isel->ctx->value_to_reg) {
        int* rp = malloc(sizeof(int));
        if (rp) { *rp = -4; char* k = int_to_key(dest); dict_put(isel->ctx->value_to_reg, k, rp); }
    }
    if (isel->ctx->linscan_iv_val) {
        for (int k = 0; k < isel->ctx->linscan_iv_count; k++) {
            if (isel->ctx->linscan_iv_val[k] == dest)
                isel->ctx->linscan_iv_reg[k] = -1;
        }
    }
    for (int r = 0; r < 8; r++) {
        if (isel->reg_val[r] == dest) { isel->reg_val[r] = -1; isel->reg_busy[r] = false; }
    }
}

static bool resolve_const_offset_ptr_mem(ISelContext* isel, ValueName ptr,
                                         ValueName* out_base, int* out_space, int* out_off) {
    if (!isel || !isel->ctx || !isel->ctx->current_func || ptr <= 0) return false;
    Func* f = isel->ctx->current_func;
    Instr* def = find_def_instr_in_func(f, ptr);
    if (!def || def->op != IROP_OFFSET || !def->args || def->args->len < 2) return false;
    int64_t off = 0;
    if (!offset_imm_const(isel, def, &off)) return false;
    if (off < 0 || off > 255) return false;
    ValueName base = *(ValueName*)list_get(def->args, 0);
    if (base <= 0) return false;
    Ctype* bt = get_value_type(isel, base);
    if (!bt || bt->type != CTYPE_PTR) return false;
    int bsz = c51_abi_type_size(bt);
    if (bsz <= 0 || bsz > 2) return false;
    int space = resolve_ptr_space(isel, base, bt);
    if (space != 1 && space != 2 && space != 3) return false;
    int base_reg = isel_get_value_reg(isel, base);
    if (base_reg == ACC_REG || (base_reg < 0 && base_reg != SPILL_REG)) return false;
    if (base_reg != SPILL_REG) {
        C51GenContext* gctx = isel->ctx;
        if (!gctx->linscan_iv_val || gctx->linscan_iv_count <= 0) return false;
        int biv = -1;
        for (int k = 0; k < gctx->linscan_iv_count; k++) {
            if (gctx->linscan_iv_val[k] == base) { biv = k; break; }
        }
        if (biv < 0) return false;
        bool saw = false;
        for (Iter bit = list_iter(f->blocks); !iter_end(bit);) {
            Block* ub = iter_next(&bit);
            if (!ub || !ub->instrs) continue;
            for (Iter uit = list_iter(ub->instrs); !iter_end(uit);) {
                Instr* u = iter_next(&uit);
                if (!u || !u->args || u->args->len < 1) continue;
                if ((u->op != IROP_LOAD && u->op != IROP_STORE)) continue;
                ValueName a0 = *(ValueName*)list_get(u->args, 0);
                if (a0 != ptr) continue;
                saw = true;
                int uidx = c51_instr_global_index(f, u);
                if (uidx < 0 || gctx->linscan_iv_end[biv] < uidx) return false;
            }
        }
        if (!saw) return false;
    }
    if (out_base) *out_base = base;
    if (out_space) *out_space = space;
    if (out_off) *out_off = (int)off;
    return true;
}

/* 识别 OFFSET(ADDR(sym), 动态 idx, scale=1), 其中 sym 位于 DATA/IDATA。
 * 这种指针只用于 LOAD/STORE 时可直接用低 8 位地址计算 (base+idx), 无需
 * 物化 16 位指针值, 省去 MOV DPTR/MOV reg/ADD 等多条指令。 */
static bool resolve_dyn_offset_sym(ISelContext* isel, ValueName ptr,
                                   const char** out_sym, ValueName* out_idx, int* out_scale) {
    if (!isel || !isel->ctx || !isel->ctx->current_func || ptr <= 0) return false;
    Func* f = isel->ctx->current_func;
    Instr* def = find_def_instr_in_func(f, ptr);
    if (!def || def->op != IROP_OFFSET || !def->args || def->args->len < 2) return false;
    int64_t idx_imm = 0;
    if (offset_imm_const(isel, def, &idx_imm)) return false;
    ValueName base = *(ValueName*)list_get(def->args, 0);
    ValueName idx = *(ValueName*)list_get(def->args, 1);
    if (idx <= 0) return false;
    int idx_reg = isel_get_value_reg(isel, idx);
    if (idx_reg == ACC_REG) return false;
    int64_t idx_const = 0;
    if (try_get_value_const(isel, idx, &idx_const)) return false;
    if (idx_reg != SPILL_REG) {
        if (idx_reg < 0) return false;
        C51GenContext* gctx = isel->ctx;
        if (!gctx->linscan_iv_val || gctx->linscan_iv_count <= 0) return false;
        int idx_iv = -1;
        for (int k = 0; k < gctx->linscan_iv_count; k++) {
            if (gctx->linscan_iv_val[k] == idx) { idx_iv = k; break; }
        }
        if (idx_iv < 0) return false;
        bool saw_user = false;
        for (Iter bit = list_iter(f->blocks); !iter_end(bit);) {
            Block* ub = iter_next(&bit);
            if (!ub || !ub->instrs) continue;
            for (Iter uit = list_iter(ub->instrs); !iter_end(uit);) {
                Instr* u = iter_next(&uit);
                if (!u || !u->args || u->args->len < 1) continue;
                if ((u->op != IROP_LOAD && u->op != IROP_STORE)) continue;
                ValueName a0 = *(ValueName*)list_get(u->args, 0);
                if (a0 != ptr) continue;
                saw_user = true;
                int uidx = c51_instr_global_index(f, u);
                if (uidx < 0 || gctx->linscan_iv_end[idx_iv] < uidx) return false;
            }
        }
        if (!saw_user) return false;
    }
    const char* sym = NULL;
    int off = 0;
    Instr* addr = NULL;
    if (!c51_addr_value_to_sym(isel->ctx, f, base, &sym, &off, &addr, 0)) return false;
    if (!sym || off != 0) return false;
    SectionKind sec = get_symbol_section_kind(isel, sym);
    if (sec != SEC_DATA && sec != SEC_IDATA) return false;
    int scale = (int)(def->imm.ival ? def->imm.ival : 1);
    if (scale != 1) return false;
    if (out_sym) *out_sym = sym;
    if (out_idx) *out_idx = idx;
    if (out_scale) *out_scale = scale;
    return true;
}

void emit_store(ISelContext* isel, Instr* ins) {
    SfrRmwInfo* rmw = sfr_rmw_store_get(isel, ins);
    if (rmw) {
        char imm[16];
        snprintf(imm, sizeof(imm), "#%d", rmw->imm & 0xFF);
        isel_emit(isel, rmw->op, rmw->sym, imm, instr_to_ssa_str(ins));
        return;
    }
    ValueName ptr = -1, val = -1;
    if (ins->args && ins->args->len > 0) {
        ptr = *(ValueName*)list_get(ins->args, 0);
    }
    if (ins->args && ins->args->len > 1) {
        val = *(ValueName*)list_get(ins->args, 1);
    }

    {
        int req_size = ins->mem_type ? c51_abi_type_size(ins->mem_type) : get_value_size(isel, val);
        if (req_size == 4) {
            if (ins->labels && ins->labels->len > 0 && (!ins->args || ins->args->len == 0)) {
                const char* lbl = (const char*)list_get(ins->labels, 0);
                if (lbl) {
                    const char* sym = (lbl[0] == '@') ? lbl + 1 : lbl;
                    int64_t ival = ins->imm.ival;
                    for (int i = 0; i < 4; i++)
                        emit_store_symbol_imm_byte(isel, sym, i, (int)((ival >> (8 * i)) & 0xFF),
                                                   (i == 0) ? ins : NULL);
                    return;
                }
            }
            const char* sym = NULL;
            int off = 0;
            if (resolve_direct_mem_symbol(isel, ins, ptr, &sym, &off) && sym) {
                SectionKind sec = get_symbol_section_kind(isel, sym);
                if (sec == SEC_DATA || sec == SEC_IDATA || sec == SEC_XDATA) {
                    int64_t ival = 0;
                    if (val > 0 && try_get_value_const(isel, val, &ival)) {
                        for (int i = 0; i < 4; i++)
                            emit_store_symbol_imm_byte(isel, sym, off + i,
                                                       (int)((ival >> (8 * i)) & 0xFF),
                                                       (i == 0) ? ins : NULL);
                    } else if (val > 0) {
                        c51_long_store_value_to_symbol(isel, val, sym, off, 4, ins);
                    }
                    return;
                }
            }
        }
    }

    const char* var_name = NULL;
    if (isel->ctx && isel->ctx->value_to_addr) {
        char* key = int_to_key(ptr);
        var_name = (const char*)dict_get(isel->ctx->value_to_addr, key);
        free(key);
    }

    const char* label = NULL;
    if (!var_name && ins->labels && ins->labels->len > 0) {
        label = list_get(ins->labels, 0);
        if (label && label[0] == '@') {
            var_name = label + 1;
        } else {
            var_name = label;
        }
    }

    if ((!ins->labels || ins->labels->len == 0) && ptr > 0) {
        bool allow_pointer_store = true;
        if (isel->ctx && isel->ctx->current_func) {
            Instr *def = find_def_instr_in_func(isel->ctx->current_func, ptr);
            if (def && def->op == IROP_ADDR) {
                allow_pointer_store = false;
            }
            /* Optimization: STORE through nested OFFSET(ADDR/LOAD(ADDR)) chain -> direct sym+off store */
            if (allow_pointer_store && def && def->op == IROP_OFFSET
                    && def->args && def->args->len >= 2) {
                /* Resolve (sym, off) through nested OFFSET/LOAD chains */
                const char *sym = NULL;
                int64_t chain_off = 0;
                if (resolve_offset_chain(isel, ptr, &sym, &chain_off, 0)) {
                    int64_t onidx = 0;
                    if (offset_imm_const(isel, def, &onidx)) {
                        SectionKind sym_sec = get_symbol_section_kind(isel, sym);
                        if (sym_sec == SEC_DATA || sym_sec == SEC_IDATA || sym_sec == SEC_XDATA) {
                            int store_size = ins->mem_type ? c51_abi_type_size(ins->mem_type) : 1;
                            if (store_size < 1) store_size = 1;
                            if (store_size > 2) store_size = 2;
                            const char* vlo = isel_get_extended_lo_reg(isel, val, store_size);
                            const char* vhi = (store_size == 2) ? isel_get_extended_hi_reg(isel, val, store_size) : NULL;
                            emit_store_symbol_byte(isel, sym, (int)chain_off, vlo, ins);
                            if (store_size == 2 && vhi) {
                                emit_store_symbol_byte(isel, sym, (int)chain_off + 1, vhi, NULL);
                            }
                            return;
                        }
                    }
                }
            }
        }
        if (allow_pointer_store && emit_store_to_pointer_value(isel, ins, ptr, val)) {
            return;
        }
    }

    if (!var_name) return;

    if (label && label[0] == '@' && (!ins->args || ins->args->len == 0)) {
        if (is_sbit_type(ins->mem_type)) {
            if (ins->imm.ival) {
                isel_emit(isel, "SETB", var_name, NULL, instr_to_ssa_str(ins));
            } else {
                isel_emit(isel, "CLR", var_name, NULL, instr_to_ssa_str(ins));
            }
        } else {
            int store_size = (ins->mem_type && ins->mem_type->size > 1) ? ins->mem_type->size : 1;
            emit_store_symbol_imm_byte(isel, var_name, 0, (int)(ins->imm.ival & 0xFF), ins);
            if (store_size >= 2) {
                emit_store_symbol_imm_byte(isel, var_name, 1, (int)((ins->imm.ival >> 8) & 0xFF), NULL);
            }
        }
        return;
    }

    int space = get_mem_space(ins->mem_type);
    int val_size = ins->mem_type ? c51_abi_type_size(ins->mem_type) : get_value_size(isel, val);
    if (val_size < 1) val_size = 1;
    if (val_size > 2) val_size = 2;
    if (var_name && isel->ctx && isel->ctx->obj) {
        SectionKind sym_sec = get_symbol_section_kind(isel, var_name);
        if (sym_sec == SEC_XDATA) space = 4;
        else if (sym_sec == SEC_IDATA) space = 2;
        else if (sym_sec == SEC_CODE) space = 6;
        else space = 1;
    }

    if (is_sbit_type(ins->mem_type)) {
        /* Fast path: precompute_sbit_cpl already confirmed this is sbit = !sbit
         * and recorded the bit name.  Emit a single CPL instruction. */
        const char* cpl_bit = sbit_cpl_store_get(isel, ins);
        if (cpl_bit) {
            if (strncmp(cpl_bit, "C:", 2) == 0 || strncmp(cpl_bit, "I:", 2) == 0) {
                bool inv = (cpl_bit[0] == 'I');
                const char* src_bit = cpl_bit + 2;
                isel_emit(isel, "MOV", "C", src_bit, instr_to_ssa_str(ins));
                if (inv) isel_emit(isel, "CPL", "C", NULL, NULL);
                isel_emit(isel, "MOV", var_name, "C", NULL);
                return;
            }
            isel_emit(isel, "CPL", cpl_bit, NULL, instr_to_ssa_str(ins));
            return;
        }
        /* Slow-path fallback: walk SSA def chain looking for LNOT(LOAD sbit same_ptr).
         * This handles cases the precompute pass didn't cover (e.g. multi-use values). */
        if (isel->ctx && isel->ctx->current_func && val > 0 && var_name) {
            Func* cur_func = isel->ctx->current_func;
            ValueName chain = val;
            bool found_not = false;
            for (int depth = 0; depth < 8; depth++) {
                Instr* def = find_def_instr_in_func(cur_func, chain);
                if (!def) break;
                if (def->op == IROP_LNOT) {
                    found_not = !found_not;
                    chain = get_src1_value(def);
                } else if (def->op == IROP_TRUNC || def->op == IROP_ZEXT || def->op == IROP_SEXT) {
                    chain = get_src1_value(def);
                } else if (def->op == IROP_NE || def->op == IROP_EQ) {
                    ValueName other = -1;
                    if (ne_is_compare_zero_def(cur_func, def, &other)) {
                        if (def->op == IROP_EQ) found_not = !found_not;
                        chain = other;
                    } else break;
                } else {
                    break;
                }
            }
            if (found_not) {
                Instr* src_def = find_def_instr_in_func(cur_func, chain);
                if (src_def && src_def->op == IROP_LOAD && is_sbit_type(src_def->mem_type)) {
                    const char* src_bit = NULL;
                    if (src_def->args && src_def->args->len > 0) {
                        ValueName src_ptr = *(ValueName*)list_get(src_def->args, 0);
                        if (src_ptr == ptr) {
                            src_bit = var_name;
                        } else {
                            const char* src_name = get_sbit_var_name(isel, src_def);
                            if (src_name && src_name[0] == '@') src_name++;
                            if (!src_name && src_def->labels && src_def->labels->len > 0) {
                                const char* lbl = list_get(src_def->labels, 0);
                                src_name = (lbl && lbl[0] == '@') ? lbl + 1 : lbl;
                            }
                            const char* cmp_var = var_name;
                            if (cmp_var && cmp_var[0] == '@') cmp_var++;
                            if (src_name && cmp_var && strcmp(src_name, cmp_var) == 0)
                                src_bit = var_name;
                        }
                    }
                    if (src_bit) {
                        if (src_bit[0] == '@') src_bit++;
                        isel_emit(isel, "CPL", src_bit, NULL, instr_to_ssa_str(ins));
                        return;
                    }
                }
            }
        }
        const char* val_reg = isel_get_lo_reg(isel, val);
        if (strcmp(val_reg, "A") != 0) {
            isel_emit(isel, "MOV", "A", val_reg, NULL);
        }
        isel_emit(isel, "MOV", "C", "ACC.0", NULL);
        isel_emit(isel, "MOV", var_name, "C", instr_to_ssa_str(ins));
        return;
    }

    const char* val_lo = isel_get_extended_lo_reg(isel, val, val_size);
    emit_store_symbol_byte(isel, var_name, 0, val_lo, ins);
    if (val_size == 2) {
        const char* val_hi = isel_get_extended_hi_reg(isel, val, val_size);
        emit_store_symbol_byte(isel, var_name, 1, val_hi, NULL);
    }
}

void emit_addr(ISelContext* isel, Instr* ins) {
    const char* var_name = NULL;
    if (ins->labels && ins->labels->len > 0) {
        var_name = list_get(ins->labels, 0);
    }

    if (!var_name) return;

    if (isel->ctx && isel->ctx->value_to_addr) {
        char* key = int_to_key(ins->dest);
        dict_put(isel->ctx->value_to_addr, key, strdup(var_name));
    }

    if (ins->mem_type) {
        CtypeAttr attr = get_attr(ins->mem_type->attr);
        if (attr.ctype_register) {
            return;
        }
    }

    /* Ensure the symbol exists in the object file.
     * Local array/struct variables (e.g. unsigned char rowMask[4] = {...})
     * generate IROP_ADDR with var_name as label, but no DATA section symbol
     * is created for them during global variable processing (they are not
     * in unit->globals).  If the symbol is missing, create it now. */
    if (isel->ctx && isel->ctx->obj && var_name) {
        bool sym_found = false;
        for (Iter _sit = list_iter(isel->ctx->obj->symbols); !iter_end(_sit);) {
            Symbol *_s = iter_next(&_sit);
            if (_s && _s->name && strcmp(_s->name, var_name) == 0) {
                sym_found = true;
                break;
            }
        }
        if (!sym_found && ins->mem_type && ins->mem_type->size > 0) {
            /* Determine section kind from mem_type attributes */
            SectionKind use_kind = SEC_DATA;
            const char* sec_prefix = "?DT?";
            CtypeAttr mattr = get_attr(ins->mem_type->attr);
            if (mattr.ctype_data == CTYPE_DATA_IDATA) {
                use_kind = SEC_IDATA; sec_prefix = "?ID?";
            } else if (mattr.ctype_data == CTYPE_DATA_XDATA) {
                use_kind = SEC_XDATA; sec_prefix = "?XD?";
            }
            /* extern 声明的引用: 不分配存储, 生成 extern 符号, 由其它编译单元定义 */
            if (mattr.ctype_extern) {
                obj_add_symbol(isel->ctx->obj, var_name, SYM_DATA, -1, 0,
                               ins->mem_type->size, SYM_FLAG_GLOBAL | SYM_FLAG_EXTERN);
            } else {
                if (use_kind == SEC_DATA || use_kind == SEC_IDATA) {
                    bool libc_fn = isel->ctx->current_func &&
                                   isel->ctx->current_func->from_builtin_libc;
                    if (libc_fn ||
                        c51_iram_used(isel->ctx) + ins->mem_type->size > 80) {
                        use_kind = SEC_XDATA;
                        sec_prefix = "?XD?";
                    }
                }
                int sec_idx = obj_find_or_add_section(isel->ctx->obj, sec_prefix, use_kind, 1);
                Section* sec = obj_get_section(isel->ctx->obj, sec_idx);
                if (sec) {
                    int offset = sec->size;
                    section_append_zeros(sec, ins->mem_type->size);
                    obj_add_symbol(isel->ctx->obj, var_name, SYM_DATA, sec_idx,
                                   offset, ins->mem_type->size, SYM_FLAG_LOCAL);
                }
            }
        }
    }

    if (!addr_value_needs_materialization(isel, ins->dest)) {
        /* Skip materialization for symbols whose address is only used as a
           base in OFFSET(addr, const) chains �?downstream emit_load/emit_store
           already fold those patterns directly.
           For CODE symbols this holds too, since emit_offset now skips
           CODE-segment OFFSET materialization and emit_load handles it. */
        return;
    }

    int ptr_size = ins->type ? c51_abi_type_size(ins->type) : get_value_size(isel, ins->dest);
    if (ptr_size < 2) ptr_size = 2;

    /* 目标指针已溢出且无空闲临时寄存器: 直接把指针值写入溢出槽,
     * 避免 alloc_temp_reg 失败回落到 R0/R1 覆盖活跃值 (82 printf 根因)。 */
    if (isel_value_is_spilled(isel, ins->dest)) {
        const char* dsym = lookup_value_addr_symbol(isel, ins->dest);
        if (dsym) {
            SectionKind dsec = get_symbol_section_kind(isel, dsym);
            if (dsec == SEC_IDATA || dsec == SEC_DATA || dsec == SEC_XDATA) {
                char dptr_val[256];
                snprintf(dptr_val, sizeof(dptr_val), "#%s", var_name);
                isel_emit(isel, "MOV", "DPTR", dptr_val, NULL);
                if (dsec == SEC_IDATA || dsec == SEC_DATA) {
                    char ref0[192], ref1[192], ref2[192];
                    c51_fmt_ref(ref0, sizeof(ref0), dsym, 0);
                    c51_fmt_ref(ref1, sizeof(ref1), dsym, 1);
                    c51_fmt_ref(ref2, sizeof(ref2), dsym, 2);
                    isel_emit(isel, "MOV", ref0, "DPL", NULL);
                    isel_emit(isel, "MOV", ref1, "DPH", NULL);
                    if (ptr_size >= 3) {
                        SectionKind tsec = get_symbol_section_kind(isel, var_name);
                        const char* tag_imm = "#0";
                        if (tsec == SEC_XDATA) tag_imm = "#1";
                        else if (tsec == SEC_CODE) tag_imm = "#255";
                        isel_emit(isel, "MOV", ref2, tag_imm, NULL);
                    }
                    return;
                }
                /* XDATA 溢出槽: 先把 DPL/DPH/tag 存入固定 scratch, 再经
                 * emit_store_symbol_byte 写入 (写入会重载 DPTR)。 */
                c51_long_ensure_scratch(isel);
                char s0[64], s1[64], s2[64];
                c51_long_scratch_ref(12, s0, sizeof(s0));
                c51_long_scratch_ref(13, s1, sizeof(s1));
                c51_long_scratch_ref(14, s2, sizeof(s2));
                isel_emit(isel, "MOV", "A", "DPL", NULL);
                isel_emit(isel, "MOV", s0, "A", NULL);
                isel_emit(isel, "MOV", "A", "DPH", NULL);
                isel_emit(isel, "MOV", s1, "A", NULL);
                if (ptr_size >= 3) {
                    SectionKind tsec = get_symbol_section_kind(isel, var_name);
                    int tag = 0;
                    if (tsec == SEC_XDATA) tag = 1;
                    else if (tsec == SEC_CODE) tag = 255;
                    emit_store_symbol_imm_byte(isel, dsym, 2, tag, NULL);
                }
                isel_emit(isel, "MOV", "A", s0, NULL);
                emit_store_symbol_byte(isel, dsym, 0, "A", ins);
                isel_emit(isel, "MOV", "A", s1, NULL);
                emit_store_symbol_byte(isel, dsym, 1, "A", NULL);
                return;
            }
        }
    }

    int reg = safe_alloc_reg_for_value(isel, ins->dest, ptr_size);
    int phys_reg = reg;
    bool temp_result = false;
    if (phys_reg < 0 || phys_reg + ptr_size - 1 > 7) {
        phys_reg = alloc_temp_reg(isel, ins ? ins->dest : -1, ptr_size);
        temp_result = phys_reg >= 0;
    }
    if (phys_reg < 0) phys_reg = 0;

    const char* dst_lo = (ptr_size == 2) ? isel_reg_name(phys_reg + 1) : isel_reg_name(phys_reg);
    const char* dst_hi = (ptr_size >= 2) ? isel_reg_name(phys_reg + (ptr_size == 2 ? 0 : 1)) : NULL;
    const char* dst_tag = (ptr_size >= 3) ? isel_reg_name(phys_reg + 2) : NULL;
    emit_materialize_pointer_symbol(isel, var_name, ptr_size, dst_lo, dst_hi, dst_tag, ins);
    store_spilled_mem_result(isel, ins, phys_reg, ptr_size);
    if (temp_result) {
        free_temp_reg(isel, phys_reg, ptr_size);
    }
}

void emit_load(ISelContext* isel, Instr* ins) {
    ValueName ptr = -1;
    if (ins->args && ins->args->len > 0) {
        ptr = *(ValueName*)list_get(ins->args, 0);
    }

    {
        int req_size = ins->type ? c51_abi_type_size(ins->type)
                                 : (ins->mem_type ? c51_abi_type_size(ins->mem_type) : 1);
        if (req_size == 4) {
            const char* sym = NULL;
            int off = 0;
            if (resolve_direct_mem_symbol(isel, ins, ptr, &sym, &off) && sym) {
                SectionKind sec = get_symbol_section_kind(isel, sym);
                if (sec == SEC_DATA || sec == SEC_IDATA || sec == SEC_XDATA) {
                    c51_long_load_symbol_to_dest(isel, ins, NULL, sym, off, 4);
                    return;
                }
            }
        }
    }

    if ((!ins->labels || ins->labels->len == 0) && ptr > 0) {
        bool allow_pointer_deref = true;
        if (isel->ctx && isel->ctx->current_func) {
            Instr* def = find_def_instr_in_func(isel->ctx->current_func, ptr);
            if (def && def->op == IROP_ADDR) {
                allow_pointer_deref = false;
                /* Optimization: load(addr(sym)) where result only used as base in
                   offset(result, const, scale) and all those offsets are only used
                   by load/store �?skip emitting this load entirely.
                   emit_load/emit_store already look through LOAD(ADDR(sym)) chains. */
                if (ins->dest > 0) {
                    const char *sym_early = NULL;
                    if (isel->ctx->value_to_addr) {
                        char *bk = int_to_key(def->dest);
                        sym_early = (const char*)dict_get(isel->ctx->value_to_addr, bk);
                        free(bk);
                    }
                    if (sym_early) {
                        SectionKind sec_early = get_symbol_section_kind(isel, sym_early);
                        if (sec_early == SEC_DATA || sec_early == SEC_IDATA || sec_early == SEC_XDATA) {
                            /* Check all uses of ins->dest are OFFSET with const idx,
                               and all those OFFSET results only used by LOAD/STORE */
                            bool all_uses_foldable = true;
                            bool has_any_use = false;
                            Func *f = isel->ctx->current_func;
                            for (Iter bbit = list_iter(f->blocks); !iter_end(bbit) && all_uses_foldable;) {
                                Block *blk = iter_next(&bbit);
                                if (!blk || !blk->instrs) continue;
                                for (Iter iit2 = list_iter(blk->instrs); !iter_end(iit2) && all_uses_foldable;) {
                                    Instr *user = iter_next(&iit2);
                                    if (!user || !user->args) continue;
                                    for (int ai = 0; ai < user->args->len; ai++) {
                                        ValueName *av = list_get(user->args, ai);
                                        if (!av || *av != ins->dest) continue;
                                        has_any_use = true;
                                        /* Must be OFFSET(dest, const, scale) */
                                        if (user->op != IROP_OFFSET || ai != 0) {
                                            all_uses_foldable = false; break;
                                        }
                                        /* idx (arg 1) must be const */
                                        if (user->args->len < 2) { all_uses_foldable = false; break; }
                                        int64_t dummy = 0;
                                        if (!offset_imm_const(isel, user, &dummy)) {
                                            all_uses_foldable = false; break;
                                        }
                                        /* OFFSET result only used by LOAD/STORE */
                                        if (!addr_value_needs_materialization(isel, user->dest)) {
                                            /* already confirmed: only used as ptr in load/store */
                                        } else {
                                            all_uses_foldable = false; break;
                                        }
                                    }
                                    if (!all_uses_foldable) break;
                                }
                            }
                            if (all_uses_foldable && has_any_use) {
                                return; /* skip: downstream load/store will fold via LOAD(ADDR(sym)) look-through */
                            }
                        }
                    }
                }
            }
            /* Optimization: LOAD through nested OFFSET(ADDR/LOAD(ADDR)) chain -> direct sym+off load */
            if (allow_pointer_deref && def && def->op == IROP_OFFSET
                    && def->args && def->args->len >= 2) {
                const char *osym = NULL;
                int64_t ochain_off = 0;
                if (resolve_offset_chain(isel, ptr, &osym, &ochain_off, 0)) {
                    int ooff = (int)ochain_off;
                        SectionKind osec = get_symbol_section_kind(isel, osym);
                        if (osec == SEC_DATA || osec == SEC_IDATA || osec == SEC_XDATA) {
                            int size = ins->type ? c51_abi_type_size(ins->type) : 1;
                            if (size < 1) size = 1;
                            if (size > 2) size = 2;
                            int reg = safe_alloc_reg_for_value(isel, ins->dest, size);
    /* 若分到的寄存器仍被别的活值占用 (兜底抢寄存器), 改用临时寄存器:
     * 直接写会覆盖活值 (101_fold_offset: 两次 g_i[2] 载入同寄存器) */
    if (reg >= 0) {
        for (int j = 0; j < size; j++) {
            int rr = reg + j;
            if (rr < 8 && isel->reg_val[rr] >= 0 && isel->reg_val[rr] != ins->dest) {
                reg = -1;
                break;
            }
        }
    }
                            bool temp_r = false;
                            if (reg < 0 || reg + size - 1 > 7) {
                                reg = alloc_temp_reg(isel, ins->dest, size);
                                temp_r = reg >= 0;
                            }
                            if (reg < 0) reg = 0;
                            const char* dst_lo_r = isel_reg_name(reg + (size == 2 ? 1 : 0));
                            const char* dst_hi_r = (size == 2) ? isel_reg_name(reg) : NULL;
                            emit_load_symbol_byte(isel, osym, ooff, dst_lo_r, ins);
                            if (size == 2) {
                                emit_load_symbol_byte(isel, osym, ooff + 1, dst_hi_r ? dst_hi_r : "A", NULL);
                            }
                            store_spilled_mem_result(isel, ins, reg, size);
                            if (temp_r) free_temp_reg(isel, reg, size);
                            return;
                        }
                        /* CODE segment: use MOV DPTR, #sym; MOV A, #off; MOVC A, @A+DPTR
                         * This avoids materializing the pointer into Rx:Ry and then
                         * MOV DPL/DPH back from those registers. */
                        if (osec == SEC_CODE && ooff >= 0 && ooff <= 255) {
                            int size = ins->type ? c51_abi_type_size(ins->type) : 1;
                            if (size < 1) size = 1;
                            /* Only single-byte CODE loads are handled here (MOVC reads 1 byte) */
                            if (size == 1) {
                                char dptr_val[256];
                                snprintf(dptr_val, sizeof(dptr_val), "#%s", osym);
                                isel_emit(isel, "MOV", "DPTR", dptr_val, NULL);
                                char* ssa_str = instr_to_ssa_str(ins);
                                if (ooff == 0) {
                                    isel_emit(isel, "CLR", "A", NULL, ssa_str);
                                } else {
                                    char offstr[16];
                                    snprintf(offstr, sizeof(offstr), "#%d", ooff);
                                    isel_emit(isel, "MOV", "A", offstr, ssa_str);
                                }
                                free(ssa_str);
                                isel_emit(isel, "MOVC", "A", "@A+DPTR", NULL);
                                int reg = safe_alloc_reg_for_value(isel, ins->dest, 1);
                                const char* dst_r = (reg >= 0) ? isel_reg_name(reg) : "A";
                                if (dst_r && strcmp(dst_r, "A") != 0) {
                                    isel_emit(isel, "MOV", dst_r, "A", NULL);
                                }
                                store_spilled_mem_result(isel, ins, reg >= 0 ? reg : 0, 1);
                                return;
                            }
                        }
                    }
                }
        }
        if (allow_pointer_deref && emit_load_from_pointer_value(isel, ins, ptr)) return;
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

    if (!var_name && ptr > 0 && isel->ctx && isel->ctx->current_func) {
        Func *f = isel->ctx->current_func;
        Instr *def = find_def_instr_in_func(f, ptr);
        if (def && def->op == IROP_OFFSET && def->args && def->args->len >= 2) {
            ValueName base = *(ValueName*)list_get(def->args, 0);
            /* Resolve base: ADDR(sym) or LOAD(ADDR(sym)) or direct lookup */
            const char *sym = NULL;
            Instr *bdef = find_def_instr_in_func(f, base);
            if (bdef && bdef->op == IROP_ADDR) {
                if (isel->ctx->value_to_addr) {
                    char *bk = int_to_key(bdef->dest);
                    sym = (const char*)dict_get(isel->ctx->value_to_addr, bk);
                    free(bk);
                }
            } else if (bdef && bdef->op == IROP_LOAD
                       && bdef->args && bdef->args->len >= 1) {
                ValueName inner = *(ValueName*)list_get(bdef->args, 0);
                Instr *idef2 = find_def_instr_in_func(f, inner);
                if (idef2 && idef2->op == IROP_ADDR && isel->ctx->value_to_addr) {
                    char *bk = int_to_key(idef2->dest);
                    sym = (const char*)dict_get(isel->ctx->value_to_addr, bk);
                    free(bk);
                }
            } else {
                if (isel->ctx->value_to_addr) {
                    char *bk = int_to_key(base);
                    sym = (const char*)dict_get(isel->ctx->value_to_addr, bk);
                    free(bk);
                }
            }
            if (sym) {
                int64_t idx_imm = 0;
                if (offset_imm_const(isel, def, &idx_imm)) {
                    int scale_f = (int)(def->imm.ival ? def->imm.ival : 1);
                    int off = (int)(idx_imm * scale_f);
                    int size = ins->type ? c51_abi_type_size(ins->type) : 1;
                    if (size < 1) size = 1;
                    if (size > 2) size = 2;
                    SectionKind sym_sec = get_symbol_section_kind(isel, sym);
                    /* DATA / IDATA / XDATA: load sym+off directly */
                    if (sym_sec == SEC_DATA || sym_sec == SEC_IDATA || sym_sec == SEC_XDATA) {
                        int reg = safe_alloc_reg_for_value(isel, ins->dest, size);
                        /* 若分到的寄存器仍被别的活值占用 (兜底抢寄存器), 改用临时寄存器:
                         * 直接写会覆盖活值 (101_fold_offset: 两次 g_i[2] 载入同寄存器) */
                        if (reg >= 0) {
                            for (int j = 0; j < size; j++) {
                                int rr = reg + j;
                                if (rr < 8 && isel->reg_val[rr] >= 0 && isel->reg_val[rr] != ins->dest) {
                                    reg = -1;
                                    break;
                                }
                            }
                        }
                        bool temp_result = false;
                        if (reg < 0 || reg + size - 1 > 7) {
                            reg = alloc_temp_reg(isel, ins->dest, size);
                            temp_result = reg >= 0;
                        }
                        if (reg < 0) reg = 0;
                        const char* dst_lo_r = isel_reg_name(reg + (size == 2 ? 1 : 0));
                        const char* dst_hi_r = (size == 2) ? isel_reg_name(reg) : NULL;
                        emit_load_symbol_byte(isel, sym, off, dst_lo_r, ins);
                        if (size == 2) {
                            emit_load_symbol_byte(isel, sym, off + 1, dst_hi_r ? dst_hi_r : "A", NULL);
                        }
                        store_spilled_mem_result(isel, ins, reg, size);
                        if (temp_result) free_temp_reg(isel, reg, size);
                        return;
                    }
                    /* CODE segment: use MOVC */
                    if (sym_sec == SEC_CODE) {
                        char dptr_val[256];
                        snprintf(dptr_val, sizeof(dptr_val), "#%s", sym);
                        isel_emit(isel, "MOV", "DPTR", dptr_val, NULL);
                        if (off == 0) {
                            isel_emit(isel, "CLR", "A", NULL, instr_to_ssa_str(ins));
                        } else if (off >= 0 && off <= 255) {
                            char offvstr[32]; snprintf(offvstr, sizeof(offvstr), "#%d", off);
                            isel_emit(isel, "MOV", "A", offvstr, instr_to_ssa_str(ins));
                        }
                        isel_emit(isel, "MOVC", "A", "@A+DPTR", instr_to_ssa_str(ins));
                        int reg = safe_alloc_reg_for_value(isel, ins->dest, size);
                        const char* dst_lo = (reg >= 0) ? isel_reg_name(reg + (size == 2 ? 1 : 0)) : "A";
                        if (dst_lo && strcmp(dst_lo, "A") != 0) {
                            isel_emit(isel, "MOV", dst_lo, "A", NULL);
                        }
                        store_spilled_mem_result(isel, ins, reg, size);
                        return;
                    }
                }
            }
        }
    }

    if (!var_name) {
        if (emit_load_from_pointer_value(isel, ins, ptr)) return;
        return;
    }

    int space = get_mem_space(ins->mem_type);
    int size = ins->type ? c51_abi_type_size(ins->type) : 1;
    if (var_name && isel->ctx && isel->ctx->obj) {
        SectionKind sym_sec = get_symbol_section_kind(isel, var_name);
        if (sym_sec == SEC_XDATA) space = 4;
        else if (sym_sec == SEC_IDATA) space = 2;
        else if (sym_sec == SEC_CODE) space = 6;
        else space = 1;
    }
    int reg = alloc_reg_for_value(isel, ins->dest, size);
    int phys_reg = reg;
    bool temp_result = false;
    if (phys_reg < 0 || phys_reg + size - 1 > 7) {
        phys_reg = alloc_temp_reg(isel, ins ? ins->dest : -1, size);
        temp_result = phys_reg >= 0;
    }
    if (phys_reg < 0) phys_reg = 0;

    if (is_sbit_type(ins->mem_type)) {
        isel_emit(isel, "MOV", "C", var_name, instr_to_ssa_str(ins));
        isel_emit(isel, "CLR", "A", NULL, NULL);
        isel_emit(isel, "RLC", "A", NULL, NULL);
    } else if (space == 4) {
        char dptr_val[256];
        snprintf(dptr_val, sizeof(dptr_val), "#%s", var_name);
        isel_emit(isel, "MOV", "DPTR", dptr_val, NULL);
        isel_emit(isel, "MOVX", "A", "@DPTR", instr_to_ssa_str(ins));
    } else if (space == 6) {
        char dptr_val[256];
        snprintf(dptr_val, sizeof(dptr_val), "#%s", var_name);
        isel_emit(isel, "MOV", "DPTR", dptr_val, NULL);
        isel_emit(isel, "CLR", "A", NULL, NULL);
        isel_emit(isel, "MOVC", "A", "@A+DPTR", instr_to_ssa_str(ins));
    } else {
        emit_load_symbol_byte(isel, var_name, 0, "A", ins);
    }

    if (phys_reg >= 0) {
        const char* dst_reg = isel_reg_name(phys_reg + (size == 2 ? 1 : 0));
        if (dst_reg && strcmp(dst_reg, "A") != 0) {
            char* ssa = instr_to_ssa_str(ins);
            isel_emit(isel, "MOV", dst_reg, "A", ssa);
            free(ssa);
        }
    }

    if (size == 2 && phys_reg >= 0) {
        emit_load_symbol_byte(isel, var_name, 1, "A", NULL);
        const char* dst_reg_hi = isel_reg_name(phys_reg);
        if (dst_reg_hi && strcmp(dst_reg_hi, "A") != 0) {
            isel_emit(isel, "MOV", dst_reg_hi, "A", NULL);
        }
    }

    store_spilled_mem_result(isel, ins, phys_reg, size);
    if (temp_result) {
        free_temp_reg(isel, phys_reg, size);
    }
}
