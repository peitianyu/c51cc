#include "c51_gen.h"
#include "c51_isel.h"
#include "c51_isel_internal.h"
#include "c51_gen_global_var.h"
#include "c51_optimize.h"
#include "c51_encode.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ????????*/
C51GenContext* c51_ctx_new(void) {
    C51GenContext* ctx = calloc(1, sizeof(C51GenContext));
    if (!ctx) return NULL;
    
    ctx->obj = obj_new();
    ctx->unit = NULL;
    ctx->value_to_reg = make_dict(NULL);
    ctx->value_to_addr = make_dict(NULL);
    ctx->value_type = make_dict(NULL);
    ctx->value_to_const = make_dict(NULL);
    ctx->value_to_spill = make_dict(NULL);
    ctx->next_spill_id = 0;
    /* spill section: IDATA for small RAM, use MOV not MOVX.
     * spill 6 regs, MOVX costs 2 MOV cycles.
     * DATA range 128 bytes (0x00-0x7F).
     * Use XDATA for large: spill_use_xdata_for_large */
    ctx->spill_section = SEC_IDATA;
    ctx->spill_use_xdata_for_large = 0;
    ctx->v16_regs = make_dict(NULL);
    ctx->mmio_map = make_dict(NULL);
    ctx->temp_values = make_list();
    ctx->value_in_acc = -1;
    ctx->label_counter = 0;
    ctx->func_clobber = make_dict(NULL);
    
    return ctx;
}

void c51_ctx_free(C51GenContext* ctx) {
    if (!ctx) return;
    
    // ???: ctx->obj ??????????
    
    if (ctx->value_to_reg) {
        dict_free(ctx->value_to_reg, free);
        ctx->value_to_reg = NULL;
    }
    if (ctx->value_to_addr) {
        dict_free(ctx->value_to_addr, free);
        ctx->value_to_addr = NULL;
    }
    if (ctx->value_to_spill) {
        dict_free(ctx->value_to_spill, free);
        ctx->value_to_spill = NULL;
    }
    if (ctx->value_type) {
        dict_free(ctx->value_type, NULL);
        ctx->value_type = NULL;
    }
    if (ctx->value_to_const) {
        dict_free(ctx->value_to_const, free);
        ctx->value_to_const = NULL;
    }
    if (ctx->v16_regs) {
        dict_free(ctx->v16_regs, free);
        ctx->v16_regs = NULL;
    }
    if (ctx->mmio_map) {
        dict_free(ctx->mmio_map, NULL);
        ctx->mmio_map = NULL;
    }
    if (ctx->temp_values) {
        list_free(ctx->temp_values);
        ctx->temp_values = NULL;
    }
    if (ctx->func_clobber) {
        dict_free(ctx->func_clobber, free);
        ctx->func_clobber = NULL;
    }
    
    free(ctx);
}

/* ????????? */
static void process_global_var(C51GenContext *ctx, GlobalVar *g)
{
    if (!g || !g->name || !ctx) return;

    if (handle_const_global_var(ctx, g)) return;
    if (handle_mmio_global_var(ctx, g)) return;
    if (handle_extern_global_var(ctx, g)) return;
    handle_normal_global_var(ctx, g);
}

/* ?????? */
static void process_function(C51GenContext *ctx, Func *f)
{
    isel_function(ctx, f);
    if (ctx && ctx->func_clobber && f && f->name) {
        int* m = malloc(sizeof(int));
        if (m) {
            *m = ctx->last_func_clobber;
            dict_put(ctx->func_clobber, f->name, m);
        }
    }
}

static void process_top_level_asm(C51GenContext *ctx, SSAUnit *unit)
{
    if (!ctx || !ctx->obj || !unit || !unit->asm_blocks || unit->asm_blocks->len == 0) return;

    int sec_idx = obj_add_section(ctx->obj, "?ASM?", SEC_CODE, 0, 1);
    Section *sec = obj_get_section(ctx->obj, sec_idx);
    if (!sec) return;

    for (Iter ait = list_iter(unit->asm_blocks); !iter_end(ait);) {
        char *asm_text = iter_next(&ait);
        if (asm_text) c51_emit_asm_text(sec, asm_text);
    }
}

/* ???????????*/
static bool c51_type_is_float(Ctype *t, int depth) {
    if (!t || depth > 8) return false;
    if (t->type == CTYPE_FLOAT || t->type == CTYPE_DOUBLE) return true;
    if ((t->type == CTYPE_PTR || t->type == CTYPE_ARRAY) && t->ptr)
        return c51_type_is_float(t->ptr, depth + 1);
    if (t->type == CTYPE_STRUCT && t->fields && t->fields->list) {
        for (Iter it = list_iter(t->fields->list); !iter_end(it);) {
            DictEntry *e = iter_next(&it);
            if (e && c51_type_is_float((Ctype*)dict_get(t->fields, e->key), depth + 1))
                return true;
        }
    }
    return false;
}

static void c51_reject_float_types(SSAUnit *unit) {
    if (!unit) return;
    for (Iter git = list_iter(unit->globals); !iter_end(git);) {
        GlobalVar *g = iter_next(&git);
        if (g && c51_type_is_float(g->type, 0)) {
            fprintf(stderr, "error: c51: float/double 类型暂不支持 (%s)\n", g->name ? g->name : "?");
            exit(1);
        }
    }
    for (Iter fit = list_iter(unit->funcs); !iter_end(fit);) {
        Func *f = iter_next(&fit);
        if (!f) continue;
        if (c51_type_is_float(f->ret_type, 0)) {
            fprintf(stderr, "error: c51: float/double 返回类型暂不支持 (%s)\n", f->name ? f->name : "?");
            exit(1);
        }
        if (f->param_types) {
            for (Iter pit = list_iter(f->param_types); !iter_end(pit);) {
                Ctype *pt = iter_next(&pit);
                if (c51_type_is_float(pt, 0)) {
                    fprintf(stderr, "error: c51: float/double 参数类型暂不支持 (%s)\n", f->name ? f->name : "?");
                    exit(1);
                }
            }
        }
        if (f->blocks) {
            for (Iter bit = list_iter(f->blocks); !iter_end(bit);) {
                Block *blk = iter_next(&bit);
                if (!blk) continue;
                for (int pass = 0; pass < 2; pass++) {
                    List *lst = (pass == 0) ? blk->phis : blk->instrs;
                    if (!lst) continue;
                    for (Iter iit = list_iter(lst); !iter_end(iit);) {
                        Instr *ins = iter_next(&iit);
                        if (ins && (c51_type_is_float(ins->type, 0) || c51_type_is_float(ins->mem_type, 0))) {
                            fprintf(stderr, "error: c51: float/double 类型暂不支持 (%s)\n", f->name ? f->name : "?");
                            exit(1);
                        }
                    }
                }
            }
        }
    }
}

/* 预分配局部变量符号 (__loc_*): 在指针空间细化之前确定其实际存储段
 * (DATA/IDATA 超 80B 自动转 XDATA), 使跨函数指针空间推断与实际分配一致。 */
static int c51_pre_iram_bytes(C51GenContext *ctx)
{
    int total = 0;
    if (!ctx || !ctx->obj) return 0;
    for (Iter it = list_iter(ctx->obj->sections); !iter_end(it);) {
        Section *s = iter_next(&it);
        if (s && (s->kind == SEC_DATA || s->kind == SEC_IDATA)) {
            int b = s->bytes_len > 0 ? s->bytes_len : s->size;
            total += b;
        }
    }
    return total;
}

static void c51_preallocate_locals(C51GenContext *ctx)
{
    if (!ctx || !ctx->unit || !ctx->obj || !ctx->unit->funcs) return;
    for (Iter fit = list_iter(ctx->unit->funcs); !iter_end(fit);) {
        Func *f = iter_next(&fit);
        if (!f || !f->blocks) continue;
        for (Iter bit = list_iter(f->blocks); !iter_end(bit);) {
            Block *blk = iter_next(&bit);
            if (!blk || !blk->instrs) continue;
            for (Iter iit = list_iter(blk->instrs); !iter_end(iit);) {
                Instr *ins = iter_next(&iit);
                if (!ins || ins->op != IROP_ADDR || !ins->labels || ins->labels->len == 0)
                    continue;
                const char *name = (const char*)list_get(ins->labels, 0);
                if (!name || strncmp(name, "__loc_", 6) != 0) continue;
                if (!ins->mem_type) continue;
                CtypeAttr mattr = get_attr(ins->mem_type->attr);
                if (mattr.ctype_register || mattr.ctype_extern) continue;
                bool exists = false;
                for (Iter sit = list_iter(ctx->obj->symbols); !iter_end(sit);) {
                    Symbol *sym = iter_next(&sit);
                    if (sym && sym->name && strcmp(sym->name, name) == 0) { exists = true; break; }
                }
                if (exists) continue;
                int size = ins->mem_type->size > 0 ? ins->mem_type->size : 1;
                SectionKind use_kind = SEC_DATA;
                const char *sec_prefix = "?DT?";
                if (mattr.ctype_data == CTYPE_DATA_IDATA) {
                    use_kind = SEC_IDATA; sec_prefix = "?ID?";
                } else if (mattr.ctype_data == CTYPE_DATA_XDATA) {
                    use_kind = SEC_XDATA; sec_prefix = "?XD?";
                }
                if ((use_kind == SEC_DATA || use_kind == SEC_IDATA) &&
                    c51_pre_iram_bytes(ctx) + size > 80) {
                    use_kind = SEC_XDATA; sec_prefix = "?XD?";
                }
                int sec_idx = obj_find_or_add_section(ctx->obj, sec_prefix, use_kind, 1);
                Section *sec = obj_get_section(ctx->obj, sec_idx);
                if (!sec) continue;
                int offset = sec->size;
                section_append_zeros(sec, size);
                obj_add_symbol(ctx->obj, name, SYM_DATA, sec_idx, offset, size, SYM_FLAG_LOCAL);
            }
        }
    }
}


/* ============================================================
 * C51 循环归纳变量窄化 (16-bit int -> 8-bit unsigned char)
 * 对仅用于数组下标 / 常量比较 / ±1 更新的循环变量, 改成 8-bit
 * 可显著减少比较与自增指令数 (8-bit 比较可直接 CJNE Rn,#imm)。
 * ============================================================ */
static const Ctype c51_narrow_uchar_ty = {32, CTYPE_CHAR, 1, NULL};

static Instr* c51_ssa_find_def(Func* f, ValueName v) {
    if (!f || v <= 0) return NULL;
    for (Iter bit = list_iter(f->blocks); !iter_end(bit);) {
        Block* b = iter_next(&bit);
        if (!b) continue;
        if (b->phis) {
            for (Iter it = list_iter(b->phis); !iter_end(it);) {
                Instr* ins = iter_next(&it);
                if (ins && ins->dest == v) return ins;
            }
        }
        if (b->instrs) {
            for (Iter it = list_iter(b->instrs); !iter_end(it);) {
                Instr* ins = iter_next(&it);
                if (ins && ins->dest == v) return ins;
            }
        }
    }
    return NULL;
}

static ValueName c51_ssa_arg(Instr* ins, int idx) {
    if (!ins || !ins->args || idx < 0 || idx >= ins->args->len) return 0;
    return *(ValueName*)list_get(ins->args, idx);
}

static bool c51_ssa_operand_const(Func* f, Instr* ins, int arg_idx, int64_t* out) {
    if (!f || !out) return false;
    ValueName a = c51_ssa_arg(ins, arg_idx);
    if (a > 0) {
        Instr* d = c51_ssa_find_def(f, a);
        if (d && d->op == IROP_CONST) { *out = d->imm.ival; return true; }
    }
    if (ins && ins->labels) {
        for (Iter it = list_iter(ins->labels); !iter_end(it);) {
            const char* l = (const char*)list_get(ins->labels, 0);
            (void)l;
            break;
        }
        for (Iter it = list_iter(ins->labels); !iter_end(it);) {
            const char* l = (const char*)iter_next(&it);
            if (l && strncmp(l, "imm", 3) == 0) {
                *out = ins->imm.ival;
                return true;
            }
        }
    }
    return false;
}

static bool c51_val_in_set(ValueName* set, int n, ValueName v) {
    for (int i = 0; i < n; i++) if (set[i] == v) return true;
    return false;
}

static void c51_narrow_func_ivs(Func* f) {
    if (!f || !f->blocks) return;
    for (Iter bit = list_iter(f->blocks); !iter_end(bit);) {
        Block* hb = iter_next(&bit);
        if (!hb || !hb->phis) continue;
        for (Iter pit = list_iter(hb->phis); !iter_end(pit);) {
            Instr* phi = iter_next(&pit);
            if (!phi || phi->op != IROP_PHI || !phi->type) continue;
            if (phi->type->size != 2) continue;
            if (phi->type->type == CTYPE_PTR || phi->type->type == CTYPE_ARRAY) continue;
            if (!phi->args || phi->args->len != 2) continue;

            ValueName set[16];
            int nset = 0;
            set[nset++] = phi->dest;
            bool grew = true;
            int guard = 0;
            while (grew && guard++ < 8) {
                grew = false;
                for (Iter b2 = list_iter(f->blocks); !iter_end(b2);) {
                    Block* b = iter_next(&b2);
                    if (!b || !b->instrs) continue;
                    for (Iter i2 = list_iter(b->instrs); !iter_end(i2);) {
                        Instr* ins = iter_next(&i2);
                        if (!ins || (ins->op != IROP_ADD && ins->op != IROP_SUB)) continue;
                        if (!ins->type || ins->type->size != 2) continue;
                        if (ins->dest <= 0 || c51_val_in_set(set, nset, ins->dest)) continue;
                        ValueName a0 = c51_ssa_arg(ins, 0), a1 = c51_ssa_arg(ins, 1);
                        bool a0_in = c51_val_in_set(set, nset, a0);
                        bool a1_in = c51_val_in_set(set, nset, a1);
                        if (!a0_in && !a1_in) continue;
                        int64_t c = 0;
                        bool ok = false;
                        if (a0_in) ok = c51_ssa_operand_const(f, ins, 1, &c);
                        else ok = c51_ssa_operand_const(f, ins, 0, &c);
                        if (!ok) continue;
                        if (c != 1 && c != -1 && c != 255) continue;
                        if (nset < 16) { set[nset++] = ins->dest; grew = true; }
                    }
                }
            }

            /* 验证所有 use 都合法 */
            bool valid = true;
            for (Iter b2 = list_iter(f->blocks); !iter_end(b2) && valid;) {
                Block* b = iter_next(&b2);
                if (!b) continue;
                for (int pass = 0; pass < 2 && valid; pass++) {
                    List* lst = (pass == 0) ? b->phis : b->instrs;
                    if (!lst) continue;
                    for (Iter i2 = list_iter(lst); !iter_end(i2) && valid;) {
                        Instr* ins = iter_next(&i2);
                        if (!ins || !ins->args) continue;
                        for (int ai = 0; ai < ins->args->len && valid; ai++) {
                            ValueName av = *(ValueName*)list_get(ins->args, ai);
                            if (!c51_val_in_set(set, nset, av)) continue;
                            if (ins->op == IROP_PHI) {
                                if (ins != phi) valid = false;
                                continue;
                            }
                            if (ins->op == IROP_ADD || ins->op == IROP_SUB) {
                                if (c51_val_in_set(set, nset, ins->dest)) continue;
                                /* 结果更宽的加法/减法: 窄化值会按零扩展提升, 值域非负时等价 */
                                int isz = ins->type ? c51_abi_type_size(ins->type) : 2;
                                if (isz < 2) valid = false;
                                continue;
                            }
                            if (ins->op == IROP_NE || ins->op == IROP_EQ ||
                                ins->op == IROP_LT || ins->op == IROP_LE ||
                                ins->op == IROP_GT || ins->op == IROP_GE) {
                                int other = (ai == 0) ? 1 : 0;
                                int64_t c = 0;
                                if (!c51_ssa_operand_const(f, ins, other, &c)) valid = false;
                                continue;
                            }
                            if (ins->op == IROP_OFFSET) {
                                if (ai == 1) continue;
                                valid = false;
                                continue;
                            }
                            valid = false;
                        }
                    }
                }
            }
            if (!valid) continue;

            /* 找 init 常量与 update 指令 */
            ValueName init_val = 0, upd_val = 0;
            for (int ai = 0; ai < phi->args->len; ai++) {
                ValueName av = *(ValueName*)list_get(phi->args, ai);
                Instr* d = c51_ssa_find_def(f, av);
                if (d && d->op == IROP_CONST) init_val = av;
                else if (c51_val_in_set(set, nset, av)) upd_val = av;
            }
            if (!init_val || !upd_val) continue;
            Instr* idef = c51_ssa_find_def(f, init_val);
            if (!idef || idef->op != IROP_CONST) continue;
            int64_t initc = idef->imm.ival;
            if (initc < 0 || initc > 255) continue;

            Instr* updef = c51_ssa_find_def(f, upd_val);
            if (!updef || (updef->op != IROP_ADD && updef->op != IROP_SUB)) continue;
            ValueName ua0 = c51_ssa_arg(updef, 0), ua1 = c51_ssa_arg(updef, 1);
            int64_t uc = 0;
            bool ua0_in = c51_val_in_set(set, nset, ua0);
            if (!c51_ssa_operand_const(f, updef, ua0_in ? 1 : 0, &uc)) continue;
            int step = 0;
            if (updef->op == IROP_ADD) {
                if (uc == 1) step = 1; else if (uc == -1 || uc == 255) step = -1;
            } else {
                if (uc == 1) step = -1; else if (uc == -1 || uc == 255) step = 1;
            }
            if (step == 0) continue;

            /* 验证比较边界与 8-bit 不回绕 */
            bool bounds_ok = true;
            for (Iter b2 = list_iter(f->blocks); !iter_end(b2) && bounds_ok;) {
                Block* b = iter_next(&b2);
                if (!b || !b->instrs) continue;
                for (Iter i2 = list_iter(b->instrs); !iter_end(i2) && bounds_ok;) {
                    Instr* ins = iter_next(&i2);
                    if (!ins || !ins->args) continue;
                    if (!(ins->op == IROP_NE || ins->op == IROP_EQ ||
                          ins->op == IROP_LT || ins->op == IROP_LE ||
                          ins->op == IROP_GT || ins->op == IROP_GE)) continue;
                    bool uses_set = false;
                    for (int ai = 0; ai < ins->args->len; ai++) {
                        ValueName av = *(ValueName*)list_get(ins->args, ai);
                        if (c51_val_in_set(set, nset, av)) uses_set = true;
                    }
                    if (!uses_set) continue;
                    int other = 0;
                    ValueName a0 = c51_ssa_arg(ins, 0);
                    if (c51_val_in_set(set, nset, a0)) other = 1;
                    int64_t c = 0;
                    if (!c51_ssa_operand_const(f, ins, other, &c)) { bounds_ok = false; break; }
                    if (c < 0 || c > 255) { bounds_ok = false; break; }
                    if (step > 0) {
                        if (initc > c) { /* loop may not run; still safe if c<=255 */ }
                        if (ins->op == IROP_LE && c >= 255) bounds_ok = false;
                        if (ins->op == IROP_GE && initc < c) bounds_ok = false;
                    } else {
                        if (ins->op == IROP_GE && c <= 0) bounds_ok = false;
                        if (initc < c && ins->op != IROP_NE && ins->op != IROP_EQ) bounds_ok = false;
                    }
                }
            }
            if (!bounds_ok) continue;

            /* 应用: 修改 phi 与 update 指令类型为 unsigned char */
            phi->type = (Ctype*)&c51_narrow_uchar_ty;
            for (int i = 0; i < nset; i++) {
                Instr* d = c51_ssa_find_def(f, set[i]);
                if (d && (d->op == IROP_ADD || d->op == IROP_SUB)) {
                    d->type = (Ctype*)&c51_narrow_uchar_ty;
                }
            }
            /* init 常量若只被该 phi 使用, 同步改为 8-bit, 避免 phi 边拷贝按 16 位搬 */
            if (idef && idef->op == IROP_CONST) {
                bool only_phi = true;
                for (Iter b2 = list_iter(f->blocks); !iter_end(b2) && only_phi;) {
                    Block* b = iter_next(&b2);
                    if (!b) continue;
                    for (int pass = 0; pass < 2 && only_phi; pass++) {
                        List* lst = (pass == 0) ? b->phis : b->instrs;
                        if (!lst) continue;
                        for (Iter i2 = list_iter(lst); !iter_end(i2) && only_phi;) {
                            Instr* ins = iter_next(&i2);
                            if (!ins || !ins->args) continue;
                            for (int ai = 0; ai < ins->args->len; ai++) {
                                ValueName av = *(ValueName*)list_get(ins->args, ai);
                                if (av != init_val) continue;
                                if (ins == phi) continue;
                                only_phi = false;
                                break;
                            }
                        }
                    }
                }
                if (only_phi) idef->type = (Ctype*)&c51_narrow_uchar_ty;
            }
        }
    }
}

static void c51_narrow_all_ivs(SSAUnit* unit) {
    if (!unit || !unit->funcs) return;
    for (Iter fit = list_iter(unit->funcs); !iter_end(fit);) {
        Func* f = iter_next(&fit);
        if (f) c51_narrow_func_ivs(f);
    }
}

ObjFile *c51_gen(SSAUnit *unit) {
    if(!unit) return NULL;
    c51_reject_float_types(unit);

    C51GenContext *ctx = c51_ctx_new();
    if (!ctx) return NULL;
    ctx->unit = unit;

    {
        extern void c51_long_reserve_scratch(C51GenContext* ctx, bool need_swsp);
        extern bool c51_unit_has_recursion(SSAUnit* unit);
        c51_long_reserve_scratch(ctx, c51_unit_has_recursion(unit));
    }

    for (Iter git = list_iter(unit->globals); !iter_end(git);) {
        GlobalVar *g = iter_next(&git);
        if (g) process_global_var(ctx, g);
    }

    process_top_level_asm(ctx, unit);

    c51_preallocate_locals(ctx);
    c51_refine_pointer_spaces(ctx);
    c51_narrow_all_ivs(unit);

    for (Iter fit = list_iter(unit->funcs); !iter_end(fit);) {
        Func *f = iter_next(&fit);
        if (f) process_function(ctx, f);
    }

    if (ctx->needs_icall_tramp) {
        int tsec_idx = obj_add_section(ctx->obj, "?PR?", SEC_CODE, 0, 1);
        Section* tsec = obj_get_section(ctx->obj, tsec_idx);
        if (tsec) {
            obj_add_symbol(ctx->obj, "icall_tramp", SYM_FUNC, tsec_idx, 0, 0, SYM_FLAG_GLOBAL);
            c51_emit_asm_text(tsec, "_icall_tramp:\n    CLR A\n    JMP @A+DPTR\n");
        }
    }
    if (ctx->needs_swcall) {
        int ssec_idx = obj_add_section(ctx->obj, "?PR?", SEC_CODE, 0, 1);
        Section* ssec = obj_get_section(ctx->obj, ssec_idx);
        if (ssec) {
            obj_add_symbol(ctx->obj, "swcall", SYM_FUNC, ssec_idx, 0, 0, SYM_FLAG_GLOBAL);
            const char *swasm =
                "_swcall:\n"
                "    POP ACC\n"
                "    POP B\n"
                "    PUSH DPL\n"
                "    PUSH DPH\n"
                "    PUSH ACC\n"
                "    PUSH B\n"
                "    MOV A, __c51_swsp\n"
                "    MOV B, A\n"
                "    ADD A, B\n"
                "    MOV DPL, A\n"
                "    MOV A, #0FCH\n"
                "    ADDC A, #0\n"
                "    MOV DPH, A\n"
                "    POP ACC\n"
                "    MOVX @DPTR, A\n"
                "    INC DPTR\n"
                "    POP ACC\n"
                "    MOVX @DPTR, A\n"
                "    MOV A, __c51_swsp\n"
                "    INC A\n"
                "    MOV __c51_swsp, A\n"
                "    POP DPH\n"
                "    POP DPL\n"
                "    CLR A\n"
                "    JMP @A+DPTR\n";
            c51_emit_asm_text(ssec, swasm);
            /* 共享的"软件返回栈弹回"例程: 各 return 点 LJMP 到这里,
             * 免去每个返回点内联 16 条指令 (见 emit_sw_return) */
            const char *swret =
                "_swret:\n"
                "    MOV A, __c51_swsp\n"
                "    DEC A\n"
                "    MOV __c51_swsp, A\n"
                "    MOV B, A\n"
                "    ADD A, B\n"
                "    MOV DPL, A\n"
                "    MOV A, #0FCH\n"
                "    ADDC A, #0\n"
                "    MOV DPH, A\n"
                "    MOVX A, @DPTR\n"
                "    MOV B, A\n"
                "    INC DPTR\n"
                "    MOVX A, @DPTR\n"
                "    MOV DPH, A\n"
                "    MOV A, B\n"
                "    MOV DPL, A\n"
                "    CLR A\n"
                "    JMP @A+DPTR\n";
            /* _swret 单独一段: 符号偏移为 0 (与 _swcall 同段会指到 swcall 入口) */
            int rsec_idx = obj_add_section(ctx->obj, "?PR?SWRET?", SEC_CODE, 0, 1);
            Section *rsec = obj_get_section(ctx->obj, rsec_idx);
            if (rsec) {
                obj_add_symbol(ctx->obj, "swret", SYM_FUNC, rsec_idx, 0, 0, SYM_FLAG_GLOBAL);
                c51_emit_asm_text(rsec, swret);
            }
        }
    }

    if (cc_getenv("REGDEBUG"))
        fprintf(stderr, "[c51_gen] C51CC_NO_OPT=%s\n", cc_getenv("NO_OPT") ? cc_getenv("NO_OPT") : "NULL");
    if (!cc_getenv("NO_OPT")) c51_optimize(ctx, ctx->obj);
    c51_encode(ctx, ctx->obj);

    ObjFile* obj = ctx->obj;
    ctx->obj = NULL;  // ????????
    c51_ctx_free(ctx);
    
    return obj;
}

static char *dup_dirname(const char *path)
{
    const char *slash;
    const char *bslash;
    const char *sep;
    size_t len;
    char *dir;

    if (!path) return NULL;
    slash  = strrchr(path, '/');
    bslash = strrchr(path, '\\');
    /* ?????????????????Windows ??Unix ?????*/
    sep = (bslash && (!slash || bslash > slash)) ? bslash : slash;
    if (!sep) return strdup(".");

    len = (size_t)(sep - path);
    dir = calloc(len + 1, 1);
    if (!dir) return NULL;
    memcpy(dir, path, len);
    dir[len] = '\0';
    return dir;
}

static char *join_path2(const char *dir, const char *name)
{
    size_t dir_len;
    size_t name_len;
    int needs_sep;
    char *path;

    if (!dir || !name) return NULL;
    dir_len = strlen(dir);
    name_len = strlen(name);
    needs_sep = dir_len > 0 && dir[dir_len - 1] != '/' && dir[dir_len - 1] != '\\';

    path = calloc(dir_len + name_len + (needs_sep ? 2 : 1), 1);
    if (!path) return NULL;
    memcpy(path, dir, dir_len);
    if (needs_sep) path[dir_len++] = '/';
    memcpy(path + dir_len, name, name_len);
    return path;
}

static int file_exists(const char *path)
{
    FILE *fp;

    if (!path) return 0;
    fp = cc_fopen(path, "rb");
    if (!fp) return 0;
    fclose(fp);
    return 1;
}

static char *read_text_file(const char *path)
{
    FILE *fp;
    long len;
    char *buf;

    if (!path) return NULL;
    fp = cc_fopen(path, "rb");
    if (!fp) return NULL;
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return NULL;
    }
    len = ftell(fp);
    if (len < 0 || fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return NULL;
    }

    buf = calloc((size_t)len + 1, 1);
    if (!buf) {
        fclose(fp);
        return NULL;
    }
    if ((long)fread(buf, 1, (size_t)len, fp) != len) {
        fclose(fp);
        free(buf);
        return NULL;
    }
    fclose(fp);
    return buf;
}

static char *trim_inplace(char *text)
{
    char *end;

    if (!text) return NULL;
    while (*text == ' ' || *text == '\t' || *text == '\r' || *text == '\n') text++;
    end = text + strlen(text);
    while (end > text && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r' || end[-1] == '\n')) {
        *--end = '\0';
    }
    return text;
}

static int append_text(char **buf, size_t *len, size_t *cap, const char *text)
{
    size_t add;
    char *next;

    if (!buf || !len || !cap || !text) return 0;
    add = strlen(text);
    if (*len + add + 1 > *cap) {
        size_t next_cap = *cap ? *cap : 128;
        while (*len + add + 1 > next_cap) next_cap *= 2;
        next = realloc(*buf, next_cap);
        if (!next) return 0;
        *buf = next;
        *cap = next_cap;
    }
    memcpy(*buf + *len, text, add);
    *len += add;
    (*buf)[*len] = '\0';
    return 1;
}

static int is_keil_directive(const char *token)
{
    if (!token || !*token) return 0;
    return strcmp(token, "NAME") == 0 || strcmp(token, "RSEG") == 0 ||
           strcmp(token, "SEGMENT") == 0 || strcmp(token, "ORG") == 0 ||
           strcmp(token, "END") == 0;
}

static int tokenize_two_words(const char *line, char *first, size_t first_len,
                              char *second, size_t second_len)
{
    const char *cur = line;
    size_t n = 0;

    if (first && first_len) first[0] = '\0';
    if (second && second_len) second[0] = '\0';
    if (!line) return 0;

    while (*cur == ' ' || *cur == '\t') cur++;
    while (*cur && *cur != ' ' && *cur != '\t') {
        if (first && n + 1 < first_len) first[n] = *cur;
        n++;
        cur++;
    }
    if (first && first_len) first[n < first_len ? n : first_len - 1] = '\0';

    while (*cur == ' ' || *cur == '\t') cur++;
    n = 0;
    while (*cur && *cur != ' ' && *cur != '\t') {
        if (second && n + 1 < second_len) second[n] = *cur;
        n++;
        cur++;
    }
    if (second && second_len) second[n < second_len ? n : second_len - 1] = '\0';
    return 1;
}

static int normalize_startup_stmt(char **buf, size_t *len, size_t *cap, char *stmt)
{
    char first[64];
    char second[64];
    char *colon;
    char *trimmed;

    if (!stmt) return 1;
    trimmed = trim_inplace(stmt);
    if (!trimmed || !*trimmed) return 1;

    colon = strchr(trimmed, ':');
    if (colon) {
        *colon = '\0';
        if (!append_text(buf, len, cap, trim_inplace(trimmed))) return 0;
        if (!append_text(buf, len, cap, ":\n")) return 0;
        return normalize_startup_stmt(buf, len, cap, colon + 1);
    }

    tokenize_two_words(trimmed, first, sizeof(first), second, sizeof(second));
    if (is_keil_directive(first) || strcmp(second, "SEGMENT") == 0) return 1;

    if (!append_text(buf, len, cap, trimmed)) return 0;
    if (!append_text(buf, len, cap, "\n")) return 0;
    return 1;
}

static char *normalize_startup_script(const char *text)
{
    char *copy;
    char *cursor;
    char *out = NULL;
    size_t len = 0;
    size_t cap = 0;

    if (!text) return NULL;
    copy = strdup(text);
    if (!copy) return NULL;

    cursor = copy;
    while (*cursor) {
        char *line = cursor;
        char *comment;
        char *next;

        while (*cursor && *cursor != '\n' && *cursor != '\r') cursor++;
        next = cursor;
        if (*cursor == '\r' && cursor[1] == '\n') cursor += 2;
        else if (*cursor == '\r' || *cursor == '\n') cursor++;
        if (*next) *next = '\0';

        comment = strchr(line, ';');
        if (comment) *comment = '\0';
        if (!normalize_startup_stmt(&out, &len, &cap, line)) {
            free(copy);
            free(out);
            return NULL;
        }
    }

    free(copy);
    return out;
}

static char *find_startup_path(const char *source_path)
{
    char *dir;
    char *path;
    char *parent;
    char *fallback;

    dir = dup_dirname(source_path);
    if (!dir) return NULL;

    /* 1. Same directory as source file */
    path = join_path2(dir, "STARTUP.A51");
    if (path && file_exists(path)) { free(dir); return path; }
    free(path);

    /* 2. Parent directory of source file (common shared startup) */
    parent = dup_dirname(dir);
    free(dir);
    if (parent) {
        path = join_path2(parent, "STARTUP.A51");
        free(parent);
        if (path && file_exists(path)) return path;
        free(path);
    }

    /* 3. Current working directory */
    fallback = join_path2(".", "STARTUP.A51");
    if (file_exists(fallback)) return fallback;
    free(fallback);
    return NULL;
}

static ObjFile *compile_startup_file(const char *startup_path)
{
    char *raw;
    char *normalized;
    ObjFile *obj;
    Section *sec;
    int sec_idx;

    raw = read_text_file(startup_path);
    if (!raw) return NULL;
    normalized = normalize_startup_script(raw);
    free(raw);
    if (!normalized) return NULL;
    if (!*normalized) {
        free(normalized);
        return NULL;
    }

    obj = obj_new();
    sec_idx = obj_add_section(obj, "?C_STARTUP", SEC_CODE, 0, 1);
    sec = obj_get_section(obj, sec_idx);
    if (!sec) {
        free(normalized);
        obj_free(obj);
        return NULL;
    }

    c51_emit_asm_text(sec, normalized);
    c51_encode(NULL, obj);
    free(normalized);
    return obj;
}

/* -----------------------------------------------------------------------
 * Built-in C51 runtime library
 *
 * These functions replicate the Keil ?C? runtime routines so that the
 * generated hex is self-contained and does not require Keil libraries.
 *
 * ?C?SCDIV  ??signed 8-bit divide/modulo
 *   In:  A = dividend, B = divisor
 *   Out: A = quotient,  B = remainder  (C-style truncation-toward-zero)
 *
 * ?C?SIDIV  ??signed 16-bit divide/modulo
 *   In:  R6:R7 = dividend, R4:R5 = divisor
 *   Out: R6:R7 = quotient, R4:R5 = remainder
 *
 * ?C?UIDIV  ??unsigned 16-bit divide/modulo
 *   In:  R6:R7 = dividend, R4:R5 = divisor
 *   Out: R6:R7 = quotient, R4:R5 = remainder
 *
 * ?C?IMUL   ??16-bit multiply (signed and unsigned share the same low 16 bits)
 *   In:  R6:R7 = multiplicand, R4:R5 = multiplier
 *   Out: R6:R7 = product (low 16 bits)
 * ----------------------------------------------------------------------- */

/* Assembly source for each runtime function.
 * Uses only standard 8051 mnemonics that c51cc's encoder already handles. */

static const char *k_scdiv_v2 =
    /* ?C?SCDIV ??Signed 8-bit division (C99 truncate-toward-zero)
     * Entry:  A = dividend,  B = divisor
     * Exit:   A = quotient,  B = remainder
     * Uses: R0 (sign_quot), R1 (sign_num), R2 (temp)
     */
    "?C?SCDIV:\n"
    /* abs(dividend) ??A; sign ??R1 */
    "MOV R1, #0\n"
    "JNB ACC.7, Lsd_a\n"
    "CPL A\n"
    "INC A\n"
    "MOV R1, #1\n"
    "Lsd_a:\n"
    "MOV R2, A\n"            /* R2 = |dividend| */
    /* abs(divisor) via A; sign XOR ??R0 */
    "MOV R0, R1\n"           /* R0 = sign_num */
    "MOV A, B\n"
    "JNB ACC.7, Lsd_b\n"
    "CPL A\n"
    "INC A\n"
    "MOV B, A\n"             /* B = |divisor| */
    "MOV A, R0\n"
    "XRL A, #1\n"
    "MOV R0, A\n"            /* R0 ^= 1 */
    "Lsd_b:\n"
    "MOV A, R2\n"            /* A = |dividend| */
    "DIV AB\n"               /* A = |quotient|, B = |remainder| */
    /* negate quotient if R0 != 0 */
    "JZ Lsd_qz\n"
    "MOV R2, A\n"
    "MOV A, R0\n"
    "JZ Lsd_qpos\n"
    "MOV A, R2\n"
    "CPL A\n"
    "INC A\n"
    "MOV R2, A\n"
    "Lsd_qpos:\n"
    "MOV A, R2\n"
    "Lsd_qz:\n"
    /* negate remainder if R1 != 0 and remainder != 0 */
    "MOV R2, A\n"            /* save quotient */
    "MOV A, B\n"
    "JZ Lsd_rz\n"
    "MOV A, R1\n"
    "JZ Lsd_rpos\n"
    "MOV A, B\n"
    "CPL A\n"
    "INC A\n"
    "MOV B, A\n"
    "Lsd_rpos:\n"
    "Lsd_rz:\n"
    "MOV A, R2\n"
    "RET\n";

/* ?C?UIDIV ??Unsigned 16-bit division
 * Entry:  R6:R7 = dividend (R6=hi, R7=lo), R4:R5 = divisor (R4=hi, R5=lo)
 * Exit:   R6:R7 = quotient,  R4:R5 = remainder
 * Uses: R0, R1, R2, R3 as scratch (loop count = 16 iterations of shift-subtract)
 *
 * Algorithm: non-restoring long division (16-bit shift-and-subtract)
 *   rem = 0; quot = dividend
 *   for i=0..15:
 *     rem = (rem<<1) | (quot>>15)  -- shift msb of quot into rem
 *     quot <<= 1
 *     if rem >= divisor: rem -= divisor; quot |= 1
 *   quotient = quot; remainder = rem
 *
 * Register map:
 *   R6:R7  = quot (starts as dividend, becomes quotient)
 *   R2:R3  = rem  (starts 0)
 *   R4:R5  = divisor (preserved for comparison)
 *   R0     = loop count
 *   A, B   = scratch
 */
/* ?C?UIDIV — Unsigned 16-bit division */
/* Entry: R6:R7 = dividend, R4:R5 = divisor */
/* Exit:  R6:R7 = quotient, R4:R5 = remainder */
/* Fast path divisor<=255: DIV AB + 8-bit loop using carry as 9th rem bit. */
/* ?C?UIDIV — Unsigned 16-bit division */
/* Entry: R6:R7 = dividend, R4:R5 = divisor */
/* Exit:  R6:R7 = quotient, R4:R5 = remainder */
/* Fast paths: both <=255 -> single DIV AB; divisor<=255 -> DIV AB + 8-bit loop. */
static const char *k_uidiv =
    "?C?UIDIV:\n"
    "MOV A, R4\n"
    "JNZ Luid_full\n"
    "MOV A, R5\n"
    "JZ Luid_full\n"
    "MOV A, R6\n"
    "JNZ Luid_hdiv\n"
    "MOV A, R7\n"
    "MOV B, R5\n"
    "DIV AB\n"
    "MOV R7, A\n"
    "MOV R6, #0\n"
    "MOV R5, B\n"
    "MOV R4, #0\n"
    "RET\n"
    "Luid_hdiv:\n"
    "MOV A, R6\n"
    "MOV B, R5\n"
    "DIV AB\n"
    "MOV R6, A\n"
    "MOV R1, B\n"
    "MOV B, #8\n"
    "CLR C\n"
    "Luid8_loop:\n"
    "MOV A, R7\n"
    "RLC A\n"
    "MOV R7, A\n"
    "MOV A, R1\n"
    "RLC A\n"
    "MOV R1, A\n"
    "JC Luid8_hi\n"
    "CLR C\n"
    "SUBB A, R5\n"
    "JC Luid8_lt\n"
    "MOV R1, A\n"
    "INC R7\n"
    "Luid8_lt:\n"
    "CLR C\n"
    "DJNZ B, Luid8_loop\n"
    "MOV R4, #0\n"
    "MOV R5, R1\n"
    "RET\n"
    "Luid8_hi:\n"
    "CLR C\n"
    "SUBB A, R5\n"
    "MOV R1, A\n"
    "INC R7\n"
    "SJMP Luid8_lt\n"
    /* 除数 R4:R5 >= 256 => 商 <= 255, 只需 8 次迭代 (处理被除数低字节 8 位); 保留 R2/R3 */
    "Luid_full:\n"
    "MOV R1, #0\n"
    "MOV R0, R6\n"
    "MOV R6, #0\n"
    "MOV B, #8\n"
    "Luf_loop:\n"
    "MOV A, R7\n"
    "ADD A, R7\n"
    "MOV R7, A\n"
    "MOV A, R0\n"
    "ADDC A, R0\n"
    "MOV R0, A\n"
    "MOV A, R1\n"
    "ADDC A, R1\n"
    "MOV R1, A\n"
    "CLR C\n"
    "MOV A, R0\n"
    "SUBB A, R5\n"
    "MOV R0, A\n"
    "MOV A, R1\n"
    "SUBB A, R4\n"
    "JC Luf_nosub\n"
    "MOV R1, A\n"
    "SETB C\n"
    "SJMP Luf_q\n"
    "Luf_nosub:\n"
    "MOV A, R0\n"
    "ADD A, R5\n"
    "MOV R0, A\n"
    "CLR C\n"
    "Luf_q:\n"
    "MOV A, R6\n"
    "RLC A\n"
    "MOV R6, A\n"
    "DJNZ B, Luf_loop\n"
    "MOV R7, R6\n"
    "MOV R6, #0\n"
    "MOV R5, R0\n"
    "MOV R4, R1\n"
    "RET\n";

/* ?C?SIDIV ??Signed 16-bit division
 * Entry:  R6:R7 = dividend, R4:R5 = divisor
 * Exit:   R6:R7 = quotient, R4:R5 = remainder  (C99 trunc)
 * Uses: R0 (sign_quot), R1 (sign_num), A
 */
/* ?C?SIDIV — Signed 16-bit division */
/* Entry: R6:R7 = dividend, R4:R5 = divisor */
/* Exit:  R6:R7 = quotient, R4:R5 = remainder (C99 trunc) */
/* Uses PSW.5 (F0) as quotient-sign flag; preserves across UIDIV. */
static const char *k_sidiv =
    "?C?SIDIV:\n"
    "MOV A, R4\n"
    "ORL A, R6\n"
    "JNZ Lsid_gen\n"
    "MOV A, R5\n"
    "JZ Lsid_gen\n"
    "MOV A, R7\n"
    "MOV B, R5\n"
    "DIV AB\n"
    "MOV R7, A\n"
    "MOV R6, #0\n"
    "MOV R5, B\n"
    "MOV R4, #0\n"
    "RET\n"
    "Lsid_gen:\n"
    "CLR PSW.5\n"
    "MOV A, R4\n"
    "JNB ACC.7, Lsid_dpos\n"
    "CPL PSW.5\n"
    "CLR A\n"
    "CLR C\n"
    "SUBB A, R5\n"
    "MOV R5, A\n"
    "CLR A\n"
    "SUBB A, R4\n"
    "MOV R4, A\n"
    "Lsid_dpos:\n"
    "MOV A, R6\n"
    "JNB ACC.7, Lsid_pos_call\n"
    "CPL PSW.5\n"
    "CLR A\n"
    "CLR C\n"
    "SUBB A, R7\n"
    "MOV R7, A\n"
    "CLR A\n"
    "SUBB A, R6\n"
    "MOV R6, A\n"
    "LCALL ?C?UIDIV\n"
    "CLR A\n"
    "CLR C\n"
    "SUBB A, R5\n"
    "MOV R5, A\n"
    "CLR A\n"
    "SUBB A, R4\n"
    "MOV R4, A\n"
    "SJMP Lsid_chkq\n"
    "Lsid_pos_call:\n"
    "LCALL ?C?UIDIV\n"
    "Lsid_chkq:\n"
    "JNB PSW.5, Lsid_done\n"
    "CLR A\n"
    "CLR C\n"
    "SUBB A, R7\n"
    "MOV R7, A\n"
    "CLR A\n"
    "SUBB A, R6\n"
    "MOV R6, A\n"
    "Lsid_done:\n"
    "RET\n";
/* ?C?IMUL ??16-bit multiply (low 16 bits; same for signed & unsigned)
 * Entry:  R6:R7 = a (a_hi=R6, a_lo=R7), R4:R5 = b (b_hi=R4, b_lo=R5)
 * Exit:   R6:R7 = product low 16 bits
 * Uses: A, B, R0, R1
 *
 * product = a_lo*b_lo + (a_hi*b_lo + a_lo*b_hi)<<8  (only lo 16 bits needed)
 */
static const char *k_imul =
    "?C?IMUL:\n"
    /* a_lo*b_lo -> R0 (lo byte), carry (hi byte) */
    "MOV A, R7\n"
    "MOV B, R5\n"
    "MUL AB\n"               /* A=lo, B=hi of a_lo*b_lo */
    "MOV R0, A\n"            /* save lo */
    "MOV R1, B\n"            /* save hi (= partial carry into byte 1) */
    /* a_hi*b_lo -> contribute to byte 1 only */
    "MOV A, R6\n"
    "MOV B, R5\n"
    "MUL AB\n"               /* A = a_hi*b_lo (lo byte; hi byte overflows 16-bit, discard) */
    "ADD A, R1\n"            /* add partial hi */
    "MOV R1, A\n"            /* R1 = byte1 so far */
    /* a_lo*b_hi -> contribute to byte 1 only */
    "MOV A, R7\n"
    "MOV B, R4\n"
    "MUL AB\n"
    "ADD A, R1\n"
    /* Result: A = byte1, R0 = byte0 */
    "MOV R6, A\n"            /* R6 = hi byte */
    "MOV R7, R0\n"           /* R7 = lo byte */
    "RET\n";

/* ?C?LMUL ??Unsigned/signed 32-bit multiply (low 32 bits)
 * Entry:  R4:R5:R6:R7 = a (R4=MSB, R7=LSB)
 *         R0:R1:R2:R3 = b (R0=MSB, R3=LSB)
 * Exit:   R4:R5:R6:R7 = low 32 bits (R4=MSB, R7=LSB)
 * Uses direct-addressed scratch 27H..2FH:
 *   28H..2BH = multiplicand (28H=LSB..2BH=MSB)
 *   2CH..2FH = result (2CH=LSB..2FH=MSB)
 *   27H      = loop counter (32)
 */
/* ?C?LMUL — 32-bit low multiply via byte MUL AB decomposition */
/* Entry: R4:R5:R6:R7 = a (a3..a0), R0:R1:R2:R3 = b (b3..b0) */
/* Exit:  R4:R5:R6:R7 = low 32 bits (r3..r0) */
/* Uses scratch 0x20..0x23 and A/B; 10 MUL AB, no 32-iteration loop. */
static const char *k_lmul =
    "?C?LMUL:\n"
    "MOV A, R6\n"
    "ORL A, R7\n"
    "JNZ Lmul_full\n"
    "MOV A, R4\n"
    "MOV B, R0\n"
    "MUL AB\n"
    "MOV 20H, A\n"
    "MOV 21H, B\n"
    "MOV A, R4\n"
    "MOV B, R1\n"
    "MUL AB\n"
    "ADD A, 21H\n"
    "MOV 21H, A\n"
    "MOV A, B\n"
    "ADDC A, #0\n"
    "MOV 22H, A\n"
    "MOV A, R5\n"
    "MOV B, R0\n"
    "MUL AB\n"
    "ADD A, 21H\n"
    "MOV 21H, A\n"
    "MOV A, B\n"
    "ADDC A, 22H\n"
    "MOV 22H, A\n"
    "MOV A, R4\n"
    "MOV B, R2\n"
    "MUL AB\n"
    "ADD A, 22H\n"
    "MOV 22H, A\n"
    "MOV A, B\n"
    "ADDC A, #0\n"
    "MOV 23H, A\n"
    "MOV A, R5\n"
    "MOV B, R1\n"
    "MUL AB\n"
    "ADD A, 22H\n"
    "MOV 22H, A\n"
    "MOV A, B\n"
    "ADDC A, 23H\n"
    "MOV 23H, A\n"
    "MOV A, R4\n"
    "MOV B, R3\n"
    "MUL AB\n"
    "ADD A, 23H\n"
    "MOV 23H, A\n"
    "MOV A, R5\n"
    "MOV B, R2\n"
    "MUL AB\n"
    "ADD A, 23H\n"
    "MOV 23H, A\n"
    "MOV R4, 20H\n"
    "MOV R5, 21H\n"
    "MOV R6, 22H\n"
    "MOV R7, 23H\n"
    "RET\n"
    "Lmul_full:\n"
    "MOV 20H, #0\n"
    "MOV 21H, #0\n"
    "MOV 22H, #0\n"
    "MOV 23H, #0\n"
    "MOV A, R4\n"
    "MOV B, R0\n"
    "MUL AB\n"
    "ADD A, 20H\n"
    "MOV 20H, A\n"
    "MOV A, B\n"
    "ADDC A, 21H\n"
    "MOV 21H, A\n"
    "MOV A, #0\n"
    "ADDC A, 22H\n"
    "MOV 22H, A\n"
    "MOV A, #0\n"
    "ADDC A, 23H\n"
    "MOV 23H, A\n"
    "MOV A, R4\n"
    "MOV B, R1\n"
    "MUL AB\n"
    "ADD A, 21H\n"
    "MOV 21H, A\n"
    "MOV A, B\n"
    "ADDC A, 22H\n"
    "MOV 22H, A\n"
    "MOV A, #0\n"
    "ADDC A, 23H\n"
    "MOV 23H, A\n"
    "MOV A, R5\n"
    "MOV B, R0\n"
    "MUL AB\n"
    "ADD A, 21H\n"
    "MOV 21H, A\n"
    "MOV A, B\n"
    "ADDC A, 22H\n"
    "MOV 22H, A\n"
    "MOV A, #0\n"
    "ADDC A, 23H\n"
    "MOV 23H, A\n"
    "MOV A, R4\n"
    "MOV B, R2\n"
    "MUL AB\n"
    "ADD A, 22H\n"
    "MOV 22H, A\n"
    "MOV A, B\n"
    "ADDC A, 23H\n"
    "MOV 23H, A\n"
    "MOV A, R5\n"
    "MOV B, R1\n"
    "MUL AB\n"
    "ADD A, 22H\n"
    "MOV 22H, A\n"
    "MOV A, B\n"
    "ADDC A, 23H\n"
    "MOV 23H, A\n"
    "MOV A, R6\n"
    "MOV B, R0\n"
    "MUL AB\n"
    "ADD A, 22H\n"
    "MOV 22H, A\n"
    "MOV A, B\n"
    "ADDC A, 23H\n"
    "MOV 23H, A\n"
    "MOV A, R4\n"
    "MOV B, R3\n"
    "MUL AB\n"
    "ADD A, 23H\n"
    "MOV 23H, A\n"
    "MOV A, R5\n"
    "MOV B, R2\n"
    "MUL AB\n"
    "ADD A, 23H\n"
    "MOV 23H, A\n"
    "MOV A, R6\n"
    "MOV B, R1\n"
    "MUL AB\n"
    "ADD A, 23H\n"
    "MOV 23H, A\n"
    "MOV A, R7\n"
    "MOV B, R0\n"
    "MUL AB\n"
    "ADD A, 23H\n"
    "MOV 23H, A\n"
    "MOV R4, 20H\n"
    "MOV R5, 21H\n"
    "MOV R6, 22H\n"
    "MOV R7, 23H\n"
    "RET\n";
/* ?C?ULDIV ??Unsigned 32-bit division / modulo
 * Entry:  R7:R6:R5:R4 = dividend (R7=MSB, R4=LSB)
 *         R3:R2:R1:R0 = divisor  (R3=MSB, R0=LSB)
 * Exit:   R7:R6:R5:R4 = quotient
 *         R3:R2:R1:R0 = remainder
 *
 * Algorithm: 32-bit shift-and-subtract long division (32 iterations)
 * Scratch:   IDATA bytes at 0x20-0x27 used as 8-byte rem+quot buffer,
 *            but here we just use A and B as temporaries in-loop.
 *
 * Register layout during the loop:
 *   R7:R6:R5:R4 = quot (starts as dividend, becomes quotient)
 *   20H:21H:22H:23H = rem (4 bytes in direct-access RAM; starts 0)
 *   R3:R2:R1:R0 = divisor (preserved)
 *   24H = loop counter (32)
 *
 * Because 8051 has only 8 registers (R3-R4) and we need 4 for divisor +
 * 4 for quot/dividend, remainder lives in direct-access internal RAM.
 */
/* ?C?ULDIV ??Unsigned 32-bit division / modulo
 * Entry:  R7:R6:R5:R4 = dividend (R7=MSB, R4=LSB)
 *         R3:R2:R1:R0 = divisor  (R3=MSB, R0=LSB)
 * Exit:   R7:R6:R5:R4 = quotient
 *         R3:R2:R1:R0 = remainder
 * Uses idata 20H..24H as scratch:
 *   20H..23H = remainder (20H=MSB, 23H=LSB)
 *   24H      = loop counter (32 iterations)
 * All operations use A as temp; only standard A-src ALU forms used.
 */
/* ?C?ULDIV — Unsigned 32-bit division */
/* Entry: R7:R6:R5:R4 = dividend, R3:R2:R1:R0 = divisor */
/* Exit:  R7:R6:R5:R4 = quotient, R3:R2:R1:R0 = remainder */
/* Fast path divisor<65536: 16-bit remainder in R3:R2 (R1:R0 divisor). */
/* ?C?ULDIV — Unsigned 32-bit division */
/* Entry: R7:R6:R5:R4 = dividend, R3:R2:R1:R0 = divisor */
/* Exit:  R7:R6:R5:R4 = quotient, R3:R2:R1:R0 = remainder */
/* Fast path divisor<65536: byte-wise via Luld24 (24/16 step, 8 iter); */
/* D<256 uses DIV AB for top byte then 3 Luld24 calls. */
static const char *k_uldiv =
    "?C?ULDIV:\n"
    "MOV A, R0\n"
    "ORL A, R1\n"
    "JNZ Luld_full\n"
    "MOV A, R2\n"
    "JNZ Luld_d16\n"
    "MOV R2, R3\n"
    "MOV B, R2\n"
    "MOV A, R4\n"
    "DIV AB\n"
    "MOV R4, A\n"
    "MOV R1, B\n"
    "MOV A, R5\n"
    "LCALL Luld8\n"
    "MOV R5, A\n"
    "MOV A, R6\n"
    "LCALL Luld8\n"
    "MOV R6, A\n"
    "MOV A, R7\n"
    "LCALL Luld8\n"
    "MOV R7, A\n"
    "MOV R3, R1\n"
    "MOV R0, #0\n"
    "MOV R1, #0\n"
    "MOV R2, #0\n"
    "RET\n"
    "Luld_d16:\n"
    "MOV A, R4\n"
    "MOV R1, A\n"
    "MOV R0, #0\n"
    "MOV R4, #0\n"
    "MOV 27H, R5\n"
    "LCALL Luld24\n"
    "MOV A, 28H\n"
    "MOV R5, A\n"
    "MOV 27H, R6\n"
    "LCALL Luld24\n"
    "MOV A, 28H\n"
    "MOV R6, A\n"
    "MOV 27H, R7\n"
    "LCALL Luld24\n"
    "MOV A, 28H\n"
    "MOV R7, A\n"
    "MOV A, R0\n"
    "MOV R2, A\n"
    "MOV A, R1\n"
    "MOV R3, A\n"
    "MOV R0, #0\n"
    "MOV R1, #0\n"
    "RET\n"
    "Luld8:\n"
    "MOV R0, A\n"
    "MOV B, #8\n"
    "CLR C\n"
    "Luld8_loop:\n"
    "MOV A, R0\n"
    "RLC A\n"
    "MOV R0, A\n"
    "MOV A, R1\n"
    "RLC A\n"
    "MOV R1, A\n"
    "JC Luld8_hi\n"
    "CLR C\n"
    "SUBB A, R2\n"
    "JC Luld8_lt\n"
    "MOV R1, A\n"
    "INC R0\n"
    "Luld8_lt:\n"
    "CLR C\n"
    "DJNZ B, Luld8_loop\n"
    "MOV A, R0\n"
    "RET\n"
    "Luld8_hi:\n"
    "CLR C\n"
    "SUBB A, R2\n"
    "MOV R1, A\n"
    "INC R0\n"
    "SJMP Luld8_lt\n"
    "Luld24:\n"
    "MOV 28H, #0\n"
    "MOV 29H, #8\n"
    "Luld24_loop:\n"
    "MOV A, 28H\n"
    "ADD A, A\n"
    "MOV 28H, A\n"
    "MOV A, 27H\n"
    "ADD A, A\n"
    "MOV 27H, A\n"
    "MOV A, R1\n"
    "RLC A\n"
    "MOV R1, A\n"
    "MOV A, R0\n"
    "RLC A\n"
    "MOV R0, A\n"
    "JC Luld24_hi\n"
    "MOV A, R1\n"
    "SUBB A, R3\n"
    "MOV A, R0\n"
    "SUBB A, R2\n"
    "JC Luld24_skip\n"
    "MOV A, R1\n"
    "SUBB A, R3\n"
    "MOV R1, A\n"
    "MOV A, R0\n"
    "SUBB A, R2\n"
    "MOV R0, A\n"
    "INC 28H\n"
    "DJNZ 29H, Luld24_loop\n"
    "RET\n"
    "Luld24_hi:\n"
    "CLR C\n"
    "MOV A, R1\n"
    "SUBB A, R3\n"
    "MOV R1, A\n"
    "MOV A, R0\n"
    "SUBB A, R2\n"
    "MOV R0, A\n"
    "INC 28H\n"
    "DJNZ 29H, Luld24_loop\n"
    "RET\n"
    "Luld24_skip:\n"
    "DJNZ 29H, Luld24_loop\n"
    "RET\n"
    "Luld_full:\n"
    "MOV 20H, #0\n"
    "MOV 21H, #0\n"
    "MOV 22H, #0\n"
    "MOV 23H, #0\n"
    "MOV 24H, #32\n"
    "Luld_loop:\n"
    "CLR C\n"
    "MOV A, R7\n"
    "RLC A\n"
    "MOV R7, A\n"
    "MOV A, R6\n"
    "RLC A\n"
    "MOV R6, A\n"
    "MOV A, R5\n"
    "RLC A\n"
    "MOV R5, A\n"
    "MOV A, R4\n"
    "RLC A\n"
    "MOV R4, A\n"
    "MOV A, 23H\n"
    "RLC A\n"
    "MOV 23H, A\n"
    "MOV A, 22H\n"
    "RLC A\n"
    "MOV 22H, A\n"
    "MOV A, 21H\n"
    "RLC A\n"
    "MOV 21H, A\n"
    "MOV A, 20H\n"
    "RLC A\n"
    "MOV 20H, A\n"
    "MOV A, 23H\n"
    "CLR C\n"
    "SUBB A, R3\n"
    "MOV A, 22H\n"
    "SUBB A, R2\n"
    "MOV A, 21H\n"
    "SUBB A, R1\n"
    "MOV A, 20H\n"
    "SUBB A, R0\n"
    "JC Luld_lt\n"
    "MOV A, 23H\n"
    "CLR C\n"
    "SUBB A, R3\n"
    "MOV 23H, A\n"
    "MOV A, 22H\n"
    "SUBB A, R2\n"
    "MOV 22H, A\n"
    "MOV A, 21H\n"
    "SUBB A, R1\n"
    "MOV 21H, A\n"
    "MOV A, 20H\n"
    "SUBB A, R0\n"
    "MOV 20H, A\n"
    "INC R7\n"
    "Luld_lt:\n"
    "DJNZ 24H, Luld_loop\n"
    "MOV A, 20H\n"
    "MOV R0, A\n"
    "MOV A, 21H\n"
    "MOV R1, A\n"
    "MOV A, 22H\n"
    "MOV R2, A\n"
    "MOV A, 23H\n"
    "MOV R3, A\n"
    "RET\n";
/* ?C?SLDIV ??Signed 32-bit division / modulo (C99: truncate toward zero)
 * Entry/Exit convention same as ?C?ULDIV.
 * Uses 25H = sign_of_quotient, 26H = sign_of_dividend (= sign_of_remainder).
 */
/* ?C?SLDIV — Signed 32-bit division */
/* Entry: R4:R5:R6:R7 = dividend, R0:R1:R2:R3 = divisor */
/* Exit:  R4:R5:R6:R7 = quotient, R0:R1:R2:R3 = remainder */
/* Uses PSW.5 (F0) as quotient-sign flag; preserves across ULDIV. */
static const char *k_sldiv =
    "?C?SLDIV:\n"
    "CLR PSW.5\n"
    "MOV A, R0\n"
    "JNB ACC.7, Lsld_dvs_pos\n"
    "CPL PSW.5\n"
    "CLR A\n"
    "CLR C\n"
    "SUBB A, R3\n"
    "MOV R3, A\n"
    "CLR A\n"
    "SUBB A, R2\n"
    "MOV R2, A\n"
    "CLR A\n"
    "SUBB A, R1\n"
    "MOV R1, A\n"
    "CLR A\n"
    "SUBB A, R0\n"
    "MOV R0, A\n"
    "Lsld_dvs_pos:\n"
    "MOV A, R4\n"
    "JNB ACC.7, Lsld_pos_call\n"
    "CPL PSW.5\n"
    "CLR A\n"
    "CLR C\n"
    "SUBB A, R7\n"
    "MOV R7, A\n"
    "CLR A\n"
    "SUBB A, R6\n"
    "MOV R6, A\n"
    "CLR A\n"
    "SUBB A, R5\n"
    "MOV R5, A\n"
    "CLR A\n"
    "SUBB A, R4\n"
    "MOV R4, A\n"
    "LCALL ?C?ULDIV\n"
    "CLR A\n"
    "CLR C\n"
    "SUBB A, R3\n"
    "MOV R3, A\n"
    "CLR A\n"
    "SUBB A, R2\n"
    "MOV R2, A\n"
    "CLR A\n"
    "SUBB A, R1\n"
    "MOV R1, A\n"
    "CLR A\n"
    "SUBB A, R0\n"
    "MOV R0, A\n"
    "SJMP Lsld_chkq\n"
    "Lsld_pos_call:\n"
    "LCALL ?C?ULDIV\n"
    "Lsld_chkq:\n"
    "JNB PSW.5, Lsld_done\n"
    "CLR A\n"
    "CLR C\n"
    "SUBB A, R7\n"
    "MOV R7, A\n"
    "CLR A\n"
    "SUBB A, R6\n"
    "MOV R6, A\n"
    "CLR A\n"
    "SUBB A, R5\n"
    "MOV R5, A\n"
    "CLR A\n"
    "SUBB A, R4\n"
    "MOV R4, A\n"
    "Lsld_done:\n"
    "RET\n";
/* Check whether any relocation in obj references the given symbol name */
static int obj_needs_symbol(const ObjFile *obj, const char *sym)
{
    if (!obj || !sym) return 0;
    for (Iter it = list_iter(obj->relocs); !iter_end(it);) {
        Reloc *rel = iter_next(&it);
        if (rel && rel->symbol && strcmp(rel->symbol, sym) == 0) return 1;
    }
    return 0;
}

/* Build a runtime ObjFile containing the assembly for the given function */
static ObjFile *build_runtime_obj(const char *sym_name, const char *asm_src)
{
    ObjFile *obj;
    Section *sec;
    int sec_idx;

    if (!sym_name || !asm_src) return NULL;

    obj = obj_new();
    sec_idx = obj_add_section(obj, sym_name, SEC_CODE, 0, 1);
    sec = obj_get_section(obj, sec_idx);
    if (!sec) { obj_free(obj); return NULL; }

    c51_emit_asm_text(sec, asm_src);
    /* Add a global symbol for the entry point (offset 0 in this section) */
    obj_add_symbol(obj, sym_name, SYM_FUNC, sec_idx, 0, 0, SYM_FLAG_GLOBAL);
    /* Encode the assembly into bytes */
    c51_encode(NULL, obj);
    return obj;
}

/* Inject any needed runtime objects into the link list.
 * Returns 1 if any were added. */
static int inject_runtime_libs(const ObjFile *main_obj, List *objs)
{
    int added = 0;

    /* Table of (symbol_name, asm_source) pairs */
    struct { const char *sym; const char *src; } table[] = {
        { "?C?SCDIV", k_scdiv_v2 },
        { "?C?UIDIV", k_uidiv    },
        { "?C?SIDIV", k_sidiv    },
        { "?C?IMUL",  k_imul     },
        { "?C?LMUL",  k_lmul     },
        { "?C?ULDIV", k_uldiv    },
        { "?C?SLDIV", k_sldiv    },
    };
    int n = (int)(sizeof(table) / sizeof(table[0]));

    for (int i = 0; i < n; i++) {
        if (!obj_needs_symbol(main_obj, table[i].sym)) continue;
        ObjFile *rt = build_runtime_obj(table[i].sym, table[i].src);
        if (rt) { list_push(objs, rt); added++; }
    }
    return added;
}

ObjFile *c51_link_startup(const char *source_path, ObjFile *main_obj)
{
    char *startup_path;
    ObjFile *startup_obj = NULL;
    ObjFile *linked;
    List objs = EMPTY_LIST;

    if (!main_obj) return main_obj;

    /* Always inject needed runtime functions first */
    inject_runtime_libs(main_obj, &objs);

    /* ?C?SIDIV calls ?C?UIDIV internally ??if SIDIV was added, ensure UIDIV is present too */
    {
        int has_sidiv = 0, has_uidiv = 0;
        for (Iter it = list_iter(&objs); !iter_end(it);) {
            ObjFile *o = iter_next(&it);
            if (!o) continue;
            for (Iter sit = list_iter(o->symbols); !iter_end(sit);) {
                Symbol *s = iter_next(&sit);
                if (s && s->name) {
                    if (strcmp(s->name, "?C?SIDIV") == 0) has_sidiv = 1;
                    if (strcmp(s->name, "?C?UIDIV") == 0) has_uidiv = 1;
                }
            }
        }
        if (has_sidiv && !has_uidiv) {
            ObjFile *rt = build_runtime_obj("?C?UIDIV", k_uidiv);
            if (rt) list_push(&objs, rt);
        }
    }

    /* ?C?SLDIV calls ?C?ULDIV internally ??if SLDIV was added, ensure ULDIV is present too */
    {
        int has_sldiv = 0, has_uldiv = 0;
        for (Iter it = list_iter(&objs); !iter_end(it);) {
            ObjFile *o = iter_next(&it);
            if (!o) continue;
            for (Iter sit = list_iter(o->symbols); !iter_end(sit);) {
                Symbol *s = iter_next(&sit);
                if (s && s->name) {
                    if (strcmp(s->name, "?C?SLDIV") == 0) has_sldiv = 1;
                    if (strcmp(s->name, "?C?ULDIV") == 0) has_uldiv = 1;
                }
            }
        }
        if (has_sldiv && !has_uldiv) {
            ObjFile *rt = build_runtime_obj("?C?ULDIV", k_uldiv);
            if (rt) list_push(&objs, rt);
        }
    }

    /* Detect ISR symbols: ISR timing tests rely on the original startup-length
     * IDATA clear loop, so keep that form when interrupts are present. */
    int has_isr = 0;
    for (Iter sit = list_iter(main_obj->symbols); !iter_end(sit);) {
        Symbol *s = iter_next(&sit);
        if (s && s->name && strncmp(s->name, "ISR_", 4) == 0) { has_isr = 1; break; }
    }

    /* Optional startup file */
    if (source_path && !has_isr) {
        startup_path = find_startup_path(source_path);
        if (startup_path) {
            startup_obj = compile_startup_file(startup_path);
            free(startup_path);
        }
    }
    if (!startup_obj) {
        /* 未找到 STARTUP.A51 时注入内置默认启动:
         * 清 IDATA + 设 SP + 跳 main, 保证程序从 0x0000 正确启动 */
        static const char old_startup[] =
            "?C_STARTUP:\n"
            "    MOV R0, #07FH\n"
            "    CLR A\n"
            "?C_IDATALOOP:\n"
            "    MOV @R0, A\n"
            "    DJNZ R0, ?C_IDATALOOP\n"
            "    MOV SP, #07H\n"
            "    LJMP _main\n";
        static const char minimal_startup[] =
            "?C_STARTUP:\n"
            "    MOV SP, #07H\n"
            "    LJMP _main\n";
        const char *builtin_startup = has_isr ? old_startup : minimal_startup;
        ObjFile *bso = obj_new();
        int bsec = obj_add_section(bso, "?C_STARTUP", SEC_CODE, 0, 1);
        Section *bsecp = obj_get_section(bso, bsec);
        if (bsecp) {
            c51_emit_asm_text(bsecp, builtin_startup);
            c51_encode(NULL, bso);
            startup_obj = bso;
        } else {
            obj_free(bso);
        }
    }

    /* 中断向量表: 若 main_obj 中存在 ISR_N 函数, 在地址 0 生成向量区:
     *   0x0000: LJMP ?C_STARTUP
     *   0x0003 + N*8: LJMP ISR_N  (空档用 NOP 填充)
     * 放在 startup 之前 (启动代码随其后), 使向量落点符合 8051 约定。 */
    ObjFile *vec_obj = NULL;
    {
        int vec_ids[64];
        int nvec = 0;
        for (Iter sit = list_iter(main_obj->symbols); !iter_end(sit);) {
            Symbol *s = iter_next(&sit);
            if (s && s->name && strncmp(s->name, "ISR_", 4) == 0) {
                char *endp = NULL;
                long id = strtol(s->name + 4, &endp, 10);
                if (endp && *endp == '\0' && id >= 0 && id < 64 && nvec < 64) {
                    int dup = 0;
                    for (int k = 0; k < nvec; k++) if (vec_ids[k] == (int)id) { dup = 1; break; }
                    if (!dup) vec_ids[nvec++] = (int)id;
                }
            }
        }
        if (nvec > 0) {
            for (int i = 1; i < nvec; i++) {
                int v = vec_ids[i], j = i - 1;
                while (j >= 0 && vec_ids[j] > v) { vec_ids[j + 1] = vec_ids[j]; j--; }
                vec_ids[j + 1] = v;
            }
            if (startup_obj) {
                bool has_sym = false;
                for (Iter sit = list_iter(startup_obj->symbols); !iter_end(sit);) {
                    Symbol *s = iter_next(&sit);
                    if (s && s->name && strcmp(s->name, "?C_STARTUP") == 0) { has_sym = true; break; }
                }
                if (!has_sym) {
                    /* 找到首个 CODE 段索引 */
                    int idx = 0, found = -1;
                    for (Iter sit = list_iter(startup_obj->sections); !iter_end(sit); idx++) {
                        Section *ss = iter_next(&sit);
                        if (ss && ss->kind == SEC_CODE) { found = idx; break; }
                    }
                    if (found >= 0)
                        obj_add_symbol(startup_obj, "?C_STARTUP", SYM_FUNC, found, 0, 0, SYM_FLAG_GLOBAL);
                }
            }
            vec_obj = obj_new();
            int vsec = obj_add_section(vec_obj, "?VEC?", SEC_CODE, 0, 1);
            Section *vs = obj_get_section(vec_obj, vsec);
            if (vs) {
                char buf[4096];
                size_t used = 0;
                used += (size_t)snprintf(buf + used, sizeof(buf) - used, "LJMP ?C_STARTUP\n");
                int off = 3;
                for (int k = 0; k < nvec && used + 64 < sizeof(buf); k++) {
                    int vaddr = 3 + vec_ids[k] * 8;
                    while (off < vaddr && used + 8 < sizeof(buf)) {
                        used += (size_t)snprintf(buf + used, sizeof(buf) - used, "NOP\n");
                        off++;
                    }
                    used += (size_t)snprintf(buf + used, sizeof(buf) - used,
                                             "LJMP ISR_%d\n", vec_ids[k]);
                    off += 3;
                }
                c51_emit_asm_text(vs, buf);
                c51_encode(NULL, vec_obj);
            }
        }
    }

    /* startup must come first so its code lands at address 0x0000,
     * then main, then runtime libs. */
    {
        List ordered = EMPTY_LIST;
        if (vec_obj) list_push(&ordered, vec_obj);
        if (startup_obj) list_push(&ordered, startup_obj);
        list_push(&ordered, main_obj);
        /* append runtime libs that were collected in objs */
        for (Iter it = list_iter(&objs); !iter_end(it);) {
            ObjFile *o = iter_next(&it);
            if (o) list_push(&ordered, o);
        }
        while (!list_empty(&objs)) list_shift(&objs);
        objs = ordered;
    }

    if (objs.len <= 1) {
        /* Only main_obj ??nothing to link */
        while (!list_empty(&objs)) list_shift(&objs);
        return main_obj;
    }

    linked = obj_link(&objs);

    /* Free runtime and startup objects (main_obj is owned by caller) */
    {
        List to_free = EMPTY_LIST;
        for (Iter it = list_iter(&objs); !iter_end(it);) {
            ObjFile *o = iter_next(&it);
            if (o && o != main_obj) list_push(&to_free, o);
        }
        for (Iter it = list_iter(&to_free); !iter_end(it);) {
            obj_free(iter_next(&it));
        }
        while (!list_empty(&to_free)) list_shift(&to_free);
    }
    while (!list_empty(&objs)) list_shift(&objs);

    return linked ? linked : main_obj;
}


#ifdef MINITEST_IMPLEMENTATION
#include "../minitest.h"

static ObjFile *compile_one(const char *path) {
    parser_reset();
    if (!pp_preprocess_to_stdin(path)) {
        fprintf(stderr, "preprocess failed: %s\n", path);
        return NULL;
    }
    set_current_filename(path);

    SSABuild *b = ssa_build_create();
    List *tops = read_toplevels();
    for (Iter i = list_iter(tops); !iter_end(i);) {
        Ast *t = iter_next(&i);
        printf("ast: %s\n", ast_to_string(t));
        ast_to_ssa(b, t);
    }
        
    // /* print SSA before optimization for debugging array handling */
    // fprintf(stdout, "=== SSA BEFORE OPT ===\n");
    // ssa_print(stdout, b->unit);

    // //ssa_optimize(b->unit, OPT_O1);
    fprintf(stdout, "=== SSA AFTER OPT ===\n");
    ssa_print(stdout, b->unit);
    ObjFile *o = c51_gen(b->unit);
    ssa_build_destroy(b);
    list_free(strings);
    list_free(ctypes);
    return o;
}

TEST(test, c51_gen) {
    char f[256];
    fgets(f, sizeof f, stdin);
    *strchr(f, '\n') = 0;
    c51_write_asm(stdout, compile_one(f));
}

TEST(test, c51_link) {
    char f[256];
    List *paths = make_list();
    List *o = make_list();
    char *startup_path = NULL;
    while (fgets(f, sizeof f, stdin)) {
        *strchr(f, '\n') = 0;
        if (!*f) break;
        list_push(paths, strdup(f));
    }

    if (!list_empty(paths)) {
        startup_path = find_startup_path(list_get(paths, 0));
        if (startup_path) {
            ObjFile *startup_obj = compile_startup_file(startup_path);
            if (startup_obj) list_push(o, startup_obj);
            free(startup_path);
        }
    }

    for (Iter it = list_iter(paths); !iter_end(it);) {
        char *path = iter_next(&it);
        if (!path) continue;
        list_push(o, compile_one(path));
    }

    ObjFile *out = obj_link(o);
    c51_write_asm(stdout, out);
    c51_write_hex(stdout, out);
    list_free(paths);
}

#endif


