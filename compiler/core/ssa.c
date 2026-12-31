#include "ssa.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <assert.h>

typedef struct {
    char      *var;
    ValueName  phi;
} IncompletePhi;

typedef struct CFContext {
    Block *break_target;
    Block *continue_target;
    struct CFContext *parent;
} CFContext;

typedef struct {
    ValueName old_val;
    ValueName new_val;
} PendingReplace;

static Dict *current_label_blocks = NULL;

static void* ssa_alloc(size_t size) {
    void *p = malloc(size);
    if (!p) {
        fprintf(stderr, "SSA: out of memory\n");
        exit(1);
    }
    memset(p, 0, size);
    return p;
}

static char* ssa_strdup(const char *s) {
    if (!s) return NULL;
    size_t len = strlen(s) + 1;
    char *d = ssa_alloc(len);
    memcpy(d, s, len);
    return d;
}

static ValueName ssa_new_value(SSABuild *b) {
    return ++b->next_value;  // 从1开始，0表示undef
}

static ValueName gen_expr(SSABuild *b, Ast *ast);
static void emit_struct_init_runtime(SSABuild *b, ValueName base, Ctype *type, Ast *init);
static void emit_array_init_runtime(SSABuild *b, ValueName base, Ctype *type, Ast *init);
static ValueName ssa_build_const(SSABuild *b, int64_t val);
static ValueName ssa_build_const_t(SSABuild *b, int64_t val, Ctype *type);
static ValueName ssa_build_offset(SSABuild *b, ValueName ptr, ValueName idx, int elem_size);
static void ssa_build_store(SSABuild *b, ValueName ptr, ValueName val, Ctype *mem_type);
static ValueName ssa_build_load(SSABuild *b, ValueName ptr, Ctype *type, Ctype *mem_type);
static void emit_struct_copy(SSABuild *b, ValueName dst, ValueName src, int size);
static void fill_struct_init_bytes(unsigned char *buf, Ctype *type, List *items, List *relocs);
static ValueName gen_type_cast(SSABuild *b, ValueName val, Ctype *from, Ctype *to);
static bool is_const(List *consts, ValueName val);
static int64_t get_const_val(List *consts, ValueName val);


static Instr* ssa_make_instr(SSABuild *b, IrOp op) {
    Instr *i = ssa_alloc(sizeof(Instr));
    i->op = op;
    i->args = make_list();
    i->labels = make_list();
    return i;
}

static void ssa_add_arg(Instr *i, ValueName val) {
    ValueName *p = ssa_alloc(sizeof(ValueName));
    *p = val;
    list_push(i->args, p);
}

static void ssa_add_label(Instr *i, const char *label) {
    list_push(i->labels, ssa_strdup(label));
}

static void ssa_emit(SSABuild *b, Instr *i) {
    if (!b->cur_block) return;
    list_push(b->cur_block->instrs, i);
    if (i->op == IROP_PHI) {
        list_push(b->cur_block->phis, i);
    }
}

static bool block_has_terminator(Block *blk) {
    if (!blk || !blk->instrs || blk->instrs->len == 0) return false;
    /* 跳过尾部 NOP (如被 ssa_try_remove_trivial_phi 置 NOP 的 phi) */
    Instr *last = NULL;
    for (Iter it = list_iter(blk->instrs); !iter_end(it);) {
        Instr *i = iter_next(&it);
        if (i && i->op != IROP_NOP) last = i;
    }
    if (!last) return false;
    return last->op == IROP_JMP || last->op == IROP_BR || last->op == IROP_RET;
}

static Block* ssa_build_block(SSABuild *b) {
    Block *blk = ssa_alloc(sizeof(Block));
    blk->id = b->next_block++;
    blk->preds = make_list();
    blk->instrs = make_list();
    blk->phis = make_list();
    blk->var_map = make_dict(NULL);
    blk->incomplete = make_list();
    
    if (b->cur_func) {
        list_push(b->cur_func->blocks, blk);
    }
    return blk;
}

static Block *ssa_get_or_create_label_block(SSABuild *b, const char *label) {
    if (!b || !label) return NULL;
    if (!current_label_blocks)
        current_label_blocks = make_dict(NULL);
    Block *blk = dict_get(current_label_blocks, (char *)label);
    if (blk) return blk;
    blk = ssa_build_block(b);
    dict_put(current_label_blocks, ssa_strdup(label), blk);
    return blk;
}

void ssa_build_position(SSABuild *b, Block *blk) {
    b->cur_block = blk;
}

static void ssa_add_pred(Block *blk, Block *pred) {
    if (!blk || !pred) return;
    for (Iter it = list_iter(blk->preds); !iter_end(it);) {
        Block *p = iter_next(&it);
        if (p == pred) return;
    }
    list_push(blk->preds, pred);
}

void ssa_build_write(SSABuild *b, const char *var, ValueName val) {
    if (!b->cur_block) return;
    // 先删除已存在的条目，避免dict_get返回旧值
    dict_remove(b->cur_block->var_map, (char*)var);
        ValueName *p = ssa_alloc(sizeof(ValueName));
        *p = val;
        dict_put(b->cur_block->var_map, ssa_strdup(var), p);
}

static ValueName ssa_read_recursive(SSABuild *b, const char *var, Block *blk);

static ValueName ssa_build_read(SSABuild *b, const char *var) {
    if (!b->cur_block) return 0;
    
    // 1. 当前块有定义？
    ValueName *p = dict_get(b->cur_block->var_map, (char*)var);
    if (p) return *p;
    
    // 2. 递归查找
    return ssa_read_recursive(b, var, b->cur_block);
}

static ValueName ssa_add_phi_operands(SSABuild *b, const char *var, Instr *phi, Block *blk);
static ValueName ssa_try_remove_trivial_phi(SSABuild *b, Instr *phi);

static ValueName ssa_read_recursive(SSABuild *b, const char *var, Block *blk) {
    ValueName val;
    
    // 检查var_map中是否已有值（可能是之前创建的phi占位符）
    ValueName *existing = dict_get(blk->var_map, (char*)var);
    if (existing) {
        return *existing;
    }
    
    // 单前驱：直接读取前驱，不创建phi（即使未密封）
    if (blk->preds->len == 1) {
        Block *pred = list_get(blk->preds, 0);
        Block *saved = b->cur_block;
        b->cur_block = pred;
        val = ssa_build_read(b, var);
        b->cur_block = saved;
    }
    else if (!blk->sealed) {
        // 多前驱且未密封：创建不完整Phi
        Instr *phi = ssa_make_instr(b, IROP_PHI);
        phi->dest = ssa_new_value(b);
        ssa_emit(b, phi);
        
        IncompletePhi *inc = ssa_alloc(sizeof(IncompletePhi));
        inc->var = ssa_strdup(var);
        inc->phi = phi->dest;
        list_push(blk->incomplete, inc);
        
        ssa_build_write(b, var, phi->dest);
        val = phi->dest;
    }
    else {
        // 多前驱：创建Phi
        Instr *phi = ssa_make_instr(b, IROP_PHI);
        phi->dest = ssa_new_value(b);
        ssa_emit(b, phi);
        ssa_build_write(b, var, phi->dest);
        
        val = ssa_add_phi_operands(b, var, phi, blk);
    }
    
    ssa_build_write(b, var, val);
    return val;
}

static ValueName ssa_add_phi_operands(SSABuild *b, const char *var, Instr *phi, Block *blk) {
    // 收集有效的前驱（排除在读取时会递归回到当前块的前驱）
    List *valid_preds = make_list();
    List *valid_vals = make_list();
    
    for (Iter it = list_iter(blk->preds); !iter_end(it);) {
        Block *pred = iter_next(&it);
        
        Block *saved = b->cur_block;
        b->cur_block = pred;
        ValueName val = ssa_build_read(b, var);
        b->cur_block = saved;
        
        // 如果读取到了 phi 节点自身，说明这个前驱在循环中还未定义该变量
        // 跳过这个前驱，不添加其操作数 (误删会引入自引用边 → 优化器误判)
        if (val == phi->dest) {
            continue;
        }
        
        list_push(valid_preds, pred);
        ValueName *vp = ssa_alloc(sizeof(ValueName));
        *vp = val;
        list_push(valid_vals, vp);
    }
    
    // 只添加有效前驱的操作数
    for (int i = 0; i < valid_preds->len; i++) {
        Block *pred = list_get(valid_preds, i);
        ValueName *val = list_get(valid_vals, i);
        
        ssa_add_arg(phi, *val);
        
        char label[32];
        snprintf(label, sizeof(label), "block%u", pred->id);
        ssa_add_label(phi, label);
    }
    
    // 如果没有添加任何操作数，添加一个默认值（undef）
    if (phi->args->len == 0) {
        // 这种情况不应该发生，但为了安全起见
        ssa_add_arg(phi, 0);
        ssa_add_label(phi, "undef");
    }
    
    return ssa_try_remove_trivial_phi(b, phi);
}

static void replace_uses(SSABuild *b, ValueName old_val, ValueName new_val) {
    for (Iter it = list_iter(b->cur_func->blocks); !iter_end(it);) {
        Block *blk = iter_next(&it);
        for (Iter jt = list_iter(blk->instrs); !iter_end(jt);) {
            Instr *inst = iter_next(&jt);
            for (int i = 0; i < inst->args->len; i++) {
                ValueName *arg = list_get(inst->args, i);
                if (*arg == old_val) {
                    *arg = new_val;
                }
            }
        }
    }
}

static ValueName ssa_try_remove_trivial_phi(SSABuild *b, Instr *phi) {
    ValueName same = 0;
    bool has_same = false;
    
    for (int i = 0; i < phi->args->len; i++) {
        ValueName *p = list_get(phi->args, i);
        ValueName val = *p;
        
        if (val == phi->dest) continue;
        
        if (!has_same) {
            same = val;
            has_same = true;
        } else if (same != val) {
            return phi->dest;
        }
    }
    
    if (has_same) {
        /* 记录延迟替换: phi 的 use 可能在其 seal 之后才发射, 立即 replace_uses
         * 会漏掉后续指令 → 引用已 NOP 的 phi dest (0042-prime 悬空值死循环) */
        if (b->pending_replace) {
            PendingReplace *pr = ssa_alloc(sizeof(PendingReplace));
            pr->old_val = phi->dest;
            pr->new_val = same;
            list_push(b->pending_replace, pr);
        }
        replace_uses(b, phi->dest, same);
        phi->op = IROP_NOP;
        /* 必须清掉 phi 的标签/操作数: phi 的 labels 是前驱块标签,
         * 残留的 NOP 会被 rebuild_preds / pass_block_merge 当作终止指令
         * 读取, 产生幻影 CFG 边 (bug-1292721 死循环根因). */
        if (phi->args) list_clear(phi->args);
        if (phi->labels) list_clear(phi->labels);
        return same;
    }
    return 0;
}

static void ssa_build_seal(SSABuild *b, Block *blk) {
    if (!blk || blk->sealed) return;
    blk->sealed = true;
    
    // 第一轮：处理所有前驱都已sealed的phi，跳过未sealed前驱的phi
    // 这些会在对应的前驱sealed后被处理
    for (Iter it = list_iter(blk->incomplete); !iter_end(it);) {
        IncompletePhi *inc = iter_next(&it);
        
        bool found = false;
        for (Iter jt = list_iter(blk->phis); !iter_end(jt);) {
            Instr *phi = iter_next(&jt);
            if (phi->dest == inc->phi && phi->args->len == 0) {
                ValueName resolved = ssa_add_phi_operands(b, inc->var, phi, blk);
                /* 同步 var_map (仅当仍指向 phi 时): do-while 等结构中块内可能
                 * 已有更新的写 (0008-dowhilestmt: b1 内 x=x-1 写 v4, phi 是 v2),
                 * 盲目覆盖会把新值打回 phi → ret 读到旧值 */
                ValueName *cur = dict_get(blk->var_map, (char *)inc->var);
                if (cur && *cur == phi->dest) {
                    *cur = resolved;
                }
                found = true;
                break;
            }
        }
    }
}

static void ssa_apply_pending_replacements(SSABuild *b) {
    if (!b || !b->pending_replace || b->pending_replace->len == 0) return;
    for (Iter it = list_iter(b->pending_replace); !iter_end(it);) {
        PendingReplace *pr = iter_next(&it);
        replace_uses(b, pr->old_val, pr->new_val);
        /* 同步修正所有块 var_map: 后续读取经 var_map 拿到已解析值 */
        for (Iter jt = list_iter(b->cur_func->blocks); !iter_end(jt);) {
            Block *blk = iter_next(&jt);
            if (!blk->var_map) continue;
            for (Iter kt = list_iter(blk->var_map->list); !iter_end(kt);) {
                DictEntry *e = iter_next(&kt);
                if (!e || !e->val) continue;
                if (*(ValueName *)e->val == pr->old_val)
                    *(ValueName *)e->val = pr->new_val;
            }
        }
    }
    list_clear(b->pending_replace);
}

static void ssa_build_push_cf(SSABuild *b, Block *brk, Block *cont) {
    CFContext *ctx = ssa_alloc(sizeof(CFContext));
    ctx->break_target = brk;
    ctx->continue_target = cont;
    ctx->parent = b->cf_ctx;
    b->cf_ctx = ctx;
}

static void ssa_build_pop_cf(SSABuild *b) {
    if (b->cf_ctx) {
        CFContext *p = b->cf_ctx;
        b->cf_ctx = p->parent;
        free(p);
    }
}

static Block* ssa_build_get_break(SSABuild *b) {
    return b->cf_ctx ? b->cf_ctx->break_target : NULL;
}

static Block* ssa_build_get_continue(SSABuild *b) {
    return b->cf_ctx ? b->cf_ctx->continue_target : NULL;
}

SSABuild* ssa_build_create(void) {
    SSABuild *b = ssa_alloc(sizeof(SSABuild));
    b->unit = ssa_alloc(sizeof(SSAUnit));
    b->unit->funcs = make_list();
    b->unit->globals = make_list();
    b->unit->asm_blocks = make_list();
    b->taken_addr = make_dict(NULL);
    b->pending_replace = make_list();
    return b;
}

/* counter for synthesized global initializers */
static int __init_arr_counter = 0;

// 添加全局变量到SSA Unit
void ssa_add_global(SSABuild *b, const char *name, Ctype *type, long init_value, bool has_init,
                    Instr *init_instr,
                    bool is_static, bool is_extern) {
    if (!b || !b->unit) return;
    GlobalVar *gvar = ssa_alloc(sizeof(GlobalVar));
    gvar->name = ssa_strdup(name);
    gvar->type = type;
    gvar->init_value = init_value;
    gvar->has_init = has_init;
    gvar->init_instr = init_instr;
    gvar->is_static = is_static;
    gvar->is_extern = is_extern;
    list_push(b->unit->globals, gvar);
}

static void write_scalar_bytes(unsigned char *buf, int offset, int size, long val)
{
    for (int i = 0; i < size; ++i)
        buf[offset + i] = (unsigned char)((val >> (8 * i)) & 0xFF);
}

static void fill_array_init_bytes(unsigned char *buf, int size, Ctype *elem, List *items, List *relocs)
{
    if (!buf || !elem || !items) return;
    int offset = 0;
    for (Iter it = list_iter(items); !iter_end(it) && offset < size; ) {
        Ast *one = iter_next(&it);
        if (!one) { offset += elem->size; continue; }
        if (elem->type == CTYPE_ARRAY && one->type == AST_ARRAY_INIT) {
            fill_array_init_bytes(buf + offset, elem->size, elem->ptr, one->arrayinit, relocs);
        } else if (elem->type == CTYPE_STRUCT && one->type == AST_STRUCT_INIT) {
            /* 数组元素为结构体 (0093-arrayinit: S a[1]={{1,{2,3}}}) */
            fill_struct_init_bytes(buf + offset, elem, one->structinit, relocs);
        } else if (is_inttype(elem) && one->type == AST_LITERAL) {
            write_scalar_bytes(buf, offset, elem->size, one->ival);
        } else if (elem->type == CTYPE_PTR && one->type == AST_ADDR &&
                   one->operand && one->operand->type == AST_GVAR && relocs) {
            /* 指针元素 = &全局符号：blob 填 0 占位 + 记录重定位（gen 时填大端地址） */
            memset(buf + offset, 0, (size_t)elem->size);
            InitReloc *r = ssa_alloc(sizeof(InitReloc));
            r->offset = offset;
            r->symbol = ssa_strdup(one->operand->varname);
            list_push(relocs, r);
        }
        offset += elem->size;
    }
}

static void fill_struct_init_bytes(unsigned char *buf, Ctype *type, List *items, List *relocs)
{
    if (!buf || !type || !items || type->type != CTYPE_STRUCT) return;
    int idx = 0;
    #define MAX_OFFSETS 64
    int written_offs[MAX_OFFSETS];
    int written_sz[MAX_OFFSETS];
    int nw = 0;
    for (Iter it = list_iter(type->fields->list); !iter_end(it);) {
        DictEntry *e = iter_next(&it);
        if (!e) continue;
        Ctype *field = dict_get(type->fields, e->key);
        Ast *init = list_get(items, idx);
        if (!field) continue;

        int off = field->offset;
        /* 匿名 union 成员: 同 offset 已被前驱写入 → 跳过字段但推进 init 索引
         * (该位置有 nil 占位值, 不覆写已写的 c) (0051-inits) */
        {
            int skip = 0;
            for (int w = 0; w < nw; w++)
                if (off == written_offs[w] && field->size == written_sz[w])
                    { skip = 1; break; }
            if (skip) { idx++; continue; }
        }
        if (!init) { continue; }
        if (field->bit_size > 0) {
            if (init->type == AST_LITERAL) {
                int bit = field->bit_offset;
                int byte = off + (bit / 8);
                int mask = 1 << (bit % 8);
                if (init->ival) buf[byte] |= (unsigned char)mask;
                else buf[byte] &= (unsigned char)(~mask);
            }
            continue;
        }

        if (field->type == CTYPE_ARRAY && init->type == AST_ARRAY_INIT) {
            fill_array_init_bytes(buf + off, field->size, field->ptr, init->arrayinit, relocs);
        } else if (field->type == CTYPE_ARRAY && init->type == AST_STRING && field->ptr->type == CTYPE_CHAR) {
            int slen = (int)strlen(init->sval) + 1;
            if (slen > field->size) slen = field->size;
            memcpy(buf + off, init->sval, (size_t)(slen - 1));
            buf[off + slen - 1] = '\0';
        } else if (field->type == CTYPE_STRUCT && init->type == AST_STRUCT_INIT) {
            fill_struct_init_bytes(buf + off, field, init->structinit, relocs);
        } else if (is_inttype(field) && init->type == AST_LITERAL) {
            write_scalar_bytes(buf, off, field->size, init->ival);
        } else if (field->type == CTYPE_PTR && init->type == AST_ADDR &&
                   init->operand && relocs &&
                   (init->operand->type == AST_GVAR ||
                    init->operand->type == AST_FUNC_DECL ||
                    init->operand->type == AST_FUNC_DEF)) {
            /* 指针字段 = &全局符号/&函数：blob 填 0 占位 + 记录重定位 */
            const char *tgt = NULL;
            if (init->operand->type == AST_GVAR) tgt = init->operand->varname;
            else if (init->operand->type == AST_FUNC_DECL ||
                     init->operand->type == AST_FUNC_DEF)
                tgt = init->operand->fname;
            memset(buf + off, 0, (size_t)field->size);
            InitReloc *r = ssa_alloc(sizeof(InitReloc));
            r->offset = off;
            r->symbol = ssa_strdup(tgt ? tgt : "");
            list_push(relocs, r);
        }
        if (nw < MAX_OFFSETS) { written_offs[nw] = off; written_sz[nw] = field->size; nw++; }
        idx++;  /* 只在写入后推进 init 索引 (union 成员跳过时不推进) */

        if (type->is_union)
            break;
    }
}



static Instr *build_global_init_instr(SSABuild *b, Ctype *type, Ast *init)
{
    if (!type || !init) return NULL;
    List *relocs = NULL;
    if (type->type == CTYPE_ARRAY) {
        int size = type->size;
        if (size <= 0) return NULL;
        unsigned char *buf = ssa_alloc((size_t)size);
        if (init->type == AST_STRING && type->ptr->type == CTYPE_CHAR) {
            int slen = (int)strlen(init->sval) + 1;
            if (slen > size) slen = size;
            memcpy(buf, init->sval, (size_t)(slen - 1));
            buf[slen - 1] = '\0';
        } else if (init->type == AST_ARRAY_INIT) {
            if (type->ptr->type == CTYPE_PTR || type->ptr->type == CTYPE_STRUCT) relocs = make_list();
            fill_array_init_bytes(buf, size, type->ptr, init->arrayinit, relocs);
        } else {
            return NULL;
        }
        Instr *i = ssa_make_instr(b, IROP_CONST);
        if (relocs && list_len(relocs) == 0) { list_free(relocs); free(relocs); relocs = NULL; }
        i->imm.blob.bytes = buf;
        i->imm.blob.len = size;
        i->imm.blob.relocs = relocs;
        return i;
    }
    if (type->type == CTYPE_STRUCT && init->type == AST_STRUCT_INIT) {
        int size = type->size;
        if (size <= 0) return NULL;
        unsigned char *buf = ssa_alloc((size_t)size);
        relocs = make_list();
        fill_struct_init_bytes(buf, type, init->structinit, relocs);
        if (list_len(relocs) == 0) { list_free(relocs); free(relocs); relocs = NULL; }
        Instr *i = ssa_make_instr(b, IROP_CONST);
        i->imm.blob.bytes = buf;
        i->imm.blob.len = size;
        i->imm.blob.relocs = relocs;
        return i;
    }
    if (is_inttype(type) && init->type == AST_LITERAL) {
        int size = type->size;
        unsigned char *buf = ssa_alloc((size_t)size);
        write_scalar_bytes(buf, 0, size, init->ival);
        Instr *i = ssa_make_instr(b, IROP_CONST);
        i->imm.blob.bytes = buf;
        i->imm.blob.len = size;
        return i;
    }
    if (type->type == CTYPE_PTR && init->type == AST_ADDR &&
        init->operand && init->operand->type == AST_GVAR) {
        /* 指针 = &全局符号：无 blob，labels[0] = 目标符号（gen 时查符号 offset 填大端地址） */
        Instr *i = ssa_make_instr(b, IROP_CONST);
        list_push(i->labels, ssa_strdup(init->operand->varname));
        return i;
    }
    return NULL;
}

static void emit_array_init_runtime(SSABuild *b, ValueName base, Ctype *type, Ast *init)
{
    if (!b || !type || type->type != CTYPE_ARRAY || !init) return;
    int elem_size = type->ptr->size;
    if (init->type == AST_STRING && type->ptr->type == CTYPE_CHAR) {
        int len = (int)strlen(init->sval) + 1;
        if (type->len > 0 && len > type->len) len = type->len;
        for (int i = 0; i < len; ++i) {
            ValueName addr = ssa_build_offset(b, base, ssa_build_const(b, i * elem_size), 1);
            ValueName val = ssa_build_const_t(b, (unsigned char)init->sval[i], type->ptr);
            ssa_build_store(b, addr, val, type->ptr);
        }
        return;
    }
    if (init->type != AST_ARRAY_INIT) return;
    int idx = 0;
    for (Iter it = list_iter(init->arrayinit); !iter_end(it); ++idx) {
        Ast *one = iter_next(&it);
        if (type->len > 0 && idx >= type->len) break;
        ValueName addr = ssa_build_offset(b, base, ssa_build_const(b, idx * elem_size), 1);
        if (type->ptr->type == CTYPE_ARRAY) {
            emit_array_init_runtime(b, addr, type->ptr, one);
        } else if (type->ptr->type == CTYPE_STRUCT) {
            emit_struct_init_runtime(b, addr, type->ptr, one);
        } else if (one) {
            ValueName val = gen_expr(b, one);
            val = gen_type_cast(b, val, one->ctype, type->ptr);
            ssa_build_store(b, addr, val, type->ptr);
        }
    }
}

/* 结构体值拷贝 (src/dst 均为指向结构体的指针值)。按 4/2/1 字节分块搬
 * (大端下 load/store 同宽往返保留字节序)，避免逐字节展开生成大量 MOV/MOVS。 */
static void emit_struct_copy(SSABuild *b, ValueName dst, ValueName src, int size)
{
    if (!b || size <= 0) return;
    static Ctype byte_type  = {0, CTYPE_CHAR, 1, NULL};
    static Ctype word_type  = {0, CTYPE_INT,  2, NULL};
    static Ctype dword_type = {0, CTYPE_LONG, 4, NULL};
    int i = 0;
    for (; i + 4 <= size; i += 4) {
        ValueName off = ssa_build_const(b, i);
        ValueName sp = ssa_build_offset(b, src, off, 1);
        ValueName v = ssa_build_load(b, sp, &dword_type, &dword_type);
        ValueName dp = ssa_build_offset(b, dst, off, 1);
        ssa_build_store(b, dp, v, &dword_type);
    }
    if (i + 2 <= size) {
        ValueName off = ssa_build_const(b, i);
        ValueName sp = ssa_build_offset(b, src, off, 1);
        ValueName v = ssa_build_load(b, sp, &word_type, &word_type);
        ValueName dp = ssa_build_offset(b, dst, off, 1);
        ssa_build_store(b, dp, v, &word_type);
        i += 2;
    }
    for (; i < size; i++) {
        ValueName off = ssa_build_const(b, i);
        ValueName sp = ssa_build_offset(b, src, off, 1);
        ValueName v = ssa_build_load(b, sp, &byte_type, &byte_type);
        ValueName dp = ssa_build_offset(b, dst, off, 1);
        ssa_build_store(b, dp, v, &byte_type);
    }
}

static void emit_struct_init_runtime(SSABuild *b, ValueName base, Ctype *type, Ast *init)
{
    if (!b || !type || type->type != CTYPE_STRUCT || !init) return;
    if (init->type != AST_STRUCT_INIT) {
        /* 结构体整体初始化: struct S y = x; / struct S y = f(); */
        if (init->ctype && init->ctype->type == CTYPE_STRUCT) {
            ValueName src = gen_expr(b, init);
            emit_struct_copy(b, base, src, type->size);
        }
        return;
    }
    int idx = 0;
    for (Iter it = list_iter(type->fields->list); !iter_end(it); ++idx) {
        DictEntry *e = iter_next(&it);
        if (!e) continue;
        Ctype *field = dict_get(type->fields, e->key);
        Ast *one = list_get(init->structinit, idx);
        if (!field || !one) continue;
        if (field->bit_size > 0) continue;
        ValueName addr = ssa_build_offset(b, base, ssa_build_const(b, field->offset), 1);
        if (field->type == CTYPE_ARRAY) {
            emit_array_init_runtime(b, addr, field, one);
        } else if (field->type == CTYPE_STRUCT) {
            emit_struct_init_runtime(b, addr, field, one);
        } else {
            ValueName val = gen_expr(b, one);
            val = gen_type_cast(b, val, one->ctype, field);
            ssa_build_store(b, addr, val, field);
        }
        if (type->is_union) break;
    }
}

static void ssa_build_reset(SSABuild *b) {
    if (!b) return;
    b->cur_func = NULL;
    b->cur_block = NULL;
    b->cf_ctx = NULL;
    b->next_value = 0;
    b->next_block = 0;
}

static Func* ssa_find_func(SSAUnit *unit, const char *name) {
    if (!unit || !name) return NULL;
    for (Iter it = list_iter(unit->funcs); !iter_end(it);) {
        Func *f = iter_next(&it);
        if (f->name && strcmp(f->name, name) == 0) return f;
    }
    return NULL;
}

static GlobalVar* ssa_find_global(SSAUnit *unit, const char *name) {
    if (!unit || !name) return NULL;
    for (Iter it = list_iter(unit->globals); !iter_end(it);) {
        GlobalVar *g = iter_next(&it);
        if (g && g->name && strcmp(g->name, name) == 0) return g;
    }
    return NULL;
}

/* 添加全局定义/声明, 同名去重:
 *  - 已有 extern 声明时, 定义就地升级 (不产生重复条目)
 *  - 已有定义时, 重复 extern 声明忽略
 *  - 多文件汇聚 (whole-program) 后不同 TU 的同名 tentative 定义合并为一条;
 *    两条都带显式初值的重复定义保留两条, 由上层诊断报错 */
static void ssa_define_global(SSABuild *b, const char *name, Ctype *type,
                              long init_value, bool has_init, Instr *init_instr,
                              bool is_static, bool is_extern) {
    if (!b || !b->unit) return;
    GlobalVar *prev = ssa_find_global(b->unit, name);
    if (prev) {
        bool upgrade = (!is_extern && prev->is_extern) ||
                       (!is_extern && !prev->has_init && has_init);
        if (upgrade) {
            prev->type = type;
            prev->init_value = init_value;
            prev->has_init = has_init;
            prev->init_instr = init_instr;
            prev->is_static = is_static;
            prev->is_extern = false;
            return;
        }
        /* 重复 extern 声明, 或新的 tentative 定义 (无初值) 而已有定义 → 忽略 */
        if (is_extern || !has_init) return;
        /* 两条都是带初值的定义 → 落到 add, 由重复定义诊断报错 */
    }
    ssa_add_global(b, name, type, init_value, has_init, init_instr, is_static, is_extern);
}

void ssa_build_destroy(SSABuild *b) {
    if (!b) return;
    // 简化：不递归释放所有节点，由OS回收或后续添加arena释放
    free(b->unit);
    free(b);
}

static Func* ssa_build_function(SSABuild *b, const char *name, Ctype *ret) {
    Func *f = ssa_alloc(sizeof(Func));
    f->name = name;
    f->ret_type = ret;
    f->params = make_list();
    f->param_types = make_list();
    f->blocks = make_list();
    f->stack_offsets = make_dict(NULL);
    f->stack_size = 0;
    f->is_inline = false;
    f->is_noreturn = false;
    f->is_variadic = false;
    
    list_push(b->unit->funcs, f);
    b->cur_func = f;
    
    f->entry = ssa_build_block(b);
    b->cur_block = f->entry;
    
    return f;
}

static ValueName ssa_build_param_raw(SSABuild *b, const char *name, Ctype *type, bool bind_var) {
    if (!b->cur_func || !b->cur_block) return 0;

    list_push(b->cur_func->params, ssa_strdup(name));
    list_push(b->cur_func->param_types, type);

    ValueName val = ssa_new_value(b);
    if (bind_var) ssa_build_write(b, name, val);

    Instr *p = ssa_make_instr(b, IROP_PARAM);
    p->dest = val;
    p->type = type;
    ssa_add_label(p, name);
    ssa_emit(b, p);
    return val;
}

static void ssa_build_param(SSABuild *b, const char *name, Ctype *type) {
    (void)ssa_build_param_raw(b, name, type, true);
}

static ValueName ssa_build_const(SSABuild *b, int64_t val) {
    Instr *i = ssa_make_instr(b, IROP_CONST);
    i->dest = ssa_new_value(b);
    i->imm.ival = val;
    ssa_emit(b, i);
    return i->dest;
}

static ValueName ssa_build_const_t(SSABuild *b, int64_t val, Ctype *type) {
    Instr *i = ssa_make_instr(b, IROP_CONST);
    i->dest = ssa_new_value(b);
    i->imm.ival = val;
    i->type = type;
    ssa_emit(b, i);
    return i->dest;
}

static Instr *ssa_find_def_instr_current_func(SSABuild *b, ValueName v) {
    if (!b || !b->cur_func) return NULL;
    for (Iter it = list_iter(b->cur_func->blocks); !iter_end(it);) {
        Block *blk = iter_next(&it);
        if (!blk) continue;
        for (Iter jt = list_iter(blk->instrs); !iter_end(jt);) {
            Instr *ins = iter_next(&jt);
            if (ins && ins->dest == v) return ins;
        }
        for (Iter jt = list_iter(blk->phis); !iter_end(jt);) {
            Instr *phi = iter_next(&jt);
            if (phi && phi->dest == v) return phi;
        }
    }
    return NULL;
}

/* Returns the byte size of an SSA value, looking at its defining instruction's type.
 * Falls back to 2 (int) if unknown. Used for type narrowing decisions. */
static int ssa_value_byte_size(SSABuild *b, ValueName val) {
    Instr *def = ssa_find_def_instr_current_func(b, val);
    if (!def) return 2;
    if (def->type && def->type->size > 0) return def->type->size;
    if (def->op == IROP_PHI && def->args) {
        for (int i = 0; i < def->args->len; i++) {
            ValueName *pv = list_get(def->args, i);
            if (!pv) continue;
            Instr *arg_def = ssa_find_def_instr_current_func(b, *pv);
            if (arg_def && arg_def->type && arg_def->type->size > 0)
                return arg_def->type->size;
        }
    }
    return 2;
}

static ValueName ssa_build_binop(SSABuild *b, IrOp op, ValueName lhs, ValueName rhs) {
    Instr *i = ssa_make_instr(b, op);
    i->dest = ssa_new_value(b);
    ssa_add_arg(i, lhs);
    ssa_add_arg(i, rhs);
    ssa_emit(b, i);
    return i->dest;
}

static ValueName ssa_build_binop_t(SSABuild *b, IrOp op, ValueName lhs, ValueName rhs, Ctype *type) {
    Instr *i = ssa_make_instr(b, op);
    i->dest = ssa_new_value(b);
    i->type = type;
    ssa_add_arg(i, lhs);
    ssa_add_arg(i, rhs);
    ssa_emit(b, i);
    return i->dest;
}

static ValueName ssa_build_unop(SSABuild *b, IrOp op, ValueName val) {
    Instr *i = ssa_make_instr(b, op);
    i->dest = ssa_new_value(b);
    ssa_add_arg(i, val);
    ssa_emit(b, i);
    return i->dest;
}

static ValueName ssa_build_unop_t(SSABuild *b, IrOp op, ValueName val, Ctype *type) {
    Instr *i = ssa_make_instr(b, op);
    i->dest = ssa_new_value(b);
    i->type = type;
    ssa_add_arg(i, val);
    ssa_emit(b, i);
    return i->dest;
}

static void ssa_build_jmp(SSABuild *b, Block *target) {
    Instr *i = ssa_make_instr(b, IROP_JMP);
    char label[32];
    snprintf(label, sizeof(label), "block%u", target->id);
    ssa_add_label(i, label);
    ssa_emit(b, i);
    ssa_add_pred(target, b->cur_block);
}

static void ssa_build_br(SSABuild *b, ValueName cond, Block *t, Block *f) {
    Instr *i = ssa_make_instr(b, IROP_BR);
    ssa_add_arg(i, cond);
    
    char tl[32], fl[32];
    snprintf(tl, sizeof(tl), "block%u", t->id);
    snprintf(fl, sizeof(fl), "block%u", f->id);
    ssa_add_label(i, tl);
    ssa_add_label(i, fl);
    ssa_emit(b, i);
    
    ssa_add_pred(t, b->cur_block);
    ssa_add_pred(f, b->cur_block);
}

static void ssa_build_ret(SSABuild *b, ValueName val) {
    Instr *i = ssa_make_instr(b, IROP_RET);
    if (val != 0) {
        ssa_add_arg(i, val);
    }
    // 设置返回类型为函数的返回类型
    if (b->cur_func && b->cur_func->ret_type) {
        i->type = b->cur_func->ret_type;
    }
    ssa_emit(b, i);
    b->cur_block = NULL;
}

static ValueName ssa_build_cast(SSABuild *b, IrOp op, ValueName val, Ctype *to_type) {
    Instr *i = ssa_make_instr(b, op);
    i->dest = ssa_new_value(b);
    i->type = to_type;
    ssa_add_arg(i, val);
    ssa_emit(b, i);
    return i->dest;
}

static ValueName ssa_build_trunc(SSABuild *b, ValueName val, Ctype *to_type) {
    return ssa_build_cast(b, IROP_TRUNC, val, to_type);
}

static ValueName ssa_build_zext(SSABuild *b, ValueName val, Ctype *to_type) {
    return ssa_build_cast(b, IROP_ZEXT, val, to_type);
}

static ValueName ssa_build_sext(SSABuild *b, ValueName val, Ctype *to_type) {
    return ssa_build_cast(b, IROP_SEXT, val, to_type);
}

static ValueName ssa_build_bitcast(SSABuild *b, ValueName val, Ctype *to_type) {
    return ssa_build_cast(b, IROP_BITCAST, val, to_type);
}

static ValueName ssa_build_inttoptr(SSABuild *b, ValueName val, Ctype *ptr_type) {
    return ssa_build_cast(b, IROP_INTTOPTR, val, ptr_type);
}

static ValueName ssa_build_ptrtoint(SSABuild *b, ValueName val, Ctype *int_type) {
    return ssa_build_cast(b, IROP_PTRTOINT, val, int_type);
}

static ValueName ssa_build_offset(SSABuild *b, ValueName ptr, ValueName idx, int elem_size) {
    // 优化：如果idx是常量0，直接返回ptr
    // 实际实现先用乘法再相加，或依赖后端优化
    Instr *i = ssa_make_instr(b, IROP_OFFSET);
    i->dest = ssa_new_value(b);
    /* 尽量继承源指针类型，保留 code/xdata 等空间属性 */
    Instr *src_def = ssa_find_def_instr_current_func(b, ptr);
    if (src_def && src_def->type && src_def->type->type == CTYPE_PTR) {
        i->type = src_def->type;
    } else {
        i->type = ssa_alloc(sizeof(Ctype));
        i->type->type = CTYPE_PTR;
        i->type->ptr = NULL;
    }
    i->imm.ival = elem_size;
    ssa_add_arg(i, ptr);
    ssa_add_arg(i, idx);
    ssa_emit(b, i);
    return i->dest;
}

static ValueName ssa_build_load(SSABuild *b, ValueName ptr, Ctype *type, Ctype *mem_type) {
    Instr *i = ssa_make_instr(b, IROP_LOAD);
    i->dest = ssa_new_value(b);
    i->type = type;
    i->mem_type = mem_type;
    ssa_add_arg(i, ptr);
    ssa_emit(b, i);
    return i->dest;
}

static void ssa_build_store(SSABuild *b, ValueName ptr, ValueName val, Ctype *mem_type) {
    Instr *i = ssa_make_instr(b, IROP_STORE);
    i->mem_type = mem_type;
    ssa_add_arg(i, ptr);
    ssa_add_arg(i, val);
    ssa_emit(b, i);
}

extern List *ctypes;
static Ctype *ctype_int = &(Ctype){0, CTYPE_INT, 2, NULL};
static Ctype *ctype_ptr = &(Ctype){0, CTYPE_PTR, 2, NULL};
static Ctype *ctype_func_ptr = &(Ctype){0, CTYPE_PTR, 3, NULL};
static Ctype *ctype_long = &(Ctype){0, CTYPE_LONG, 4, NULL};
static Ctype *ctype_char = &(Ctype){0, CTYPE_CHAR, 1, NULL};
static Ctype *ctype_bool = &(Ctype){0, CTYPE_BOOL, 1, NULL};
static int ssa_temp_var_seq = 0;

/* 取 SSA 值的实际类型 (无 def 时回退到 AST 类型): 用于让 && / || 两侧的
 * "与 0 比较" 与被比较值同宽度 (AST 的比较结果 ctype 可能是 long, 而 SSA 值
 * 实际是 int —— 直接用 AST 类型会造成混合宽度 ne) */
static Ctype *ssa_value_ctype(SSABuild *b, ValueName v, Ctype *fallback) {
    Instr *d = ssa_find_def_instr_current_func(b, v);
    if (d && d->type) return d->type;
    return fallback ? fallback : ctype_int;
}

static ValueName gen_logical_short_circuit(SSABuild *b, Ast *ast, bool is_and) {
    /* && / || 的结果恒为 int (0/1); 两侧各自与"同宽度的 0"比较,
     * 避免 long 操作数配上 int 结果形成混合宽度 ne (112_long_stress 比较链) */
    Ctype *rtype = ctype_int;
    char tmp_name[32];
    snprintf(tmp_name, sizeof(tmp_name), "__sc_tmp_%d", ++ssa_temp_var_seq);

    ValueName lhs = gen_expr(b, ast->left);
    Ctype *lty = ssa_value_ctype(b, lhs, ast->left ? ast->left->ctype : NULL);
    ValueName lhs_zero = ssa_build_const_t(b, 0, lty);
    ValueName lhs_bool = ssa_build_binop_t(b, IROP_NE, lhs, lhs_zero, rtype);

    Block *rhs_b = ssa_build_block(b);
    Block *short_b = ssa_build_block(b);
    Block *merge_b = ssa_build_block(b);

    if (is_and) {
        ssa_build_br(b, lhs_bool, rhs_b, short_b);
    } else {
        ssa_build_br(b, lhs_bool, short_b, rhs_b);
    }

    ssa_build_position(b, rhs_b);
    ValueName rhs = gen_expr(b, ast->right);
    Ctype *rty = ssa_value_ctype(b, rhs, ast->right ? ast->right->ctype : NULL);
    ValueName rhs_zero = ssa_build_const_t(b, 0, rty);
    ValueName rhs_bool = ssa_build_binop_t(b, IROP_NE, rhs, rhs_zero, rtype);
    ssa_build_write(b, tmp_name, rhs_bool);
    ssa_build_jmp(b, merge_b);
    ssa_build_seal(b, rhs_b);

    ssa_build_position(b, short_b);
    ssa_build_write(b, tmp_name, ssa_build_const_t(b, is_and ? 0 : 1, rtype));
    ssa_build_jmp(b, merge_b);
    ssa_build_seal(b, short_b);

    ssa_build_position(b, merge_b);
    ssa_build_seal(b, merge_b);
    return ssa_build_read(b, tmp_name);
}

static ValueName ssa_build_addr_typed_label(SSABuild *b, const char *var, Ctype *result_type, Ctype *mem_type, int sync_value, const char *label) {
    /* 标记已取地址：值可被指针写改变，后续 read 走内存 load */
    if (b && b->taken_addr && var) {
        if (!dict_get(b->taken_addr, (char*)var)) {
            int *one = ssa_alloc(sizeof(int)); *one = 1;
            dict_put(b->taken_addr, ssa_strdup(var), one);
        }
    }
    /* 取地址时（sync_value=1）若当前 SSA 值存在（已赋值），store 到槽同步内存：
     * `x = 0; p = &x;` 中 x 的值流在 SSA 值 v，但 *p 经指针读内存槽。
     * 读路径 (sync_value=0) 不 store——var_map 值可能是旧值，
     * 覆盖指针刚写入的新值 (0014-assignidx: p[0]=0 后 return x)。 */
    if (sync_value && b->cur_block) {
        ValueName *pv = dict_get(b->cur_block->var_map, (char*)var);
        if (pv && *pv > 0) {
            Instr *addr = ssa_make_instr(b, IROP_ADDR);
            addr->dest = ssa_new_value(b);
            addr->type = result_type ? result_type : ctype_ptr;
            addr->mem_type = mem_type;
            ssa_add_label(addr, label);
            ssa_emit(b, addr);
            ssa_build_store(b, addr->dest, *pv, mem_type);
            return addr->dest;
        }
    }
    Instr *i = ssa_make_instr(b, IROP_ADDR);
    i->dest = ssa_new_value(b);
    i->type = result_type ? result_type : ctype_ptr;
    i->mem_type = mem_type;
    ssa_add_label(i, label);
    ssa_emit(b, i);
    return i->dest;
}

static ValueName ssa_build_addr_typed(SSABuild *b, const char *var, Ctype *result_type, Ctype *mem_type, int sync_value) {
    return ssa_build_addr_typed_label(b, var, result_type, mem_type, sync_value, var);
}

static Ctype *make_pointer_type_for_mem(Ctype *mem_type);

/* 局部变量符号名按函数作用域修饰, 避免同 TU 内不同函数/全局同名变量共享符号 */
static const char* mangle_local_name(SSABuild *b, const char *var) {
    if (!b || !b->cur_func || !b->cur_func->name || !var) return var;
    if (strncmp(var, "__loc_", 6) == 0) return var;
    char buf[256];
    snprintf(buf, sizeof(buf), "__loc_%s_%s", b->cur_func->name, var);
    return ssa_strdup(buf);
}

/* 结构体值传递 ABI 用指针类型: 不带显式空间限定, 让指针空间推断按调用点确定 */
static Ctype* make_struct_abi_ptr_type(Ctype *pointee) {
    Ctype *pt = ssa_alloc(sizeof(Ctype));
    pt->type = CTYPE_PTR;
    pt->size = 2;
    pt->ptr = pointee;
    pt->attr = 0;
    return pt;
}

static ValueName ssa_build_local_addr(SSABuild *b, const char *var, Ctype *mem_type) {
    Ctype *result_type = make_pointer_type_for_mem(mem_type);
    return ssa_build_addr_typed_label(b, var, result_type, mem_type, 1,
                                      mangle_local_name(b, var));
}

static ValueName ssa_build_local_addr_read(SSABuild *b, const char *var, Ctype *mem_type) {
    Ctype *result_type = make_pointer_type_for_mem(mem_type);
    return ssa_build_addr_typed_label(b, var, result_type, mem_type, 0,
                                      mangle_local_name(b, var));
}

static Ctype *make_pointer_type_for_mem(Ctype *mem_type) {
    Ctype *ptr_type = ssa_alloc(sizeof(Ctype));
    ptr_type->type = CTYPE_PTR;
    ptr_type->size = 2;
    ptr_type->ptr = mem_type;
    ptr_type->len = 0;
    ptr_type->fields = NULL;
    ptr_type->offset = 0;
    ptr_type->is_union = false;
    ptr_type->bit_offset = 0;
    ptr_type->bit_size = 0;
    if (mem_type) {
        CtypeAttr mem_attr = get_attr(mem_type->attr);
        CtypeAttr ptr_attr = {0};
        ptr_attr.ctype_const = mem_attr.ctype_const;
        ptr_attr.ctype_volatile = mem_attr.ctype_volatile;
        ptr_attr.ctype_restrict = mem_attr.ctype_restrict;
        ptr_attr.ctype_data = mem_attr.ctype_data ? mem_attr.ctype_data : 1;
        ptr_type->attr = *(int *)&ptr_attr;
    }
    return ptr_type;
}

static ValueName ssa_build_addr(SSABuild *b, const char *var, Ctype *mem_type) {
    Ctype *result_type = make_pointer_type_for_mem(mem_type);
    return ssa_build_addr_typed(b, var, result_type, mem_type, 1);
}

/* 读路径取地址（不 store 当前值）：taken_addr 变量读走内存 load，
 * 但 addr 不应同步 var_map 旧值（可能已过时）。 */
static ValueName ssa_build_addr_read(SSABuild *b, const char *var, Ctype *mem_type) {
    Ctype *result_type = make_pointer_type_for_mem(mem_type);
    return ssa_build_addr_typed(b, var, result_type, mem_type, 0);
}

static Ctype* expr_value_type(Ast* ast) {
    if (!ast) return NULL;
    if (ast->type == AST_FUNC_DECL || ast->type == AST_FUNC_DEF) {
        return ctype_func_ptr;
    }
    return ast->ctype;
}

static ValueName ssa_build_select(SSABuild *b, ValueName cond, ValueName v_true, ValueName v_false) {
    Instr *i = ssa_make_instr(b, IROP_SELECT);
    i->dest = ssa_new_value(b);
    ssa_add_arg(i, cond);
    ssa_add_arg(i, v_true);
    ssa_add_arg(i, v_false);
    /* 结果类型从分支值继承 (取更宽者): 32 位 ternary 不能默认 16 位 */
    Instr *dt = ssa_find_def_instr_current_func(b, v_true);
    Instr *df = ssa_find_def_instr_current_func(b, v_false);
    Ctype *tt = (dt && dt->type) ? dt->type : NULL;
    Ctype *tf = (df && df->type) ? df->type : NULL;
    int ts = tt ? tt->size : 0, fs = tf ? tf->size : 0;
    i->type = (ts >= fs) ? tt : tf;
    ssa_emit(b, i);
    return i->dest;
}

static inline uint64_t bitmask(int bits) {
    return bits >= 64 ? ~0ULL : ((1ULL << bits) - 1);
}

static ValueName gen_bitfield_read(SSABuild *b, ValueName base_ptr,
                                   int byte_offset, int bit_offset, 
                                   int bit_size, bool is_signed, Ctype *result_type) {
    ValueName addr = ssa_build_offset(b, base_ptr, 
        ssa_build_const(b, byte_offset), 1);
    
    int container_bits = 8;
    if (bit_offset + bit_size > 16) container_bits = 32;
    else if (bit_offset + bit_size > 8) container_bits = 16;
    
    Ctype *container_type = (container_bits == 32) ? ctype_long : 
                           (container_bits == 16) ? ctype_int : ctype_char;
    
    ValueName word = ssa_build_load(b, addr, container_type, result_type);
    
    // 3. 右移丢弃低位: word >> bit_offset
    ValueName shifted = ssa_build_binop(b, IROP_SHR, word,
        ssa_build_const(b, bit_offset));
    
    // 4. 掩码提取有效位: & ((1 << bit_size) - 1)
    ValueName masked = ssa_build_binop(b, IROP_AND, shifted,
        ssa_build_const(b, bitmask(bit_size)));
    
    // 5. 有符号位域：符号扩展
    if (is_signed && bit_size < container_bits) {
        // 测试符号位: (masked >> (bit_size-1)) & 1
        ValueName sign_bit = ssa_build_binop(b, IROP_AND,
            ssa_build_binop(b, IROP_SHR, masked, ssa_build_const(b, bit_size - 1)),
            ssa_build_const(b, 1));
        
        // 构建符号扩展值: 如果符号位为1，将高位全设为1
        // 即: masked | (~((1 << bit_size) - 1)) 当符号位为1时
        ValueName sign_mask = ssa_build_const(b, ~bitmask(bit_size));
        
        // 需要条件选择/或算术右移实现
        // 简化：使用 SEXT 指令（如果后端支持）或生成条件逻辑
        // 这里使用算术右移模拟：先左移到最高位，再算术右移回来
        int shift_left = container_bits - bit_size;
        ValueName high = ssa_build_binop(b, IROP_SHL, masked, 
            ssa_build_const(b, shift_left));
        ValueName sign_extended = ssa_build_binop(b, IROP_SHR, high,
            ssa_build_const(b, shift_left));
        
        return sign_extended;
    }
    
    return masked;
}

/* 写入位域: 读-改-写序列 */
static void gen_bitfield_write(SSABuild *b, ValueName base_ptr,
                               int byte_offset, int bit_offset, int bit_size,
                               ValueName new_val, Ctype *container_type) {
    // 1. 计算地址
    ValueName addr = ssa_build_offset(b, base_ptr,
        ssa_build_const(b, byte_offset), 1);
    
    // 2. 加载旧值
    ValueName old_word = ssa_build_load(b, addr, container_type, container_type);
    
    // 3. 清除旧位: old & ~(mask << offset)
    uint64_t m = bitmask(bit_size);
    ValueName clear_mask = ssa_build_const(b, ~(m << bit_offset));
    ValueName cleared = ssa_build_binop(b, IROP_AND, old_word, clear_mask);
    
    // 4. 准备新值: (new_val & mask) << offset
    ValueName val_masked = ssa_build_binop(b, IROP_AND, new_val,
        ssa_build_const(b, m));
    ValueName val_shifted = ssa_build_binop(b, IROP_SHL, val_masked,
        ssa_build_const(b, bit_offset));
    
    // 5. 合并写入
    ValueName new_word = ssa_build_binop(b, IROP_OR, cleared, val_shifted);
    ssa_build_store(b, addr, new_word, container_type);
}

static ValueName gen_expr(SSABuild *b, Ast *ast);
static void gen_stmt(SSABuild *b, Ast *ast);

static IrOp ast_to_irop(int ast_op) {
    switch (ast_op) {
    case '+': return IROP_ADD;
    case '-': return IROP_SUB;
    case '*': return IROP_MUL;
    case '/': return IROP_DIV;
    case '%': return IROP_MOD;
    case '&': return IROP_AND;
    case '|': return IROP_OR;
    case '^': return IROP_XOR;
    case '~': return IROP_NOT;
    case PUNCT_LSHIFT: return IROP_SHL;
    case PUNCT_RSHIFT: return IROP_SHR;
    case PUNCT_NE: return IROP_NE;
    case PUNCT_EQ: return IROP_EQ;
    case PUNCT_LE: return IROP_LE;
    case PUNCT_GE: return IROP_GE;
    case '<': return IROP_LT;
    case '>': return IROP_GT;
    default: return IROP_NOP;
    }
}

/* 比较运算 token（结果是 0/1，C 语义类型 = int） */
static bool ast_is_compare_op(int t)
{
    return t == PUNCT_EQ || t == PUNCT_NE || t == PUNCT_LE ||
           t == PUNCT_GE || t == '<' || t == '>';
}

static inline IrOp compound_assign_to_irop(int ast_op)
{
    switch (ast_op) {
    case PUNCT_SHL_ASSIGN: return IROP_SHL;
    case PUNCT_SHR_ASSIGN: return IROP_SHR;
    case PUNCT_AND_ASSIGN: return IROP_AND;
    case PUNCT_OR_ASSIGN:  return IROP_OR;
    case PUNCT_XOR_ASSIGN: return IROP_XOR;
    case PUNCT_ADD_ASSIGN: return IROP_ADD;
    case PUNCT_SUB_ASSIGN: return IROP_SUB;
    case PUNCT_MUL_ASSIGN: return IROP_MUL;
    case PUNCT_DIV_ASSIGN: return IROP_DIV;
    case PUNCT_MOD_ASSIGN: return IROP_MOD;
    default: return IROP_NOP;
    }
}

/* 类型转换辅助：根据源类型和目标类型选择正确的IROP */
static ValueName gen_type_cast(SSABuild *b, ValueName val, Ctype *from, Ctype *to) {
    if (!from || !to) return val;
    if (from->type == to->type) return val;
    
    int from_sz = from->size;
    int to_sz = to->size;
    
    // 指针与整数互转
    if (to->type == CTYPE_PTR && is_inttype(from)) {
        return ssa_build_inttoptr(b, val, to);
    }
    if (from->type == CTYPE_PTR && is_inttype(to)) {
        return ssa_build_ptrtoint(b, val, to);
    }
    
    // 浮点<->整数位重解释（union punning风格）
    if ((is_inttype(to) && is_flotype(from)) || 
        (is_flotype(to) && is_inttype(from))) {
        return ssa_build_bitcast(b, val, to);
    }
    
    // 整数截断/扩展
    if (is_inttype(from) && is_inttype(to)) {
        if (to_sz < from_sz) {
            return ssa_build_trunc(b, val, to);
        } else if (to_sz > from_sz) {
            // 根据源类型符号性选择
            CtypeAttr from_attr = get_attr(from->attr);
            if (from_attr.ctype_unsigned) {
                return ssa_build_zext(b, val, to);
            } else {
                return ssa_build_sext(b, val, to);
            }
        }
    }
    
    return val;
}

static ValueName gen_expr(SSABuild *b, Ast *ast) {
    if (!ast) return 0;
    
    switch (ast->type) {
    case AST_LITERAL:
        return ssa_build_const_t(b, ast->ival, ast->ctype);

    case AST_FUNC_DECL:
    case AST_FUNC_DEF:
        return ssa_build_addr_typed(b, ast->fname, ctype_func_ptr, ctype_func_ptr, 0);
        
    case AST_LVAR: {
        if (ast->ctype && (ast->ctype->type == CTYPE_ARRAY || ast->ctype->type == CTYPE_STRUCT)) {
            return ssa_build_local_addr(b, ast->varname, ast->ctype);
        }
        /* 数组衰减: parser 将 `int *p = arr` 的节点降级为指针类型,
         * 但变量本身是数组 (stack_offsets 只登记数组/结构) — 取地址而非读值
         * (48_ptr_arith/局部数组 根因: 衰减后读首元素当指针) */
        if (ast->ctype && ast->ctype->type == CTYPE_PTR &&
            b->cur_func && b->cur_func->stack_offsets &&
            dict_get(b->cur_func->stack_offsets, (char*)ast->varname)) {
            return ssa_build_local_addr(b, ast->varname, ast->ctype);
        }
        /* volatile 局部变量: 每次读取强制走内存 (IROP_LOAD),
         * 不能走 var_map 的 SSA 值 (会被常量折叠/寄存器化, 违反 volatile 语义) */
        if (ast->ctype && get_attr(ast->ctype->attr).ctype_volatile) {
            ValueName vaddr = ssa_build_local_addr(b, ast->varname, ast->ctype);
            return ssa_build_load(b, vaddr, ast->ctype, ast->ctype);
        }
        /* 已取地址变量：值可被指针写改变，读必须走内存 load（非 var_map 值）
         * (0005-ifstmt: x=0; p=&x; **pp=1; if(x) — x 读槽非旧 SSA 值) */
        if (b->taken_addr && dict_get(b->taken_addr, (char*)ast->varname)) {
            ValueName vaddr = ssa_build_local_addr_read(b, ast->varname, ast->ctype);
            return ssa_build_load(b, vaddr, ast->ctype, ast->ctype);
        }
        return ssa_build_read(b, ast->varname);
    }

    case AST_GVAR: {
        /* 数组衰减: parser 将 `int *p = g_arr` 的节点降级为指针类型,
         * 但全局声明仍是数组 — 按声明类型取地址 (48_ptr_arith 根因) */
        GlobalVar *gv = (b->unit && ast->varname)
                            ? ssa_find_global(b->unit, ast->varname) : NULL;
        if ((ast->ctype && (ast->ctype->type == CTYPE_ARRAY || ast->ctype->type == CTYPE_STRUCT)) ||
            (gv && gv->type && (gv->type->type == CTYPE_ARRAY || gv->type->type == CTYPE_STRUCT))) {
            return ssa_build_addr(b, ast->varname, ast->ctype);
        }
        ValueName addr = ssa_build_addr(b, ast->varname, ast->ctype);
        return ssa_build_load(b, addr, ast->ctype, ast->ctype);
    }

    case AST_STRING: {
        if (b && b->unit && ast->slabel) {
            if (!ssa_find_global(b->unit, ast->slabel)) {
                Instr *init_instr = build_global_init_instr(b, ast->ctype, ast);
                bool has_init = (init_instr != NULL);
                ssa_add_global(b, ast->slabel, ast->ctype, 0, has_init,
                               init_instr, true, false);
            }
        }
        return ssa_build_addr(b, ast->slabel, ast->ctype);
    }
        
    case AST_ADDR: {
        // &var
        if (ast->operand && ast->operand->type == AST_LVAR) {
            return ssa_build_local_addr(b, ast->operand->varname, ast->operand->ctype);
        }
        if (ast->operand && ast->operand->type == AST_GVAR) {
            return ssa_build_addr(b, ast->operand->varname, ast->operand->ctype);
        }
        // &*e → e 的地址（如 &arr[i] = &*(arr+i)：不能 load，否则取到值）
        if (ast->operand && ast->operand->type == AST_DEREF && ast->operand->operand) {
            return gen_expr(b, ast->operand->operand);
        }
        // 其他复杂情况（&结构体成员等）
        ValueName ptr = gen_expr(b, ast->operand);
        return ptr; // 已经是地址
    }
    
    case AST_DEREF: {
        // *ptr
        ValueName ptr = gen_expr(b, ast->operand);
        if (ast->ctype && ast->ctype->type == CTYPE_STRUCT) return ptr;
        return ssa_build_load(b, ptr, ast->ctype, ast->ctype);
    }
        
    case AST_FUNCALL: {
        bool ret_struct = (ast->ctype && ast->ctype->type == CTYPE_STRUCT);
        ValueName sret_tmp = 0;
        if (ret_struct) {
            /* 结构体按值返回: 调用方分配临时缓冲, 作为隐藏首参传入; 调用结果返回该指针 */
            static int sret_tmp_seq = 0;
            char tmpname[64];
            snprintf(tmpname, sizeof(tmpname), "__sret_tmp_%d", sret_tmp_seq++);
            sret_tmp = ssa_build_local_addr(b, tmpname, ast->ctype);
        }
        List *args = make_list();
        if (ast->args) {
            for (Iter it = list_iter(ast->args); !iter_end(it);) {
                Ast *arg = iter_next(&it);
                ValueName val = gen_expr(b, arg);
                ValueName *p = ssa_alloc(sizeof(ValueName));
                *p = val;
                list_push(args, p);
            }
        }
        // 注意：args内存未释放，简化处理
        Instr *i = ssa_make_instr(b, IROP_CALL);
        i->type = ret_struct ? make_struct_abi_ptr_type(ast->ctype) : ast->ctype;
        i->is_variadic = ast->is_variadic ? true : false;
        i->fixed_params = ast->fixed_params + (ret_struct ? 1 : 0);
        if (ast->ctype && ast->ctype->type != CTYPE_VOID) {
            i->dest = ssa_new_value(b);
        } else {
            i->dest = 0;
        }
        ssa_add_label(i, ast->fname);
        if (ast->fnexpr) {
            ValueName callee = gen_expr(b, ast->fnexpr);
            ssa_add_label(i, "indirect");
            ssa_add_arg(i, callee);
        }
        if (ret_struct) ssa_add_arg(i, sret_tmp);
        for (Iter it = list_iter(args); !iter_end(it);) {
            ValueName *p = iter_next(&it);
            ssa_add_arg(i, *p);
        }
        ssa_emit(b, i);
        Func *callee = ast->fnexpr ? NULL : ssa_find_func(b->unit, ast->fname);
        if (callee && callee->is_noreturn) {
            b->cur_block = NULL;
        }
        return i->dest;
    }
    
    case PUNCT_LOGAND:
        return gen_logical_short_circuit(b, ast, true);

    case PUNCT_LOGOR:
        return gen_logical_short_circuit(b, ast, false);

    case '+': case '-': case '*': case '/': case '%':
    case '&': case '|': case '^': 
    case PUNCT_LSHIFT: case PUNCT_RSHIFT:
    case PUNCT_EQ: case PUNCT_NE:
    case '<': case '>': case PUNCT_LE: case PUNCT_GE: {
        if ((ast->type == '+' || ast->type == '-') && ast->left && ast->right) {
            Ctype *lt = ast->left->ctype;
            Ctype *rt = ast->right->ctype;
            bool lptr = lt && (lt->type == CTYPE_PTR || lt->type == CTYPE_ARRAY);
            bool rptr = rt && (rt->type == CTYPE_PTR || rt->type == CTYPE_ARRAY);
            if (lptr && !rptr) {
                Ctype *elem = lt ? lt->ptr : NULL;
                int elem_size = (elem && elem->size > 0) ? elem->size : 1;
                ValueName base = gen_expr(b, ast->left);
                ValueName idx = gen_expr(b, ast->right);
                if (ast->type == '-') {
                    Ctype *itype = rt ? rt : ast->ctype;
                    ValueName zero = ssa_build_const_t(b, 0, itype);
                    idx = ssa_build_binop_t(b, IROP_SUB, zero, idx, itype);
                }
                return ssa_build_offset(b, base, idx, elem_size);
            }
            if (ast->type == '+' && rptr && !lptr) {
                Ctype *elem = rt ? rt->ptr : NULL;
                int elem_size = (elem && elem->size > 0) ? elem->size : 1;
                ValueName base = gen_expr(b, ast->right);
                ValueName idx = gen_expr(b, ast->left);
                return ssa_build_offset(b, base, idx, elem_size);
            }
            /* p - q（指针减指针）→ 地址差 / 元素大小（C 语义元素个数）
             * (0038-ptradd: &x[1]-&x[0] 应 = 1 而非地址差 2) */
            if (ast->type == '-' && lptr && rptr) {
                Ctype *elem = lt ? lt->ptr : NULL;
                int elem_size = (elem && elem->size > 0) ? elem->size : 1;
                ValueName lhs = gen_expr(b, ast->left);
                ValueName rhs = gen_expr(b, ast->right);
                ValueName diff = ssa_build_binop_t(b, IROP_SUB, lhs, rhs, ast->ctype);
                ValueName esz = ssa_build_const_t(b, elem_size, ast->ctype);
                return ssa_build_binop_t(b, IROP_DIV, diff, esz, ast->ctype);
            }
        }
        ValueName lhs = gen_expr(b, ast->left);
        ValueName rhs = gen_expr(b, ast->right);
        /* 类型转换（算术转换）: 选择结果类型。
           优先策略：如果左右类型相同则使用该类型；
           如果一侧为窄类型（如char）且另一侧是字面常量，则使用窄类型，
           否则回退到ast->ctype（当前简化策略）。 */
        Ctype *rtype = ast->ctype;
        Ctype *lt = ast->left ? ast->left->ctype : NULL;
        Ctype *rt = ast->right ? ast->right->ctype : NULL;
        /* Type narrowing: only apply for bitwise/shift ops where operand types
         * don't overflow. For arithmetic ops (+,-,*,/,%), keep ast->ctype (int promotion). */
        bool is_arith = (ast->type == '+' || ast->type == '-' ||
                         ast->type == '*' || ast->type == '/' || ast->type == '%');
        if (ast_is_compare_op(ast->type)) {
            /* C 语义: 比较结果恒为 int (0/1)。曾用操作数类型 (long 比较 → long 结果),
             * 32 位化后下游按 32 位 DR 值消费只写了 16 位的布尔结果 (106_long_cmp 根因)。 */
            rtype = ctype_int;
            /* 比较的操作数先统一到较宽一侧 (C 通常算术转换): long vs int 时窄侧
             * 需符号/零扩展到 32 位, 否则后端/IR 按混合宽度比较出错
             * (122_long_mixed_expr: -5L * 3 != -15 在 -O0 被判不等)。 */
            if (lt && rt && is_inttype(lt) && is_inttype(rt) && lt->size != rt->size) {
                Ctype *wide = (lt->size > rt->size) ? lt : rt;
                if (lt->size < wide->size) lhs = gen_type_cast(b, lhs, lt, wide);
                if (rt->size < wide->size) rhs = gen_type_cast(b, rhs, rt, wide);
            }
        } else if (!is_arith) {
            if (lt && rt && lt->type == rt->type) {
                rtype = lt;
            } else if (lt && ast->right && ast->right->type == AST_LITERAL) {
                rtype = lt;
            } else if (rt && ast->left && ast->left->type == AST_LITERAL) {
                rtype = rt;
            }
        }
        /* For bitwise ops (&, |, ^): if rtype got promoted to int but both
         * operand SSA values are 1-byte, keep char to avoid unnecessary 2-byte code. */
        if ((ast->type == '&' || ast->type == '|' || ast->type == '^') &&
            rtype && rtype->type == CTYPE_INT) {
            int lhs_sz = ssa_value_byte_size(b, lhs);
            int rhs_sz = ssa_value_byte_size(b, rhs);
            if (lhs_sz == 1 && rhs_sz == 1) {
                /* 通过 SSA 值的实际类型来确定符号性 */
                Instr *lhs_def = ssa_find_def_instr_current_func(b, lhs);
                Instr *rhs_def = ssa_find_def_instr_current_func(b, rhs);
                Ctype *lhs_type = lhs_def ? lhs_def->type : lt;
                Ctype *rhs_type = rhs_def ? rhs_def->type : rt;
                bool lhs_unsigned = lhs_type && get_attr(lhs_type->attr).ctype_unsigned;
                bool rhs_unsigned = rhs_type && get_attr(rhs_type->attr).ctype_unsigned;
                if (lhs_unsigned && rhs_unsigned && lhs_type) {
                    rtype = lhs_type; /* 保留 unsigned char 类型 */
                } else {
                    rtype = ctype_char;
                }
            }
        }
        /* If rtype is wider than operand types (e.g. char+char→int), insert
         * implicit widening casts on the operands before the binary op. */
        if (rtype && is_inttype(rtype) && is_arith) {
            if (lt && is_inttype(lt) && lt->size < rtype->size) {
                lhs = gen_type_cast(b, lhs, lt, rtype);
            }
            if (rt && is_inttype(rt) && rt->size < rtype->size) {
                rhs = gen_type_cast(b, rhs, rt, rtype);
            }
        }
        ValueName res = ssa_build_binop_t(b, ast_to_irop(ast->type), lhs, rhs, rtype);
        return res;
    }

    case '~': case '!': {
        ValueName val = gen_expr(b, ast->operand);
        IrOp op = (ast->type == '~') ? IROP_NOT : IROP_LNOT;
        /* LNOT result is always 0/1 → use char (1 byte) to avoid 2-byte register waste */
        Ctype *not_type = (op == IROP_LNOT) ? ctype_char : ast->ctype;
        /* ~ 结果类型 = 操作数提升类型 (parser 对 long 的 ~ 可能错误收窄为 int) */
        if (op == IROP_NOT) {
            Instr *d = ssa_find_def_instr_current_func(b, val);
            Ctype *vt = d ? d->type : (ast->operand ? ast->operand->ctype : NULL);
            if (vt && (!not_type || vt->size > not_type->size)) not_type = vt;
        }
        return ssa_build_unop_t(b, op, val, not_type);
    }

    case PUNCT_INC:
    case PUNCT_DEC: {
        IrOp op = (ast->type == PUNCT_INC) ? IROP_ADD : IROP_SUB;
        /* 指针 ++/-- 步进指向类型大小（int *p → +2），非指针 +1 */
        long inc = 1;
        if (ast->ctype && ast->ctype->type == CTYPE_PTR && ast->ctype->ptr) {
            inc = ast->ctype->ptr->size > 0 ? ast->ctype->ptr->size : 1;
        }
        ValueName one = ssa_build_const_t(b, inc, ast->ctype);

        if (ast->operand && ast->operand->type == AST_LVAR) {
            ValueName cur = ssa_build_read(b, ast->operand->varname);
            ValueName val = ssa_build_binop_t(b, op, cur, one, ast->ctype);
            ssa_build_write(b, ast->operand->varname, val);
            return val;
        }
        if (ast->operand && ast->operand->type == AST_GVAR) {
            ValueName addr = ssa_build_addr(b, ast->operand->varname, ast->operand->ctype);
            ValueName cur = ssa_build_load(b, addr, ast->ctype, ast->ctype);
            ValueName val = ssa_build_binop_t(b, op, cur, one, ast->ctype);
            ssa_build_store(b, addr, val, ast->ctype);
            return val;
        }
        if (ast->operand && ast->operand->type == AST_DEREF) {
            ValueName ptr = gen_expr(b, ast->operand->operand);
            ValueName cur = ssa_build_load(b, ptr, ast->ctype, ast->ctype);
            ValueName val = ssa_build_binop_t(b, op, cur, one, ast->ctype);
            ssa_build_store(b, ptr, val, ast->ctype);
            return val;
        }
        ValueName cur = gen_expr(b, ast->operand);
        return ssa_build_binop_t(b, op, cur, one, ast->ctype);
    }

    case AST_POST_INC:
    case AST_POST_DEC: {
        IrOp op = (ast->type == AST_POST_INC) ? IROP_ADD : IROP_SUB;
        /* 指针后置 ++/-- 步进指向类型大小 */
        long inc = 1;
        if (ast->operand && ast->operand->ctype
            && ast->operand->ctype->type == CTYPE_PTR && ast->operand->ctype->ptr) {
            inc = ast->operand->ctype->ptr->size > 0 ? ast->operand->ctype->ptr->size : 1;
        }
        ValueName one = ssa_build_const_t(b, inc, ast->ctype);

        if (ast->operand && ast->operand->type == AST_LVAR) {
            ValueName cur = ssa_build_read(b, ast->operand->varname);
            ValueName val = ssa_build_binop_t(b, op, cur, one, ast->ctype);
            ssa_build_write(b, ast->operand->varname, val);
            return cur;
        }
        if (ast->operand && ast->operand->type == AST_GVAR) {
            ValueName addr = ssa_build_addr(b, ast->operand->varname, ast->operand->ctype);
            ValueName cur = ssa_build_load(b, addr, ast->ctype, ast->ctype);
            ValueName val = ssa_build_binop_t(b, op, cur, one, ast->ctype);
            ssa_build_store(b, addr, val, ast->ctype);
            return cur;
        }
        if (ast->operand && ast->operand->type == AST_DEREF) {
            ValueName ptr = gen_expr(b, ast->operand->operand);
            ValueName cur = ssa_build_load(b, ptr, ast->ctype, ast->ctype);
            ValueName val = ssa_build_binop_t(b, op, cur, one, ast->ctype);
            ssa_build_store(b, ptr, val, ast->ctype);
            return cur;
        }
        return gen_expr(b, ast->operand);
    }
    
    case '=': {
        if (ast->left && ast->right && ast->left->ctype &&
            ast->left->ctype->type == CTYPE_STRUCT &&
            ast->right->ctype && ast->right->ctype->type == CTYPE_STRUCT) {
            ValueName dst = gen_expr(b, ast->left);
            ValueName src = gen_expr(b, ast->right);
            emit_struct_copy(b, dst, src, ast->left->ctype->size);
            return dst;
        }
        if (ast->left && ast->left->type == AST_LVAR) {
            ValueName val = gen_expr(b, ast->right);
            // 可能需要类型转换
            val = gen_type_cast(b, val, expr_value_type(ast->right), ast->left->ctype);
            if (ast->left->ctype && get_attr(ast->left->ctype->attr).ctype_volatile) {
                ValueName vaddr = ssa_build_local_addr(b, ast->left->varname, ast->left->ctype);
                ssa_build_store(b, vaddr, val, ast->left->ctype);
            } else if (b->taken_addr && dict_get(b->taken_addr, (char*)ast->left->varname)) {
                /* 已取地址变量：写须同步到内存槽（指针可读），不能只写 var_map */
                ValueName vaddr = ssa_build_local_addr(b, ast->left->varname, ast->left->ctype);
                ssa_build_store(b, vaddr, val, ast->left->ctype);
                ssa_build_write(b, ast->left->varname, val);
            } else {
                ssa_build_write(b, ast->left->varname, val);
            }
            return val;
        } else if (ast->left && ast->left->type == AST_GVAR) {
            ValueName addr = ssa_build_addr(b, ast->left->varname, ast->left->ctype);
            ValueName val = gen_expr(b, ast->right);
            val = gen_type_cast(b, val, expr_value_type(ast->right), ast->left->ctype);
            ssa_build_store(b, addr, val, ast->left->ctype);
            return val;
        } else if (ast->left && ast->left->type == AST_DEREF) {
            // *ptr = val
            ValueName ptr = gen_expr(b, ast->left->operand);
            ValueName val = gen_expr(b, ast->right);
            val = gen_type_cast(b, val, expr_value_type(ast->right), ast->left->ctype);
            ssa_build_store(b, ptr, val, ast->left->ctype);
            return val;
        } else if (ast->left && ast->left->type == AST_STRUCT_REF) {
            Ast *ref = ast->left;
            ValueName base;
            Ctype *struct_type;

            if (ref->struc->type == AST_LVAR) {
                base = ssa_build_local_addr(b, ref->struc->varname, ref->struc->ctype);
                struct_type = ref->struc->ctype;
            } else if (ref->struc->type == AST_GVAR) {
                base = ssa_build_addr(b, ref->struc->varname, ref->struc->ctype);
                struct_type = ref->struc->ctype;
            } else if (ref->struc->type == AST_DEREF) {
                base = gen_expr(b, ref->struc->operand);
                struct_type = ref->struc->ctype;
            } else {
                base = gen_expr(b, ref->struc);
                struct_type = ref->struc->ctype;
            }

            Ctype *field = dict_get(struct_type->fields, ref->field);
            if (!field) return 0;

            ValueName val = gen_expr(b, ast->right);
            val = gen_type_cast(b, val, expr_value_type(ast->right), field);

            if (field->bit_size > 0) {
                int container_bits = 8;
                if (field->bit_offset + field->bit_size > 16) container_bits = 32;
                else if (field->bit_offset + field->bit_size > 8) container_bits = 16;
                Ctype *container_type = (container_bits == 32) ? ctype_long :
                                       (container_bits == 16) ? ctype_int : ctype_char;

                gen_bitfield_write(b, base, field->offset, field->bit_offset, field->bit_size,
                    val, container_type);
                return val;
            }

            ValueName field_addr = ssa_build_offset(b, base,
                ssa_build_const(b, field->offset), 1);
            ssa_build_store(b, field_addr, val, field);
            return val;
        }
        return gen_expr(b, ast->right);
    }

    case PUNCT_SHL_ASSIGN:
    case PUNCT_SHR_ASSIGN:
    case PUNCT_AND_ASSIGN:
    case PUNCT_OR_ASSIGN:
    case PUNCT_XOR_ASSIGN:
    case PUNCT_ADD_ASSIGN:
    case PUNCT_SUB_ASSIGN:
    case PUNCT_MUL_ASSIGN:
    case PUNCT_DIV_ASSIGN:
    case PUNCT_MOD_ASSIGN: {
        IrOp op = compound_assign_to_irop(ast->type);
        if (op == IROP_NOP) return 0;

        if (ast->left && ast->left->type == AST_LVAR) {
            ValueName cur = ssa_build_read(b, ast->left->varname);
            ValueName rhs = gen_expr(b, ast->right);
            /* 指针 +/- 复合赋值：按元素大小缩放（p += n → p + n*sizeof(*p)） */
            Ctype *lt = ast->left->ctype;
            if ((op == IROP_ADD || op == IROP_SUB) && lt && lt->type == CTYPE_PTR) {
                int esz = (lt->ptr && lt->ptr->size > 0) ? lt->ptr->size : 1;
                if (op == IROP_SUB) {
                    Ctype *itype = ast->right->ctype ? ast->right->ctype : ctype_int;
                    ValueName zero = ssa_build_const_t(b, 0, itype);
                    rhs = ssa_build_binop_t(b, IROP_SUB, zero, rhs, itype);
                }
                ValueName val = ssa_build_offset(b, cur, rhs, esz);
                ssa_build_write(b, ast->left->varname, val);
                return val;
            }
            rhs = gen_type_cast(b, rhs, ast->right->ctype, ast->left->ctype);
            ValueName val = ssa_build_binop_t(b, op, cur, rhs, ast->left->ctype);
            ssa_build_write(b, ast->left->varname, val);
            return val;
        } else if (ast->left && ast->left->type == AST_GVAR) {
            ValueName addr = ssa_build_addr(b, ast->left->varname, ast->left->ctype);
            ValueName cur = ssa_build_load(b, addr, ast->left->ctype, ast->left->ctype);
            ValueName rhs = gen_expr(b, ast->right);
            rhs = gen_type_cast(b, rhs, ast->right->ctype, ast->left->ctype);
            ValueName val = ssa_build_binop_t(b, op, cur, rhs, ast->left->ctype);
            ssa_build_store(b, addr, val, ast->left->ctype);
            return val;
        } else if (ast->left && ast->left->type == AST_DEREF) {
            ValueName ptr = gen_expr(b, ast->left->operand);
            ValueName cur = ssa_build_load(b, ptr, ast->left->ctype, ast->left->ctype);
            ValueName rhs = gen_expr(b, ast->right);
            rhs = gen_type_cast(b, rhs, ast->right->ctype, ast->left->ctype);
            ValueName val = ssa_build_binop_t(b, op, cur, rhs, ast->left->ctype);
            ssa_build_store(b, ptr, val, ast->left->ctype);
            return val;
        } else if (ast->left && ast->left->type == AST_STRUCT_REF) {
            Ast *ref = ast->left;
            ValueName base;
            Ctype *struct_type;

            if (ref->struc->type == AST_LVAR) {
                base = ssa_build_local_addr(b, ref->struc->varname, ref->struc->ctype);
                struct_type = ref->struc->ctype;
            } else if (ref->struc->type == AST_DEREF) {
                base = gen_expr(b, ref->struc->operand);
                struct_type = ref->struc->ctype;
            } else {
                base = gen_expr(b, ref->struc);
                struct_type = ref->struc->ctype;
            }

            Ctype *field = dict_get(struct_type->fields, ref->field);
            if (!field) return 0;

            ValueName rhs = gen_expr(b, ast->right);
            rhs = gen_type_cast(b, rhs, ast->right->ctype, field);

            if (field->bit_size > 0) {
                int container_bits = 8;
                if (field->bit_offset + field->bit_size > 16) container_bits = 32;
                else if (field->bit_offset + field->bit_size > 8) container_bits = 16;
                Ctype *container_type = (container_bits == 32) ? ctype_long :
                                       (container_bits == 16) ? ctype_int : ctype_char;

                ValueName cur = gen_bitfield_read(b, base, field->offset,
                    field->bit_offset, field->bit_size,
                    !get_attr(field->attr).ctype_unsigned, field);
                ValueName val = ssa_build_binop_t(b, op, cur, rhs, field);
                gen_bitfield_write(b, base, field->offset, field->bit_offset, field->bit_size,
                    val, container_type);
                return val;
            }

            ValueName field_addr = ssa_build_offset(b, base,
                ssa_build_const(b, field->offset), 1);
            ValueName cur = ssa_build_load(b, field_addr, field, field);
            ValueName val = ssa_build_binop_t(b, op, cur, rhs, field);
            ssa_build_store(b, field_addr, val, field);
            return val;
        }
        return 0;
    }
    
    case AST_TERNARY: {
        ValueName cond = gen_expr(b, ast->cond);
        Block *then_b = ssa_build_block(b);
        Block *else_b = ssa_build_block(b);
        Block *merge_b = ssa_build_block(b);
        
        // 条件为0时跳else，否则跳then（C语义）
        ValueName zero = ssa_build_const(b, 0);
        ValueName cmp = ssa_build_binop(b, IROP_NE, cond, zero);
        ssa_build_br(b, cmp, then_b, else_b);
        
        // Then分支
        ssa_build_position(b, then_b);
        ValueName t = gen_expr(b, ast->then);
        ssa_build_jmp(b, merge_b);
        ssa_build_seal(b, then_b);
        
        // Else分支
        ssa_build_position(b, else_b);
        ValueName e = gen_expr(b, ast->els);
        ssa_build_jmp(b, merge_b);
        ssa_build_seal(b, else_b);
        
        // Merge块：使用PHI或SELECT
        ssa_build_position(b, merge_b);
        // 使用SELECT简化：在value层面合并
        ssa_build_seal(b, merge_b);
        return ssa_build_select(b, cond, t, e);
    }
    
    case AST_CAST: {
        ValueName val = gen_expr(b, ast->cast_expr);
        return gen_type_cast(b, val, ast->cast_expr->ctype, ast->ctype);
    }

    case AST_COMPOUND_LIT: {
        /* 先执行匿名变量的初始化, 再返回其值/地址 */
        gen_stmt(b, ast->left);
        if (ast->ctype && ast->ctype->type == CTYPE_PTR)
            return ssa_build_local_addr(b, ast->operand->varname, ast->operand->ctype);
        return ssa_build_read(b, ast->operand->varname);
    }
    
    case AST_STRUCT_REF: {
        // ptr->field 或 s.field（后者先取地址）
        ValueName base;
        Ctype *struct_type;
        
        if (ast->struc->type == AST_LVAR) {
            base = ssa_build_local_addr(b, ast->struc->varname, ast->struc->ctype);
            struct_type = ast->struc->ctype;
        } else if (ast->struc->type == AST_GVAR) {
            // s.field -> (&s)->field (全局 struct 同理, 必须取地址不能 load)
            base = ssa_build_addr(b, ast->struc->varname, ast->struc->ctype);
            struct_type = ast->struc->ctype;
        } else if (ast->struc->type == AST_DEREF) {
            // p->field 在 parser 中会被改写成 (*p).field，此处要取 p 的地址值而不是加载整个 struct
            base = gen_expr(b, ast->struc->operand);
            struct_type = ast->struc->ctype;
        } else {
            base = gen_expr(b, ast->struc);
            struct_type = ast->struc->ctype;
        }
        
        // 查找字段
        Ctype *field = dict_get(struct_type->fields, ast->field);
        if (!field) return 0;
        
        // 位域处理
        if (field->bit_size > 0) {
            return gen_bitfield_read(b, base, field->offset, 
                field->bit_offset, field->bit_size,
                !get_attr(field->attr).ctype_unsigned, field);
        }
        
        // 普通字段：计算偏移地址后加载
        ValueName field_addr = ssa_build_offset(b, base,
            ssa_build_const(b, field->offset), 1);
        /* 嵌套 struct/数组字段: 返回地址 (a.b.c 中 b 是 struct 时不能 load) */
        if (field->type == CTYPE_STRUCT || field->type == CTYPE_ARRAY)
            return field_addr;
        return ssa_build_load(b, field_addr, field, field);
    }
    case AST_BIT_REF: {
        ValueName base;
        if (ast->struc->type == AST_LVAR) {
            base = ssa_build_local_addr(b, ast->struc->varname, ast->struc->ctype);
        } else if (ast->struc->type == AST_DEREF) {
            base = gen_expr(b, ast->struc->operand);
        } else if (ast->struc->type == AST_GVAR) {
            base = ssa_build_addr(b, ast->struc->varname, ast->struc->ctype);
        } else {
            base = gen_expr(b, ast->struc);
        }
        return gen_bitfield_read(b, base, 0, ast->bit_index, 1, true, ctype_bool);
    }
    
    default:
        return 0;
    }
}

static void gen_stmt(SSABuild *b, Ast *ast) {
    if (!ast) return;
    /* Allow label/compound/goto/break/continue even when cur_block is NULL
     * (e.g. inside a switch body after the last case check's terminator).
     * Other statement kinds genuinely require an active block. */
    if (!b->cur_block) {
        switch (ast->type) {
        case AST_LABEL:
        case AST_COMPOUND_STMT:
        case AST_GOTO:
        case AST_BREAK:
        case AST_CONTINUE:
            break; /* fall through to the main switch below */
        default:
            return;
        }
    }

    switch (ast->type) {
    case AST_LABEL: {
        Block *label_b = ssa_get_or_create_label_block(b, ast->label);
        if (b->cur_block && b->cur_block != label_b && !block_has_terminator(b->cur_block)) {
            ssa_build_jmp(b, label_b);
        }
        ssa_build_position(b, label_b);
        break;
    }
    case AST_GOTO: {
        Block *target = ssa_get_or_create_label_block(b, ast->label);
        if (b->cur_block) {
            ssa_build_jmp(b, target);
            b->cur_block = NULL;
        }
        break;
    }
    case AST_ASM: {
        Instr *i = ssa_make_instr(b, IROP_ASM);
        ssa_add_label(i, ast->asm_text ? ast->asm_text : "");
        ssa_emit(b, i);
        break;
    }
    case AST_DECL: {
        Ast *var = ast->declvar;
        if (var && var->type == AST_GVAR) {
            /* 函数内 static 局部变量: 注册为全局(持久存储), 初值写入数据段.
             * (此前完全不注册, isel 阶段 fallback 建符号时既无 16 字节
             * 寄存器组/栈保留区, 初值也被丢成全 0.) */
            long init_val = 0;
            bool has_init = false;
            Instr *init_instr = NULL;
            if (ast->declinit) {
                if (ast->declinit->type == AST_STRING && ast->declinit->slabel) {
                    /* 指针由字符串初始化: 确保字符串本身作为独立全局导出 */
                    if (!ssa_find_global(b->unit, ast->declinit->slabel)) {
                        int slen = (int)strlen(ast->declinit->sval) + 1;
                        Ctype *sctype = ssa_alloc(sizeof(Ctype));
                        sctype->type = CTYPE_ARRAY;
                        sctype->ptr = ctype_char;
                        sctype->size = slen;
                        sctype->attr = (6 << 7); /* code/.const */
                        sctype->bit_offset = 0;
                        sctype->bit_size = 0;
                        sctype->fields = NULL;
                        sctype->len = slen;
                        Instr *sinit = build_global_init_instr(b, sctype, ast->declinit);
                        ssa_add_global(b, ast->declinit->slabel, sctype, 0,
                                       sinit != NULL, sinit, true, false);
                    }
                    Instr *pinit = ssa_make_instr(b, IROP_CONST);
                    list_push(pinit->labels, ssa_strdup(ast->declinit->slabel));
                    init_instr = pinit;
                    if (var->ctype) var->ctype->attr |= (6 << 7);
                    has_init = true;
                } else if (ast->declinit->type == AST_LITERAL &&
                           is_inttype(ast->declinit->ctype)) {
                    init_val = ast->declinit->ival;
                    has_init = true;
                } else {
                    init_instr = build_global_init_instr(b, var->ctype, ast->declinit);
                    if (init_instr && init_instr->imm.blob.bytes &&
                        init_instr->imm.blob.len > 0) has_init = true;
                    else if (init_instr && init_instr->labels &&
                             list_len(init_instr->labels) > 0) has_init = true;
                }
            }
            CtypeAttr gattr = get_attr(var->ctype->attr);
            if (gattr.ctype_extern && !has_init) {
                /* extern 声明 (无定义): 记录为 is_extern 全局, 供跨 TU 符号名
                 * 判定与后端 extern 符号声明使用 (不产生数据段) */
                ssa_define_global(b, var->varname, var->ctype, 0, false, NULL,
                                  gattr.ctype_static, true);
                break;
            }
            ssa_define_global(b, var->varname, var->ctype, init_val, has_init,
                              init_instr, gattr.ctype_static, gattr.ctype_extern);
            break;
        }
        if (var && var->type == AST_LVAR) {
            (void)0;
            if (var->ctype && (var->ctype->type == CTYPE_STRUCT || var->ctype->type == CTYPE_ARRAY)) {
                if (ast->declinit) {
                    ValueName base = ssa_build_local_addr(b, var->varname, var->ctype);
                    if (var->ctype->type == CTYPE_STRUCT)
                        emit_struct_init_runtime(b, base, var->ctype, ast->declinit);
                    else
                        emit_array_init_runtime(b, base, var->ctype, ast->declinit);
                }
            } else {
                if (ast->declinit) {
                    /* Fallback: if parser misidentified a local array as a pointer,
                       create a synthetic global constant and point the local pointer to it. */
                    if ((var->ctype->type == CTYPE_PTR) &&
                        (ast->declinit->type == AST_ARRAY_INIT || ast->declinit->type == AST_STRING)) {
                        Ctype *elem = var->ctype->ptr;
                        int len = 0;
                        if (ast->declinit->type == AST_STRING && elem->type == CTYPE_CHAR) {
                            len = (int)strlen(ast->declinit->sval) + 1;
                        } else if (ast->declinit->type == AST_ARRAY_INIT) {
                            len = list_len(ast->declinit->arrayinit);
                        }
                        if (len > 0) {
                            Ctype *gtype = ssa_alloc(sizeof(Ctype));
                            gtype->type = CTYPE_ARRAY;
                            gtype->ptr = elem;
                            gtype->len = len;
                            gtype->size = elem->size * len;
                            gtype->attr = (6 << 7); /* place in code/.const */

                            Instr *ginit = build_global_init_instr(b, gtype, ast->declinit);
                            char namebuf[64];
                            snprintf(namebuf, sizeof(namebuf), "__init_arr_%d", ++__init_arr_counter);
                            ssa_add_global(b, ssa_strdup(namebuf), gtype, 0, (ginit != NULL), ginit, true, false);

                            ValueName addr = ssa_build_addr(b, ssa_strdup(namebuf), gtype);
                            ssa_build_write(b, var->varname, addr);
                            break;
                        }
                    }

                    ValueName val = gen_expr(b, ast->declinit);
                    val = gen_type_cast(b, val, expr_value_type(ast->declinit), var->ctype);
                    if (var->ctype && get_attr(var->ctype->attr).ctype_volatile) {
                        /* volatile 局部变量初始化: 写入内存 */
                        ValueName vaddr = ssa_build_local_addr(b, var->varname, var->ctype);
                        ssa_build_store(b, vaddr, val, var->ctype);
                    } else {
                        ssa_build_write(b, var->varname, val);
                    }
                } else {
                    if (var->ctype && get_attr(var->ctype->attr).ctype_volatile) {
                        ValueName vaddr = ssa_build_local_addr(b, var->varname, var->ctype);
                        ValueName zero = ssa_build_const(b, 0);
                        ssa_build_store(b, vaddr, zero, var->ctype);
                    } else {
                        ssa_build_write(b, var->varname, 0);
                    }
                }
            }
        }
        break;
    }
    
    case AST_COMPOUND_STMT: {
        if (ast->stmts) {
            for (Iter it = list_iter(ast->stmts); !iter_end(it);) {
                gen_stmt(b, iter_next(&it));
            }
        }
        break;
    }
    
    case AST_IF: {
        ValueName cond = gen_expr(b, ast->cond);
        Block *then_b = ssa_build_block(b);
        Block *else_b = ssa_build_block(b);
        Block *merge_b = ssa_build_block(b);
        
        ValueName zero = ssa_build_const(b, 0);
        ValueName cmp = ssa_build_binop(b, IROP_NE, cond, zero);
        ssa_build_br(b, cmp, then_b, else_b);
        
        ssa_build_position(b, then_b);
        gen_stmt(b, ast->then);
        ssa_build_jmp(b, merge_b);
        ssa_build_seal(b, then_b);
        
        ssa_build_position(b, else_b);
        if (ast->els) gen_stmt(b, ast->els);
        ssa_build_jmp(b, merge_b);
        ssa_build_seal(b, else_b);
        
        ssa_build_position(b, merge_b);
        ssa_build_seal(b, merge_b);
        break;
    }

    case AST_SWITCH: {
        if (ast->switch_body) {
            ValueName ctrl = gen_expr(b, ast->ctrl);
            Block *exit = ssa_build_block(b);
            int n = ast->cases ? ast->cases->len : 0;
            List *checks = make_list();

            for (int i = 0; i < n; ++i)
                list_push(checks, ssa_build_block(b));

            Block *default_b = ast->default_label ? ssa_get_or_create_label_block(b, ast->default_label) : exit;
            Block *chk = b->cur_block;

            for (int i = 0; i < n; ++i) {
                if (i > 0) {
                    chk = list_get(checks, i);
                    ssa_build_position(b, chk);
                }

                SwitchCase *c = list_get(ast->cases, i);
                Block *case_b = ssa_get_or_create_label_block(b, c->label);
                ValueName cmp = 0;
                if (c->low == c->high) {
                    cmp = ssa_build_binop(b, IROP_EQ, ctrl, ssa_build_const(b, c->low));
                } else {
                    ValueName ge = ssa_build_binop(b, IROP_GE, ctrl, ssa_build_const(b, c->low));
                    ValueName le = ssa_build_binop(b, IROP_LE, ctrl, ssa_build_const(b, c->high));
                    cmp = ssa_build_binop(b, IROP_AND, ge, le);
                }

                Block *false_tgt = (i + 1 < n) ? list_get(checks, i + 1) : default_b;
                ssa_build_br(b, cmp, case_b, false_tgt);
                /* 仅密封本 switch 新建的检查块 (i>0); 进入块 (i==0, 可能是
                 * do-while 头部等尚未写完回边的块) 不能在此提前密封, 否则
                 * 不完整 phi 会因自环前驱尚未写入而被折叠成初值 */
                if (i > 0) ssa_build_seal(b, chk);
            }

            ssa_build_push_cf(b, exit, NULL);
            b->cur_block = NULL;
            gen_stmt(b, ast->switch_body);
            ssa_build_pop_cf(b);

            if (b->cur_block && !block_has_terminator(b->cur_block))
                ssa_build_jmp(b, exit);

            ssa_build_position(b, exit);
            break;
        }

        ValueName ctrl = gen_expr(b, ast->ctrl);

        // Fast-path: if every case (and default if present) is a simple
        // assignment to the same local variable (like `case X: v = C; break;`),
        // lower the switch to nested `select` expressions to avoid complex
        // control-flow and jmp-only blocks.
        bool simple_assign = true;
        const char *assign_var = NULL;
        if (ast->cases && ast->cases->len > 0) {
            for (Iter it = list_iter(ast->cases); !iter_end(it);) {
                SwitchCase *c = iter_next(&it);
                Ast *s = c ? c->stmt : NULL;
                if (!s) { simple_assign = false; break; }
                // accept either direct '=' or a compound stmt whose first is '='
                Ast *as = (s->type == AST_COMPOUND_STMT && s->stmts && s->stmts->len>0) ? list_get(s->stmts, 0) : s;
                if (!as || as->type != '=') { simple_assign = false; break; }
                Ast *left = as->left;
                if (!left || (left->type != AST_LVAR && left->type != AST_GVAR)) { simple_assign = false; break; }
                if (!assign_var) assign_var = left->varname;
                else if (strcmp(assign_var, left->varname) != 0) { simple_assign = false; break; }
            }
        } else simple_assign = false;

        // default must also assign the same var if present
        if (ast->default_stmt && simple_assign) {
            Ast *s = ast->default_stmt;
            Ast *as = (s->type == AST_COMPOUND_STMT && s->stmts && s->stmts->len>0) ? list_get(s->stmts, 0) : s;
            if (!as || as->type != '=') simple_assign = false;
            else {
                Ast *left = as->left;
                if (!left || (left->type != AST_LVAR && left->type != AST_GVAR)) simple_assign = false;
                else if (strcmp(assign_var, left->varname) != 0) simple_assign = false;
            }
        }

        if (simple_assign && assign_var) {
            // build nested selects
            ValueName cur_val = 0;
            if (ast->default_stmt) {
                Ast *s = ast->default_stmt;
                Ast *as = (s->type == AST_COMPOUND_STMT && s->stmts && s->stmts->len>0) ? list_get(s->stmts, 0) : s;
                Ast *rhs = as->right;
                cur_val = gen_expr(b, rhs);
            } else {
                cur_val = ssa_build_const(b, 0);
            }

            // iterate cases in reverse to build nested selects
            for (int i = ast->cases->len - 1; i >= 0; --i) {
                SwitchCase *c = list_get(ast->cases, i);
                if (!c) continue;
                Ast *s = c->stmt;
                Ast *as = (s->type == AST_COMPOUND_STMT && s->stmts && s->stmts->len>0) ? list_get(s->stmts, 0) : s;
                Ast *rhs = as->right;
                ValueName val = gen_expr(b, rhs);

                ValueName cond;
                if (c->low == c->high) {
                    cond = ssa_build_binop(b, IROP_EQ, ctrl, ssa_build_const(b, c->low));
                } else {
                    ValueName ge = ssa_build_binop(b, IROP_GE, ctrl, ssa_build_const(b, c->low));
                    ValueName le = ssa_build_binop(b, IROP_LE, ctrl, ssa_build_const(b, c->high));
                    cond = ssa_build_binop(b, IROP_AND, ge, le);
                }
                cur_val = ssa_build_select(b, cond, val, cur_val);
            }

            // write result to the variable
            ssa_build_write(b, assign_var, cur_val);
            break;
        }

        Block *exit = ssa_build_block(b);

        int n = ast->cases ? ast->cases->len : 0;
        List *checks = make_list();
        List *cases = make_list();
        for (int i = 0; i < n; ++i) {
            list_push(checks, ssa_build_block(b));
            list_push(cases, ssa_build_block(b));
        }

        Block *default_b = ast->default_stmt ? ssa_build_block(b) : exit;

        /* build check chain: start in current block to avoid extra jmp-only blocks */
        Block *chk = b->cur_block;
        for (int i = 0; i < n; ++i) {
            if (i > 0) {
                chk = list_get(checks, i);
                ssa_build_position(b, chk);
            }

            SwitchCase *c = list_get(ast->cases, i);
            ValueName cmp = 0;
            if (c->low == c->high) {
                cmp = ssa_build_binop(b, IROP_EQ, ctrl, ssa_build_const(b, c->low));
            } else {
                ValueName ge = ssa_build_binop(b, IROP_GE, ctrl, ssa_build_const(b, c->low));
                ValueName le = ssa_build_binop(b, IROP_LE, ctrl, ssa_build_const(b, c->high));
                cmp = ssa_build_binop(b, IROP_AND, ge, le);
            }

            Block *case_b = list_get(cases, i);
            Block *false_tgt = (i + 1 < n) ? list_get(checks, i + 1) : (ast->default_stmt ? default_b : exit);
            ssa_build_br(b, cmp, case_b, false_tgt);
            if (i > 0) ssa_build_seal(b, chk);
        }

        /* Generate case bodies; break should jump to exit */
        ssa_build_push_cf(b, exit, NULL);
        for (int i = 0; i < n; ++i) {
            Block *case_b = list_get(cases, i);
            ssa_build_position(b, case_b);
            SwitchCase *c = list_get(ast->cases, i);
            if (c && c->stmt) gen_stmt(b, c->stmt);

            if (b->cur_block) {
                Block *next = (i + 1 < n) ? list_get(cases, i + 1) : (ast->default_stmt ? default_b : exit);
                ssa_build_jmp(b, next);
            }
            ssa_build_seal(b, case_b);
        }

        if (ast->default_stmt) {
            ssa_build_position(b, default_b);
            gen_stmt(b, ast->default_stmt);
            if (b->cur_block) ssa_build_jmp(b, exit);
            ssa_build_seal(b, default_b);
        }
        ssa_build_pop_cf(b);

        ssa_build_position(b, exit);
        ssa_build_seal(b, exit);
        break;
    }
    
    case AST_WHILE: {
        Block *header = ssa_build_block(b);
        Block *body = ssa_build_block(b);
        Block *exit = ssa_build_block(b);
        Block *entry = b->cur_block;
        
        ssa_build_jmp(b, header);
        ssa_build_position(b, header);
        ssa_add_pred(header, body);

        // 处理条件
        if (ast->while_cond && ast->while_cond->type == AST_LITERAL) {
            if (ast->while_cond->ival)
                ssa_build_jmp(b, body);
            else
                ssa_build_jmp(b, exit);
        } else {
            ValueName cond = gen_expr(b, ast->while_cond);
            ValueName zero = ssa_build_const(b, 0);
            ValueName cmp = ssa_build_binop(b, IROP_NE, cond, zero);
            ssa_build_br(b, cmp, body, exit);
        }
        
        ssa_build_position(b, body);
        for (Iter it = list_iter(entry->var_map->list); !iter_end(it);) {
            DictEntry *e = iter_next(&it);
            const char *var = e->key;
            ValueName *phi_val = dict_get(header->var_map, (char*)var);
            if (phi_val) {
                ssa_build_write(b, var, *phi_val);
            }
        }
        
        ssa_build_push_cf(b, exit, header);
        gen_stmt(b, ast->while_body);
        ssa_build_pop_cf(b);
        
        ssa_build_jmp(b, header);
        ssa_build_seal(b, body);
        ssa_build_seal(b, header);
        
        ssa_build_position(b, exit);
        ssa_build_seal(b, exit);
        break;
    }
    
    case AST_DO_WHILE: {
        Block *body = ssa_build_block(b);
        Block *exit = ssa_build_block(b);
        
        ssa_build_jmp(b, body);
        ssa_build_position(b, body);
        ssa_add_pred(body, body);
        
        ssa_build_push_cf(b, exit, body);
        gen_stmt(b, ast->while_body);
        ssa_build_pop_cf(b);
        
        // 处理条件
        if (ast->while_cond && ast->while_cond->type == AST_LITERAL) {
            if (ast->while_cond->ival)
                ssa_build_jmp(b, body);
            else
                ssa_build_jmp(b, exit);
        } else {
            ValueName cond = gen_expr(b, ast->while_cond);
            ValueName zero = ssa_build_const(b, 0);
            ValueName cmp = ssa_build_binop(b, IROP_NE, cond, zero);
            ssa_build_br(b, cmp, body, exit);
        }
        
        ssa_build_seal(b, body);
        ssa_build_position(b, exit);
        ssa_build_seal(b, exit);
        break;
    }
    
    case AST_FOR: {
        if (ast->forinit) gen_stmt(b, ast->forinit);
        
        Block *header = ssa_build_block(b);
        Block *body = ssa_build_block(b);
        Block *step = ssa_build_block(b);
        Block *exit = ssa_build_block(b);
        
        ssa_build_jmp(b, header);
        ssa_build_position(b, header);
        
        // 关键：预先添加body和step作为header的前驱
        ssa_add_pred(header, body);
        ssa_add_pred(header, step);

        if (!ast->forcond) {
            ssa_build_jmp(b, body);
        } else if (ast->forcond->type == AST_LITERAL) {
            if (ast->forcond->ival)
                ssa_build_jmp(b, body);
            else
                ssa_build_jmp(b, exit);
        } else {
            ValueName cond = gen_expr(b, ast->forcond);
            ValueName zero = ssa_build_const(b, 0);
            ValueName cmp = ssa_build_binop(b, IROP_NE, cond, zero);
            ssa_build_br(b, cmp, body, exit);
        }
        
        ssa_build_position(b, body);
        ssa_build_push_cf(b, exit, step);
        gen_stmt(b, ast->forbody);
        ssa_build_pop_cf(b);
        ssa_build_jmp(b, step);
        
        ssa_build_position(b, step);
        if (ast->forstep) gen_stmt(b, ast->forstep);
        ssa_build_jmp(b, header);
        
        // 按正确顺序seal：先seal body和step，再seal header
        ssa_build_seal(b, body);
        ssa_build_seal(b, step);
        ssa_build_seal(b, header);
        
        ssa_build_position(b, exit);
        ssa_build_seal(b, exit);
        break;
    }
    
    case AST_BREAK: {
        Block *t = ssa_build_get_break(b);
        if (t) {
            ssa_build_jmp(b, t);
            b->cur_block = NULL;
        }
        break;
    }
    
    case AST_CONTINUE: {
        Block *t = ssa_build_get_continue(b);
        if (t) {
            ssa_build_jmp(b, t);
            b->cur_block = NULL;
        }
        break;
    }
    
    case AST_RETURN: {
        if (b->cur_func && b->cur_func->returns_struct) {
            if (ast->retval && ast->retval->ctype && ast->retval->ctype->type == CTYPE_STRUCT) {
                ValueName src = gen_expr(b, ast->retval);
                emit_struct_copy(b, b->cur_func->sret_ptr, src,
                                 b->cur_func->struct_ret_type ? b->cur_func->struct_ret_type->size : 0);
            }
            ssa_build_ret(b, b->cur_func->sret_ptr);
            break;
        }
        ValueName val = ast->retval ? gen_expr(b, ast->retval) : 0;
        /* 隐式类型转换：将返回值截断/扩展到函数返回类型 */
        if (val && ast->retval && b->cur_func && b->cur_func->ret_type) {
            Ctype *ret_ty = b->cur_func->ret_type;
            Ctype *val_ty = ast->retval->ctype;
            if (val_ty && is_inttype(val_ty) && is_inttype(ret_ty) &&
                val_ty->type != ret_ty->type) {
                val = gen_type_cast(b, val, val_ty, ret_ty);
            }
        }
        ssa_build_ret(b, val);
        break;
    }
    
    default:
        gen_expr(b, ast);
        break;
    }
}

static void assign_stack_offsets(Func *f, List *localvars)
{
    if (!f || !localvars) return;
    int offset = 0;
    for (Iter it = list_iter(localvars); !iter_end(it);) {
        Ast *v = iter_next(&it);
        if (!v || v->type != AST_LVAR || !v->ctype) continue;
        (void)0;
        if (v->ctype->type != CTYPE_STRUCT && v->ctype->type != CTYPE_ARRAY)
            continue;
        int size = v->ctype->size;
        if (size <= 0) continue;
        int *p = ssa_alloc(sizeof(int));
        *p = offset;
        dict_put(f->stack_offsets, ssa_strdup(v->varname), p);
        offset += size;
    }
    f->stack_size = offset;
}

static void gen_func(SSABuild *b, Ast *ast) {
    if (!ast || ast->type != AST_FUNC_DEF) return;

    Ctype *ret = ast->ctype;
    Func *f = ssa_build_function(b, ast->fname, ret);
    f->is_variadic = ast->is_variadic ? true : false;
    current_label_blocks = make_dict(NULL);
    if (ast->ctype && ast->ctype->type == CTYPE_STRUCT) {
        /* 结构体按值返回: ABI 改为返回隐藏缓冲指针 (首参 __sret) */
        f->returns_struct = true;
        f->struct_ret_type = ast->ctype;
        Ctype *sret_pt = make_struct_abi_ptr_type(ast->ctype);
        f->ret_type = sret_pt;
        f->sret_ptr = ssa_build_param_raw(b, "__sret", sret_pt, false);
    }
    /* taken_addr 仅用于判断函数内局部变量是否被取地址; 按函数重置, 避免
     * 其他函数中同名全局变量的取地址记录误判本函数局部变量。 */
    b->taken_addr = make_dict(NULL);
    if (ast->ctype) {
        CtypeAttr attr = get_attr(ast->ctype->attr);
        f->is_inline = attr.ctype_inline;
        f->is_noreturn = attr.ctype_noreturn;
    }
    
    if (ast->params) {
        /* 先发射全部 IROP_PARAM (确保后续参数在 ABI 寄存器中的值在整个函数
         * 入口段都被视为活跃), 再发射结构体按值参数拷贝。 */
        struct { const char *name; Ctype *type; ValueName pv; } sp_copies[16];
        int sp_copy_count = 0;
        for (Iter it = list_iter(ast->params); !iter_end(it);) {
            Ast *p = iter_next(&it);
            const char *pname = NULL;
            Ctype *ptype = NULL;
            if (p->type == AST_DECL && p->declvar) {
                pname = p->declvar->varname;
                ptype = p->declvar->ctype;
            } else if (p->type == AST_LVAR) {
                pname = p->varname;
                ptype = p->ctype;
            }
            if (!pname) continue;
            if (ptype && ptype->type == CTYPE_STRUCT) {
                /* 结构体按值参数: ABI 传指针, 入口拷贝到局部副本 (by-value 语义) */
                Ctype *pp = make_struct_abi_ptr_type(ptype);
                ValueName pv = ssa_build_param_raw(b, pname, pp, false);
                if (sp_copy_count < 16) {
                    sp_copies[sp_copy_count].name = pname;
                    sp_copies[sp_copy_count].type = ptype;
                    sp_copies[sp_copy_count].pv = pv;
                    sp_copy_count++;
                }
            } else {
                ssa_build_param(b, pname, ptype);
            }
        }
        for (int si = 0; si < sp_copy_count; si++) {
            ValueName dst = ssa_build_local_addr(b, sp_copies[si].name, sp_copies[si].type);
            emit_struct_copy(b, dst, sp_copies[si].pv, sp_copies[si].type->size);
        }
    }

    if (ast->localvars)
        assign_stack_offsets(f, ast->localvars);
    
    if (ast->body) {
        gen_stmt(b, ast->body);
    }

    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *blk = iter_next(&it);
        ssa_build_seal(b, blk);
    }
    /* 所有块已发射/密封完毕: 统一应用延迟的 trivial phi 替换
     * (0042-prime 悬空值根因 — 补 seal 时已发射指令的引用) */
    ssa_apply_pending_replacements(b);
    
    // 只在当前块不为空或有前驱时才添加默认ret
    // 避免在死块（如if语句的merge块）中添加不必要的ret
    if (b->cur_block && !f->is_noreturn) {
        bool has_preds = b->cur_block->preds && b->cur_block->preds->len > 0;
        bool has_instrs = b->cur_block->instrs && b->cur_block->instrs->len > 0;
        bool has_term = false;
        if (has_instrs) {
            Instr *last = (Instr *)list_get(b->cur_block->instrs, b->cur_block->instrs->len - 1);
            if (last && (last->op == IROP_JMP || last->op == IROP_BR || last->op == IROP_RET)) {
                has_term = true;
            }
        }
        if ((has_preds || has_instrs) && !has_term) {
            ssa_build_ret(b, f->returns_struct ? f->sret_ptr : 0);
        }
    }
}

static void gen_interrupt_func(SSABuild *b, Ast *ast) {
    if (!ast || ast->type != AST_INTERRUPT_DEF) return;
    
    // 生成中断函数名：ISR_0, ISR_1, ...
    char isr_name[32];
    snprintf(isr_name, sizeof(isr_name), "ISR_%d", ast->interrupt_id);
    
    Ctype *ret = ast->ctype;
    
    // 创建函数并标记为中断
    Func *f = ssa_build_function(b, ssa_strdup(isr_name), ret);
    current_label_blocks = make_dict(NULL);
    f->is_interrupt = true;
    f->interrupt_id = ast->interrupt_id;
    f->bank_id = ast->bank_id;
    
    // 中断函数无参数
    
    if (ast->body) {
        gen_stmt(b, ast->body);
    }

    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *blk = iter_next(&it);
        ssa_build_seal(b, blk);
    }
    
    if (b->cur_block) {
        ssa_build_ret(b, 0);
    }
}

void ast_to_ssa(SSABuild *b, Ast *ast) {
    if (!ast) return;
    switch (ast->type) {
    case AST_FUNC_DEF: gen_func(b, ast); break;
    case AST_INTERRUPT_DEF: gen_interrupt_func(b, ast); break;
    case AST_ASM: {
        if (!b || !b->unit) break;
        if (!b->unit->asm_blocks) b->unit->asm_blocks = make_list();
        list_push(b->unit->asm_blocks, ssa_strdup(ast->asm_text ? ast->asm_text : ""));
        break;
    }
    case AST_DECL: {
        // 处理全局变量声明
        Ast *var = ast->declvar;
        if (var && var->type == AST_GVAR) {
            long init_val = 0;
            bool has_init = false;
            Instr *init_instr = NULL;
            if (ast->declinit) {
                /* 如果初始化器是字符串字面量（用于指针或数组），确保把字符串本身作为独立全局加入unit，这样字符串会被导出 */
                if (ast->declinit->type == AST_STRING && ast->declinit->slabel) {
                    if (!ssa_find_global(b->unit, ast->declinit->slabel)) {
                        /* 构造一个持久化的 array 类型用于字符串常量的初始化 */
                        int slen = (int)strlen(ast->declinit->sval) + 1;
                        Ctype *sctype = ssa_alloc(sizeof(Ctype));
                        sctype->type = CTYPE_ARRAY;
                        sctype->ptr = ctype_char;
                        sctype->size = slen;
                        /* 将字符串常量放入 code 段 (.const) */
                        sctype->attr = (6 << 7); /* ctype_data = 6 */
                        sctype->bit_offset = 0;
                        sctype->bit_size = 0;
                        sctype->fields = NULL;
                        sctype->len = slen;

                        Instr *sinit = build_global_init_instr(b, sctype, ast->declinit);
                        bool s_has_init = (sinit != NULL);
                        ssa_add_global(b, ast->declinit->slabel, sctype, 0, s_has_init, sinit, true, false);
                    }
                }
                if (ast->declinit->type == AST_BIT_REF) {
                    Ast *bit = ast->declinit;
                    Ast *base = bit->struc;
                    if (base && base->type == AST_GVAR) {
                        GlobalVar *gbase = ssa_find_global(b->unit, base->varname);
                        if (gbase && gbase->has_init) {
                            int base_addr = (int)gbase->init_value;
                            int bit_idx = bit->bit_index & 0x7;
                            init_val = (base_addr & ~0x7) | bit_idx;
                            has_init = true;
                        }
                    }
                } else if (ast->declinit->type == '^') {
                    /* accept alternative representation: ( ^ base 1 ) */
                    Ast *left = ast->declinit->left;
                    Ast *right = ast->declinit->right;
                    Ast *base = NULL;
                    int bit_idx = -1;
                    if (left && left->type == AST_GVAR && right && right->type == AST_LITERAL) {
                        base = left; bit_idx = (int)right->ival;
                    } else if (right && right->type == AST_GVAR && left && left->type == AST_LITERAL) {
                        base = right; bit_idx = (int)left->ival;
                    }
                    if (base && bit_idx >= 0) {
                        GlobalVar *gbase = ssa_find_global(b->unit, base->varname);
                        if (gbase && gbase->has_init) {
                            int base_addr = (int)gbase->init_value;
                            init_val = (base_addr & ~0x7) | (bit_idx & 0x7);
                            has_init = true;
                        }
                    }
                } else if (ast->declinit->type == AST_LITERAL &&
                    is_inttype(ast->declinit->ctype)) {
                    init_val = ast->declinit->ival;
                    has_init = true;
                }

                /* 如果变量是指针并由字符串字面量初始化，创建一个带目标标签的 init_instr，
                   以便后端为其生成重定位（pointer -> string label） */
                if (ast->declinit->type == AST_STRING && var->ctype && var->ctype->type == CTYPE_PTR && ast->declinit->slabel) {
                    Instr *pinit = ssa_make_instr(b, IROP_CONST);
                    list_push(pinit->labels, ssa_strdup(ast->declinit->slabel));
                    init_instr = pinit;
                    /* 将指针变量本身也标记为 code 段，使其符号出现在 .const */
                    if (var->ctype) {
                        var->ctype->attr |= (6 << 7);
                    }
                    has_init = true;
                } else {
                    init_instr = build_global_init_instr(b, var->ctype, ast->declinit);
                    if (init_instr && init_instr->imm.blob.bytes && init_instr->imm.blob.len > 0) {
                        has_init = true;
                    } else if (init_instr && init_instr->labels &&
                               list_len(init_instr->labels) > 0) {
                        has_init = true;
                    }
                }
            }
            if (var->has_at) {
                Instr *ai = ssa_make_instr(b, IROP_INTTOPTR);
                ai->imm.ival = var->at_addr;
                init_instr = ai;
                has_init = true;
            }
            CtypeAttr attr = get_attr(var->ctype->attr);
            if (attr.ctype_extern && !has_init) {
                ssa_define_global(b, var->varname, var->ctype, 0, false, NULL,
                                  attr.ctype_static, true);
                break;
            }
            ssa_define_global(b, var->varname, var->ctype, init_val, has_init,
                              init_instr,
                              attr.ctype_static, attr.ctype_extern);
        }
        break;
    }
    default: break;
    }
}

static const char* get_type_str(Ctype *type) {
    if (!type) return "int";
    CtypeAttr a = get_attr(type->attr);
    bool uns = a.ctype_unsigned;
    switch (type->type) {
    case CTYPE_VOID: return "void";
    case CTYPE_BOOL: return uns ? "unsigned bool" : "bool";
    case CTYPE_CHAR: return uns ? "unsigned char" : "char";
    case CTYPE_INT: return uns ? "unsigned int" : "int";
    case CTYPE_LONG: return uns ? "unsigned long" : "long";
    case CTYPE_FLOAT: return "float";
    case CTYPE_DOUBLE: return "double";
    case CTYPE_PTR: return "ptr";
    default: return uns ? "unsigned int" : "int";
    }
}

static const char* get_addrspace_str(Ctype *type) {
    if (!type) return NULL;
    int data = get_attr(type->attr).ctype_data;
    switch (data) {
    case 1: return "data";
    case 2: return "idata";
    case 3: return "pdata";
    case 4: return "xdata";
    case 5: return "edata";
    case 6: return "code";
    default: return NULL;
    }
}

static void print_addrspace_suffix(FILE *fp, Ctype *type) {
    const char *s = get_addrspace_str(type);
    if (s) fprintf(fp, " @%s", s);
    if (type && type->size > 0) fprintf(fp, " @mem=%d", type->size);
}

static void print_arg(FILE *fp, ValueName val, List *consts) {
    if (consts && is_const(consts, val)) {
        fprintf(fp, "const %ld", get_const_val(consts, val));
    } else {
        fprintf(fp, "v%d", val);
    }
}

static Func *g_print_func = NULL;

static Instr *find_def_instr_print(Func *f, ValueName v) {
    if (!f) return NULL;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
            Instr *i = iter_next(&jt);
            if (i->dest == v) return i;
        }
        for (Iter jt = list_iter(b->phis); !iter_end(jt);) {
            Instr *p = iter_next(&jt);
            if (p->dest == v) return p;
        }
    }
    return NULL;
}

static bool suppress_const_print(Func *f, ValueName v) {
    Instr *def = find_def_instr_print(f, v);
    if (!def || def->op != IROP_CONST) return false;

    bool used = false;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
            Instr *i = iter_next(&jt);
            if (!i || !i->args) continue;
            for (int k = 0; k < i->args->len; ++k) {
                if (*(ValueName *)list_get(i->args, k) != v) continue;
                used = true;
                if (i->op == IROP_STORE && i->labels && i->labels->len > 0) {
                    char *label = (char *)list_get(i->labels, 0);
                    if (label && label[0] == '@') continue;
                }
                if (i->op == IROP_RET) continue;
                if (i->labels && i->labels->len > 0) {
                    char *tag = (char *)list_get(i->labels, 0);
                    /* if this instruction encodes an immediate operand (tag "imm"),
                       that immediate corresponds to the second operand for binops.
                       Only skip counting the use when we're inspecting that operand (k==1).
                    */
                    if (tag && strcmp(tag, "imm") == 0) {
                        if (k == 1) continue;
                    }
                }
                return false; /* 还有其他用途，不能隐藏 */
            }
        }
        for (Iter jt = list_iter(b->phis); !iter_end(jt);) {
            Instr *p = iter_next(&jt);
            if (!p || !p->args) continue;
            for (int k = 0; k < p->args->len; ++k) {
                if (*(ValueName *)list_get(p->args, k) == v) return false;
            }
        }
    }
    return true;
}

typedef struct {
    ValueName val;
    int64_t const_val;
} ConstEntry;

static List* collect_consts(Func *f) {
    List *consts = make_list();
    if (!f || !f->blocks) return consts;
    for (int j = 0; j < f->blocks->len; j++) {
        Block *blk = list_get(f->blocks, j);
        if (!blk || !blk->instrs) continue;
        for (int i = 0; i < blk->instrs->len; i++) {
            Instr *inst = list_get(blk->instrs, i);
            if (inst && inst->op == IROP_CONST && inst->dest > 0) {
                ConstEntry *e = ssa_alloc(sizeof(ConstEntry));
                e->val = inst->dest;
                e->const_val = inst->imm.ival;
                list_push(consts, e);
            }
        }
    }
    return consts;
}

static int64_t get_const_val(List *consts, ValueName val) {
    for (int i = 0; i < consts->len; i++) {
        ConstEntry *e = list_get(consts, i);
        if (e->val == val) return e->const_val;
    }
    return 0;
}

static bool is_const(List *consts, ValueName val) {
    for (int i = 0; i < consts->len; i++) {
        ConstEntry *e = list_get(consts, i);
        if (e->val == val) return true;
    }
    return false;
}

void ssa_print_instr(FILE *fp, Instr *i, List *consts) {
    if (!i) return;
    if (i->op == IROP_NOP) return;
    
    if (i->dest > 0) {
        fprintf(fp, "    v%d: %s = ", i->dest, get_type_str(i->type));
    } else {
        fprintf(fp, "    ");
    }
    
    switch (i->op) {
    case IROP_PARAM:
        fprintf(fp, "param %s", (char*)list_get(i->labels, 0));
        break;
    case IROP_CONST:
        fprintf(fp, "const %ld", (long)i->imm.ival);
        break;
    case IROP_NEG: {
        ValueName *a = list_get(i->args, 0);
        fprintf(fp, "neg v%d", *a);
        break;
    }
    case IROP_ADD: case IROP_SUB: case IROP_MUL: case IROP_DIV: case IROP_MOD:
    case IROP_AND: case IROP_OR: case IROP_XOR: case IROP_LAND: case IROP_LOR: {
        const char *op_str = (i->op == IROP_ADD) ? "add" :
                            (i->op == IROP_SUB) ? "sub" :
                            (i->op == IROP_MUL) ? "mul" :
                            (i->op == IROP_DIV) ? "div" :
                            (i->op == IROP_MOD) ? "mod" :
                            (i->op == IROP_AND) ? "and" :
                            (i->op == IROP_OR) ? "or" :
                            (i->op == IROP_LAND) ? "land" :
                            (i->op == IROP_LOR) ? "lor" : "xor";
        ValueName *a1 = list_get(i->args, 0);
        fprintf(fp, "%s v%d", op_str, *a1);
        if (i->labels && i->labels->len > 0) {
            char *tag = (char *)list_get(i->labels, 0);
            if (tag && strcmp(tag, "imm") == 0) {
                fprintf(fp, ", const %ld", (long)i->imm.ival);
                break;
            }
        }
        ValueName *a2 = list_get(i->args, 1);
        fprintf(fp, ", v%d", *a2);
        break;
    }
    case IROP_NOT: case IROP_LNOT: {
        const char *op_str = (i->op == IROP_NOT) ? "not" : "lnot";
        ValueName *a = list_get(i->args, 0);
        fprintf(fp, "%s v%d", op_str, *a);
        break;
    }
    case IROP_SHL: case IROP_SHR: {
        const char *op_str = (i->op == IROP_SHL) ? "shl" : "shr";
        ValueName *a1 = list_get(i->args, 0);
        fprintf(fp, "%s v%d", op_str, *a1);
        if (i->labels && i->labels->len > 0) {
            char *tag = (char *)list_get(i->labels, 0);
            if (tag && strcmp(tag, "imm") == 0) {
                fprintf(fp, ", const %ld", (long)i->imm.ival);
                break;
            }
        }
        ValueName *a2 = list_get(i->args, 1);
        fprintf(fp, ", v%d", *a2);
        break;
    }
    case IROP_EQ: case IROP_LT: case IROP_GT: case IROP_LE: case IROP_GE: case IROP_NE: {
        const char *op_str = (i->op == IROP_EQ) ? "eq" :
                            (i->op == IROP_LT) ? "lt" :
                            (i->op == IROP_GT) ? "gt" :
                            (i->op == IROP_LE) ? "le" :
                            (i->op == IROP_GE) ? "ge" : "ne";
        ValueName *a1 = list_get(i->args, 0);
        fprintf(fp, "%s v%d", op_str, *a1);
        if (i->labels && i->labels->len > 0) {
            char *tag = (char *)list_get(i->labels, 0);
            if (tag && strcmp(tag, "imm") == 0) {
                fprintf(fp, ", const %ld", (long)i->imm.ival);
                break;
            }
        }
        ValueName *a2 = list_get(i->args, 1);
        fprintf(fp, ", v%d", *a2);
        break;
    }
    case IROP_TRUNC: case IROP_ZEXT: case IROP_SEXT: 
    case IROP_BITCAST: case IROP_INTTOPTR: case IROP_PTRTOINT: {
        const char *op_str = (i->op == IROP_TRUNC) ? "trunc" :
                            (i->op == IROP_ZEXT) ? "zext" :
                            (i->op == IROP_SEXT) ? "sext" :
                            (i->op == IROP_BITCAST) ? "bitcast" :
                            (i->op == IROP_INTTOPTR) ? "inttoptr" : "ptrtoint";
        ValueName *a = list_get(i->args, 0);
        fprintf(fp, "%s v%d", op_str, *a);
        break;
    }
    case IROP_OFFSET: {
        ValueName *a1 = list_get(i->args, 0);
        fprintf(fp, "offset v%d, ", *a1);
        if (i->labels && i->labels->len >= 2) {
            char *tag = (char *)list_get(i->labels, 0);
            char *imm = (char *)list_get(i->labels, 1);
            if (tag && strcmp(tag, "imm") == 0 && imm) {
                fprintf(fp, "const %s", imm);
                fprintf(fp, ", #%ld", i->imm.ival);
                break;
            }
        }
        ValueName *a2 = list_get(i->args, 1);
        fprintf(fp, "v%d, #%ld", *a2, i->imm.ival);
        break;
    }
    case IROP_SELECT: {
        ValueName *c = list_get(i->args, 0);
        ValueName *t = list_get(i->args, 1);
        ValueName *f = list_get(i->args, 2);
        print_arg(fp, *c, consts);
        fprintf(fp, ": ");
        fprintf(fp, "select ");
        /* print true/false args; labels can override with imm1=/imm2= */
        if (i->labels) {
            const char *imm1 = NULL, *imm2 = NULL;
            for (Iter lt = list_iter(i->labels); !iter_end(lt);) {
                char *lbl = iter_next(&lt);
                if (!lbl) continue;
                if (strncmp(lbl, "imm1=", 5) == 0) {
                    imm1 = lbl + 5;
                    continue;
                }
                if (strncmp(lbl, "imm2=", 5) == 0) {
                    imm2 = lbl + 5;
                    continue;
                }
            }
            if (imm1) {
                fprintf(fp, "const %s", imm1);
            } else {
                print_arg(fp, *t, consts);
            }
            fprintf(fp, ", ");
            if (imm2) {
                fprintf(fp, "const %s", imm2);
            } else {
                print_arg(fp, *f, consts);
            }
        } else {
            print_arg(fp, *t, consts);
            fprintf(fp, ", ");
            print_arg(fp, *f, consts);
        }
        break;
    }
    case IROP_ASM: {
        const char *t = (i->labels && i->labels->len > 0) ? (char *)list_get(i->labels, 0) : "";
        fprintf(fp, "asm \"%s\"", t ? t : "");
        break;
    }
    case IROP_LOAD: {
        ValueName *p = list_get(i->args, 0);
        fprintf(fp, "load v%d", *p);
        print_addrspace_suffix(fp, i->mem_type);
        break;
    }
    case IROP_STORE: {
        // 检查是否是优化后的格式：labels[0] 以 '@' 开头
        if (i->labels->len > 0) {
            char *label = (char*)list_get(i->labels, 0);
            if (label && label[0] == '@') {
                fprintf(fp, "store %s, const %ld", label, i->imm.ival);
                print_addrspace_suffix(fp, i->mem_type);
                break;
            }
        }
        ValueName *p = list_get(i->args, 0);
        ValueName *v = list_get(i->args, 1);
        fprintf(fp, "store v%d, v%d", *p, *v);
        print_addrspace_suffix(fp, i->mem_type);
        break;
    }
    case IROP_ADDR:
        fprintf(fp, "addr @%s", (char*)list_get(i->labels, 0));
        print_addrspace_suffix(fp, i->mem_type);
        break;
    case IROP_PHI: {
        fprintf(fp, "phi ");
        bool first = true;
        for (int k = 0; k < i->args->len; k++) {
            ValueName *v = list_get(i->args, k);
            // 跳过自引用操作数（值等于phi节点自身的dest）
            if (*v == i->dest) continue;
            if (!first) fprintf(fp, ", ");
            first = false;
            char *lbl = list_get(i->labels, k);
            // label格式是"blockN"，输出为"%N"以保持一致性
            int block_id = 0;
            sscanf(lbl, "block%d", &block_id);
            fprintf(fp, "[v%d, b%d]", *v, block_id);
        }
        break;
    }
    case IROP_JMP: {
        char *lbl = (char*)list_get(i->labels, 0);
        int block_id = 0;
        sscanf(lbl, "block%d", &block_id);
        fprintf(fp, "jmp b%d", block_id);
        break;
    }
    case IROP_BR: {
        ValueName *c = list_get(i->args, 0);
        char *lbl_true = (char*)list_get(i->labels, 0);
        char *lbl_false = (char*)list_get(i->labels, 1);
        int block_id_true = 0, block_id_false = 0;
        sscanf(lbl_true, "block%d", &block_id_true);
        sscanf(lbl_false, "block%d", &block_id_false);
        fprintf(fp, "br v%d, b%d, b%d", *c,
                block_id_true, block_id_false);
        break;
    }
    case IROP_CALL: {
        bool indirect = i->labels && i->labels->len > 1 && strcmp((char*)list_get(i->labels, 1), "indirect") == 0;
        int arg_start = indirect ? 1 : 0;
        if (indirect && i->args && i->args->len > 0) {
            ValueName *callee = list_get(i->args, 0);
            fprintf(fp, "call *v%d @%s(", *callee, (char*)list_get(i->labels, 0));
        } else {
            fprintf(fp, "call @%s(", (char*)list_get(i->labels, 0));
        }
        for (int k = arg_start; k < i->args->len; k++) {
            if (k > arg_start) fprintf(fp, ", ");
            ValueName *v = list_get(i->args, k);
            fprintf(fp, "v%d", *v);
        }
        fprintf(fp, ")");
        break;
    }
    case IROP_RET: {
        fprintf(fp, "ret");
        if (i->args && i->args->len >= 1) {
            ValueName *v = list_get(i->args, 0);
            fprintf(fp, " ");
            print_arg(fp, *v, consts);
        } else if (i->labels && i->labels->len > 0) {
            char *tag = (char *)list_get(i->labels, 0);
            if (tag && strcmp(tag, "imm") == 0) {
                fprintf(fp, " const %ld", i->imm.ival);
            }
        }
        break;
    }
    default:
        fprintf(fp, "op%d", i->op);
    }
    fprintf(fp, "\n");
}

void ssa_print_func(FILE *fp, Func *f) {
    if (!f) return;
    g_print_func = f;
    fprintf(fp, "@%s(", f->name);
    if (f->params) {
        for (int i = 0; i < f->params->len; i++) {
            if (i > 0) fprintf(fp, ", ");
            Ctype *pt = NULL;
            if (f->param_types && i < f->param_types->len) {
                pt = (Ctype *)list_get(f->param_types, i);
            }
            fprintf(fp, "%s: %s", (char*)list_get(f->params, i), get_type_str(pt));
        }
    }
    fprintf(fp, "): %s {\n", get_type_str(f->ret_type));
    
    // 收集所有常量定义
    List *consts = collect_consts(f);
    
    if (f->blocks) {
        int printable_blocks = 0;
        int printable_only_id = -1;
        for (int j = 0; j < f->blocks->len; j++) {
            Block *blk = list_get(f->blocks, j);
            if (!blk) continue;
            bool is_first = (j == 0);
            bool has_preds = blk->preds && blk->preds->len > 0;
            if (!has_preds) {
                /* 如果还有其他块的终止指令引用此块（标签中存在本块id），也视为有前驱 */
                for (int x = 0; x < f->blocks->len && !has_preds; ++x) {
                    Block *tb = list_get(f->blocks, x);
                    if (!tb || !tb->instrs || tb->instrs->len == 0) continue;
                    Instr *tterm = (Instr *)list_get(tb->instrs, tb->instrs->len - 1);
                    if (!tterm || !tterm->labels) continue;
                    for (int k = 0; k < tterm->labels->len; ++k) {
                        int tid = -1;
                        sscanf((char *)list_get(tterm->labels, k), "block%d", &tid);
                        if (tid == (int)blk->id) { has_preds = true; break; }
                    }
                }
            }
            bool has_instrs = (blk->phis && blk->phis->len > 0) ||
                              (blk->instrs && blk->instrs->len > 0);
            if (!is_first && !has_preds && !has_instrs) {
                continue;
            }
            printable_blocks++;
            printable_only_id = blk->id;
        }
        for (int j = 0; j < f->blocks->len; j++) {
            Block *blk = list_get(f->blocks, j);
            if (!blk) continue;
            // 跳过空死块：无前驱且无指令的块（除了第一个块）
            bool is_entry = (f->entry && blk == f->entry);
            bool has_preds = blk->preds && blk->preds->len > 0;
            bool has_instrs = (blk->phis && blk->phis->len > 0) ||
                              (blk->instrs && blk->instrs->len > 0);
            if (!is_entry && !has_preds && !has_instrs) {
                continue; // 跳过空死块
            }
            if (!(printable_blocks == 1 && printable_only_id == 0)) {
                fprintf(fp, "\n  b%d:\n", blk->id);
            }
            
            if (blk->phis) {
                for (int i = 0; i < blk->phis->len; i++) {
                    Instr *phi = list_get(blk->phis, i);
                    if (phi) ssa_print_instr(fp, phi, consts);
                }
            }
            
            if (blk->instrs) {
                for (int i = 0; i < blk->instrs->len; i++) {
                    Instr *inst = list_get(blk->instrs, i);
                    if (inst && inst->op != IROP_PHI) { // PHI已在上面打印
                        if (inst->op == IROP_CONST && suppress_const_print(f, inst->dest))
                            continue;
                        ssa_print_instr(fp, inst, consts);
                    }
                }
            }
        }
    }
    g_print_func = NULL;
    fprintf(fp, "}\n");
}

void ssa_print(FILE *fp, SSAUnit *unit) {
    if (unit->globals && unit->globals->len > 0) {
        Dict *reg_map = make_dict(NULL);
        for (Iter it = list_iter(unit->globals); !iter_end(it);) {
            GlobalVar *g = iter_next(&it);
            if (!g || !g->type) continue;
            CtypeAttr a = get_attr(g->type->attr);
            if (a.ctype_register && g->type->type != CTYPE_BOOL && g->has_init) {
                char key[8];
                snprintf(key, sizeof(key), "%02X", (int)(g->init_value & 0xFF));
                dict_put(reg_map, ssa_strdup(key), ssa_strdup(g->name));
            }
        }

        fprintf(fp, "@globals {\n");
        for (Iter it = list_iter(unit->globals); !iter_end(it);) {
            GlobalVar *g = iter_next(&it);
            if (!g) continue;
            /* sfr / sbit (8051 extension): address/bit in Ctype.bit_offset/bit_size. */
            if (g->type && get_attr(g->type->attr).ctype_register) {
                if (g->type->bit_size == -1 && g->type->bit_offset >= 0x80) {
                    fprintf(fp, "  @%s sfr = {0x%X} ; char\n",
                            g->name, g->type->bit_offset);
                    continue;
                }
                if (g->type->bit_offset >= 0x80
                    && g->type->bit_size >= 0 && g->type->bit_size <= 7) {
                    fprintf(fp, "  @%s sbit = {0x%X.%d}\n",
                            g->name, g->type->bit_offset, g->type->bit_size);
                    continue;
                }
            }
            if (g->type && get_attr(g->type->attr).ctype_register  && g->has_init) {
                int addr = (int)g->init_value;
                if (g->type->type == CTYPE_BOOL) {
                    int base = addr & ~0x7;
                    int bit = addr & 0x7;
                    fprintf(fp, "  @%s sbit = {0x%X.%d}\n", g->name, base, bit);
                    continue;
                } else if (g->type->type == CTYPE_CHAR) {
                    fprintf(fp, "  @%s sfr = {0x%X} ; char\n", g->name, addr); continue;
                } else if (g->type->type == CTYPE_INT) {
                    fprintf(fp, "  @%s sfr16 = {0x%X} ; int\n", g->name, addr); continue;
                }
            }

            fprintf(fp, "  @%s: %s", g->name, ctype_to_string(g->type));
            if (g->has_init) {
                if (g->init_instr && g->init_instr->op == IROP_CONST &&
                    g->init_instr->imm.blob.bytes && g->init_instr->imm.blob.len > 0) {
                    if (g->type && g->type->type == CTYPE_ARRAY &&
                        g->type->ptr && g->type->ptr->type == CTYPE_CHAR) {
                        int len = g->init_instr->imm.blob.len;
                        char *tmp = ssa_alloc((size_t)len + 1);
                        memcpy(tmp, g->init_instr->imm.blob.bytes, (size_t)len);
                        int slen = 0;
                        while (slen < len && tmp[slen] != '\0') slen++;
                        tmp[slen] = '\0';
                        fprintf(fp, " = \"%s\"", quote_cstring(tmp));
                    } else {
                        fprintf(fp, " = {");
                        for (int i = 0; i < g->init_instr->imm.blob.len; ++i) {
                            if (i > 0) fprintf(fp, ", ");
                            fprintf(fp, "0x%02X", g->init_instr->imm.blob.bytes[i]);
                        }
                        fprintf(fp, "}");
                        /* 指针字段地址重定位: 仿真器需要知道 blob 内偏移对应哪个符号
                         * (struct {int a; int *p;} s = {.p = &x}) — 否则 blob 中的
                         * 指针值只能猜 0, 与后端实际重定位后的结果不一致 */
                        if (g->init_instr->imm.blob.relocs &&
                            g->init_instr->imm.blob.relocs->len > 0) {
                            fprintf(fp, " ; relocs:");
                            for (int r = 0; r < g->init_instr->imm.blob.relocs->len; ++r) {
                                InitReloc *rel = (InitReloc *)list_get(
                                    g->init_instr->imm.blob.relocs, r);
                                if (!rel) continue;
                                fprintf(fp, " +%d=@%s", rel->offset, rel->symbol);
                            }
                        }
                    }
                } else if (g->init_instr && g->init_instr->labels &&
                           g->init_instr->labels->len > 0) {
                    /* 标量指针 = &全局符号: init_instr labels[0] 是目标符号名
                     * (int *p = &x) — 仿真器靠它把指针字段解析成目标地址 */
                    fprintf(fp, " = &@%s", (char *)list_get(g->init_instr->labels, 0));
                } else {
                    fprintf(fp, " = %ld", g->init_value);
                }
            }
            fprintf(fp, "\n");
        }
        fprintf(fp, "}\n\n");
    }
    for (Iter it = list_iter(unit->funcs); !iter_end(it);) {
        Func *f = iter_next(&it);
        ssa_print_func(fp, f);
        fprintf(fp, "\n");
    }
}

#ifdef MINITEST_IMPLEMENTATION
#include "minitest.h"

TEST(test, ssa) {
    char infile[256];
    printf("file path: ");
    if (!fgets(infile, sizeof infile, stdin) || !pp_preprocess_to_stdin(strtok(infile, "\n")))
        puts("preprocess fail"), exit(1);

    set_current_filename(infile);
    
    SSABuild *b = ssa_build_create();
    List *toplevels = read_toplevels();
    
    for (Iter i = list_iter(toplevels); !iter_end(i);) {
        Ast *v = iter_next(&i);
        printf("ast: %s\n", ast_to_string(v));
        ast_to_ssa(b, v);
    }
    
    printf("\n=== SSA Output ===\n");
    ssa_print(stdout, b->unit);
    
    ssa_build_destroy(b);
    list_free(cstrings);
    list_free(ctypes);
}
#endif