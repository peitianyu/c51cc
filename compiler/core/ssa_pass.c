#include "ssa.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <stdbool.h>

static SSAUnit *g_unit;

/* 返回块中最后一条非 NOP 指令 (真正的终止指令).
 * 定义在文件后半部, 这里前置声明. */
static Instr *block_last_effective_instr(Block *b);

/*---------- 通用基础设施 ----------*/
static void *pass_alloc(size_t sz) {
    void *p = malloc(sz);
    if (!p) { fputs("SSA Pass: out of memory\n", stderr); exit(1); }
    return memset(p, 0, sz);
}

static inline ValueName get_arg(const Instr *i, int idx) {
    return (i && i->args && idx < i->args->len)
           ? *(ValueName *)list_get(i->args, idx) : 0;
}

static bool block_ptr_eq(void *a, void *b) { return a == b; }

static int max_value_in_func(Func *f) {
    int maxv = 0;
    if (!f || !f->blocks) return 0;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        List *lists[2] = {b->phis, b->instrs};
        for (int li = 0; li < 2; li++) {
            if (!lists[li]) continue;
            for (Iter jt = list_iter(lists[li]); !iter_end(jt);) {
                Instr *i = iter_next(&jt);
                if (!i) continue;
                if (i->dest > maxv) maxv = i->dest;
                if (i->args) {
                    for (int k = 0; k < i->args->len; ++k) {
                        int v = *(ValueName *)list_get(i->args, k);
                        if (v > maxv) maxv = v;
                    }
                }
            }
        }
    }
    return maxv;
}

static Func *find_func_in_unit(const char *name) {
    if (!g_unit || !name) return NULL;
    for (Iter it = list_iter(g_unit->funcs); !iter_end(it);) {
        Func *f = iter_next(&it);
        if (f && f->name && strcmp(f->name, name) == 0) return f;
    }
    return NULL;
}

typedef struct { ValueName from, to; } ValueMapEntry;

typedef struct { const char *name; ValueName val; } ParamMapEntry;

static bool vmap_put(ValueMapEntry *map, int *count, int cap, ValueName from, ValueName to) {
    if (*count >= cap) return false;
    map[*count].from = from;
    map[*count].to = to;
    (*count)++;
    return true;
}

static ValueName vmap_get(ValueMapEntry *map, int count, ValueName from, bool *found) {
    for (int i = 0; i < count; ++i) {
        if (map[i].from == from) {
            if (found) *found = true;
            return map[i].to;
        }
    }
    if (found) *found = false;
    return 0;
}

static ValueName pmap_get(ParamMapEntry *map, int count, const char *name, bool *found) {
    for (int i = 0; i < count; ++i) {
        if (map[i].name && name && strcmp(map[i].name, name) == 0) {
            if (found) *found = true;
            return map[i].val;
        }
    }
    if (found) *found = false;
    return 0;
}

static bool inline_allowed_op(IrOp op) {
    switch (op) {
    case IROP_CONST:
    case IROP_ADD: case IROP_SUB: case IROP_MUL: case IROP_DIV: case IROP_MOD: case IROP_NEG:
    case IROP_AND: case IROP_OR: case IROP_XOR: case IROP_NOT:
    case IROP_SHL: case IROP_SHR:
    case IROP_LAND: case IROP_LOR:
    case IROP_EQ: case IROP_LT: case IROP_GT: case IROP_LE: case IROP_GE: case IROP_NE:
    case IROP_LNOT:
    case IROP_TRUNC: case IROP_ZEXT: case IROP_SEXT: case IROP_BITCAST:
    case IROP_INTTOPTR: case IROP_PTRTOINT:
    case IROP_OFFSET:
        return true;
    default:
        return false;
    }
}

/* 替换值：在phi参数和指令参数中替换 */
static void replace_value(Func *f, ValueName from, ValueName to) {
    if (!f || from == to) return;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        List *lists[2] = {b->phis, b->instrs};
        for (int li = 0; li < 2; li++) {
            if (!lists[li]) continue;
            for (Iter jt = list_iter(lists[li]); !iter_end(jt);) {
                Instr *i = iter_next(&jt);
                if (!i || !i->args) continue;
                for (int k = 0; k < i->args->len; ++k) {
                    ValueName *v = list_get(i->args, k);
                    if (v && *v == from) *v = to;
                }
            }
        }
    }
}

static bool block_has_ret(Block *b) {
    if (!b || !b->instrs) return false;
    for (Iter it = list_iter(b->instrs); !iter_end(it);) {
        Instr *i = iter_next(&it);
        if (i && i->op == IROP_RET) return true;
    }
    return false;
}

static void replace_phi_pred_label(Block *blk, int old_id, int new_id) {
    if (!blk || !blk->phis) return;
    char old_lbl[32], new_lbl[32];
    snprintf(old_lbl, sizeof(old_lbl), "block%d", old_id);
    snprintf(new_lbl, sizeof(new_lbl), "block%d", new_id);

    for (Iter it = list_iter(blk->phis); !iter_end(it);) {
        Instr *phi = iter_next(&it);
        if (!phi || !phi->labels) continue;
        for (int k = 0; k < phi->labels->len; ++k) {
            char *lbl = (char *)list_get(phi->labels, k);
            if (lbl && strcmp(lbl, old_lbl) == 0) {
                char *rep = pass_alloc(strlen(new_lbl) + 1);
                strcpy(rep, new_lbl);
                list_set(phi->labels, k, rep);
            }
        }
    }
}/* 复制 phi 的某前驱 arm 给新前驱 (jump_threading 保留 t 的其他前驱时用) */
static void phi_clone_arm_label(Block *blk, int old_id, int new_id) {
    if (!blk || !blk->phis) return;
    char oldlbl[32], newlbl[32];
    snprintf(oldlbl, sizeof(oldlbl), "block%d", old_id);
    snprintf(newlbl, sizeof(newlbl), "block%d", new_id);
    for (Iter it = list_iter(blk->phis); !iter_end(it);) {
        Instr *phi = iter_next(&it);
        if (!phi || phi->op != IROP_PHI || !phi->args || !phi->labels) continue;
        int n = phi->labels->len;
        for (int i = 0; i < n && i < phi->args->len; i++) {
            char *lbl = (char *)list_get(phi->labels, i);
            if (!lbl || strcmp(lbl, oldlbl) != 0) continue;
            ValueName *src = (ValueName *)list_get(phi->args, i);
            ValueName *dup = pass_alloc(sizeof(ValueName));
            *dup = src ? *src : 0;
            char *nl = pass_alloc(strlen(newlbl) + 1);
            strcpy(nl, newlbl);
            list_push(phi->args, dup);
            list_push(phi->labels, nl);
            break;
        }
    }
}


static void replace_label_all(Func *f, int old_id, int new_id) {
    if (!f || !f->blocks) return;
    char old_lbl[32], new_lbl[32];
    snprintf(old_lbl, sizeof(old_lbl), "block%d", old_id);
    snprintf(new_lbl, sizeof(new_lbl), "block%d", new_id);

    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        List *lists[2] = {b->phis, b->instrs};
        for (int li = 0; li < 2; li++) {
            if (!lists[li]) continue;
            for (Iter jt = list_iter(lists[li]); !iter_end(jt);) {
                Instr *i = iter_next(&jt);
                if (!i || !i->labels) continue;
                for (int k = 0; k < i->labels->len; ++k) {
                    char *lbl = (char *)list_get(i->labels, k);
                    if (lbl && strcmp(lbl, old_lbl) == 0) {
                        char *rep = pass_alloc(strlen(new_lbl) + 1);
                        strcpy(rep, new_lbl);
                        list_set(i->labels, k, rep);
                    }
                }
            }
        }
    }
}

static void list_remove_last(List *list, void **out) {
    if (out) *out = NULL;
    if (!list || !list->tail) return;
    ListNode *tail = list->tail;
    if (out) *out = tail->elem;
    list->tail = tail->prev;
    if (list->tail) list->tail->next = NULL;
    else list->head = NULL;
    free(tail);
    list->len--;
}

static void list_clear_shallow(List *list) {
    if (!list) return;
    ListNode *node = list->head;
    while (node) {
        ListNode *next = node->next;
        free(node);
        node = next;
    }
    list->len = 0;
    list->head = list->tail = NULL;
}

static bool phi_label_in_preds(Block *b, const char *lbl);

/* 从 blk 的 phi 里删除来自 pred_id 的 arm (args/labels 成对移除)。
 * CFG 边消失后必须做: 残留 arm 会挡常量折叠, 也让死块永远清不掉。 */
static bool phi_drop_arm(Block *blk, int pred_id) {
    if (!blk || !blk->phis) return false;
    char lbl[32];
    snprintf(lbl, sizeof(lbl), "block%d", pred_id);
    bool changed = false;
    for (Iter it = list_iter(blk->phis); !iter_end(it);) {
        Instr *p = iter_next(&it);
        if (!p || p->op != IROP_PHI || !p->args || !p->labels) continue;
        int n = (int)list_len(p->args);
        int nl = (int)list_len(p->labels);
        if (n != nl || n <= 1) continue;
        int drop = 0;
        for (int k = 0; k < nl; k++) {
            const char *l = (const char*)list_get(p->labels, k);
            if (l && strcmp(l, lbl) == 0) drop++;
        }
        if (drop == 0 || drop >= n) continue;
        List *na = make_list();
        List *nlb = make_list();
        for (int k = 0; k < n; k++) {
            const char *l = (const char*)list_get(p->labels, k);
            if (l && strcmp(l, lbl) == 0) continue;
            list_push(na, list_get(p->args, k));
            list_push(nlb, list_get(p->labels, k));
        }
        list_clear_shallow(p->args);
        list_clear_shallow(p->labels);
        for (Iter qit = list_iter(na); !iter_end(qit);) list_push(p->args, iter_next(&qit));
        for (Iter qit = list_iter(nlb); !iter_end(qit);) list_push(p->labels, iter_next(&qit));
        free(na); free(nlb);
        changed = true;
    }
    return changed;
}

/* 仅改终止指令 (JMP/BR) 里的块标签 (合并/消除块后重定向跳转目标)。
 * 不改 phi 标签: 过时 phi arm 应删除, 不是改成别的块号。 */
static void replace_label_in_terms(Func *f, int old_id, int new_id) {
    if (!f || !f->blocks) return;
    char old_lbl[32], new_lbl[32];
    snprintf(old_lbl, sizeof(old_lbl), "block%d", old_id);
    snprintf(new_lbl, sizeof(new_lbl), "block%d", new_id);
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b || !b->instrs) continue;
        for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
            Instr *i = iter_next(&jt);
            if (!i || !i->labels) continue;
            if (i->op != IROP_JMP && i->op != IROP_BR) continue;
            for (int k = 0; k < i->labels->len; ++k) {
                const char *lbl = (const char*)list_get(i->labels, k);
                if (lbl && strcmp(lbl, old_lbl) == 0) {
                    char *rep2 = pass_alloc(strlen(new_lbl) + 1);
                    strcpy(rep2, new_lbl);
                    list_set(i->labels, k, rep2);
                }
            }
        }
    }
}

/* SSA 不变量自检 (CC_SSA_CHECK=1, 兼容 C51CC_SSA_CHECK): 所有使用值有定义 / phi arm label 是真实前驱 */
static void ssa_check_func(Func *f, const char *where) {
    if (!cc_getenv("SSA_CHECK") || !f || !f->blocks) return;
    int maxv = max_value_in_func(f) + 2;
    unsigned char *def = calloc((size_t)maxv, 1);
    if (!def) return;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        if (b->instrs) {
            for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
                Instr *i = iter_next(&jt);
                if (i && i->op != IROP_NOP && i->dest > 0 && i->dest < maxv) def[i->dest] = 1;
            }
        }
        if (b->phis) {
            for (Iter jt = list_iter(b->phis); !iter_end(jt);) {
                Instr *i = iter_next(&jt);
                if (i && i->op != IROP_NOP && i->dest > 0 && i->dest < maxv) def[i->dest] = 1;
            }
        }
    }
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        if (b->instrs) {
            for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
                Instr *i = iter_next(&jt);
                if (!i || i->op == IROP_NOP || !i->args) continue;
                for (Iter at = list_iter(i->args); !iter_end(at);) {
                    ValueName *ap = iter_next(&at);
                    if (ap && *ap > 0 && *ap < maxv && !def[*ap])
                        fprintf(stderr, "[ssa-check] after %s: fn=%s b%ld op=%d uses undefined v%d%c",
                                where, f->name ? f->name : "?", (long)b->id, (int)i->op, *ap, 10);
                }
            }
        }
        if (b->phis) {
            for (Iter jt = list_iter(b->phis); !iter_end(jt);) {
                Instr *i = iter_next(&jt);
                if (!i || i->op != IROP_PHI) continue;
                if (i->args) {
                    for (Iter at = list_iter(i->args); !iter_end(at);) {
                        ValueName *ap = iter_next(&at);
                        if (ap && *ap > 0 && *ap < maxv && !def[*ap])
                            fprintf(stderr, "[ssa-check] after %s: fn=%s b%ld phi v%d uses undefined v%d%c",
                                    where, f->name ? f->name : "?", (long)b->id, i->dest, *ap, 10);
                    }
                }
                if (i->labels && b->preds && b->preds->len > 0) {
                    for (int k = 0; k < (int)list_len(i->labels); k++) {
                        const char *lbl = (const char*)list_get(i->labels, k);
                        int bid_chk = -1;
                        if (!lbl || sscanf(lbl, "block%d", &bid_chk) != 1) continue;
                        if (!phi_label_in_preds(b, lbl))
                            fprintf(stderr, "[ssa-check] after %s: fn=%s b%ld phi v%d stale arm lbl=%s%c",
                                    where, f->name ? f->name : "?", (long)b->id, i->dest, lbl, 10);
                    }
                }
            }
        }
    }
    free(def);
}

static bool block_only_jmp_in_func(Func *f, Block *b, Instr **term_out) {
    (void)f;
    if (term_out) *term_out = NULL;
    if (!b || !b->instrs) return false;
    Instr *term = NULL;
    for (Iter it = list_iter(b->instrs); !iter_end(it);) {
        Instr *i = iter_next(&it);
        if (!i || i->op == IROP_NOP) continue;
        /* PARAM 不能被跳过: 这些块消除/内联 pass 会清空块指令,
         * 丢弃 PARAM 会让函数形参值无定义 (isel: 值 N 无寄存器/常量/槽) */
        if (term) return false;
        term = i;
    }
    if (!term || term->op != IROP_JMP || !term->labels || term->labels->len < 1) return false;
    if (term_out) *term_out = term;
    return true;
}

static bool block_has_other_preds(Func *f, Block *t, Block *only) {
    if (!f || !t) return false;
    int tid = (int)t->id;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b || b == only) continue;
        if (!b->instrs || b->instrs->len == 0) continue;
        Instr *term = block_last_effective_instr(b);
        if (!term || !term->labels) continue;
        for (int k = 0; k < term->labels->len; k++) {
            int id = -1;
            sscanf((char *)list_get(term->labels, k), "block%d", &id);
            if (id == tid) return true;
        }
    }
    return false;
}

static bool block_only_ret(Block *b, Instr **ret_out) {
    if (ret_out) *ret_out = NULL;
    if (!b || !b->instrs) return false;
    Instr *term = NULL;
    for (Iter it = list_iter(b->instrs); !iter_end(it);) {
        Instr *i = iter_next(&it);
        if (!i || i->op == IROP_NOP) continue;
        if (term) return false;
        term = i;
    }
    if (!term || term->op != IROP_RET) return false;
    if (ret_out) *ret_out = term;
    return true;
}

static List *preds_remove(List *preds, Block *rem) {
    List *dst = make_list();
    if (!preds) return dst;
    for (Iter it = list_iter(preds); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (b != rem) list_push(dst, b);
    }
    return dst;
}

static void replace_term_target(Block *pred, int old_id, int new_id) {
    if (!pred || !pred->instrs || pred->instrs->len == 0) return;
    Instr *term = (Instr *)list_get(pred->instrs, pred->instrs->len - 1);
    if (!term || !term->labels) return;
    for (int k = 0; k < term->labels->len; ++k) {
        char *lbl = (char *)list_get(term->labels, k);
        if (!lbl) continue;
        int tid = -1;
        if (sscanf(lbl, "block%d", &tid) == 1 && tid == old_id) {
            char *rep = pass_alloc(32);
            snprintf(rep, 32, "block%d", new_id);
            list_set(term->labels, k, rep);
        }
    }
}

/*---------- 指令属性 ----------*/
static bool is_volatile_mem(const Instr *i) {
    if (!i || !i->mem_type) return false;
    CtypeAttr a = get_attr(i->mem_type->attr);
    return a.ctype_volatile || a.ctype_register;
}

static bool is_local_var(Func *f, const char *name) {
    if (!f || !name || !f->stack_offsets) return false;
    void *p = dict_get(f->stack_offsets, (char*)name);
    return (p != NULL);
}

static bool is_pure_instr(const Instr *i) {
    switch (i->op) {
    case IROP_CONST:
    case IROP_ADD: case IROP_SUB: case IROP_MUL: case IROP_DIV: case IROP_MOD:
    case IROP_AND: case IROP_OR:  case IROP_XOR:
    case IROP_SHL: case IROP_SHR: case IROP_NOT: case IROP_NEG: case IROP_LNOT:
    case IROP_LAND: case IROP_LOR:
    case IROP_EQ: case IROP_NE: case IROP_LT: case IROP_GT: case IROP_LE: case IROP_GE:
    case IROP_TRUNC: case IROP_ZEXT: case IROP_SEXT:
    case IROP_BITCAST: case IROP_INTTOPTR: case IROP_PTRTOINT:
    case IROP_SELECT: case IROP_PHI: case IROP_OFFSET: case IROP_ADDR:
        return true;
    case IROP_LOAD:
        return !is_volatile_mem(i);
    default:
        return false;
    }
}

static bool addr_used_only_by_loads(Func *f, ValueName addr) {
    if (!f || addr <= 0) return false;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        for (Iter jt = list_iter(b->phis); !iter_end(jt);) {
            Instr *p = iter_next(&jt);
            if (!p || !p->args) continue;
            for (int k = 0; k < p->args->len; ++k)
                if (*(ValueName *)list_get(p->args, k) == addr) return false;
        }
        for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
            Instr *i = iter_next(&jt);
            if (!i || !i->args) continue;
            for (int k = 0; k < i->args->len; ++k) {
                if (*(ValueName *)list_get(i->args, k) != addr) continue;
                if (i->op != IROP_LOAD) return false;
            }
        }
    }
    return true;
}

/*---------- 数据流辅助 ----------*/
static Instr *find_def_instr(Func *f, ValueName v) {
    if (!f || v <= 0) return NULL;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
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

/* debug validators removed for clean build - leave helpers minimal */

static Block *find_block_by_id(Func *f, int id) {
    if (!f || !f->blocks) return NULL;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (b && (int)b->id == id) return b;
    }
    return NULL;
}

static int max_block_id(Func *f) {
    int max_id = -1;
    if (!f || !f->blocks) return max_id;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (b && (int)b->id > max_id) max_id = (int)b->id;
    }
    return max_id;
}

static void rebuild_preds(Func *f) {
    if (!f || !f->blocks) return;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        if (!b->preds) b->preds = make_list();
        else list_clear_shallow(b->preds);
    }

    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b || !b->instrs || b->instrs->len == 0) continue;
        /* 用最后一条非 NOP 指令作为终止指令: 被 NOP 化的 phi 可能残留
         * 块标签, 若直接用 list_get(len-1) 会得到幻影 CFG 边. */
        Instr *term = block_last_effective_instr(b);
        if (!term || !term->labels) continue;
        for (int k = 0; k < term->labels->len; k++) {
            int tid = -1;
            sscanf((char *)list_get(term->labels, k), "block%d", &tid);
            Block *t = find_block_by_id(f, tid);
            if (t) list_unique_push(t->preds, b, block_ptr_eq);
        }
    }
}

/* 检查是否有任意指令或 PHI 的标签引用到块 b（例如 "blockN"） */
static bool block_referenced_by_any_label(Func *f, Block *b) {
    if (!f || !f->blocks || !b) return false;
    int bid = (int)b->id;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *tb = iter_next(&it);
        if (!tb) continue;
        List *lists[2] = {tb->phis, tb->instrs};
        for (int li = 0; li < 2; ++li) {
            List *lst = lists[li];
            if (!lst) continue;
            for (Iter jt = list_iter(lst); !iter_end(jt);) {
                Instr *inst = iter_next(&jt);
                if (!inst || !inst->labels) continue;
                for (int k = 0; k < inst->labels->len; ++k) {
                    char *lbl = (char *)list_get(inst->labels, k);
                    int id = -1;
                    if (lbl && sscanf(lbl, "block%d", &id) == 1 && id == bid) return true;
                }
            }
        }
    }
    return false;
}

static GlobalVar *find_global(const char *name) {
    if (!g_unit || !name) return NULL;
    for (Iter it = list_iter(g_unit->globals); !iter_end(it);) {
        GlobalVar *g = iter_next(&it);
        if (g->name && !strcmp(g->name, name)) return g;
    }
    return NULL;
}

static bool get_const_value(Func *f, ValueName v, int64_t *out) {
    Instr *i = find_def_instr(f, v);
    if (i && i->op == IROP_CONST) { if (out) *out = i->imm.ival; return true; }
    return false;
}

static bool get_shift_imm(Func *f, Instr *i, ValueName *lhs_out, int64_t *sh_out) {
    if (!i || (i->op != IROP_SHL && i->op != IROP_SHR) || !lhs_out || !sh_out) return false;
    if (!i->args || i->args->len < 1) return false;
    *lhs_out = get_arg(i, 0);
    if (i->args->len >= 2) {
        int64_t s = 0;
        if (get_const_value(f, get_arg(i, 1), &s)) { *sh_out = s; return true; }
    }
    if (i->labels && i->labels->len > 0) {
        char *tag = (char *)list_get(i->labels, 0);
        if (tag && strcmp(tag, "imm") == 0) { *sh_out = i->imm.ival; return true; }
    }
    return false;
}

static bool resolve_base_offset(Func *f, ValueName addr, ValueName *base, int64_t *off) {
    int64_t total = 0;
    ValueName cur = addr;
    for (int depth = 0; depth < 8; ++depth) {
        Instr *def = find_def_instr(f, cur);
        if (!def) return false;
        if (def->op == IROP_OFFSET) {
            ValueName b = get_arg(def, 0);
            int64_t o = 0;
            if (def->args && def->args->len >= 2) {
                ValueName ov = get_arg(def, 1);
                if (!get_const_value(f, ov, &o)) return false;
            } else if (def->labels && def->labels->len >= 2) {
                char *tag = (char *)list_get(def->labels, 0);
                char *imm = (char *)list_get(def->labels, 1);
                if (!tag || strcmp(tag, "imm") != 0 || !imm) return false;
                o = strtoll(imm, NULL, 10);
            } else {
                return false;
            }
            int64_t scale = def->imm.ival ? def->imm.ival : 1;
            total += o * scale;
            cur = b;
            continue;
        }
        if (def->op == IROP_ADD) {
            ValueName a0 = get_arg(def, 0), a1 = get_arg(def, 1);
            int64_t c = 0;
            if (get_const_value(f, a0, &c)) { total += c; cur = a1; continue; }
            if (get_const_value(f, a1, &c)) { total += c; cur = a0; continue; }
            return false;
        }
        if (def->op == IROP_ADDR) {
            if (base) *base = cur;
            if (off) *off = total;
            return true;
        }
        return false;
    }
    return false;
}

static bool is_local_addr_base(Func *f, ValueName base) {
    if (!f || !f->stack_offsets) return false;
    Instr *def = find_def_instr(f, base);
    if (!def || def->op != IROP_ADDR || !def->labels || def->labels->len == 0) return false;
    const char *name = (const char *)list_get(def->labels, 0);
    return name && dict_get(f->stack_offsets, (char *)name) != NULL;
}

static bool is_unsigned_type(Ctype *t) {
    return t && get_attr(t->attr).ctype_unsigned;
}

/* ADDR 值链 (经 OFFSET) 是否最终只被 LOAD 消费 — 数组元素访问不逃逸 */
static bool addr_chain_loads_only(ValueName v, int depth) {
    if (depth > 8 || v <= 0) return false;
    for (Iter it = list_iter(g_unit->funcs); !iter_end(it);) {
        Func *f = iter_next(&it);
        if (!f) continue;
        for (Iter bt = list_iter(f->blocks); !iter_end(bt);) {
            Block *b = iter_next(&bt);
            if (!b) continue;
            List *lists[2] = {b->phis, b->instrs};
            for (int li = 0; li < 2; li++) {
                if (!lists[li]) continue;
                for (Iter it2 = list_iter(lists[li]); !iter_end(it2);) {
                    Instr *u = iter_next(&it2);
                    if (!u || !u->args) continue;
                    for (int k = 0; k < u->args->len; ++k) {
                        ValueName *ap = (ValueName*)list_get(u->args, k);
                        if (!ap || *ap != v) continue;
                        if (u->op == IROP_LOAD) continue;
                        if (u->op == IROP_OFFSET) {
                            if (!addr_chain_loads_only(u->dest, depth + 1)) return false;
                            continue;
                        }
                        return false; /* CALL/STORE 值/算术/比较 = 逃逸 */
                    }
                }
            }
        }
    }
    return true;
}

/* 只读全局: 全 SSA 无 store @g + 所有 &g (ADDR) 只被 LOAD 消费 + 无 blob 指针 reloc 指向它。
 * 满足时 load g 可折叠为初始化常量 (即使无 const 关键字 — 53_global_init_expr/71_ifdef)。 */
static bool global_readonly(const char *name) {
    if (!g_unit || !name) return false;
    GlobalVar *g = find_global(name);
    if (!g) return false;
    /* extern 全局可能被其它编译单元修改 — 不可折叠 */
    if (g->is_extern) return false;
    /* static 变量 (含函数内 static 局部) 有跨调用状态 — 不可折叠 */
    if (get_attr(g->type ? g->type->attr : 0).ctype_static) return false;
    /* blob 指针 reloc: 其他全局初始化 (int *p = &x) 使 x 逃逸 */
    for (Iter git = list_iter(g_unit->globals); !iter_end(git);) {
        GlobalVar *og = iter_next(&git);
        if (!og || !og->init_instr || !og->init_instr->imm.blob.relocs) continue;
        for (Iter rit = list_iter(og->init_instr->imm.blob.relocs); !iter_end(rit);) {
            InitReloc *r = iter_next(&rit);
            if (r && r->symbol && strcmp(r->symbol, name) == 0) return false;
        }
    }
    /* 全 SSA 无 store @name (含常规 `store ptr, val` 与优化 `store @sym, const` 两种格式) */
    for (Iter it = list_iter(g_unit->funcs); !iter_end(it);) {
        Func *f = iter_next(&it);
        if (!f) continue;
        for (Iter bt = list_iter(f->blocks); !iter_end(bt);) {
            Block *b = iter_next(&bt);
            if (!b) continue;
            for (Iter it2 = list_iter(b->instrs); !iter_end(it2);) {
                Instr *i = iter_next(&it2);
                if (!i || i->op != IROP_STORE) continue;
                /* 优化格式: store @sym, const */
                if (i->labels && i->labels->len > 0) {
                    const char *l = (const char*)list_get(i->labels, 0);
                    if (l && l[0] == '@' && strcmp(l + 1, name) == 0) return false;
                }
                /* 常规格式: store ptr, val — 解析 base 符号 */
                if (i->args && i->args->len >= 1) {
                    ValueName base = 0; int64_t off = 0;
                    if (resolve_base_offset(f, get_arg(i, 0), &base, &off)) {
                        Instr *bdef = find_def_instr(f, base);
                        if (bdef && bdef->op == IROP_ADDR && bdef->labels && bdef->labels->len > 0) {
                            const char *l = (const char*)list_get(bdef->labels, 0);
                            if (l && strcmp(l, name) == 0) return false;
                        }
                    }
                }
            }
        }
    }
    /* 所有 ADDR @name 的值只被 LOAD (或 OFFSET 链最终只被 LOAD) 消费
     * (未逃逸到 CALL/STORE 值/指针运算) — 101_fold_offset 数组元素访问 */
    for (Iter it = list_iter(g_unit->funcs); !iter_end(it);) {
        Func *f = iter_next(&it);
        if (!f) continue;
        for (Iter bt = list_iter(f->blocks); !iter_end(bt);) {
            Block *b = iter_next(&bt);
            if (!b) continue;
            List *lists[2] = {b->phis, b->instrs};
            for (int li = 0; li < 2; li++) {
                if (!lists[li]) continue;
                for (Iter it2 = list_iter(lists[li]); !iter_end(it2);) {
                    Instr *i = iter_next(&it2);
                    if (!i) continue;
                    if (i->op == IROP_ADDR && i->labels && i->labels->len > 0) {
                        /* ADDR labels 无 @ 前缀 (打印时加); 兼容优化格式 */
                        const char *l = (const char*)list_get(i->labels, 0);
                        if (!l) continue;
                        const char *base = (l[0] == '@') ? l + 1 : l;
                        if (strcmp(base, name) == 0) {
                            if (!addr_chain_loads_only(i->dest, 0)) return false;
                        }
                    }
                }
            }
        }
    }
    return true;
}

static bool is_const_global(GlobalVar *g) {
    if (!g || !g->type) return false;
    CtypeAttr a = get_attr(g->type->attr);
    if (a.ctype_volatile || a.ctype_register) return false;
    if (!g->has_init) return false;
    if (a.ctype_const && g->is_static) return true;
    /* 非 const: 全 SSA 无写 + &g 未逃逸才可折叠 (53_global_init_expr/71_ifdef 等) */
    return global_readonly(g->name);
}

static bool value_used(Func *f, ValueName v) {
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        List *lists[2] = {b->phis, b->instrs};
        for (int li = 0; li < 2; li++) {
            if (!lists[li]) continue;
            for (Iter jt = list_iter(lists[li]); !iter_end(jt);) {
                Instr *i = iter_next(&jt);
                if (!i) continue;
                if (i->args) {
                    for (int k = 0; k < i->args->len; ++k) {
                        ValueName av = *(ValueName *)list_get(i->args, k);
                        if (av != v) continue;
                        /* check if this argument is encoded as an immediate in labels */
                        bool is_imm = false;
                        if (i->labels) {
                            for (Iter lt = list_iter(i->labels); !iter_end(lt);) {
                                char *lbl = iter_next(&lt);
                                if (!lbl) continue;
                                char key[16];
                                snprintf(key, sizeof(key), "imm%d=", k);
                                if (strncmp(lbl, key, strlen(key)) == 0) { is_imm = true; break; }
                            }
                        }
                        if (is_imm) continue; /* not a real use */
                        return true;
                    }
                }
            }
        }
    }
    return false;
}

static int count_uses(Func *f, ValueName v) {
    int cnt = 0;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        List *lists[2] = {b->phis, b->instrs};
        for (int li = 0; li < 2; li++) {
            if (!lists[li]) continue;
            for (Iter jt = list_iter(lists[li]); !iter_end(jt);) {
                Instr *i = iter_next(&jt);
                if (!i) continue;
                if (i->args) {
                    for (int k = 0; k < i->args->len; ++k)
                        if (*(ValueName *)list_get(i->args, k) == v) cnt++;
                }
            }
        }
    }
    return cnt;
}

/*---------- 常量折叠 ----------*/
static bool fold_binary_op(IrOp op, int64_t a, int64_t b, bool u, int64_t *r) {
    uint64_t ua = (uint64_t)a, ub = (uint64_t)b;
    switch (op) {
    case IROP_ADD: *r = u ? (int64_t)(ua + ub) : (a + b); return true;
    case IROP_SUB: *r = u ? (int64_t)(ua - ub) : (a - b); return true;
    case IROP_MUL: *r = u ? (int64_t)(ua * ub) : (a * b); return true;
    case IROP_DIV: if (b == 0) return false; *r = u ? (int64_t)(ua / ub) : (a / b); return true;
    case IROP_MOD: if (b == 0) return false; *r = u ? (int64_t)(ua % ub) : (a % b); return true;
    case IROP_AND: *r = (int64_t)(ua & ub); return true;
    case IROP_OR:  *r = (int64_t)(ua | ub); return true;
    case IROP_XOR: *r = (int64_t)(ua ^ ub); return true;
    case IROP_SHL: *r = (int64_t)(ua << ub); return true;
    case IROP_SHR: *r = u ? (int64_t)(ua >> ub) : (a >> b); return true;
    case IROP_EQ:  *r = u ? ((int64_t)((uint64_t)a == (uint64_t)b)) : (a == b ? 1 : 0); return true;
    case IROP_NE:  *r = u ? ((int64_t)((uint64_t)a != (uint64_t)b)) : (a != b ? 1 : 0); return true;
    case IROP_LT:  *r = u ? (ua < ub) : (a < b); return true;
    case IROP_GT:  *r = u ? (ua > ub) : (a > b); return true;
    case IROP_LE:  *r = u ? (ua <= ub) : (a <= b); return true;
    case IROP_GE:  *r = u ? (ua >= ub) : (a >= b); return true;
    default: return false;
    }
}

/*---------- 统计结构 ----------*/
typedef struct { int rm, add, fold, merge, phi_rm; } Stats;

/* 过滤列表工具 */
static List *filter_list(List *src, bool (*pred)(void *, void *), void *aux) {
    List *dst = make_list();
    for (Iter it = list_iter(src); !iter_end(it);) {
        void *x = iter_next(&it);
        if (pred(x, aux)) list_push(dst, x);
    }
    return dst;
}

/*---------- 死代码消除 ----------*/
static bool dce_pred(void *inst, void *f_) {
    Instr *i = inst; Func *f = f_;
    if (i->op == IROP_PHI) return true;
    if (i->op == IROP_NOP) return false;
    if (is_pure_instr(i) && i->dest && !value_used(f, i->dest)) return false;
    return true;
}

static bool pass_dce(Func *f, Stats *s) {
    int rm0 = s->rm;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        int before = b->instrs ? b->instrs->len : 0;
        List *keep = filter_list(b->instrs, dce_pred, f);
        int after = keep ? keep->len : 0;
        int removed = before - after;
        if (removed > 0) {
            /* print removed instructions */
            for (int i = 0; i < before; ++i) {
                Instr *inst = (Instr *)list_get(b->instrs, i);
                bool keep_flag = false;
                for (int j = 0; j < after; ++j) {
                    Instr *k = (Instr *)list_get(keep, j);
                    if (k == inst) { keep_flag = true; break; }
                }
            }
        }
        s->rm += before - after;
        b->instrs = keep;
    }
    return s->rm != rm0;
}

/*---------- PHI 简化 ----------*/
static bool phi_pred(void *phi_, void *f_) {
    Instr *p = phi_; Func *f = f_;
    if (p->op != IROP_PHI) return true;
    ValueName first = 0;
    bool has_first = false;
    for (int i = 0; i < p->args->len; ++i) {
        ValueName v = *(ValueName *)list_get(p->args, i);
        if (v == p->dest) continue;
        if (!has_first) {
            first = v;
            has_first = true;
        } else if (v != first) {
            return true;
        }
    }
    return false;
}

static bool phi_simplify_value(Instr *p, Func *f, Stats *s) {
    if (!p || p->op != IROP_PHI || !p->args || p->args->len == 0) return false;

    ValueName rep = 0;
    bool has_rep = false, rep_is_const = false;
    int64_t rep_const = 0;

    for (int i = 0; i < p->args->len; ++i) {
        ValueName v = *(ValueName *)list_get(p->args, i);
        if (v == p->dest) continue;
        if (!has_rep) {
            rep = v; has_rep = true;
            rep_is_const = get_const_value(f, v, &rep_const);
        } else if (v != rep) {
            if (!rep_is_const) return false;
            int64_t cv = 0;
            if (!get_const_value(f, v, &cv) || cv != rep_const) return false;
        }
    }

    if (!has_rep) return false;

    if (rep_is_const) {
        p->op = IROP_CONST; p->imm.ival = rep_const;
        list_clear(p->args);
        if (p->labels) list_clear(p->labels);
    } else {
        p->op = IROP_TRUNC;
        list_clear(p->args);
        ValueName *pv = pass_alloc(sizeof *pv); *pv = rep;
        list_push(p->args, pv);
        if (p->labels) list_clear(p->labels);
    }
    ++s->fold;
    return true;
}

static bool phi_label_in_preds(Block *b, const char *lbl) {
    if (!b || !lbl || !b->preds || b->preds->len == 0) return false;
    int id = -1;
    if (sscanf(lbl, "block%d", &id) != 1) return true;
    for (Iter it = list_iter(b->preds); !iter_end(it);) {
        Block *pred = iter_next(&it);
        if (pred && (int)pred->id == id) return true;
    }
    return false;
}

/* 检查phi arm对应的前驱块是否已被完全清空（dead block）。
 * 只有当前驱块的instrs和phis都为空时，才认为该arm可以安全删除。
 * 注意：不依赖terminator是否指向当前块，因为其他pass可能尚未同步更新phi labels。 */
/* pass_phi 内可达块集合 (entry 沿 terminator 标签 BFS) */
static int g_phi_reach[1024];
static int g_phi_reach_n;
static void phi_reach_reset(Func *f) {
    g_phi_reach_n = 0;
    if (!f || !f->entry) return;
    Block *stack[1024]; int sp = 0;
    stack[sp++] = f->entry;
    while (sp > 0) {
        Block *b = stack[--sp];
        if (!b) continue;
        int seen = 0;
        for (int i = 0; i < g_phi_reach_n; i++)
            if (g_phi_reach[i] == (int)b->id) { seen = 1; break; }
        if (seen) continue;
        if (g_phi_reach_n < 1024) g_phi_reach[g_phi_reach_n++] = (int)b->id;
        Instr *tm = block_last_effective_instr(b);
        if (!tm || !tm->labels) continue;
        for (Iter lit = list_iter(tm->labels); !iter_end(lit);) {
            const char *tl = iter_next(&lit);
            int tid = -1;
            if (tl && sscanf(tl, "block%d", &tid) == 1) {
                Block *tb = find_block_by_id(f, tid);
                if (tb && sp < 1024) stack[sp++] = tb;
            }
        }
    }
}
static int phi_reach_has(int id) {
    for (int i = 0; i < g_phi_reach_n; i++)
        if (g_phi_reach[i] == id) return 1;
    return 0;
}

static bool phi_pred_reachable_via_term(Func *f, Block *b, const char *pred_lbl) {
    (void)b;
    if (!f || !pred_lbl) return true; /* 保守：保留 */
    int pred_id = -1;
    if (sscanf(pred_lbl, "block%d", &pred_id) != 1) return true; /* 非standard label，保守保留 */
    Block *pred_block = find_block_by_id(f, pred_id);
    if (!pred_block) return false; /* 块不存在，可以删除 */
    /* 只有当前驱块的instrs完全为空时（被unreachable_block_elim清空），才认为arm无效 */
    if (!pred_block->instrs || pred_block->instrs->len == 0) return false;
    return true; /* 前驱块有指令，保守保留phi arm */
}

static bool phi_prune_dead_edges(Block *b, Instr *p, Func *f) {
    if (!b || !p || p->op != IROP_PHI || !p->args || !p->labels || !f) return false;

    int n = p->args->len < p->labels->len ? p->args->len : p->labels->len;
    if (n <= 1) return false; /* 单arm phi，由phi_simplify_value处理 */

    List *new_args = make_list(), *new_labels = make_list();
    bool changed = false;

    for (int i = 0; i < n; i++) {
        const char *lbl = (const char *)list_get(p->labels, i);
        /* CFG 验证: terminator 可达 + preds 精确匹配 (pass_phi 开头已 rebuild_preds)
         * + entry 可达性 (剪掉"死块仍带指令"的过时 arm) */
        bool alive = phi_pred_reachable_via_term(f, b, lbl);
        if (alive && b->preds && b->preds->len > 0)
            alive = phi_label_in_preds(b, lbl);
        if (alive && lbl && g_phi_reach_n > 0) {
            int bid = -1;
            if (sscanf(lbl, "block%d", &bid) == 1 && !phi_reach_has(bid)) alive = false;
        }
        if (alive) {
            list_push(new_args, list_get(p->args, i));
            list_push(new_labels, list_get(p->labels, i));
        } else {
            changed = true;
        }
    }

    /* 安全检查：不删除所有arm，至少保留一个 */
    if (changed && new_args->len == 0) {
        free(new_args); free(new_labels);
        return false;
    }

    if (changed) {
        list_clear_shallow(p->args);
        list_clear_shallow(p->labels);
        for (Iter it = list_iter(new_args); !iter_end(it);) list_push(p->args, iter_next(&it));
        for (Iter it = list_iter(new_labels); !iter_end(it);) list_push(p->labels, iter_next(&it));
    }

    free(new_args); free(new_labels);
    return changed;
}

static bool phi_dedup_edges(Instr *p) {
    if (!p || p->op != IROP_PHI || !p->args || !p->labels) return false;
    int n = p->args->len < p->labels->len ? p->args->len : p->labels->len;
    if (n <= 1) return false;

    List *args_tmp = make_list(), *labels_tmp = make_list();
    bool changed = false;

    for (int i = 0; i < n; ++i) {
        ValueName *v = list_get(p->args, i);
        char *lbl = list_get(p->labels, i);
        bool dup = false;
        for (Iter it = list_iter(labels_tmp); !iter_end(it);) {
            char *existing = iter_next(&it);
            if (existing && lbl && strcmp(existing, lbl) == 0) { dup = true; break; }
        }
        if (dup) { changed = true; continue; }
        list_push(args_tmp, v);
        list_push(labels_tmp, lbl);
    }

    if (changed) {
        list_clear_shallow(p->args);
        list_clear_shallow(p->labels);
        for (Iter it = list_iter(args_tmp); !iter_end(it);) list_push(p->args, iter_next(&it));
        for (Iter it = list_iter(labels_tmp); !iter_end(it);) list_push(p->labels, iter_next(&it));
    }

    list_clear_shallow(args_tmp);
    list_clear_shallow(labels_tmp);
    free(args_tmp); free(labels_tmp);
    return changed;
}

static bool pass_phi(Func *f, Stats *s) {
    int rm0 = s->phi_rm;
    bool changed = false;
    rebuild_preds(f);
    phi_reach_reset(f);
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        for (Iter kt = list_iter(b->phis); !iter_end(kt);) {
            Instr *p = iter_next(&kt);
            if (phi_prune_dead_edges(b, p, f)) changed = true;
            if (phi_dedup_edges(p)) changed = true;
            /* dedup 可能把多 arm 变单 arm (重复 label), 必须在 filter 之前
             * simplify, 否则单 arm phi 被 phi_pred 当 trivial 删除而 dest
             * 仍被引用 -> 悬空 (bug-2458). */
            if (phi_simplify_value(p, f, s)) changed = true;
        }
        List *keep = filter_list(b->phis, phi_pred, f);
        s->phi_rm += b->phis->len - keep->len;
        /* 非 PHI (phi_simplify_value 把 phi 降级成的 TRUNC/CONST) 不能留在 phis：
         * isel_block 只对 phis 里的 IROP_PHI 分配槽，TRUNC 会被忽略 → dest 槽未写 →
         * 下游 phi 读到残留 (0057-duff: v127 幽灵)。移到 instrs 头部保持块首语义。 */
        List *keep_phi = make_list();
        List *moved = make_list();
        for (Iter kt2 = list_iter(keep); !iter_end(kt2);) {
            Instr *p = iter_next(&kt2);
            if (p && p->op == IROP_PHI) list_push(keep_phi, p);
            else list_push(moved, p);
        }
        b->phis = keep_phi;
        if (list_len(moved) > 0) {
            List *ni = make_list();
            for (Iter jt2 = list_iter(moved); !iter_end(jt2);) list_push(ni, iter_next(&jt2));
            for (Iter jt3 = list_iter(b->instrs); !iter_end(jt3);) {
                Instr *ii = iter_next(&jt3);
                /* ssa_emit 把 phi 同时放进 phis 与 instrs; 移到头部时不能重复添加
                 * (重复条目会让 const_merge/dce 把同一指令当两份处理 → 自 NOP 悬空) */
                int dup = 0;
                for (Iter mt = list_iter(moved); !iter_end(mt);) {
                    if (iter_next(&mt) == ii) { dup = 1; break; }
                }
                if (!dup) list_push(ni, ii);
            }
            b->instrs = ni;
            changed = true;
        }
        list_clear_shallow(keep);
        free(keep);
    }
    return changed || s->phi_rm != rm0;
}

/*---------- 移除未使用的 CONST 指令 ----------*/
/* 值 v 是否被真正的使用消费（OFFSET 的 imm 内联形式不再消费 args[1] 的常量值） */
static bool value_used_effectively(Func *f, ValueName v) {
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        List *lists[2] = { b->phis, b->instrs };
        for (int li = 0; li < 2; li++) {
            if (!lists[li]) continue;
            for (Iter jt = list_iter(lists[li]); !iter_end(jt);) {
                Instr *u = iter_next(&jt);
                if (!u || !u->args) continue;
                if (u->op == IROP_OFFSET && u->labels && u->labels->len >= 1) {
                    const char *tg = (const char*)list_get(u->labels, 0);
                    if (tg && strcmp(tg, "imm") == 0) {
                        /* 检查除 args[1] (已被 imm 内联) 之外是否引用 v */
                        for (int k = 0; k < u->args->len; ++k) {
                            if (k == 1) continue;
                            if (*(ValueName*)list_get(u->args, k) == v) return true;
                        }
                        continue;
                    }
                }
                for (int k = 0; k < u->args->len; ++k)
                    if (*(ValueName*)list_get(u->args, k) == v) return true;
            }
        }
    }
    return false;
}

static bool pass_remove_unused_consts(Func *f, Stats *s) {
    if (!f || !f->blocks) return false;
    bool changed = false;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b || !b->instrs) continue;
        List *keep = make_list();
        for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
            Instr *i = iter_next(&jt);
            if (!i) continue;
            if (i->op == IROP_CONST && i->dest && (cc_getenv("OLD_RUC") ? count_uses(f, i->dest) == 0 : !value_used_effectively(f, i->dest))) {
                ++s->rm; changed = true; continue; /* drop */
            }
            list_push(keep, i);
        }
        if (changed) b->instrs = keep; else { list_clear_shallow(keep); free(keep); }
    }
    return changed;
}

static bool pass_phi_cleanup(Func *f, Stats *s) {
    bool changed = false;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b || !b->phis) continue;
        List *keep = make_list();
        for (Iter kt = list_iter(b->phis); !iter_end(kt);) {
            Instr *p = iter_next(&kt);
            if (p && p->op == IROP_PHI) list_push(keep, p);
            else { changed = true; if (s) s->phi_rm++; }
        }
        b->phis = keep;
    }
    return changed;
}

/* 检查一个值是否只能产生0或1（bool范围）*/
static bool is_bool_value(Func *f, ValueName v, int depth) {
    if (depth > 8) return false; /* 防止无限递归 */
    Instr *def = find_def_instr(f, v);
    if (!def) return false;
    switch (def->op) {
    case IROP_CONST:
        return def->imm.ival == 0 || def->imm.ival == 1;
    case IROP_EQ: case IROP_NE: case IROP_LT: case IROP_GT: case IROP_LE: case IROP_GE:
    case IROP_LNOT:
        return true; /* 比较/逻辑非结果总是0/1 */
    case IROP_LAND: case IROP_LOR:
        return true; /* 逻辑与/或结果也是0/1 */
    case IROP_ZEXT: case IROP_SEXT: case IROP_TRUNC:
        /* 若来源是bool范围，扩展后还是bool范围 */
        return is_bool_value(f, get_arg(def, 0), depth + 1);
    case IROP_PHI:
        if (!def->args) return false;
        for (Iter it = list_iter(def->args); !iter_end(it);) {
            ValueName *arg = iter_next(&it);
            if (!arg || *arg == 0) continue;
            if (!is_bool_value(f, *arg, depth + 1)) return false;
        }
        return def->args->len > 0; /* 所有phi来源都是bool */
    default:
        return false;
    }
}

/* 消除冗余的 ne(x, 0) 当 x 已经是 bool 范围（0/1）时：ne(x,0) == x */
static void replace_all_uses(Func *f, ValueName from, ValueName to, bool *changed);

/* ---- pass_zext_bool_fold: zext(比较/逻辑结果) 折叠 ----
 * C 比较/逻辑运算结果类型是 int (16 位), 值域 {0,1}; 其上再 zext 到 16 位
 * (unsigned int 等) 是恒等变换。把 zext 替换为直接用源值, 省 isel 的拷贝/
 * 寄存器压力 (尤其 zext 结果被物化/入 phi/存储时)。 */
static bool pass_zext_bool_fold(Func *f, Stats *s) {
    if (!f || !f->blocks) return false;
    bool changed = false;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b || !b->instrs) continue;
        for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
            Instr *i = iter_next(&jt);
            if (!i || i->op != IROP_ZEXT || i->dest <= 0 || !i->args || i->args->len < 1) continue;
            ValueName src = get_arg(i, 0);
            if (src <= 0) continue;
            Instr *def = find_def_instr(f, src);
            if (!def) continue;
            switch (def->op) {
            case IROP_EQ: case IROP_NE: case IROP_LT: case IROP_GT: case IROP_LE: case IROP_GE:
            case IROP_LNOT: case IROP_LAND: case IROP_LOR:
                break;
            default:
                continue;
            }
            int dsz = (i->type && i->type->size > 0) ? i->type->size : 2;
            int ssz = (def->type && def->type->size > 0) ? def->type->size : 2;
            if (dsz > 2 || ssz > 2) continue;     /* 仅 16 位以内 (值域 0/1 恒等) */
            replace_all_uses(f, i->dest, src, &changed);
            i->op = IROP_NOP;
            if (i->args) list_clear_shallow(i->args);
            if (i->labels) list_clear_shallow(i->labels);
            if (s) s->fold++;
            changed = true;
        }
    }
    return changed;
}

static bool pass_simplify_redundant_ne(Func *f, Stats *s) {
    if (!f || !f->blocks) return false;
    bool changed = false;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b || !b->instrs) continue;
        for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
            Instr *i = iter_next(&jt);
            if (!i || i->op != IROP_NE) continue;
            /* 检查是否是 ne(x, 0) */
            int64_t rhs_val = 0;
            if (!get_const_value(f, get_arg(i, 1), &rhs_val) || rhs_val != 0) continue;
            /* 也尝试从labels检查imm标签 */
            ValueName lhs = get_arg(i, 0);
            if (!is_bool_value(f, lhs, 0)) continue;
            /* ne(bool, 0) == bool — 变成 ZEXT(lhs) 以便 copy_prop 传播 */
            i->op = IROP_ZEXT;
            if (i->args) list_clear(i->args);
            if (i->labels) list_clear(i->labels);
            ValueName *p = pass_alloc(sizeof *p); *p = lhs;
            if (!i->args) i->args = make_list();
            list_push(i->args, p);
            ++s->fold; changed = true;
        }
    }
    return changed;
}

/*---------- 常量折叠 + store/ret 标记 ----------*/
static bool pass_const_fold(Func *f, Stats *s) {
    bool changed = false;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
            Instr *i = iter_next(&jt);
            if (!i || i->op == IROP_NOP || i->op == IROP_CONST) continue;

            int64_t a = 0, b_val = 0, r = 0;
            bool ha = get_const_value(f, get_arg(i, 0), &a);
            bool hb = get_const_value(f, get_arg(i, 1), &b_val);
            bool u = is_unsigned_type(i->type);
            /* 比较运算 (EQ/NE/LT/GT/LE/GE) 的符号性由操作数类型决定：
             * 任一操作数为 unsigned 则比较按无符号 (0106-bnot: -1 vs 65535U) */
            bool is_cmp = (i->op == IROP_EQ || i->op == IROP_NE ||
                           i->op == IROP_LT || i->op == IROP_GT ||
                           i->op == IROP_LE || i->op == IROP_GE);
            if (is_cmp) {
                Instr *d1 = find_def_instr(f, get_arg(i, 0));
                Instr *d2 = find_def_instr(f, get_arg(i, 1));
                if ((d1 && is_unsigned_type(d1->type)) ||
                    (d2 && is_unsigned_type(d2->type)))
                    u = true;
            }
            /* 算术/移位同样按操作数符号性 (C 常用算术转换): i->type 有时丢失
             * unsigned 属性 (105/111/115 常量折叠回归). */
            if (!is_cmp && i->args && i->args->len >= 1) {
                Instr *d1 = find_def_instr(f, get_arg(i, 0));
                if (d1 && is_unsigned_type(d1->type))
                    u = true;
                if (i->args->len >= 2) {
                    Instr *d2 = find_def_instr(f, get_arg(i, 1));
                    if (d2 && is_unsigned_type(d2->type))
                        u = true;
                }
            }
            bool ok = false;



            /* 如果第二个操作数是通过标签内联的立即数（例如 pass_binop_const_inline 使用的 "imm"
             * 或者其他 pass 使用的 "imm1=<val>"），这里也把它视为常量，以便后续折叠。
             */
            if (!hb && i->labels && i->labels->len > 0) {
                for (Iter lt = list_iter(i->labels); !iter_end(lt);) {
                    char *lbl = iter_next(&lt);
                    if (!lbl) continue;
                    const char *key1 = "imm1=";
                    if (strncmp(lbl, key1, strlen(key1)) == 0) {
                        b_val = strtoll(lbl + strlen(key1), NULL, 10);
                        hb = true; break;
                    }
                }
                if (!hb) {
                    char *tag = (char *)list_get(i->labels, 0);
                    if (tag && strcmp(tag, "imm") == 0) { hb = true; b_val = i->imm.ival; }
                }
            }

            /* 算术/移位常量折叠前先把操作数规范化到结果类型宽度与符号性:
             * 32 位 long 常量 0x80000000 必须按 -2147483648 参与有符号右移等. */
            if (ha && hb && !is_cmp) {
                int sz = (i->type && i->type->size > 0) ? i->type->size : 4;
                if (sz <= 4) {
                    if (u) {
                        uint64_t mask = (1ULL << (sz * 8)) - 1;
                        a = (int64_t)((uint64_t)a & mask);
                        b_val = (int64_t)((uint64_t)b_val & mask);
                    } else if (sz == 1) {
                        a = (int8_t)a; b_val = (int8_t)b_val;
                    } else if (sz == 2) {
                        a = (int16_t)a; b_val = (int16_t)b_val;
                    } else if (sz == 4) {
                        a = (int32_t)a; b_val = (int32_t)b_val;
                    }
                }
            }
            switch (i->op) {
            case IROP_ADD: case IROP_SUB: case IROP_MUL: case IROP_DIV: case IROP_MOD:
            case IROP_AND: case IROP_OR: case IROP_XOR:
            case IROP_SHL: case IROP_SHR:
            case IROP_EQ: case IROP_NE: case IROP_LT: case IROP_GT: case IROP_LE: case IROP_GE:
                ok = (ha && hb) && fold_binary_op(i->op, a, b_val, u, &r);
                /* 无符号比较截断：类型宽度 (16/32 位) 掩码后比较
                 * (uint64_t)(-1)≠65535, 但 16 位 unsigned(-1=65535)==65535) */
                if (ok && is_cmp) {
                    Instr *d1 = find_def_instr(f, get_arg(i, 0));
                    Instr *d2 = find_def_instr(f, get_arg(i, 1));
                    int sz1 = (d1 && d1->type) ? d1->type->size : 4;
                    int sz2 = (d2 && d2->type) ? d2->type->size : 4;
                    int sz = sz1 > sz2 ? sz1 : sz2;
                    if (sz <= 4) {
                        if (u) {
                            uint64_t mask = (1ULL << (sz * 8)) - 1;
                            uint64_t ma = (uint64_t)a & mask;
                            uint64_t mb = (uint64_t)b_val & mask;
                            switch (i->op) {
                            case IROP_EQ: r = (ma == mb ? 1 : 0); break;
                            case IROP_NE: r = (ma != mb ? 1 : 0); break;
                            case IROP_LT: r = (ma <  mb ? 1 : 0); break;
                            case IROP_GT: r = (ma >  mb ? 1 : 0); break;
                            case IROP_LE: r = (ma <= mb ? 1 : 0); break;
                            case IROP_GE: r = (ma >= mb ? 1 : 0); break;
                            }
                        } else {
                            /* 有符号比较同样需按操作数宽度规范化: 32 位 long 常量
                             * 0x80000000 与 -2147483648L 是同一 bit pattern
                             * (否则全局常量转发后  折叠成 true). */
                            int64_t sa = a, sb = b_val;
                            if (sz == 1) { sa = (int8_t)a; sb = (int8_t)b_val; }
                            else if (sz == 2) { sa = (int16_t)a; sb = (int16_t)b_val; }
                            else if (sz == 4) { sa = (int32_t)a; sb = (int32_t)b_val; }
                            switch (i->op) {
                            case IROP_EQ: r = (sa == sb ? 1 : 0); break;
                            case IROP_NE: r = (sa != sb ? 1 : 0); break;
                            case IROP_LT: r = (sa <  sb ? 1 : 0); break;
                            case IROP_GT: r = (sa >  sb ? 1 : 0); break;
                            case IROP_LE: r = (sa <= sb ? 1 : 0); break;
                            case IROP_GE: r = (sa >= sb ? 1 : 0); break;
                            }
                        }
                    }
                }
                break;
            case IROP_NEG: ok = ha; r = u ? (int64_t)(0ULL - (uint64_t)a) : -a; break;
            case IROP_NOT: ok = ha; r = ~a; break;
            case IROP_LNOT: ok = ha; r = !a; break;
            case IROP_LAND: if (ha && hb) { ok = true; r = (a != 0 && b_val != 0); } break;
            case IROP_LOR:  if (ha && hb) { ok = true; r = (a != 0 || b_val != 0); } break;
            case IROP_TRUNC:
                if (ha) {
                    int sz = i->type ? i->type->size : 1;
                    bool un = is_unsigned_type(i->type);
                    if (sz == 1)
                        r = un ? (int64_t)(uint8_t)a  : (int64_t)(int8_t)a;
                    else if (sz == 2)
                        r = un ? (int64_t)(uint16_t)a : (int64_t)(int16_t)a;
                    else if (sz == 4)
                        r = un ? (int64_t)(uint32_t)a : (int64_t)(int32_t)a;
                    else
                        r = a;
                    ok = true;
                }
                break;
            case IROP_SEXT:
                if (ha) {
                    int sz = i->type ? i->type->size : 2;
                    if      (sz == 1) r = (int64_t)(int8_t)a;
                    else if (sz == 2) r = (int64_t)(int16_t)a;
                    else if (sz == 4) r = (int64_t)(int32_t)a;
                    else              r = a;
                    ok = true;
                }
                break;
            case IROP_ZEXT:
                if (ha) {
                    int sz = i->type ? i->type->size : 2;
                    if      (sz == 1) r = (int64_t)(uint8_t)a;
                    else if (sz == 2) r = (int64_t)(uint16_t)a;
                    else if (sz == 4) r = (int64_t)(uint32_t)a;
                    else              r = (int64_t)(uint64_t)a;
                    ok = true;
                }
                break;
            case IROP_SELECT: {
                /* 若条件是常量，折叠为对应分支 */
                if (!ha) break; /* 条件不是常量，跳过 */
                /* args: [0]=cond, [1]=v_true, [2]=v_false */
                ValueName chosen = get_arg(i, a != 0 ? 1 : 2);
                int64_t cv = 0;
                if (chosen != 0 && get_const_value(f, chosen, &cv)) {
                    /* 被选分支也是常量，直接折叠 */
                    i->op = IROP_CONST; i->imm.ival = cv;
                    if (i->args) list_clear(i->args);
                    if (i->labels) list_clear(i->labels);
                    ++s->fold; changed = true;
                } else if (chosen != 0) {
                    /* 被选分支是变量，变成 ZEXT(chosen) 以供 copy_prop 传播 */
                    i->op = IROP_ZEXT;
                    if (i->args) list_clear(i->args);
                    if (i->labels) list_clear(i->labels);
                    ValueName *p = pass_alloc(sizeof *p); *p = chosen;
                    if (!i->args) i->args = make_list();
                    list_push(i->args, p);
                    ++s->fold; changed = true;
                }
                continue;
            }
            case IROP_STORE:
                if (i->args->len >= 2) {
                    Instr *addr = find_def_instr(f, get_arg(i, 0));
                    Instr *val = find_def_instr(f, get_arg(i, 1));
                    if (addr && addr->op == IROP_ADDR && val && val->op == IROP_CONST) {
                        const char *gname = (const char *)list_get(addr->labels, 0);
                        if (gname) {
                            i->imm.ival = val->imm.ival;
                            list_clear(i->labels);
                            char *lab = pass_alloc(strlen(gname) + 2);
                            lab[0] = '@'; strcpy(lab + 1, gname);
                            list_push(i->labels, lab);
                            ++s->fold; changed = true;
                        }
                    }
                }
                continue;
            case IROP_RET:
                continue;
            default: break;
            }
            if (ok) {
                /* Truncate result to the instruction's type to model C integer overflow.
                 * Arithmetic/bitwise ops on char/short may overflow 64-bit; we must
                 * clamp to the target width and sign.  Comparison results (0/1) need no
                 * truncation.  TRUNC already applies a mask, so skip it too. */
                bool needs_trunc =
                    i->op == IROP_ADD || i->op == IROP_SUB || i->op == IROP_MUL ||
                    i->op == IROP_DIV || i->op == IROP_MOD ||
                    i->op == IROP_AND || i->op == IROP_OR  || i->op == IROP_XOR ||
                    i->op == IROP_SHL || i->op == IROP_SHR ||
                    i->op == IROP_NEG || i->op == IROP_NOT;
                if (needs_trunc && i->type) {
                    int sz = i->type->size;
                    bool un = is_unsigned_type(i->type);
                    if (sz == 1) {
                        r = un ? (int64_t)(uint8_t)r : (int64_t)(int8_t)r;
                    } else if (sz == 2) {
                        r = un ? (int64_t)(uint16_t)r : (int64_t)(int16_t)r;
                    } else if (sz == 4) {
                        r = un ? (int64_t)(uint32_t)r : (int64_t)(int32_t)r;
                    }
                }
                i->op = IROP_CONST; i->imm.ival = r;
                if (i->args) list_clear(i->args);
                if (i->labels) list_clear(i->labels);
                ++s->fold; changed = true;
            }
        }
    }
    return changed;
}

/* 将只被单个用户使用的 CONST 内联到使用指令（目前处理 IROP_SELECT） */
static bool pass_inline_consts_into_instrs(Func *f, Stats *s) {
    if (!f || !f->blocks) return false;
    bool changed = false;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b || !b->instrs) continue;
        for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
            Instr *i = iter_next(&jt);
            if (!i) continue;
            if (i->op != IROP_SELECT) continue;

            for (int argidx = 1; argidx <= 2; ++argidx) {
                if (!i->args || i->args->len <= argidx) continue;
                ValueName av = *(ValueName *)list_get(i->args, argidx);
                if (av == 0) continue;
                Instr *def = find_def_instr(f, av);
                if (!def || def->op != IROP_CONST) continue;
                int uses = count_uses(f, av);
                if (uses != 1) continue; /* only inline single-use const */

                /* encode immediate into labels: imm{idx}=<val> */
                char buf[64]; snprintf(buf, sizeof(buf), "imm%d=%ld", argidx, (long)def->imm.ival);
                if (!i->labels) i->labels = make_list();
                char *lbl = pass_alloc(strlen(buf) + 1); strcpy(lbl, buf);
                list_push(i->labels, lbl);

                /* replace argument with 0 to remove usage link */
                ValueName *p = list_get(i->args, argidx);
                *p = 0;
                changed = true; ++s->fold;
            }
        }
    }
    return changed;
}

/*---------- 复制传播 ----------*/
static bool is_copy_instr(const Instr *i) {
    /* SEXT/ZEXT 只有在源类型与目标类型大小相同时才是真正的 copy。
     * 若大小不同（如 char→int），它改变了值的语义，不能被 copy propagation 消除。 */
    if (!i || !(i->op == IROP_ZEXT || i->op == IROP_SEXT)) return false;
    if (!i->args || i->args->len != 1) return false;
    /* i->type 是目标类型；若无目标类型信息则保守地不视为 copy */
    if (!i->type) return false;
    int dst_sz = i->type->size > 0 ? i->type->size : 2;
    /* 如果没有源类型信息，也保守地不视为 copy（让 isel 决定） */
    /* 这里只考虑 dest 大小和 src 大小相同的情况 */
    /* 实际上 ZEXT/SEXT 做类型扩展时永远不应被 copy_prop 消除 */
    /* 只有当目标类型和源类型大小完全相同时才 copy-prop */
    (void)dst_sz;
    return false; /* 禁止 copy-prop 消除 SEXT/ZEXT，保持扩展语义 */
}

/* 块内 use 替换（const_merge 用：跨块 use 保持原 const, 避免 NOP 后悬空） */
static void replace_block_uses(Block *b, ValueName from, ValueName to, bool *changed) {
    if (!b) return;
    List *lists[2] = {b->phis, b->instrs};
    for (int li = 0; li < 2; li++) {
        if (!lists[li]) continue;
        for (Iter jt = list_iter(lists[li]); !iter_end(jt);) {
            Instr *i = iter_next(&jt);
            if (!i || !i->args) continue;
            for (int k = 0; k < i->args->len; ++k) {
                ValueName *arg = list_get(i->args, k);
                if (*arg == from) { *arg = to; if (changed) *changed = true; }
            }
        }
    }
}

static void replace_all_uses(Func *f, ValueName from, ValueName to, bool *changed) {
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        replace_block_uses(b, from, to, changed);
    }
}



static bool pass_copy_prop(Func *f, Stats *s) {
    bool changed = false;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
            Instr *i = iter_next(&jt);
            if (!is_copy_instr(i)) continue;

            ValueName src = get_arg(i, 0);
            Instr *src_def = find_def_instr(f, src);
            while (src_def && is_copy_instr(src_def)) {
                src = get_arg(src_def, 0);
                src_def = find_def_instr(f, src);
            }

            if (src != i->dest) {
                replace_all_uses(f, i->dest, src, &changed);
                if (changed) {
                    i->op = IROP_NOP;
                    ++s->fold;
                }
            }
        }
    }
    return changed;
}

/*---------- 窄化算术：trunc(op(sext(x), sext(y))) -> op(x, y) ----------*/
/*
 * C 整数提升规则会让 char 运算变成 int 运算：
 *   char add_op(char a, char b) { return a + b; }
 * 编译为 SSA 后：
 *   v3 = sext(v1:char) -> int
 *   v4 = sext(v2:char) -> int
 *   v5 = add(v3, v4)   -> int
 *   v6 = trunc(v5)     -> char
 *   ret v6
 * 本 pass 将其窄化为：
 *   v6 = add(v1, v2)   -> char
 *   ret v6
 * 支持 add/sub/and/or/xor/mul/neg/not/div/mod 等运算；
 * 操作数可以是 sext(char)、zext(char) 或直接是 char 类型值；
 * 支持一侧是常量（通过 labels "imm" 编码）的情形。
 * 语义正确性：对所有可窄化的整数运算，低8位的结果与先在int中运算后trunc相同。
 */
static bool is_narrowable_op(IrOp op) {
    switch (op) {
    case IROP_ADD: case IROP_SUB: case IROP_AND: case IROP_OR: case IROP_XOR:
    case IROP_MUL: case IROP_NEG: case IROP_NOT:
    case IROP_DIV: case IROP_MOD:
        return true;
    default:
        return false;
    }
}

/* 计算函数中最大的 ValueName */
static ValueName narrow_max_value(Func *f) {
    ValueName mx = 0;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        List *lists[2] = {b->phis, b->instrs};
        for (int li = 0; li < 2; li++) {
            if (!lists[li]) continue;
            for (Iter jt = list_iter(lists[li]); !iter_end(jt);) {
                Instr *i = iter_next(&jt);
                if (!i) continue;
                if (i->dest > mx) mx = i->dest;
                if (i->args) {
                    for (int k = 0; k < i->args->len; k++) {
                        ValueName v = *(ValueName *)list_get(i->args, k);
                        if (v > mx) mx = v;
                    }
                }
            }
        }
    }
    return mx;
}

/* 检查值 v 的所有 uses 是否都在给定集合 ok_set 中（或者是 trunc->char）。
 * ok_set[v] 为 true 表示该值被认为"可narrow"。 */
static bool narrow_all_uses_in_set(Func *f, ValueName v, bool *ok_set, int maxv) {
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        List *lists[2] = {b->phis, b->instrs};
        for (int li = 0; li < 2; li++) {
            if (!lists[li]) continue;
            for (Iter jt = list_iter(lists[li]); !iter_end(jt);) {
                Instr *i = iter_next(&jt);
                if (!i || !i->args) continue;
                bool uses_v = false;
                for (int k = 0; k < i->args->len; k++) {
                    if (*(ValueName *)list_get(i->args, k) == v) { uses_v = true; break; }
                }
                if (!uses_v) continue;
                /* 此指令 uses v */
                if (i->op == IROP_TRUNC && i->type && i->type->size == 1) continue; /* ok: trunc->char */
                if (is_narrowable_op(i->op) && i->dest > 0 && i->dest <= maxv && ok_set[i->dest]) continue;
                return false; /* 不可接受的 use */
            }
        }
    }
    return true;
}

/* 检查值 v 是否为"char 源"：
 *   - char 类型直接返回 v
 *   - sext/zext(char) 返回 char_src
 *   - 若 v 在 can_narrow 中，返回 v（它将被 narrow 为 char）
 * 返回 0 表示无法获得 char 源。 */
static ValueName narrow_get_src(Func *f, ValueName v, bool *can_narrow, int maxv) {
    if (v == 0) return 0;
    Instr *def = find_def_instr(f, v);
    if (!def) return 0;
    if (def->type && def->type->size == 1) return v;
    if ((def->op == IROP_SEXT || def->op == IROP_ZEXT) &&
        def->args && def->args->len >= 1) {
        ValueName src = get_arg(def, 0);
        Instr *sdef = find_def_instr(f, src);
        if (sdef && sdef->type && sdef->type->size == 1) return src;
    }
    if (v > 0 && v <= maxv && can_narrow[v]) return v;
    return 0;
}

static bool pass_narrow_arith(Func *f, Stats *s) {
    if (!f) return false;

    /* -------- 第一阶段：找出所有"uses路径最终通向trunc->char"的int值 -------- */
    ValueName maxv = narrow_max_value(f);
    if (maxv <= 0) return false;

    /* use_reachable[v] = true 表示 v 的所有 uses 最终都在 narrow context 中 */
    bool *use_reachable = calloc(maxv + 1, sizeof(bool));
    if (!use_reachable) return false;

    /* 迭代到不动点：若一个 narrowable int op 的所有 uses 都在 use_reachable 中（或是 trunc->char），
     * 则把它加入 use_reachable */
    bool progress = true;
    while (progress) {
        progress = false;
        for (Iter it = list_iter(f->blocks); !iter_end(it);) {
            Block *b = iter_next(&it);
            if (!b) continue;
            for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
                Instr *i = iter_next(&jt);
                if (!i || i->dest <= 0 || i->dest > maxv) continue;
                if (use_reachable[i->dest]) continue;
                if (!is_narrowable_op(i->op)) continue;
                if (!i->type || i->type->size != 2) continue;
                if (narrow_all_uses_in_set(f, i->dest, use_reachable, maxv)) {
                    use_reachable[i->dest] = true;
                    progress = true;
                }
            }
        }
    }

    /* -------- 第二阶段：在 use_reachable 中，找出同时"args也都是char/sext/can_narrow"的 -------- */
    bool *can_narrow = calloc(maxv + 1, sizeof(bool));
    if (!can_narrow) { free(use_reachable); return false; }

    progress = true;
    while (progress) {
        progress = false;
        for (Iter it = list_iter(f->blocks); !iter_end(it);) {
            Block *b = iter_next(&it);
            if (!b) continue;
            for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
                Instr *i = iter_next(&jt);
                if (!i || i->dest <= 0 || i->dest > maxv) continue;
                if (can_narrow[i->dest]) continue;
                if (!use_reachable[i->dest]) continue; /* 不在第一阶段结果中 */
                if (!is_narrowable_op(i->op)) continue;
                if (!i->type || i->type->size != 2) continue;

                /* 检查所有 args 是否都有 char 源 */
                int nargs = i->args ? i->args->len : 0;
                bool all_args_ok = true;
                for (int k = 0; k < nargs && all_args_ok; k++) {
                    ValueName av = *(ValueName *)list_get(i->args, k);
                    if (narrow_get_src(f, av, can_narrow, maxv) == 0) {
                        all_args_ok = false;
                    }
                }
                if (!all_args_ok) continue;

                can_narrow[i->dest] = true;
                progress = true;
            }
        }
    }

    /* -------- 第三阶段：执行 narrow -------- */
    bool changed = false;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
            Instr *i = iter_next(&jt);
            if (!i) continue;

            /* --- 处理 can_narrow 的 int op：args 替换为 char 源，type 改为 char --- */
            if (is_narrowable_op(i->op) && i->type && i->type->size == 2 &&
                i->dest > 0 && i->dest <= maxv && can_narrow[i->dest]) {
                int nargs = i->args ? i->args->len : 0;
                bool any_changed = false;
                Ctype *char_type = NULL;
                for (int k = 0; k < nargs; k++) {
                    ValueName av = *(ValueName *)list_get(i->args, k);
                    ValueName cv = narrow_get_src(f, av, can_narrow, maxv);
                    if (cv != 0 && cv != av) {
                        *(ValueName *)list_get(i->args, k) = cv;
                        any_changed = true;
                    }
                    /* 收集 char 类型指针 */
                    if (cv != 0 && char_type == NULL) {
                        Instr *cdef = find_def_instr(f, cv);
                        if (cdef && cdef->type && cdef->type->size == 1)
                            char_type = cdef->type;
                    }
                }
                /* 更新 type 为 char */
                if (char_type && i->type != char_type) {
                    i->type = char_type;
                    any_changed = true;
                }
                if (any_changed) { ++s->fold; changed = true; }
                continue;
            }

            /* --- 处理 TRUNC -> char（src 在 can_narrow 中）--- */
            if (i->op == IROP_TRUNC && i->type && i->type->size == 1 &&
                i->args && i->args->len >= 1) {
                ValueName src = get_arg(i, 0);
                if (src > 0 && src <= maxv && can_narrow[src]) {
                    Instr *def = find_def_instr(f, src);
                    if (def && count_uses(f, src) == 1) {
                        /* 唯一使用者：把 def->dest 重命名为 i->dest，TRUNC NOP 化 */
                        def->dest = i->dest;
                        i->op = IROP_NOP;
                        if (i->args) list_clear(i->args);
                        ++s->fold; changed = true;
                    }
                    /* 若 count_uses > 1：留给 pass_remove_redundant_trunc 处理（def 已是 char）*/
                }
            }
        }
    }

    free(use_reachable);
    free(can_narrow);
    return changed;
}

/*---------- 删除冗余 trunc ----------*/
static bool pass_remove_redundant_trunc(Func *f, Stats *s) {
    if (!f) return false;
    bool changed = false;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
            Instr *i = iter_next(&jt);
            if (!i || i->op != IROP_TRUNC) continue;
            if (!i->args || i->args->len < 1) continue;
            ValueName src = get_arg(i, 0);
            Instr *def = find_def_instr(f, src);
            Ctype *src_type = def ? def->type : NULL;
            Ctype *dst_type = i->type;
            if (!dst_type) continue;
            if (src_type && src_type->type == dst_type->type && src_type->size == dst_type->size
                && get_attr(src_type->attr).ctype_unsigned == get_attr(dst_type->attr).ctype_unsigned) {
                replace_all_uses(f, i->dest, src, &changed);
                if (changed) {
                    i->op = IROP_NOP;
                    if (i->args) list_clear(i->args);
                    if (s) s->fold++;
                }
            }
        }
    }
    return changed;
}

/*---------- 消除冗余 SEXT/ZEXT（相同操作数，相同目标类型）----------*/
static unsigned char* compute_dominators(Func *f, int *n_out, Block ***blk_out);

static bool pass_cse_ext(Func *f, Stats *s) {
    /* 对于同一函数内相同源值和相同 op/type 的 SEXT/ZEXT，
     * 保留第一个，把后续的替换为第一个的结果。
     * OFFSET 与纯算术 (ADD/SUB/AND/OR/XOR/SHL/SHR) 做跨块支配性 GVN。 */
    if (!f) return false;
    bool changed = false;
    #define MAX_EXT_CSE 64
    struct { IrOp op; ValueName src; Ctype *type; ValueName dest; } exts[MAX_EXT_CSE];
    int ext_count = 0;
    int ndom = 0; Block **dblks = NULL;
    unsigned char *dom = compute_dominators(f, &ndom, &dblks);
    int bi_cur = 0;
    /* 跨块 GVN 候选表 (支配检查: def 块必须支配当前块) */
    struct { ValueName base, idx, dest; long imm; long cidx;
             int has_imm; int is_const; int bidx; } offs[256];
    int off_count = 0;
    struct { IrOp op; ValueName a, b; long cval; int has_imm; int tsz;
             ValueName dest; int bidx; } bins[256];
    int bin_count = 0;

    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) { bi_cur++; continue; }
        for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
            Instr *i = iter_next(&jt);
            if (i && i->op == IROP_OFFSET && i->args && i->args->len >= 2) {
                ValueName base = get_arg(i, 0), idx = get_arg(i, 1);
                long imm = (long)i->imm.ival;
                bool has_imm = false; long cidx = 0; bool is_const = false;
                if (i->labels && list_len(i->labels) >= 2
                    && strcmp((char*)list_get(i->labels, 0), "imm") == 0) {
                    has_imm = true;
                    cidx = strtol((char*)list_get(i->labels, 1), NULL, 10);
                } else if (idx >= 0) {
                    int64_t cv = 0;
                    if (get_const_value(f, idx, &cv)) { is_const = true; cidx = (long)cv; }
                }
                int found = -1;
                for (int k = 0; k < off_count; k++) {
                    if (offs[k].base != base || offs[k].imm != imm) continue;
                    if (has_imm || offs[k].has_imm) {
                        if (!(has_imm && offs[k].has_imm && offs[k].cidx == cidx)) continue;
                    } else if (is_const || offs[k].is_const) {
                        if (!(is_const && offs[k].is_const && offs[k].cidx == cidx)) continue;
                    } else if (offs[k].idx != idx) continue;
                    if (!(dom && offs[k].bidx >= 0 && offs[k].bidx < ndom
                          && bi_cur < ndom && dom[bi_cur*ndom + offs[k].bidx])) continue;
                    found = k; break;
                }
                if (found >= 0) {
                    replace_all_uses(f, i->dest, offs[found].dest, &changed);
                    i->op = IROP_NOP;
                    if (i->args) list_clear(i->args);
                    if (s) s->fold++;
                    continue;
                }
                if (off_count < 256) {
                    offs[off_count].base = base; offs[off_count].idx = idx;
                    offs[off_count].dest = i->dest; offs[off_count].imm = imm;
                    offs[off_count].cidx = cidx; offs[off_count].has_imm = has_imm;
                    offs[off_count].is_const = is_const;
                    offs[off_count].bidx = bi_cur;
                    off_count++;
                }
                continue;
            }
            if (i && i->args && i->args->len >= 1
                && (i->op == IROP_ADD || i->op == IROP_SUB || i->op == IROP_AND
                    || i->op == IROP_OR || i->op == IROP_XOR
                    || i->op == IROP_SHL || i->op == IROP_SHR)) {
                bool comm = (i->op != IROP_SUB && i->op != IROP_SHL && i->op != IROP_SHR);
                ValueName a = get_arg(i, 0), b = -1;
                bool has_imm = false; long cval = 0;
                if (i->labels && list_len(i->labels) >= 1
                    && strcmp((char*)list_get(i->labels, 0), "imm") == 0) {
                    has_imm = true; cval = (long)i->imm.ival;
                } else if (i->args->len >= 2) {
                    b = get_arg(i, 1);
                    int64_t cv = 0; bool bc = false;
                    if (b >= 0 && get_const_value(f, b, &cv)) { has_imm = true; cval = (long)cv; b = -1; bc = true; }
                    else if (comm && a >= 0 && get_const_value(f, a, &cv)) {
                        has_imm = true; cval = (long)cv; a = b; b = -1; bc = true;
                    }
                    (void)bc;
                }
                if (has_imm || b >= 0) {
                    if (!has_imm && comm && a > b) { ValueName t = a; a = b; b = t; }
                    int tsz = i->type ? (int)i->type->size : 0;
                    int found = -1;
                    for (int k = 0; k < bin_count; k++) {
                        if (bins[k].op != i->op || bins[k].tsz != tsz) continue;
                        if (bins[k].has_imm != (int)has_imm) continue;
                        if (has_imm) {
                            if (bins[k].cval != cval || bins[k].a != a) continue;
                        } else {
                            if (bins[k].a != a || bins[k].b != b) continue;
                        }
                        if (!(dom && bins[k].bidx >= 0 && bins[k].bidx < ndom
                              && bi_cur < ndom && dom[bi_cur*ndom + bins[k].bidx])) continue;
                        found = k; break;
                    }
                    if (found >= 0) {
                        replace_all_uses(f, i->dest, bins[found].dest, &changed);
                        i->op = IROP_NOP;
                        if (i->args) list_clear(i->args);
                        if (s) s->fold++;
                        continue;
                    }
                    if (bin_count < 256) {
                        bins[bin_count].op = i->op; bins[bin_count].a = a;
                        bins[bin_count].b = b; bins[bin_count].cval = cval;
                        bins[bin_count].has_imm = has_imm; bins[bin_count].tsz = tsz;
                        bins[bin_count].dest = i->dest; bins[bin_count].bidx = bi_cur;
                        bin_count++;
                    }
                }
                continue;
            }
            if (!i || (i->op != IROP_SEXT && i->op != IROP_ZEXT)) continue;
            if (!i->args || i->args->len < 1) continue;
            ValueName src = get_arg(i, 0);
            /* 查找已有相同的 SEXT/ZEXT */
            int found = -1;
            for (int k = 0; k < ext_count; k++) {
                if (exts[k].op == i->op && exts[k].src == src &&
                    exts[k].type && i->type &&
                    exts[k].type->type == i->type->type &&
                    exts[k].type->size == i->type->size) {
                    found = k; break;
                }
            }
            if (found >= 0) {
                replace_all_uses(f, i->dest, exts[found].dest, &changed);
                i->op = IROP_NOP;
                if (i->args) list_clear(i->args);
                if (s) s->fold++;
            } else if (ext_count < MAX_EXT_CSE) {
                exts[ext_count].op = i->op;
                exts[ext_count].src = src;
                exts[ext_count].type = i->type;
                exts[ext_count].dest = i->dest;
                ext_count++;
            }
        }
        bi_cur++;
    }
    free(dom);
    free(dblks);
    return changed;
}

/*---------- 地址计算下沉 (缩短跨调用/跨 RHS 的地址活跃区间) ----------
 * 仅被单个 LOAD/STORE 用作 ptr 的 ADDR/OFFSET (或其链: ADDR→OFFSET→LOAD/STORE)
 * 移到该访存指令之前: 地址计算推迟到访存前, 不再跨越 RHS 的乘法/函数调用,
 * 避免地址寄存器在 LCALL 前后 PUSH/POP 或被溢出。纯地址计算无副作用, 安全。 */
static int count_uses_of_value(Func *f, ValueName v) {
    int cnt = 0;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        List *lists[2] = { b->phis, b->instrs };
        for (int li = 0; li < 2; li++) {
            if (!lists[li]) continue;
            for (Iter jt = list_iter(lists[li]); !iter_end(jt);) {
                Instr *u = iter_next(&jt);
                if (!u || !u->args) continue;
                for (int k = 0; k < u->args->len; k++) {
                    if (*(ValueName*)list_get(u->args, k) == v) cnt++;
                }
            }
        }
    }
    return cnt;
}

static int find_use_pos_in_block(Block *b, ValueName v, int *occ) {
    int pos = -1, n = 0;
    if (!b || !b->instrs || !occ) return -1;
    int m = (int)list_len(b->instrs);
    for (int j = 0; j < m; j++) {
        Instr *u = (Instr*)list_get(b->instrs, j);
        if (!u || !u->args) continue;
        for (int k = 0; k < u->args->len; k++) {
            if (*(ValueName*)list_get(u->args, k) == v) { n++; pos = j; }
        }
    }
    *occ = n;
    return pos;
}

static bool pass_sink_addr(Func *f, Stats *s) {
    (void)s;
    if (!f || !f->blocks) return false;
    bool changed = false;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b || !b->instrs) continue;
        int m = (int)list_len(b->instrs);
        if (m < 2) continue;
        Instr **arr = malloc(sizeof(Instr*) * (size_t)m);
        for (int j = 0; j < m; j++) arr[j] = (Instr*)list_get(b->instrs, j);
        char *cand = calloc((size_t)m, 1);
        int *tgt = malloc(sizeof(int) * (size_t)m);
        for (int j = 0; j < m; j++) tgt[j] = -1;
        for (int i = m - 1; i >= 0; i--) {
            Instr *ins = arr[i];
            if (!ins || ins->dest <= 0) continue;
            bool is_load = (ins->op == IROP_LOAD);
            if (ins->op != IROP_ADDR && ins->op != IROP_OFFSET && !is_load) continue;
            if (is_load && is_volatile_mem(ins)) continue;
            if (count_uses_of_value(f, ins->dest) != 1) continue;
            int occ = 0;
            int j = find_use_pos_in_block(b, ins->dest, &occ);
            if (occ != 1 || j <= i || j >= m) continue;
            Instr *u = arr[j];
            if (!u) continue;
            bool root_use = (u->op == IROP_LOAD || u->op == IROP_STORE)
                && u->args && u->args->len >= 1 && get_arg(u, 0) == ins->dest;
            if (cand[j]) {
                if (is_load) {
                    /* LOAD 下沉需跨过的区间无写内存/调用/易失访问/控制流 */
                    bool safe = true;
                    for (int k = i + 1; k < tgt[j] && k < m; k++) {
                        Instr *mid = arr[k];
                        if (!mid || mid->op == IROP_NOP) continue;
                        if (mid->op == IROP_STORE || mid->op == IROP_CALL
                            || mid->op == IROP_ASM || mid->op == IROP_RET) { safe = false; break; }
                        if (mid->op == IROP_LOAD && is_volatile_mem(mid)) { safe = false; break; }
                    }
                    if (!safe) continue;
                } else {
                    /* 纯地址计算后移也不跨越内联汇编 (汇编 clobber 未建模) */
                    bool safe = true;
                    for (int k = i + 1; k < tgt[j] && k < m; k++) {
                        if (arr[k] && arr[k]->op == IROP_ASM) { safe = false; break; }
                    }
                    if (!safe) continue;
                }
                cand[i] = 1; tgt[i] = tgt[j];
            } else if (root_use) {
                bool safe = true;
                if (!is_load) {
                    for (int k = i + 1; k < j; k++)
                        if (arr[k] && arr[k]->op == IROP_ASM) { safe = false; break; }
                }
                if (!safe) continue;
                cand[i] = 1; tgt[i] = j;
            } else if (is_load) {
                bool safe = true;
                for (int k = i + 1; k < j; k++) {
                    Instr *mid = arr[k];
                    if (!mid || mid->op == IROP_NOP) continue;
                    if (mid->op == IROP_STORE || mid->op == IROP_CALL
                        || mid->op == IROP_ASM || mid->op == IROP_RET) { safe = false; break; }
                    if (mid->op == IROP_LOAD && is_volatile_mem(mid)) { safe = false; break; }
                }
                if (!safe) continue;
                cand[i] = 1; tgt[i] = j;
            }
        }
        bool need = false;
        for (int i = 0; i < m && !need; i++) {
            if (!cand[i] || tgt[i] < 0) continue;
            for (int k = i + 1; k < tgt[i]; k++)
                if (!cand[k]) { need = true; break; }
        }
        if (need) {
            List *nl = make_list();
            for (int p = 0; p < m; p++) {
                for (int i = 0; i < m; i++) {
                    if (cand[i] && tgt[i] == p && i < p) list_push(nl, arr[i]);
                }
                if (!cand[p] || tgt[p] < 0) list_push(nl, arr[p]);
            }
            list_clear_shallow(b->instrs);
            *b->instrs = *nl;
            free(nl);
            changed = true;
        }
        free(arr); free(cand); free(tgt);
    }
    return changed;
}

/* i->dest 的 use 是否全在块 b 内（const_merge 合并前提：NOP 后无跨块悬空） */
static bool const_no_cross_block_uses(Func *f, Block *b, ValueName v) {
    if (v < 0) return false;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *ob = iter_next(&it);
        if (!ob || ob == b) continue;
        List *lists[2] = {ob->phis, ob->instrs};
        for (int li = 0; li < 2; li++) {
            if (!lists[li]) continue;
            for (Iter jt = list_iter(lists[li]); !iter_end(jt);) {
                Instr *i = iter_next(&jt);
                if (!i || !i->args) continue;
                for (int k = 0; k < i->args->len; ++k) {
                    ValueName *arg = list_get(i->args, k);
                    if (*arg == v) return false;
                }
            }
        }
    }
    return true;
}

/*---------- SELECT → PHI (三元汇合消除 cond 跨块物化) ----------
 * 三元 `c ? a : b` 优化后常为: br(cond 链) → 真/假块 → 汇合块的 select(cond)。
 * select 的 cond 跨块 (global-live) → isel 双重物化 (条件 0/1 + BR 再测)。
 * 若汇合块的每个前驱都能由同根 cond 的 BR 判定真假, select 等价于 phi,
 * 转成 phi 后由 pass_phi 处理 (边缘拷贝), cond 不再跨块 → br_hint 免物化生效。 */

/* 沿 0/1 包装 (ZEXT/TRUNC) 追踪条件根值 */
static ValueName select_cond_root(Func *f, ValueName v) {
    for (int guard = 0; v > 0 && guard < 8; guard++) {
        Instr *d = find_def_instr(f, v);
        if (!d) break;
        if (d->op == IROP_ZEXT || d->op == IROP_TRUNC) { v = get_arg(d, 0); continue; }
        break;
    }
    return v;
}

/* start 经 jmp 链 (或直接) 能否到达 target */
static bool jmp_chain_reaches(Func *f, Block *start, Block *target) {
    for (int g = 0; start && g < 16; g++) {
        if (start == target) return true;
        Instr *term = block_last_effective_instr(start);
        if (term && term->op == IROP_JMP && term->labels && term->labels->len >= 1) {
            int tid = -1;
            sscanf((char *)list_get(term->labels, 0), "block%d", &tid);
            start = find_block_by_id(f, tid);
            continue;
        }
        return false;
    }
    return false;
}

static bool pass_select_to_phi(Func *f, Stats *s) {
    if (!f || !f->blocks) return false;
    rebuild_preds(f);
    bool changed = false;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b || !b->instrs) continue;
        for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
            Instr *sel = iter_next(&jt);
            if (!sel || sel->op != IROP_SELECT || !sel->args || sel->args->len < 3) continue;
            if (sel->dest <= 0) continue;
            ValueName cond = get_arg(sel, 0), v_true = get_arg(sel, 1), v_false = get_arg(sel, 2);
            if (cond <= 0 || v_true <= 0 || v_false <= 0) continue;
            ValueName root = select_cond_root(f, cond);
            if (root <= 0) continue;

            /* 每个前驱必须能由同根 BR 判定真假 */
            ValueName arm_vals[16];
            int arm_blocks[16];
            int narm = 0;
            bool ok = true;
            if (!b->preds || b->preds->len < 2 || b->preds->len > 16) continue;
            for (Iter pit = list_iter(b->preds); !iter_end(pit);) {
                Block *p = iter_next(&pit);
                if (!p) { ok = false; break; }
                /* 沿 p 的 jmp 链向上找判定 BR (p 由该 BR 的一臂到达) */
                int is_true = -1;
                Block *cur = p;
                for (int g = 0; cur && g < 16; g++) {
                    Instr *term = block_last_effective_instr(cur);
                    if (term && term->op == IROP_BR && term->labels && term->labels->len >= 2) {
                        if (select_cond_root(f, get_arg(term, 0)) != root) { ok = false; break; }
                        int t0 = -1, t1 = -1;
                        sscanf((char *)list_get(term->labels, 0), "block%d", &t0);
                        sscanf((char *)list_get(term->labels, 1), "block%d", &t1);
                        if (jmp_chain_reaches(f, find_block_by_id(f, t0), p)) is_true = 1;
                        else if (jmp_chain_reaches(f, find_block_by_id(f, t1), p)) is_true = 0;
                        else { ok = false; }
                        break;
                    }
                    if (term && term->op == IROP_JMP && cur->preds && cur->preds->len == 1) {
                        cur = list_get(cur->preds, 0);
                        continue;
                    }
                    ok = false;
                    break;
                }
                if (!ok || is_true < 0) { ok = false; break; }
                if (narm < 16) {
                    arm_vals[narm] = is_true ? v_true : v_false;
                    arm_blocks[narm] = (int)p->id;
                    narm++;
                }
            }
            if (!ok || narm != (b->preds ? b->preds->len : 0)) continue;

            /* 建 phi (arm 值在 pred 块, 标签 = pred 块 id) */
            Instr *phi = pass_alloc(sizeof(Instr));
            memset(phi, 0, sizeof(*phi));
            phi->op = IROP_PHI;
            phi->dest = sel->dest;
            phi->type = sel->type;
            phi->mem_type = sel->mem_type;
            phi->args = make_list();
            phi->labels = make_list();
            for (int i = 0; i < narm; i++) {
                ValueName *pv = pass_alloc(sizeof(ValueName));
                *pv = arm_vals[i];
                list_push(phi->args, pv);
                char lb[32];
                snprintf(lb, sizeof(lb), "block%d", arm_blocks[i]);
                char *lb2 = pass_alloc(strlen(lb) + 1);
                strcpy(lb2, lb);
                list_push(phi->labels, lb2);
            }
            if (!b->phis) b->phis = make_list();
            list_push(b->phis, phi);
            sel->op = IROP_NOP;
            if (sel->args) list_clear(sel->args);
            if (sel->labels) list_clear(sel->labels);
            if (s) s->fold++;
            changed = true;
        }
    }
    return changed;
}

/*---------- 常量合并 ----------*/
static bool pass_const_merge(Func *f, Stats *s) {
    bool changed = false;
    #define MAX_CONSTS 64
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        if (b != f->entry && (!b->preds || b->preds->len == 0)) continue;
        /* 每块独立 const 表：跨块合并会让保留的 const 定义依赖其他块的存活，
         * 若该块随后被删除（const_branch 折叠等），跨块 use（如 CALL 参数）
         * 会悬空引用已删 const（34_short_circuit 根因：v53 合并到 v22，b5 块删除后
         * v22 消失，v54 = call @side_effect(v22) 参数悬空 → side_effect 收到垃圾值）。
         * 同块合并仍有效（块内重复 const 可合并），且无跨块依赖风险。 */
        int64_t const_vals[MAX_CONSTS];
        ValueName const_names[MAX_CONSTS];
        int const_count = 0;
        for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
            Instr *i = iter_next(&jt);
            if (!i || i->op != IROP_CONST) continue;

            int64_t val = i->imm.ival;
            int found = -1;
            for (int k = 0; k < const_count; k++)
                if (const_vals[k] == val) { found = k; break; }

            if (found >= 0 && const_no_cross_block_uses(f, b, i->dest)) {
                /* 无跨块 use 才合并：跨块 use 保持原 const (NOP 后跨块引用会悬空) */
                replace_block_uses(b, i->dest, const_names[found], &changed);
                i->op = IROP_NOP;
                ++s->fold;
            } else if (const_count < MAX_CONSTS) {
                const_vals[const_count] = val;
                const_names[const_count] = i->dest;
                const_count++;
            }
        }
    }
    return changed;
}

/*---------- 地址合并 ----------*/
/* 计算支配关系矩阵 (n*n 字节, dom[a*n+b]=1 表示块 b 支配块 a)。
 * 供 addr_merge 等跨块合并 pass 做支配性安全检查 (合并源定义必须支配每个使用)。 */
static unsigned char* compute_dominators(Func *f, int *n_out, Block ***blk_out) {
    if (!f || !f->blocks) return NULL;
    rebuild_preds(f);
    int n = (int)list_len(f->blocks);
    if (n <= 0) return NULL;
    Block **blks = malloc(sizeof(Block*) * (size_t)n);
    for (int i = 0; i < n; i++) blks[i] = (Block*)list_get(f->blocks, i);
    unsigned char *dom = malloc((size_t)n * (size_t)n);
    int entry = -1;
    for (int i = 0; i < n; i++) {
        if (blks[i] == f->entry) entry = i;
        for (int j = 0; j < n; j++) dom[i*n + j] = 1;
    }
    if (entry < 0 && n > 0) entry = 0;
    for (int i = 0; i < n; i++) {
        for (int j = 0; j < n; j++) dom[i*n + j] = (i == entry) ? (j == entry) : 1;
    }
    /* 可达性 (从 entry 经前驱反向扩散): 不可达块不得声明支配任何其他块,
     * 否则跨块 GVN/addr_merge 可能把不可达定义误当支配者合并 */
    unsigned char *reach = calloc((size_t)n, 1);
    if (entry >= 0) reach[entry] = 1;
    for (bool ch = true; ch; ) {
        ch = false;
        for (int i = 0; i < n; i++) {
            if (reach[i]) continue;
            Block *b = blks[i];
            if (!b || !b->preds) continue;
            for (Iter pit = list_iter(b->preds); !iter_end(pit);) {
                Block *p = iter_next(&pit);
                int pi = -1;
                for (int k = 0; k < n; k++) if (blks[k] == p) { pi = k; break; }
                if (pi >= 0 && reach[pi]) { reach[i] = 1; ch = true; break; }
            }
        }
    }
    int changed = 1;
    int guard = 0;
    while (changed && guard++ < 100) {
        changed = 0;
        for (int i = 0; i < n; i++) {
            if (i == entry || !reach[i]) continue;
            Block *b = blks[i];
            if (!b || !b->preds || list_len(b->preds) == 0) continue;
            for (int j = 0; j < n; j++) {
                unsigned char v = (j == i) ? 1 : 1;
                if (j != i) {
                    v = 1;
                    bool any = false;
                    for (Iter pit = list_iter(b->preds); !iter_end(pit);) {
                        Block *p = iter_next(&pit);
                        int pi = -1;
                        for (int k = 0; k < n; k++) if (blks[k] == p) { pi = k; break; }
                        if (pi < 0 || !reach[pi]) continue;
                        any = true;
                        if (!dom[pi*n + j]) { v = 0; break; }
                    }
                    if (!any) v = (j == i);
                }
                if (v != dom[i*n + j]) { dom[i*n + j] = v; changed = 1; }
            }
        }
    }
    for (int i = 0; i < n; i++) {
        if (reach[i]) continue;
        for (int j = 0; j < n; j++) dom[i*n + j] = (i == j) ? 1 : 0;
    }
    free(reach);
    *n_out = n;
    *blk_out = blks;
    return dom;
}

static bool pass_addr_merge(Func *f, Stats *s) {
    bool changed = false;
    if (!f || !f->blocks) return false;
    #define MAX_ADDRS 64
    typedef struct { const char *label; Ctype *mem_type; ValueName val; int bidx; } AddrEntry;
    AddrEntry addrs[MAX_ADDRS];
    int addr_count = 0;
    int ndom = 0; Block **dblks = NULL;
    unsigned char *dom = compute_dominators(f, &ndom, &dblks);
    int bi_cur = 0;

    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) { bi_cur++; continue; }
        for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
            Instr *i = iter_next(&jt);
            if (!i || i->op != IROP_ADDR || !i->labels || i->labels->len == 0) continue;
            const char *label = (const char *)list_get(i->labels, 0);
            if (!label) continue;

            int found = -1;
            for (int k = 0; k < addr_count; k++) {
                if (!addrs[k].label || strcmp(addrs[k].label, label) != 0
                    || addrs[k].mem_type != i->mem_type) continue;
                /* 合并目标必须支配当前 ADDR 所在块 (SSA 支配性: 否则其使用会悬空) */
                int ai = addrs[k].bidx;
                if (dom && ai >= 0 && bi_cur >= 0 && ai < ndom && bi_cur < ndom
                    && dom[bi_cur*ndom + ai]) { found = k; break; }
                if (!dom && ai == bi_cur) { found = k; break; }
            }

            if (found >= 0) {
                replace_all_uses(f, i->dest, addrs[found].val, &changed);
                i->op = IROP_NOP;
                ++s->fold;
            } else if (addr_count < MAX_ADDRS) {
                addrs[addr_count].label = label;
                addrs[addr_count].mem_type = i->mem_type;
                addrs[addr_count].val = i->dest;
                addrs[addr_count].bidx = bi_cur;
                addr_count++;
            }
        }
        bi_cur++;
    }
    free(dom);
    free(dblks);
    return changed;
}

/*---------- 只读全局常量折叠 ----------*/
/*---------- !(a cmp b) → 取反比较 ----------
 * 消除 LNOT 物化, 并让后续 BR 的 br_hint/短路折叠直接命中比较指令。 */
static bool pass_lnot_cmp_invert(Func *f, Stats *s) {
    if (!f || !f->blocks) return false;
    bool changed = false;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b || !b->instrs) continue;
        for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
            Instr *i = iter_next(&jt);
            if (!i || i->op != IROP_LNOT || !i->args || i->args->len < 1) continue;
            ValueName src = get_arg(i, 0);
            Instr *d = find_def_instr(f, src);
            for (int dep = 0; d && dep < 4; dep++) {
                if (d->op == IROP_TRUNC || d->op == IROP_ZEXT || d->op == IROP_SEXT) {
                    if (!d->args || d->args->len < 1) { d = NULL; break; }
                    ValueName s2 = get_arg(d, 0);
                    d = find_def_instr(f, s2);
                    continue;
                }
                break;
            }
            if (!d) continue;
            IrOp inv = IROP_NOP;
            switch (d->op) {
            case IROP_EQ: inv = IROP_NE; break;
            case IROP_NE: inv = IROP_EQ; break;
            case IROP_LT: inv = IROP_GE; break;
            case IROP_GE: inv = IROP_LT; break;
            case IROP_GT: inv = IROP_LE; break;
            case IROP_LE: inv = IROP_GT; break;
            default: break;
            }
            if (inv == IROP_NOP || !d->args) continue;
            i->op = inv;
            i->imm = d->imm;
            i->args = make_list();
            for (int k = 0; k < d->args->len; k++) {
                ValueName *p = pass_alloc(sizeof(ValueName));
                *p = *(ValueName*)list_get(d->args, k);
                list_push(i->args, p);
            }
            if (d->labels) {
                i->labels = make_list();
                for (Iter lt = list_iter(d->labels); !iter_end(lt);) {
                    char *lbl = iter_next(&lt);
                    if (lbl) list_push(i->labels, lbl);
                }
            }
            changed = true;
            if (s) s->fold++;
        }
    }
    return changed;
}

static bool pass_global_load(Func *f, Stats *s) {
    bool changed = false;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
            Instr *i = iter_next(&jt);
            if (!i || i->op != IROP_LOAD || is_volatile_mem(i)) continue;
            Instr *addr = find_def_instr(f, get_arg(i, 0));
            if (!addr) continue;

            /* 情况1: load(addr @global) — 直接加载全局变量 */
            if (addr->op == IROP_ADDR) {
                const char *name = (const char *)list_get(addr->labels, 0);
                GlobalVar *g = name ? find_global(name) : NULL;
                if (!is_const_global(g)) continue;
                /* 指针全局 (int *p = &x): 地址不可折叠 */
                if (g->type && g->type->type == CTYPE_PTR) continue;
                long long cval = g->init_value;
                /* 表达式初始化走 blob (小端): {0x03,0x00} = 3 */
                if (g->init_instr && g->init_instr->imm.blob.bytes
                    && g->init_instr->imm.blob.len > 0) {
                    long long v = 0;
                    int n = g->init_instr->imm.blob.len;
                    /* 宽度取 LOAD 结果类型 (blob 可能含整个 struct)，并按类型符号扩展 */
                    if (i->type && i->type->size > 0 && i->type->size <= 8
                        && i->type->size <= n) n = i->type->size;
                    if (n > 8) n = 8;
                    for (int k = n - 1; k >= 0; k--)
                        v = (v << 8) | (unsigned char)g->init_instr->imm.blob.bytes[k];
                    if (i->type && !is_unsigned_type(i->type) && n < 8) {
                        int bits = n * 8;
                        long long sign_bit = (long long)1 << (bits - 1);
                        if (v & sign_bit) v |= ~((sign_bit << 1) - 1);
                    }
                    cval = v;
                }
                i->op = IROP_CONST; i->imm.ival = cval;
                i->type = g->type; i->mem_type = NULL;
                list_clear(i->args); list_clear(i->labels);
                ++s->fold; changed = true;
                continue;
            }

            /* 情况2: load(offset(addr @global, idx, #elem_sz)) — 常量数组元素访问 */
            if (addr->op == IROP_OFFSET && addr->args && addr->args->len >= 2) {
                Instr *base = find_def_instr(f, get_arg(addr, 0));
                if (!base || base->op != IROP_ADDR) continue;
                const char *name = (const char *)list_get(base->labels, 0);
                GlobalVar *g = name ? find_global(name) : NULL;
                /* 字符串字面量和 code 段常量数组：g->is_static 且 g->has_init 且 !g->is_extern
                 * 注意：C字符串字面量类型是 char[]（非 const char[]），但实际不可修改；
                 * 因此这里不严格要求 ctype_const，只需是静态初始化的非extern全局即可。
                 * 同时要求类型在 code 段（ctype_data==6，只读ROM），防止折叠可变全局数组。 */
                if (!g || !g->has_init || g->is_extern) continue;
                /* const+static / code 段 / 或全 SSA 只读 (global_readonly) — 101_fold_offset 非 static 数组 */
                if (!is_const_global(g)) continue;
                /* 必须有 blob 初始化数据 */
                if (!g->init_instr) continue;
                Instr *init = g->init_instr;
                if (!init || !init->imm.blob.bytes || init->imm.blob.len <= 0) continue;
                /* 获取索引值（必须是常量）；pass_offset_imm_inline/fold 把常量索
                 * 引写入 labels "imm"，isel 约定其为 index（再乘 imm.ival） */
                int64_t idx = 0;
                bool has_idx = false;
                if (addr->labels) {
                    char *tag = (char *)list_get(addr->labels, 0);
                    char *ims = (char *)list_get(addr->labels, 1);
                    if (tag && strcmp(tag, "imm") == 0 && ims) {
                        idx = strtoll(ims, NULL, 10);
                        has_idx = true;
                    }
                }
                if (!has_idx && !get_const_value(f, get_arg(addr, 1), &idx)) continue;
                /* 获取元素大小（来自 imm.ival 或 labels "elem_size=N"） */
                int64_t elem_sz = 1;
                if (addr->imm.ival > 0) {
                    elem_sz = addr->imm.ival;
                } else if (addr->labels) {
                    for (Iter lt = list_iter(addr->labels); !iter_end(lt);) {
                        char *lbl = iter_next(&lt);
                        if (lbl && strncmp(lbl, "elem_size=", 10) == 0) {
                            elem_sz = strtoll(lbl + 10, NULL, 10);
                            break;
                        }
                    }
                }
                int64_t byte_off = idx * elem_sz;
                if (byte_off < 0 || byte_off >= init->imm.blob.len) continue;
                /* 读取宽度取 LOAD 结果类型宽度而非 elem_sz：offset 可能指向结构
                 * 体元素首地址（elem_sz=sizeof struct）而实际 LOAD 单个字段 (0093) */
                int load_sz = (i->type && i->type->size > 0 && i->type->size <= 8)
                                ? i->type->size : (int)(elem_sz > 0 ? elem_sz : 1);
                if (load_sz > 8) continue; /* 只处理基本类型 */
                if (byte_off + load_sz > init->imm.blob.len) continue;
                /* blob 指针 reloc 字段: 地址值在链接期才确定, 折叠读到占位 (0050-inits s.p=&x) */
                if (init->imm.blob.relocs) {
                    for (Iter rt = list_iter(init->imm.blob.relocs); !iter_end(rt);) {
                        InitReloc *r = iter_next(&rt);
                        if (r && byte_off <= r->offset && r->offset < byte_off + load_sz) {
                            goto next_global_case2;
                        }
                    }
                }
                int64_t val = 0;
                for (int b = 0; b < load_sz && (byte_off + b) < init->imm.blob.len; b++) {
                    val |= ((int64_t)(unsigned char)init->imm.blob.bytes[byte_off + b]) << (8 * b);
                }
                /* 符号扩展（如果加载类型是有符号的） */
                if (i->type && !is_unsigned_type(i->type) && load_sz < 8) {
                    int bits = load_sz * 8;
                    int64_t sign_bit = (int64_t)1 << (bits - 1);
                    if (val & sign_bit) val |= ~((sign_bit << 1) - 1);
                }
                i->op = IROP_CONST; i->imm.ival = val;
                i->type = i->type; i->mem_type = NULL;
                list_clear(i->args); list_clear(i->labels);
                ++s->fold; changed = true;
                continue;
            }
        next_global_case2:;
        }
    }
    return changed;
}

/*---------- 代数简化 + 比较链优化 ----------*/
static bool pass_local_opts(Func *f, Stats *s) {
    bool changed = false;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
            Instr *i = iter_next(&jt);
            if (!i || !i->args) continue;

            ValueName a = get_arg(i, 0), bv = get_arg(i, 1);
            int64_t b_val = 0;
            bool has_b = false;
            /* 先尝试通过常量定义获取立即数 */
            if (i->args->len >= 2 && get_const_value(f, bv, &b_val)) {
                has_b = true;
            } else if (i->labels) {
                /* 再尝试从指令标签中解析内联立即数 imm1=... 或 imm0=...,
                 * 以及 pass_binop_const_inline 的 "imm" 标签 (imm.ival) */
                for (Iter lt = list_iter(i->labels); !iter_end(lt);) {
                    char *lbl = iter_next(&lt);
                    if (!lbl) continue;
                    if (!strcmp(lbl, "imm")) {
                        b_val = i->imm.ival;
                        has_b = true; break;
                    }
                    const char *key = "imm1=";
                    if (strncmp(lbl, key, strlen(key)) == 0) {
                        b_val = strtoll(lbl + strlen(key), NULL, 10);
                        has_b = true; break;
                    }
                }
            }
            /* 额外尝试：如果第二个参数直接由 CONST 定义，也视为常量 */
            if (!has_b && bv != 0) {
                Instr *defbv = find_def_instr(f, bv);
                if (defbv && defbv->op == IROP_CONST) {
                    b_val = defbv->imm.ival; has_b = true;
                }
            }
            /* 也尝试检测第0个参数是否为内联立即数（用于常量在第一个位置的情况） */
            int64_t a_val = 0; bool has_a = false;
            if (i->args->len >= 1 && get_const_value(f, a, &a_val)) has_a = true;
            else if (i->labels) {
                for (Iter lt = list_iter(i->labels); !iter_end(lt);) {
                    char *lbl = iter_next(&lt);
                    if (!lbl) continue;
                    const char *key0 = "imm0=";
                    if (strncmp(lbl, key0, strlen(key0)) == 0) {
                        a_val = strtoll(lbl + strlen(key0), NULL, 10);
                        has_a = true; break;
                    }
                }
            }
            /* 额外尝试：如果第一个参数直接由 CONST 定义，也视为常量 */
            if (!has_a && a != 0) {
                Instr *defa = find_def_instr(f, a);
                if (defa && defa->op == IROP_CONST) { a_val = defa->imm.ival; has_a = true; }
            }

            /* x - x = 0, x ^ x = 0 */
            if (i->args->len >= 2 && a == bv) {
                if (i->op == IROP_SUB || i->op == IROP_XOR) {
                    i->op = IROP_CONST; i->imm.ival = 0;
                    list_clear(i->args);
                    ++s->fold; changed = true; continue;
                }
                /* x & x = x, x | x = x */
                if (i->op == IROP_AND || i->op == IROP_OR) {
                    i->op = IROP_TRUNC;
                    list_clear(i->args);
                    ValueName *p = pass_alloc(sizeof *p); *p = a;
                    list_push(i->args, p);
                    ++s->fold; changed = true; continue;
                }
                /* eq x,x = 1; ne x,x = 0 */
                if (i->op == IROP_EQ || i->op == IROP_NE) {
                    bool is_eq = (i->op == IROP_EQ);
                    i->op = IROP_CONST;
                    i->imm.ival = is_eq ? 1 : 0;
                    list_clear(i->args);
                    ++s->fold; changed = true; continue;
                }
            }

            /* 常量比较 */
            if ((i->op == IROP_EQ || i->op == IROP_NE) && i->args->len >= 2) {
                int64_t ca = 0, cb = 0;
                if (get_const_value(f, a, &ca) && get_const_value(f, bv, &cb)) {
                    /* 按操作数类型宽度/符号规范化后再比较 (32 位 long 常量
                     * 0x80000000 与 -2147483648 是同一 bit pattern). */
                    Instr *d1 = find_def_instr(f, a);
                    Instr *d2 = find_def_instr(f, bv);
                    int sz1 = (d1 && d1->type) ? d1->type->size : 4;
                    int sz2 = (d2 && d2->type) ? d2->type->size : 4;
                    int sz = sz1 > sz2 ? sz1 : sz2;
                    bool uns = (d1 && is_unsigned_type(d1->type)) || (d2 && is_unsigned_type(d2->type));
                    bool eq;
                    if (sz > 4) {
                        eq = (ca == cb);
                    } else if (uns) {
                        uint64_t mask = (1ULL << (sz * 8)) - 1;
                        eq = (((uint64_t)ca & mask) == ((uint64_t)cb & mask));
                    } else {
                        int64_t sa = ca, sb = cb;
                        if (sz == 1) { sa = (int8_t)ca; sb = (int8_t)cb; }
                        else if (sz == 2) { sa = (int16_t)ca; sb = (int16_t)cb; }
                        else if (sz == 4) { sa = (int32_t)ca; sb = (int32_t)cb; }
                        eq = (sa == sb);
                    }
                    bool is_eq = (i->op == IROP_EQ);
                    i->op = IROP_CONST;
                    i->imm.ival = is_eq ? eq : !eq;
                    list_clear(i->args);
                    ++s->fold; changed = true; continue;
                }
            }

            /* 地址与 null 指针比较折叠:
             *   addr_of_global == null  =>  0  (false, 全局地址不可能为 null)
             *   addr_of_global != null  =>  1  (true)
             * 其中 null 来自 inttoptr(0) 或 const 0 */
            if ((i->op == IROP_EQ || i->op == IROP_NE) && i->args->len >= 2) {
                /* 判断某个操作数是否是 IROP_ADDR（取地址，非 null） */
                Instr *ia = find_def_instr(f, a);
                Instr *ib = find_def_instr(f, bv);
                bool a_is_addr = ia && ia->op == IROP_ADDR;
                bool b_is_addr = ib && ib->op == IROP_ADDR;
                /* 判断某个操作数是否是 null：inttoptr(0) 或 const 0 */
                bool a_is_null = false, b_is_null = false;
                {
                    int64_t cv = 0;
                    if (ia && ia->op == IROP_INTTOPTR && ia->args && ia->args->len >= 1) {
                        a_is_null = get_const_value(f, get_arg(ia, 0), &cv) && cv == 0;
                    } else if (ia && ia->op == IROP_CONST) {
                        a_is_null = (ia->imm.ival == 0);
                    }
                    if (ib && ib->op == IROP_INTTOPTR && ib->args && ib->args->len >= 1) {
                        b_is_null = get_const_value(f, get_arg(ib, 0), &cv) && cv == 0;
                    } else if (ib && ib->op == IROP_CONST) {
                        b_is_null = (ib->imm.ival == 0);
                    }
                }
                if ((a_is_addr && b_is_null) || (b_is_addr && a_is_null)) {
                    /* 全局地址永不为 null */
                    bool is_eq = (i->op == IROP_EQ);
                    i->op = IROP_CONST;
                    i->imm.ival = is_eq ? 0 : 1;
                    list_clear(i->args);
                    ++s->fold; changed = true; continue;
                }
            }

            /* 代数简化：x+0=x, x*1=x, x*0=0等 */
            if (i->args->len >= 1) {
                /* x + 0 = x, x - 0 = x */
                if ((i->op == IROP_ADD || i->op == IROP_SUB) && has_b && b_val == 0) {
                    i->op = IROP_TRUNC;
                    list_clear(i->args);
                    ValueName *p = pass_alloc(sizeof *p); *p = a;
                    list_push(i->args, p);
                    ++s->fold; changed = true; continue;
                }
                /* x * 1 = x, x / 1 = x */
                if ((i->op == IROP_MUL || i->op == IROP_DIV) && has_b && b_val == 1) {
                    i->op = IROP_TRUNC;
                    list_clear(i->args);
                    ValueName *p = pass_alloc(sizeof *p); *p = a;
                    list_push(i->args, p);
                    ++s->fold; changed = true; continue;
                }
                /* x * 0 = 0 */
                if (i->op == IROP_MUL && has_b && b_val == 0) {
                    i->op = IROP_CONST; i->imm.ival = 0;
                    list_clear(i->args);
                    ++s->fold; changed = true; continue;
                }
                /* x * (2^k) = x << k */
                if (i->op == IROP_MUL && has_b && b_val > 0 && (b_val & (b_val - 1)) == 0) {
                    int64_t k = 0;
                    while ((b_val >> k) > 1) ++k;
                    i->op = IROP_SHL; i->imm.ival = k;
                    if (!i->labels) i->labels = make_list();
                    list_clear(i->labels);
                    char *tag = pass_alloc(4); strcpy(tag, "imm");
                    list_push(i->labels, tag);
                    list_clear(i->args);
                    ValueName *p = pass_alloc(sizeof *p); *p = a;
                    list_push(i->args, p);
                    ++s->fold; changed = true; continue;
                }
                /* unsigned x / (2^k) = x >> k */
                if (i->op == IROP_DIV && has_b && b_val > 0 && (b_val & (b_val - 1)) == 0) {
                    bool udiv = is_unsigned_type(i->type);
                    if (!udiv) {
                        Instr *adef = find_def_instr(f, a);
                        udiv = adef && is_unsigned_type(adef->type);
                    }
                    if (udiv) {
                        int64_t k = 0;
                        while ((b_val >> k) > 1) ++k;
                        i->op = IROP_SHR; i->imm.ival = k;
                        if (!i->labels) i->labels = make_list();
                        list_clear(i->labels);
                        char *tag = pass_alloc(4); strcpy(tag, "imm");
                        list_push(i->labels, tag);
                        list_clear(i->args);
                        ValueName *p = pass_alloc(sizeof *p); *p = a;
                        list_push(i->args, p);
                        ++s->fold; changed = true; continue;
                    }
                }
                /* x % (2^k) = x & (2^k - 1) */
                if (i->op == IROP_MOD && has_b && b_val > 0 && (b_val & (b_val - 1)) == 0) {
                    i->op = IROP_AND;
                    i->imm.ival = b_val - 1;
                    if (!i->labels) i->labels = make_list();
                    list_clear(i->labels);
                    char *tag = pass_alloc(4); strcpy(tag, "imm");
                    list_push(i->labels, tag);
                    list_clear(i->args);
                    ValueName *p = pass_alloc(sizeof *p); *p = a;
                    list_push(i->args, p);
                    ++s->fold; changed = true; continue;
                }
                /* x << 0 = x, x >> 0 = x */
                if ((i->op == IROP_SHL || i->op == IROP_SHR) && has_b && b_val == 0) {
                    i->op = IROP_TRUNC;
                    list_clear(i->args);
                    ValueName *p = pass_alloc(sizeof *p); *p = a;
                    list_push(i->args, p);
                    ++s->fold; changed = true; continue;
                }
                /* x & 0 = 0 */
                if (i->op == IROP_AND && has_b && b_val == 0) {
                    i->op = IROP_CONST; i->imm.ival = 0;
                    list_clear(i->args);
                    ++s->fold; changed = true; continue;
                }
                /* x & -1 = x, x | 0 = x, x ^ 0 = x */
                if ((i->op == IROP_AND && has_b && b_val == -1) ||
                    (i->op == IROP_OR && has_b && b_val == 0) ||
                    (i->op == IROP_XOR && has_b && b_val == 0)) {
                    i->op = IROP_TRUNC;
                    list_clear(i->args);
                    ValueName *p = pass_alloc(sizeof *p); *p = a;
                    list_push(i->args, p);
                    ++s->fold; changed = true; continue;
                }
                /* 0 - x = -x */
                if (i->op == IROP_SUB) {
                    int64_t a_val = 0;
                    if (get_const_value(f, a, &a_val) && a_val == 0) {
                        ValueName rhs = get_arg(i, 1);
                        i->op = IROP_NEG;
                        list_clear(i->args);
                        ValueName *p = pass_alloc(sizeof *p); *p = rhs;
                        list_push(i->args, p);
                        ++s->fold; changed = true; continue;
                    }
                }
            }

            /* 比较链优化：ne (cmp x y), 0 -> trunc (cmp x y) */
            if ((i->op == IROP_NE || i->op == IROP_EQ) && i->args->len == 2) {
                Instr *db = find_def_instr(f, bv);
                if (db && db->op == IROP_CONST && db->imm.ival == 0) {
                    Instr *da = find_def_instr(f, a);
                    if (da && (da->op == IROP_GT || da->op == IROP_LT ||
                               da->op == IROP_GE || da->op == IROP_LE ||
                               da->op == IROP_EQ || da->op == IROP_NE)) {
                        if (i->op == IROP_NE) {
                            i->op = IROP_TRUNC;
                            list_clear(i->args);
                            ValueName *p = pass_alloc(sizeof *p); *p = a;
                            list_push(i->args, p);
                            ++s->fold; changed = true; continue;
                        }
                    }
                }
            }

            /* br trunc 消除 */
            if (i->op == IROP_BR && i->args->len >= 1) {
                Instr *c = find_def_instr(f, get_arg(i, 0));
                if (c && c->op == IROP_TRUNC && c->args->len >= 1) {
                    list_clear(i->args);
                    ValueName *p = pass_alloc(sizeof *p); *p = get_arg(c, 0);
                    list_push(i->args, p);
                    ++s->rm; changed = true; continue;
                }
            }

            /* 移位合并：(x << a) << b => x << (a+b) */
            if ((i->op == IROP_SHL || i->op == IROP_SHR) && i->args->len >= 1) {
                ValueName lhs = 0;
                int64_t s1 = 0;
                if (get_shift_imm(f, i, &lhs, &s1)) {
                    Instr *d = find_def_instr(f, lhs);
                    if (d && d->op == i->op) {
                        ValueName base = 0;
                        int64_t s0 = 0;
                        if (get_shift_imm(f, d, &base, &s0)) {
                            i->imm.ival = s0 + s1;
                            if (!i->labels) i->labels = make_list();
                            list_clear(i->labels);
                            char *tag = pass_alloc(4); strcpy(tag, "imm");
                            list_push(i->labels, tag);
                            list_clear(i->args);
                            ValueName *p = pass_alloc(sizeof *p); *p = base;
                            list_push(i->args, p);
                            ++s->fold; changed = true; continue;
                        }
                    }
                }
            }
        }
    }
    return changed;
}

/*---------- 存储到加载转发 ----------*/
static bool pass_store_load_forwarding(Func *f, Stats *s) {
    bool changed = false;
    int next_val = max_value_in_func(f) + 1;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        typedef struct { bool use_name; const char *name; ValueName base; int64_t offset; ValueName val; int width; Ctype *val_type; bool is_lit; int64_t lit; } StoreMap;
        StoreMap stores[64];
        int store_count = 0;

        for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
            Instr *i = iter_next(&jt);
            if (!i) continue;

            if (i->op == IROP_STORE) {
                if (is_volatile_mem(i)) { store_count = 0; continue; }
                /* 常量折叠后的优化形式: labels[0]="@sym", imm.ival=常量值, args 清空 */
                if (i->labels && i->labels->len > 0) {
                    const char *l0 = (const char*)list_get(i->labels, 0);
                    if (l0 && l0[0] == '@') {
                        const char *nm = l0 + 1;
                        int sw = (i->mem_type && i->mem_type->size > 0) ? i->mem_type->size : 0;
                        bool found = false;
                        for (int k = 0; k < store_count; k++) {
                            if (stores[k].offset == 0 && stores[k].use_name &&
                                stores[k].name && !strcmp(stores[k].name, nm)) {
                                stores[k].val = 0; stores[k].width = sw;
                                stores[k].val_type = i->mem_type;
                                stores[k].is_lit = true; stores[k].lit = i->imm.ival;
                                found = true; break;
                            }
                        }
                        if (!found && store_count < 64) {
                            stores[store_count].use_name = true;
                            stores[store_count].name = nm;
                            stores[store_count].base = 0;
                            stores[store_count].offset = 0;
                            stores[store_count].val = 0;
                            stores[store_count].width = sw;
                            stores[store_count].val_type = i->mem_type;
                            stores[store_count].is_lit = true;
                            stores[store_count].lit = i->imm.ival;
                            store_count++;
                        }
                        continue;
                    }
                }
                ValueName base = 0;
                int64_t off = 0;
                if (resolve_base_offset(f, get_arg(i, 0), &base, &off)) {
                    const char *name = NULL;
                    Instr *bdef = find_def_instr(f, base);
                    if (bdef && bdef->op == IROP_ADDR && bdef->labels && bdef->labels->len > 0)
                        name = (const char *)list_get(bdef->labels, 0);
                    /* store 宽度: 取 val 定义指令的类型宽度 (无则按 0 处理 → 仅同宽转发) */
                    int sw = 0;
                    Ctype *vt = NULL;
                    Instr *vdef = find_def_instr(f, get_arg(i, 1));
                    if (vdef && vdef->type && vdef->type->size > 0) { sw = vdef->type->size; vt = vdef->type; }
                    if (i->mem_type && i->mem_type->size > 0) { sw = i->mem_type->size; if (!vt) vt = i->mem_type; }
                    bool found = false;
                    for (int k = 0; k < store_count; k++) {
                        if (stores[k].offset != off) continue;
                        if (name && stores[k].use_name && stores[k].name && !strcmp(stores[k].name, name)) {
                            stores[k].val = get_arg(i, 1); stores[k].width = sw; stores[k].val_type = vt; found = true; break;
                        }
                        if (!name && !stores[k].use_name && stores[k].base == base) {
                            stores[k].val = get_arg(i, 1); stores[k].width = sw; stores[k].val_type = vt; found = true; break;
                        }
                    }
                    if (!found && store_count < 64) {
                        stores[store_count].use_name = (name != NULL);
                        stores[store_count].name = name;
                        stores[store_count].base = base;
                        stores[store_count].offset = off;
                        stores[store_count].val = get_arg(i, 1);
                        stores[store_count].width = sw;
                        stores[store_count].val_type = vt;
                        stores[store_count].is_lit = false;
                        stores[store_count].lit = 0;
                        store_count++;
                    }
                } else {
                    store_count = 0;   /* 未知指针写: 可能别名任何已跟踪地址 */
                }
            } else if (i->op == IROP_LOAD) {
                if (is_volatile_mem(i)) { store_count = 0; continue; }
                ValueName base = 0;
                int64_t off = 0;
                if (resolve_base_offset(f, get_arg(i, 0), &base, &off)) {
                    const char *name = NULL;
                    Instr *bdef = find_def_instr(f, base);
                    if (bdef && bdef->op == IROP_ADDR && bdef->labels && bdef->labels->len > 0)
                        name = (const char *)list_get(bdef->labels, 0);
                    
                    /* 禁止对全局变量进行 store-to-load forwarding
                     * 因为全局变量可能被其他代码/中断修改，即使在单个基本块内也不安全
                     * (试过放宽: 104/107/108 long 比较与 25/132 后端降级失败 — 回退) */
                    bool is_global = (bdef && bdef->op == IROP_ADDR && name && !is_local_var(f, name));

                    if (1) {
                        /* 全局: 仅转发同块常量写入且同宽 (非局部保持原路径) */
                        /* load 宽度 */
                        int lw = (i->type && i->type->size > 0) ? i->type->size : 0;
                        for (int k = 0; k < store_count; k++) {
                            if (stores[k].offset != off) continue;
                            if (is_global) {
                                /* 标量局部 symbol 也走到这里 (is_local_var 只登记数组/结构);
                                 * 对其保持原保守屏障, 仅放宽真正全局变量。 */
                                if (name && strncmp(name, "__loc_", 6) == 0) continue;
                                if (!stores[k].is_lit) {
                                    Instr *sv = find_def_instr(f, stores[k].val);
                                    if (!sv || sv->op != IROP_CONST) continue;
                                }
                                if (stores[k].width != lw) continue;
                            }
                            bool match = (name && stores[k].use_name && stores[k].name && !strcmp(stores[k].name, name)) ||
                                         (!name && !stores[k].use_name && stores[k].base == base);
                            if (match) {
                                if (stores[k].is_lit) {
                                    int64_t cv = stores[k].lit;
                                    bool un = is_unsigned_type(i->type);
                                    if (lw == 1) cv = un ? (int64_t)(uint8_t)cv : (int64_t)(int8_t)cv;
                                    else if (lw == 2) cv = un ? (int64_t)(uint16_t)cv : (int64_t)(int16_t)cv;
                                    else if (lw == 4) cv = un ? (int64_t)(uint32_t)cv : (int64_t)(int32_t)cv;
                                    i->op = IROP_CONST;
                                    i->imm.ival = cv;
                                    list_clear(i->args);
                                    if (i->labels) list_clear(i->labels);
                                    changed = true; s->fold++;
                                    break;
                                }
                                /* 同宽: 直接转发 (原行为) */
                                if (stores[k].width == 0 || lw == 0 || stores[k].width == lw) {
                                    i->op = IROP_TRUNC;
                                    list_clear(i->args);
                                    ValueName *p = pass_alloc(sizeof *p); *p = stores[k].val;
                                    list_push(i->args, p);
                                    changed = true; s->fold++;
                                    break;
                                }
                                /* 窄读 (lw < sw): C251 大端字节序 — 低地址存高字节
                                 * store 值 val (sw 字节, 大端): 地址 off 对应最高字节
                                 * load @off+d 读 lw 字节 = val 中 [sw-lw-d .. sw-1] 字节
                                 *   = (val >> (8*(sw-lw-d))) 截断到 lw
                                 */
                                if (lw < stores[k].width) {
                                    int64_t d = off - stores[k].offset;
                                    int64_t shift_bits = 8 * (stores[k].width - lw - d);
                                    if (d >= 0 && shift_bits >= 0) {
                                        /* 生成 SHR 指令插到 load 前 */
                                        Instr *shr = pass_alloc(sizeof(Instr));
                                        memset(shr, 0, sizeof(Instr));
                                        shr->op = IROP_SHR;
                                        shr->dest = next_val++;
                                        shr->type = stores[k].val_type ? stores[k].val_type : i->type;
                                        shr->args = make_list();
                                        ValueName *a0 = pass_alloc(sizeof *a0); *a0 = stores[k].val;
                                        list_push(shr->args, a0);
                                        shr->labels = make_list();
                                        char *tag = pass_alloc(4); strcpy(tag, "imm");
                                        list_push(shr->labels, tag);
                                        shr->imm.ival = shift_bits;
                                        list_insert_before(b->instrs, jt.ptr, shr);
                                        /* load → trunc(shr_tmp) */
                                        i->op = IROP_TRUNC;
                                        list_clear(i->args);
                                        ValueName *p = pass_alloc(sizeof *p); *p = shr->dest;
                                        list_push(i->args, p);
                                        changed = true; s->fold++;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            } else if (i->op == IROP_CALL) {
                store_count = 0;
            }
        }
    }
    return changed;
}

/*---------- 同块死全局存储消除 ----------
 * 同一基本块内, 对非 volatile 全局符号的 STORE 若随后被对同一符号(重叠区间)
 * 的 STORE 覆盖, 且期间无任何可能读它的 LOAD/CALL/ASM/volatile/未知指针访问,
 * 则前一 STORE 无观察者 (标准 C 非 volatile 全局无异步读), 可删除.
 * 典型: 108_long_conv 常量折叠后大量  中间写。 */
typedef struct { Instr *st; const char *name; int64_t off; int width; } GStoreCand;

static bool pass_dead_global_store_elim(Func *f, Stats *s) {
    if (!f || !f->blocks) return false;
    bool changed = false;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b || !b->instrs) continue;
        GStoreCand pend[64];
        int np = 0;
        for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
            Instr *i = iter_next(&jt);
            if (!i || i->op == IROP_NOP) continue;
            if (i->op == IROP_CALL || i->op == IROP_ASM) { np = 0; continue; }
            if (i->op == IROP_STORE) {
                if (is_volatile_mem(i)) { np = 0; continue; }
                const char *nm = NULL;
                int64_t off = 0;
                if (i->labels && i->labels->len > 0) {
                    const char *l0 = (const char*)list_get(i->labels, 0);
                    if (l0 && l0[0] == '@') { nm = l0 + 1; off = 0; }
                }
                if (!nm && i->args && i->args->len >= 2) {
                    ValueName base = 0; int64_t boff = 0;
                    if (resolve_base_offset(f, get_arg(i, 0), &base, &boff)) {
                        Instr *bd = find_def_instr(f, base);
                        if (bd && bd->op == IROP_ADDR && bd->labels && bd->labels->len > 0) {
                            nm = (const char*)list_get(bd->labels, 0);
                            if (nm && nm[0] == '@') nm++;
                            off = boff;
                        }
                    }
                }
                int w = (i->mem_type && i->mem_type->size > 0) ? i->mem_type->size : 0;
                if (!nm) { np = 0; continue; }          /* 未知指针写: 可能别名全部 */
                for (int k = 0; k < np; ) {
                    bool same = pend[k].name && !strcmp(pend[k].name, nm);
                    bool overlap = same && pend[k].off < off + (w > 0 ? w : 1)
                                        && off < pend[k].off + (pend[k].width > 0 ? pend[k].width : 1);
                    if (overlap) {
                        if (pend[k].st->op != IROP_NOP) {
                            pend[k].st->op = IROP_NOP;
                            if (s) s->fold++;
                            changed = true;
                        }
                        pend[k] = pend[--np];
                    } else {
                        k++;
                    }
                }
                if (np < 64) { pend[np].st = i; pend[np].name = nm; pend[np].off = off; pend[np].width = w; np++; }
                continue;
            }
            if (i->op == IROP_LOAD) {
                if (is_volatile_mem(i)) { np = 0; continue; }
                const char *nm = NULL; int64_t off = 0;
                if (i->args && i->args->len >= 1) {
                    ValueName base = 0; int64_t boff = 0;
                    if (resolve_base_offset(f, get_arg(i, 0), &base, &boff)) {
                        Instr *bd = find_def_instr(f, base);
                        if (bd && bd->op == IROP_ADDR && bd->labels && bd->labels->len > 0) {
                            nm = (const char*)list_get(bd->labels, 0);
                            if (nm && nm[0] == '@') nm++;
                            off = boff;
                        }
                    }
                }
                if (!nm) { np = 0; continue; }          /* 未知读: 保守全清 */
                int w = (i->type && i->type->size > 0) ? i->type->size : 1;
                for (int k = 0; k < np; ) {
                    bool same = pend[k].name && !strcmp(pend[k].name, nm);
                    bool overlap = same && pend[k].off < off + w
                                        && off < pend[k].off + (pend[k].width > 0 ? pend[k].width : 1);
                    if (overlap) pend[k] = pend[--np]; else k++;
                }
                continue;
            }
        }
    }
    return changed;
}

/*---------- 加载到加载转发 ----------*/
static bool pass_load_load_forwarding(Func *f, Stats *s) {
    bool changed = false;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        typedef struct { bool use_name; const char *name; ValueName base; int64_t offset; ValueName val; } LoadMap;
        LoadMap loads[64];
        int load_count = 0;

        for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
            Instr *i = iter_next(&jt);
            if (!i) continue;

            if (i->op == IROP_STORE || i->op == IROP_CALL || i->op == IROP_ASM) {
                load_count = 0;
                continue;
            }

            if (i->op != IROP_LOAD) continue;
            if (is_volatile_mem(i)) { load_count = 0; continue; }

            ValueName base = 0;
            int64_t off = 0;
            ValueName addr = get_arg(i, 0);
            bool ok = resolve_base_offset(f, addr, &base, &off);
            const char *name = NULL;
            if (!ok) {
                base = addr;
                off = 0;
            } else {
                Instr *bdef = find_def_instr(f, base);
                if (bdef && bdef->op == IROP_ADDR && bdef->labels && bdef->labels->len > 0)
                    name = (const char *)list_get(bdef->labels, 0);
            }

            if (name && !is_local_var(f, name)) {
                load_count = 0;
                continue;
            }

            for (int k = 0; k < load_count; k++) {
                if (loads[k].offset != off) continue;
                bool match = (name && loads[k].use_name && loads[k].name && !strcmp(loads[k].name, name)) ||
                             (!name && !loads[k].use_name && loads[k].base == base);
                if (match) {
                    i->op = IROP_TRUNC;
                    list_clear(i->args);
                    ValueName *p = pass_alloc(sizeof *p); *p = loads[k].val;
                    list_push(i->args, p);
                    changed = true; if (s) s->fold++;
                    goto next_instr;
                }
            }

            if (load_count < 64) {
                loads[load_count].use_name = (name != NULL);
                loads[load_count].name = name;
                loads[load_count].base = base;
                loads[load_count].offset = off;
                loads[load_count].val = i->dest;
                load_count++;
            }
        next_instr:
            ;
        }
    }
    return changed;
}

/*---------- 跨块可用 load CSE (数据流, 无 store/call 屏障) ----------
 * 同一地址值在支配块已 load 且路径上无 STORE/CALL/volatile 时, 后续块重复 load
 * 改用已有值。典型: while (*f >= '0' && *f <= '9') body 内多次读 *f
 * (82/83 t_mul_deref: 每个条件/体块各发一次 load; 83 亦有)。 */
typedef struct {
    Instr *ins;
    ValueName base;
    int64_t off;
    const char *name;
    bool use_name;
    int sz;
    int msz;
    int uns;
} LoadCand;

static bool lc_same_key(const LoadCand *a, const LoadCand *b) {
    if (a->sz != b->sz || a->msz != b->msz || a->uns != b->uns) return false;
    if (a->off != b->off) return false;
    if (a->use_name || b->use_name)
        return a->use_name && b->use_name && a->name && b->name && !strcmp(a->name, b->name);
    return a->base == b->base;
}

static bool pass_load_cse_cross(Func *f, Stats *s) {
    if (!f || !f->blocks) return false;
    rebuild_preds(f);
    int n = (int)list_len(f->blocks);
    if (n <= 0) return false;
    int maxc = 512;
    LoadCand *cands = calloc((size_t)maxc, sizeof(LoadCand));
    int nc = 0;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b || !b->instrs) continue;
        for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
            Instr *i = iter_next(&jt);
            if (!i || i->op != IROP_LOAD || is_volatile_mem(i)) continue;
            if (nc >= maxc) { free(cands); return false; }
            ValueName addr = get_arg(i, 0);
            ValueName base = 0; int64_t off = 0;
            const char *name = NULL;
            bool ok = resolve_base_offset(f, addr, &base, &off);
            if (!ok) { base = addr; off = 0; }
            else {
                Instr *bdef = find_def_instr(f, base);
                if (bdef && bdef->op == IROP_ADDR && bdef->labels && bdef->labels->len > 0)
                    name = (const char *)list_get(bdef->labels, 0);
            }
            if (name && !is_local_var(f, name)) continue;  /* 全局/外部地址不进 CSE */
            LoadCand *c = &cands[nc++];
            c->ins = i; c->base = base; c->off = off;
            c->name = name; c->use_name = (name != NULL);
            c->sz = (i->type && i->type->size > 0) ? i->type->size : 0;
            c->msz = (i->mem_type && i->mem_type->size > 0) ? i->mem_type->size : 0;
            c->uns = (i->type && is_unsigned_type(i->type)) ? 1 : 0;
        }
    }
    if (nc < 2) { free(cands); return false; }
    int words = (nc + 63) / 64;
    unsigned long long *out = calloc((size_t)(n * words), sizeof(unsigned long long));
    unsigned long long *inb = calloc((size_t)(n * words), sizeof(unsigned long long));
    unsigned long long *cur = calloc((size_t)words, sizeof(unsigned long long));
    int entry = 0;
    for (int i = 0; i < n; i++) {
        Block *b = (Block*)list_get(f->blocks, i);
        if (b == f->entry) { entry = i; break; }
    }
    /* 迭代可用集: in = 前驱 out 交集; transfer 递增(ADD) / 屏障清空 */
    for (int iter = 0; iter < 100; iter++) {
        bool changed = false;
        for (int bi = 0; bi < n; bi++) {
            Block *b = (Block*)list_get(f->blocks, bi);
            memset(cur, 0, sizeof(unsigned long long) * (size_t)words);
            if (bi != entry && b && b->preds && list_len(b->preds) > 0) {
                bool first = true;
                for (Iter pit = list_iter(b->preds); !iter_end(pit);) {
                    Block *p = iter_next(&pit);
                    int pi = -1;
                    for (int k = 0; k < n; k++)
                        if ((Block*)list_get(f->blocks, k) == p) { pi = k; break; }
                    if (pi < 0) continue;
                    if (first) {
                        memcpy(cur, out + (size_t)pi * words, sizeof(unsigned long long) * (size_t)words);
                        first = false;
                    } else {
                        for (int w = 0; w < words; w++)
                            cur[w] &= out[(size_t)pi * words + w];
                    }
                }
            }
            if (b && b->instrs) {
                for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
                    Instr *i = iter_next(&jt);
                    if (!i) continue;
                    if (i->op == IROP_STORE || i->op == IROP_CALL || i->op == IROP_ASM) {
                        memset(cur, 0, sizeof(unsigned long long) * (size_t)words);
                        continue;
                    }
                    if (i->op != IROP_LOAD) continue;
                    if (is_volatile_mem(i)) {
                        memset(cur, 0, sizeof(unsigned long long) * (size_t)words);
                        continue;
                    }
                    int lid = -1;
                    for (int k = 0; k < nc; k++) if (cands[k].ins == i) { lid = k; break; }
                    if (lid < 0) {
                        /* 非候选 (全局名/未记录): 保守清空 */
                        memset(cur, 0, sizeof(unsigned long long) * (size_t)words);
                        continue;
                    }
                    bool found = false;
                    for (int k = 0; k < nc && !found; k++) {
                        if (!(cur[k / 64] & (1ULL << (k % 64)))) continue;
                        if (lc_same_key(&cands[k], &cands[lid])) found = true;
                    }
                    if (!found) cur[lid / 64] |= 1ULL << (lid % 64);
                }
            }
            unsigned long long *ob = out + (size_t)bi * words;
            for (int w = 0; w < words; w++) {
                if (ob[w] != cur[w]) { ob[w] = cur[w]; changed = true; }
            }
            unsigned long long *ib = inb + (size_t)bi * words;
            for (int w = 0; w < words; w++) ib[w] = cur[w]; /* 暂存 out, 下方重算 in */
        }
        if (!changed) break;
    }
    /* 重算每个块入口集 (从前驱 out 交集) → 确定替换 */
    int *rep_for = malloc(sizeof(int) * (size_t)nc);
    for (int k = 0; k < nc; k++) rep_for[k] = -1;
    bool changed = false;
    for (int bi = 0; bi < n; bi++) {
        Block *b = (Block*)list_get(f->blocks, bi);
        memset(cur, 0, sizeof(unsigned long long) * (size_t)words);
        if (bi != entry && b && b->preds && list_len(b->preds) > 0) {
            bool first = true;
            for (Iter pit = list_iter(b->preds); !iter_end(pit);) {
                Block *p = iter_next(&pit);
                int pi = -1;
                for (int k = 0; k < n; k++)
                    if ((Block*)list_get(f->blocks, k) == p) { pi = k; break; }
                if (pi < 0) continue;
                if (first) {
                    memcpy(cur, out + (size_t)pi * words, sizeof(unsigned long long) * (size_t)words);
                    first = false;
                } else {
                    for (int w = 0; w < words; w++)
                        cur[w] &= out[(size_t)pi * words + w];
                }
            }
        }
        if (!b || !b->instrs) continue;
        for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
            Instr *i = iter_next(&jt);
            if (!i) continue;
            if (i->op == IROP_STORE || i->op == IROP_CALL || i->op == IROP_ASM) {
                memset(cur, 0, sizeof(unsigned long long) * (size_t)words);
                continue;
            }
            if (i->op != IROP_LOAD) continue;
            if (is_volatile_mem(i)) {
                memset(cur, 0, sizeof(unsigned long long) * (size_t)words);
                continue;
            }
            int lid = -1;
            for (int k = 0; k < nc; k++) if (cands[k].ins == i) { lid = k; break; }
            if (lid < 0) {
                memset(cur, 0, sizeof(unsigned long long) * (size_t)words);
                continue;
            }
            int rep = -1;
            for (int k = 0; k < nc; k++) {
                if (!(cur[k / 64] & (1ULL << (k % 64)))) continue;
                if (lc_same_key(&cands[k], &cands[lid])) { rep = k; break; }
            }
            if (rep >= 0) rep_for[lid] = rep;
            else cur[lid / 64] |= 1ULL << (lid % 64);
        }
    }
    for (int k = 0; k < nc; k++) {
        if (rep_for[k] < 0) continue;
        Instr *i = cands[k].ins;
        if (!i || i->op != IROP_LOAD) continue;
        ValueName repv = cands[rep_for[k]].ins ? cands[rep_for[k]].ins->dest : 0;
        if (repv <= 0) continue;
        i->op = IROP_TRUNC;
        list_clear(i->args);
        ValueName *p = pass_alloc(sizeof *p); *p = repv;
        list_push(i->args, p);
        changed = true;
        if (s) s->fold++;
    }
    free(rep_for); free(cur); free(inb); free(out); free(cands);
    return changed;
}

/*---------- 死局部存储消除 ----------*/
typedef struct { bool use_name; const char *name; ValueName base; bool used, escaped, is_local; } BaseInfo;

static BaseInfo *get_base_info(BaseInfo *bases, int *base_count, ValueName base, Func *f) {
    const char *name = NULL;
    Instr *bdef = find_def_instr(f, base);
    if (bdef && bdef->op == IROP_ADDR && bdef->labels && bdef->labels->len > 0)
        name = (const char *)list_get(bdef->labels, 0);

    for (int i = 0; i < *base_count; ++i) {
        if (name && bases[i].use_name && bases[i].name && !strcmp(bases[i].name, name)) return &bases[i];
        if (!name && !bases[i].use_name && bases[i].base == base) return &bases[i];
    }
    if (*base_count >= 128) return NULL;
    bases[*base_count].use_name = (name != NULL);
    bases[*base_count].name = name;
    bases[*base_count].base = base;
    bases[*base_count].used = false;
    bases[*base_count].escaped = false;
    bases[*base_count].is_local = is_local_addr_base(f, base);
    return &bases[(*base_count)++];
}

static bool pass_dead_local_store_elim(Func *f, Stats *s) {
    if (!f) return false;
    /* 保守：函数内有“取地址 + 指针间接访问”时禁用——x[1]=7 的 store 可能被
     * *p 读取（别名），死 store 消除会误删 (0038-ptradd FAIL 根因)。
     * 非递归检测（简单扫描，不做值依赖分析）。 */
    {
        bool has_addr = false;
        for (Iter sit = list_iter(f->blocks); !iter_end(sit);) {
            Block *sb = iter_next(&sit);
            if (!sb) continue;
            for (Iter sit2 = list_iter(sb->instrs); !iter_end(sit2);) {
                Instr *si = iter_next(&sit2);
                if (!si) continue;
                if (si->op == IROP_ADDR) { has_addr = true; break; }
            }
            if (has_addr) break;
        }
        if (has_addr) return false;
    }
    bool changed = false;
    BaseInfo bases[128];
    int base_count = 0;

    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
            Instr *i = iter_next(&jt);
            if (!i) continue;

            if (i->op == IROP_LOAD) {
                ValueName base = 0;
                int64_t off = 0;
                if (resolve_base_offset(f, get_arg(i, 0), &base, &off)) {
                    BaseInfo *bi = get_base_info(bases, &base_count, base, f);
                    if (bi) bi->used = true;
                } else {
                    /* resolve_base_offset fails when offset is non-constant (e.g. array[var]).
                     * Walk the ADD/OFFSET chain ignoring non-const offsets to find the ADDR base,
                     * and mark it as 'used' so we don't eliminate the initialization stores. */
                    ValueName cur = get_arg(i, 0);
                    for (int depth = 0; depth < 8; ++depth) {
                        Instr *def = find_def_instr(f, cur);
                        if (!def) break;
                        if (def->op == IROP_ADDR) {
                            BaseInfo *bi = get_base_info(bases, &base_count, cur, f);
                            if (bi) bi->used = true;
                            break;
                        }
                        if (def->op == IROP_OFFSET) {
                            cur = get_arg(def, 0);
                        } else if (def->op == IROP_ADD) {
                            /* pick whichever arg leads to ADDR */
                            ValueName a0 = get_arg(def, 0), a1 = get_arg(def, 1);
                            int64_t c = 0;
                            if (get_const_value(f, a0, &c)) cur = a1;
                            else cur = a0;
                        } else if (def->op == IROP_TRUNC || def->op == IROP_ZEXT ||
                                   def->op == IROP_SEXT || def->op == IROP_BITCAST) {
                            cur = get_arg(def, 0);
                        } else {
                            break;
                        }
                    }
                }
            }

            if (i->args) {
                for (int k = 0; k < i->args->len; ++k) {
                    ValueName v = *(ValueName *)list_get(i->args, k);
                    Instr *def = find_def_instr(f, v);
                    if (!def || def->op != IROP_ADDR) continue;
                    BaseInfo *bi = get_base_info(bases, &base_count, v, f);
                    if (!bi || !bi->is_local) continue;
                    if (i->op == IROP_CALL || i->op == IROP_RET || (i->op == IROP_STORE && k == 1))
                        bi->escaped = true;
                }
            }
        }
    }

    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
            Instr *i = iter_next(&jt);
            if (!i || i->op != IROP_STORE || is_volatile_mem(i)) continue;
            ValueName base = 0;
            int64_t off = 0;
            if (!resolve_base_offset(f, get_arg(i, 0), &base, &off)) continue;
            BaseInfo *bi = get_base_info(bases, &base_count, base, f);
            if (bi && bi->is_local && !bi->used && !bi->escaped) {
                i->op = IROP_NOP;
                if (i->args) list_clear(i->args);
                changed = true;
                if (s) s->rm++;
            }
        }
    }

    return changed;
}

/*---------- store 清理 ----------*/
static Instr *last_non_nop_instr(Block *b);

/*---------- phi 存储下沉: M: p=phi[armB0,armB1]; store ptr,p; rest ----------
 * B0/B1 末指令 jmp M 且 p 仅被该 store 使用 → 把 store 复制下沉到两个前驱
 * (jmp 前), 清掉 M 的 phi 与 store。让前驱块内直接可做 sbit/位存储模式
 * (86_sbit_expr: P1_3 = P1_1 && !P1_2 等分支布尔结果写 sbit)。 */
static bool pass_phi_store_sink(Func *f, Stats *s) {
    if (!f || !f->blocks) return false;
    rebuild_preds(f);
    bool changed = false;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *M = iter_next(&it);
        if (!M || !M->phis || M->phis->len != 1 || !M->instrs) continue;
        Instr *phi = (Instr*)list_get(M->phis, 0);
        if (!phi || phi->op != IROP_PHI || !phi->args || !phi->labels) continue;
        if (phi->args->len != 2 || phi->labels->len != 2) continue;
        ValueName p = phi->dest;
        if (p <= 0) continue;
        if (count_uses(f, p) != 1) continue;
        Instr *first = NULL;
        for (Iter jt = list_iter(M->instrs); !iter_end(jt);) {
            Instr *ii = iter_next(&jt);
            if (!ii || ii->op == IROP_NOP || ii->op == IROP_PHI) continue;
            first = ii; break;
        }
        if (!first || first->op != IROP_STORE || !first->args || first->args->len < 2) continue;
        if (get_arg(first, 1) != p) continue;
        int b_id[2] = {-1, -1};
        if (sscanf((char*)list_get(phi->labels, 0), "block%d", &b_id[0]) != 1) continue;
        if (sscanf((char*)list_get(phi->labels, 1), "block%d", &b_id[1]) != 1) continue;
        Block *B[2];
        B[0] = find_block_by_id(f, b_id[0]);
        B[1] = find_block_by_id(f, b_id[1]);
        if (!B[0] || !B[1] || B[0] == B[1] || B[0] == M || B[1] == M) continue;
        bool ok = true;
        Instr *tj[2] = {NULL, NULL};
        for (int k = 0; k < 2; k++) {
            tj[k] = last_non_nop_instr(B[k]);
            if (!tj[k] || tj[k]->op != IROP_JMP || !tj[k]->labels || tj[k]->labels->len != 1) {
                ok = false; break;
            }
            int tid = -1;
            if (sscanf((char*)list_get(tj[k]->labels, 0), "block%d", &tid) != 1 || tid != (int)M->id) {
                ok = false; break;
            }
        }
        if (!ok) continue;
        if (!M->preds || list_len(M->preds) != 2) continue;
        Block *pr0 = (Block*)list_get(M->preds, 0);
        Block *pr1 = (Block*)list_get(M->preds, 1);
        if (!((pr0 == B[0] && pr1 == B[1]) || (pr0 == B[1] && pr1 == B[0]))) continue;
        for (int k = 0; k < 2; k++) {
            Instr *ns = pass_alloc(sizeof(Instr));
            memset(ns, 0, sizeof(*ns));
            ns->op = first->op;
            ns->type = first->type;
            ns->mem_type = first->mem_type;
            ns->imm = first->imm;
            ns->args = make_list();
            ValueName *pa = pass_alloc(sizeof(ValueName));
            *pa = get_arg(first, 0);
            list_push(ns->args, pa);
            ValueName *pb = pass_alloc(sizeof(ValueName));
            *pb = get_arg(phi, k);
            list_push(ns->args, pb);
            if (first->labels) {
                ns->labels = make_list();
                for (Iter lt = list_iter(first->labels); !iter_end(lt);) {
                    char *lbl = iter_next(&lt);
                    if (lbl) list_push(ns->labels, lbl);
                }
            }
            ListNode *pos = NULL;
            for (ListNode *nd = B[k]->instrs ? B[k]->instrs->head : NULL; nd; nd = nd->next) {
                if (nd->elem == tj[k]) { pos = nd; break; }
            }
            if (!pos) { ok = false; break; }
            list_insert_before(B[k]->instrs, pos, ns);
        }
        if (!ok) continue;
        first->op = IROP_NOP;
        list_clear(first->args);
        phi->op = IROP_NOP;
        list_clear(phi->args);
        list_clear_shallow(M->phis);
        M->phis = make_list();
        changed = true;
        if (s) s->fold++;
    }
    return changed;
}

static bool pass_store_cleanup(Func *f, Stats *s) {
    bool changed = false;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
            Instr *i = iter_next(&jt);
            if (!i || i->op != IROP_STORE) continue;
            if (!i->labels || i->labels->len == 0) continue;
            char *label = (char *)list_get(i->labels, 0);
            if (label && label[0] == '@' && i->args && i->args->len > 0) {
                list_clear(i->args);
                changed = true; s->rm++;
            }
        }
    }
    return changed;
}

/*---------- 取地址再解引用折叠 ----------*/
static bool pass_addr_deref_fold(Func *f, Stats *s) {
    if (!f) return false;
    bool changed = false;

    ParamMapEntry pmap[64];
    int pcount = 0;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
            Instr *i = iter_next(&jt);
            if (!i || i->op != IROP_PARAM || !i->labels || i->labels->len < 1) continue;
            if (pcount < 64) {
                pmap[pcount].name = (const char *)list_get(i->labels, 0);
                pmap[pcount].val = i->dest;
                pcount++;
            }
        }
    }

    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
            Instr *i = iter_next(&jt);
            if (!i || i->op != IROP_LOAD || is_volatile_mem(i) || !i->args || i->args->len < 1) continue;
            ValueName base = get_arg(i, 0);
            Instr *def = find_def_instr(f, base);
            if (!def || def->op != IROP_ADDR || !def->labels || def->labels->len < 1) continue;
            const char *name = (const char *)list_get(def->labels, 0);
            bool found = false;
            ValueName pv = pmap_get(pmap, pcount, name, &found);
            if (!found) continue;
            if (!addr_used_only_by_loads(f, base)) continue;

            i->op = IROP_TRUNC;
            if (i->labels) list_clear(i->labels);
            list_clear(i->args);
            ValueName *p = pass_alloc(sizeof(ValueName));
            *p = pv;
            list_push(i->args, p);
            changed = true;
            if (s) s->fold++;
        }
    }

    return changed;
}

/*---------- offset 立即数内联 ----------*/
static bool pass_offset_imm_inline(Func *f, Stats *s) {
    if (!f) return false;
    bool changed = false;

    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
            Instr *i = iter_next(&jt);
            if (!i || i->op != IROP_OFFSET || !i->args || i->args->len < 2) continue;
            ValueName idx = get_arg(i, 1);
            Instr *def = find_def_instr(f, idx);
            if (!def || def->op != IROP_CONST) continue;

            if (!i->labels) i->labels = make_list();
            list_clear(i->labels);
            char *tag = pass_alloc(4); strcpy(tag, "imm");
            list_push(i->labels, tag);
            char *imm = pass_alloc(32); snprintf(imm, 32, "%ld", (long)def->imm.ival);
            list_push(i->labels, imm);
            /* imm 标签已携带常量索引值; 清 args[1] 解除对 CONST 的伪使用,
             * 让常量定义在使用后可被寄存器死值回收 (20b 等大量下标/值常数) */
            if (i->args && list_len(i->args) >= 2) {
                ValueName *ip = (ValueName*)list_get(i->args, 1);
                if (ip) *ip = 0;
            }

            changed = true;
            if (s) s->fold++;
        }
    }

    return changed;
}

/*---------- 内联函数调用 ----------*/
/*---------- 多块函数内联 (常量参数 + 简单控制流, 无 phi) ----------
 * 三个已知 bug 区 (探索后回退) 的修复:
 *   tail_id 分配: 先算 tail_id=max_block_id(f)+1, 再 base=tail_id+1 分配新块 id;
 *                 所有块建好后才克隆, 无 id 冲突/悬空
 *   跨块 vmap : Pass A 全量预映射 (entry+非 entry 所有 dest), 克隆只查表不新增;
 *                 非 entry 块引用 entry 值也可解析
 *   ret 值替换 : 每 ret 一臂 phi (臂值定义在 pred 块), call->dest → phi dest;
 *                 单路 ret 直接替换; 无值 void ret 不建臂
 * 配套: pass_const_branch 递归清空死分支子树 → 死 ret 路径块被清空 → phi 臂可剪 → 折叠收敛
 */
typedef struct { int from; int to; } BlockMapEntry;

static int block_map_get(BlockMapEntry *map, int count, int from) {
    for (int i = 0; i < count; ++i)
        if (map[i].from == from) return map[i].to;
    return -1;
}

/* 从 start 沿终止指令目标链能否到达 target (循环回边检测) */
static bool block_reaches(Func *f, Block *start, Block *target) {
    for (int g = 0; start && g < 8; g++) {
        if (start == target) return true;
        Instr *term = block_last_effective_instr(start);
        if (!term || !term->labels) return false;
        bool advanced = false;
        for (int k = 0; k < term->labels->len; k++) {
            int tid = -1;
            sscanf((char *)list_get(term->labels, k), "block%d", &tid);
            Block *t = find_block_by_id(f, tid);
            if (t) { start = t; advanced = true; break; }
        }
        if (!advanced) return false;
    }
    return false;
}

/* 克隆指令: dest/args 已在 vmap 中预分配 (Pass A); labels 中 blockN 经 bmap 重定向。
 * 返回 NULL = 未映射 (理论上不会; 0 视为 undef 原样保留)。 */
static Instr *clone_instr_inline(Instr *i, ValueMapEntry *vmap, int vmap_count,
                                 BlockMapEntry *bmap, int bmap_count) {
    Instr *ni = pass_alloc(sizeof(Instr));
    memset(ni, 0, sizeof(*ni));
    ni->op = i->op;
    ni->type = i->type;
    ni->mem_type = i->mem_type;
    ni->imm = i->imm;
    if (i->dest) {
        bool found = false;
        ValueName to = vmap_get(vmap, vmap_count, i->dest, &found);
        if (!found) return NULL;
        ni->dest = to;
    }
    if (i->args && i->args->len > 0) {
        ni->args = make_list();
        for (int k = 0; k < i->args->len; ++k) {
            ValueName v = *(ValueName *)list_get(i->args, k);
            ValueName mv = 0;
            if (v != 0) {
                bool found = false;
                mv = vmap_get(vmap, vmap_count, v, &found);
                if (!found) return NULL;
            }
            ValueName *p = pass_alloc(sizeof(ValueName));
            *p = mv;
            list_push(ni->args, p);
        }
    }
    if (i->labels && i->labels->len > 0) {
        ni->labels = make_list();
        for (int k = 0; k < i->labels->len; ++k) {
            char *orig = (char *)list_get(i->labels, k);
            /* 多留 24B: 重映射后的 block<新id> 可能比原 label 长 (如 block9→block123),
             * 原 strcpy 会堆越界 (ASAN heap-buffer-overflow, 13_if_else 等 6 个用例) */
            char *dup = orig ? pass_alloc(strlen(orig) + 24) : NULL;
            if (dup) {
                strcpy(dup, orig);
                if (bmap) {
                    int bid = -1;
                    if (sscanf(orig, "block%d", &bid) == 1) {
                        int to = block_map_get(bmap, bmap_count, bid);
                        if (to >= 0) snprintf(dup, strlen(orig) + 24, "block%d", to);
                    }
                }
            }
            list_push(ni->labels, dup);
        }
    }
    return ni;
}

/* 克隆 phi 指令: dest 已预映射; arm 值 vmap 映射 (undef 0 保留), arm 标签 bmap 重定向。
 * 返回 NULL = 未映射 (bail)。 */
static Instr *clone_phi_inline(Instr *p, ValueMapEntry *vmap, int vmap_count,
                               BlockMapEntry *bmap, int bmap_count) {
    Instr *np = pass_alloc(sizeof(Instr));
    memset(np, 0, sizeof(*np));
    np->op = IROP_PHI;
    np->type = p->type;
    np->mem_type = p->mem_type;
    {
        bool found = false;
        np->dest = vmap_get(vmap, vmap_count, p->dest, &found);
        if (!found) return NULL;
    }
    np->args = make_list();
    np->labels = make_list();
    int an = p->args ? p->args->len : 0;
    for (int k = 0; k < an; ++k) {
        ValueName av = *(ValueName *)list_get(p->args, k);
        ValueName mv = 0;
        if (av != 0) {
            bool found = false;
            mv = vmap_get(vmap, vmap_count, av, &found);
            if (!found) return NULL;
        }
        ValueName *pv2 = pass_alloc(sizeof(ValueName));
        *pv2 = mv;
        list_push(np->args, pv2);
    }
    if (p->labels) {
        for (Iter lt = list_iter(p->labels); !iter_end(lt);) {
            char *lbl = iter_next(&lt);
            /* 多留 24B: 重映射后 block<新id> 可能更长 (同 clone_instr_inline 修复) */
            char *dup = lbl ? pass_alloc(strlen(lbl) + 24) : NULL;
            if (dup) {
                strcpy(dup, lbl);
                int bid = -1;
                if (sscanf(lbl, "block%d", &bid) == 1) {
                    int to = block_map_get(bmap, bmap_count, bid);
                    if (to >= 0) snprintf(dup, strlen(lbl) + 24, "block%d", to);
                }
            }
            list_push(np->labels, dup);
        }
    }
    return np;
}

/* 多块无 phi 内联:
 * - 前置: 2-16 块 + 无 phi + 无 CALL + 非递归 + 指令白名单 + 至少一个 ret
 * - entry 指令 → out_instrs (调用点); 其他块 → f->blocks 新块; ret → JMP tail_id
 * - tail_instrs (调用点块在 call 之后的指令) → 新尾块 tail_id
 * - 多路返回: 尾块建 phi 合并; 单路: 直接替换 call->dest
 * 所有 fallible 克隆先在临时列表完成, 全部成功后才提交 (避免中途失败留残渣)。 */
static bool inline_multi_block(Func *f, Instr *call, int *next_val, Stats *s,
                               List *out_instrs, List *tail_instrs, int caller_bid) {
    if (!f || !call || call->op != IROP_CALL || !call->labels || call->labels->len < 1) return false;
    if (call->labels->len > 1) return false; /* 间接调用不内联 */
    if (!tail_instrs || tail_instrs->len == 0) return false; /* 调用点无后续指令 */
    const char *callee_name = (const char *)list_get(call->labels, 0);
    Func *callee = find_func_in_unit(callee_name);
    if (!callee || callee->is_interrupt || callee->is_noreturn) return false;
    if (callee == f) return false; /* 递归不内联 */
    if (!callee->blocks || callee->blocks->len < 2 || !callee->entry) return false;
    if (callee->blocks->len > 16) return false;

    int total_eff = 0;
    bool has_ret = false;
    for (Iter it = list_iter(callee->blocks); !iter_end(it);) {
        Block *blk = iter_next(&it);
        if (!blk) continue;
        if (blk->phis && blk->phis->len > 0 && blk == callee->entry) return false; /* entry phi 不内联 (arm 需调用点 preds 语义) */
        if (!blk->instrs) continue; /* 空块 (优化残留) 允许, 克隆为空块 */
        for (Iter it2 = list_iter(blk->instrs); !iter_end(it2);) {
            Instr *ii = iter_next(&it2);
            if (!ii || ii->op == IROP_NOP || ii->op == IROP_PARAM) continue;
            if (ii->op == IROP_CALL) return false;
            if (ii->op == IROP_RET) { has_ret = true; continue; }
            if (ii->op == IROP_JMP || ii->op == IROP_BR) continue; /* 终止指令 */
            if (ii->op == IROP_PHI) continue; /* phi 由克隆逻辑处理 (可能残留在 instrs) */
            if (!inline_allowed_op(ii->op)) return false;
            total_eff++;
        }
    }
    if (!has_ret) return false;
    /* 含循环 (回边) 的 callee 不自动内联: 循环体复制 + spill 往返膨胀 (54/61) */
    if (!callee->is_inline) {
        for (Iter lit = list_iter(callee->blocks); !iter_end(lit);) {
            Block *lb = iter_next(&lit);
            if (!lb) continue;
            Instr *lterm = block_last_effective_instr(lb);
            if (!lterm || !lterm->labels) continue;
            for (int k = 0; k < lterm->labels->len; k++) {
                int ltid = -1;
                sscanf((char *)list_get(lterm->labels, k), "block%d", &ltid);
                Block *lt = find_block_by_id(callee, ltid);
                if (lt && block_reaches(callee, lt, lb)) return false; /* 后继可达自身 = 回边 */
            }
        }
    }
    if (!callee->is_inline && total_eff > 20) return false;

    int argc = call->args ? call->args->len : 0;
    ValueName params[32];
    int param_count = 0;
    for (Iter it = list_iter(callee->entry->instrs); !iter_end(it);) {
        Instr *i = iter_next(&it);
        if (i && i->op == IROP_PARAM) {
            if (param_count < 32) params[param_count++] = i->dest;
            else return false;
        }
    }
    if (param_count != argc) return false;

    ValueMapEntry vmap[256];
    int vmap_count = 0;
    for (int i = 0; i < param_count; ++i) {
        ValueName arg = *(ValueName *)list_get(call->args, i);
        if (!vmap_put(vmap, &vmap_count, 256, params[i], arg)) return false;
    }

    /* Pass A: 全量值映射 (跨块引用依赖完整 vmap; PARAM/RET/JMP/BR 无新名) */
    for (Iter it = list_iter(callee->blocks); !iter_end(it);) {
        Block *blk = iter_next(&it);
        if (!blk) continue;
        for (Iter jt = list_iter(blk->instrs); !iter_end(jt);) {
            Instr *i = iter_next(&jt);
            if (!i || i->op == IROP_NOP || i->op == IROP_PARAM ||
                i->op == IROP_RET || i->op == IROP_JMP || i->op == IROP_BR) continue;
            if (i->dest) {
                if (!vmap_put(vmap, &vmap_count, 256, i->dest, (*next_val)++)) return false;
            }
        }
        /* phi dest 也预映射 (phi 内联支持) */
        if (blk->phis) {
            for (Iter pt = list_iter(blk->phis); !iter_end(pt);) {
                Instr *p = iter_next(&pt);
                if (p && p->dest) {
                    if (!vmap_put(vmap, &vmap_count, 256, p->dest, (*next_val)++)) return false;
                }
            }
        }
    }

    /* 块 id 分配: tail 块 = 调用点后续指令; 新块 = callee 非 entry 块 */
    int tail_id = max_block_id(f) + 1;
    int base = tail_id + 1;
    int nnew = 0;
    for (Iter it = list_iter(callee->blocks); !iter_end(it);) {
        Block *blk = iter_next(&it);
        if (blk && blk != callee->entry) nnew++;
    }
    BlockMapEntry bmap[32];
    int bmap_count = 0;
    int bbi = 0;
    for (Iter it = list_iter(callee->blocks); !iter_end(it);) {
        Block *blk = iter_next(&it);
        if (!blk || blk == callee->entry) continue;
        if (bmap_count < 32) { bmap[bmap_count].from = (int)blk->id; bmap[bmap_count].to = base + bbi; bmap_count++; }
        bbi++;
    }
    if (bmap_count < 32) { bmap[bmap_count].from = (int)callee->entry->id; bmap[bmap_count].to = caller_bid; bmap_count++; }

    /* ret 臂收集 (每块至多一臂) */
    ValueName arm_vals[16];
    int arm_blocks[16];
    int narm = 0;

    /* 先克隆到临时列表 (全部 fallible 操作在此, 失败可安全返回) */
    List *entry_list = make_list();
    List **nb_lists = pass_alloc(sizeof(List *) * (nnew > 0 ? nnew : 1));
    List **nb_phis_lists = pass_alloc(sizeof(List *) * (nnew > 0 ? nnew : 1));
    int bi = 0;
    for (Iter it = list_iter(callee->blocks); !iter_end(it);) {
        Block *blk = iter_next(&it);
        if (!blk || blk == callee->entry) continue;
        List *nl = make_list();
        List *nlp = make_list();
        /* phi å
é (å
æ¬æ®çå¨ instrs ç PHI) */
        if (blk->phis) {
            for (Iter pt = list_iter(blk->phis); !iter_end(pt);) {
                Instr *p = iter_next(&pt);
                if (!p || p->op != IROP_PHI) continue;
                Instr *np = clone_phi_inline(p, vmap, vmap_count, bmap, bmap_count);
                if (!np) return false;
                list_push(nlp, np);
            }
        }
        for (Iter it2 = list_iter(blk->instrs); !iter_end(it2);) {
            Instr *i = iter_next(&it2);
            if (!i || i->op == IROP_NOP || i->op == IROP_PARAM) continue;
            if (i->op == IROP_PHI) {
                /* instrs 残留 PHI: blk->phis 已克隆则跳过 (去重) */
                bool dup = false;
                for (Iter dpt = list_iter(nlp); !iter_end(dpt);) {
                    Instr *ep = iter_next(&dpt);
                    if (ep && ep->op == IROP_PHI && ep->dest == i->dest) { dup = true; break; }
                }
                if (dup) continue;
                Instr *np = clone_phi_inline(i, vmap, vmap_count, bmap, bmap_count);
                if (!np) return false;
                list_push(nlp, np);
                continue;
            }
            if (i->op == IROP_RET) {
                ValueName vv = 0;
                bool is_imm = false;
                long immv = 0;
                if (i->labels && i->labels->len > 0) {
                    char *tag = (char *)list_get(i->labels, 0);
                    if (tag && strcmp(tag, "imm") == 0) { is_imm = true; immv = i->imm.ival; }
                }
                if (is_imm) {
                    Instr *c = pass_alloc(sizeof(Instr));
                    memset(c, 0, sizeof(*c));
                    c->op = IROP_CONST;
                    c->dest = (*next_val)++;
                    c->type = call->type;
                    c->imm.ival = immv;
                    list_push(nl, c);
                    vv = c->dest;
                } else if (i->args && i->args->len > 0) {
                    ValueName v = *(ValueName *)list_get(i->args, 0);
                    bool found = false;
                    vv = vmap_get(vmap, vmap_count, v, &found);
                    if (!found) return false;
                }
                Instr *ji = pass_alloc(sizeof(Instr));
                memset(ji, 0, sizeof(*ji));
                ji->op = IROP_JMP;
                ji->labels = make_list();
                char lb[32];
                snprintf(lb, sizeof(lb), "block%d", tail_id);
                char *lb2 = pass_alloc(strlen(lb) + 1);
                strcpy(lb2, lb);
                list_push(ji->labels, lb2);
                list_push(nl, ji);
                if (narm < 16 && vv != 0) {
                    /* 无值 void ret 不建臂 (ub 路径; 避免 undef 臂污染 phi) */
                    int nb_id = block_map_get(bmap, bmap_count, (int)blk->id);
                    if (nb_id >= 0) { arm_vals[narm] = vv; arm_blocks[narm] = nb_id; narm++; }
                }
                continue;
            }
            Instr *ni = clone_instr_inline(i, vmap, vmap_count, bmap, bmap_count);
            if (!ni) return false;
            list_push(nl, ni);
        }
        nb_lists[bi] = nl;
        nb_phis_lists[bi] = nlp;
        bi++;
    }

    /* entry 克隆 → 临时 entry_list */
    for (Iter it = list_iter(callee->entry->instrs); !iter_end(it);) {
        Instr *i = iter_next(&it);
        if (!i || i->op == IROP_NOP || i->op == IROP_PARAM) continue;
        if (i->op == IROP_RET) {
            ValueName vv = 0;
            bool is_imm = false;
            long immv = 0;
            if (i->labels && i->labels->len > 0) {
                char *tag = (char *)list_get(i->labels, 0);
                if (tag && strcmp(tag, "imm") == 0) { is_imm = true; immv = i->imm.ival; }
            }
            if (is_imm) {
                Instr *c = pass_alloc(sizeof(Instr));
                memset(c, 0, sizeof(*c));
                c->op = IROP_CONST;
                c->dest = (*next_val)++;
                c->type = call->type;
                c->imm.ival = immv;
                list_push(entry_list, c);
                vv = c->dest;
            } else if (i->args && i->args->len > 0) {
                ValueName v = *(ValueName *)list_get(i->args, 0);
                bool found = false;
                vv = vmap_get(vmap, vmap_count, v, &found);
                if (!found) return false;
            }
            Instr *ji = pass_alloc(sizeof(Instr));
            memset(ji, 0, sizeof(*ji));
            ji->op = IROP_JMP;
            ji->labels = make_list();
            char lb[32];
            snprintf(lb, sizeof(lb), "block%d", tail_id);
            char *lb2 = pass_alloc(strlen(lb) + 1);
            strcpy(lb2, lb);
            list_push(ji->labels, lb2);
            list_push(entry_list, ji);
            if (narm < 16 && vv != 0) { arm_vals[narm] = vv; arm_blocks[narm] = caller_bid; narm++; }
            continue;
        }
        Instr *ni = clone_instr_inline(i, vmap, vmap_count, bmap, bmap_count);
        if (!ni) return false;
        list_push(entry_list, ni);
    }

    /* 提交 (此后无 fallible 操作): 建新块 + 尾块 */
    Block **newblks = pass_alloc(sizeof(Block *) * (nnew > 0 ? nnew : 1));
    bi = 0;
    for (Iter it = list_iter(callee->blocks); !iter_end(it);) {
        Block *blk = iter_next(&it);
        if (!blk || blk == callee->entry) continue;
        Block *nb = pass_alloc(sizeof(Block));
        memset(nb, 0, sizeof(*nb));
        nb->id = (uint32_t)(base + bi);
        nb->phis = nb_phis_lists[bi];
        nb->instrs = nb_lists[bi];
        nb->preds = make_list();
        list_push(f->blocks, nb);
        newblks[bi] = nb;
        bi++;
    }
    Block *tail = pass_alloc(sizeof(Block));
    memset(tail, 0, sizeof(*tail));
    tail->id = (uint32_t)tail_id;
    tail->phis = make_list();
    tail->instrs = tail_instrs;
    tail->preds = make_list();
    list_push(f->blocks, tail);

    for (Iter it = list_iter(entry_list); !iter_end(it);)
        list_push(out_instrs, iter_next(&it));
    list_clear_shallow(entry_list);

    /* 返回值: 多路 → 尾块 phi; 单路 → 直接替换 */
    if (call->dest) {
        if (narm == 1) {
            bool dummy = false;
            replace_all_uses(f, call->dest, arm_vals[0], &dummy);
        } else if (narm > 1) {
            Instr *phi = pass_alloc(sizeof(Instr));
            memset(phi, 0, sizeof(*phi));
            phi->op = IROP_PHI;
            phi->dest = (*next_val)++;
            phi->type = call->type;
            phi->mem_type = call->mem_type;
            phi->args = make_list();
            phi->labels = make_list();
            for (int i = 0; i < narm; ++i) {
                ValueName *p = pass_alloc(sizeof(ValueName));
                *p = arm_vals[i];
                list_push(phi->args, p);
                char lb[32];
                snprintf(lb, sizeof(lb), "block%d", arm_blocks[i]);
                char *lb2 = pass_alloc(strlen(lb) + 1);
                strcpy(lb2, lb);
                list_push(phi->labels, lb2);
            }
            list_push(tail->phis, phi);
            bool dummy = false;
            replace_all_uses(f, call->dest, phi->dest, &dummy);
        }
    }

    call->op = IROP_NOP;
    if (call->args) list_clear(call->args);
    if (call->labels) list_clear(call->labels);
    if (s) s->fold++;
    return true;
}

static bool inline_single_call(Func *f, Instr *call, int *next_val, Stats *s, List *out_instrs) {
    if (!f || !call || call->op != IROP_CALL || !call->labels || call->labels->len < 1) return false;
    const char *callee_name = (const char *)list_get(call->labels, 0);
    Func *callee = find_func_in_unit(callee_name);
    if (!callee || callee->is_interrupt || callee->is_noreturn) return false;
    if (callee == f) return false; // 递归暂不内联
    if (!callee->blocks || callee->blocks->len != 1 || !callee->entry) return false;
    Block *cb = callee->entry;
    if (cb->phis && cb->phis->len > 0) return false;
    /* 若未显式标记inline，则只在足够简单（≤6条有效指令，无CALL）时自动内联 */
    if (!callee->is_inline) {
        int eff = 0;
        for (Iter it = list_iter(cb->instrs); !iter_end(it);) {
            Instr *ii = iter_next(&it);
            if (!ii || ii->op == IROP_NOP || ii->op == IROP_PARAM || ii->op == IROP_RET) continue;
            if (ii->op == IROP_CALL) return false; /* 有调用则不自动内联 */
            eff++;
        }
        if (eff > 6) return false;
    }

    int argc = call->args ? call->args->len : 0;
    ValueName params[32];
    int param_count = 0;
    for (Iter it = list_iter(cb->instrs); !iter_end(it);) {
        Instr *i = iter_next(&it);
        if (!i) continue;
        if (i->op == IROP_PARAM) {
            if (param_count < 32) params[param_count++] = i->dest;
            else return false;
        }
    }
    if (param_count != argc) return false;

    Instr *ret = NULL;
    for (Iter it = list_iter(cb->instrs); !iter_end(it);) {
        Instr *i = iter_next(&it);
        if (!i || i->op == IROP_NOP || i->op == IROP_PARAM) continue;
        if (i->op == IROP_RET) {
            if (ret) return false;
            ret = i;
            continue;
        }
        if (!inline_allowed_op(i->op)) return false;
    }
    if (!ret) return false;

    ValueMapEntry vmap[128];
    int vmap_count = 0;
    for (int i = 0; i < param_count; ++i) {
        ValueName arg = *(ValueName *)list_get(call->args, i);
        if (!vmap_put(vmap, &vmap_count, 128, params[i], arg)) return false;
    }

    List *cloned = make_list();
    for (Iter it = list_iter(cb->instrs); !iter_end(it);) {
        Instr *i = iter_next(&it);
        if (!i || i->op == IROP_NOP || i->op == IROP_PARAM || i->op == IROP_RET) continue;
        Instr *ni = pass_alloc(sizeof(Instr));
        memset(ni, 0, sizeof(*ni));
        ni->op = i->op;
        ni->type = i->type;
        ni->mem_type = i->mem_type;
        ni->imm = i->imm;
        if (i->dest) {
            ni->dest = (*next_val)++;
            if (!vmap_put(vmap, &vmap_count, 128, i->dest, ni->dest)) return false;
        }
        if (i->args && i->args->len > 0) {
            ni->args = make_list();
            for (int k = 0; k < i->args->len; ++k) {
                ValueName v = *(ValueName *)list_get(i->args, k);
                bool found = false;
                ValueName mv = vmap_get(vmap, vmap_count, v, &found);
                if (!found) return false;
                ValueName *p = pass_alloc(sizeof(ValueName));
                *p = mv;
                list_push(ni->args, p);
            }
        }
        if (i->labels && i->labels->len > 0) {
            ni->labels = make_list();
            for (int k = 0; k < i->labels->len; ++k) {
                char *orig = (char *)list_get(i->labels, k);
                /* 深拷贝 label 字符串，避免多个指令共享同一指针被 list_clear 重复释放 */
                char *dup = orig ? pass_alloc(strlen(orig) + 1) : NULL;
                if (dup) strcpy(dup, orig);
                list_push(ni->labels, dup);
            }
        }
        list_push(cloned, ni);
    }

    ValueName ret_val = 0;
    bool ret_is_imm = false;
    long ret_imm_val = 0;
    if (ret->labels && ret->labels->len > 0) {
        char *tag = (char *)list_get(ret->labels, 0);
        if (tag && strcmp(tag, "imm") == 0) {
            /* pass_ret_const_inline 把 ret vX 变成了 ret imm 形式 */
            ret_is_imm = true;
            ret_imm_val = ret->imm.ival;
        }
    }
    if (!ret_is_imm) {
        if (ret->args && ret->args->len > 0) {
            ValueName rv = *(ValueName *)list_get(ret->args, 0);
            bool found = false;
            ret_val = vmap_get(vmap, vmap_count, rv, &found);
            if (!found) return false;
        }
    }

    if (call->dest && !ret_is_imm && !ret_val) return false;

    for (Iter it = list_iter(cloned); !iter_end(it);)
        list_push(out_instrs, iter_next(&it));

    list_clear_shallow(cloned);

    if (call->dest && ret_is_imm) {
        /* 内联返回常量：把 call->dest 改成 CONST 指令 */
        call->op = IROP_CONST;
        call->imm.ival = ret_imm_val;
        if (call->args) { list_clear(call->args); call->args = NULL; }
        if (call->labels) { list_clear(call->labels); call->labels = NULL; }
        /* 把这条 CONST 指令加入输出（call 会被 continue 跳过，所以要直接加） */
        list_push(out_instrs, call);
        if (s) s->fold++;
        return true;
    } else if (call->dest && ret_val) {
        bool dummy_changed = false;
        replace_all_uses(f, call->dest, ret_val, &dummy_changed);
    }
    call->op = IROP_NOP;
    if (call->args) list_clear(call->args);
    if (call->labels) list_clear(call->labels);
    if (s) s->fold++;
    return true;
}

static bool pass_inline_func_call(Func *f, Stats *s) {
    if (!f) return false;
    bool changed = false;
    int next_val = max_value_in_func(f) + 1;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b || !b->instrs) continue;

        List *new_instrs = make_list();
        bool block_changed = false;
        int n = b->instrs->len;
        for (int k = 0; k < n; ++k) {
            Instr *i = list_get(b->instrs, k);
            if (i && i->op == IROP_CALL) {
                /* 先试多块 (成功则 call 之后的指令移入尾块, 跳过剩余) */
                List *tail = make_list();
                for (int m = k + 1; m < n; ++m) list_push(tail, list_get(b->instrs, m));
                if (inline_multi_block(f, i, &next_val, s, new_instrs, tail, (int)b->id)) {
                    block_changed = true;
                    k = n; /* tail 已移入尾块, 本块剩余指令不再保留 */
                    continue;
                }
                list_clear_shallow(tail);
                if (inline_single_call(f, i, &next_val, s, new_instrs)) {
                    block_changed = true;
                    continue;
                }
                list_push(new_instrs, i);
                continue;
            }
            list_push(new_instrs, i);
        }

        if (block_changed) {
            list_clear_shallow(b->instrs);
            b->instrs = new_instrs;
            changed = true;
        } else {
            list_clear_shallow(new_instrs);
        }
    }
    return changed;
}

/*---------- ret 常量内联 ----------*/
static bool pass_ret_const_inline(Func *f, Stats *s) {
    bool changed = false;
    if (!f || !f->ret_type || f->ret_type->type == CTYPE_VOID) return false;

    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
            Instr *i = iter_next(&jt);
            if (!i || i->op != IROP_RET || !i->args || i->args->len < 1) continue;
            ValueName v = get_arg(i, 0);
            Instr *def = find_def_instr(f, v);
            if (!def || def->op != IROP_CONST) continue;

            i->imm.ival = def->imm.ival;
            /* Truncate the constant to the function's return type size/signedness,
             * so that inline_single_call uses a correctly-typed immediate. */
            if (f->ret_type && f->ret_type->size > 0) {
                int sz = f->ret_type->size;
                bool un = is_unsigned_type(f->ret_type);
                int64_t vv = i->imm.ival;
                if      (sz == 1) vv = un ? (int64_t)(uint8_t)vv  : (int64_t)(int8_t)vv;
                else if (sz == 2) vv = un ? (int64_t)(uint16_t)vv : (int64_t)(int16_t)vv;
                else if (sz == 4) vv = un ? (int64_t)(uint32_t)vv : (int64_t)(int32_t)vv;
                i->imm.ival = vv;
            }
            list_clear(i->args); i->args = NULL;
            if (!i->labels) i->labels = make_list();
            list_clear(i->labels);
            char *tag = pass_alloc(4); strcpy(tag, "imm");
            list_push(i->labels, tag);
            if (count_uses(f, def->dest) == 0) def->op = IROP_NOP;
            changed = true; s->fold++;
        }
    }
    return changed;
}

/*---------- 常量store清理 ----------*/
static bool pass_const_store_prune(Func *f, Stats *s) {
    bool changed = false;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
            Instr *def = iter_next(&jt);
            if (!def || def->op != IROP_CONST || def->dest == 0) continue;

            bool used = false, ok = true;
            for (Iter it2 = list_iter(f->blocks); !iter_end(it2);) {
                Block *bb = iter_next(&it2);
                if (!bb) continue;
                for (Iter jt2 = list_iter(bb->instrs); !iter_end(jt2);) {
                    Instr *use = iter_next(&jt2);
                    if (!use || !use->args) continue;
                    for (int k = 0; k < use->args->len; ++k) {
                        if (*(ValueName *)list_get(use->args, k) != def->dest) continue;
                        used = true;
                        if (use->op != IROP_STORE) ok = false;
                        else if (!use->labels || use->labels->len == 0) ok = false;
                        else {
                            char *label = (char *)list_get(use->labels, 0);
                            if (!label || label[0] != '@') ok = false;
                        }
                    }
                }
            }

            if (!used || !ok) continue;

            for (Iter it2 = list_iter(f->blocks); !iter_end(it2);) {
                Block *bb = iter_next(&it2);
                if (!bb) continue;
                for (Iter jt2 = list_iter(bb->instrs); !iter_end(jt2);) {
                    Instr *use = iter_next(&jt2);
                    if (!use || !use->args) continue;
                    bool hit = false;
                    for (int k = 0; k < use->args->len; ++k)
                        if (*(ValueName *)list_get(use->args, k) == def->dest) { hit = true; break; }
                    if (hit && use->op == IROP_STORE) list_clear(use->args);
                }
            }

            def->op = IROP_NOP;
            s->rm++; changed = true;
        }
    }
    return changed;
}

/*---------- 二元运算立即数内联 ----------*/
static bool pass_binop_const_inline(Func *f, Stats *s) {
    bool changed = false;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
            Instr *i = iter_next(&jt);
            if (!i || !i->args || i->args->len < 2) continue;
            bool is_cmp = false;
            switch (i->op) {
            case IROP_ADD: case IROP_SUB: case IROP_MUL: case IROP_DIV: case IROP_MOD:
            case IROP_AND: case IROP_OR: case IROP_XOR:
            case IROP_SHL: case IROP_SHR: break;
            case IROP_EQ: case IROP_NE: case IROP_LT: case IROP_GT: case IROP_LE: case IROP_GE:
                is_cmp = true; break;
            default: continue;
            }
            bool keep_args = is_cmp || (i->type && i->type->size >= 2);

            ValueName lhs = get_arg(i, 0), rhs = get_arg(i, 1);
            Instr *def = find_def_instr(f, rhs);

            if ((!def || def->op != IROP_CONST) &&
                (i->op == IROP_ADD || i->op == IROP_MUL || i->op == IROP_AND ||
                 i->op == IROP_OR || i->op == IROP_XOR || i->op == IROP_EQ || i->op == IROP_NE)) {
                Instr *def2 = find_def_instr(f, lhs);
                if (def2 && def2->op == IROP_CONST) {
                    rhs = lhs;
                    lhs = get_arg(i, 1);
                    def = def2;
                }
            }
            if (!def || def->op != IROP_CONST) continue;

            i->imm.ival = def->imm.ival;
            if (!i->labels) i->labels = make_list();
            list_clear(i->labels);
            char *tag = pass_alloc(4); strcpy(tag, "imm");
            list_push(i->labels, tag);
            /* 如果是立即数为 0 的加/减，直接简化为单操作数（x+0/x-0 -> x） */
            if ((i->op == IROP_ADD || i->op == IROP_SUB) && i->imm.ival == 0) {
                list_clear(i->args);
                ValueName *p = pass_alloc(sizeof *p); *p = lhs;
                list_push(i->args, p);
                i->op = IROP_TRUNC; /* 保持类型一致，表示单操作数传递 */
            } else if (!keep_args) {
                list_clear(i->args);
                ValueName *p = pass_alloc(sizeof *p); *p = lhs;
                list_push(i->args, p);
            } else {
                /* keep_args=true（比如 int 类型的 OR/AND/XOR 或比较指令）:
                 * 仍然需要把非常量操作数 lhs 放到 args[0]，让常量通过 imm 表示。
                 * 这样 pass_const_fold 就不会误把 args[0] 的 CONST 和 imm 双重计算。 */
                list_clear(i->args);
                ValueName *p = pass_alloc(sizeof *p); *p = lhs;
                list_push(i->args, p);
            }
            changed = true; s->fold++;
        }
    }
    return changed;
}

/*---------- bool 返回分支折叠 ----------*/
static bool block_only_ret_const(Func *f, Block *b, int64_t *out_val) {
    if (out_val) *out_val = 0;
    if (!b || !b->instrs) return false;
    Instr *ret = NULL;
    for (Iter it = list_iter(b->instrs); !iter_end(it);) {
        Instr *i = iter_next(&it);
        if (!i || i->op == IROP_NOP || i->op == IROP_PARAM) continue;
        if (ret) return false;
        if (i->op != IROP_RET) return false;
        ret = i;
    }
    if (!ret) return false;
    /* 优先识别已经被标记为 imm 的 ret */
    if (ret->labels && ret->labels->len > 0) {
        char *tag = (char *)list_get(ret->labels, 0);
        if (tag && strcmp(tag, "imm") == 0) {
            if (out_val) *out_val = ret->imm.ival;
            return true;
        }
    }
    /* 如果没有 imm 标签，尝试通过 ret 的参数追溯 CONST 定义 */
    if (ret->args && ret->args->len > 0 && f) {
        ValueName rv = *(ValueName *)list_get(ret->args, 0);
        int64_t val = 0;
        if (get_const_value(f, rv, &val)) {
            if (out_val) *out_val = val;
            return true;
        }
    }
    return false;
}

static bool pass_bool_return_simplify(Func *f, Stats *s) {
    if (!f || !f->blocks) return false;
    bool changed = false;
    int next_val = max_value_in_func(f) + 1;

    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b || !b->instrs || b->instrs->len == 0) continue;
        Instr *term = (Instr *)list_get(b->instrs, b->instrs->len - 1);
        if (!term || term->op != IROP_BR || !term->labels || term->labels->len < 2 || !term->args) continue;

        char *lbl_t = (char *)list_get(term->labels, 0);
        char *lbl_f = (char *)list_get(term->labels, 1);
        int id_t = -1, id_f = -1;
        if (!lbl_t || !lbl_f) continue;
        if (sscanf(lbl_t, "block%d", &id_t) != 1) continue;
        if (sscanf(lbl_f, "block%d", &id_f) != 1) continue;

        Block *bt = find_block_by_id(f, id_t);
        Block *bf = find_block_by_id(f, id_f);
        if (!bt || !bf) continue;
        if (bt->phis && bt->phis->len > 0) continue;
        if (bf->phis && bf->phis->len > 0) continue;

        int64_t vt = 0, vf = 0;
        if (!block_only_ret_const(f, bt, &vt)) continue;
        if (!block_only_ret_const(f, bf, &vf)) continue;
        if (!((vt == 1 && vf == 0) || (vt == 0 && vf == 1))) continue;

        ValueName cond = get_arg(term, 0);
        Instr *cond_def = find_def_instr(f, cond);
        if (cond_def) {
            switch (cond_def->op) {
            case IROP_EQ:
            case IROP_NE:
            case IROP_LT:
            case IROP_LE:
            case IROP_GT:
            case IROP_GE:
                continue;
            default:
                break;
            }
        }

        ValueName ret_val = cond;

        if (vt == 0 && vf == 1) {
            Instr *ln = pass_alloc(sizeof(Instr));
            memset(ln, 0, sizeof(*ln));
            ln->op = IROP_LNOT;
            ln->dest = next_val++;
            ln->type = cond_def ? cond_def->type : NULL;
            ln->args = make_list();
            ValueName *p = pass_alloc(sizeof(ValueName));
            *p = cond;
            list_push(ln->args, p);
            list_remove_last(b->instrs, NULL);
            list_push(b->instrs, ln);
            list_push(b->instrs, term);
            ret_val = ln->dest;
        }

        term->op = IROP_RET;
        if (term->labels) list_clear(term->labels);
        if (term->args) list_clear(term->args);
        else term->args = make_list();
        ValueName *pr = pass_alloc(sizeof(ValueName));
        *pr = ret_val;
        list_push(term->args, pr);

        /* 将原来的常量返回块从前驱列表中移除；若无其他前驱则清空该块 */
        if (bt && bt->preds) {
            bt->preds = preds_remove(bt->preds, b);
            if (bt->preds->len == 0) {
                list_clear_shallow(bt->instrs);
                bt->instrs = make_list();
                list_clear_shallow(bt->phis);
                bt->phis = make_list();
            }
        }
        if (bf && bf->preds) {
            bf->preds = preds_remove(bf->preds, b);
            if (bf->preds->len == 0) {
                list_clear_shallow(bf->instrs);
                bf->instrs = make_list();
                list_clear_shallow(bf->phis);
                bf->phis = make_list();
            }
        }

        changed = true;
        if (s) s->fold++;
    }

    return changed;
}

/*---------- 删除无指令无引用空块 ----------
 * 若干优化/跳转消除pass 后残留 NOP-only 块, 无任何跳转引用; 删除后可让
 * 前驱/后继块在列表中相邻, 触发 keep_regs_entry/fallthrough 优化。 */
static bool pass_remove_empty_blocks(Func *f, Stats *s) {
    if (!f || !f->blocks) return false;
    bool changed = false;
    bool again = true;
    while (again) {
        again = false;
        for (Iter it = list_iter(f->blocks); !iter_end(it);) {
            Block *b = iter_next(&it);
            if (!b || b == f->entry) continue;
            if (b->phis && b->phis->len > 0) continue;
            bool eff = false;
            if (b->instrs) {
                for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
                    Instr *i = iter_next(&jt);
                    if (i && i->op != IROP_NOP) { eff = true; break; }
                }
            }
            if (eff) continue;
            /* 被任何终止指令引用则保留 */
            bool ref = false;
            char pat[32]; snprintf(pat, sizeof(pat), "block%d", (int)b->id);
            for (Iter b2 = list_iter(f->blocks); !iter_end(b2) && !ref;) {
                Block *ob = iter_next(&b2);
                if (!ob || !ob->instrs) continue;
                for (Iter jt = list_iter(ob->instrs); !iter_end(jt);) {
                    Instr *i = iter_next(&jt);
                    if (!i || !i->labels) continue;
                    for (Iter lt = list_iter(i->labels); !iter_end(lt);) {
                        char *l = iter_next(&lt);
                        if (l && strcmp(l, pat) == 0) { ref = true; break; }
                    }
                    if (ref) break;
                }
            }
            if (ref) continue;
            /* 从块列表摘除 (释放节点) */
            if (b->instrs) { /* 释放 NOP 节点元素 (Instr* 由 arena pass_alloc) */ }
            ListNode *nd = f->blocks->head;
            bool removed = false;
            while (nd) {
                if (nd->elem == b) {
                    if (nd->prev) nd->prev->next = nd->next; else f->blocks->head = nd->next;
                    if (nd->next) nd->next->prev = nd->prev; else f->blocks->tail = nd->prev;
                    f->blocks->len--;
                    free(nd);
                    removed = true;
                    break;
                }
                nd = nd->next;
            }
            if (removed) { changed = true; if (s) s->rm++; again = true; break; }
        }
    }
    return changed;
}

/*---------- 基本块合并 ----------*/
static bool pass_block_merge(Func *f, Stats *s) {
    bool changed = false;
    if (!f || !f->blocks) return false;
    rebuild_preds(f);
    if (cc_getenv("MERGE_DEBUG")) {
        fprintf(stderr, "[merge] start func=%s\n", f->name ? f->name : "?");
        for (Iter _pit = list_iter(f->blocks); !iter_end(_pit);) {
            Block *_pb = iter_next(&_pit);
            if (_pb && _pb->phis && _pb->phis->len)
                fprintf(stderr, "[merge]   b%ld phis=%d\n", (long)_pb->id, _pb->phis->len);
        }
    }


    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b || !b->instrs || b->instrs->len == 0) continue;
        /* 用最后一条非 NOP 指令作为终止指令 (NOP 化 phi 可能残留标签) */
        Instr *term = block_last_effective_instr(b);
        if (!term || term->op != IROP_JMP || !term->labels || term->labels->len < 1) continue;

        int tid = -1;
        sscanf((char *)list_get(term->labels, 0), "block%d", &tid);
        if (tid < 0) continue;
        Block *t = find_block_by_id(f, tid);
        if (!t || t == b) continue;
        if (t->phis && t->phis->len > 0) continue;
        if (!t->instrs || t->instrs->len == 0) continue;
         if (t->preds && t->preds->len != 1) continue;

        /* 移除 b 的真实 JMP 终止指令 (最后一个非 NOP/PHI 指令;
         * 块的 instrs 末尾可能还有 NOP 化 phi 或 PHI, 不能直接 list_remove_last) */
        {
            List *nb = make_list();
            for (Iter _rit = list_iter(b->instrs); !iter_end(_rit);) {
                Instr *ri = iter_next(&_rit);
                if (ri == term) continue; /* 跳过 JMP 终止指令 */
                list_push(nb, ri);
            }
            b->instrs = nb;
        }
        if (cc_getenv("MERGE_DEBUG"))
            fprintf(stderr, "[merge] func=%s b%ld + t%ld (t->preds=%d t->phis=%d t->instrs=%d)\n",
                    f->name ? f->name : "?", (long)b->id, (long)t->id,
                    t->preds ? t->preds->len : -1, t->phis ? t->phis->len : -1,
                    t->instrs ? t->instrs->len : -1);
        for (Iter jt = list_iter(t->instrs); !iter_end(jt);) list_push(b->instrs, iter_next(&jt));

        if (t->instrs && t->instrs->len > 0) {
            Instr *tterm = (Instr *)list_get(t->instrs, t->instrs->len - 1);
            if (tterm && tterm->labels) {
                for (int k = 0; k < tterm->labels->len; k++) {
                    int sid = -1;
                    sscanf((char *)list_get(tterm->labels, k), "block%d", &sid);
                    Block *sblk = find_block_by_id(f, sid);
                    if (sblk) {
                        sblk->preds = preds_remove(sblk->preds, t);
                        list_unique_push(sblk->preds, b, block_ptr_eq);
                        replace_phi_pred_label(sblk, t->id, b->id);
                    }
                }
            }
        }

        replace_label_all(f, t->id, b->id);
        if (f->entry == t) f->entry = b;
        list_clear_shallow(t->instrs);
        t->instrs = make_list();
        list_clear_shallow(t->phis);
        t->phis = make_list();
        t->preds = make_list();
        s->merge++; changed = true;
    }

    rebuild_preds(f);
    return changed;
}

/*---------- OFFSET 常量折叠: offset(offset(addr,const),const) → 单一常量偏移 ----------
 * 数组结构体字段初始化/访问常见 offset(addr, const i, size1) + offset(..., const f, size2)。
 * 合并为 offset(root_addr, const total_bytes, #1) (isel 再绝对折叠为 sym+off),
 * 零偏移 offset(base, const 0, #s) 直接替换为 base。 */
static bool offset_imm_of(Instr *i, long *idx) {
    if (!i || i->op != IROP_OFFSET || !i->labels || list_len(i->labels) < 2) return false;
    const char *tag = (const char*)list_get(i->labels, 0);
    const char *ims = (const char*)list_get(i->labels, 1);
    if (!tag || strcmp(tag, "imm") != 0 || !ims) return false;
    if (idx) *idx = strtol(ims, NULL, 10);
    return true;
}

static bool pass_offset_fold(Func *f, Stats *s) {
    bool changed = false;
    if (!f || !f->blocks) return false;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b || !b->instrs) continue;
        for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
            Instr *i = iter_next(&jt);
            long c = 0;
            if (!offset_imm_of(i, &c)) continue;
            long esz = i->imm.ival > 0 ? i->imm.ival : 1;
            ValueName base = get_arg(i, 0);
            if (base <= 0) continue;
            if (c == 0) {
                /* offset(base, 0, size) == base; 但 base 是 ADDR 时保留 OFFSET,
                 * 否则 isel LOAD 会把 ADDR 当数组衰减 (而非访问元素0) */
                Instr *bd0 = find_def_instr(f, base);
                if (!bd0 || bd0->op != IROP_ADDR) {
                    replace_all_uses(f, i->dest, base, &changed);
                    i->op = IROP_NOP;
                    ++s->fold;
                    continue;
                }
            }
            long total = c * esz;
            ValueName root = base;
            bool folded = false;
            for (int depth = 0; depth < 8; depth++) {
                Instr *bd = find_def_instr(f, root);
                long c0 = 0;
                if (!bd || bd->op != IROP_OFFSET || !offset_imm_of(bd, &c0)) break;
                long bsz = bd->imm.ival > 0 ? bd->imm.ival : 1;
                total += c0 * bsz;
                root = get_arg(bd, 0);
                folded = true;
                if (root <= 0) break;
            }
            if (folded && root > 0) {
                /* 重写为 offset(root, const total, #1) */
                ValueName *ap = (ValueName*)list_get(i->args, 0);
                if (ap) *ap = root;
                /* index 参数置 0: 避免 pass_offset_imm_inline 下轮用旧 const 索引
                 * 覆盖本 pass 合并出的 imm 标签 (isel 对 imm 标签不读 args[1]) */
                ValueName *ip = (ValueName*)list_get(i->args, 1);
                if (ip) *ip = 0;
                i->imm.ival = 1;
                list_clear(i->labels);
                char *tag = pass_alloc(4); strcpy(tag, "imm");
                list_push(i->labels, tag);
                char *ims = pass_alloc(32); snprintf(ims, 32, "%ld", total);
                list_push(i->labels, ims);
                changed = true;
                ++s->fold;
            }
        }
    }
    /* 折叠后变为无用的 OFFSET (纯地址计算) 清为 NOP */
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b || !b->instrs) continue;
        for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
            Instr *i = iter_next(&jt);
            if (i && i->op == IROP_OFFSET && i->dest > 0 && count_uses(f, i->dest) == 0) {
                i->op = IROP_NOP;
                changed = true;
            }
        }
    }
    return changed;
}

/*---------- 同符号地址差值常量折叠 ----------
 * SUB(offset(ADDR, c1, s1), offset(ADDR, c2, s2)) → CONST (c1*s1 - c2*s2).
 * 典型:  (Keil 常量折叠). 仅对两边都归到同一 ADDR 根的常量
 * 偏移链生效 (动态偏移/不同符号不动). */
static bool ptr_off_chain(Func *f, ValueName v, ValueName *root, long *byteoff) {
    long total = 0;
    ValueName cur = v;
    for (int depth = 0; depth < 8; depth++) {
        Instr *d = find_def_instr(f, cur);
        if (!d || d->op != IROP_OFFSET) break;
        long idx = 0;
        bool have = offset_imm_of(d, &idx);
        if (!have) {
            int64_t idx64 = 0;
            if (get_const_value(f, get_arg(d, 1), &idx64)) {
                idx = (long)idx64;
                have = true;
            }
        }
        if (!have) return false;
        long esz = d->imm.ival > 0 ? d->imm.ival : 1;
        total += idx * esz;
        cur = get_arg(d, 0);
        if (cur <= 0) return false;
    }
    Instr *rd = find_def_instr(f, cur);
    if (!rd || rd->op != IROP_ADDR) return false;
    *root = cur;
    *byteoff = total;
    return true;
}

static bool pass_ptr_diff_fold(Func *f, Stats *s) {
    if (!f || !f->blocks) return false;
    bool changed = false;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b || !b->instrs) continue;
        for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
            Instr *i = iter_next(&jt);
            if (!i || i->op != IROP_SUB) continue;
            ValueName ra = 0, rb = 0;
            long oa = 0, ob = 0;
            if (!ptr_off_chain(f, get_arg(i, 0), &ra, &oa)) continue;
            if (!ptr_off_chain(f, get_arg(i, 1), &rb, &ob)) continue;
            if (ra != rb) continue;
            long diff = oa - ob;
            i->op = IROP_CONST;
            i->imm.ival = diff;
            if (i->args) list_clear(i->args);
            if (i->labels) list_clear(i->labels);
            ++s->fold;
            changed = true;
        }
    }
    return changed;
}

/*---------- 分支目标相同 => jmp ----------*/
static bool pass_br_same_target(Func *f, Stats *s) {
    bool changed = false;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b || !b->instrs || b->instrs->len == 0) continue;
        Instr *term = (Instr *)list_get(b->instrs, b->instrs->len - 1);
        if (!term || term->op != IROP_BR || !term->labels || term->labels->len < 2) continue;
        char *l0 = (char *)list_get(term->labels, 0);
        char *l1 = (char *)list_get(term->labels, 1);
        if (!l0 || !l1 || strcmp(l0, l1) != 0) continue;

        char *lab = pass_alloc(strlen(l0) + 1);
        strcpy(lab, l0);
        term->op = IROP_JMP;
        if (term->args) list_clear(term->args);
        list_clear(term->labels);
        list_push(term->labels, lab);
        s->rm++; changed = true;
    }
    return changed;
}

/*---------- 常量分支消除 ----------*/
/* 递归清空死分支子树: 被判定不可达的死块, 其终止指令指向的后继若再无其他前驱
 * (preds_remove 后为空) 同样不可达 → 清空并递归。
 * 只清空 instrs/phis (标签引用随之被 phi_prune 剪除), 不删除块对象。
 * 多块内联的死 ret 路径块正是靠此被清空 → 尾块 phi 臂可剪 → 常量折叠收敛。 */
static void clear_dead_subtree(Func *f, Block *dead) {
    if (!f || !dead) return;
    Instr *term = block_last_effective_instr(dead);
    if (!term || !term->labels) return;
    int tids[16];
    int n = 0;
    for (int k = 0; k < term->labels->len && n < 16; ++k) {
        int tid = -1;
        sscanf((char *)list_get(term->labels, k), "block%d", &tid);
        if (tid >= 0) tids[n++] = tid;
    }
    for (int i = 0; i < n; ++i) {
        Block *t = find_block_by_id(f, tids[i]);
        if (!t || t == f->entry) continue;
        if (t->preds) t->preds = preds_remove(t->preds, dead);
        phi_drop_arm(t, dead->id);
        if (t->preds && t->preds->len == 0) {
            clear_dead_subtree(f, t); /* 先递归: t 的指令尚未清空 */
            list_clear_shallow(t->instrs);
            t->instrs = make_list();
            list_clear_shallow(t->phis);
            t->phis = make_list();
        }
    }
}

/* 规范循环归纳变量比较: i=init; ... i=i+1 ... while(i<C / i<=C)
 * 当步长为 1 且 init<=目标值时，可改写为 i != 目标值，代码生成更紧凑。 */
static bool pass_induction_cmp(Func *f, Stats *s) {
    if (!f || !f->blocks) return false;
    bool changed = false;
    for (Iter bit = list_iter(f->blocks); !iter_end(bit);) {
        Block *b = iter_next(&bit);
        if (!b || !b->instrs || !b->phis) continue;
        for (Iter it = list_iter(b->instrs); !iter_end(it);) {
            Instr *ins = iter_next(&it);
            if (!ins || (ins->op != IROP_LT && ins->op != IROP_LE)) continue;
            if (!ins->args || ins->args->len < 1) continue;
            if (!ins->labels || ins->labels->len < 1) continue;
            const char *tag = (const char *)list_get(ins->labels, 0);
            if (!tag || strcmp(tag, "imm") != 0) continue;
            ValueName lhs = *(ValueName *)list_get(ins->args, 0);
            if (lhs <= 0) continue;

            Instr *phi = NULL;
            for (Iter pit = list_iter(b->phis); !iter_end(pit);) {
                Instr *p = iter_next(&pit);
                if (p && p->op == IROP_PHI && p->dest == lhs) { phi = p; break; }
            }
            int64_t lhs_off = 0;
            if (!phi) {
                /* 循环旋转后条件可能比较 (phi + k)，如 lt(add(phi,1), C) */
                Instr *ldef = find_def_instr(f, lhs);
                if (!ldef || ldef->op != IROP_ADD || !ldef->args) continue;
                ValueName a0 = ldef->args->len > 0 ? *(ValueName *)list_get(ldef->args, 0) : 0;
                ValueName a1 = ldef->args->len > 1 ? *(ValueName *)list_get(ldef->args, 1) : 0;
                ValueName base = 0;
                int64_t k = 0;
                bool have_k = false;
                if (ldef->labels && ldef->labels->len > 0) {
                    const char *dt = (const char *)list_get(ldef->labels, 0);
                    if (dt && strcmp(dt, "imm") == 0) { k = ldef->imm.ival; have_k = true; base = a0; }
                }
                if (!have_k) {
                    Instr *d1 = a1 > 0 ? find_def_instr(f, a1) : NULL;
                    if (d1 && d1->op == IROP_CONST) { k = d1->imm.ival; have_k = true; base = a0; }
                    else {
                        Instr *d0 = a0 > 0 ? find_def_instr(f, a0) : NULL;
                        if (d0 && d0->op == IROP_CONST) { k = d0->imm.ival; have_k = true; base = a1; }
                    }
                }
                if (!have_k || base <= 0 || k < 0) continue;
                for (Iter pit = list_iter(b->phis); !iter_end(pit);) {
                    Instr *p = iter_next(&pit);
                    if (p && p->op == IROP_PHI && p->dest == base) { phi = p; lhs_off = k; break; }
                }
            }
            if (!phi || !phi->args || !phi->labels || phi->args->len < 2) continue;
            if (!phi->type || (phi->type->size != 2 && phi->type->size != 1)) continue;
            int phi_size = phi->type->size;

            ValueName init_val = 0, step_val = 0;
            for (int k = 0; k < phi->args->len; k++) {
                ValueName v = *(ValueName *)list_get(phi->args, k);
                Instr *d = find_def_instr(f, v);
                if (!d) continue;
                if (d->op == IROP_CONST) {
                    init_val = v;
                } else if (d->op == IROP_ADD) {
                    ValueName a0 = (d->args && d->args->len > 0) ?
                        *(ValueName *)list_get(d->args, 0) : 0;
                    ValueName a1 = (d->args && d->args->len > 1) ?
                        *(ValueName *)list_get(d->args, 1) : 0;
                    bool add_ok = false;
                    ValueName pdst = phi->dest;
                    if (a0 == pdst || a1 == pdst) {
                        if (d->labels && d->labels->len > 0) {
                            const char *dt = (const char *)list_get(d->labels, 0);
                            if (dt && strcmp(dt, "imm") == 0 && d->imm.ival == 1)
                                add_ok = true;
                        }
                        ValueName other = (a0 == pdst) ? a1 : a0;
                        if (other > 0) {
                            Instr *od = find_def_instr(f, other);
                            if (od && od->op == IROP_CONST && od->imm.ival == 1)
                                add_ok = true;
                        }
                    }
                    if (add_ok) step_val = v;
                }
            }
            if (!init_val || !step_val) continue;
            Instr *idef = find_def_instr(f, init_val);
            if (!idef || idef->op != IROP_CONST) continue;
            int64_t initv = idef->imm.ival + lhs_off;
            if (initv < 0) continue;

            int64_t C = ins->imm.ival;
            bool uns = is_unsigned_type(phi->type);
            int64_t maxc = uns ? (phi_size == 1 ? 255 : 65535)
                               : (phi_size == 1 ? 127 : 32767);
            int64_t target;
            if (ins->op == IROP_LT) {
                if (C < 1 || C > maxc) continue;
                target = C;
            } else {
                if (C < 0 || C >= maxc) continue;
                target = C + 1;
            }
            if (initv > target) continue;

            ins->op = IROP_NE;
            ins->imm.ival = target;
            changed = true;
            if (s) s->fold++;
        }
    }
    return changed;
}

static bool pass_const_branch(Func *f, Stats *s) {
    bool changed = false;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        Instr *term = block_last_effective_instr(b);
        if (!term || term->op != IROP_BR) continue;
        ValueName cond = get_arg(term, 0);
        int64_t val;
        if (!get_const_value(f, cond, &val)) {
            if (cc_getenv("DBG_BR")) {
                Instr *cd = find_def_instr(f, cond);
            }
            continue;
        }

        const char *live_label = val ? list_get(term->labels, 0) : list_get(term->labels, 1);
        const char *dead_label = val ? list_get(term->labels, 1) : list_get(term->labels, 0);
        char *live_label_copy = live_label ? pass_alloc(strlen(live_label) + 1) : NULL;
        if (live_label_copy) strcpy(live_label_copy, live_label);

        term->op = IROP_JMP;
        list_clear(term->args);
        list_clear(term->labels);
        if (live_label_copy) list_push(term->labels, live_label_copy);
        s->fold++; changed = true;

        /* 直接内联只有一个 jmp/ret 的死分支块 */
        if (dead_label) {
            int dead_id = -1;
            sscanf(dead_label, "block%d", &dead_id);
            Block *dead_blk = find_block_by_id(f, dead_id);
            if (dead_blk && dead_blk != b) {
                /* 从死块的前驱列表中移除当前块 */
                if (dead_blk->preds) {
                    dead_blk->preds = preds_remove(dead_blk->preds, b);
                    phi_drop_arm(dead_blk, b->id);
                    /* 如果死块没有其他前驱了，清空它 (连同其死分支子树) */
                    if (dead_blk->preds->len == 0) {
                        clear_dead_subtree(f, dead_blk);
                        list_clear_shallow(dead_blk->instrs);
                        dead_blk->instrs = make_list();
                        list_clear_shallow(dead_blk->phis);
                        dead_blk->phis = make_list();
                    }
                }
            }
        }
    }
    return changed;
}

/*---------- jmp 跳转链折叠 ----------*/
static bool pass_jump_threading(Func *f, Stats *s) {
    bool changed = false;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b || !b->instrs || b->instrs->len == 0) continue;
        Instr *term = (Instr *)list_get(b->instrs, b->instrs->len - 1);
        if (!term || term->op != IROP_JMP || !term->labels || term->labels->len < 1) continue;

        int tid = -1;
        sscanf((char *)list_get(term->labels, 0), "block%d", &tid);
        if (tid < 0) continue;
        Block *t = find_block_by_id(f, tid);
        if (!t || t == b || (t->phis && t->phis->len > 0) || !t->instrs || t->instrs->len != 1) continue;

        Instr *tterm = (Instr *)list_get(t->instrs, t->instrs->len - 1);
        if (!tterm || tterm->op != IROP_JMP || !tterm->labels || tterm->labels->len < 1) continue;

        int sid = -1;
        sscanf((char *)list_get(tterm->labels, 0), "block%d", &sid);
        if (sid < 0 || sid == (int)b->id) continue;

        const char *raw = (const char *)list_get(tterm->labels, 0);
        if (!raw) continue;
        char *new_label = pass_alloc(strlen(raw) + 1);
        strcpy(new_label, raw);

        list_clear(term->labels);
        list_push(term->labels, new_label);

        if (t->preds) t->preds = preds_remove(t->preds, b);
        Block *sblk = find_block_by_id(f, sid);
        if (sblk) {
            list_unique_push(sblk->preds, b, block_ptr_eq);
            if (t->preds && t->preds->len > 0) {
                /* t 仍有其他前驱: 为 b 新建同值 arm, 保留 t 的 arm */
                phi_clone_arm_label(sblk, (int)t->id, (int)b->id);
            } else {
                replace_phi_pred_label(sblk, t->id, b->id);
            }
        }
        changed = true; s->fold++;
    }
    return changed;
}

/*---------- 不可达块清理 ----------*/
static int count_ret_blocks(Func *f) {
    int n = 0;
    if (!f || !f->blocks) return 0;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b || !b->instrs) continue;
        for (Iter jt = list_iter(b->instrs); !iter_end(jt);) {
            Instr *i = iter_next(&jt);
            if (i && i->op == IROP_RET) { n++; break; }
        }
    }
    return n;
}

static bool pass_unreachable_block_elim(Func *f, Stats *s) {
    if (!f || !f->blocks || !f->entry) return false;
    rebuild_preds(f);
    bool changed = false;

    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b || b == f->entry) continue;

        /* 不可达的 ret-only 块也一并清理 (原实现跳过它, 常量折叠后残留的
         * 死 `ret const N` 块会继续生成 `MOV WR6,#N; RET` 字节).
         * 仅当函数还有其他 ret 块时才删 (保底: 最后一个 ret 不删). */
        if (block_only_ret(b, NULL) && count_ret_blocks(f) <= 1)
            continue;

        if (b->preds && b->preds->len > 0) 
            continue;

        if (block_has_other_preds(f, b, NULL)) 
            continue;

        if (block_referenced_by_any_label(f, b)) 
            continue;

        if ((b->phis && b->phis->len > 0) || (b->instrs && b->instrs->len > 0)) {
            list_clear_shallow(b->phis);
            b->phis = make_list();
            list_clear_shallow(b->instrs);
            b->instrs = make_list();
            if (b->preds) list_clear_shallow(b->preds);
            b->preds = make_list();
            if (s) s->rm++;
            changed = true;
        }
    }

    if (changed) rebuild_preds(f);
    return changed;
}

/*---------- 入口块空跳转消除 ----------*/
static bool pass_entry_jmp_elim(Func *f, Stats *s) {
    if (!f || !f->entry || !f->blocks) return false;
    rebuild_preds(f);
    Block *b = f->entry;
    if (!b || (b->phis && b->phis->len > 0)) return false;
    Instr *term = NULL;
    if (!block_only_jmp_in_func(f, b, &term)) return false;

    int tid = -1;
    sscanf((char *)list_get(term->labels, 0), "block%d", &tid);
    if (tid < 0) return false;
    Block *t = find_block_by_id(f, tid);
    if (!t || t == b || (t->phis && t->phis->len > 0) || !t->instrs || t->instrs->len == 0) return false;
    Instr *tterm = (Instr *)list_get(t->instrs, t->instrs->len - 1);
    if (!tterm || (tterm->op != IROP_JMP && tterm->op != IROP_BR && tterm->op != IROP_RET)) return false;

    f->entry = t;
    if (t->preds) t->preds = preds_remove(t->preds, b);
    list_clear_shallow(b->instrs);
    b->instrs = make_list();
    b->preds = make_list();
    s->rm++;
    return true;
}

/*---------- 入口块跳转内联 ----------*/
static bool pass_entry_jmp_inline(Func *f, Stats *s) {
    if (!f || !f->entry || !f->blocks) return false;
    rebuild_preds(f);
    Block *b = f->entry;
    if (!b || (b->phis && b->phis->len > 0)) return false;
    Instr *term = NULL;
    if (!block_only_jmp_in_func(f, b, &term)) return false;

    int tid = -1;
    sscanf((char *)list_get(term->labels, 0), "block%d", &tid);
    if (tid < 0) return false;
    Block *t = find_block_by_id(f, tid);
    if (!t || t == b || (t->phis && t->phis->len > 0) || !t->instrs || t->instrs->len == 0) return false;
    Instr *tterm = (Instr *)list_get(t->instrs, t->instrs->len - 1);
    if (!tterm || (tterm->op != IROP_JMP && tterm->op != IROP_BR && tterm->op != IROP_RET)) return false;
    if (block_has_other_preds(f, t, b)) return false;

    list_clear_shallow(b->instrs);
    b->instrs = make_list();
    if (t->instrs) for (Iter it = list_iter(t->instrs); !iter_end(it);) list_push(b->instrs, iter_next(&it));
    b->preds = make_list();
    list_clear_shallow(t->instrs);
    t->instrs = make_list();
    t->preds = make_list();
    /* t 的后继块 phi 的 arm 标签引用 t 为前驱; t 现在并入入口块 b,
     * 必须把 phi arm 标签 t->id 改成 b->id (否则 pass_phi 把该 arm 当死边剪掉,
     * 循环 phi 变单 arm 并被替换成回边值 → SSA 错乱) */
    replace_label_all(f, (int)t->id, (int)b->id);
    s->rm++;
    return true;
}

/*---------- 入口块 jmp->ret 折叠 ----------*/
static bool pass_entry_jmp_ret_fold(Func *f, Stats *s) {
    if (!f || !f->entry || !f->blocks) return false;
    Block *b = f->entry;
    if (!b || (b->phis && b->phis->len > 0)) return false;
    Instr *term = NULL;
    if (!block_only_jmp_in_func(f, b, &term)) return false;

    int tid = -1;
    sscanf((char *)list_get(term->labels, 0), "block%d", &tid);
    if (tid < 0) return false;
    Block *t = find_block_by_id(f, tid);
    if (!t || t == b || (t->phis && t->phis->len > 0)) return false;
    if (block_has_other_preds(f, t, b)) return false;

    Instr *ret = NULL;
    if (!block_only_ret(t, &ret)) return false;

    list_clear_shallow(b->instrs);
    b->instrs = make_list();
    list_push(b->instrs, ret);
    list_clear_shallow(t->instrs);
    t->instrs = make_list();
    t->preds = make_list();
    s->rm++;
    return true;
}

/*---------- 仅含 jmp 的空块消除 ----------*/
static bool pass_jmp_only_elim(Func *f, Stats *s) {
    bool changed = false;
    if (!f || !f->blocks) return false;
    rebuild_preds(f);

    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b || b == f->entry) continue;
        if (b->phis && b->phis->len > 0) continue;
        Instr *term = NULL;
        if (!block_only_jmp_in_func(f, b, &term)) continue;

        int sid = -1;
        sscanf((char *)list_get(term->labels, 0), "block%d", &sid);
        if (sid < 0) continue;
        Block *succ = find_block_by_id(f, sid);
        if (!succ || succ == b) continue;
        if (succ->phis && succ->phis->len > 0 && b->preds && b->preds->len > 1) continue;

        if (b->preds) {
            for (Iter pit = list_iter(b->preds); !iter_end(pit);) {
                Block *pred = iter_next(&pit);
                if (!pred || pred == b) continue;
                replace_term_target(pred, b->id, succ->id);
                if (succ->preds) succ->preds = preds_remove(succ->preds, b);
                list_unique_push(succ->preds, pred, block_ptr_eq);
                replace_phi_pred_label(succ, b->id, pred->id);
            }
        }
        phi_drop_arm(succ, b->id);
        replace_label_in_terms(f, b->id, succ->id);
        b->preds = make_list();
        b->phis = make_list();
        b->instrs = make_list();
        s->rm++; changed = true;
    }
    return changed;
}

/*---------- 循环不变量累加外提 ----------*/
static Block *find_instr_block(Func *f, Instr *inst) {
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b || !b->instrs) continue;
        for (Iter jt = list_iter(b->instrs); !iter_end(jt);)
            if (iter_next(&jt) == inst) return b;
    }
    return NULL;
}

static Instr *block_last_effective_instr(Block *b) {
    if (!b || !b->instrs) return NULL;
    Instr *last = NULL;
    for (Iter it = list_iter(b->instrs); !iter_end(it);) {
        Instr *i = iter_next(&it);
        if (!i) continue;
        if (i->op == IROP_NOP || i->op == IROP_PHI) continue;
        last = i;
    }
    return last;
}

static bool is_cmp_op(IrOp op) {
    return op == IROP_LT || op == IROP_LE || op == IROP_GT || op == IROP_GE ||
           op == IROP_EQ || op == IROP_NE;
}

static bool pass_loop_invariant_accum(Func *f, Stats *s) {
    bool changed = false;
    if (!f || !f->blocks || f->blocks->len < 4) return false;
    rebuild_preds(f);

    Block *b0 = f->entry ? f->entry : (Block *)list_get(f->blocks, 0);
    if (!b0 || !b0->instrs || b0->instrs->len == 0) return false;

    Instr *b0term = block_last_effective_instr(b0);
    if (!b0term || b0term->op != IROP_JMP || !b0term->labels || b0term->labels->len < 1) return false;

    int hid = -1;
    sscanf((char *)list_get(b0term->labels, 0), "block%d", &hid);
    if (hid < 0) return false;
    Block *b1 = find_block_by_id(f, hid);
    if (!b1 || !b1->instrs || b1->instrs->len == 0 || !b1->phis) return false;

    Instr *b1term = block_last_effective_instr(b1);
    if (!b1term || b1term->op != IROP_BR || !b1term->labels || b1term->labels->len < 2) return false;

    int bid_body = -1, bid_exit = -1;
    sscanf((char *)list_get(b1term->labels, 0), "block%d", &bid_body);
    sscanf((char *)list_get(b1term->labels, 1), "block%d", &bid_exit);
    if (bid_body < 0 || bid_exit < 0) return false;

    Block *b2 = find_block_by_id(f, bid_body);
    Block *b4 = find_block_by_id(f, bid_exit);
    if (!b2 || !b4 || !b2->instrs || b2->instrs->len == 0 || !b4->instrs || b4->instrs->len == 0) return false;

    Instr *b2term = block_last_effective_instr(b2);
    if (!b2term || b2term->op != IROP_JMP || !b2term->labels || b2term->labels->len < 1) return false;
    int back_id = -1;
    sscanf((char *)list_get(b2term->labels, 0), "block%d", &back_id);
    if (back_id != (int)b1->id) return false;

    if (!b1->phis || b1->phis->len < 2) return false;
    Instr *phi_i = NULL;
    ValueName n_val = 0;
    ValueName cond = get_arg(b1term, 0);
    Instr *cond_def = find_def_instr(f, cond);
    if (!cond_def || !is_cmp_op(cond_def->op)) return false;

    ValueName c0 = get_arg(cond_def, 0), c1 = get_arg(cond_def, 1);
    for (Iter it = list_iter(b1->phis); !iter_end(it);) {
        Instr *p = iter_next(&it);
        if (!p || p->op != IROP_PHI) continue;
        if (p->dest == c0 || p->dest == c1) {
            phi_i = p;
            n_val = (p->dest == c0) ? c1 : c0;
            break;
        }
    }
    if (!phi_i || n_val == 0) return false;

    Instr *phi_sum = NULL, *add1 = NULL, *add2 = NULL;
    ValueName inv_val = 0;
    for (Iter it = list_iter(b2->instrs); !iter_end(it);) {
        Instr *i = iter_next(&it);
        if (!i || i->op != IROP_ADD || !i->args || i->args->len < 2) continue;
        ValueName a0 = get_arg(i, 0), a1 = get_arg(i, 1);
        for (Iter pit = list_iter(b1->phis); !iter_end(pit);) {
            Instr *p = iter_next(&pit);
            if (!p || p->op != IROP_PHI || p == phi_i) continue;
            if (a0 == p->dest || a1 == p->dest) {
                ValueName cand_inv = (a0 == p->dest) ? a1 : a0;
                Instr *inv_def = find_def_instr(f, cand_inv);
                Block *inv_blk = find_instr_block(f, inv_def);
                if (inv_def && inv_blk == b0) {
                    phi_sum = p; add1 = i; inv_val = cand_inv;
                    break;
                }
            }
        }
        if (add1) break;
    }
    if (!phi_sum || !add1 || inv_val == 0) return false;

    for (Iter it = list_iter(b2->instrs); !iter_end(it);) {
        Instr *i = iter_next(&it);
        if (!i || i->op != IROP_ADD || !i->args || i->args->len < 2) continue;
        ValueName a0 = get_arg(i, 0), a1 = get_arg(i, 1);
        if ((a0 == add1->dest && a1 == phi_i->dest) || (a1 == add1->dest && a0 == phi_i->dest)) {
            add2 = i; break;
        }
    }
    if (!add2) return false;

    bool phi_has_add2 = false;
    if (phi_sum->labels && phi_sum->args) {
        for (int k = 0; k < phi_sum->labels->len && k < phi_sum->args->len; ++k) {
            char *lbl = (char *)list_get(phi_sum->labels, k);
            ValueName v = *(ValueName *)list_get(phi_sum->args, k);
            if (lbl && v == add2->dest) {
                int pid = -1;
                sscanf(lbl, "block%d", &pid);
                if (pid == (int)b2->id) { phi_has_add2 = true; break; }
            }
        }
    }
    if (!phi_has_add2) return false;

    Instr *term0 = NULL;
    list_remove_last(b0->instrs, (void **)&term0);
    if (!term0 || term0->op != IROP_JMP) {
        if (term0) list_push(b0->instrs, term0);
        return false;
    }

    ValueName next_val = max_value_in_func(f) + 1;
    Instr *mul_n_inv = pass_alloc(sizeof(Instr));
    memset(mul_n_inv, 0, sizeof(*mul_n_inv));
    mul_n_inv->op = IROP_MUL;
    mul_n_inv->dest = next_val++;
    mul_n_inv->type = phi_sum->type;
    mul_n_inv->args = make_list();
    ValueName *pn = pass_alloc(sizeof(ValueName)); *pn = n_val; list_push(mul_n_inv->args, pn);
    ValueName *pi = pass_alloc(sizeof(ValueName)); *pi = inv_val; list_push(mul_n_inv->args, pi);
    list_push(b0->instrs, mul_n_inv);
    list_push(b0->instrs, term0);
    ValueName mul_val = mul_n_inv->dest;

    list_clear(add2->args);
    ValueName *ps0 = pass_alloc(sizeof(ValueName)); *ps0 = phi_sum->dest; list_push(add2->args, ps0);
    ValueName *ps1 = pass_alloc(sizeof(ValueName)); *ps1 = phi_i->dest; list_push(add2->args, ps1);
    add1->op = IROP_NOP;
    if (add1->args) list_clear(add1->args);

    Instr *ret = NULL;
    list_remove_last(b4->instrs, (void **)&ret);
    if (!ret || ret->op != IROP_RET) {
        if (ret) list_push(b4->instrs, ret);
        return false;
    }
    Instr *add_exit = pass_alloc(sizeof(Instr));
    memset(add_exit, 0, sizeof(*add_exit));
    add_exit->op = IROP_ADD;
    add_exit->dest = next_val++;
    add_exit->type = phi_sum->type;
    add_exit->args = make_list();
    ValueName *pe0 = pass_alloc(sizeof(ValueName)); *pe0 = phi_sum->dest; list_push(add_exit->args, pe0);
    ValueName *pe1 = pass_alloc(sizeof(ValueName)); *pe1 = mul_val; list_push(add_exit->args, pe1);
    list_push(b4->instrs, add_exit);

    if (ret->args) list_clear(ret->args);
    else ret->args = make_list();
    ValueName *pret = pass_alloc(sizeof(ValueName)); *pret = add_exit->dest; list_push(ret->args, pret);
    list_push(b4->instrs, ret);

    changed = true;
    if (s) s->fold++;
    return changed;
}

/*---------- 单块函数规范化 ----------*/
/*---------- 循环旋转 + 常量初值入口折叠 ----------
 * 形态 (标准 while/for 循环, 单块循环体):
 *   P: ... ; (edge to H)
 *   H: phis [init,P],[next,B]; cond = cmp(...); br cond, B, E
 *   B: body; (定义 next) ; jmp H
 * 变换 (当用 P 侧初值可编译期求出 cond 为真 → 入口检查消除):
 *   P -> B (新 header, 接管 H 的 phis 与 loop body)
 *   B: phis [init,P],[next,B]; body; cond'=cmp(用 next 值); br cond', B, E
 * 省掉回边 SJMP + 头部入口条件检查, 且循环变量/累加器在同一块内连续。
 * 只处理单块循环体、H 仅含纯条件计算链、初值条件常量可判定为真的情况。 */
typedef struct LoopEvalCtx {
    Func *f;
    ValueName pdest[64];
    ValueName pinit[64];
    int np;
    int depth;
} LoopEvalCtx;

static bool loop_eval_instr(LoopEvalCtx *c, Instr *i, int64_t *out);

static bool loop_eval_val(LoopEvalCtx *c, ValueName v, int64_t *out) {
    if (!c || v <= 0 || !out || c->depth > 16) return false;
    for (int k = 0; k < c->np; k++) {
        if (c->pdest[k] == v) {
            c->depth++;
            bool ok = loop_eval_val(c, c->pinit[k], out);
            c->depth--;
            return ok;
        }
    }
    Instr *def = find_def_instr(c->f, v);
    if (!def) return false;
    c->depth++;
    bool ok = loop_eval_instr(c, def, out);
    c->depth--;
    return ok;
}

static bool loop_eval_instr(LoopEvalCtx *c, Instr *i, int64_t *out) {
    if (!c || !i || !out) return false;
    switch (i->op) {
    case IROP_CONST:
        *out = i->imm.ival; return true;
    case IROP_TRUNC:
    case IROP_ZEXT:
    case IROP_SEXT: {
        int64_t a = 0;
        if (!loop_eval_val(c, get_arg(i, 0), &a)) return false;
        int sz = (i->type && i->type->size > 0) ? i->type->size : 2;
        if (i->op == IROP_TRUNC) {
            if (sz <= 1) *out = a & 0xFF;
            else if (sz == 2) *out = a & 0xFFFF;
            else *out = (int64_t)(uint32_t)a;
        } else if (i->op == IROP_ZEXT) {
            *out = a & 0xFFFF;
        } else {
            if (a < 0 || a > 0x7FFF) return false;
            *out = a;
        }
        return true;
    }
    case IROP_LNOT: {
        int64_t a = 0;
        if (!loop_eval_val(c, get_arg(i, 0), &a)) return false;
        *out = (a == 0) ? 1 : 0;
        return true;
    }
    case IROP_EQ: case IROP_NE: case IROP_LT: case IROP_GT: case IROP_LE: case IROP_GE: {
        int64_t a = 0, b = 0;
        if (!loop_eval_val(c, get_arg(i, 0), &a)) return false;
        if (i->labels && list_len(i->labels) > 0
            && strcmp((const char*)list_get(i->labels, 0), "imm") == 0) {
            b = i->imm.ival;
        } else {
            if (!loop_eval_val(c, get_arg(i, 1), &b)) return false;
        }
        /* 有符号/无符号比较仅在操作数均为非负 31 位内时一致 → 保守限制 */
        if (i->op != IROP_EQ && i->op != IROP_NE) {
            if (a < 0 || b < 0 || a > 0x7FFFFFFF || b > 0x7FFFFFFF) return false;
        }
        switch (i->op) {
        case IROP_EQ: *out = (a == b); break;
        case IROP_NE: *out = (a != b); break;
        case IROP_LT: *out = (a < b); break;
        case IROP_GT: *out = (a > b); break;
        case IROP_LE: *out = (a <= b); break;
        case IROP_GE: *out = (a >= b); break;
        default: break;
        }
        return true;
    }
    default:
        return false;
    }
}

static bool loop_phi_arm(Instr *phi, int block_id, ValueName *out) {
    if (!phi || phi->op != IROP_PHI || !phi->args || !phi->labels) return false;
    char want[32]; snprintf(want, sizeof(want), "block%d", block_id);
    for (int k = 0; k < (int)list_len(phi->labels) && k < (int)list_len(phi->args); k++) {
        const char *l = (const char*)list_get(phi->labels, k);
        if (l && strcmp(l, want) == 0) {
            if (out) *out = *(ValueName*)list_get(phi->args, k);
            return true;
        }
    }
    return false;
}

static bool loop_block_in_list(Block **arr, int n, Block *b) {
    for (int i = 0; i < n; i++) if (arr[i] == b) return true;
    return false;
}

static int loop_val_width(Func *f, ValueName v) {
    if (v <= 0) return 0;
    Instr *d = find_def_instr(f, v);
    if (!d) return 0;
    if (!d->type) return 2;
    int sz = d->type->size;
    return sz <= 1 ? 1 : (sz >= 4 ? 4 : 2);
}

static bool pass_loop_rotate(Func *f, Stats *s) {
    if (!f || !f->blocks || f->blocks->len < 3) return false;
    rebuild_preds(f);
    bool changed = false;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *H = iter_next(&it);
        if (!H || !H->phis || H->phis->len == 0) continue;
        if (!H->instrs || H->instrs->len == 0) continue;
        Instr *br = block_last_effective_instr(H);
        if (!br || br->op != IROP_BR || !br->labels || br->labels->len < 2
            || !br->args || br->args->len < 1) continue;
        int tid = -1, eid = -1;
        const char *TL = (const char*)list_get(br->labels, 0);
        const char *EL = (const char*)list_get(br->labels, 1);
        if (!TL || !EL || sscanf(TL, "block%d", &tid) != 1 || sscanf(EL, "block%d", &eid) != 1) continue;
        Block *T = find_block_by_id(f, tid);
        Block *E = find_block_by_id(f, eid);
        if (!T || !E || T == H || T == E) continue;
        /* 出口 E 只由 H 到达 (旋转后 E 直接由 latch 到达; 循环外对 phi 的使用
         * 需替换为 latch 侧 next 值) */
        if (!E->preds || E->preds->len != 1) continue;
        if ((Block*)list_get(E->preds, 0) != H) continue;
        /* H 恰好两前驱: P (循环外) 与 L (唯一 latch: jmp H 的块) */
        if (!H->preds || H->preds->len != 2) continue;
        /* 收集循环体块 (从 T 可达, 不经 H/E): 单入口、无早退 (body 边只到 body 或 H),
         * 仅 latch 以 jmp H 构成唯一回边 */
        Block *body[256]; int nbdy = 0;
        {
            Block *stack[256]; int sp = 0;
            stack[sp++] = T;
            bool ok = true;
            while (sp > 0 && ok) {
                Block *b = stack[--sp];
                if (!b || b == H || b == E) { ok = false; break; }
                if (loop_block_in_list(body, nbdy, b)) continue;
                if (nbdy >= 256) { ok = false; break; }
                body[nbdy++] = b;
                Instr *tm = block_last_effective_instr(b);
                if (!tm || (tm->op != IROP_JMP && tm->op != IROP_BR)
                    || !tm->labels || list_len(tm->labels) == 0) { ok = false; break; }
                for (int li = 0; li < (int)list_len(tm->labels); li++) {
                    const char *l = (const char*)list_get(tm->labels, li);
                    int sid = -1;
                    if (!l || sscanf(l, "block%d", &sid) != 1) { ok = false; break; }
                    Block *sb = find_block_by_id(f, sid);
                    if (!sb) { ok = false; break; }
                    if (sb == E) { ok = false; break; }       /* 早退/跳出: 不做 */
                    if (sb == H) {
                        if (tm->op != IROP_JMP) { ok = false; break; } /* 回边必须 jmp H */
                        continue;
                    }
                    if (!loop_block_in_list(body, nbdy, sb)) {
                        if (sp >= 256) { ok = false; break; }
                        stack[sp++] = sb;
                    }
                }
            }
            if (!ok || nbdy == 0) continue;
        }
        Block *L = NULL, *P = NULL;
        for (int k = 0; k < 2; k++) {
            Block *pb = (Block*)list_get(H->preds, k);
            if (!pb) continue;
            if (loop_block_in_list(body, nbdy, pb)) {
                if (L) { L = NULL; break; }
                L = pb;
            } else {
                if (P) { P = NULL; break; }
                P = pb;
            }
        }
        if (!L || !P || L == H || P == H || P == L) continue;
        if (P == E || L == E) continue;
        {
            Instr *ltm = block_last_effective_instr(L);
            int lid = -1;
            if (!ltm || ltm->op != IROP_JMP || !ltm->labels || ltm->labels->len < 1
                || sscanf((const char*)list_get(ltm->labels, 0), "block%d", &lid) != 1
                || lid != (int)H->id) continue;
            /* 每个 body 块 preds 只能来自 body 或 H (无外部入口复用) */
            bool ok = true;
            for (int bi = 0; bi < nbdy && ok; bi++) {
                Block *b = body[bi];
                if (!b->preds) { ok = false; break; }
                for (Iter pit = list_iter(b->preds); !iter_end(pit);) {
                    Block *pb = iter_next(&pit);
                    if (pb == H) continue;
                    if (!loop_block_in_list(body, nbdy, pb)) { ok = false; break; }
                }
            }
            if (!ok) continue;
        }
        /* T 作为新 header: 不能已有 phis (原 pred 仅 H) */
        if (T->phis && T->phis->len > 0) continue;
        /* 所有 H phi 恰好 2 臂 [P, L] */
        bool phis_ok = true;
        int nph = (int)H->phis->len;
        if (nph > 64) continue;
        for (Iter pit = list_iter(H->phis); !iter_end(pit);) {
            Instr *ph = iter_next(&pit);
            if (!ph || ph->op != IROP_PHI || !ph->args || !ph->labels
                || ph->args->len != 2 || ph->labels->len != 2) { phis_ok = false; break; }
            ValueName initv = 0, nextv = 0;
            if (!loop_phi_arm(ph, (int)P->id, &initv) || !loop_phi_arm(ph, (int)L->id, &nextv)) {
                phis_ok = false; break;
            }
            /* 臂值宽度必须与 phi 一致 (否则旋转后循环外直接用 next 值会丢宽度) */
            int pw = (ph->type && ph->type->size > 0) ? ph->type->size : 2;
            pw = pw <= 1 ? 1 : (pw >= 4 ? 4 : 2);
            int iw = loop_val_width(f, initv), nw = loop_val_width(f, nextv);
            if ((iw && iw != pw) || (nw && nw != pw)) { phis_ok = false; break; }
        }
        if (!phis_ok) continue;
        /* H 的非 phi 非 br 指令作为纯条件计算链 */
        Instr *chain[32];
        int nch = 0;
        bool h_ok = true;
        for (Iter hit = list_iter(H->instrs); !iter_end(hit);) {
            Instr *hi = iter_next(&hit);
            if (!hi || hi->op == IROP_NOP || hi->op == IROP_PHI || hi == br) continue;
            switch (hi->op) {
            case IROP_CONST: case IROP_EQ: case IROP_NE: case IROP_LT:
            case IROP_GT: case IROP_LE: case IROP_GE: case IROP_LNOT:
            case IROP_TRUNC: case IROP_ZEXT: case IROP_SEXT:
                break;
            default: h_ok = false; break;
            }
            if (!h_ok || nch >= 32) { h_ok = false; break; }
            chain[nch++] = hi;
        }
        if (!h_ok || nch == 0) continue;
        ValueName condv = get_arg(br, 0);
        bool cond_in_chain = false;
        for (int k = 0; k < nch; k++) {
            if (chain[k]->dest == condv) cond_in_chain = true;
            ValueName dv = chain[k]->dest;
            if (dv <= 0) continue;
            for (Iter bit = list_iter(f->blocks); !iter_end(bit);) {
                Block *bb = iter_next(&bit);
                if (!bb || bb == H) continue;
                List *lists[2] = { bb->phis, bb->instrs };
                for (int li = 0; li < 2; li++) {
                    if (!lists[li]) continue;
                    for (Iter jt = list_iter(lists[li]); !iter_end(jt);) {
                        Instr *ii = iter_next(&jt);
                        if (!ii || !ii->args) continue;
                        for (int k2 = 0; k2 < ii->args->len; k2++)
                            if (*(ValueName*)list_get(ii->args, k2) == dv) h_ok = false;
                    }
                }
            }
        }
        if (!h_ok || !cond_in_chain) continue;
        /* 求值初值条件 (P 侧 phi 初值); 仅当真值常量时旋转 (入口检查消除) */
        LoopEvalCtx ec;
        memset(&ec, 0, sizeof(ec));
        ec.f = f; ec.np = 0;
        for (Iter pit = list_iter(H->phis); !iter_end(pit);) {
            Instr *ph = iter_next(&pit);
            ValueName initv = 0;
            loop_phi_arm(ph, (int)P->id, &initv);
            ec.pdest[ec.np] = ph->dest;
            ec.pinit[ec.np] = initv;
            ec.np++;
        }
        int64_t condval = 0;
        if (!loop_eval_val(&ec, condv, &condval)) continue;
        if (condval == 0) continue;
        /* ---- 执行旋转 ---- */
        Instr *lterm = block_last_effective_instr(L);
        if (!lterm || lterm->op != IROP_JMP) continue;
        /* 1) phi 迁到 T (同时保留 instrs 中的 phi 指针副本) */
        if (!T->phis) T->phis = make_list();
        List *nt = make_list();
        for (Iter pit = list_iter(H->phis); !iter_end(pit);) {
            Instr *ph = iter_next(&pit);
            list_push(T->phis, ph);
            list_push(nt, ph);
        }
        for (Iter bit = list_iter(T->instrs); !iter_end(bit);) {
            Instr *bi = iter_next(&bit);
            list_push(nt, bi);
        }
        /* 2) 条件链改写 (H phi → L 侧 next), 移到 latch L 末尾; 追加 BR */
        for (int k = 0; k < nch; k++) {
            Instr *ci = chain[k];
            if (ci->args) {
                for (int ai = 0; ai < ci->args->len; ai++) {
                    ValueName *ap = (ValueName*)list_get(ci->args, ai);
                    if (!ap || *ap <= 0) continue;
                    for (Iter pit = list_iter(H->phis); !iter_end(pit);) {
                        Instr *ph = iter_next(&pit);
                        if (ph->dest != *ap) continue;
                        ValueName nextv = 0;
                        loop_phi_arm(ph, (int)L->id, &nextv);
                        *ap = nextv;
                        break;
                    }
                }
            }
        }
        if (L == T) {
            /* 单块循环体: T instrs 去 jmp H, 接条件链 + BR */
            List *nl = make_list();
            for (Iter bit = list_iter(T->instrs); !iter_end(bit);) {
                Instr *bi = iter_next(&bit);
                if (bi == lterm) continue;
                list_push(nl, bi);
            }
            for (int k = 0; k < nch; k++) list_push(nl, chain[k]);
            list_push(nl, br);
            list_clear_shallow(T->instrs);
            T->instrs = nl;
            list_clear_shallow(H->instrs);
            H->instrs = make_list();
        } else {
            /* 多块循环体: T 接管 phi; L 去 jmp H, 接条件链 + BR */
            List *nl = make_list();
            for (Iter bit = list_iter(L->instrs); !iter_end(bit);) {
                Instr *bi = iter_next(&bit);
                if (bi == lterm) continue;
                list_push(nl, bi);
            }
            for (int k = 0; k < nch; k++) list_push(nl, chain[k]);
            list_push(nl, br);
            /* 保留 L phis 指针副本? L 的 phis 若有则保留于 instrs 头部 */
            list_clear_shallow(L->instrs);
            L->instrs = nl;
            /* T 接管 H 的 instrs 链? T instrs 保持原样 (phi已加头部) */
            list_clear_shallow(T->instrs);
            T->instrs = nt;
            for (Iter pit = list_iter(H->phis); !iter_end(pit);) iter_next(&pit);
            list_clear_shallow(H->instrs);
            H->instrs = make_list();
        }
        /* 3) 循环外 (E 及后续) 对 H phi dest 的使用 → L 侧 next 值 */
        for (Iter pit = list_iter(H->phis); !iter_end(pit);) {
            Instr *ph = iter_next(&pit);
            ValueName nextv = 0;
            if (!loop_phi_arm(ph, (int)L->id, &nextv) || nextv <= 0) continue;
            for (Iter bit = list_iter(f->blocks); !iter_end(bit);) {
                Block *bb = iter_next(&bit);
                if (!bb || bb == H || loop_block_in_list(body, nbdy, bb)) continue;
                List *lists[2] = { bb->phis, bb->instrs };
                for (int li = 0; li < 2; li++) {
                    if (!lists[li]) continue;
                    for (Iter jt = list_iter(lists[li]); !iter_end(jt);) {
                        Instr *ii = iter_next(&jt);
                        if (!ii || !ii->args) continue;
                        for (int k2 = 0; k2 < ii->args->len; k2++) {
                            ValueName *ap = (ValueName*)list_get(ii->args, k2);
                            if (ap && *ap == ph->dest) { *ap = nextv; }
                        }
                    }
                }
            }
        }
        /* 4) 清空 H phis; 所有指向 H 的边/phi arm 改指 T */
        list_clear_shallow(H->phis);
        H->phis = make_list();
        replace_label_all(f, (int)H->id, (int)T->id);
        if (s) s->fold++;
        changed = true;
    }
    if (changed) rebuild_preds(f);
    return changed;
}

static bool pass_single_block_normalize(Func *f) {
    if (!f || !f->blocks || f->blocks->len == 0) return false;

    int printable_blocks = 0;
    Block *only = NULL;
    int only_id = -1;

    for (int j = 0; j < f->blocks->len; j++) {
        Block *blk = list_get(f->blocks, j);
        if (!blk) continue;
        bool is_first = (j == 0);
        bool has_preds = blk->preds && blk->preds->len > 0;
        bool has_instrs = (blk->phis && blk->phis->len > 0) || (blk->instrs && blk->instrs->len > 0);
        if (!is_first && !has_preds && !has_instrs) continue;
        printable_blocks++;
        only = blk;
        only_id = blk->id;
    }

    if (printable_blocks != 1 || only == NULL || only_id == 0) return false;

    Block *blk0 = find_block_by_id(f, 0);
    if (!blk0 || blk0 == only) {
        replace_label_all(f, only_id, 0);
        only->id = 0;
        return true;
    }

    int temp_id = max_block_id(f) + 1;
    replace_label_all(f, only_id, temp_id);
    replace_label_all(f, 0, only_id);
    replace_label_all(f, temp_id, 0);

    blk0->id = only_id;
    only->id = 0;
    return true;
}

/*
 * pass_phi_const_true_fold:
 *
 * 合并短路求值产生的 phi+br 模式：
 *
 *   B_cond:  v_cond = <bool expr>; jmp B_merge
 *   B_true:  v_const = const 1;   jmp B_merge
 *   B_merge: v_phi = phi [v_cond/B_cond, v_const/B_true];
 *            br v_phi, B_taken, B_not_taken
 *
 * 转换为：
 *   B_cond:  v_cond = <bool expr>; br v_cond, B_taken, B_not_taken
 *   B_true:  v_const = const 1;   jmp B_taken
 *   B_merge: （清空，变为死块）
 *
 * 条件：
 *   - B_merge 恰好有 1 个 phi，phi 恰好 2 个 arm
 *   - phi 的其中一个 arm 是 const 非零（truthy），另一个是任意值 v_cond
 *   - phi 结果唯一使用是 B_merge 内的一条 br 指令
 *   - B_merge 的 instrs 只有这一条 br（可以有 NOP/CONST，但终止指令是 br）
 *   - B_cond 的终止指令是 jmp B_merge（不是已有的 br）
 *   - B_true 的终止指令是 jmp B_merge
 */
static bool pass_phi_const_true_fold(Func *f, Stats *s) {
    if (!f || !f->blocks) return false;
    bool changed = false;

    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b_merge = iter_next(&it);
        if (!b_merge) continue;

        /* B_merge 恰好有 1 个 phi */
        if (!b_merge->phis || b_merge->phis->len != 1) continue;
        Instr *phi = (Instr *)list_get(b_merge->phis, 0);
        if (!phi || phi->op != IROP_PHI) continue;
        if (!phi->args || !phi->labels || phi->args->len != 2 || phi->labels->len != 2) continue;

        ValueName v0 = *(ValueName *)list_get(phi->args, 0);
        ValueName v1 = *(ValueName *)list_get(phi->args, 1);
        const char *lbl0 = (const char *)list_get(phi->labels, 0);
        const char *lbl1 = (const char *)list_get(phi->labels, 1);
        if (!lbl0 || !lbl1) continue;

        /* phi 结果只用于一条 br */
        ValueName v_phi = phi->dest;
        if (count_uses(f, v_phi) != 1) continue;

        /* B_merge 终止指令是 br v_phi, b_taken, b_not_taken */
        if (!b_merge->instrs || b_merge->instrs->len == 0) continue;
        Instr *term = (Instr *)list_get(b_merge->instrs, b_merge->instrs->len - 1);
        if (!term || term->op != IROP_BR) continue;
        if (!term->args || term->args->len < 1) continue;
        ValueName br_cond = *(ValueName *)list_get(term->args, 0);
        if (br_cond != v_phi) continue;
        if (!term->labels || term->labels->len < 2) continue;

        const char *lbl_taken = (const char *)list_get(term->labels, 0);
        const char *lbl_not   = (const char *)list_get(term->labels, 1);
        if (!lbl_taken || !lbl_not) continue;

        /* 确认 B_merge 除了 br 只有 NOP/CONST/PHI（phi 可能同时存在于 instrs 中） */
        for (int ii = 0; ii < b_merge->instrs->len - 1; ii++) {
            Instr *ci = (Instr *)list_get(b_merge->instrs, ii);
            if (ci && ci->op != IROP_NOP && ci->op != IROP_CONST && ci->op != IROP_PHI) goto next_block;
        }

        {
            /* 找出哪个 arm 是 const 非零，哪个是 cond */
            int const_arm = -1; /* 0 或 1 */
            int cond_arm  = -1;
            int64_t cv0 = 0, cv1 = 0;
            bool is_const0 = get_const_value(f, v0, &cv0);
            bool is_const1 = get_const_value(f, v1, &cv1);

            if (is_const0 && cv0 != 0 && !is_const1) {
                const_arm = 0; cond_arm = 1;
            } else if (is_const1 && cv1 != 0 && !is_const0) {
                const_arm = 1; cond_arm = 0;
            } else {
                continue; /* 不符合模式 */
            }

            const char *lbl_const_arm = (const_arm == 0) ? lbl0 : lbl1;
            const char *lbl_cond_arm  = (cond_arm  == 0) ? lbl0 : lbl1;
            ValueName v_cond = (cond_arm == 0) ? v0 : v1;

            int id_const_blk = -1, id_cond_blk = -1;
            sscanf(lbl_const_arm, "block%d", &id_const_blk);
            sscanf(lbl_cond_arm,  "block%d", &id_cond_blk);
            if (id_const_blk < 0 || id_cond_blk < 0) continue;

            Block *b_const_blk = find_block_by_id(f, id_const_blk);
            Block *b_cond_blk  = find_block_by_id(f, id_cond_blk);
            if (!b_const_blk || !b_cond_blk) continue;

            /* 两个前驱块的终止指令都必须是 jmp B_merge */
            if (!b_const_blk->instrs || b_const_blk->instrs->len == 0) continue;
            if (!b_cond_blk->instrs  || b_cond_blk->instrs->len == 0)  continue;
            Instr *t_const = (Instr *)list_get(b_const_blk->instrs, b_const_blk->instrs->len - 1);
            Instr *t_cond  = (Instr *)list_get(b_cond_blk->instrs,  b_cond_blk->instrs->len - 1);
            if (!t_const || t_const->op != IROP_JMP) continue;
            if (!t_cond  || t_cond->op  != IROP_JMP) continue;
            if (!t_const->labels || t_const->labels->len < 1) continue;
            if (!t_cond->labels  || t_cond->labels->len  < 1) continue;
            {
                int t_const_tid = -1, t_cond_tid = -1;
                sscanf((char *)list_get(t_const->labels, 0), "block%d", &t_const_tid);
                sscanf((char *)list_get(t_cond->labels,  0), "block%d", &t_cond_tid);
                if (t_const_tid != (int)b_merge->id || t_cond_tid != (int)b_merge->id) continue;
            }

            /* 解析 lbl_taken / lbl_not 中的 block id */
            int id_taken = -1, id_not = -1;
            sscanf(lbl_taken, "block%d", &id_taken);
            sscanf(lbl_not,   "block%d", &id_not);
            if (id_taken < 0 || id_not < 0) continue;

            /* 安全检查：b_taken 和 b_not 的 phi（如果有）不引用 b_merge 作为前驱 */
            Block *b_taken = find_block_by_id(f, id_taken);
            Block *b_not   = find_block_by_id(f, id_not);
            if (!b_taken || !b_not) continue;

            /* 如果 b_taken 或 b_not 有 phi 且依赖 b_merge，暂不处理（保守） */
            bool b_taken_has_phi_from_merge = false, b_not_has_phi_from_merge = false;
            char merge_label[32];
            snprintf(merge_label, sizeof(merge_label), "block%d", (int)b_merge->id);
            if (b_taken->phis) {
                for (Iter pi = list_iter(b_taken->phis); !iter_end(pi);) {
                    Instr *pp = iter_next(&pi);
                    if (!pp || !pp->labels) continue;
                    for (int k = 0; k < pp->labels->len; k++) {
                        if (strcmp((char *)list_get(pp->labels, k), merge_label) == 0)
                            b_taken_has_phi_from_merge = true;
                    }
                }
            }
            if (b_not->phis) {
                for (Iter pi = list_iter(b_not->phis); !iter_end(pi);) {
                    Instr *pp = iter_next(&pi);
                    if (!pp || !pp->labels) continue;
                    for (int k = 0; k < pp->labels->len; k++) {
                        if (strcmp((char *)list_get(pp->labels, k), merge_label) == 0)
                            b_not_has_phi_from_merge = true;
                    }
                }
            }
            if (b_taken_has_phi_from_merge || b_not_has_phi_from_merge) continue;

            /* ========== 执行变换 ========== */

            /* 1. b_const_blk: jmp b_merge → jmp b_taken */
            {
                char *new_lbl = pass_alloc(strlen(lbl_taken) + 1);
                strcpy(new_lbl, lbl_taken);
                list_clear(t_const->labels);
                list_push(t_const->labels, new_lbl);
                /* 更新前驱关系 */
                if (b_merge->preds) b_merge->preds = preds_remove(b_merge->preds, b_const_blk);
                if (b_taken->preds) list_unique_push(b_taken->preds, b_const_blk, block_ptr_eq);
            }

            /* 2. b_cond_blk: jmp b_merge → br v_cond, b_taken, b_not */
            {
                t_cond->op = IROP_BR;
                /* 设置条件操作数 */
                if (t_cond->args) list_clear(t_cond->args);
                else t_cond->args = make_list();
                ValueName *pv = pass_alloc(sizeof(ValueName));
                *pv = v_cond;
                list_push(t_cond->args, pv);
                /* 设置标签 */
                if (t_cond->labels) list_clear(t_cond->labels);
                else t_cond->labels = make_list();
                char *l_t = pass_alloc(strlen(lbl_taken) + 1);
                char *l_n = pass_alloc(strlen(lbl_not) + 1);
                strcpy(l_t, lbl_taken);
                strcpy(l_n, lbl_not);
                list_push(t_cond->labels, l_t);
                list_push(t_cond->labels, l_n);
                /* 更新前驱关系 */
                if (b_merge->preds) b_merge->preds = preds_remove(b_merge->preds, b_cond_blk);
                if (b_taken->preds) list_unique_push(b_taken->preds, b_cond_blk, block_ptr_eq);
                if (b_not->preds)   list_unique_push(b_not->preds,   b_cond_blk, block_ptr_eq);
            }

            /* 3. 清空 B_merge（phi + instrs），使其变为死块 */
            {
                list_clear_shallow(b_merge->phis);
                b_merge->phis = make_list();
                list_clear_shallow(b_merge->instrs);
                b_merge->instrs = make_list();
                /* b_merge 失去所有前驱，后继也删除 */
                if (b_taken->preds) b_taken->preds = preds_remove(b_taken->preds, b_merge);
                if (b_not->preds)   b_not->preds   = preds_remove(b_not->preds,   b_merge);
            }

            if (s) s->fold++;
            changed = true;
        }
        next_block:;
    }

    return changed;
}

/*---------- 确保所有跳转目标块存在 ----------*/
static bool ensure_block_targets_exist(Func *f) {
    bool changed = false;
    if (!f || !f->blocks) return false;

    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        List *lists[2] = {b->phis, b->instrs};
        for (int li = 0; li < 2; li++) {
            if (!lists[li]) continue;
            for (Iter jt = list_iter(lists[li]); !iter_end(jt);) {
                Instr *inst = iter_next(&jt);
                if (!inst || !inst->labels) continue;
                for (int k = 0; k < inst->labels->len; ++k) {
                    char *lbl = (char *)list_get(inst->labels, k);
                    int id = -1;
                    if (lbl && sscanf(lbl, "block%d", &id) == 1 && id >= 0 && !find_block_by_id(f, id)) {
                        Block *nb = pass_alloc(sizeof(Block));
                        memset(nb, 0, sizeof(*nb));
                        nb->id = (uint32_t)id;
                        nb->preds = make_list();
                        nb->instrs = make_list();
                        nb->phis = make_list();
                        list_push(f->blocks, nb);
                        changed = true;
                    }
                }
            }
        }
    }

    return changed;
}

/*---------- 统一迭代框架 ----------*/
/* v 的使用是否仅出现在 phi 指令的 args 中 (const 0 值只被 phi 消费 → 可随块清空) */
static bool used_only_by_phi(Func *f, ValueName v) {
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        List *lists[2] = {b->phis, b->instrs};
        for (int li = 0; li < 2; li++) {
            if (!lists[li]) continue;
            for (Iter jt = list_iter(lists[li]); !iter_end(jt);) {
                Instr *i = iter_next(&jt);
                if (!i || i->op == IROP_PHI || !i->args) continue;
                for (int k = 0; k < i->args->len; ++k)
                    if (*(ValueName *)list_get(i->args, k) == v) return false;
            }
        }
    }
    return true;
}

/* 块内除 NOP 外的最后一条指令 */
static Instr *last_non_nop_instr(Block *b) {
    if (!b || !b->instrs) return NULL;
    for (int i = b->instrs->len - 1; i >= 0; i--) {
        Instr *in = (Instr*)list_get(b->instrs, i);
        if (in && in->op != IROP_NOP) return in;
    }
    return NULL;
}

/* ---- pass_bool_phi_branch_fold: 短路 &&/|| 的 phi-br 折叠 ----
 * 模式 (短路求值典型形态):
 *   P:  br c, Z, V          (Z/V 均为 P 的单前驱)
 *   Z:  v0 = const 0; jmp M (或 Z 只有 jmp M)
 *   V:  ... vt = <bool 值>; jmp M
 *   M:  p = phi [v0/Z, vt/V]; (可选 z = zext p); br p(or z), T2, F2
 * 变换:
 *   P:  br c, (Z 臂改指 F2), V
 *   V:  ...; br vt, T2, F2
 *   Z/M: 清空 (死块)
 * 语义: c? vt : 0 的非零判定 == (c && vt) → c 假直接 F2，c 真再看 vt。 */
static bool pass_bool_phi_branch_fold(Func *f, Stats *s) {
    if (!f || !f->blocks) return false;
    rebuild_preds(f);
    bool changed = false;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *M = iter_next(&it);
        if (!M || !M->phis || M->phis->len != 1 || !M->instrs) continue;
        Instr *phi = (Instr*)list_get(M->phis, 0);
        if (!phi || phi->op != IROP_PHI || !phi->args || !phi->labels) continue;
        if (phi->args->len != 2 || phi->labels->len != 2) continue;
        ValueName p = phi->dest;
        Instr *term = last_non_nop_instr(M);
        if (!term || term->op != IROP_BR || !term->args || term->args->len < 1
            || !term->labels || term->labels->len < 2) continue;
        Instr *zt = NULL;
        bool m_ok = true;
        for (int i = 0; i < M->instrs->len; i++) {
            Instr *in = (Instr*)list_get(M->instrs, i);
            if (!in || in->op == IROP_NOP || in->op == IROP_PHI) continue;
            if (in == term) break;
            if (!zt && in->op == IROP_ZEXT && in->args && in->args->len == 1
                && get_arg(in, 0) == p) { zt = in; continue; }
            m_ok = false; break;
        }
        if (!m_ok) continue;
        ValueName brcond = get_arg(term, 0);
        if (zt) {
            if (brcond != zt->dest) continue;
            if (count_uses(f, p) != 1 || count_uses(f, zt->dest) != 1) continue;
        } else {
            if (brcond != p) continue;
            if (count_uses(f, p) != 1) continue;
        }
        ValueName v0 = get_arg(phi, 0), v1 = get_arg(phi, 1);
        int64_t c0 = 0, c1 = 0;
        bool isconst0 = get_const_value(f, v0, &c0);
        bool isconst1 = get_const_value(f, v1, &c1);
        bool isc0 = isconst0 && (c0 == 0 || c0 == 1);
        bool isc1 = isconst1 && (c1 == 0 || c1 == 1);
        if (isc0 == isc1) continue;               /* 恰好一个臂是 const 0/1 */
        int zero_arm = isc0 ? 0 : 1, v_arm = isc0 ? 1 : 0;
        int const_val = isc0 ? (int)c0 : (int)c1;
        ValueName vt = (v_arm == 0) ? v0 : v1;
        if (v_arm == 0 ? isconst0 : isconst1) continue;   /* v_t 不能是常量 */
        int z_id = -1, v_id = -1;
        if (sscanf((char*)list_get(phi->labels, zero_arm), "block%d", &z_id) != 1) continue;
        if (sscanf((char*)list_get(phi->labels, v_arm), "block%d", &v_id) != 1) continue;
        if (z_id < 0 || v_id < 0 || z_id == v_id) continue;
        Block *Z = find_block_by_id(f, z_id), *V = find_block_by_id(f, v_id);
        if (!Z || !V) continue;
        Instr *tz = last_non_nop_instr(Z), *tv = last_non_nop_instr(V);
        if (!tz || tz->op != IROP_JMP || !tz->labels || tz->labels->len < 1) continue;
        if (!tv || tv->op != IROP_JMP || !tv->labels || tv->labels->len < 1) continue;
        int tz_t = -1, tv_t = -1;
        if (sscanf((char*)list_get(tz->labels, 0), "block%d", &tz_t) != 1) continue;
        if (sscanf((char*)list_get(tv->labels, 0), "block%d", &tv_t) != 1) continue;
        if (tz_t != (int)M->id || tv_t != (int)M->id) continue;
        /* Z 仅 const 0 (可选) + jmp */
        bool z_ok = true;
        for (int i = 0; i < Z->instrs->len; i++) {
            Instr *in = (Instr*)list_get(Z->instrs, i);
            if (!in || in->op == IROP_NOP || in == tz) continue;
            if (in->op == IROP_CONST) {
                int64_t zc = 0;
                if (get_const_value(f, in->dest, &zc) && (zc == 0 || zc == 1)
                    && used_only_by_phi(f, in->dest)) continue;
            }
            z_ok = false; break;
        }
        if (!z_ok) continue;
        /* vt 必须在 V 内定义 */
        bool vt_in_v = false;
        for (int i = 0; i < V->instrs->len; i++) {
            Instr *in = (Instr*)list_get(V->instrs, i);
            if (in && in->dest == vt) { vt_in_v = true; break; }
        }
        if (!vt_in_v) continue;
        /* Z、V 唯一前驱且为同一 BR 块 P */
        if (!Z->preds || Z->preds->len != 1 || !V->preds || V->preds->len != 1) continue;
        Block *Pz = (Block*)list_get(Z->preds, 0);
        Block *Pv = (Block*)list_get(V->preds, 0);
        if (!Pz || Pz != Pv) continue;
        Block *P = Pz;
        Instr *pt = last_non_nop_instr(P);
        if (!pt || pt->op != IROP_BR || !pt->labels || pt->labels->len < 2) continue;
        int p0 = -1, p1 = -1;
        if (sscanf((char*)list_get(pt->labels, 0), "block%d", &p0) != 1) continue;
        if (sscanf((char*)list_get(pt->labels, 1), "block%d", &p1) != 1) continue;
        int z_arm = (p0 == z_id) ? 0 : ((p1 == z_id) ? 1 : -1);
        int v_arm_p = (p0 == v_id) ? 0 : ((p1 == v_id) ? 1 : -1);
        if (z_arm < 0 || v_arm_p < 0 || z_arm == v_arm_p) continue;
        int t2 = -1, f2 = -1;
        if (sscanf((char*)list_get(term->labels, 0), "block%d", &t2) != 1) continue;
        if (sscanf((char*)list_get(term->labels, 1), "block%d", &f2) != 1) continue;
        if (t2 < 0 || f2 < 0 || t2 == f2) continue;
        if (t2 == (int)M->id || f2 == (int)M->id) continue;
        if (t2 == z_id || f2 == z_id || t2 == v_id || f2 == v_id) continue;
        /* 允许目标回指 P (循环回边) — 但 P 有 phi 时改边需同步 phi 臂, 保守跳过 */
        if ((t2 == (int)P->id || f2 == (int)P->id)
            && P->phis && P->phis->len > 0) continue;

        /* 1) P 指向 const 臂的一臂改指 (const==0 → F2; const==1 → T2) */
        char f2b[32]; snprintf(f2b, sizeof(f2b), "block%d", f2);
        char c2b[32]; snprintf(c2b, sizeof(c2b), "block%d", const_val ? t2 : f2);
        char *nlp = pass_alloc(strlen(c2b) + 1); strcpy(nlp, c2b);
        list_set(pt->labels, z_arm, nlp);
        /* 2) V 的 terminator: jmp M → br vt, T2, F2 */
        char t2b[32]; snprintf(t2b, sizeof(t2b), "block%d", t2);
        char *l0 = pass_alloc(strlen(t2b) + 1); strcpy(l0, t2b);
        char *l1 = pass_alloc(strlen(f2b) + 1); strcpy(l1, f2b);
        ValueName *pa = pass_alloc(sizeof(ValueName)); *pa = vt;
        tv->op = IROP_BR;
        tv->args = make_list(); list_push(tv->args, pa);
        tv->labels = make_list(); list_push(tv->labels, l0); list_push(tv->labels, l1);
        /* 3) 清空 M 与 Z */
        list_clear_shallow(M->instrs); M->instrs = make_list();
        list_clear_shallow(M->phis);   M->phis = make_list();
        list_clear_shallow(Z->instrs); Z->instrs = make_list();
        changed = true;
        if (s) s->fold++;
    }
    return changed;
}

/* ---- pass_phi_ret_fold: if-else 返回常量的 phi+ret 折叠 ----
 * 模式: P: br c, B0, B1;  B0: (const C0) jmp M;  B1: (const C1) jmp M;
 *       M: p = phi [v0/B0, v1/B1]; ret p     (v0/v1 均为常量)
 * 变换: B0 的 jmp 改 ret v0; B1 的 jmp 改 ret v1; M 清空 (phi 槽/mov 省掉)。 */
static bool pass_phi_ret_fold(Func *f, Stats *s) {
    if (!f || !f->blocks) return false;
    rebuild_preds(f);
    bool changed = false;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *M = iter_next(&it);
        if (!M || !M->phis || M->phis->len != 1 || !M->instrs) continue;
        Instr *phi = (Instr*)list_get(M->phis, 0);
        if (!phi || phi->op != IROP_PHI || !phi->args || !phi->labels) continue;
        if (phi->args->len != 2 || phi->labels->len != 2) continue;
        ValueName p = phi->dest;
        Instr *term = last_non_nop_instr(M);
        if (!term || term->op != IROP_RET || !term->args || term->args->len < 1) continue;
        if (get_arg(term, 0) != p) continue;
        bool m_ok = true;
        for (int i = 0; i < M->instrs->len; i++) {
            Instr *in = (Instr*)list_get(M->instrs, i);
            if (!in || in->op == IROP_NOP || in->op == IROP_PHI || in == term) continue;
            m_ok = false; break;
        }
        if (!m_ok) continue;
        int b_id[2] = {-1, -1};
        if (sscanf((char*)list_get(phi->labels, 0), "block%d", &b_id[0]) != 1) continue;
        if (sscanf((char*)list_get(phi->labels, 1), "block%d", &b_id[1]) != 1) continue;
        Block *B[2];
        B[0] = find_block_by_id(f, b_id[0]);
        B[1] = find_block_by_id(f, b_id[1]);
        if (!B[0] || !B[1] || B[0] == B[1]) continue;
        Instr *tj[2];
        bool ok = true;
        for (int k = 0; k < 2; k++) {
            tj[k] = last_non_nop_instr(B[k]);
            if (!tj[k] || tj[k]->op != IROP_JMP || !tj[k]->labels || tj[k]->labels->len < 1) { ok = false; break; }
            int tid = -1;
            if (sscanf((char*)list_get(tj[k]->labels, 0), "block%d", &tid) != 1 || tid != (int)M->id) { ok = false; break; }
            int64_t cv = 0;
            if (!get_const_value(f, get_arg(phi, k), &cv)) { ok = false; break; }
        }
        if (!ok) continue;
        /* 两个 phi 臂块允许有多个前驱 (如 early-return 共享出口块);
         * 只需 M 的前驱恰好是这两个块, 各自 jmp M 改成 ret 自身常量即等价。 */
        if (M->preds && list_len(M->preds) == 2) {
            Block *p0 = (Block*)list_get(M->preds, 0);
            Block *p1 = (Block*)list_get(M->preds, 1);
            if (!((p0 == B[0] && p1 == B[1]) || (p0 == B[1] && p1 == B[0]))) continue;
        } else continue;
        for (int k = 0; k < 2; k++) {
            ValueName *pa = pass_alloc(sizeof(ValueName));
            *pa = get_arg(phi, k);
            tj[k]->op = IROP_RET;
            if (tj[k]->labels) list_clear_shallow(tj[k]->labels);
            tj[k]->labels = make_list();
            tj[k]->args = make_list();
            list_push(tj[k]->args, pa);
        }
        list_clear_shallow(M->instrs); M->instrs = make_list();
        list_clear_shallow(M->phis);   M->phis = make_list();
        changed = true;
        if (s) s->fold++;
    }
    return changed;
}

static bool pass_skipped(const char *name) {
    const char *skip = cc_getenv("SKIP_PASS");
    return skip && *skip && strstr(name, skip) != NULL;
}

static void dump_pass_ssa(Func *f, const char *name) {
    const char *want = cc_getenv("SSA_TRACE");
    if (!want || !*want) return;
    if (strcmp(want, "*") != 0 && strstr(name, want) == NULL) return;
    fprintf(stderr, "\n===== after %s (func %s) =====\n", name, f->name ? f->name : "?");
    if (!f->blocks) return;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        fprintf(stderr, "  b%ld:", (long)b->id);
        if (b->phis && b->phis->len) {
            fprintf(stderr, " phi[");
            for (Iter pit = list_iter(b->phis); !iter_end(pit);) {
                Instr *p = iter_next(&pit);
                if (!p) continue;
                fprintf(stderr, " v%ld", (long)p->dest);
            }
            fprintf(stderr, "]");
        }
        if (b->instrs) {
            fprintf(stderr, " [");
            for (Iter iit = list_iter(b->instrs); !iter_end(iit);) {
                Instr *i = iter_next(&iit);
                if (!i) continue;
                fprintf(stderr, " %d(", (int)i->op);
                if (i->dest) fprintf(stderr, "v%d", (int)i->dest);
                if (i->labels) for (Iter lit = list_iter(i->labels); !iter_end(lit);) {
                    char *l = iter_next(&lit);
                    fprintf(stderr, "%s%s", (i->dest ? "," : ""), l ? l : "?");
                }
                fprintf(stderr, ")");
            }
            fprintf(stderr, "]");
        }
        fprintf(stderr, "\n");
    }
}

/* phi 结果类型推断: ssa_read_recursive 建立的 PHI 不带类型 (phi->type == NULL),
 * 后端 value_size_of 会默认 16 位 → long phi 被按 16 位拷贝/比较 (113_long_abi 根因)。
 * 从操作数 def 的类型推断 (迭代到不动点; 自引用操作数跳过)。 */
static void ssa_infer_phi_types(Func *f) {
    if (!f || !f->blocks) return;
    bool changed = true;
    int guard = 0;
    while (changed && guard++ < 16) {
        changed = false;
        for (Iter it = list_iter(f->blocks); !iter_end(it);) {
            Block *b = iter_next(&it);
            if (!b || !b->phis) continue;
            for (Iter pit = list_iter(b->phis); !iter_end(pit);) {
                Instr *p = iter_next(&pit);
                if (!p || p->op != IROP_PHI || !p->args) continue;
                Ctype *best = p->type;
                for (int k = 0; k < p->args->len; k++) {
                    ValueName v = *(ValueName*)list_get(p->args, k);
                    if (v <= 0 || v == p->dest) continue;
                    Instr *d = find_def_instr(f, v);
                    if (!d || !d->type) continue;
                    if (!best) { best = d->type; continue; }
                    int bsz = best->size > 0 ? best->size : 2;
                    int dsz = d->type->size > 0 ? d->type->size : 2;
                    bool buns = is_unsigned_type(best) || best->type == CTYPE_PTR || best->type == CTYPE_BOOL;
                    bool duns = is_unsigned_type(d->type) || d->type == CTYPE_PTR || d->type == CTYPE_BOOL;
                    if (dsz > bsz || (dsz == bsz && duns && !buns))
                        best = d->type;
                }
                if (best && best != p->type) {
                    p->type = best;
                    changed = true;
                }
            }
        }
    }
}

/*---------- 块布局: DFS 前序 (优先让分支目标紧邻实现 fallthrough) ---------- */
static void layout_dfs(Block **blks, int n, bool *vis, List *out, int bi) {
    if (bi < 0 || bi >= n || vis[bi]) return;
    vis[bi] = true;
    list_push(out, blks[bi]);
    Block *b = blks[bi];
    if (!b || !b->instrs) return;
    Instr *term = NULL;
    for (int k = (int)list_len(b->instrs) - 1; k >= 0; k--) {
        Instr *ii = (Instr*)list_get(b->instrs, k);
        if (!ii || ii->op == IROP_NOP || ii->op == IROP_PHI) continue;
        term = ii; break;
    }
    if (!term || !term->labels) return;
    for (int k = 0; k < (int)list_len(term->labels); k++) {
        const char *l = (const char*)list_get(term->labels, k);
        int tid = -1;
        if (!l || sscanf(l, "block%d", &tid) != 1) continue;
        for (int j = 0; j < n; j++) {
            if (blks[j] && (int)blks[j]->id == tid) {
                layout_dfs(blks, n, vis, out, j);
                break;
            }
        }
    }
}

static bool pass_block_layout(Func *f) {
    if (!f || !f->blocks) return false;
    int n = (int)list_len(f->blocks);
    if (n < 2) return false;
    Block **blks = malloc(sizeof(Block*) * (size_t)n);
    for (int i = 0; i < n; i++) blks[i] = (Block*)list_get(f->blocks, i);
    int entry = 0;
    for (int i = 0; i < n; i++) if (blks[i] == f->entry) { entry = i; break; }
    bool *vis = calloc((size_t)n, sizeof(bool));
    List *out = make_list();
    layout_dfs(blks, n, vis, out, entry);
    for (int i = 0; i < n; i++) if (!vis[i]) layout_dfs(blks, n, vis, out, i);
    bool same = true;
    for (int i = 0; i < n; i++)
        if ((Block*)list_get(out, i) != blks[i]) { same = false; break; }
    if (!same) {
        list_clear_shallow(f->blocks);
        for (Iter it = list_iter(out); !iter_end(it);) list_push(f->blocks, iter_next(&it));
    }
    list_clear_shallow(out); free(out);
    free(blks); free(vis);
    return !same;
}

void ssa_optimize_func(Func *f, int level) {
    if (!f) return;
    ssa_infer_phi_types(f);
    if (level == OPT_O0) {
        /* -O0 关闭优化 pass, 但保留后端代码生成依赖的 IR 规范化/降低:
         * 常量内联到指令、phi 化简、死块/死指令清理、单块重编号与块布局。
         * 这些不是"优化", 而是后端假定成立的 IR 形态 (否则会生成错码)。 */
        Stats st0 = {0};
        for (int k = 0; k < 3; k++) {
            bool ch = false;
            if (pass_inline_consts_into_instrs(f, &st0)) ch = true;
            if (pass_const_branch(f, &st0)) { ch = true; rebuild_preds(f); }
            if (pass_unreachable_block_elim(f, &st0)) { ch = true; rebuild_preds(f); }
            if (pass_jmp_only_elim(f, &st0)) ch = true;
            if (pass_phi(f, &st0)) { ch = true; rebuild_preds(f); }
            if (pass_phi_cleanup(f, &st0)) ch = true;
            if (pass_copy_prop(f, &st0)) ch = true;
            if (pass_remove_redundant_trunc(f, &st0)) ch = true;
            if (pass_remove_unused_consts(f, &st0)) ch = true;
            if (pass_dce(f, &st0)) ch = true;
            if (!ch) break;
        }
        ensure_block_targets_exist(f);
        rebuild_preds(f);
        pass_single_block_normalize(f);
        pass_block_layout(f);
        return;
    }
    Stats st = {0};
    bool changed;
    int it = 0;
    do {
#define RUN_PASS(_p) do { if (!pass_skipped(#_p)) { if (_p(f, &st)) { changed = true; rebuild_preds(f); } dump_pass_ssa(f, #_p); ssa_check_func(f, #_p); } } while (0)
        changed = false;
        RUN_PASS(pass_const_fold);
        RUN_PASS(pass_lnot_cmp_invert);
        RUN_PASS(pass_simplify_redundant_ne);
        RUN_PASS(pass_store_load_forwarding);
        RUN_PASS(pass_dead_global_store_elim);
        RUN_PASS(pass_load_load_forwarding);
        RUN_PASS(pass_load_cse_cross);
        RUN_PASS(pass_addr_deref_fold);
        RUN_PASS(pass_offset_imm_inline);
        RUN_PASS(pass_offset_fold);
        RUN_PASS(pass_ptr_diff_fold);
        RUN_PASS(pass_dead_local_store_elim);
        RUN_PASS(pass_global_load);
        RUN_PASS(pass_copy_prop);
        RUN_PASS(pass_narrow_arith);
        RUN_PASS(pass_remove_redundant_trunc);
        RUN_PASS(pass_cse_ext);
        RUN_PASS(pass_sink_addr);
        RUN_PASS(pass_inline_func_call);
        RUN_PASS(pass_addr_merge);
        RUN_PASS(pass_local_opts);
        RUN_PASS(pass_bool_return_simplify);
        RUN_PASS(pass_loop_invariant_accum);
        RUN_PASS(pass_induction_cmp);
        RUN_PASS(pass_const_branch);
        RUN_PASS(pass_br_same_target);
        RUN_PASS(pass_jump_threading);
        RUN_PASS(pass_phi_const_true_fold);
        RUN_PASS(pass_bool_phi_branch_fold);
        RUN_PASS(pass_phi_ret_fold);
        RUN_PASS(pass_jmp_only_elim);
        RUN_PASS(pass_entry_jmp_inline);
        RUN_PASS(pass_entry_jmp_ret_fold);
        RUN_PASS(pass_entry_jmp_elim);
        RUN_PASS(pass_unreachable_block_elim);
        RUN_PASS(pass_const_merge);
        RUN_PASS(pass_select_to_phi);
        RUN_PASS(pass_phi);
        RUN_PASS(pass_phi_store_sink);
        RUN_PASS(pass_inline_consts_into_instrs);
        RUN_PASS(pass_remove_unused_consts);
        RUN_PASS(pass_phi_cleanup);
        RUN_PASS(pass_store_cleanup);
        RUN_PASS(pass_binop_const_inline);
        RUN_PASS(pass_ret_const_inline);
        RUN_PASS(pass_const_store_prune);
        RUN_PASS(pass_loop_rotate);
        RUN_PASS(pass_block_merge);
        RUN_PASS(pass_remove_empty_blocks);
        RUN_PASS(pass_dce);
#undef RUN_PASS
    } while (changed && ++it < 20);

    ensure_block_targets_exist(f);
    rebuild_preds(f);
    pass_single_block_normalize(f);
    /* zext(比较/逻辑) 折叠放最后: 避免与后续 CFG/phi 折叠 pass 交互 */
    if (pass_zext_bool_fold(f, &st)) rebuild_preds(f);
    /* 最终块布局: 分支目标优先 fallthrough (省 SJMP) */
    pass_block_layout(f);
    /* final state: no debug dump */
}

void ssa_optimize(SSAUnit *u, int level) {
    if (!u) return;
    g_unit = u;
    for (Iter i = list_iter(u->funcs); !iter_end(i);)
        ssa_optimize_func(iter_next(&i), level);
    g_unit = NULL;
}

#ifdef MINITEST_IMPLEMENTATION
#include "minitest.h"
extern List *ctypes, *strings;
extern List *read_toplevels(void);
extern void set_current_filename(const char *filename);
extern char *ast_to_string(Ast *ast);
TEST(test, ssa_opt) {
    char infile[256];
    printf("file path for SSA optimization test: ");
    if (!fgets(infile, sizeof infile, stdin) || !pp_preprocess_to_stdin(strtok(infile, "\n")))
        puts("preprocess fail"), exit(1);
        
    set_current_filename(infile);
    SSABuild *b = ssa_build_create();
    List *toplevels = read_toplevels();
    printf("\n=== Parsing AST ===\n");
    for (Iter i = list_iter(toplevels); !iter_end(i);) {
        Ast *v = iter_next(&i);
        printf("ast: %s\n", ast_to_string(v));
        ast_to_ssa(b, v);
    }
    printf("\n=== SSA Before Optimization ===\n");
    ssa_print(stdout, b->unit);
    ssa_optimize(b->unit, OPT_O1);
    printf("\n=== Optimized SSA Output ===\n");
    ssa_print(stdout, b->unit);
    ssa_build_destroy(b);
    list_free(strings);
    list_free(ctypes);
}
#endif
