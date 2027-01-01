#include "c51_isel_regalloc.h"
#include "c51_isel_internal.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

/* register allocation (no debug) */

/* C51参数寄存器约定（定义在此处） */
const int param_regs_char[] = {7, 5, 3, 2, 4, 6};
const int param_regs_int_h[] = {6, 4, 2};
const int param_regs_int_l[] = {7, 5, 3};

int c51_abi_type_size(const Ctype* type) {
    if (!type) return 1;
    if (type->type != CTYPE_PTR) {
        return (type->size > 0) ? type->size : 1;
    }

    CtypeAttr attr = get_attr(type->attr);
    switch (attr.ctype_data) {
        case 1: /* data */
        case 2: /* idata */
        case 3: /* pdata */
        case 4: /* xdata */
        case 5: /* edata */
        case 6: /* code */
            return 2;
        default:
            return (type->size > 0) ? type->size : 2;
    }
}

/* ============================================================
 * 线性扫描寄存器分配实现
 * ============================================================ */

/* 全局线性扫描上下文（在函数处理期间使用�?*/
static LinearScanContext* g_linscan_ctx = NULL;
static C51GenContext* g_gen_ctx = NULL;

typedef struct {
    int id;
    int size;
    int end;
    SectionKind kind;
    char* name;
} SpillSlotInfo;

/* Keil约定下，R6/R7主要承担返回值与参数传递。
 * 不跨call的临时值优先用R0-R7。
 * 这些动态值在linscan_allocate中按需计算。 */
static const int k_temp_reg_min = C51_ALLOCATABLE_REG_MIN;
static const int k_temp_reg_max = C51_ALLOCATABLE_REG_MAX;
/* 优先使用 R2-R7 分配长期活跃值, 把 R0/R1 留给 @R0/@R1 间接寻址,
 * 避免循环中为借用指针寄存器插入 PUSH/POP。 */
static const int k_alloc_order[8] = {2, 3, 4, 5, 6, 7, 0, 1};
/* 短生命周期临时值优先用 R0/R1, 把 R2-R7 留给跨循环/跨块长期值 */
static const int k_alloc_order_short[8] = {0, 1, 2, 3, 4, 5, 6, 7};
/* 4 字节 MUL 的操作数: ?C?LMUL 约定 lhs 在 R4..R7 (LSB=R4), rhs 在 R0..R3。
 * 若直接把操作数分到对应寄存器组, 调用前就不必再做并行搬运/交换。 */
static int long_mul_pref_base(Func* func, ValueName val) {
    if (!func || val <= 0 || !func->blocks) return -1;
    int pref = -1;
    for (Iter bit = list_iter(func->blocks); !iter_end(bit);) {
        Block* b = iter_next(&bit);
        if (!b || !b->instrs) continue;
        for (Iter iit = list_iter(b->instrs); !iter_end(iit);) {
            Instr* ins = iter_next(&iit);
            if (!ins || ins->op != IROP_MUL) continue;
            if (!ins->type || ins->type->size < 4) continue;
            if (!ins->args || ins->args->len < 2) continue;
            ValueName a0 = *(ValueName*)list_get(ins->args, 0);
            ValueName a1 = *(ValueName*)list_get(ins->args, 1);
            if (a0 == val) { if (pref >= 0 && pref != 4) return -1; pref = 4; }
            else if (a1 == val) { if (pref >= 0 && pref != 0) return -1; pref = 0; }
        }
    }
    return pref;
}

/* 16 位 div/mod/mul 的操作数: ?C?SIDIV/?C?UIDIV/?C?IMUL 均约定
 * arg0 在 R6:R7, arg1 在 R4:R5。直接把操作数分到对应寄存器组, 省掉调用前的
 * 并行搬运。 */
static int int_div_pref_base(Func* func, ValueName val) {
    if (!func || val <= 0 || !func->blocks) return -1;
    int pref = -1;
    for (Iter bit = list_iter(func->blocks); !iter_end(bit);) {
        Block* b = iter_next(&bit);
        if (!b || !b->instrs) continue;
        for (Iter iit = list_iter(b->instrs); !iter_end(iit);) {
            Instr* ins = iter_next(&iit);
            if (!ins || (ins->op != IROP_DIV && ins->op != IROP_MOD && ins->op != IROP_MUL)) continue;
            if (!ins->type || ins->type->size != 2) continue;
            if (!ins->args || ins->args->len < 2) continue;
            ValueName a0 = *(ValueName*)list_get(ins->args, 0);
            ValueName a1 = *(ValueName*)list_get(ins->args, 1);
            if (a0 == val) { if (pref >= 0 && pref != 6) return -1; pref = 6; }
            else if (a1 == val) { if (pref >= 0 && pref != 4) return -1; pref = 4; }
        }
    }
    return pref;
}

static const int* alloc_order_for_interval(const LiveInterval* iv) {
    if (iv && (iv->end - iv->start) <= 3) return k_alloc_order_short;
    return k_alloc_order;
}

/* 比较函数：按start时间排序活跃区间 */
static int compare_intervals(const void* a, const void* b) {
    int idx_a = *(const int*)a;
    int idx_b = *(const int*)b;
    
    if (!g_linscan_ctx) return 0;
    
    LiveInterval* ia = &g_linscan_ctx->intervals[idx_a];
    LiveInterval* ib = &g_linscan_ctx->intervals[idx_b];
    
    if (ia->start != ib->start) return ia->start - ib->start;
    /* When start is equal, allocate longer-lived intervals first so they get
     * physical registers before shorter-lived intervals that may be rematerialized
     * or can share the same spill slot more easily. */
    return ib->end - ia->end;  /* descending end: longer first */
}

/* 初始化线性扫描分配器 */
LinearScanContext* linscan_create(void) {
    LinearScanContext* lsc = malloc(sizeof(LinearScanContext));
    memset(lsc, 0, sizeof(LinearScanContext));
    
    lsc->interval_capacity = 256;
    lsc->intervals = malloc(sizeof(LiveInterval) * lsc->interval_capacity);
    memset(lsc->intervals, 0, sizeof(LiveInterval) * lsc->interval_capacity);
    lsc->interval_count = 0;
    
    /* 初始化可分配的寄存器列表 (R0-R7，除了特殊用途的) */
    for (int r = 0; r < 8; r++) {
        lsc->active_regs[r] = -1;
        lsc->active_reg_end[r] = -1;
    }
    
    return lsc;
}

/* 销毁线性扫描分配器 */
void linscan_destroy(LinearScanContext* lsc) {
    if (!lsc) return;
    
    if (lsc->intervals) free(lsc->intervals);
    if (lsc->sorted_intervals) free(lsc->sorted_intervals);
    
    free(lsc);
}

/* 递归获取值定义的指令序号（用于PHI�?*/
static int get_value_def_idx(ValueName val, Func* func, int* idx_map) {
    if (!func) return 0;
    
    /* 快速查询已计算�?*/
    if (idx_map && val > 0 && val < 1000000) {
        int cached = idx_map[val];
        if (cached >= 0) return cached;
    }
    
    /* 遍历所有块查找定义 */
    int current_idx = 0;
    for (Iter bit = list_iter(func->blocks); !iter_end(bit);) {
        Block* block = iter_next(&bit);
        
        if (block->instrs) {
            for (Iter it = list_iter(block->instrs); !iter_end(it);) {
                Instr* ins = iter_next(&it);
                if (ins && ins->dest == val) {
                    if (idx_map && val > 0 && val < 1000000) {
                        idx_map[val] = current_idx;
                    }
                    return current_idx;
                }
                current_idx++;
            }
        }
        
        if (block->phis) {
            for (Iter it = list_iter(block->phis); !iter_end(it);) {
                Instr* ins = iter_next(&it);
                if (ins && ins->dest == val) {
                    if (idx_map && val > 0 && val < 1000000) {
                        idx_map[val] = current_idx;
                    }
                    return current_idx;
                }
                current_idx++;
            }
        }
    }
    
    return 0;
}

static int get_value_interval_size(C51GenContext* genctx, Func* func, ValueName val) {
    if (genctx && genctx->value_type) {
        char* type_key = int_to_key(val);
        Ctype* recorded = (Ctype*)dict_get(genctx->value_type, type_key);
        free(type_key);
        if (recorded) return c51_abi_type_size(recorded);
    }

    Instr* def = find_def_instr_in_func(func, val);
    if (def && def->type) return c51_abi_type_size(def->type);
    return 1;
}

/* 为函数的所有指令计算活跃区�?*/
void linscan_compute_intervals(LinearScanContext* lsc, Func* func, C51GenContext* genctx) {
    if (!lsc || !func) return;
    (void)genctx;
    int dbg = cc_getenv("REGDEBUG") != NULL;

    const int kMaxValue = 1000000;
    lsc->interval_count = 0;

    int max_block_id = 0;
    for (Iter bit = list_iter(func->blocks); !iter_end(bit);) {
        Block* block = iter_next(&bit);
        if (block && (int)block->id > max_block_id) max_block_id = (int)block->id;
    }

    int* val_to_iv = malloc(sizeof(int) * kMaxValue);
    for (int i = 0; i < kMaxValue; i++) val_to_iv[i] = -1;

    int* block_edge_idx = malloc(sizeof(int) * (max_block_id + 1));
    for (int i = 0; i <= max_block_id; i++) block_edge_idx[i] = -1;

    int instr_idx = 0;

    for (Iter bit = list_iter(func->blocks); !iter_end(bit);) {
        Block* block = iter_next(&bit);
        int block_start_idx = instr_idx;

        /* PHI 和普通指令按线性顺序统一处理 */
        for (int pass = 0; pass < 2; pass++) {
            List* lst = (pass == 0) ? block->phis : block->instrs;
            if (!lst) continue;

            for (Iter it = list_iter(lst); !iter_end(it);) {
                Instr* ins = iter_next(&it);
                if (!ins) continue;

                if (ins->dest > 0 && ins->dest < kMaxValue) {
                    int iv_idx = val_to_iv[ins->dest];
                    int dest_size = ins->type ? c51_abi_type_size(ins->type) : 1;
                    if (genctx && genctx->value_type) {
                        char* type_key = int_to_key(ins->dest);
                        Ctype* recorded = (Ctype*)dict_get(genctx->value_type, type_key);
                        free(type_key);
                        if (recorded) dest_size = c51_abi_type_size(recorded);
                    }
                    if (iv_idx < 0) {
                        if (lsc->interval_count >= lsc->interval_capacity) {
                            lsc->interval_capacity *= 2;
                            lsc->intervals = realloc(lsc->intervals,
                                sizeof(LiveInterval) * lsc->interval_capacity);
                        }
                        iv_idx = lsc->interval_count++;
                        val_to_iv[ins->dest] = iv_idx;

                        LiveInterval* iv = &lsc->intervals[iv_idx];
                        iv->val = ins->dest;
                        iv->start = instr_idx;
                        iv->end = instr_idx;
                        iv->size = dest_size;
                        iv->reg = -1;
                        iv->spill_slot = -1;
                        iv->is_param = (ins->op == IROP_PARAM);
                    } else {
                        LiveInterval* iv = &lsc->intervals[iv_idx];
                        if (instr_idx < iv->start) iv->start = instr_idx;
                        if (instr_idx > iv->end) iv->end = instr_idx;
                        if (dest_size > iv->size) iv->size = dest_size;
                    }
                }

                if (ins->args) {
                    for (int j = 0; j < ins->args->len; j++) {
                        ValueName* pv = list_get(ins->args, j);
                        if (!pv || *pv <= 0 || *pv >= kMaxValue) continue;

                        int iv_idx = val_to_iv[*pv];
                        if (iv_idx < 0) {
                            /* 防御：先用使用点建立区间，后续遇到定义再回填start */
                            if (lsc->interval_count >= lsc->interval_capacity) {
                                lsc->interval_capacity *= 2;
                                lsc->intervals = realloc(lsc->intervals,
                                    sizeof(LiveInterval) * lsc->interval_capacity);
                            }
                            iv_idx = lsc->interval_count++;
                            val_to_iv[*pv] = iv_idx;

                            LiveInterval* iv = &lsc->intervals[iv_idx];
                            iv->val = *pv;
                            iv->start = instr_idx;
                            iv->end = instr_idx;
                            iv->size = 1;
                            if (genctx && genctx->value_type) {
                                char* type_key = int_to_key(*pv);
                                Ctype* recorded = (Ctype*)dict_get(genctx->value_type, type_key);
                                free(type_key);
                                if (recorded) iv->size = c51_abi_type_size(recorded);
                            }
                            iv->reg = -1;
                            iv->spill_slot = -1;
                            iv->is_param = false;
                        } else {
                            LiveInterval* iv = &lsc->intervals[iv_idx];
                            if (instr_idx > iv->end) iv->end = instr_idx;
                        }
                    }
                }

                instr_idx++;
            }
        }

        if (block && block->id <= (uint32_t)max_block_id) {
            block_edge_idx[block->id] = (instr_idx > block_start_idx) ? (instr_idx - 1) : block_start_idx;
        }
    }

    for (Iter bit = list_iter(func->blocks); !iter_end(bit);) {
        Block* block = iter_next(&bit);
        if (!block || !block->phis) continue;

        for (Iter it = list_iter(block->phis); !iter_end(it);) {
            Instr* ins = iter_next(&it);
            if (!ins || ins->op != IROP_PHI || !ins->args || !ins->labels) continue;

            int edge_count = ins->args->len < ins->labels->len ? ins->args->len : ins->labels->len;
            for (int i = 0; i < edge_count; i++) {
                ValueName* pv = list_get(ins->args, i);
                const char* pred_label = list_get(ins->labels, i);
                if (!pv || *pv <= 0 || *pv >= kMaxValue || !pred_label) continue;

                int pred_id = parse_block_id(pred_label);
                if (pred_id < 0 || pred_id > max_block_id) continue;

                int use_idx = block_edge_idx[pred_id];
                if (use_idx < 0) continue;

                int iv_idx = val_to_iv[*pv];
                if (iv_idx < 0) {
                    if (lsc->interval_count >= lsc->interval_capacity) {
                        lsc->interval_capacity *= 2;
                        lsc->intervals = realloc(lsc->intervals,
                            sizeof(LiveInterval) * lsc->interval_capacity);
                    }

                    iv_idx = lsc->interval_count++;
                    val_to_iv[*pv] = iv_idx;

                    LiveInterval* iv = &lsc->intervals[iv_idx];
                    iv->val = *pv;
                    iv->start = use_idx;
                    iv->end = use_idx;
                    iv->size = get_value_interval_size(genctx, func, *pv);
                    iv->reg = -1;
                    iv->spill_slot = -1;
                    iv->is_param = false;
                } else {
                    LiveInterval* iv = &lsc->intervals[iv_idx];
                    if (use_idx < iv->start) iv->start = use_idx;
                    if (use_idx > iv->end) iv->end = use_idx;
                }
            }
        }
    }

    /* ---------------------------------------------------------------
     * Back-edge liveness fix for loop-carried values.
     *
     * For each phi node in a loop header block H, any value that is
     * *used* inside the loop body (any block that reaches back to H)
     * must remain live until the end of that back-edge predecessor.
     *
     * We detect back edges as: phi in block H has a predecessor B
     * whose block_edge_idx > phi's position in H (i.e., B comes
     * AFTER H in the linear order → it's a back edge).
     *
     * For every value used in the header's instructions that was
     * DEFINED BEFORE the header (start < header_start), extend its
     * interval to the back-edge predecessor's last instruction index.
     * Values defined inside the header are redefined each iteration
     * and do not need the extension.
     * ---------------------------------------------------------------*/
    {
        /* First pass: record the linear start index of each block */
        int* block_start_idx_arr = malloc(sizeof(int) * (max_block_id + 1));
        for (int i = 0; i <= max_block_id; i++) block_start_idx_arr[i] = -1;
        {
            int running = 0;
            for (Iter bit2 = list_iter(func->blocks); !iter_end(bit2);) {
                Block* blk2 = iter_next(&bit2);
                if (!blk2) continue;
                if (blk2->id <= (uint32_t)max_block_id)
                    block_start_idx_arr[blk2->id] = running;
                /* count instructions */
                for (int p = 0; p < 2; p++) {
                    List* list2 = (p == 0) ? blk2->phis : blk2->instrs;
                    if (list2) running += list2->len;
                }
            }
        }

        for (Iter bit = list_iter(func->blocks); !iter_end(bit);) {
            Block* hdr = iter_next(&bit);
            if (!hdr || !hdr->phis) continue;

            int hdr_start = (hdr->id <= (uint32_t)max_block_id)
                            ? block_start_idx_arr[hdr->id] : -1;
            if (hdr_start < 0) continue;

            /* Collect back-edge predecessor last indices for this header */
            int backedge_end = -1;
            for (Iter pit = list_iter(hdr->phis); !iter_end(pit);) {
                Instr* phi = iter_next(&pit);
                if (!phi || phi->op != IROP_PHI || !phi->labels) continue;
                for (int i = 0; i < phi->labels->len; i++) {
                    const char* pred_label = list_get(phi->labels, i);
                    if (!pred_label) continue;
                    int pred_id = parse_block_id(pred_label);
                    if (pred_id < 0 || pred_id > max_block_id) continue;
                    int pred_end = block_edge_idx[pred_id];
                    /* Back edge: the predecessor appears later in linear order */
                    if (pred_end > hdr_start && pred_end > backedge_end)
                        backedge_end = pred_end;
                }
            }
            if (backedge_end < 0) continue; /* not a loop header */

            /* Extend values used in the header that were defined BEFORE the header */
            for (int pass = 0; pass < 2; pass++) {
                List* lst = (pass == 0) ? hdr->phis : hdr->instrs;
                if (!lst) continue;
                for (Iter iit = list_iter(lst); !iter_end(iit);) {
                    Instr* ins = iter_next(&iit);
                    if (!ins || !ins->args) continue;
                    for (int j = 0; j < ins->args->len; j++) {
                        ValueName* pv = list_get(ins->args, j);
                        if (!pv || *pv <= 0 || *pv >= kMaxValue) continue;
                        int iv_idx = val_to_iv[*pv];
                        if (iv_idx < 0) continue;
                        LiveInterval* iv = &lsc->intervals[iv_idx];
                        /* 扩展: 在 header 之前定义、或被 header 的 phi 定义的值,
                         * 都必须存活到回边前驱末尾。phi 的 start == hdr_start,
                         * 因此用 <= 而非 < 。 */
                        if (iv->start < hdr_start && iv->end < backedge_end)
                            iv->end = backedge_end;
                    }
                }
            }

            /* 扩展: 在循环外定义但循环体内（body）仍有使用的值 (如数组基址/实参)
             * 也必须存活到回边末尾；否则其后在循环体中的临时/同址值会复用其寄存器，
             * 下一轮迭代看到被覆盖的旧值 (28/67/60 等循环错误根因)。 */
            for (int ii = 0; ii < lsc->interval_count; ii++) {
                LiveInterval* iv = &lsc->intervals[ii];
                if (iv->val <= 0) continue;
                if (iv->start < hdr_start && iv->end >= hdr_start && iv->end < backedge_end)
                    iv->end = backedge_end;
            }
        }
        free(block_start_idx_arr);
    }


    /* 常量 OFFSET 指针若只用于 LOAD/STORE, isel 会跳过指针值物化并在访存处
     * 直接使用 base_lo+off; 这里延长 base 值生命周期到该访存指令, 保证其寄存器
     * 在 store/load 时仍有效。 */
    {
        int total = 0;
        for (Iter b = list_iter(func->blocks); !iter_end(b);) {
            Block* blk = iter_next(&b);
            if (blk) total += (blk->phis ? blk->phis->len : 0) + (blk->instrs ? blk->instrs->len : 0);
        }
        Instr** all = total > 0 ? malloc(sizeof(Instr*) * total) : NULL;
        int an = 0;
        for (Iter b = list_iter(func->blocks); !iter_end(b);) {
            Block* blk = iter_next(&b);
            if (!blk) continue;
            for (int pass = 0; pass < 2; pass++) {
                List* lst = (pass == 0) ? blk->phis : blk->instrs;
                if (!lst) continue;
                for (Iter it = list_iter(lst); !iter_end(it);) {
                    Instr* ins = iter_next(&it);
                    if (ins && an < total) all[an++] = ins;
                }
            }
        }
        for (int i = 0; i < an; i++) {
            Instr* ins = all[i];
            if (!ins || ins->op != IROP_OFFSET || !ins->args || ins->args->len < 2) continue;
            ValueName base = *(ValueName*)list_get(ins->args, 0);
            ValueName idx = *(ValueName*)list_get(ins->args, 1);
            if (base <= 0) continue;
            bool idx_const = false;
            Instr* id = find_def_instr_in_func(func, idx);
            if (id && id->op == IROP_CONST) idx_const = true;
            if (!idx_const && ins->labels) {
                for (Iter lit = list_iter(ins->labels); !iter_end(lit);) {
                    const char* l = (const char*)iter_next(&lit);
                    if (l && strncmp(l, "imm", 3) == 0) { idx_const = true; break; }
                }
            }
            if (!idx_const) continue;
            int max_use = -1; bool only_mem = true; bool saw = false;
            for (int j = 0; j < an; j++) {
                Instr* u = all[j];
                if (!u || !u->args) continue;
                for (int k = 0; k < u->args->len; k++) {
                    ValueName av = *(ValueName*)list_get(u->args, k);
                    if (av != ins->dest) continue;
                    if ((u->op == IROP_LOAD || u->op == IROP_STORE) && k == 0) {
                        saw = true;
                        if (j > max_use) max_use = j;
                    } else {
                        only_mem = false;
                    }
                }
            }
            if (!saw || !only_mem || max_use < 0) continue;
            Instr* bdef = find_def_instr_in_func(func, base);
            if (bdef && bdef->op == IROP_ADDR) continue; /* 符号基址无需物化 */
            int biv = (base < 1000000) ? val_to_iv[base] : -1;
            if (biv >= 0 && lsc->intervals[biv].end < max_use)
                lsc->intervals[biv].end = max_use;
        }
        free(all);
    }

    free(val_to_iv);
    free(block_edge_idx);
}

/* 释放寄存器中过期的�?*/
static void expire_old_intervals(LinearScanContext* lsc, int current_instr) {
    for (int r = 0; r < 8; r++) {
        /* 严格小于才释放: end 表示“最后使用指令的序号”(含该点),
         * 在 end 处该值仍被使用(如移位计数被下一条指令读取), 不能提前释放。 */
        if (lsc->active_regs[r] >= 0 && lsc->active_reg_end[r] < current_instr) {
            /* 该寄存器中的值已过期，释放它 */
            lsc->active_regs[r] = -1;
            lsc->active_reg_end[r] = -1;
        }
    }
}

/* 在活跃区间中找到end最大的区间索引 */
static int find_longest_interval(LinearScanContext* lsc) {
    int longest_idx = -1;
    int longest_end = -1;
    
    for (int r = k_temp_reg_min; r <= k_temp_reg_max; r++) {
        if (lsc->active_regs[r] >= 0 && lsc->active_reg_end[r] > longest_end) {
            longest_end = lsc->active_reg_end[r];
            longest_idx = r;
        }
    }
    
    return longest_idx;
}

static bool interval_fits_regs(LinearScanContext* lsc, int start_reg, int size, int current_start) {
    if (!lsc || size <= 0) return false;
    if (start_reg < k_temp_reg_min) return false;
    if (start_reg + size - 1 > k_temp_reg_max) return false;

    for (int i = 0; i < size; i++) {
        int reg = start_reg + i;
        if (reg >= 8) return false;
        if (lsc->active_regs[reg] >= 0 && lsc->active_reg_end[reg] >= current_start) {
            return false;
        }
    }
    return true;
}

static void occupy_interval_regs(LinearScanContext* lsc, LiveInterval* interval, int start_reg) {
    if (!lsc || !interval || start_reg < 0) return;
    interval->reg = start_reg;
    for (int i = 0; i < interval->size && start_reg + i < 8; i++) {
        lsc->active_regs[start_reg + i] = interval->val;
        lsc->active_reg_end[start_reg + i] = interval->end;
    }
}

static int find_reusable_spill_slot(SpillSlotInfo* slots, int slot_count,
                                    int size, SectionKind kind, int start) {
    for (int i = 0; i < slot_count; i++) {
        if (slots[i].size != size) continue;
        if (slots[i].kind != kind) continue;
        if (slots[i].end < start) return i;
    }
    return -1;
}

static unsigned int c51_call_instr_clobber(C51GenContext* genctx, Func* current, Instr* ins) {
    if (!ins || !ins->labels || ins->labels->len < 1) return 0xFF;
    const char* fname = (const char*)list_get(ins->labels, 0);
    bool indirect = ins->labels->len > 1 &&
                    strcmp((const char*)list_get(ins->labels, 1), "indirect") == 0;
    if (indirect || !fname) return 0xFF;
    if (fname[0] == '?') {
        if (strstr(fname, "IMUL") || strstr(fname, "UIDIV") || strstr(fname, "SIDIV"))
            return 0xF3;
        return 0xFF;
    }
    const char* key = (fname[0] == '@') ? fname + 1 : fname;
    if (current && current->name && strcmp(current->name, key) == 0) return 0xFF;
    if (!genctx || !genctx->func_clobber) return 0xFF;
    int* cm = (int*)dict_get(genctx->func_clobber, key);
    if (!cm) return 0xFF;
    unsigned int mask = (unsigned int)(*cm);
    if (ins->is_variadic) return 0xFF;
    /* 返回寄存器总是可能被覆盖 */
    mask |= 0xC0; /* R6/R7 */
    Func* callee = NULL;
    if (genctx->unit && genctx->unit->funcs) {
        for (Iter it = list_iter(genctx->unit->funcs); !iter_end(it);) {
            Func* f = iter_next(&it);
            if (f && f->name && strcmp(f->name, key) == 0) { callee = f; break; }
        }
    }
    if (callee && callee->param_types) {
        int s1 = 0, s2 = 0, s3 = 0, s4 = 0;
        for (Iter pit = list_iter(callee->param_types); !iter_end(pit);) {
            Ctype* pt = iter_next(&pit);
            int sz = pt ? c51_abi_type_size(pt) : 2;
            if (sz == 1) {
                static const int r1[] = {7, 5, 3};
                if (s1 < 3) mask |= 1u << r1[s1];
                else return 0xFF;
                s1++;
            } else if (sz == 2) {
                static const int rh[] = {6, 4, 2};
                static const int rl[] = {7, 5, 3};
                if (s2 < 3) mask |= (1u << rh[s2]) | (1u << rl[s2]);
                else return 0xFF;
                s2++;
            } else {
                return 0xFF;
            }
        }
    } else {
        /* 无 param_types 信息: 按参数个数保守占用 R4-R7/R2-R3 */
        int nargs = ins->args ? ins->args->len : 0;
        if (nargs > 0) mask |= 0xC0;
        if (nargs > 1) mask |= 0x30;
        if (nargs > 2) mask |= 0x0C;
        if (nargs > 3) return 0xFF;
    }
    return mask;
}

static unsigned int interval_call_clobber_mask(Func* func, C51GenContext* genctx, int start, int end) {
    unsigned int mask = 0;
    if (!func || end <= start) return 0;

    int instr_idx = 0;
    for (Iter bit = list_iter(func->blocks); !iter_end(bit);) {
        Block* block = iter_next(&bit);

        for (int pass = 0; pass < 2; pass++) {
            List* lst = (pass == 0) ? block->phis : block->instrs;
            if (!lst) continue;

            for (Iter it = list_iter(lst); !iter_end(it);) {
                Instr* ins = iter_next(&it);
                if (!ins) continue;

                if (instr_idx > start && instr_idx < end) {
                    if (ins->op == IROP_CALL) {
                        mask |= c51_call_instr_clobber(genctx, func, ins);
                    } else if (ins->op == IROP_MUL) {
                        int op_size = ins->type ? c51_abi_type_size(ins->type) : 1;
                        if (op_size >= 3) mask |= 0xFF;
                        else if (op_size == 2) mask |= 0xF3;
                    } else if (ins->op == IROP_DIV || ins->op == IROP_MOD) {
                        int op_size = ins->type ? c51_abi_type_size(ins->type) : 1;
                        if (op_size >= 3) mask |= 0xFF;
                        else if (op_size == 2) mask |= 0xF3;
                        else mask |= 0x07;
                    }
                }

                instr_idx++;
            }
        }
    }
    return mask;
}

static bool interval_crosses_call(Func* func, C51GenContext* genctx, int start, int end) {
    return interval_call_clobber_mask(func, genctx, start, end) != 0;
}

static bool interval_reg_range_clobbered(unsigned int clobber, int reg, int size) {
    if (reg < 0 || size <= 0) return false;
    for (int i = 0; i < size; i++)
        if (reg + i < 8 && (clobber & (1u << (reg + i)))) return true;
    return false;
}

/* 内置 libc 函数: 溢出槽/参数影子槽走 XDATA, 避免与主程序共享 80B IRAM */
static bool c51_func_is_libc(C51GenContext* genctx) {
    return genctx && genctx->current_func && genctx->current_func->from_builtin_libc;
}

static const char* ensure_local_value_symbol(C51GenContext* genctx, const char* name, int size, SectionKind use_kind) {
    if (!genctx || !genctx->obj || !name || size <= 0) return NULL;

    if (c51_func_is_libc(genctx) && (use_kind == SEC_DATA || use_kind == SEC_IDATA))
        use_kind = SEC_XDATA;
    if ((use_kind == SEC_DATA || use_kind == SEC_IDATA) &&
        c51_iram_used(genctx) + size > 80) {
        use_kind = SEC_XDATA;
    }
    const char* sec_name = "?DT?";
    if (use_kind == SEC_IDATA) sec_name = "?ID?";
    else if (use_kind == SEC_XDATA) sec_name = "?XD?";

    /* Reuse existing section to avoid creating multiple IDATA sections per ObjFile.
     * The linker's ensure_out_section reserves the first 40 bytes of the merged
     * IDATA section (covering register bank 0x00-0x07, stack 0x08-0x0F,
     * available 0x10-0x1F, DIV/MUL scratch 0x20-0x27).
     * Per-ObjFile sections start at offset 0 within the ObjFile; the linker
     * adds the output-section base (40) when mapping symbols to final addresses.
     * Therefore we do NOT add any padding here -- it would double-count. */
    int sec_idx = obj_find_or_add_section(genctx->obj, sec_name, use_kind, 1);
    Section* sec = obj_get_section(genctx->obj, sec_idx);
    int offset = sec->size;
    section_append_zeros(sec, size);
    obj_add_symbol(genctx->obj, name, SYM_DATA, sec_idx, offset, size, SYM_FLAG_LOCAL);
    return name;
}

static int instr_pos_in_block(Block* blk, Instr* target) {
    if (!blk || !target) return -1;
    int pos = 0;
    if (blk->phis) {
        for (Iter it = list_iter(blk->phis); !iter_end(it);) {
            Instr* ins = iter_next(&it);
            if (ins == target) return pos;
            pos++;
        }
    }
    if (blk->instrs) {
        for (Iter it = list_iter(blk->instrs); !iter_end(it);) {
            Instr* ins = iter_next(&it);
            if (ins == target) return pos;
            pos++;
        }
    }
    return -1;
}

static bool instr_uses_value_any(Instr* ins, ValueName val) {
    if (!ins || !ins->args || val <= 0) return false;
    for (int i = 0; i < ins->args->len; i++) {
        ValueName* p = (ValueName*)list_get(ins->args, i);
        if (p && *p == val) return true;
    }
    return false;
}

/* 自环（旋转后单块循环）phi 归并安全检查:
 * src_def 与 phi header 在同一块；要求该块内 dst_val 的所有使用都在 src_def 之前
 * (或就是 src_def 自身读取)，且其它块/phi 不再引用 dst_val。 */
static bool same_block_phi_coalesce_safe(Func* f, Block* blk, Instr* phi,
                                         ValueName dst_val, Instr* src_def) {
    if (!f || !blk || !phi || !src_def) return false;
    int src_pos = instr_pos_in_block(blk, src_def);
    if (src_pos < 0) return false;
    for (Iter bit = list_iter(f->blocks); !iter_end(bit);) {
        Block* ub = iter_next(&bit);
        if (!ub) continue;
        if (ub->phis) {
            for (Iter it = list_iter(ub->phis); !iter_end(it);) {
                Instr* u = iter_next(&it);
                if (!u || u == phi) continue;
                if (instr_uses_value_any(u, dst_val)) return false;
            }
        }
        if (ub->instrs) {
            for (Iter it = list_iter(ub->instrs); !iter_end(it);) {
                Instr* u = iter_next(&it);
                if (!u || !instr_uses_value_any(u, dst_val)) continue;
                if (ub != blk) return false;
                int upos = instr_pos_in_block(blk, u);
                if (upos < 0) return false;
                if (upos > src_pos) return false;
                if (upos == src_pos && u != src_def) return false;
            }
        }
    }
    return true;
}

/* phi 归并冲突消解: 若与 src 区间重叠的 other 正在使用 dst_reg,
 * 尝试把 other 迁移到一个空闲寄存器对, 而不是放弃归并。 */
static bool relocate_interval_for_coalesce(LinearScanContext* lsc, C51GenContext* genctx,
                                           int other_idx, int src_iv, int dst_iv,
                                           int dst_reg, int dst_size) {
    if (!lsc || !lsc->intervals || !genctx) return false;
    LiveInterval* o = &lsc->intervals[other_idx];
    if (o->is_param) return false;
    if (o->size <= 0 || o->size > 8) return false;
    bool busy[8] = {false};
    for (int j = 0; j < dst_size && dst_reg + j < 8; j++) busy[dst_reg + j] = true;
    for (int j = 0; j < lsc->interval_count; j++) {
        /* 不跳过 src_iv: src 尚未确定能归并到 dst_reg, 不能把它当前占用的
         * 寄存器当成空闲 (否则归并失败时 other 会与 src 撞车) */
        if (j == other_idx || j == dst_iv) continue;
        LiveInterval* other = &lsc->intervals[j];
        if (other->val <= 0) continue;
        if (other->reg < 0 || other->reg == SPILL_REG || other->reg == ACC_REG) continue;
        if (other->end <= o->start || other->start >= o->end) continue;
        for (int ri = 0; ri < other->size && other->reg + ri < 8; ri++)
            busy[other->reg + ri] = true;
    }
    /* 迁入的目标寄存器不能在被调用者破坏的范围内 (区间跨 call 时) */
    unsigned int o_clobber = 0;
    if (genctx->current_func)
        o_clobber = interval_call_clobber_mask(genctx->current_func, genctx, o->start, o->end);
    const int* rorder = alloc_order_for_interval(o);
    for (int oi = 0; oi < 8; oi++) {
        int r = rorder[oi];
        if (r < k_temp_reg_min || r + o->size - 1 > k_temp_reg_max) continue;
        if (interval_reg_range_clobbered(o_clobber, r, o->size)) continue;
        bool ok = true;
        for (int ri = 0; ri < o->size; ri++) {
            if (r + ri < 0 || r + ri >= 8 || busy[r + ri]) { ok = false; break; }
        }
        if (!ok) continue;
        o->reg = r;
        if (genctx->value_to_reg) {
            char* k = int_to_key(o->val);
            int* rp = malloc(sizeof(int));
            *rp = r;
            dict_put(genctx->value_to_reg, k, rp);
        }
        return true;
    }
    return false;
}

static void coalesce_phi_registers(LinearScanContext* lsc, C51GenContext* genctx) {
    if (genctx && genctx->current_func && genctx->value_to_reg) {
        Func* coalesce_func = genctx->current_func;

        /* Build val -> interval index map for fast lookup */
        const int kMaxVal = 1000000;
        int* val_iv_map = malloc(sizeof(int) * kMaxVal);
        for (int i = 0; i < kMaxVal; i++) val_iv_map[i] = -1;
        for (int i = 0; i < lsc->interval_count; i++) {
            LiveInterval* iv = &lsc->intervals[i];
            if (iv->val > 0 && iv->val < kMaxVal) val_iv_map[iv->val] = i;
        }

        for (Iter bit = list_iter(coalesce_func->blocks); !iter_end(bit);) {
            Block* blk = iter_next(&bit);
            if (!blk || !blk->phis) continue;

            for (Iter pit = list_iter(blk->phis); !iter_end(pit);) {
                Instr* phi = iter_next(&pit);
                if (!phi || phi->op != IROP_PHI || !phi->args) continue;

                int dst_val = phi->dest;
                if (dst_val <= 0 || dst_val >= kMaxVal) continue;

                /* Get destination register */
                int dst_iv = val_iv_map[dst_val];
                if (dst_iv < 0) continue;
                int dst_reg = lsc->intervals[dst_iv].reg;
                int dst_size = lsc->intervals[dst_iv].size;
                if (dst_reg < 0 || dst_reg == SPILL_REG) continue;

                /* For each source of this phi */
                for (int ai = 0; ai < phi->args->len; ai++) {
                    ValueName* psrc = list_get(phi->args, ai);
                    if (!psrc || *psrc <= 0 || *psrc >= kMaxVal) continue;
                    int src_val = *psrc;

                    Instr* src_def = find_def_instr_in_func(coalesce_func, src_val);
                    if (src_def && src_def->op == IROP_PARAM) continue;

                    int src_iv = val_iv_map[src_val];
                    if (src_iv < 0) continue;
                    int src_reg = lsc->intervals[src_iv].reg;
                    if (src_reg == dst_reg) continue;              /* already same */
                    if (src_reg < 0 && src_reg != SPILL_REG) continue; /* no interval (but allow SPILL_REG = -3) */
                    /* Allow coalescing even if src is spilled (src_reg == SPILL_REG):
                     * if the phi dst has a register and src is spilled, we can
                     * rebind src to dst_reg to eliminate the spill. */
                    if (lsc->intervals[src_iv].size != dst_size) continue; /* size mismatch */

                    /* Check: does rebinding src to dst_reg cause any conflict?
                     * A conflict exists if there is another value (≠ src_val)
                     * whose live interval overlaps src's interval AND uses dst_reg.
                     *
                     * NOTE: we must also check dst_val itself: if phi-dst and
                     * phi-src have overlapping live ranges (common in loops where
                     * the source is the loop-carried update and the dest is the
                     * loop variable), coalescing would make them alias the same
                     * register while both are alive — a correctness bug. */
                    int src_start = lsc->intervals[src_iv].start;
                    int src_end   = lsc->intervals[src_iv].end;
                    bool conflict = false;

                    /* Check dst_val itself: if src and dst live ranges overlap,
                     * we cannot place src in dst_reg (dst already occupies it).
                     *
                     * EXCEPTION (loop back-edge phi): if src is defined in a block
                     * that comes AFTER the header in linear order (i.e. the loop
                     * back-edge update, e.g. v11 = v3+1 in the loop body), the
                     * overlap is an artifact of the conservative back-edge liveness
                     * fix (we extended dst's interval to the end of the back-edge
                     * block even though dst is never used there).  Physically the
                     * update value only lives in the back-edge block, so dst and
                     * src can safely share the register: src overwrites it in the
                     * back-edge block, and dst reads it at the header entry.
                     */
                    {
                        int dst_start = lsc->intervals[dst_iv].start;
                        int dst_end   = lsc->intervals[dst_iv].end;
                        if (dst_end >= src_start && dst_start <= src_end) {
                            /* 判断 src 是否定义在 header(本 block)之后 —— 回边更新值 */
                            bool src_is_backedge_update = false;
                            if (src_def) {
                                for (Iter bit2 = list_iter(coalesce_func->blocks); !iter_end(bit2);) {
                                    Block* b2 = iter_next(&bit2);
                                    if (!b2 || b2->id <= blk->id) continue; /* 只查 header 之后 */
                                    if (b2->instrs) {
                                        for (Iter i2 = list_iter(b2->instrs); !iter_end(i2);) {
                                            Instr* t = iter_next(&i2);
                                            if (t == src_def) { src_is_backedge_update = true; break; }
                                        }
                                    }
                                    if (b2->phis) {
                                        for (Iter i2 = list_iter(b2->phis); !iter_end(i2);) {
                                            Instr* t = iter_next(&i2);
                                            if (t == src_def) { src_is_backedge_update = true; break; }
                                        }
                                    }
                                    if (src_is_backedge_update) break;
                                }
                            }
                            if (!src_is_backedge_update && src_def) {
                                /* 旋转后的单块自环: src_def 与 phi header 同块 */
                                int same_pos = instr_pos_in_block(blk, src_def);
                                if (same_pos >= 0 &&
                                    same_block_phi_coalesce_safe(coalesce_func, blk, phi,
                                                                 dst_val, src_def)) {
                                    src_is_backedge_update = true;
                                }
                            }
                            /* 回边合并还要求: phi 目的值 dst_val 在回边块里
                             * 于 src_def 之后不再被使用 —— 否则 src 覆盖同一寄存器
                             * 后 dst 的后续使用会读到新值 (82_printf_chain:
                             * v65 = v58+1 与 v66 = offset(...,v58) 同块, 合并后
                             * INC R3 把 v58 改掉)。 */
                            if (src_is_backedge_update && src_def) {
                                for (Iter bit3 = list_iter(coalesce_func->blocks); !iter_end(bit3);) {
                                    Block* b3 = iter_next(&bit3);
                                    if (!b3 || !b3->instrs) continue;
                                    bool seen_def = false;
                                    for (Iter i3 = list_iter(b3->instrs); !iter_end(i3);) {
                                        Instr* t = iter_next(&i3);
                                        if (!t) continue;
                                        if (t == src_def) { seen_def = true; continue; }
                                        if (!seen_def) continue;
                                        if (t->args) {
                                            for (int ak = 0; ak < t->args->len; ak++) {
                                                if (*(ValueName*)list_get(t->args, ak) == dst_val) {
                                                    src_is_backedge_update = false;
                                                    break;
                                                }
                                            }
                                        }
                                        if (!src_is_backedge_update) break;
                                    }
                                    if (!src_is_backedge_update) break;
                                }
                            }
                            if (!src_is_backedge_update) {
                                conflict = true;
                            }
                        }
                    }

                    /* 同一边上若有其它 phi 需要读取旧 phi 值 (如 a,b 交换),
                     * 不能把回边更新值合并进旧 phi 的寄存器，否则旧值会被提前覆盖。 */
                    if (!conflict && phi->labels && ai < phi->labels->len) {
                        const char* edge_lbl = (const char*)list_get(phi->labels, ai);
                        for (Iter qit = list_iter(blk->phis); !iter_end(qit) && !conflict;) {
                            Instr* q = iter_next(&qit);
                            if (!q || q == phi || q->op != IROP_PHI || !q->args || !q->labels) continue;
                            int qn = q->labels->len < q->args->len ? q->labels->len : q->args->len;
                            for (int qk = 0; qk < qn; qk++) {
                                const char* ql = (const char*)list_get(q->labels, qk);
                                if (!ql || !edge_lbl || strcmp(ql, edge_lbl) != 0) continue;
                                ValueName qv = *(ValueName*)list_get(q->args, qk);
                                if (qv == dst_val) { conflict = true; break; }
                            }
                        }
                    }

                    /* src 合并进 dst_reg 前: dst_reg 不能在 src 生命周期内被 call 破坏
                     * (先检查再迁移, 避免迁移完成后才发现不能归并) */
                    if (!conflict) {
                        unsigned int src_clobber = interval_call_clobber_mask(
                            coalesce_func, genctx, src_start, src_end);
                        if (interval_reg_range_clobbered(src_clobber, dst_reg, dst_size))
                            conflict = true;
                    }

                    for (int ci = 0; ci < lsc->interval_count && !conflict; ci++) {
                        if (ci == src_iv || ci == dst_iv) continue;
                        LiveInterval* other = &lsc->intervals[ci];
                        if (other->val <= 0) continue;
                        /* Check if other occupies any of dst_reg..dst_reg+dst_size-1 */
                        bool other_uses_dst_reg = false;
                        if (other->reg >= 0 && other->reg != SPILL_REG) {
                            for (int ri = 0; ri < other->size; ri++) {
                                int r = other->reg + ri;
                                for (int dr = 0; dr < dst_size; dr++) {
                                    if (r == dst_reg + dr) { other_uses_dst_reg = true; break; }
                                }
                                if (other_uses_dst_reg) break;
                            }
                        }
                        if (!other_uses_dst_reg) continue;
                        /* Overlap check: [src_start, src_end] vs [other_start, other_end] */
                        if (other->end >= src_start && other->start <= src_end) {
                            if (!relocate_interval_for_coalesce(lsc, genctx, ci, src_iv, dst_iv,
                                                               dst_reg, dst_size)) {
                                conflict = true;
                            }
                        }
                    }

                    if (!conflict) {
                        /* Safe to rebind: change src_val's register to dst_reg.
                         * If src was spilled, also remove its spill slot mapping. */
                        bool was_spilled = (lsc->intervals[src_iv].reg == SPILL_REG);
                        lsc->intervals[src_iv].reg = dst_reg;
                        lsc->intervals[src_iv].spill_slot = -1;
                        /* Also update value_to_reg dict */
                        char* k = int_to_key(src_val);
                        int* rp = malloc(sizeof(int));
                        *rp = dst_reg;
                        dict_put(genctx->value_to_reg, k, rp);
                        /* If it was spilled, also remove it from value_to_spill */
                        if (was_spilled && genctx->value_to_spill) {
                            char* ks = int_to_key(src_val);
                            dict_put(genctx->value_to_spill, ks, NULL);
                        }
                    }
                }
            }
        }
        free(val_iv_map);
    }

}

static void second_pass_allocate_spills(LinearScanContext* lsc, C51GenContext* genctx) {
    for (int i = 0; i < lsc->interval_count; i++) {
        LiveInterval* iv = &lsc->intervals[i];
        if (iv->reg != SPILL_REG) continue;
        if (iv->is_param) continue;
        unsigned int clobber_mask = 0;
        if (genctx && genctx->current_func)
            clobber_mask = interval_call_clobber_mask(genctx->current_func, genctx, iv->start, iv->end);
        if (iv->size <= 0 || iv->size > 8) continue;

        /* Build a bitmask of registers that conflict with this interval */
        bool reg_busy[8] = {false};
        for (int j = 0; j < lsc->interval_count; j++) {
            if (j == i) continue;
            LiveInterval* other = &lsc->intervals[j];
            if (other->reg < 0 || other->reg == SPILL_REG) continue;
            /* Check interval overlap: use non-strict (<=) inequality so that
             * an interval ending at X and one starting at X do NOT conflict
             * (the first value is fully consumed before the second is produced
             * in the same instruction position). */
            if (other->end <= iv->start || other->start >= iv->end) continue;
            /* Mark the registers occupied by 'other' as busy */
            for (int ri = 0; ri < other->size && other->reg + ri < 8; ri++) {
                reg_busy[other->reg + ri] = true;
            }
        }

        /* Try to find a free register slot */
        const int* sorder = alloc_order_for_interval(iv);
        for (int oi = 0; oi < 8; oi++) {
            int r = sorder[oi];
            if (r < k_temp_reg_min) continue;
            if (r + iv->size - 1 > k_temp_reg_max) continue;
            if (interval_reg_range_clobbered(clobber_mask, r, iv->size)) continue;
            bool ok = true;
            for (int ri = 0; ri < iv->size; ri++) {
                if (reg_busy[r + ri]) { ok = false; break; }
            }
            if (!ok) continue;
            /* Assign this register */
            iv->reg = r;
            iv->spill_slot = -1;
            /* Update value_to_reg */
            char* k = int_to_key(iv->val);
            int* rp = malloc(sizeof(int));
            *rp = r;
            dict_put(genctx->value_to_reg, k, rp);
            /* Remove spill mapping */
            if (genctx->value_to_spill) {
                char* ks = int_to_key(iv->val);
                dict_put(genctx->value_to_spill, ks, NULL);
            }
            break;
        }
    }

}

/* 执行线性扫描寄存器分配 */
void linscan_allocate(LinearScanContext* lsc, C51GenContext* genctx) {
    if (!lsc || !genctx) return;
    int dbg = cc_getenv("REGDEBUG") != NULL;
    
    /* 创建排序数组 */
    lsc->sorted_intervals = malloc(sizeof(int) * lsc->interval_count);
    for (int i = 0; i < lsc->interval_count; i++) {
        lsc->sorted_intervals[i] = i;
    }
    
    /* 全局变量用于qsort中的比较函数 */
    g_linscan_ctx = lsc;
    g_gen_ctx = genctx;
    
    /* 按start时间排序 */
    qsort(lsc->sorted_intervals, lsc->interval_count, sizeof(int), compare_intervals);
    
    /* 清除活跃寄存器列�?*/
    for (int r = 0; r < 8; r++) {
        lsc->active_regs[r] = -1;
        lsc->active_reg_end[r] = -1;
    }

    SpillSlotInfo* spill_slots = NULL;
    int spill_slot_count = 0;
    int spill_slot_capacity = 0;
    /* 统计信息（用于调�?性能分析�?*/
    int peak_live = 0;
    int spill_count = 0;
    
    /* 处理每个活跃区间 */
    for (int i = 0; i < lsc->interval_count; i++) {
        int idx = lsc->sorted_intervals[i];
        LiveInterval* interval = &lsc->intervals[idx];

        /* 释放过期的�?*/
        expire_old_intervals(lsc, interval->start);

        /* 初始化寄存器为未分配 */
        interval->reg = -1;

        /* 参数值：它们已经被预先分配到参数约定的寄存器 */
        if (interval->is_param) {
            unsigned int clobber_mask = 0;
            if (genctx && genctx->current_func) {
                clobber_mask = interval_call_clobber_mask(genctx->current_func, genctx, interval->start, interval->end);
            }

            char* key = int_to_key(interval->val);
            int* param_reg_ptr = (int*)dict_get(genctx->value_to_reg, key);
            free(key);
            bool param_clobbered = param_reg_ptr &&
                interval_reg_range_clobbered(clobber_mask, *param_reg_ptr, interval->size);
            if (param_clobbered) {
                interval->reg = SPILL_REG;
                if (genctx && genctx->value_to_reg) {
                    int* rptr = malloc(sizeof(int));
                    *rptr = SPILL_REG;
                    char* spill_key = int_to_key(interval->val);
                    dict_put(genctx->value_to_reg, spill_key, rptr);
                }
            } else if (param_reg_ptr) {
                int abi_size = interval->size;
                if (genctx && genctx->value_type) {
                    char* type_key = int_to_key(interval->val);
                    Ctype* type = (Ctype*)dict_get(genctx->value_type, type_key);
                    free(type_key);
                    abi_size = c51_abi_type_size(type);
                }
                interval->reg = *param_reg_ptr;
                if (interval->reg >= 0 && interval->reg < 8) {
                    for (int j = 0; j < abi_size && interval->reg + j < 8; j++) {
                        lsc->active_regs[interval->reg + j] = interval->val;
                        lsc->active_reg_end[interval->reg + j] = interval->end;
                    }
                }
            }
            continue;
        }

        /* CONST values: do not assign a physical register; they will be
           rematerialized as immediate operands whenever needed.
           This avoids wasting registers on constants that span long intervals. */
        if (genctx && genctx->current_func) {
            Instr* cdef = find_def_instr_in_func(genctx->current_func, interval->val);
            if (cdef && cdef->op == IROP_CONST) {
                /* Mark as "no register needed" (-4 = rematerializable CONST).
                   alloc_reg_for_value will return -1 directly for this value,
                   causing emit_const to skip materialization. */
                interval->reg = -4;
                continue;
            }
        }

        /* 返回值寄存器保护：如果是函数返回值，生命周期内禁止分配R7/R6�?*/
        // TODO: 可根据函数返回类型进一步保护R7/R6/R5/R4�?

        unsigned int clobber_mask = 0;
        if (genctx && genctx->current_func) {
            clobber_mask = interval_call_clobber_mask(genctx->current_func, genctx, interval->start, interval->end);
        }

        /* Attempt register allocation.
         * Priority: R0-R5 first (non-ABI temps), then R6-R7 when no call crossing.
         * For 2-byte (int) values, R6:R7 are the canonical pair but we need them
         * for the current function's return value - still allocate here and let
         * the caller handle the move at RET if needed. */
        bool allocated = false;
        if (1) {
            /* First try R0-R5 (prefer lower regs to leave R6/R7 for return) */
            int max_r = k_temp_reg_max;
            if (dbg) {
                fprintf(stderr, "  [linscan] v%d start=%d end=%d size=%d clobber=%02X\n",
                        interval->val, interval->start, interval->end, interval->size, clobber_mask);
                for (int rr = 0; rr < 8; rr++) {
                    if (lsc->active_regs[rr] >= 0)
                        fprintf(stderr, "    active_regs[R%d]=v%d end=%d\n", rr, lsc->active_regs[rr], lsc->active_reg_end[rr]);
                }
            }
            /* 调用返回值优先分配 R6:R7 (或 R7), 避免调用后 MOV 拷贝 */
            bool prefer_ret = false;
            int prefer_r = -1;
            if (genctx && genctx->current_func) {
                Instr* d = find_def_instr_in_func(genctx->current_func, interval->val);
                if (d && d->op == IROP_CALL) {
                    if (interval->size == 2) { prefer_ret = true; prefer_r = 6; }
                    else if (interval->size == 1) { prefer_ret = true; prefer_r = 7; }
                    else if (interval->size == 4) { prefer_ret = true; prefer_r = 4; }
                } else if (d && (d->op == IROP_MUL || d->op == IROP_DIV || d->op == IROP_MOD) &&
                           interval->size == 2) {
                    /* ABI 结果寄存器: MUL/DIV -> R6:R7, MOD -> R4:R5 */
                    prefer_ret = true;
                    prefer_r = (d->op == IROP_MOD) ? 4 : 6;
                }
            }
            if (prefer_ret && prefer_r >= 0) {
                int r = prefer_r;
                if (r >= k_temp_reg_min && r <= max_r &&
                    !(interval->size == 2 && (r & 1)) &&
                    !interval_reg_range_clobbered(clobber_mask, r, interval->size) &&
                    interval_fits_regs(lsc, r, interval->size, interval->start)) {
                    occupy_interval_regs(lsc, interval, r);
                    allocated = true;
                }
            }
            /* 16 位 div/mod 操作数优先分到 helper 约定的寄存器组 */
            if (!allocated && interval->size == 2 && genctx && genctx->current_func) {
                int pref = int_div_pref_base(genctx->current_func, interval->val);
                if (pref >= 0 && pref + 1 <= max_r
                    && !interval_reg_range_clobbered(clobber_mask, pref, 2)
                    && interval_fits_regs(lsc, pref, 2, interval->start)) {
                    occupy_interval_regs(lsc, interval, pref);
                    allocated = true;
                }
            }
            /* 4 字节 MUL 操作数优先分到 helper 约定的寄存器组 */
            if (!allocated && interval->size == 4 && genctx && genctx->current_func) {
                int pref = long_mul_pref_base(genctx->current_func, interval->val);
                if (pref >= 0 && pref + 3 <= max_r
                    && !interval_reg_range_clobbered(clobber_mask, pref, 4)
                    && interval_fits_regs(lsc, pref, 4, interval->start)) {
                    occupy_interval_regs(lsc, interval, pref);
                    allocated = true;
                }
            }
            const int* aorder = alloc_order_for_interval(interval);
            for (int oi = 0; !allocated && oi < 8; oi++) {
                int r = aorder[oi];
                if (r < k_temp_reg_min || r > max_r) continue;
                if (interval->size == 2 && (r & 1)) continue;
                if (interval->size == 3 && (r & 1)) continue;
                if (interval->size == 4 && r != 0 && r != 4) continue;
                if (interval_reg_range_clobbered(clobber_mask, r, interval->size)) continue;
                if (!interval_fits_regs(lsc, r, interval->size, interval->start)) continue;
                occupy_interval_regs(lsc, interval, r);
                allocated = true;
                break;
            }
        }

        /* 如果没有空闲寄存器，直接spill，避免多字节值被部分抢占后破坏布局 */
        if (!allocated) {
                /* 无空寄存器可用：将此区间 spill 到内存（生成一个临�?spill 符号�?*/
                if (genctx) {
                    SectionKind use_kind = genctx->spill_section;
                    if (genctx->spill_use_xdata_for_large && interval->size > 1) {
                        use_kind = SEC_XDATA;
                    }

                    int slot_index = find_reusable_spill_slot(
                        spill_slots, spill_slot_count, interval->size, use_kind, interval->start);

                    const char* slot_name = NULL;
                    int sid = -1;

                    if (slot_index >= 0) {
                        spill_slots[slot_index].end = interval->end;
                        sid = spill_slots[slot_index].id;
                        slot_name = spill_slots[slot_index].name;
                    } else {
                        sid = genctx->next_spill_id++;
                        char buf[64];
                        snprintf(buf, sizeof(buf), "__spill_%d", sid);

                        if (spill_slot_count >= spill_slot_capacity) {
                            spill_slot_capacity = spill_slot_capacity ? spill_slot_capacity * 2 : 16;
                            spill_slots = realloc(spill_slots, sizeof(SpillSlotInfo) * spill_slot_capacity);
                        }

                        spill_slots[spill_slot_count].id = sid;
                        spill_slots[spill_slot_count].size = interval->size;
                        spill_slots[spill_slot_count].end = interval->end;
                        spill_slots[spill_slot_count].kind = use_kind;
                        spill_slots[spill_slot_count].name = strdup(buf);
                        slot_name = spill_slots[spill_slot_count].name;
                        spill_slot_count++;

                        ensure_local_value_symbol(genctx, slot_name, interval->size, use_kind);
                    }

                    /* Write spill slot to value_to_spill only.
                     * Do NOT write to value_to_addr: that dict is filled by
                     * emit_addr() during code generation and maps ptr values
                     * to sbit/SFR names.  Writing "__spill_N" there would
                     * corrupt sbit name lookups (e.g. get_sbit_var_name). */
                    if (dbg) {
                        fprintf(stderr, "  [spill] v%d -> %s (start=%d end=%d reuse=%d)\n",
                                interval->val, slot_name, interval->start, interval->end, slot_index >= 0 ? slot_index : -1);
                    }
                    char* key2 = int_to_key(interval->val);
                    dict_put(genctx->value_to_spill, key2, strdup(slot_name));

                    /* �?value_to_reg 中标记为�?spill（使�?-3 表示�?*/
                    int* rptr = malloc(sizeof(int));
                    *rptr = SPILL_REG;
                    char* key3 = int_to_key(interval->val);
                    dict_put(genctx->value_to_reg, key3, rptr);

                    interval->spill_slot = sid;
                    interval->reg = SPILL_REG; /* 表示溢出 */
                    /* 统计溢出次数 */
                    spill_count++;
                    continue;
                }

                /* 兜底：避免返回负寄存器导致后续错误默认到R7 */
                interval->reg = k_temp_reg_min;
                occupy_interval_regs(lsc, interval, k_temp_reg_min);
        }

        /* 更新当前活跃寄存器数并记录峰值（每个区间处理后） */
        {
            int curr_active = 0;
            for (int rr = 0; rr < 8; rr++) {
                if (lsc->active_regs[rr] >= 0) curr_active++;
            }
            if (curr_active > peak_live) peak_live = curr_active;
        }

    }

    /* 将分配结果存储到value_to_reg字典�?*/
    if (genctx->value_to_reg) {
        for (int i = 0; i < lsc->interval_count; i++) {
            LiveInterval* iv = &lsc->intervals[i];
            
            if (iv->val > 0) {
                /* 跳过参数值，它们已在alloc_param_regs中处理过 */
                if (iv->is_param) {
                    continue;
                }
                
                int* reg_num = malloc(sizeof(int));
                *reg_num = iv->reg;
                
                char* key = int_to_key(iv->val);
                dict_put(genctx->value_to_reg, key, reg_num);
                /* key 已被字典接管 */
            }
        }

        /* 更新当前活跃寄存器数并记录峰�?*/
        int curr_active = 0;
        for (int rr = 0; rr < 8; rr++) {
            if (lsc->active_regs[rr] >= 0) curr_active++;
        }
        if (curr_active > peak_live) peak_live = curr_active;
    }

    for (int i = 0; i < spill_slot_count; i++) {
        free(spill_slots[i].name);
    }
    free(spill_slots);

    /* ============================================================
     * Phi Coalescing: after linear scan, try to eliminate Phi copies
     * by reusing the Phi-dest register for the Phi-source value.
     *
     * For each Phi node:  dest = phi(src_i from pred_i)
     *   If dest and src_i are in different registers, check whether
     *   the src_i interval only lives up to the edge (no other users
     *   conflict with dest's register after src_i's definition ends).
     *   If safe, rebind src_i to the same register as dest.
     * ============================================================ */
    for (int round = 0; round < 3; round++) {
        coalesce_phi_registers(lsc, genctx);
    /* phi 合并后可能释放了 R2-R7: 把仍在 R0:R1 的长期 16 位值(连同共享该
     * 寄存器的 phi 归并组)整体迁出, 让 R0/R1 留给 @R0/@R1 间接寻址。 */
    {
        static const int pair_cands[3] = {4, 2, 6};
        for (int ci = 0; ci < 3; ci++) {
            int new_r = pair_cands[ci];
            bool any = false;
            for (int i = 0; i < lsc->interval_count; i++) {
                LiveInterval* iv = &lsc->intervals[i];
                if (iv->reg != 0 || iv->size != 2) continue;
                if ((iv->end - iv->start) <= 3) continue;
                any = true;
                break;
            }
            if (!any) continue;
            bool ok = true;
            for (int i = 0; i < lsc->interval_count && ok; i++) {
                LiveInterval* iv = &lsc->intervals[i];
                if (iv->reg != 0 || iv->size != 2) continue;
                for (int j = 0; j < lsc->interval_count && ok; j++) {
                    LiveInterval* other = &lsc->intervals[j];
                    if (j == i || other->val <= 0) continue;
                    if (other->reg == 0 && other->size == 2) continue;
                    if (other->reg < 0 || other->reg == SPILL_REG) continue;
                    bool uses_new = false;
                    for (int ri = 0; ri < other->size; ri++) {
                        int rr = other->reg + ri;
                        if (rr == new_r || rr == new_r + 1) { uses_new = true; break; }
                    }
                    if (!uses_new) continue;
                    if (other->end <= iv->start || other->start >= iv->end) continue;
                    ok = false; break;
                }
            }
            if (!ok) continue;
            for (int i = 0; i < lsc->interval_count; i++) {
                LiveInterval* iv = &lsc->intervals[i];
                if (iv->reg != 0 || iv->size != 2) continue;
                iv->reg = new_r;
                if (genctx && genctx->value_to_reg && iv->val > 0) {
                    char* k = int_to_key(iv->val);
                    int* rp = malloc(sizeof(int));
                    if (rp) { *rp = new_r; dict_put(genctx->value_to_reg, k, rp); }
                }
            }
            break;
        }
    }
        second_pass_allocate_spills(lsc, genctx);
    }

    /* DEBUG: print interval allocations */
    if (genctx && genctx->current_func && cc_getenv("REGDEBUG")) {
        fprintf(stderr, "[regalloc] func=%s intervals=%d\n",
            genctx->current_func->name ? genctx->current_func->name : "?",
            lsc->interval_count);
        for (int i = 0; i < lsc->interval_count; i++) {
            LiveInterval* iv = &lsc->intervals[i];
            if (iv->reg == SPILL_REG)
                fprintf(stderr, "  v%d: start=%d end=%d size=%d SPILL\n",
                    iv->val, iv->start, iv->end, iv->size);
            else
                fprintf(stderr, "  v%d: start=%d end=%d size=%d reg=R%d\n",
                    iv->val, iv->start, iv->end, iv->size, iv->reg);
        }
    }

    /* 将最终 interval 快照复制到 genctx, 供指令生成时临时寄存器分配避让 */
    if (genctx->linscan_iv_cap < lsc->interval_count) {
        genctx->linscan_iv_cap = lsc->interval_count;
        genctx->linscan_iv_start = realloc(genctx->linscan_iv_start,
            sizeof(int) * genctx->linscan_iv_cap);
        genctx->linscan_iv_end = realloc(genctx->linscan_iv_end,
            sizeof(int) * genctx->linscan_iv_cap);
        genctx->linscan_iv_reg = realloc(genctx->linscan_iv_reg,
            sizeof(int) * genctx->linscan_iv_cap);
        genctx->linscan_iv_size = realloc(genctx->linscan_iv_size,
            sizeof(int) * genctx->linscan_iv_cap);
        genctx->linscan_iv_val = realloc(genctx->linscan_iv_val,
            sizeof(int) * genctx->linscan_iv_cap);
    }
    genctx->linscan_iv_count = lsc->interval_count;
    for (int i = 0; i < lsc->interval_count; i++) {
        genctx->linscan_iv_start[i] = lsc->intervals[i].start;
        genctx->linscan_iv_end[i] = lsc->intervals[i].end;
        genctx->linscan_iv_reg[i] = lsc->intervals[i].reg;
        genctx->linscan_iv_size[i] = lsc->intervals[i].size;
        genctx->linscan_iv_val[i] = lsc->intervals[i].val;
    }
}
int alloc_reg_for_value(ISelContext* isel, ValueName val, int size) {
    if (!isel || !isel->ctx) return -1;
    const int pressure_reg_max = 7;

    /* -4 表示线性扫描判定为可重物质化 CONST: 不分配物理寄存器。
     * isel_get_value_reg 不会返回 -4, 必须直接查字典, 否则动态分配会
     * 把 CONST 临时放进 R0 并写入 value_to_reg, 后续 phi 边拷贝/合并
     * 会误以为该常量一直驻留在 R0 (79/80/81 循环计数错误根因)。 */
    if (isel->ctx->value_to_reg) {
        char* rk = int_to_key(val);
        int* rp = (int*)dict_get(isel->ctx->value_to_reg, rk);
        free(rk);
        if (rp && *rp == -4) return -1;
    }

    /* 首先检查是否已经被线性扫描分配过 */
    int existing = isel_get_value_reg(isel, val);
    if (existing >= 0 && existing + size - 1 > k_temp_reg_max) {
        existing = -1;
    }
    /* -4 means rematerializable CONST: no physical register, skip dynamic alloc */
    if (existing == -4) return -1;
    if (existing >= 0 || existing == ACC_REG || existing == SPILL_REG) {
        /* If linear scan already assigned a register, ensure the
         * isel context marks those physical registers as busy so
         * temporaries won't clobber them. This prevents reusing a
         * dest register for a temporary immediately after it's used.
         */
        if (existing >= 0 && isel) {
            for (int j = 0; j < size; j++) {
                if (existing + j >= 0 && existing + j < 8) {
                    isel->reg_busy[existing + j] = true;
                    isel->reg_val[existing + j] = val;
                }
            }
        }
        /* 已经在线性扫描中分配了，直接返回 */
        return existing;
    }

    /* Secondary check: if linscan assigned this value to a specific register
     * (stored in value_to_reg dict) but reg_val[] was reset by
     * prepare_reg_state_for_instr, trust the linscan assignment as long as
     * that register block is not currently busy with a DIFFERENT value.
     * This prevents dynamic allocation from picking a lower register (e.g.
     * R0) that happens to be free at this point but is occupied by a live
     * value in a different basic block (e.g. the loop variable in R0). */
    if (isel->ctx->value_to_reg) {
        char* key2 = int_to_key(val);
        int* lscan_ptr = (int*)dict_get(isel->ctx->value_to_reg, key2);
        free(key2);
        if (lscan_ptr && *lscan_ptr >= 0 && *lscan_ptr + size - 1 <= pressure_reg_max) {
            int lscan_reg = *lscan_ptr;
            bool conflicts = false;
            for (int j = 0; j < size; j++) {
                int r = lscan_reg + j;
                if (isel->reg_busy[r] && isel->reg_val[r] != val && isel->reg_val[r] >= 0) {
                    conflicts = true;
                    break;
                }
            }
            if (!conflicts) {
                for (int j = 0; j < size; j++) {
                    isel->reg_busy[lscan_reg + j] = true;
                    isel->reg_val[lscan_reg + j] = val;
                }
                return lscan_reg;
            }
        }
    }

    /* 
     * 如果值还没被分配（existing < 0 且不等于 -2），
     * 尝试在残留的未被占用的寄存器中分�?
     */
    for (int reg = k_temp_reg_min; reg <= k_temp_reg_max; reg++) {
        if (reg + size - 1 > k_temp_reg_max) continue;

        bool available = true;
        for (int j = 0; j < size; j++) {
            if (isel->reg_busy[reg + j]) { available = false; break; }
        }

        if (available) {
            for (int j = 0; j < size; j++) {
                isel->reg_busy[reg + j] = true;
                isel->reg_val[reg + j] = val;
            }

            int* reg_num = malloc(sizeof(int));
            *reg_num = reg;
            char* key = int_to_key(val);
            dict_put(isel->ctx->value_to_reg, key, reg_num);
            return reg;
        }
    }

    for (int reg = k_temp_reg_max + 1; reg <= pressure_reg_max; reg++) {
        if (reg + size - 1 > pressure_reg_max) continue;

        bool available = true;
        for (int j = 0; j < size; j++) {
            if (isel->reg_busy[reg + j]) { available = false; break; }
        }

        if (available) {
            for (int j = 0; j < size; j++) {
                isel->reg_busy[reg + j] = true;
                isel->reg_val[reg + j] = val;
            }

            int* reg_num = malloc(sizeof(int));
            *reg_num = reg;
            char* key = int_to_key(val);
            dict_put(isel->ctx->value_to_reg, key, reg_num);
            return reg;
        }
    }

    /* 兜底：避�?1触发错误默认寄存器路�?*/
    {
        int fallback = k_temp_reg_min;
        for (int j = 0; j < size && (fallback + j) <= k_temp_reg_max; j++) {
            isel->reg_busy[fallback + j] = true;
            isel->reg_val[fallback + j] = val;
        }
        int* reg_num = malloc(sizeof(int));
        *reg_num = fallback;
        char* key = int_to_key(val);
        dict_put(isel->ctx->value_to_reg, key, reg_num);
        return fallback;
    }
}

// 参数寄存器映射表（按参数位置索引 0,1,2�?
static const int regs_size1[] = {7, 5, 3};           // 1字节：R7, R5, R3
static const int regs_size2_high[] = {6, 4, 2};      // 2字节高字节：R6, R4, R2
static const int regs_size2_low[]  = {7, 5, 3};      // 2字节低字节：R7, R5, R3
static const int regs_size3[] = {1, 2, 3};           // 3字节指针：R1,R2,R3（仅�?个参数可用）
static const int regs_size4[] = {4, 5, 6, 7};        // 4字节long/float：R4-R7（仅�?个参数可用）

/**
 * 获取指定位置和大小参数的期望寄存器组
 * @param idx       参数位置�?表示第一个）
 * @param size      参数大小（字节）
 * @param regs_out  输出寄存器数组（需至少能存4个int�?
 * @param count_out 输出寄存器个�?
 * @return          是否有期望的寄存器组（若位置超出或类型不支持返回false�?
 */
static bool get_param_register_set(int idx, int size, int* regs_out, int* count_out) {
    if (size == 1) {                     // char / 1字节指针
        if (idx < 3) {
            regs_out[0] = regs_size1[idx];
            *count_out = 1;
            return true;
        }
    } else if (size == 2) {              // int / 2字节指针
        if (idx < 3) {
            regs_out[0] = regs_size2_high[idx];
            regs_out[1] = regs_size2_low[idx];
            *count_out = 2;
            return true;
        }
    } else if (size == 3) {              // 通用指针
        if (idx == 0) {                  // 仅第一个参数可用寄存器
            memcpy(regs_out, regs_size3, sizeof(regs_size3));
            *count_out = 3;
            return true;
        }
    } else if (size == 4) {              // long / float
        if (idx == 0) {                  // 仅第一个参数可用寄存器
            memcpy(regs_out, regs_size4, sizeof(regs_size4));
            *count_out = 4;
            return true;
        }
    }
    return false;
}

/* 将参数降级为内存传递：创建 __param_F_N 符号并写入 value_to_addr/value_to_reg */
static void spill_param_to_memory(C51GenContext* gen, Func* f,
                                  const char* param_name, int param_pos, int size) {
    char buf[128];
    snprintf(buf, sizeof(buf), "__param_%s_%d", f->name, param_pos);
    char* name = strdup(buf);

    /* 找到对应 PARAM 指令 */
    Instr* param_ins = NULL;
    if (f->entry && f->entry->instrs) {
        for (Iter it = list_iter(f->entry->instrs); !iter_end(it);) {
            Instr* ii = iter_next(&it);
            if (ii && ii->op == IROP_PARAM && ii->labels && ii->labels->len > 0) {
                const char* nm = list_get(ii->labels, 0);
                if (nm && strcmp(nm, param_name) == 0) { param_ins = ii; break; }
            }
        }
    }
    if (!param_ins) { free(name); return; }

    char* key = int_to_key(param_ins->dest);
    dict_put(gen->value_to_addr, key, name);
    int* rptr = malloc(sizeof(int)); *rptr = SPILL_REG;
    char* k2 = int_to_key(param_ins->dest);
    dict_put(gen->value_to_reg, k2, rptr);

    if (gen->obj) {
        SectionKind use_kind = gen->spill_section;
        if (gen->spill_use_xdata_for_large && size > 1) use_kind = SEC_XDATA;
        if (c51_func_is_libc(gen) && (use_kind == SEC_DATA || use_kind == SEC_IDATA))
            use_kind = SEC_XDATA;
        if ((use_kind == SEC_DATA || use_kind == SEC_IDATA) &&
            c51_iram_used(gen) + size > 80) {
            use_kind = SEC_XDATA;
        }
        const char* sec_name = "?DT?";
        if (use_kind == SEC_IDATA) sec_name = "?ID?";
        else if (use_kind == SEC_XDATA) sec_name = "?XD?";
        /* Reuse existing section (linker handles the 40-byte IDATA reserve). */
        int sec_idx = obj_find_or_add_section(gen->obj, sec_name, use_kind, 1);
        Section* sec = obj_get_section(gen->obj, sec_idx);
        int offset = sec->size;
        section_append_zeros(sec, size);
        obj_add_symbol(gen->obj, name, SYM_DATA, sec_idx, offset, size, SYM_FLAG_LOCAL);
    }
}

static void ensure_param_shadow_slot(C51GenContext* gen, Func* f,
                                     Instr* param_ins, int param_pos, int size,
                                     bool addressable) {
    if (!gen || !f || !param_ins || size <= 0) return;

    char buf[128];
    snprintf(buf, sizeof(buf), "__arg_%s_%d", f->name, param_pos);

    SectionKind use_kind = gen->spill_section;
    if (gen->spill_use_xdata_for_large && size > 1) use_kind = SEC_XDATA;
    ensure_local_value_symbol(gen, buf, size, use_kind);

    char* key = int_to_key(param_ins->dest);
    if (addressable) {
        dict_put(gen->value_to_addr, key, strdup(buf));
    } else {
        dict_put(gen->value_to_spill, key, strdup(buf));
    }
}

/**
 * 为函数参数分配寄存器（遵循Keil C51约定）
 */
void alloc_param_regs(ISelContext* isel, Func* f) {
    if (!f->params || !f->param_types) return;

    int n = list_len(f->params);
    if (n == 0) return;

    bool used_regs[8] = {false};          // 跟踪已分配的寄存�?
    /* 为避免不同大小的参数互相“挤占”导致语义上首个 int 未落�?R6:R7�?
     * 我们按参数大小类别维护独立的索引�?
     *  - size1_idx: 第几�?1 字节参数
     *  - size2_idx: 第几�?2 字节参数
     *  - size3_idx: 第几�?3 字节参数
     *  - size4_idx: 第几�?4 字节参数
     * 这样分配时会保证 "第一�?2 字节参数" 始终使用 R6:R7（若可用）�?
     */
    int size1_idx = 0, size2_idx = 0, size3_idx = 0, size4_idx = 0;
    /* 无函数调用的叶子函数: 参数不需要跨调用保存, 非取地址参数可省略 __arg_ 影子槽与入口存储 */
    bool func_has_call = false;
    if (f->blocks) {
        for (Iter bbit = list_iter(f->blocks); !iter_end(bbit) && !func_has_call;) {
            Block* blk = iter_next(&bbit);
            if (!blk || !blk->instrs) continue;
            for (Iter iit = list_iter(blk->instrs); !iter_end(iit);) {
                Instr* ii = iter_next(&iit);
                if (ii && (ii->op == IROP_CALL || ii->op == IROP_MUL ||
                           ii->op == IROP_DIV || ii->op == IROP_MOD)) {
                    func_has_call = true; break; /* 可能 LCALL ?C? 库例程 */
                }
            }
        }
    }
    Iter pit = list_iter(f->params);
    Iter tit = list_iter(f->param_types);

    // 遍历所有参数（按声明顺序），但为每个大小类别计算位置索�?
    int param_pos = 0;
    while (!iter_end(pit) && !iter_end(tit)) {
        char* param_name = iter_next(&pit);
        Ctype* param_type = iter_next(&tit);
        if (!param_name || !param_type) continue;

        int size = c51_abi_type_size(param_type);  // ABI 视角下的参数字节�?
        int expected_regs[4];
        int reg_count;

        int class_idx = 0;
        if (size == 1) { class_idx = size1_idx; }
        else if (size == 2) { class_idx = size2_idx; }
        else if (size == 3) { class_idx = size3_idx; }
        else if (size == 4) { class_idx = size4_idx; }

        // 获取期望的寄存器组（按该大小类别的序号）
        bool has_regs = get_param_register_set(class_idx, size, expected_regs, &reg_count);
        if (!has_regs) {
            /* 该大小类别的此序号没有可用寄存器组，降级为内存传递 */
            if (isel && isel->ctx)
                spill_param_to_memory(isel->ctx, f, param_name, param_pos, size);
            param_pos++;
            continue;
        }

        // 检查期望寄存器组是否全部空�?
        bool all_free = true;
        for (int j = 0; j < reg_count; j++) {
            if (used_regs[expected_regs[j]]) {
                all_free = false;
                break;
            }
        }

        if (!all_free) {
            /* 冲突：将该参数降级为内存传递 */
            if (isel && isel->ctx)
                spill_param_to_memory(isel->ctx, f, param_name, param_pos, size);
            param_pos++;
            continue;
        }

        // 找到对应的PARAM指令（按参数名匹配）
        Instr* param_ins = NULL;
        if (f->entry && f->entry->instrs) {
            for (Iter it = list_iter(f->entry->instrs); !iter_end(it);) {
                Instr* ins = iter_next(&it);
                if (ins && ins->op == IROP_PARAM && ins->labels && ins->labels->len > 0) {
                    const char* name = list_get(ins->labels, 0);
                    if (name && strcmp(name, param_name) == 0) {
                        param_ins = ins;
                        break;
                    }
                }
            }
        }

        if (param_ins) {
            // 分配寄存器：将期望组全部标记为占�?
            for (int j = 0; j < reg_count; j++) {
                int r = expected_regs[j];
                used_regs[r] = true;
            }

            if (size <= 2 && isel && isel->ctx) {
                /* Check if this parameter needs to be addressable (any ADDR @param_name used).
                   If not, keep it in registers �?no __arg_N memory slot needed. */
                bool param_needs_addr = false;
                if (f->blocks) {
                    for (Iter bbit = list_iter(f->blocks); !iter_end(bbit) && !param_needs_addr;) {
                        Block *blk = iter_next(&bbit);
                        if (!blk || !blk->instrs) continue;
                        for (Iter iit2 = list_iter(blk->instrs); !iter_end(iit2) && !param_needs_addr;) {
                            Instr *ii = iter_next(&iit2);
                            if (!ii || ii->op != IROP_ADDR || !ii->labels || ii->labels->len == 0) continue;
                            const char *lbl = list_get(ii->labels, 0);
                            if (!lbl) continue;
                            const char *lbl_name = (lbl[0] == '@') ? lbl + 1 : lbl;
                            if (strcmp(lbl_name, param_name) == 0) param_needs_addr = true;
                        }
                    }
                }

                if (param_needs_addr) {
                    C51GenContext* gen = isel->ctx;
                    char buf[128];
                    snprintf(buf, sizeof(buf), "__arg_%s_%d", f->name, param_pos);
                    ensure_param_shadow_slot(gen, f, param_ins, param_pos, size, true);

                    int* reg_num = malloc(sizeof(int));
                    *reg_num = SPILL_REG;
                    char* reg_key = int_to_key(param_ins->dest);
                    dict_put(gen->value_to_reg, reg_key, reg_num);

                    if (size == 1) {
                        emit_store_symbol_byte(isel, buf, 0, isel_reg_name(expected_regs[0]), NULL);
                    } else {
                        emit_store_symbol_byte(isel, buf, 0, isel_reg_name(expected_regs[1]), NULL);
                        emit_store_symbol_byte(isel, buf, 1, isel_reg_name(expected_regs[0]), NULL);
                    }
                } else {
                    C51GenContext* gen = isel->ctx;
                    if (func_has_call) {
                        char buf[128];
                        snprintf(buf, sizeof(buf), "__arg_%s_%d", f->name, param_pos);
                        ensure_param_shadow_slot(gen, f, param_ins, param_pos, size, false);
                        if (size == 1) {
                            emit_store_symbol_byte(isel, buf, 0, isel_reg_name(expected_regs[0]), NULL);
                        } else {
                            emit_store_symbol_byte(isel, buf, 0, isel_reg_name(expected_regs[1]), NULL);
                            emit_store_symbol_byte(isel, buf, 1, isel_reg_name(expected_regs[0]), NULL);
                        }
                    }

                    /* No address taken: keep parameter in registers */
                    for (int j = 0; j < reg_count; j++) {
                        int r = expected_regs[j];
                        isel->reg_busy[r] = true;
                        isel->reg_val[r] = param_ins->dest;
                    }
                    int* reg_num = malloc(sizeof(int));
                    *reg_num = expected_regs[0];
                    char* key = int_to_key(param_ins->dest);
                    dict_put(isel->ctx->value_to_reg, key, reg_num);
                }
            } else if (size == 4 && isel && isel->ctx && reg_count == 4) {
                C51GenContext* gen = isel->ctx;
                bool param_needs_addr = false;
                if (f->blocks) {
                    for (Iter bbit = list_iter(f->blocks); !iter_end(bbit) && !param_needs_addr;) {
                        Block *blk = iter_next(&bbit);
                        if (!blk || !blk->instrs) continue;
                        for (Iter iit2 = list_iter(blk->instrs); !iter_end(iit2) && !param_needs_addr;) {
                            Instr *ii = iter_next(&iit2);
                            if (!ii || ii->op != IROP_ADDR || !ii->labels || ii->labels->len == 0) continue;
                            const char *lbl = list_get(ii->labels, 0);
                            if (!lbl) continue;
                            const char *lbl_name = (lbl[0] == '@') ? lbl + 1 : lbl;
                            if (strcmp(lbl_name, param_name) == 0) param_needs_addr = true;
                        }
                    }
                }
                if (param_needs_addr || func_has_call) {
                    char buf[128];
                    snprintf(buf, sizeof(buf), "__arg_%s_%d", f->name, param_pos);
                    ensure_param_shadow_slot(gen, f, param_ins, param_pos, size, param_needs_addr);
                    for (int bi = 0; bi < 4; bi++) {
                        emit_store_symbol_byte(isel, buf, bi, isel_reg_name(expected_regs[bi]),
                                               (bi == 0) ? NULL : NULL);
                    }
                    if (param_needs_addr) {
                        int* reg_num = malloc(sizeof(int));
                        *reg_num = SPILL_REG;
                        char* key = int_to_key(param_ins->dest);
                        dict_put(gen->value_to_reg, key, reg_num);
                        goto param4_done;
                    }
                }
                for (int j = 0; j < 4; j++) {
                    int r = expected_regs[j];
                    isel->reg_busy[r] = true;
                    isel->reg_val[r] = param_ins->dest;
                }
                {
                    int* reg_num = malloc(sizeof(int));
                    *reg_num = expected_regs[0];
                    char* key = int_to_key(param_ins->dest);
                    dict_put(isel->ctx->value_to_reg, key, reg_num);
                }
            param4_done: ;
            }
        }

        // 增加对应大小类别的索�?
        if (size == 1) size1_idx++;
        else if (size == 2) size2_idx++;
        else if (size == 3) size3_idx++;
        else if (size == 4) size4_idx++;
        param_pos++;
    }
}
