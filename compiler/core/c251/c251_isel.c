#include "c251_isel.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void wr_name(char *buf, size_t n, int wr) {
    snprintf(buf, n, "WR%d", wr);
}

void isel_emit(ISelContext* isel, const char* op, const char* arg1, const char* arg2) {
    if (!isel || !op) return;
    if (getenv("C251_DEBUG_ISEL")) {
        fprintf(stderr, "[isel] %s %s %s\n", op, arg1 ? arg1 : "", arg2 ? arg2 : "");
    }
    AsmInstr *ai = calloc(1, sizeof(AsmInstr));
    ai->op = strdup(op);
    ai->args = make_list();
    if (arg1) list_push(ai->args, strdup(arg1));
    if (arg2) list_push(ai->args, strdup(arg2));
    list_push(isel->sec->asminstrs, ai);
}

int isel_value_reg(C251GenContext* ctx, ValueName val) {
    if (!ctx || val < 0) return -1;
    char *k = c251_key(val);
    int *r = (int*)dict_get(ctx->value_to_reg, k);
    free(k);
    return r ? *r : -1;
}

/* obj 中是否已存在同名符号（全局变量/已分配的局部槽） */
static int c251_obj_has_sym(ObjFile *obj, const char *name) {
    if (!obj || !name) return 0;
    for (Iter it = list_iter(obj->symbols); !iter_end(it);) {
        Symbol *s = iter_next(&it);
        if (s && s->name && strcmp(s->name, name) == 0) return 1;
    }
    return 0;
}

/* ============================================================
 * 简单 liveness（M2）：
 *  - global_live：跨块活值（PHI 参数 / 出现在 ≥2 块）永不释放
 *  - 块内：从当前位置 pos（含）往后无使用 → 可释放
 * ============================================================ */

typedef struct LiveInfo { int cnt; int last_block; } LiveInfo;

/* 预扫描（isel_function）：统计每个值出现的不同块数；PHI 参数强制跨块活 */
static Dict* compute_global_live(Func* func) {
    Dict *d = make_dict(NULL);
    int block_id = 0;
    for (Iter bit = list_iter(func->blocks); !iter_end(bit);) {
        Block *blk = iter_next(&bit);
        /* 块内指令 args 使用 */
        for (Iter iit = list_iter(blk->instrs); !iter_end(iit);) {
            Instr *ins = iter_next(&iit);
            if (!ins || !ins->args) continue;
            for (Iter ait = list_iter(ins->args); !iter_end(ait);) {
                ValueName *ap = iter_next(&ait);
                if (!ap || *ap < 0) continue;
                char *k = c251_key(*ap);
                LiveInfo *li = (LiveInfo*)dict_get(d, k);
                if (!li) { li = calloc(1, sizeof(LiveInfo)); li->last_block = -1; dict_put(d, k, li); }
                else free(k);
                if (li->last_block != block_id) { li->last_block = block_id; li->cnt++; }
            }
            /* 块内指令 dest 定义：定义块+使用块 ≥2 → 跨块活（防跨块值被死值释放） */
            if (ins->dest >= 0) {
                char *k = c251_key(ins->dest);
                LiveInfo *li = (LiveInfo*)dict_get(d, k);
                if (!li) { li = calloc(1, sizeof(LiveInfo)); li->last_block = -1; dict_put(d, k, li); }
                else free(k);
                if (li->last_block != block_id) { li->last_block = block_id; li->cnt++; }
            }
        }
        /* PHI 参数：无条件跨块活（cnt=2 哨兵） */
        for (Iter pit = list_iter(blk->phis); !iter_end(pit);) {
            Instr *phi = iter_next(&pit);
            if (!phi || !phi->args) continue;
            for (Iter ait = list_iter(phi->args); !iter_end(ait);) {
                ValueName *ap = iter_next(&ait);
                if (!ap || *ap < 0) continue;
                char *k = c251_key(*ap);
                LiveInfo *li = (LiveInfo*)dict_get(d, k);
                if (!li) { li = calloc(1, sizeof(LiveInfo)); li->cnt = 2; dict_put(d, k, li); }
                else { li->cnt = 2; free(k); }
            }
        }
        block_id++;
    }
    return d;
}

static bool is_global_live(Dict *gl, ValueName v) {
    if (!gl || v < 0) return false;
    char *k = c251_key(v);
    LiveInfo *li = (LiveInfo*)dict_get(gl, k);
    free(k);
    return li && li->cnt >= 2;
}

/* 值 v 在位置 pos（含）之后是否仍被使用 */
/* v 是否被某个出边 phi 使用 (phi 的 arm label == 当前块): 边拷贝在块末执行,
 * 块内任何位置都不能释放该值 (否则边拷贝只能从槽读) */
static bool value_used_by_outgoing_phi(ISelContext* isel, ValueName v) {
    if (!isel || !isel->ctx || !isel->ctx->current_func) return false;
    Func *fn = isel->ctx->current_func;
    if (!fn->blocks) return false;
    char plbl[32]; snprintf(plbl, sizeof(plbl), "block%d", isel->current_block_id);
    for (Iter bit = list_iter(fn->blocks); !iter_end(bit);) {
        Block *b = iter_next(&bit);
        if (!b || !b->phis) continue;
        for (Iter pit = list_iter(b->phis); !iter_end(pit);) {
            Instr *ph = iter_next(&pit);
            if (!ph || ph->op != IROP_PHI || !ph->args || !ph->labels) continue;
            int na = ph->args->len, nl = ph->labels->len;
            for (int k = 0; k < na && k < nl; k++) {
                ValueName av = *(ValueName*)list_get(ph->args, k);
                if (av != v) continue;
                const char *l = (const char*)list_get(ph->labels, k);
                if (l && strcmp(l, plbl) == 0) return true;
            }
        }
    }
    return false;
}

static bool value_still_used(ISelContext* isel, ValueName v, int pos) {
    if (v < 0) return false;
    if (is_global_live(isel->global_live, v)) return true;
    if (value_used_by_outgoing_phi(isel, v)) return true;
    for (int i = pos; i < isel->block_instr_count; i++) {
        Instr *ins = isel->block_instrs[i];
        if (!ins || !ins->args) continue;
        for (Iter it = list_iter(ins->args); !iter_end(it);) {
            ValueName *ap = iter_next(&it);
            if (ap && *ap == v) return true;
        }
    }
    return false;
}

/* 值 v 是否在编号(发射索引) > cur_idx 的块中被使用 (含 phi 臂) */
static bool value_used_in_later_blocks(ISelContext* isel, ValueName v, int cur_idx) {
    if (!isel || !isel->ctx || !isel->ctx->current_func || !isel->ctx->current_func->blocks) return true;
    Func *fn = isel->ctx->current_func;
    int bi = 0;
    for (Iter bit = list_iter(fn->blocks); !iter_end(bit);) {
        Block *b = iter_next(&bit);
        if (!b) { bi++; continue; }
        if (bi > cur_idx) {
            List *lists[2] = { b->phis, b->instrs };
            for (int li = 0; li < 2; li++) {
                if (!lists[li]) continue;
                for (Iter it = list_iter(lists[li]); !iter_end(it);) {
                    Instr *u = iter_next(&it);
                    if (!u || u->op == IROP_NOP || !u->args) continue;
                    for (int k = 0; k < u->args->len; k++)
                        if (*(ValueName*)list_get(u->args, k) == v) return true;
                }
            }
        }
        bi++;
    }
    return false;
}

/* 当前块后续指令是否仍使用 v (忽略 global_live 标记) */
static bool value_used_later_in_block(ISelContext* isel, ValueName v, int pos) {
    if (!isel || !isel->block_instrs) return true;
    for (int i = pos; i < isel->block_instr_count; i++) {
        Instr *ins = isel->block_instrs[i];
        if (!ins || !ins->args) continue;
        for (Iter it = list_iter(ins->args); !iter_end(it);) {
            ValueName *ap = iter_next(&it);
            if (ap && *ap == v) return true;
        }
    }
    return false;
}

/* 可分配的 DR 基址集合: DR0 / DR4 / DR12。
 * 排除 DR8 (= WR8:WR10 = R8..R11): A = R11 在其中, 而生成的代码里 SFR 访问 /
 * u8 返回值 / 位操作都会隐式写 A → 会静默破坏活着的 32 位值。
 * 排除后 3 对 DR 足够: 二元运算/CMP 用 2 对, 除法 3 对 (q/b/r)。 */
#define C251_N_DR 3
static const int c251_dr_bases[C251_N_DR] = { 0, 4, 12 };

/* 值宽度感知溢出槽: 32 位值必须 4 字节 (spill+2 写低字, 2 字节槽会越界) */
static bool value_is_32(C251GenContext *ctx, ValueName v);
static void isel_note_spill_val(ISelContext* isel, ValueName v) {
    if (!isel || !isel->spill_vals || v < 0) return;
    for (int i = 0; i < (int)list_len(isel->spill_vals); i++)
        if ((ValueName)(long)list_get(isel->spill_vals, i) == v) return;
    list_push(isel->spill_vals, (void*)(long)v);
}

static char* alloc_spill_w(ISelContext* isel, ValueName v) {
    C251GenContext *ctx = isel->ctx;
    isel_note_spill_val(isel, v);
    char *sp = c251_alloc_spill_sz(ctx, v, value_is_32(ctx, v) ? 4 : 2);
    return sp;
}

static void dr_pair_force(ISelContext* isel, int k);

/* 强制溢出 WR w 上当前绑定的值:
 *   32 位值占 DR 对 → 两字写槽 + 清两槽 (dr_pair_force);
 *   16 位值 → 单字写槽 + 清一槽。
 * (旧 fallback 只写一个 16 位字且不清 partner, 32 位值会槽半写/绑定不一致) */
/* 跨块值固定寄存器 (pinned): 定义后跨块使用的 16 位值常驻某 WR,
 * 省去 def 落槽与各使用块入口的槽 load。区间 [start,end] 为块序号。
 * is_phi=1: 值在 phi 块入口即有效 (由前驱边拷贝写入); 否则 start 块内 def 才有效。 */
typedef struct Pinned { int wr; int start; int end; int is_phi; int is32; } Pinned;
static bool isel_def_dominates_block(ISelContext *isel, int def_idx, int cur_idx) {
    if (def_idx == cur_idx) return true;
    if (!isel || !isel->dom_blk || def_idx < 0 || cur_idx < 0
        || def_idx >= isel->dom_n || cur_idx >= isel->dom_n) return true;
    return isel->dom_blk[(size_t)cur_idx * (size_t)isel->dom_n + (size_t)def_idx] != 0;
}

static bool value_is_pinned(ISelContext* isel, ValueName v) {
    if (!isel || !isel->pinned_wr || v < 0) return false;
    char *k = c251_key(v);
    void *pv = dict_get(isel->pinned_wr, k);
    free(k);
    return pv != NULL;
}

/* DR 对 k 的两个 WR 槽是否含 pinned 活值:
 * 除 reg_val 当前登记的值外, 还要看"固定区间覆盖当前块但此刻尚未在 reg_val 登记"
 * 的 pinned 值 —— 它们的固定寄存器同样不可被当作临时挪用, 否则跨块 (phi 边拷贝 /
 * 回边) 读取会拿到被覆盖的旧值 (long 循环累加 -O0 错值根因)。 */
static bool dr_pair_has_pinned(ISelContext* isel, int k) {
    if (!isel || !isel->pinned_wr) return false;
    ValueName a = isel->reg_val[k / 2];
    ValueName b = isel->reg_val[(k + 2) / 2];
    if ((a >= 0 && value_is_pinned(isel, a)) || (b >= 0 && value_is_pinned(isel, b))) return true;
    int cur = isel->cur_block_index;
    List *vals = dict_values(isel->pinned_wr);
    bool hit = false;
    for (Iter it = list_iter(vals); !iter_end(it);) {
        Pinned *pn = (Pinned*)iter_next(&it);
        if (!pn) continue;
        if (pn->start <= cur && cur <= pn->end && (pn->wr == k || pn->wr == k + 2)) {
            hit = true;
            break;
        }
    }
    /* 只释放遍历用的节点容器: 元素是 pinned_wr 拥有的 Pinned* */
    for (ListNode *n = vals->head; n;) {
        ListNode *nx = n->next;
        free(n);
        n = nx;
    }
    free(vals);
    return hit;
}

static void force_spill_wr(ISelContext* isel, int w) {
    int i = w / 2;
    ValueName rv = isel->reg_val[i];
    if (rv < 0) return;
    if (value_is_pinned(isel, rv)) {
        char *rk = c251_key(rv);
        Pinned *pn = (Pinned*)dict_get(isel->pinned_wr, rk);
        bool expired = pn && pn->end < isel->cur_block_index;
        bool v32 = value_is_32(isel->ctx, rv);
        if (expired) {
            dict_remove(isel->pinned_wr, rk);
            free(rk);
            char *k2 = c251_key(rv);
            dict_remove(isel->ctx->value_to_reg, k2);
            free(k2);
            if (v32 && isel->reg_val[i ^ 1] == rv) isel->reg_val[i ^ 1] = -1;
            isel->reg_val[i] = -1;
            return;
        }
        /* 活跃 pinned 值被强制溢出: 写槽后 unpin (调用方应避免走到这里) */
        dict_remove(isel->pinned_wr, rk);
        free(rk);
    }
    if (value_is_32(isel->ctx, rv)) {
        for (int di = 0; di < C251_N_DR; di++) {
            int kb = c251_dr_bases[di];
            if (w == kb || w == kb + 2) { dr_pair_force(isel, kb); return; }
        }
    }
    char *sp = alloc_spill_w(isel, rv);
    char wbuf[16]; wr_name(wbuf, sizeof(wbuf), w);
    isel_emit(isel, "MOV", sp, wbuf);
    char *k = c251_key(rv);
    dict_remove(isel->ctx->value_to_reg, k);
    free(k);
    isel->reg_val[i] = -1;
}

/* w 的 partner (MUL 高字 / DIV 余数写入位置) 是否正被 pinned 活值占用 */
static bool wr_partner_pinned(ISelContext* isel, int w) {
    if (!isel || !isel->pinned_wr) return false;
    int pr = w ^ 2;
    if (pr < 0 || pr > 30) return false;
    ValueName pv = isel->reg_val[pr / 2];
    return pv >= 0 && value_is_pinned(isel, pv);
}

/* 选临时寄存器：避开 avoid 列表（含 -1 忽略）→ 空闲 → 块内死值 → 强制溢出兜底。
 * 临时不登记占用（reg_val/value_to_reg 不变），连续调用可能返回同一 WR ——
 * 调用方需自行避免复用（emit_phi_copies 用 avoid 列表收集已用 WR）。 */
static int isel_temp_wr_avoid_list(ISelContext* isel, const int *avoid, int navoid) {
    C251GenContext *ctx = isel->ctx;
    int odd = isel->want_odd_word;
    for (int w = 0; w <= 14; w += 2) {
        if (w == 10) continue;   /* WR10 含 A=R11 → 不分配 */
        if (w == 8 && isel->dr8_pinned) continue;  /* DR8 pinned 槽 */
        if (odd && !(w & 2)) continue;
        if (isel->temp_busy[w/2]) continue;
        int hit = 0;
        for (int i = 0; i < navoid; i++) if (w == avoid[i]) { hit = 1; break; }
        if (hit) continue;
        if (isel->partner_free && wr_partner_pinned(isel, w)) continue;
        if (isel->reg_val[w/2] < 0) return w;
    }
    for (int w = 0; w <= 14; w += 2) {
        if (w == 10) continue;
        if (w == 8 && isel->dr8_pinned) continue;
        if (odd && !(w & 2)) continue;
        if (isel->temp_busy[w/2]) continue;
        int hit = 0;
        for (int i = 0; i < navoid; i++) if (w == avoid[i]) { hit = 1; break; }
        if (hit) continue;
        if (isel->partner_free && wr_partner_pinned(isel, w)) continue;
        ValueName rv = isel->reg_val[w/2];
        if (rv >= 0 && !value_is_pinned(isel, rv)
            && !value_still_used(isel, rv, isel->block_instr_pos)) return w;
    }
    /* 先尝试复用"已落槽的跨块非 pinned 值"寄存器: 槽权威, 丢弃寄存器缓存绑定
     * 即可 (后续使用从槽重载), 无需 PUSH/POP 或溢出写槽 */
    for (int w = 0; w <= 14; w += 2) {
        if (w == 10) continue;
        if (w == 8 && isel->dr8_pinned) continue;
        if (odd && !(w & 2)) continue;
        if (isel->temp_busy[w/2]) continue;
        int hit = 0;
        for (int i = 0; i < navoid; i++) if (w == avoid[i]) { hit = 1; break; }
        if (hit) continue;
        if (isel->partner_free && wr_partner_pinned(isel, w)) continue;
        ValueName rv = isel->reg_val[w/2];
        if (rv < 0 || value_is_pinned(isel, rv)) continue;
        if (!is_global_live(isel->global_live, rv)) continue;
        char *sp = c251_value_spill(ctx, rv);
        if (!sp || !sp[0]) continue;
        char *ok = c251_key(rv);
        dict_remove(ctx->value_to_reg, ok); free(ok);
        isel->reg_val[w/2] = -1;
        return w;
    }
    /* 兜底: 所有寄存器被活值/pinned 占用 → PUSH 保护后借用, 本指令结束后 POP 恢复。
     * 不强制溢出 (spill 会移除绑定/改变槽权威, 使已发射的前驱或回边代码读旧寄存器出错) */
    for (int pass = 0; pass < (odd ? 2 : 1); pass++) {
        int need_odd = odd && pass == 0;
        for (int w = 0; w <= 14; w += 2) {
            if (w == 10) continue;
            if (w == 8 && isel->dr8_pinned) continue;
            if (need_odd && !(w & 2)) continue;
            int hit = 0;
            for (int i = 0; i < navoid; i++) if (w == avoid[i]) { hit = 1; break; }
            if (hit) continue;
            if (isel->temp_busy[w/2]) continue;
            if (isel->partner_free && wr_partner_pinned(isel, w)) continue;
            ValueName rv = isel->reg_val[w/2];
            if (rv < 0) continue;
            if (isel->temp_protect_cnt >= 8) break;
            char wb[8]; snprintf(wb, sizeof(wb), "WR%d", w);
            isel_emit(isel, "PUSH", wb, NULL);
            isel->temp_protect[isel->temp_protect_cnt++] = w;
            isel->temp_busy[w/2] = 1;
            return w;
        }
    }
    return 0; /* 理论不可达 */
}

/* 弹出 temp_protect[base..] 借用的寄存器 (逆序 POP 恢复原值)。
 * 分支/边拷贝内部产生的保护必须在本路径内闭合, 否则 POP 会落到
 * 条件跳转之后只覆盖一条路径 → 栈不平衡 (0041-queen chk 栈溢出根因)。 */
static void isel_pop_temp_protect(ISelContext* isel, int base) {
    for (int pi = isel->temp_protect_cnt - 1; pi >= base; pi--) {
        char wb[8]; snprintf(wb, sizeof(wb), "WR%d", isel->temp_protect[pi]);
        isel_emit(isel, "POP", wb, NULL);
        isel->temp_busy[isel->temp_protect[pi] / 2] = 0;
    }
    if (isel->temp_protect_cnt > base) isel->temp_protect_cnt = base;
}

/* 选临时寄存器：避开 avoid1/avoid2（旧签名包装） */
static int isel_temp_wr(ISelContext* isel, int avoid1, int avoid2) {
    int avoid[2] = { avoid1, avoid2 };
    return isel_temp_wr_avoid_list(isel, avoid, 2);
}

/* 值是否被 RET 直接返回 (优先分配 WR6) */
static bool value_is_ret(ISelContext* isel, ValueName val) {
    if (!isel || !isel->ret_vals || val < 0) return false;
    char *k = c251_key(val);
    void *pv = dict_get(isel->ret_vals, k);
    free(k);
    return pv != NULL;
}

/* 值 → 寄存器分配：已分配复用 → 空闲 → 块内死值释放 → -1（调用方走溢出） */
/* 值 v 若只被 16 位 helper 调用当作固定寄存器操作数 (SIDIV16: num=WR6,
 * den=WR4; IMUL: a=WR6, b=WR4), 返回期望的 WR 基址, 否则 -1。
 * 让 def 直接落到 helper 的 ABI 寄存器, 省掉调用前的 MOV 拷贝
 * (126_signed_divmod: MOV WR0 a; MOV WR2 b; MOV WR6 WR0; MOV WR4 WR2 → 2 条)。 */
static int c251_helper_pref_wr(ISelContext* isel, ValueName v) {
    if (!isel || !isel->ctx || !isel->ctx->current_func || v <= 0) return -1;
    Func *f = isel->ctx->current_func;
    int pref = -1;
    bool saw_use = false;
    for (Iter bit = list_iter(f->blocks); !iter_end(bit);) {
        Block *b = iter_next(&bit);
        if (!b || !b->instrs) continue;
        for (Iter iit = list_iter(b->instrs); !iter_end(iit);) {
            Instr *ins = iter_next(&iit);
            if (!ins || !ins->args) continue;
            bool uses = false;
            for (int k = 0; k < ins->args->len; k++)
                if (*(ValueName*)list_get(ins->args, k) == v) { uses = true; break; }
            if (!uses) continue;
            saw_use = true;
            /* 只有 16 位 div/mod 走 ?C?SIDIV16 (WR6=num, WR4=den); 16 位 MUL 是
             * 内联 MUL WRj,WRk, 没有 ABI 寄存器约定, 不参与偏好。 */
            if (ins->op != IROP_DIV && ins->op != IROP_MOD) return -1;
            int sz = (ins->type && ins->type->size > 0) ? ins->type->size : 2;
            if (sz != 2) return -1;
            if (!ins->args || ins->args->len < 2) return -1;
            ValueName a0 = *(ValueName*)list_get(ins->args, 0);
            ValueName a1 = *(ValueName*)list_get(ins->args, 1);
            int want = (a0 == v) ? 6 : ((a1 == v) ? 4 : -1);
            if (want < 0) return -1;
            if (pref >= 0 && pref != want) return -1;
            pref = want;
        }
    }
    return saw_use ? pref : -1;
}

/* 32 位 helper (?C?LMUL/?C?SLDIV/?C?ULDIV) 的操作数约定: lhs 在 DR4, rhs 在 DR0。
 * 返回期望的 DR 基址 (4 或 0), 否则 -1。 */
static int c251_helper_pref_dr(ISelContext* isel, ValueName v) {
    if (!isel || !isel->ctx || !isel->ctx->current_func || v <= 0) return -1;
    Func *f = isel->ctx->current_func;
    int pref = -1;
    for (Iter bit = list_iter(f->blocks); !iter_end(bit);) {
        Block *b = iter_next(&bit);
        if (!b || !b->instrs) continue;
        for (Iter iit = list_iter(b->instrs); !iter_end(iit);) {
            Instr *ins = iter_next(&iit);
            if (!ins || !ins->args) continue;
            bool uses = false;
            for (int k = 0; k < ins->args->len; k++)
                if (*(ValueName*)list_get(ins->args, k) == v) { uses = true; break; }
            if (!uses) continue;
            if (ins->op != IROP_MUL && ins->op != IROP_DIV && ins->op != IROP_MOD) return -1;
            int sz = (ins->type && ins->type->size > 0) ? ins->type->size : 2;
            if (sz < 4) return -1;
            if (ins->args->len < 2) return -1;
            ValueName a0 = *(ValueName*)list_get(ins->args, 0);
            ValueName a1 = *(ValueName*)list_get(ins->args, 1);
            int want = (a0 == v) ? 4 : ((a1 == v) ? 0 : -1);
            if (want < 0) return -1;
            if (pref >= 0 && pref != want) return -1;
            pref = want;
        }
    }
    return pref;
}

int isel_alloc_wr(ISelContext* isel, ValueName val) {
    C251GenContext *ctx = isel->ctx;
    char *key = c251_key(val);
    int *exist = (int*)dict_get(ctx->value_to_reg, key);
    if (exist) { free(key); return *exist; }
    {
        Pinned *pn = (Pinned*)dict_get(isel->pinned_wr, key);
        if (pn && pn->is32) { free(key); return -1; }
        if (pn) {
            int w = pn->wr;
            int wi = w / 2;
            if (isel->reg_val[wi] >= 0 && isel->reg_val[wi] != val) {
                ValueName prev = isel->reg_val[wi];
                bool prev_cache_only = false;
                if (!value_is_pinned(isel, prev) && is_global_live(isel->global_live, prev)) {
                    /* 跨块非 pinned 值的槽权威 (def 时已落槽): 寄存器只是缓存,
                     * 直接丢弃绑定即可, 无需再写槽 */
                    char *psp = c251_value_spill(ctx, prev);
                    if (psp && psp[0]) prev_cache_only = true;
                }
                /* 块内已死且非 pinned/跨块的值: 直接覆盖绑定 (免多余 spill+reload) */
                if (prev_cache_only
                    || (!value_is_pinned(isel, prev)
                        && !is_global_live(isel->global_live, prev)
                        && !value_still_used(isel, prev, isel->block_instr_pos))) {
                    char *pk = c251_key(prev);
                    dict_remove(ctx->value_to_reg, pk); free(pk);
                    isel->reg_val[wi] = -1;
                } else {
                    force_spill_wr(isel, w);
                }
            }
            isel->reg_val[wi] = val;
            int *slot = malloc(sizeof(int)); *slot = w;
            dict_put(ctx->value_to_reg, key, slot);
            return w;
        }
    }

    int pos = isel->block_instr_pos;
    int w = -1;
    /* RETURN 值优先 WR6 (ABI 返回寄存器, 省 RET 前 MOV) */
    if (value_is_ret(isel, val) && isel->reg_val[3] < 0) {
        w = 6;
        goto got_wr;
    }
    /* 16 位 helper 操作数优先落到其 ABI 寄存器 (WR6=num / WR4=den) */
    {
        int pref = c251_helper_pref_wr(isel, val);
        if (pref >= 0 && pref != 10 && isel->reg_val[pref / 2] < 0) {
            w = pref;
            goto got_wr;
        }
    }
    /* 跳过 WR10 (R10:R11): R11 == A, 任何隐式写 A 的指令 (u8 读/位操作/setcc/除法标志)
     * 都会静默破坏 WR10 持有的值 → 不分配给 16 位值。 */
    /* 优先复用块内已死的槽 (而非不断占新空闲槽): 降低寄存器分散度,
     * 让调用方 save/restore 与 callee clobber 分析更易裁剪 (20b/82 等) */
    for (int i = 0; i < 8; i++) {
        if (i == 5) continue;   /* WR10 (含 A=R11) */
        if (i == 4 && isel->dr8_pinned) continue;  /* DR8 pinned 槽 */
        if (isel->want_odd_word && (i & 1) == 0) continue;  /* MUL: 只需奇字 */
        if (isel->partner_free && wr_partner_pinned(isel, i * 2)) continue;
        ValueName rv = isel->reg_val[i];
        if (rv >= 0 && !value_is_pinned(isel, rv)
            && !value_still_used(isel, rv, pos)) {
            char *ok = c251_key(rv);
            dict_remove(ctx->value_to_reg, ok); free(ok);
            isel->reg_val[i] = -1;
            w = i * 2; break;
        }
    }
    if (w < 0) {
        for (int i = 0; i < 8; i++) {
            if (i == 5) continue;
            if (i == 4 && isel->dr8_pinned) continue;
            if (isel->want_odd_word && (i & 1) == 0) continue;
            if (isel->partner_free && wr_partner_pinned(isel, i * 2)) continue;
            if (isel->reg_val[i] < 0) { w = i * 2; break; }
        }
    }
    if (w < 0) { free(key); return -1; }
got_wr:
    if (getenv("C251_DEBUG_ISEL")) {
        fprintf(stderr, "[alloc] v%d -> WR%d (block %d, prev=WR%d holds v%d)\n",
                val, w, isel->current_block_id, w, isel->reg_val[w/2]);
    }
    isel->reg_val[w/2] = val;
    int *slot = malloc(sizeof(int)); *slot = w;
    dict_put(ctx->value_to_reg, key, slot);
    return w;
}

/* 就地分配: 若 dest 未分配, src 在寄存器 r 且 src 在本指令后不再使用
 * (非跨块活值且块内 pos+1 起无 use) → 把 dest 绑定到同一 WR (省 MOV WR,WR)。
 * 返回 WR 或 -1 (调用方回退 isel_alloc_wr)。 */
static int isel_alloc_wr_inplace(ISelContext* isel, ValueName dest, ValueName src) {
    if (!isel || dest <= 0 || src <= 0) return -1;
    C251GenContext *ctx = isel->ctx;
    char *dk = c251_key(dest);
    int *ex = (int*)dict_get(ctx->value_to_reg, dk);
    if (ex) { int w = *ex; free(dk); return w; }
    /* pinned 目标必须分配到固定 WR; 仅当 src 已在同一固定 WR 时允许就地复用
     * (否则会绑到 src 的 WR 并被后续 unpin) */
    Pinned *dpn = isel->pinned_wr ? (Pinned*)dict_get(isel->pinned_wr, dk) : NULL;
    int pinw = dpn ? dpn->wr : -1;
    if (dpn && dpn->is32) { free(dk); return -1; }
    free(dk);
    int r = isel_value_reg(ctx, src);
    if (r < 0) return -1;
    if (isel->want_odd_word && (r & 2) == 0) return -1;  /* MUL: 需奇字目标 */
    if (pinw >= 0 && r != pinw) return -1;
    bool src_pinned_phi = false;
    if (value_is_pinned(isel, src)) {
        char *sk = c251_key(src);
        Pinned *spn = isel->pinned_wr ? (Pinned*)dict_get(isel->pinned_wr, sk) : NULL;
        free(sk);
        if (!spn || !spn->is_phi) return -1;
        src_pinned_phi = true;
    }
    if (src_pinned_phi) {
        /* pinned 循环 phi 已在使用者所在块内用尽: 就地覆盖为下一轮值安全
         * (只允许当前块后续/更高索引块均不再使用该旧值) */
        if (value_used_later_in_block(isel, src, isel->block_instr_pos + 1)) return -1;
        if (value_used_in_later_blocks(isel, src, isel->cur_block_index)) return -1;
    } else {
        if (is_global_live(isel->global_live, src)) return -1;
        if (value_still_used(isel, src, isel->block_instr_pos + 1)) return -1;
    }
    if (isel->reg_val[r / 2] != src) return -1;
    /* 保留 src 的 value_to_reg 绑定 (允许本指令的 load_value_to_wr(src, w=r)
     * 走 "r == w 跳过" 不发射 MOV); reg_val 改指 dest 供分配/释放管理。 */
    isel->reg_val[r / 2] = dest;
    int *slot = malloc(sizeof(int)); *slot = r;
    dict_put(ctx->value_to_reg, c251_key(dest), slot);
    return r;
}

/* WR w 覆盖的字节 (w, w+1) 是否命中 abi_bytes 中任一字节（大端 16 位布局: w=高字节） */
static int wr_conflicts_abi(int w, const int *bytes, int n) {
    for (int j = 0; j < n; j++)
        if (bytes[j] == w || bytes[j] == w + 1) return 1;
    return 0;
}

/* 选临时寄存器（额外避让 abi 字节）：同 isel_temp_wr（空闲 → 块内死值 → 强制溢出），
 * 每层多 wr_conflicts_abi 检查，防覆写未消费的 ABI 参数槽。 */
static int isel_temp_wr_avoid_bytes(ISelContext* isel, int avoid1, int avoid2,
                                    const int *bytes, int n) {
    C251GenContext *ctx = isel->ctx;
    for (int w = 0; w <= 14; w += 2) {
        if (w == 10) continue;
        if (w == 8 && isel->dr8_pinned) continue;
        if (isel->temp_busy[w/2]) continue;
        if (w == avoid1 || w == avoid2) continue;
        if (wr_conflicts_abi(w, bytes, n)) continue;
        if (isel->partner_free && wr_partner_pinned(isel, w)) continue;
        if (isel->reg_val[w/2] < 0) return w;
    }
    for (int w = 0; w <= 14; w += 2) {
        if (w == 10) continue;
        if (w == 8 && isel->dr8_pinned) continue;
        if (isel->temp_busy[w/2]) continue;
        if (w == avoid1 || w == avoid2) continue;
        if (wr_conflicts_abi(w, bytes, n)) continue;
        if (isel->partner_free && wr_partner_pinned(isel, w)) continue;
        ValueName rv = isel->reg_val[w/2];
        if (rv >= 0 && !value_is_pinned(isel, rv)
            && !value_still_used(isel, rv, isel->block_instr_pos)) return w;
    }
    /* 先复用已落槽的跨块非 pinned 值寄存器 (槽权威, 丢弃缓存绑定即可) */
    for (int w = 0; w <= 14; w += 2) {
        if (w == 10) continue;
        if (w == 8 && isel->dr8_pinned) continue;
        if (isel->temp_busy[w/2]) continue;
        if (w == avoid1 || w == avoid2) continue;
        if (wr_conflicts_abi(w, bytes, n)) continue;
        if (isel->partner_free && wr_partner_pinned(isel, w)) continue;
        ValueName rv = isel->reg_val[w/2];
        if (rv < 0 || value_is_pinned(isel, rv)) continue;
        if (!is_global_live(isel->global_live, rv)) continue;
        char *sp = c251_value_spill(ctx, rv);
        if (!sp || !sp[0]) continue;
        char *ok = c251_key(rv);
        dict_remove(ctx->value_to_reg, ok); free(ok);
        isel->reg_val[w/2] = -1;
        return w;
    }
    /* 兜底: PUSH 保护后借用 (本指令结束后 POP 恢复), 不强制溢出活值/pinned */
    for (int w = 0; w <= 14; w += 2) {
        if (w == 10) continue;
        if (w == 8 && isel->dr8_pinned) continue;
        if (w == avoid1 || w == avoid2) continue;
        if (isel->temp_busy[w/2]) continue;
        if (wr_conflicts_abi(w, bytes, n)) continue;
        if (isel->partner_free && wr_partner_pinned(isel, w)) continue;
        ValueName rv = isel->reg_val[w/2];
        if (rv < 0) continue;
        if (isel->temp_protect_cnt >= 8) break;
        char wb[8]; snprintf(wb, sizeof(wb), "WR%d", w);
        isel_emit(isel, "PUSH", wb, NULL);
        isel->temp_protect[isel->temp_protect_cnt++] = w;
        isel->temp_busy[w/2] = 1;
        return w;
    }
    return 0; /* 理论不可达 */
}

/* 分配 WR 目标，避开 abi_bytes（其他参数的 ABI 槽，防覆写未消费参数）；
 * 逻辑同 isel_alloc_wr（空闲优先 → 块内死值释放），多一层字节冲突检查。 */
static int isel_alloc_wr_avoid(ISelContext* isel, ValueName val, const int *bytes, int n) {
    C251GenContext *ctx = isel->ctx;
    char *key = c251_key(val);
    int *exist = (int*)dict_get(ctx->value_to_reg, key);
    if (exist) { free(key); return *exist; }
    int pos = isel->block_instr_pos;
    int w = -1;
    for (int i = 0; i < 8; i++) {
        int ww = i * 2;
        if (i == 5 || (i == 4 && isel->dr8_pinned)) continue;
        if (isel->reg_val[i] >= 0) continue;
        if (wr_conflicts_abi(ww, bytes, n)) continue;
        w = ww; break;
    }
    if (w < 0) for (int i = 0; i < 8; i++) {
        int ww = i * 2;
        if (i == 5 || (i == 4 && isel->dr8_pinned)) continue;
        ValueName rv = isel->reg_val[i];
        if (rv < 0 || value_still_used(isel, rv, pos)) continue;
        if (wr_conflicts_abi(ww, bytes, n)) continue;
        w = ww; break;
    }
    if (w < 0) { free(key); return -1; }
    isel->reg_val[w/2] = val;
    int *slot = malloc(sizeof(int)); *slot = w;
    dict_put(ctx->value_to_reg, key, slot);
    return w;
}

/* 查 ADDR 产物指向的全局符号名（无则 NULL） */
/* 值 v 在整个函数内被使用的最大块序号 (无使用返回 -1)。
 * 用于判定 pinned 区间是否覆盖某折叠值的所有使用块。 */
static int value_max_use_block(ISelContext* isel, ValueName v) {
    if (!isel || !isel->ctx || !isel->ctx->current_func || v < 0) return -1;
    int maxb = -1, bi = 0;
    for (Iter bit = list_iter(isel->ctx->current_func->blocks); !iter_end(bit);) {
        Block *b = iter_next(&bit);
        if (b) {
            List *ls[2]; ls[0] = b->instrs; ls[1] = b->phis;
            for (int li = 0; li < 2; li++) {
                if (!ls[li]) continue;
                for (Iter iit = list_iter(ls[li]); !iter_end(iit);) {
                    Instr *ins = iter_next(&iit);
                    if (!ins || !ins->args) continue;
                    for (int k = 0; k < ins->args->len; k++)
                        if (*(ValueName*)list_get(ins->args, k) == v) { if (bi > maxb) maxb = bi; break; }
                }
            }
        }
        bi++;
    }
    return maxb;
}

static char* value_to_addr_lookup(C251GenContext* ctx, ValueName val);
static const char* ssa_addr_label_lookup(C251GenContext *ctx, ValueName p);
static int value_size_of_ctx(C251GenContext *ctx, ValueName v);
static bool value_is_32(C251GenContext *ctx, ValueName v);
static bool value_is_unsigned(ISelContext* isel, ValueName v);
static bool has_imm_label(Instr* ins);
static void save_live_regs_stack_mask(ISelContext* isel, unsigned clobber_mask);
static void save_live_regs_stack(ISelContext* isel);
static void restore_live_regs_stack(ISelContext* isel);
static int isel_temp_dr_avoid(ISelContext* isel, const int *avoid, int nav);
static void spill_partner_if_live(ISelContext* isel, int wr);
static char* isel_new_label(ISelContext* isel, const char* prefix);
static void isel_emit_label(ISelContext* isel, const char* name);

/* 值 v 的"跨块"使用是否必须先落槽?
 * 同块使用直接读寄存器; 若跨块使用仅是"来源标签=当前块"的 phi 操作数,
 * 边拷贝也在本块末尾执行(读寄存器) → 无需 def 即落槽 (省一条 MOV)。 */
static bool needs_def_spill(ISelContext* isel, ValueName v) {
    C251GenContext *ctx = isel->ctx;
    if (!ctx || !ctx->current_func || !ctx->current_func->blocks) return true;
    if (value_is_pinned(isel, v)) {
        /* pinned 只在定义块支配的块入口激活: 若存在不被定义块支配的使用块
         * (如 if/else 汇合后的 select 真分支值), 仍需 def-spill 槽供该处加载 */
        char *pk = c251_key(v);
        Pinned *pn = isel->pinned_wr ? (Pinned*)dict_get(isel->pinned_wr, pk) : NULL;
        free(pk);
        if (pn && isel->dom_blk && isel->dom_n > 0) {
            int bi = 0;
            for (Iter bit = list_iter(ctx->current_func->blocks); !iter_end(bit);) {
                Block *b = iter_next(&bit);
                if (b && b->instrs) {
                    for (Iter iit = list_iter(b->instrs); !iter_end(iit);) {
                        Instr *ins = iter_next(&iit);
                        if (!ins || !ins->args) continue;
                        bool uses = false;
                        for (int k = 0; k < ins->args->len; k++)
                            if (*(ValueName*)list_get(ins->args, k) == v) { uses = true; break; }
                        if (uses && bi != pn->start &&
                            !isel_def_dominates_block(isel, pn->start, bi))
                            return true;
                    }
                }
                bi++;
            }
        }
        return false;
    }

    int cur = isel->current_block_id;
    char plbl[32]; snprintf(plbl, sizeof(plbl), "block%d", cur);
    for (Iter bit = list_iter(ctx->current_func->blocks); !iter_end(bit);) {
        Block *b = iter_next(&bit);
        if (!b) continue;
        List *lists[2];
        lists[0] = b->instrs; lists[1] = b->phis;
        for (int li = 0; li < 2; li++) {
            if (!lists[li]) continue;
            for (Iter iit = list_iter(lists[li]); !iter_end(iit);) {
                Instr *ins = iter_next(&iit);
                if (!ins || ins->op == IROP_NOP || !ins->args) continue;
                for (int k = 0; k < ins->args->len; k++) {
                    ValueName av = *(ValueName*)list_get(ins->args, k);
                    if (av != v) continue;
                    bool is_phi_arm = (ins->op == IROP_PHI && ins->labels && k < (int)list_len(ins->labels));
                    if (is_phi_arm) {
                        const char *lbl = (const char*)list_get(ins->labels, k);
                        if (lbl && strcmp(lbl, plbl) == 0) continue; /* 本块出边的边拷贝: 读寄存器 */
                        return true;   /* 其他前驱块的边: 需要槽 (含本块内 phi 的 loop back-edge) */
                    }
                    if (b->id == cur) continue;  /* 同块普通使用: 寄存器 ok */
                    return true;                 /* 其他块使用: 需要槽 */
                }
            }
        }
    }
    return false;
}

/* 常量是否只被 CALL 实参消费: 实参装载侧直接从 value_to_const 物化到 ABI
 * 目标寄存器 (省去 def 时先装配再被覆盖/重装的双份 MOV)。 */
static bool value_uses_only_call(ISelContext *isel, ValueName v) {
    C251GenContext *ctx = isel && isel->ctx ? isel->ctx : NULL;
    Func *fn = ctx ? ctx->current_func : NULL;
    if (!fn || !fn->blocks || v <= 0) return false;
    int uses = 0;
    for (Iter bit = list_iter(fn->blocks); !iter_end(bit);) {
        Block *b = iter_next(&bit);
        if (!b) continue;
        List *lists[2] = { b->phis, b->instrs };
        for (int li = 0; li < 2; li++) {
            if (!lists[li]) continue;
            for (Iter it = list_iter(lists[li]); !iter_end(it);) {
                Instr *u = iter_next(&it);
                if (!u || u->op == IROP_NOP || !u->args) continue;
                for (int k = 0; k < u->args->len; k++) {
                    ValueName av = *(ValueName*)list_get(u->args, k);
                    if (av != v) continue;
                    uses++;
                    if (u->op != IROP_CALL) return false;
                }
            }
        }
    }
    return uses > 0;
}

/* 常量只被少量 PHI 臂消费 (<=2): 定义处不必装配寄存器, 边拷贝直接用立即数 */
static bool value_uses_only_phi_arm(ISelContext *isel, ValueName v) {
    C251GenContext *ctx = isel && isel->ctx ? isel->ctx : NULL;
    Func *fn = ctx ? ctx->current_func : NULL;
    if (!fn || !fn->blocks || v <= 0) return false;
    int uses = 0;
    for (Iter bit = list_iter(fn->blocks); !iter_end(bit);) {
        Block *b = iter_next(&bit);
        if (!b) continue;
        List *lists[2] = { b->phis, b->instrs };
        for (int li = 0; li < 2; li++) {
            if (!lists[li]) continue;
            for (Iter it = list_iter(lists[li]); !iter_end(it);) {
                Instr *u = iter_next(&it);
                if (!u || u->op == IROP_NOP || !u->args) continue;
                for (int k = 0; k < u->args->len; k++) {
                    ValueName av = *(ValueName*)list_get(u->args, k);
                    if (av != v) continue;
                    uses++;
                    if (u->op != IROP_PHI) return false;
                    if (uses > 2) return false;
                }
            }
        }
    }
    return uses > 0;
}

/* u8 常量仅被单个 STORE 消费: 定义处不装配, 存储用 MOV A,#imm; MOV sym,A */
static bool value_uses_only_store_once(ISelContext *isel, ValueName v) {
    C251GenContext *ctx = isel && isel->ctx ? isel->ctx : NULL;
    Func *fn = ctx ? ctx->current_func : NULL;
    if (!fn || !fn->blocks || v <= 0) return false;
    int uses = 0;
    for (Iter bit = list_iter(fn->blocks); !iter_end(bit);) {
        Block *b = iter_next(&bit);
        if (!b) continue;
        List *lists[2] = { b->phis, b->instrs };
        for (int li = 0; li < 2; li++) {
            if (!lists[li]) continue;
            for (Iter it = list_iter(lists[li]); !iter_end(it);) {
                Instr *u = iter_next(&it);
                if (!u || u->op == IROP_NOP || !u->args) continue;
                for (int k = 0; k < u->args->len; k++) {
                    ValueName av = *(ValueName*)list_get(u->args, k);
                    if (av != v) continue;
                    uses++;
                    if (u->op != IROP_STORE || k != 1) return false;
                    if (!(u->mem_type && u->mem_type->size <= 1)) return false;
                }
            }
        }
    }
    return uses == 1;
}

/* 常量只被类型转换指令消费 (INTTOPTR/TRUNC/ZEXT/SEXT/BITCAST): 转换侧
 * 从 value_to_const 直接取常量, def 处无需装配 (far 指针常量地址等)。 */
static bool value_uses_only_casts(ISelContext *isel, ValueName v) {
    C251GenContext *ctx = isel && isel->ctx ? isel->ctx : NULL;
    Func *fn = ctx ? ctx->current_func : NULL;
    if (!fn || !fn->blocks || v <= 0) return false;
    int uses = 0;
    for (Iter bit = list_iter(fn->blocks); !iter_end(bit);) {
        Block *b = iter_next(&bit);
        if (!b) continue;
        List *lists[2] = { b->phis, b->instrs };
        for (int li = 0; li < 2; li++) {
            if (!lists[li]) continue;
            for (Iter it = list_iter(lists[li]); !iter_end(it);) {
                Instr *u = iter_next(&it);
                if (!u || u->op == IROP_NOP || !u->args) continue;
                for (int k = 0; k < u->args->len; k++) {
                    ValueName av = *(ValueName*)list_get(u->args, k);
                    if (av != v) continue;
                    uses++;
                    if (u->op != IROP_INTTOPTR && u->op != IROP_PTRTOINT
                        && u->op != IROP_TRUNC && u->op != IROP_ZEXT
                        && u->op != IROP_SEXT && u->op != IROP_BITCAST)
                        return false;
                }
            }
        }
    }
    return uses > 0;
}

/* 把值 v 加载到寄存器 w：v 已在 w 跳过；否则按 寄存器/常量/溢出槽 顺序。
 * 32 位源取低字 (TRUNC 语义; 高字在 DR 路径单独处理)。 */
static int load_value_to_wr(ISelContext* isel, ValueName v, int w) {
    C251GenContext *ctx = isel->ctx;
    char wbuf[16]; wr_name(wbuf, sizeof(wbuf), w);
    int r = isel_value_reg(ctx, v);
    if (r == w) return 0;
    if (r >= 0) {
        if (value_is_32(ctx, v)) {
            /* 32 位值 → 低字 WR(w) = WR(r+2) */
            char rbuf[16]; wr_name(rbuf, sizeof(rbuf), r + 2);
            isel_emit(isel, "MOV", wbuf, rbuf);
        } else {
            char rbuf[16]; wr_name(rbuf, sizeof(rbuf), r);
            isel_emit(isel, "MOV", wbuf, rbuf);
        }
        return 0;
    }
    char *k = c251_key(v);
    int64_t *cv = (int64_t*)dict_get(ctx->value_to_const, k);
    free(k);
    if (cv) {
        char imm[32]; snprintf(imm, sizeof(imm), "#%lld", (value_is_32(ctx, v) ? (*cv & 0xFFFF) : (*cv & 0xFFFF)));
        isel_emit(isel, "MOV", wbuf, imm);
        return 0;
    }
    /* ADDR 产物作为值（指针变量/传参/比较）：物化符号地址 → MOV WRj,#sym */
    char *asym = value_to_addr_lookup(ctx, v);
    if (asym) {
        char saddr[64]; snprintf(saddr, sizeof(saddr), "#%s", asym);
        isel_emit(isel, "MOV", wbuf, saddr);
        return 0;
    }
    char *sp = c251_value_spill(ctx, v);
    if (sp) {
        if (value_is_32(ctx, v)) {
            /* 32 位槽: 低字在 slot+2 (大端) */
            char slo[80]; snprintf(slo, sizeof(slo), "(%s + 2)", sp);
            isel_emit(isel, "MOV", wbuf, slo);
        } else {
            isel_emit(isel, "MOV", wbuf, sp);
        }
        return 0;
    }
    c251_error("c251 isel: 值 %d 无寄存器/常量/槽可加载\n", v);
    return -1;
}

/* ============================================================
 * 32 位 (long) DRk 寄存器机制
 * DRk = WRk:WR(k+2) 对 (k ∈ {0,4,8,12}); WRk = 高字, WR(k+2) = 低字
 * 32 位值占 reg_val[k/2] 与 reg_val[(k+2)/2] 两槽 (同值), value_to_reg 存 k
 * ============================================================ */

/* WR w 槽可否被占用 (空闲 / 槽值已死): 死值若是 32 位对 (partner 同值) 一并清除 */
static bool wr_take(ISelContext* isel, int w) {
    int i = w / 2;
    if (isel->reg_val[i] < 0) return true;
    ValueName rv = isel->reg_val[i];
    if (value_is_pinned(isel, rv)) return false;
    if (value_still_used(isel, rv, isel->block_instr_pos)) return false;
    if (isel->reg_val[i ^ 1] == rv) isel->reg_val[i ^ 1] = -1;
    isel->reg_val[i] = -1;
    return true;
}

/* DR k 对可用? 两槽空闲, 或占用值已死 (回收: 清两槽 + 删绑定) */
static bool dr_pair_take(ISelContext* isel, int k) {
    int i1 = k/2, i2 = (k+2)/2;
    /* 固定区间覆盖当前块的 pinned 值即使此刻不在 reg_val 登记, 也不可挪用 */
    if (dr_pair_has_pinned(isel, k)) return false;
    for (int c = 0; c < 2; c++) {
        int i = (c == 0) ? i1 : i2;
        ValueName rv = isel->reg_val[i];
        if (rv < 0) continue;
        if (value_is_pinned(isel, rv)) return false;
        if (value_still_used(isel, rv, isel->block_instr_pos)) return false;
        char *kk = c251_key(rv);
        dict_remove(isel->ctx->value_to_reg, kk); free(kk);
        if (value_is_32(isel->ctx, rv)) { isel->reg_val[i1] = -1; isel->reg_val[i2] = -1; }
        else isel->reg_val[i] = -1;
    }
    return true;
}

/* 强制取 DR k 对: 其中占用的活值写槽并解绑 (槽权威: 后续通过 spill 重载) */
static void dr_pair_force(ISelContext* isel, int k) {
    int i1 = k/2, i2 = (k+2)/2;
    for (int c = 0; c < 2; c++) {
        int i = (c == 0) ? i1 : i2;
        ValueName rv = isel->reg_val[i];
        if (rv < 0) continue;
        char *sp = alloc_spill_w(isel, rv);
        char wbuf[16]; wr_name(wbuf, sizeof(wbuf), i * 2);
        isel_emit(isel, "MOV", sp, wbuf);
        if (value_is_32(isel->ctx, rv)) {
            int j = i ^ 1;
            if (isel->reg_val[j] == rv) {
                char wbuf2[16]; wr_name(wbuf2, sizeof(wbuf2), j * 2);
                char slo[80]; snprintf(slo, sizeof(slo), "(%s + 2)", sp);
                isel_emit(isel, "MOV", slo, wbuf2);
                isel->reg_val[j] = -1;
            }
        }
        char *kk = c251_key(rv);
        dict_remove(isel->ctx->value_to_reg, kk); free(kk);
        isel->reg_val[i] = -1;
    }
}

/* 选临时 DRk (c251_dr_bases): 空闲/死值回收 → 强制溢出兜底 (永不失败, 临时不登记) */
static int isel_temp_dr(ISelContext* isel, int avoid_wr) {
    for (int i = 0; i < C251_N_DR; i++) {
        int k = c251_dr_bases[i];
        if (k == avoid_wr || k + 2 == avoid_wr) continue;
        if (dr_pair_take(isel, k)) return k;
    }
    for (int pass = 0; pass < 2; pass++) {
        for (int i = 0; i < C251_N_DR; i++) {
            int k = c251_dr_bases[i];
            if (k == avoid_wr || k + 2 == avoid_wr) continue;
            if (pass == 0 && dr_pair_has_pinned(isel, k)) continue;
            if (pass == 1 && dr_pair_has_pinned(isel, k)) {
                /* 极端: DR 全被 pinned 占 → unpin 槽上 pinned 值后强制溢出 */
                for (int c = 0; c < 2; c++) {
                    int ii = (c == 0) ? k / 2 : (k + 2) / 2;
                    ValueName rv = isel->reg_val[ii];
                    if (rv >= 0 && value_is_pinned(isel, rv)) {
                        char *rk = c251_key(rv);
                        dict_remove(isel->pinned_wr, rk);
                        free(rk);
                    }
                }
            }
            dr_pair_force(isel, k);
            return k;
        }
    }
    return -1;
}

/* 分配 DRk 给 32 位值 (两槽同值登记)。空闲 → 死值回收 → 强制溢出兜底。 */
static int isel_alloc_dr(ISelContext* isel, ValueName val) {
    C251GenContext *ctx = isel->ctx;
    char *key = c251_key(val);
    int *exist = (int*)dict_get(ctx->value_to_reg, key);
    if (exist) { free(key); return *exist; }
    {
        Pinned *pn = (Pinned*)dict_get(isel->pinned_wr, key);
        if (pn && pn->is32) {
            int k = pn->wr;
            int i1 = k / 2, i2 = (k + 2) / 2;
            if ((isel->reg_val[i1] >= 0 && isel->reg_val[i1] != val)
                || (isel->reg_val[i2] >= 0 && isel->reg_val[i2] != val))
                dr_pair_force(isel, k);
            isel->reg_val[i1] = val;
            isel->reg_val[i2] = val;
            int *slot = malloc(sizeof(int)); *slot = k;
            dict_put(ctx->value_to_reg, key, slot);
            return k;
        }
    }
    int pos = isel->block_instr_pos;
    /* 32 位 helper 操作数优先分到约定 DR 对 (lhs→DR4, rhs→DR0) */
    {
        int pref = c251_helper_pref_dr(isel, val);
        if (pref >= 0 && (isel->reg_val[pref / 2] < 0 && isel->reg_val[(pref + 2) / 2] < 0)
            && !dr_pair_has_pinned(isel, pref)) {
            isel->reg_val[pref / 2] = val;
            isel->reg_val[(pref + 2) / 2] = val;
            int *slot = malloc(sizeof(int)); *slot = pref;
            dict_put(ctx->value_to_reg, key, slot);
            return pref;
        }
    }
    /* 空闲对 (跳过固定区间内 pinned 值占用的 DR 对); 顺序按 dr_alloc_order
     * (有 helper 调用的函数先给 DR12/DR8, 让 DR0/DR4 留给 helper 操作数) */
    int dord[4], dord_n = 0;
    if (isel->dr_alloc_n > 0) {
        for (int di = 0; di < isel->dr_alloc_n; di++) dord[dord_n++] = isel->dr_alloc_order[di];
    } else {
        for (int di = 0; di < C251_N_DR; di++) dord[dord_n++] = c251_dr_bases[di];
    }
    for (int di = 0; di < dord_n; di++) {
        int k = dord[di];
        if (dr_pair_has_pinned(isel, k)) continue;
        if (isel->reg_val[k/2] < 0 && isel->reg_val[(k+2)/2] < 0) {
            isel->reg_val[k/2] = val; isel->reg_val[(k+2)/2] = val;
            int *slot = malloc(sizeof(int)); *slot = k;
            dict_put(ctx->value_to_reg, key, slot);
            return k;
        }
    }
    /* 死值回收: 两槽都死 (各自由 wr_take 语义) */
    for (int di = 0; di < dord_n; di++) {
        int k = dord[di];
        int i1 = k/2, i2 = (k+2)/2;
        ValueName a = isel->reg_val[i1], b = isel->reg_val[i2];
        if (a < 0 || b < 0) continue;
        bool ad = !value_still_used(isel, a, pos) && !value_is_pinned(isel, a);
        bool bd = !value_still_used(isel, b, pos) && !value_is_pinned(isel, b);
        if (ad && bd) {
            isel->reg_val[i1] = val; isel->reg_val[i2] = val;
            int *slot = malloc(sizeof(int)); *slot = k;
            dict_put(ctx->value_to_reg, key, slot);
            return k;
        }
    }
    /* 强制溢出: 第一对中活值溢出 (32 位对整体溢出); pass 0 跳过含 pinned 的 DR */
    for (int pass = 0; pass < 2; pass++)
    for (int di = 0; di < C251_N_DR; di++) {
        int k = c251_dr_bases[di];
        if (pass == 0 && dr_pair_has_pinned(isel, k)) continue;
        if (pass == 1 && dr_pair_has_pinned(isel, k)) {
            for (int c2 = 0; c2 < 2; c2++) {
                int ii = (c2 == 0) ? k / 2 : (k + 2) / 2;
                ValueName rv = isel->reg_val[ii];
                if (rv >= 0 && value_is_pinned(isel, rv)) {
                    char *rk = c251_key(rv);
                    dict_remove(isel->pinned_wr, rk);
                    free(rk);
                }
            }
        }
        int i1 = k/2, i2 = (k+2)/2;
        for (int c = 0; c < 2; c++) {
            int i = (c == 0) ? i1 : i2;
            ValueName rv = isel->reg_val[i];
            if (rv < 0) continue;
            char *sp = alloc_spill_w(isel, rv);
            char wbuf[16]; wr_name(wbuf, sizeof(wbuf), i * 2);
            isel_emit(isel, "MOV", sp, wbuf);
            if (value_is_32(ctx, rv)) {
                /* 32 位对: 低字也溢出 + 解除两槽绑定 */
                int j = i ^ 1;
                if (isel->reg_val[j] == rv) {
                    char wbuf2[16]; wr_name(wbuf2, sizeof(wbuf2), j * 2);
                    char slo[80]; snprintf(slo, sizeof(slo), "(%s + 2)", sp);
                    isel_emit(isel, "MOV", slo, wbuf2);
                    isel->reg_val[j] = -1;
                }
            }
            char *kk = c251_key(rv);
            dict_remove(ctx->value_to_reg, kk); free(kk);
            isel->reg_val[i] = -1;
        }
        isel->reg_val[i1] = val; isel->reg_val[i2] = val;
        int *slot = malloc(sizeof(int)); *slot = k;
        dict_put(ctx->value_to_reg, key, slot);
        return k;
    }
    return 0; /* 理论不可达 */
}

static int value_dr_base(C251GenContext* ctx, ValueName v);

/* 32 位源就地分配: src 在 DR 对 r 且本指令后死亡 (非跨块/无后续使用) →
 * dest 复用 r (计算完成覆盖 src; 固定/phi 值下一轮由块入口绑定/边拷贝复用同物理值)。
 * 返回 DR 基址或 -1 (调用方走 isel_alloc_dr)。 */
/* 值 v 除 cur 这条指令外是否再无任何使用 (含其它块与 phi 臂) */
static bool c251_value_dead_after(ISelContext* isel, ValueName v, Instr* cur) {
    if (!isel || !isel->ctx || !isel->ctx->current_func || v < 0) return false;
    Func *fn = isel->ctx->current_func;
    if (!fn->blocks) return false;
    for (Iter bit = list_iter(fn->blocks); !iter_end(bit);) {
        Block *b = iter_next(&bit);
        if (!b) continue;
        for (int pass = 0; pass < 2; pass++) {
            List *L = (pass == 0) ? b->phis : b->instrs;
            if (!L) continue;
            for (Iter it = list_iter(L); !iter_end(it);) {
                Instr *ii = iter_next(&it);
                if (!ii || ii == cur || !ii->args) continue;
                for (int k = 0; k < ii->args->len; k++)
                    if (*(ValueName*)list_get(ii->args, k) == v) return false;
            }
        }
    }
    return true;
}

static int isel_alloc_dr_inplace(ISelContext* isel, ValueName dest, ValueName src) {
    if (!isel || dest <= 0 || src <= 0) return -1;
    C251GenContext *ctx = isel->ctx;
    char *dk = c251_key(dest);
    int *ex = (int*)dict_get(ctx->value_to_reg, dk);
    if (ex) { int k = *ex; free(dk); return k; }
    if (isel->pinned_wr && dict_get(isel->pinned_wr, dk)) { free(dk); return -1; }
    free(dk);
    int r = value_dr_base(ctx, src);
    if (r < 0) return -1;
    /* pinned 源: 循环携带 phi 允许覆盖 (早写下一轮值; 边拷贝同目标即 no-op);
     * pinned 非 phi (参数/不变量/load/计算值) 仅当 src 在本指令之后再无任何使用
     * 时可被 dest 接管 (否则后续块会按 pinned 重新绑定已被覆盖的寄存器) */
    if (value_is_pinned(isel, src)) {
        char *sk = c251_key(src);
        Pinned *spn = isel->pinned_wr ? (Pinned*)dict_get(isel->pinned_wr, sk) : NULL;
        bool pinned_phi = spn && spn->is_phi;
        free(sk);
        if (pinned_phi) {
            /* 循环携带 phi: 保持原有约束 (本指令后不再使用才可就地覆盖) */
            if (is_global_live(isel->global_live, src)) return -1;
            if (value_still_used(isel, src, isel->block_instr_pos + 1)) return -1;
        } else {
            /* pinned 非 phi: 仅当 src 在全函数内再无其它使用时才可被 dest 接管
             * (否则后续块会按 pinned 重新绑定已被覆盖的寄存器) */
            Instr *cur = (isel->block_instrs && isel->block_instr_pos >= 0
                          && isel->block_instr_pos < isel->block_instr_count)
                         ? isel->block_instrs[isel->block_instr_pos] : NULL;
            bool dead = cur && c251_value_dead_after(isel, src, cur);
            if (!dead) return -1;
            /* src 的寄存器/pinned 绑定在本指令发射完毕后再解除
             * (指令内部还要靠它免拷贝地读 src) */
            isel->inplace_dead_src = (int)src;
        }
    } else {
        if (is_global_live(isel->global_live, src)) return -1;
        if (value_still_used(isel, src, isel->block_instr_pos + 1)) return -1;
    }
    isel->reg_val[r/2] = dest;
    isel->reg_val[(r+2)/2] = dest;
    int *slot = malloc(sizeof(int)); *slot = r;
    dict_put(ctx->value_to_reg, c251_key(dest), slot);
    return r;
}

/* helper 调用前把操作数搬进 DR4/DR0 会在 reg_val 里留下"重复绑定":
 * 值本身可能还住在 DR24/DR28 (家槽) 或槽里。调用返回后 DR4/DR0 已被结果覆盖,
 * 这些陈旧槽必须清掉, 否则后面会把旧值当成"仍在 DR4/DR0"而跳过装载。 */
static void dr_pair_clear_stale(ISelContext* isel, int k) {
    if (!isel || !isel->ctx) return;
    for (int c = 0; c < 2; c++) {
        int ii = (c == 0) ? k / 2 : (k + 2) / 2;
        if (ii < 0 || ii >= C251_N_WR) continue;
        ValueName rv = isel->reg_val[ii];
        if (rv < 0) continue;
        char *key = c251_key(rv);
        int *cur = (int*)dict_get(isel->ctx->value_to_reg, key);
        int curreg = cur ? *cur : -99;
        free(key);
        if (curreg != k) { isel->reg_val[ii] = -1; continue; }
    }
}

/* 32 位值的 DR 基址绑定 (不变量: 32 位值绑定必须是 4 的倍数 DR 基址)。
 * 非 32 位 / 未绑定 / 非法绑定 (WR 索引被误当 DR 基址 "DR2" 类) 返回 -1 */
/* 合法 DR 对基址: DR0/DR4/DR8/DR12 为通用池, DR24/DR28 (R24..R31) 作 32 位
 * 参数的"家寄存器" —— 既不在临时池内, 也不被 32 位 helper (DR16/DR20) 破坏。 */
static bool c251_is_dr_base(int r) {
    return r >= 0 && r <= 28 && (r % 4) == 0;
}

static int value_dr_base(C251GenContext* ctx, ValueName v) {
    if (!ctx || v < 0 || !value_is_32(ctx, v)) return -1;
    int r = isel_value_reg(ctx, v);
    if (!c251_is_dr_base(r)) return -1;
    return r;
}

/* 把 32 位值 v 加载到 DRk (WRk=高字, WR(k+2)=低字)。源: DR/16 位 WR/常量/槽。 */
static int load_value_to_dr(ISelContext* isel, ValueName v, int k) {
    C251GenContext *ctx = isel->ctx;
    char wlo[16], whi[16];
    wr_name(wlo, sizeof(wlo), k + 2);
    wr_name(whi, sizeof(whi), k);
    int r = isel_value_reg(ctx, v);
    if (r == k) return 0;
    if (r >= 0) {
        if (value_is_32(ctx, v)) {
            if (c251_is_dr_base(r)) {
                /* DR 对 → DR 对: 单条 MOV DRk,DRsrc (7F, Keil 验证) */
                char dk[16], ds[16];
                snprintf(dk, sizeof(dk), "DR%d", k);
                snprintf(ds, sizeof(ds), "DR%d", r);
                isel_emit(isel, "MOV", dk, ds);
                return 0;
            }
            char rlo[16], rhi[16];
            wr_name(rlo, sizeof(rlo), r + 2);
            wr_name(rhi, sizeof(rhi), r);
            isel_emit(isel, "MOV", wlo, rlo);
            isel_emit(isel, "MOV", whi, rhi);
        } else {
            /* 16 位源: 低字 = 源, 高字 = 0 (XRL WR,WR = 2B vs MOV #0 4B) */
            char rlo[16]; wr_name(rlo, sizeof(rlo), r);
            isel_emit(isel, "MOV", wlo, rlo);
            isel_emit(isel, "XRL", whi, whi);
        }
        return 0;
    }
    char *k2 = c251_key(v);
    int64_t *cv = (int64_t*)dict_get(ctx->value_to_const, k2);
    free(k2);
    if (cv) {
        unsigned long vv = (unsigned long)*cv & 0xFFFFFFFFUL;
        char dk[16]; snprintf(dk, sizeof(dk), "DR%d", k);
        if (vv == 0) { isel_emit(isel, "SUB", dk, dk); return 0; }      /* SUB d,d = 0 (2B) */
        if ((vv >> 16) == 0) {                                          /* MOV DRk,#imm16 (4B) */
            char imm[32]; snprintf(imm, sizeof(imm), "#%lu", vv & 0xFFFF);
            isel_emit(isel, "MOV", dk, imm);
            return 0;
        }
        if ((vv >> 16) == 0xFFFF && (vv & 0x8000)) {   /* 负 imm16 符号扩展 (kind 0xC) */
            char imm[32]; snprintf(imm, sizeof(imm), "#%ld", (long)(int32_t)vv);
            isel_emit(isel, "MOV", dk, imm);
            return 0;
        }
        char ilo[32]; snprintf(ilo, sizeof(ilo), "#0x%04lX", vv & 0xFFFF);
        char ihi[32]; snprintf(ihi, sizeof(ihi), "#0x%04lX", (vv >> 16) & 0xFFFF);
        isel_emit(isel, "MOV", wlo, ilo);
        isel_emit(isel, "MOV", whi, ihi);
        return 0;
    }
    char *sp = c251_value_spill(ctx, v);
    if (sp) {
        if (value_is_32(ctx, v)) {
            char dk[16]; snprintf(dk, sizeof(dk), "DR%d", k);
            isel_emit(isel, "MOV", dk, sp);   /* 单条 MOV DRk,dir16 (7E (k/4)F) */
        } else {
            /* 16 位槽被当作 32 位源使用 (宽类型不匹配/提升): 低字读槽, 高字零扩展
             * (禁止直接 MOV DRk,sp 越界读相邻槽 2 字节) */
            isel_emit(isel, "MOV", wlo, sp);
            isel_emit(isel, "XRL", whi, whi);
        }
        return 0;
    }
    c251_error("c251 isel: 32 位值 %d 无寄存器/常量/槽可加载\n", v);
    isel_emit(isel, "MOV", wlo, "#0");
    isel_emit(isel, "MOV", whi, "#0");
    return -1;
}

/* 32 位常量物化到 DRk (imm_label 内联常量: s2=-1 但值在 ins->imm.ival) */
static void materialize_imm32_to_dr(ISelContext* isel, long long imm, int k) {
    unsigned long vv = (unsigned long)imm & 0xFFFFFFFFUL;
    char dk[16], wlo[16], whi[16];
    snprintf(dk, sizeof(dk), "DR%d", k);
    wr_name(wlo, sizeof(wlo), k + 2);
    wr_name(whi, sizeof(whi), k);
    if (vv == 0) { isel_emit(isel, "SUB", dk, dk); return; }
    if ((vv >> 16) == 0) {
        char im[32]; snprintf(im, sizeof(im), "#%lu", vv & 0xFFFF);
        isel_emit(isel, "MOV", dk, im);
        return;
    }
    if ((vv >> 16) == 0xFFFF && (vv & 0x8000)) {
        char im[32]; snprintf(im, sizeof(im), "#%ld", (long)(int32_t)vv);
        isel_emit(isel, "MOV", dk, im);
        return;
    }
    char ilo[32], ihi[32];
    snprintf(ilo, sizeof(ilo), "#0x%04lX", vv & 0xFFFF);
    snprintf(ihi, sizeof(ihi), "#0x%04lX", (vv >> 16) & 0xFFFF);
    isel_emit(isel, "MOV", wlo, ilo);
    isel_emit(isel, "MOV", whi, ihi);
}

/* 4 字节槽清零 (编码器无 MOV dir16,#imm — 经临时 WR) */
static void zero32_spill(ISelContext* isel, const char *sp) {
    int t = isel_temp_wr(isel, -1, -1);
    char tbuf[16]; wr_name(tbuf, sizeof(tbuf), t);
    char slo[80]; snprintf(slo, sizeof(slo), "(%s + 2)", sp);
    isel_emit(isel, "XRL", tbuf, tbuf);          /* XRL WRt,WRt = 0 (2B) */
    isel_emit(isel, "MOV", sp, tbuf);
    isel_emit(isel, "MOV", slo, tbuf);
}

/* 取一个 DR 对 (临时, 避开 avoid 列表): 空闲 → 死值回收 → 强制溢出 (永不失败) */
static int isel_take_dr(ISelContext* isel, const int *avoid, int nav) {
    return isel_temp_dr_avoid(isel, avoid, nav);
}

/* 32 位值 v 是否被"字节宽"上下文使用 (TRUNC 到 char/bool, 或使用者类型 <= 1 字节):
 * 251 的字节寄存器字段只有 4 位 (R0..R15), 落在 DR16..DR28 (R16..R31) 的值
 * 一旦要做字节访问就编不出来 → 这种值不能搬到高寄存器"家槽"。 */
static bool c251_value_has_byte_use(C251GenContext *ctx, ValueName v) {
    if (!ctx || !ctx->current_func || v < 0) return true;
    Func *fn = ctx->current_func;
    if (!fn->blocks) return true;
    for (Iter bit = list_iter(fn->blocks); !iter_end(bit);) {
        Block *b = iter_next(&bit);
        if (!b) continue;
        for (int pass = 0; pass < 2; pass++) {
            List *L = (pass == 0) ? b->phis : b->instrs;
            if (!L) continue;
            for (Iter it = list_iter(L); !iter_end(it);) {
                Instr *ii = iter_next(&it);
                if (!ii || !ii->args) continue;
                bool uses = false;
                for (int k = 0; k < ii->args->len; k++)
                    if (*(ValueName*)list_get(ii->args, k) == v) { uses = true; break; }
                if (!uses) continue;
                if (ii->type && ii->type->size <= 1) {
                    return true;
                }
                if (ii->mem_type && ii->mem_type->size <= 1) {
                    return true;
                }
                if (ii->op == IROP_TRUNC) {
                    return true;
                }
                if (ii->op == IROP_PHI) {
                    /* phi 结果类型未知 → 保守 */
                    if (ii->type && ii->type->size <= 2) return true;
                }
            }
        }
    }
    return false;
}

/* 32 位值 → 4 字节槽 (槽权威: 大端 slot=高字, slot+2=低字) */
static void spill_store32(ISelContext* isel, ValueName v, const char *sp) {
    int r = isel_value_reg(isel->ctx, v);
    char slo[80]; snprintf(slo, sizeof(slo), "(%s + 2)", sp);
    if (c251_is_dr_base(r)) {
        /* DR 绑定: 单条 MOV dir16,DRk (7A (k/4)F, Keil 验证) — 2 条 16 位存 → 1 条 */
        char ds[16]; snprintf(ds, sizeof(ds), "DR%d", r);
        isel_emit(isel, "MOV", sp, ds);
        return;
    }
    if (r >= 0) {
        char wlo[16], whi[16];
        wr_name(wlo, sizeof(wlo), r + 2);
        wr_name(whi, sizeof(whi), r);
        isel_emit(isel, "MOV", slo, wlo);
        isel_emit(isel, "MOV", sp, whi);
    } else {
        zero32_spill(isel, sp);
    }
}

/* 32 位值从槽读出到临时 DR (槽权威路径) */
static int load_spill_to_temp_dr(ISelContext* isel, ValueName v) {
    int kt = isel_temp_dr(isel, -1);
    if (kt < 0) return -1;
    load_value_to_dr(isel, v, kt);
    return kt;
}

/* 32 位值 v 若在 DR 中: 落槽并解除绑定 (释放 DR 对给后续计算用) */
static void spill_and_free_dr(ISelContext* isel, ValueName v) {
    C251GenContext *ctx = isel->ctx;
    if (v < 0) return;
    int r = isel_value_reg(ctx, v);
    if (r >= 0 && value_is_32(ctx, v)) {
        char *sp = alloc_spill_w(isel, v);
        spill_store32(isel, v, sp);
        char *k = c251_key(v);
        dict_remove(ctx->value_to_reg, k); free(k);
        isel->reg_val[r/2] = -1;
        isel->reg_val[(r+2)/2] = -1;
    }
}

/* 装载 v 的高 16 位到 WR w (32 位源: 高字; 16 位源: 0; 常量: >>16; 槽: slot) */
static void load_hiword_to_wr(ISelContext* isel, ValueName v, int w) {
    C251GenContext *ctx = isel->ctx;
    char wbuf[16]; wr_name(wbuf, sizeof(wbuf), w);
    int r = isel_value_reg(ctx, v);
    if (r >= 0) {
        if (value_is_32(ctx, v)) {
            char rbuf[16]; wr_name(rbuf, sizeof(rbuf), r);
            isel_emit(isel, "MOV", wbuf, rbuf);
        } else {
            isel_emit(isel, "MOV", wbuf, "#0");
        }
        return;
    }
    char *k = c251_key(v);
    int64_t *cv = (int64_t*)dict_get(ctx->value_to_const, k);
    free(k);
    if (cv) {
        char imm[32]; snprintf(imm, sizeof(imm), "#%lld", ((unsigned long long)*cv >> 16) & 0xFFFF);
        isel_emit(isel, "MOV", wbuf, imm);
        return;
    }
    char *sp = c251_value_spill(ctx, v);
    if (sp) {
        /* 32 位槽高字在槽首; 16 位槽高字恒 0 (与寄存器路径一致, 零扩展) */
        if (value_is_32(ctx, v)) isel_emit(isel, "MOV", wbuf, sp);
        else isel_emit(isel, "MOV", wbuf, "#0");
        return;
    }
    isel_emit(isel, "MOV", wbuf, "#0");
}

/* 低字装载: 支持内联立即数 (s2 = -1 且 ins 带 imm 标签, 值在 ins->imm.ival) */
static void load_lowword_src(ISelContext* isel, Instr* ins, ValueName v, int w) {
    if (v < 0 && has_imm_label(ins)) {
        unsigned long vv = (unsigned long)ins->imm.ival;
        char imm[32]; snprintf(imm, sizeof(imm), "#0x%04lX", vv & 0xFFFF);
        char wbuf[16]; wr_name(wbuf, sizeof(wbuf), w);
        isel_emit(isel, "MOV", wbuf, imm);
        return;
    }
    load_value_to_wr(isel, v, w);
}

/* 高字装载: 支持内联立即数 */
static void load_hiword_src(ISelContext* isel, Instr* ins, ValueName v, int w) {
    if (v < 0 && has_imm_label(ins)) {
        unsigned long vv = (unsigned long)ins->imm.ival;
        char imm[32]; snprintf(imm, sizeof(imm), "#0x%04lX", (vv >> 16) & 0xFFFF);
        char wbuf[16]; wr_name(wbuf, sizeof(wbuf), w);
        isel_emit(isel, "MOV", wbuf, imm);
        return;
    }
    load_hiword_to_wr(isel, v, w);
}

/* 32 位二元运算 (ADD/SUB/ANL/ORL/XRL): DRk,DRk 形态。s1→dest DR, s2→临时 DR。 */
/* 取值的编译期常量 (v<0 时看 imm_label; 否则查 value_to_const) */
static int isel_const_of(C251GenContext* ctx, Instr* ins, ValueName v, int64_t* out) {
    if (!ctx || !out) return 0;
    if (v < 0) {
        if (has_imm_label(ins)) { *out = ins->imm.ival; return 1; }
        return 0;
    }
    char *k = c251_key(v);
    int64_t *cv = (int64_t*)dict_get(ctx->value_to_const, k);
    free(k);
    if (cv) { *out = *cv; return 1; }
    return 0;
}

/* 32 位常量 → DRk,#data16 操作数字符串 (#lo 零扩展 / #-n 符号扩展; Keil g7/g8):
 * hi==0 → 0data16; hi==0xFFFF → 1data16。返回 1 成功, 0 不适用。 */
static int dr_imm16_str(unsigned long v, char* out, size_t n) {
    unsigned long hi = (v >> 16) & 0xFFFF, lo = v & 0xFFFF;
    if (hi == 0) { snprintf(out, n, "#%lu", lo); return 1; }
    if (hi == 0xFFFF) { snprintf(out, n, "#%ld", (long)(int32_t)v); return 1; }
    return 0;
}

/* 32 位 DRk,DRk 运算发射:
 *   ADD/SUB: ADD/SUB DRk,DRk (2F/9F — Keil 验证)
 *   ANL/ORL/XRL: Keil 对 32 位逻辑用 2× 16 位 WRj,WRk (5D/4D/6D);
 *                4F/5F/6F (DRk,DRk) 在 Keil golden 中从未出现 → 不用 */
static void emit_dr_op(ISelContext* isel, const char* opm, int k1, int k2) {
    if (!strcmp(opm, "ANL") || !strcmp(opm, "ORL") || !strcmp(opm, "XRL")) {
        char a1[16], a2[16], b1[16], b2[16];
        wr_name(a1, sizeof(a1), k1);      wr_name(a2, sizeof(a2), k1 + 2);
        wr_name(b1, sizeof(b1), k2);      wr_name(b2, sizeof(b2), k2 + 2);
        isel_emit(isel, opm, a1, b1);
        isel_emit(isel, opm, a2, b2);
        return;
    }
    char d1[16], d2[16];
    snprintf(d1, sizeof(d1), "DR%d", k1);
    snprintf(d2, sizeof(d2), "DR%d", k2);
    isel_emit(isel, opm, d1, d2);
}

static void emit_dr_binop(ISelContext* isel, const char* opm, Instr* ins,
                          ValueName s1, ValueName s2) {
    C251GenContext *ctx = isel->ctx;
    int k = isel_alloc_dr_inplace(isel, ins->dest, s1);
    if (k < 0) k = isel_alloc_dr(isel, ins->dest);
    if (k >= 0) {
        char d1[16]; snprintf(d1, sizeof(d1), "DR%d", k);
        if (s1 < 0 && has_imm_label(ins)) materialize_imm32_to_dr(isel, ins->imm.ival, k);
        else if (load_value_to_dr(isel, s1, k) < 0) return;
        /* 常量快速路径 (Keil g6/g7/g8 实测) */
        {
            int64_t cv2;
            if (value_dr_base(ctx, s2) < 0 && isel_value_reg(ctx, s2) < 0 &&
                isel_const_of(ctx, ins, s2, &cv2)) {
                if (!strcmp(opm, "ADD") || !strcmp(opm, "SUB")) {
                    long long delta = (opm[0] == 'A') ? (long long)cv2 : -(long long)cv2;
                    if (delta == 1 || delta == 2 || delta == 4) {
                        char im[8]; snprintf(im, sizeof(im), "#%lld", delta);
                        isel_emit(isel, "INC", d1, im);      /* INC DRk,#1/2/4 (2B) */
                        return;
                    }
                    if (delta == -1 || delta == -2 || delta == -4) {
                        char im[8]; snprintf(im, sizeof(im), "#%lld", -delta);
                        isel_emit(isel, "DEC", d1, im);      /* DEC DRk,#1/2/4 (2B) */
                        return;
                    }
                    char immstr[32];
                    if (dr_imm16_str((unsigned long)cv2, immstr, sizeof(immstr))) {
                        isel_emit(isel, opm, d1, immstr);    /* ADD/SUB DRk,#data16 (4B) */
                        return;
                    }
                } else {   /* ANL/ORL/XRL 常量: 2× 16 位 WRj,#imm16 (Keil g8 同款) */
                    unsigned long v = (unsigned long)cv2;
                    unsigned hi = (unsigned)((v >> 16) & 0xFFFF), lo = (unsigned)(v & 0xFFFF);
                    char wh[16], wl[16];
                    wr_name(wh, sizeof(wh), k);
                    wr_name(wl, sizeof(wl), k + 2);
                    int is_anl = !strcmp(opm, "ANL");
                    unsigned words[2]; words[0] = hi; words[1] = lo;
                    char* wnames[2]; wnames[0] = wh; wnames[1] = wl;
                    for (int wi = 0; wi < 2; wi++) {
                        unsigned u = words[wi];
                        int noop = (is_anl && u == 0xFFFF) || (!is_anl && u == 0);
                        if (noop) continue;
                        if (is_anl && u == 0) { isel_emit(isel, "XRL", wnames[wi], wnames[wi]); continue; }
                        char im[16]; snprintf(im, sizeof(im), "#%u", u);
                        isel_emit(isel, opm, wnames[wi], im);
                    }
                    return;
                }
            }
        }
        int k2 = value_dr_base(ctx, s2);
        if (k2 < 0) {
            k2 = isel_temp_dr(isel, k);
            if (k2 < 0) {
                /* DR 耗尽: 先溢出 dest 结果再重试 (释放一对) */
                char *sp = alloc_spill_w(isel, ins->dest);
                spill_store32(isel, ins->dest, sp);
                return;
            }
            if (s2 < 0 && has_imm_label(ins)) {
                materialize_imm32_to_dr(isel, ins->imm.ival, k2);
            } else if (load_value_to_dr(isel, s2, k2) < 0) {
                return;
            }
        }
        (void)d1;
        emit_dr_op(isel, opm, k, k2);
    } else {
        /* dest 溢出: 临时 DR 计算 → 4 字节槽 */
        int kt = isel_temp_dr(isel, -1);
        if (kt < 0) { c251_error("c251 isel: DR 耗尽 (32 位 op)"); return; }
        char d1[16]; snprintf(d1, sizeof(d1), "DR%d", kt);
        if (s1 < 0 && has_imm_label(ins)) materialize_imm32_to_dr(isel, ins->imm.ival, kt);
        else if (load_value_to_dr(isel, s1, kt) < 0) return;
        int k2 = value_dr_base(ctx, s2);
        if (k2 < 0) {
            k2 = isel_temp_dr(isel, kt);
            if (k2 < 0) return;
            if (s2 < 0 && has_imm_label(ins)) {
                materialize_imm32_to_dr(isel, ins->imm.ival, k2);
            } else {
                load_value_to_dr(isel, s2, k2);
            }
        }
        (void)d1;
        emit_dr_op(isel, opm, kt, k2);
        char *sp = alloc_spill_w(isel, ins->dest);
        spill_store32(isel, ins->dest, sp);
    }
}

/* 选空闲临时 DRk, 避开 avoid_drs (DR 索引 0/4/8/12 列表); 失败 -1 */
static int isel_temp_dr_avoid(ISelContext* isel, const int *avoid, int nav) {
    for (int di = 0; di < C251_N_DR; di++) {
        int k = c251_dr_bases[di];
        int hit = 0;
        for (int i = 0; i < nav; i++) if (avoid[i] == k) { hit = 1; break; }
        if (hit) continue;
        if (dr_pair_take(isel, k)) return k;
    }
    /* 强制溢出兜底 (避开 avoid 列表中的活 DR) */
    for (int di = 0; di < C251_N_DR; di++) {
        int k = c251_dr_bases[di];
        int hit = 0;
        for (int i = 0; i < nav; i++) if (avoid[i] == k) { hit = 1; break; }
        if (hit) continue;
        dr_pair_force(isel, k);
        return k;
    }
    return -1;
}

/* 32 位 helper 调用前的参数准备: 若 v 已在目标 DR 原位且本块内后续无使用
 * (非跨块) → 仅解绑保留物理内容, 省 spill(4B)+load(4B)。返回 true=已在目标位置。 */
static bool spill_free_dr_for_param(ISelContext* isel, ValueName v, int dr_target) {
    C251GenContext *ctx = isel->ctx;
    if (v < 0) return false;
    int r = isel_value_reg(ctx, v);
    bool pinned = value_is_pinned(isel, v);
    if (r == dr_target && value_is_32(ctx, v)) {
        if (pinned) return true;   /* 保留绑定; save/restore 负责跨 helper 保存 */
        if (!is_global_live(isel->global_live, v)
            && !value_still_used(isel, v, isel->block_instr_pos + 1)) {
            char *k = c251_key(v);
            dict_remove(ctx->value_to_reg, k); free(k);
            isel->reg_val[r/2] = -1;
            isel->reg_val[(r+2)/2] = -1;
            return true;
        }
        /* 活跃值已在目标 DR: 保留绑定, save/restore_live_regs_stack 跨 helper
         * 保存/恢复 (免 spill 一次 + 每次使用从槽 reload) */
        return true;
    }
    if (pinned) return false;      /* pinned 值不 spill/unbind (参数从固定 DR 复制) */
    spill_and_free_dr(isel, v);
    return false;
}

/* 32 位 helper 双参数准备: 源已在目标 DR 原位时复用; 源在其他 DR 且装载
 * 不会覆盖另一参数源时, 保留绑定由调用点直接 MOV DR 复制 (免 spill+reload);
 * 仅当存在 DR0<->DR4 交换环冲突时回退 spill。 */
static void helper_args_ready(ISelContext* isel, ValueName s1, ValueName s2,
                              bool *r1_ready, bool *r2_ready, bool *do_swap) {
    C251GenContext* ctx = isel->ctx;
    int r1 = value_dr_base(ctx, s1);
    int r2 = value_dr_base(ctx, s2);
    /* DR0<->DR4 互换且两源值本次后均死亡: 清绑定后 save_live 免保存/溢出,
     * 调用前用 DR12 暂存做 3 条 MOV DR 交换 (替代两槽 spill+reload 16B) */
    if (r1 == 0 && r2 == 4
        && s1 > 0 && s2 > 0
        && !is_global_live(isel->global_live, s1)
        && !is_global_live(isel->global_live, s2)
        && !value_still_used(isel, s1, isel->block_instr_pos + 1)
        && !value_still_used(isel, s2, isel->block_instr_pos + 1)) {
        bool pin12 = false;
        for (int si = 6; si <= 7; si++) {
            ValueName rv = isel->reg_val[si];
            if (rv >= 0 && value_is_pinned(isel, rv)) pin12 = true;
        }
        if (!pin12) {
            char *k1 = c251_key(s1); dict_remove(ctx->value_to_reg, k1); free(k1);
            char *k2 = c251_key(s2); dict_remove(ctx->value_to_reg, k2); free(k2);
            isel->reg_val[0] = -1; isel->reg_val[1] = -1;
            isel->reg_val[2] = -1; isel->reg_val[3] = -1;
            *r1_ready = *r2_ready = true;
            *do_swap = true;
            return;
        }
    }
    /* 装载顺序 s1→DR4 先于 s2→DR0: 仅当 s2 源正占 DR4 时 s1 装载会破坏它 */
    bool conflict = (r2 == 4) && (r1 != 4);
    if (conflict) {
        *r1_ready = spill_free_dr_for_param(isel, s1, 4);
        *r2_ready = spill_free_dr_for_param(isel, s2, 0);
        return;
    }
    *r1_ready = (r1 == 4) ? spill_free_dr_for_param(isel, s1, 4) : false;
    *r2_ready = (r2 == 0) ? spill_free_dr_for_param(isel, s2, 0) : false;
}

/* 32 位乘法: out-of-line ?C?LMUL (Keil ABI: DR4 × DR0 → DR4, 低 32 位)。
 * 例程契约: 可用全部寄存器; 调用方用 save/restore_live_regs_stack 保存活值。
 * 相比内联: 调用点省去 3×MUL+多条 MOV 与 2 个 DR 占用 (105/109/112/114 尺寸下降)。 */
static void emit_mul32(ISelContext* isel, Instr* ins, ValueName s1, ValueName s2) {
    C251GenContext *ctx = isel->ctx;
    ctx->need_lmul = 1;
    /* 乘法可交换: 若 s1 在 DR0 且 s2 在 DR4, 语义上交换两操作数即可,
     * 省去 3 条 MOV DR 交换或 spill+reload (调用结果相同) */
    if (value_dr_base(ctx, s1) == 0 && value_dr_base(ctx, s2) == 4) {
        ValueName tmp = s1; s1 = s2; s2 = tmp;
    }
    bool s1_ready = false, s2_ready = false, swap_args = false;
    helper_args_ready(isel, s1, s2, &s1_ready, &s2_ready, &swap_args);
    /* restore 是否覆盖返回区 DR4 (WR4/WR6 槽上有活值) */
    /* restore 是否覆盖返回区 DR4 (只看活值/固定值的占用者) */
    bool cov4 = false;
    for (int c = 0; c < 2; c++) {
        ValueName rv4 = isel->reg_val[(c == 0) ? 2 : 3];
        if (rv4 >= 0 && (value_is_pinned(isel, rv4)
                         || value_still_used(isel, rv4, isel->block_instr_pos + 1))) cov4 = true;
    }
    save_live_regs_stack(isel);
    if (swap_args) {
        isel_emit(isel, "MOV", "DR12", "DR0");
        isel_emit(isel, "MOV", "DR0", "DR4");
        isel_emit(isel, "MOV", "DR4", "DR12");
    }
    if (!s1_ready) {
        if (s1 < 0 && has_imm_label(ins)) materialize_imm32_to_dr(isel, ins->imm.ival, 4);
        else load_value_to_dr(isel, s1, 4);
    }
    if (!s2_ready) {
        if (s2 < 0 && has_imm_label(ins)) materialize_imm32_to_dr(isel, ins->imm.ival, 0);
        else load_value_to_dr(isel, s2, 0);
    }
    isel_emit(isel, "LCALL", "?C?LMUL", NULL);
    dr_pair_clear_stale(isel, 4);
    if (!cov4) {
        /* DR4 不被 restore 覆盖: 直接绑定 dest=DR4 (免 MOV DR0,DR4 + spill 8B) */
        restore_live_regs_stack(isel);
        if (ins->dest > 0) {
            char *dkey = c251_key(ins->dest);
            Pinned *dpn = isel->pinned_wr ? (Pinned*)dict_get(isel->pinned_wr, dkey) : NULL;
            int *dex = (int*)dict_get(ctx->value_to_reg, dkey);
            free(dkey);
            /* DR4 空闲, 或占用者已死 (非 pinned/不再使用) → 直接绑定 dest=DR4
             * (Keil 同形: LCALL ?C?LMUL 后直接 MOV out,DR4) */
            bool dr4_ok = !dpn && !dex && !dr_pair_has_pinned(isel, 4);
            for (int c = 0; c < 2 && dr4_ok; c++) {
                int ii = (c == 0) ? 2 : 3;
                ValueName rv = isel->reg_val[ii];
                if (rv < 0) continue;
                if (value_is_pinned(isel, rv)) { dr4_ok = false; break; }
                if (value_still_used(isel, rv, isel->block_instr_pos + 1)) dr4_ok = false;
            }
            if (dr4_ok) {
                for (int c = 0; c < 2; c++) {
                    int ii = (c == 0) ? 2 : 3;
                    ValueName rv = isel->reg_val[ii];
                    if (rv >= 0 && rv != ins->dest) {
                        char *rk = c251_key(rv);
                        dict_remove(ctx->value_to_reg, rk);
                        free(rk);
                    }
                    isel->reg_val[ii] = ins->dest;
                }
                int *slot = malloc(sizeof(int)); *slot = 4;
                dict_put(ctx->value_to_reg, c251_key(ins->dest), slot);
                return;
            }
        }
        int kd = isel_alloc_dr(isel, ins->dest);
        if (kd == 4) return;                   /* 结果已在 dest 的 DR */
        if (kd >= 0) {
            char dk[16]; snprintf(dk, sizeof(dk), "DR%d", kd);
            isel_emit(isel, "MOV", dk, "DR4");
        } else {
            char *sp = alloc_spill_w(isel, ins->dest);
            isel_emit(isel, "MOV", sp, "DR4");
        }
        return;
    }
    char *ret_sp = alloc_spill_w(isel, ins->dest);
    isel_emit(isel, "MOV", ret_sp, "DR4");     /* 单条 MOV dir16,DR4 (7A (k/4)F) */
    restore_live_regs_stack(isel);
    int kd = isel_alloc_dr(isel, ins->dest);
    if (kd >= 0) {
        char dk[16]; snprintf(dk, sizeof(dk), "DR%d", kd);
        isel_emit(isel, "MOV", dk, ret_sp);    /* 单条 MOV DRk,dir16 */
    }
    /* kd < 0: dest 已在 ret_sp 槽 */
}

/* 32 位除/模: out-of-line ?C?SLDIV (有符号) / ?C?ULDIV (无符号)。
 * Keil ABI: DR4 = a, DR0 = b → 商 DR4, 余 DR0 (golden: out[3]=a/b 取 DR4, out[4]=a%b 取 DR0)。 */
static void emit_divmod32(ISelContext* isel, Instr* ins, ValueName s1, ValueName s2, bool want_mod) {
    C251GenContext *ctx = isel->ctx;
    bool us = value_is_unsigned(isel, s1) || value_is_unsigned(isel, s2);
    const char *helper;
    if (us) { ctx->need_uldiv = 1; helper = "?C?ULDIV"; }
    else    { ctx->need_sldiv = 1; helper = "?C?SLDIV"; }
    bool s1_ready = false, s2_ready = false, swap_args = false;
    helper_args_ready(isel, s1, s2, &s1_ready, &s2_ready, &swap_args);
    /* cov4/cov0: 结果 DR 在 restore 后是否仍被活值/固定值占用 (死的占用者
     * 不阻止直接绑定结果, 否则白多一条 MOV DRk,DRresdr) */
    bool cov4 = false, cov0 = false;
    for (int c = 0; c < 2; c++) {
        ValueName rv4 = isel->reg_val[(c == 0) ? 2 : 3];
        if (rv4 >= 0 && (value_is_pinned(isel, rv4)
                         || value_still_used(isel, rv4, isel->block_instr_pos + 1))) cov4 = true;
        ValueName rv0 = isel->reg_val[(c == 0) ? 0 : 1];
        if (rv0 >= 0 && (value_is_pinned(isel, rv0)
                         || value_still_used(isel, rv0, isel->block_instr_pos + 1))) cov0 = true;
    }
    bool cov = want_mod ? cov0 : cov4;
    save_live_regs_stack(isel);
    if (swap_args) {
        isel_emit(isel, "MOV", "DR12", "DR0");
        isel_emit(isel, "MOV", "DR0", "DR4");
        isel_emit(isel, "MOV", "DR4", "DR12");
    }
    if (!s1_ready) {
        if (s1 < 0 && has_imm_label(ins)) materialize_imm32_to_dr(isel, ins->imm.ival, 4);
        else load_value_to_dr(isel, s1, 4);
    }
    if (!s2_ready) {
        if (s2 < 0 && has_imm_label(ins)) materialize_imm32_to_dr(isel, ins->imm.ival, 0);
        else load_value_to_dr(isel, s2, 0);
    }
    isel_emit(isel, "LCALL", helper, NULL);
    dr_pair_clear_stale(isel, 4);
    dr_pair_clear_stale(isel, 0);
    int resdr = want_mod ? 0 : 4;
    char resname[8]; snprintf(resname, sizeof(resname), "DR%d", resdr);
    if (!cov) {
        /* 结果 DR 不被 restore 覆盖: 直接复用 (免 ret_sp 8B + 结果复制) */
        restore_live_regs_stack(isel);
        /* 结果已在 resdr: 该对空闲或占用者已死 → 直接绑定 (免 MOV DRk,DRresdr;
         * Keil 同形: LCALL ?C?SLDIV 后直接 CMP DR4,DR0) */
        {
            int i1 = resdr / 2, i2 = (resdr + 2) / 2;
            bool ok = !dr_pair_has_pinned(isel, resdr);
            for (int c = 0; c < 2 && ok; c++) {
                int ii = (c == 0) ? i1 : i2;
                ValueName rv = isel->reg_val[ii];
                if (rv < 0 || rv == ins->dest) continue;
                if (value_is_pinned(isel, rv)) { ok = false; break; }
                if (value_still_used(isel, rv, isel->block_instr_pos + 1)) ok = false;
            }
            if (ok) {
                for (int c = 0; c < 2; c++) {
                    int ii = (c == 0) ? i1 : i2;
                    ValueName rv = isel->reg_val[ii];
                    if (rv >= 0 && rv != ins->dest) {
                        char *rk = c251_key(rv);
                        dict_remove(ctx->value_to_reg, rk);
                        free(rk);
                    }
                    isel->reg_val[ii] = ins->dest;
                }
                int *slot = malloc(sizeof(int)); *slot = resdr;
                dict_put(ctx->value_to_reg, c251_key(ins->dest), slot);
                return;
            }
        }
        int kd = isel_alloc_dr(isel, ins->dest);
        if (kd == resdr) return;
        if (kd >= 0) {
            char dk[16]; snprintf(dk, sizeof(dk), "DR%d", kd);
            isel_emit(isel, "MOV", dk, resname);
        } else {
            char *sp = alloc_spill_w(isel, ins->dest);
            isel_emit(isel, "MOV", sp, resname);
        }
        return;
    }
    char *ret_sp = alloc_spill_w(isel, ins->dest);
    isel_emit(isel, "MOV", ret_sp, resname);   /* 单条 MOV dir16,DRk */
    restore_live_regs_stack(isel);
    int kd = isel_alloc_dr(isel, ins->dest);
    if (kd >= 0) {
        char dk[16]; snprintf(dk, sizeof(dk), "DR%d", kd);
        isel_emit(isel, "MOV", dk, ret_sp);    /* 单条 MOV DRk,dir16 */
    }
}

/* ============================================================
 * out-of-line 32 位库例程 (Keil ABI 命名/寄存器约定; 仅用到时发射, 每例程一份)
 *   ?C?LMUL : DR4 × DR0 → DR4 (低 32 位)
 *   ?C?SLDIV: DR4 / DR0 → 商 DR4, 余 DR0 (C99 截断向零)
 *   ?C?ULDIV: DR4 / DR0 → 商 DR4, 余 DR0 (无符号)
 * 契约: 例程可用全部寄存器 (调用方已在 LCALL 前 save_live_regs_stack);
 *       例程不访问数据内存、不使用栈。
 * ============================================================ */
static void helper_emit_begin(ISelContext* hi, ObjFile* obj, int sec_idx, const char* name) {
    obj_add_symbol(obj, name, SYM_FUNC, sec_idx, 0, 0, SYM_FLAG_LOCAL);
    char lbl[96];
    snprintf(lbl, sizeof(lbl), "_%s:", name);
    isel_emit(hi, lbl, NULL, NULL);
}

static void helper_emit_label(ISelContext* hi, const char* name) {
    char t[48];
    snprintf(t, sizeof(t), "%s:", name);
    isel_emit(hi, t, NULL, NULL);
}

/* 无符号 32 位除法核心: q=DR4 (→商), b=DR0, r=DR16 (→余); 32 轮循环。
 * 余数用扩展 DR16 (R16-R19, 不在 R0-R15 分配池内) — 不破坏调用方
 * live 低寄存器 (WR8 循环变量 / DR12 32 位活值), 免调用点 PUSH/POP。
 * 只用 Keil 验证形态: ADD DRk,DRk / CMP·SUB DRk,DRk / INC WRj,#1。 */
static void emit_udiv32_core_asm(ISelContext* hi, int* lseq) {
    /* 计数循环 (A = 计数器; 32 轮): 循环版 ~16 条。A=R11 在 helper 内不存
     * 符号位 (符号位存 B 的 bit0/bit1, 0xF0/0xF1), DEC A = 0x14。 */
    char l_loop[32], l1[32], l2[32], l3[32];
    snprintf(l_loop, sizeof(l_loop), "?H%d", (*lseq)++);
    snprintf(l1, sizeof(l1), "?H%d", (*lseq)++);
    snprintf(l2, sizeof(l2), "?H%d", (*lseq)++);
    snprintf(l3, sizeof(l3), "?H%d", (*lseq)++);
    isel_emit(hi, "SUB", "DR16", "DR16");      /* r = 0 */
    isel_emit(hi, "MOV", "A", "#32");
    helper_emit_label(hi, l_loop);
    isel_emit(hi, "ADD", "DR4", "DR4");        /* q <<= 1; CY = 被除数位 */
    isel_emit(hi, "JNC", l1, NULL);
    isel_emit(hi, "ADD", "DR16", "DR16");      /* r <<= 1 */
    isel_emit(hi, "INC", "WR18", NULL);        /* r |= 1 (DR16 低字 = WR18) */
    isel_emit(hi, "SJMP", l2, NULL);
    helper_emit_label(hi, l1);
    isel_emit(hi, "ADD", "DR16", "DR16");
    helper_emit_label(hi, l2);
    isel_emit(hi, "CMP", "DR16", "DR0");
    isel_emit(hi, "JC", l3, NULL);
    isel_emit(hi, "SUB", "DR16", "DR0");
    isel_emit(hi, "INC", "WR6", NULL);         /* 商位 = 1 (DR4 低字 = WR6) */
    helper_emit_label(hi, l3);
    isel_emit(hi, "DEC", "A", NULL);
    isel_emit(hi, "JNE", l_loop, NULL);
}

/* 32 位除 16 位快路径: DR4(被除数)/DR0(除数) 高字均为 0 → 单条硬件 DIV.
 * 商 → DR4, 余数 → DR0, RET. l_slow = 高字非零时跳转的标籾. */
static void emit_udiv16_fastpath(ISelContext* hi, const char* l_slow) {
    isel_emit(hi, "ORL", "WR4", "WR4");
    isel_emit(hi, "JNE", l_slow, NULL);
    isel_emit(hi, "ORL", "WR0", "WR0");
    isel_emit(hi, "JNE", l_slow, NULL);
    isel_emit(hi, "DIV", "WR6", "WR2");     /* 商 → WR6, 余 → WR4 (partner) */
    isel_emit(hi, "MOV", "WR2", "WR4");     /* 余数 → DR0 低字 */
    isel_emit(hi, "XRL", "WR0", "WR0");     /* DR0 高字 = 0 */
    isel_emit(hi, "XRL", "WR4", "WR4");     /* 商高字 = 0 → DR4 */
    isel_emit(hi, "RET", NULL, NULL);
}

void c251_emit_helpers(C251GenContext* ctx) {
    if (!ctx || !ctx->obj) return;
    if (!ctx->need_lmul && !ctx->need_sdiv16 && !ctx->need_sldiv && !ctx->need_uldiv) return;
    int sec_idx = obj_find_or_add_section(ctx->obj, "?PR?", SEC_CODE, 1);
    Section* sec = obj_get_section(ctx->obj, sec_idx);
    ISelContext hi;
    memset(&hi, 0, sizeof(hi));
    hi.ctx = ctx;
    hi.sec = sec;
    for (int i = 0; i < C251_N_WR; i++) hi.reg_val[i] = -1;
    int lseq = 0;
    if (ctx->need_lmul) {
        helper_emit_begin(&hi, ctx->obj, sec_idx, "?C?LMUL");
        /* a=DR4 (WR4:WR6), b=DR0 (WR0:WR2). 硬件 MUL/DIV 结果写【对齐 DR 对】:
         * 奇字目标 (WR18 = DR16 低字) → low 在 WR18, high 在 WR16. 临时用扩展
         * WR18 (partner WR16), 不破坏 R0-R15 (WR8/DR12 等调用方 live 值),
         * 调用点 PUSH/POP 可被 clobber 裁剪掉. */
        isel_emit(&hi, "MOV", "WR18", "WR6");   /* aL */
        isel_emit(&hi, "MUL", "WR18", "WR0");   /* aL*bH → low WR18, high WR16 */
        isel_emit(&hi, "MOV", "WR0", "WR18");   /* cross_b = low (bH 已消费) */
        isel_emit(&hi, "MOV", "WR18", "WR4");   /* aH */
        isel_emit(&hi, "MUL", "WR18", "WR2");   /* aH*bL → low WR18 */
        isel_emit(&hi, "ADD", "WR0", "WR18");   /* 交叉项低字和 */
        isel_emit(&hi, "MUL", "WR6", "WR2");    /* aL*bL → low WR6, high WR4 */
        isel_emit(&hi, "ADD", "WR4", "WR0");    /* 结果→DR4 */
        isel_emit(&hi, "RET", NULL, NULL);
    }
    if (ctx->need_sdiv16) {
        helper_emit_begin(&hi, ctx->obj, sec_idx, "?C?SIDIV16");
        /* WR6 = 被除数, WR4 = 除数 → WR6 = 商 (向零截断), WR4 = 余数.
         * 写法对齐 Keil C2SXS.LIB ?C?SIDIV: PSW.5(F0)=商符号位,
         * 正数快路径只跑 CLR/MOV/JNB/MOV/JNB/DIV/JNB/RET = 8 条. */
        char l_b[24], l_a_pos[24], l_q[24], l_done[24];
        snprintf(l_b, sizeof(l_b), "?H%d", lseq++);
        snprintf(l_a_pos, sizeof(l_a_pos), "?H%d", lseq++);
        snprintf(l_q, sizeof(l_q), "?H%d", lseq++);
        snprintf(l_done, sizeof(l_done), "?H%d", lseq++);
        isel_emit(&hi, "CLR", "0xD5", NULL);        /* F0 = 0 (商符号位) */
        isel_emit(&hi, "MOV", "A", "R4");          /* 除数高字节 (符号位) */
        isel_emit(&hi, "JNB", "0xE7", l_b);
        isel_emit(&hi, "CPL", "0xD5", NULL);
        isel_emit(&hi, "XRL", "WR4", "#FFFF");
        isel_emit(&hi, "INC", "WR4", NULL);
        helper_emit_label(&hi, l_b);
        isel_emit(&hi, "MOV", "A", "R6");          /* 被除数高字节 */
        isel_emit(&hi, "JNB", "0xE7", l_a_pos);
        isel_emit(&hi, "CPL", "0xD5", NULL);
        isel_emit(&hi, "XRL", "WR6", "#FFFF");
        isel_emit(&hi, "INC", "WR6", NULL);
        isel_emit(&hi, "DIV", "WR6", "WR4");      /* 负被除数路径: 余数需取负 */
        isel_emit(&hi, "XRL", "WR4", "#FFFF");
        isel_emit(&hi, "INC", "WR4", NULL);
        isel_emit(&hi, "SJMP", l_q, NULL);
        helper_emit_label(&hi, l_a_pos);
        isel_emit(&hi, "DIV", "WR6", "WR4");      /* 正被除数: 余数符号已正确 */
        helper_emit_label(&hi, l_q);
        isel_emit(&hi, "JNB", "0xD5", l_done);
        isel_emit(&hi, "XRL", "WR6", "#FFFF");
        isel_emit(&hi, "INC", "WR6", NULL);
        helper_emit_label(&hi, l_done);
        isel_emit(&hi, "RET", NULL, NULL);
    }
    if (ctx->need_uldiv) {
        helper_emit_begin(&hi, ctx->obj, sec_idx, "?C?ULDIV");
        /* 快路径: 被除数/除数高字均 0 → 单条 16 位硬件 DIV (与 Keil ?C?ULDIV
         * 同思路; 免 32 轮移位-减法). */
        char l_slow[24];
        snprintf(l_slow, sizeof(l_slow), "?H%d", lseq++);
        emit_udiv16_fastpath(&hi, l_slow);
        helper_emit_label(&hi, l_slow);
        emit_udiv32_core_asm(&hi, &lseq);
        isel_emit(&hi, "MOV", "DR0", "DR16");   /* 余数 DR16 → DR0 (2B) */
        isel_emit(&hi, "RET", NULL, NULL);
    }
    if (ctx->need_sldiv) {
        helper_emit_begin(&hi, ctx->obj, sec_idx, "?C?SLDIV");
        char l_apos[24], l_bpos[24], l_fapos[24], l_qneg[24], l_qdone[24], l_rpos[24], l_rdone[24];
        snprintf(l_apos, sizeof(l_apos), "?H%d", lseq++);
        snprintf(l_bpos, sizeof(l_bpos), "?H%d", lseq++);
        snprintf(l_fapos, sizeof(l_fapos), "?H%d", lseq++);
        snprintf(l_qneg, sizeof(l_qneg), "?H%d", lseq++);
        snprintf(l_qdone, sizeof(l_qdone), "?H%d", lseq++);
        snprintf(l_rpos, sizeof(l_rpos), "?H%d", lseq++);
        snprintf(l_rdone, sizeof(l_rdone), "?H%d", lseq++);
        /* 符号位存 B.0/B.1 (bit 0xF0/0xF1), 临时用扩展 DR16/DR20:
         * 不碰 R0-R15 低寄存器 (WR8 循环变量 / DR12 活值可跨调用保留) */
        isel_emit(&hi, "MOV", "0xF0", "#0");   /* B=0: bit0/bit1 = 符号位 (3B) */
        isel_emit(&hi, "MOV", "A", "R4");      /* DR4 最高字节 (符号位) */
        isel_emit(&hi, "JNB", "0xE7", l_apos);
        isel_emit(&hi, "CPL", "0xF0", NULL);
        isel_emit(&hi, "SUB", "DR20", "DR20");
        isel_emit(&hi, "SUB", "DR20", "DR4");
        isel_emit(&hi, "MOV", "DR4", "DR20");
        helper_emit_label(&hi, l_apos);
        isel_emit(&hi, "MOV", "A", "R0");      /* DR0 最高字节 (符号位) */
        isel_emit(&hi, "JNB", "0xE7", l_bpos);
        isel_emit(&hi, "CPL", "0xF1", NULL);
        isel_emit(&hi, "SUB", "DR20", "DR20");
        isel_emit(&hi, "SUB", "DR20", "DR0");
        isel_emit(&hi, "MOV", "DR0", "DR20");
        helper_emit_label(&hi, l_bpos);
        /* 快路径: 两操作数高字均为 0 → 单条 16 位硬件 DIV, 结果归位到
         * DR4(商)/DR16(余), 再并入下方符号修正. (x/3 类小被除数走此路) */
        char l_slow[24], l_fix[24];
        snprintf(l_slow, sizeof(l_slow), "?H%d", lseq++);
        snprintf(l_fix, sizeof(l_fix), "?H%d", lseq++);
        isel_emit(&hi, "ORL", "WR4", "WR4");
        isel_emit(&hi, "JNE", l_slow, NULL);
        isel_emit(&hi, "ORL", "WR0", "WR0");
        isel_emit(&hi, "JNE", l_slow, NULL);
        isel_emit(&hi, "DIV", "WR6", "WR2");     /* 商 → WR6, 余 → WR4 */
        isel_emit(&hi, "MOV", "WR2", "WR4");     /* 余数 → DR0 低字 */
        isel_emit(&hi, "XRL", "WR0", "WR0");     /* DR0 高字 = 0 */
        isel_emit(&hi, "XRL", "WR4", "WR4");     /* 商高字 = 0 → DR4 */
        isel_emit(&hi, "MOV", "DR16", "DR0");   /* 余数 → DR16 (与慢路径统一) */
        isel_emit(&hi, "SJMP", l_fix, NULL);
        helper_emit_label(&hi, l_slow);
        emit_udiv32_core_asm(&hi, &lseq);
        helper_emit_label(&hi, l_fix);
        /* 商符号 = F0 ^ F1 */
        isel_emit(&hi, "JNB", "0xF0", l_fapos);
        isel_emit(&hi, "JB", "0xF1", l_qdone);
        isel_emit(&hi, "SJMP", l_qneg, NULL);
        helper_emit_label(&hi, l_fapos);
        isel_emit(&hi, "JNB", "0xF1", l_qdone);
        helper_emit_label(&hi, l_qneg);
        isel_emit(&hi, "SUB", "DR20", "DR20");
        isel_emit(&hi, "SUB", "DR20", "DR4");
        isel_emit(&hi, "MOV", "DR4", "DR20");
        helper_emit_label(&hi, l_qdone);
        /* 余数 → DR0, 符号 = F0 */
        isel_emit(&hi, "JNB", "0xF0", l_rpos);
        isel_emit(&hi, "SUB", "DR0", "DR0");
        isel_emit(&hi, "SUB", "DR0", "DR16");
        isel_emit(&hi, "SJMP", l_rdone, NULL);
        helper_emit_label(&hi, l_rpos);
        isel_emit(&hi, "MOV", "DR0", "DR16");
        helper_emit_label(&hi, l_rdone);
        isel_emit(&hi, "RET", NULL, NULL);
    }
}

/* 32 位 NEG: SUB DRd,DRd; SUB DRd,DRs (Keil 同款, 2 指令) — 需要 dest/src 两个 DR。
 * (旧实现 XRL+INC DRk 用了未验证的 INC DRk 形态) */
static void emit_neg32(ISelContext* isel, Instr* ins, ValueName s1) {
    C251GenContext *ctx = isel->ctx;
    int kd = isel_alloc_dr_inplace(isel, ins->dest, s1);
    if (kd < 0) kd = isel_alloc_dr(isel, ins->dest);
    int kt = -1;
    if (kd < 0) { kt = isel_temp_dr(isel, -1); kd = kt; }
    if (kd < 0) {
        c251_error("c251 isel: DR 耗尽 (NEG)");
        char *sp = alloc_spill_w(isel, ins->dest);
        zero32_spill(isel, sp);
        return;
    }
    int av[1] = { kd };
    int ks = isel_take_dr(isel, av, 1);
    if (ks < 0) {
        c251_error("c251 isel: DR 耗尽 (NEG src)");
        char *sp = alloc_spill_w(isel, ins->dest);
        zero32_spill(isel, sp);
        return;
    }
    load_value_to_dr(isel, s1, ks);
    char dd[16], ds[16];
    snprintf(dd, sizeof(dd), "DR%d", kd);
    snprintf(ds, sizeof(ds), "DR%d", ks);
    isel_emit(isel, "SUB", dd, dd);
    isel_emit(isel, "SUB", dd, ds);
    if (kt >= 0) {
        char *sp = alloc_spill_w(isel, ins->dest);
        spill_store32(isel, ins->dest, sp);
    }
}

/* 32 位 NOT: XRL 两字 #FFFF */
static void emit_not32(ISelContext* isel, Instr* ins, ValueName s1) {
    C251GenContext *ctx = isel->ctx;
    int k = isel_alloc_dr_inplace(isel, ins->dest, s1);
    if (k < 0) k = isel_alloc_dr(isel, ins->dest);
    int kt = -1;
    if (k < 0) {
        kt = isel_temp_dr(isel, -1);
        k = kt;
    }
    if (k < 0) {
        c251_error("c251 isel: DR 耗尽 (NOT)");
        char *sp = alloc_spill_w(isel, ins->dest);
        zero32_spill(isel, sp);
        return;
    }
    load_value_to_dr(isel, s1, k);
    char wlo[16], whi[16];
    wr_name(wlo, sizeof(wlo), k + 2);
    wr_name(whi, sizeof(whi), k);
    isel_emit(isel, "XRL", whi, "#FFFF");
    isel_emit(isel, "XRL", wlo, "#FFFF");
    if (kt >= 0) {
        char *sp = alloc_spill_w(isel, ins->dest);
        spill_store32(isel, ins->dest, sp);
    }
}

/* 查 ADDR 产物指向的全局符号名（无则 NULL） */
static char* value_to_addr_lookup(C251GenContext* ctx, ValueName val) {
    if (!ctx || !ctx->value_to_addr) return NULL;
    char *k = c251_key(val);
    char *sym = (char*)dict_get(ctx->value_to_addr, k);
    free(k);
    return sym;
}


/* OFFSET 折叠记录: dest -> {sym, off} (@WRj+dis16 位移寻址用) */
typedef struct OffInfo { char *sym; int off; int idx_val; int scale; } OffInfo;

/* 查 OFFSET 折叠记录 (dest -> sym/off); 返回 1 且置值 */
static int offset_fold_lookup(C251GenContext *ctx, ValueName v, const char **sym, int *off) {
    if (!ctx || !ctx->value_to_off || v < 0 || !sym || !off) return 0;
    char *k = c251_key(v);
    OffInfo *oi = (OffInfo*)dict_get(ctx->value_to_off, k);
    free(k);
    if (!oi) return 0;
    *sym = oi->sym;
    *off = oi->off;
    return 1;
}

/* 折叠记录的动态索引值 (0 = 无: 常量偏移或旧式同块 dyn 由 ptr 的寄存器承载) */
static ValueName offset_fold_idx_lookup(C251GenContext *ctx, ValueName v) {
    if (!ctx || !ctx->value_to_off || v < 0) return 0;
    char *k = c251_key(v);
    OffInfo *oi = (OffInfo*)dict_get(ctx->value_to_off, k);
    free(k);
    return oi ? oi->idx_val : 0;
}

/* 折叠记录的动态索引元素大小 (xdata 动态索引: 需在访问点缩放) */
static int offset_fold_scale_lookup(C251GenContext *ctx, ValueName v) {
    if (!ctx || !ctx->value_to_off || v < 0) return 1;
    char *k = c251_key(v);
    OffInfo *oi = (OffInfo*)dict_get(ctx->value_to_off, k);
    free(k);
    return (oi && oi->scale > 0) ? oi->scale : 1;
}

/* M3: 查 sfr/sbit 编码值 (低 8 位 = SFR 地址, bit16+ = 位号, -1 = sfr 整字节)。
 * 返回 1 且 *addr/*bit 置值; 非 sfr/sbit 返回 0。 */
static int sfr_lookup(C251GenContext *ctx, const char *sym, int *addr, int *bit) {
    if (!ctx || !ctx->sfr_addr || !sym || !addr) return 0;
    int *v = (int*)dict_get(ctx->sfr_addr, (char*)sym);
    if (!v) return 0;
    *addr = (*v) & 0xFF;
    *bit = (*v) >> 16;
    if (*bit == 0xFFFF) *bit = -1;
    return 1;
}

/* sfr bit / IRAM 位区 → 8051 位地址 (SETB/CLR/JB/MOV C,bit 的操作数)。
 * SFR 位寻址: 位地址 = saddr | sbit (sbit 0..7, saddr 0x80-0xFF 8 对齐)。
 * IRAM 位区: 字节 0x20-0x2F → 位地址 = (byte-0x20)*8 + bit (0x00-0x7F)。 */
static unsigned sbit_ba(int saddr, int sbit) {
    if (saddr >= 0x80) return (unsigned)(saddr | (sbit & 7)) & 0xFF;
    return (unsigned)((saddr - 0x20) * 8 + (sbit & 7)) & 0xFF;
}

/* sbit 操作数文本: 位寻址 SFR (0x80+ 且 8 对齐) / IRAM 位区 → 经典 8051 位地址
 * "0xNN"; 非位寻址 SFR (STC32G AUXR=0x8E T0x12 / P_SW2=0xBA EAXFR 等) →
 * "0xNN.b" 形式, 由编码器发射 251 源模式 0xA9 前缀位指令 (显式 byte+bit;
 * Keil 实证 sbit T0x12=AUXR^7 → A9 D7 8E SETB T0x12). */
static void sbit_arg(char *buf, size_t n, int saddr, int sbit) {
    if (saddr >= 0x80 && (saddr & 7) != 0)
        snprintf(buf, n, "0x%02X.%d", saddr & 0xFF, sbit & 7);
    else
        snprintf(buf, n, "0x%02X", sbit_ba(saddr, sbit));
}

/* 从 SSA 指令取 src1/src2 值名 */
static ValueName src1_of(Instr* ins) {
    if (!ins->args || list_len(ins->args) < 1) return -1;
    return *(ValueName*)list_get(ins->args, 0);
}
static ValueName src2_of(Instr* ins) {
    if (!ins->args || list_len(ins->args) < 2) return -1;
    return *(ValueName*)list_get(ins->args, 1);
}
static ValueName src3_of(Instr* ins) {
    if (!ins->args || list_len(ins->args) < 3) return -1;
    return *(ValueName*)list_get(ins->args, 2);
}

/* "block<id>" → <id>；无匹配返回 -1 */
static int parse_block_id(const char* lbl) {
    if (!lbl || strncmp(lbl, "block", 5) != 0) return -1;
    char *end;
    long id = strtol(lbl + 5, &end, 10);
    if (*end != '\0' || end == lbl + 5) return -1;
    return (int)id;
}

/* 块 id → Block*（block_map 查找） */
static Block* find_block_by_id(ISelContext* isel, int id) {
    if (!isel->block_map) return NULL;
    char key[32]; snprintf(key, sizeof(key), "%d", id);
    return (Block*)dict_get(isel->block_map, key);
}

/* 跳转目标标签名（无冒号）：L<id> */
static void block_label_name(ISelContext* isel, char* out, size_t n, int id) {
    /* 函数名前缀：块标签 L<id> 跨函数重复 → 跳转目标可能选错函数 */
    const char *fn = (isel && isel->ctx && isel->ctx->current_func && isel->ctx->current_func->name)
        ? isel->ctx->current_func->name : "?";
    snprintf(out, n, "%s_L%d", fn, id);
}

/* ============================================================
 * Keil C251 ABI 参数寄存器（tinycc_c251 c251-lib.inc:169 实测验证）：
 *   u8:  {A(R11), R7, R6, R5, R4}  按序取第一个未被占用的字节寄存器
 *   u16: {WR6, WR4, WR2, WR0}      按序取第一个未被占用的 WR 对
 *   u32: {DR4, DR0}                第 3+ 个 long 形参 → 内存参数区 ?fn?BYTE+字节偏移
 *                                   (Keil C251 golden 实测: add3 的 c@+8; 返回 DR4)
 * 参数按声明序；u16 占用 R6:R7 影响后续 u8 槽（Keil 实测 three_args
 * u8,u16,u8 → A, WR6, R5：R7/R6 被 WR6 占）。
 * 返回: u8 → 字节寄存器号(0-15)；u16 → WR 索引(0/2/4/6)；-1 不足；-2 不支持的宽度
 * ============================================================ */
int c251_abi_param_reg(int *used, int sz, int *u8i, int *u16i, int *u32i) {
    if (sz <= 1) {
        static const int u8seq[5] = { 11, 7, 6, 5, 4 };  /* A, R7, R6, R5, R4 */
        while (*u8i < 5) {
            int r = u8seq[(*u8i)++];
            if (!used[r]) { used[r] = 1; return r; }
        }
        return -1;
    }
    if (sz <= 2) {
        static const int u16seq[4] = { 6, 4, 2, 0 };  /* WR6, WR4, WR2, WR0 */
        while (*u16i < 4) {
            int wr = u16seq[(*u16i)++];
            if (!used[wr] && !used[wr + 1]) { used[wr] = used[wr + 1] = 1; return wr; }
        }
        return -1;
    }
    /* u32 (long): Keil C251 golden 实测 — 寄存器只给 {DR4, DR0}
     *   (DR4 = WR4:WR6 = R4..R7; DR0 = WR0:WR2 = R0..R3), 返回 DR4;
     *   第 3+ 个 long 形参放内存参数区 ?fn?BYTE + 声明序字节和 (返回 -3)。
     * 与 u16 槽 (WR6/WR4/WR2/WR0) 重叠 → 由 used[] 位图按声明序互斥消费。 */
    if (sz >= 4) {
        if (used && u32i) {
            static const int u32seq[2] = { 4, 0 };  /* DR4, DR0 */
            while (*u32i < 2) {
                int dr = u32seq[(*u32i)++];
                if (!used[dr] && !used[dr+1] && !used[dr+2] && !used[dr+3]) {
                    used[dr] = used[dr+1] = used[dr+2] = used[dr+3] = 1;
                    return dr;
                }
            }
        }
        return -3;   /* long 形参: 内存参数区 ?fn?BYTE + off */
    }
    return -2;  /* 其他宽度不支持 */
}

/* 字节寄存器名（A=R11 用助记符 A） */
static const char* reg_name(int r) {
    if (r == 11) return "A";
    static char buf[8];
    snprintf(buf, sizeof(buf), "R%d", r);
    return buf;
}

/* 值宽度：1 字节 / 2 字 / 4 双字 (long)；未知默认 2 */
static int value_size_of(ISelContext* isel, ValueName v) {
    C251GenContext *ctx = isel->ctx;
    if (v >= 0) {
        char *k = c251_key(v);
        Ctype *t = (Ctype*)dict_get(ctx->value_type, k);
        free(k);
        if (t) {
            int sz = t->size;
            return sz <= 1 ? 1 : (sz >= 4 ? 4 : 2);
        }
    }
    return 2;
}

/* 值宽度: 1/2/4 (C251GenContext* 签名, LOAD/STORE 用) */
static int value_size_of_ctx(C251GenContext *ctx, ValueName v) {
    if (v >= 0) {
        char *k = c251_key(v);
        Ctype *t = (Ctype*)dict_get(ctx->value_type, k);
        free(k);
        if (t) {
            int sz = t->size;
            return sz <= 1 ? 1 : (sz >= 4 ? 4 : 2);
        }
    }
    return 2;
}

/* 值是否 32 位 (long/unsigned long) */
static bool value_is_32(C251GenContext *ctx, ValueName v) {
    return value_size_of_ctx(ctx, v) >= 4;
}

/* 把值 v 的低字节装载到字节寄存器 r（Keil ABI u8 参数装载）：
 * 值在 WR → MOV Rr,低字节(R(wr+1))；常量 → MOV Rr,#v&0xFF；槽 → MOV Rr,__spill_N */
static void load_u8_to_r(ISelContext* isel, ValueName v, int r) {
    C251GenContext *ctx = isel->ctx;
    const char *rn = reg_name(r);
    int vr = isel_value_reg(ctx, v);
    if (vr >= 0) {
        char lo[16]; snprintf(lo, sizeof(lo), "R%d", vr + 1);  /* WRj 大端低字节 = R(j+1) */
        isel_emit(isel, "MOV", rn, lo);
        return;
    }
    char *k = c251_key(v);
    int64_t *cv = (int64_t*)dict_get(ctx->value_to_const, k);
    free(k);
    if (cv) {
        char imm[16]; snprintf(imm, sizeof(imm), "#%lld", *cv & 0xFF);
        isel_emit(isel, "MOV", rn, imm);
        return;
    }
    char *sp = c251_value_spill(ctx, v);
    if (sp) {
        /* u8 值以 16 位形式存槽（大端：槽[0]=高字节=0, 槽[1]=低字节=u8）→
         * 16 位读槽后取低字节寄存器 R(t+1) */
        int t = isel_temp_wr(isel, -1, -1);
        char tbuf[16]; wr_name(tbuf, sizeof(tbuf), t);
        isel_emit(isel, "MOV", tbuf, sp);
        char lo[16]; snprintf(lo, sizeof(lo), "R%d", t + 1);
        isel_emit(isel, "MOV", rn, lo);
        return;
    }
    c251_error("c251 isel: u8 实参 %d 无来源\n", v);
    isel_emit(isel, "MOV", rn, "#0");
}

/* 调用前活值压栈（caller-saves + 递归安全）：逆序 PUSH 活值 WR 对（WR14..WR0）
 * 单条 PUSH WRj = CA ((j/2)<<4|9) 保存两字节 (Keil golden isr2 同形: PUSH WR6=CA39) */
static void save_live_regs_stack_mask(ISelContext* isel, unsigned clobber_mask) {
    C251GenContext *ctx = isel->ctx;
    isel->live_save_mask = 0;
    for (int i = C251_N_WR - 1; i >= 0; i--) {
        ValueName v = isel->reg_val[i];
        if (!(clobber_mask & (1u << i))) continue;
        if (v < 0) continue;
        /* 当前指令之后不再使用的值无需保存 (如仅作为本次 call 实参的临时值) */
        if (getenv("C251_DBG_LIVE"))
            fprintf(stderr, "[live] blk=%d pos=%d reg=%d v=%d still=%d outphi=%d\n",
                    isel->current_block_id, isel->block_instr_pos, i, (int)v,
                    value_still_used(isel, v, isel->block_instr_pos + 1),
                    value_used_by_outgoing_phi(isel, v));
        if (!value_still_used(isel, v, isel->block_instr_pos + 1)) continue;
        /* 32 位值若已有权威溢出槽 (def-spill 已写): 槽内容跨调用不变,
         * 无需 PUSH/POP 两字 (8B) — 解绑寄存器, 后续使用从槽重载 (4B),
         * 也避免调用后为腾 DR 再 force_spill 一次 (8B)。 */
        if (value_is_32(ctx, v) && !value_is_pinned(isel, v)) {
            char *sp = c251_value_spill(ctx, v);
            if (sp && sp[0]) {
                for (int j = 0; j < C251_N_WR; j++)
                    if (isel->reg_val[j] == v) isel->reg_val[j] = -1;
                char *kk = c251_key(v);
                dict_remove(ctx->value_to_reg, kk);
                free(kk);
                continue;
            }
        }
        char wb[8]; snprintf(wb, sizeof(wb), "WR%d", i * 2);
        isel_emit(isel, "PUSH", wb, NULL);
        isel->live_save_mask |= 1u << i;
    }
}

/* 默认未知调用: 所有普通 WR 都视为 caller-saved。 */
static void save_live_regs_stack(ISelContext* isel) {
    save_live_regs_stack_mask(isel, 0xFFu);
}

/* 调用后恢复：正序 POP WR（逆压栈序; 与 save 掩码严格对称） */
static void restore_live_regs_stack(ISelContext* isel) {
    unsigned m = isel->live_save_mask;
    for (int i = 0; i < C251_N_WR; i++) {
        if (m & (1u << i)) {
            char wb[8]; snprintf(wb, sizeof(wb), "WR%d", i * 2);
            isel_emit(isel, "POP", wb, NULL);
        }
    }
    isel->live_save_mask = 0;
}

/* 调用前 spill 槽压栈（递归安全：spill 槽是静态 EDATA 地址，内层调用覆盖槽值后
 * 外层必须经 POP 恢复）。只压本函数且跨调用仍活跃的槽 (spill_vals + liveness)。
 * 中转固定用 WR6：WR6 若是活值已由 save_live_regs_stack 压栈（restore_live 最后
 * POP 恢复），故 save/restore 期间破坏 WR6 无害。不用 isel_temp_wr——其强制溢出
 * 路径会把 reg_val 置 -1，导致 restore_live_regs_stack 跳过 POP 造成栈不平衡。
 * 调用点内部临时槽（如 ret_spill 在 LCALL 后才分配）不在快照中，天然不受影响。 */
static List* save_spill_slots_stack(ISelContext* isel) {
    C251GenContext *ctx = isel->ctx;
    if (!ctx->value_to_spill || !isel->spill_vals) return NULL;
    /* 只保存本函数且跨调用仍活跃的槽: 槽符号按值编号全局唯一,
     * 被调函数不会复用其它函数槽; 旧实现保存 value_to_spill 全量
     * (含其它函数的槽), 递归调用每次压/弹数十个死槽 (0041-queen)。 */
    List *slots = make_list();   /* char* 槽符号名（dict 借用，不复制） */
    for (int i = 0; i < (int)list_len(isel->spill_vals); i++) {
        ValueName v = (ValueName)(long)list_get(isel->spill_vals, i);
        if (v < 0) continue;
        if (!value_still_used(isel, v, isel->block_instr_pos + 1)) continue;
        /* 值已在被压栈的寄存器里且只在本块内使用 → 槽不必再压
         * (调用后寄存器由 POP 恢复, 槽内容没人读; 省 6B PUSH + 6B POP) */
        int rv = isel_value_reg(ctx, v);
        if (rv >= 0 && rv < 32 && (isel->live_save_mask & (1u << (rv / 2)))
            && !is_global_live(isel->global_live, v)
            && !value_used_by_outgoing_phi(isel, v)) continue;
        char *sp = c251_value_spill(ctx, v);
        if (!sp || !sp[0]) continue;
        isel_emit(isel, "MOV", "WR6", sp);
        isel_emit(isel, "PUSH", "WR6", NULL);
        list_push(slots, sp);
    }
    return slots;
}

/* 调用后恢复：逆序 POP（与 save 压栈序严格对称）回写快照中的槽。
 * 中转固定用 WR6（破坏 WR6 无害，restore_live 最后 POP 恢复活值）。
 * 注意：slots 的元素是 c251_value_spill 借用的 char* 指针，不可 free 元素本身。 */
static void restore_spill_slots_stack(ISelContext* isel, List *slots) {
    if (!slots) return;
    /* 逆序 POP 恢复 (与 save 压栈顺序严格对称) */
    for (int i = (int)list_len(slots) - 1; i >= 0; i--) {
        const char *sp = (const char*)list_get(slots, i);
        if (!sp || !sp[0]) continue;
        isel_emit(isel, "POP", "WR6", NULL);
        isel_emit(isel, "MOV", sp, "WR6");
    }
    /* 只释放 list 外壳，不清除 elem（借用的 dict 值） */
    free(slots);
}

/* 边缘 phi 拷贝：为跳转到 succ_id 的边发射 MOV __spill_phiN, param
 * （phi dest 在 isel_block 块首分配 EDATA 槽；参数按来源块选择）。
 * 两阶段并行拷贝语义：先读全部源到临时寄存器，再写目标槽——
 * 避免多 phi 时后写覆盖先读（gcd 循环 v8=phi[v3] 读到已更新的 v3 槽）。 */
/* 常量高/低 16 位相同 (0 等): 32 位边拷贝装高字后低字同值无需重装 */
static bool value_const_words_equal(C251GenContext *ctx, ValueName v) {
    if (!ctx || v < 0) return false;
    char *k = c251_key(v);
    int64_t *cv = (int64_t*)dict_get(ctx->value_to_const, k);
    free(k);
    if (!cv) return false;
    unsigned long uv = (unsigned long)*cv;
    return ((uv & 0xFFFFu) == ((uv >> 16) & 0xFFFFu));
}

static void emit_phi_copies(ISelContext* isel, int succ_id) {
    C251GenContext *ctx = isel->ctx;
    Block *succ = find_block_by_id(isel, succ_id);
    if (!succ || !succ->phis) return;
    int tp_base = isel->temp_protect_cnt;
    char pred_label[32];
    snprintf(pred_label, sizeof(pred_label), "block%d", isel->current_block_id);

    /* 收集 (src, slot, is32) 并分类:
     *  - 源已在寄存器 (16 位 WR / 32 位 DR) → 阶段 3 直接 MOV slot,reg (4B, 免快照拷贝)
     *  - 槽/常量 → 阶段 2 装入临时 WR (避开所有直接源寄存器, 防覆盖)
     * 32 位 phi: slot=高字, slot+2=低字。 */
    typedef struct PhiCopy { ValueName src; char *slot; int is32; int direct; int lo, hi; int tmp_lo, tmp_hi; int pin_wr; int pin_is32; } PhiCopy;
    PhiCopy copies[64];
    int ncopies = 0;
    int used_wr[128]; int nused = 0;
    for (Iter pit = list_iter(succ->phis); !iter_end(pit);) {
        Instr *phi = iter_next(&pit);
        if (!phi || phi->op != IROP_PHI || !phi->args || !phi->labels) continue;
        int idx = -1;
        for (int i = 0; i < (int)list_len(phi->labels); i++) {
            const char *l = (const char*)list_get(phi->labels, i);
            if (l && strcmp(l, pred_label) == 0) { idx = i; break; }
        }
        if (idx < 0 || idx >= (int)list_len(phi->args)) continue;
        if (ncopies >= 64) { c251_error("c251 isel: phi 拷贝过多\n"); break; }
        ValueName src = *(ValueName*)list_get(phi->args, idx);
        char *sp = c251_value_spill(ctx, phi->dest);
        if (!sp) sp = alloc_spill_w(isel, phi->dest);
        PhiCopy *c = &copies[ncopies];
        c->src = src; c->slot = sp;
        c->is32 = value_is_32(ctx, phi->dest) || value_is_32(ctx, src);
        c->direct = 0; c->lo = -1; c->hi = -1; c->tmp_lo = -2; c->tmp_hi = -2;
        c->pin_wr = -1; c->pin_is32 = 0;
        {
            char *pk = c251_key(phi->dest);
            Pinned *pn = (Pinned*)dict_get(isel->pinned_wr, pk);
            free(pk);
            if (pn && pn->is32) {
                c->pin_wr = pn->wr;
                c->pin_is32 = 1;
                c->is32 = 1;
                c->lo = value_dr_base(ctx, src);   /* 源 DR 基址 (可能 -1) */
                c->hi = c->lo;
                if (c->lo >= 0) c->direct = 2;      /* DR → 目标 DR 单条 MOV */
                if (nused < 126) {
                    used_wr[nused++] = pn->wr;
                    used_wr[nused++] = pn->wr + 2;
                }
                ncopies++;
                continue;
            }
            if (pn) {
                c->pin_wr = pn->wr;
                c->is32 = 0;
                c->lo = isel_value_reg(ctx, src);   /* 源寄存器 (可能 -1) */
                if (nused < 128) used_wr[nused++] = pn->wr;
                ncopies++;
                continue;
            }
        }
        int r = isel_value_reg(ctx, src);
        if (r >= 0 && c->is32 && value_is_32(ctx, src) && c251_is_dr_base(r)) {
            c->direct = 1; c->hi = r; c->lo = r + 2;
            if (nused < 126) { used_wr[nused++] = r; used_wr[nused++] = r + 2; }
        } else if (r >= 0 && !c->is32) {
            c->direct = 1; c->lo = r;
            if (nused < 128) used_wr[nused++] = r;
        } else if (r >= 0) {
            /* 非法 32 位绑定 / 宽度不匹配: 走装载路径, 但源寄存器也须避开 */
            if (nused < 128) used_wr[nused++] = r;
        }
        ncopies++;
    }
    /* pinned 目标直写判定: 源在寄存器 r → 直接 MOV, 阶段 3 按依赖调度;
     * 若源/目标是环形互换 (a<-b, b<-a), 环内拷贝降级为 temp 预装。 */
    for (int i = 0; i < ncopies; i++) {
        PhiCopy *c = &copies[i];
        if (c->pin_wr < 0 || c->pin_is32) continue;
        int r = c->lo;
        if (r < 0) continue;
        c->direct = 2;
        if (r != c->pin_wr && nused < 128) used_wr[nused++] = r;
    }
    /* 打破 pinned 直接拷贝环: 全环降级 temp 预装 (仅 16 位; 32 位环极罕见) */
    {
        int owner[C251_N_WR];
        for (int k = 0; k < C251_N_WR; k++) owner[k] = -1;
        for (int i = 0; i < ncopies; i++)
            if (copies[i].pin_wr >= 0 && copies[i].pin_wr <= 30)
                owner[copies[i].pin_wr / 2] = i;
        for (int i = 0; i < ncopies; i++) {
            if (copies[i].pin_wr < 0 || copies[i].direct != 2 || copies[i].lo < 0) continue;
            int path[64]; int plen = 0; int cur = i;
            while (cur >= 0 && plen < 64) {
                int seen = -1;
                for (int k = 0; k < plen; k++) if (path[k] == cur) { seen = k; break; }
                if (seen >= 0) {
                    bool has32 = false;
                    for (int k = seen; k < plen; k++)
                        if (copies[path[k]].pin_is32) has32 = true;
                    if (!has32) {
                        for (int k = seen; k < plen; k++) {
                            PhiCopy *cc = &copies[path[k]];
                            if (cc->direct == 2 && cc->pin_wr >= 0) cc->direct = 0;
                        }
                    }
                    break;
                }
                path[plen++] = cur;
                int r = copies[cur].lo;
                if (r < 0 || r > 30 || (r % 2) != 0) break;
                int nx = owner[r / 2];
                if (nx < 0 || nx == cur) break;
                if (copies[nx].pin_wr < 0 || copies[nx].direct != 2
                    || copies[nx].lo < 0) break;
                cur = nx;
            }
        }
    }
    /* 阶段 2b: pinned 目标的非直接源先装入临时 WR (保留至阶段 3), 必须在任何
     * 槽写入之前完成 (并行拷贝语义: 源槽可能同时是别的 phi 目标槽)。 */
    int keep_wr[160]; int nkeep = 0;
    for (int i = 0; i < ncopies; i++) {
        PhiCopy *c = &copies[i];
        if (c->pin_wr >= 0) {
            if (nkeep < 150) keep_wr[nkeep++] = c->pin_wr;
            if (c->pin_is32 && nkeep < 150) keep_wr[nkeep++] = c->pin_wr + 2;
            if (c->direct == 2 && c->lo >= 0) {
                if (nkeep < 150) keep_wr[nkeep++] = c->lo;
                if (c->is32 && c->lo + 2 <= 14 && nkeep < 150) keep_wr[nkeep++] = c->lo + 2;
            } else {
                int sr = isel_value_reg(ctx, c->src);
                if (sr >= 0 && nkeep < 150) keep_wr[nkeep++] = sr;
                if (sr >= 0 && value_is_32(ctx, c->src) && sr + 2 <= 14 && nkeep < 150)
                    keep_wr[nkeep++] = sr + 2;
            }
        } else {
            int sr = isel_value_reg(ctx, c->src);
            if (sr >= 0 && nkeep < 150) keep_wr[nkeep++] = sr;
            if (sr >= 0 && value_is_32(ctx, c->src) && sr + 2 <= 14 && nkeep < 150)
                keep_wr[nkeep++] = sr + 2;
        }
    }
    for (int i = 0; i < ncopies; i++) {
        PhiCopy *c = &copies[i];
        if (c->direct || c->pin_wr < 0 || c->pin_is32) continue;
        /* 源不在寄存器 (溢出槽/常量): 若其槽不会被本次非 pinned phi 写槽覆盖,
         * 推迟到阶段 3 直接 load 进 pinned 目标, 免临时 WR —— pinned 占满寄存器时
         * 不再 force-spill 活跃 pinned 值 (0042-prime 根因) */
        if (isel_value_reg(ctx, c->src) < 0) {
            char *ssp = c251_value_spill(ctx, c->src);
            bool slot_conflict = false;
            if (ssp) {
                for (int j = 0; j < ncopies; j++) {
                    if (j == i || copies[j].pin_wr >= 0) continue;
                    if (copies[j].slot && strcmp(copies[j].slot, ssp) == 0) {
                        slot_conflict = true; break;
                    }
                }
            }
            if (!slot_conflict) {
                c->direct = 4;   /* 阶段 3 直接 load_value_to_wr(src -> pin_wr) */
                continue;
            }
        }
        int tmp = isel_temp_wr_avoid_list(isel, keep_wr, nkeep);
        if (nkeep < 150) keep_wr[nkeep++] = tmp;
        c->tmp_lo = tmp;
        if (load_value_to_wr(isel, c->src, tmp) != 0) {
            c251_error("c251 isel: phi 参数无法物化 (v%d)\n", c->src);
            c->tmp_lo = -2;
        }
    }
    /* 阶段 2a: 非 pinned 目标槽调度写槽 (并行拷贝语义)。
     * 约束: 若某拷贝的源来自溢出槽 S, 则写目标槽 S 的拷贝必须排在它之后。
     * 按拓扑序处理; 写成槽后其源寄存器可释放, 非直接源仅需 1 个临时 WR
     * (高/低字顺序装载并立即写槽) → 避免 pinned 占满寄存器时强制 unpin。 */
    {
        int done[64]; memset(done, 0, sizeof(done));
        int remaining = 0;
        for (int i = 0; i < ncopies; i++) if (copies[i].pin_wr < 0) remaining++;
        while (remaining > 0) {
            int chosen = -1;
            for (int i = 0; i < ncopies && chosen < 0; i++) {
                PhiCopy *ci = &copies[i];
                if (done[i] || ci->pin_wr >= 0) continue;
                bool conflict = false;
                for (int j = 0; j < ncopies && !conflict; j++) {
                    if (done[j] || j == i) continue;
                    PhiCopy *cj = &copies[j];
                    if (cj->pin_wr >= 0) {
                        /* pinned 非直接源已装入临时/或直接源在寄存器: 不读槽 */
                        continue;
                    }
                    if (cj->direct) continue;
                    char *spj = c251_value_spill(ctx, cj->src);
                    if (spj && strcmp(spj, ci->slot) == 0) conflict = true;
                }
                if (!conflict) chosen = i;
            }
            if (chosen < 0) {
                /* 环 (槽互换): 对剩余 pending 用旧两阶段并行加载后统一写槽 */
                int pend[64], np = 0;
                for (int i = 0; i < ncopies && np < 64; i++)
                    if (!done[i] && copies[i].pin_wr < 0) pend[np++] = i;
                int usedtmp[160]; int nut = nkeep < 150 ? nkeep : 150;
                for (int k = 0; k < nut; k++) usedtmp[k] = keep_wr[k];
                for (int pi = 0; pi < np; pi++) {
                    PhiCopy *c = &copies[pend[pi]];
                    if (!c->direct) {
                        int t1 = isel_temp_wr_avoid_list(isel, usedtmp, nut);
                        if (nut < 150) usedtmp[nut++] = t1;
                        c->tmp_lo = t1;
                        if (c->is32) {
                            int t2 = isel_temp_wr_avoid_list(isel, usedtmp, nut);
                            if (nut < 150) usedtmp[nut++] = t2;
                            c->tmp_hi = t2;
                            load_hiword_to_wr(isel, c->src, t2);
                        }
                        if (load_value_to_wr(isel, c->src, t1) != 0) c->tmp_lo = -2;
                    }
                }
                for (int pi = 0; pi < np; pi++) {
                    int i = pend[pi]; PhiCopy *c = &copies[i];
                    char slo[80]; snprintf(slo, sizeof(slo), "(%s + 2)", c->slot);
                    if (c->direct) {
                        if (c->is32) {
                            char dhi[16]; snprintf(dhi, sizeof(dhi), "DR%d", c->hi);
                            isel_emit(isel, "MOV", c->slot, dhi);
                        } else {
                            char lb[16]; wr_name(lb, sizeof(lb), c->lo);
                            isel_emit(isel, "MOV", c->slot, lb);
                        }
                    } else if (c->is32 && c->tmp_hi >= 0 && c->tmp_lo >= 0) {
                        char hb[16], lb[16];
                        wr_name(hb, sizeof(hb), c->tmp_hi);
                        wr_name(lb, sizeof(lb), c->tmp_lo);
                        isel_emit(isel, "MOV", c->slot, hb);
                        isel_emit(isel, "MOV", slo, lb);
                    } else if (c->tmp_lo >= 0) {
                        char lb[16]; wr_name(lb, sizeof(lb), c->tmp_lo);
                        isel_emit(isel, "MOV", c->slot, lb);
                    }
                    c->direct = 3;
                    done[i] = 1; remaining--;
                }
                break;
            }
            PhiCopy *c = &copies[chosen];
            if (c->direct) {
                char slo[80]; snprintf(slo, sizeof(slo), "(%s + 2)", c->slot);
                if (c->is32) {
                    char dhi[16]; snprintf(dhi, sizeof(dhi), "DR%d", c->hi);
                    isel_emit(isel, "MOV", c->slot, dhi);
                } else {
                    char lb[16]; wr_name(lb, sizeof(lb), c->lo);
                    isel_emit(isel, "MOV", c->slot, lb);
                }
                (void)slo;
            } else {
                /* 动态避让表: pinned 目标/临时 + 当前 & 仍 pending 拷贝的源寄存器
                 * (已处理拷贝的源寄存器已释放, 可复用为临时) */
                int av[160]; int nav = 0;
                for (int j = 0; j < ncopies && nav < 150; j++) {
                    PhiCopy *cj = &copies[j];
                    if (cj->pin_wr >= 0) {
                        if (nav < 150) av[nav++] = cj->pin_wr;
                        if (cj->pin_is32 && nav < 150) av[nav++] = cj->pin_wr + 2;
                        if (cj->direct == 2 && cj->lo >= 0) {
                            if (nav < 150) av[nav++] = cj->lo;
                            if (cj->is32 && cj->lo + 2 <= 14 && nav < 150) av[nav++] = cj->lo + 2;
                        } else if (cj->direct == 1 && cj->lo >= 0) {
                            if (nav < 150) av[nav++] = cj->lo;
                        } else {
                            if (cj->tmp_lo >= 0 && nav < 150) av[nav++] = cj->tmp_lo;
                            if (cj->tmp_hi >= 0 && nav < 150) av[nav++] = cj->tmp_hi;
                        }
                        continue;
                    }
                    if (j != chosen && done[j]) continue;
                    int sr = isel_value_reg(ctx, cj->src);
                    if (sr >= 0 && nav < 150) av[nav++] = sr;
                    if (sr >= 0 && value_is_32(ctx, cj->src) && sr + 2 <= 14 && nav < 150)
                        av[nav++] = sr + 2;
                }
                int tmp = isel_temp_wr_avoid_list(isel, av, nav);
                c->tmp_lo = tmp;
                char tbuf[16]; wr_name(tbuf, sizeof(tbuf), tmp);
                if (c->is32) {
                    char slo[80]; snprintf(slo, sizeof(slo), "(%s + 2)", c->slot);
                    load_hiword_to_wr(isel, c->src, tmp);
                    isel_emit(isel, "MOV", c->slot, tbuf);
                    if (value_const_words_equal(ctx, c->src)) {
                        isel_emit(isel, "MOV", slo, tbuf);
                    } else if (load_value_to_wr(isel, c->src, tmp) != 0) {
                        c251_error("c251 isel: phi 参数无法物化 (v%d)\n", c->src);
                        c->tmp_lo = -2;
                    } else {
                        isel_emit(isel, "MOV", slo, tbuf);
                    }
                } else {
                    if (load_value_to_wr(isel, c->src, tmp) != 0) {
                        c251_error("c251 isel: phi 参数无法物化 (v%d)\n", c->src);
                        c->tmp_lo = -2;
                    } else {
                        isel_emit(isel, "MOV", c->slot, tbuf);
                    }
                }
            }
            c->direct = 3;
            done[chosen] = 1; remaining--;
        }
    }
    /* 阶段 3: 写目标槽 (pinned 目标写固定 WR)。
     * 分两轮: 先写非 pinned 目标槽 (只读源寄存器), 再写 pinned 目标寄存器 —
     * 否则 pinned 目标 WR 若同时是另一非 pinned phi 拷贝的源寄存器,
     * 先写 pinned WR 会破坏后者读取的源值 (并行拷贝语义)。 */
    int order[64]; int nord = 0;
    for (int i = 0; i < ncopies; i++) if (copies[i].pin_wr < 0) order[nord++] = i;
    {
        int pdone[64]; memset(pdone, 0, sizeof(pdone));
        int prem = 0;
        for (int i = 0; i < ncopies; i++) if (copies[i].pin_wr >= 0) prem++;
        while (prem > 0 && nord < 64) {
            int chosen = -1;
            for (int i = 0; i < ncopies && chosen < 0; i++) {
                if (copies[i].pin_wr < 0 || pdone[i]) continue;
                bool conf = false;
                /* 写本 copy 的 pinned 目标会破坏仍待写 copy j 的 DR 源? */
                for (int j = 0; j < ncopies && !conf; j++) {
                    if (j == i || pdone[j] || copies[j].pin_wr < 0) continue;
                    if (copies[j].direct == 2
                        && copies[j].lo >= 0 && copies[j].lo == copies[i].pin_wr)
                        conf = true;
                }
                if (!conf) chosen = i;
            }
            if (chosen < 0) {
                for (int i = 0; i < ncopies; i++)
                    if (copies[i].pin_wr >= 0 && !pdone[i]) { chosen = i; break; }
            }
            if (chosen < 0) break;
            pdone[chosen] = 1;
            order[nord++] = chosen;
            prem--;
        }
    }
    for (int oi = 0; oi < nord; oi++) {
        int i = order[oi];
        PhiCopy *c = &copies[i];
        if (c->pin_wr >= 0) {
            if (c->pin_is32) {
                if (c->direct == 2) {
                    if (c->lo >= 0 && c->lo != c->pin_wr) {
                        char pb[16], sb[16];
                        snprintf(pb, sizeof(pb), "DR%d", c->pin_wr);
                        snprintf(sb, sizeof(sb), "DR%d", c->lo);
                        isel_emit(isel, "MOV", pb, sb);
                    }
                } else {
                    load_value_to_dr(isel, c->src, c->pin_wr);
                }
                continue;
            }
            if (c->direct == 2) {
                if (c->lo >= 0 && c->lo != c->pin_wr) {
                    char pb[16], sb[16];
                    wr_name(pb, sizeof(pb), c->pin_wr);
                    wr_name(sb, sizeof(sb), c->lo);
                    isel_emit(isel, "MOV", pb, sb);
                }
                continue;
            }
            if (c->direct == 4) {
                if (load_value_to_wr(isel, c->src, c->pin_wr) != 0) {
                    c251_error("c251 isel: phi 参数无法物化 (v%d)\n", c->src);
                }
                continue;
            }
            if (c->tmp_lo >= 0 && c->tmp_lo != c->pin_wr) {
                char pb[16], tb[16];
                wr_name(pb, sizeof(pb), c->pin_wr);
                wr_name(tb, sizeof(tb), c->tmp_lo);
                isel_emit(isel, "MOV", pb, tb);
            }
            continue;
        }
        if (c->direct == 3) continue;
        char slo[80]; snprintf(slo, sizeof(slo), "(%s + 2)", c->slot);
        if (c->direct) {
            if (c->is32) {
                char hbuf[16], lbuf[16];
                wr_name(hbuf, sizeof(hbuf), c->hi);
                wr_name(lbuf, sizeof(lbuf), c->lo);
                char dhi[16], dlo[16];
                snprintf(dhi, sizeof(dhi), "DR%d", c->hi);
                snprintf(dlo, sizeof(dlo), "DR%d", c->lo);
                /* DR 对 → 单条 MOV dir16,DRk (7A (k/4)F, 4B 覆盖两字) */
                isel_emit(isel, "MOV", c->slot, dhi);
            } else {
                char lbuf[16];
                wr_name(lbuf, sizeof(lbuf), c->lo);
                isel_emit(isel, "MOV", c->slot, lbuf);
            }
            continue;
        }
        if (c->tmp_lo == -2) continue;
        if (c->is32 && c->tmp_hi != -2) {
            char hbuf[16], lbuf[16];
            wr_name(hbuf, sizeof(hbuf), c->tmp_hi);
            wr_name(lbuf, sizeof(lbuf), c->tmp_lo);
            isel_emit(isel, "MOV", c->slot, hbuf);
            isel_emit(isel, "MOV", slo, lbuf);
        } else {
            char tbuf[16]; wr_name(tbuf, sizeof(tbuf), c->tmp_lo);
            isel_emit(isel, "MOV", c->slot, tbuf);
        }
    }
    isel_pop_temp_protect(isel, tp_base);
}

/* 生成内部标签名（无冒号）；发射时用 isel_emit_label */
static char* isel_new_label(ISelContext* isel, const char* prefix) {
    char buf[48];
    /* 函数名前缀：跨函数同名标签 (L0/?C0 等) 在 encode 的 label_pos 共享 → "最近距离"
     * 可能选错函数 (0041-queen: go 的 SJMP L25 跳到 chk/strcpy 的 L25 → 搜索错乱)。 */
    const char *fn = (isel->ctx && isel->ctx->current_func && isel->ctx->current_func->name)
        ? isel->ctx->current_func->name : "?";
    snprintf(buf, sizeof(buf), "%s_%s%d", fn, prefix, isel->label_counter++);
    return strdup(buf);
}

static void isel_emit_label(ISelContext* isel, const char* name) {
    if (!name) return;
    char *s = malloc(strlen(name) + 2);
    sprintf(s, "%s:", name);
    isel_emit(isel, s, NULL, NULL);
    free(s);
}

/* ins->labels 含 "imm" 标记 → 常量值在 ins->imm.ival（ssa_pass 约定） */
static bool has_imm_label(Instr* ins);

/* 当前块已处理指令中找值的 def (sbit 位操作模式检测用) */
static Instr *isel_find_def_in_block(ISelContext *isel, ValueName v);
static const char *sbit_load_sym(ISelContext *isel, C251GenContext *ctx, ValueName v);
static bool sbit_is_suppressed(ISelContext *isel, ValueName v);
static bool store_target_same_sbit(C251GenContext *ctx, Instr *st, int saddr, int sbit);
static bool sbit_all_uses_ok(ISelContext *isel, ValueName v,
                              bool (*pred)(ISelContext*, Instr*, int, int, int),
                              int saddr, int sbit);
static bool sbit_use_load(ISelContext *isel, Instr *u, int k, int saddr, int sbit);
static bool sbit_use_lnot(ISelContext *isel, Instr *u, int k, int saddr, int sbit);
static bool sbit_store_target_sbit(C251GenContext *ctx, Instr *st);
static bool sbit_val_const1(ISelContext *isel, Instr *ins, ValueName v);
static bool sbit_use_store_target(ISelContext *isel, Instr *u, int k, int saddr, int sbit);
static bool sbit_use_orand(ISelContext *isel, Instr *u, int k, int saddr, int sbit);
static bool sbit_use_xor1(ISelContext *isel, Instr *u, int k, int saddr, int sbit);
static bool sbit_store_expr_suppress(ISelContext *isel, Instr *ins);
static bool sbit_use_zext(ISelContext *isel, Instr *u, int k, int saddr, int sbit);
static bool sbit_load_suppressible(ISelContext *isel, Instr *ld, ValueName v, int saddr, int sbit);
static bool sfr_byte_copy_suppressible(ISelContext *isel, ValueName v, int saddr);
static bool isel_ssa_const_value(ISelContext *isel, ValueName v, int64_t *out);
static bool sbit_bool_chain_suppress(ISelContext *isel, ValueName v);
static bool sbit_cmp_const01(ISelContext *isel, Instr *ins);
static bool sbit_use_branch(ISelContext *isel, Instr *u, int k, int saddr, int sbit);

/* 值类型 unsigned 判断（def 时 value_type 已记录）；未知默认有符号（C 语义）
 * 注意：rank < int 的 uchar/ushort 会提升为 int（有符号），只有 size>=2 的原生
 * 无符号类型（uint）才按无符号比较（C 整数提升规则）。 */
static bool value_is_unsigned(ISelContext* isel, ValueName v) {
    C251GenContext *ctx = isel->ctx;
    if (v >= 0) {
        char *k = c251_key(v);
        Ctype *t = (Ctype*)dict_get(ctx->value_type, k);
        free(k);
        if (t && t->size >= 2) return get_attr(t->attr).ctype_unsigned;
    }
    return false;
}

/* 值宽度: 1/2/4 见 value_size_of (上) 与 value_size_of_ctx; 未知默认 2 */

/* 按声明判定无符号（char 加载扩展用；与比较的提升规则不同——
 * unsigned char 加载必须零扩展为 0-255，signed char 符号扩展） */
static bool value_decl_unsigned(C251GenContext *ctx, ValueName v) {
    if (v >= 0) {
        char *k = c251_key(v);
        Ctype *t = (Ctype*)dict_get(ctx->value_type, k);
        free(k);
        if (t) return get_attr(t->attr).ctype_unsigned;
    }
    return false;
}

/* ============================================================
 * far 指针 (Keil XSMALL+Source 通用指针, ctype_data==7)
 * 访问: 24 位地址 (空间字节<<16 | 低16位) 装 DRk → MOV Rm,@DRk / MOV @DRk,Rm
 * Keil 参考 (k77.LST): MOV WR6,#0FE10H; MOV WR4,#07EH; MOV @DR4,R11
 *   DR4 = 0x007EFE10 → @DR4 低 24 位 = 0x7EFE10 → sim251 ld_far8 路由
 * ============================================================ */
static bool is_far_ptr(C251GenContext *ctx, ValueName v) {
    if (v < 0) return false;
    char *k = c251_key(v);
    Ctype *t = (Ctype*)dict_get(ctx->value_type, k);
    free(k);
    if (!t || t->type != CTYPE_PTR) return false;
    return get_attr(t->attr).ctype_data == 7;
}

/* far 指针值是否只被 LOAD/STORE 当作地址操作数消费 (arg0):
 * 是则常量地址无需物化到寄存器, 由 load_far_addr 直接从 value_to_const 取。 */
static bool far_ptr_only_mem(ISelContext *isel, ValueName dest) {
    if (!isel || dest < 0 || !is_far_ptr(isel->ctx, dest)) return false;
    C251GenContext *ctx = isel->ctx;
    Func *fn = ctx->current_func;
    if (!fn || !fn->blocks) return false;
    int uses = 0;
    for (Iter bit = list_iter(fn->blocks); !iter_end(bit);) {
        Block *b = iter_next(&bit);
        if (!b) continue;
        List *lists[2] = { b->phis, b->instrs };
        for (int li = 0; li < 2; li++) {
            if (!lists[li]) continue;
            for (Iter it = list_iter(lists[li]); !iter_end(it);) {
                Instr *u = iter_next(&it);
                if (!u || !u->args) continue;
                for (int k = 0; k < u->args->len; k++) {
                    if (*(ValueName*)list_get(u->args, k) != dest) continue;
                    if ((u->op == IROP_LOAD || u->op == IROP_STORE) && k == 0) {
                        uses++;
                        continue;
                    }
                    return false;
                }
            }
        }
    }
    return uses > 0;
}

/* ---- xdata (ctype_data==4) 访问: 独立 SEC_XDATA 段, DPTR+MOVX 字节序列 ---- */
static bool ctype_is_xdata_space(const Ctype *t) {
    if (!t) return false;
    return get_attr(t->attr).ctype_data == 4;
}
static bool mem_is_xdata(const Instr *ins) {
    return ins && ins->mem_type && ctype_is_xdata_space(ins->mem_type);
}
static bool ptr_type_is_xdata(const Ctype *t) {
    return t && t->type == CTYPE_PTR && get_attr(t->attr).ctype_data == 4;
}
static bool c251_sym_is_xdata(C251GenContext *ctx, const char *name) {
    if (!ctx || !ctx->obj || !name) return false;
    if (ctx->abs_xdata && dict_get(ctx->abs_xdata, (char*)name)) return true;
    for (Iter it = list_iter(ctx->obj->symbols); !iter_end(it);) {
        Symbol *s = iter_next(&it);
        if (s && s->name && strcmp(s->name, name) == 0
            && s->kind == SYM_DATA && s->section >= 0) {
            Section *sec = obj_get_section(ctx->obj, s->section);
            return sec && sec->kind == SEC_XDATA;
        }
    }
    return false;
}
static void xd_emit_dptr_sym(ISelContext* isel, const char *symexpr) {
    char buf[256]; snprintf(buf, sizeof(buf), "#%s", symexpr);
    isel_emit(isel, "MOV", "DPTR", buf);
}
/* xdata 符号地址偏移是否为 0 (首符号): 动态索引时可省 MOV WR,#sym → XRL (2B) */
static bool xdata_sym_is_zero(ISelContext* isel, const char *sym) {
    if (!isel || !isel->ctx || !isel->ctx->obj || !sym || !sym[0]) return false;
    if (sym[0] == '(') return false;
    for (Iter it = list_iter(isel->ctx->obj->symbols); !iter_end(it);) {
        Symbol *s = iter_next(&it);
        if (s && s->name && strcmp(s->name, sym) == 0) return s->value == 0;
    }
    return false;
}
static void xd_emit_dptr_wr(ISelContext* isel, int wr) {
    char wb[16]; wr_name(wb, sizeof(wb), wr);
    isel_emit(isel, "MOV", "0x82", wb);
}
static void xd_emit_read_byte_to_r(ISelContext* isel, int reg) {
    isel_emit(isel, "MOVX", "A", "@DPTR");
    char rb[8]; snprintf(rb, sizeof(rb), "R%d", reg);
    isel_emit(isel, "MOV", rb, "A");
}
static void xd_emit_write_r_to_byte(ISelContext* isel, int reg, bool inc) {
    char rb[8]; snprintf(rb, sizeof(rb), "R%d", reg);
    isel_emit(isel, "MOV", "A", rb);
    isel_emit(isel, "MOVX", "@DPTR", "A");
    if (inc) isel_emit(isel, "INC", "DPTR", NULL);
}
static void xd_emit_write_imm_byte(ISelContext* isel, unsigned val, bool inc) {
    char im[16]; snprintf(im, sizeof(im), "#%u", val & 0xFF);
    isel_emit(isel, "MOV", "A", im);
    isel_emit(isel, "MOVX", "@DPTR", "A");
    if (inc) isel_emit(isel, "INC", "DPTR", NULL);
}
/* 把 xdata 指针地址装入 DPTR: 直接符号 / 常量折叠 (sym+off) / 指针值在寄存器或槽 */
static bool xd_set_dptr_from_ptr(ISelContext* isel, ValueName ptr, const char *sym,
                                 const char *fold_sym, int fold_off, bool folded,
                                 int avoid1, int avoid2) {
    if (sym) { xd_emit_dptr_sym(isel, sym); return true; }
    if (folded && fold_off >= 0 && fold_sym) {
        char a[200]; snprintf(a, sizeof(a), "(%s + %d)", fold_sym, fold_off);
        xd_emit_dptr_sym(isel, a);
        return true;
    }
    if (folded && fold_off < 0 && fold_sym) {
        ValueName idx = offset_fold_idx_lookup(isel->ctx, ptr);
        int scale = offset_fold_scale_lookup(isel->ctx, ptr);
        if (idx > 0) {
            int ri = isel_value_reg(isel->ctx, idx);
            if (scale <= 1 && ri >= 0) {
                /* size==1 且 index 已在寄存器: 直接 base+idx, 免复制 temp */
                int av[4]; int nav = 0;
                if (avoid1 >= 0) av[nav++] = avoid1;
                if (avoid2 >= 0) av[nav++] = avoid2;
                av[nav++] = ri;
                int sb = isel_temp_wr_avoid_list(isel, av, nav);
                char wb[16]; wr_name(wb, sizeof(wb), sb);
                char rb[16]; wr_name(rb, sizeof(rb), ri);
                char symbuf[200];
                if (xdata_sym_is_zero(isel, fold_sym)) snprintf(symbuf, sizeof(symbuf), "#0");
                else snprintf(symbuf, sizeof(symbuf), "#%s", fold_sym);
                isel_emit(isel, "MOV", wb, symbuf);
                isel_emit(isel, "ADD", wb, rb);
                xd_emit_dptr_wr(isel, sb);
                return true;
            }
            int av[4]; int nav = 0;
            if (avoid1 >= 0) av[nav++] = avoid1;
            if (avoid2 >= 0) av[nav++] = avoid2;
            if (ri >= 0) av[nav++] = ri;
            int t = isel_temp_wr_avoid_list(isel, av, nav);
            if (load_value_to_wr(isel, idx, t) == 0) {
                char tb[16]; wr_name(tb, sizeof(tb), t);
                int sz = scale, shift = 0;
                while (sz > 1 && (sz & 1) == 0) { shift++; sz >>= 1; }
                for (int i = 0; i < shift; i++) isel_emit(isel, "SLL", tb, NULL);
                int av2[5]; int nav2 = 0;
                if (avoid1 >= 0) av2[nav2++] = avoid1;
                if (avoid2 >= 0) av2[nav2++] = avoid2;
                if (ri >= 0) av2[nav2++] = ri;
                av2[nav2++] = t;
                int sb = isel_temp_wr_avoid_list(isel, av2, nav2);
                char wb[16]; wr_name(wb, sizeof(wb), sb);
                char symbuf[200];
                if (xdata_sym_is_zero(isel, fold_sym)) snprintf(symbuf, sizeof(symbuf), "#0");
                else snprintf(symbuf, sizeof(symbuf), "#%s", fold_sym);
                isel_emit(isel, "MOV", wb, symbuf);
                isel_emit(isel, "ADD", wb, tb);
                xd_emit_dptr_wr(isel, sb);
                return true;
            }
        }
    }
    int pr = isel_value_reg(isel->ctx, ptr);
    if (pr >= 0) { xd_emit_dptr_wr(isel, pr); return true; }
    int av[2] = { avoid1, avoid2 };
    int t = isel_temp_wr_avoid_list(isel, av, 2);
    if (load_value_to_wr(isel, ptr, t) < 0) return false;
    xd_emit_dptr_wr(isel, t);
    return true;
}

/* 选 far 访问的 DRk (k=0/4): 需要 (WRk, WRk+2) 对空闲/可回收; avoid_wr 避开。
 * 返回 k; 兜底强制溢出对中活值。 */
static int alloc_far_dr(ISelContext* isel, int avoid_wr) {
    int pairs[2][2] = { {4, 6}, {0, 2} };
    for (int c = 0; c < 2; c++) {
        int a = pairs[c][0], b = pairs[c][1];
        if (a == avoid_wr || b == avoid_wr) continue;
        if (isel->reg_val[a/2] < 0 && isel->reg_val[b/2] < 0) return a;
    }
    for (int c = 0; c < 2; c++) {
        int a = pairs[c][0], b = pairs[c][1];
        if (a == avoid_wr || b == avoid_wr) continue;
        if (isel->reg_val[a/2] < 0 && isel->reg_val[b/2] >= 0
            && !value_still_used(isel, isel->reg_val[b/2], isel->block_instr_pos)) return a;
        if (isel->reg_val[b/2] < 0 && isel->reg_val[a/2] >= 0
            && !value_still_used(isel, isel->reg_val[a/2], isel->block_instr_pos)) return a;
    }
    /* 强制溢出: 选第一对 (a,b), 按值宽度整体溢出 (32 位对写 slot/slot+2) */
    for (int c = 0; c < 2; c++) {
        int a = pairs[c][0], b = pairs[c][1];
        if (a == avoid_wr || b == avoid_wr) continue;
        dr_pair_force(isel, a);
        return a;
    }
    return 4;
}

/* 装载 far 地址到 DRk (返回 k): 常量 (INTTOPTR 0x7efe10 → 低 16 位 + 空间字节) */
static int load_far_addr(ISelContext* isel, ValueName ptr, int avoid_wr) {
    int k = alloc_far_dr(isel, avoid_wr);
    char wlo[16]; wr_name(wlo, sizeof(wlo), k + 2);
    char whi[16]; wr_name(whi, sizeof(whi), k);
    int64_t *cv = NULL;
    if (ptr >= 0) {
        char *kk = c251_key(ptr);
        cv = (int64_t*)dict_get(isel->ctx->value_to_const, kk);
        free(kk);
    }
    if (cv) {
        unsigned long v = (unsigned long)*cv;
        if (((v >> 16) & 0xFFFF) == 0) {
            /* 高字为 0: 单条 MOV DRk,#imm16 (4B, 存 DRk 时高位字零扩展) */
            char dk[16]; snprintf(dk, sizeof(dk), "DR%d", k);
            char ilo[32]; snprintf(ilo, sizeof(ilo), "#0x%04lX", v & 0xFFFF);
            isel_emit(isel, "MOV", dk, ilo);
        } else {
            char ilo[32]; snprintf(ilo, sizeof(ilo), "#0x%04lX", v & 0xFFFF);
            char isp[32]; snprintf(isp, sizeof(isp), "#0x%02lX", (v >> 16) & 0xFF);
            isel_emit(isel, "MOV", wlo, ilo);   /* 低 16 位地址 → WR(k+2) */
            isel_emit(isel, "MOV", whi, isp);   /* 空间字节 (0x00XX) → WRk → R(k+1) */
        }
    } else {
        /* 非 常量 far 指针: 32 位值 (高字含空间字节) 直接装入 DRk */
        if (value_is_32(isel->ctx, ptr)) {
            if (load_value_to_dr(isel, ptr, k) != 0) {
                c251_error("c251 isel: far 指针无法物化 (v%d)\n", ptr);
                isel_emit(isel, "MOV", wlo, "#0");
                isel_emit(isel, "XRL", whi, whi);
            }
        } else if (load_value_to_wr(isel, ptr, k + 2) == 0) {
            isel_emit(isel, "XRL", whi, whi);
        } else {
            c251_error("c251 isel: far 指针无法物化 (v%d)\n", ptr);
            isel_emit(isel, "MOV", wlo, "#0");
            isel_emit(isel, "XRL", whi, whi);
        }
    }
    /* DRk 占用 (WRk, WRk+2): 解除寄存器绑定, 防后续 load 读坏值 */
    for (int i = 0; i < 2; i++) {
        int w = (i == 0) ? k : k + 2;
        ValueName rv = isel->reg_val[w/2];
        if (rv >= 0) {
            char *kk = c251_key(rv);
            dict_remove(isel->ctx->value_to_reg, kk); free(kk);
            isel->reg_val[w/2] = -1;
        }
    }
    return k;
}

/* 全局符号字节数（sym_size dict；未知默认 2——spill 槽即 2B） */
static int sym_size_of(C251GenContext *ctx, const char *sym) {
    if (sym && ctx->sym_size) {
        int *s = (int*)dict_get(ctx->sym_size, (char*)sym);
        if (s) return *s <= 1 ? 1 : (*s >= 4 ? 4 : 2);
    }
    return 2;
}

/* CMP lhs,rhs：lhs 必须物化在寄存器（比较方向不可交换）；rhs 可为寄存器/常量/槽/imm-label
 * 32 位: lhs/rhs → DR, CMP DRk,DRk (BF)。 */
static Instr *isel_find_def_any(ISelContext *isel, ValueName v) {
    if (!isel || v <= 0 || !isel->ctx || !isel->ctx->current_func) return NULL;
    Func *fn = isel->ctx->current_func;
    if (!fn->blocks) return NULL;
    for (Iter bit = list_iter(fn->blocks); !iter_end(bit);) {
        Block *b = iter_next(&bit);
        if (!b || !b->instrs) continue;
        for (Iter it = list_iter(b->instrs); !iter_end(it);) {
            Instr *i = iter_next(&it);
            if (i && i->dest == v) return i;
        }
    }
    return NULL;
}

/* 8 位 LOAD 值可仅保留低字节 (不发射 MOVZ/MOVS 扩展):
 * 所有 uses 都是与常量 (8 位可表示范围) 的 EQ/NE 比较, 且都在 def 同块。
 * 对应比较在 emit_cmp 中用 8 位 CMP Rm,#imm8 (3B); 相等判断只依赖 Z 标志。 */
/* dest 的所有 uses 都是 store 到 1 字节目标 (值位置 k==1) */
static bool u8_stored_one_byte_only(ISelContext *isel, ValueName dest) {
    if (dest <= 0 || !isel || !isel->ctx || !isel->ctx->current_func) return false;
    Func *fn = isel->ctx->current_func;
    int uses = 0;
    for (Iter bit = list_iter(fn->blocks); !iter_end(bit);) {
        Block *b = iter_next(&bit);
        if (!b) continue;
        List *lists[2] = { b->phis, b->instrs };
        for (int li = 0; li < 2; li++) {
            if (!lists[li]) continue;
            for (Iter it = list_iter(lists[li]); !iter_end(it);) {
                Instr *u = iter_next(&it);
                if (!u || !u->args) continue;
                for (int k = 0; k < u->args->len; k++) {
                    if (*(ValueName*)list_get(u->args, k) != dest) continue;
                    uses++;
                    if (u->op != IROP_STORE || k != 1) return false;
                    if (!u->mem_type || u->mem_type->size > 1) return false;
                }
            }
        }
    }
    return uses > 0;
}

/* u8 值 (+|-) 常量 ±1 且结果仅 store 到 1 字节 -> 可走 8 位 INC/DEC Rm 路径 */
static bool u8_addsub_held8_ok(ISelContext *isel, Instr *u) {
    if (!u || !u->type || u->type->size > 1) return false;
    if (u->op != IROP_ADD && u->op != IROP_SUB) return false;
    int64_t cv = 0; bool have = false;
    ValueName s2 = src2_of(u);
    if (s2 >= 0 && isel_ssa_const_value(isel, s2, &cv)) have = true;
    if (!have && has_imm_label(u)) { cv = u->imm.ival; have = true; }
    if (!have || (cv != 1 && cv != -1)) return false;
    return u8_stored_one_byte_only(isel, u->dest);
}

static bool u8_load_held8(ISelContext *isel, ValueName v, bool *sign_out) {
    if (v <= 0 || !isel || !isel->ctx || !isel->ctx->current_func) return false;
    C251GenContext *ctx = isel->ctx;
    Instr *def = isel_find_def_any(isel, v);
    if (!def || def->op != IROP_LOAD) return false;
    int msz = 2; bool msign = true;
    if (def->mem_type) {
        msz = (def->mem_type->size <= 1) ? 1 : 2;
        msign = !get_attr(def->mem_type->attr).ctype_unsigned;
    }
    if (msz > 1) return false;
    /* 找 def 所在块 */
    Func *fn = ctx->current_func;
    Block *defb = NULL;
    for (Iter bit = list_iter(fn->blocks); !iter_end(bit) && !defb;) {
        Block *b = iter_next(&bit);
        if (!b || !b->instrs) continue;
        for (Iter it = list_iter(b->instrs); !iter_end(it);) {
            Instr *i = iter_next(&it);
            if (i == def) { defb = b; break; }
        }
    }
    if (!defb) return false;
    int uses = 0;
    bool addsub_used = false;
    for (Iter bit = list_iter(fn->blocks); !iter_end(bit);) {
        Block *b = iter_next(&bit);
        if (!b) continue;
        List *lists[2] = { b->phis, b->instrs };
        for (int li = 0; li < 2; li++) {
            if (!lists[li]) continue;
            for (Iter it = list_iter(lists[li]); !iter_end(it);) {
                Instr *u = iter_next(&it);
                if (!u || u == def || !u->args) continue;
                for (int k = 0; k < u->args->len; k++) {
                    if (*(ValueName*)list_get(u->args, k) != v) continue;
                    uses++;
                    if (b != defb) return false;
                    if (k != 0 && !(u->op == IROP_STORE && k == 1)) return false;
                    if (u->op == IROP_RET && k == 0 && u->type && u->type->size <= 1) {
                        if (addsub_used) return false;
                        continue;
                    }
                    /* 只被 1 字节 STORE 消费: 存的是低字节 Rm, 无需 MOVS/MOVZ 扩展 */
                    if (u->op == IROP_STORE && k == 1 && u->mem_type && u->mem_type->size <= 1) {
                        continue;
                    }
                    if (u->op == IROP_ADD || u->op == IROP_SUB) {
                        if (uses != 1) return false;      /* 必须唯一 use */
                        if (!u8_addsub_held8_ok(isel, u)) return false;
                        addsub_used = true;
                        continue;
                    }
                    if (addsub_used) return false;
                    if (u->op == IROP_LNOT) {
                        if (!sbit_all_uses_ok(isel, u->dest, sbit_use_branch, 0, -1))
                            return false;
                        continue;
                    }
                    bool rel = (u->op == IROP_LT || u->op == IROP_GT
                                || u->op == IROP_LE || u->op == IROP_GE);
                    if (!rel && u->op != IROP_EQ && u->op != IROP_NE) return false;
                    if (rel && msign) return false;   /* 有符号 8 位比较标志与提升语义不同 */
                    int64_t cv = 0; bool have = false;
                    ValueName s2 = src2_of(u);
                    if (s2 >= 0 && isel_ssa_const_value(isel, s2, &cv)) have = true;
                    if (!have && has_imm_label(u)) { cv = u->imm.ival; have = true; }
                    if (!have) return false;
                    if (msign) { if (cv < -128 || cv > 127) return false; }
                    else { if (cv < 0 || cv > 255) return false; }
                }
            }
        }
    }
    if (sign_out) *sign_out = msign;
    return uses > 0;
}

static void emit_cmp(ISelContext* isel, Instr* ins, ValueName s1, ValueName s2, int avoid_wr) {
    C251GenContext *ctx = isel->ctx;
    bool is32 = value_is_32(ctx, s1) || value_is_32(ctx, s2);
    if (is32) {
        /* 临时 DR 必须避开 dest 所在 WR 对: 32 位比较会借 DR 作临时, 若借到
         * 尚未写入的 dest 寄存器对, dr_pair_force 会把"还没算出来的 dest"当活值
         * 溢出/解绑 → 结果丢失 (114_long_keil_abi out[13] 根因) */
        int k1 = value_dr_base(ctx, s1);
        if (k1 < 0) {
            k1 = isel_temp_dr(isel, avoid_wr);
            if (k1 < 0) { c251_error("c251 isel: DR 耗尽 (CMP32)"); return; }
            if (s1 < 0 && has_imm_label(ins)) materialize_imm32_to_dr(isel, ins->imm.ival, k1);
            else if (load_value_to_dr(isel, s1, k1) < 0) return;
        }
        char d1[16], d2[16];
        snprintf(d1, sizeof(d1), "DR%d", k1);
        int k2 = value_dr_base(ctx, s2);
        if (k2 < 0) {
            /* 常量且可用 DRk,#data16 → CMP DRk,#imm (BE (k/4)8/0xC, Keil 验证), 省临时 DR */
            int64_t cv2;
            char immstr[32];
            if (isel_const_of(ctx, ins, s2, &cv2) && isel_value_reg(ctx, s2) < 0 &&
                dr_imm16_str((unsigned long)cv2, immstr, sizeof(immstr))) {
                isel_emit(isel, "CMP", d1, immstr);
                return;
            }
            {
                int av[2] = { k1, avoid_wr };
                k2 = isel_temp_dr_avoid(isel, av, 2);
            }
            if (k2 < 0) { c251_error("c251 isel: DR 耗尽 (CMP32 rhs)"); return; }
            if (s2 < 0 && has_imm_label(ins)) {
                /* 常量被内联: 值在 ins->imm.ival */
                materialize_imm32_to_dr(isel, ins->imm.ival, k2);
            } else if (load_value_to_dr(isel, s2, k2) < 0) {
                return;
            }
        }
        snprintf(d2, sizeof(d2), "DR%d", k2);
        isel_emit(isel, "CMP", d1, d2);
        return;
    }
    /* u8 标量 (unsigned char) 与 0..255 常量比较: 只需低字节, CMP Rm,#imm8 (3B)
     * 替代 16 位 CMP WR,#imm16 (4B); u8 提升为 int 但值域 0..255, 标志一致 */
    if (s1 >= 0 && value_decl_unsigned(ctx, s1) && value_size_of_ctx(ctx, s1) <= 1) {
        int64_t cv = 0; bool have = false;
        if (s2 >= 0 && isel_ssa_const_value(isel, s2, &cv)) have = true;
        if (!have && has_imm_label(ins)) { cv = ins->imm.ival; have = true; }
        if (have && cv >= 0 && cv <= 255) {
            int r1b = isel_value_reg(ctx, s1);
            if (r1b >= 0 && !value_is_32(ctx, s1)) {
                char rlb[16]; snprintf(rlb, sizeof(rlb), "R%d", r1b + 1);
                char imm[32]; snprintf(imm, sizeof(imm), "#%lld", (long long)cv);
                isel_emit(isel, "CMP", rlb, imm);
                return;
            }
        }
    }
    /* 8 位 LOAD 值 (未做 MOVZ/MOVS 扩展) 的常量比较: CMP Rm,#imm8 (3B) */
    if (s1 >= 0) {
        bool h8sign = true;
        bool h8 = u8_load_held8(isel, s1, &h8sign);
        bool relc = (ins->op == IROP_LT || ins->op == IROP_GT
                     || ins->op == IROP_LE || ins->op == IROP_GE);
        if (h8 && relc && h8sign) h8 = false;
        if (h8) {
        int64_t cv = 0; bool have = false;
        if (s2 >= 0 && isel_ssa_const_value(isel, s2, &cv)) have = true;
        if (!have && has_imm_label(ins)) { cv = ins->imm.ival; have = true; }
        if (have) {
            int r1b = isel_value_reg(ctx, s1);
            if (r1b < 0) {
                int t = isel_temp_wr(isel, avoid_wr, -1);
                if (load_value_to_wr(isel, s1, t) == 0) r1b = t;
            }
            if (r1b >= 0) {
                char rlb[16]; snprintf(rlb, sizeof(rlb), "R%d", r1b + 1);
                char imm[32]; snprintf(imm, sizeof(imm), "#%lld", cv & 0xFF);
                isel_emit(isel, "CMP", rlb, imm);
                return;
            }
        }
        }
    }
    int r1 = isel_value_reg(ctx, s1);
    if (r1 < 0) {
        int t = isel_temp_wr(isel, avoid_wr, -1);
        if (load_value_to_wr(isel, s1, t) < 0) {
            c251_error("c251 isel: CMP lhs 无法物化 (v%d)\n", s1);
            return;
        }
        r1 = t;
    }
    char r1buf[16]; wr_name(r1buf, sizeof(r1buf), r1);
    int r2 = isel_value_reg(ctx, s2);
    if (r2 >= 0) {
        char r2buf[16]; wr_name(r2buf, sizeof(r2buf), r2);
        isel_emit(isel, "CMP", r1buf, r2buf);
        return;
    }
    if (s2 >= 0) {
        char *k = c251_key(s2);
        int64_t *cv = (int64_t*)dict_get(ctx->value_to_const, k);
        free(k);
        if (cv) {
            char imm[32]; snprintf(imm, sizeof(imm), "#%lld", *cv & 0xFFFF);
            isel_emit(isel, "CMP", r1buf, imm);
            return;
        }
        char *sp = c251_value_spill(ctx, s2);
        if (sp) {
            int t2 = isel_temp_wr(isel, r1, avoid_wr);
            char t2buf[16]; wr_name(t2buf, sizeof(t2buf), t2);
            isel_emit(isel, "MOV", t2buf, sp);
            isel_emit(isel, "CMP", r1buf, t2buf);
            return;
        }
    }
    /* ssa_pass pass_binop_const_inline 约定：常量 def 被内联删除后值在 ins->imm.ival */
    if (has_imm_label(ins)) {
        char imm[32]; snprintf(imm, sizeof(imm), "#%lld", ins->imm.ival & 0xFFFF);
        isel_emit(isel, "CMP", r1buf, imm);
        return;
    }
    c251_error("c251 isel: CMP rhs 无来源 (v%d)\n", s2);
    isel_emit(isel, "CMP", r1buf, "#0");
}

/* 比较结果物化为 0/1（M2 简化）：CMP; MOV dest,#0; Bcc L1; MOV dest,#1; L1:
 * jcc = "结果为 0" 时跳走的条件（即比较成立的否定条件） */
static void emit_compare_result(ISelContext* isel, Instr* ins, const char* jcc) {
    C251GenContext *ctx = isel->ctx;
    ValueName s1 = src1_of(ins), s2 = src2_of(ins);
    int wr = isel_alloc_wr(isel, ins->dest);
    bool is32 = value_is_32(ctx, s1) || value_is_32(ctx, s2);
    /* 16 位: 先置 0 再 CMP — MOV wr,#0 不再受"标志活"约束, peephole 可折叠为
     * XRL wr,wr (4B→2B), CMP 随后重写标志。32 位比较可能把 wr 所在 DR 当临时,
     * 保持原顺序 (CMP 后置 0)。 */
    char *lbl = isel_new_label(isel, "?C");
    if (wr >= 0 && !is32) {
        char wbuf[16]; wr_name(wbuf, sizeof(wbuf), wr);
        isel_emit(isel, "MOV", wbuf, "#0");
        emit_cmp(isel, ins, s1, s2, wr);
        isel_emit(isel, jcc, lbl, NULL);
        isel_emit(isel, "MOV", wbuf, "#1");
    } else if (wr >= 0) {
        emit_cmp(isel, ins, s1, s2, wr);
        char wbuf[16]; wr_name(wbuf, sizeof(wbuf), wr);
        isel_emit(isel, "MOV", wbuf, "#0");
        isel_emit(isel, jcc, lbl, NULL);
        isel_emit(isel, "MOV", wbuf, "#1");
    } else {
        emit_cmp(isel, ins, s1, s2, wr);
        int tmp = isel_temp_wr(isel, -1, -1);
        char tbuf[16]; wr_name(tbuf, sizeof(tbuf), tmp);
        isel_emit(isel, "MOV", tbuf, "#0");
        isel_emit(isel, jcc, lbl, NULL);
        isel_emit(isel, "MOV", tbuf, "#1");
        char *sp = alloc_spill_w(isel, ins->dest);
        isel_emit_label(isel, lbl);
        isel_emit(isel, "MOV", sp, tbuf);
        free(lbl);
        return;
    }
    isel_emit_label(isel, lbl);
    free(lbl);
}

/* BR 免物化：条件跳转反转。jcc 为 emit_compare_result 的"结果为 0 跳走"条件，
 * 返回"结果为 1（真）跳转"的条件（BR 直接用）。无反转则返回 NULL。 */
static const char* invert_jcc_str(const char* jcc) {
    if (!jcc) return NULL;
    if (!strcmp(jcc, "JE"))   return "JNE";
    if (!strcmp(jcc, "JNE"))  return "JE";
    if (!strcmp(jcc, "JG"))   return "JLE";
    if (!strcmp(jcc, "JLE"))  return "JG";
    if (!strcmp(jcc, "JSL"))  return "JSGE";
    if (!strcmp(jcc, "JSGE")) return "JSL";
    if (!strcmp(jcc, "JSLE")) return "JSG";
    if (!strcmp(jcc, "JSG"))  return "JSLE";
    if (!strcmp(jcc, "JC"))   return "JNC";
    if (!strcmp(jcc, "JNC"))  return "JC";
    if (!strcmp(jcc, "JZ"))   return "JNZ";
    if (!strcmp(jcc, "JNZ"))  return "JZ";
    if (!strcmp(jcc, "JB"))   return "JNB";
    if (!strcmp(jcc, "JNB"))  return "JB";
    return NULL;
}

static void emit_jmp_edge(ISelContext* isel, int tid);

/* 分支边发射（含 phi 拷贝 + fallthrough 利用）：
 * 目标块是下一发射块（isel->next_block_id）时省 SJMP。
 * 注意: phi 拷贝必须在条件跳转之后按路径执行 —— 若在跳转前无条件执行某条边的
 * 拷贝, 会覆盖另一条边仍活跃的寄存器 (如循环退出边拷贝 clobber 循环变量)。 */
static void emit_branch_edges(ISelContext* isel, const char* jcc, int tid, int fid) {
    if (tid == fid) { emit_jmp_edge(isel, tid); return; }
    bool t_next = (tid >= 0 && tid == isel->next_block_id);
    bool f_next = (fid >= 0 && fid == isel->next_block_id);
    char t[32], f[32];
    block_label_name(isel, t, sizeof(t), tid);
    block_label_name(isel, f, sizeof(f), fid);
    const char *inv = invert_jcc_str(jcc);
    if (t_next && inv) {
        char *l_t = isel_new_label(isel, "Lbr_t");
        isel_emit(isel, jcc, l_t, NULL);
        emit_phi_copies(isel, fid);
        isel_emit(isel, "SJMP", f, NULL);
        isel_emit_label(isel, l_t);
        emit_phi_copies(isel, tid);
        free(l_t);
        return;
    }
    if (inv) {
        char *l_f = isel_new_label(isel, "Lbr_f");
        isel_emit(isel, inv, l_f, NULL);
        emit_phi_copies(isel, tid);
        isel_emit(isel, "SJMP", t, NULL);
        isel_emit_label(isel, l_f);
        emit_phi_copies(isel, fid);
        if (!f_next) isel_emit(isel, "SJMP", f, NULL);
        free(l_f);
        return;
    }
    emit_phi_copies(isel, tid);
    isel_emit(isel, jcc, t, NULL);
    emit_phi_copies(isel, fid);
    if (!f_next) isel_emit(isel, "SJMP", f, NULL);
}

/* 无条件边发射（含 phi 拷贝）：目标紧跟当前块时省 SJMP */
static void emit_jmp_edge(ISelContext* isel, int tid) {
    emit_phi_copies(isel, tid);
    if (tid >= 0 && tid == isel->next_block_id) return;
    char t[32]; block_label_name(isel, t, sizeof(t), tid);
    isel_emit(isel, "SJMP", t, NULL);
}

/* 指令 args 是否使用值 v */
static bool instr_uses_value(Instr* ins, ValueName v) {
    if (!ins || !ins->args) return false;
    for (Iter it = list_iter(ins->args); !iter_end(it);) {
        ValueName *ap = iter_next(&it);
        if (ap && *ap == v) return true;
    }
    return false;
}

/* block_instrs[from..n) 中 v 被使用的次数（含 BR 自身） */
static int count_block_uses_from(ISelContext* isel, int from, ValueName v) {
    if (v < 0) return 0;
    int cnt = 0;
    for (int i = from; i < isel->block_instr_count; i++) {
        Instr *ins = isel->block_instrs[i];
        if (!ins || !ins->args) continue;
        for (Iter it = list_iter(ins->args); !iter_end(it);) {
            ValueName *ap = iter_next(&it);
            if (ap && *ap == v) cnt++;
        }
    }
    return cnt;
}

/* 从 pos+1 起找下一条有效指令（跳过 NOP 和 CONST——CONST 的 MOV 不影响标志） */
static Instr* next_non_nop(ISelContext* isel, int pos) {
    for (int i = pos + 1; i < isel->block_instr_count; i++) {
        Instr *ins = isel->block_instrs[i];
        if (!ins) continue;
        if (ins->op == IROP_NOP || ins->op == IROP_CONST) continue;
        return ins;
    }
    return NULL;
}

/* 在 block_instrs 中查找值 v 的常量 def（CONST 指令）；找到且为 0 返回 true。
 * 不能依赖 value_to_const——const def 可能在当前指令之后才被 isel 处理。 */
static bool block_const_is_zero(ISelContext* isel, ValueName v) {
    if (v < 0) return false;
    for (int i = 0; i < isel->block_instr_count; i++) {
        Instr *ins = isel->block_instrs[i];
        if (ins && ins->op == IROP_CONST && ins->dest == v)
            return ins->imm.ival == 0;
    }
    return false;
}

/* 比较指令（EQ/NE/LT/GT/LE/GE）免物化前瞻：
 * 若 dest 仅被后续 BR（或 NE dest,0 → BR）使用，则只发 CMP 并记录 hint，
 * BR 直接复用比较标志。命中返回 true，调用方跳过物化。
 * 支持两种模式：
 *   A) cmp_dest → BR(dest)          （BR 直接用比较结果）
 *   B) cmp_dest → NE(dest,0) → BR   （布尔化比较结果再跳）
 */
static bool try_br_fold(ISelContext* isel, Instr* ins, const char* jcc) {
    ValueName dest = ins->dest;
    if (dest < 0) return false;
    if (is_global_live(isel->global_live, dest)) return false;  /* 跨块活：必须物化 */
    if (isel->block_instr_pos + 1 >= isel->block_instr_count) return false;

    ValueName s1 = src1_of(ins), s2 = src2_of(ins);
    int use_count = count_block_uses_from(isel, isel->block_instr_pos + 1, dest);
    if (use_count == 0) return false;   /* 无人用：不该发生（SSA 正常有 BR 用） */

    Instr *nxt = next_non_nop(isel, isel->block_instr_pos);
    if (!nxt) return false;
    /* nxt 在数组中的位置（跳过 NOP/CONST 后） */
    int nxt_idx = isel->block_instr_pos + 1;
    while (nxt_idx < isel->block_instr_count) {
        Instr *c = isel->block_instrs[nxt_idx];
        if (c && c->op != IROP_NOP && c->op != IROP_CONST) break;
        nxt_idx++;
    }

    /* 模式 A：直接 BR(dest) */
    if (nxt->op == IROP_BR && instr_uses_value(nxt, dest) && use_count == 1) {
        emit_cmp(isel, ins, s1, s2, -1);
        isel->br_hint_cond = dest;
        snprintf(isel->br_hint_jump, sizeof(isel->br_hint_jump), "%s",
                 invert_jcc_str(jcc) ? invert_jcc_str(jcc) : "JNE");
        isel->br_hint_ne_skip = -1;
        return true;
    }

    /* 模式 B：NE(dest,0) → BR(ne_dest) */
    if (nxt->op == IROP_NE && instr_uses_value(nxt, dest)) {
        Instr *nn = next_non_nop(isel, nxt_idx);
        if (nn && nn->op == IROP_BR && instr_uses_value(nn, nxt->dest)
            && count_block_uses_from(isel, isel->block_instr_pos + 1, dest) == 1
            && count_block_uses_from(isel, nxt_idx + 1, nxt->dest) == 1) {
            /* NE 必须是 (dest, 0)：检查 NE 另一操作数为常量 0（扫描块内 CONST def） */
            ValueName na = src1_of(nxt), nb = src2_of(nxt);
            bool is_zero = false;
            if (na == dest)      is_zero = block_const_is_zero(isel, nb);
            else if (nb == dest) is_zero = block_const_is_zero(isel, na);
            if (is_zero) {
                emit_cmp(isel, ins, s1, s2, -1);
                isel->br_hint_cond = dest;
                snprintf(isel->br_hint_jump, sizeof(isel->br_hint_jump), "%s",
                         invert_jcc_str(jcc) ? invert_jcc_str(jcc) : "JNE");
                isel->br_hint_ne_skip = nxt->dest;
                return true;
            }
        }
    }

    /* 模式 C：cmp → ZEXT(dest) → BR — ne x,0 被 pass 折叠成 zext (0/1 值) */
    if (nxt->op == IROP_ZEXT && instr_uses_value(nxt, dest)) {
        Instr *nn = next_non_nop(isel, nxt_idx);
        if (nn && nn->op == IROP_BR && instr_uses_value(nn, nxt->dest)
            && count_block_uses_from(isel, isel->block_instr_pos + 1, dest) == 1
            && count_block_uses_from(isel, nxt_idx + 1, nxt->dest) == 1) {
            emit_cmp(isel, ins, s1, s2, -1);
            isel->br_hint_cond = dest;
            snprintf(isel->br_hint_jump, sizeof(isel->br_hint_jump), "%s",
                     invert_jcc_str(jcc) ? invert_jcc_str(jcc) : "JNE");
            isel->br_hint_ne_skip = nxt->dest;  /* zext 处理同样跳过 */
            return true;
        }
    }

    /* 模式 D：cmp → SELECT(cond=dest) — 三元条件直接用比较标志 */
    if (nxt->op == IROP_SELECT && src1_of(nxt) == dest
        && count_block_uses_from(isel, isel->block_instr_pos + 1, dest) == 1) {
        emit_cmp(isel, ins, s1, s2, -1);
        isel->br_hint_cond = dest;
        snprintf(isel->br_hint_jump, sizeof(isel->br_hint_jump), "%s",
                 invert_jcc_str(jcc) ? invert_jcc_str(jcc) : "JNE");
        isel->br_hint_ne_skip = -1;
        return true;
    }
    return false;
}

/* ins->labels 含 "imm" 标记 → 常量值在 ins->imm.ival（ssa_pass 约定） */
static bool has_imm_label(Instr* ins) {
    if (!ins || !ins->labels) return false;
    for (Iter it = list_iter(ins->labels); !iter_end(it);) {
        const char *l = iter_next(&it);
        if (l && strcmp(l, "imm") == 0) return true;
    }
    return false;
}

/* 编码器 imm 支持：ADD/SUB 有 WRj,#imm16（2E/9E）；MUL 只支持 WRj,WRk（AD）。
 * MUL 遇 imm 必须物化到寄存器，否则发射不可编码指令（编码器返回 -1、无字节产生）。 */
static bool op_supports_imm(int op) {
    return op == IROP_ADD || op == IROP_SUB || op == IROP_AND || op == IROP_OR || op == IROP_XOR;
}

/* MUL/DIV WRj,WRk: 32 位结果 → 低字 WRj, 高字/余数写 partner (WRj^2)。
 * partner 若持有活值 → 先溢出到槽 (0041-queen/t_lhs2: t[0]*1000 结果在 WR0,
 * 后续 MUL WR2 覆盖 WR0 高字 → g_sol 写 2)。 */
/* MUL 结果高字写到 wr 的 partner; 若 partner 正是本次 MUL 源且此后不再使用,
 * 硬件先读操作数再写结果 → 无需先溢出 (省 spill+reload; 124 xw[i]=i*100+1 等) */
static void spill_partner_before_mul(ISelContext* isel, int wr, ValueName s1, ValueName s2) {
    int pr = wr ^ 2;
    ValueName rv = isel->reg_val[pr/2];
    if (rv >= 0 && (rv == s1 || rv == s2)
        && !value_is_32(isel->ctx, rv)
        && !value_still_used(isel, rv, isel->block_instr_pos + 1))
        return;
    spill_partner_if_live(isel, wr);
}

static void spill_partner_if_live(ISelContext* isel, int wr) {
    int pr = wr ^ 2;
    ValueName rv = isel->reg_val[pr/2];
    if (rv < 0 || !value_still_used(isel, rv, isel->block_instr_pos)) return;
    char *sp = alloc_spill_w(isel, rv);
    if (value_is_32(isel->ctx, rv)) {
        /* 32 位值占 DR 对: 两字一起写槽 (slot=高字, slot+2=低字) + 两槽解绑 */
        int base = (wr < pr) ? wr : pr;
        char hi[16], lo[16];
        wr_name(hi, sizeof(hi), base);
        wr_name(lo, sizeof(lo), base + 2);
        char slo[80]; snprintf(slo, sizeof(slo), "(%s + 2)", sp);
        isel_emit(isel, "MOV", sp, hi);
        isel_emit(isel, "MOV", slo, lo);
        isel->reg_val[base/2] = -1;
        isel->reg_val[(base+2)/2] = -1;
    } else {
        char wbuf[16]; wr_name(wbuf, sizeof(wbuf), pr);
        isel_emit(isel, "MOV", sp, wbuf);
        isel->reg_val[pr/2] = -1;
    }
    char *k = c251_key(rv);
    dict_remove(isel->ctx->value_to_reg, k);
    free(k);
}

/* 用立即数发射 op：支持 imm 的 op 直接 op WRj,#imm；否则物化 imm 到临时寄存器再 op */
static void emit_op_with_imm(ISelContext* isel, const char* opm, int op,
                             const char* wbuf, int wr, int r1, long long val) {
    char imm[32]; snprintf(imm, sizeof(imm), "#%lld", val & 0xFFFF);
    if (op_supports_imm(op)) {
        isel_emit(isel, opm, wbuf, imm);
    } else {
        int tmp = isel_temp_wr(isel, wr, r1);
        char tbuf[16]; wr_name(tbuf, sizeof(tbuf), tmp);
        isel_emit(isel, "MOV", tbuf, imm);
        isel_emit(isel, opm, wbuf, tbuf);
    }
}

/* 发射 "opm wbuf(已含 s1), src2"：src2 可为 寄存器/常量/溢出槽/imm-label */
static void emit_binop_src2(ISelContext* isel, const char* opm, int op,
                            const char* wbuf, int w, ValueName s1, ValueName s2,
                            bool imm_label, long long imm_val) {
    C251GenContext *ctx = isel->ctx;
    int r2 = isel_value_reg(ctx, s2);
    if (r2 >= 0) {
        char r2buf[16]; wr_name(r2buf, sizeof(r2buf), r2);
        isel_emit(isel, opm, wbuf, r2buf);
        return;
    }
    int64_t *cv = NULL;
    if (s2 >= 0) {
        char *k = c251_key(s2);
        cv = (int64_t*)dict_get(ctx->value_to_const, k);
        free(k);
    }
    if (cv) { emit_op_with_imm(isel, opm, op, wbuf, w, isel_value_reg(ctx, s1), *cv); return; }
    if (s2 >= 0) {
        char *sp = c251_value_spill(ctx, s2);
        if (sp) {
            int t2 = isel_temp_wr(isel, w, isel_value_reg(ctx, s1));
            char t2buf[16]; wr_name(t2buf, sizeof(t2buf), t2);
            isel_emit(isel, "MOV", t2buf, sp);
            isel_emit(isel, opm, wbuf, t2buf);
            return;
        }
        /* ADDR 产物作为 rhs (指针差 p - &g_arr 等): 物化符号地址 */
        char *asym = value_to_addr_lookup(ctx, s2);
        if (asym) {
            int t2 = isel_temp_wr(isel, w, isel_value_reg(ctx, s1));
            char t2buf[16]; wr_name(t2buf, sizeof(t2buf), t2);
            char saddr[64]; snprintf(saddr, sizeof(saddr), "#%s", asym);
            isel_emit(isel, "MOV", t2buf, saddr);
            isel_emit(isel, opm, wbuf, t2buf);
            return;
        }
        c251_error("c251 isel: op 的 s2 无寄存器/常量/槽 (v%d)\n", s2);
        isel_emit(isel, "MOV", wbuf, "#0");
        return;
    }
    if (imm_label) { emit_op_with_imm(isel, opm, op, wbuf, w, isel_value_reg(ctx, s1), imm_val); return; }
    /* 单操作数兜底 */
    isel_emit(isel, "MOV", wbuf, "#0");
}

/* 从 SSA 值取编译期常量 (value_to_const 或扫描 CONST 定义) */
static bool isel_const_of_ssa(ISelContext* isel, ValueName v, int64_t *out) {
    if (!isel || !isel->ctx || v < 0) return false;
    C251GenContext *ctx = isel->ctx;
    char *k = c251_key(v);
    int64_t *cv = (int64_t*)dict_get(ctx->value_to_const, k);
    free(k);
    if (cv) { *out = *cv; return true; }
    Func *fn = ctx->current_func;
    if (!fn || !fn->blocks) return false;
    for (Iter bit = list_iter(fn->blocks); !iter_end(bit);) {
        Block *b = iter_next(&bit);
        if (!b || !b->instrs) continue;
        for (Iter it = list_iter(b->instrs); !iter_end(it);) {
            Instr *d = iter_next(&it);
            if (d && d->op == IROP_CONST && d->dest == v) { *out = d->imm.ival; return true; }
        }
    }
    return false;
}

/* 地址链 ptr → OFFSET*(const idx) → ADDR @rawsym: 返回数组内字节偏移 */
static bool isel_addr_chain_sym(ISelContext* isel, ValueName ptr, const char *rawsym,
                                int *off_out, int depth) {
    if (!isel || !isel->ctx || ptr < 0 || depth > 8) return false;
    Func *fn = isel->ctx->current_func;
    if (!fn || !fn->blocks) return false;
    for (Iter bit = list_iter(fn->blocks); !iter_end(bit);) {
        Block *b = iter_next(&bit);
        if (!b || !b->instrs) continue;
        for (Iter it = list_iter(b->instrs); !iter_end(it);) {
            Instr *d = iter_next(&it);
            if (!d || d->dest != ptr) continue;
            if (d->op == IROP_ADDR) {
                const char *lbl = (d->labels && d->labels->len > 0)
                    ? (const char*)list_get(d->labels, 0) : NULL;
                if (!lbl) return false;
                if (lbl[0] == '@') lbl++;
                if (strcmp(lbl, rawsym) != 0) return false;
                *off_out = 0;
                return true;
            }
            if (d->op == IROP_OFFSET) {
                long idx = 0; bool has = false;
                if (d->labels && d->labels->len >= 2
                    && strcmp((const char*)list_get(d->labels, 0), "imm") == 0) {
                    idx = strtol((const char*)list_get(d->labels, 1), NULL, 10);
                    has = true;
                } else {
                    int64_t cv;
                    if (isel_const_of_ssa(isel, src2_of(d), &cv)) { idx = (long)cv; has = true; }
                }
                if (!has) return false;
                int size = (int)d->imm.ival;
                if (size < 1) size = 1;
                int sub = 0;
                if (!isel_addr_chain_sym(isel, src1_of(d), rawsym, &sub, depth + 1)) return false;
                *off_out = sub + (int)(idx * size);
                return true;
            }
            return false;
        }
    }
    return false;
}

/* 局部 const 数组常量初始化: 若对该局部符号的全部 STORE 都是同块内常量初始化
 * (如 const unsigned char fmt[6]={...}), 直接把初值写入 EDATA 初始字节并跳过
 * 运行期 MOV 存 (函数每次进入值不变, 与 Keil 静态常量数组行为一致)。 */
static void try_preinit_const_local(ISelContext* isel, const char *rawsym, int sz,
                                    Section *sec, int symoff) {
    if (!isel || !rawsym || sz <= 0 || !sec || !sec->bytes) return;
    Func *fn = isel->ctx ? isel->ctx->current_func : NULL;
    if (!fn || !fn->blocks) return;
    Instr *stores[16];
    int nst = 0;
    unsigned char *buf = calloc((size_t)sz, 1);
    bool ok = true;
    for (Iter bit = list_iter(fn->blocks); !iter_end(bit) && ok;) {
        Block *b = iter_next(&bit);
        if (!b || !b->instrs) continue;
        for (Iter it = list_iter(b->instrs); !iter_end(it) && ok;) {
            Instr *u = iter_next(&it);
            if (!u || u->op != IROP_STORE) continue;
            int poff = 0;
            if (!isel_addr_chain_sym(isel, src1_of(u), rawsym, &poff, 0)) continue;
            if (nst >= 16) { ok = false; break; }
            int64_t cv;
            if (!isel_const_of_ssa(isel, src2_of(u), &cv)
                || !u->mem_type || u->mem_type->size < 1 || u->mem_type->size > 4) {
                ok = false; break;
            }
            int w = u->mem_type->size;
            if (poff < 0 || poff + w > sz) { ok = false; break; }
            for (int bi = 0; bi < w; bi++)
                buf[poff + bi] = (unsigned char)((cv >> (8 * (w - 1 - bi))) & 0xFF);
            stores[nst++] = u;
        }
    }
    if (ok && nst > 0 && isel->skip_n + nst <= 16) {
        /* 所有初始化 store 必须都在当前块且位于 ADDR 之后才可跳过 */
        for (int si = 0; si < nst && ok; si++) {
            bool found = false;
            for (int k = isel->block_instr_pos + 1; k < isel->block_instr_count; k++)
                if (isel->block_instrs && isel->block_instrs[k] == stores[si]) { found = true; break; }
            if (!found) ok = false;
        }
    } else {
        ok = false;
    }
    if (ok) {
        memcpy(sec->bytes + symoff, buf, (size_t)sz);
        for (int si = 0; si < nst; si++)
            isel->skip_instrs[isel->skip_n++] = stores[si];
    }
    free(buf);
}

/* 变参调用: 将额外实参打包到 EDATA 0xF000 起的缓冲区 (大端布局, 与 c251 内存一致)。
 * 在 save_live_regs_stack 之后调用: 跨调用活值已压栈, 这里选用不承载实参源的
 * 两个空闲 WR 作为地址/值临时寄存器。 */
static void c251_pack_varargs(ISelContext* isel, Instr* ins, int named_count, int nargs) {
    if (!isel || !ins || !ins->args || named_count >= nargs) return;
    C251GenContext *ctx = isel->ctx;
    bool used[C251_N_WR]; memset(used, 0, sizeof(used));
    for (int i = 0; i < nargs; i++) {
        ValueName av = *(ValueName*)list_get(ins->args, i);
        int r = isel_value_reg(ctx, av);
        if (r >= 0) {
            if (r / 2 < C251_N_WR) used[r / 2] = true;
            if (value_is_32(ctx, av) && (r + 2) / 2 < C251_N_WR) used[(r + 2) / 2] = true;
        }
    }
    static const int cand[7] = { 14, 12, 8, 6, 4, 2, 0 };
    int ptr_wr = -1, val_wr = -1;
    for (int i = 0; i < 7; i++) {
        int w = cand[i];
        if (w == 10) continue;
        if (w == 8 && isel->dr8_pinned) continue;
        if (used[w / 2]) continue;
        if (ptr_wr < 0) ptr_wr = w;
        else { val_wr = w; break; }
    }
    if (ptr_wr < 0 || val_wr < 0) {
        c251_error("c251 isel: 变参打包临时寄存器不足\n");
        return;
    }
    char pbuf[16], vbuf[16], ind[24];
    wr_name(pbuf, sizeof(pbuf), ptr_wr);
    wr_name(vbuf, sizeof(vbuf), val_wr);
    snprintf(ind, sizeof(ind), "@WR%d", ptr_wr);
    int off = 0;
    for (int i = named_count; i < nargs; i++) {
        ValueName av = *(ValueName*)list_get(ins->args, i);
        int sz = value_size_of(isel, av);
        int pw = (sz >= 4) ? 4 : 2;
        int addr = 0xF000 + off;
        char imm[24];
        snprintf(imm, sizeof(imm), "#%d", addr & 0xFFFF);
        isel_emit(isel, "MOV", pbuf, imm);
        if (pw == 2) {
            if (sz <= 1) {
                isel_emit(isel, "MOV", vbuf, "#0");
                load_u8_to_r(isel, av, val_wr + 1);
            } else {
                load_value_to_wr(isel, av, val_wr);
            }
            isel_emit(isel, "MOV", ind, vbuf);
        } else {
            load_hiword_src(isel, ins, av, val_wr);
            isel_emit(isel, "MOV", ind, vbuf);
            snprintf(imm, sizeof(imm), "#%d", (addr + 2) & 0xFFFF);
            isel_emit(isel, "MOV", pbuf, imm);
            load_lowword_src(isel, ins, av, val_wr);
            isel_emit(isel, "MOV", ind, vbuf);
        }
        off += pw;
    }
}

void isel_instr(ISelContext* isel, Instr* ins, Instr* next) {
    if (!isel || !ins) return;
    C251GenContext *ctx = isel->ctx;
    /* 记录值类型（供比较有符号判断等；def 先于 use，SSA 顺序保证） */
    if (ins->dest >= 0 && ins->type) {
        dict_put(ctx->value_type, c251_key(ins->dest), ins->type);
    }

    /* sbit 分支布尔链的中间值抑制: 结果只被 sbit 分支 JB/JNB 消费 (BR 侧直接读位)
     * → 不物化 (省 CMP/MOV 0/1 序列) */
    if (ins->dest >= 0
        && (ins->op == IROP_LNOT || ins->op == IROP_NE || ins->op == IROP_EQ
            || ins->op == IROP_ZEXT || ins->op == IROP_SEXT || ins->op == IROP_TRUNC
            || ins->op == IROP_OR || ins->op == IROP_AND || ins->op == IROP_XOR)
        && (sbit_bool_chain_suppress(isel, ins->dest)
            || sbit_store_expr_suppress(isel, ins))) {
        return;
    }

    switch (ins->op) {
    case IROP_NOP:
        break;
    case IROP_CONST: {
        /* 记录常量值（供 imm 折叠；任何分配路径都记录） */
        int64_t *cv = malloc(sizeof(int64_t)); *cv = ins->imm.ival;
        dict_put(ctx->value_to_const, c251_key(ins->dest), cv);
        /* 仅作 CALL 实参/少量 PHI 臂的常量不在此处装配寄存器:
         * 调用点按 ABI 目标直接物化 / 边拷贝直接用立即数 (省初始 MOV+并行拷贝 temp) */
        if (value_uses_only_call(isel, ins->dest)
            || value_uses_only_phi_arm(isel, ins->dest)
            || value_uses_only_store_once(isel, ins->dest)
            || value_uses_only_casts(isel, ins->dest)) break;

        bool is32 = ins->type && ins->type->size >= 4;
        if (is32) {
            /* 32 位常量: 0 → SUB DRk,DRk (2B); 高字 0 → MOV DRk,#imm16 (4B);
             * 否则高/低字 MOV (复用 materialize_imm32_to_dr, 省 0/小常量字节) */
            int k = isel_alloc_dr(isel, ins->dest);
            if (k >= 0) {
                materialize_imm32_to_dr(isel, ins->imm.ival, k);
            } else {
                char *sp = alloc_spill_w(isel, ins->dest);
                int kt = isel_temp_dr(isel, -1);
                if (kt >= 0) {
                    materialize_imm32_to_dr(isel, ins->imm.ival, kt);
                    char wlo[16], whi[16];
                    wr_name(wlo, sizeof(wlo), kt + 2);
                    wr_name(whi, sizeof(whi), kt);
                    char slo[80]; snprintf(slo, sizeof(slo), "(%s + 2)", sp);
                    isel_emit(isel, "MOV", slo, wlo);
                    isel_emit(isel, "MOV", sp, whi);
                } else {
                    zero32_spill(isel, sp);
                }
            }
            break;
        }

        int wr = isel_alloc_wr(isel, ins->dest);
        char imm[32];
        int is_byte = ins->type && ins->type->size <= 1;
        snprintf(imm, sizeof(imm), "#%lld",
                 is_byte ? (ins->imm.ival & 0xFF) : (ins->imm.ival & 0xFFFF));
        if (wr >= 0) {
            char wbuf[16]; wr_name(wbuf, sizeof(wbuf), wr);
            isel_emit(isel, "MOV", wbuf, imm);
        } else {
            /* dest 溢出：临时寄存器存槽（编码器无 MOV dir16,#imm） */
            int tmp = isel_temp_wr(isel, -1, -1);
            char tbuf[16]; wr_name(tbuf, sizeof(tbuf), tmp);
            isel_emit(isel, "MOV", tbuf, imm);
            char *sp = alloc_spill_w(isel, ins->dest);
            isel_emit(isel, "MOV", sp, tbuf);
        }
        break;
    }
    case IROP_PARAM: {
        /* 被调函数参数：按声明序从 ABI 寄存器装载（Keil C251，查预计算表） */
        int idx = isel->param_counter++;
        if (idx >= isel->param_abi_count) {
            c251_error("c251 isel: 参数 %d 超出预计算表\n", idx);
            break;
        }
        int sz = isel->param_abi_sz[idx];
        int reg = isel->param_abi_reg[idx];
        if (reg == -2) { c251_error("c251 isel: 参数 %d 宽度>16位 M3 支持\n", idx); break; }
        if (reg == -3) {
            /* long 内存参数 (Keil golden): ?fn?BYTE + 声明序字节和; 单条 MOV DRk,dir16 */
            int off = isel->param_abi_off[idx];
            const char *fn = (ctx->current_func && ctx->current_func->name)
                ? ctx->current_func->name : "?";
            char symexpr[160];
            snprintf(symexpr, sizeof(symexpr), "(?%s?BYTE + %d)", fn, off);
            {
                char *pk = c251_key(ins->dest);
                Pinned *pn = isel->pinned_wr ? (Pinned*)dict_get(isel->pinned_wr, pk) : NULL;
                if (pn && pn->is32) {
                    free(pk);
                    int kdp = isel_alloc_dr(isel, ins->dest);
                    if (kdp >= 0) {
                        char kdname[16]; snprintf(kdname, sizeof(kdname), "DR%d", kdp);
                        isel_emit(isel, "MOV", kdname, symexpr);
                    }
                    break;
                }
                free(pk);
            }
            /* 未 pinned 的 long 内存参数: 直接映射到参数区表达式 (首次使用时
             * 才 MOV DRk,dir16 装载), 免入口 MOV+溢出+重载 (Keil 同形)。 */
            dict_put(ctx->value_to_spill, c251_key(ins->dest), strdup(symexpr));
            isel_note_spill_val(isel, ins->dest);
            break;
        }
        if (reg < 0) { c251_error("c251 isel: 参数 %d 寄存器不足 (M3 栈传参)\n", idx); break; }
        /* 其他参数的 ABI 字节槽（物化目标必须避开，防覆写未消费参数） */
        int avoid[32]; int navoid = 0;
        for (int j = 0; j < isel->param_abi_nbytes; j++) {
            int b = isel->param_abi_bytes[j];
            int mine = (sz <= 1) ? (b == reg) : (b == reg || b == reg + 1);
            if (!mine) avoid[navoid++] = b;
        }
        if (sz <= 1) {
            /* 8 位参数在字节寄存器 → 物化到字槽并扩展 (目标避开其他 ABI 槽):
             * 有符号 char 用 MOVS 符号扩展, 无符号用 MOVZ 零扩展 */
            const char *ext = value_decl_unsigned(ctx, ins->dest) ? "MOVZ" : "MOVS";
            int wr = isel_alloc_wr_avoid(isel, ins->dest, avoid, navoid);
            if (wr >= 0) {
                char wbuf[16]; wr_name(wbuf, sizeof(wbuf), wr);
                isel_emit(isel, ext, wbuf, reg_name(reg));
            } else {
                int tmp = isel_temp_wr_avoid_bytes(isel, -1, -1, avoid, navoid);
                char tbuf[16]; wr_name(tbuf, sizeof(tbuf), tmp);
                isel_emit(isel, ext, tbuf, reg_name(reg));
                char *sp = alloc_spill_w(isel, ins->dest);
                isel_emit(isel, "MOV", sp, tbuf);
            }
        } else if (sz >= 4) {
            /* u32 参数已在 DRreg (高字 WRreg, 低字 WR(reg+2)):
             * 槽空闲 → 直接绑定 (零 MOV); 否则两字写 dest 槽 */
            char *key = c251_key(ins->dest);
            {
                Pinned *pn = isel->pinned_wr ? (Pinned*)dict_get(isel->pinned_wr, key) : NULL;
                if (pn && pn->is32) {
                    int kdp = isel_alloc_dr(isel, ins->dest);
                    if (kdp >= 0) {
                        if (reg != kdp) {
                            char dk[16], sr[16];
                            snprintf(dk, sizeof(dk), "DR%d", kdp);
                            snprintf(sr, sizeof(sr), "DR%d", reg);
                            isel_emit(isel, "MOV", dk, sr);
                        }
                        free(key);
                        break;
                    }
                }
            }
            int *exist = (int*)dict_get(ctx->value_to_reg, key);
            /* 有 helper/用户调用的函数: 长活 32 位参数从 ABI 寄存器 (DR0/DR4, helper
             * 会破坏) 搬到 DR12/DR8 (helper 不碰) → 调用点免 PUSH/POP 与结果暂存
             * (Keil 同形: MOV DR28,DR4 / MOV DR24,DR0) */
            if (!exist && isel->param_home_ok
                && !c251_value_has_byte_use(ctx, ins->dest)) {
                int want = -1;
                /* 优先 DR24/DR28: 既不在临时池也不被 32 位 helper (DR16/DR20) 破坏 */
                static const int homes[4] = { 24, 28, 8, 12 };
                for (int hi = 0; hi < 4 && want < 0; hi++) {
                    int k = homes[hi];
                    if (k == 8 && !(isel->dr_alloc_n > 1 && isel->dr_alloc_order[1] == 8)
                        && !(isel->dr_alloc_n > 0 && isel->dr_alloc_order[0] == 8)) continue;
                    if (isel->reg_val[k/2] >= 0 || isel->reg_val[(k+2)/2] >= 0) continue;
                    if (dr_pair_has_pinned(isel, k)) continue;
                    want = k;
                }
                if (want >= 0 && want != reg) {
                    char dk[16], sr[16];
                    snprintf(dk, sizeof(dk), "DR%d", want);
                    snprintf(sr, sizeof(sr), "DR%d", reg);
                    isel_emit(isel, "MOV", dk, sr);
                    int *slot = malloc(sizeof(int)); *slot = want;
                    dict_put(ctx->value_to_reg, key, slot);   /* key 归字典所有 */
                    isel->reg_val[want/2] = ins->dest;
                    isel->reg_val[(want+2)/2] = ins->dest;
                    break;
                }
            }
            if (!exist && isel->reg_val[reg/2] < 0 && isel->reg_val[(reg+2)/2] < 0) {
                int *slot = malloc(sizeof(int)); *slot = reg;
                dict_put(ctx->value_to_reg, key, slot);
                isel->reg_val[reg/2] = ins->dest;
                isel->reg_val[(reg+2)/2] = ins->dest;
            } else {
                free(key);
                char *sp = alloc_spill_w(isel, ins->dest);
                char slo[80]; snprintf(slo, sizeof(slo), "(%s + 2)", sp);
                char whi[16], wlo[16];
                wr_name(whi, sizeof(whi), reg);
                wr_name(wlo, sizeof(wlo), reg + 2);
                isel_emit(isel, "MOV", sp, whi);
                isel_emit(isel, "MOV", slo, wlo);
            }
        } else {
            /* u16 参数已在 WRreg：pinned 目标直接进固定 WR（避免入口落槽+循环重复 load） */
            {
                char *pk = c251_key(ins->dest);
                Pinned *pn = isel->pinned_wr ? (Pinned*)dict_get(isel->pinned_wr, pk) : NULL;
                if (pn && !pn->is32) {
                    int w = pn->wr;
                    bool conf = false;
                    for (int j = 0; j < navoid; j++)
                        if (w == avoid[j] || w + 1 == avoid[j]) { conf = true; break; }
                    if (!conf) {
                        int wr = isel_alloc_wr(isel, ins->dest);
                        if (wr == w) {
                            if (w != reg) {
                                char wbuf[16], rbuf[16];
                                wr_name(wbuf, sizeof(wbuf), w);
                                wr_name(rbuf, sizeof(rbuf), reg);
                                isel_emit(isel, "MOV", wbuf, rbuf);
                            }
                            free(pk);
                            break;
                        }
                    }
                }
                free(pk);
            }
            /* u16 参数已在 WRreg：优先直接绑定 ABI 槽为值寄存器（零 MOV，天然不冲突）；
             * 槽被占用则物化到避开其他 ABI 槽的寄存器 */
            char *key = c251_key(ins->dest);
            int *exist = (int*)dict_get(ctx->value_to_reg, key);
            if (!exist && isel->reg_val[reg/2] < 0) {
                int *slot = malloc(sizeof(int)); *slot = reg;
                dict_put(ctx->value_to_reg, key, slot);
                isel->reg_val[reg/2] = ins->dest;
            } else {
                free(key);
                int wr = isel_alloc_wr_avoid(isel, ins->dest, avoid, navoid);
                if (wr >= 0) {
                    char wbuf[16]; wr_name(wbuf, sizeof(wbuf), wr);
                    char rbuf[16]; wr_name(rbuf, sizeof(rbuf), reg);
                    isel_emit(isel, "MOV", wbuf, rbuf);
                } else {
                    int tmp = isel_temp_wr_avoid_bytes(isel, -1, -1, avoid, navoid);
                    char tbuf[16]; wr_name(tbuf, sizeof(tbuf), tmp);
                    if (tmp != reg) {
                        char rbuf[16]; wr_name(rbuf, sizeof(rbuf), reg);
                        isel_emit(isel, "MOV", tbuf, rbuf);
                    }
                    char *sp = alloc_spill_w(isel, ins->dest);
                    isel_emit(isel, "MOV", sp, tbuf);
                }
            }
        }
        break;
    }
    case IROP_ADD:
    case IROP_SUB:
    case IROP_MUL: {
        const char *opm = (ins->op == IROP_ADD) ? "ADD" : (ins->op == IROP_SUB) ? "SUB" : "MUL";
        ValueName s1 = src1_of(ins), s2 = src2_of(ins);
        bool il = has_imm_label(ins);
        bool is32 = ins->type && ins->type->size >= 4;
        if (is32) {
            /* 32 位: DRk 路径 */
            if (ins->op == IROP_MUL) { emit_mul32(isel, ins, s1, s2); break; }
            emit_dr_binop(isel, opm, ins, s1, s2);
            break;
        }
        /* u8 值 + 常量 ±1 且结果仅存 1 字节: 8 位 INC/DEC Rm (免 MOVZ/复制) */
        if (ins->op != IROP_MUL && ins->type && ins->type->size <= 1
            && s1 > 0 && u8_addsub_held8_ok(isel, ins)) {
            int64_t cv = 0; bool have = false;
            if (s2 >= 0 && isel_ssa_const_value(isel, s2, &cv)) have = true;
            if (!have && has_imm_label(ins)) { cv = ins->imm.ival; have = true; }
            int r = isel_value_reg(ctx, s1);
            if (have && (cv == 1 || cv == -1) && r >= 0
                && !is_global_live(isel->global_live, s1)
                && !value_still_used(isel, s1, isel->block_instr_pos + 1)) {
                bool dec = (ins->op == IROP_ADD) ? (cv == -1) : (cv == 1);
                char rb[8]; snprintf(rb, sizeof(rb), "R%d", r + 1);
                isel_emit(isel, dec ? "DEC" : "INC", rb, "#1");
                isel->reg_val[r / 2] = ins->dest;
                int *slot = malloc(sizeof(int)); *slot = r;
                dict_put(ctx->value_to_reg, c251_key(ins->dest), slot);
                break;
            }
        }
        int wr = -1;
        if (ins->op == IROP_MUL) {
            /* MUL WRj 会写 partner (j^2): 禁止就地复用 partner 被 pinned 活值占用的
             * 源寄存器 (否则为保 pinned 值每轮 spill/reload), 改选 partner 空闲的 WR。
             * 另: C251 硬件把 32 位积的【低字】放到 DR 对的奇字 (WR2/WR6/WR10/WR14),
             * 偶字拿高字 → MUL 结果拥有者优先分配奇字。 */
            isel->want_odd_word = 1;
            int r1 = isel_value_reg(ctx, s1);
            bool partner_pinned = false;
            if (r1 >= 0) {
                ValueName prv = isel->reg_val[(r1 ^ 2) / 2];
                if (prv >= 0 && value_is_pinned(isel, prv)) partner_pinned = true;
            }
            if (!partner_pinned) wr = isel_alloc_wr_inplace(isel, ins->dest, s1);
        } else {
            wr = isel_alloc_wr_inplace(isel, ins->dest, s1);
        }
        if (wr < 0) {
            if (ins->op == IROP_MUL) isel->partner_free = 1;
            wr = isel_alloc_wr(isel, ins->dest);
            isel->partner_free = 0;
        }
        isel->want_odd_word = 0;
        if (wr >= 0) {
            char wbuf[16]; wr_name(wbuf, sizeof(wbuf), wr);
            if (ins->op == IROP_MUL) spill_partner_before_mul(isel, wr, s1, s2);
            load_value_to_wr(isel, s1, wr);
            emit_binop_src2(isel, opm, ins->op, wbuf, wr, s1, s2, il, ins->imm.ival);
            /* 偶字目标 : 低字落在 partner → 搬回目标 (仅奇数槽均被占时) */
            if (ins->op == IROP_MUL && (wr & 2) == 0) {
                char pbuf[16]; wr_name(pbuf, sizeof(pbuf), wr ^ 2);
                isel_emit(isel, "MOV", wbuf, pbuf);
            }
        } else {
            /* dest 溢出：计算到临时 → 存槽。
             * 临时寄存器必须避开两个源操作数所在寄存器: 借用的 PUSH/POP 只在
             * 本指令结束后恢复, 若借到 s2 的寄存器, load_value_to_wr(s1) 会
             * 先覆盖 s2 的值 → MUL wr,wr 读到自己 (55_register_pressure 根因)。 */
            if (ins->op == IROP_MUL) { isel->partner_free = 1; isel->want_odd_word = 1; }
            int tmp = isel_temp_wr(isel, isel_value_reg(ctx, s1), isel_value_reg(ctx, s2));
            isel->partner_free = 0;
            isel->want_odd_word = 0;
            char tbuf[16]; wr_name(tbuf, sizeof(tbuf), tmp);
            if (ins->op == IROP_MUL) spill_partner_before_mul(isel, tmp, s1, s2);
            load_value_to_wr(isel, s1, tmp);
            emit_binop_src2(isel, opm, ins->op, tbuf, tmp, s1, s2, il, ins->imm.ival);
            char *sp = alloc_spill_w(isel, ins->dest);
            if (ins->op == IROP_MUL && (tmp & 2) == 0) {
                char pbuf[16]; wr_name(pbuf, sizeof(pbuf), tmp ^ 2);
                isel_emit(isel, "MOV", sp, pbuf);
            } else {
                isel_emit(isel, "MOV", sp, tbuf);
            }
        }
        break;
    }
    case IROP_AND:
    case IROP_OR:
    case IROP_XOR: {
        /* ANL/ORL/XRL WRj,WRk 或 #imm16 (5D/4D/6D 与 5E/4E/6E 形态)
         * 复用 ADD 模式：dest 物化 s1 + emit_binop_src2（寄存器/常量/槽/imm-label）
         * 32 位: DRk,DRk 形态 */
        const char *opm = (ins->op == IROP_AND) ? "ANL" : (ins->op == IROP_OR) ? "ORL" : "XRL";
        ValueName s1 = src1_of(ins), s2 = src2_of(ins);
        bool il = has_imm_label(ins);
        if (ins->type && ins->type->size >= 4) {
            emit_dr_binop(isel, opm, ins, s1, s2);
            break;
        }
        int wr = isel_alloc_wr_inplace(isel, ins->dest, s1);
        if (wr < 0) wr = isel_alloc_wr(isel, ins->dest);
        if (wr >= 0) {
            char wbuf[16]; wr_name(wbuf, sizeof(wbuf), wr);
            load_value_to_wr(isel, s1, wr);
            emit_binop_src2(isel, opm, ins->op, wbuf, wr, s1, s2, il, ins->imm.ival);
        } else {
            /* 临时寄存器避开两个源操作数寄存器 (借用 PUSH/POP 在本指令末尾才恢复) */
            int tmp = isel_temp_wr(isel, isel_value_reg(ctx, s1), isel_value_reg(ctx, s2));
            char tbuf[16]; wr_name(tbuf, sizeof(tbuf), tmp);
            load_value_to_wr(isel, s1, tmp);
            emit_binop_src2(isel, opm, ins->op, tbuf, tmp, s1, s2, il, ins->imm.ival);
            char *sp = alloc_spill_w(isel, ins->dest);
            isel_emit(isel, "MOV", sp, tbuf);
        }
        break;
    }
    case IROP_NOT: {
        /* ~x: XRL WRj,#FFFF（16 位取反；低 8 位结果对 8 位值同样正确）
         * 32 位: XRL 两字 #FFFF */
        ValueName s1 = src1_of(ins);
        if (ins->type && ins->type->size >= 4) {
            emit_not32(isel, ins, s1);
            break;
        }
        int wr = isel_alloc_wr(isel, ins->dest);
        if (wr >= 0) {
            char wbuf[16]; wr_name(wbuf, sizeof(wbuf), wr);
            load_value_to_wr(isel, s1, wr);
            isel_emit(isel, "XRL", wbuf, "#FFFF");
        } else {
            int tmp = isel_temp_wr(isel, -1, -1);
            char tbuf[16]; wr_name(tbuf, sizeof(tbuf), tmp);
            load_value_to_wr(isel, s1, tmp);
            isel_emit(isel, "XRL", tbuf, "#FFFF");
            char *sp = alloc_spill_w(isel, ins->dest);
            isel_emit(isel, "MOV", sp, tbuf);
        }
        break;
    }
    case IROP_NEG: {
        /* -x: XRL WRj,#FFFF + INC WRj（补码；251 无 NEG 指令）
         * 32 位: XRL 两字 #FFFF + INC DRk */
        ValueName s1 = src1_of(ins);
        if (ins->type && ins->type->size >= 4) {
            emit_neg32(isel, ins, s1);
            break;
        }
        int wr = isel_alloc_wr(isel, ins->dest);
        if (wr >= 0) {
            char wbuf[16]; wr_name(wbuf, sizeof(wbuf), wr);
            load_value_to_wr(isel, s1, wr);
            isel_emit(isel, "XRL", wbuf, "#FFFF");
            isel_emit(isel, "INC", wbuf, NULL);
        } else {
            int tmp = isel_temp_wr(isel, -1, -1);
            char tbuf[16]; wr_name(tbuf, sizeof(tbuf), tmp);
            load_value_to_wr(isel, s1, tmp);
            isel_emit(isel, "XRL", tbuf, "#FFFF");
            isel_emit(isel, "INC", tbuf, NULL);
            char *sp = alloc_spill_w(isel, ins->dest);
            isel_emit(isel, "MOV", sp, tbuf);
        }
        break;
    }
    case IROP_LNOT: {
        /* !x: x==0 → 1, 否则 0。CMP x,#0; 物化 (32 位: ORL DR,DR 置 Z) */
        ValueName s1 = src1_of(ins);
        bool is32 = value_is_32(ctx, s1);
        if (!is32 && ins->dest > 0
            && !is_global_live(isel->global_live, ins->dest)
            && count_block_uses_from(isel, isel->block_instr_pos + 1, ins->dest) == 1) {
            Instr *nxt = next_non_nop(isel, isel->block_instr_pos);
            if (nxt && nxt->op == IROP_BR && instr_uses_value(nxt, ins->dest)) {
                int r = isel_value_reg(ctx, s1);
                if (r < 0) r = isel_temp_wr(isel, -1, -1);
                if (r >= 0 && load_value_to_wr(isel, s1, r) == 0) {
                    if (u8_load_held8(isel, s1, NULL)) {
                        /* 仅低字节有效 (MOVZ 已省): 字节 ORL 置 Z 判断 ==0 */
                        char rl[8]; snprintf(rl, sizeof(rl), "R%d", r + 1);
                        isel_emit(isel, "ORL", rl, rl);
                    } else {
                        char wb[16]; wr_name(wb, sizeof(wb), r);
                        isel_emit(isel, "CMP", wb, "#0");   /* Z=1 即 !x 为真 */
                    }
                    isel->br_hint_cond = ins->dest;
                    snprintf(isel->br_hint_jump, sizeof(isel->br_hint_jump), "JE");
                    isel->br_hint_ne_skip = -1;
                    break;
                }
            }
        }
        int wr = isel_alloc_wr(isel, ins->dest);
        char *l1 = isel_new_label(isel, "?L");
        if (is32) {
            int kt = isel_temp_dr(isel, -1);
            if (kt < 0) kt = isel_alloc_dr(isel, -1);
            if (kt >= 0) {
                load_value_to_dr(isel, s1, kt);
                /* Z = (x == 0): ORL 高字,低字 (16 位 4D, Keil 同款; 不用未验证的 ORL DRk,DRk) */
                char wh[16], wl[16];
                wr_name(wh, sizeof(wh), kt);
                wr_name(wl, sizeof(wl), kt + 2);
                isel_emit(isel, "ORL", wh, wl);
                isel_emit(isel, "MOV", "WR0", "#0");
                isel_emit(isel, "JNE", l1, NULL);
                isel_emit(isel, "MOV", "WR0", "#1");
                /* 结果 0/1 在 WR0 → dest */
                if (wr >= 0) {
                    char wbuf[16]; wr_name(wbuf, sizeof(wbuf), wr);
                    isel_emit(isel, "MOV", wbuf, "WR0");
                } else {
                    char *sp = alloc_spill_w(isel, ins->dest);
                    isel_emit(isel, "MOV", sp, "WR0");
                }
            } else {
                isel_emit(isel, "MOV", "WR0", "#0");
                if (wr >= 0) { char wbuf[16]; wr_name(wbuf, sizeof(wbuf), wr); isel_emit(isel, "MOV", wbuf, "WR0"); }
                else { char *sp = alloc_spill_w(isel, ins->dest); isel_emit(isel, "MOV", sp, "WR0"); }
            }
            isel_emit_label(isel, l1);
            free(l1);
            break;
        }
        /* 仅低字节有效的 8 位源 (u8 LOAD 省了 MOVZ/MOVS): 必须字节级测试,
         * 否则高字节残留会污染 16 位 CMP/ORL 的 Z (85_interrupt_using) */
        bool byte_only = u8_load_held8(isel, s1, NULL);
        int src_r = byte_only ? isel_value_reg(ctx, s1) : -1;
        if (wr >= 0) {
            char wbuf[16]; wr_name(wbuf, sizeof(wbuf), wr);
            if (src_r >= 0) {
                char rl[8]; snprintf(rl, sizeof(rl), "R%d", src_r + 1);
                isel_emit(isel, "ORL", rl, rl);
            } else {
                load_value_to_wr(isel, s1, wr);
                isel_emit(isel, "CMP", wbuf, "#0");
            }
            isel_emit(isel, "MOV", wbuf, "#0");   /* MOV 不破坏标志 */
            isel_emit(isel, "JNE", l1, NULL);
            isel_emit(isel, "MOV", wbuf, "#1");
        } else {
            int tmp = isel_temp_wr(isel, -1, -1);
            char tbuf[16]; wr_name(tbuf, sizeof(tbuf), tmp);
            if (src_r >= 0) {
                char rl[8]; snprintf(rl, sizeof(rl), "R%d", src_r + 1);
                isel_emit(isel, "ORL", rl, rl);
            } else {
                load_value_to_wr(isel, s1, tmp);
                isel_emit(isel, "CMP", tbuf, "#0");
            }
            isel_emit(isel, "MOV", tbuf, "#0");
            isel_emit(isel, "JNE", l1, NULL);
            isel_emit(isel, "MOV", tbuf, "#1");
            char *sp = alloc_spill_w(isel, ins->dest);
            isel_emit(isel, "MOV", sp, tbuf);
        }
        isel_emit_label(isel, l1);
        free(l1);
        break;
    }
    case IROP_SHL:
    case IROP_SHR: {
        /* 移位：251 SLL/SRL/SRA 为移位 1 位指令（regop2_shift, 第二字段忽略）。
         * M2：常量移位量展开 N 次；有符号右移用 SRA；变量移位量 M2.5。
         * 32 位: SLL/SRL/SRA DRk 展开。 */
        ValueName s1 = src1_of(ins), s2 = src2_of(ins);
        long long amt = 0; bool have_amt = false;
        if (has_imm_label(ins)) { amt = ins->imm.ival; have_amt = true; }
        else if (s2 >= 0) {
            char *k = c251_key(s2);
            int64_t *cv = (int64_t*)dict_get(ctx->value_to_const, k);
            free(k);
            if (cv) { amt = *cv; have_amt = true; }
        }
        bool is_shr = ins->op == IROP_SHR;
        bool is_signed_shr = is_shr && !value_is_unsigned(isel, s1);
        bool is32 = value_is_32(ctx, s1);
        if (is32) {
            /* 32 位移位: 目标 DR (源死时可就地复用) */
            int k = isel_alloc_dr_inplace(isel, ins->dest, s1);
            if (k < 0) k = isel_alloc_dr(isel, ins->dest);
            int kt = -1;
            if (getenv("C251_DBG_LOAD32")) fprintf(stderr, "[load32] k=%d\n", k);
            if (k < 0) { kt = isel_temp_dr(isel, -1); k = kt; }
            if (k < 0) {
                c251_error("c251 isel: DR 耗尽 (32 位移位)");
                char *sp = alloc_spill_w(isel, ins->dest);
                zero32_spill(isel, sp);
                break;
            }
            load_value_to_dr(isel, s1, k);
            char dk[16]; snprintf(dk, sizeof(dk), "DR%d", k);
            char zlo[16], zhi[16], rlow[16];
            wr_name(zlo, sizeof(zlo), k + 2);
            wr_name(zhi, sizeof(zhi), k);
            /* 低字 WR(k+2) = R(k+2)(高字节):R(k+3); 低字 bit15 = R(k+2).7 */
            snprintf(rlow, sizeof(rlow), "R%d", k + 2);
            if (!have_amt) {
                /* 变量移位量 (Keil 写法): A = 计数低字节; JZ skip; loop { 移位1位; DEC A; JNE } */
                int avw[2] = { k, k + 2 };
                int wcnt = isel_temp_wr_avoid_list(isel, avw, 2);
                load_value_to_wr(isel, s2, wcnt);
                char rcnt[8]; snprintf(rcnt, sizeof(rcnt), "R%d", wcnt + 1);
                char *l_loop = isel_new_label(isel, "?VL");
                char *l_skip = isel_new_label(isel, "?VL");
                char *l_bit  = isel_new_label(isel, "?VL");
                isel_emit(isel, "MOV", "A", rcnt);
                /* MOV A,Rn 不置 N/Z 标志 (251): 先 ORL A,#0 让 JZ 判断 A==0 */
                isel_emit(isel, "ORL", "A", "#0");
                isel_emit(isel, "JZ", l_skip, NULL);
                isel_emit_label(isel, l_loop);
                if (!is_shr) {
                    isel_emit(isel, "ADD", dk, dk);
                } else {
                    isel_emit(isel, "SRL", zlo, NULL);
                    isel_emit(isel, is_signed_shr ? "SRA" : "SRL", zhi, NULL);
                    isel_emit(isel, "JNC", l_bit, NULL);
                    isel_emit(isel, "ORL", rlow, "#0x80");
                    isel_emit_label(isel, l_bit);
                }
                isel_emit(isel, "DEC", "A", NULL);
                isel_emit(isel, "JNE", l_loop, NULL);
                isel_emit_label(isel, l_skip);
                free(l_loop); free(l_skip); free(l_bit);
            } else {
                long long n = amt & 0xFFFF;
                /* Keil C251 golden 验证的 32 位移位写法 (不用 SLL/SRL/SRA DRk — Keil 自身不发射):
                 *   左移 1 位: ADD DRk,DRk (2F)
                 *   右移 1 位: SRL WRlo; SRL/SRA WRhi; JNC L; ORL R(k+2),#80H; L: */
                if (n >= 32) {
                    if (is_signed_shr) {
                        n = 31;   /* 算术右移 >=31 已饱和 (0 或全 1) */
                    } else {
                        isel_emit(isel, "MOV", zlo, "#0");
                        isel_emit(isel, "MOV", zhi, "#0");
                        n = 0;
                    }
                }
                /* 移位量较大时改用计数循环 (Keil 同形): 右移每展开 1 位要 4 条
                 * (~9B), 循环固定 ~16B; 左移每展开 1 位 2B, 循环 ~9B。
                 * A (=R11) 作计数器: DR8 (WR8:WR10) 含 A → 该对不可用循环。 */
                bool loop_ok = (k != 8);
                bool use_loop = loop_ok && (is_shr ? (n >= 2) : (n >= 5));
                if (n > 0) {
                    if (use_loop) {
                        char im[8]; snprintf(im, sizeof(im), "#%d", (int)n);
                        char *l_loop = isel_new_label(isel, "?SL");
                        char *l_bit = isel_new_label(isel, "?SL");
                        isel_emit(isel, "MOV", "A", im);
                        isel_emit_label(isel, l_loop);
                        if (!is_shr) {
                            isel_emit(isel, "ADD", dk, dk);
                        } else {
                            const char *hop = is_signed_shr ? "SRA" : "SRL";
                            isel_emit(isel, "SRL", zlo, NULL);
                            isel_emit(isel, hop, zhi, NULL);
                            isel_emit(isel, "JNC", l_bit, NULL);
                            isel_emit(isel, "ORL", rlow, "#0x80");
                            isel_emit_label(isel, l_bit);
                        }
                        isel_emit(isel, "DEC", "A", NULL);
                        isel_emit(isel, "JNE", l_loop, NULL);
                        free(l_loop); free(l_bit);
                    } else if (!is_shr) {
                        for (long long bi = 0; bi < n; bi++)
                            isel_emit(isel, "ADD", dk, dk);
                    } else {
                        const char *hop = is_signed_shr ? "SRA" : "SRL";
                        for (long long bi = 0; bi < n; bi++) {
                            char *l_skip = isel_new_label(isel, "?S");
                            isel_emit(isel, "SRL", zlo, NULL);
                            isel_emit(isel, hop, zhi, NULL);
                            isel_emit(isel, "JNC", l_skip, NULL);
                            isel_emit(isel, "ORL", rlow, "#0x80");
                            isel_emit_label(isel, l_skip);
                            free(l_skip);
                        }
                    }
                }
            }
            if (kt >= 0) {
                char *sp = alloc_spill_w(isel, ins->dest);
                spill_store32(isel, ins->dest, sp);
            }
            break;
        }
        int wr = isel_alloc_wr_inplace(isel, ins->dest, s1);
        if (wr < 0) wr = isel_alloc_wr(isel, ins->dest);
        int w = wr >= 0 ? wr : isel_temp_wr(isel, -1, -1);
        char wbuf[16]; wr_name(wbuf, sizeof(wbuf), w);
        load_value_to_wr(isel, s1, w);
        if (!have_amt) {
            /* 变量移位量: A = 计数低字节; loop { SLL/SRL/SRA WRw; DEC A; JNE } (Keil 写法) */
            int avw[1] = { w };
            int wcnt = isel_temp_wr_avoid_list(isel, avw, 1);
            if (s2 >= 0) load_value_to_wr(isel, s2, wcnt);
            else isel_emit(isel, "MOV", wbuf, "#0");
            char rcnt[8]; snprintf(rcnt, sizeof(rcnt), "R%d", wcnt + 1);
            char *l_loop = isel_new_label(isel, "?VL");
            char *l_skip = isel_new_label(isel, "?VL");
            isel_emit(isel, "MOV", "A", rcnt);
            isel_emit(isel, "ORL", "A", "#0");   /* 置 Z (MOV A,Rn 不改标志) */
            isel_emit(isel, "JZ", l_skip, NULL);
            isel_emit_label(isel, l_loop);
            isel_emit(isel, is_shr ? (is_signed_shr ? "SRA" : "SRL") : "SLL", wbuf, NULL);
            isel_emit(isel, "DEC", "A", NULL);
            isel_emit(isel, "JNE", l_loop, NULL);
            isel_emit_label(isel, l_skip);
            free(l_loop); free(l_skip);
        } else {
            long long n = amt & 0xFFFF;
            if (n == 0) {
                /* 移位量 0：无操作（值已在 dest） */
            } else if (is_signed_shr && n >= 15) {
                /* SRA 饱和：16 位值算术右移 ≥15 次后符号扩展稳定 */
                for (int i = 0; i < 15; i++) isel_emit(isel, "SRA", wbuf, NULL);
            } else if (n >= 16) {
                /* 16 位逻辑左移/右移 ≥16 位 → 0 */
                isel_emit(isel, "MOV", wbuf, "#0");
            } else {
                const char *opm = is_shr ? (is_signed_shr ? "SRA" : "SRL") : "SLL";
                for (long long i = 0; i < n; i++) isel_emit(isel, opm, wbuf, NULL);
            }
        }
        if (wr < 0) {
            char *sp = alloc_spill_w(isel, ins->dest);
            isel_emit(isel, "MOV", sp, wbuf);
        }
        break;
    }
    case IROP_DIV:
    case IROP_MOD: {
        /* 16 位：硬件 DIV WRj,WRk (8D)——商→目标 WRj, 余数→DR 对另一侧。
         * 无符号：直接 DIV。有符号（C99 截断向零）：符号算法。
         * 32 位：内联移位-减法循环 (emit_divmod32)。 */
        ValueName s1 = src1_of(ins), s2 = src2_of(ins);
        bool want_mod = ins->op == IROP_MOD;
        /* C 常用算术转换：任一操作数无符号即按无符号除法（与同文件比较路径 || 用法一致） */
        bool us = value_is_unsigned(isel, s1) || value_is_unsigned(isel, s2);
        int size = ins->type ? ins->type->size : 2;
        if (size > 2) {
            emit_divmod32(isel, ins, s1, s2, want_mod);
            break;
        }
        if (us) {
            /* 无符号 16 位除/模 2^k 常量 → 移位/按位与 (16 位 SRL / ANL,
             * 省硬件 DIV 与寄存器对齐开销; 模 2^k 只需 ANL 掩码) */
            int64_t pcv2 = 0;
            if (isel_const_of(ctx, ins, s2, &pcv2) && pcv2 >= 1 && pcv2 <= 0x8000
                && (pcv2 & (pcv2 - 1)) == 0) {
                int wr = isel_alloc_wr_inplace(isel, ins->dest, s1);
                if (wr < 0) wr = isel_alloc_wr(isel, ins->dest);
                if (wr >= 0) {
                    char wbuf[16]; wr_name(wbuf, sizeof(wbuf), wr);
                    if (s1 < 0 && has_imm_label(ins)) {
                        char imm[32]; snprintf(imm, sizeof(imm), "#%lld", ins->imm.ival & 0xFFFF);
                        isel_emit(isel, "MOV", wbuf, imm);
                    } else {
                        load_value_to_wr(isel, s1, wr);
                    }
                    if (want_mod) {
                        char imm[32]; snprintf(imm, sizeof(imm), "#%lld", (long long)(pcv2 - 1) & 0xFFFF);
                        isel_emit(isel, "ANL", wbuf, imm);   /* x % 2^k = x & (2^k-1) */
                    } else {
                        int ksh = 0; int64_t tv = pcv2;
                        while (tv > 1) { tv >>= 1; ksh++; }
                        for (int sh = 0; sh < ksh; sh++) isel_emit(isel, "SRL", wbuf, NULL);
                    }
                } else {
                    int t = isel_temp_wr(isel, -1, -1);
                    char tbuf[16]; wr_name(tbuf, sizeof(tbuf), t);
                    if (s1 < 0 && has_imm_label(ins)) {
                        char imm[32]; snprintf(imm, sizeof(imm), "#%lld", ins->imm.ival & 0xFFFF);
                        isel_emit(isel, "MOV", tbuf, imm);
                    } else {
                        load_value_to_wr(isel, s1, t);
                    }
                    if (want_mod) {
                        char imm[32]; snprintf(imm, sizeof(imm), "#%lld", (long long)(pcv2 - 1) & 0xFFFF);
                        isel_emit(isel, "ANL", tbuf, imm);
                    } else {
                        int ksh = 0; int64_t tv = pcv2;
                        while (tv > 1) { tv >>= 1; ksh++; }
                        for (int sh = 0; sh < ksh; sh++) isel_emit(isel, "SRL", tbuf, NULL);
                    }
                    char *sp = alloc_spill_w(isel, ins->dest);
                    isel_emit(isel, "MOV", sp, tbuf);
                }
                break;
            }
            /* 无符号：直接 DIV t1,t2 → 商在奇字 (低字), 余数在偶字 (高字) */
            isel->partner_free = 1;
            isel->want_odd_word = 1;      /* 尽量让商直接落 t1 */
            int t1 = isel_temp_wr(isel, -1, -1);
            isel->want_odd_word = 0;
            int t2 = isel_temp_wr(isel, t1, -1);
            isel->partner_free = 0;
            char b1[16], b2[16]; wr_name(b1, sizeof(b1), t1); wr_name(b2, sizeof(b2), t2);
            load_value_to_wr(isel, s1, t1);
            if (has_imm_label(ins)) {
                char imm[32]; snprintf(imm, sizeof(imm), "#%lld", ins->imm.ival & 0xFFFF);
                isel_emit(isel, "MOV", b2, imm);
            } else {
                load_value_to_wr(isel, s2, t2);
            }
            /* DIV 余数写 partner(t1) — 活值先溢出 (0041-queen 同类) */
            spill_partner_if_live(isel, t1);
            isel_emit(isel, "DIV", b1, b2);
            /* C251 硬件: DR 对奇字 = 商, 偶字 = 余数。t1 为偶字时商落在 partner。 */
            int qr = (t1 & 2) ? t1 : (t1 ^ 2);   /* 商所在 WR */
            int pr = qr ^ 2;                     /* 余数所在 WR */
            char qbuf[16]; wr_name(qbuf, sizeof(qbuf), qr);
            char pbuf[16]; wr_name(pbuf, sizeof(pbuf), pr);
            int dw = isel_alloc_wr(isel, ins->dest);
            if (want_mod) {
                if (dw >= 0 && dw != pr) { char db[16]; wr_name(db, sizeof(db), dw); isel_emit(isel, "MOV", db, pbuf); }
                else if (dw < 0) { char *sp = alloc_spill_w(isel, ins->dest); isel_emit(isel, "MOV", sp, pbuf); }
                /* dw == pr：余数已在 dest */
            } else {
                if (dw >= 0 && dw != qr) { char db[16]; wr_name(db, sizeof(db), dw); isel_emit(isel, "MOV", db, qbuf); }
                else if (dw < 0) { char *sp = alloc_spill_w(isel, ins->dest); isel_emit(isel, "MOV", sp, qbuf); }
                /* dw == qr：商已在 dest */
            }
        } else {
            /* 有符号 16 位除 2^k 常量: 截断向零 = x>=0 ? x>>k : (x+(2^k-1))>>k
             * (SRA 算术右移), 避免调用 ?C?SIDIV16 及栈保存/helper 开销 */
            int64_t pcv = 0;
            if (!want_mod && isel_const_of(ctx, ins, s2, &pcv)
                && pcv >= 2 && pcv <= 0x4000 && (pcv & (pcv - 1)) == 0) {
                int kshift = 0;
                int64_t tmpv = pcv;
                while (tmpv > 1) { tmpv >>= 1; kshift++; }
                int64_t maskv = pcv - 1;
                int wr = isel_alloc_wr_inplace(isel, ins->dest, s1);
                if (wr < 0) wr = isel_alloc_wr(isel, ins->dest);
                if (wr >= 0) {
                    char wbuf[16]; wr_name(wbuf, sizeof(wbuf), wr);
                    if (s1 < 0 && has_imm_label(ins)) {
                        char imm[32]; snprintf(imm, sizeof(imm), "#%lld", ins->imm.ival & 0xFFFF);
                        isel_emit(isel, "MOV", wbuf, imm);
                    } else {
                        load_value_to_wr(isel, s1, wr);
                    }
                    char *lbl = isel_new_label(isel, "?D");
                    isel_emit(isel, "CMP", wbuf, "#0");
                    isel_emit(isel, "JSGE", lbl, NULL);
                    char imm2[32]; snprintf(imm2, sizeof(imm2), "#%lld", (long long)maskv);
                    isel_emit(isel, "ADD", wbuf, imm2);
                    isel_emit_label(isel, lbl);
                    free(lbl);
                    for (int sh = 0; sh < kshift; sh++) isel_emit(isel, "SRA", wbuf, NULL);
                } else {
                    int t = isel_temp_wr(isel, -1, -1);
                    char tbuf[16]; wr_name(tbuf, sizeof(tbuf), t);
                    if (s1 < 0 && has_imm_label(ins)) {
                        char imm[32]; snprintf(imm, sizeof(imm), "#%lld", ins->imm.ival & 0xFFFF);
                        isel_emit(isel, "MOV", tbuf, imm);
                    } else {
                        load_value_to_wr(isel, s1, t);
                    }
                    char *lbl = isel_new_label(isel, "?D");
                    isel_emit(isel, "CMP", tbuf, "#0");
                    isel_emit(isel, "JSGE", lbl, NULL);
                    char imm2[32]; snprintf(imm2, sizeof(imm2), "#%lld", (long long)maskv);
                    isel_emit(isel, "ADD", tbuf, imm2);
                    isel_emit_label(isel, lbl);
                    free(lbl);
                    for (int sh = 0; sh < kshift; sh++) isel_emit(isel, "SRA", tbuf, NULL);
                    char *sp = alloc_spill_w(isel, ins->dest);
                    isel_emit(isel, "MOV", sp, tbuf);
                }
                break;
            }
            /* 有符号 16 位除/模 → ?C?SIDIV16 (WR6=num, WR4=den → WR6=商, WR4=余数) */
            ctx->need_sdiv16 = 1;
            int r1 = isel_value_reg(ctx, s1);
            int r2 = isel_value_reg(ctx, s2);
            if (r1 == 4 && r2 == 6) {
                if (!value_is_pinned(isel, s1)) force_spill_wr(isel, 4);
                if (!value_is_pinned(isel, s2)) force_spill_wr(isel, 6);
                r1 = isel_value_reg(ctx, s1);
                r2 = isel_value_reg(ctx, s2);
            }
            bool s1_ready = (r1 == 6 && !value_is_32(ctx, s1));
            bool s2_ready = (r2 == 4 && !value_is_32(ctx, s2));
            /* ?C?SIDIV16 只改 WR4/WR6（以及 A/PSW），不改 WR0/WR2/WR8/WR12/WR14；
             * 精确保存集避免 0042-prime 每轮 PUSH/POP 循环变量。 */
            save_live_regs_stack_mask(isel, (1u << 2) | (1u << 3));
            if (!s1_ready && !s2_ready && r2 == 6) {
                load_value_to_wr(isel, s2, 4);
                s2_ready = true;
            }
            if (!s1_ready) {
                if (s1 < 0 && has_imm_label(ins)) {
                    char imm[32]; snprintf(imm, sizeof(imm), "#%lld", ins->imm.ival & 0xFFFF);
                    isel_emit(isel, "MOV", "WR6", imm);
                } else {
                    load_value_to_wr(isel, s1, 6);
                }
            }
            if (!s2_ready) {
                if (s2 < 0 && has_imm_label(ins)) {
                    char imm[32]; snprintf(imm, sizeof(imm), "#%lld", ins->imm.ival & 0xFFFF);
                    isel_emit(isel, "MOV", "WR4", imm);
                } else {
                    load_value_to_wr(isel, s2, 4);
                }
            }
            isel_emit(isel, "LCALL", "?C?SIDIV16", NULL);
            int reswr = want_mod ? 4 : 6;
            bool cov = (isel->live_save_mask & (1u << (reswr / 2))) != 0;
            char *ret_spill = NULL;
            int ret_direct = -1;
            if (cov && ins->dest > 0) {
                /* 返回寄存器会被 restore POP 覆盖: 先搬到未被 save mask 覆盖的
                 * 空闲/死值 WR, 免 spill 槽往返 (MOV sp,WR + MOV WR,sp 8B → 2B) */
                char *dk0 = c251_key(ins->dest);
                Pinned *dpn0 = isel->pinned_wr ? (Pinned*)dict_get(isel->pinned_wr, dk0) : NULL;
                int *dex0 = (int*)dict_get(ctx->value_to_reg, dk0);
                free(dk0);
                if (!dpn0 && !dex0) {
                    for (int cand = 0; cand <= 14; cand += 2) {
                        if (cand == 10) continue;
                        if (isel->live_save_mask & (1u << (cand / 2))) continue;
                        if (isel->reg_val[cand / 2] >= 0) {
                            ValueName rv = isel->reg_val[cand / 2];
                            if (value_is_pinned(isel, rv) || value_is_32(ctx, rv)) continue;
                            if (value_still_used(isel, rv, isel->block_instr_pos + 1)) continue;
                            char *rk = c251_key(rv);
                            dict_remove(ctx->value_to_reg, rk); free(rk);
                            isel->reg_val[cand / 2] = -1;
                        }
                        char cb[16], sb[16];
                        wr_name(cb, sizeof(cb), cand);
                        wr_name(sb, sizeof(sb), reswr);
                        isel_emit(isel, "MOV", cb, sb);
                        isel->reg_val[cand / 2] = ins->dest;
                        int *slot = malloc(sizeof(int)); *slot = cand;
                        dict_put(ctx->value_to_reg, c251_key(ins->dest), slot);
                        ret_direct = cand;
                        break;
                    }
                }
            }
            if (cov && ret_direct < 0) {
                ret_spill = alloc_spill_w(isel, ins->dest);
                char rb[16]; wr_name(rb, sizeof(rb), reswr);
                isel_emit(isel, "MOV", ret_spill, rb);
            }
            restore_live_regs_stack(isel);
            if (ret_direct >= 0) break;
            char *dk = c251_key(ins->dest);
            Pinned *dpn = isel->pinned_wr ? (Pinned*)dict_get(isel->pinned_wr, dk) : NULL;
            int *dex = (int*)dict_get(ctx->value_to_reg, dk);
            free(dk);
            int occ = isel->reg_val[reswr / 2];
            bool direct_bind = false;
            if (!cov && !dpn && !dex && (occ < 0 || occ == ins->dest)) {
                direct_bind = true;
            } else if (!cov && !dpn && !dex && occ > 0 && occ != ins->dest) {
                if (!value_is_pinned(isel, occ) && !value_is_32(ctx, occ)
                    && !value_still_used(isel, occ, isel->block_instr_pos + 1)) {
                    char *ok = c251_key(occ);
                    dict_remove(ctx->value_to_reg, ok); free(ok);
                    isel->reg_val[reswr / 2] = -1;
                    direct_bind = true;
                }
            }
            if (direct_bind) {
                isel->reg_val[reswr / 2] = ins->dest;
                int *slot = malloc(sizeof(int)); *slot = reswr;
                dict_put(ctx->value_to_reg, c251_key(ins->dest), slot);
            } else {
                int dw = isel_alloc_wr(isel, ins->dest);
                if (dw >= 0) {
                    char db[16], sb[16];
                    wr_name(db, sizeof(db), dw);
                    if (cov) {
                        isel_emit(isel, "MOV", db, ret_spill);
                    } else if (dw != reswr) {
                        wr_name(sb, sizeof(sb), reswr);
                        isel_emit(isel, "MOV", db, sb);
                    }
                } else if (!cov) {
                    int t = isel_temp_wr(isel, -1, -1);
                    char tb[16], sb[16];
                    wr_name(tb, sizeof(tb), t);
                    wr_name(sb, sizeof(sb), reswr);
                    isel_emit(isel, "MOV", tb, sb);
                    char *sp = alloc_spill_w(isel, ins->dest);
                    isel_emit(isel, "MOV", sp, tb);
                }
            }
        }
        break;
    }
    case IROP_EQ: case IROP_NE: case IROP_LT: case IROP_GT: case IROP_LE: case IROP_GE: {
        /* M2 简化：比较结果物化为 0/1 值；BR 紧邻时免物化（try_br_fold） */
        bool us = value_is_unsigned(isel, src1_of(ins)) || value_is_unsigned(isel, src2_of(ins));
        if (!us && ins->op != IROP_EQ && ins->op != IROP_NE) {
            ValueName c1 = src1_of(ins);
            bool msign = true;
            if (c1 >= 0 && u8_load_held8(isel, c1, &msign) && !msign) {
                /* u8 提升为非负 int + 8 位常量: 8 位无符号 CMP 语义等价 */
                int64_t cv = 0; bool have = false;
                ValueName c2 = src2_of(ins);
                if (c2 >= 0 && isel_ssa_const_value(isel, c2, &cv)) have = true;
                if (!have && has_imm_label(ins)) { cv = ins->imm.ival; have = true; }
                if (have && cv >= 0 && cv <= 255) us = true;
            }
        }
        const char *jcc;
        switch (ins->op) {
        case IROP_EQ: jcc = "JNE"; break;               /* 相等→1；不等跳走置 0 */
        case IROP_NE: jcc = "JE";  break;               /* 不等→1；相等跳走置 0 */
        case IROP_LT: jcc = us ? "JNC" : "JSGE"; break;/* 无符号 a<b→cy=1; 有符号 a<b→N≠OV */
        case IROP_GT: jcc = us ? "JLE" : "JSLE"; break;
        case IROP_LE: jcc = us ? "JG"  : "JSG";  break;
        case IROP_GE: jcc = us ? "JC"  : "JSL";  break;
        default: jcc = "JNE"; break;
        }
        /* 本指令是模式 B 中被前一条比较指令消费的 NE？→ 跳过（hint 已记录，
         * br_hint_ne_skip 保留给 BR 匹配用，BR 命中后统一清除） */
        if (ins->op == IROP_NE && isel->br_hint_ne_skip == ins->dest) {
            break;
        }
        if (!try_br_fold(isel, ins, jcc)) {
            emit_compare_result(isel, ins, jcc);
        }
        break;
    }
    case IROP_RET: {
        ValueName v = src1_of(ins);
        /* 返回宽度: u8 → A(R11)；u16 → WR6（Keil C251 实测, golden tmp_func3.src） */
        bool is_u8 = ins->type && ins->type->size <= 1;
        bool ret32 = (ins->type && ins->type->size >= 4) || value_is_32(ctx, v);
        if (ret32) {
            /* 32 位返回值: 设计 ABI — DR4 (高字 WR4, 低字 WR6)。
             * 注意: 与 Keil 的 long 返回约定未做 golden 核对 (u16→WR6 已实测)。 */
            int k = value_dr_base(ctx, v);
            if (k == 4) {
                /* 已在 DR4 */
            } else if (k >= 0) {
                char hi[16], lo[16];
                wr_name(hi, sizeof(hi), k);
                wr_name(lo, sizeof(lo), k + 2);
                isel_emit(isel, "MOV", "WR4", hi);
                isel_emit(isel, "MOV", "WR6", lo);
            } else {
                load_hiword_src(isel, ins, v, 4);
                load_lowword_src(isel, ins, v, 6);
            }
        }
        if (is_u8) {
            if (v >= 0) {
                load_u8_to_r(isel, v, 11);  /* 值低字节 → A */
            } else if (has_imm_label(ins)) {
                char imm[16]; snprintf(imm, sizeof(imm), "#%lld", ins->imm.ival & 0xFF);
                isel_emit(isel, "MOV", "A", imm);
            }
        } else if (!ret32) {
            if (v >= 0) {
                int r = isel_value_reg(ctx, v);
                if (r >= 0) {
                    if (r != 6) { char rbuf[16]; wr_name(rbuf, sizeof(rbuf), r); isel_emit(isel, "MOV", "WR6", rbuf); }
                } else {
                    load_value_to_wr(isel, v, 6);   /* const → MOV WR6,#imm; spill → MOV WR6,__spill_N */
                }
            } else if (has_imm_label(ins)) {
                /* ret const → 常量直接进 WR6 */
                char imm[32]; snprintf(imm, sizeof(imm), "#%lld", ins->imm.ival & 0xFFFF);
                isel_emit(isel, "MOV", "WR6", imm);
            }
        }
        /* 中断函数 → RETI; 普通函数 → RET。ISR 的 epilog POP 由 isel_function
         * 末尾按寄存器使用集合统一插在每个 RETI 之前（此处只发 RETI）。 */
        if (ctx->current_func && ctx->current_func->is_interrupt) {
            isel_emit(isel, "RETI", NULL, NULL);
        } else {
            isel_emit(isel, "RET", NULL, NULL);
        }
        break;
    }
    case IROP_CALL: {
        /* 函数调用（Keil C251 ABI）: labels[0]=函数名, args=实参值, dest=返回值
         * 1) 活值全部溢出（caller-saves 保守版，参数装载会覆盖 ABI 寄存器）
         * 2) 逆序装载实参到 ABI 寄存器（防先装载的实参被后装载覆盖）
         * 3) LCALL
         * 4) 返回值物化 (u8→A, u16→WR6) */
        const char *fname = (ins->labels && list_len(ins->labels) > 0)
            ? (const char*)list_get(ins->labels, 0) : NULL;
        /* 间接调用: call *ptr @<indirect>() → labels 中含 "indirect" */
        int is_indirect = 0;
        if (ins->labels) {
            for (int i = 0; i < (int)list_len(ins->labels); i++) {
                const char *l = (const char*)list_get(ins->labels, i);
                if (l && strcmp(l, "indirect") == 0) { is_indirect = 1; break; }
            }
        }
        if (!fname || is_indirect) {
            /* 间接调用: call *ptr @indirect() → LCALL @WRj (0089-fptr)
             * args[0] = 函数指针, args[1..] = 实参 (与直接调用同 ABI 寄存器约定) */
            ValueName fptr = ins->args && list_len(ins->args) > 0
                ? *(ValueName*)list_get(ins->args, 0) : 0;
            /* 实参计数 = args-1 (扣除指针) */
            int nargs = (ins->args && ins->args->len > 0) ? (int)list_len(ins->args) - 1 : 0;
            int used[16] = { 0 };
            int u8i = 0, u16i = 0, u32i = 0;
            int abi_regs[32], abi_sz[32];
            int nabi = 0, fail = 0;
            for (int i = 0; i < nargs && !fail; i++) {
                ValueName av = *(ValueName*)list_get(ins->args, i + 1);
                int asz = value_size_of(isel, av);
                int reg = c251_abi_param_reg(used, asz, &u8i, &u16i, &u32i);
                if (reg == -2) { c251_error("c251 isel: 间接调用 实参 %d 宽度不支持\n", i); fail = 1; break; }
                if (reg == -3) { c251_error("c251 isel: 间接调用 实参 %d 是第 3+ 个 long (内存参数区需要被调函数名, 不支持)\n", i); fail = 1; break; }
                if (reg < 0) { c251_error("c251 isel: 间接调用 实参 %d 寄存器不足 (M3 栈传参)\n", i); fail = 1; break; }
                abi_regs[nabi] = reg;
                abi_sz[nabi] = asz;
                nabi++;
            }
            /* ② 预转存：源值寄存器命中其他实参的 ABI 目标 → 溢出到独立槽并解除绑定
             *   (防逆序装载互相覆盖; 间接调用实参 args[1..]; u32 占 4 字节) */
            for (int i = 0; i < nargs && !fail; i++) {
                ValueName av = *(ValueName*)list_get(ins->args, i + 1);
                int r = isel_value_reg(ctx, av);
                if (r < 0) continue;                      /* 常量/槽 */
                int asz2 = abi_sz[i];
                int nsrc = (asz2 >= 4) ? 4 : (asz2 <= 1 ? 1 : 2);
                int hit = 0;
                for (int j = 0; j < nargs && !hit; j++) {
                    int asz3 = abi_sz[j];
                    int ntgt = (asz3 >= 4) ? 4 : (asz3 <= 1 ? 1 : 2);
                    for (int b = 0; b < nsrc && !hit; b++)
                        for (int c = 0; c < ntgt; c++)
                            if (r + b == abi_regs[j] + c) { hit = 1; break; }
                }
                if (!hit) continue;                       /* 源不在 ABI 目标集, 直接装载安全 */
                bool src_is_dr = (asz2 >= 4) && c251_is_dr_base(r);
                if (src_is_dr) {
                    char *sp = alloc_spill_w(isel, av);
                    char hi[16], lo[16]; wr_name(hi, sizeof(hi), r); wr_name(lo, sizeof(lo), r + 2);
                    char slo[80]; snprintf(slo, sizeof(slo), "(%s + 2)", sp);
                    isel_emit(isel, "MOV", sp, hi);
                    isel_emit(isel, "MOV", slo, lo);
                    isel->reg_val[r/2] = -1;
                    isel->reg_val[(r+2)/2] = -1;
                } else {
                    char *sp = alloc_spill_w(isel, av);
                    char rbuf[16]; wr_name(rbuf, sizeof(rbuf), r);
                    isel_emit(isel, "MOV", sp, rbuf);
                    isel->reg_val[r/2] = -1;
                }
                char *k = c251_key(av);
                dict_remove(ctx->value_to_reg, k); free(k);
            }
            bool ir_u8 = ins->type && ins->type->size <= 1;
            /* ① 活值压栈 (参数装载会覆盖 ABI 寄存器) */
            save_live_regs_stack(isel);
            /* 实际被 POP 恢复的 WR6 才算覆盖返回结果 (死占用者不误判) */
            bool ir_cov6 = (!ir_u8) && ((isel->live_save_mask & (1u << 3)) != 0);
            /* ② 指针物化到避开所有 ABI 实参字节的 WR (save 后立即装载, 参数装载
             *    不覆盖该 WR → 无需暂存槽往返, 直接 LCALL @WRpwr) */
            int fwr = -1;
            if (fptr > 0 && !fail) {
                int abib[64]; int nab = 0;
                for (int i = 0; i < nabi && nab < 60; i++) {
                    int r = abi_regs[i], asz2 = abi_sz[i];
                    int nb = asz2 >= 4 ? 4 : (asz2 <= 1 ? 1 : 2);
                    for (int bb = 0; bb < nb && nab < 60; bb++) abib[nab++] = r + bb;
                }
                int ex = isel_value_reg(ctx, fptr);
                if (ex >= 0 && !(fptr > 0 && value_is_32(ctx, fptr))
                    && !wr_conflicts_abi(ex, abib, nab)) {
                    /* 指针已在可用寄存器且不与 ABI 实参槽冲突 → 直接 LCALL @WRex */
                    fwr = ex;
                } else {
                    fwr = isel_temp_wr_avoid_bytes(isel, -1, -1, abib, nab);
                    if (load_value_to_wr(isel, fptr, fwr) != 0) {
                        c251_error("c251 isel: 间接调用 指针值无法装载 (v%d)\n", fptr);
                        fwr = -1;
                    }
                }
            }
            /* ③ 逆序装载实参 (防互相覆盖) */
            for (int i = nargs - 1; i >= 0 && !fail; i--) {
                ValueName av = *(ValueName*)list_get(ins->args, i + 1);
                int reg = abi_regs[i], asz = abi_sz[i];
                if (asz <= 1) load_u8_to_r(isel, av, reg);
                else if (asz >= 4) load_value_to_dr(isel, av, reg);
                else          load_value_to_wr(isel, av, reg);
            }
            /* ④ LCALL @WRpwr */
            if (fwr >= 0) {
                char fbuf[16]; wr_name(fbuf, sizeof(fbuf), fwr);
                char ind[32]; snprintf(ind, sizeof(ind), "@%s", fbuf);
                isel_emit(isel, "LCALL", ind, NULL);
            } else {
                c251_error("c251 isel: 间接调用 指针无法物化, 发射 LCALL @WR0 兜底\n");
                isel_emit(isel, "LCALL", "@WR0", NULL);
            }
            /* ⑤ 返回值暂存 (u16 在 WR6; 仅当 restore_live 会 POP WR6 时暂存) */
            char *ret_spill = NULL;
            if (ins->dest > 0 && !ir_u8 && ir_cov6) {
                ret_spill = alloc_spill_w(isel, ins->dest);
                isel_emit(isel, "MOV", ret_spill, "WR6");
            }
            /* ⑥ 恢复活值 */
            restore_live_regs_stack(isel);
            /* ⑦ dest 物化 */
            if (ins->dest > 0) {
                if (!ir_u8 && !ir_cov6 && isel->reg_val[3] >= 0) {
                    ValueName occ = isel->reg_val[3];
                    char *ok = c251_key(occ);
                    dict_remove(ctx->value_to_reg, ok); free(ok);
                    isel->reg_val[3] = -1;
                }
                char *dkw = c251_key(ins->dest);
                Pinned *dpnw = isel->pinned_wr ? (Pinned*)dict_get(isel->pinned_wr, dkw) : NULL;
                int *dexw = (int*)dict_get(ctx->value_to_reg, dkw);
                free(dkw);
                if (!ir_u8 && !ir_cov6 && !dpnw && !dexw && isel->reg_val[3] < 0) {
                    isel->reg_val[3] = ins->dest;
                    int *slot = malloc(sizeof(int)); *slot = 6;
                    dict_put(ctx->value_to_reg, c251_key(ins->dest), slot);
                    break;
                }
                int dw = isel_alloc_wr(isel, ins->dest);
                if (dw >= 0) {
                    char db[16]; wr_name(db, sizeof(db), dw);
                    if (ir_u8) isel_emit(isel, "MOVZ", db, "A");
                    else if (!ir_cov6) {
                        if (dw != 6) isel_emit(isel, "MOV", db, "WR6");
                    } else isel_emit(isel, "MOV", db, ret_spill);
                } else if (ir_u8) {
                    int t = isel_temp_wr(isel, -1, -1);
                    char tbuf[16]; wr_name(tbuf, sizeof(tbuf), t);
                    isel_emit(isel, "MOVZ", tbuf, "A");
                    char *sp = alloc_spill_w(isel, ins->dest);
                    isel_emit(isel, "MOV", sp, tbuf);
                }
                /* u16 且 dest 溢出: 值已在 ret_spill=dest 槽 */
            }
            break;
        }
        int nargs = ins->args ? (int)list_len(ins->args) : 0;
        /* ② 实参 → ABI 寄存器：先按声明序预计算（与被调方 PARAM 消费序一致）；
         *    源值寄存器命中其他实参的 ABI 目标时预转存（防逆序装载互相覆盖）；
         *    再逆序装载 */
        int used[16] = { 0 };
        int u8i = 0, u16i = 0, u32i = 0;
        int fail = 0;
        int abi_regs[32], abi_sz[32], abi_memoff[32];
        int nabi = 0;
        int cumoff = 0;
        /* 实参宽度按被调函数形参类型 (而非实参 SSA 值类型): 例如 sw(int x) 传 u8 i,
         * 值类型 u8(1) 会错装到 A(8位 ABI), 而被调方按 int 从 WR6 读 → 参数错。 */
        Func *callee_fn = NULL;
        if (ctx->unit && fname) {
            for (Iter fit = list_iter(ctx->unit->funcs); !iter_end(fit);) {
                Func *ff = iter_next(&fit);
                if (ff && ff->name && strcmp(ff->name, fname) == 0) { callee_fn = ff; break; }
            }
        }
        bool call_is_variadic = ins->is_variadic ? true : false;
        int call_named = nargs;
        if (call_is_variadic) {
            int fixed_named = ins->fixed_params;
            if (callee_fn && callee_fn->param_types)
                fixed_named = (int)list_len(callee_fn->param_types);
            if (fixed_named < 0) fixed_named = 0;
            if (fixed_named > nargs) fixed_named = nargs;
            call_named = fixed_named;
        }
        for (int i = 0; i < call_named && !fail; i++) {
            ValueName av = *(ValueName*)list_get(ins->args, i);
            int asz = value_size_of(isel, av);
            if (callee_fn && callee_fn->param_types && i < (int)list_len(callee_fn->param_types)) {
                Ctype *pt = (Ctype*)list_get(callee_fn->param_types, i);
                if (pt) asz = (pt->size >= 4) ? 4 : ((pt->size > 1) ? 2 : 1);
            }
            int reg = c251_abi_param_reg(used, asz, &u8i, &u16i, &u32i);
            if (reg == -2) { c251_error("c251 isel: %s 实参 %d 宽度不支持\n", fname, i); fail = 1; break; }
            if (reg == -3) {
                abi_memoff[nabi] = cumoff;   /* long 第 3+ 个实参: ?fn?BYTE + 声明序字节和 */
                abi_regs[nabi] = -3;
                abi_sz[nabi] = asz;
                cumoff += asz;
                nabi++;
                continue;
            }
            if (reg < 0) { c251_error("c251 isel: %s 实参 %d 寄存器不足 (M3 栈传参)\n", fname, i); fail = 1; break; }
            abi_regs[nabi] = reg;
            abi_memoff[nabi] = -1;
            abi_sz[nabi] = asz;
            cumoff += asz;
            nabi++;
        }
        /* ②'' 内存参数: 先写 ?fname?BYTE (在任何寄存器实参装载之前 — 源可能就在 ABI 寄存器里)。
         * 用 DR12 暂存 (ABI 寄存器只用 DR4/DR0)。 */
        if (!fail) {
            int mem_need = 0;
            for (int i = 0; i < call_named; i++)
                if (abi_regs[i] == -3 && abi_memoff[i] + 4 > mem_need) mem_need = abi_memoff[i] + 4;
            if (mem_need > 0) {
                char *parea = c251_ensure_param_area(ctx, fname, mem_need);
                if (!parea) { c251_error("c251 isel: %s 参数区符号分配失败\n", fname); fail = 1; }
                for (int i = 0; i < call_named && !fail; i++) {
                    if (abi_regs[i] != -3) continue;
                    ValueName av = *(ValueName*)list_get(ins->args, i);
                    int avoid[2] = { 4, 0 };
                    int kd = -1;
                    /* 源已在非 ABI 目标 DR (如 DR12) → 直接复用, 避免 take 清绑定后重装 */
                    int sdr = value_dr_base(ctx, av);
                    if (sdr >= 0 && sdr != 4 && sdr != 0) kd = sdr;
                    if (kd < 0) {
                        kd = isel_take_dr(isel, avoid, 2);
                        if (kd < 0) { c251_error("c251 isel: %s 内存实参 %d DR 耗尽\n", fname, i); fail = 1; break; }
                        load_value_to_dr(isel, av, kd);
                    }
                    char dk[16]; snprintf(dk, sizeof(dk), "DR%d", kd);
                    char symexpr[200];
                    snprintf(symexpr, sizeof(symexpr), "(%s + %d)", parea, abi_memoff[i]);
                    isel_emit(isel, "MOV", symexpr, dk);
                }
                free(parea);
            }
        }
        /* ②' 预转存：源值寄存器命中其他实参的 ABI 目标 → 溢出到独立槽并解除寄存器绑定
         *   （装载自动走槽路径，彻底避免逆序装载互相覆盖）。
         *   u32 源占 4 字节 (DR r..r+3), 命中则两字一起溢出。 */
        for (int i = 0; i < call_named && !fail; i++) {
            ValueName av = *(ValueName*)list_get(ins->args, i);
            int r = isel_value_reg(ctx, av);
            if (r < 0) continue;                      /* 常量/槽 */
            int asz2 = abi_sz[i];
            int nsrc = (asz2 >= 4) ? 4 : (asz2 <= 1 ? 1 : 2);
            int hit = 0;
            for (int j = 0; j < call_named && !hit; j++) {
                if (j == i) continue;                 /* 自身目标不冲突 (装载前先读源) */
                if (abi_regs[j] < 0) continue;        /* 内存参数不占寄存器 */
                int asz3 = abi_sz[j];
                int ntgt = (asz3 >= 4) ? 4 : (asz3 <= 1 ? 1 : 2);
                for (int b = 0; b < nsrc && !hit; b++)
                    for (int c = 0; c < ntgt; c++)
                        if (r + b == abi_regs[j] + c) { hit = 1; break; }
            }
            if (!hit) continue;                       /* 源不在其他实参 ABI 目标集，直接装载安全 */
            bool src_is_dr = (asz2 >= 4) && c251_is_dr_base(r);
            if (src_is_dr) {
                char *sp = alloc_spill_w(isel, av);
                char hi[16], lo[16]; wr_name(hi, sizeof(hi), r); wr_name(lo, sizeof(lo), r + 2);
                char slo[80]; snprintf(slo, sizeof(slo), "(%s + 2)", sp);
                isel_emit(isel, "MOV", sp, hi);
                isel_emit(isel, "MOV", slo, lo);
                isel->reg_val[r/2] = -1;
                isel->reg_val[(r+2)/2] = -1;
            } else {
                char *sp = alloc_spill_w(isel, av);
                char rbuf[16]; wr_name(rbuf, sizeof(rbuf), r);
                isel_emit(isel, "MOV", sp, rbuf);
                isel->reg_val[r/2] = -1;
            }
            /* 解除寄存器绑定；若为 pinned 值必须一并 unpin, 否则后续块入口
             * 会按 pinned_wr 重新绑定到已被调用破坏的寄存器 (q6 pin=4 根因)。 */
            char *k = c251_key(av);
            dict_remove(ctx->value_to_reg, k);
            if (isel->pinned_wr) {
                Pinned *pn = (Pinned*)dict_get(isel->pinned_wr, k);
                if (pn) dict_remove(isel->pinned_wr, k);
            }
            free(k);
            /* 解除绑定后 load_* 自动走槽路径 */
        }
        bool r_u8 = ins->type && ins->type->size <= 1;
        bool r_u32 = ins->type && ins->type->size >= 4;
        /* ① 活值压栈（递归安全：内层调用覆盖寄存器后，外层经 POP 恢复；
         *    预转存已解除绑定的 WR 不压栈，restore 对称）。用户调用可能破坏全部
         *    WR (含高寄存器家槽) → 掩码 0xFFFF; helper 调用只破坏低寄存器 → 0xFF */
        save_live_regs_stack_mask(isel, 0xFFFFu);
        /* 变参额外实参打包 (跨调用活值已压栈; 仅用不承载实参源的空闲 WR) */
        if (call_is_variadic && call_named < nargs)
            c251_pack_varargs(isel, ins, call_named, nargs);
        /* 返回结果被覆盖以实际 PUSH/POP 掩码为准 (死占用不触发多余 spill) */
        bool cov4 = r_u32
            && ((isel->live_save_mask & ((1u << 2) | (1u << 3))) != 0);
        bool cov6 = (!r_u32 && !r_u8)
            && ((isel->live_save_mask & (1u << 3)) != 0);
        /* ② spill 槽压栈（仅自递归调用：避免所有调用都压栈导致超时/栈溢出） */
        int is_self_recursive = ctx->current_func && ctx->current_func->name
            && fname && strcmp(ctx->current_func->name, fname) == 0;
        List *spill_slots = is_self_recursive ? save_spill_slots_stack(isel) : NULL;
        if (spill_slots) {
            /* restore_spill_slots_stack 用 WR6 作中转 → 返回寄存器 WR6/DR4 会被覆盖 */
            if (r_u32) cov4 = true;
            else if (!r_u8) cov6 = true;
        }
        /* ③ 逆序装载（源已搬离 ABI 目标集，装载不会互相覆盖; 内存参数已写 ?fn?BYTE） */
        for (int i = call_named - 1; i >= 0 && !fail; i--) {
            if (abi_regs[i] < 0) continue;
            ValueName av = *(ValueName*)list_get(ins->args, i);
            int reg = abi_regs[i], asz = abi_sz[i];
            if (asz <= 1) load_u8_to_r(isel, av, reg);
            else if (asz >= 4) load_value_to_dr(isel, av, reg);
            else           load_value_to_wr(isel, av, reg);
        }
        /* ③ 调用 */
        isel_emit(isel, "LCALL", fname, NULL);
        /* ④ 返回值暂存：仅当返回寄存器会被 restore_live POP 覆盖时才暂存。
         *    u16 在 WR6；u32 在 DR4（单条 MOV dir16,DR4）；u8 在 A 不参与 POP。
         *    若存在不在 save mask 内的空闲 WR，可先把 u16 结果 MOV 过去并绑定 dest,
         *    免 EDATA spill+reload (OR 链调用结果常见)。 */
        char *ret_spill = NULL;
        int ret_direct_wr = -1;
        if (ins->dest > 0 && !r_u8 && !r_u32 && cov6 && !spill_slots) {
            for (int cand = 0; cand <= 14; cand += 2) {
                if (cand == 10) continue;
                if (isel->live_save_mask & (1u << (cand / 2))) continue;
                if (isel->reg_val[cand / 2] >= 0) {
                    ValueName rv = isel->reg_val[cand / 2];
                    if (value_is_pinned(isel, rv) || value_is_32(ctx, rv)) continue;
                    if (value_still_used(isel, rv, isel->block_instr_pos + 1)) continue;
                    /* 死值占槽: 直接回收 (不 push 也不在 save mask) */
                    char *rk = c251_key(rv);
                    dict_remove(ctx->value_to_reg, rk); free(rk);
                    isel->reg_val[cand / 2] = -1;
                }
                char cbuf[16]; wr_name(cbuf, sizeof(cbuf), cand);
                isel_emit(isel, "MOV", cbuf, "WR6");
                isel->reg_val[cand / 2] = ins->dest;
                int *slot = malloc(sizeof(int)); *slot = cand;
                dict_put(ctx->value_to_reg, c251_key(ins->dest), slot);
                ret_direct_wr = cand;
                break;
            }
        }
        if (ins->dest > 0 && !r_u8 && (r_u32 ? cov4 : cov6) && ret_direct_wr < 0) {
            ret_spill = alloc_spill_w(isel, ins->dest);
            if (r_u32) {
                isel_emit(isel, "MOV", ret_spill, "DR4");
            } else {
                isel_emit(isel, "MOV", ret_spill, "WR6");
            }
        }
        /* ⑤b 恢复 spill 槽（ret_spill 在快照后分配，不受影响）。
         * 必须先于活值恢复：save 顺序是①活值压栈→②spill 槽压栈（spill 在栈顶），
         * 所以 restore 必须②'先 POP spill 槽（栈顶）→①'再 POP 活值（栈底）。
         * 若顺序颠倒，spill 槽会取到活寄存器数据、活值会取到槽数据。 */
        restore_spill_slots_stack(isel, spill_slots);
        /* ⑤ 恢复活值 */
        restore_live_regs_stack(isel);
        /* ⑥ dest 物化（u8 从 A；u16 结果在 WR6 或 ret_spill；u32 在 DR4 或 ret_spill） */
        if (ins->dest > 0) {
            if (ret_direct_wr >= 0) break;
            if (!ret_direct_wr && !r_u8 && !r_u32 && !cov6 && isel->reg_val[3] >= 0) {
                ValueName occ = isel->reg_val[3];
                char *ok = c251_key(occ);
                dict_remove(ctx->value_to_reg, ok); free(ok);
                isel->reg_val[3] = -1;
            }
            /* 结果跨后续 CALL 仍存活 (如 main 的 r = f(0)+f(1)+...):
             * 先搬离返回寄存器 WR6 到高位空闲 WR (优先 WR14), 使后续调用
             * 无需每次保存 WR6, 且 callee 若不写该寄存器 PUSH/POP 可被裁剪 */
            if (!r_u8 && !r_u32 && !cov6 && ins->dest > 0 && isel->block_instrs
                && isel->block_instr_pos + 1 < isel->block_instr_count) {
                int pos = isel->block_instr_pos;
                int lastuse = -1;
                for (int k = pos + 1; k < isel->block_instr_count; k++) {
                    Instr *fi = isel->block_instrs[k];
                    if (!fi || !fi->args) continue;
                    for (int ai = 0; ai < fi->args->len; ai++)
                        if (*(ValueName*)list_get(fi->args, ai) == ins->dest) lastuse = k;
                }
                bool across = false;
                for (int k = pos + 1; k <= lastuse; k++) {
                    Instr *fi = isel->block_instrs[k];
                    if (fi && fi->op == IROP_CALL) { across = true; break; }
                }
                char *pdk = c251_key(ins->dest);
                Pinned *pdpn = isel->pinned_wr ? (Pinned*)dict_get(isel->pinned_wr, pdk) : NULL;
                int *pdex = (int*)dict_get(ctx->value_to_reg, pdk);
                free(pdk);
                if (across && !pdpn && !pdex) {
                    static const int cands[6] = { 14, 12, 8, 4, 2, 0 };
                    for (int ci = 0; ci < 6; ci++) {
                        int cand = cands[ci];
                        if (isel->live_save_mask & (1u << (cand / 2))) continue;
                        if (isel->reg_val[cand / 2] >= 0) continue;
                        char cb[16]; wr_name(cb, sizeof(cb), cand);
                        isel_emit(isel, "MOV", cb, "WR6");
                        isel->reg_val[cand / 2] = ins->dest;
                        int *slot = malloc(sizeof(int)); *slot = cand;
                        dict_put(ctx->value_to_reg, c251_key(ins->dest), slot);
                        ret_direct_wr = cand;
                        break;
                    }
                    if (ret_direct_wr >= 0) break;
                }
            }
            if (r_u32 && !cov4) {
                for (int si = 2; si <= 3; si++) {
                    if (isel->reg_val[si] >= 0) {
                        ValueName occ = isel->reg_val[si];
                        char *ok = c251_key(occ);
                        dict_remove(ctx->value_to_reg, ok); free(ok);
                        isel->reg_val[si] = -1;
                    }
                }
            }
            if (r_u32) {
                char *dk = c251_key(ins->dest);
                Pinned *dpn = isel->pinned_wr ? (Pinned*)dict_get(isel->pinned_wr, dk) : NULL;
                int *dex = (int*)dict_get(ctx->value_to_reg, dk);
                free(dk);
                if (!cov4 && !dpn && !dex && isel->reg_val[2] < 0 && isel->reg_val[3] < 0) {
                    /* 结果仍在 DR4 且空闲: 直接绑定 dest (免 MOV) */
                    isel->reg_val[2] = ins->dest;
                    isel->reg_val[3] = ins->dest;
                    int *slot = malloc(sizeof(int)); *slot = 4;
                    dict_put(ctx->value_to_reg, c251_key(ins->dest), slot);
                } else {
                    int kd = isel_alloc_dr(isel, ins->dest);
                    if (kd >= 0) {
                        char dk2[16];
                        snprintf(dk2, sizeof(dk2), "DR%d", kd);
                        if (kd != 4 && !cov4) isel_emit(isel, "MOV", dk2, "DR4");
                        else if (kd != 4 || cov4) isel_emit(isel, "MOV", dk2, ret_spill);
                    }
                }
                break;
            }
            char *dkw = c251_key(ins->dest);
            Pinned *dpnw = isel->pinned_wr ? (Pinned*)dict_get(isel->pinned_wr, dkw) : NULL;
            int *dexw = (int*)dict_get(ctx->value_to_reg, dkw);
            free(dkw);
            if (!r_u8 && !cov6 && !dpnw && !dexw && isel->reg_val[3] < 0) {
                /* u16 结果仍在 WR6: 直接绑定 dest (免 MOV) */
                isel->reg_val[3] = ins->dest;
                int *slot = malloc(sizeof(int)); *slot = 6;
                dict_put(ctx->value_to_reg, c251_key(ins->dest), slot);
                break;
            }
            int wr = isel_alloc_wr(isel, ins->dest);
            if (wr >= 0) {
                char wbuf[16]; wr_name(wbuf, sizeof(wbuf), wr);
                if (r_u8) isel_emit(isel, "MOVZ", wbuf, "A");
                else if (!cov6 && !r_u32) {
                    if (wr != 6) isel_emit(isel, "MOV", wbuf, "WR6");
                } else isel_emit(isel, "MOV", wbuf, ret_spill);
            } else if (r_u8) {
                /* dest 溢出：u8 值在 A → MOVZ WRt,A 零扩展后 16 位写槽
                 * （大端：槽[0]=高=0, 槽[1]=低=A，与 load_u8_to_r 槽读取一致） */
                int t = isel_temp_wr(isel, -1, -1);
                char tbuf[16]; wr_name(tbuf, sizeof(tbuf), t);
                isel_emit(isel, "MOVZ", tbuf, "A");
                char *sp = alloc_spill_w(isel, ins->dest);
                isel_emit(isel, "MOV", sp, tbuf);
            }
            /* u16 且 dest 溢出：值已在 ret_spill=dest 槽，无需再操作 */
        }
        break;
    }
    case IROP_LOAD: {
        /* 真实寻址：ptr 是 ADDR 产物 → 查 value_to_addr 得符号名。
         * 宽度感知（D10 全大端）：char 目标 → 8 位读 Rm + MOVZ/MOVS 扩展；
         * int 目标 → 16 位 MOV WRj,SYM。 */
        ValueName ptr = src1_of(ins);
        char *sym = value_to_addr_lookup(ctx, ptr);
        int wr = isel_alloc_wr(isel, ins->dest);
        int dsz = value_size_of_ctx(ctx, ins->dest);
        /* 读宽度/符号按【源内存类型】mem_type（u8 元素 → 8 位读 + 按元素符号扩展），
         * 而非 dest 宽度（`int x = buf[i]` 的 dest 是 int 16 位, 但元素 u8 只读 1 字节；
         * 否则越界读邻居字节）。long 源的 sym+2 低 16 位逻辑仍用 dsz。 */
        int msz = dsz;
        bool msign = !value_decl_unsigned(ctx, ins->dest);
        if (ins->mem_type) {
            msz = (ins->mem_type->size <= 1) ? 1 : 2;
            msign = !get_attr(ins->mem_type->attr).ctype_unsigned;
        }
        /* 指针目标的 LOAD（`int *p = g_arr;` 中 v2 = load v1, v1=addr @g_arr）：
         * C 语义数组名衰减为地址——加载的是符号地址而非内存数据（MOV WRj,#sym）。
         * 仅当源是数组（sym 实际大小 > 指针 2 字节）才衰减；`*pp` 读指针变量（2 字节）
         * 应读内存值（MOV WRj,SYM），否则 `**pp` 错误物化地址 (0005-ifstmt FAIL)。
         * 注意用原始大小（sym_size_of 截断到 1/2，数组 10 字节会被误判为 2）。 */
        bool dest_is_ptr = (ins->type && ins->type->type == CTYPE_PTR);
        int sym_sz = 0;
        if (sym && ctx->sym_size) {
            int *s = (int*)dict_get(ctx->sym_size, (char*)sym);
            if (s) sym_sz = *s;
        }
        bool dest_is_far_ptr = dest_is_ptr && get_attr(ins->type->attr).ctype_data == 7;
        bool array_decay = dest_is_ptr && sym && sym_sz > 2 && !dest_is_far_ptr;
        /* M3: sfr 直接地址读 — MOV A,dir8 + 转移到目标 (0xE5 xx); sbit 提取位 */
        if (sym && ctx->sfr_addr) {
            int saddr = 0, sbit = -1;
            if (sfr_lookup(ctx, sym, &saddr, &sbit)) {
                /* 值全部由位直接模式 (CPL/JNB/JB) 消费 → 抑制物化 (在任何 emit 之前判定,
                 * 否则 MOV A,dir 仍会发射), 由位操作重读。 */
                if (sbit >= 0 && sbit_load_suppressible(isel, ins, ins->dest, saddr, sbit)) {
                    if (isel->sbit_sup_n < 32) isel->sbit_sup[isel->sbit_sup_n++] = ins->dest;
                    break;
                }
                if (sbit < 0 && sfr_byte_copy_suppressible(isel, ins->dest, saddr)) {
                    if (isel->sbit_sup_n < 32) isel->sbit_sup[isel->sbit_sup_n++] = ins->dest;
                    break;
                }
                char dirdesc[32]; snprintf(dirdesc, sizeof(dirdesc), "0x%02X", saddr);
                int lo = (wr >= 0) ? wr : isel_temp_wr(isel, -1, -1);
                char wbuf[16]; wr_name(wbuf, sizeof(wbuf), lo);
                char rbuf[16]; snprintf(rbuf, sizeof(rbuf), "R%d", lo + 1);
                /* 读取 SFR 到 A, 再转 Rm (u8) */
                isel_emit(isel, "MOV", "A", dirdesc);
                isel_emit(isel, "MOV", rbuf, "A");
                if (sbit >= 0) {
                    /* sbit 读: A 右移 sbit 位, AND 1 → 0/1 */
                    for (int b = 0; b < sbit; b++) isel_emit(isel, "SRL", "A", NULL);
                    isel_emit(isel, "ANL", "A", "#1");
                    isel_emit(isel, "MOV", rbuf, "A");
                    isel_emit(isel, "MOVZ", wbuf, rbuf);
                } else if (msz <= 1) {
                    if (!u8_load_held8(isel, ins->dest, NULL)) {
                        if (!msign)
                            isel_emit(isel, "MOVZ", wbuf, rbuf);
                        else
                            isel_emit(isel, "MOVS", wbuf, rbuf);
                    }
                }
                if (wr < 0) {
                    char *sp = alloc_spill_w(isel, ins->dest);
                    isel_emit(isel, "MOV", sp, wbuf);
                }
                break;
            }
        }
        /* xdata (独立 XRAM 空间): DPTR+MOVX 字节序列 */
        if (!is_far_ptr(ctx, ptr) && !array_decay
            && (mem_is_xdata(ins) || (ins->mem_type == NULL && sym && c251_sym_is_xdata(ctx, sym)))) {
            const char *fold_sym = NULL; int fold_off = 0;
            bool folded = offset_fold_lookup(ctx, ptr, &fold_sym, &fold_off);
            if (dsz >= 4) {
                if (wr >= 0) {
                    char *kk = c251_key(ins->dest);
                    dict_remove(ctx->value_to_reg, kk); free(kk);
                    isel->reg_val[wr/2] = -1;
                }
                int k = isel_alloc_dr(isel, ins->dest);
                int kt = -1;
                if (k < 0) { kt = isel_temp_dr(isel, -1); k = kt; }
                if (k < 0) {
                    c251_error("c251 isel: DR 耗尽 (xdata 32 位 LOAD)");
                    char *sp = alloc_spill_w(isel, ins->dest);
                    zero32_spill(isel, sp);
                    break;
                }
                if (!xd_set_dptr_from_ptr(isel, ptr, sym, fold_sym, fold_off, folded, k, k + 2)) {
                    c251_error("c251 isel: xdata LOAD 指针无法物化 (v%d)\n", ptr);
                }
                for (int bi = 0; bi < 4; bi++) {
                    xd_emit_read_byte_to_r(isel, k + bi);
                    if (bi < 3) isel_emit(isel, "INC", "DPTR", NULL);
                }
                if (kt >= 0) {
                    char *sp = alloc_spill_w(isel, ins->dest);
                    char slo[80]; snprintf(slo, sizeof(slo), "(%s + 2)", sp);
                    char who[16], wlo[16];
                    wr_name(who, sizeof(who), kt); wr_name(wlo, sizeof(wlo), kt + 2);
                    isel_emit(isel, "MOV", sp, who);
                    isel_emit(isel, "MOV", slo, wlo);
                }
                break;
            }
            int lo = (wr >= 0) ? wr : isel_temp_wr(isel, -1, -1);
            if (!xd_set_dptr_from_ptr(isel, ptr, sym, fold_sym, fold_off, folded, lo, -1)) {
                c251_error("c251 isel: xdata LOAD 指针无法物化 (v%d)\n", ptr);
                break;
            }
            if (msz <= 1) {
                xd_emit_read_byte_to_r(isel, lo + 1);
                if (!u8_load_held8(isel, ins->dest, NULL)) {
                    char wbuf[16], rbuf[8];
                    wr_name(wbuf, sizeof(wbuf), lo);
                    snprintf(rbuf, sizeof(rbuf), "R%d", lo + 1);
                    if (!msign) isel_emit(isel, "MOVZ", wbuf, rbuf);
                    else isel_emit(isel, "MOVS", wbuf, rbuf);
                }
            } else {
                xd_emit_read_byte_to_r(isel, lo);
                isel_emit(isel, "INC", "DPTR", NULL);
                xd_emit_read_byte_to_r(isel, lo + 1);
            }
            if (wr < 0) {
                int t = isel_temp_wr(isel, -1, -1);
                char tb[16]; wr_name(tb, sizeof(tb), t);
                char wbuf[16]; wr_name(wbuf, sizeof(wbuf), lo);
                isel_emit(isel, "MOV", tb, wbuf);
                char *sp = alloc_spill_w(isel, ins->dest);
                isel_emit(isel, "MOV", sp, tb);
            }
            break;
        }
        /* 32 位 LOAD (long): 高字 → WRk (sym 或 @addr), 低字 → WR(k+2) */
        if (getenv("C251_DBG_LOAD32")) fprintf(stderr, "[load32] dsz=%d sym=%s arr=%d\n", dsz, sym ? sym : "?", array_decay);
        if (dsz >= 4 && !array_decay && !(sym && ctx->sfr_addr && dict_get(ctx->sfr_addr, sym))) {
            /* 顶部的 isel_alloc_wr 已给 dest 分配 16 位 WR — 32 位值必须解除 (换 DR 对) */
            if (wr >= 0) {
                char *kk = c251_key(ins->dest);
                dict_remove(ctx->value_to_reg, kk); free(kk);
                isel->reg_val[wr/2] = -1;
            }
            int k = isel_alloc_dr(isel, ins->dest);
            int kt = -1;
            if (getenv("C251_DBG_LOAD32")) fprintf(stderr, "[load32] k=%d\n", k);
            if (k < 0) { kt = isel_temp_dr(isel, -1); k = kt; }
            if (k < 0) {
                c251_error("c251 isel: DR 耗尽 (32 位 LOAD)");
                char *sp = alloc_spill_w(isel, ins->dest);
                zero32_spill(isel, sp);
                break;
            }
            char whi[16], wlo[16];
            wr_name(whi, sizeof(whi), k);
            wr_name(wlo, sizeof(wlo), k + 2);
            if (sym) {
                /* 单条 MOV DRk,dir16 (7E (k/4)F, Keil 验证: 7E1F0000 MOV DR4,out) */
                char dk[16]; snprintf(dk, sizeof(dk), "DR%d", k);
                isel_emit(isel, "MOV", dk, sym);
            } else {
                /* 指针间接: @WRj (高字) / @WRj+2 (低字) */
                const char *fold_sym = NULL; int fold_off = 0;
                bool folded = offset_fold_lookup(ctx, ptr, &fold_sym, &fold_off);
                if (folded && fold_off < 0) {
                    /* 动态索引: ptr 寄存器承载 index*size → 两条 @WRi+sym 位移读;
                     * 跨块折叠 (idx_val) 用 pinned index 的寄存器 */
                    ValueName fidx = offset_fold_idx_lookup(ctx, ptr);
                    int pr = fidx > 0 ? isel_value_reg(ctx, fidx) : isel_value_reg(ctx, ptr);
                    if (pr < 0) {
                        /* 旧式 dyn 的 ptr 槽存的是 index*size (或 pinned idx 未绑定) */
                        int av[2] = { k, k + 2 };
                        int t = isel_temp_wr_avoid_list(isel, av, 2);
                        if (load_value_to_wr(isel, fidx > 0 ? fidx : ptr, t) == 0) pr = t;
                    }
                    if (pr >= 0) {
                        char symlo[96], his[96], los[96];
                        snprintf(symlo, sizeof(symlo), "(%s + 2)", fold_sym);
                        snprintf(his, sizeof(his), "@WR%d+%s", pr, fold_sym);
                        snprintf(los, sizeof(los), "@WR%d+%s", pr, symlo);
                        isel_emit(isel, "MOV", whi, his);
                        isel_emit(isel, "MOV", wlo, los);
                    } else {
                        folded = false;
                    }
                } else if (folded) {
                    /* 绝对寻址: 单条 MOV DRk,(sym+off) 4B 覆盖 32 位 (Keil 同形) */
                    char dk[16]; snprintf(dk, sizeof(dk), "DR%d", k);
                    char absaddr[80];
                    snprintf(absaddr, sizeof(absaddr), "(%s + %d)", fold_sym, fold_off);
                    isel_emit(isel, "MOV", dk, absaddr);
                }
                if (!folded) {
                    int addr_wr = isel_temp_wr(isel, -1, -1);
                    if (load_value_to_wr(isel, ptr, addr_wr) == 0) {
                        char ab[16]; wr_name(ab, sizeof(ab), addr_wr);
                        char hi_ind[64], lo_ind[64];
                        snprintf(hi_ind, sizeof(hi_ind), "@%s", ab);
                        snprintf(lo_ind, sizeof(lo_ind), "@%s+2", ab);
                        isel_emit(isel, "MOV", whi, hi_ind);
                        isel_emit(isel, "MOV", wlo, lo_ind);
                    } else {
                        isel_emit(isel, "MOV", whi, "#0");
                        isel_emit(isel, "MOV", wlo, "#0");
                    }
                }
            }
            if (kt >= 0) {
                char *sp = alloc_spill_w(isel, ins->dest);
                spill_store32(isel, ins->dest, sp);
            }
            break;
        }
        if (sym) {
            if (array_decay) {
                /* 指针 = &符号：物化地址立即数 */
                char saddr[64]; snprintf(saddr, sizeof(saddr), "#%s", sym);
                if (wr >= 0) {
                    char wbuf[16]; wr_name(wbuf, sizeof(wbuf), wr);
                    isel_emit(isel, "MOV", wbuf, saddr);
                } else {
                    int tmp = isel_temp_wr(isel, -1, -1);
                    char tbuf[16]; wr_name(tbuf, sizeof(tbuf), tmp);
                    isel_emit(isel, "MOV", tbuf, saddr);
                    char *sp = alloc_spill_w(isel, ins->dest);
                    isel_emit(isel, "MOV", sp, tbuf);
                }
            } else if (msz <= 1) {
                /* char: MOV R(lo+1),SYM (8 位读) → MOVZ/MOVS WRlo,R(lo+1) */
                int lo = (wr >= 0) ? wr : isel_temp_wr(isel, -1, -1);
                char wbuf[16]; wr_name(wbuf, sizeof(wbuf), lo);
                char rbuf[16]; snprintf(rbuf, sizeof(rbuf), "R%d", lo + 1);
                isel_emit(isel, "MOV", rbuf, sym);
                if (!u8_load_held8(isel, ins->dest, NULL)) {
                    if (!msign)
                        isel_emit(isel, "MOVZ", wbuf, rbuf);
                    else
                        isel_emit(isel, "MOVS", wbuf, rbuf);
                }
                if (wr < 0) {
                    char *sp = alloc_spill_w(isel, ins->dest);
                    isel_emit(isel, "MOV", sp, wbuf);
                }
            } else if (wr >= 0) {
                char wbuf[16]; wr_name(wbuf, sizeof(wbuf), wr);
                if (dsz > 2) {
                    /* long (4B): 16 位加载取低 16 位 (大端偏移 +2) (0046-inits: y=6) */
                    char symlo[64]; snprintf(symlo, sizeof(symlo), "(%s + 2)", sym);
                    isel_emit(isel, "MOV", wbuf, symlo);
                } else {
                    isel_emit(isel, "MOV", wbuf, sym);
                }
            } else {
                int tmp = isel_temp_wr(isel, -1, -1);
                char tbuf[16]; wr_name(tbuf, sizeof(tbuf), tmp);
                if (dsz > 2) {
                    char symlo[64]; snprintf(symlo, sizeof(symlo), "(%s + 2)", sym);
                    isel_emit(isel, "MOV", tbuf, symlo);
                } else {
                    isel_emit(isel, "MOV", tbuf, sym);
                }
                char *sp = alloc_spill_w(isel, ins->dest);
                isel_emit(isel, "MOV", sp, tbuf);
            }
        } else {
            /* far 指针 (ctype_data==7): @DRk 间接读 (24 位地址, Keil 布局) */
            if (is_far_ptr(ctx, ptr)) {
                int k = load_far_addr(isel, ptr, wr);
                int lo = (wr >= 0) ? wr : isel_temp_wr(isel, k, k + 2);
                char wbuf[16]; wr_name(wbuf, sizeof(wbuf), lo);
                char rbuf[16]; snprintf(rbuf, sizeof(rbuf), "R%d", lo + 1);
                char ind[32]; snprintf(ind, sizeof(ind), "@DR%d", k);
                if (msz <= 1) {
                    isel_emit(isel, "MOV", rbuf, ind);   /* 8 位 far 读 */
                    if (!u8_load_held8(isel, ins->dest, NULL)) {
                        if (!msign)
                            isel_emit(isel, "MOVZ", wbuf, rbuf);
                        else
                            isel_emit(isel, "MOVS", wbuf, rbuf);
                    }
                } else {
                    isel_emit(isel, "MOV", wbuf, ind);   /* 16 位 far 读 */
                }
                if (wr < 0) {
                    char *sp = alloc_spill_w(isel, ins->dest);
                    isel_emit(isel, "MOV", sp, wbuf);
                }
                break;
            }
            /* 指针间接读: ptr 值 → WRk（16 位 EDATA 地址）→ MOV WRj,@WRk。
             * @WRj+dis16 折叠: ptr 是 OFFSET(ADDR @sym, 常量) → 基址 #sym + @WRj+off */
            const char *fold_sym = NULL; int fold_off = 0;
            bool folded = offset_fold_lookup(ctx, ptr, &fold_sym, &fold_off);
            char abuf[16];
            char ind[80];
            if (folded && fold_off < 0) {
                /* 动态索引: @WRi+sym 位移寻址 (ptr 寄存器 / 跨块折叠用 pinned index) */
                ValueName fidx = offset_fold_idx_lookup(ctx, ptr);
                int pr = fidx > 0 ? isel_value_reg(ctx, fidx) : isel_value_reg(ctx, ptr);
                if (pr < 0) {
                    int t = isel_temp_wr(isel, wr, -1);
                    if (load_value_to_wr(isel, fidx > 0 ? fidx : ptr, t) == 0) pr = t;
                }
                if (pr >= 0) snprintf(ind, sizeof(ind), "@WR%d+%s", pr, fold_sym);
                else folded = false;
            }
            if (folded && fold_off >= 0) {
                /* 绝对寻址 (Keil 同形): MOV dst,(sym+off) — 免基址寄存器装载 */
                snprintf(ind, sizeof(ind), "(%s + %d)", fold_sym, fold_off);
            }
            if (!folded) {
                int pr = isel_value_reg(ctx, ptr);
                int addr_wr = -1;
                if (pr >= 0 && wr >= 0 && pr != wr) {
                    addr_wr = pr;
                } else {
                addr_wr = isel_temp_wr(isel, wr, -1);
                if (load_value_to_wr(isel, ptr, addr_wr) < 0) {
                /* ptr 未物化（如 OFFSET 产物，任务 2 实现）：兜底 dest=0，不产生未定义值 */
                if (wr >= 0) {
                    char wbuf[16]; wr_name(wbuf, sizeof(wbuf), wr);
                    isel_emit(isel, "MOV", wbuf, "#0");
                } else {
                    int tmp = isel_temp_wr(isel, -1, -1);
                    char tbuf[16]; wr_name(tbuf, sizeof(tbuf), tmp);
                    isel_emit(isel, "MOV", tbuf, "#0");
                    char *sp = alloc_spill_w(isel, ins->dest);
                    isel_emit(isel, "MOV", sp, tbuf);
                }
                break;
                }
                }
                wr_name(abuf, sizeof(abuf), addr_wr);
                snprintf(ind, sizeof(ind), "@%s", abuf);
            }
            if (msz <= 1) {
                int lo = (wr >= 0) ? wr : isel_temp_wr(isel, -1, -1);
                char wbuf[16]; wr_name(wbuf, sizeof(wbuf), lo);
                char rbuf[16]; snprintf(rbuf, sizeof(rbuf), "R%d", lo + 1);
                isel_emit(isel, "MOV", rbuf, ind);   /* 8 位读 (绝对/间接) */
                if (!u8_load_held8(isel, ins->dest, NULL)) {
                    if (!msign)
                        isel_emit(isel, "MOVZ", wbuf, rbuf);
                    else
                        isel_emit(isel, "MOVS", wbuf, rbuf);
                }
                if (wr < 0) {
                    char *sp = alloc_spill_w(isel, ins->dest);
                    isel_emit(isel, "MOV", sp, wbuf);
                }
            } else if (wr >= 0) {
                char wbuf[16]; wr_name(wbuf, sizeof(wbuf), wr);
                isel_emit(isel, "MOV", wbuf, ind);    /* 16 位读 (绝对/间接) */
            } else {
                int tmp = isel_temp_wr(isel, -1, -1);
                char tbuf[16]; wr_name(tbuf, sizeof(tbuf), tmp);
                isel_emit(isel, "MOV", tbuf, ind);
                char *sp = alloc_spill_w(isel, ins->dest);
                isel_emit(isel, "MOV", sp, tbuf);
            }
        }
        break;
    }
    case IROP_STORE: {
        /* ssa_pass 优化格式: labels[0]="@sym", 值在 imm.ival（无 args）——store @g, const。
         * 宽度按目标符号 size：char → 8 位写，int → 16 位写（防破坏邻居）。 */
        if (ins->labels && list_len(ins->labels) > 0) {
            const char *lab = (const char*)list_get(ins->labels, 0);
            if (lab && lab[0] == '@') {
                /* 局部变量名转换：优化格式 @x 用原始名，须映射到函数作用域槽 __loc_fn_x
                 * （与 ADDR 处理一致，否则 store 到未注册符号 x → unknown symbol） */
                const char *raw = lab + 1;
                /* M3: sfr 直接写 — store @P0, const → MOV dir8,A; sbit 用 RMW */
                if (ctx->sfr_addr && dict_get(ctx->sfr_addr, (char*)raw)) {
                    int saddr = 0, sbit = -1;
                    sfr_lookup(ctx, raw, &saddr, &sbit);
                    char dirdesc[32]; snprintf(dirdesc, sizeof(dirdesc), "0x%02X", saddr);
                    if (sbit >= 0) {
                        /* sbit 常量写: 值&1 → SETB/CLR 位直接操作 (Keil 同款, 省 6+ 指令 RMW) */
                        char ba[16]; sbit_arg(ba, sizeof(ba), saddr, sbit);
                        isel_emit(isel, (ins->imm.ival & 1) ? "SETB" : "CLR", ba, NULL);
                        break;
                    }
                    char imm[32]; snprintf(imm, sizeof(imm), "#%lld", ins->imm.ival & 0xFF);
                    isel_emit(isel, "MOV", "A", imm);
                    isel_emit(isel, "MOV", dirdesc, "A");
                    break;
                }
                char sym[160];
                if (strncmp(raw, "__loc_", 6) == 0) {
                    snprintf(sym, sizeof(sym), "%s", raw);
                } else if (!c251_obj_has_sym(ctx->obj, raw)) {
                    const char *fn = (ctx->current_func && ctx->current_func->name)
                        ? ctx->current_func->name : "?";
                    snprintf(sym, sizeof(sym), "__loc_%s_%s", fn, raw);
                } else {
                    snprintf(sym, sizeof(sym), "%s", raw);
                }
                int ssz = sym_size_of(ctx, sym);
                if (c251_sym_is_xdata(ctx, sym)) {
                    xd_emit_dptr_sym(isel, sym);
                    int nb = ssz < 1 ? 1 : (ssz > 4 ? 4 : ssz);
                    for (int bi = 0; bi < nb; bi++) {
                        unsigned shift = (unsigned)(8 * (nb - 1 - bi));
                        unsigned bv = (unsigned)(((unsigned long long)ins->imm.ival >> shift) & 0xFF);
                        xd_emit_write_imm_byte(isel, bv, bi < nb - 1);
                    }
                    break;
                }
                if (ssz <= 1) {
                    char imm[32]; snprintf(imm, sizeof(imm), "#%lld", ins->imm.ival & 0xFF);
                    isel_emit(isel, "MOV", "A", imm);
                    isel_emit(isel, "MOV", sym, "A");
                    break;
                }
                int tmp = isel_temp_wr(isel, -1, -1);
                char tbuf[16]; wr_name(tbuf, sizeof(tbuf), tmp);
                if (ssz >= 4) {
                    /* long 常量写: 常量 → 临时 DR → 单条 MOV dir16,DRk
                     * (SUB d,d / MOV DRk,#imm16 / 2×MOV + 1 条存, 比 4 条 MOV 小) */
                    int kt = isel_take_dr(isel, NULL, 0);
                    if (kt >= 0) {
                        materialize_imm32_to_dr(isel, ins->imm.ival, kt);
                        char dk[16]; snprintf(dk, sizeof(dk), "DR%d", kt);
                        isel_emit(isel, "MOV", sym, dk);
                    } else {
                        unsigned long vv = (unsigned long)ins->imm.ival;
                        char ihi[32], ilo[32];
                        snprintf(ihi, sizeof(ihi), "#0x%04lX", (vv >> 16) & 0xFFFF);
                        snprintf(ilo, sizeof(ilo), "#0x%04lX", vv & 0xFFFF);
                        char symlo[80]; snprintf(symlo, sizeof(symlo), "(%s + 2)", sym);
                        int tmp2 = isel_temp_wr(isel, tmp, -1);
                        char tbuf2[16]; wr_name(tbuf2, sizeof(tbuf2), tmp2);
                        isel_emit(isel, "MOV", tbuf, ihi);
                        isel_emit(isel, "MOV", sym, tbuf);
                        isel_emit(isel, "MOV", tbuf2, ilo);
                        isel_emit(isel, "MOV", symlo, tbuf2);
                    }
                } else {
                    char imm[32]; snprintf(imm, sizeof(imm), "#%lld", ins->imm.ival & 0xFFFF);
                    isel_emit(isel, "MOV", tbuf, imm);
                    isel_emit(isel, "MOV", sym, tbuf);
                }
                break;
            }
        }
        /* store ptr, val → MOV SYMBOL,WRj（宽度按目标符号 size） */
        ValueName ptr = src1_of(ins), val = src2_of(ins);
        char *sym = value_to_addr_lookup(ctx, ptr);
        /* M3: sfr 直接地址写 — sbit 位操作模式检测先于 A 装载 (避免无用 MOV A),
         * 其余走值→A→MOV dir8,A (0xF5 xx) */
        if (sym && ctx->sfr_addr) {
            int saddr = 0, sbit = -1;
            if (sfr_lookup(ctx, sym, &saddr, &sbit)) {
                char dirdesc[32]; snprintf(dirdesc, sizeof(dirdesc), "0x%02X", saddr);
                if (sbit >= 0) {
                    char ba[16]; sbit_arg(ba, sizeof(ba), saddr, sbit);
                    Instr *vdef = isel_find_def_in_block(isel, val);
                    /* 1) lnot(load @sbitB) → CPL 自身翻转 / MOV C,B; CPL C; MOV bit,C */
                    if (vdef && vdef->op == IROP_LNOT && vdef->args && vdef->args->len > 0) {
                        ValueName lv = *(ValueName*)list_get(vdef->args, 0);
                        Instr *ldef = isel_find_def_in_block(isel, lv);
                        const char *lsym = (ldef && ldef->op == IROP_LOAD && ldef->args && ldef->args->len > 0)
                            ? value_to_addr_lookup(ctx, *(ValueName*)list_get(ldef->args, 0)) : NULL;
                        int lsaddr = 0, lsbit = -1;
                        if (lsym && sfr_lookup(ctx, (char*)lsym, &lsaddr, &lsbit) && lsbit >= 0) {
                            if (lsaddr == saddr && lsbit == sbit) {
                                isel_emit(isel, "CPL", ba, NULL);
                            } else {
                                char ba2[16]; sbit_arg(ba2, sizeof(ba2), lsaddr, lsbit);
                                isel_emit(isel, "MOV", "C", ba2);
                                isel_emit(isel, "CPL", "C", NULL);
                                isel_emit(isel, "MOV", ba, "C");
                            }
                            break;
                        }
                    }
                    /* 2) or/and(load @a, load @b) → MOV C,a; ORL/ANL C,b; MOV bit,C */
                    if (vdef && (vdef->op == IROP_OR || vdef->op == IROP_AND)
                        && vdef->args && vdef->args->len >= 2) {
                        const char *s1 = sbit_load_sym(isel, ctx, *(ValueName*)list_get(vdef->args, 0));
                        const char *s2 = sbit_load_sym(isel, ctx, *(ValueName*)list_get(vdef->args, 1));
                        int a1s = 0, a1b = -1, a2s = 0, a2b = -1;
                        if (s1 && s2 && sfr_lookup(ctx, (char*)s1, &a1s, &a1b) && a1b >= 0
                            && sfr_lookup(ctx, (char*)s2, &a2s, &a2b) && a2b >= 0) {
                            char ba1[16], ba2[16];
                            sbit_arg(ba1, sizeof(ba1), a1s, a1b);
                            sbit_arg(ba2, sizeof(ba2), a2s, a2b);
                            isel_emit(isel, "MOV", "C", ba1);
                            isel_emit(isel, vdef->op == IROP_OR ? "ORL" : "ANL", "C", ba2);
                            isel_emit(isel, "MOV", ba, "C");
                            break;
                        }
                    }
                    /* 3) load @sbitB (位拷贝) → MOV C,B; MOV bit,C */
                    if (vdef && vdef->op == IROP_LOAD && vdef->args && vdef->args->len > 0) {
                        const char *lsym = value_to_addr_lookup(ctx, *(ValueName*)list_get(vdef->args, 0));
                        int lsaddr = 0, lsbit = -1;
                        if (lsym && sfr_lookup(ctx, (char*)lsym, &lsaddr, &lsbit) && lsbit >= 0) {
                            char ba2[16]; sbit_arg(ba2, sizeof(ba2), lsaddr, lsbit);
                            isel_emit(isel, "MOV", "C", ba2);
                            isel_emit(isel, "MOV", ba, "C");
                            break;
                        }
                    }
                    /* 4) xor(load @sbitB, 1) → MOV C,B; CPL C; MOV bit,C */
                    if (vdef && vdef->op == IROP_XOR && vdef->args && vdef->args->len > 0) {
                        ValueName xa = *(ValueName*)list_get(vdef->args, 0);
                        ValueName xb = (vdef->args->len >= 2) ? *(ValueName*)list_get(vdef->args, 1) : -1;
                        ValueName src = -1;
                        if (sbit_val_const1(isel, vdef, xb)) src = xa;
                        else if (sbit_val_const1(isel, vdef, xa)) src = xb;
                        const char *lsym = (src > 0) ? sbit_load_sym(isel, ctx, src) : NULL;
                        int lsaddr = 0, lsbit = -1;
                        if (lsym && sfr_lookup(ctx, (char*)lsym, &lsaddr, &lsbit) && lsbit >= 0) {
                            char ba2[16]; sbit_arg(ba2, sizeof(ba2), lsaddr, lsbit);
                            isel_emit(isel, "MOV", "C", ba2);
                            isel_emit(isel, "CPL", "C", NULL);
                            isel_emit(isel, "MOV", ba, "C");
                            break;
                        }
                    }
                    /* 4b) (ne/eq)(load @sbitB, const 0/1) → 位极性映射 */
                    if (vdef && (vdef->op == IROP_NE || vdef->op == IROP_EQ)
                        && vdef->args && vdef->args->len >= 1 && sbit_cmp_const01(isel, vdef)) {
                        ValueName ca = *(ValueName*)list_get(vdef->args, 0);
                        ValueName cb = (vdef->args->len >= 2) ? *(ValueName*)list_get(vdef->args, 1) : -1;
                        ValueName src = -1;
                        int64_t cv = 0; bool has = false;
                        if (cb >= 0 && isel_ssa_const_value(isel, cb, &cv)) { has = true; src = ca; }
                        if (!has && has_imm_label(vdef)) { cv = vdef->imm.ival; has = true; src = ca; }
                        if (!has && ca >= 0 && isel_ssa_const_value(isel, ca, &cv)) { has = true; src = cb; }
                        const char *lsym = (has && src > 0) ? sbit_load_sym(isel, ctx, src) : NULL;
                        int lsaddr = 0, lsbit = -1;
                        if (has && lsym && sfr_lookup(ctx, (char*)lsym, &lsaddr, &lsbit) && lsbit >= 0) {
                            bool neg = (vdef->op == IROP_NE) ? (cv == 1) : (cv == 0);
                            if (!neg && lsaddr == saddr && lsbit == sbit) {
                                /* 自身赋值 no-op */
                            } else if (neg && lsaddr == saddr && lsbit == sbit) {
                                isel_emit(isel, "CPL", ba, NULL);
                            } else {
                                char ba2[16]; sbit_arg(ba2, sizeof(ba2), lsaddr, lsbit);
                                isel_emit(isel, "MOV", "C", ba2);
                                if (neg) isel_emit(isel, "CPL", "C", NULL);
                                isel_emit(isel, "MOV", ba, "C");
                            }
                            break;
                        }
                    }
                    /* 5) 一般 0/1 值: 值→A, CLR 默认 + JZ 跳过 + SETB */
                    {
                        int r = isel_value_reg(ctx, val);
                        if (r >= 0) {
                            char rlo[8]; snprintf(rlo, sizeof(rlo), "R%d", r + 1);
                            isel_emit(isel, "MOV", "A", rlo);
                        } else {
                            int tmp = isel_temp_wr(isel, -1, -1);
                            char tlo[8]; snprintf(tlo, sizeof(tlo), "R%d", tmp + 1);
                            if (load_value_to_wr(isel, val, tmp) == 0)
                                isel_emit(isel, "MOV", "A", tlo);
                            else {
                                c251_error("c251 isel: sbit store 值无法装载 (v%d)\n", val);
                                break;
                            }
                        }
                    }
                    /* MOV A,Rn 不改 N/Z 标志 (251): 显式 ORL A,#0 让 JZ 判断 A==0 */
                    isel_emit(isel, "ORL", "A", "#0");
                    isel_emit(isel, "CLR", ba, NULL);
                    {
                        char *lab = isel_new_label(isel, "sbz");
                        isel_emit(isel, "JZ", lab, NULL);
                        isel_emit(isel, "SETB", ba, NULL);
                        isel_emit_label(isel, lab);
                        free(lab);
                    }
                    break;
                } else {
                    Instr *vdef = isel_find_def_in_block(isel, val);
                    if (vdef && vdef->op == IROP_LOAD && vdef->args && vdef->args->len > 0) {
                        ValueName lp = *(ValueName*)list_get(vdef->args, 0);
                        char *lsym = value_to_addr_lookup(ctx, lp);
                        int la = 0, lb = -1;
                        if (lsym && sfr_lookup(ctx, lsym, &la, &lb) && lb < 0) {
                            char sdir[32]; snprintf(sdir, sizeof(sdir), "0x%02X", la);
                            isel_emit(isel, "MOV", "A", sdir);
                            isel_emit(isel, "MOV", dirdesc, "A");
                            break;
                        }
                    }
                    int r = isel_value_reg(ctx, val);
                    if (r >= 0) {
                        char rlo[8]; snprintf(rlo, sizeof(rlo), "R%d", r + 1);
                        isel_emit(isel, "MOV", "A", rlo);
                    } else {
                        int tmp = isel_temp_wr(isel, -1, -1);
                        char tlo[8]; snprintf(tlo, sizeof(tlo), "R%d", tmp + 1);
                        if (load_value_to_wr(isel, val, tmp) == 0)
                            isel_emit(isel, "MOV", "A", tlo);
                        else {
                            c251_error("c251 isel: sfr store 值无法装载 (v%d)\n", val);
                            break;
                        }
                    }
                    isel_emit(isel, "MOV", dirdesc, "A");
                    break;
                }
            }
        }
        if (!is_far_ptr(ctx, ptr)
            && (mem_is_xdata(ins) || (sym && c251_sym_is_xdata(ctx, sym)))) {
            int dsz = (ins->mem_type && ins->mem_type->size >= 4) ? 4 :
                      ((ins->mem_type && ins->mem_type->size <= 1) ? 1 : 2);
            const char *fold_sym = NULL; int fold_off = 0;
            bool folded = offset_fold_lookup(ctx, ptr, &fold_sym, &fold_off);
            int vdr = value_dr_base(ctx, val);
            int vreg = (vdr < 0) ? isel_value_reg(ctx, val) : -1;
            int av1 = (vdr >= 0) ? vdr : (vreg >= 0 ? vreg : -1);
            int av2 = (vdr >= 0) ? vdr + 2 : -1;
            if (!xd_set_dptr_from_ptr(isel, ptr, sym, fold_sym, fold_off, folded, av1, av2)) {
                c251_error("c251 isel: xdata STORE 指针无法物化 (v%d)\n", ptr);
                break;
            }
            int64_t cv = 0;
            if (isel_const_of(ctx, ins, val, &cv)) {
                unsigned long long uv = (unsigned long long)cv;
                for (int bi = 0; bi < dsz; bi++) {
                    unsigned shift = (unsigned)(8 * (dsz - 1 - bi));
                    xd_emit_write_imm_byte(isel, (unsigned)((uv >> shift) & 0xFF), bi < dsz - 1);
                }
                break;
            }
            if (vdr >= 0 && dsz >= 4) {
                for (int bi = 0; bi < 4; bi++)
                    xd_emit_write_r_to_byte(isel, vdr + bi, bi < 3);
                break;
            }
            if (dsz >= 4) {
                int thi = isel_temp_wr(isel, -1, -1);
                int tlo = isel_temp_wr(isel, thi, -1);
                load_hiword_src(isel, ins, val, thi);
                load_lowword_src(isel, ins, val, tlo);
                xd_emit_write_r_to_byte(isel, thi, true);
                xd_emit_write_r_to_byte(isel, thi + 1, true);
                xd_emit_write_r_to_byte(isel, tlo, true);
                xd_emit_write_r_to_byte(isel, tlo + 1, false);
                break;
            }
            int r = isel_value_reg(ctx, val);
            if (r < 0) {
                int tmp = isel_temp_wr(isel, -1, -1);
                if (load_value_to_wr(isel, val, tmp) < 0) {
                    c251_error("c251 isel: xdata STORE 值未物化 (v%d)\n", val);
                    break;
                }
                r = tmp;
            }
            if (dsz <= 1) {
                xd_emit_write_r_to_byte(isel, r + 1, false);
            } else {
                xd_emit_write_r_to_byte(isel, r, true);
                xd_emit_write_r_to_byte(isel, r + 1, false);
            }
            break;
        }
        if (!sym) {
            /* far 指针 (ctype_data==7): @DRk 间接写 (24 位地址, Keil 布局)。
             * 先物化值到寄存器 (避开 DRk 对), 再装地址, 最后 MOV @DRk,Rm。 */
            if (is_far_ptr(ctx, ptr)) {
                int dsz2 = (ins->mem_type && ins->mem_type->size <= 1) ? 1 : 2;
                int64_t cv = 0; bool hascv = false;
                if (dsz2 <= 1 && val >= 0 && isel_ssa_const_value(isel, val, &cv))
                    hascv = true;
                int r = hascv ? -1 : isel_value_reg(ctx, val);
                int tmp = -1;
                if (hascv) {
                    /* 8 位常量直接 MOV A,#imm (2B) + MOV @DRk,A (3B), 免 16 位 MOV WR,#imm */
                    char imm[32]; snprintf(imm, sizeof(imm), "#%ld", (long)(cv & 0xFF));
                    isel_emit(isel, "MOV", "A", imm);
                } else {
                    if (r < 0) {
                        tmp = isel_temp_wr(isel, -1, -1);
                        if (load_value_to_wr(isel, val, tmp) < 0) {
                            c251_error("c251 isel: far STORE 值未物化 (v%d)\n", val);
                            break;
                        }
                        r = tmp;
                    }
                }
                int k = load_far_addr(isel, ptr, r);
                char ind[32]; snprintf(ind, sizeof(ind), "@DR%d", k);
                if (dsz2 <= 1) {
                    if (hascv) {
                        isel_emit(isel, "MOV", ind, "A");   /* 8 位 far 写 (值在 A) */
                    } else {
                        char rlo[16]; snprintf(rlo, sizeof(rlo), "R%d", r + 1);
                        isel_emit(isel, "MOV", ind, rlo);   /* 8 位 far 写 */
                    }
                } else {
                    char rbuf[16]; wr_name(rbuf, sizeof(rbuf), r);
                    isel_emit(isel, "MOV", ind, rbuf);  /* 16 位 far 写 */
                }
                break;
            }
            /* 指针间接写: ptr 值 → WRk（16 位 EDATA 地址）→ 值 → MOV @WRk,WRj。
             * 写宽度按【目标内存类型】mem_type（u8 元素 → 8 位写低字节 R(t+1)，
             * long 元素 → 高字 @WRk + 低字 @WRk+2），而非值宽度。 */
            int dsz = (ins->mem_type && ins->mem_type->size >= 4) ? 4 :
                      ((ins->mem_type && ins->mem_type->size <= 1) ? 1 : 2);
            /* @WRj+dis16 折叠: ptr 是 OFFSET(ADDR @sym, 常量) → 基址装载 #sym (不含 off),
             * 访问用 @WRj+off (Keil 位移寻址, 省 ADD) */
            const char *fold_sym = NULL; int fold_off = 0;
            bool folded = offset_fold_lookup(ctx, ptr, &fold_sym, &fold_off);
            /* 32 位值在 DR 时, 地址临时 WR 必须避开该对 (否则强制溢出破坏值) */
            int vdr = value_dr_base(ctx, val);
            int addr_wr = -1;
            char abuf[16];
            char ind[80];
            int fold_reg = -1;
            if (folded && fold_off < 0) {
                /* 动态索引: @WRi+sym 位移寻址 (ptr 寄存器 / 跨块折叠用 pinned index) */
                ValueName fidx = offset_fold_idx_lookup(ctx, ptr);
                fold_reg = fidx > 0 ? isel_value_reg(ctx, fidx) : isel_value_reg(ctx, ptr);
                if (fold_reg < 0) {
                    if (dsz >= 4 && vdr >= 0) {
                        int av[2] = { vdr, vdr + 2 };
                        fold_reg = isel_temp_wr_avoid_list(isel, av, 2);
                    } else {
                        fold_reg = isel_temp_wr(isel, -1, -1);
                    }
                    if (load_value_to_wr(isel, fidx > 0 ? fidx : ptr, fold_reg) != 0) fold_reg = -1;
                }
                if (fold_reg >= 0) snprintf(ind, sizeof(ind), "@WR%d+%s", fold_reg, fold_sym);
                else folded = false;
            }
            if (folded && fold_off >= 0) {
                /* 绝对寻址 (Keil 同形): MOV (sym+off),src — 免基址寄存器装载 */
                snprintf(ind, sizeof(ind), "(%s + %d)", fold_sym, fold_off);
            }
            if (!folded) {
                int pr = isel_value_reg(ctx, ptr);
                int vr0 = isel_value_reg(ctx, val);
                bool pr_ok = (pr >= 0)
                    && (vr0 < 0 || vr0 != pr)
                    && (vdr < 0 || (pr != vdr && pr != vdr + 2));
                if (pr_ok) {
                    addr_wr = pr;
                } else {
                if (dsz >= 4 && vdr >= 0) {
                    int av[2] = { vdr, vdr + 2 };
                    addr_wr = isel_temp_wr_avoid_list(isel, av, 2);
                } else {
                    addr_wr = isel_temp_wr(isel, -1, -1);
                }
                if (load_value_to_wr(isel, ptr, addr_wr) < 0) {
                    c251_error("c251 isel: STORE 指针值无法装载 (v%d)\n", ptr);
                    break;
                }
                }
                wr_name(abuf, sizeof(abuf), addr_wr);
                snprintf(ind, sizeof(ind), "@%s", abuf);
            }
            if (dsz >= 4) {
                /* 值已在 DR 且地址是绝对折叠 (sym+off): 单条 MOV dir16,DRk (4B) —
                 * 省掉两条 16 位 MOV (8B) (Keil 同形: MOV out+8,DR4) */
                if (vdr >= 0 && folded && fold_off >= 0) {
                    char dsrc[16]; snprintf(dsrc, sizeof(dsrc), "DR%d", vdr);
                    isel_emit(isel, "MOV", ind, dsrc);
                    break;
                }
                /* long 元素: 高字 → (ind), 低字 → (ind+2) */
                char ind2[80];
                if (folded && fold_off < 0) {
                    char symlo[96]; snprintf(symlo, sizeof(symlo), "(%s + 2)", fold_sym);
                    snprintf(ind2, sizeof(ind2), "@WR%d+%s", fold_reg, symlo);
                }
                else if (folded) snprintf(ind2, sizeof(ind2), "(%s + %d)", fold_sym, fold_off + 2);
                else snprintf(ind2, sizeof(ind2), "@%s+2", abuf);
                int thi, tlo;
                if (vdr >= 0) { thi = vdr; tlo = vdr + 2; }
                else {
                    int av1[1] = { addr_wr };
                    thi = isel_temp_wr_avoid_list(isel, av1, 1);
                    int av2[2] = { addr_wr, thi };
                    tlo = isel_temp_wr_avoid_list(isel, av2, 2);
                    load_hiword_src(isel, ins, val, thi);
                    load_lowword_src(isel, ins, val, tlo);
                }
                char bhi[16], blo[16];
                wr_name(bhi, sizeof(bhi), thi); wr_name(blo, sizeof(blo), tlo);
                isel_emit(isel, "MOV", ind, bhi);
                isel_emit(isel, "MOV", ind2, blo);
                break;
            }
            if (dsz <= 1) {
                int64_t cv1 = 0;
                if (isel_const_of(ctx, ins, val, &cv1)) {
                    /* 相邻同符号 +1 偏移字节常量 store 配对成 16 位字写
                     * (大端: 低地址=高字节), 省 2<条 MOV A#imm; MOV dir,A */
                    Instr *pair = NULL; int64_t cv2 = 0;
                    if (folded && fold_sym && fold_off >= 0
                        && !(ins->mem_type && get_attr(ins->mem_type->attr).ctype_volatile)
                        && isel->skip_n < 16) {
                        for (int fi = isel->block_instr_pos + 1;
                             fi < isel->block_instr_count; fi++) {
                            Instr *u = isel->block_instrs[fi];
                            if (!u || u->op == IROP_NOP || u->op == IROP_CONST
                                || u->op == IROP_ADDR || u->op == IROP_OFFSET
                                || u->op == IROP_PHI)
                                continue;
                            if (u->op == IROP_STORE && u->args && u->args->len >= 2
                                && u->mem_type && u->mem_type->size <= 1
                                && !get_attr(u->mem_type->attr).ctype_volatile) {
                                const char *fs2 = NULL; int fo2 = 0;
                                bool got2 = false;
                                ValueName p2 = src1_of(u), v2 = src2_of(u);
                                if (offset_fold_lookup(ctx, p2, &fs2, &fo2)) {
                                    got2 = true;
                                } else {
                                    /* 后续 OFFSET 指令尚未发射 (OffInfo 未写入) → 直接解析 */
                                    Instr *pd = isel_find_def_any(isel, p2);
                                    if (pd && pd->op == IROP_OFFSET && pd->args && pd->args->len >= 2) {
                                        char *bs = value_to_addr_lookup(ctx, src1_of(pd));
                                        long ix = 0; bool have_ix = false;
                                        if (pd->labels && list_len(pd->labels) >= 2
                                            && strcmp((char*)list_get(pd->labels, 0), "imm") == 0) {
                                            ix = strtol((char*)list_get(pd->labels, 1), NULL, 10);
                                            have_ix = true;
                                        } else {
                                            int64_t cvix = 0;
                                            if (isel_ssa_const_value(isel, src2_of(pd), &cvix)) {
                                                ix = (long)cvix; have_ix = true;
                                            }
                                        }
                                        if (bs && have_ix) {
                                            int esz = (int)pd->imm.ival > 0 ? (int)pd->imm.ival : 1;
                                            fs2 = bs; fo2 = (int)(ix * esz); got2 = true;
                                        }
                                    }
                                }
                                if (got2 && fs2 && fold_sym && strcmp(fs2, fold_sym) == 0
                                    && fo2 == fold_off + 1
                                    && isel_const_of(ctx, u, v2, &cv2)) {
                                    pair = u;
                                }
                            }
                            break;
                        }
                    }
                    if (pair) {
                        unsigned word = (unsigned)(((cv1 & 0xFF) << 8) | (cv2 & 0xFF));
                        int t = isel_temp_wr(isel, -1, -1);
                        char tb[16]; wr_name(tb, sizeof(tb), t);
                        char imm[32]; snprintf(imm, sizeof(imm), "#0x%04X", word & 0xFFFF);
                        isel_emit(isel, "MOV", tb, imm);
                        isel_emit(isel, "MOV", ind, tb);
                        isel->skip_instrs[isel->skip_n++] = pair;
                        break;
                    }
                    char imm[32]; snprintf(imm, sizeof(imm), "#%lld", cv1 & 0xFF);
                    isel_emit(isel, "MOV", "A", imm);
                    isel_emit(isel, "MOV", ind, "A");
                    break;
                }
            }
            int r = isel_value_reg(ctx, val);
            if (r >= 0) {
                if (dsz <= 1) {
                    /* 8 位值在 WR 低字节 R(r+1) → 直接 MOV ind,Rm (免中转 temp) */
                    char rlo[16]; snprintf(rlo, sizeof(rlo), "R%d", r + 1);
                    isel_emit(isel, "MOV", ind, rlo);
                } else {
                    char rbuf[16]; wr_name(rbuf, sizeof(rbuf), r);
                    isel_emit(isel, "MOV", ind, rbuf);  /* 16 位间接写 */
                }
            } else {
                int tmp = isel_temp_wr(isel, addr_wr, -1);
                char tbuf[16]; wr_name(tbuf, sizeof(tbuf), tmp);
                if (load_value_to_wr(isel, val, tmp) == 0) {
                    if (dsz <= 1) {
                        char tlo[16]; snprintf(tlo, sizeof(tlo), "R%d", tmp + 1);
                        isel_emit(isel, "MOV", ind, tlo);
                    } else {
                        isel_emit(isel, "MOV", ind, tbuf);
                    }
                } else {
                    c251_error("c251 isel: STORE 值未物化 (v%d)\n", val);
                }
            }
            break;
        }
        int ssz = sym_size_of(ctx, sym);
        /* 符号 STORE 宽度优先用内存对象类型 (struct 字段/数组元素宽度可能小于符号总大小) */
        if (ins->mem_type && ins->mem_type->size > 0)
            ssz = ins->mem_type->size <= 1 ? 1 : (ins->mem_type->size >= 4 ? 4 : 2);
        if (ssz >= 4) {
            int vk = value_dr_base(ctx, val);
            if (vk >= 0) {
                /* DR 绑定: 单条 MOV dir16,DRk (7A (k/4)F, Keil 验证: 7A1F0000 MOV g,DR4) */
                char dsrc[16]; snprintf(dsrc, sizeof(dsrc), "DR%d", vk);
                isel_emit(isel, "MOV", sym, dsrc);
                break;
            }
            /* 值不在 DR: 高字 → sym, 低字 → (sym+2) */
            char symlo[80]; snprintf(symlo, sizeof(symlo), "(%s + 2)", sym);
            int thi, tlo;
            if (vk >= 0) { thi = vk; tlo = vk + 2; }
            else {
                thi = isel_temp_wr(isel, -1, -1);
                tlo = isel_temp_wr(isel, thi, -1);
                load_hiword_src(isel, ins, val, thi);
                load_lowword_src(isel, ins, val, tlo);
            }
            char bhi[16], blo[16];
            wr_name(bhi, sizeof(bhi), thi); wr_name(blo, sizeof(blo), tlo);
            isel_emit(isel, "MOV", sym, bhi);
            isel_emit(isel, "MOV", symlo, blo);
            break;
        }
        if (ssz <= 1) {
            int64_t cv1 = 0;
            if (isel_const_of(ctx, ins, val, &cv1)) {
                char imm[32]; snprintf(imm, sizeof(imm), "#%lld", cv1 & 0xFF);
                isel_emit(isel, "MOV", "A", imm);
                isel_emit(isel, "MOV", sym, "A");
                break;
            }
        }
        int r = isel_value_reg(ctx, val);
        if (r >= 0) {
            char rbuf[16]; wr_name(rbuf, sizeof(rbuf), r);
            if (ssz <= 1) {
                /* 8 位写：值低字节 R(r+1) 直接 MOV SYM,R (省临时拷贝) */
                char rlo[16]; snprintf(rlo, sizeof(rlo), "R%d", r + 1);
                isel_emit(isel, "MOV", sym, rlo);
            } else {
                isel_emit(isel, "MOV", sym, rbuf);
            }
        } else {
            /* 值未物化（常量/溢出槽）：加载到临时再存 */
            int tmp = isel_temp_wr(isel, -1, -1);
            char tbuf[16]; wr_name(tbuf, sizeof(tbuf), tmp);
            if (load_value_to_wr(isel, val, tmp) == 0) {
                if (ssz <= 1) {
                    char tlo[16]; snprintf(tlo, sizeof(tlo), "R%d", tmp + 1);
                    isel_emit(isel, "MOV", sym, tlo);
                } else {
                    isel_emit(isel, "MOV", sym, tbuf);
                }
            } else {
                c251_error("c251 isel: STORE 值未物化 (v%d)\n", val);
            }
        }
        break;
    }
    case IROP_ADDR: {
        /* 符号名在 labels[0]（带 '@' 前缀），去前缀后记录 dest→符号名。
         * 局部变量（数组/结构体等需内存寻址）首次 ADDR 时分配 EDATA 槽并注册符号：
         * 大小取 mem_type->size（addr 对象完整类型）；已存在符号（全局/已分配）跳过。 */
        const char *sym = (ins->labels && list_len(ins->labels) > 0)
            ? (const char*)list_get(ins->labels, 0) : NULL;
        if (sym && sym[0] == '@') sym++;
        if (sym && sym[0]) {
            /* M3: sfr 符号 — 特殊功能寄存器 (直接地址), 不建局部槽,
             * value_to_addr 直接用原名 (STORE/LOAD 查 sfr_addr 生成 dir8 访问) */
            if (ctx->sfr_addr && dict_get(ctx->sfr_addr, sym)) {
                dict_put(ctx->value_to_addr, c251_key(ins->dest), strdup(sym));
                break;
            }
            /* 全局符号（已注册）直接用原名；局部变量用函数名作用域修饰避免跨函数冲突
             * (SSA 已修饰为 __loc_* 的名字直接使用, 不再二次修饰) */
            if (!c251_obj_has_sym(ctx->obj, sym)) {
                char locname[128];
                const char *fn = (ctx->current_func && ctx->current_func->name)
                    ? ctx->current_func->name : "?";
                if (strncmp(sym, "__loc_", 6) == 0)
                    snprintf(locname, sizeof(locname), "%s", sym);
                else
                    snprintf(locname, sizeof(locname), "__loc_%s_%s", fn, sym);
                if (!c251_obj_has_sym(ctx->obj, locname)) {
                    int sz = (ins->mem_type && ins->mem_type->size > 0) ? ins->mem_type->size : 2;
                    bool loc_xd = ins->mem_type && ctype_is_xdata_space(ins->mem_type);
                    int sec_idx = loc_xd
                        ? obj_find_or_add_section(ctx->obj, "?XD?", SEC_XDATA, 1)
                        : obj_find_or_add_section(ctx->obj, "?ED?", SEC_EDATA, 1);
                    Section *sec = obj_get_section(ctx->obj, sec_idx);
                    if (!loc_xd && sec->bytes_len == 0) {
                        section_append_zeros(sec, C251_EDATA_BASE);
                    }
                    int off = sec->bytes_len;
                    obj_add_symbol(ctx->obj, locname, SYM_DATA, sec_idx, off, sz, SYM_FLAG_LOCAL);
                    section_append_zeros(sec, sz);
                    if (ins->mem_type && get_attr(ins->mem_type->attr).ctype_const)
                        try_preinit_const_local(isel, sym, sz, sec, off);
                    int *szp = malloc(sizeof(int)); *szp = sz;
                    dict_put(ctx->sym_size, strdup(locname), szp);
                }
                dict_put(ctx->value_to_addr, c251_key(ins->dest), strdup(locname));
            } else {
                dict_put(ctx->value_to_addr, c251_key(ins->dest), strdup(sym));
            }
        }
        break;
    }
    case IROP_OFFSET: {
        /* v: ptr = offset base, index, elem_size
         * 定义时把元素地址物化到 dest 寄存器（懒物化的 ADDR 不可用——地址是计算值）：
         *   MOV WRj,#base_sym（或 base 已在寄存器）→ ADD WRj,#idx*size（常量）
         *   / SLL(2^shift) + ADD WRj,WRk（寄存器 index）
         * 后续 LOAD/STORE 经任务 1 的 @WRj 间接路径消费 dest 寄存器。
         * 元素 size 仅支持 1/2/4/8（2 的幂，SLL 实现）；其它报错提示。 */
        int size = (int)ins->imm.ival;
        if (size < 1) size = 1;
        /* far 指针 (32 位 24-bit 地址) 偏移: DRk 32 位加减 (低字进位传播到空间字节) */
        if (ins->type && ins->type->type == CTYPE_PTR &&
            get_attr(ins->type->attr).ctype_data == 7) {
            ValueName fbase = src1_of(ins);
            int k = isel_alloc_dr_inplace(isel, ins->dest, fbase);
            if (k < 0) k = isel_alloc_dr(isel, ins->dest);
            if (k < 0) {
                c251_error("c251 isel: DR 耗尽 (far OFFSET)");
                break;
            }
            char dk[16]; snprintf(dk, sizeof(dk), "DR%d", k);
            if (load_value_to_dr(isel, fbase, k) < 0) {
                c251_error("c251 isel: far OFFSET base 无法物化 (v%d)\n", fbase);
                break;
            }
            int64_t idxc = 0;
            bool have_c = false;
            if (ins->labels && list_len(ins->labels) >= 2) {
                const char *tag = (const char*)list_get(ins->labels, 0);
                if (tag && strcmp(tag, "imm") == 0) {
                    const char *ims = (const char*)list_get(ins->labels, 1);
                    idxc = ims ? strtol(ims, NULL, 10) : 0;
                    have_c = true;
                }
            }
            if (!have_c) {
                ValueName idxv = src2_of(ins);
                if (idxv > 0 && isel_ssa_const_value(isel, idxv, &idxc)) have_c = true;
            }
            if (have_c) {
                long long off = (long long)idxc * size;
                if (off == 1 || off == 2 || off == 4) {
                    char im[16]; snprintf(im, sizeof(im), "#%lld", off);
                    isel_emit(isel, "INC", dk, im);
                } else if (off == -1 || off == -2 || off == -4) {
                    char im[16]; snprintf(im, sizeof(im), "#%lld", -off);
                    isel_emit(isel, "DEC", dk, im);
                } else if (off > 0 && off <= 0xFFFF) {
                    char im[24]; snprintf(im, sizeof(im), "#%lld", off);
                    isel_emit(isel, "ADD", dk, im);
                } else if (off < 0 && -off <= 0xFFFF) {
                    char im[24]; snprintf(im, sizeof(im), "#%lld", -off);
                    isel_emit(isel, "SUB", dk, im);
                } else if (off != 0) {
                    int kt = isel_temp_dr(isel, k);
                    if (kt >= 0) {
                        materialize_imm32_to_dr(isel, (long long)(int32_t)off, kt);
                        emit_dr_op(isel, "ADD", k, kt);
                    } else {
                        c251_error("c251 isel: DR 耗尽 (far OFFSET imm)");
                    }
                }
            } else {
                ValueName idxv = src2_of(ins);
                int kt = isel_temp_dr(isel, k);
                if (kt >= 0 && idxv > 0 && load_value_to_dr(isel, idxv, kt) == 0) {
                    /* 16 位有符号下标必须符号扩展到 32 位 (load_value_to_dr 对 16 位源
                     * 只做零扩展): p[-1] 这类负下标否则会变成 p + 0xFFFF (133_far_ptr) */
                    if (!value_is_32(ctx, idxv) && !value_decl_unsigned(ctx, idxv)) {
                        char whi[16], rhi[8], rmask[8];
                        wr_name(whi, sizeof(whi), kt);
                        snprintf(rhi, sizeof(rhi), "R%d", kt + 2);   /* 低字高字节 */
                        snprintf(rmask, sizeof(rmask), "R%d", kt);   /* 高字低字节 */
                        isel_emit(isel, "MOVS", whi, rhi);
                        isel_emit(isel, "MOVS", whi, rmask);
                    }
                    int sz = size, shift = 0;
                    while (sz > 1 && (sz & 1) == 0) { shift++; sz >>= 1; }
                    if (sz == 1) {
                        char dkt[16]; snprintf(dkt, sizeof(dkt), "DR%d", kt);
                        for (int si = 0; si < shift; si++) isel_emit(isel, "SLL", dkt, NULL);
                        emit_dr_op(isel, "ADD", k, kt);
                    } else {
                        c251_error("c251 isel: far OFFSET 非2幂元素大小 %d\n", size);
                    }
                } else {
                    c251_error("c251 isel: far OFFSET index 无法物化 (v%d)\n", idxv);
                }
            }
            break;
        }
        /* @WRj+dis16 折叠前提: dest 只被 LOAD/STORE 当 ptr 消费 (否则地址不含偏移会错);
         * 且不跨块 (块内 use 才可扫描)。
         * 字节级 0x09/0x19 + 字级 0x49/0x59 (sim251 已实现) → size<=2 可折叠。 */
        ValueName base0 = src1_of(ins);
        bool xd_off = ptr_type_is_xdata(ins->type);
        if (!xd_off) {
            char *bs0 = value_to_addr_lookup(ctx, base0);
            if (bs0 && c251_sym_is_xdata(ctx, bs0)) xd_off = true;
        }
        bool fold_ok = ins->dest >= 0 && !is_global_live(isel->global_live, ins->dest)
            && ins->type && ins->type->size <= 2 && !xd_off;
        if (fold_ok && isel->block_instrs) {
            for (int fi = isel->block_instr_pos + 1; fi < isel->block_instr_count; fi++) {
                Instr *u = isel->block_instrs[fi];
                if (!u || !u->args) continue;
                for (Iter uit = list_iter(u->args); !iter_end(uit);) {
                    ValueName *ap = iter_next(&uit);
                    if (ap && *ap == ins->dest) {
                        if (u->op != IROP_LOAD && u->op != IROP_STORE) fold_ok = false;
                        /* LOAD/STORE 里必须是 ptr (src1) 才安全 */
                        if (u->op == IROP_LOAD || u->op == IROP_STORE) {
                            if (src1_of(u) != ins->dest) fold_ok = false;
                        }
                    }
                }
            }
        }
        /* 常量索引绝对折叠的"全函数 uses 只作为 LOAD/STORE ptr"检查:
         * 绝对寻址不依赖寄存器, 跨块也安全 (省跨块地址值的 def+spill+load)。 */
        bool fold_const_ok = ins->dest >= 0 && ins->type && ins->type->size <= 2;
        if (fold_const_ok && isel->ctx && isel->ctx->current_func && isel->ctx->current_func->blocks) {
            for (Iter fbit = list_iter(isel->ctx->current_func->blocks); !iter_end(fbit) && fold_const_ok;) {
                Block *fb = iter_next(&fbit);
                if (!fb || !fb->instrs) continue;
                for (Iter fit = list_iter(fb->instrs); !iter_end(fit) && fold_const_ok;) {
                    Instr *u = iter_next(&fit);
                    if (!u || !u->args) continue;
                    for (Iter uit = list_iter(u->args); !iter_end(uit);) {
                        ValueName *ap = iter_next(&uit);
                        if (!ap || *ap != ins->dest) continue;
                        if (u->op != IROP_LOAD && u->op != IROP_STORE) { fold_const_ok = false; break; }
                        if (src1_of(u) != ins->dest) { fold_const_ok = false; break; }
                    }
                }
            }
        }
        /* 跨块动态索引绝对折叠: size==1 (无需移位) 且 index 值是 pinned (常驻固定 WR):
         * dest 只被 LOAD/STORE 当 ptr 消费 (可跨块) → 不物化 dest 寄存器,
         * 记录 {sym, off=-1, idx_val}; LOAD/STORE 直接用 index 的 WR: @WRi+sym。 */
        if (fold_const_ok && size == 1 && ins->dest >= 0 && !xd_off
            && !(ins->labels && list_len(ins->labels) >= 2
                 && strcmp((char*)list_get(ins->labels, 0), "imm") == 0)) {
            ValueName idxv0 = src2_of(ins);
            char *base_sym = value_to_addr_lookup(ctx, base0);
            /* 折叠后使用点仍读 index 的寄存器 → index 的 pinned 区间必须覆盖
             * dest 的全部使用块, 否则使用点 pin 已失效 → 无寄存器/槽可加载 */
            bool idx_cover = false;
            if (base_sym && idxv0 > 0 && value_is_pinned(isel, idxv0)) {
                char *pk = c251_key(idxv0);
                Pinned *ipn = isel->pinned_wr ? (Pinned*)dict_get(isel->pinned_wr, pk) : NULL;
                free(pk);
                int maxub = value_max_use_block(isel, ins->dest);
                idx_cover = ipn && maxub >= 0 && maxub <= ipn->end;
            }
            if (base_sym && idxv0 > 0 && value_is_pinned(isel, idxv0) && idx_cover
                && !(ctx->sfr_addr && dict_get(ctx->sfr_addr, base_sym))) {
                OffInfo *oi = malloc(sizeof(OffInfo));
                oi->sym = strdup(base_sym);
                oi->off = -1;
                oi->idx_val = idxv0;
                oi->scale = 0;
                dict_put(ctx->value_to_off, c251_key(ins->dest), oi);
                break;
            }
        }
        /* xdata 动态索引折叠: base ADDR @sym、索引非常量、dest 仅作 LOAD/STORE ptr
         * → 不物化地址寄存器 (免 lvalue 地址跨 RHS spill), 访问点直接由
         * sym + idx*scale 构造 DPTR。 */
        if (xd_off && fold_const_ok && ins->dest >= 0) {
            bool has_imm_idx = ins->labels && list_len(ins->labels) >= 2
                && strcmp((char*)list_get(ins->labels, 0), "imm") == 0;
            ValueName idxv0 = src2_of(ins);
            char *bsym = value_to_addr_lookup(ctx, base0);
            bool idx_cover2 = true;
            if (idxv0 > 0 && value_is_pinned(isel, idxv0)) {
                char *pk = c251_key(idxv0);
                Pinned *ipn = isel->pinned_wr ? (Pinned*)dict_get(isel->pinned_wr, pk) : NULL;
                free(pk);
                int maxub = value_max_use_block(isel, ins->dest);
                idx_cover2 = ipn && maxub >= 0 && maxub <= ipn->end;
            }
            if (!has_imm_idx && bsym && idxv0 >= 0 && idx_cover2) {
                OffInfo *oi = malloc(sizeof(OffInfo));
                oi->sym = strdup(bsym);
                oi->off = -1;
                oi->idx_val = idxv0;
                oi->scale = size;
                dict_put(ctx->value_to_off, c251_key(ins->dest), oi);
                break;
            }
        }
        /* 绝对地址折叠 (Keil 同形): dest 只被 LOAD/STORE 当 ptr 消费、base 是 ADDR @sym、
         * index 常量 → 不物化任何地址寄存器，记录 (dest → {sym, off})。
         * LOAD/STORE 用 MOV (sym+off),reg / MOV reg,(sym+off) (4B)，省基址 MOV #sym。 */
        if (fold_const_ok && ins->labels && list_len(ins->labels) >= 2 && ins->dest >= 0) {
            const char *atag = (const char*)list_get(ins->labels, 0);
            const char *aims = (const char*)list_get(ins->labels, 1);
            if (atag && strcmp(atag, "imm") == 0 && aims) {
                ValueName abase = src1_of(ins);
                char *base_sym = value_to_addr_lookup(ctx, abase);
                long aidx = strtol(aims, NULL, 10);
                long aoff = aidx * size;
                if (base_sym && aoff >= 0 && aoff <= 0x7FFF
                    && !(ctx->sfr_addr && dict_get(ctx->sfr_addr, base_sym))) {
                    OffInfo *oi = malloc(sizeof(OffInfo));
                    oi->sym = strdup(base_sym);
                    oi->off = (int)aoff;
                    oi->idx_val = 0;
                    oi->scale = 0;
                    dict_put(ctx->value_to_off, c251_key(ins->dest), oi);
                    break;
                }
            }
        }
        int wr = isel_alloc_wr(isel, ins->dest);
        if (wr >= 0) {
            char wbuf[16]; wr_name(wbuf, sizeof(wbuf), wr);
            /* 0) 动态索引绝对折叠 (Keil: MOV @WRi+sym): base 是 ADDR @sym、index 非常量、
             * dest 仅被 LOAD/STORE 当 ptr 消费且同块 → wr 承载 index*size，
             * 记录 (dest → {sym, off=-1})；LOAD/STORE 用 @WRi+sym 位移寻址 (4B, 免 ADD)。 */
            {
                bool has_imm_idx = ins->labels && list_len(ins->labels) >= 2
                    && strcmp((char*)list_get(ins->labels, 0), "imm") == 0;
                if (fold_ok && !has_imm_idx && ins->dest >= 0) {
                    ValueName idxv0 = src2_of(ins);
                    char *bsym = value_to_addr_lookup(ctx, base0);
                    if (bsym && idxv0 >= 0 && !(ctx->sfr_addr && dict_get(ctx->sfr_addr, bsym))) {
                        if (load_value_to_wr(isel, idxv0, wr) == 0) {
                            char ibuf[16]; wr_name(ibuf, sizeof(ibuf), wr);
                            int sz = size, shift = 0;
                            while (sz > 1 && (sz & 1) == 0) { shift++; sz >>= 1; }
                            if (sz == 1) {
                                for (int i = 0; i < shift; i++) isel_emit(isel, "SLL", ibuf, NULL);
                            } else {
                                c251_error("c251 isel: OFFSET 非2幂元素大小 %d\n", size);
                            }
                            OffInfo *oi = malloc(sizeof(OffInfo));
                            oi->sym = strdup(bsym);
                            oi->off = -1;
                            oi->idx_val = 0;
                            oi->scale = 0;
                            dict_put(ctx->value_to_off, c251_key(ins->dest), oi);
                            break;
                        }
                    }
                }
            }
            /* 1) 基址物化到 wr（ADDR 产物 → MOV WRj,#sym；嵌套 OFFSET → 其 dest 寄存器已物化） */
            ValueName base = src1_of(ins);
            if (load_value_to_wr(isel, base, wr) < 0) {
                c251_error("c251 isel: OFFSET base 无法物化 (v%d)\n", base);
                isel_emit(isel, "MOV", wbuf, "#0");
                break;
            }
            /* 2) index 偏移 */
            if (ins->labels && list_len(ins->labels) >= 2) {
                char *tag = (char*)list_get(ins->labels, 0);
                if (tag && strcmp(tag, "imm") == 0) {
                    /* 常量 index（ssa_pass 约定: labels[1] = 十进制字符串） */
                    char *ims = (char*)list_get(ins->labels, 1);
                    long idx = ims ? strtol(ims, NULL, 10) : 0;
                    long off = idx * size;
                    /* @WRj+dis16 折叠：base 是 ADDR @sym 且 index 常量 → 跳过 ADD,
                     * 记录 (dest -> {sym, off})；LOAD/STORE 用 MOV WRj,#sym + @WRj+off
                     * (Keil 位移寻址, 省一条 ADD)。 */
                    char *base_sym = value_to_addr_lookup(ctx, base);
                    if (fold_ok && base_sym && off >= 0 && off <= 0x7FFF && ins->dest >= 0) {
                        OffInfo *oi = malloc(sizeof(OffInfo));
                        oi->sym = strdup(base_sym);
                        oi->off = (int)off;
                        oi->idx_val = 0;
                        oi->scale = 0;
                        dict_put(ctx->value_to_off, c251_key(ins->dest), oi);
                        /* 基址物化 (不含 off)：wr 已含 #sym */
                        break;
                    }
                    if (off != 0) {
                        char imm[32]; snprintf(imm, sizeof(imm), "#%ld", off & 0xFFFF);
                        isel_emit(isel, "ADD", wbuf, imm);
                    }
                    break;
                }
            }
            ValueName idxv = src2_of(ins);
            if (idxv >= 0) {
                /* 用独立 temp 物化 index 再乘——SLL 就地修改会破坏共享 index 的持久寄存器
                 * （t2: 两个 OFFSET 共享 v1=const 2，第一次 SLL 2→4，第二次 4→8 地址错） */
                int idxr = -1;
                bool idx_inplace = false;
                /* 若 index 已在寄存器且本指令后即死 → 直接就地 SLL 复用 (免 spill+reload) */
                {
                    int ir = isel_value_reg(ctx, idxv);
                    /* 非 2 的幂元素大小要重新装载 idx 做移位累加, 不能就地复用 */
                    bool size_pow2 = (size > 0) && ((size & (size - 1)) == 0);
                    if (ir >= 0 && ir != wr && size_pow2 && !value_is_pinned(isel, idxv)
                        && !is_global_live(isel->global_live, idxv)
                        && !value_used_by_outgoing_phi(isel, idxv)
                        && !value_used_later_in_block(isel, idxv, isel->block_instr_pos + 1)) {
                        idxr = ir;
                        idx_inplace = true;
                    }
                }
                if (idxr < 0) idxr = isel_temp_wr(isel, wr, -1);
                if (load_value_to_wr(isel, idxv, idxr) == 0) {
                    char ibuf[16]; wr_name(ibuf, sizeof(ibuf), idxr);
                    /* index * size：2 的幂用 SLL 展开 */
                    int sz = size, shift = 0;
                    while (sz > 1 && (sz & 1) == 0) { shift++; sz >>= 1; }
                    if (sz == 1) {
                        for (int i = 0; i < shift; i++) isel_emit(isel, "SLL", ibuf, NULL);
                    } else {
                        /* 非 2 的幂元素大小 (如 struct 6 字节): idx*size = Σ(idx<<k),
                         * k 取 size 的置位 (size=6 → (idx<<2)+(idx<<1))。 */
                        int t = isel_temp_wr(isel, wr, idxr);
                        if (t < 0) {
                            c251_error("c251 isel: OFFSET 非2幂元素大小 %d 寄存器不足\n", size);
                        } else {
                            char tbuf[16]; wr_name(tbuf, sizeof(tbuf), t);
                            bool first = true;
                            for (int k = 0; k < 16; k++) {
                                if (!((size >> k) & 1)) continue;
                                if (first) {
                                    for (int si = 0; si < k; si++) isel_emit(isel, "SLL", ibuf, NULL);
                                    first = false;
                                } else {
                                    if (load_value_to_wr(isel, idxv, t) != 0) break;
                                    for (int si = 0; si < k; si++) isel_emit(isel, "SLL", tbuf, NULL);
                                    isel_emit(isel, "ADD", ibuf, tbuf);
                                }
                            }
                        }
                    }
                    isel_emit(isel, "ADD", wbuf, ibuf);
                    if (idx_inplace) {
                        char *kk = c251_key(idxv);
                        dict_remove(ctx->value_to_reg, kk); free(kk);
                        isel->reg_val[idxr / 2] = -1;
                    }
                    break;
                }
                c251_error("c251 isel: OFFSET index 无法物化 (v%d)\n", idxv);
            }
        } else {
            /* 寄存器不足：temp 算地址，结果存溢出槽 */
            int tmp = isel_temp_wr(isel, -1, -1);
            char tbuf[16]; wr_name(tbuf, sizeof(tbuf), tmp);
            ValueName base = src1_of(ins);
            if (load_value_to_wr(isel, base, tmp) < 0) {
                c251_error("c251 isel: OFFSET base 无法物化 (v%d)\n", base);
                isel_emit(isel, "MOV", tbuf, "#0");
            } else {
                if (ins->labels && list_len(ins->labels) >= 2) {
                    char *tag = (char*)list_get(ins->labels, 0);
                    if (tag && strcmp(tag, "imm") == 0) {
                        char *ims = (char*)list_get(ins->labels, 1);
                        long idx = ims ? strtol(ims, NULL, 10) : 0;
                        long off = idx * size;
                        if (off != 0) {
                            char imm[32]; snprintf(imm, sizeof(imm), "#%ld", off & 0xFFFF);
                            isel_emit(isel, "ADD", tbuf, imm);
                        }
                    }
                } else {
                    ValueName idxv = src2_of(ins);
                    if (idxv >= 0) {
                        int idxr = isel_temp_wr(isel, tmp, -1);
                        if (load_value_to_wr(isel, idxv, idxr) == 0) {
                            char ibuf[16]; wr_name(ibuf, sizeof(ibuf), idxr);
                            int sz = size, shift = 0;
                            while (sz > 1 && (sz & 1) == 0) { shift++; sz >>= 1; }
                            if (sz == 1) {
                                for (int i = 0; i < shift; i++) isel_emit(isel, "SLL", ibuf, NULL);
                            }
                            isel_emit(isel, "ADD", tbuf, ibuf);
                        }
                    }
                }
            }
            char *sp = alloc_spill_w(isel, ins->dest);
            isel_emit(isel, "MOV", sp, tbuf);
        }
        break;
    }
    case IROP_ZEXT: case IROP_SEXT: case IROP_TRUNC: case IROP_INTTOPTR: {
        /* 模式 C 消费: zext 由 BR 直接跳转 (br_hint_ne_skip), 跳过拷贝物化 */
        if (ins->op == IROP_ZEXT && isel->br_hint_ne_skip == ins->dest) break;
        /* M2：宽度转换按拷贝处理（16 位值域内 zext/sext/trunc 无操作）；
         * dest 独立寄存器/槽，避免与 src 共享寄存器导致死值释放冲突 */
        ValueName s = src1_of(ins);
        if (s < 0) break;
        /* INTTOPTR 常量透传: (u8 volatile far *)0x7efe10 的 24 位地址必须完整保留
         * （load_far_addr 从 value_to_const[dest] 取完整值; 16 位截断会丢空间字节） */
        if (ins->op == IROP_INTTOPTR) {
            char *kk = c251_key(s);
            int64_t *cv = (int64_t*)dict_get(ctx->value_to_const, kk);
            free(kk);
            if (cv && ins->dest >= 0) {
                int64_t *nv = malloc(sizeof(int64_t)); *nv = *cv;
                dict_put(ctx->value_to_const, c251_key(ins->dest), nv);
                /* 仅被 far LOAD/STORE 用作地址时无需物化指针值 */
                if (far_ptr_only_mem(isel, ins->dest)) break;
            }
        }
        int dsz = ins->type ? (ins->type->size >= 4 ? 4 : (ins->type->size <= 1 ? 1 : 2)) : 2;
        int ssz = value_size_of_ctx(ctx, s);
        if (dsz >= 4) {
            /* 目标 32 位 (SEXT/ZEXT u16→long, 或 long→long 拷贝) */
            int k = isel_alloc_dr(isel, ins->dest);
            int kt = -1;
            if (k < 0) { kt = isel_temp_dr(isel, -1); k = kt; }
            if (k < 0) {
                char *sp = alloc_spill_w(isel, ins->dest);
                zero32_spill(isel, sp);
                break;
            }
            char wlo[16], whi[16];
            wr_name(wlo, sizeof(wlo), k + 2);
            wr_name(whi, sizeof(whi), k);
            if (ssz >= 4) {
                /* long→long (拷贝/无操作): 完整复制 */
                load_value_to_dr(isel, s, k);
            } else if (ssz == 2) {
                /* 16→32: 低字 = 源; 高字符号/零扩展 (Keil g4 实测:
                 * i2l = MOVS WRj,Rm; u2l = XRL WRj,WRj) — 代替 CMP+Jcc 分支链 */
                load_value_to_wr(isel, s, k + 2);
                if (ins->op == IROP_SEXT && !value_decl_unsigned(ctx, s)) {
                    /* Keil g4 i2l  idiom: MOVS WRhi,R(源高字节) → 高字 = sext8(源高字节),
                     * 其高字节 R(k) 变成符号掩码 0x00/0xFF; 再 MOVS WRhi,R(k) → 0x0000/0xFFFF */
                    char rhi[8], rmask[8];
                    snprintf(rhi, sizeof(rhi), "R%d", k + 2);
                    snprintf(rmask, sizeof(rmask), "R%d", k);
                    isel_emit(isel, "MOVS", whi, rhi);
                    isel_emit(isel, "MOVS", whi, rmask);
                } else {
                    isel_emit(isel, "XRL", whi, whi);    /* 高字清零 (2B) */
                }
            } else {
                /* 8 位 → long: 低字 = 源, 高字符号/零扩展 */
                load_value_to_wr(isel, s, k + 2);
                if (ins->op == IROP_SEXT && !value_decl_unsigned(ctx, s)) {
                    char *l_sk = isel_new_label(isel, "?SX");
                    int r = isel_value_reg(ctx, s);
                    int tw = (r >= 0) ? r : k + 2;
                    char twb[16]; wr_name(twb, sizeof(twb), tw);
                    isel_emit(isel, "CMP", twb, "#0");
                    isel_emit(isel, "MOV", whi, "#0");
                    isel_emit(isel, "JSGE", l_sk, NULL);
                    isel_emit(isel, "MOV", whi, "#FFFF");
                    isel_emit_label(isel, l_sk);
                    free(l_sk);
                } else {
                    isel_emit(isel, "XRL", whi, whi);
                }
            }
            if (kt >= 0) {
                char *sp = alloc_spill_w(isel, ins->dest);
                spill_store32(isel, ins->dest, sp);
            }
            break;
        }
        int wr = isel_alloc_wr(isel, ins->dest);
        if (wr >= 0) {
            char wbuf[16]; wr_name(wbuf, sizeof(wbuf), wr);
            /* 8 位源 → 16 位: 源槽的高字节未定义 (8 位 LOAD 可省 MOVZ/MOVS 扩展),
             * 必须显式扩展 (MOVS 符号 / MOVZ 零扩展), 不能只做拷贝。 */
            int r = (ssz == 1 && (ins->op == IROP_SEXT || ins->op == IROP_ZEXT))
                        ? isel_value_reg(ctx, s) : -1;
            if (r >= 0) {
                bool sign = (ins->op == IROP_SEXT) && !value_decl_unsigned(ctx, s);
                char rbuf[8];
                if (r == 11) snprintf(rbuf, sizeof(rbuf), "A");
                else snprintf(rbuf, sizeof(rbuf), "R%d", r + 1);  /* 8 位值在字槽低字节 */
                isel_emit(isel, sign ? "MOVS" : "MOVZ", wbuf, rbuf);
            } else {
                load_value_to_wr(isel, s, wr);
            }
        } else {
            int tmp = isel_temp_wr(isel, -1, -1);
            char tbuf[16]; wr_name(tbuf, sizeof(tbuf), tmp);
            if (load_value_to_wr(isel, s, tmp) == 0) {
                char *sp = alloc_spill_w(isel, ins->dest);
                isel_emit(isel, "MOV", sp, tbuf);
            }
        }
        break;
    }
    case IROP_JMP: {
        /* labels[0] = "block<id>"（无条件跳转目标） */
        const char *lbl = (ins->labels && list_len(ins->labels) > 0)
            ? (const char*)list_get(ins->labels, 0) : NULL;
        int tid = parse_block_id(lbl);
        if (tid < 0) { c251_error("c251 isel: JMP 目标无法解析: %s\n", lbl ? lbl : "?"); break; }
        emit_jmp_edge(isel, tid);
        break;
    }
    case IROP_BR: {
        /* args[0] = 条件值; labels[0] = 真跳转, labels[1] = 假跳转 */
        ValueName cond = src1_of(ins);
        const char *tl = (ins->labels && list_len(ins->labels) > 0)
            ? (const char*)list_get(ins->labels, 0) : NULL;
        const char *fl = (ins->labels && list_len(ins->labels) > 1)
            ? (const char*)list_get(ins->labels, 1) : NULL;
        int tid = parse_block_id(tl), fid = parse_block_id(fl);
        if (tid < 0 || fid < 0) {
            c251_error("c251 isel: BR 目标无法解析: %s / %s\n", tl ? tl : "?", fl ? fl : "?");
            break;
        }
        /* 条件为常量 → 直接单边跳转（suite 10/11/12 常量折叠后大量触发） */
        int64_t cv = 0; bool cond_const = false;
        if (cond >= 0) {
            char *k = c251_key(cond);
            int64_t *cp = (int64_t*)dict_get(ctx->value_to_const, k);
            free(k);
            if (cp) { cv = *cp; cond_const = true; }
        } else if (has_imm_label(ins)) {
            cv = ins->imm.ival; cond_const = true;
        }
        if (cond_const) {
            int go_t = (cv != 0);
            emit_jmp_edge(isel, go_t ? tid : fid);
            break;
        }
        /* sbit 位分支: 解析 cond 的 sbit 布尔链 (zext/lnot/ne|eq 常量 0/1):
         * 真条件等价于 "bit 置位" (JB) 或 "bit 清除" (JNB)，真目标恒为 tid。 */
        {
            ValueName sv = cond;
            bool inv = false;
            bool done = false;
            for (int depth = 0; depth < 6 && sv >= 0 && !done; depth++) {
                Instr *d = isel_find_def_in_block(isel, sv);
                if (!d) break;
                if (d->op == IROP_ZEXT || d->op == IROP_TRUNC || d->op == IROP_SEXT) {
                    if (!d->args || d->args->len < 1) break;
                    sv = *(ValueName*)list_get(d->args, 0);
                    continue;
                }
                if (d->op == IROP_LNOT) {
                    inv = !inv;
                    if (!d->args || d->args->len < 1) break;
                    sv = *(ValueName*)list_get(d->args, 0);
                    continue;
                }
                if (d->op == IROP_NE || d->op == IROP_EQ) {
                    int64_t cv = 0; bool hasc = false;
                    ValueName s2 = src2_of(d);
                    if (s2 >= 0 && isel_ssa_const_value(isel, s2, &cv)) hasc = true;
                    if (!hasc && has_imm_label(d)) { cv = d->imm.ival; hasc = true; }
                    if (!hasc || (cv != 0 && cv != 1)) break;
                    /* sbit 值域 {0,1}: ne 0 / eq 1 → 真值 = bit; ne 1 / eq 0 → 真值 = !bit */
                    bool flip = (d->op == IROP_NE) ? (cv == 1) : (cv == 0);
                    if (flip) inv = !inv;
                    if (!d->args || d->args->len < 1) break;
                    sv = *(ValueName*)list_get(d->args, 0);
                    continue;
                }
                if (d->op == IROP_LOAD && d->args && d->args->len > 0) {
                    const char *lsym = value_to_addr_lookup(ctx, *(ValueName*)list_get(d->args, 0));
                    int lsaddr = 0, lsbit = -1;
                    if (lsym && sfr_lookup(ctx, (char*)lsym, &lsaddr, &lsbit) && lsbit >= 0) {
                        char ba[16]; sbit_arg(ba, sizeof(ba), lsaddr, lsbit);
                        /* JNB/JB 自身已编码取反, 真目标恒为 tid; 目标紧跟时省 SJMP */
                        bool bt_next = (tid == isel->next_block_id);
                        bool bf_next = (fid == isel->next_block_id);
                        const char *jt = inv ? "JNB" : "JB";
                        const char *jf = inv ? "JB" : "JNB";
                        char t[32], f[32];
                        block_label_name(isel, t, sizeof(t), tid);
                        block_label_name(isel, f, sizeof(f), fid);
                        if (tid == fid) {
                            emit_jmp_edge(isel, tid);
                        } else if (bt_next) {
                            char *l_t = isel_new_label(isel, "Lbr_t");
                            isel_emit(isel, jt, ba, l_t);
                            emit_phi_copies(isel, fid);
                            isel_emit(isel, "SJMP", f, NULL);
                            isel_emit_label(isel, l_t);
                            emit_phi_copies(isel, tid);
                            free(l_t);
                        } else if (bf_next) {
                            char *l_f = isel_new_label(isel, "Lbr_f");
                            isel_emit(isel, jf, ba, l_f);
                            emit_phi_copies(isel, tid);
                            isel_emit(isel, "SJMP", t, NULL);
                            isel_emit_label(isel, l_f);
                            emit_phi_copies(isel, fid);
                            free(l_f);
                        } else {
                            char *l_f = isel_new_label(isel, "Lbr_f");
                            isel_emit(isel, jf, ba, l_f);
                            emit_phi_copies(isel, tid);
                            isel_emit(isel, "SJMP", t, NULL);
                            isel_emit_label(isel, l_f);
                            emit_phi_copies(isel, fid);
                            isel_emit(isel, "SJMP", f, NULL);
                            free(l_f);
                        }
                        done = true;
                    }
                    break;
                }
                break;
            }
            if (done) break;
        }
        /* BR 免物化：条件值命中紧邻比较的 hint（比较指令已发 CMP，直接 Jcc）。
         * 模式 B（NE dest,0 → BR）中 BR 条件 = NE 结果（br_hint_ne_skip）。 */
        if (isel->br_hint_cond >= 0
            && (cond == isel->br_hint_cond || cond == isel->br_hint_ne_skip)) {
            char hint[8]; snprintf(hint, sizeof(hint), "%s", isel->br_hint_jump);
            isel->br_hint_cond = -1;
            isel->br_hint_ne_skip = -1;
            emit_branch_edges(isel, hint, tid, fid);
            break;
        }
        /* 物化条件 → CMP #0 → JNE 真; SJMP 假 */
        int tp_base = isel->temp_protect_cnt;
        int r = isel_value_reg(ctx, cond);
        if (r < 0) {
            r = isel_temp_wr(isel, -1, -1);
            if (load_value_to_wr(isel, cond, r) < 0) {
                c251_error("c251 isel: BR 条件无法物化 (v%d)\n", cond);
                break;
            }
        }
        char rbuf[16]; wr_name(rbuf, sizeof(rbuf), r);
        isel_emit(isel, "CMP", rbuf, "#0");
        /* 借用的条件临时寄存器在分支前恢复: 条件已进标志, 且两条边都要栈平衡 */
        isel_pop_temp_protect(isel, tp_base);
        emit_branch_edges(isel, "JNE", tid, fid);
        break;
    }
    case IROP_SELECT: {
        /* args = [cond, v_true, v_false]；常量参数被 ssa_pass 内联到 labels:
         * "imm1=<val>" / "imm2=<val>"（args 对应位置已替换为 0） */
        ValueName cond = src1_of(ins), v_true = src2_of(ins), v_false = src3_of(ins);
        long long t_imm = 0, f_imm = 0; bool t_is_imm = false, f_is_imm = false;
        if (ins->labels) {
            for (Iter lit = list_iter(ins->labels); !iter_end(lit);) {
                const char *l = iter_next(&lit);
                if (l && strncmp(l, "imm1=", 5) == 0) { t_imm = atoll(l + 5); t_is_imm = true; }
                if (l && strncmp(l, "imm2=", 5) == 0) { f_imm = atoll(l + 5); f_is_imm = true; }
            }
        }
        bool sel32 = (ins->type && ins->type->size >= 4)
            || value_is_32(ctx, v_true) || value_is_32(ctx, v_false);
        if (sel32) {
            /* 32 位条件选择: DR 目标, 分支装载两臂。
             * dest 是 RET 返回值且条件非 32 位、DR4 旧占用者在此后均死亡时,
             * 直接以 ABI 返回 DR4 为目标, 免临时 DR + RET 前两字复制。 */
            int k = -1;
            int kt = -1;
            bool force_ret4 = false;
            if (value_is_ret(isel, ins->dest) && cond >= 0
                && !value_is_32(ctx, cond) && value_dr_base(ctx, cond) < 0) {
                ValueName o2 = isel->reg_val[2], o3 = isel->reg_val[3];
                int pos_next = isel->block_instr_pos + 1;
                bool ok2 = (o2 < 0 || o2 == ins->dest || !value_still_used(isel, o2, pos_next));
                bool ok3 = (o3 < 0 || o3 == ins->dest || !value_still_used(isel, o3, pos_next));
                if (ok2 && ok3) { k = 4; force_ret4 = true; }
            }
            if (k < 0) {
                k = isel_alloc_dr(isel, ins->dest);
                if (k < 0) { kt = isel_temp_dr(isel, -1); k = kt; }
            }
            if (k < 0) {
                char *sp = alloc_spill_w(isel, ins->dest);
                zero32_spill(isel, sp);
                break;
            }
            char *lbl1 = isel_new_label(isel, "?S"), *lbl2 = isel_new_label(isel, "?S");
            int av[2] = { k, k + 2 };
            int r = -1; char rbuf[16] = "";
            if (isel->br_hint_cond >= 0 && cond == isel->br_hint_cond) {
                isel_emit(isel, isel->br_hint_jump, lbl1, NULL);
                isel->br_hint_cond = -1; isel->br_hint_ne_skip = -1;
            } else {
                bool cond32 = (value_dr_base(ctx, cond) >= 0) || value_is_32(ctx, cond);
                if (cond32) {
                    /* 32 位条件真值 = 高字|低字 (复用 dest DR k 暂存) */
                    if (load_value_to_dr(isel, cond, k) < 0) {
                        c251_error("c251 isel: SELECT 条件无法物化 (v%d)\n", cond);
                        free(lbl1); free(lbl2);
                        break;
                    }
                    char wh[16], wl[16];
                    wr_name(wh, sizeof(wh), k);
                    wr_name(wl, sizeof(wl), k + 2);
                    isel_emit(isel, "ORL", wh, wl);
                    isel_emit(isel, "JNE", lbl1, NULL);
                } else {
                    r = isel_value_reg(ctx, cond);
                    if (r < 0) {
                        r = isel_temp_wr_avoid_list(isel, av, 2);
                        if (load_value_to_wr(isel, cond, r) < 0) {
                            c251_error("c251 isel: SELECT 条件无法物化 (v%d)\n", cond);
                            free(lbl1); free(lbl2);
                            break;
                        }
                    }
                    wr_name(rbuf, sizeof(rbuf), r);
                    isel_emit(isel, "CMP", rbuf, "#0");
                    isel_emit(isel, "JNE", lbl1, NULL);
                }
            }
            /* 假分支 */
            if (f_is_imm) materialize_imm32_to_dr(isel, f_imm, k);
            else if (v_false == 0) {
                c251_error("c251 isel: SELECT 假分支值 undef (v_true=%d)\
", v_true);
                char dk[16]; snprintf(dk, sizeof(dk), "DR%d", k);
                isel_emit(isel, "SUB", dk, dk);
            } else if (load_value_to_dr(isel, v_false, k) < 0) {
                c251_error("c251 isel: SELECT 假分支无法加载 (v%d)\
", v_false);
                char dk[16]; snprintf(dk, sizeof(dk), "DR%d", k);
                isel_emit(isel, "SUB", dk, dk);
            }
            isel_emit(isel, "SJMP", lbl2, NULL);
            isel_emit_label(isel, lbl1);
            if (t_is_imm) materialize_imm32_to_dr(isel, t_imm, k);
            else if (v_true == 0) {
                c251_error("c251 isel: SELECT 真分支值 undef (v_false=%d)\
", v_false);
                char dk[16]; snprintf(dk, sizeof(dk), "DR%d", k);
                isel_emit(isel, "SUB", dk, dk);
            } else if (load_value_to_dr(isel, v_true, k) < 0) {
                c251_error("c251 isel: SELECT 真分支无法加载 (v%d)\
", v_true);
                char dk[16]; snprintf(dk, sizeof(dk), "DR%d", k);
                isel_emit(isel, "SUB", dk, dk);
            }
            isel_emit_label(isel, lbl2);
            if (force_ret4) {
                ValueName o2 = isel->reg_val[2], o3 = isel->reg_val[3];
                if (o2 >= 0 && o2 != ins->dest) {
                    char *ok = c251_key(o2); dict_remove(ctx->value_to_reg, ok); free(ok);
                }
                if (o3 >= 0 && o3 != ins->dest) {
                    char *ok = c251_key(o3); dict_remove(ctx->value_to_reg, ok); free(ok);
                }
                isel->reg_val[2] = ins->dest;
                isel->reg_val[3] = ins->dest;
                int *slot = malloc(sizeof(int)); *slot = 4;
                dict_put(ctx->value_to_reg, c251_key(ins->dest), slot);
            }
            if (kt >= 0) {
                char *sp = alloc_spill_w(isel, ins->dest);
                char dk[16]; snprintf(dk, sizeof(dk), "DR%d", kt);
                isel_emit(isel, "MOV", sp, dk);
            }
            free(lbl1); free(lbl2);
            break;
        }
        int wr = isel_alloc_wr(isel, ins->dest);
        char *lbl1 = isel_new_label(isel, "?S"), *lbl2 = isel_new_label(isel, "?S");
        int r = -1;
        char rbuf[16] = "";
        if (isel->br_hint_cond >= 0 && cond == isel->br_hint_cond) {
            /* 模式 D: 比较指令已发 CMP → 直接 Jcc 真分支 (省 0/1 物化 + 再测) */
            isel_emit(isel, isel->br_hint_jump, lbl1, NULL);
            isel->br_hint_cond = -1;
            isel->br_hint_ne_skip = -1;
        } else {
            r = isel_value_reg(ctx, cond);
            if (r < 0) {
                /* 条件临时寄存器避开 dest（防 forced-spill 夺走 dest 寄存器） */
                r = isel_temp_wr(isel, wr, -1);
                if (load_value_to_wr(isel, cond, r) < 0) {
                    c251_error("c251 isel: SELECT 条件无法物化 (v%d)\n", cond);
                    break;
                }
            }
            wr_name(rbuf, sizeof(rbuf), r);
            isel_emit(isel, "CMP", rbuf, "#0");
            isel_emit(isel, "JNE", lbl1, NULL);
        }
        /* 假分支: dest = v_false（或 imm2） */
        if (wr >= 0) {
            char wbuf[16]; wr_name(wbuf, sizeof(wbuf), wr);
            if (f_is_imm) { char imm[32]; snprintf(imm, sizeof(imm), "#%lld", f_imm & 0xFFFF); isel_emit(isel, "MOV", wbuf, imm); }
            else if (v_false == 0) { /* undef 且无 imm2 标签 → 显式报错 + 兜底，不静默用 undef */
                c251_error("c251 isel: SELECT 假分支值 undef (v_true=%d)\n", v_true);
                isel_emit(isel, "MOV", wbuf, "#0");
            } else if (load_value_to_wr(isel, v_false, wr) < 0) {
                c251_error("c251 isel: SELECT 假分支无法加载 (v%d)\n", v_false);
                isel_emit(isel, "MOV", wbuf, "#0");
            }
        } else {
            int tmp = isel_temp_wr(isel, r, -1); /* 避开条件寄存器 */
            char tbuf[16]; wr_name(tbuf, sizeof(tbuf), tmp);
            if (f_is_imm) { char imm[32]; snprintf(imm, sizeof(imm), "#%lld", f_imm & 0xFFFF); isel_emit(isel, "MOV", tbuf, imm); }
            else if (v_false == 0) {
                c251_error("c251 isel: SELECT 假分支值 undef (v_true=%d)\n", v_true);
                isel_emit(isel, "MOV", tbuf, "#0");
            } else if (load_value_to_wr(isel, v_false, tmp) < 0) {
                c251_error("c251 isel: SELECT 假分支无法加载 (v%d)\n", v_false);
                isel_emit(isel, "MOV", tbuf, "#0");
            }
            char *sp = alloc_spill_w(isel, ins->dest);
            isel_emit(isel, "MOV", sp, tbuf);
        }
        isel_emit(isel, "SJMP", lbl2, NULL);
        isel_emit_label(isel, lbl1);
        /* 真分支: dest = v_true（或 imm1） */
        if (wr >= 0) {
            char wbuf[16]; wr_name(wbuf, sizeof(wbuf), wr);
            if (t_is_imm) { char imm[32]; snprintf(imm, sizeof(imm), "#%lld", t_imm & 0xFFFF); isel_emit(isel, "MOV", wbuf, imm); }
            else if (v_true == 0) { /* undef 且无 imm1 标签 → 显式报错 + 兜底 */
                c251_error("c251 isel: SELECT 真分支值 undef (v_false=%d)\n", v_false);
                isel_emit(isel, "MOV", wbuf, "#0");
            } else if (load_value_to_wr(isel, v_true, wr) < 0) {
                c251_error("c251 isel: SELECT 真分支无法加载 (v%d)\n", v_true);
                isel_emit(isel, "MOV", wbuf, "#0");
            }
        } else {
            int tmp = isel_temp_wr(isel, r, -1); /* 避开条件寄存器 */
            char tbuf[16]; wr_name(tbuf, sizeof(tbuf), tmp);
            if (t_is_imm) { char imm[32]; snprintf(imm, sizeof(imm), "#%lld", t_imm & 0xFFFF); isel_emit(isel, "MOV", tbuf, imm); }
            else if (v_true == 0) {
                c251_error("c251 isel: SELECT 真分支值 undef (v_false=%d)\n", v_false);
                isel_emit(isel, "MOV", tbuf, "#0");
            } else if (load_value_to_wr(isel, v_true, tmp) < 0) {
                c251_error("c251 isel: SELECT 真分支无法加载 (v%d)\n", v_true);
                isel_emit(isel, "MOV", tbuf, "#0");
            }
            char *sp = c251_value_spill(ctx, ins->dest);
            isel_emit(isel, "MOV", sp, tbuf);
        }
        isel_emit_label(isel, lbl2);
        free(lbl1); free(lbl2);
        break;
    }
    default:
        break; /* M2 扩展 */
    }
}

/* 当前块已处理指令中找值的 def (sbit 位操作模式检测用; 反向扫描快) */
static Instr *isel_find_def_in_block(ISelContext *isel, ValueName v) {
    if (!isel || v <= 0) return NULL;
    for (int i = isel->block_instr_pos - 1; i >= 0; i--) {
        Instr *d = isel->block_instrs[i];
        if (d && d->dest == v && d->op != IROP_NOP) return d;
    }
    return NULL;
}

/* sbit 位操作: 值 def 若是 load @sbit2, 返回 sbit2 的 sfr 符号名 (否则 NULL) */
static const char *sbit_load_sym(ISelContext *isel, C251GenContext *ctx, ValueName v) {
    Instr *d = isel_find_def_in_block(isel, v);
    if (!d || d->op != IROP_LOAD || !d->args || d->args->len < 1) return NULL;
    ValueName lp = *(ValueName*)list_get(d->args, 0);
    return ssa_addr_label_lookup(ctx, lp);
}

static bool sbit_is_suppressed(ISelContext *isel, ValueName v) {
    for (int i = 0; i < isel->sbit_sup_n; i++)
        if (isel->sbit_sup[i] == v) return true;
    return false;
}

/* store 目标是否为指定 sbit (CPL 模式: lnot(load @X) → store @X 同一位) */
static bool store_target_same_sbit(C251GenContext *ctx, Instr *st, int saddr, int sbit) {
    if (!st || st->op != IROP_STORE || !st->args || st->args->len < 2) return false;
    ValueName p = *(ValueName*)list_get(st->args, 0);
    char *sym = value_to_addr_lookup(ctx, p);
    int a = 0, b = -1;
    return sym && sfr_lookup(ctx, sym, &a, &b) && a == saddr && b == sbit;
}

/* v (zext 结果) 是否只被 BR 作条件使用 (JB/JNB 模式) */
/* 全函数 use 扫描: 检查 v 的使用是否都满足 pred (返回 false = 有不合格使用) */
static bool sbit_all_uses_ok(ISelContext *isel, ValueName v,
                              bool (*pred)(ISelContext*, Instr*, int, int, int),
                              int saddr, int sbit) {
    Func *fn = isel->ctx ? isel->ctx->current_func : NULL;
    if (!fn || !fn->blocks) return true;
    for (Iter it = list_iter(fn->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        List *lists[2] = {b->phis, b->instrs};
        for (int li = 0; li < 2; li++) {
            if (!lists[li]) continue;
            for (Iter jt = list_iter(lists[li]); !iter_end(jt);) {
                Instr *u = iter_next(&jt);
                if (!u || u->op == IROP_NOP) continue;
                for (int k = 0; u->args && k < u->args->len; k++) {
                    if (*(ValueName*)list_get(u->args, k) == v) {
                        if (!pred(isel, u, k, saddr, sbit)) return false;
                    }
                }
            }
        }
    }
    return true;
}

/* sbit load 值的直接使用: 仅 lnot/zext/store 位拷贝合格 (zext→br 由后续层校验) */
/* 常量值解析: ①isels 已处理过的 CONST (value_to_const) ②内联 imm 标签 ③SSA 中 CONST 指令 */
static bool isel_ssa_const_value(ISelContext *isel, ValueName v, int64_t *out) {
    if (v < 0 || !isel || !isel->ctx) return false;
    C251GenContext *ctx = isel->ctx;
    char *k = c251_key(v);
    int64_t *cp = (int64_t*)dict_get(ctx->value_to_const, k);
    free(k);
    if (cp) { *out = *cp; return true; }
    Func *fn = ctx->current_func;
    if (!fn || !fn->blocks) return false;
    for (Iter bit = list_iter(fn->blocks); !iter_end(bit);) {
        Block *b = iter_next(&bit);
        if (!b) continue;
        List *lists[2] = { b->phis, b->instrs };
        for (int li = 0; li < 2; li++) {
            if (!lists[li]) continue;
            for (Iter it = list_iter(lists[li]); !iter_end(it);) {
                Instr *ii = iter_next(&it);
                if (ii && ii->dest == v && ii->op == IROP_CONST) { *out = ii->imm.ival; return true; }
            }
        }
    }
    return false;
}

/* 值 v 的 sbit 布尔链抑制: v 的所有 use 都在布尔链上 (BR/zext/lnot/ne|eq const01)，
 * 且当前块 BR 的 cond 沿同一条链最终到达 sbit LOAD → 该中间值无需物化
 * (BR 侧直接用 JB/JNB 读位)。 */
static bool sbit_bool_chain_suppress(ISelContext *isel, ValueName v) {
    if (v < 0 || !isel || !isel->block_instrs) return false;
    if (!sbit_all_uses_ok(isel, v, sbit_use_branch, 0, -1)) return false;
    Instr *br = NULL;
    for (int i = 0; i < isel->block_instr_count; i++) {
        Instr *ii = isel->block_instrs[i];
        if (ii && ii->op == IROP_BR) { br = ii; break; }
    }
    if (!br) return false;
    ValueName sv = src1_of(br);
    bool passed_v = false;
    for (int depth = 0; depth < 6 && sv >= 0; depth++) {
        if (sv == v) passed_v = true;
        Instr *d = NULL;
        for (int i = 0; i < isel->block_instr_count; i++) {
            Instr *ii = isel->block_instrs[i];
            if (ii && ii->dest == sv) { d = ii; break; }
        }
        if (!d) return false;
        if (d->op == IROP_ZEXT || d->op == IROP_TRUNC || d->op == IROP_SEXT || d->op == IROP_LNOT) {
            if (!d->args || d->args->len < 1) return false;
            sv = *(ValueName*)list_get(d->args, 0);
            continue;
        }
        if (d->op == IROP_NE || d->op == IROP_EQ) {
            if (!sbit_cmp_const01(isel, d)) return false;
            if (!d->args || d->args->len < 1) return false;
            sv = *(ValueName*)list_get(d->args, 0);
            continue;
        }
        if (d->op == IROP_LOAD && d->args && d->args->len > 0) {
            const char *lsym = value_to_addr_lookup(isel->ctx, *(ValueName*)list_get(d->args, 0));
            int lsaddr = 0, lsbit = -1;
            return passed_v && lsym && sfr_lookup(isel->ctx, (char*)lsym, &lsaddr, &lsbit) && lsbit >= 0;
        }
        return false;
    }
    return false;
}

/* 比较指令是否对 sbit 值 (0/1) 与常量 0/1 比较 */
static bool sbit_cmp_const01(ISelContext *isel, Instr *ins) {
    if (!ins) return false;
    int64_t cv = 0; bool has = false;
    ValueName s2 = src2_of(ins);
    if (s2 >= 0 && isel_ssa_const_value(isel, s2, &cv)) has = true;
    if (!has && has_imm_label(ins)) { cv = ins->imm.ival; has = true; }
    return has && (cv == 0 || cv == 1);
}

/* 布尔结果的使用: 仅 BR 条件 (经 zext/lnot/ne/eq 链) 合格 (JB/JNB 模式) */
static bool sbit_use_branch(ISelContext *isel, Instr *u, int k, int saddr, int sbit) {
    if (u->op == IROP_BR && k == 0) return true;
    if ((u->op == IROP_ZEXT || u->op == IROP_LNOT) && k == 0)
        return sbit_all_uses_ok(isel, u->dest, sbit_use_branch, saddr, sbit);
    if ((u->op == IROP_NE || u->op == IROP_EQ) && k == 0 && sbit_cmp_const01(isel, u))
        return sbit_all_uses_ok(isel, u->dest, sbit_use_branch, saddr, sbit);
    return false;
}

/* 取地址符号: 优先 value_to_addr 缓存 (已发射 ADDR), 未命中则扫当前函数
 * SSA 找该值的 ADDR 定义 (ADDR 指令可能在本块稍后才被 isel 发射, 如
 *  中目标 ADDR 排在 XOR 之后). */
static const char* ssa_addr_label_lookup(C251GenContext *ctx, ValueName p) {
    char *sym = value_to_addr_lookup(ctx, p);
    if (sym) return sym;
    Func *fn = ctx ? ctx->current_func : NULL;
    if (!fn || !fn->blocks || p <= 0) return NULL;
    for (Iter bit = list_iter(fn->blocks); !iter_end(bit);) {
        Block *b = iter_next(&bit);
        if (!b || !b->instrs) continue;
        for (Iter it = list_iter(b->instrs); !iter_end(it);) {
            Instr *i = iter_next(&it);
            if (!i || i->dest != p || i->op != IROP_ADDR) continue;
            if (!i->labels || i->labels->len == 0) return NULL;
            const char *l = (const char*)list_get(i->labels, 0);
            if (!l) return NULL;
            return (l[0] == '@') ? l + 1 : l;
        }
    }
    return NULL;
}

static bool sbit_store_target_sbit(C251GenContext *ctx, Instr *st) {
    if (!st || st->op != IROP_STORE || !st->args || st->args->len < 2) return false;
    ValueName p = *(ValueName*)list_get(st->args, 0);
    const char *sym = ssa_addr_label_lookup(ctx, p);
    int a = 0, b = -1;
    return sym && sfr_lookup(ctx, (char*)sym, &a, &b) && b >= 0;
}

static bool sbit_val_const1(ISelContext *isel, Instr *ins, ValueName v) {
    int64_t cv = 0;
    if (v >= 0) {
        if (isel_ssa_const_value(isel, v, &cv)) return cv == 1;
        return false;
    }
    if (ins && has_imm_label(ins)) return ins->imm.ival == 1;
    return false;
}

/* OR/AND 值仅写回 sbit 目标 (存储侧 MOV C; ORL/ANL C; MOV bit,C) */
static bool sbit_use_store_target(ISelContext *isel, Instr *u, int k, int saddr, int sbit) {
    (void)k; (void)saddr; (void)sbit;
    return u->op == IROP_STORE && sbit_store_target_sbit(isel->ctx, u);
}

static bool sbit_use_orand(ISelContext *isel, Instr *u, int k, int saddr, int sbit) {
    if (u->op != IROP_OR && u->op != IROP_AND) return false;
    if (!u->args || u->args->len < 2) return false;
    ValueName a = *(ValueName*)list_get(u->args, 0);
    ValueName b = *(ValueName*)list_get(u->args, 1);
    ValueName other = (k == 0) ? b : a;
    const char *osym = sbit_load_sym(isel, isel->ctx, other);
    int oa = 0, ob = -1;
    if (!osym || !sfr_lookup(isel->ctx, (char*)osym, &oa, &ob) || ob < 0) return false;
    return sbit_all_uses_ok(isel, u->dest, sbit_use_store_target, saddr, sbit);
}

static bool sbit_use_xor1(ISelContext *isel, Instr *u, int k, int saddr, int sbit) {
    if (u->op != IROP_XOR || !u->args || u->args->len < 1) return false;
    ValueName a = *(ValueName*)list_get(u->args, 0);
    ValueName b = (u->args->len >= 2) ? *(ValueName*)list_get(u->args, 1) : -1;
    ValueName other = (k == 0) ? b : a;
    if (!sbit_val_const1(isel, u, other)) return false;
    return sbit_all_uses_ok(isel, u->dest, sbit_use_store_target, saddr, sbit);
}

static bool sbit_use_load(ISelContext *isel, Instr *u, int k, int saddr, int sbit) {
    if (u->op == IROP_LNOT && k == 0) {
        return sbit_all_uses_ok(isel, u->dest, sbit_use_lnot, saddr, sbit);
    }
    if (u->op == IROP_OR || u->op == IROP_AND) {
        return sbit_use_orand(isel, u, k, saddr, sbit);
    }
    if (u->op == IROP_XOR) {
        return sbit_use_xor1(isel, u, k, saddr, sbit);
    }
    if (u->op == IROP_ZEXT && k == 0) {
        return sbit_all_uses_ok(isel, u->dest, sbit_use_branch, saddr, sbit);
    }
    if ((u->op == IROP_NE || u->op == IROP_EQ) && k == 0 && sbit_cmp_const01(isel, u)) {
        if (sbit_all_uses_ok(isel, u->dest, sbit_use_store_target, saddr, sbit)) return true;
        return sbit_all_uses_ok(isel, u->dest, sbit_use_branch, saddr, sbit);
    }
    if (u->op == IROP_STORE && k == 1) {
        /* 位拷贝: store 目标是 sbit → 存储侧 MOV C 重读, load 可抑制 */
        return sbit_store_target_sbit(isel->ctx, u);
    }
    return false;
}

/* lnot 结果的使用: store 目标 sbit (CPL / MOV C; CPL C) 或分支布尔链 (JNB) 合格 */
static bool sbit_use_lnot(ISelContext *isel, Instr *u, int k, int saddr, int sbit) {
    if (u->op == IROP_STORE && k == 1)
        return sbit_store_target_sbit(isel->ctx, u);
    return sbit_use_branch(isel, u, k, saddr, sbit);
}

/* store 前中间表达式抑制: lnot/or/and/xor(…,1) 的来源全是 sbit load 且结果
 * 只写 sbit → 存储侧直接位操作, 无需物化中间值 (省整段字节 load/shift 序列) */
static bool sbit_store_expr_suppress(ISelContext *isel, Instr *ins) {
    if (!isel || !isel->ctx || !ins || ins->dest < 0 || !ins->args) return false;
    if (ins->op != IROP_LNOT && ins->op != IROP_OR && ins->op != IROP_AND
        && ins->op != IROP_XOR && ins->op != IROP_NE && ins->op != IROP_EQ) return false;
    if (!sbit_all_uses_ok(isel, ins->dest, sbit_use_store_target, 0, -1)) return false;
    C251GenContext *ctx = isel->ctx;
    if (ins->op == IROP_NE || ins->op == IROP_EQ) {
        if (!sbit_cmp_const01(isel, ins)) return false;
        ValueName a = *(ValueName*)list_get(ins->args, 0);
        ValueName b = (ins->args->len >= 2) ? *(ValueName*)list_get(ins->args, 1) : -1;
        ValueName src = -1;
        if (sbit_val_const1(isel, ins, b) || sbit_val_const1(isel, ins, a)) {
            src = sbit_val_const1(isel, ins, b) ? a : b;
        } else {
            /* const 0 可能以 CONST 0 或 imm 标签形式 */
            int64_t cv = 0; bool has = false;
            if (b >= 0 && isel_ssa_const_value(isel, b, &cv)) has = true;
            if (!has && has_imm_label(ins)) { cv = ins->imm.ival; has = true; }
            if (!has && a >= 0 && isel_ssa_const_value(isel, a, &cv)) { has = true; src = b; }
            else if (has) src = a;
            if (!has || cv != 0) return false;
        }
        const char *sym = sbit_load_sym(isel, ctx, src);
        int sa = 0, sb = -1;
        return sym && sfr_lookup(ctx, (char*)sym, &sa, &sb) && sb >= 0;
    }
    if (ins->op == IROP_LNOT || ins->op == IROP_XOR) {
        ValueName src = -1;
        if (ins->op == IROP_LNOT) {
            src = *(ValueName*)list_get(ins->args, 0);
        } else {
            ValueName a = *(ValueName*)list_get(ins->args, 0);
            ValueName b = (ins->args->len >= 2) ? *(ValueName*)list_get(ins->args, 1) : -1;
            if (sbit_val_const1(isel, ins, b)) src = a;
            else if (sbit_val_const1(isel, ins, a)) src = b;
            else return false;
        }
        const char *sym = sbit_load_sym(isel, ctx, src);
        int sa = 0, sb = -1;
        return sym && sfr_lookup(ctx, (char*)sym, &sa, &sb) && sb >= 0;
    }
    if (ins->args->len < 2) return false;
    ValueName a = *(ValueName*)list_get(ins->args, 0);
    ValueName b = *(ValueName*)list_get(ins->args, 1);
    const char *sa = sbit_load_sym(isel, ctx, a);
    const char *sb = sbit_load_sym(isel, ctx, b);
    int a1s = 0, a1b = -1, a2s = 0, a2b = -1;
    return sa && sb
        && sfr_lookup(ctx, (char*)sa, &a1s, &a1b) && a1b >= 0
        && sfr_lookup(ctx, (char*)sb, &a2s, &a2b) && a2b >= 0;
}

/* zext 结果的使用: 布尔链消费 (BR 条件) 合格 */
static bool sbit_use_zext(ISelContext *isel, Instr *u, int k, int saddr, int sbit) {
    return sbit_use_branch(isel, u, k, saddr, sbit);
}

/* sfr 整字节 load 值是否只被写回另一 sfr 整字节 (MOV A,src; MOV dst,A):
 * 源/目标均非 sbit 单比特, 且唯一使用为 STORE k==1 到 sfr 整字节。 */
static bool sfr_byte_copy_suppressible(ISelContext *isel, ValueName v, int saddr) {
    (void)saddr;
    if (!isel || !isel->ctx || v <= 0) return false;
    Func *fn = isel->ctx->current_func;
    if (!fn || !fn->blocks) return false;
    int uses = 0;
    for (Iter it = list_iter(fn->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        List *lists[2] = { b->phis, b->instrs };
        for (int li = 0; li < 2; li++) {
            if (!lists[li]) continue;
            for (Iter jt = list_iter(lists[li]); !iter_end(jt);) {
                Instr *u = iter_next(&jt);
                if (!u || u->op == IROP_NOP || !u->args) continue;
                for (int k = 0; k < u->args->len; k++) {
                    if (*(ValueName*)list_get(u->args, k) != v) continue;
                    uses++;
                    if (u->op != IROP_STORE || k != 1) return false;
                    ValueName pp = *(ValueName*)list_get(u->args, 0);
                    char *tsym = value_to_addr_lookup(isel->ctx, pp);
                    int ta = 0, tb = -1;
                    if (!tsym || !sfr_lookup(isel->ctx, tsym, &ta, &tb) || tb >= 0)
                        return false;
                }
            }
        }
    }
    return uses == 1;
}

/* sbit load 值是否全部由位直接模式消费 (抑制 load 物化) */
static bool sbit_load_suppressible(ISelContext *isel, Instr *ld, ValueName v, int saddr, int sbit) {
    int uses = 0;
    Func *fn = isel->ctx ? isel->ctx->current_func : NULL;
    if (!fn || !fn->blocks) return false;
    for (Iter it = list_iter(fn->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (!b) continue;
        List *lists[2] = {b->phis, b->instrs};
        for (int li = 0; li < 2; li++) {
            if (!lists[li]) continue;
            for (Iter jt = list_iter(lists[li]); !iter_end(jt);) {
                Instr *u = iter_next(&jt);
                if (!u || u->op == IROP_NOP || u == ld) continue;
                for (int k = 0; u->args && k < u->args->len; k++) {
                    if (*(ValueName*)list_get(u->args, k) != v) continue;
                    uses++;
                    if (!sbit_use_load(isel, u, k, saddr, sbit)) return false;
                }
            }
        }
    }
    return uses > 0;
}

void isel_block(ISelContext* isel, Block* block) {
    if (!isel || !block) return;
    isel->current_block_id = block->id;

    /* BR 免物化 hint 块级重置（hint 只在块内紧邻有效） */
    isel->br_hint_cond = -1;
    isel->br_hint_ne_skip = -1;

    /* 块本地寄存器模型: 块入口清空所有寄存器绑定 — 跨块值经 def 落槽 (槽权威)
     * 在新块从槽加载; 物理寄存器内容只在本块内可信。
     * 例外 (keep_regs_entry=1): 单前驱且该前驱已发射 → 前驱末尾的寄存器绑定
     * 就是本块入口的真实状态, 延续绑定省掉每个跨块值的槽 load。 */
    if (!isel->keep_regs_entry) {
        if (isel->ctx->value_to_reg) {
            dict_free(isel->ctx->value_to_reg, free);
            isel->ctx->value_to_reg = make_dict(NULL);
        }
        for (int i = 0; i < C251_N_WR; i++) isel->reg_val[i] = -1;
    } else if (isel->pinned_wr && isel->pinned_wr->list) {
        /* 延续状态: 释放区间已结束的 pinned 绑定 */
        for (int wi = 0; wi < C251_N_WR; wi++) {
            ValueName rv = isel->reg_val[wi];
            if (rv < 0) continue;
            char *k = c251_key(rv);
            Pinned *pn = (Pinned*)dict_get(isel->pinned_wr, k);
            free(k);
            if (pn && pn->end < isel->cur_block_index) {
                char *k2 = c251_key(rv);
                dict_remove(isel->ctx->value_to_reg, k2);
                free(k2);
                if (pn->is32 && isel->reg_val[wi ^ 1] == rv) isel->reg_val[wi ^ 1] = -1;
                isel->reg_val[wi] = -1;
            }
        }
    }
    /* 延续状态: 前驱块的非 pinned 绑定若在当前块及后续块/出边 phi 均已无使用
     * (如仅作前驱块内 phi 臂的临时结果), 必须释放, 否则死值占 DR 槽迫使溢出。 */
    if (isel->keep_regs_entry) {
        bool rel[C251_N_WR]; memset(rel, 0, sizeof(rel));
        for (int wi = 0; wi < C251_N_WR; wi++) {
            if (rel[wi]) continue;
            ValueName rv = isel->reg_val[wi];
            if (rv < 0) continue;
            if (value_is_pinned(isel, rv)) continue;
            /* 当前块指令视图在本函数稍后才建立, 这里直接扫 block->instrs */
            bool used_cur = false;
            if (block->instrs) {
                for (Iter jt = list_iter(block->instrs); !iter_end(jt) && !used_cur;) {
                    Instr *u = iter_next(&jt);
                    if (!u || !u->args) continue;
                    for (int k = 0; k < u->args->len; k++)
                        if (*(ValueName*)list_get(u->args, k) == rv) { used_cur = true; break; }
                }
            }
            if (used_cur) continue;
            if (value_used_in_later_blocks(isel, rv, isel->cur_block_index)) continue;
            if (value_used_by_outgoing_phi(isel, rv)) continue;
            bool is32 = value_is_32(isel->ctx, rv);
            if (is32) {
                int o = wi ^ 1;
                if (isel->reg_val[o] == rv) { isel->reg_val[o] = -1; rel[o] = true; }
            }
            isel->reg_val[wi] = -1;
            rel[wi] = true;
            char *k2 = c251_key(rv);
            dict_remove(isel->ctx->value_to_reg, k2);
            free(k2);
        }
    }
    /* 建立本块活跃的 pinned 绑定: phi 值 [start,end] 含 start; 非 phi 值 (start,end] */
    if (isel->pinned_wr && isel->pinned_wr->list) {
        for (Iter pit = list_iter(isel->pinned_wr->list); !iter_end(pit);) {
            DictEntry *pe = iter_next(&pit);
            Pinned *pn = pe ? (Pinned*)pe->val : NULL;
            if (!pn || !pe->key) continue;
            bool active = pn->is_phi
                ? (isel->cur_block_index >= pn->start && isel->cur_block_index <= pn->end)
                : (isel->cur_block_index > pn->start && isel->cur_block_index <= pn->end);
            /* 线性区间可能覆盖未执行定义块的兄弟块; 要求定义块支配当前块 */
            if (active && !isel_def_dominates_block(isel, pn->start, isel->cur_block_index))
                active = false;
            if (!active) continue;
            int v = (int)strtol(pe->key, NULL, 16);
            int wi = pn->wr / 2;
            if (wi < 0 || wi >= C251_N_WR) continue;
            if (pn->is32) {
                int wj = (pn->wr + 2) / 2;
                if (wj < 0 || wj >= C251_N_WR) continue;
                if (isel->reg_val[wi] == v && isel->reg_val[wj] == v) continue;
                if (isel->reg_val[wi] >= 0 && isel->reg_val[wi] != v) force_spill_wr(isel, pn->wr);
                if (isel->reg_val[wj] >= 0 && isel->reg_val[wj] != v) force_spill_wr(isel, pn->wr + 2);
                isel->reg_val[wi] = v;
                isel->reg_val[wj] = v;
            } else {
                if (isel->reg_val[wi] == v) continue;
                if (isel->reg_val[wi] >= 0) force_spill_wr(isel, pn->wr);
                isel->reg_val[wi] = v;
            }
            int *slot = malloc(sizeof(int)); *slot = pn->wr;
            dict_put(isel->ctx->value_to_reg, c251_key(v), slot);
        }
    }

    /* 块标签：L<id>: */
    char lbl[32];
    block_label_name(isel, lbl, sizeof(lbl), block->id);
    isel_emit_label(isel, lbl);

    /* PHI：块首为每个 phi dest 分配 EDATA 槽（边缘拷贝目标）；值在使用处从槽加载 */
    if (block->phis) {
        for (Iter pit = list_iter(block->phis); !iter_end(pit);) {
            Instr *phi = iter_next(&pit);
            if (phi && phi->op == IROP_PHI && phi->dest >= 0) {
                alloc_spill_w(isel, phi->dest);
            }
        }
    }

    /* 构建块指令视图（alloc_wr/死值扫描需要） */
    int n = list_len(block->instrs);
    Instr **arr = malloc(sizeof(Instr*) * (n > 0 ? n : 1));
    int idx = 0;
    for (Iter it = list_iter(block->instrs); !iter_end(it);) {
        arr[idx++] = iter_next(&it);
    }
    isel->block_instrs = arr;
    isel->block_instr_count = idx;
    isel->sbit_sup_n = 0;   /* 每块重置 sbit 抑制集 */
    isel->skip_n = 0;
    /* phis 数组视图 (use 扫描含 phi) */
    Instr **parr = NULL;
    int pn = 0;
    if (block->phis && block->phis->len > 0) {
        parr = malloc(sizeof(Instr*) * block->phis->len);
        for (Iter pit = list_iter(block->phis); !iter_end(pit);) parr[pn++] = iter_next(&pit);
    }
    isel->block_phis = parr;
    isel->block_phi_count = pn;
    isel->temp_protect_cnt = 0;
    memset(isel->temp_busy, 0, sizeof(isel->temp_busy));
    for (int i = 0; i < idx; i++) {
        isel->block_instr_pos = i;
        Instr *dins = arr[i];
        {
            bool skipped = false;
            for (int sk = 0; sk < isel->skip_n; sk++)
                if (isel->skip_instrs[sk] == dins) { skipped = true; break; }
            if (skipped) continue;
        }
        /* sbit 抑制值: LNOT/ZEXT 由 CPL/JNB/JB 位操作重读, 跳过物化 */
        if (dins && (dins->op == IROP_LNOT || dins->op == IROP_ZEXT)
            && sbit_is_suppressed(isel, dins->dest))
            continue;
        isel_instr(isel, arr[i], NULL);
        /* 就地覆盖的 pinned 源: 本指令发射完毕, 解除其寄存器/pinned 绑定 */
        if (isel->inplace_dead_src > 0 && isel->ctx) {
            ValueName dv = (ValueName)isel->inplace_dead_src;
            char *dk = c251_key(dv);
            dict_remove(isel->ctx->value_to_reg, dk);
            if (isel->pinned_wr) dict_remove(isel->pinned_wr, dk);
            free(dk);
            isel->inplace_dead_src = -1;
        }
        /* 本指令借用保护过的 WR 恢复 (逆序 POP) */
        for (int pi = isel->temp_protect_cnt - 1; pi >= 0; pi--) {
            char wb[8]; snprintf(wb, sizeof(wb), "WR%d", isel->temp_protect[pi]);
            isel_emit(isel, "POP", wb, NULL);
            isel->temp_busy[isel->temp_protect[pi] / 2] = 0;
        }
        isel->temp_protect_cnt = 0;
        /* Keil 纪律: global-live 值 def 时立即落槽 (槽权威)。
         * 物理寄存器只是块内缓存; 块间读取一律走槽。
         * 跳过 CONST (value_to_const 优先) 与 PHI (槽由边缘拷贝写)。 */
        if (dins && dins->dest >= 0 && dins->op != IROP_PHI && dins->op != IROP_NOP
            && dins->op != IROP_CONST) {
            char *pk = c251_key(dins->dest);
            Pinned *pn = (Pinned*)dict_get(isel->pinned_wr, pk);
            free(pk);
            if (pn) {
                int r = isel_value_reg(isel->ctx, dins->dest);
                if (r != pn->wr) {
                    char *pk2 = c251_key(dins->dest);
                    dict_remove(isel->pinned_wr, pk2);
                    free(pk2);
                }
            }
        }
        if (dins && dins->dest >= 0 && dins->op != IROP_PHI && dins->op != IROP_NOP
            && dins->op != IROP_CONST
            && is_global_live(isel->global_live, dins->dest)
            && needs_def_spill(isel, dins->dest)) {
            int r = isel_value_reg(isel->ctx, dins->dest);
            if (r >= 0) {
                char *sp = alloc_spill_w(isel, dins->dest);
                if (sp) {
                    if (value_is_32(isel->ctx, dins->dest)) {
                        spill_store32(isel, dins->dest, sp);
                    } else {
                        char wbuf[16]; wr_name(wbuf, sizeof(wbuf), r);
                        isel_emit(isel, "MOV", sp, wbuf);
                    }
                }
            }
        }
    }
    isel->block_instrs = NULL;
    isel->block_phis = NULL;
    isel->block_phi_count = 0;
    free(arr);
    free(parr);
}

/* ---- 中断函数寄存器保存集分析 ----
 * Keil C251 golden (docs/keil_golden; probe isr_psw.c) 只保存 ISR 体内写到的
 * 寄存器，且不保存 PSW/PSW1（除非体内有破坏 CY/OV/AC 或 N/Z 的算术/比较）。
 * 保存/恢复用 PUSH WRj 成对（2B）比两条 PUSH Rm（4B）省一半。 */
static unsigned isr_reg_bits(const char *s) {
    if (!s) return 0;
    if (s[0] == 'A' && s[1] == '\0') return 1u << 11;   /* A = R11 */
    if (s[0] == 'R') {
        char *end; long v = strtol(s + 1, &end, 10);
        if (*end == '\0' && v >= 0 && v <= 31) return 1u << v;
        return 0;
    }
    if (s[0] == 'W' && s[1] == 'R') {
        char *end; long v = strtol(s + 2, &end, 10);
        if (*end == '\0' && v >= 0 && v <= 30 && (v % 2) == 0) return (3u << v);
        return 0;
    }
    if (s[0] == 'D' && s[1] == 'R') {
        char *end; long v = strtol(s + 2, &end, 10);
        if (*end == '\0' && v >= 0 && v <= 60 && (v % 4) == 0) return (0xFu << v);
        return 0;
    }
    return 0;
}

/* 该 asm op 是否写 arg1（目的操作数）；读类/分支/调用/压栈类不写寄存器 */
static bool isr_op_writes_dest(const char *op) {
    static const char *const rd[] = {
        "CMP", "JB", "JNB", "JBC", "JC", "JNC", "JZ", "JNE", "JE", "JLE", "JG",
        "JSL", "JSLE", "JSG", "JSGE", "SJMP", "LJMP", "AJMP", "LCALL", "ECALL",
        "ACALL", "PUSH", "RET", "RETI", "NOP", NULL
    };
    for (int i = 0; rd[i]; i++) if (!strcmp(op, rd[i])) return false;
    return true;
}

/* 该 asm op 是否破坏 PSW(CY/OV/AC/P) / PSW1(N/Z) (sim251: ADD/SUB/CMP/移位
 * 同时写两者; INC/DEC/AND/OR/XOR 只经 logic*_flags 写 PSW1 N/Z) */
static bool isr_op_writes_psw(const char *op) {
    static const char *const fw[] = {
        "CMP", "ADD", "ADDC", "SUB", "SUBB", "MUL", "DIV",
        "SRL", "SLL", "SRA", "RLC", "RRC", NULL
    };
    for (int i = 0; fw[i]; i++) if (!strcmp(op, fw[i])) return true;
    return false;
}
static bool isr_op_writes_psw1(const char *op) {
    if (isr_op_writes_psw(op)) return true;
    static const char *const fw1[] = {
        "INC", "DEC", "ANL", "ORL", "XRL", "MOVZ", "MOVS", NULL
    };
    for (int i = 0; fw1[i]; i++) if (!strcmp(op, fw1[i])) return true;
    return false;
}

static AsmInstr* isr_mk_instr(const char *op, const char *a1) {
    AsmInstr *ai = calloc(1, sizeof(AsmInstr));
    ai->op = strdup(op);
    ai->args = make_list();
    if (a1) list_push(ai->args, strdup(a1));
    return ai;
}

/* 构建跨块值固定寄存器分配 (Pinned)。
 * 仅对不含 32 位值 / CALL 的函数启用 (32 位 DR/ABI 与 pinned 的保存/恢复交互复杂)。
 * 候选: 16 位白名单算术/逻辑/移位/phi; 块级区间着色到 WR 池 (排除 WR10 含 A=R11)。
 * 有回边的函数把区间 end 保守扩到函数末 (块索引区间 != 循环活跃区间)。 */
/* 函数内是否有 CALL 需要 long 内存参数区 (?fn?BYTE) staging (占 DR12 临时):
 * 按被调函数形参表模拟 Keil ABI 寄存器分配, 出现 -3 即需要。未知/间接调用保守需要。 */
static bool ctx_unit_funcs_has_long_memparam(ISelContext *isel, Func *func) {
    if (!isel || !isel->ctx || !func || !func->blocks) return false;
    C251GenContext *ctx = isel->ctx;
    for (int i = 0; i < (int)list_len(func->blocks); i++) {
        Block *b = (Block*)list_get(func->blocks, i);
        if (!b || !b->instrs) continue;
        for (Iter it = list_iter(b->instrs); !iter_end(it);) {
            Instr *ii = iter_next(&it);
            if (!ii || ii->op != IROP_CALL) continue;
            const char *fn = (ii->labels && list_len(ii->labels) > 0)
                ? (const char*)list_get(ii->labels, 0) : NULL;
            if (!fn) return true;
            Func *callee = NULL;
            if (ctx->unit) {
                for (Iter fit = list_iter(ctx->unit->funcs); !iter_end(fit);) {
                    Func *ff = iter_next(&fit);
                    if (ff && ff->name && strcmp(ff->name, fn) == 0) { callee = ff; break; }
                }
            }
            if (!callee) return true;   /* 外部/间接调用: 保守禁用 */
            int used[16]; memset(used, 0, sizeof(used));
            int u8i = 0, u16i = 0, u32i = 0;
            if (callee->param_types) {
                for (Iter pit = list_iter(callee->param_types); !iter_end(pit);) {
                    Ctype *pt = iter_next(&pit);
                    int sz = (pt && pt->size >= 4) ? 4 : ((pt && pt->size > 1) ? 2 : 1);
                    int reg = c251_abi_param_reg(used, sz, &u8i, &u16i, &u32i);
                    if (reg == -3) return true;
                }
            }
        }
    }
    return false;
}

/* v 是否是块 b 自身 phi 的臂值 (自环回边携带值): 这类结果值优先由
 * isel_alloc_dr_inplace 就地复用 phi 固定 DR, 不单独 pin (否则每轮多 MOV) */
static bool value_is_self_phi_arm(Func *f, Block *b, ValueName v) {
    if (!f || !b || v <= 0 || !b->phis) return false;
    char lbl[32]; snprintf(lbl, sizeof(lbl), "block%d", (int)b->id);
    for (Iter pit = list_iter(b->phis); !iter_end(pit);) {
        Instr *ph = iter_next(&pit);
        if (!ph || ph->op != IROP_PHI || !ph->args || !ph->labels) continue;
        int n = ph->args->len;
        if (ph->labels->len < n) n = ph->labels->len;
        for (int k = 0; k < n; k++) {
            ValueName av = *(ValueName*)list_get(ph->args, k);
            const char *l = (const char*)list_get(ph->labels, k);
            if (av == v && l && strcmp(l, lbl) == 0) return true;
        }
    }
    return false;
}

static void build_pinned_regs(ISelContext *isel, Func *func) {
    if (isel->pinned_wr) dict_free(isel->pinned_wr, free);
    isel->pinned_wr = make_dict(NULL);
    isel->dr8_pinned = 0;
    if (!isel || !func || !func->blocks) return;
    int nb = (int)list_len(func->blocks);
    if (nb <= 0) return;
    int maxbid = 0, maxv = 0;
    bool has_wide_or_call = false;
    bool has_call = false;
    bool has_wide_helper = false;
    bool no_byte_ops = !func->is_interrupt;
    if (func->ret_type && func->ret_type->size <= 1) no_byte_ops = false;
    if (func->param_types) {
        for (Iter pit = list_iter(func->param_types); !iter_end(pit);) {
            Ctype *pt = iter_next(&pit);
            if (pt && pt->size <= 1) { no_byte_ops = false; break; }
        }
    }
    for (int i = 0; i < nb; i++) {
        Block *b = (Block*)list_get(func->blocks, i);
        if (!b) continue;
        if ((int)b->id > maxbid) maxbid = (int)b->id;
        if (!b->instrs) continue;
        for (Iter it = list_iter(b->instrs); !iter_end(it);) {
            Instr *ii = iter_next(&it);
            if (!ii) continue;
            if (ii->dest > maxv) maxv = ii->dest;
            /* 只把 32 位标量 (long) 视为 wide; 数组/结构/指针 (size 可 ==4) 不是 */
            if (ii->type && ii->type->size == 4
                && ii->type->type != CTYPE_ARRAY && ii->type->type != CTYPE_STRUCT
                && ii->type->type != CTYPE_PTR) has_wide_or_call = true;
            if (ii->mem_type && ii->mem_type->size == 4
                && ii->mem_type->type != CTYPE_ARRAY && ii->mem_type->type != CTYPE_STRUCT
                && ii->mem_type->type != CTYPE_PTR) has_wide_or_call = true;
            if (ii->op == IROP_CALL) has_call = true;
            if ((ii->op == IROP_MUL || ii->op == IROP_DIV || ii->op == IROP_MOD)
                && ii->type && ii->type->size >= 4) has_wide_helper = true;
            /* DR8 含 A=R11: 任何字节/char 操作都可能隐式写 A → 禁用 DR8 槽 */
            if ((ii->type && ii->type->size <= 1)
                || (ii->mem_type && ii->mem_type->size <= 1)) no_byte_ops = false;
        }
    }
    (void)has_wide_or_call;
    /* 32 位 (DR 对) pinned: 预留 1 个 DR 对 (DR12, 非 ABI 参数区) 给固定 32 位值,
     * DR0/DR4 留给算术/ABI。helper/调用点 save/restore_live_regs_stack 会保存
     * 活 DR 对 (含 pinned) → 跨调用安全; 但 long 内存参数 staging 固定占用 DR12
     * (isel_take_dr avoid {4,0}) → 若某 CALL 需要内存参数则本函数禁用 DR pin。 */
    bool dr_temp_needed = has_call && ctx_unit_funcs_has_long_memparam(isel, func);
    bool dr_pin_ok = has_wide_or_call && !dr_temp_needed;
    /* 第二固定 DR (DR4) 仅用于无 CALL/乘除/逻辑/移位等复杂 32 位运算的简单
     * long 循环函数, 避免与 ABI/helper/临时 DR 运算冲突 */
    bool simple32 = dr_pin_ok;
    for (int i = 0; i < nb && simple32; i++) {
        Block *b = (Block*)list_get(func->blocks, i);
        if (!b || !b->instrs) continue;
        for (Iter it = list_iter(b->instrs); !iter_end(it) && simple32;) {
            Instr *ii = iter_next(&it);
            if (!ii) continue;
            switch (ii->op) {
            case IROP_NOP: case IROP_CONST: case IROP_PARAM: case IROP_PHI:
            case IROP_ADD: case IROP_SUB: case IROP_LOAD: case IROP_STORE:
            case IROP_ADDR: case IROP_OFFSET: case IROP_SEXT: case IROP_ZEXT:
            case IROP_TRUNC: case IROP_JMP: case IROP_BR: case IROP_RET:
            case IROP_EQ: case IROP_NE: case IROP_LT: case IROP_GT:
            case IROP_LE: case IROP_GE:
                break;
            default:
                simple32 = false; break;
            }
        }
    }
    /* 32 位一般分配顺序: 有 helper/用户调用时把长活值放 DR12(/DR8) */
    {
        int n = 0;
        if (has_call || has_wide_helper) {
            isel->dr_alloc_order[n++] = 12;
            if (no_byte_ops) isel->dr_alloc_order[n++] = 8;
            isel->dr_alloc_order[n++] = 4;   /* helper 的 lhs 位: 先占 DR4 */
            isel->dr_alloc_order[n++] = 0;
        } else {
            isel->dr_alloc_order[n++] = 0;
            isel->dr_alloc_order[n++] = 4;
            isel->dr_alloc_order[n++] = 12;
        }
        isel->dr_alloc_n = n;
    }
    isel->param_home_ok = (has_call || has_wide_helper) ? 1 : 0;
    if (nb <= 1) return;   /* 单块函数: 无跨块 pinned 候选, 但 32 位分配顺序已就绪 */
    bool dr_pin2_ok = simple32;
    bool dr8_pin_ok = dr_pin2_ok && no_byte_ops;
    if (maxv <= 0) return;
    int *bid2idx = malloc(sizeof(int) * (maxbid + 1));
    for (int i = 0; i <= maxbid; i++) bid2idx[i] = -1;
    for (int i = 0; i < nb; i++) {
        Block *b = (Block*)list_get(func->blocks, i);
        if (b && (int)b->id >= 0 && (int)b->id <= maxbid) bid2idx[b->id] = i;
    }
    int *defblk = malloc(sizeof(int) * (maxv + 1));
    int *usemax = malloc(sizeof(int) * (maxv + 1));
    for (int v = 0; v <= maxv; v++) { defblk[v] = -1; usemax[v] = -1; }
    for (int i = 0; i < nb; i++) {
        Block *b = (Block*)list_get(func->blocks, i);
        if (!b) continue;
        if (b->instrs) for (Iter it = list_iter(b->instrs); !iter_end(it);) {
            Instr *ii = iter_next(&it);
            if (!ii) continue;
            if (ii->dest >= 0 && ii->dest <= maxv && ii->op != IROP_PHI) defblk[ii->dest] = i;
            /* PHI 指令的 args 是前驱边值, 其使用点在源前驱块 (下方按 labels 源块计入);
             * 这里跳过以免把只进 phi 的入参误算活到 phi 所在块/整函数 */
            if (ii->args && ii->op != IROP_PHI) for (int k = 0; k < ii->args->len; k++) {
                ValueName av = *(ValueName*)list_get(ii->args, k);
                if (av >= 0 && av <= maxv && usemax[av] < i) usemax[av] = i;
            }
        }
        if (b->phis) for (Iter it = list_iter(b->phis); !iter_end(it);) {
            Instr *ph = iter_next(&it);
            if (!ph || ph->op != IROP_PHI || !ph->args || !ph->labels) continue;
            int na = ph->args->len, nl = ph->labels->len;
            for (int k = 0; k < na && k < nl; k++) {
                const char *l = (const char*)list_get(ph->labels, k);
                int pid = -1;
                if (!l || sscanf(l, "block%d", &pid) != 1) continue;
                int pi = (pid >= 0 && pid <= maxbid) ? bid2idx[pid] : -1;
                if (pi < 0) continue;
                ValueName av = *(ValueName*)list_get(ph->args, k);
                if (av >= 0 && av <= maxv && usemax[av] < pi) usemax[av] = pi;
            }
        }
    }
    /* 收集所有回边 (src_idx > tgt_idx): pinned 区间若与循环体索引范围相交,
     * 必须延伸到回边源块 (否则循环体 clobber 寄存器后回到 header 仍假设 pinned 有效) */
    int *be_src = malloc(sizeof(int) * (size_t)(nb > 0 ? nb : 1));
    int *be_tgt = malloc(sizeof(int) * (size_t)(nb > 0 ? nb : 1));
    bool *selfloop = calloc((size_t)(nb > 0 ? nb : 1), sizeof(bool));
    int nbe = 0;
    for (int bi = 0; bi < nb; bi++) {
        Block *b = (Block*)list_get(func->blocks, bi);
        if (!b || !b->instrs) continue;
        Instr *term = NULL;
        for (int k = (int)list_len(b->instrs) - 1; k >= 0; k--) {
            Instr *ii = (Instr*)list_get(b->instrs, k);
            if (!ii || ii->op == IROP_NOP || ii->op == IROP_PHI) continue;
            term = ii; break;
        }
        if (!term || !term->labels) continue;
        for (int k = 0; k < (int)list_len(term->labels); k++) {
            const char *l = (const char*)list_get(term->labels, k);
            int sid = -1;
            if (!l || sscanf(l, "block%d", &sid) != 1) continue;
            int ti = (sid >= 0 && sid <= maxbid) ? bid2idx[sid] : -1;
            if (ti >= 0 && ti == bi) selfloop[bi] = true;
            if (ti >= 0 && ti < bi && nbe < nb) { be_src[nbe] = bi; be_tgt[nbe] = ti; nbe++; }
        }
    }
    bool has_backedge = false;
    for (int i = 0; i < nb && !has_backedge; i++) {
        Block *b = (Block*)list_get(func->blocks, i);
        if (!b || !b->instrs || b->instrs->len == 0) continue;
        Instr *term = (Instr*)list_get(b->instrs, b->instrs->len - 1);
        if (!term || !term->labels) continue;
        for (int k = 0; k < term->labels->len; k++) {
            const char *l = (const char*)list_get(term->labels, k);
            int tid = -1;
            if (!l || sscanf(l, "block%d", &tid) != 1) continue;
            int ti = (tid >= 0 && tid <= maxbid) ? bid2idx[tid] : -1;
            if (ti >= 0 && ti <= i) { has_backedge = true; break; }
        }
    }
    /* 位于回边区间内的块 (嵌套在外层循环中): 其中的自环 phi 携带值不跳过 pin,
     * 否则就地覆盖会在外层回边/后续块被 pin 重新激活时强制溢出 (18_nested_loop) */
    bool *in_backedge = calloc((size_t)(nb > 0 ? nb : 1), sizeof(bool));
    for (int ei = 0; ei < nbe; ei++) {
        for (int k = be_tgt[ei]; k < be_src[ei] && k < nb; k++)
            if (k >= 0) in_backedge[k] = true;
    }
    /* prio: 32 位 pinned 优先级 (高→低): phi/跨回边计算值 > 块内计算值 > LOAD。
     * LOAD 值不 pin 也能在用点直接重读内存 (同价 4B), 而计算值溢出要 store+load
     * (8B) → 寄存器紧张时优先保住计算值 (114_long_keil_abi f4: t 溢出而 c 占 DR)。 */
    typedef struct Cand { int v, s, e, is_phi, is32, prio; } Cand;
    Cand cands[256];
    int nc = 0;
    for (int i = 0; i < nb && nc < 256; i++) {
        Block *b = (Block*)list_get(func->blocks, i);
        if (!b || !b->instrs) continue;
        for (Iter it = list_iter(b->instrs); !iter_end(it);) {
            Instr *d = iter_next(&it);
            if (!d || d->dest <= 0 || d->dest > maxv) continue;
            switch (d->op) {
            case IROP_ADD: case IROP_SUB: case IROP_MUL: case IROP_DIV: case IROP_MOD:
            case IROP_AND: case IROP_OR: case IROP_XOR: case IROP_NEG: case IROP_NOT:
            case IROP_SHL: case IROP_SHR:
            case IROP_PARAM: case IROP_LOAD: case IROP_SEXT: case IROP_ZEXT:
            case IROP_CALL:
                break;
            default:
                continue;
            }
            int sz = (d->type && d->type->size > 0) ? d->type->size : 2;
            if (dr_pin_ok && (sz == 4 || value_is_32(isel->ctx, d->dest))) {
                int s = defblk[d->dest], e = usemax[d->dest];
                if (s < 0 || e <= s) continue;
                for (int ch = 1; ch; ) {
                    ch = 0;
                    for (int ei = 0; ei < nbe; ei++) {
                        if (s <= be_src[ei] && e >= be_tgt[ei] && e < be_src[ei]) {
                            e = be_src[ei]; ch = 1;
                        }
                    }
                }
                if (in_backedge[i] || !value_is_self_phi_arm(func, b, d->dest)) {
                    cands[nc].v = d->dest; cands[nc].s = s; cands[nc].e = e;
                    cands[nc].is_phi = 0; cands[nc].is32 = 1;
                    cands[nc].prio = (d->op == IROP_LOAD) ? 1 : 2;
                    nc++;
                }
                continue;
            }
            if (sz != 2 && sz != 1) continue;
            if (value_is_32(isel->ctx, d->dest)) continue;
            int s = defblk[d->dest], e = usemax[d->dest];
            if (s < 0 || e <= s) continue;
            for (int ch = 1; ch; ) {
                ch = 0;
                for (int ei = 0; ei < nbe; ei++) {
                    if (s <= be_src[ei] && e >= be_tgt[ei] && e < be_src[ei]) {
                        e = be_src[ei]; ch = 1;
                    }
                }
            }
            if (in_backedge[i] || !value_is_self_phi_arm(func, b, d->dest)) {
                cands[nc].v = d->dest; cands[nc].s = s; cands[nc].e = e; cands[nc].is_phi = 0; cands[nc].is32 = 0;
                cands[nc].prio = 0; nc++;
            }
        }
    }
    for (int i = 0; i < nb && nc < 256; i++) {
        Block *b = (Block*)list_get(func->blocks, i);
        if (!b || !b->phis) continue;
        for (Iter it = list_iter(b->phis); !iter_end(it);) {
            Instr *ph = iter_next(&it);
            if (!ph || ph->op != IROP_PHI || ph->dest <= 0 || ph->dest > maxv) continue;
            int sz = (ph->type && ph->type->size > 0) ? ph->type->size : 2;
            if (dr_pin_ok && (sz == 4 || value_is_32(isel->ctx, ph->dest))) {
                int s = i, e = usemax[ph->dest];
                if (e < s) continue;
                for (int ch = 1; ch; ) {
                    ch = 0;
                    for (int ei = 0; ei < nbe; ei++) {
                        if (s <= be_src[ei] && e >= be_tgt[ei] && e < be_src[ei]) {
                            e = be_src[ei]; ch = 1;
                        }
                    }
                }
                if (e <= s) {
                    bool inloop = (e == s && s >= 0 && s < nb)
                        && (selfloop[s] || has_backedge);
                    if (!inloop) continue;
                }
                cands[nc].v = ph->dest; cands[nc].s = s; cands[nc].e = e;
                cands[nc].is_phi = 1; cands[nc].is32 = 1; cands[nc].prio = 3; nc++;
                continue;
            }
            if (sz != 2 && sz != 1) continue;
            if (value_is_32(isel->ctx, ph->dest)) continue;
            int s = i, e = usemax[ph->dest];
            if (e < s) continue;                 /* 完全无使用 → 不 pin */
            for (int ch = 1; ch; ) {
                ch = 0;
                for (int ei = 0; ei < nbe; ei++) {
                    if (s <= be_src[ei] && e >= be_tgt[ei] && e < be_src[ei]) {
                        e = be_src[ei]; ch = 1;
                    }
                }
            }
            if (e <= s) {
                bool inloop = (e == s && s >= 0 && s < nb)
                    && (selfloop[s] || has_backedge);
                if (!inloop) continue;
            }
            cands[nc].v = ph->dest; cands[nc].s = s; cands[nc].e = e; cands[nc].is_phi = 1; cands[nc].is32 = 0;
            cands[nc].prio = 0; nc++;
        }
    }
    /* WR 池: 含 32 位值的函数只用 WR8 (不属于任何可分配 DR 对 {0,4,12} 的成员,
     * 不会导致 DR 对耗尽/force spill pinned); 纯 16 位函数用 7 个 WR (排除 WR10 含 A) */
    /* helper (?C?SIDIV16/?C?LMUL) 主要破坏 WR4/WR6；长期循环值优先放到
     * WR12/WR14/WR0/WR2，调用点只需把实参搬入 WR4/WR6，避免 PUSH/POP。 */
    static const int wrpool_16[7] = { 12, 14, 0, 2, 8, 4, 6 };
    /* 无字节操作时 WR10 (R10:R11, R11==A) 也能当 pinned 槽 (Keil 同样用 WR10
     * 存局部): A 只被字节/位操作隐式写, 无字节操作时安全 */
    static const int wrpool_16_noA[8] = { 12, 14, 0, 2, 8, 10, 4, 6 };
    static const int wrpool_wide[1] = { 8 };
    const int *wrpool = has_wide_or_call ? wrpool_wide
                      : (no_byte_ops ? wrpool_16_noA : wrpool_16);
    int npool = has_wide_or_call ? 1 : (no_byte_ops ? 8 : 7);
    if (dr8_pin_ok) npool = 0;   /* WR8 让给 DR8 的 32 位 pinned 槽 */
    int wr_end[8];
    for (int k = 0; k < 8; k++) wr_end[k] = -1;
    int pin_end_global = -1;
    (void)has_backedge;
    const char *plim = cc_getenv("PIN_MAX");
    int pin_max = plim ? atoi(plim) : 24;
    if (has_wide_or_call) pin_max = 1;
    /* 同时活跃的 pinned WR 上限: 至少留 3 个暂存 WR 供块内表达式求值,
     * 否则 7 个 WR 全被跨块值钉死, 每个临时都要 PUSH/POP (0041-queen chk)。 */
    const char *pres = cc_getenv("PIN_RESERVE");
    int pin_reserve = pres ? atoi(pres) : 3;
    int pin_active_cap = (pin_reserve < 0) ? npool : npool - pin_reserve;
    if (pin_active_cap < 1) pin_active_cap = 1;
    const char *plim32 = cc_getenv("PIN_DR_MAX");
    int pin_max32 = plim32 ? atoi(plim32)
                           : (dr8_pin_ok ? 2 : (dr_pin2_ok ? 2 : 1));
    if (!dr_pin_ok) pin_max32 = 0;
    /* PARAM 候选优先固定到其 ABI 入口寄存器 (省入口 MOV pin,reg) */
    int *pref_wr = malloc(sizeof(int) * (size_t)(maxv + 1));
    for (int v = 0; v <= maxv; v++) pref_wr[v] = -1;
    {
        int pus[16]; memset(pus, 0, sizeof(pus));
        int pu8 = 0, pu16 = 0, pu32 = 0;
        int pidx = 0;
        for (int bi = 0; bi < nb; bi++) {
            Block *pb = (Block*)list_get(func->blocks, bi);
            if (!pb || !pb->instrs) continue;
            for (Iter pit = list_iter(pb->instrs); !iter_end(pit);) {
                Instr *pi = iter_next(&pit);
                if (!pi || pi->op != IROP_PARAM || pi->dest < 0 || pi->dest > maxv) continue;
                int psz = (pi->type && pi->type->size > 0) ? pi->type->size : 2;
                if (func->param_types && pidx < (int)list_len(func->param_types)) {
                    Ctype *pt = (Ctype*)list_get(func->param_types, pidx);
                    if (pt) psz = (pt->size >= 4) ? 4 : ((pt->size > 1) ? 2 : 1);
                }
                int reg = c251_abi_param_reg(pus, psz, &pu8, &pu16, &pu32);
                if (reg >= 0 && reg <= 14 && (reg % 2) == 0 && reg != 10)
                    pref_wr[pi->dest] = reg;
                else if (reg == -3)
                    pref_wr[pi->dest] = -3;   /* 内存参数区 (?fn?BYTE): 可随时重读 */
                pidx++;
            }
        }
    }
    /* 内存参数区形参等价于一次 LOAD (用点直接重读同价 4B) → 让位给计算值 */
    for (int i = 0; i < nc; i++) {
        if (!cands[i].is32 || cands[i].is_phi) continue;
        if (cands[i].v >= 0 && cands[i].v <= maxv && pref_wr[cands[i].v] == -3)
            cands[i].prio = 1;
    }
    /* 候选排序放在 pref_wr/prio 定稿之后 (32 位按 prio 降序, 16 位保持稳定序) */
    for (int i = 1; i < nc; i++) {
        Cand t = cands[i]; int j = i - 1;
        while (j >= 0) {
            bool before = false;
            if (cands[j].is32 && t.is32) {
                if (cands[j].prio != t.prio) before = cands[j].prio < t.prio;
                else before = cands[j].s > t.s;
            } else {
                before = cands[j].s > t.s;   /* 16 位保持原稳定序 (non-phi 先) */
            }
            if (!before) break;
            cands[j + 1] = cands[j]; j--;
        }
        cands[j + 1] = t;
    }
    if (getenv("C251_DBG_PIN")) {
        fprintf(stderr, "[pin] func=%s nc=%d dr_pin_ok=%d ndrpool=%d dr8=%d pin2=%d\n",
                func->name ? func->name : "?", nc, dr_pin_ok,
                dr8_pin_ok ? 2 : (dr_pin2_ok ? 2 : 1), dr8_pin_ok, dr_pin2_ok);
        for (int i = 0; i < nc; i++)
            fprintf(stderr, "  cand v%d s=%d e=%d phi=%d is32=%d prio=%d pref=%d\n",
                    cands[i].v, cands[i].s, cands[i].e, cands[i].is_phi,
                    cands[i].is32, cands[i].prio,
                    (cands[i].v >= 0 && cands[i].v <= maxv) ? pref_wr[cands[i].v] : -9);
    }
    int pin_count = 0, pin_count32 = 0;
    /* 32 位 pinned 池顺序: 先占 DR8 (不在临时池 {0,4,12} 内, 不挤占临时寄存器),
     * 再占 DR12。临时池必须至少留 2 对: 32 位二元运算需要 dest + src2 两个 DR,
     * 留不够时 isel_temp_dr 只能强制 unpin 活值 —— 已发射块仍按旧绑定读寄存器,
     * 边拷贝又只写槽, 生成静默错码 (long 用例 -O0 错值根因)。 */
    int drpool[4] = { 12, 8, 4, 0 };
    int dr_end[4] = { -1, -1, -1, -1 };
    int ndrpool = dr8_pin_ok ? 2 : (dr_pin2_ok ? 2 : 1);
    if (plim32 && atoi(plim32) > 1 && !dr_pin2_ok) ndrpool = 1;
    for (int i = 0; i < nc; i++) {
        if (cands[i].is32) {
            if (!dr_pin_ok || pin_count32 >= pin_max32) continue;
            for (int k = 0; k < ndrpool; k++) {
                if (dr_end[k] >= 0 && !(dr_end[k] < cands[i].s)) continue;
                Pinned *pn = malloc(sizeof(Pinned));
                pn->wr = drpool[k]; pn->start = cands[i].s; pn->end = cands[i].e;
                pn->is_phi = cands[i].is_phi; pn->is32 = 1;
                dict_put(isel->pinned_wr, c251_key(cands[i].v), pn);
                if (pn->wr == 8) isel->dr8_pinned = 1;
                dr_end[k] = cands[i].e;
                pin_count32++;
                break;
            }
            continue;
        }
        if (pin_count >= pin_max) continue;
        int order2[8]; int nord2 = 0;
        if (pref_wr[cands[i].v] >= 0) {
            for (int k = 0; k < npool; k++)
                if (wrpool[k] == pref_wr[cands[i].v]) { order2[nord2++] = k; break; }
        }
        for (int k = 0; k < npool; k++) {
            bool dup = false;
            for (int q = 0; q < nord2; q++) if (order2[q] == k) dup = true;
            if (!dup) order2[nord2++] = k;
        }
        /* 活跃 pinned 数已达上限 → 放弃本候选 (留暂存寄存器) */
        {
            int active = 0;
            for (int k = 0; k < npool; k++)
                if (wr_end[k] >= cands[i].s) active++;
            if (active >= pin_active_cap) continue;
        }
        for (int oi = 0; oi < nord2; oi++) {
            int k = order2[oi];
            if (wr_end[k] < cands[i].s || pin_end_global >= 0) {
                if (pin_end_global >= 0 && wr_end[k] >= 0) continue;
                Pinned *pn = malloc(sizeof(Pinned));
                pn->wr = wrpool[k]; pn->start = cands[i].s; pn->end = cands[i].e;
                pn->is_phi = cands[i].is_phi; pn->is32 = 0;
                dict_put(isel->pinned_wr, c251_key(cands[i].v), pn);
                wr_end[k] = cands[i].e;
                pin_count++;
                break;
            }
        }
    }
    free(pref_wr);
    free(be_src); free(be_tgt); free(selfloop); free(in_backedge);
    free(bid2idx); free(defblk); free(usemax);
}

/* 最小重排: 保持 SSA 块原列表顺序 (fallthrough/布局最优), 仅当某块使用的值
 * 定义在列表中尚未发射的块 (支配者被后置: 优化 pass 重组 CFG 后块序 ≠ 支配序)
 * 时, 先把其定义块 DFS 提前。保证 isel 单遍发射时 def 先于 use (phi 边拷贝/跨块值)。 */
typedef struct BlkOrderCtx {
    Func *f;
    Block **blks;
    int n;
    int *defblock;      /* value -> block index (-1) */
    int maxv;
    int *state;         /* 0=未访问 1=访问中 2=已输出 */
    List *out;
} BlkOrderCtx;

static int bo_find_block_idx(Func *f, int id) {
    int k = 0;
    for (Iter it = list_iter(f->blocks); !iter_end(it);) {
        Block *b = iter_next(&it);
        if (b && (int)b->id == id) return k;
        k++;
    }
    return -1;
}

static void bo_visit(BlkOrderCtx *c, int bi) {
    if (!c || bi < 0 || bi >= c->n || c->state[bi] != 0) return;
    c->state[bi] = 1;
    Block *b = c->blks[bi];
    if (b && b->instrs) {
        for (Iter it = list_iter(b->instrs); !iter_end(it);) {
            Instr *ii = iter_next(&it);
            if (!ii || ii->op == IROP_NOP || ii->op == IROP_PHI || !ii->args) continue;
            for (int k = 0; k < ii->args->len; k++) {
                ValueName av = *(ValueName*)list_get(ii->args, k);
                if (av > 0 && av <= c->maxv) {
                    int db = c->defblock[av];
                    if (db >= 0 && db != bi && c->state[db] == 0) bo_visit(c, db);
                }
            }
        }
        /* 出边 phi 拷贝读取的源值 (label == 当前块) */
        Instr *term = NULL;
        for (int i = (int)list_len(b->instrs) - 1; i >= 0; i--) {
            Instr *ii = (Instr*)list_get(b->instrs, i);
            if (!ii || ii->op == IROP_NOP || ii->op == IROP_PHI) continue;
            term = ii; break;
        }
        if (term && term->labels) {
            char predlbl[32]; snprintf(predlbl, sizeof(predlbl), "block%d", (int)b->id);
            for (int li = 0; li < (int)list_len(term->labels); li++) {
                const char *l = (const char*)list_get(term->labels, li);
                int sid = -1;
                if (!l || sscanf(l, "block%d", &sid) != 1) continue;
                Block *sb = NULL;
                for (int j = 0; j < c->n; j++) if (c->blks[j] && (int)c->blks[j]->id == sid) { sb = c->blks[j]; break; }
                if (!sb || !sb->phis) continue;
                for (Iter pit = list_iter(sb->phis); !iter_end(pit);) {
                    Instr *ph = iter_next(&pit);
                    if (!ph || ph->op != IROP_PHI || !ph->args || !ph->labels) continue;
                    for (int k = 0; k < (int)list_len(ph->labels) && k < (int)list_len(ph->args); k++) {
                        const char *pl = (const char*)list_get(ph->labels, k);
                        if (!pl || strcmp(pl, predlbl) != 0) continue;
                        ValueName av = *(ValueName*)list_get(ph->args, k);
                        if (av > 0 && av <= c->maxv) {
                            int db = c->defblock[av];
                            if (db >= 0 && db != bi && c->state[db] == 0) bo_visit(c, db);
                        }
                    }
                }
            }
        }
    }
    c->state[bi] = 2;
    list_push(c->out, b);
}

static void isel_reorder_blocks_minimal(Func *func) {
    if (!func || !func->blocks || list_len(func->blocks) <= 1) return;
    int n = (int)list_len(func->blocks);
    Block **blks = malloc(sizeof(Block*) * (size_t)n);
    int maxv = 0;
    int maxbid = 0;
    for (int i = 0; i < n; i++) {
        blks[i] = (Block*)list_get(func->blocks, i);
        Block *b = blks[i];
        if (!b) continue;
        if ((int)b->id > maxbid) maxbid = (int)b->id;
        if (b->instrs) for (Iter it = list_iter(b->instrs); !iter_end(it);) {
            Instr *ii = iter_next(&it);
            if (ii && ii->dest > maxv) maxv = ii->dest;
        }
        if (b->phis) for (Iter it = list_iter(b->phis); !iter_end(it);) {
            Instr *ii = iter_next(&it);
            if (ii && ii->dest > maxv) maxv = ii->dest;
        }
    }
    int *defblock = malloc(sizeof(int) * ((size_t)maxv + 1));
    for (int v = 0; v <= maxv; v++) defblock[v] = -1;
    for (int i = 0; i < n; i++) {
        Block *b = blks[i];
        if (!b) continue;
        if (b->phis) for (Iter it = list_iter(b->phis); !iter_end(it);) {
            Instr *ii = iter_next(&it);
            if (ii && ii->dest > 0 && ii->dest <= maxv) defblock[ii->dest] = i;
        }
        if (b->instrs) for (Iter it = list_iter(b->instrs); !iter_end(it);) {
            Instr *ii = iter_next(&it);
            if (ii && ii->dest > 0 && ii->dest <= maxv && ii->op != IROP_PHI)
                defblock[ii->dest] = i;
        }
    }
    BlkOrderCtx c;
    c.f = func; c.blks = blks; c.n = n; c.defblock = defblock;
    c.maxv = maxv; c.state = calloc((size_t)n, sizeof(int));
    c.out = make_list();
    /* 从 entry 优先, 其余按原列表顺序 */
    int entry_idx = 0;
    if (func->entry) {
        for (int i = 0; i < n; i++) if (blks[i] == func->entry) { entry_idx = i; break; }
    }
    if (entry_idx != 0 && blks[entry_idx]) bo_visit(&c, entry_idx);
    for (int i = 0; i < n; i++) bo_visit(&c, i);
    if ((int)list_len(c.out) == n) {
        /* 替换块列表 (仅释放旧节点) */
        ListNode *nd = func->blocks->head;
        while (nd) { ListNode *nx = nd->next; free(nd); nd = nx; }
        free(func->blocks);
        func->blocks = c.out;
    } else {
        ListNode *nd = c.out->head;
        while (nd) { ListNode *nx = nd->next; free(nd); nd = nx; }
        free(c.out);
    }
    free(blks); free(defblock); free(c.state);
}

void isel_function(C251GenContext* ctx, Func* func) {
    if (!ctx || !func) return;
    isel_reorder_blocks_minimal(func);
    if (ctx->value_to_reg) { dict_free(ctx->value_to_reg, free); ctx->value_to_reg = make_dict(NULL); }
    if (ctx->value_to_const) { dict_free(ctx->value_to_const, free); ctx->value_to_const = make_dict(NULL); }
    if (ctx->value_to_addr) { dict_free(ctx->value_to_addr, free); ctx->value_to_addr = make_dict(NULL); }
    if (ctx->value_to_off) { dict_free(ctx->value_to_off, free); ctx->value_to_off = make_dict(NULL); }
    /* value_to_spill 跨函数保留（EDATA 槽可复用；槽符号持续有效） */
    ctx->label_counter = 0;   /* 每函数重置寄存器分配计数器（多函数编译必需） */

    /* 预填 value_type: 全部 instr/phi 的 dest 类型在建块前入表。
     * 否则边缘拷贝 (emit_phi_copies 在块末执行) 为 phi dest 分配溢出槽时
     * 还没有类型 → value_is_32 默认 16 位 → 32 位 phi 只拿到 2 字节槽, 与下一个
     * 槽的 +2 字互相覆盖 (113_long_abi mix 的 long phi 根因)。 */
    for (Iter pbit = list_iter(func->blocks); !iter_end(pbit);) {
        Block *pb = iter_next(&pbit);
        if (!pb) continue;
        if (pb->phis) {
            for (Iter pit = list_iter(pb->phis); !iter_end(pit);) {
                Instr *pi = iter_next(&pit);
                if (pi && pi->dest >= 0 && pi->type)
                    dict_put(ctx->value_type, c251_key(pi->dest), pi->type);
            }
        }
        if (pb->instrs) {
            for (Iter iit = list_iter(pb->instrs); !iter_end(iit);) {
                Instr *ii = iter_next(&iit);
                if (ii && ii->dest >= 0 && ii->type)
                    dict_put(ctx->value_type, c251_key(ii->dest), ii->type);
            }
        }
    }

    /* 预扫描跨块活值（死值释放的安全边界） */
    Dict *global_live = compute_global_live(func);

    int sec_idx = obj_find_or_add_section(ctx->obj, "?PR?", SEC_CODE, 1);
    Section* sec = obj_get_section(ctx->obj, sec_idx);
    int flags = SYM_FLAG_GLOBAL;
    obj_add_symbol(ctx->obj, func->name, SYM_FUNC, sec_idx, sec->size, 0, flags);
    ctx->current_func = func;

    /* 预扫描常量（phi 参数可能是 BR 后死代码位置的 CONST，指令处理顺序不可靠） */
    for (Iter pbit = list_iter(func->blocks); !iter_end(pbit);) {
        Block *pb = iter_next(&pbit);
        if (!pb) continue;
        for (Iter piit = list_iter(pb->instrs); !iter_end(piit);) {
            Instr *pi = iter_next(&piit);
            if (pi && pi->op == IROP_CONST && pi->dest >= 0) {
                char *pk = c251_key(pi->dest);
                if (!dict_get(ctx->value_to_const, pk)) {
                    int64_t *cv = malloc(sizeof(int64_t)); *cv = pi->imm.ival;
                    dict_put(ctx->value_to_const, pk, cv);
                } else { free(pk); }
            }
        }
    }

    ISelContext isel = {0};
    isel.ctx = ctx;
    isel.sec = sec;
    isel.label_counter = 0;
    isel.next_wr = 0;
    for (int i = 0; i < C251_N_WR; i++) isel.reg_val[i] = -1;
    isel.global_live = global_live;
    isel.block_map = make_dict(NULL);
    isel.spill_vals = make_list();
    isel.pinned_wr = NULL;
    isel.cur_block_index = 0;
    isel.partner_free = 0;
    isel.inplace_dead_src = -1;
    /* 构建块支配矩阵 (pinned 激活按支配性过滤; 块布局不再限于原顺序) */
    {
        int nb = (int)list_len(func->blocks);
        Block **barr = malloc(sizeof(Block*) * (size_t)(nb > 0 ? nb : 1));
        for (int i = 0; i < nb; i++) barr[i] = (Block*)list_get(func->blocks, i);
        unsigned char *pred = calloc((size_t)nb * (size_t)(nb > 0 ? nb : 1), 1);
        for (int i = 0; i < nb; i++) {
            Block *b = barr[i];
            if (!b || !b->instrs) continue;
            Instr *term = NULL;
            for (int k = (int)list_len(b->instrs) - 1; k >= 0; k--) {
                Instr *ii = (Instr*)list_get(b->instrs, k);
                if (!ii || ii->op == IROP_NOP || ii->op == IROP_PHI) continue;
                term = ii; break;
            }
            if (!term || !term->labels) continue;
            for (int k = 0; k < (int)list_len(term->labels); k++) {
                const char *l = (const char*)list_get(term->labels, k);
                int sid = -1;
                if (!l || sscanf(l, "block%d", &sid) != 1) continue;
                for (int j = 0; j < nb; j++) {
                    if (barr[j] && (int)barr[j]->id == sid) { pred[(size_t)j * (size_t)nb + (size_t)i] = 1; break; }
                }
            }
        }
        unsigned char *dom = NULL;
        int entry = 0;
        for (int i = 0; i < nb; i++) if (barr[i] == func->entry) { entry = i; break; }
        if (nb > 0) {
            dom = malloc((size_t)nb * (size_t)nb);
            for (int i = 0; i < nb; i++)
                for (int j = 0; j < nb; j++)
                    dom[(size_t)i * (size_t)nb + (size_t)j] = (i == entry) ? (unsigned char)(j == entry) : 1;
            int guards = 0, ch = 1;
            while (ch && guards++ < 100) {
                ch = 0;
                for (int i = 0; i < nb; i++) {
                    if (i == entry) continue;
                    int np = 0;
                    for (int p = 0; p < nb; p++) if (pred[(size_t)i * (size_t)nb + (size_t)p]) np++;
                    for (int j = 0; j < nb; j++) {
                        unsigned char v = (j == i) ? 1 : 1;
                        if (j != i && np > 0) {
                            v = 1;
                            for (int p = 0; p < nb && v; p++) {
                                if (!pred[(size_t)i * (size_t)nb + (size_t)p]) continue;
                                if (!dom[(size_t)p * (size_t)nb + (size_t)j]) v = 0;
                            }
                        }
                        if (v != dom[(size_t)i * (size_t)nb + (size_t)j]) {
                            dom[(size_t)i * (size_t)nb + (size_t)j] = v; ch = 1;
                        }
                    }
                }
            }
        }
        isel.dom_blk = dom;
        isel.dom_n = nb;
        free(pred);
        free(barr);
    }
    build_pinned_regs(&isel, func);
    isel.ret_vals = make_dict(NULL);
    for (Iter rbit = list_iter(func->blocks); !iter_end(rbit);) {
        Block *rb = iter_next(&rbit);
        if (!rb || !rb->instrs) continue;
        for (Iter rit = list_iter(rb->instrs); !iter_end(rit);) {
            Instr *ri = iter_next(&rit);
            if (!ri || ri->op != IROP_RET || !ri->args || ri->args->len < 1) continue;
            ValueName rv = *(ValueName*)list_get(ri->args, 0);
            if (rv > 0) dict_put(isel.ret_vals, c251_key(rv), (void*)1);
        }
    }
    /* Keil ABI 参数分配状态（每函数重置） */
    isel.temp_protect_cnt = 0;
    memset(isel.temp_busy, 0, sizeof(isel.temp_busy));
    isel.param_counter = 0;
    memset(isel.param_used, 0, sizeof(isel.param_used));
    isel.param_u8i = 0;
    isel.param_u16i = 0;
    isel.param_u32i = 0;
    /* 预计算全部参数的 ABI 寄存器表（声明序；PARAM 指令查表消费，保证与调用方装载同序） */
    isel.param_abi_count = 0;
    isel.param_abi_nbytes = 0;
    int pcumoff = 0;
    if (func->param_types) {
        for (Iter pit = list_iter(func->param_types); !iter_end(pit);) {
            Ctype *pt = iter_next(&pit);
            int psz = (pt && pt->size >= 4) ? 4 : ((pt && pt->size > 1) ? 2 : 1);
            int preg = c251_abi_param_reg(isel.param_used, psz, &isel.param_u8i, &isel.param_u16i, &isel.param_u32i);
            int idx = isel.param_abi_count;
            isel.param_abi_reg[idx] = preg;
            isel.param_abi_sz[idx] = psz;
            isel.param_abi_off[idx] = pcumoff;   /* 声明序字节和 (Keil ?fn?BYTE 偏移) */
            pcumoff += psz;
            isel.param_abi_count++;
            if (preg >= 0) {
                isel.param_abi_bytes[isel.param_abi_nbytes++] = preg;
                if (psz > 1) isel.param_abi_bytes[isel.param_abi_nbytes++] = preg + 1;
                if (psz >= 4) {
                    isel.param_abi_bytes[isel.param_abi_nbytes++] = preg + 2;
                    isel.param_abi_bytes[isel.param_abi_nbytes++] = preg + 3;
                }
            }
            if (isel.param_abi_count >= 16) break;
        }
    }
    for (Iter bit = list_iter(func->blocks); !iter_end(bit);) {
        Block *blk = iter_next(&bit);
        char key[32]; snprintf(key, sizeof(key), "%d", blk->id);
        dict_put(isel.block_map, strdup(key), blk);  /* dict_put 不复制 key，必须 strdup */
    }

    /* 函数标签 */
    char label[256];
    snprintf(label, sizeof(label), "_%s:", func->name);
    isel_emit(&isel, label, NULL, NULL);

    /* 中断函数 PUSH/POP 不在这里发：函数体生成完后按"体内实际写入的寄存器集合"
     * 统一插入（Keil golden 只保存用到的寄存器；PUSH WR 成对 2B）。此处只记录
     * 函数体起始锚点（函数标签之后的第一个节点）。 */
    ListNode *isr_anchor = NULL;
    if (func->is_interrupt) {
        isr_anchor = isel.sec->asminstrs ? isel.sec->asminstrs->tail : NULL;
    }

    /* main: 初始化 SP 到 EDATA 高位 (Keil STARTUP 行为; 避免 RET 弹栈到寄存器区 0x07,
     * 也避免 WR6/R7 返回值污染 SP=7 的栈导致 sim251 ret_mismatch) */
    if (func->name && strcmp(func->name, "main") == 0) {
        isel_emit(&isel, "MOV", "SP", "#0xDF");
    }

    for (int bi = 0; bi < (int)list_len(func->blocks); bi++) {
        Block *block = (Block*)list_get(func->blocks, bi);
        if (!block) continue;
        /* fallthrough 优化：告知 isel 下一发射块 id（目标紧跟时省 SJMP/反转条件） */
        isel.next_block_id = (bi + 1 < (int)list_len(func->blocks))
            ? (int)((Block*)list_get(func->blocks, bi + 1))->id : -1;
        isel.cur_block_index = bi;
        /* 单前驱且前驱已发射 → 延续前驱的寄存器绑定 (省跨块槽 load) */
        isel.keep_regs_entry = 0;
        if (block->preds && block->preds->len == 1 && bi > 0) {
            Block *p = (Block*)list_get(block->preds, 0);
            /* 仅当前驱就是紧邻前一发射块时, 发射器 reg_val 才等于该边入口状态;
             * 非紧密布局(块重排后)必须清空 reg 缓存, 由槽重载 */
            if (p && (Block*)list_get(func->blocks, bi - 1) == p)
                isel.keep_regs_entry = 1;
        }
        isel_block(&isel, block);
    }

    /* 中断函数：按体内写到的寄存器插入 prolog PUSH 与每个 RETI 前 epilog POP。
     * 扫描范围 = isr_anchor 之后本函数生成的全部 asm 指令。 */
    if (func->is_interrupt && sec && sec->asminstrs) {
        List *L = sec->asminstrs;
        unsigned mask = 0;
        bool flag_psw = false, flag_psw1 = false, has_call = false;
        for (ListNode *nd = isr_anchor ? isr_anchor->next : L->head; nd; nd = nd->next) {
            AsmInstr *ai = (AsmInstr*)nd->elem;
            if (!ai || !ai->op) continue;
            if (!strcmp(ai->op, "LCALL") || !strcmp(ai->op, "ECALL")) { has_call = true; continue; }
            if (isr_op_writes_psw(ai->op)) flag_psw = true;
            if (isr_op_writes_psw1(ai->op)) flag_psw1 = true;
            if (!isr_op_writes_dest(ai->op)) continue;
            if (ai->args && list_len(ai->args) > 0)
                mask |= isr_reg_bits((const char*)list_get(ai->args, 0));
        }
        if (has_call) { mask = 0xFFFFFFFFu; flag_psw = true; flag_psw1 = true; }
        /* prolog PUSH: 仅保存被体内实际写入的 PSW/PSW1, 然后寄存器 0..15 */
        ListNode *ins_pos = isr_anchor ? isr_anchor->next : L->head;
        if (flag_psw) list_insert_before(L, ins_pos, isr_mk_instr("PUSH", "0xD0"));
        if (flag_psw1) list_insert_before(L, ins_pos, isr_mk_instr("PUSH", "0xD1"));
        for (int r = 0; r < 32; r += 2) {
            bool lo = (mask & (1u << r)) != 0;
            bool hi = (mask & (1u << (r + 1))) != 0;
            if (lo && hi) {
                char wb[8]; snprintf(wb, sizeof(wb), "WR%d", r);
                list_insert_before(L, ins_pos, isr_mk_instr("PUSH", wb));
            } else if (lo) {
                char rn[8]; snprintf(rn, sizeof(rn), "R%d", r);
                list_insert_before(L, ins_pos, isr_mk_instr("PUSH", rn));
            } else if (hi) {
                char rn[8]; snprintf(rn, sizeof(rn), "R%d", r + 1);
                list_insert_before(L, ins_pos, isr_mk_instr("PUSH", rn));
            }
        }
        /* epilog POP: 插在每个 RETI 之前, 顺序与 PUSH 完全镜像 */
        for (ListNode *nd = isr_anchor ? isr_anchor->next : L->head; nd; ) {
            ListNode *nx = nd->next;
            AsmInstr *ai = (AsmInstr*)nd->elem;
            if (ai && ai->op && !strcmp(ai->op, "RETI")) {
                for (int r = 30; r >= 0; r -= 2) {
                    bool lo = (mask & (1u << r)) != 0;
                    bool hi = (mask & (1u << (r + 1))) != 0;
                    if (lo && hi) {
                        char wb[8]; snprintf(wb, sizeof(wb), "WR%d", r);
                        list_insert_before(L, nd, isr_mk_instr("POP", wb));
                    } else if (hi) {
                        char rn[8]; snprintf(rn, sizeof(rn), "R%d", r + 1);
                        list_insert_before(L, nd, isr_mk_instr("POP", rn));
                    } else if (lo) {
                        char rn[8]; snprintf(rn, sizeof(rn), "R%d", r);
                        list_insert_before(L, nd, isr_mk_instr("POP", rn));
                    }
                }
                if (flag_psw1) list_insert_before(L, nd, isr_mk_instr("POP", "0xD1"));
                if (flag_psw) list_insert_before(L, nd, isr_mk_instr("POP", "0xD0"));
            }
            nd = nx;
        }
    }

    free(isel.dom_blk);
    dict_free(isel.block_map, NULL);
    if (isel.spill_vals) {
        /* 元素是 ValueName 整数编码, 只释放节点与外壳 */
        ListNode *nd = isel.spill_vals->head;
        while (nd) { ListNode *nx = nd->next; free(nd); nd = nx; }
        free(isel.spill_vals);
    }
    dict_free(global_live, free);
}
