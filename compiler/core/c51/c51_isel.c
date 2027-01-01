#include "c51_isel_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#include "c51_isel_regalloc.h"

/* open_memstream 兼容层：Windows 上使�?tmpfile 模拟 */
#ifdef _WIN32
#include <io.h>
#endif

char* int_to_key(int n) {
    char buf[32];
    snprintf(buf, sizeof(buf), "%02XH", n);
    return strdup(buf);
}

/* 默认推断的整型类型（用于比较类指令） */
static const Ctype g_inferred_int_type  = {0, CTYPE_INT,  2, NULL};
/* 默认推断的无符号字节类型（用于小常量，attr=32 = ctype_unsigned=1 在第5位） */
static const Ctype g_inferred_uchar_type = {32, CTYPE_CHAR, 1, NULL};
/* 默认推断的有符号字节类型（用于有符号 phi） */
static const Ctype g_inferred_char_type  = {0,  CTYPE_CHAR, 1, NULL};

char* instr_to_ssa_str(Instr *ins) {
    if (!ins) return strdup("");

    char *buf = NULL;
    size_t len = 0;
#ifdef _WIN32
    /* Windows: �?tmpfile() 模拟 open_memstream */
    FILE *f = tmpfile();
#else
    FILE *f = open_memstream(&buf, &len);
#endif
    if (!f) return strdup("");
    ssa_print_instr(f, ins, NULL);
#ifdef _WIN32
    fflush(f);
    len = (size_t)ftell(f);
    rewind(f);
    buf = malloc(len + 1);
    if (buf) { fread(buf, 1, len, f); buf[len] = '\0'; }
    fclose(f);
#else
    fclose(f);
#endif
    if (!buf) return strdup("");
    char *p = buf;
    while (*p == ' ' || *p == '\t') p++;
    size_t blen = strlen(p);
    while (blen > 0 && (p[blen - 1] == '\n' || p[blen - 1] == '\r')) p[--blen] = '\0';
    char *out = malloc(blen + 3);
    if (out) sprintf(out, "; %s", p);
    free(buf);
    return out ? out : strdup("");
}

const char* isel_reg_name(int reg) {
    static const char* names[] = {"R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7"};
    if (reg >= 0 && reg < 8) return names[reg];
    return "R7";
}

int isel_get_value_reg(ISelContext* isel, ValueName val) {
    if (!isel || !isel->ctx || !isel->ctx->value_to_reg) return -1;
    char* key = int_to_key(val);
    int* reg_ptr = (int*)dict_get(isel->ctx->value_to_reg, key);
    free(key);
    if (reg_ptr) {
        int reg = *reg_ptr;
        /* 信任线性扫描的持久分配。reg_val[] 只是块内动态簿记,
         * 对跨基本块的值(phi/循环变量)块入口处寄存器内容仍有效,
         * 但 reg_val 可能被块内临时指令改写 -> 不能因此放弃 linscan 分配。 */
        if (reg >= 0 && reg < 8) return reg;
        if (reg == ACC_REG || reg == SPILL_REG) return reg;
    }
    if (isel) {
        for (int reg = 0; reg < 8; reg++) {
            if (isel->reg_val[reg] == val) return reg;
        }
    }
    return -1;
}

const char* isel_get_value_reg_at(ISelContext* isel, ValueName val, int offset) {
    int base_reg = isel_get_value_reg(isel, val);
    if (base_reg == ACC_REG) return "A";
    if (base_reg < 0) {
        if (offset == 0) return "R6";
        else return "R7";
    }
    if (base_reg + offset < 8) return isel_reg_name(base_reg + offset);
    return isel_reg_name(7);
}

const char* isel_get_lo_reg(ISelContext* isel, ValueName val) {
    /* Fast-path: if the value is a compile-time constant, return "#imm" directly.
     * We use a small rotating static buffer so callers do not need to free. */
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

    int size = get_value_size(isel, val);
    int base_reg = isel_get_value_reg(isel, val);

    if (base_reg == ACC_REG) return "A";
    if (base_reg < 0) {
        if (base_reg == SPILL_REG) {
            int r = isel_reload_spill(isel, val, size, NULL);
            if (r >= 0) {
                if (size == 2) return isel_reg_name(r + 1);
                return isel_reg_name(r);
            }
            /* Prefer value_to_spill for the spill slot symbol to avoid
             * picking up a sbit/ADDR name that shares the value_to_addr entry. */
            const char* sym = NULL;
            if (isel->ctx && isel->ctx->value_to_spill) {
                char* k = int_to_key(val);
                sym = (const char*)dict_get(isel->ctx->value_to_spill, k);
                free(k);
            }
            if (!sym) sym = lookup_value_addr_symbol(isel, val);
            if (sym) {
                if (get_symbol_section_kind(isel, sym) == SEC_XDATA)
                    return c51_xdata_byte_operand(isel, sym, 0);
                return sym;
            }
            return "A";
        }
        return "R7";
    }

    if (size == 1) {
        return isel_reg_name(base_reg);
    } else if (size == 2) {
        return isel_reg_name(base_reg + 1);
    } else {
        return isel_reg_name(base_reg);
    }
}

const char* isel_get_hi_reg(ISelContext* isel, ValueName val) {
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

    int base_reg = isel_get_value_reg(isel, val);
    int size = get_value_size(isel, val);
    if (base_reg == SPILL_REG) {
        int r = isel_reload_spill(isel, val, size, NULL);
        if (r >= 0) {
            if (size == 2) return isel_reg_name(r);
            if (size >= 3) return isel_reg_name(r + 1);
            return isel_reg_name(r);
        }
        /* Prefer value_to_spill for the spill slot symbol */
        const char* sym = NULL;
        if (isel->ctx && isel->ctx->value_to_spill) {
            char* k = int_to_key(val);
            sym = (const char*)dict_get(isel->ctx->value_to_spill, k);
            if (cc_getenv("REGDEBUG"))
                fprintf(stderr, "[isel_get_hi_reg] val=%d sym_from_spill=%s\n", (int)val, sym ? sym : "NULL");
            free(k);
        }
        if (!sym) sym = lookup_value_addr_symbol(isel, val);
        if (sym) {
            int b = (size == 2) ? 1 : 0;
            if (get_symbol_section_kind(isel, sym) == SEC_XDATA)
                return c51_xdata_byte_operand(isel, sym, b);
            if (b == 0) return sym;
            static char hi_bufs[4][128];
            static int hi_buf_idx = 0;
            char* buf = hi_bufs[hi_buf_idx++ & 3];
            snprintf(buf, 128, "(%s + %d)", sym, b);
            return buf;
        }
        return "A";
    }
    if (base_reg >= 0 && size >= 3) return isel_reg_name(base_reg + 1);
    return isel_get_value_reg_at(isel, val, 0);
}

static void mark_value_regs_busy(ISelContext* isel, ValueName val) {
    if (!isel || val <= 0) return;
    int size = get_value_size(isel, val);
    int base_reg = -1;

    if (size <= 0) return;
    for (int reg = 0; reg < 8; reg++) {
        if (isel->reg_val[reg] == val) {
            base_reg = reg;
            break;
        }
    }
    if (base_reg < 0) return;
    for (int i = 0; i < size && base_reg + i < 8; i++) {
        isel->reg_busy[base_reg + i] = true;
        isel->reg_val[base_reg + i] = val;
    }
}

static void prepare_reg_state_for_instr(ISelContext* isel, Instr* ins, Instr* next) {
    if (!isel) return;
    for (int i = 0; i < 8; i++) {
        isel->reg_busy[i] = false;
    }
    if (ins && ins->args) {
        for (int i = 0; i < ins->args->len; i++) {
            ValueName* pv = list_get(ins->args, i);
            if (pv) mark_value_regs_busy(isel, *pv);
        }
    }
    if (next && next->args) {
        for (int i = 0; i < next->args->len; i++) {
            ValueName* pv = list_get(next->args, i);
            if (pv) mark_value_regs_busy(isel, *pv);
        }
    }
    if (isel->block_instrs && isel->block_instr_count > 0) {
        int protected_count = 0;
        for (int j = isel->block_instr_pos + 1; j < isel->block_instr_count && protected_count < 8; j++) {
            Instr* future = isel->block_instrs[j];
            if (!future) continue;
            if (future->op == IROP_NOP || future->op == IROP_CONST) continue;
            if (!future->args) {
                protected_count++;
                continue;
            }
            for (int i = 0; i < future->args->len; i++) {
                ValueName* pv = list_get(future->args, i);
                if (pv) mark_value_regs_busy(isel, *pv);
            }
            protected_count++;
        }
    }
    isel->acc_busy = false;
    isel->acc_val = -1;
}

int alloc_dest_reg(ISelContext* isel, Instr* ins, Instr* next, int size, bool try_bind) {
    /* First try to bind to a PHI target register (avoids copies at loop edges).
     * If successful, allocate ins->dest directly to that register. */
    if (try_bind && next) {
        int bound = try_bind_result_to_phi_target(isel, ins, next, size);
        if (bound >= 0) return bound;
    }
    int reg = alloc_reg_for_value(isel, ins->dest, size);
    return reg;
}

char* isel_new_label(ISelContext* isel, const char* prefix) {
    char buf[32];
    /* Use ctx->label_counter (global across all functions) to avoid
     * label name collisions when multiple functions share the same
     * per-function counter reset. isel->label_counter is kept in sync
     * but the canonical counter is ctx->label_counter. */
    int idx = (isel && isel->ctx) ? isel->ctx->label_counter++ : isel->label_counter++;
    snprintf(buf, sizeof(buf), "%s_%d", prefix, idx);
    return strdup(buf);
}

static void append_asm_instr(Section* sec, const char* op, const char* arg1, const char* arg2, const char* ssa,
                             bool infer_label) {
    if (!sec || !op) return;

    AsmInstr* ins = calloc(1, sizeof(AsmInstr));
    bool is_label_candidate = infer_label && (arg1 == NULL && arg2 == NULL && ssa == NULL);
    if (is_label_candidate) {
        size_t oplen = strlen(op);
        if (oplen == 0 || op[0] == ';' || op[oplen - 1] == ':') {
            ins->op = strdup(op);
        } else {
            char *lbl = malloc(oplen + 2);
            if (lbl) {
                strcpy(lbl, op);
                lbl[oplen] = ':';
                lbl[oplen + 1] = '\0';
                ins->op = lbl;
            } else {
                ins->op = strdup(op);
            }
        }
    } else {
        ins->op = strdup(op);
    }
    ins->args = make_list();
    if (arg1) list_push(ins->args, strdup(arg1));
    if (arg2) list_push(ins->args, strdup(arg2));
    if (ssa) ins->ssa = strdup(ssa);
    list_push(sec->asminstrs, ins);
}

static void emit_raw_asm_line(Section* sec, const char* line) {
    if (!sec || !line) return;

    char* copy = strdup(line);
    if (!copy) return;

    char* start = copy;
    while (*start == ' ' || *start == '\t' || *start == '\r' || *start == '\n') start++;
    if (*start == '\0') {
        free(copy);
        return;
    }

    char* end = start + strlen(start);
    while (end > start && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r' || end[-1] == '\n')) {
        *--end = '\0';
    }
    if (*start == '\0') {
        free(copy);
        return;
    }

    if (*start == ';' || end[-1] == ':') {
        append_asm_instr(sec, start, NULL, NULL, NULL, true);
        free(copy);
        return;
    }

    char* op = start;
    char* rest = NULL;
    while (*start && !isspace((unsigned char)*start)) start++;
    if (*start) {
        *start++ = '\0';
        while (*start == ' ' || *start == '\t') start++;
        if (*start) rest = start;
    }

    if (op[0] != '.') {
        for (char* p = op; *p; p++) *p = (char)toupper((unsigned char)*p);
    }

    if (!rest) {
        append_asm_instr(sec, op, NULL, NULL, NULL, false);
        free(copy);
        return;
    }

    char* arg1 = rest;
    char* arg2 = NULL;
    char* comma = strchr(rest, ',');
    if (comma) {
        *comma = '\0';
        arg2 = comma + 1;
        while (*arg2 == ' ' || *arg2 == '\t') arg2++;
        char* tail2 = arg2 + strlen(arg2);
        while (tail2 > arg2 && (tail2[-1] == ' ' || tail2[-1] == '\t')) *--tail2 = '\0';
    }
    while (*arg1 == ' ' || *arg1 == '\t') arg1++;
    char* tail1 = arg1 + strlen(arg1);
    while (tail1 > arg1 && (tail1[-1] == ' ' || tail1[-1] == '\t')) *--tail1 = '\0';

    append_asm_instr(sec, op, arg1, arg2, NULL, false);
    free(copy);
}

void c51_emit_asm_text(Section* sec, const char* asm_text) {
    if (!sec || !asm_text) return;

    const char* cur = asm_text;
    while (*cur) {
        const char* next = cur;
        while (*next && *next != '\n' && *next != '\r') next++;

        size_t len = (size_t)(next - cur);
        char* line = malloc(len + 1);
        if (!line) return;
        memcpy(line, cur, len);
        line[len] = '\0';
        emit_raw_asm_line(sec, line);
        free(line);

        if (*next == '\r' && next[1] == '\n') next += 2;
        else if (*next == '\r' || *next == '\n') next++;
        cur = next;
    }
}

void isel_emit(ISelContext* isel, const char* op, const char* arg1, const char* arg2, const char* ssa) {
    if (!isel || !isel->sec) return;
    if (cc_getenv("REGDEBUG") && (
        (arg1 && strstr(arg1, "spill_5")) ||
        (arg2 && strstr(arg2, "spill_5"))))
        fprintf(stderr, "[isel_emit] sec=%p kind=%d op=%s arg1=%s arg2=%s\n",
                (void*)isel->sec, (int)isel->sec->kind, op,
                arg1 ? arg1 : "(null)", arg2 ? arg2 : "(null)");
    if (cc_getenv("REGDEBUG")) {
        /* Track L12 / LJMP L12 / Lbr_skip_true_6 */
        int track = 0;
        if (op && (strstr(op, "L12") || strstr(op, "Lbr_skip_true_6"))) track = 1;
        if (arg1 && (strstr(arg1, "L12") || strstr(arg1, "Lbr_skip_true_6"))) track = 1;
        if (track)
            fprintf(stderr, "[isel_emit_track] op=%s arg1=%s arg2=%s sec_len=%d\n",
                    op ? op : "(null)", arg1 ? arg1 : "(null)", arg2 ? arg2 : "(null)",
                    (int)(isel->sec && isel->sec->asminstrs ? isel->sec->asminstrs->len : -1));
    }
    append_asm_instr(isel->sec, op, arg1, arg2, ssa, true);
}

void isel_emit3(ISelContext* isel, const char* op, const char* arg1, const char* arg2, const char* arg3, const char* ssa) {
    if (!isel || !isel->sec || !op) return;
    AsmInstr* ins = calloc(1, sizeof(AsmInstr));
    ins->op = strdup(op);
    ins->args = make_list();
    if (arg1) list_push(ins->args, strdup(arg1));
    if (arg2) list_push(ins->args, strdup(arg2));
    if (arg3) list_push(ins->args, strdup(arg3));
    if (ssa) ins->ssa = strdup(ssa);
    list_push(isel->sec->asminstrs, ins);
}

void isel_emit_label(ISelContext* isel, const char* label) {
    if (!isel || !isel->sec || !label) return;
    isel_emit(isel, label, NULL, NULL, NULL);
}

void isel_ensure_in_acc(ISelContext* isel, ValueName val) {
    if (!isel || val <= 0) return;

    if (isel->acc_busy && isel->acc_val == val) return;

    const char* reg = isel_get_lo_reg(isel, val);
    if (strcmp(reg, "A") != 0) {
        isel_emit(isel, "MOV", "A", reg, NULL);
    }

    isel->acc_busy = true;
    isel->acc_val = val;
}

bool isel_can_keep_in_acc(ISelContext* isel, Instr* ins, Instr* next) {
    (void)isel;
    if (!ins || !next || ins->dest <= 0) return false;

    if (next->args) {
        for (int i = 0; i < next->args->len; i++) {
            ValueName* p = list_get(next->args, i);
            if (p && *p == ins->dest) return true;
        }
    }
    return false;
}

static Ctype* infer_dest_type(ISelContext* isel, Instr* ins) {
    if (!isel || !ins) return NULL;
    /* 对于值在 0-255 范围内的常量，推断为 unsigned char（节省寄存器）。
     * 但若 ins->type 已指定且 size >= 2（如 int r = 0），优先用 ins->type，
     * 避免把 int 类型的 0 缩小为 uchar 导致 PHI/ADD 后续类型推断出错。 */
    if (ins->op == IROP_CONST) {
        if (ins->type && c51_abi_type_size(ins->type) >= 2) return ins->type;
        if (ins->imm.ival >= 0 && ins->imm.ival <= 255) {
            return (Ctype*)&g_inferred_uchar_type;
        }
        if (ins->type) return ins->type;
        return (Ctype*)&g_inferred_int_type;
    }
    if (ins->type) return ins->type;

    if (ins->op == IROP_SELECT && ins->args && ins->args->len >= 3) {
        ValueName tv = *(ValueName*)list_get(ins->args, 1);
        ValueName fv = *(ValueName*)list_get(ins->args, 2);
        Ctype* tv_type = get_value_type(isel, tv);
        Ctype* fv_type = get_value_type(isel, fv);
        if (tv_type) return tv_type;
        if (fv_type) return fv_type;
    }

    if (ins->op == IROP_PHI && ins->args && ins->args->len > 0) {
        /* 对 PHI 的类型推断策略：
         * 1. 若有 arm 是有符号类型（signed int/char），结果必须是有符号的，防止
         *    loop-var 被错误推断为 unsigned（会导致有符号比较变成无符号比较）。
         * 2. 在同符号的前提下，取最窄的类型（减少寄存器压力）。
         * 3. 若 arm 是 int 类型的常量且值 <=255，跳过（不让它强行扩宽 phi 类型），
         *    但如果该常量定义了符号性（有 ins->type 非 unsigned），则保留其符号性信息。
         */
        Ctype* narrowest = NULL;
        int narrowest_size = 999;
        bool any_signed = false;
        Func* phi_func = isel && isel->ctx ? isel->ctx->current_func : NULL;
        for (int ai = 0; ai < ins->args->len; ai++) {
            ValueName src = *(ValueName*)list_get(ins->args, ai);
            Ctype* t = get_value_type(isel, src);
            if (t) {
                /* 记录是否有有符号 arm */
                if (!get_attr(t->attr).ctype_unsigned &&
                    t->type != CTYPE_PTR && t->type != CTYPE_BOOL) {
                    any_signed = true;
                }
                int sz = c51_abi_type_size(t);
                /* 若该 arm 是 int 类型的常量且值 <= 255，跳过（不让它扩宽 phi 类型） */
                if (sz >= 2 && phi_func) {
                    Instr* arm_def = find_def_instr_in_func(phi_func, src);
                    if (arm_def && arm_def->op == IROP_CONST &&
                        arm_def->imm.ival >= 0 && arm_def->imm.ival <= 255) {
                        continue; /* 小常量不扩宽 phi 类型 */
                    }
                }
                if (sz < narrowest_size) {
                    narrowest_size = sz;
                    narrowest = t;
                }
            }
        }
        if (narrowest) {
            /* 若有有符号 arm 但 narrowest 是无符号类型，提升为有符号以保持语义正确性 */
            if (any_signed && get_attr(narrowest->attr).ctype_unsigned &&
                narrowest->type != CTYPE_PTR && narrowest->type != CTYPE_BOOL) {
                /* 返回同等大小但有符号的类型 */
                if (narrowest_size == 1)
                    return (Ctype*)&g_inferred_char_type;
                return (Ctype*)&g_inferred_int_type;
            }
            return narrowest;
        }
        /* 若所有 arms 类型未知或均被跳过，回退到第一个 arm */
        ValueName src = *(ValueName*)list_get(ins->args, 0);
        return get_value_type(isel, src);
    }

    if (ins->args && ins->args->len > 0) {
        ValueName src0 = *(ValueName*)list_get(ins->args, 0);
        Ctype* src0_type = get_value_type(isel, src0);

        switch (ins->op) {
            case IROP_ADD:
            case IROP_SUB:
            case IROP_MUL:
            case IROP_DIV:
            case IROP_MOD:
            case IROP_NEG:
            case IROP_AND:
            case IROP_OR:
            case IROP_XOR:
            case IROP_NOT:
            case IROP_SHL:
            case IROP_SHR:
                return src0_type;
            case IROP_EQ:
            case IROP_NE:
            case IROP_LT:
            case IROP_LE:
            case IROP_GT:
            case IROP_GE:
            case IROP_LNOT:
                return (Ctype*)&g_inferred_int_type;
            case IROP_ZEXT:
            case IROP_SEXT:
                /* ins->type is NULL (e.g. NE→ZEXT transform didn't set type).
                 * Infer from src: ZEXT/SEXT result is at least as wide as src (min int). */
                if (src0_type) {
                    int sz = c51_abi_type_size(src0_type);
                    return sz >= 2 ? src0_type : (Ctype*)&g_inferred_int_type;
                }
                return (Ctype*)&g_inferred_int_type;
            default:
                break;
        }
    }

    return NULL;
}

static void isel_record_dest_type(ISelContext* isel, Instr* ins) {
    if (!isel || !ins || ins->dest <= 0 || !isel->ctx || !isel->ctx->value_type) return;

    Ctype* type = infer_dest_type(isel, ins);
    if (type) {
        char* key = int_to_key(ins->dest);
        dict_put(isel->ctx->value_type, key, type);
    }
}

static void seed_value_types_for_func(C51GenContext* ctx, Func* func) {
    if (!ctx || !func || !ctx->value_type) return;

    ISelContext probe = {0};
    probe.ctx = ctx;

    bool changed;
    do {
        changed = false;

        for (Iter bit = list_iter(func->blocks); !iter_end(bit);) {
            Block* block = iter_next(&bit);
            for (int phase = 0; phase < 2; phase++) {
                List* lst = (phase == 0) ? block->phis : block->instrs;
                if (!lst) continue;

                for (Iter it = list_iter(lst); !iter_end(it);) {
                    Instr* ins = iter_next(&it);
                    if (!ins || ins->dest <= 0) continue;

                    char* key = int_to_key(ins->dest);
                    Ctype* old_type = (Ctype*)dict_get(ctx->value_type, key);
                    Ctype* new_type = infer_dest_type(&probe, ins);

                    /* ZEXT/SEXT/BITCAST 的 dest 类型由 ins->type 决定，不允许被更窄类型覆盖 */
                    if (!new_type &&
                        (ins->op == IROP_ZEXT || ins->op == IROP_SEXT ||
                         ins->op == IROP_BITCAST || ins->op == IROP_INTTOPTR ||
                         ins->op == IROP_PTRTOINT || ins->op == IROP_PARAM) &&
                        ins->type) {
                        new_type = ins->type;
                        if (!old_type) {
                            dict_put(ctx->value_type, key, new_type);
                            changed = true;
                        } else {
                            /* ZEXT/SEXT 类型不允许被更窄类型覆盖 */
                            int old_size = c51_abi_type_size(old_type);
                            int new_size = c51_abi_type_size(new_type);
                            if (new_size > old_size) {
                                dict_put(ctx->value_type, key, new_type);
                                changed = true;
                            } else {
                                free(key);
                            }
                        }
                        continue;
                    }

                    if (new_type) {
                        /* 允许类型向更窄方向更新（如 int→uchar），以减少寄存器压力 */
                        int old_size = old_type ? c51_abi_type_size(old_type) : 999;
                        int new_size = c51_abi_type_size(new_type);
                        if (!old_type || new_size < old_size) {
                            dict_put(ctx->value_type, key, new_type);
                            changed = true;
                        } else {
                            free(key);
                        }
                    } else {
                        free(key);
                    }
                }
            }
        }
    } while (changed);
}

static Ctype* clone_type_with_attr_for_isel(Ctype* type, int attr) {
    if (!type) return NULL;
    Ctype* copy = malloc(sizeof(Ctype));
    if (!copy) return type;
    memcpy(copy, type, sizeof(Ctype));
    copy->attr = attr;
    return copy;
}

static Ctype* find_call_arg_type(Func* caller, ValueName value) {
    if (!caller || value <= 0) return NULL;
    Instr* def = find_def_instr_in_func(caller, value);
    if (def && def->type) return def->type;
    return NULL;
}

static Ctype* ptr_type_set_space(Ctype* base, int space) {
    if (!base) return NULL;
    CtypeAttr a = get_attr(base->attr);
    a.ctype_data = (unsigned)space;
    int newattr = *(int*)&a;
    return clone_type_with_attr_for_isel(base, newattr);
}

static bool call_arg_is_null_constant(Func* caller, ValueName v) {
    Instr* def = find_def_instr_in_func(caller, v);
    if (!def) return false;
    if (def->op == IROP_CONST && def->imm.ival == 0) return true;
    if (def->op == IROP_INTTOPTR && def->imm.ival == 0) return true;
    return false;
}

static void refine_param_pointer_spaces(C51GenContext* ctx, Func* func) {
    if (!ctx || !ctx->unit || !func || !func->params || !func->param_types) return;

    for (int param_index = 0; param_index < func->param_types->len; param_index++) {
        Ctype* declared = list_get(func->param_types, param_index);
        if (!declared || declared->type != CTYPE_PTR) continue;
        /* 显式存储空间限定 (如 int xdata *p) 不覆盖 */
        if (get_mem_space(declared) != 0) continue;

        int inferred_space = 0;
        bool found_call = false;
        bool conflict = false;

        for (Iter fit = list_iter(ctx->unit->funcs); !iter_end(fit) && !conflict;) {
            Func* caller = iter_next(&fit);
            if (!caller || !caller->blocks) continue;
            for (Iter bit = list_iter(caller->blocks); !iter_end(bit) && !conflict;) {
                Block* block = iter_next(&bit);
                if (!block || !block->instrs) continue;
                for (Iter iit = list_iter(block->instrs); !iter_end(iit) && !conflict;) {
                    Instr* ins = iter_next(&iit);
                    if (!ins || ins->op != IROP_CALL || !ins->labels || ins->labels->len < 1) continue;
                    const char* callee = (const char*)list_get(ins->labels, 0);
                    bool indirect = ins->labels->len > 1 &&
                                    strcmp((const char*)list_get(ins->labels, 1), "indirect") == 0;
                    if (indirect || !callee || strcmp(callee, func->name) != 0) continue;

                    int arg_index = param_index;
                    if (!ins->args || arg_index >= ins->args->len) continue;
                    ValueName actual = *(ValueName*)list_get(ins->args, arg_index);
                    if (call_arg_is_null_constant(caller, actual)) continue;
                    int sp = c51_infer_ptr_space(ctx, caller, actual, 0);
                    if (sp == 0) { conflict = true; break; }
                    if (!found_call) { inferred_space = sp; found_call = true; }
                    else if (inferred_space != sp) { conflict = true; break; }
                }
            }
        }
        if (!found_call || conflict || inferred_space == 0) continue;
        Ctype* refined = ptr_type_set_space(declared, inferred_space);
        if (!refined) continue;
        list_set(func->param_types, param_index, refined);
        if (func->entry && func->entry->instrs) {
            int seen = 0;
            for (Iter iit = list_iter(func->entry->instrs); !iter_end(iit);) {
                Instr* ins = iter_next(&iit);
                if (!ins || ins->op != IROP_PARAM) continue;
                if (seen == param_index) {
                    ins->type = refined;
                    break;
                }
                seen++;
            }
        }
    }
}

static void refine_return_pointer_spaces(C51GenContext* ctx, Func* func) {
    if (!ctx || !ctx->unit || !func || !func->ret_type) return;
    if (func->ret_type->type != CTYPE_PTR) return;
    if (get_mem_space(func->ret_type) != 0) return;

    int space = 0;
    bool found = false;
    bool conflict = false;
    for (Iter bit = list_iter(func->blocks); !iter_end(bit) && !conflict;) {
        Block* blk = iter_next(&bit);
        if (!blk || !blk->instrs) continue;
        for (Iter iit = list_iter(blk->instrs); !iter_end(iit) && !conflict;) {
            Instr* ins = iter_next(&iit);
            if (!ins || ins->op != IROP_RET) continue;
            if (!ins->args || ins->args->len < 1) continue;
            ValueName rv = *(ValueName*)list_get(ins->args, 0);
            int sp = c51_infer_ptr_space(ctx, func, rv, 0);
            if (sp == 0) { conflict = true; break; }
            if (!found) { space = sp; found = true; }
            else if (space != sp) { conflict = true; break; }
        }
    }
    if (!found || conflict || space == 0) return;

    /* 就地更新返回类型 attr (call 指令 type 通常与该对象共享) */
    CtypeAttr a = get_attr(func->ret_type->attr);
    a.ctype_data = (unsigned)space;
    func->ret_type->attr = *(int*)&a;
    /* 前向声明等导致 call 指令 type 与 ret_type 不同对象时, 同步更新 */
    for (Iter fit = list_iter(ctx->unit->funcs); !iter_end(fit);) {
        Func* caller = iter_next(&fit);
        if (!caller || !caller->blocks) continue;
        for (Iter bit = list_iter(caller->blocks); !iter_end(bit);) {
            Block* blk = iter_next(&bit);
            if (!blk || !blk->instrs) continue;
            for (Iter iit = list_iter(blk->instrs); !iter_end(iit);) {
                Instr* ins = iter_next(&iit);
                if (!ins || ins->op != IROP_CALL || !ins->type || ins->type->type != CTYPE_PTR) continue;
                if (!ins->labels || ins->labels->len < 1) continue;
                const char* callee = (const char*)list_get(ins->labels, 0);
                bool indirect = ins->labels->len > 1 &&
                                strcmp((const char*)list_get(ins->labels, 1), "indirect") == 0;
                if (indirect || !callee || strcmp(callee, func->name) != 0) continue;
                if (ins->type == func->ret_type) continue;
                CtypeAttr ca = get_attr(ins->type->attr);
                ca.ctype_data = (unsigned)space;
                ins->type->attr = *(int*)&ca;
            }
        }
    }
}

/* 预扫描: 多轮迭代细化指针参数/返回值的目标存储空间 */
void c51_refine_pointer_spaces(C51GenContext* ctx) {
    if (!ctx || !ctx->unit) return;
    for (int round = 0; round < 4; round++) {
        for (Iter fit = list_iter(ctx->unit->funcs); !iter_end(fit);) {
            Func* f = iter_next(&fit);
            if (f) refine_return_pointer_spaces(ctx, f);
        }
        for (Iter fit = list_iter(ctx->unit->funcs); !iter_end(fit);) {
            Func* f = iter_next(&fit);
            if (f) refine_param_pointer_spaces(ctx, f);
        }
    }
}

static bool const_used_only_as_add_rhs(ISelContext* isel, Instr* ins) {
    if (!isel || !ins || ins->op != IROP_CONST || ins->dest <= 0 || !isel->ctx || !isel->ctx->current_func) {
        return false;
    }
    bool has_use = false;
    Func *func = isel->ctx->current_func;
    for (Iter bit = list_iter(func->blocks); !iter_end(bit);) {
        Block *block = iter_next(&bit);
        if (!block || !block->instrs) continue;
        for (Iter iit = list_iter(block->instrs); !iter_end(iit);) {
            Instr *user = iter_next(&iit);
            if (!user || user == ins || !user->args || user->args->len < 1) continue;
            for (int i = 0; i < user->args->len; i++) {
                ValueName *arg = list_get(user->args, i);
                if (!arg || *arg != ins->dest) continue;
                has_use = true;
                if (user->op != IROP_ADD || i != 1) {
                    return false;
                }
            }
        }
    }
    return has_use;
}

void isel_instr(ISelContext* isel, Instr* ins, Instr* next) {
    if (!isel || !ins) return;
    isel->global_instr_idx++;
    isel_record_dest_type(isel, ins);
    prepare_reg_state_for_instr(isel, ins, next);

    switch (ins->op) {
        case IROP_NOP:
            break;
        case IROP_CONST:
            if (const_used_only_as_add_rhs(isel, ins)) {
                break;
            }
            emit_const(isel, ins, next);
            break;
        case IROP_PARAM:
            break;
        case IROP_ADD:
            emit_add(isel, ins, next);
            break;
        case IROP_SUB:
            emit_sub(isel, ins, next);
            break;
        case IROP_MUL:
            emit_mul(isel, ins, next);
            break;
        case IROP_DIV:
            emit_div_mod(isel, ins, false);
            break;
        case IROP_MOD:
            emit_div_mod(isel, ins, true);
            break;
        case IROP_NEG:
            emit_neg(isel, ins);
            break;
        case IROP_AND:
            emit_bitwise(isel, ins, next, "ANL");
            break;
        case IROP_OR:
            emit_bitwise(isel, ins, next, "ORL");
            break;
        case IROP_XOR:
            emit_bitwise(isel, ins, next, "XRL");
            break;
        case IROP_NOT:
            emit_not(isel, ins, next);
            break;
        case IROP_SHL:
            emit_shift(isel, ins, next, false);
            break;
        case IROP_SHR:
            emit_shift(isel, ins, next, true);
            break;
        case IROP_EQ:
            emit_cmp_eq(isel, ins, next);
            break;
        case IROP_LT:
            emit_cmp_lt_gt(isel, ins, next, false);
            break;
        case IROP_GT:
            emit_cmp_lt_gt(isel, ins, next, true);
            break;
        case IROP_LE:
            emit_cmp_le_ge(isel, ins, next, false);
            break;
        case IROP_GE:
            emit_cmp_le_ge(isel, ins, next, true);
            break;
        case IROP_NE:
            emit_ne(isel, ins, next);
            break;
        case IROP_LNOT:
            emit_lnot(isel, ins, next);
            break;
        case IROP_LAND:
            emit_land(isel, ins, next);
            break;
        case IROP_LOR:
            emit_lor(isel, ins, next);
            break;
        case IROP_TRUNC:
            emit_trunc(isel, ins);
            break;
        case IROP_ZEXT:
            emit_simple_cast(isel, ins, false);
            break;
        case IROP_SEXT:
            emit_simple_cast(isel, ins, true);
            break;
        case IROP_BITCAST:
        case IROP_INTTOPTR:
        case IROP_PTRTOINT:
            emit_simple_cast(isel, ins, false);
            break;
        case IROP_OFFSET:
            emit_offset(isel, ins);
            break;
        case IROP_SELECT:
            emit_select(isel, ins, next);
            break;
        case IROP_PHI:
            break;
        case IROP_RET:
            emit_ret(isel, ins);
            break;
        case IROP_STORE:
            emit_store(isel, ins);
            break;
        case IROP_LOAD:
            emit_load(isel, ins);
            break;
        case IROP_JMP:
            emit_jmp(isel, ins);
            break;
        case IROP_BR:
            emit_br(isel, ins);
            break;
        case IROP_ADDR:
            emit_addr(isel, ins);
            break;
        case IROP_ASM:
            emit_inline_asm_instr(isel, ins);
            break;
        case IROP_CALL:
            emit_call_instr(isel, ins, next);
            break;
        default:
            break;
    }
}

void isel_block(ISelContext* isel, Block* block) {
    if (!isel || !block || !block->instrs) return;
    isel->current_block_id = (int)block->id;

    if (cc_getenv("REGDEBUG"))
        fprintf(stderr, "[isel_block] entering block %d (instrs=%d)\n",
                (int)block->id, block->instrs ? block->instrs->len : 0);

    if (block->id > 0) {
        char label[32];
        snprintf(label, sizeof(label), "L%d:", block->id);
        isel_emit(isel, label, NULL, NULL, NULL);
    }

    /* 对齐 linscan 序号: phi 占位 (生成阶段不发射 phi 代码) */
    if (block->phis)
        isel->global_instr_idx += block->phis->len;

    int num_instrs = block->instrs->len;
    Instr** instrs = malloc(sizeof(Instr*) * num_instrs);
    int idx = 0;
    for (Iter it = list_iter(block->instrs); !iter_end(it);) {
        instrs[idx++] = iter_next(&it);
    }

    precompute_sbit_br(isel, instrs, num_instrs);
    precompute_sfr_rmw(isel, instrs, num_instrs);
    precompute_sbit_cpl(isel, instrs, num_instrs);
    precompute_br_simplify(isel, instrs, num_instrs);

    isel->block_instrs = instrs;
    isel->block_instr_count = num_instrs;

    for (int i = 0; i < num_instrs; i++) {
        isel->block_instr_pos = i;
        /* 寻找下一条有意义的指令（跳过CONST/NOP，它们不产生代码，不阻断BR-aware路径�?*/
        Instr* next = NULL;
        Instr* next2 = NULL;
        Instr* next3 = NULL;
        Instr* next4 = NULL;
        for (int j = i + 1; j < num_instrs; j++) {
            Instr* cand = instrs[j];
            if (!cand) continue;
            if (cand->op == IROP_NOP) continue;
            if (cand->op == IROP_CONST) continue;
            if (!next) {
                next = cand;
                continue;
            }
            if (!next2) {
                next2 = cand;
                continue;
            }
            if (!next3) {
                next3 = cand;
                continue;
            }
            next4 = cand;
            break;
        }
        isel->lookahead_next2 = next2;
        isel->lookahead_next3 = next3;
        isel->lookahead_next4 = next4;
        /* compare→branch/select 融合会跳过本指令 dest 的物化: 若 dest 除 next 外
         * 还有别的使用 (含跨块, 如 select 在另一块), 必须禁用融合走正常物化 */
        if (next && instrs[i] && instrs[i]->dest >= 0
            && (next->op == IROP_BR || next->op == IROP_SELECT)
            && instr_uses_value(next, instrs[i]->dest)
            && value_used_besides(isel, instrs[i]->dest, next))
            next = NULL;
        isel_instr(isel, instrs[i], next);
        /* 释放本指令期间分配的临时寄存器 (含溢出重载/XDATA 操作数装载),
         * 防止块内临时寄存器泄漏导致后续只能用 A 回退并相互覆盖。 */
        for (int t = 0; t < isel->temp_alloc_count; t++)
            free_temp_reg(isel, isel->temp_alloc_regs[t], isel->temp_alloc_sizes[t]);
        isel->temp_alloc_count = 0;
        isel->xdata_scratch_next = 0;
    }

    isel->block_instrs = NULL;
    isel->block_instr_count = 0;
    isel->block_instr_pos = 0;

    free(instrs);
}

/* 判断符号名是否为全局/函数/字符串标签 (非函数内局部变量) */
static bool c51_name_is_global_or_func(C51GenContext* ctx, const char* name) {
    if (!ctx || !name || !name[0]) return true;
    if (name[0] == '.') return true; /* 字符串/常量标签 */
    if (ctx->unit) {
        if (ctx->unit->globals) {
            for (Iter it = list_iter(ctx->unit->globals); !iter_end(it);) {
                GlobalVar* g = iter_next(&it);
                if (g && g->name && strcmp(g->name, name) == 0) return true;
            }
        }
        if (ctx->unit->funcs) {
            for (Iter it = list_iter(ctx->unit->funcs); !iter_end(it);) {
                Func* f = iter_next(&it);
                if (f && f->name && strcmp(f->name, name) == 0) return true;
            }
        }
    }
    return false;
}

/* 局部变量符号名按函数作用域修饰 (__loc_<fn>_<name>), 避免同 TU 内不同函数的
 * 同名局部数组/结构体/取地址标量共享同一符号 (内置 libc 与用户代码合并编译时必需)。 */
static void c51_mangle_local_labels(C51GenContext* ctx, Func* func) {
    if (!ctx || !func || !func->name || !func->blocks) return;
    for (Iter bit = list_iter(func->blocks); !iter_end(bit);) {
        Block* blk = iter_next(&bit);
        if (!blk || !blk->instrs) continue;
        for (Iter iit = list_iter(blk->instrs); !iter_end(iit);) {
            Instr* ins = iter_next(&iit);
            if (!ins || !ins->labels || ins->labels->len == 0) continue;
            const char* lbl = (const char*)list_get(ins->labels, 0);
            if (!lbl || !lbl[0]) continue;
            if (ins->op != IROP_ADDR) {
                /* 仅优化后的直接符号访问 store @sym/load @sym 需要同样修饰 */
                if ((ins->op != IROP_STORE && ins->op != IROP_LOAD) || lbl[0] != '@')
                    continue;
            }
            bool at = (lbl[0] == '@');
            const char* raw = at ? lbl + 1 : lbl;
            if (!raw[0] || raw[0] == '.') continue;
            if (strncmp(raw, "__loc_", 6) == 0) continue;
            if (c51_name_is_global_or_func(ctx, raw)) continue;
            char buf[256];
            snprintf(buf, sizeof(buf), "%s__loc_%s_%s", at ? "@" : "", func->name, raw);
            list_set(ins->labels, 0, strdup(buf));
        }
    }
}

static unsigned int c51_asm_clobber_mask(C51GenContext* ctx, List* instrs, int start, int end) {
    unsigned int mask = 0;
    if (!instrs) return 0;
    for (int i = start; i < end && i < instrs->len; i++) {
        AsmInstr* ins = (AsmInstr*)list_get(instrs, i);
        if (!ins || !ins->op) continue;
        const char* op = ins->op;
        if (op[strlen(op) ? strlen(op)-1 : 0] == ':') continue;
        const char* a0 = (ins->args && ins->args->len > 0) ? (const char*)list_get(ins->args, 0) : NULL;
        const char* a1 = (ins->args && ins->args->len > 1) ? (const char*)list_get(ins->args, 1) : NULL;
        if (strcmp(op, "LCALL") == 0 || strcmp(op, "ACALL") == 0 || strcmp(op, "CALL") == 0) {
            unsigned int cm = 0xFF;
            /* 运行时 helper 的破坏集 (与 c51_call_instr_clobber 的 IR 级口径一致):
             * ?C?IMUL/?C?UIDIV/?C?SIDIV 只用 R0/R1/R4/R5/R6/R7 → R2/R3 存活 */
            if (a0 && a0[0] == '?') {
                if (strstr(a0, "IMUL") || strstr(a0, "UIDIV") || strstr(a0, "SIDIV"))
                    cm = 0xF3u;
            } else if (a0 && a0[0] != '_') {
                int* p = ctx && ctx->func_clobber ? (int*)dict_get(ctx->func_clobber, a0) : NULL;
                if (p) cm = (unsigned int)(*p);
            } else if (a0 && a0[0] == '_') {
                int* p = ctx && ctx->func_clobber ? (int*)dict_get(ctx->func_clobber, a0 + 1) : NULL;
                if (p) cm = (unsigned int)(*p);
            }
            mask |= cm;
            continue;
        }
        if (strcmp(op, "POP") == 0 && a0 && a0[0] >= '0' && a0[0] <= '7' && a0[1] == '\0') {
            mask |= 1u << (a0[0] - '0');
            continue;
        }
        if (strcmp(op, "MOV") == 0 || strcmp(op, "INC") == 0 || strcmp(op, "DEC") == 0 ||
            strcmp(op, "DJNZ") == 0) {
            if (a0 && a0[0] == 'R' && a0[1] >= '0' && a0[1] <= '7' && a0[2] == '\0')
                mask |= 1u << (a0[1] - '0');
            continue;
        }
        if (strcmp(op, "ADD") == 0 || strcmp(op, "ADDC") == 0 || strcmp(op, "SUBB") == 0 ||
            strcmp(op, "ANL") == 0 || strcmp(op, "ORL") == 0 || strcmp(op, "XRL") == 0 ||
            strcmp(op, "CLR") == 0 || strcmp(op, "SETB") == 0 || strcmp(op, "CPL") == 0) {
            if (a0 && a0[0] == 'R' && a0[1] >= '0' && a0[1] <= '7' && a0[2] == '\0')
                mask |= 1u << (a0[1] - '0');
            continue;
        }
        if (strcmp(op, "MOVX") == 0 || strcmp(op, "MOVC") == 0 || strcmp(op, "MUL") == 0 ||
            strcmp(op, "DIV") == 0 || strcmp(op, "RET") == 0 || strcmp(op, "RETI") == 0 ||
            strcmp(op, "SJMP") == 0 || strcmp(op, "LJMP") == 0 || strcmp(op, "AJMP") == 0 ||
            strcmp(op, "JZ") == 0 || strcmp(op, "JNZ") == 0 || strcmp(op, "JC") == 0 ||
            strcmp(op, "JNC") == 0 || strcmp(op, "JB") == 0 || strcmp(op, "JNB") == 0 ||
            strcmp(op, "JBC") == 0 || strcmp(op, "CJNE") == 0 || strcmp(op, "PUSH") == 0 ||
            strcmp(op, "NOP") == 0 || strcmp(op, "RLC") == 0 || strcmp(op, "RRC") == 0 ||
            strcmp(op, "RL") == 0 || strcmp(op, "RR") == 0 || strcmp(op, "SWAP") == 0)
            continue;
        (void)a1;
    }
    return mask;
}

void isel_function(C51GenContext* ctx, Func* func) {
    if (!ctx || !func) return;

    if (ctx->value_to_reg) {
        dict_free(ctx->value_to_reg, free);
        ctx->value_to_reg = make_dict(NULL);
    }

    int sec_idx = obj_add_section(ctx->obj, "?PR?", SEC_CODE, 0, 1);
    Section* sec = obj_get_section(ctx->obj, sec_idx);
    int func_asm_start = (sec && sec->asminstrs) ? sec->asminstrs->len : 0;

    int flags = SYM_FLAG_GLOBAL;
    obj_add_symbol(ctx->obj, func->name, SYM_FUNC, sec_idx, sec->size, 0, flags);

    ctx->current_func = func;
    c51_mangle_local_labels(ctx, func);

    ISelContext isel = {0};
    isel.ctx = ctx;
    isel.sec = sec;
    isel.label_counter = 0;
    isel.global_instr_idx = 0;
    isel.br_bitinfo = make_dict(NULL);
    isel.br_invert = make_dict(NULL);
    isel.sbit_cpl_stores = make_dict(NULL);
    isel.sfr_rmw_stores = make_dict(NULL);
    isel.last_const_reg = -100;
    isel.last_const_val = 0;
    isel.last_const_size = 0;

    for (int i = 0; i < 8; i++) {
        isel.reg_val[i] = -1;
    }

    char label[256];
    snprintf(label, sizeof(label), "_%s:", func->name);
    isel_emit(&isel, label, NULL, NULL, NULL);

    refine_param_pointer_spaces(ctx, func);

    isel.rec_sym_start = (int)ctx->obj->symbols->len;
    alloc_param_regs(&isel, func);
    seed_value_types_for_func(ctx, func);

    if (func->is_interrupt) {
        isel_emit(&isel, "PUSH", "PSW", NULL, NULL);
        isel_emit(&isel, "PUSH", "ACC", NULL, NULL);
        isel_emit(&isel, "PUSH", "B", NULL, NULL);
        isel_emit(&isel, "PUSH", "DPL", NULL, NULL);
        isel_emit(&isel, "PUSH", "DPH", NULL, NULL);
        if (func->bank_id >= 0) {
            char bank_imm[16];
            snprintf(bank_imm, sizeof(bank_imm), "#%d", (func->bank_id & 0x3) << 3);
            isel_emit(&isel, "MOV", "PSW", bank_imm, NULL);
        }
        /* 保存当前寄存器组的 R0-R7, 防止 ISR 破坏主程序活跃寄存器 */
        for (int r = 0; r < 8; r++) {
            char rbuf[8];
            snprintf(rbuf, sizeof(rbuf), "%d", r);
            isel_emit(&isel, "PUSH", rbuf, NULL, NULL);
        }
        int isr_flags = c51_isr_scratch_flags(&isel, func);
        c51_isr_emit_scratch_save(&isel, func, isr_flags, true);
    }

    LinearScanContext* lsc = linscan_create();
    linscan_compute_intervals(lsc, func, ctx);
    linscan_allocate(lsc, ctx);

    /* 递归函数重入支持: 记录本函数分配的局部符号区间 (含参数/溢出槽),
     * 检测直接自递归或互递归环; 使用按函数隔离的 XRAM 栈帧保存局部状态。 */
    isel.rec_sym_end = (int)ctx->obj->symbols->len;
    isel.rec_depth_sym = NULL;
    isel.rec_slot = 0;
    if (c51_func_is_recursive(&isel, func)) {
        isel.rec_slot = c51_rec_slot_for_func(&isel, func);
        isel.rec_depth_sym = isel_alloc_phi_temp_symbol(&isel, 1);
    }

    for (Iter it = list_iter(func->blocks); !iter_end(it);) {
        Block* block = iter_next(&it);
        isel_block(&isel, block);
    }

    if (isel.br_bitinfo) {
        dict_free(isel.br_bitinfo, free_br_bitinfo);
        isel.br_bitinfo = NULL;
    }
    if (isel.br_invert) {
        dict_free(isel.br_invert, free);
        isel.br_invert = NULL;
    }
    if (isel.sbit_cpl_stores) {
        dict_free(isel.sbit_cpl_stores, free);
        isel.sbit_cpl_stores = NULL;
    }
    if (isel.sfr_rmw_stores) {
        dict_free(isel.sfr_rmw_stores, free);
        isel.sfr_rmw_stores = NULL;
    }

    if (ctx && sec && sec->asminstrs) {
        ctx->last_func_clobber = (int)c51_asm_clobber_mask(ctx, sec->asminstrs, func_asm_start, sec->asminstrs->len);
    }

    linscan_destroy(lsc);
}
