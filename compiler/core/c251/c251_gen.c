#include "c251_gen.h"
#include "c251_isel.h"
#include "c251_encode.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int c251_backend_errors = 0;

void c251_error(const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "error: ");
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    c251_backend_errors++;
}

C251GenContext* c251_ctx_new(void) {
    C251GenContext* ctx = calloc(1, sizeof(C251GenContext));
    if (!ctx) return NULL;
    ctx->obj = obj_new();
    ctx->value_to_reg = make_dict(NULL);
    ctx->value_type = make_dict(NULL);
    ctx->value_to_const = make_dict(NULL);
    ctx->value_to_addr = make_dict(NULL);
    ctx->value_to_spill = make_dict(NULL);
    ctx->sym_size = make_dict(NULL);
    ctx->sfr_addr = make_dict(NULL);
    ctx->abs_xdata = make_dict(NULL);
    ctx->value_to_off = make_dict(NULL);
    ctx->next_spill_id = 0;
    ctx->temp_values = make_list();
    return ctx;
}

void c251_ctx_free(C251GenContext* ctx) {
    if (!ctx) return;
    if (ctx->value_to_reg)  { dict_free(ctx->value_to_reg, free); }
    if (ctx->value_type)    { dict_free(ctx->value_type, NULL); }
    if (ctx->value_to_const){ dict_free(ctx->value_to_const, free); }
    if (ctx->value_to_addr) { dict_free(ctx->value_to_addr, free); }
    if (ctx->value_to_off)  { dict_free(ctx->value_to_off, free); }
    if (ctx->value_to_spill){ dict_free(ctx->value_to_spill, free); }
    if (ctx->sym_size)      { dict_free(ctx->sym_size, free); }
    if (ctx->abs_xdata)     { dict_free(ctx->abs_xdata, free); }
    if (ctx->temp_values)   { list_free(ctx->temp_values); }
    free(ctx);
}

char* c251_key(int n) {
    char buf[32];
    snprintf(buf, sizeof(buf), "%02XH", n);
    return strdup(buf);
}

char* c251_value_spill(C251GenContext* ctx, ValueName val) {
    if (!ctx || !ctx->value_to_spill) return NULL;
    char *k = c251_key(val);
    char *sp = (char*)dict_get(ctx->value_to_spill, k);
    free(k);
    return sp;
}

/* Keil 参数区符号 ?<fn>?BYTE: 声明序字节布局 (long 第 3+ 形参经此传递,
 * Keil golden: add3(long,long,long) 第 3 个形参在 ?add3?BYTE+8;
 * h2(long,int,long,long): b@+6, c@+10 = 前序形参字节和)。 */
char* c251_ensure_param_area(C251GenContext* ctx, const char* fname, int need) {
    if (!ctx || !fname || !fname[0]) return NULL;
    char name[160];
    snprintf(name, sizeof(name), "?%s?BYTE", fname);
    for (Iter it = list_iter(ctx->obj->symbols); !iter_end(it);) {
        Symbol *s = iter_next(&it);
        if (s && s->name && strcmp(s->name, name) == 0) return strdup(s->name);
    }
    int sec_idx = obj_find_or_add_section(ctx->obj, "?ED?", SEC_EDATA, 1);
    Section *sec = obj_get_section(ctx->obj, sec_idx);
    if (sec->bytes_len == 0) section_append_zeros(sec, C251_EDATA_BASE);
    int sz = need;
    if (sz < 64) sz = 64;   /* 外部函数/多调用点余量 (调用方可能先用较小偏移) */
    int offset = sec->bytes_len;
    section_append_zeros(sec, sz);
    obj_add_symbol(ctx->obj, name, SYM_DATA, sec_idx, offset, sz, SYM_FLAG_LOCAL);
    return strdup(name);
}

/* 溢出槽: 2 字节 (u8/u16) 或 4 字节 (long)。值类型可从 value_type 查 (spill 调用时
 * 可能早于 def 类型记录 — phi dest 在 isel_block 预分配; 调用方用 sz 显式指定)。
 * 32 位槽布局: 大端, slot=高字 (MSB 起), slot+2=低字。 */
char* c251_alloc_spill_sz(C251GenContext* ctx, ValueName val, int sz) {
    if (!ctx) return NULL;
    if (sz < 2) sz = 2;
    if (sz > 4) sz = 4;
    char *key = c251_key(val);
    char *exist = (char*)dict_get(ctx->value_to_spill, key);
    if (exist) { free(key); return exist; }
    /* EDATA 段追加 2/4 字节槽 + 符号（与全局变量同段；无全局变量时首次预留 0x80） */
    int sec_idx = obj_find_or_add_section(ctx->obj, "?ED?", SEC_EDATA, 1);
    Section *sec = obj_get_section(ctx->obj, sec_idx);
    if (sec->bytes_len == 0) {
        section_append_zeros(sec, C251_EDATA_BASE);
    }
    int offset = sec->bytes_len;
    section_append_zeros(sec, sz);
    char sym[64];
    snprintf(sym, sizeof(sym), "__spill_%d", ctx->next_spill_id);
    ctx->next_spill_id++;
    obj_add_symbol(ctx->obj, sym, SYM_DATA, sec_idx, offset, sz, SYM_FLAG_LOCAL);
    char *symdup = strdup(sym);
    dict_put(ctx->value_to_spill, key, symdup);
    return symdup;
}

char* c251_alloc_spill(C251GenContext* ctx, ValueName val) {
    /* 按值类型推断槽宽: 32 位值 → 4 字节 (def 类型已记录时); 未知 → 2 字节 */
    int sz = 2;
    if (val >= 0 && ctx->value_type) {
        char *k = c251_key(val);
        Ctype *t = (Ctype*)dict_get(ctx->value_type, k);
        free(k);
        if (t && t->size >= 4) sz = 4;
    }
    return c251_alloc_spill_sz(ctx, val, sz);
}

/* blob (小端, SSA 约定) → EDATA 大端内存：按类型元素边界递归反转。
 * 数组: 每元素独立反转 (元素顺序不变)；结构体: 每字段独立反转；标量: 字节序反转。
 * char 元素 size=1 反转无效果 → 字符串安全。consumed 记录已消费的 blob 字节。 */
static void emit_blob_be(Section *sec, int offset, Ctype *type,
                         const unsigned char *blob, int blob_len, int *consumed)
{
    if (!type || !blob || !consumed || *consumed >= blob_len) return;
    switch (type->type) {
    case CTYPE_ARRAY: {
        Ctype *elem = type->ptr;
        int esz = (elem && elem->size > 0) ? elem->size : 1;
        int n = type->size / esz;
        for (int i = 0; i < n && *consumed < blob_len; i++)
            emit_blob_be(sec, offset + i * esz, elem, blob, blob_len, consumed);
        break;
    }
    case CTYPE_STRUCT: {
        if (!type->fields) break;
        int prev_off = -1;
        for (Iter it = list_iter(type->fields->list); !iter_end(it);) {
            DictEntry *e = iter_next(&it);
            if (!e) continue;
            Ctype *field = dict_get(type->fields, e->key);
            if (!field) continue;
            /* 匿名 union 非首成员 (同 offset): 跳过, 不推进 consumed (0051-inits) */
            if (field->offset == prev_off) { prev_off = field->offset; continue; }
            prev_off = field->offset;
            emit_blob_be(sec, offset + field->offset, field, blob, blob_len, consumed);
            if (type->is_union) break;
        }
        break;
    }
    default: {
        int sz = (type->size > 0) ? type->size : 1;
        int avail = blob_len - *consumed;
        if (avail > sz) avail = sz;
        if (avail > 0) {
            for (int i = 0; i < avail; i++)
                sec->bytes[offset + i] = blob[*consumed + avail - 1 - i];
            *consumed += avail;
        }
        break;
    }
    }
}

/* 查全局符号在 EDATA 段的绝对偏移（value 含 C251_EDATA_BASE 基址；未找到返回 -1）
 * SYM_FUNC (函数) 也返回其代码偏移 (函数指针初始化, 0091-fptr) */
static int c251_find_sym_offset(C251GenContext *ctx, const char *name) {
    if (!ctx || !name) return -1;
    for (Iter it = list_iter(ctx->obj->symbols); !iter_end(it);) {
        Symbol *s = iter_next(&it);
        if (s && s->name && strcmp(s->name, name) == 0 &&
            (s->kind == SYM_DATA || s->kind == SYM_FUNC))
            return s->value;
    }
    return -1;
}

/* 填大端 2 字节地址到目标符号 (EDATA 绝对偏移) */
static void c251_fill_ptr_addr(C251GenContext *ctx, Section *sec, int pos, const char *sym) {
    int off = c251_find_sym_offset(ctx, sym);
    if (off < 0) { /* 目标未定义：填 0 占位 */
        sec->bytes[pos] = 0; sec->bytes[pos + 1] = 0;
        return;
    }
    sec->bytes[pos]     = (unsigned char)((off >> 8) & 0xFF);
    sec->bytes[pos + 1] = (unsigned char)(off & 0xFF);
}

/* M1: 整数全局变量 → SEC_EDATA + 符号 + 初始化字节 */
static void process_global_var(C251GenContext *ctx, GlobalVar *g) {
    if (!g || !g->name) return;
    int size = g->type ? g->type->size : 1;
    if (size < 1) size = 1;
    if (g->is_extern) {
        /* 外部全局变量 (定义在另一编译单元): 只注册 EXTERN 符号, 不分配存储;
         * isel 见到已有符号即按全局名引用, 链接期由重定位解析到定义所在偏移 */
        obj_add_symbol(ctx->obj, g->name, SYM_DATA, -1, 0, size,
                       SYM_FLAG_GLOBAL | SYM_FLAG_EXTERN);
        return;
    }
    /* M3: sfr/sbit — 特殊功能寄存器 (固定直接地址 0x80-0xFF), 不进 EDATA.
     * ctype_register 标记 + bit_offset 存 SFR 地址; isel 用 sfr_addr 生成 MOV dir8.
     * sfr_addr 值编码: 低 8 位 = SFR 地址, bit16+ = sbit 位号 (-1 表示 sfr 整字节). */
    {
        union { CtypeAttr a; int i; } att = {0};
        att.i = g->type ? g->type->attr : 0;
        if (att.a.ctype_register && g->type && g->type->bit_offset >= 0) {
            int *addrp = malloc(sizeof(int));
            int bit = (g->type->bit_size >= 0) ? g->type->bit_size : -1;
            *addrp = (g->type->bit_offset & 0xFF) | ((bit & 0xFFFF) << 16);
            dict_put(ctx->sfr_addr, strdup(g->name), addrp);
            return;  /* 不分配 EDATA, 不注册 obj 符号 */
        }
        if (att.a.ctype_register && g->type && g->type->bit_offset < 0) {
            /* 普通 bit 全局变量: 分配 IRAM 位区 0x20-0x2F (位地址 0..127, 与 Keil 一致)。
             * sfr_addr 编码: 低 8 位 = 字节地址 (0x20+idx/8), bit 字段 = 位号 (idx&7)。
             * 初始值经 EDATA 起始保留区 (偏移 0x20) 写入 → 加载时置位。 */
            if (ctx->bit_next < 128) {
                int idx = ctx->bit_next++;
                int byte = 0x20 + (idx >> 3);
                int *addrp = malloc(sizeof(int));
                *addrp = (byte & 0xFF) | (((idx & 7) & 0xFFFF) << 16);
                dict_put(ctx->sfr_addr, strdup(g->name), addrp);
                if (g->has_init && (g->init_value & 1)) {
                    int sec_idx = obj_find_or_add_section(ctx->obj, "?ED?", SEC_EDATA, 1);
                    Section *sec = obj_get_section(ctx->obj, sec_idx);
                    if (sec->bytes_len < C251_EDATA_BASE)
                        section_append_zeros(sec, C251_EDATA_BASE - sec->bytes_len);
                    sec->bytes[byte] |= (unsigned char)(1 << (idx & 7));
                }
                return;
            } else {
                c251_error("c251_gen: bit 全局变量超过 IRAM 位区 128 位上限 (%s)\n", g->name);
            }
        }
    }
    /* _at_ 绝对地址全局变量 (SSA INTTOPTR 初值): c251 暂不支持固定地址对象 */
    if (g->has_init && g->init_instr && g->init_instr->op == IROP_INTTOPTR) {
        unsigned abs_addr = (unsigned)g->init_instr->imm.ival;
        bool is_xd_abs = (get_attr(g->type ? g->type->attr : 0).ctype_data == 4);
        obj_add_symbol(ctx->obj, g->name, SYM_DATA, -1, (int)abs_addr, size, SYM_FLAG_GLOBAL);
        int *szp = malloc(sizeof(int));
        *szp = size;
        dict_put(ctx->sym_size, strdup(g->name), szp);
        if (is_xd_abs) {
            int *v = malloc(sizeof(int));
            *v = 1;
            dict_put(ctx->abs_xdata, strdup(g->name), v);
        }
        return;
    }
    /* xdata 存储类 → 独立 SEC_XDATA 段 (地址空间 0x010000, DPTR/MOVX 访问)；
     * 其它存储类仍进 EDATA (与既有行为/测试一致)。 */
    bool is_xdata = (get_attr(g->type ? g->type->attr : 0).ctype_data == 4);
    int sec_idx = is_xdata
        ? obj_find_or_add_section(ctx->obj, "?XD?", SEC_XDATA, 1)
        : obj_find_or_add_section(ctx->obj, "?ED?", SEC_EDATA, 1);
    Section *sec = obj_get_section(ctx->obj, sec_idx);
    /* 首次创建时预留 C251_EDATA_BASE 字节：避开 IRAM 0x00-0x7F（寄存器文件 R0-R7/位区/数据区），
     * 变量从 0x80 起布局，与 hex 输出 (type-04 0x0000 + off) 一致。
     * xdata 段从 0 起布局 (off 即 DPTR 偏移)。 */
    if (!is_xdata && sec->bytes_len == 0) {
        section_append_zeros(sec, C251_EDATA_BASE);
    }
    int offset = sec->bytes_len;
    obj_add_symbol(ctx->obj, g->name, SYM_DATA, sec_idx, offset, size, SYM_FLAG_GLOBAL);
    /* 记录符号字节数（供 isel STORE 宽度判定：char 1B / int 2B） */
    {
        int *szp = malloc(sizeof(int)); *szp = size;
        dict_put(ctx->sym_size, strdup(g->name), szp);
    }
    section_append_zeros(sec, size);
    /* 初始化字节：blob（小端，SSA 约定）→ 大端内存布局（251 字访问大端，addr 处=高字节）。
     * blob 按类型元素边界递归反转（数组每元素独立反转，结构体每字段独立反转，
     * 字符串 char 元素 size=1 反转无效果）；标量 init_value 同样转大端。 */
    if (g->has_init) {
        if (g->init_instr && g->init_instr->imm.blob.bytes && g->init_instr->imm.blob.len > 0) {
            int consumed = 0;
            emit_blob_be(sec, offset, g->type,
                         g->init_instr->imm.blob.bytes,
                         g->init_instr->imm.blob.len, &consumed);
            /* 指针地址重定位：blob 内偏移（小端坐标）→ 目标符号 EDATA 绝对地址（大端） */
            if (g->init_instr->imm.blob.relocs) {
                for (Iter rit = list_iter(g->init_instr->imm.blob.relocs); !iter_end(rit);) {
                    InitReloc *r = iter_next(&rit);
                    if (r && r->symbol && r->offset + 1 < size && r->offset >= 0) {
                        /* 注意 blob 内 offset 是小端坐标；反转后字节位置不变（同偏移） */
                        c251_fill_ptr_addr(ctx, sec, offset + r->offset, r->symbol);
                    }
                }
            }
        } else if (g->init_instr && g->init_instr->labels &&
                   list_len(g->init_instr->labels) > 0 && g->type &&
                   g->type->type == CTYPE_PTR) {
            /* 顶层指针 = &全局符号：labels[0] = 目标符号，填大端 EDATA 地址 */
            const char *sym = (const char*)list_get(g->init_instr->labels, 0);
            c251_fill_ptr_addr(ctx, sec, offset, sym);
        } else {
            long iv = g->init_value;
            for (int i = 0; i < size && i < 4; i++) {
                sec->bytes[offset + i] = (unsigned char)((iv >> (8 * (size - 1 - i))) & 0xFF);
            }
        }
    }
}

static void process_function(C251GenContext *ctx, Func *f) {
    if (f) isel_function(ctx, f);
}

/* ---- 可选硬件启动初始化 (C251_STARTUP_INIT=1) ----
 * 当前默认模型依赖 hex type-04 0x0000 记录把 EDATA 初值装入 RAM;
 * 真实硬件上 HEX 通常只烧录 CODE。该模式在代码末尾生成初始化例程:
 *   1) 清零 IRAM 位区 (0x20-0x20+nbytes-1) 并 SETB 恢复 bit 变量非零初值;
 *   2) 用代码内嵌数据表 (DB) + MOVC 循环把 EDATA 全局初值拷到 0x80..;
 *   3) 跳转 main。
 * 入口 stub 改为 LJMP ?C?INIT。默认关闭 (不增加尺寸)。 */
static AsmInstr* gen_mk_instr(const char *op, const char *a1, const char *a2) {
    AsmInstr *ai = calloc(1, sizeof(AsmInstr));
    ai->op = strdup(op);
    ai->args = make_list();
    if (a1) list_push(ai->args, strdup(a1));
    if (a2) list_push(ai->args, strdup(a2));
    return ai;
}
static void gen_emit_instr(Section *sec, const char *op, const char *a1, const char *a2) {
    if (sec && sec->asminstrs) list_push(sec->asminstrs, gen_mk_instr(op, a1, a2));
}

static bool emit_startup_init(C251GenContext *ctx) {
    if (!ctx || !ctx->obj) return false;
    Section *ed = NULL;
    for (Iter sit = list_iter(ctx->obj->sections); !iter_end(sit);) {
        Section *s = iter_next(&sit);
        if (s && s->kind == SEC_EDATA && s->bytes_len > 0) { ed = s; break; }
    }
    int nbytes = (ctx->bit_next + 7) / 8;
    if (nbytes > 16) nbytes = 16;
    int copy_len = (ed && ed->bytes_len > C251_EDATA_BASE)
        ? ed->bytes_len - C251_EDATA_BASE : 0;
    if (nbytes <= 0 && copy_len <= 0) return false;
    int sec_idx = obj_find_or_add_section(ctx->obj, "?PR?", SEC_CODE, 1);
    Section *cs = obj_get_section(ctx->obj, sec_idx);
    if (!cs || !cs->asminstrs) return false;
    obj_add_symbol(ctx->obj, "?C?INIT", SYM_FUNC, sec_idx, 0, 0, SYM_FLAG_LOCAL);
    gen_emit_instr(cs, "_?C?INIT:", NULL, NULL);
    if (nbytes > 0) {
        char cnt[32];
        gen_emit_instr(cs, "MOV", "WR2", "#0x0020");
        gen_emit_instr(cs, "CLR", "A", NULL);
        snprintf(cnt, sizeof(cnt), "#%d", nbytes);
        gen_emit_instr(cs, "MOV", "WR4", cnt);
        gen_emit_instr(cs, "?SI_CLR:", NULL, NULL);
        gen_emit_instr(cs, "MOV", "@WR2", "A");
        gen_emit_instr(cs, "INC", "WR2", "#1");
        gen_emit_instr(cs, "DEC", "WR4", "#1");
        gen_emit_instr(cs, "ORL", "WR4", "WR4");
        gen_emit_instr(cs, "JNE", "?SI_CLR", NULL);
        if (ed) {
            for (int byte = 0x20; byte < 0x20 + nbytes; byte++) {
                unsigned char v = (byte < ed->bytes_len) ? ed->bytes[byte] : 0;
                for (int bit = 0; bit < 8; bit++) {
                    if (!(v & (1u << bit))) continue;
                    char ba[16];
                    snprintf(ba, sizeof(ba), "0x%02X", (byte - 0x20) * 8 + bit);
                    gen_emit_instr(cs, "SETB", ba, NULL);
                }
            }
        }
    }
    if (copy_len > 0) {
        char cnt[32];
        gen_emit_instr(cs, "LDPTR", "?C?INITTAB", NULL);
        gen_emit_instr(cs, "MOV", "WR2", "#0x0080");
        snprintf(cnt, sizeof(cnt), "#%d", copy_len);
        gen_emit_instr(cs, "MOV", "WR4", cnt);
        gen_emit_instr(cs, "?SI_CPY:", NULL, NULL);
        gen_emit_instr(cs, "CLR", "A", NULL);
        gen_emit_instr(cs, "MOVC", "A", "@A+DPTR");
        gen_emit_instr(cs, "MOV", "@WR2", "A");
        gen_emit_instr(cs, "INC", "DPTR", NULL);
        gen_emit_instr(cs, "INC", "WR2", "#1");
        gen_emit_instr(cs, "DEC", "WR4", "#1");
        gen_emit_instr(cs, "ORL", "WR4", "WR4");
        gen_emit_instr(cs, "JNE", "?SI_CPY", NULL);
    }
    gen_emit_instr(cs, "LJMP", "main", NULL);
    if (copy_len > 0) {
        gen_emit_instr(cs, "?C?INITTAB:", NULL, NULL);
        for (int i = 0; i < copy_len; i++) {
            char b[16];
            snprintf(b, sizeof(b), "0x%02X", ed->bytes[C251_EDATA_BASE + i]);
            gen_emit_instr(cs, "DB", b, NULL);
        }
    }
    return true;
}

static bool c251_type_is_float(Ctype *t, int depth) {
    if (!t || depth > 8) return false;
    if (t->type == CTYPE_FLOAT || t->type == CTYPE_DOUBLE) return true;
    if ((t->type == CTYPE_PTR || t->type == CTYPE_ARRAY) && t->ptr)
        return c251_type_is_float(t->ptr, depth + 1);
    if (t->type == CTYPE_STRUCT && t->fields && t->fields->list) {
        for (Iter it = list_iter(t->fields->list); !iter_end(it);) {
            DictEntry *e = iter_next(&it);
            if (e && c251_type_is_float((Ctype*)dict_get(t->fields, e->key), depth + 1))
                return true;
        }
    }
    return false;
}

static void c251_reject_float_types(SSAUnit *unit) {
    if (!unit) return;
    for (Iter git = list_iter(unit->globals); !iter_end(git);) {
        GlobalVar *g = iter_next(&git);
        if (g && c251_type_is_float(g->type, 0)) {
            fprintf(stderr, "error: c251: float/double 类型暂不支持 (%s)\n", g->name ? g->name : "?");
            exit(1);
        }
    }
    for (Iter fit = list_iter(unit->funcs); !iter_end(fit);) {
        Func *f = iter_next(&fit);
        if (!f) continue;
        if (c251_type_is_float(f->ret_type, 0)) {
            fprintf(stderr, "error: c251: float/double 返回类型暂不支持 (%s)\n", f->name ? f->name : "?");
            exit(1);
        }
        if (f->param_types) {
            for (Iter pit = list_iter(f->param_types); !iter_end(pit);) {
                Ctype *pt = iter_next(&pit);
                if (c251_type_is_float(pt, 0)) {
                    fprintf(stderr, "error: c251: float/double 参数类型暂不支持 (%s)\n", f->name ? f->name : "?");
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
                        if (ins && (c251_type_is_float(ins->type, 0) || c251_type_is_float(ins->mem_type, 0))) {
                            fprintf(stderr, "error: c251: float/double 类型暂不支持 (%s)\n", f->name ? f->name : "?");
                            exit(1);
                        }
                    }
                }
            }
        }
    }
}

ObjFile *c251_gen(SSAUnit *unit) {
    if (!unit) return NULL;
    c251_reject_float_types(unit);
    if (!unit) return NULL;
    C251GenContext *ctx = c251_ctx_new();
    if (!ctx) return NULL;
    ctx->unit = unit;

    /* Keil 参数区预扫描: 被调函数若有第 3+ 个 long 形参 → 预分配 ?fn?BYTE (字节和) */
    for (Iter pfit = list_iter(unit->funcs); !iter_end(pfit);) {
        Func *pf = iter_next(&pfit);
        if (!pf || !pf->param_types || !pf->name) continue;
        int pused[16]; memset(pused, 0, sizeof(pused));
        int pu8 = 0, pu16 = 0, pu32 = 0, pcum = 0, pmem = 0;
        for (Iter pit = list_iter(pf->param_types); !iter_end(pit);) {
            Ctype *pt = iter_next(&pit);
            int psz = (pt && pt->size >= 4) ? 4 : ((pt && pt->size > 1) ? 2 : 1);
            int preg = c251_abi_param_reg(pused, psz, &pu8, &pu16, &pu32);
            pcum += psz;
            if (preg == -3) pmem = 1;
        }
        if (pmem) { char *pn = c251_ensure_param_area(ctx, pf->name, pcum); free(pn); }
    }
    for (Iter git = list_iter(unit->globals); !iter_end(git);) {
        GlobalVar *g = iter_next(&git);
        if (g) process_global_var(ctx, g);
    }
    for (Iter fit = list_iter(unit->funcs); !iter_end(fit);) {
        Func *f = iter_next(&fit);
        if (f) process_function(ctx, f);
    }

    /* out-of-line 32 位库例程 (?C?LMUL/?C?SLDIV/?C?ULDIV): 追加在函数代码之后 */
    c251_emit_helpers(ctx);

    /* 可选硬件启动初始化 (默认关闭; 仅真实硬件/无 EDATA 装载器时启用) */
    bool startup_init = false;
    {
        bool has_main_sym = false;
        for (Iter sit2 = list_iter(ctx->obj->symbols); !iter_end(sit2);) {
            Symbol *s = iter_next(&sit2);
            if (s && s->name && strcmp(s->name, "main") == 0) { has_main_sym = true; break; }
        }
        const char *si = getenv("C251_STARTUP_INIT");
        if (si && si[0] && strcmp(si, "0") && has_main_sym)
            startup_init = emit_startup_init(ctx);
    }

    /* 入口 stub：存在 main 时在第一个 CODE section 头部插入 LJMP main
     * （sim251 reset 后 PC=0 从代码区开头执行；多函数时第一个函数未必是 main）
     * LJMP 目标经 AbsFixup 两遍填充（函数符号 value 由 c251_encode 标签处理设置） */
    {
        for (Iter sit = list_iter(ctx->obj->sections); !iter_end(sit);) {
            Section *sec = iter_next(&sit);
            if (!sec || sec->kind != SEC_CODE) continue;
            bool has_main = false;
            for (Iter sit2 = list_iter(ctx->obj->symbols); !iter_end(sit2);) {
                Symbol *s = iter_next(&sit2);
                if (s && s->name && strcmp(s->name, "main") == 0) { has_main = true; break; }
            }
            if (has_main) {
                AsmInstr *ai = calloc(1, sizeof(AsmInstr));
                ai->op = strdup("LJMP");
                ai->args = make_list();
                list_push(ai->args, strdup(startup_init ? "?C?INIT" : "main"));
                /* 头部插入：stub 在第一个函数之前（地址 0x0000） */
                List *nl = make_list();
                list_push(nl, ai);

                /* M3: 中断向量表 — interrupt N → 地址 0x0003+N*8 放 LJMP ISR_N。
                 * stub 占 0x0000-0x0002, 向量在 0x0003 起 (N=0 的向量紧接 stub)。
                 * 只填充到最后一个向量的末尾（不再对齐到 0x0040，省 34B/用例），
                 * 且按 interrupt_id 升序处理任意编号（原实现丢弃 >=0x40 的向量）。 */
                {
                    int vec_ids[64];
                    int nvec = 0;
                    for (int i = 0; i < (int)list_len(unit->funcs) && nvec < 64; i++) {
                        Func *ff = (Func*)list_get(unit->funcs, i);
                        if (!ff || !ff->is_interrupt) continue;
                        vec_ids[nvec++] = ff->interrupt_id;
                    }
                    /* 插入排序（id 升序） */
                    for (int i = 1; i < nvec; i++) {
                        int v = vec_ids[i], j = i - 1;
                        while (j >= 0 && vec_ids[j] > v) { vec_ids[j + 1] = vec_ids[j]; j--; }
                        vec_ids[j + 1] = v;
                    }
                    const char *vs_env = getenv("C251_VECTOR_SAFE");
                    bool vec_safe = vs_env && vs_env[0] && strcmp(vs_env, "0");
                    int vec_pos = 3;  /* 第一个向量地址 */
                    for (int i = 0; i < nvec; i++) {
                        int vaddr = 3 + vec_ids[i] * 8;  /* 0x0003 + N*8 */
                        if ((i > 0 && vec_ids[i] == vec_ids[i - 1])) continue;  /* 同 id 只发一次 */
                        /* 填充到向量地址: 安全模式在未使能向量入口放 RETI (直接返回),
                         * 其余仍 NOP (hex 输出跳过, 仅占地址) */
                        while (vec_pos < vaddr) {
                            AsmInstr *pad;
                            if (vec_safe && ((vec_pos - 3) % 8) == 0) {
                                pad = gen_mk_instr("RETI", NULL, NULL);
                            } else {
                                pad = calloc(1, sizeof(AsmInstr));
                                pad->op = strdup("NOP");
                                pad->ssa = strdup("#vector_gap");
                            }
                            list_push(nl, pad);
                            vec_pos++;
                        }
                        /* 向量 LJMP ISR_N (占 3 字节) */
                        AsmInstr *vj = calloc(1, sizeof(AsmInstr));
                        vj->op = strdup("LJMP");
                        vj->args = make_list();
                        char isrname[32]; snprintf(isrname, sizeof(isrname), "ISR_%d", vec_ids[i]);
                        list_push(vj->args, strdup(isrname));
                        list_push(nl, vj);
                        vec_pos += 3;
                    }
                    /* 安全模式: 尾部补齐标准 32 个向量槽 (0x0003..0x00FD, 至 0x0100),
                     * 未用向量入口为 RETI, 避免落到后续函数代码 */
                    if (vec_safe) {
                        while (vec_pos < 0x0100) {
                            AsmInstr *pad;
                            if (((vec_pos - 3) % 8) == 0) {
                                pad = gen_mk_instr("RETI", NULL, NULL);
                            } else {
                                pad = calloc(1, sizeof(AsmInstr));
                                pad->op = strdup("NOP");
                                pad->ssa = strdup("#vector_gap");
                            }
                            list_push(nl, pad);
                            vec_pos++;
                        }
                    }
                }
                if (sec->asminstrs) {
                    for (Iter ait = list_iter(sec->asminstrs); !iter_end(ait);) {
                        list_push(nl, iter_next(&ait));
                    }
                    sec->asminstrs = nl;
                } else {
                    sec->asminstrs = nl;
                }
                /* stub 占 3 字节 (LJMP 02 hi lo)，函数符号 value 由 encode 标签处理设置 */
            }
            break;
        }
    }

    /* 生成阶段局部编码: 外部函数 (如 libc strlen) 尚未定义 → 允许未解析符号;
     * 输出阶段 (c251_write_hex) 会重新 encode 并严格检查。 */
    c251_encode_set_partial(1);
    c251_encode(ctx, ctx->obj);
    c251_encode_set_partial(0);

    /* 全局 init 指针重定位（延迟到函数符号注册后）:
     * process_global_var 早于函数 isel, &func 的 reloc 当时解析不到函数符号 → 填 0。
     * 这里在全部函数处理后重填 (0091-fptr: struct s = { &zero }) */
    for (Iter git2 = list_iter(unit->globals); !iter_end(git2);) {
        GlobalVar *g = iter_next(&git2);
        if (!g || !g->has_init || !g->init_instr) continue;
        Symbol *sg = NULL;
        for (Iter sit = list_iter(ctx->obj->symbols); !iter_end(sit);) {
            Symbol *s = iter_next(&sit);
            if (s && s->name && strcmp(s->name, g->name) == 0 && s->kind == SYM_DATA) {
                sg = s; break;
            }
        }
        if (!sg || sg->section < 0) continue;
        Section *sec = obj_get_section(ctx->obj, sg->section);
        if (!sec) continue;
        if (g->init_instr->imm.blob.relocs) {
            for (Iter rit = list_iter(g->init_instr->imm.blob.relocs); !iter_end(rit);) {
                InitReloc *r = iter_next(&rit);
                if (r && r->symbol && r->offset >= 0) {
                    c251_fill_ptr_addr(ctx, sec, sg->value + r->offset, r->symbol);
                }
            }
        }
    }

    ObjFile* obj = ctx->obj;
    ctx->obj = NULL;
    c251_ctx_free(ctx);
    return obj;
}

ObjFile *c251_link_startup(const char *source_path, ObjFile *main_obj) {
    /* M1: 不注入启动代码；main 作为第一个 CODE section 从 0x0000 起，sim251 reset 后 PC=0 直接执行 */
    (void)source_path;
    return main_obj;
}
