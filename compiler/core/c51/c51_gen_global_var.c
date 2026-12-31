#include "c51_gen_global_var.h"
#include <stdlib.h>
#include <string.h>

/* 辅助函数：将整数键转换为字符串 */
static char* int_to_key(int n) {
    char buf[32];
    snprintf(buf, sizeof(buf), "%d", n);
    return strdup(buf);
}

/* 追加初始化字节到段 (含指针字段的 16 位地址重定位, 小端布局) */
void append_init_bytes_safe(C51GenContext *ctx, int sec_idx, int sym_off,
                            Section *sec, GlobalVar *g)
{
    Instr *init = g->init_instr;
    if (init && init->op == IROP_CONST && init->imm.blob.bytes) {
        section_append_bytes(sec, init->imm.blob.bytes, init->imm.blob.len);
        /* 数组/结构体内的指针字段 = &全局符号: blob 内偏移处填小端 16 位地址 */
        if (init->imm.blob.relocs && ctx && ctx->obj) {
            for (Iter rit = list_iter(init->imm.blob.relocs); !iter_end(rit);) {
                InitReloc *r = iter_next(&rit);
                if (r && r->symbol && r->offset >= 0 &&
                    r->offset + 2 <= init->imm.blob.len) {
                    obj_add_reloc(ctx->obj, sec_idx, sym_off + r->offset,
                                  RELOC_ABS16_LE, r->symbol, 0);
                }
            }
        }
        return;
    }
    if (init && init->op == IROP_CONST && init->labels &&
        list_len(init->labels) > 0 && g->type && g->type->type == CTYPE_PTR) {
        /* 顶层指针 = &全局符号: 2 字节占位 + 小端 16 位地址重定位 */
        int len = g->type->size > 0 ? g->type->size : 2;
        if (len > 2) len = 2;
        unsigned char zeros[2] = {0, 0};
        section_append_bytes(sec, zeros, len);
        const char *sym = (const char*)list_get(init->labels, 0);
        if (len == 2 && sym && ctx && ctx->obj) {
            obj_add_reloc(ctx->obj, sec_idx, sym_off, RELOC_ABS16_LE, sym, 0);
        }
        return;
    }

    unsigned char bytes[4] = {0};
    int len = (g->type->size > (int)sizeof(bytes)) ? (int)sizeof(bytes) : g->type->size;
    for (int i = 0; i < len; i++) {
        bytes[i] = (g->init_value >> (i * 8)) & 0xFF;
    }
    section_append_bytes(sec, bytes, len);
}

/* 添加数据符号 */
void add_data_symbol(C51GenContext *ctx, const char *name,
                     int sec_idx, unsigned int addr_or_offset,
                     int size, int flags)
{
    obj_add_symbol(ctx->obj, name, SYM_DATA, sec_idx, addr_or_offset, size, flags);
}

static bool is_pointer_object_to_code(const GlobalVar *g)
{
    if (!g || !g->type || g->type->type != CTYPE_PTR) return false;
    return get_attr(g->type->attr).ctype_data == CTYPE_DATA_CODE;
}

/* 根据存储属性选择段类型和前缀 */
void select_section_kind_and_prefix(CtypeAttr attr, GlobalVar *g,
                                    SectionKind *out_kind, const char **out_prefix)
{
    if (is_pointer_object_to_code(g)) {
        *out_kind = SEC_DATA;
        *out_prefix = "?DT?";
        return;
    }

    switch (attr.ctype_data) {
        case CTYPE_DATA_IDATA:
            *out_kind = SEC_IDATA; *out_prefix = "?ID?"; break;
        case CTYPE_DATA_XDATA:
            *out_kind = SEC_XDATA; *out_prefix = "?XD?"; break;
        case CTYPE_DATA_PDATA:
            *out_kind = SEC_PDATA; *out_prefix = "?PD?"; break;
        case CTYPE_DATA_DATA:
        default:
            *out_kind = SEC_DATA;  *out_prefix = "?DT?"; break;
    }

    if (g->type->type == CTYPE_BOOL || (attr.ctype_data == CTYPE_DATA_NONE && g->type->bit_size > 0)) {
        *out_kind = SEC_BDATA; *out_prefix = "?BA?";
    }
}

/* 处理常量全局变量（CODE段） */
bool handle_const_global_var(C51GenContext *ctx, GlobalVar *g)
{
    CtypeAttr attr = get_attr(g->type->attr);

    if (!is_pointer_object_to_code(g) &&
        (attr.ctype_data == CTYPE_DATA_CODE || (attr.ctype_const && g->type->type != CTYPE_ARRAY))) {
        int sec_idx = obj_add_section(ctx->obj, "?CO?", SEC_CODE, 0, 1);
        Section *sec = obj_get_section(ctx->obj, sec_idx);

        int sym_off = sec->size;
        add_data_symbol(ctx, g->name, sec_idx, sym_off, g->type->size, SYM_FLAG_GLOBAL);

        if (g->has_init) {
            append_init_bytes_safe(ctx, sec_idx, sym_off, sec, g);
        }
        return true;
    }
    return false;
}

/* 处理MMIO/SFR全局变量 */
bool handle_mmio_global_var(C51GenContext *ctx, GlobalVar *g)
{
    CtypeAttr attr = get_attr(g->type->attr);

    if (attr.ctype_register) {
        int bit_off = g->type ? g->type->bit_offset : -1;
        int bit_sz  = g->type ? g->type->bit_size : 0;
        if (bit_off >= 0) {
            unsigned int abs_addr = (unsigned int)(bit_off & 0xFF);
            int flags = SYM_FLAG_GLOBAL;
            /* sbit: bit_size>=0 => 8051 位地址 = SFR 地址 + 位号 */
            if (bit_sz >= 0) {
                abs_addr = (unsigned int)((bit_off & 0xFF) + (bit_sz & 7));
                flags |= SYM_FLAG_BIT;
            }
            add_data_symbol(ctx, g->name, -1, abs_addr, g->type->size, flags);
            return true;
        }
        /* 普通 bit 变量 (bit_offset<0): 退化为普通 DATA 字节变量 (0/1) */
        return false;
    }

    if (g->init_instr && g->init_instr->op == IROP_INTTOPTR) {
        unsigned int abs_addr = (unsigned int)g->init_instr->imm.ival;
        int flags = SYM_FLAG_GLOBAL;
        if (g->is_extern) flags |= SYM_FLAG_EXTERN;
        if (g->type->type == CTYPE_BOOL) flags |= SYM_FLAG_BIT;
        add_data_symbol(ctx, g->name, -1, abs_addr, g->type->size, flags);
        return true;
    }
    return false;
}

/* 处理外部全局变量 */
bool handle_extern_global_var(C51GenContext *ctx, GlobalVar *g)
{
    if (!g->is_extern) return false;

    add_data_symbol(ctx, g->name, -1, 0, g->type->size, SYM_FLAG_GLOBAL | SYM_FLAG_EXTERN);
    return true;
}

/* 处理普通全局变量 */
static int c51_total_iram_bytes(C51GenContext *ctx)
{
    int total = 0;
    if (!ctx || !ctx->obj) return 0;
    for (Iter it = list_iter(ctx->obj->sections); !iter_end(it);) {
        Section *s = iter_next(&it);
        if (s && (s->kind == SEC_DATA || s->kind == SEC_IDATA)) total += s->size;
    }
    return total;
}

void handle_normal_global_var(C51GenContext *ctx, GlobalVar *g)
{
    CtypeAttr attr = get_attr(g->type->attr);
    
    SectionKind kind;
    const char *prefix;
    select_section_kind_and_prefix(attr, g, &kind, &prefix);

    /* 8051 IRAM 可用直接寻址区 0x00-0x7F; 0x00-0x2F 保留给寄存器组/栈/
     * 运行时 helper scratch，DATA 与 IDATA 共享 0x30..0x7F (80 字节)。
     * 超出时自动改用 XDATA (MOVX)，避免地址落入 SFR 区或相互重叠。 */
    /* 内置 libc 的静态对象统一走 XDATA, 避免与主程序共享 80B IRAM */
    bool libc_global = g->name && strncmp(g->name, "__libc_", 7) == 0;
    if ((kind == SEC_DATA || kind == SEC_IDATA) && g->type &&
        (libc_global ||
         c51_total_iram_bytes(ctx) + (int)g->type->size > 80)) {
        kind = SEC_XDATA;
        prefix = "?XD?";
    }

    int sec_idx = obj_find_or_add_section(ctx->obj, prefix, kind, 1);
    Section *sec = obj_get_section(ctx->obj, sec_idx);
    if (!sec) return;

    unsigned int offset = sec->size;
    
    int flags = SYM_FLAG_GLOBAL;
    if (g->is_static) flags = SYM_FLAG_LOCAL;
    if (g->type->type == CTYPE_BOOL || g->type->bit_size > 0) flags |= SYM_FLAG_BIT;
    if (g->has_init) flags |= SYM_FLAG_INIT;
    add_data_symbol(ctx, g->name, sec_idx, offset, g->type->size, flags);
    
    if (g->has_init) {
        append_init_bytes_safe(ctx, sec_idx, (int)offset, sec, g);
    } else {
        section_append_zeros(sec, g->type->size);
    }
}
