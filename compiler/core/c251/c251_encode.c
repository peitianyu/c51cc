#include "c251_encode.h"
#include "c251_gen.h"
#include <string.h>
#include <stdlib.h>
#include <ctype.h>

/* ============================================================
 * M1/M2 编码表（Source Mode，对照 scripts/sim/functional.py / stc32g 指令表 / decode_impl.inc）
 *   MOV Rm,Rn      7C rd rs
 *   MOV WRj,WRjs   7D (jd/2)4|(js/2)
 *   MOV Rm,#v      7E m0 v
 *   MOV WRj,#d16   7E (j/2)4 hi lo     (大端: hi 在前)
 *   MOV dir16,Rm   7A m3 hi lo
 *   MOV Rm,dir16   7E m3 hi lo
 *   ADD Rm,Rn      2C rd rs
 *   ADD WRj,WRk    2D (j/2)4|(k/2)
 *   ADD WRj,#imm16 2E (j/2)4 hi lo
 *   SUB WRj,WRk    9D (j/2)4|(k/2)
 *   SUB WRj,#imm16 9E (j/2)4 hi lo
 *   MUL WRj,WRk    AD (j/2)4|(k/2)     (16x16 → 32 位, 低 16 位在 WRj)
 *   CMP Rm,Rn      BC rd rs
 *   CMP WRj,WRk    BD (j/2)4|(k/2)
 *   CMP Rm,#d8     BE m0 v
 *   CMP WRj,#d16   BE (j/2)4 hi lo     (注意: 不是 BD! BD 是 reg-reg)
 *   RET            22
 *   NOP            00
 *   条件跳转/SJMP (rel8, Source Mode 裸码):
 *     SJMP 80 / JE 68 (Z) / JNE 78 (!Z) / JG 38 (!cy&&!z 无符号>) /
 *     JLE 28 (cy||z 无符号<=) / JSL 48 (n!=ov 有符号<) /
 *     JSLE 08 (有符号<=) / JSG 18 (有符号>) / JSGE 58 (有符号>=) /
 *     JC 40 (cy) / JNC 50 (!cy) / JZ 60 / JNZ 70
 * ============================================================ */

typedef struct RelFixup {
    int offset;         /* 跳转指令起始偏移（rel 字节在 offset+1） */
    char *label;        /* 目标标签名（无冒号） */
    int seq;            /* 跳转指令序号（重编码时关联降级决策） */
} RelFixup;

/* 绝对地址 fixup（LJMP/LCALL 目标符号；函数符号 value 在编码中才确定，需两遍） */
typedef struct AbsFixup {
    int offset;         /* 指令起始偏移（地址 hi/lo 在 offset+1..offset+2） */
    char *symbol;       /* 目标符号名 */
} AbsFixup;

typedef struct EncodeState {
    Section *sec;
    const ObjFile *obj;
    int pc;
    Dict *label_pos;    /* char* label(无冒号) -> List<int*> offset 列表（同名标签多函数重复） */
    List *fixups;       /* List<RelFixup*> */
    List *absfixups;    /* List<AbsFixup*> 函数符号绝对跳转 */
    List *abslabfixups; /* List<AbsFixup*> 代码内标签绝对跳转（LJMP 降级） */
    List *degraded_seqs;/* List<int*> 已降级跳转序号（跨轮次保留） */
    int jump_seq;       /* 跳转指令序号计数器（每轮重置） */
} EncodeState;

static void emit1(EncodeState *st, unsigned char b) {
    section_append_bytes(st->sec, &b, 1);
    st->pc++;
}
static void emit2(EncodeState *st, unsigned char b1, unsigned char b2) {
    unsigned char bb[2] = { b1, b2 };
    section_append_bytes(st->sec, bb, 2);
    st->pc += 2;
}
static void emit3(EncodeState *st, unsigned char b1, unsigned char b2, unsigned char b3) {
    unsigned char bb[3] = { b1, b2, b3 };
    section_append_bytes(st->sec, bb, 3);
    st->pc += 3;
}
static void emit4(EncodeState *st, unsigned char b1, unsigned char b2, unsigned char b3, unsigned char b4) {
    unsigned char bb[4] = { b1, b2, b3, b4 };
    section_append_bytes(st->sec, bb, 4);
    st->pc += 4;
}

/* 记录 hex 输出应跳过的间隙字节 (中断向量表填隙 NOP): 仍占代码地址 0 (NOP),
 * 但不写入 hex 数据记录 (模拟器代码区默认 0 = NOP), 与 Keil L651 code= 口径一致 */
static void sec_clear_holes(Section *sec) {
    if (sec) sec->n_holes = 0;
}
static void sec_add_hole(Section *sec, int off, int len) {
    if (!sec || len <= 0) return;
    if (sec->n_holes > 0 && sec->hole_off &&
        sec->hole_off[sec->n_holes - 1] + sec->hole_len[sec->n_holes - 1] == off) {
        sec->hole_len[sec->n_holes - 1] += len;
        return;
    }
    if (sec->n_holes >= sec->cap_holes) {
        int nc = sec->cap_holes ? sec->cap_holes * 2 : 8;
        sec->hole_off = realloc(sec->hole_off, sizeof(int) * (size_t)nc);
        sec->hole_len = realloc(sec->hole_len, sizeof(int) * (size_t)nc);
        sec->cap_holes = nc;
    }
    sec->hole_off[sec->n_holes] = off;
    sec->hole_len[sec->n_holes] = len;
    sec->n_holes++;
}

/* R0-R15 → 0-15；A → 11 (R11, 累加器)；WR0/WR2/WR4/... → 0,2,4,...；失败返回 -1 */
static int parse_reg(const char *s, int *is_word) {
    if (!s) return -1;
    *is_word = 0;
    if (s[0] == 'A' && s[1] == '\0') return 11;  /* A = R11 (sim251 RF_ACC) */
    if (s[0] == 'R') {
        char *end; long v = strtol(s + 1, &end, 10);
        if (*end == '\0' && v >= 0 && v <= 15) return (int)v;
    }
    if (s[0] == 'W' && s[1] == 'R') {
        char *end; long v = strtol(s + 2, &end, 10);
        if (*end == '\0' && v >= 0 && v <= 30 && (v % 2) == 0) { *is_word = 1; return (int)v; }
    }
    return -1;
}

/* DRk → k (0/4/8/12/.../60, 32 位双字寄存器), 失败返回 -1 */
static int parse_dr(const char *s) {
    if (!s || s[0] != 'D' || s[1] != 'R') return -1;
    char *end; long v = strtol(s + 2, &end, 10);
    if (*end != '\0' || v < 0 || v > 60 || (v % 4) != 0) return -1;
    return (int)v;
}

/* @WRn → WR 索引（16 位间接地址寄存器），失败返回 -1 */
static int parse_indirect_wr(const char *s) {
    if (!s || s[0] != '@' || s[1] != 'W' || s[2] != 'R') return -1;
    char *end; long v = strtol(s + 3, &end, 10);
    if (*end != '\0' || v < 0 || v > 30 || (v % 2) != 0) return -1;
    return (int)v;
}

/* @WRn+off → WR 索引 + 偏移（Keil 位移寻址 MOV @WRj+dis16,Rm）; 无 + 返回 0 偏移 */

/* sbit 位操作数的 "byte.bit" 形式 (如 "0x8E.7"). 非位寻址 SFR 的 sbit
 * (STC32G: AUXR=0x8E T0x12 / P_SW2=0xBA EAXFR 等) 不能用 8051 位地址,
 * Keil C251 源模式用 A9 前缀位指令显式带 byte+bit (实证 A9 D7 8E SETB T0x12). */
static bool parse_bit_byte_spec(const char *s, int *byte, int *bit) {
    if (!s) return false;
    const char *dot = strchr(s, '.');
    if (!dot) return false;
    char *e1 = NULL, *e2 = NULL;
    long b = strtol(s, &e1, 0);
    if (e1 != dot) return false;
    long bi = strtol(dot + 1, &e2, 0);
    if (*e2 != '\0' || b < 0 || b > 0xFF || bi < 0 || bi > 7) return false;
    *byte = (int)b; *bit = (int)bi;
    return true;
}

/* @DRn → DR 索引（24 位间接地址寄存器，far 指针访问），失败返回 -1 */
static int parse_indirect_dr(const char *s) {
    if (!s || s[0] != '@' || s[1] != 'D' || s[2] != 'R') return -1;
    char *end; long v = strtol(s + 3, &end, 10);
    if (*end != '\0' || v < 0 || v > 12 || (v % 4) != 0) return -1;
    return (int)v;
}

/* #imm / #0xHH 解析；base 0 失败（如 isel 硬编码的 #FFFF 无 0x 前缀）→ base 16 重试。
 * 失败返回 0 且 *ok=0 */
static long parse_imm(const char *s, int *ok) {
    *ok = 0;
    if (!s || s[0] != '#') return 0;
    char *end; long v = strtol(s + 1, &end, 0);
    if (*end == '\0') { *ok = 1; return v; }
    v = strtol(s + 1, &end, 16);
    if (*end == '\0') { *ok = 1; return v; }
    return 0;
}

static int is_label_instr(const AsmInstr *ins) {
    return ins && ins->op && ins->op[strlen(ins->op) - 1] == ':';
}

/* 条件跳转 / SJMP 操作码表（Source Mode 裸码，对照 decode_impl.inc cmp_branch） */
static int rel_jump_opcode(const char *op) {
    if (!strcmp(op, "SJMP")) return 0x80;
    if (!strcmp(op, "JE"))   return 0x68;  /* Z */
    if (!strcmp(op, "JNE"))  return 0x78;  /* !Z */
    if (!strcmp(op, "JG"))   return 0x38;  /* !cy&&!z 无符号> */
    if (!strcmp(op, "JLE"))  return 0x28;  /* cy||z 无符号<= */
    if (!strcmp(op, "JSL"))  return 0x48;  /* n!=ov 有符号< */
    if (!strcmp(op, "JSLE")) return 0x08;  /* n!=ov||z 有符号<= */
    if (!strcmp(op, "JSG"))  return 0x18;  /* n==ov&&!z 有符号> */
    if (!strcmp(op, "JSGE")) return 0x58;  /* n==ov 有符号>= */
    if (!strcmp(op, "JC"))   return 0x40;  /* cy */
    if (!strcmp(op, "JNC"))  return 0x50;  /* !cy */
    if (!strcmp(op, "JZ"))   return 0x60;  /* A==0 */
    if (!strcmp(op, "JNZ"))  return 0x70;  /* A!=0 */
    return -1;
}

/* 条件跳转反转（用于 rel8 越界降级：反转跳转跳过 LJMP 序列）。无条件跳转返回 -1 */
static int invert_jcc(int opcode) {
    switch (opcode) {
        case 0x68: return 0x78;  /* JE <-> JNE */
        case 0x78: return 0x68;
        case 0x38: return 0x28;  /* JG <-> JLE */
        case 0x28: return 0x38;
        case 0x48: return 0x58;  /* JSL <-> JSGE */
        case 0x58: return 0x48;
        case 0x08: return 0x18;  /* JSLE <-> JSG */
        case 0x18: return 0x08;
        case 0x40: return 0x50;  /* JC <-> JNC */
        case 0x50: return 0x40;
        case 0x60: return 0x70;  /* JZ <-> JNZ */
        case 0x70: return 0x60;
    }
    return -1;  /* SJMP 等无条件跳转 */
}

static const char* arg(const AsmInstr *ins, int i);   /* 前向声明 (定义在后) */

/* 反转后的条件跳转 opcode → 助记符 (与 rel_jump_opcode 互逆) */
static const char* jcc_mnemonic(int opcode) {
    switch (opcode) {
        case 0x68: return "JE";   case 0x78: return "JNE";
        case 0x38: return "JG";   case 0x28: return "JLE";
        case 0x48: return "JSL";  case 0x58: return "JSGE";
        case 0x08: return "JSLE"; case 0x18: return "JSG";
        case 0x40: return "JC";   case 0x50: return "JNC";
        case 0x60: return "JZ";   case 0x70: return "JNZ";
        case 0x80: return "SJMP";
    }
    return NULL;
}

/* 标签指令是否等于 name (标签文本 "name:") */
static int label_is(const AsmInstr *ins, const char *name) {
    if (!ins || !ins->op || !name) return 0;
    size_t n = strlen(name);
    return strncmp(ins->op, name, n) == 0 && ins->op[n] == ':';
}

static void free_asminstr_simple(AsmInstr *ai) {
    if (!ai) return;
    if (ai->args) {
        list_free(ai->args);      /* 释放 arg 字符串 + 节点 */
        free(ai->args);
    }
    if (ai->ssa) free(ai->ssa);
    free(ai->op);
    free(ai);
}

/* 死溢出槽存储删除: 目标为 __spill_N (或 __spill_N+2) 且该槽在整段代码中
 * 从未作为源操作数出现 → 删除该 MOV 存储 (MOV 不影响标志, 安全)。
 * 溢出槽符号按 ValueName 唯一, 整段 CODE 扫描不会跨函数误伤。幂等。 */
static void peephole_dead_spill(Section *sec) {
    if (!sec || !sec->asminstrs) return;
    int m = (int)list_len(sec->asminstrs);
    if (m < 1) return;
    AsmInstr **arr = malloc(sizeof(AsmInstr*) * m);
    int cnt = 0;
    for (Iter it = list_iter(sec->asminstrs); !iter_end(it);) {
        AsmInstr *ai = iter_next(&it);
        if (!ai) continue;
        arr[cnt++] = ai;
    }
    /* 收集被读取的溢出槽符号名 */
    List *reads = make_list();
    for (int i = 0; i < cnt; i++) {
        AsmInstr *ai = arr[i];
        if (!ai->args) continue;
        int idx = 0;
        for (Iter at = list_iter(ai->args); !iter_end(at);) {
            const char *a = iter_next(&at);
            if (idx >= 1 && a) {
                const char *p = strstr(a, "__spill_");
                while (p) {
                    const char *q = p + 8;
                    while (*q >= '0' && *q <= '9') q++;
                    char nm[48];
                    int len = (int)(q - p);
                    if (len > 0 && len < (int)sizeof(nm)) {
                        memcpy(nm, p, (size_t)len); nm[len] = 0;
                        int dup = 0;
                        for (Iter rt = list_iter(reads); !iter_end(rt);) {
                            if (strcmp((const char*)iter_next(&rt), nm) == 0) { dup = 1; break; }
                        }
                        if (!dup) list_push(reads, strdup(nm));
                    }
                    p = strstr(q, "__spill_");
                }
            }
            idx++;
        }
    }
    /* 删除写入未读槽的 MOV */
    List *nl = make_list();
    int removed = 0;
    for (int i = 0; i < cnt; i++) {
        AsmInstr *ai = arr[i];
        int drop = 0;
        if (ai->op && strcmp(ai->op, "MOV") == 0 && ai->args && list_len(ai->args) >= 2) {
            const char *dst = (const char*)list_get(ai->args, 0);
            const char *p = dst ? strstr(dst, "__spill_") : NULL;
            if (p) {
                const char *q = p + 8;
                while (*q >= '0' && *q <= '9') q++;
                char nm[48];
                int len = (int)(q - p);
                if (len > 0 && len < (int)sizeof(nm)) {
                    memcpy(nm, p, (size_t)len); nm[len] = 0;
                    int is_read = 0;
                    for (Iter rt = list_iter(reads); !iter_end(rt);) {
                        if (strcmp((const char*)iter_next(&rt), nm) == 0) { is_read = 1; break; }
                    }
                    if (!is_read) drop = 1;
                }
            }
        }
        if (drop) { free_asminstr_simple(ai); removed++; }
        else list_push(nl, ai);
    }
    list_free(reads); free(reads);
    if (removed > 0) {
        struct __ListNode *node = ((List*)sec->asminstrs)->head;
        while (node) { struct __ListNode *nxt = node->next; free(node); node = nxt; }
        free(sec->asminstrs);
        sec->asminstrs = nl;
    } else {
        struct __ListNode *node = nl->head;
        while (node) { struct __ListNode *nxt = node->next; free(node); node = nxt; }
        free(nl);
    }
    free(arr);
}

/* 跳转 peephole (语义等价, 只在组装后的 asm 指令表上做):
 *  (a) 删除目标为「下一条可达指令之前紧邻标签」的 SJMP (贯穿跳转, 2B/处)
 *  (b) `Jcc L1; SJMP L2; <标签...含 L1>` → `J!cc L2; <标签...含 L1>` (省 SJMP, 2B/处)
 *  幂等: c251_gen 与 c251_write_hex 都会调 c251_encode, 第二次跑不会再有匹配。 */
static void peephole_jumps(Section *sec) {
    if (!sec || !sec->asminstrs) return;
    int m = (int)list_len(sec->asminstrs);
    if (m < 2) return;
    AsmInstr **arr = malloc(sizeof(AsmInstr*) * m);
    int *keep = calloc(m, sizeof(int));
    int cnt = 0;
    for (Iter it = list_iter(sec->asminstrs); !iter_end(it);) {
        AsmInstr *ai = iter_next(&it);
        if (!ai) continue;
        arr[cnt] = ai; keep[cnt] = 1; cnt++;
    }
    /* (b) Jcc L1; SJMP L2 (后随标签含 L1) → J!cc L2 */
    for (int i = 0; i + 1 < cnt; i++) {
        if (!keep[i]) continue;
        int jop = rel_jump_opcode(arr[i]->op);
        if (jop < 0 || jop == 0x80) continue;
        const char *L1 = arg(arr[i], 0);
        if (!L1) continue;
        int j = i + 1;
        while (j < cnt && !keep[j]) j++;
        if (j >= cnt || !arr[j]->op || strcmp(arr[j]->op, "SJMP") != 0) continue;
        const char *L2 = arg(arr[j], 0);
        if (!L2) continue;
        int inv = invert_jcc(jop);
        const char *newmn = inv >= 0 ? jcc_mnemonic(inv) : NULL;
        if (!newmn) continue;
        /* 倒转后贯穿目标须是 L1: SJMP 之后(跳过标签)的标签集合里含 L1 */
        int fall_ok = 0;
        for (int k = j + 1; k < cnt; k++) {
            if (!keep[k]) continue;
            if (is_label_instr(arr[k])) {
                if (label_is(arr[k], L1)) { fall_ok = 1; break; }
                continue;
            }
            break;
        }
        if (!fall_ok) continue;
        /* 改 Jcc → J!cc L2 */
        char *dup = strdup(newmn);
        free(arr[i]->op);
        arr[i]->op = dup;
        if (arr[i]->args && list_len(arr[i]->args) > 0) {
            char *oldarg = (char*)list_get(arr[i]->args, 0);
            list_set(arr[i]->args, 0, strdup(L2));
            free(oldarg);
        }
        keep[j] = 0;   /* 删 SJMP */
    }
    /* (a) 删贯穿 SJMP: 后继第一个可达标签含目标 */
    for (int i = 0; i < cnt; i++) {
        if (!keep[i]) continue;
        if (!arr[i]->op || strcmp(arr[i]->op, "SJMP") != 0) continue;
        const char *L = arg(arr[i], 0);
        if (!L) continue;
        int hit = 0;
        for (int k = i + 1; k < cnt; k++) {
            if (!keep[k]) continue;
            if (is_label_instr(arr[k])) {
                if (label_is(arr[k], L)) { hit = 1; break; }
                continue;
            }
            break;
        }
        if (hit) keep[i] = 0;
    }
    /* 重建 asminstrs */
    List *nl = make_list();
    for (int i = 0; i < cnt; i++) {
        if (keep[i]) list_push(nl, arr[i]);
        else free_asminstr_simple(arr[i]);
    }
    /* 释放旧列表节点 (元素已移到 nl / 已 free, 不能用 list_free) */
    {
        struct __ListNode *node = ((List*)sec->asminstrs)->head;
        while (node) { struct __ListNode *nxt = node->next; free(node); node = nxt; }
        free(sec->asminstrs);
    }
    sec->asminstrs = nl;
    free(arr);
    free(keep);
}

/* 跳转序号是否已在降级集合中（重编码时决定发射 LJMP 序列） */
static int seq_is_degraded(List *degraded_seqs, int seq) {
    if (!degraded_seqs) return 0;
    for (Iter it = list_iter(degraded_seqs); !iter_end(it);) {
        int *sp = iter_next(&it);
        if (sp && *sp == seq) return 1;
    }
    return 0;
}

/* 符号查找（仿 c51_encode find_symbol_for_asm：带 '@' 前缀时跳过前缀再试） */
static int g_partial_encode = 0;   /* 1 = c251_gen 生成阶段: 未解析外部符号不报错 */

void c251_encode_set_partial(int on) { g_partial_encode = on ? 1 : 0; }

static Symbol *c251_find_symbol(const ObjFile *obj, const char *name) {
    if (!obj || !name) return NULL;
    for (Iter it = list_iter(obj->symbols); !iter_end(it);) {
        Symbol *s = iter_next(&it);
        if (s && s->name && strcmp(s->name, name) == 0) return s;
    }
    if (name[0] == '@') {
        for (Iter it = list_iter(obj->symbols); !iter_end(it);) {
            Symbol *s = iter_next(&it);
            if (s && s->name && strcmp(s->name, name + 1) == 0) return s;
        }
    }
    return NULL;
}

/* 符号地址 = sym->value（EDATA 从 0 布局，value 即地址，与 hex 输出一致） */
static unsigned symbol_addr(EncodeState *st, const char *name) {
    if (getenv("C251_DBG_SYM")) fprintf(stderr, "[sym] resolve: %s\n", name ? name : "?");
    /* 支持 (sym + N) 地址偏移语法 (0046-inits 等); buf 放函数作用域,
     * 因为 symname 会在下面的 if 块外使用 (出块后块内数组生命周期结束) */
    int addend = 0;
    const char *symname = name;
    char buf[128];
    if (name && name[0] == '(') {
        const char *p = name + 1;
        const char *plus = strchr(p, '+');
        if (plus) {
            int len = (int)(plus - p);
            while (len > 0 && (p[len-1] == ' ' || p[len-1] == '\t')) len--;
            if (len > 0 && len < (int)sizeof(buf)) {
                memcpy(buf, p, (size_t)len);
                buf[len] = '\0';
                symname = buf;
                addend = (int)strtol(plus + 1, NULL, 0);
            }
        }
    }
    Symbol *s = c251_find_symbol(st->obj, symname);
    if (s && s->section < 0 && !(s->flags & SYM_FLAG_EXTERN))
        return (unsigned)(s->value + addend);   /* _at_ 绝对地址符号 */
    if (!s || s->section < 0) {
        if (!g_partial_encode) c251_error("c251_encode: unknown symbol: %s\n", name);
        return 0;
    }
    if (getenv("C251_DEBUG_SYM")) {
        fprintf(stderr, "c251_encode: sym %s value=%d sec=%d kind=%d\n",
                symname, s->value, s->section, s->kind);
    }
    return (unsigned)(s->value + addend);
}

/* 解析 "@WRj+dis" / "@WRj+sym" (Keil 位移寻址):
 * dis 可为数值常量或符号表达式 (symbol_addr 可解析 sym / (sym + N))。
 * 返回 WR 起始字节寄存器号 (失败 -1); *addr 输出 16 位偏移。 */
static int parse_indirect_wr_dis(EncodeState *st, const char *s, int *addr) {
    if (addr) *addr = 0;
    if (!s || s[0] != '@' || s[1] != 'W' || s[2] != 'R') return -1;
    char *end; long v = strtol(s + 3, &end, 10);
    if (v < 0 || v > 30 || (v % 2) != 0) return -1;
    if (*end != '+') return -1;
    const char *rest = end + 1;
    if (!rest[0]) return -1;
    if ((rest[0] >= '0' && rest[0] <= '9') || rest[0] == '-') {
        char *e2 = NULL;
        long o = strtol(rest, &e2, 0);
        if (!e2 || *e2 != '\0') return -1;
        if (addr) *addr = (int)(o & 0xFFFF);
        return (int)v;
    }
    if (addr) *addr = (int)(symbol_addr(st, rest) & 0xFFFF);
    return (int)v;
}

/* 判定操作数是否为符号名：非 #imm、非 R0-R7、非 WRj、非纯数字 */
static int is_symbol_arg(const char *s) {
    if (!s || s[0] == '\0' || s[0] == '#') return 0;
    if (s[0] == 'R' && s[1] >= '0' && s[1] <= '7' && s[2] == '\0') return 0;
    if (s[0] == 'W' && s[1] == 'R') return 0;
    if (s[0] == '@' && s[1] == 'W' && s[2] == 'R') return 0;  /* @WRj 间接 */
    char *end; strtol(s, &end, 0);
    if (*end == '\0' && end != s) return 0;  /* 纯数字字面量 */
    return 1;
}

static const char* arg(const AsmInstr *ins, int i) {
    if (!ins->args) return NULL;
    int n = 0;
    for (Iter it = list_iter(ins->args); !iter_end(it);) {
        const char *a = iter_next(&it);
        if (n == i) return a;
        n++;
    }
    return NULL;
}

static int encode_instr(EncodeState *st, AsmInstr *ins) {
    if (!ins || !ins->op) return 0;
    if (is_label_instr(ins)) {
        /* 记录标签位置（去尾部 ':'）。同名标签跨函数重复（L1/L2/L3 每函数重置），
         * 故 value 存 List<int*> 位置列表，resolve 时按 offset 找最近的前驱标签。 */
        size_t n = strlen(ins->op);
        char *lbl = strdup(ins->op);
        if (n > 0 && lbl[n - 1] == ':') lbl[n - 1] = '\0';
        int *pos = malloc(sizeof(int)); *pos = st->pc;
        List *positions = (List*)dict_get(st->label_pos, lbl);
        if (!positions) {
            positions = make_list();
            dict_put(st->label_pos, lbl, positions);
        }
        list_push(positions, pos);
        /* 函数标签 `_name:` → 更新函数符号 value（代码偏移，供 LJMP/LCALL fixup） */
        if (lbl[0] == '_') {
            Symbol *s = c251_find_symbol(st->obj, lbl + 1);
            if (s && s->kind == SYM_FUNC) s->value = st->pc;
        }
        return 0;
    }

    const char *op = ins->op;
    const char *a1 = arg(ins, 0), *a2 = arg(ins, 1);
    int w1 = 0, w2 = 0, ok = 0;
    long imm;

    if (!strcmp(op, "NOP")) {
        if (ins->ssa && !strcmp(ins->ssa, "#vector_gap"))
            sec_add_hole(st->sec, st->pc, 1);
        emit1(st, 0x00);
        return 0;
    }
    /* 内部伪指令 (startup init 数据表/表基址/raw byte) */
    if (!strcmp(op, "DB")) {
        long v = a1 ? strtol(a1, NULL, 0) : 0;
        emit1(st, (unsigned char)(v & 0xFF));
        return 0;
    }
    if (!strcmp(op, "LDPTR")) {
        emit3(st, 0x90, 0x00, 0x00);
        AbsFixup *fx = malloc(sizeof(AbsFixup));
        fx->offset = st->pc - 3;
        fx->symbol = strdup(a1 ? a1 : "");
        list_push(st->abslabfixups, fx);
        return 0;
    }
    if (!strcmp(op, "MOVC")) {
        if (a1 && a2 && !strcmp(a1, "A")) {
            if (!strcmp(a2, "@A+DPTR")) { emit1(st, 0x93); return 0; }
            if (!strcmp(a2, "@A+PC"))   { emit1(st, 0x83); return 0; }
        }
        return -1;
    }
    if (!strcmp(op, "RET"))            { emit1(st, 0x22); return 0; }
    if (!strcmp(op, "RETI"))           { emit1(st, 0x32); return 0; }  /* 中断返回 */

    /* SETB/CLR/CPL bit: D2/C2/B2 + bit addr (8051 位寻址; sim251 bit_8051_decode) */
    if (!strcmp(op, "SETB") || !strcmp(op, "CLR") || !strcmp(op, "CPL")) {
        /* 位累加器 C: SETB C=D3 / CLR C=C3 / CPL C=B3 (Source Mode 8051 兼容) */
        if (a1 && !strcmp(a1, "C")) {
            emit1(st, !strcmp(op, "SETB") ? 0xD3 : (!strcmp(op, "CLR") ? 0xC3 : 0xB3));
            return 0;
        }
        /* 累加器 A: CLR A=E4 (1B) / CPL A=F4 (1B, 8051 兼容) */
        if (a1 && !strcmp(a1, "A")) {
            if (!strcmp(op, "CLR")) { emit1(st, 0xE4); return 0; }
            if (!strcmp(op, "CPL")) { emit1(st, 0xF4); return 0; }
            return -1;
        }
        {   /* 非位寻址 SFR 的 sbit: 0xA9 前缀位指令 (显式 byte+bit) */
            int bb = 0, bn = 0;
            if (parse_bit_byte_spec(a1, &bb, &bn)) {
                int opc = !strcmp(op, "SETB") ? 0xD : (!strcmp(op, "CLR") ? 0xC : 0xB);
                emit3(st, 0xA9, (unsigned char)((opc << 4) | (bn & 7)), (unsigned char)(bb & 0xFF));
                return 0;
            }
        }
        char *end = NULL;
        long ba = a1 ? strtol(a1, &end, 16) : -1;
        if (a1 && *a1 != '#' && end && *end == '\0' && ba >= 0 && ba <= 0xFF) {
            emit2(st, !strcmp(op, "SETB") ? 0xD2 : (!strcmp(op, "CLR") ? 0xC2 : 0xB2),
                  (unsigned char)(ba & 0xFF));
            return 0;
        }
        return -1;
    }

    /* PUSH dir8 / POP dir8 (8051 兼容, 递归栈保护用; R0-R7 → 地址 0x00-0x07) */
    if (!strcmp(op, "PUSH") || !strcmp(op, "POP")) {
        int r1 = parse_reg(a1, &w1);
        if (r1 >= 0 && !w1) {
            /* 251 源模式: PUSH Rm = CA (m<<4|8) / POP = DA (Keil golden: PUSH R7=CA78, PUSH R11=CAB8) */
            emit2(st, !strcmp(op, "PUSH") ? 0xCA : 0xDA,
                  (unsigned char)((r1 << 4) | 8));
            return 0;
        }
        if (r1 >= 0 && w1) {
            /* PUSH WRj = CA ((j/2)<<4|9) / POP = DA; j 是起始字节寄存器号 (Keil PUSH WR6=CA39) */
            emit2(st, !strcmp(op, "PUSH") ? 0xCA : 0xDA,
                  (unsigned char)(((r1 / 2) << 4) | 9));
            return 0;
        }
        /* PUSH/POP dir8 (SFR 地址, 如 PSW=0xD0) */
        {
            char *end; long dir = strtol(a1, &end, 16);
            if (a1 && *a1 != '#' && *end == '\0' && dir >= 0x80 && dir <= 0xFF) {
                emit2(st, !strcmp(op, "PUSH") ? 0xC0 : 0xD0, (unsigned char)(dir & 0xFF));
                return 0;
            }
        }
        return -1;
    }

    /* LCALL sym: 12 hi lo (Keil C251 实测用 LCALL, golden tmp_func3.src)；
     * 函数符号 value 编码中才确定 → 占位 + AbsFixup 两遍填充 */
    if (!strcmp(op, "LCALL")) {
        const char *tgt = a1;
        if (tgt && is_symbol_arg(tgt)) {
            emit3(st, 0x12, 0x00, 0x00);
            AbsFixup *fx = malloc(sizeof(AbsFixup));
            fx->offset = st->pc - 3;
            fx->symbol = strdup(tgt);
            list_push(st->absfixups, fx);
            return 0;
        }
        /* @WRj 间接调用 (0089-fptr) */
        if (tgt && tgt[0] == '@') {
            int w = parse_indirect_wr(tgt);
            if (w >= 0) {
                emit2(st, 0x99, (unsigned char)(((w / 2) << 4)));
                return 0;
            }
        }
        return -1;
    }

    /* LJMP sym: 02 hi lo (入口 stub 跳 main)；同样两遍填充 */
    if (!strcmp(op, "LJMP")) {
        const char *tgt = a1;
        if (tgt && is_symbol_arg(tgt)) {
            emit3(st, 0x02, 0x00, 0x00);
            AbsFixup *fx = malloc(sizeof(AbsFixup));
            fx->offset = st->pc - 3;
            fx->symbol = strdup(tgt);
            list_push(st->absfixups, fx);
            return 0;
        }
        return -1;
    }

    /* MOVZ WRj,Rm: 0A (j/2)4|m (字节零扩展, functional.py movz_wr_rn) */
    if (!strcmp(op, "MOVZ")) {
        int r1 = parse_reg(a1, &w1);
        int r2 = parse_reg(a2, &w2);
        if (r1 >= 0 && w1 && r2 >= 0 && !w2)
            { emit2(st, 0x0A, (unsigned char)(((r1 / 2) << 4) | r2)); return 0; }
        return -1;
    }

    /* MOVS WRj,Rm: 1A (j/2)4|m (字节符号扩展) */
    if (!strcmp(op, "MOVS")) {
        int r1 = parse_reg(a1, &w1);
        int r2 = parse_reg(a2, &w2);
        if (r1 >= 0 && w1 && r2 >= 0 && !w2)
            { emit2(st, 0x1A, (unsigned char)(((r1 / 2) << 4) | r2)); return 0; }
        return -1;
    }

    /* 条件跳转 / SJMP（rel8，第二遍 resolve_fixups 填充；越界时降级 LJMP 序列） */
    {
        int jop = rel_jump_opcode(op);
        if (jop >= 0) {
            const char *tgt = a1;
            int seq = st->jump_seq++;
            if (tgt && seq_is_degraded(st->degraded_seqs, seq)) {
                /* 降级为 LJMP 绝对跳转（重编码轮次中）:
                 *   无条件 SJMP → 02 hi lo (3 字节)
                 *   条件跳转 → 反转跳转 rel=3 (跳过 LJMP) + 02 hi lo (5 字节) */
                if (jop == 0x80) {
                    emit3(st, 0x02, 0x00, 0x00);
                    AbsFixup *fx = malloc(sizeof(AbsFixup));
                    fx->offset = st->pc - 3;
                    fx->symbol = strdup(tgt);
                    list_push(st->abslabfixups, fx);
                } else {
                    int inv = invert_jcc(jop);
                    if (inv < 0) return -1;
                    emit2(st, (unsigned char)inv, 0x03);  /* 反转跳转：目标 = LJMP 之后 (rel=3) */
                    emit3(st, 0x02, 0x00, 0x00);
                    AbsFixup *fx = malloc(sizeof(AbsFixup));
                    fx->offset = st->pc - 3;
                    fx->symbol = strdup(tgt);
                    list_push(st->abslabfixups, fx);
                }
                return 0;
            }
            emit2(st, (unsigned char)jop, 0x00);  /* rel 占位 */
            if (tgt) {
                RelFixup *fx = malloc(sizeof(RelFixup));
                fx->offset = st->pc - 2;
                fx->label = strdup(tgt);
                fx->seq = seq;
                list_push(st->fixups, fx);
            }
            return 0;
        }
    }

    /* CJNE A,#d8,label (0xB4): 3 字节比较不相同跳转 (等价 CMP A,#imm; JNE) */
    if (!strcmp(op, "CJNE") && a1 && !strcmp(a1, "A") && a2 && a2[0] == '#'
        && arg(ins, 2)) {
        const char *a3 = arg(ins, 2);
        int ok = 0;
        long imm = parse_imm(a2, &ok);
        if (!ok || imm < 0 || imm > 255) return -1;
        int seq = st->jump_seq++;
        if (seq_is_degraded(st->degraded_seqs, seq)) {
            /* 降级: CMP A,#imm (3B); JE +3 (2B); LJMP target (3B) */
            emit2(st, 0x6A, (unsigned char)((11 << 4) | 0x0));
            emit1(st, (unsigned char)(imm & 0xFF));
            emit2(st, 0x68, 0x03);  /* JE 跳过 3B LJMP */
            emit3(st, 0x02, 0x00, 0x00);
            AbsFixup *fx = malloc(sizeof(AbsFixup));
            fx->offset = st->pc - 3;
            fx->symbol = strdup(a3);
            list_push(st->abslabfixups, fx);
            return 0;
        }
        emit3(st, 0xB4, (unsigned char)(imm & 0xFF), 0x00);
        RelFixup *fx = malloc(sizeof(RelFixup));
        fx->offset = st->pc - 3;
        fx->label = strdup(a3);
        fx->seq = seq;
        list_push(st->fixups, fx);
        return 0;
    }

    /* JB bit,label (0x20) / JNB bit,label (0x30): bit addr + rel8;
     * 越界降级: 反转位跳转 (rel=3) + LJMP 绝对跳转 */
    if (!strcmp(op, "JB") || !strcmp(op, "JNB")) {
        int bb = 0, bn = 0;
        if (a2 && parse_bit_byte_spec(a1, &bb, &bn)) {
            /* 非位寻址 SFR sbit: A9 (op<<4|bit) byte rel8 */
            int seq = st->jump_seq++;
            int opc = !strcmp(op, "JB") ? 0x2 : 0x3;
            if (seq_is_degraded(st->degraded_seqs, seq)) {
                emit3(st, 0xA9, (unsigned char)(((opc == 0x2 ? 0x3 : 0x2) << 4) | bn),
                      (unsigned char)(bb & 0xFF));
                emit1(st, 0x03);
                emit3(st, 0x02, 0x00, 0x00);
                AbsFixup *fx = malloc(sizeof(AbsFixup));
                fx->offset = st->pc - 3;
                fx->symbol = strdup(a2);
                list_push(st->abslabfixups, fx);
                return 0;
            }
            emit3(st, 0xA9, (unsigned char)((opc << 4) | bn), (unsigned char)(bb & 0xFF));
            emit1(st, 0x00);
            RelFixup *fx = malloc(sizeof(RelFixup));
            fx->offset = st->pc - 2;
            fx->label = strdup(a2);
            fx->seq = seq;
            list_push(st->fixups, fx);
            return 0;
        }
        char *end = NULL; long ba = a1 ? strtol(a1, &end, 16) : -1;
        if (a1 && *a1 != '#' && end && *end == '\0' && ba >= 0 && ba <= 0xFF && a2) {
            int seq = st->jump_seq++;
            if (seq_is_degraded(st->degraded_seqs, seq)) {
                emit2(st, !strcmp(op, "JB") ? 0x30 : 0x20, (unsigned char)(ba & 0xFF));
                emit1(st, 0x03);
                emit3(st, 0x02, 0x00, 0x00);
                AbsFixup *fx = malloc(sizeof(AbsFixup));
                fx->offset = st->pc - 3;
                fx->symbol = strdup(a2);
                list_push(st->abslabfixups, fx);
                return 0;
            }
            emit2(st, !strcmp(op, "JB") ? 0x20 : 0x30, (unsigned char)(ba & 0xFF));
            emit1(st, 0x00); /* rel 占位 (必须占位, 否则下一条指令覆盖 rel 槽) */
            RelFixup *fx = malloc(sizeof(RelFixup));
            fx->offset = st->pc - 2;
            fx->label = strdup(a2);
            fx->seq = seq;
            list_push(st->fixups, fx);
            return 0;
        }
        return -1;
    }

    /* MOVX A,@DPTR (E0) / MOVX @DPTR,A (F0): xdata 访问 (8051/251 兼容) */
    if (!strcmp(op, "MOVX")) {
        if (a1 && !strcmp(a1, "A") && a2 && !strcmp(a2, "@DPTR")) { emit1(st, 0xE0); return 0; }
        if (a1 && !strcmp(a1, "@DPTR") && a2 && !strcmp(a2, "A")) { emit1(st, 0xF0); return 0; }
        return -1;
    }

    if (!strcmp(op, "MOV")) {
        /* MOV DPTR,#imm16/sym → 90 hi lo (8051/251 兼容, xdata 直接寻址) */
        if (a1 && !strcmp(a1, "DPTR") && a2 && a2[0] == '#') {
            const char *e = a2 + 1;
            int ok2 = 0;
            long imm2 = parse_imm(a2, &ok2);
            if (!ok2 && e && e[0]) {
                unsigned ad = symbol_addr(st, e);
                emit3(st, 0x90, (unsigned char)((ad >> 8) & 0xFF), (unsigned char)(ad & 0xFF));
                return 0;
            }
            if (ok2) {
                emit3(st, 0x90, (unsigned char)((imm2 >> 8) & 0xFF), (unsigned char)(imm2 & 0xFF));
                return 0;
            }
            return -1;
        }
        /* DR 形态 (Keil C251 golden 验证: 7F20/7F17 MOV DRk,DRk; 7E1F0000 MOV DR4,out;
         * 7A1F0000 MOV g,DR4)。必须排在 C/bit 与通用 WRj/Rm 分支之前 (DR 不是 WR/Rm)。 */
        {
            int d1 = parse_dr(a1), d2 = parse_dr(a2);
            if (d1 >= 0 && d2 >= 0) {
                emit2(st, 0x7F, (unsigned char)(((d1 / 4) << 4) | (d2 / 4)));
                return 0;
            }
            if (d1 >= 0 && a2 && a2[0] != '#' && is_symbol_arg(a2)) {
                unsigned addr = symbol_addr(st, a2);
                emit4(st, 0x7E, (unsigned char)(((d1 / 4) << 4) | 0x0F),
                      (unsigned char)((addr >> 8) & 0xFF), (unsigned char)(addr & 0xFF));
                return 0;
            }
            if (d1 >= 0 && a2 && a2[0] == '#') {
                /* MOV DRk,#imm16 (Keil g6: 7E180001 MOV DR4,#01H) — 高位字 0, 零扩展;
                 * 负 imm16 → kind 0xC (高位字 0xFFFF 符号扩展, Keil 7E1CFFFD 同款) */
                imm = parse_imm(a2, &ok);
                if (!ok) return -1;
                if (imm < 0) {
                    if (imm < -32768) return -1;
                    unsigned u = (unsigned)(imm & 0xFFFF);
                    emit4(st, 0x7E, (unsigned char)(((d1 / 4) << 4) | 0xC),
                          (unsigned char)((u >> 8) & 0xFF), (unsigned char)(u & 0xFF));
                    return 0;
                }
                if (imm > 0xFFFF) return -1;
                emit4(st, 0x7E, (unsigned char)(((d1 / 4) << 4) | 0x8),
                      (unsigned char)((imm >> 8) & 0xFF), (unsigned char)(imm & 0xFF));
                return 0;
            }
            if (d2 >= 0 && a1 && a1[0] != '#' && is_symbol_arg(a1)) {
                unsigned addr = symbol_addr(st, a1);
                emit4(st, 0x7A, (unsigned char)(((d2 / 4) << 4) | 0x0F),
                      (unsigned char)((addr >> 8) & 0xFF), (unsigned char)(addr & 0xFF));
                return 0;
            }
        }
        /* 位操作: MOV C,bit (0xA2) / MOV bit,C (0x92) — 8051 位寻址;
         * 非位寻址 SFR sbit → A9 前缀 (9=bit←C, A=C←bit) */
        {
            int bb = 0, bn = 0;
            if (a1 && !strcmp(a1, "C") && parse_bit_byte_spec(a2, &bb, &bn)) {
                emit3(st, 0xA9, (unsigned char)((0xA << 4) | (bn & 7)), (unsigned char)(bb & 0xFF));
                return 0;
            }
            if (a2 && !strcmp(a2, "C") && parse_bit_byte_spec(a1, &bb, &bn)) {
                emit3(st, 0xA9, (unsigned char)((0x9 << 4) | (bn & 7)), (unsigned char)(bb & 0xFF));
                return 0;
            }
        }
        if (a1 && !strcmp(a1, "C")) {
            char *end = NULL; long ba = a2 ? strtol(a2, &end, 16) : -1;
            if (a2 && *a2 != '#' && end && *end == '\0' && ba >= 0 && ba <= 0xFF) {
                emit2(st, 0xA2, (unsigned char)(ba & 0xFF)); return 0;
            }
            return -1;
        }
        if (a2 && !strcmp(a2, "C")) {
            char *end = NULL; long ba = a1 ? strtol(a1, &end, 16) : -1;
            if (a1 && *a1 != '#' && end && *end == '\0' && ba >= 0 && ba <= 0xFF) {
                emit2(st, 0x92, (unsigned char)(ba & 0xFF)); return 0;
            }
            return -1;
        }
        if (getenv("C251_DBG_MOV")) fprintf(stderr, "MOV op args: %s %s\n", a1 ? a1 : "?", a2 ? a2 : "?");
        /* M3: sfr 8 位访问 — MOV A,#imm (0x74) / MOV A,dir8 (0xE5 xx) / MOV dir8,A (0xF5 xx) */
        /* dir8 无 # 前缀: 0x80-0xFF (SFR 直接地址) */
        if (a1 && strcmp(a1, "A") == 0) {
            if (a2 && a2[0] == '#') {
                int ok = 0;
                long imm = parse_imm(a2, &ok);
                if (ok) { emit2(st, 0x74, (unsigned char)(imm & 0xFF)); return 0; }
            }
            { /* MOV A,dir8 */
                char *end; long dir = strtol(a2, &end, 16);
                if (a2 && *a2 != '#' && *end == '\0' && dir >= 0x80 && dir <= 0xFF) { emit2(st, 0xE5, (unsigned char)(dir & 0xFF)); return 0; }
            }
            int r2 = parse_reg(a2, &w2);
            if (r2 >= 0 && !w2) {
                /* MOV A,Rn: 0xE8+n 只覆盖 R0-R7 (1 字节)。R8-R15 时 0xE8+n 会
                 * 溢出到 0xF0+ (0xF4=CPL A!) → 必须走通用 MOV Rm,Rn (0x7C)。
                 * (32 位 DIV/MOD 符号测试 MOV A,R12 读错累加器根因。) */
                if (r2 <= 7) emit1(st, (unsigned char)(0xE8 + r2));
                else emit2(st, 0x7C, (unsigned char)((11 << 4) | r2));
                return 0;
            }
            if (is_symbol_arg(a2)) {
                /* MOV A,dir16 (EDATA 符号): 7E B3 hi lo (32 位 divmod 符号字节读) */
                unsigned addr = symbol_addr(st, a2);
                emit4(st, 0x7E, 0xB3,
                      (unsigned char)((addr >> 8) & 0xFF), (unsigned char)(addr & 0xFF));
                return 0;
            }
            return -1;
        }
        /* MOV dir8,#imm8: 75 dir data (3B, 比 MOV A,#imm; MOV dir,A 的 4B 省 1B) */
        if (a1 && a1[0] != '#' && a2 && a2[0] == '#') {
            char *dend = NULL; long d8 = strtol(a1, &dend, 16);
            int iok = 0; long iv = parse_imm(a2, &iok);
            if (dend && *dend == '\0' && d8 >= 0x80 && d8 <= 0xFF && iok) {
                emit3(st, 0x75, (unsigned char)(d8 & 0xFF), (unsigned char)(iv & 0xFF));
                return 0;
            }
        }
        /* MOV dir8,WRj: 7A (j/2)5 dir8 (mov_op1_reg case 0x5) — 低字写 dir8/dir8+1,
         * 用于 MOV 0x82,WRk 设置 DPL/DPH (小端字节对 → DPTR) */
        if (a1 && a1[0] != '#' && a2) {
            char *dend = NULL; long d8 = strtol(a1, &dend, 16);
            int rw = 0;
            int r2 = parse_reg(a2, &rw);
            if (dend && *dend == '\0' && d8 >= 0x80 && d8 <= 0xFF && r2 >= 0 && rw) {
                emit3(st, 0x7A, (unsigned char)(((r2 / 2) << 4) | 0x5), (unsigned char)(d8 & 0xFF));
                return 0;
            }
        }
        if (a2 && strcmp(a2, "A") == 0) {
            { /* MOV dir8,A */
                char *end; long dir = strtol(a1, &end, 16);
                if (a1 && *a1 != '#' && *end == '\0' && dir >= 0x80 && dir <= 0xFF) { emit2(st, 0xF5, (unsigned char)(dir & 0xFF)); return 0; }
            }
            { /* MOV Rn,A: 0xF8+n 只覆盖 R0-R7；R8-R15 走 MOV Rm,Rn (0x7C) */
                int r1 = parse_reg(a1, &w1);
                if (r1 >= 0 && !w1) {
                    if (r1 <= 7) emit1(st, (unsigned char)(0xF8 + r1));
                    else emit2(st, 0x7C, (unsigned char)((r1 << 4) | 11));
                    return 0;
                }
            }
        }
        /* @DRk 间接目标 (far 指针写): MOV @DRk,Rm = 7A (k/4)B (m)0;
         * MOV @DRk,WRj = 7E (k/4)1A (j/2)0 (decode inc_dec_short sel2, b1&2) */
        int indd1 = parse_indirect_dr(a1);
        if (indd1 >= 0) {
            int r2 = parse_reg(a2, &w2);
            if (r2 >= 0 && w2) {
                emit3(st, 0x7E, (unsigned char)(((indd1 / 4) << 4) | 0x1A),
                      (unsigned char)((r2 / 2) << 4));
                return 0;
            }
            if (r2 >= 0 && !w2) {
                emit3(st, 0x7A, (unsigned char)(((indd1 / 4) << 4) | 0xB),
                      (unsigned char)(r2 << 4));
                return 0;
            }
            return -1;
        }
        /* @DRk 间接源 (far 指针读): MOV Rm,@DRk = 7E (k/4)B (m)0;
         * MOV WRj,@DRk = 7E (k/4)0A (j/2)0 */
        int indd2 = parse_indirect_dr(a2);
        if (indd2 >= 0) {
            int r1b = parse_reg(a1, &w1);
            if (r1b >= 0 && w1) {
                emit3(st, 0x7E, (unsigned char)(((indd2 / 4) << 4) | 0x0A),
                      (unsigned char)((r1b / 2) << 4));
                return 0;
            }
            if (r1b >= 0 && !w1) {
                emit3(st, 0x7E, (unsigned char)(((indd2 / 4) << 4) | 0xB),
                      (unsigned char)(r1b << 4));
                return 0;
            }
            return -1;
        }
        /* @WRj+dis16 间接目标 (Keil 位移寻址): MOV @WRj+dis16,Rm = 19 (m<<4|j/2) hi lo;
         * 字级 MOV @WRj+dis16,WRk = 59 ((k/2)<<4|j/2) hi lo */
        int off1 = 0;
        int indo1 = parse_indirect_wr_dis(st, a1, &off1);
        if (indo1 >= 0) {
            int r2 = parse_reg(a2, &w2);
            if (r2 >= 0 && w2) {
                emit4(st, 0x59, (unsigned char)(((r2 / 2) << 4) | (indo1 / 2)),
                      (unsigned char)((off1 >> 8) & 0xFF), (unsigned char)(off1 & 0xFF));
                return 0;
            }
            if (r2 >= 0 && !w2 && r2 <= 15) {
                emit4(st, 0x19, (unsigned char)((r2 << 4) | (indo1 / 2)),
                      (unsigned char)((off1 >> 8) & 0xFF), (unsigned char)(off1 & 0xFF));
                return 0;
            }
            return -1;
        }
        /* @WRj 间接目标: MOV @WRk,src (7A (k/2)A (src/2)0, decode_impl.inc case 0x9/0xA) */
        int ind1 = parse_indirect_wr(a1);
        if (ind1 >= 0) {
            int r2 = parse_reg(a2, &w2);
            if (r2 >= 0 && w2) {
                emit3(st, 0x7A, (unsigned char)(((ind1 / 2) << 4) | 0xA),
                      (unsigned char)((r2 / 2) << 4));
                return 0;
            }
            if (r2 >= 0 && !w2) {
                emit3(st, 0x7A, (unsigned char)(((ind1 / 2) << 4) | 0x9),
                      (unsigned char)(r2 << 4));
                return 0;
            }
            return -1;
        }
        /* @WRj+dis16 间接源: MOV Rm,@WRj+dis16 = 09 (m<<4|j/2) hi lo;
         * 字级 MOV WRk,@WRj+dis16 = 49 ((k/2)<<4|j/2) hi lo */
        int off2 = 0;
        int indo2 = parse_indirect_wr_dis(st, a2, &off2);
        if (indo2 >= 0) {
            int r1b = parse_reg(a1, &w1);
            if (r1b >= 0 && w1) {
                emit4(st, 0x49, (unsigned char)(((r1b / 2) << 4) | (indo2 / 2)),
                      (unsigned char)((off2 >> 8) & 0xFF), (unsigned char)(off2 & 0xFF));
                return 0;
            }
            if (r1b >= 0 && !w1 && r1b <= 15) {
                emit4(st, 0x09, (unsigned char)((r1b << 4) | (indo2 / 2)),
                      (unsigned char)((off2 >> 8) & 0xFF), (unsigned char)(off2 & 0xFF));
                return 0;
            }
            return -1;
        }
        /* @WRj 间接源: MOV dst,@WRk。
         * 读形态 (decode case 0xA/0x9): b1 高半字节=目标, b2 高半字节=地址寄存器。
         * MOV WRj,@WRk = 7E ((j/2)4|A) ((k/2)4|0); MOV Rm,@WRk = 7E ((m)4|9) ((k/2)4|0) */
        int ind2 = parse_indirect_wr(a2);
        if (ind2 >= 0) {
            int r1b = parse_reg(a1, &w1);
            if (r1b >= 0 && w1) {
                emit3(st, 0x7E, (unsigned char)(((r1b / 2) << 4) | 0xA),
                      (unsigned char)((ind2 / 2) << 4));
                return 0;
            }
            if (r1b >= 0 && !w1) {
                /* 8 位读 (decode case 0x9: Rm,@WRj): 地址在 b1, 目标在 b2 */
                emit3(st, 0x7E, (unsigned char)(((ind2 / 2) << 4) | 0x9),
                      (unsigned char)(r1b << 4));
                return 0;
            }
            return -1;
        }
        int r1 = parse_reg(a1, &w1);
        if (r1 >= 0 && w1) { /* WRj 目标 */
            if (a2 && a2[0] == '#') {
                /* #SYM 优先：符号地址立即数（ADDR 产物物化，如 MOV WRj,#g_x）。
                 * 必须在 parse_imm 之前判定——parse_imm 的 base-16 兜底会把
                 * 符号名 "a".."f"/"1a" 等误解析为十六进制数字（0092 变量 a）。 */
                if (a2[1] != '\0' && is_symbol_arg(a2 + 1) &&
                    c251_find_symbol(st->obj, a2 + 1)) {
                    unsigned addr = symbol_addr(st, a2 + 1);
                    emit4(st, 0x7E, (unsigned char)(((r1 / 2) << 4) | 0x4),
                          (unsigned char)((addr >> 8) & 0xFF), (unsigned char)(addr & 0xFF));
                    return 0;
                }
                imm = parse_imm(a2, &ok);
                if (ok) {
                    emit4(st, 0x7E, (unsigned char)(((r1 / 2) << 4) | 0x4),
                          (unsigned char)((imm >> 8) & 0xFF), (unsigned char)(imm & 0xFF));
                    return 0;
                }
                return -1;
            }
            int r2 = parse_reg(a2, &w2);
            if (r2 >= 0 && w2) { emit2(st, 0x7D, (unsigned char)(((r1 / 2) << 4) | (r2 / 2))); return 0; }
            if (is_symbol_arg(a2)) {
                /* MOV WRj,dir16: 7E (j/2)7 hi lo (decode_impl.inc case 0x7) */
                unsigned addr = symbol_addr(st, a2);
                emit4(st, 0x7E, (unsigned char)(((r1 / 2) << 4) | 0x7),
                      (unsigned char)((addr >> 8) & 0xFF), (unsigned char)(addr & 0xFF));
                return 0;
            }
        } else if (r1 >= 0) { /* Rm 目标 */
            if (a2 && a2[0] == '#') {
                imm = parse_imm(a2, &ok);
                if (!ok) return -1;
                emit3(st, 0x7E, (unsigned char)((r1 << 4) | 0x0), (unsigned char)(imm & 0xFF));
                return 0;
            }
            int r2 = parse_reg(a2, &w2);
            if (r2 >= 0 && !w2) { emit2(st, 0x7C, (unsigned char)((r1 << 4) | r2)); return 0; }
            if (is_symbol_arg(a2)) {
                /* MOV Rm,dir16: 7E m3 hi lo (decode_impl.inc case 0x3) */
                unsigned addr = symbol_addr(st, a2);
                emit4(st, 0x7E, (unsigned char)((r1 << 4) | 0x3),
                      (unsigned char)((addr >> 8) & 0xFF), (unsigned char)(addr & 0xFF));
                return 0;
            }
        } else if (a1 && !strcmp(a1, "SP")) {
            /* MOV SP,#imm: 75 81 v (8051/251 兼容, 启动代码初始化栈用)。
             * SP 动态化: = EDATA 段末尾 + 栈余量 (栈向下增长不碰全局/spill 槽)。
             * 0041-queen: _heap[1024] 全局占 0x84-0x483, 硬编码 SP=0xDF 使栈区与
             * _heap 重叠 — calloc 清零覆盖 PUSH 保存区 → 递归结果错 (N=0)。
             * 段末尾 > 0xFF 时用 MOV DR60,#imm16 (SPX: 7E F8 hi lo)。 */
            if (a2 && a2[0] == '#') {
                unsigned sp = 0xDF;
                for (Iter sit = list_iter(st->obj->sections); !iter_end(sit);) {
                    Section *sec = iter_next(&sit);
                    if (sec && sec->kind == SEC_EDATA && sec->bytes_len > 0) {
                        sp = (unsigned)sec->bytes_len + 0x200;  /* 段末尾 + 512B 栈余量 */
                        if (sp > 0xFF00) sp = 0xFF00;
                        break;
                    }
                }
                if (sp <= 0xFF) {
                    emit3(st, 0x75, 0x81, (unsigned char)(sp & 0xFF));
                } else {
                    emit4(st, 0x7E, 0xF8, (unsigned char)((sp >> 8) & 0xFF),
                          (unsigned char)(sp & 0xFF));
                }
                return 0;
            }
        } else if (is_symbol_arg(a1)) {
            /* 目标是符号：MOV SYM,src */
            int r2 = parse_reg(a2, &w2);
            unsigned addr = symbol_addr(st, a1);
            if (r2 >= 0 && w2) {
                /* MOV dir16,WRj: 7A (j/2)7 hi lo (mov_op1_reg case 0x7) */
                emit4(st, 0x7A, (unsigned char)(((r2 / 2) << 4) | 0x7),
                      (unsigned char)((addr >> 8) & 0xFF), (unsigned char)(addr & 0xFF));
                return 0;
            }
            if (r2 >= 0 && !w2) {
                /* MOV dir16,Rm: 7A m3 hi lo (mov_op1_reg case 0x3) */
                emit4(st, 0x7A, (unsigned char)((r2 << 4) | 0x3),
                      (unsigned char)((addr >> 8) & 0xFF), (unsigned char)(addr & 0xFF));
                return 0;
            }
        }
        return -1; /* 未支持的 MOV 形态（M2 扩展） */
    }

    /* DRk,#data16 形态 (Keil g6/g7/g8 实测): opcode = reg,op2 族 (2E/9E/4E/5E/6E/BE),
     * b1 = ((k/4)<<4) | kind; kind 0x8 = 0data16 (高位 0), 0xC = 1data16 (高位 0xFFFF)。
     * 立即数为负 ([-32768,-1]) 用 0xC; 0..0xFFFF 用 0x8。 */
    if (op[0] && (!strcmp(op, "ADD") || !strcmp(op, "SUB") || !strcmp(op, "CMP") ||
                  !strcmp(op, "ORL") || !strcmp(op, "ANL") || !strcmp(op, "XRL"))) {
        int d1 = parse_dr(a1);
        if (d1 >= 0 && a2 && a2[0] == '#') {
            long long iv = 0; int iok = 0;
            iv = parse_imm(a2, &iok);
            if (iok) {
                unsigned char base;
                if (!strcmp(op, "ADD")) base = 0x2E;
                else if (!strcmp(op, "SUB")) base = 0x9E;
                else if (!strcmp(op, "CMP")) base = 0xBE;
                else if (!strcmp(op, "ORL")) base = 0x4E;
                else if (!strcmp(op, "ANL")) base = 0x5E;
                else base = 0x6E;
                if (iv >= 0 && iv <= 0xFFFF) {
                    emit4(st, base, (unsigned char)(((d1 / 4) << 4) | 0x8),
                          (unsigned char)((iv >> 8) & 0xFF), (unsigned char)(iv & 0xFF));
                    return 0;
                }
                if (iv >= -32768 && iv < 0) {
                    unsigned u = (unsigned)(iv & 0xFFFF);
                    emit4(st, base, (unsigned char)(((d1 / 4) << 4) | 0xC),
                          (unsigned char)((u >> 8) & 0xFF), (unsigned char)(u & 0xFF));
                    return 0;
                }
            }
            return -1;
        }
    }

    if (!strcmp(op, "ADD")) {
        /* 32 位: ADD DRk,DRk = 2F (k1/4)4|(k2/4) (regop2 dword) */
        int d1 = parse_dr(a1), d2 = parse_dr(a2);
        if (d1 >= 0 && d2 >= 0) {
            emit2(st, 0x2F, (unsigned char)(((d1 / 4) << 4) | (d2 / 4)));
            return 0;
        }
        int r1 = parse_reg(a1, &w1);
        int r2 = parse_reg(a2, &w2);
        if (r1 >= 0 && w1 && r2 >= 0 && w2)
            emit2(st, 0x2D, (unsigned char)(((r1 / 2) << 4) | (r2 / 2)));
        else if (r1 >= 0 && !w1 && r2 >= 0 && !w2)
            emit2(st, 0x2C, (unsigned char)((r1 << 4) | r2));
        else if (r1 >= 0 && w1 && a2 && a2[0] == '#') {
            /* ADD WRj,#imm16: 2E (j/2)4 hi lo (reg,op2 imm16 形态, functional.py add_wr_imm) */
            imm = parse_imm(a2, &ok);
            if (!ok) return -1;
            emit4(st, 0x2E, (unsigned char)(((r1 / 2) << 4) | 0x4),
                  (unsigned char)((imm >> 8) & 0xFF), (unsigned char)(imm & 0xFF));
        }
        else if (r1 >= 0 && !w1 && a2 && a2[0] == '#') {
            /* ADD A,#d8 (8051 兼容 0x24): 字节加 (仅低字节结果语义) */
            imm = parse_imm(a2, &ok);
            if (!ok) return -1;
            emit2(st, 0x24, (unsigned char)(imm & 0xFF));
        }
        else return -1;
        return 0;
    }
    if (!strcmp(op, "SUBB")) {
        int r1 = parse_reg(a1, &w1);
        if (r1 == 11 && !w1 && a2 && a2[0] == '#') {
            imm = parse_imm(a2, &ok);
            if (!ok) return -1;
            emit2(st, 0x94, (unsigned char)(imm & 0xFF));
            return 0;
        }
        return -1;
    }

    if (!strcmp(op, "SUB")) {
        /* 32 位: SUB DRk,DRk = 9F (k1/4)4|(k2/4) */
        int d1 = parse_dr(a1), d2 = parse_dr(a2);
        if (d1 >= 0 && d2 >= 0) {
            emit2(st, 0x9F, (unsigned char)(((d1 / 4) << 4) | (d2 / 4)));
            return 0;
        }
        int r1 = parse_reg(a1, &w1);
        int r2 = parse_reg(a2, &w2);
        if (r1 >= 0 && w1 && r2 >= 0 && w2)
            emit2(st, 0x9D, (unsigned char)(((r1 / 2) << 4) | (r2 / 2)));
        else if (r1 >= 0 && w1 && a2 && a2[0] == '#') {
            /* SUB WRj,#imm16: 9E (j/2)4 hi lo (functional.py sub_wr_imm) */
            imm = parse_imm(a2, &ok);
            if (!ok) return -1;
            emit4(st, 0x9E, (unsigned char)(((r1 / 2) << 4) | 0x4),
                  (unsigned char)((imm >> 8) & 0xFF), (unsigned char)(imm & 0xFF));
        }
        else return -1;
        return 0;
    }

    if (!strcmp(op, "MUL")) {
        int r1 = parse_reg(a1, &w1);
        int r2 = parse_reg(a2, &w2);
        if (r1 >= 0 && w1 && r2 >= 0 && w2)
            emit2(st, 0xAD, (unsigned char)(((r1 / 2) << 4) | (r2 / 2)));
        else return -1;
        return 0;
    }

    if (!strcmp(op, "ANL") || !strcmp(op, "ORL") || !strcmp(op, "XRL")) {
            /* ANL/ORL/XRL WRj,WRk: 5D/4D/6D (j/2)4|(k/2) (regop2 word)
         * ANL/ORL/XRL WRj,#imm16: 5E/4E/6E (j/2)4 hi lo (regop2 generic case 0x4)
         * ANL/ORL/XRL Rm,#data: 5E/4E/6E m0 data (regop2 generic case 0x0)
         * 32 位: ANL/ORL/XRL DRk,DRk = 5F/4F/6F (k1/4)4|(k2/4) (regop2 dword) */
        int base = !strcmp(op, "ANL") ? 0x5D : (!strcmp(op, "ORL") ? 0x4D : 0x6D);
        /* 位操作: ORL C,bit (0x72) / ANL C,bit (0x82) — 8051 位寻址;
         * 非位寻址 SFR sbit → A9 前缀 (7=ORL, 8=ANL) */
        if (a1 && !strcmp(a1, "C") && (!strcmp(op, "ORL") || !strcmp(op, "ANL"))) {
            int bb = 0, bn = 0;
            if (parse_bit_byte_spec(a2, &bb, &bn)) {
                int opc = !strcmp(op, "ORL") ? 0x7 : 0x8;
                emit3(st, 0xA9, (unsigned char)((opc << 4) | (bn & 7)), (unsigned char)(bb & 0xFF));
                return 0;
            }
            char *end = NULL; long ba = a2 ? strtol(a2, &end, 16) : -1;
            if (a2 && *a2 != '#' && end && *end == '\0' && ba >= 0 && ba <= 0xFF) {
                emit2(st, !strcmp(op, "ORL") ? 0x72 : 0x82, (unsigned char)(ba & 0xFF));
                return 0;
            }
            return -1;
        }
        /* ANL/ORL/XRL dir8,#imm8: 53/43/63 dir data (3B, 替代 MOV A,dir; OP A,#; MOV dir,A 7B) */
        if (a1 && a1[0] != '#' && a2 && a2[0] == '#') {
            char *dend = NULL; long d8 = strtol(a1, &dend, 16);
            int iok = 0; long iv = parse_imm(a2, &iok);
            if (dend && *dend == '\0' && d8 >= 0x80 && d8 <= 0xFF && iok) {
                unsigned char opc = !strcmp(op, "ANL") ? 0x53 : (!strcmp(op, "ORL") ? 0x43 : 0x63);
                emit3(st, opc, (unsigned char)(d8 & 0xFF), (unsigned char)(iv & 0xFF));
                return 0;
            }
        }
        int d1 = parse_dr(a1), d2 = parse_dr(a2);
        if (d1 >= 0 && d2 >= 0) {
            emit2(st, (unsigned char)(base + 2), (unsigned char)(((d1 / 4) << 4) | (d2 / 4)));
            return 0;
        }
        int r1 = parse_reg(a1, &w1);
        int r2 = parse_reg(a2, &w2);
        if (r1 >= 0 && w1 && r2 >= 0 && w2)
            emit2(st, (unsigned char)base, (unsigned char)(((r1 / 2) << 4) | (r2 / 2)));
        else if (r1 >= 0 && !w1 && r2 >= 0 && !w2)
            emit2(st, (unsigned char)(base - 1), (unsigned char)((r1 << 4) | r2));
        else if (r1 >= 0 && w1 && a2 && a2[0] == '#') {
            imm = parse_imm(a2, &ok);
            if (!ok) return -1;
            emit4(st, (unsigned char)(base + 1), (unsigned char)(((r1 / 2) << 4) | 0x4),
                  (unsigned char)((imm >> 8) & 0xFF), (unsigned char)(imm & 0xFF));
        }
        else if (r1 >= 0 && !w1 && a2 && a2[0] == '#') {
            imm = parse_imm(a2, &ok);
            if (!ok) return -1;
            if (r1 == 11) {
                /* ANL/ORL/XRL A,#imm8: 8051 兼容 54/44/64 (2B 替代 5E/4E/6E B0 imm 3B) */
                unsigned char bop = !strcmp(op, "ANL") ? 0x54 : (!strcmp(op, "ORL") ? 0x44 : 0x64);
                emit2(st, bop, (unsigned char)(imm & 0xFF));
            } else {
                emit3(st, (unsigned char)(base + 1), (unsigned char)((r1 << 4) | 0x0), (unsigned char)(imm & 0xFF));
            }
        }
        else return -1;
        return 0;
    }

    if (!strcmp(op, "SLL") || !strcmp(op, "SRL") || !strcmp(op, "SRA")) {
        /* 移位 1 位 (shift_single): SLL=3E SRL=1E SRA=0E (j/2)4 (lo=4 表示 WRj!)
         * 第二字节 = (j/2)<<4 | 0x4，lo=4 才是 word 移位 (lo=0 是 Rm 字节移位)
         * 32 位: lo=0xC → DRk 移位 (shift_single dword 分支) */
        int r1 = parse_reg(a1, &w1);
        unsigned char code = !strcmp(op, "SLL") ? 0x3E : (!strcmp(op, "SRL") ? 0x1E : 0x0E);
        int d = parse_dr(a1);
        if (d >= 0) {
            emit2(st, code, (unsigned char)(((d / 4) << 4) | 0xC));
        } else if (r1 >= 0 && w1) {
            emit2(st, code, (unsigned char)(((r1 / 2) << 4) | 0x4));
        } else if (r1 >= 0) {
            /* Rm 字节移位 (lo=0): SRL A = 0x1E B0 */
            emit2(st, code, (unsigned char)((r1 << 4) | 0x0));
        }
        else return -1;
        return 0;
    }

    if (!strcmp(op, "DIV")) {
        /* DIV WRj,WRk: 8D (j/2)4|(k/2); 商→WRj, 余数→DR 对另一侧 */
        int r1 = parse_reg(a1, &w1);
        int r2 = parse_reg(a2, &w2);
        if (r1 >= 0 && w1 && r2 >= 0 && w2)
            emit2(st, 0x8D, (unsigned char)(((r1 / 2) << 4) | (r2 / 2)));
        else return -1;
        return 0;
    }

    if (!strcmp(op, "DEC") && !(a2 && a2[0] == '#')) {
        /* DEC A = 0x14 (Keil golden lsh/lshr 循环计数用); DEC Rm (R0-R7) = 0x18+r
         * (带 #imm 的 DEC WR/DR 走下方 INC/DEC #short 分支) */
        if (a1 && !strcmp(a1, "A")) { emit1(st, 0x14); return 0; }
        int r1 = parse_reg(a1, &w1);
        if (r1 >= 0 && !w1 && r1 <= 7) { emit2(st, (unsigned char)(0x18 + r1), 0x00); return 0; }
        return -1;
    }

    if (!strcmp(op, "INC") || !strcmp(op, "DEC")) {
        /* INC/DEC reg,#short (0x0B/0x1B): enc 低半字节 = (sel<<2)|ss
         *   sel: 1=WRj, 3=DRk;  ss: 0→1, 1→2, 2→4  (Keil g6/g7: 0B1C INC DR4,#1,
         *   0B1D INC DR4,#02H, 1B24 DEC WR4,#01H) */
        int is_dec = !strcmp(op, "DEC");
        unsigned char opc = is_dec ? 0x1B : 0x0B;
        int immv = 1;
        if (a2 && a2[0] == '#') {
            imm = parse_imm(a2, &ok);
            if (!ok) return -1;
            immv = (int)imm;
        }
        if (immv != 1 && immv != 2 && immv != 4) return -1;
        int ss = (immv == 1) ? 0 : (immv == 2) ? 1 : 2;
        int d = parse_dr(a1);
        if (d >= 0) {
            emit2(st, opc, (unsigned char)(((d / 4) << 4) | (3 << 2) | ss));
            return 0;
        }
        int r1 = parse_reg(a1, &w1);
        if (r1 >= 0 && w1) {
            emit2(st, opc, (unsigned char)(((r1 / 2) << 4) | (1 << 2) | ss));
            return 0;
        }
        if (r1 >= 0 && !w1) {
            /* 8 位: INC/DEC Rm,#1 = 0x0B/0x1B (m<<4)|0 (sim inc_dec_short sel=0) */
            if (immv != 1) return -1;
            emit2(st, opc, (unsigned char)((r1 << 4) | 0));
            return 0;
        }
        if (is_dec && a1 && !strcmp(a1, "A")) { emit1(st, 0x14); return 0; }
        if (!is_dec && a1 && !strcmp(a1, "DPTR")) { emit1(st, 0xA3); return 0; }
        return -1;
    }

    if (!strcmp(op, "CMP")) {
        /* 32 位: CMP DRk,DRk = BF (k1/4)4|(k2/4) (regop2 dword) */
        int d1 = parse_dr(a1), d2 = parse_dr(a2);
        if (d1 >= 0 && d2 >= 0) {
            emit2(st, 0xBF, (unsigned char)(((d1 / 4) << 4) | (d2 / 4)));
            return 0;
        }
        int r1 = parse_reg(a1, &w1);
        int r2 = parse_reg(a2, &w2);
        if (r1 >= 0 && w1 && r2 >= 0 && w2)
            emit2(st, 0xBD, (unsigned char)(((r1 / 2) << 4) | (r2 / 2)));
        else if (r1 >= 0 && !w1 && r2 >= 0 && !w2)
            emit2(st, 0xBC, (unsigned char)((r1 << 4) | r2));
        else if (r1 >= 0 && w1 && a2 && a2[0] == '#') {
            imm = parse_imm(a2, &ok);
            if (!ok) return -1;
            emit4(st, 0xBE, (unsigned char)(((r1 / 2) << 4) | 0x4),
                  (unsigned char)((imm >> 8) & 0xFF), (unsigned char)(imm & 0xFF));
        } else if (r1 >= 0 && !w1 && a2 && a2[0] == '#') {
            imm = parse_imm(a2, &ok);
            if (!ok) return -1;
            emit3(st, 0xBE, (unsigned char)((r1 << 4) | 0x0), (unsigned char)(imm & 0xFF));
        } else return -1;
        return 0;
    }

    return -1; /* 未支持指令（M2 扩展） */
}

/* 第二遍：填充条件跳转/SJMP 的 rel8 偏移（rel = 目标 - (指令起始 + 2)）。
 * 越界（超出 ±128）→ 加入 degraded_seqs，下一轮重编码降级为 LJMP 序列。 */
/* 找距 offset 最近的同名标签位置（同名标签跨函数重复；跳转目标可能是前向或后向）。
 * 对同轮编码内的前向/后向跳转都正确：取绝对距离最近的位置。 */
static int label_pos_before(EncodeState *st, const char *name, int offset, int *out) {
    List *positions = (List*)dict_get(st->label_pos, name);
    if (!positions) return 0;
    int best = -1, best_dist = 0x7FFFFFFF;
    for (Iter it = list_iter(positions); !iter_end(it);) {
        int *p = (int*)iter_next(&it);
        int d = *p > offset ? (*p - offset) : (offset - *p);
        if (d < best_dist) { best_dist = d; best = *p; }
    }
    if (best < 0) return 0;
    *out = best;
    return 1;
}

/* 释放 label_pos dict：键 strdup + 值 List<int*>（元素+节点+结构）
 * 注意：元素已手动 free，list_free 会再 free elem → 只用其释放节点 */
static void free_label_pos_entry(void *val) {
    List *positions = (List*)val;
    if (!positions) return;
    for (Iter it = list_iter(positions); !iter_end(it);) {
        int *p = (int*)iter_next(&it);
        free(p);
    }
    /* 只释放节点结构，不清 elem（已 free） */
    ListNode *node = positions->head;
    while (node) {
        ListNode *next = node->next;
        free(node);
        node = next;
    }
    free(positions);
}

static void resolve_fixups(EncodeState *st) {
    if (!st->fixups) return;
    for (Iter it = list_iter(st->fixups); !iter_end(it);) {
        RelFixup *fx = iter_next(&it);
        int lp = 0;
        if (!label_pos_before(st, fx->label, fx->offset, &lp)) {
            c251_error("c251_encode: unknown jump label: %s\n", fx->label);
            continue;
        }
        int rel = lp - (fx->offset + 2);
        if (getenv("C251_DBG_SJMP")) {
            fprintf(stderr, "[sjmp] %s @0x%X -> 0x%X rel=%d\n", fx->label, fx->offset, lp, rel);
        }
        if (rel < -128 || rel > 127) {
            fprintf(stderr, "c251_encode: rel8 overflow for %s (rel=%d), degrading to LJMP\n", fx->label, rel);
            int *sp = malloc(sizeof(int));
            *sp = fx->seq;
            list_push(st->degraded_seqs, sp);
            continue;  /* 不填充 rel；下一轮重编码时该跳转降级为 LJMP */
        }
        st->sec->bytes[fx->offset + 1] = (unsigned char)(rel & 0xFF);
    }
}

/* 绝对地址 fixup（代码内标签）：LJMP 降级序列的 02 hi lo，
 * 目标为代码内标签（label_pos 查找，非 obj 符号） */
static void resolve_abs_label_fixups(EncodeState *st) {
    if (!st->abslabfixups) return;
    for (Iter it = list_iter(st->abslabfixups); !iter_end(it);) {
        AbsFixup *fx = iter_next(&it);
        int lp = 0;
        if (!label_pos_before(st, fx->symbol, fx->offset, &lp)) {
            if (!g_partial_encode) c251_error("c251_encode: unknown abs label target: %s\n", fx->symbol);
            continue;
        }
        unsigned addr = (unsigned)lp;
        st->sec->bytes[fx->offset + 1] = (unsigned char)((addr >> 8) & 0xFF);
        st->sec->bytes[fx->offset + 2] = (unsigned char)(addr & 0xFF);
    }
}

/* 绝对地址 fixup（LJMP/LCALL）：编码完成后函数符号 value 已确定，填充 hi/lo */
static void resolve_abs_fixups(EncodeState *st) {
    if (!st->absfixups) return;
    for (Iter it = list_iter(st->absfixups); !iter_end(it);) {
        AbsFixup *fx = iter_next(&it);
        Symbol *s = c251_find_symbol(st->obj, fx->symbol);
        if (!s || s->section < 0) {
            if (!g_partial_encode) c251_error("c251_encode: unknown abs target: %s\n", fx->symbol);
            /* 生成阶段未解析外部函数 (如 libc printf/strlen): 登记重定位,
             * 链接阶段由 obj_link/自动补链 libc 解析, 避免静默填 0 */
            if (g_partial_encode && st->obj && st->sec && st->sec->bytes) {
                int sec_idx = -1, k = 0;
                for (Iter sit = list_iter(st->obj->sections); !iter_end(sit); k++) {
                    Section *ss = iter_next(&sit);
                    if (ss == st->sec) { sec_idx = k; break; }
                }
                if (sec_idx >= 0) {
                    int dup = 0;
                    for (Iter rit = list_iter(st->obj->relocs); !iter_end(rit);) {
                        Reloc *rr = iter_next(&rit);
                        if (rr && rr->section == sec_idx && rr->offset == fx->offset + 1 &&
                            rr->symbol && strcmp(rr->symbol, fx->symbol) == 0) { dup = 1; break; }
                    }
                    if (!dup)
                        obj_add_reloc((ObjFile*)st->obj, sec_idx, fx->offset + 1,
                                      RELOC_ABS16, fx->symbol, 0);
                }
            }
            continue;
        }
        unsigned addr = (unsigned)s->value;
        st->sec->bytes[fx->offset + 1] = (unsigned char)((addr >> 8) & 0xFF);
        st->sec->bytes[fx->offset + 2] = (unsigned char)(addr & 0xFF);
    }
}

/* 释放 fixup 列表（label/symbol strdup + 节点；list_free 只释放节点结构） */
static void free_absfixups(List *list) {
    if (!list) return;
    for (Iter it = list_iter(list); !iter_end(it);) {
        AbsFixup *fx = iter_next(&it);
        if (fx) free(fx->symbol);
    }
    list_free(list);
    free(list);
}

/* (c) 短算术折叠 (幂等):
 *    ADD/SUB WRx/DRx #1|2|4 → INC/DEC #1|2|4 (2B 代替 4B; Keil INC WR4,#01H 同形)
 *    CMP WRx/DRx #0 后随仅看 Z 的条件跳转 (JE/JNE/JZ/JNZ) → ORL reg,reg (2B 代替 4B) */
static void peephole_arith_short(Section *sec) {
    if (!sec || !sec->asminstrs) return;
    int m = (int)list_len(sec->asminstrs);
    if (m < 1) return;
    AsmInstr **arr = malloc(sizeof(AsmInstr*) * m);
    int *keep = calloc(m, sizeof(int));
    int cnt = 0;
    for (Iter it = list_iter(sec->asminstrs); !iter_end(it);) {
        AsmInstr *ai = iter_next(&it);
        if (ai) { arr[cnt] = ai; keep[cnt] = 1; cnt++; }
    }
    for (int i = 0; i < cnt; i++) {
        if (!keep[i]) continue;
        AsmInstr *ai = arr[i];
        if (!ai || !ai->op) continue;
        if (!strcmp(ai->op, "ADD") || !strcmp(ai->op, "SUB")) {
            const char *a1 = arg(ai, 0), *a2 = arg(ai, 1);
            if (!a1 || !a2 || a2[0] != '#') continue;
            int w1 = 0;
            int r1 = parse_reg(a1, &w1);
            if (!((r1 >= 0 && w1) || parse_dr(a1) >= 0)) continue;
            char *end = NULL;
            long v = strtol(a2 + 1, &end, 0);
            if (!end || *end != '\0' || (v != 1 && v != 2 && v != 4)) continue;
            int is_add = !strcmp(ai->op, "ADD");
            free(ai->op);
            ai->op = strdup(is_add ? "INC" : "DEC");
            continue;
        }
        if (!strcmp(ai->op, "CMP")) {
            const char *a1 = arg(ai, 0), *a2 = arg(ai, 1);
            if (!a1 || !a2 || a2[0] != '#') continue;
            int w1 = 0;
            int r1 = parse_reg(a1, &w1);
            if (!((r1 >= 0 && w1) || parse_dr(a1) >= 0)) continue;
            char *end = NULL;
            long v = strtol(a2 + 1, &end, 0);
            if (!end || *end != '\0' || v != 0) continue;
            const char *nextop = NULL;
            for (int j = i + 1; j < cnt; j++) {
                if (!keep[j]) continue;
                AsmInstr *nj = arr[j];
                if (!nj || !nj->op) continue;
                if (is_label_instr(nj)) continue;
                if (!strcmp(nj->op, "MOV") || !strcmp(nj->op, "NOP")) continue;
                nextop = nj->op;
                break;
            }
            if (!nextop) continue;
            if (strcmp(nextop, "JE") && strcmp(nextop, "JNE")
                && strcmp(nextop, "JZ") && strcmp(nextop, "JNZ")) continue;
            /* 前一条有效指令已按同一寄存器的结果写 Z/N (ANL/ORL/XRL dest,src):
             * CMP dest,#0 → ORL dest,dest 与分支读取的 Z 完全等价 → 直接删除。 */
            int del = 0;
            for (int j = i - 1; j >= 0; j--) {
                if (!keep[j]) continue;
                AsmInstr *pj = arr[j];
                if (!pj || !pj->op) continue;
                if (!strcmp(pj->op, "MOV") || !strcmp(pj->op, "NOP")) continue;
                if (!strcmp(pj->op, "ANL") || !strcmp(pj->op, "ORL")
                    || !strcmp(pj->op, "XRL")) {
                    const char *p1 = arg(pj, 0);
                    if (p1 && !strcmp(p1, a1)) del = 1;
                }
                break;
            }
            if (del) { keep[i] = 0; continue; }
            free(ai->op);
            ai->op = strdup("ORL");
            if (ai->args && list_len(ai->args) >= 2) {
                char *old = (char*)list_get(ai->args, 1);
                list_set(ai->args, 1, strdup(a1));
                free(old);
            }
        }
    }
    /* 删除被折叠的指令 */
    List *nl = make_list();
    for (int i = 0; i < cnt; i++) if (keep[i]) list_push(nl, arr[i]);
    free(arr);
    free(keep);
    /* 替换 sec->asminstrs 链表内容 (仅释放旧节点) */
    {
        ListNode *nd = sec->asminstrs->head;
        while (nd) { ListNode *nx = nd->next; free(nd); nd = nx; }
        sec->asminstrs->head = nl->head;
        sec->asminstrs->tail = nl->tail;
        sec->asminstrs->len = nl->len;
        free(nl);
    }
}

/* SFR 字节读-修改-写合并 (84_volatile_sfr_cmp 等):
 *   MOV A,dir; MOV Rn,A; [MOVZ WRj,Rn]; OP WRj,#imm16; MOV A,Rn; MOV dir2,A
 * → MOV A,dir; OP A,#imm8; MOV dir2,A
 * 低字节结果与 16 位 WR 运算一致 (后续仅写回字节)。 */
static AsmInstr* pe_mk_instr(const char *op, const char *a1) {
    AsmInstr *ai = calloc(1, sizeof(AsmInstr));
    ai->op = strdup(op);
    ai->args = make_list();
    if (a1) list_push(ai->args, strdup(a1));
    return ai;
}

static AsmInstr* pe_mk_instr2(const char *op, const char *a1, const char *a2) {
    AsmInstr *ai = pe_mk_instr(op, a1);
    if (a2) list_push(ai->args, strdup(a2));
    return ai;
}

/* SFR 严格模式:
 *   C251_SFR_STRICT unset/0 : 全部允许 (与 Keil 默认一致, 尺寸最优)
 *   C251_SFR_STRICT=1/all   : 全部禁用直接寻址 RMW 折叠
 *   C251_SFR_STRICT=port    : 仅端口 SFR (P0-P7: 0x80/90/A0/B0/C0/C8/E8/F8)
 *                             保留原 MOV A,dir 序列 (读引脚语义), 其余 SFR 仍折叠 */
static bool sfr_direct_forbidden(const char *dirstr) {
    const char *m = getenv("C251_SFR_STRICT");
    if (!m || !m[0] || !strcmp(m, "0")) return false;
    if (!strcmp(m, "1") || !strcmp(m, "all")) return true;
    if (!dirstr) return false;
    char *end = NULL;
    long d = strtol(dirstr, &end, 16);
    if (!end || *end != '\0') return false;
    switch (d) {
        case 0x80: case 0x90: case 0xA0: case 0xB0:
        case 0xC0: case 0xC8: case 0xE8: case 0xF8:
            return true;
        default:
            return false;
    }
}

static void peephole_sfr_rmw(Section *sec) {
    if (!sec || !sec->asminstrs) return;
    int m = (int)list_len(sec->asminstrs);
    if (m < 5) return;
    AsmInstr **arr = malloc(sizeof(AsmInstr*) * m);
    int *keep = calloc(m, sizeof(int));
    AsmInstr **pre = calloc(m, sizeof(AsmInstr*));
    int cnt = 0;
    for (Iter it = list_iter(sec->asminstrs); !iter_end(it);) {
        AsmInstr *ai = iter_next(&it);
        if (!ai) continue;
        arr[cnt] = ai; keep[cnt] = 1; cnt++;
    }
    for (int i = 0; i + 4 < cnt; i++) {
        if (!keep[i]) continue;
        AsmInstr *a = arr[i];
        if (!a->op || strcmp(a->op, "MOV") != 0) continue;
        const char *p1 = arg(a, 0), *p2 = arg(a, 1);
        if (!p1 || !p2 || strcmp(p1, "A") != 0) continue;
        if (!(p2[0] == '0' && (p2[1] == 'x' || p2[1] == 'X'))) continue;
        if (sfr_direct_forbidden(p2)) continue;
        int j = i + 1;
        AsmInstr *b = arr[j];
        if (!b || !b->op || strcmp(b->op, "MOV") != 0) continue;
        const char *q1 = arg(b, 0), *q2 = arg(b, 1);
        if (!q1 || !q2 || strcmp(q2, "A") != 0) continue;
        int wq = 0;
        int rn = parse_reg(q1, &wq);
        if (rn < 0 || wq || rn == 11) continue;
        int k = j + 1;
        int wrj = -1;
        bool has_movz = false;
        AsmInstr *z = arr[k];
        if (z && z->op && !strcmp(z->op, "MOVZ")) {
            const char *z1 = arg(z, 0), *z2 = arg(z, 1);
            if (!z1 || !z2) continue;
            int wz = 0, wz2 = 0;
            int rz = parse_reg(z1, &wz);
            int r2 = parse_reg(z2, &wz2);
            if (rz < 0 || !wz || r2 != rn || wz2 != 0) continue;
            wrj = rz;
            has_movz = true;
            k++;
        }
        int ops[8]; int nops = 0;
        while (k < cnt && nops < 8) {
            AsmInstr *op = arr[k];
            if (!op || !op->op) break;
            if (strcmp(op->op, "ORL") && strcmp(op->op, "ANL") && strcmp(op->op, "XRL")
                && strcmp(op->op, "ADD") && strcmp(op->op, "SUB")) break;
            const char *o1 = arg(op, 0), *o2 = arg(op, 1);
            if (!o1 || !o2 || o2[0] != '#') break;
            int wo = 0;
            int ro = parse_reg(o1, &wo);
            if (ro < 0 || !wo) break;
            if (wrj < 0) wrj = ro;
            if (ro != wrj || rn != wrj + 1) break;
            ops[nops++] = k;
            k++;
        }
        if (nops == 0 || k + 1 >= cnt) continue;
        AsmInstr *movA = arr[k];
        AsmInstr *st = arr[k + 1];
        if (!movA || !movA->op || strcmp(movA->op, "MOV") != 0) continue;
        const char *m1 = arg(movA, 0), *m2 = arg(movA, 1);
        if (!m1 || !m2 || strcmp(m1, "A") != 0) continue;
        int wm = 0;
        if (parse_reg(m2, &wm) != rn || wm != 0) continue;
        if (!st || !st->op || strcmp(st->op, "MOV") != 0) continue;
        const char *s1 = arg(st, 0), *s2 = arg(st, 1);
        if (!s1 || !s2 || strcmp(s2, "A") != 0) continue;
        for (int oi = 0; oi < nops; oi++) {
            AsmInstr *op = arr[ops[oi]];
            const char *o2 = arg(op, 1);
            char imm[32];
            long iv = strtol(o2 + 1, NULL, 0);
            if (!op->args || list_len(op->args) < 2) continue;
            if (!strcmp(op->op, "SUB")) {
                /* 低字节结果等价于 ADD A,#(-imm); 避免 CLR C;SUBB 3B (省 1B) */
                free(op->op);
                op->op = strdup("ADD");
                iv = (-iv) & 0xFF;
            }
            snprintf(imm, sizeof(imm), "#%ld", iv & 0xFF);
            char *old0 = (char*)list_get(op->args, 0);
            list_set(op->args, 0, strdup("A"));
            free(old0);
            char *old1 = (char*)list_get(op->args, 1);
            list_set(op->args, 1, strdup(imm));
            free(old1);
        }
        keep[j] = 0;
        if (has_movz) keep[j + 1] = 0;
        keep[k] = 0;              /* MOV A,Rn */
        i = k + 1;
    }
    List *nl = make_list();
    for (int i = 0; i < cnt; i++) {
        if (pre[i]) list_push(nl, pre[i]);
        if (keep[i]) list_push(nl, arr[i]);
        else free_asminstr_simple(arr[i]);
    }
    {
        struct __ListNode *node = ((List*)sec->asminstrs)->head;
        while (node) { struct __ListNode *nxt = node->next; free(node); node = nxt; }
        free(sec->asminstrs);
    }
    sec->asminstrs = nl;
    free(arr);
    free(keep);
    free(pre);
}

/* 直接字节地址 (0x80-0xFF SFR 直接寻址形式) 解析 */
static bool dir8_parse(const char *s, long *out) {
    if (!s || s[0] == '#' || s[0] == 'A') return false;
    char *end = NULL;
    long d = strtol(s, &end, 16);
    if (!end || end == s || *end != '\0') return false;
    if (d < 0x80 || d > 0xFF) return false;
    if (out) *out = d;
    return true;
}

/* 指令对累加器 A 的读写分类 (保守: 控制流/未知助记符含 A 一律视为读) */
static void a_instr_rw(const AsmInstr *ai, bool *rd, bool *wr) {
    *rd = false; *wr = false;
    if (!ai || !ai->op || is_label_instr(ai)) return;
    const char *op = ai->op;
    if (!strcmp(op, "RET") || !strcmp(op, "RETI") || !strcmp(op, "SJMP")
        || !strcmp(op, "LJMP") || !strcmp(op, "LCALL") || rel_jump_opcode(op) >= 0) {
        *rd = true;   /* JZ/JNZ 读 A; RET 可能返回 A; 保守阻止折叠 */
        return;
    }
    if (!ai->args) return;
    int n = 0;
    for (Iter it = list_iter(ai->args); !iter_end(it);) {
        const char *a = iter_next(&it);
        if (a && (!strcmp(a, "A") || !strcmp(a, "R11"))) {
            if (n == 0) {
                if (!strcmp(op, "MOV") || !strcmp(op, "MOVZ") || !strcmp(op, "MOVS"))
                    *wr = true;
                else if (!strcmp(op, "CMP") || !strcmp(op, "CJNE"))
                    *rd = true;
                else { *rd = true; *wr = true; }
            } else {
                *rd = true;
            }
        }
        n++;
    }
}

/* 从 start 起直线向前: A 是否在任何读取前被覆盖 (标签/分支/读 A → false) */
static bool a_dead_after(AsmInstr **arr, int cnt, int start) {
    for (int k = start; k < cnt; k++) {
        AsmInstr *nj = arr[k];
        if (!nj || !nj->op) continue;
        if (is_label_instr(nj)) return false;
        bool rd = false, wr = false;
        a_instr_rw(nj, &rd, &wr);
        if (rd) return false;
        if (wr) return true;
    }
    return false;
}

/* SFR 直接寻址折叠:
 *   MOV A,#imm8; MOV dir8,A  → MOV dir8,#imm8            (4B→3B, A 死时)
 *   MOV A,dir8; OP A,#imm8; MOV dir8,A (同 dir8)
 *     → OP dir8,#imm8 [+ MOV A,dir8]                     (7B→3B/5B) */
static void peephole_sfr_direct(Section *sec) {
    if (!sec || !sec->asminstrs) return;
    int m = (int)list_len(sec->asminstrs);
    if (m < 2) return;
    AsmInstr **arr = malloc(sizeof(AsmInstr*) * m);
    int *keep = calloc(m, sizeof(int));
    AsmInstr **post = calloc(m, sizeof(AsmInstr*));
    int cnt = 0;
    for (Iter it = list_iter(sec->asminstrs); !iter_end(it);) {
        AsmInstr *ai = iter_next(&it);
        if (!ai) continue;
        arr[cnt] = ai; keep[cnt] = 1; cnt++;
    }
    for (int i = 0; i < cnt; i++) {
        if (!keep[i] || !arr[i] || !arr[i]->op) continue;
        if (strcmp(arr[i]->op, "MOV") != 0) continue;
        const char *a1 = arg(arr[i], 0), *a2 = arg(arr[i], 1);
        if (!a1 || !a2 || strcmp(a1, "A") != 0) continue;
        /* 模式 1: MOV A,#imm; MOV dir8,A → MOV dir8,#imm */
        if (a2[0] == '#' && i + 1 < cnt && keep[i + 1] && arr[i + 1] && arr[i + 1]->op
            && !strcmp(arr[i + 1]->op, "MOV")) {
            const char *b1 = arg(arr[i + 1], 0), *b2 = arg(arr[i + 1], 1);
            int iok = 0;
            long iv = parse_imm(a2, &iok);
            long d8 = 0;
            if (b1 && b2 && !strcmp(b2, "A") && iok && iv >= 0 && iv <= 255
                && dir8_parse(b1, &d8) && a_dead_after(arr, cnt, i + 2)) {
                char *old = (char*)list_get(arr[i + 1]->args, 1);
                list_set(arr[i + 1]->args, 1, strdup(a2));
                free(old);
                keep[i] = 0;
                continue;
            }
        }
        /* 模式 2: MOV A,dir; OP A,#imm; MOV dir,A */
        long d8 = 0;
        if (!dir8_parse(a2, &d8)) continue;
        if (sfr_direct_forbidden(a2)) continue;  /* 严格端口模式保留读引脚语义 */
        if (i + 2 >= cnt || !keep[i + 1] || !keep[i + 2] || !arr[i + 1]
            || !arr[i + 1]->op || !arr[i + 2] || !arr[i + 2]->op) continue;
        AsmInstr *op = arr[i + 1];
        if (strcmp(op->op, "ANL") && strcmp(op->op, "ORL") && strcmp(op->op, "XRL"))
            continue;
        const char *o1 = arg(op, 0), *o2 = arg(op, 1);
        if (!o1 || !o2 || strcmp(o1, "A") != 0 || o2[0] != '#') continue;
        int iok = 0;
        long iv = parse_imm(o2, &iok);
        if (!iok || iv < 0 || iv > 255) continue;
        AsmInstr *st = arr[i + 2];
        if (strcmp(st->op, "MOV") != 0) continue;
        const char *s1 = arg(st, 0), *s2 = arg(st, 1);
        long d82 = 0;
        if (!s1 || !s2 || strcmp(s2, "A") != 0 || !dir8_parse(s1, &d82) || d82 != d8)
            continue;
        char *o = (char*)list_get(op->args, 0);
        list_set(op->args, 0, strdup(a2));
        free(o);
        keep[i] = 0;
        keep[i + 2] = 0;
        int k = i + 3;
        bool reload = (k < cnt && keep[k] && arr[k] && arr[k]->op
                       && !strcmp(arr[k]->op, "MOV")
                       && arg(arr[k], 0) && !strcmp(arg(arr[k], 0), "A")
                       && arg(arr[k], 1) && dir8_parse(arg(arr[k], 1), &d82)
                       && d82 == d8);
        if (!reload && !a_dead_after(arr, cnt, k))
            post[i + 1] = pe_mk_instr2("MOV", "A", a2);
        i++;
    }
    List *nl = make_list();
    for (int i = 0; i < cnt; i++) {
        if (keep[i]) list_push(nl, arr[i]);
        else free_asminstr_simple(arr[i]);
        if (post[i]) list_push(nl, post[i]);
    }
    {
        struct __ListNode *node = ((List*)sec->asminstrs)->head;
        while (node) { struct __ListNode *nxt = node->next; free(node); node = nxt; }
        free(sec->asminstrs);
    }
    sec->asminstrs = nl;
    free(arr); free(keep); free(post);
}

/* A 清零折叠/去重: MOV A,#0 → CLR A (2B→1B); A 已知为 0 时重复 MOV A,#0/CLR A
 * 删除 (MOV <mem>,A 不改变 A, 可在其间保持状态)。 */
static void peephole_clr_a(Section *sec) {
    if (!sec || !sec->asminstrs) return;
    int m = (int)list_len(sec->asminstrs);
    if (m < 1) return;
    AsmInstr **arr = malloc(sizeof(AsmInstr*) * m);
    int *keep = calloc(m, sizeof(int));
    int cnt = 0;
    for (Iter it = list_iter(sec->asminstrs); !iter_end(it);) {
        AsmInstr *ai = iter_next(&it);
        if (!ai) continue;
        arr[cnt] = ai; keep[cnt] = 1; cnt++;
    }
    int astate = 0;   /* 1 = A 已知为 0; 0 = 未知/非零 */
    for (int i = 0; i < cnt; i++) {
        AsmInstr *ai = arr[i];
        if (!ai || !ai->op) continue;
        if (is_label_instr(ai)) { astate = 0; continue; }
        const char *op = ai->op;
        if (rel_jump_opcode(op) >= 0 || !strcmp(op, "SJMP") || !strcmp(op, "LJMP")
            || !strcmp(op, "LCALL") || !strcmp(op, "RET") || !strcmp(op, "RETI")) {
            astate = 0; continue;
        }
        if (!strcmp(op, "CLR")) {
            const char *a1 = arg(ai, 0);
            if (a1 && !strcmp(a1, "A")) {
                if (astate == 1) keep[i] = 0;
                astate = 1;
                continue;
            }
            continue;   /* CLR bit/dir: 不动 A */
        }
        if (!strcmp(op, "MOV")) {
            const char *a1 = arg(ai, 0), *a2 = arg(ai, 1);
            if (a1 && !strcmp(a1, "A")) {
                if (a2 && a2[0] == '#') {
                    int ok = 0; long iv = parse_imm(a2, &ok);
                    if (ok && iv == 0) {
                        if (astate == 1) { keep[i] = 0; continue; }
                        free(ai->op);
                        ai->op = strdup("CLR");
                        if (ai->args) list_clear(ai->args);
                        list_push(ai->args, strdup("A"));
                        astate = 1;
                        continue;
                    }
                }
                astate = 0;
                continue;
            }
            if (a2 && !strcmp(a2, "A")) {
                /* store A to memory/direct: A 值不变 */
                continue;
            }
            continue;   /* 其他 MOV: 不涉及 A */
        }
        /* 其他指令可能隐式改写 A: 保守重置状态 */
        astate = 0;
    }
    List *nl = make_list();
    for (int i = 0; i < cnt; i++) {
        if (keep[i]) list_push(nl, arr[i]);
        else free_asminstr_simple(arr[i]);
    }
    {
        struct __ListNode *node = ((List*)sec->asminstrs)->head;
        while (node) { struct __ListNode *nxt = node->next; free(node); node = nxt; }
        free(sec->asminstrs);
    }
    sec->asminstrs = nl;
    free(arr); free(keep);
}

/* 溢出槽紧邻往返折叠:
 *   MOV spill,DRx; MOV DRy,spill → MOV DRy,DRx (4B→2B; 同 reg 删第二条)
 *   MOV reg,spill; MOV spill,reg → 删第二条 (值刚装入未变)
 * 同样适用于 WRj 16 位溢出槽. */
static bool is_spill_slot_arg(const char *s) {
    if (!s) return false;
    if (s[0] == '#' || s[0] == '@') return false;
    return strstr(s, "__spill") != NULL || strstr(s, "?H") != NULL;
}
static bool same_reg_class(const char *a, const char *b) {
    if (!a || !b) return false;
    int da = parse_dr(a), db = parse_dr(b);
    if (da >= 0 || db >= 0) return da >= 0 && db >= 0;
    int wa = 0, wb = 0;
    int ra = parse_reg(a, &wa), rb = parse_reg(b, &wb);
    return ra >= 0 && rb >= 0 && wa && wb;
}
static void peephole_spill_dup(Section *sec) {
    if (!sec || !sec->asminstrs) return;
    int m = (int)list_len(sec->asminstrs);
    if (m < 2) return;
    AsmInstr **arr = malloc(sizeof(AsmInstr*) * m);
    int *keep = calloc(m, sizeof(int));
    int cnt = 0;
    for (Iter it = list_iter(sec->asminstrs); !iter_end(it);) {
        AsmInstr *ai = iter_next(&it);
        if (!ai) continue;
        arr[cnt] = ai; keep[cnt] = 1; cnt++;
    }
    for (int i = 0; i + 1 < cnt; i++) {
        if (!keep[i] || !keep[i + 1]) continue;
        AsmInstr *a = arr[i], *b = arr[i + 1];
        if (!a->op || !b->op || strcmp(a->op, "MOV") || strcmp(b->op, "MOV")) continue;
        const char *a1 = arg(a, 0), *a2 = arg(a, 1);
        const char *b1 = arg(b, 0), *b2 = arg(b, 1);
        if (!a1 || !a2 || !b1 || !b2) continue;
        if (is_spill_slot_arg(a1) && is_spill_slot_arg(b2) && !strcmp(a1, b2)
            && !is_spill_slot_arg(a2) && !is_spill_slot_arg(b1)
            && same_reg_class(a2, b1)) {
            /* store spill,reg; load reg,spill → MOV b1,a2 */
            if (!strcmp(a2, b1)) {
                keep[i + 1] = 0;
            } else if (b->args && list_len(b->args) >= 2) {
                char *old = (char*)list_get(b->args, 1);
                list_set(b->args, 1, strdup(a2));
                free(old);
                /* a 的 store 若后续无人读? 保留 (保守, dead_spill 可能删) */
            }
            i++;
        } else if (!is_spill_slot_arg(a1) && is_spill_slot_arg(a2)
                   && is_spill_slot_arg(b1) && !is_spill_slot_arg(b2)
                   && !strcmp(a1, b2) && !strcmp(a2, b1)
                   && same_reg_class(a1, b2)) {
            /* load reg,spill; store spill,reg → 删第二条 */
            keep[i + 1] = 0;
            i++;
        }
    }
    List *nl = make_list();
    for (int i = 0; i < cnt; i++) {
        if (keep[i]) list_push(nl, arr[i]);
        else free_asminstr_simple(arr[i]);
    }
    {
        struct __ListNode *node = ((List*)sec->asminstrs)->head;
        while (node) { struct __ListNode *nxt = node->next; free(node); node = nxt; }
        free(sec->asminstrs);
    }
    sec->asminstrs = nl;
    free(arr); free(keep);
}

/* 识别 DRk 常量装载:
 *   形式 A: MOV DRk,#imm16 (高位字 0)               → n=1
 *   形式 B: MOV WRx,#imm; MOV WRy,#imm (同 DR 对)   → n=2
 * 输出规范化 (dr, lo16, hi16)。 */
static bool match_dr_const_load(AsmInstr **arr, int cnt, int i, int *out_dr,
                                int *out_n, long *out_lo, long *out_hi) {
    if (i < 0 || i >= cnt || !arr[i] || !arr[i]->op) return false;
    AsmInstr *a = arr[i];
    if (strcmp(a->op, "MOV") != 0) return false;
    const char *a1 = arg(a, 0), *a2 = arg(a, 1);
    if (!a1 || !a2 || a2[0] != '#') return false;
    int iok = 0; long iv = parse_imm(a2, &iok);
    if (!iok) return false;
    int d = parse_dr(a1);
    if (d >= 0) {
        if (iv < 0 || iv > 0xFFFF) return false;
        *out_dr = d; *out_n = 1; *out_lo = iv & 0xFFFF; *out_hi = 0;
        return true;
    }
    int w1 = 0;
    int r1 = parse_reg(a1, &w1);
    if (r1 < 0 || !w1) return false;
    if (i + 1 >= cnt || !arr[i + 1] || !arr[i + 1]->op
        || strcmp(arr[i + 1]->op, "MOV") != 0) return false;
    AsmInstr *b = arr[i + 1];
    const char *b1 = arg(b, 0), *b2 = arg(b, 1);
    if (!b1 || !b2 || b2[0] != '#') return false;
    int iok2 = 0; long iv2 = parse_imm(b2, &iok2);
    if (!iok2) return false;
    int w2 = 0;
    int r2 = parse_reg(b1, &w2);
    if (r2 < 0 || !w2) return false;
    /* 必须是 DR 对: {k, k+2}, k 为 4 的倍数; 低字 WR(k+2), 高字 WRk */
    int k = -1, lo = 0, hi = 0;
    if (r1 % 4 == 0 && r2 == r1 + 2) { k = r1; hi = (int)iv; lo = (int)iv2; }
    else if (r2 % 4 == 0 && r1 == r2 + 2) { k = r2; hi = (int)iv2; lo = (int)iv; }
    else return false;
    *out_dr = k; *out_n = 2; *out_lo = lo & 0xFFFF; *out_hi = hi & 0xFFFF;
    return true;
}

/* 目的操作数是否写入 DRk (字节寄存器 Rk..Rk+3) */
static bool dr_operand_writes(const char *a0, int drk) {
    if (!a0 || a0[0] == '@' || a0[0] == '#') return false;
    int d = parse_dr(a0);
    if (d >= 0) return d == drk;
    int w = 0;
    int r = parse_reg(a0, &w);
    if (r < 0) return false;   /* 符号/直接地址: 写内存, 不动寄存器 */
    if (w) return (r <= drk + 3 && r + 1 >= drk);
    return (r >= drk && r <= drk + 3);
}

/* 指令是否可能改写 DRk 或为控制流屏障 (保守) */
static bool instr_barrier_or_writes_dr(const AsmInstr *ai, int drk) {
    if (!ai || !ai->op) return true;
    if (is_label_instr(ai)) return true;
    const char *op = ai->op;
    if (rel_jump_opcode(op) >= 0 || !strcmp(op, "SJMP") || !strcmp(op, "LJMP")
        || !strcmp(op, "LCALL") || !strcmp(op, "RET") || !strcmp(op, "RETI"))
        return true;
    if (!strcmp(op, "MUL") || !strcmp(op, "DIV")) return true;
    if (!strcmp(op, "NOP") || !strcmp(op, "PUSH") || !strcmp(op, "CMP")
        || !strcmp(op, "CJNE") || !strcmp(op, "JB") || !strcmp(op, "JNB"))
        return false;
    static const char *const writers[] = {
        "MOV", "MOVZ", "MOVS", "ADD", "SUB", "ANL", "ORL", "XRL", "INC", "DEC",
        "SRL", "SLL", "SRA", "SETB", "CLR", "CPL", "POP", "MOVX", NULL
    };
    bool known = false;
    for (int i = 0; writers[i]; i++)
        if (!strcmp(op, writers[i])) { known = true; break; }
    if (!known) return true;
    return dr_operand_writes(arg(ai, 0), drk);
}

/* 冗余 DRk 常量重装载消除 (far 访问 store+load 同地址):
 *   ... 装 DRk=const ...  (中间无写 DRk/无控制流) ... 再装 DRk=同 const → 删后一次 */
static void peephole_far_reload(Section *sec) {
    if (!sec || !sec->asminstrs) return;
    int m = (int)list_len(sec->asminstrs);
    if (m < 3) return;
    AsmInstr **arr = malloc(sizeof(AsmInstr*) * m);
    int *keep = calloc(m, sizeof(int));
    int cnt = 0;
    for (Iter it = list_iter(sec->asminstrs); !iter_end(it);) {
        AsmInstr *ai = iter_next(&it);
        if (!ai) continue;
        arr[cnt] = ai; keep[cnt] = 1; cnt++;
    }
    for (int i = 0; i < cnt; i++) {
        if (!keep[i]) continue;
        int dr = 0, n = 0; long lo = 0, hi = 0;
        if (!match_dr_const_load(arr, cnt, i, &dr, &n, &lo, &hi)) continue;
        int j = i + n;
        for (int steps = 0; steps < 12 && j < cnt; ) {
            if (!keep[j]) { j++; continue; }
            int dr2 = 0, n2 = 0; long lo2 = 0, hi2 = 0;
            if (match_dr_const_load(arr, cnt, j, &dr2, &n2, &lo2, &hi2)) {
                if (dr2 == dr && lo2 == lo && hi2 == hi) {
                    for (int t = 0; t < n2 && j + t < cnt; t++) keep[j + t] = 0;
                    j += n2; steps++;
                    continue;
                }
                break;  /* 装载同一 DR 不同值: 停止 */
            }
            if (instr_barrier_or_writes_dr(arr[j], dr)) break;
            j++; steps++;
        }
    }
    List *nl = make_list();
    for (int i = 0; i < cnt; i++) {
        if (keep[i]) list_push(nl, arr[i]);
        else free_asminstr_simple(arr[i]);
    }
    {
        struct __ListNode *node = ((List*)sec->asminstrs)->head;
        while (node) { struct __ListNode *nxt = node->next; free(node); node = nxt; }
        free(sec->asminstrs);
    }
    sec->asminstrs = nl;
    free(arr); free(keep);
}

/* A 寄存器比较折叠:
 *  MOV A,src; MOV Rn,A; CMP Rn,#imm; <condj> -> MOV A,src; CMP A,#imm; <condj>
 *  MOV A,src; MOV Rn,A; MOVZ WRj,Rn; OP WRj,#imm16; CMP WRj,#imm2; <condj>
 *    -> MOV A,src; OP A,#imm8; CMP A,#imm2_low; <condj> (仅等值分支 JE/JNE/JZ/JNZ)
 * 仅在 CMP 紧接条件跳转 (Rn 值不再被后续使用) 且 MOV A 紧邻时应用。 */
static bool is_cond_branch_mn(const char *op) {
    if (!op) return false;
    int jop = rel_jump_opcode(op);
    if (jop < 0) return false;
    if (!strcmp(op, "SJMP") || !strcmp(op, "AJMP") || !strcmp(op, "LJMP")) return false;
    return true;
}
static void peephole_cmp_reg_a(Section *sec) {
    if (!sec || !sec->asminstrs) return;
    int m = (int)list_len(sec->asminstrs);
    if (m < 4) return;
    AsmInstr **arr = malloc(sizeof(AsmInstr*) * m);
    int *keep = calloc(m, sizeof(int));
    int cnt = 0;
    for (Iter it = list_iter(sec->asminstrs); !iter_end(it);) {
        AsmInstr *ai = iter_next(&it);
        if (!ai) continue;
        arr[cnt] = ai; keep[cnt] = 1; cnt++;
    }
    for (int i = 1; i + 2 < cnt; i++) {
        if (!keep[i] || !keep[i - 1] || !keep[i + 1]) continue;
        AsmInstr *prev = arr[i - 1], *mv = arr[i], *cm = arr[i + 1];
        if (!prev->op || strcmp(prev->op, "MOV") != 0) continue;
        const char *pa1 = arg(prev, 0);
        if (!pa1 || strcmp(pa1, "A") != 0) continue;
        if (!is_label_instr(prev)) {}
        if (!mv->op || strcmp(mv->op, "MOV") != 0) continue;
        const char *m1 = arg(mv, 0), *m2 = arg(mv, 1);
        if (!m1 || !m2 || strcmp(m2, "A") != 0) continue;
        int wrn = 0; int rn = parse_reg(m1, &wrn);
        if (rn < 0 || wrn || rn == 11) continue;
        /* 模式 2: MOV A; MOV Rn,A; MOVZ WRj,Rn; OP WRj,#imm16; CMP WRj,#imm2; condj */
        if (i + 3 < cnt && keep[i + 1] && keep[i + 2] && keep[i + 3]) {
            AsmInstr *z = arr[i + 1], *op = arr[i + 2], *cm2 = arr[i + 3];
            bool ok2 = z && z->op && !strcmp(z->op, "MOVZ")
                && op && op->op && (!strcmp(op->op, "ANL") || !strcmp(op->op, "ORL")
                                    || !strcmp(op->op, "XRL"))
                && cm2 && cm2->op && !strcmp(cm2->op, "CMP");
            if (ok2 && i + 4 < cnt && keep[i + 4]) {
                AsmInstr *br = arr[i + 4];
                bool eqbr = br && br->op && (!strcmp(br->op, "JE") || !strcmp(br->op, "JNE")
                                             || !strcmp(br->op, "JZ") || !strcmp(br->op, "JNZ"));
                const char *z1 = arg(z, 0), *z2 = arg(z, 1);
                const char *o1 = arg(op, 0), *o2 = arg(op, 1);
                const char *c1 = arg(cm2, 0), *c2 = arg(cm2, 1);
                int wz = 0, wz2 = 0, wo = 0, wc = 0;
                int rz = z1 ? parse_reg(z1, &wz) : -1;
                int rz2 = z2 ? parse_reg(z2, &wz2) : -1;
                int ro = o1 ? parse_reg(o1, &wo) : -1;
                int rc = c1 ? parse_reg(c1, &wc) : -1;
                if (eqbr && rz >= 0 && wz && rz2 == rn && wz2 == 0
                    && ro == rz && wo && rc == rz && wc
                    && o2 && o2[0] == '#' && c2 && c2[0] == '#') {
                    char *eo = NULL, *ec = NULL;
                    long ivo = strtol(o2 + 1, &eo, 0);
                    long ivc = strtol(c2 + 1, &ec, 0);
                    if (eo && *eo == '\0' && ec && *ec == '\0'
                        && ivc >= 0 && ivc <= 255) {
                        char io[32], ic[32];
                        snprintf(io, sizeof(io), "#%ld", ivo & 0xFF);
                        snprintf(ic, sizeof(ic), "#%ld", ivc & 0xFF);
                        /* OP WRj,#imm16 -> OP A,#imm8 */
                        if (op->args && list_len(op->args) >= 2) {
                            char *old0 = (char*)list_get(op->args, 0);
                            list_set(op->args, 0, strdup("A")); free(old0);
                            char *old1 = (char*)list_get(op->args, 1);
                            list_set(op->args, 1, strdup(io)); free(old1);
                        }
                        if (cm2->args && list_len(cm2->args) >= 2) {
                            char *old0 = (char*)list_get(cm2->args, 0);
                            list_set(cm2->args, 0, strdup("A")); free(old0);
                            char *old1 = (char*)list_get(cm2->args, 1);
                            list_set(cm2->args, 1, strdup(ic)); free(old1);
                        }
                        keep[i] = 0; /* MOV Rn,A */
                        keep[i + 1] = 0; /* MOVZ */
                        continue;
                    }
                }
            }
        }
        /* 模式 1: MOV A; MOV Rn,A; CMP Rn,#imm; condj */
        if (!cm->op || strcmp(cm->op, "CMP") != 0) continue;
        if (i + 2 >= cnt || !keep[i + 2]) continue;
        AsmInstr *br = arr[i + 2];
        if (!is_cond_branch_mn(br->op)) continue;
        const char *c1 = arg(cm, 0), *c2 = arg(cm, 1);
        if (!c1 || !c2 || c2[0] != '#') continue;
        int wc = 0; int rc = parse_reg(c1, &wc);
        if (rc != rn || wc) continue;
        char *oc = NULL; strtol(c2 + 1, &oc, 0);
        if (!oc || *oc != '\0') continue;
        if (cm->args && list_len(cm->args) >= 2) {
            char *old0 = (char*)list_get(cm->args, 0);
            list_set(cm->args, 0, strdup("A")); free(old0);
        }
        keep[i] = 0;
    }
    List *nl = make_list();
    for (int i = 0; i < cnt; i++) {
        if (keep[i]) list_push(nl, arr[i]);
        else free_asminstr_simple(arr[i]);
    }
    {
        struct __ListNode *node = ((List*)sec->asminstrs)->head;
        while (node) { struct __ListNode *nxt = node->next; free(node); node = nxt; }
        free(sec->asminstrs);
    }
    sec->asminstrs = nl;
    free(arr);
    free(keep);
}

/* CMP A,#imm; JNE/JNZ L -> CJNE A,#imm,L (5B→3B, 比较结果仅用于此分支) */
static void peephole_cjne(Section *sec) {
    if (!sec || !sec->asminstrs) return;
    int m = (int)list_len(sec->asminstrs);
    if (m < 2) return;
    AsmInstr **arr = malloc(sizeof(AsmInstr*) * m);
    int *keep = calloc(m, sizeof(int));
    int cnt = 0;
    for (Iter it = list_iter(sec->asminstrs); !iter_end(it);) {
        AsmInstr *ai = iter_next(&it);
        if (!ai) continue;
        arr[cnt] = ai; keep[cnt] = 1; cnt++;
    }
    for (int i = 0; i + 1 < cnt; i++) {
        if (!keep[i] || !keep[i + 1]) continue;
        AsmInstr *cm = arr[i], *br = arr[i + 1];
        if (!cm->op || strcmp(cm->op, "CMP") != 0) continue;
        if (!br->op) continue;
        bool is_jne = !strcmp(br->op, "JNE") || !strcmp(br->op, "JNZ");
        bool is_je = !strcmp(br->op, "JE") || !strcmp(br->op, "JZ");
        if (!is_jne && !is_je) continue;
        const char *c1 = arg(cm, 0), *c2 = arg(cm, 1);
        const char *tgt = arg(br, 0);
        if (!c1 || !c2 || !tgt || strcmp(c1, "A") != 0 || c2[0] != '#') continue;
        char *end = NULL;
        long imm = strtol(c2 + 1, &end, 0);
        if (!end || *end != '\0' || imm < 0 || imm > 255) continue;
        if (imm == 0) {
            /* CMP A,#0; JE/JNE → JZ/JNZ (5B→2B, JZ/JNZ 直接判 A) */
            free(cm->op);
            cm->op = strdup(is_je ? "JZ" : "JNZ");
            if (cm->args) list_clear(cm->args);
            list_push(cm->args, strdup(tgt));
            keep[i + 1] = 0;
            i++;
            continue;
        }
        if (!is_jne) continue;
        free(cm->op);
        cm->op = strdup("CJNE");
        if (cm->args && list_len(cm->args) >= 2) {
            char *old1 = (char*)list_get(cm->args, 1);
            list_set(cm->args, 1, strdup(c2));
            free(old1);
            char *t = strdup(tgt);
            list_push(cm->args, t);
        }
        keep[i + 1] = 0;
        i++;
    }
    List *nl = make_list();
    for (int i = 0; i < cnt; i++) {
        if (keep[i]) list_push(nl, arr[i]);
        else free_asminstr_simple(arr[i]);
    }
    {
        struct __ListNode *node = ((List*)sec->asminstrs)->head;
        while (node) { struct __ListNode *nxt = node->next; free(node); node = nxt; }
        free(sec->asminstrs);
    }
    sec->asminstrs = nl;
    free(arr);
    free(keep);
}

/* MOV WRj,#0 → XRL WRj,WRj (4B→2B): 仅当后续直线路径在任何标志读取之前
 * 有完整标志写入者 (算术/比较/逻辑/移位) 覆盖 PSW/PSW1, MOV 原不写标志;
 * 中间允许标志无关 MOV/PUSH/POP/位操作与标签 (标签入口同样先遇写入者) */
static void peephole_zero_mov(Section *sec) {
    if (!sec || !sec->asminstrs) return;
    int m = (int)list_len(sec->asminstrs);
    if (m < 1) return;
    AsmInstr **arr = malloc(sizeof(AsmInstr*) * m);
    int cnt = 0;
    for (Iter it = list_iter(sec->asminstrs); !iter_end(it);) {
        AsmInstr *ai = iter_next(&it);
        if (ai) arr[cnt++] = ai;
    }
    for (int i = 0; i < cnt; i++) {
        AsmInstr *ai = arr[i];
        if (!ai || !ai->op || strcmp(ai->op, "MOV") != 0) continue;
        const char *a1 = arg(ai, 0), *a2 = arg(ai, 1);
        if (!a1 || !a2 || a2[0] != '#') continue;
        int w1 = 0;
        int r1 = parse_reg(a1, &w1);
        if (r1 < 0 || !w1) continue;
        char *end = NULL;
        long imm = strtol(a2 + 1, &end, 0);
        if (!end || *end != '\0' || imm != 0) continue;
        bool safe = false;
        for (int k = i + 1; k < cnt; k++) {
            AsmInstr *nj = arr[k];
            if (!nj || !nj->op) continue;
            if (is_label_instr(nj) || !strcmp(nj->op, "NOP")) continue;
            if (!strcmp(nj->op, "RET") || !strcmp(nj->op, "RETI")) { safe = true; break; }
            /* LCALL/LCALL: 被调函数自由改写标志, 调用点不依赖调用前标志 */
            if (!strcmp(nj->op, "LCALL") || !strcmp(nj->op, "ACALL")) { safe = true; break; }
            if (!strcmp(nj->op, "MOV")) {
                /* MOV A,PSW/PSW1 会读标志 → 不安全 */
                const char *m2 = arg(nj, 1);
                if ((arg(nj, 0) && !strcmp(arg(nj, 0), "A"))
                    && m2 && (!strcmp(m2, "0xD0") || !strcmp(m2, "0xD1")
                              || !strcmp(m2, "0xd0") || !strcmp(m2, "0xd1"))) break;
                continue;
            }
            if (!strcmp(nj->op, "MOVX") || !strcmp(nj->op, "PUSH")
                || !strcmp(nj->op, "POP") || !strcmp(nj->op, "SETB")
                || !strcmp(nj->op, "CLR"))
                continue;
            if (!strcmp(nj->op, "CPL")) {
                const char *c1 = arg(nj, 0);
                if (c1 && !strcmp(c1, "C")) break;
                continue;
            }
            if (!strcmp(nj->op, "CMP") || !strcmp(nj->op, "ADD")
                || !strcmp(nj->op, "SUB") || !strcmp(nj->op, "MUL")
                || !strcmp(nj->op, "DIV") || !strcmp(nj->op, "INC")
                || !strcmp(nj->op, "DEC") || !strcmp(nj->op, "ANL")
                || !strcmp(nj->op, "ORL") || !strcmp(nj->op, "XRL")
                || !strcmp(nj->op, "SRL") || !strcmp(nj->op, "SLL")
                || !strcmp(nj->op, "SRA")) {
                safe = true;
            }
            break; /* 分支/读写标志/未知/无条件跳转等: 保守不转 */
        }
        if (!safe) continue;
        free(ai->op);
        ai->op = strdup("XRL");
        if (ai->args && list_len(ai->args) >= 2) {
            char *o2 = (char*)list_get(ai->args, 1);
            list_set(ai->args, 1, strdup(a1));
            free(o2);
        }
    }
    free(arr);
}

/* MOV addr,DRk 紧跟 MOV WRk/WR(k+2),addr → 第二条是重读刚存的高/低字, 删除。
 * (结构体按值传参: 存 4 字节后立刻读 x/y 字段; Keil 直接从寄存器算) */
static void peephole_dr_store_reload(Section *sec) {
    if (!sec || !sec->asminstrs) return;
    int m = (int)list_len(sec->asminstrs);
    if (m < 2) return;
    AsmInstr **arr = malloc(sizeof(AsmInstr*) * m);
    int cnt = 0;
    for (Iter it = list_iter(sec->asminstrs); !iter_end(it);) {
        AsmInstr *ai = iter_next(&it);
        if (ai) arr[cnt++] = ai;
    }
    int *drop = calloc(cnt > 0 ? cnt : 1, sizeof(int));
    int ndrop = 0;
    for (int i = 0; i + 1 < cnt; i++) {
        if (drop[i]) continue;
        AsmInstr *a = arr[i], *b = arr[i + 1];
        if (!a || !b || !a->op || !b->op) continue;
        if (strcmp(a->op, "MOV") || strcmp(b->op, "MOV")) continue;
        const char *a1 = arg(a, 0), *a2 = arg(a, 1);
        const char *b1 = arg(b, 0), *b2 = arg(b, 1);
        if (!a1 || !a2 || !b1 || !b2) continue;
        int w2 = 0;
        int dr = parse_dr(a2);
        if (dr < 0) continue;
        int rb = parse_reg(b1, &w2);
        if (rb < 0 || !w2) continue;
        if (strcmp(a1, b2) != 0) continue;      /* 同一地址 */
        if (rb != dr && rb != dr + 2) continue; /* 读的是刚存的高/低字 */
        drop[i + 1] = 1;
        ndrop++;
    }
    if (ndrop > 0) {
        List *nl = make_list();
        for (int i = 0; i < cnt; i++) {
            if (drop[i]) continue;
            list_push(nl, arr[i]);
        }
        ListNode *nd = sec->asminstrs->head;
        while (nd) { ListNode *nx = nd->next; free(nd); nd = nx; }
        free(sec->asminstrs);
        sec->asminstrs = nl;
    }
    free(drop);
    free(arr);
}

/* 相邻的幂等自操作重复: XRL Rx,Rx / SUB DRk,DRk / MOV dst,src 完全相同 →
 * 删第二条 (重复清零/重复拷贝; 每条 2B, 例: 133_far_ptr 的双 XRL WR12,WR12) */
static void peephole_dup_idem(Section *sec) {
    if (!sec || !sec->asminstrs) return;
    int m = (int)list_len(sec->asminstrs);
    if (m < 2) return;
    AsmInstr **arr = malloc(sizeof(AsmInstr*) * m);
    int cnt = 0;
    for (Iter it = list_iter(sec->asminstrs); !iter_end(it);) {
        AsmInstr *ai = iter_next(&it);
        if (ai) arr[cnt++] = ai;
    }
    int *drop = calloc(cnt > 0 ? cnt : 1, sizeof(int));
    int ndrop = 0;
    for (int i = 0; i + 1 < cnt; i++) {
        if (drop[i]) continue;
        AsmInstr *a = arr[i], *b = arr[i + 1];
        if (!a || !b || !a->op || !b->op) continue;
        if (strcmp(a->op, b->op) != 0) continue;
        const char *op = a->op;
        bool idem = !strcmp(op, "XRL") || !strcmp(op, "SUB") || !strcmp(op, "ANL")
                 || !strcmp(op, "ORL") || !strcmp(op, "MOV");
        if (!idem) continue;
        const char *a0 = arg(a, 0), *a1 = arg(a, 1);
        const char *b0 = arg(b, 0), *b1 = arg(b, 1);
        if (!a0 || !a1 || !b0 || !b1) continue;
        if (strcmp(a0, b0) != 0 || strcmp(a1, b1) != 0) continue;
        /* 只对"自操作/纯拷贝"幂等: XRL/SUB/ANL/ORL 要求 dst==src; MOV 任意 */
        if (strcmp(op, "MOV") != 0 && strcmp(a0, a1) != 0) continue;
        drop[i + 1] = 1;
        ndrop++;
    }
    if (ndrop > 0) {
        List *nl = make_list();
        for (int i = 0; i < cnt; i++) {
            if (drop[i]) continue;
            list_push(nl, arr[i]);
        }
        /* 用新链替换 (节点转移) */
        ListNode *nd = sec->asminstrs->head;
        while (nd) { ListNode *nx = nd->next; free(nd); nd = nx; }
        free(sec->asminstrs);
        sec->asminstrs = nl;
    }
    free(drop);
    free(arr);
}

/* 冗余往返: MOV Rn,A; MOV A,Rn → 仅留 MOV Rn,A (A 未被修改, 第二句恒等) */
static void peephole_mov_roundtrip(Section *sec) {
    if (!sec || !sec->asminstrs) return;
    int m = (int)list_len(sec->asminstrs);
    if (m < 2) return;
    AsmInstr **arr = malloc(sizeof(AsmInstr*) * m);
    int *keep = calloc(m, sizeof(int));
    int cnt = 0;
    for (Iter it = list_iter(sec->asminstrs); !iter_end(it);) {
        AsmInstr *ai = iter_next(&it);
        if (ai) { arr[cnt] = ai; keep[cnt] = 1; cnt++; }
    }
    for (int i = 0; i + 1 < cnt; i++) {
        if (!keep[i] || !keep[i + 1]) continue;
        AsmInstr *a = arr[i], *b = arr[i + 1];
        if (!a->op || !b->op) continue;
        if (strcmp(a->op, "MOV") || strcmp(b->op, "MOV")) continue;
        const char *a1 = arg(a, 0), *a2 = arg(a, 1);
        const char *b1 = arg(b, 0), *b2 = arg(b, 1);
        if (!a1 || !a2 || !b1 || !b2) continue;
        if (strcmp(a2, "A") || strcmp(b1, "A")) continue;
        if (!strcmp(a1, "A")) continue;
        if (strcmp(b2, a1)) continue;
        /* a1 是普通 Rn 寄存器 (非符号/立即) */
        if (!(a1[0] == 'R' && a1[1] >= '0' && a1[1] <= '9')) continue;
        int w = 0;
        if (parse_reg(a1, &w) < 0 || w) continue;
        keep[i + 1] = 0;
        i++;
    }
    /* MOV Rn,A; RET/RETI: A 已是 u8 返回值, Rn 在返回后不可见 → 删 MOV */
    for (int i = 0; i + 1 < cnt; i++) {
        if (!keep[i] || !keep[i + 1]) continue;
        AsmInstr *a = arr[i], *b = arr[i + 1];
        if (!a->op || !b->op) continue;
        if (strcmp(a->op, "MOV")) continue;
        if (strcmp(b->op, "RET") && strcmp(b->op, "RETI")) continue;
        const char *a1 = arg(a, 0), *a2 = arg(a, 1);
        if (!a1 || !a2 || strcmp(a2, "A")) continue;
        if (!(a1[0] == 'R' && a1[1] >= '0' && a1[1] <= '9')) continue;
        int w = 0;
        if (parse_reg(a1, &w) < 0 || w) continue;
        /* R6/R7 是 16 位返回值 WR6 的组成字节 (R7 高 / R6 低), 不可删 */
        if (!strcmp(a1, "R6") || !strcmp(a1, "R7")) continue;
        keep[i] = 0;
    }
    List *nl = make_list();
    for (int i = 0; i < cnt; i++) {
        if (keep[i]) list_push(nl, arr[i]);
        else free_asminstr_simple(arr[i]);
    }
    {
        struct __ListNode *node = ((List*)sec->asminstrs)->head;
        while (node) { struct __ListNode *nxt = node->next; free(node); node = nxt; }
        free(sec->asminstrs);
    }
    sec->asminstrs = nl;
    free(arr); free(keep);
}

/* ---------- call 保存集裁剪 (同文件函数的 clobber 分析) ----------
 * isel 的 save_live_regs_stack 保守保存全部活值 WR; 对能确定 clobber 集合的
 * 本地 callee (本文件内 _name: 定义的函数/helper), 只保留 "被 clobber 或
 * 调用准备区间会写" 的 PUSH/POP 对。未知 callee 保持原样。 */

static unsigned cs_reg_bits_from_str(const char *a) {
    unsigned mask = 0;
    if (!a) return 0;
    if (a[0] == '@' && a[1] == 'W' && a[2] == 'R') { /* @WRj+... 地址寄存器也算出现 */
        char *e; long v = strtol(a + 3, &e, 10);
        if (e != a + 3 && v >= 0 && v <= 30 && (v % 2) == 0) mask |= 1u << (v / 2);
    }
    for (const char *p = a; *p; p++) {
        if ((p == a || !(isalnum((unsigned char)p[-1]) || p[-1] == '_'))) {
            if (p[0] == 'W' && p[1] == 'R' && isdigit((unsigned char)p[2])) {
                char *e; long v = strtol(p + 2, &e, 10);
                if (v >= 0 && v <= 30 && (v % 2) == 0) mask |= 1u << (v / 2);
            } else if (p[0] == 'D' && p[1] == 'R' && isdigit((unsigned char)p[2])) {
                char *e; long v = strtol(p + 2, &e, 10);
                if (v >= 0 && v <= 60 && (v % 4) == 0) {
                    mask |= 1u << (v / 2);
                    mask |= 1u << ((v + 2) / 2);
                }
            } else if (p[0] == 'R' && isdigit((unsigned char)p[1])) {
                char *e; long v = strtol(p + 1, &e, 10);
                if (v >= 0 && v <= 31) mask |= 1u << ((v & ~1) / 2);
            } else if (p[0] == 'A' && !(isalnum((unsigned char)p[1]) || p[1] == '_')) {
                mask |= 1u << 5;   /* A = R11 in WR10 */
            }
        }
    }
    return mask;
}

/* 指令写到的寄存器集合 (arg0 为目的的操作; 隐式 MUL/DIV partner) */
static unsigned cs_instr_mask(AsmInstr *ai) {
    unsigned m = 0;
    if (!ai || !ai->op) return 0;
    const char *op = ai->op;
    static const char *const writers[] = {
        "MOV", "MOVZ", "MOVS", "ADD", "SUB", "ANL", "ORL", "XRL", "INC", "DEC",
        "SRL", "SLL", "SRA", "MUL", "DIV", NULL
    };
    bool is_write = false;
    for (int i = 0; writers[i]; i++) if (!strcmp(op, writers[i])) { is_write = true; break; }
    if (!is_write) return 0;
    const char *a0 = arg(ai, 0);
    /* arg0 是寄存器名才计 (MOV dir,WR 中 arg0=符号 → 返回 0) */
    if (a0) m |= cs_reg_bits_from_str(a0);
    if (!strcmp(op, "MUL") || !strcmp(op, "DIV")) {
        if (a0 && a0[0] == 'W' && a0[1] == 'R') {
            long v = strtol(a0 + 2, NULL, 10);
            if (v >= 0 && v <= 14 && (v % 2) == 0) m |= 1u << ((v ^ 2) / 2);
        }
    }
    return m;
}

static unsigned cs_all_mask(void) {
    unsigned m = 0;
    for (int i = 0; i < 16; i++) m |= 1u << i;   /* WR0..WR30 */
    return m;
}

/* 解析 PUSH/POP 的 WR 名 ("WRx") → WR 起始号 (失败 -1) */
static int cs_push_wr(const char *a) {
    if (!a || a[0] != 'W' || a[1] != 'R' || !isdigit((unsigned char)a[2])) return -1;
    char *e; long v = strtol(a + 2, &e, 10);
    if (*e != '\0' || v < 0 || v > 30 || (v % 2) != 0) return -1;
    return (int)v;
}

static void peephole_call_saves(Section *sec) {
    if (!sec || !sec->asminstrs) return;
    int n = (int)list_len(sec->asminstrs);
    if (n < 3) return;
    AsmInstr **arr = malloc(sizeof(AsmInstr*) * n);
    int cnt = 0;
    for (Iter it = list_iter(sec->asminstrs); !iter_end(it);) {
        AsmInstr *ai = iter_next(&it);
        if (ai) arr[cnt++] = ai;
    }
    /* 函数区间: label "_name:" (无前导下划线的 block/local 标签不算) */
    int fstart[256], fend[256], nf = 0;
    char *fname[256];
    for (int i = 0; i < cnt && nf < 256; i++) {
        AsmInstr *ai = arr[i];
        if (!ai || !ai->op || !ai->op[0] || ai->op[0] != '_') continue;
        int L = (int)strlen(ai->op);
        if (L < 2 || ai->op[L - 1] != ':') continue;
        /* 局部标签 <fn>_L<digits>: 不是函数入口 (以下划线开头的函数名如 __libc_*
         * 其局部标签也以下划线开头, 不能当函数边界) */
        {
            int k = L - 2;
            int d = 0;
            while (k >= 0 && isdigit((unsigned char)ai->op[k])) { k--; d++; }
            if (d > 0 && k >= 0 && ai->op[k] == 'L' && k > 0 && ai->op[k - 1] == '_') continue;
        }
        fstart[nf] = i;
        fname[nf] = strdup(ai->op + 1);
        fname[nf][L - 2] = '\0';
        if (nf > 0) fend[nf - 1] = i;
        nf++;
    }
    if (nf == 0) { free(arr); return; }
    fend[nf - 1] = cnt;
    unsigned clob[256];
    for (int i = 0; i < nf; i++) clob[i] = 0;
    unsigned all = cs_all_mask();
    for (int iter = 0; iter < 6; iter++) {
        bool changed = false;
        for (int fi = 0; fi < nf; fi++) {
            unsigned cm = 0;
            for (int i = fstart[fi] + 1; i < fend[fi]; i++) {
                AsmInstr *ai = arr[i];
                if (!ai || !ai->op) continue;
                if (!strcmp(ai->op, "LCALL")) {
                    const char *cal = arg(ai, 0);
                    int found = -1;
                    if (cal && cal[0] != '@') {
                        for (int k = 0; k < nf; k++)
                            if (!strcmp(fname[k], cal)) { found = k; break; }
                    }
                    if (found >= 0) cm |= clob[found];
                    else cm |= all;
                    cm |= (1u << (4 / 2)) | (1u << (6 / 2)) | (1u << 5);  /* 返回 A/WR6/DR4 */
                } else {
                    cm |= cs_instr_mask(ai);
                }
            }
            if (cm != clob[fi]) { clob[fi] = cm; changed = true; }
        }
        if (!changed) break;
    }
    /* 处理每个 LCALL 调用点 */
    char *drop = calloc(cnt, 1);
    int ndrop = 0;
    for (int i = 0; i < cnt; i++) {
        AsmInstr *ai = arr[i];
        if (!ai || !ai->op || strcmp(ai->op, "LCALL") != 0) continue;
        const char *cal = arg(ai, 0);
        if (!cal || cal[0] == '@') continue;
        int fi = -1;
        for (int k = 0; k < nf; k++) if (!strcmp(fname[k], cal)) { fi = k; break; }
        if (fi < 0) continue;
        unsigned need = clob[fi];
        /* 向前找 PUSH 块: 允许中间是参数装载指令; 遇 label/POP/LCALL/跳转/RET 放弃 */
        int p0 = -1, p1 = -1;
        bool ok = true;
        for (int j = i - 1; j >= 0; j--) {
            AsmInstr *aj = arr[j];
            if (!aj || !aj->op) continue;
            if (is_label_instr(aj)) { ok = false; break; }
            if (!strcmp(aj->op, "POP") || !strcmp(aj->op, "LCALL") || !strcmp(aj->op, "ECALL")
                || !strcmp(aj->op, "RET") || !strcmp(aj->op, "RETI")) { ok = false; break; }
            if (rel_jump_opcode(aj->op) >= 0) { ok = false; break; }
            if (!strcmp(aj->op, "PUSH")) {
                if (cs_push_wr(arg(aj, 0)) < 0) { ok = false; break; }
                p1 = j;
                p0 = j;
                for (int k = j - 1; k >= 0; k--) {
                    AsmInstr *ak = arr[k];
                    if (ak && ak->op && !strcmp(ak->op, "PUSH") && cs_push_wr(arg(ak, 0)) >= 0) p0 = k;
                    else break;
                }
                break;
            }
        }
        if (!ok || p1 < 0) continue;
        /* 收集准备区间 (p1+1 .. i-1) 寄存器出现 (参数装载会写) → 加入 need */
        for (int j = p1 + 1; j < i; j++) {
            AsmInstr *aj = arr[j];
            if (aj) need |= cs_instr_mask(aj);
        }
        /* 向后找 POP 块: 跳过返回值暂存等; 遇 label/LCALL/PUSH/跳转/RET 放弃 */
        int q0 = -1, q1 = -1;
        for (int j = i + 1; j < cnt; j++) {
            AsmInstr *aj = arr[j];
            if (!aj || !aj->op) continue;
            if (is_label_instr(aj)) break;
            if (!strcmp(aj->op, "PUSH") || !strcmp(aj->op, "LCALL") || !strcmp(aj->op, "ECALL")
                || !strcmp(aj->op, "RET") || !strcmp(aj->op, "RETI")) break;
            if (rel_jump_opcode(aj->op) >= 0) break;
            if (!strcmp(aj->op, "POP")) {
                if (cs_push_wr(arg(aj, 0)) < 0) break;
                q0 = j; q1 = j;
                for (int k = j + 1; k < cnt; k++) {
                    AsmInstr *ak = arr[k];
                    if (ak && ak->op && !strcmp(ak->op, "POP") && cs_push_wr(arg(ak, 0)) >= 0) q1 = k;
                    else break;
                }
                break;
            }
        }
        if (q0 < 0 || q1 < 0) continue;
        int np = p1 - p0 + 1;
        int nq = q1 - q0 + 1;
        if (np != nq) continue;
        /* 校验逆序匹配 */
        bool match = true;
        for (int k = 0; k < np; k++) {
            int w1 = cs_push_wr(arg(arr[p0 + k], 0));
            int w2 = cs_push_wr(arg(arr[q1 - k], 0));
            if (w1 < 0 || w1 != w2) { match = false; break; }
        }
        if (!match) continue;
        for (int k = 0; k < np; k++) {
            int w = cs_push_wr(arg(arr[p0 + k], 0));
            if (w < 0) continue;
            unsigned bit = 1u << (w / 2);
            if (need & bit) continue;
            drop[p0 + k] = 1;
            drop[q1 - k] = 1;
            ndrop += 2;
        }
    }
    if (ndrop > 0) {
        List *nl = make_list();
        for (int i = 0; i < cnt; i++) {
            if (drop[i]) { free_asminstr_simple(arr[i]); continue; }
            list_push(nl, arr[i]);
        }
        struct __ListNode *node = ((List*)sec->asminstrs)->head;
        while (node) { struct __ListNode *nxt = node->next; free(node); node = nxt; }
        free(sec->asminstrs);
        sec->asminstrs = nl;
    }
    for (int i = 0; i < nf; i++) free(fname[i]);
    free(drop);
    free(arr);
}

/* (d) RET 前寄存器合并: "<op> WRx ...; MOV WR6,WRx; RET" → "<op> WR6 ...; RET"
 * WRx 在 RET 前同块死亡 (RET 终止块; 块间寄存器不保活), 改写目的寄存器等价。
 * 仅处理不改 partner 的简单 op; MUL/DIV 跳过; 其他操作数出现 WRx 时跳过。 */
static void peephole_ret_reg(Section *sec) {
    if (!sec || !sec->asminstrs) return;
    int n = (int)list_len(sec->asminstrs);
    if (n < 3) return;
    AsmInstr **arr = malloc(sizeof(AsmInstr*) * n);
    int cnt = 0;
    for (Iter it = list_iter(sec->asminstrs); !iter_end(it);) {
        AsmInstr *ai = iter_next(&it);
        if (ai) arr[cnt++] = ai;
    }
    char *drop = calloc(cnt, 1);
    int ndrop = 0;
    /* 仅纯写目的 op: ALU (ADD/SUB/ANL/ORL/XRL/INC/DEC) 是读改写 (dest += src),
     * 改目的寄存器会丢掉源值与旧 dest 的复制, 不能合并 */
    static const char *const okops[] = {
        "MOV", "MOVZ", "MOVS", NULL
    };
    for (int i = 1; i + 1 < cnt; i++) {
        AsmInstr *mi = arr[i];
        if (!mi || !mi->op || strcmp(mi->op, "MOV") != 0) continue;
        const char *a0 = arg(mi, 0), *a1 = arg(mi, 1);
        if (!a0 || !a1 || strcmp(a0, "WR6") != 0) continue;
        if (strncmp(a1, "WR", 2) != 0 || !isdigit((unsigned char)a1[2])) continue;
        if (!strcmp(a1, "WR6")) continue;
        AsmInstr *nx = arr[i + 1];
        if (!nx || !nx->op || strcmp(nx->op, "RET") != 0) continue;
        AsmInstr *pr = arr[i - 1];
        if (!pr || !pr->op) continue;
        /* 可交换 ALU: ADD/ORL/AND/XOR WRx,WR6; MOV WR6,WRx; RET → OP WR6,WRx; RET */
        if ((!strcmp(pr->op, "ADD") || !strcmp(pr->op, "ORL")
             || !strcmp(pr->op, "AND") || !strcmp(pr->op, "XOR"))
            && !is_label_instr(pr)) {
            const char *p0 = arg(pr, 0), *p1 = arg(pr, 1);
            if (p0 && p1 && !strcmp(p0, a1) && !strcmp(p1, "WR6")) {
                if (pr->args && list_len(pr->args) >= 2) {
                    char *new1 = strdup(p0);
                    char *old0 = (char*)list_get(pr->args, 0);
                    list_set(pr->args, 0, strdup("WR6"));
                    free(old0);
                    char *old1 = (char*)list_get(pr->args, 1);
                    list_set(pr->args, 1, new1);
                    free(old1);
                }
                drop[i] = 1;
                ndrop++;
                continue;
            }
        }
        bool opok = false;
        for (int k = 0; okops[k]; k++) if (!strcmp(pr->op, okops[k])) { opok = true; break; }
        if (!opok) continue;
        if (is_label_instr(pr)) continue;
        const char *p0 = arg(pr, 0);
        if (!p0 || strcmp(p0, a1) != 0) continue;
        /* 其他操作数不得出现 WRx */
        bool conflict = false;
        if (pr->args) {
            int idx = 0;
            for (Iter it = list_iter(pr->args); !iter_end(it);) {
                const char *a = iter_next(&it);
                if (idx >= 1 && a && strcmp(a, a1) == 0) { conflict = true; break; }
                idx++;
            }
        }
        if (conflict) continue;
        char *dup = strdup("WR6");
        free((char*)p0);
        list_set(pr->args, 0, dup);
        drop[i] = 1;
        ndrop++;
    }
    if (ndrop > 0) {
        List *nl = make_list();
        for (int i = 0; i < cnt; i++) {
            if (drop[i]) { free_asminstr_simple(arr[i]); continue; }
            list_push(nl, arr[i]);
        }
        struct __ListNode *node = ((List*)sec->asminstrs)->head;
        while (node) { struct __ListNode *nxt = node->next; free(node); node = nxt; }
        free(sec->asminstrs);
        sec->asminstrs = nl;
    }
    free(drop);
    free(arr);
}

/* 分支尾部合并:
 * 1) MOV mem,reg; MOV WR6,#imm; RET → MOV WR6,#imm; MOV mem,reg; RET
 *    (若 store 源不涉及 WR6/R6/R7/DR4)
 * 2) 多个块末尾出现完全相同的 MOV mem,reg; RET → 保留最后一处, 其余改为
 *    SJMP shared (rel8 越界编码器自动降级 LJMP), 共享 store+RET。
 *    20b_big_branch 每个分支尾部 store g[39]+RET 共享, 省 store/RET 重复。 */
/* 字符串中是否出现与 WR(base:base+1) 字节重叠的寄存器 (含 @WRx+sym 等内嵌) */
static bool tail_arg_overlaps_wr_pair(const char *s, int base) {
    if (!s || !s[0]) return false;
    int d = parse_dr(s);
    if (d >= 0) return d <= base + 1 && base <= d + 3;
    int w = 0;
    int r = parse_reg(s, &w);
    if (r >= 0) {
        if (w) return r <= base + 1 && base <= r + 1;
        return r == base || r == base + 1;
    }
    for (const char *p = s; *p; p++) {
        if (p != s && (isalnum((unsigned char)p[-1]) || p[-1] == '_')) continue;
        if (p[0] == 'W' && p[1] == 'R' && isdigit((unsigned char)p[2])) {
            char *e; long v = strtol(p + 2, &e, 10);
            if (v >= 0 && v <= 30 && (v % 2) == 0 && v <= base + 1 && base <= v + 1)
                return true;
            p = e ? e - 1 : p;
        } else if (p[0] == 'D' && p[1] == 'R' && isdigit((unsigned char)p[2])) {
            char *e; long v = strtol(p + 2, &e, 10);
            if (v >= 0 && v <= 60 && (v % 4) == 0 && v <= base + 1 && base <= v + 3)
                return true;
            p = e ? e - 1 : p;
        } else if (p[0] == 'R' && isdigit((unsigned char)p[1])) {
            char *e; long v = strtol(p + 1, &e, 10);
            if (v >= 0 && v <= 15 && (v == base || v == base + 1)) return true;
            p = e ? e - 1 : p;
        } else if (p[0] == 'A' && !(isalnum((unsigned char)p[1]) || p[1] == '_')) {
            if (base == 10 || base == 11) return true;  /* A=R11, 属 WR10 */
        }
    }
    return false;
}
static bool tail_reg_overlaps_wr6(const char *a) {
    return tail_arg_overlaps_wr_pair(a, 6);
}
/* 仅白名单助记符允许出现在重排区间 (未知指令可能含未建模隐式副作用,
 * 视为屏障阻止 peephole 优化) */
static bool tail_op_modeled(const char *op) {
    if (!op) return false;
    static const char *const ok[] = {
        "MOV", "MOVZ", "MOVS", "ADD", "SUB", "ANL", "ORL", "XRL", "CMP",
        "INC", "DEC", "SRL", "SLL", "SRA", "MUL", "DIV", "SETB", "CLR",
        "CPL", "PUSH", "POP", "NOP", "MOVX", "CJNE", "JB", "JNB", "DB", NULL
    };
    for (int i = 0; ok[i]; i++) if (!strcmp(op, ok[i])) return true;
    return false;
}
static bool tail_instr_overlaps_wr_pair(AsmInstr *ai, int base) {
    if (!ai || !ai->op || !ai->args) return false;
    if (is_label_instr(ai)) return true;
    if (!tail_op_modeled(ai->op)) return true;  /* 未知指令: 保守视为冲突 */
    for (Iter it = list_iter(ai->args); !iter_end(it);) {
        const char *a = iter_next(&it);
        if (tail_arg_overlaps_wr_pair(a, base)) return true;
    }
    /* MUL/DIV 写 partner WR(rd^2) 为隐式副作用 */
    if (!strcmp(ai->op, "MUL") || !strcmp(ai->op, "DIV")) {
        const char *a0 = arg(ai, 0);
        int w = 0;
        int r = a0 ? parse_reg(a0, &w) : -1;
        if (r >= 0 && w) {
            int partner = r ^ 2;
            if (partner <= base + 1 && base <= partner + 1) return true;
        }
    }
    return false;
}
static bool tail_is_mem_arg(const char *s) {
    if (!s || is_spill_slot_arg(s)) return false;
    if (s[0] == '#' || s[0] == '@') return false;
    int w = 0;
    if (parse_reg(s, &w) >= 0) return false;
    if (parse_dr(s) >= 0) return false;
    if (s[0] == 'R' && isdigit((unsigned char)s[1]) && s[2] == '\0') return false;
    return true;
}
static bool tail_mem_store_match(AsmInstr *a, AsmInstr *b) {
    if (!a || !b || !a->op || !b->op) return false;
    if (strcmp(a->op, "MOV") || strcmp(b->op, "MOV")) return false;
    const char *a1 = arg(a, 0), *a2 = arg(a, 1);
    const char *b1 = arg(b, 0), *b2 = arg(b, 1);
    if (!a1 || !a2 || !b1 || !b2) return false;
    if (!tail_is_mem_arg(a1) || !strcmp(a2, "A")) return false;
    if (!tail_reg_overlaps_wr6(a2) && !tail_is_mem_arg(a2)) { /* ok */ }
    else return false;
    return strcmp(a1, b1) == 0 && strcmp(a2, b2) == 0;
}
static void peephole_tail_merge(Section *sec) {
    if (!sec || !sec->asminstrs) return;
    int m = (int)list_len(sec->asminstrs);
    if (m < 6) return;
    AsmInstr **arr = malloc(sizeof(AsmInstr*) * m);
    int *keep = calloc(m, sizeof(int));
    int cnt = 0;
    for (Iter it = list_iter(sec->asminstrs); !iter_end(it);) {
        AsmInstr *ai = iter_next(&it);
        if (!ai) continue;
        arr[cnt] = ai; keep[cnt] = 1; cnt++;
    }
    /* 1) swap MOV mem,reg; MOV WR6,#imm; RET */
    for (int i = 0; i + 2 < cnt; i++) {
        AsmInstr *a = arr[i], *b = arr[i + 1], *c = arr[i + 2];
        if (!a || !b || !c || !a->op || !b->op || !c->op) continue;
        if (strcmp(a->op, "MOV") || strcmp(b->op, "MOV") || strcmp(c->op, "RET")) continue;
        const char *a1 = arg(a, 0), *a2 = arg(a, 1);
        const char *b1 = arg(b, 0), *b2 = arg(b, 1);
        if (!a1 || !a2 || !b1 || !b2) continue;
        if (strcmp(b1, "WR6") != 0 || b2[0] != '#') continue;
        if (!tail_is_mem_arg(a1)) continue;
        if (tail_reg_overlaps_wr6(a2)) continue;
        /* 交换两条 (store 与 return 值设置相互独立) */
        arr[i] = b; arr[i + 1] = a;
        i += 2;
    }
    /* 2) 共享相同 MOV mem,reg; RET 尾 */
    int nlab = 0;
    char lab[32];
    AsmInstr **label_at = calloc(cnt, sizeof(AsmInstr*));
    unsigned char *done = calloc(cnt, 1);
    for (int i = 0; i + 1 < cnt; i++) {
        if (done[i] || done[i + 1]) continue;
        AsmInstr *a = arr[i], *r = arr[i + 1];
        if (!r || !r->op || strcmp(r->op, "RET") != 0) continue;
        if (!tail_mem_store_match(a, a)) continue;
        if (is_spill_slot_arg(arg(a, 0))) continue;
        /* 查找后续相同尾 */
        int last = i;
        int group[32]; int ng = 0;
        group[ng++] = i;
        for (int j = i + 2; j + 1 < cnt && ng < 32; j++) {
            if (done[j]) continue;
            if (!arr[j + 1] || !arr[j + 1]->op || strcmp(arr[j + 1]->op, "RET") != 0) continue;
            if (!tail_mem_store_match(a, arr[j])) continue;
            group[ng++] = j;
            last = j;
        }
        if (ng < 2) { done[i] = 1; continue; }
        /* 生成唯一标签名 */
        for (;;) {
            snprintf(lab, sizeof(lab), "?TM%d", nlab++);
            bool clash = false;
            for (int k = 0; k < cnt; k++) {
                if (arr[k] && arr[k]->op && strncmp(arr[k]->op, lab, strlen(lab)) == 0
                    && arr[k]->op[strlen(lab)] == ':') { clash = true; break; }
            }
            if (!clash) break;
        }
        char labop[40]; snprintf(labop, sizeof(labop), "%s:", lab);
        AsmInstr *li = calloc(1, sizeof(AsmInstr));
        li->op = strdup(labop);
        li->args = make_list();
        label_at[last] = li;
        for (int gi = 0; gi < ng - 1; gi++) {
            int k = group[gi];
            AsmInstr *st = arr[k];
            free_asminstr_simple(st);
            arr[k] = pe_mk_instr("SJMP", lab);
            keep[k + 1] = 0;   /* 原 RET 不再需要 (SJMP 后不可达) */
            done[k] = 1; done[k + 1] = 1;
        }
        done[last] = 1; done[last + 1] = 1;
    }
    List *nl = make_list();
    for (int i = 0; i < cnt; i++) {
        if (label_at[i]) list_push(nl, label_at[i]);
        if (keep[i]) list_push(nl, arr[i]);
        else free_asminstr_simple(arr[i]);
    }
    {
        struct __ListNode *node = ((List*)sec->asminstrs)->head;
        while (node) { struct __ListNode *nxt = node->next; free(node); node = nxt; }
        free(sec->asminstrs);
    }
    sec->asminstrs = nl;
    free(label_at); free(done);
    free(arr); free(keep);
}

/* RET 常量复用已有 store 寄存器:
 * 块内早先有 MOV WRd,#K; MOV mem,WRd (K == 返回值), 且其后到
 * MOV WR6,#K; RET/SJMP 之间无 WR6 读写/控制流 → 把该 store 改用 WR6,
 * 删除末尾 MOV WR6,#K (4B). 20b 各分支 return 10*k 与 g[9]=10*k 同值。 */
static bool tail_instr_mentions_wr6(AsmInstr *ai) {
    return tail_instr_overlaps_wr_pair(ai, 6);
}
static void peephole_ret_const_store(Section *sec) {
    if (!sec || !sec->asminstrs) return;
    int m = (int)list_len(sec->asminstrs);
    if (m < 4) return;
    AsmInstr **arr = malloc(sizeof(AsmInstr*) * m);
    int *keep = calloc(m, sizeof(int));
    int cnt = 0;
    for (Iter it = list_iter(sec->asminstrs); !iter_end(it);) {
        AsmInstr *ai = iter_next(&it);
        if (!ai) continue;
        arr[cnt] = ai; keep[cnt] = 1; cnt++;
    }
    bool changed = false;
    for (int ri = 0; ri < cnt; ri++) {
        if (!keep[ri]) continue;
        AsmInstr *rm = arr[ri];
        if (!rm->op || strcmp(rm->op, "MOV") != 0) continue;
        const char *r0 = arg(rm, 0), *r1 = arg(rm, 1);
        if (!r0 || !r1 || strcmp(r0, "WR6") != 0 || r1[0] != '#') continue;
        int iok = 0; long kv = parse_imm(r1, &iok);
        if (!iok || kv < 0) continue;
        /* 尾部形态: 后随 (可跳标签后) SJMP/LJMP/RET 或 store+RET */
        int n1 = ri + 1;
        while (n1 < cnt && arr[n1] && arr[n1]->op && is_label_instr(arr[n1])) n1++;
        if (n1 >= cnt || !arr[n1] || !arr[n1]->op) continue;
        bool tail_ok = false;
        if (!strcmp(arr[n1]->op, "SJMP") || !strcmp(arr[n1]->op, "LJMP")
            || !strcmp(arr[n1]->op, "RET")) tail_ok = true;
        else if (!strcmp(arr[n1]->op, "MOV") && n1 + 1 < cnt && arr[n1 + 1]
                 && arr[n1 + 1]->op && !strcmp(arr[n1 + 1]->op, "RET")
                 && tail_is_mem_arg(arg(arr[n1], 0))
                 && !tail_reg_overlaps_wr6(arg(arr[n1], 1))) tail_ok = true;
        if (!tail_ok) continue;
        /* 向前寻找同常量的 MOV WRd,#K; MOV mem,WRd */
        for (int k = ri - 2; k >= 0; k--) {
            if (!keep[k]) continue;
            AsmInstr *x = arr[k], *y = arr[k + 1];
            if (!x || !x->op || !x->args) break;
            if (is_label_instr(x)) break;
            if (rel_jump_opcode(x->op) >= 0 || !strcmp(x->op, "SJMP")
                || !strcmp(x->op, "LJMP") || !strcmp(x->op, "LCALL")
                || !strcmp(x->op, "RET") || !strcmp(x->op, "RETI")) break;
            if (tail_instr_mentions_wr6(x)) break;
            if (!y || !y->op || strcmp(x->op, "MOV") || strcmp(y->op, "MOV")) continue;
            const char *x0 = arg(x, 0), *x1 = arg(x, 1);
            const char *y0 = arg(y, 0), *y1 = arg(y, 1);
            if (!x0 || !x1 || !y0 || !y1) continue;
            if (x1[0] != '#' || strcmp(y1, x0) != 0) continue;
            int wv = 0;
            int rx = parse_reg(x0, &wv);
            if (rx < 0 || !wv || tail_reg_overlaps_wr6(x0)) continue;
            if (!tail_is_mem_arg(y0)) continue;
            int okx = 0; long xv = parse_imm(x1, &okx);
            if (!okx || xv != kv) continue;
            /* 检查 k+2..ri-1 无 WR6 读写/控制流; WRd 在下次写前不被读 */
            bool safe = true;
            for (int t = k + 2; t < ri && safe; t++) {
                if (!keep[t]) continue;
                AsmInstr *u = arr[t];
                if (!u || !u->op) continue;
                if (is_label_instr(u) || rel_jump_opcode(u->op) >= 0
                    || !strcmp(u->op, "SJMP") || !strcmp(u->op, "LJMP")
                    || !strcmp(u->op, "LCALL") || !strcmp(u->op, "RET")
                    || !strcmp(u->op, "RETI")) { safe = false; break; }
                if (tail_instr_mentions_wr6(u)) { safe = false; break; }
                if (!u->args) continue;
                if (!tail_instr_overlaps_wr_pair(u, rx)) continue;
                const char *u0 = arg(u, 0), *u1 = arg(u, 1);
                /* WRd 被读 (非 write-only MOV #imm) 或源使用 → 不安全 */
                if (!(u->op && !strcmp(u->op, "MOV") && u0 && u1 && !strcmp(u0, x0)
                      && u1[0] == '#')) { safe = false; break; }
                /* 已被下一次 MOV WRd,#imm 覆盖: 之后与旧值无关, 停止检查 */
                break;
            }
            if (!safe) continue;
            /* 改写 store 用 WR6, 删除末尾 MOV WR6,#K */
            char *old0 = (char*)list_get(x->args, 0);
            list_set(x->args, 0, strdup("WR6"));
            free(old0);
            char *oldy = (char*)list_get(y->args, 1);
            list_set(y->args, 1, strdup("WR6"));
            free(oldy);
            keep[ri] = 0;
            changed = true;
            break;
        }
    }
    if (changed) {
        List *nl = make_list();
        for (int i = 0; i < cnt; i++) {
            if (keep[i]) list_push(nl, arr[i]);
            else free_asminstr_simple(arr[i]);
        }
        struct __ListNode *node = ((List*)sec->asminstrs)->head;
        while (node) { struct __ListNode *nxt = node->next; free(node); node = nxt; }
        free(sec->asminstrs);
        sec->asminstrs = nl;
    }
    free(arr); free(keep);
}

/* 32 位 spill 槽往返折叠 (幂等):
 *   ① MOV sp,WRh; MOV (sp+2),WRl; MOV DRk,sp  (DRk 就是刚存入的 (WRh,WRl) 对)
 *        → 删 reload: 寄存器对内容与槽一致, 重载无意义
 *   ② MOV DRk,sp; MOV sp,WRk; MOV (sp+2),WRk+2
 *        → 删后两条 store: 刚载入的值立刻原样写回同一槽
 * 只在三条指令紧邻时生效 (中间不允许标签/跳转目标)。 */
/* 取溢出槽参数里的符号名 (去掉 "(... + 2)" 包装), 无则返回 false */
static bool spill_slot_name(const char *s, char *out, size_t n) {
    if (!s || !out || n == 0) return false;
    const char *p = s;
    if (*p == '(') p++;
    const char *q = p;
    while (*q && *q != ' ' && *q != ')' && *q != '+') q++;
    if (q == p) return false;
    size_t len = (size_t)(q - p);
    if (len >= n) return false;
    memcpy(out, p, len);
    out[len] = 0;
    return true;
}

/* 两个溢出槽参数是否指向同一槽 (忽略 "(... + 2)" 低字偏移) */
static bool same_spill_slot(const char *a, const char *b) {
    char na[64], nb[64];
    if (!spill_slot_name(a, na, sizeof(na))) return false;
    if (!spill_slot_name(b, nb, sizeof(nb))) return false;
    return strcmp(na, nb) == 0;
}

static void peephole_dr_spill_roundtrip(Section *sec) {
    if (!sec || !sec->asminstrs) return;
    int m = (int)list_len(sec->asminstrs);
    if (m < 3) return;
    AsmInstr **arr = malloc(sizeof(AsmInstr*) * m);
    int cnt = 0;
    for (Iter it = list_iter(sec->asminstrs); !iter_end(it);) {
        AsmInstr *ai = iter_next(&it);
        if (ai) arr[cnt++] = ai;
    }
    int *keep = calloc(cnt > 0 ? cnt : 1, sizeof(int));
    for (int i = 0; i < cnt; i++) keep[i] = 1;
    int changed = 0;
    for (int i = 0; i + 2 < cnt; i++) {
        AsmInstr *a = arr[i], *b = arr[i + 1], *c = arr[i + 2];
        if (!a || !b || !c || !a->op || !b->op || !c->op) continue;
        if (is_label_instr(a) || is_label_instr(b) || is_label_instr(c)) continue;
        if (strcmp(a->op, "MOV") || strcmp(b->op, "MOV") || strcmp(c->op, "MOV")) continue;
        const char *a1 = arg(a, 0), *a2 = arg(a, 1);
        const char *b1 = arg(b, 0), *b2 = arg(b, 1);
        const char *c1 = arg(c, 0), *c2 = arg(c, 1);
        if (!a1 || !a2 || !b1 || !b2 || !c1 || !c2) continue;
        /* ① store hi, store lo, reload DR */
        if (is_spill_slot_arg(a1) && is_spill_slot_arg(b1) && is_spill_slot_arg(c2)
            && !is_spill_slot_arg(a2) && !is_spill_slot_arg(b2) && !is_spill_slot_arg(c1)) {
            int wh = 0, wl = 0;
            int rh = parse_reg(a2, &wh), rl = parse_reg(b2, &wl);
            int dr = parse_dr(c1);
            if (rh >= 0 && rl >= 0 && wh && wl && dr >= 0 && rh == dr && rl == dr + 2
                && same_spill_slot(a1, b1) && same_spill_slot(a1, c2)) {
                keep[i + 2] = 0;   /* reload 冗余 */
                changed = 1;
                i += 2;
                continue;
            }
        }
        /* ② reload DR, store hi, store lo (同一槽) */
        if (!is_spill_slot_arg(c1) && is_spill_slot_arg(c2) && is_spill_slot_arg(a2)
            && !is_spill_slot_arg(a1) && is_spill_slot_arg(b1)) {
            int dr = parse_dr(a1);
            int wh = 0, wl = 0;
            int rh = parse_reg(b2, &wh), rl = parse_reg(c2, &wl);
            if (dr >= 0 && rh >= 0 && rl >= 0 && wh && wl && rh == dr && rl == dr + 2
                && same_spill_slot(a2, b1)) {
                keep[i + 1] = 0;   /* 原样写回, 冗余 */
                keep[i + 2] = 0;
                changed = 1;
                i += 2;
                continue;
            }
        }
    }
    if (changed) {
        List *nl = make_list();
        for (int i = 0; i < cnt; i++) {
            if (keep[i]) list_push(nl, arr[i]);
            else free_asminstr_simple(arr[i]);
        }
        struct __ListNode *node = ((List*)sec->asminstrs)->head;
        while (node) { struct __ListNode *nxt = node->next; free(node); node = nxt; }
        free(sec->asminstrs);
        sec->asminstrs = nl;
    }
    free(arr);
    free(keep);
}

/* RET 前重复扩展折叠 (幂等):
 *   MOVS/MOVZ WRx,Rm; MOVS/MOVZ WR6,Rm; RET  (x != 6)
 *   → 删第一条: 返回值已由第二条扩展进 WR6, RET 后 WRx 不再被读。 */
static void peephole_ret_dup_ext(Section *sec) {
    if (!sec || !sec->asminstrs) return;
    int m = (int)list_len(sec->asminstrs);
    if (m < 3) return;
    AsmInstr **arr = malloc(sizeof(AsmInstr*) * m);
    int cnt = 0;
    for (Iter it = list_iter(sec->asminstrs); !iter_end(it);) {
        AsmInstr *ai = iter_next(&it);
        if (ai) arr[cnt++] = ai;
    }
    int *drop = calloc(cnt > 0 ? cnt : 1, sizeof(int));
    int ndrop = 0;
    for (int i = 0; i + 2 < cnt; i++) {
        AsmInstr *a = arr[i], *b = arr[i + 1], *c = arr[i + 2];
        if (!a || !b || !c || !a->op || !b->op || !c->op) continue;
        if (strcmp(a->op, "MOVS") && strcmp(a->op, "MOVZ")) continue;
        if (strcmp(b->op, "MOVS") && strcmp(b->op, "MOVZ")) continue;
        if (strcmp(c->op, "RET") != 0) continue;
        const char *a0 = arg(a, 0), *a1 = arg(a, 1);
        const char *b0 = arg(b, 0), *b1 = arg(b, 1);
        if (!a0 || !a1 || !b0 || !b1) continue;
        if (strcmp(b0, "WR6") != 0) continue;
        if (strcmp(a0, "WR6") == 0) continue;
        if (strcmp(a1, b1) != 0) continue;      /* 同一字节源 */
        drop[i] = 1;
        ndrop++;
        i += 1;
    }
    if (ndrop > 0) {
        List *nl = make_list();
        for (int i = 0; i < cnt; i++) {
            if (drop[i]) { free_asminstr_simple(arr[i]); continue; }
            list_push(nl, arr[i]);
        }
        struct __ListNode *node = ((List*)sec->asminstrs)->head;
        while (node) { struct __ListNode *nxt = node->next; free(node); node = nxt; }
        free(sec->asminstrs);
        sec->asminstrs = nl;
    }
    free(drop);
    free(arr);
}

/* 判断指令是否写它的第一个操作数 (用于死扩展判定) */
static bool c251_writes_arg0(const char *op) {
    static const char *const w[] = {
        "MOV", "MOVZ", "MOVS", "ADD", "SUB", "ANL", "ORL", "XRL", "INC", "DEC",
        NULL
    };
    if (!op) return false;
    for (int i = 0; w[i]; i++) if (!strcmp(op, w[i])) return true;
    return false;
}

/* 从 from 起判断 WRa 是否"先被写或走到 RET 而未被读" (可跟一层分支目标,
 * 深度上限 2 防止病态递归)。保守: 未知指令/找不到标签/超界 → false。 */
static bool c251_reg_dead_from(AsmInstr **arr, int cnt, int from, int rda, int depth) {
    for (int j = from; j < cnt && j <= from + 16; j++) {
        AsmInstr *c = arr[j];
        if (!c || !c->op) continue;
        if (is_label_instr(c)) continue;
        if (!strcmp(c->op, "RET") || !strcmp(c->op, "RETI")) return true;
        static const char *const brs[] = {
            "JE", "JNE", "SJMP", "LJMP", "JSG", "JSGE", "JSL", "JSLE",
            "JC", "JNC", "JZ", "JNZ", "JB", "JNB", "JBC", NULL
        };
        bool isbr = false;
        for (int k = 0; brs[k]; k++) if (!strcmp(c->op, brs[k])) { isbr = true; break; }
        if (isbr) {
            if (depth >= 2) return false;
            const char *lbl = arg(c, 0);
            if (!lbl) return false;
            char lb[80]; snprintf(lb, sizeof(lb), "%s:", lbl);
            int li = -1;
            for (int q = j + 1; q < cnt; q++) {
                AsmInstr *x = arr[q];
                if (x && x->op && !strcmp(x->op, lb)) { li = q; break; }
            }
            if (li < 0) return false;
            if (!c251_reg_dead_from(arr, cnt, li + 1, rda, depth + 1)) return false;
            continue;   /* 继续检查 fallthrough 路径 */
        }
        static const char *const known[] = {
            "MOV", "MOVZ", "MOVS", "ADD", "SUB", "ANL", "ORL", "XRL",
            "INC", "DEC", "CMP", "PUSH", "POP", NULL
        };
        bool ok = false;
        for (int k = 0; known[k]; k++) if (!strcmp(c->op, known[k])) { ok = true; break; }
        if (!ok) return false;
        int nargs = c->args ? (int)list_len(c->args) : 0;
        bool reads = false, writes = false;
        for (int k = 0; k < nargs; k++) {
            const char *x = arg(c, k);
            if (!x) continue;
            const char *p = x;
            if (*p == '@') p++;
            int wx = 0, rx = parse_reg(p, &wx);
            bool covers = (rx >= 0 && wx && rx == rda);
            int dr = parse_dr(p);
            if (dr >= 0 && (dr == rda || dr + 2 == rda)) covers = true;
            if (!covers) continue;
            if (k == 0 && c251_writes_arg0(c->op)) writes = true;
            else reads = true;
        }
        if (reads) return false;
        if (writes) return true;
    }
    return false;
}

/* 死零/符号扩展删除 (幂等, 仅处理紧邻同源重复扩展):
 *   MOVZ/MOVS WRa,Rm; MOVZ/MOVS WRb,Rm   (a != b, 同一字节源)
 *   且 WRa 在后续被写之前没有被读过 (途中无标签/分支/未识别的指令)
 *   → 删第一条 (第二条已经把同一个值扩进 WRb)。
 * 来源: 8 位参数物化到 ABI 槽后, 比较/返回又单独 MOVZ 一份
 * (100_mixed_memory / 101_fold_offset 等)。 */
static void peephole_dead_ext(Section *sec) {
    if (!sec || !sec->asminstrs) return;
    int m = (int)list_len(sec->asminstrs);
    if (m < 2) return;
    AsmInstr **arr = malloc(sizeof(AsmInstr*) * m);
    int cnt = 0;
    for (Iter it = list_iter(sec->asminstrs); !iter_end(it);) {
        AsmInstr *ai = iter_next(&it);
        if (ai) arr[cnt++] = ai;
    }
    int *drop = calloc(cnt > 0 ? cnt : 1, sizeof(int));
    int ndrop = 0;
    for (int i = 0; i + 1 < cnt; i++) {
        AsmInstr *a = arr[i], *b = arr[i + 1];
        if (!a || !b || !a->op || !b->op) continue;
        if (strcmp(a->op, "MOVZ") && strcmp(a->op, "MOVS")) continue;
        if (strcmp(b->op, "MOVZ") && strcmp(b->op, "MOVS")) continue;
        const char *da = arg(a, 0), *sa = arg(a, 1);
        const char *db = arg(b, 0), *sb = arg(b, 1);
        if (!da || !sa || !db || !sb) continue;
        if (strcmp(sa, sb) != 0) continue;          /* 必须同一字节源 */
        int wda = 0, wdb = 0;
        int rda = parse_reg(da, &wda), rdb = parse_reg(db, &wdb);
        if (rda < 0 || rdb < 0 || !wda || !wdb || rda == rdb) continue;
        /* 向后确认 WRa 在下次被写/返回之前没有被读过 (可跟一层分支目标) */
        bool dead = c251_reg_dead_from(arr, cnt, i + 2, rda, 0);
        if (dead) {
            drop[i] = 1;
            ndrop++;
        }
    }
    if (ndrop > 0) {
        List *nl = make_list();
        for (int i = 0; i < cnt; i++) {
            if (drop[i]) { free_asminstr_simple(arr[i]); continue; }
            list_push(nl, arr[i]);
        }
        struct __ListNode *node = ((List*)sec->asminstrs)->head;
        while (node) { struct __ListNode *nxt = node->next; free(node); node = nxt; }
        free(sec->asminstrs);
        sec->asminstrs = nl;
    }
    free(drop);
    free(arr);
}

static void peephole_dr_pair_merge(Section *sec);

/* 一段代码的窥孔链 (各条均幂等): 迭代多轮, 让后置规则 (dead_spill /
 * spill_dup / ret_reg) 有机会折叠前一轮刚暴露出来的新机会。 */
static void c251_peephole_section(Section *sec) {
    peephole_dead_spill(sec);   /* 未读溢出槽的存储删除 (幂等) */
    peephole_jumps(sec);   /* 贯穿 SJMP / Jcc+SJMP 反转 (幂等) */
    peephole_arith_short(sec);   /* ADD/SUB #1|2|4 → INC/DEC; CMP #0 → ORL (幂等) */
    peephole_sfr_rmw(sec);       /* SFR 字节 RMW 16 位序列合并 (幂等) */
    peephole_sfr_direct(sec);    /* MOV A,#imm;MOV dir,A / RMW → SFR 直接寻址 (幂等) */
    peephole_far_reload(sec);    /* far 常量地址重复装载消除 (幂等) */
    peephole_clr_a(sec);         /* MOV A,#0 → CLR A; 重复清零删除 (幂等) */
    peephole_spill_dup(sec);     /* spill 槽紧邻存-取往返折叠 (幂等) */
    if (!getenv("C251_NO_DRSPILL")) peephole_dr_spill_roundtrip(sec); /* 32 位 spill 槽往返折叠 (幂等) */
    if (!getenv("C251_NO_DUPEXT")) peephole_ret_dup_ext(sec);   /* RET 前 MOVS/MOVZ 重复扩展折叠 (幂等) */
    peephole_dead_spill(sec);    /* 折叠后可能新死槽: 再删一次 (幂等) */
    peephole_mov_roundtrip(sec); /* MOV Rn,A; MOV A,Rn → MOV Rn,A */
    peephole_zero_mov(sec);      /* MOV WR,#0 → XRL (标志死时, 4B→2B) */
    peephole_cmp_reg_a(sec);     /* MOV Rn,A; CMP Rn,#imm → CMP A,#imm */
    peephole_cjne(sec);          /* CMP A,#imm; JNE L → CJNE A,#imm,L (5B→3B) */
    peephole_call_saves(sec);    /* call 保存集按本地 callee clobber 裁剪 */
    peephole_ret_reg(sec);       /* RET 前 <op> WRx; MOV WR6,WRx → 直接写 WR6 */
    peephole_tail_merge(sec);    /* 分支尾 store+RET 共享 (幂等) */
    peephole_ret_const_store(sec); /* RET 常量复用已在 WR6 的同值 store (幂等) */
    peephole_dr_pair_merge(sec);   /* WR 对 → 单条 DR 拷贝/常量装载 (幂等) */
    peephole_dead_ext(sec);        /* 死的 MOVZ/MOVS 扩展删除 (幂等) */
    peephole_dup_idem(sec);        /* 相邻重复的自操作/拷贝删除 (幂等) */
    peephole_dr_store_reload(sec); /* MOV addr,DRk; MOV WRk,addr → 删第二条 (幂等) */
}

/* DR 对合并 (幂等): 把两条 16 位指令合成一条 32 位 DR 指令
 *   ① MOV WRd,WRs; MOV WR(d+2),WR(s+2)  → MOV DRd,DRs      (4B→2B)
 *   ② MOV WRd,#0;   MOV WR(d+2),#imm16  → MOV DRd,#imm16    (8B→4B, 高字由指令清零)
 * 要求 d、s 都是 DR 基址 (4 的倍数) 且两条紧邻、无标签。 */
static void peephole_dr_pair_merge(Section *sec) {
    if (!sec || !sec->asminstrs) return;
    int m = (int)list_len(sec->asminstrs);
    if (m < 2) return;
    AsmInstr **arr = malloc(sizeof(AsmInstr*) * m);
    int cnt = 0;
    for (Iter it = list_iter(sec->asminstrs); !iter_end(it);) {
        AsmInstr *ai = iter_next(&it);
        if (ai) arr[cnt++] = ai;
    }
    int *keep = calloc(cnt > 0 ? cnt : 1, sizeof(int));
    for (int i = 0; i < cnt; i++) keep[i] = 1;
    int changed = 0;
    for (int i = 0; i + 1 < cnt; i++) {
        AsmInstr *a = arr[i], *b = arr[i + 1];
        if (!keep[i] || !keep[i + 1]) continue;
        if (!a || !b || !a->op || !b->op) continue;
        if (is_label_instr(a) || is_label_instr(b)) continue;
        if (strcmp(a->op, "MOV") || strcmp(b->op, "MOV")) continue;
        const char *a1 = arg(a, 0), *a2 = arg(a, 1);
        const char *b1 = arg(b, 0), *b2 = arg(b, 1);
        if (!a1 || !a2 || !b1 || !b2) continue;
        int wd = 0, ws = 0, wd2 = 0, ws2 = 0;
        int rd = parse_reg(a1, &wd), rs = parse_reg(a2, &ws);
        int rd2 = parse_reg(b1, &wd2);
        if (rd < 0 || !wd || rd % 4 != 0 || rd2 != rd + 2 || !wd2) continue;
        /* ① 寄存器对拷贝 */
        int rs2 = parse_reg(b2, &ws2);
        if (rs >= 0 && ws && rs % 4 == 0 && rs2 == rs + 2 && ws2 && rs != rd) {
            char dname[16], sname[16];
            snprintf(dname, sizeof(dname), "DR%d", rd);
            snprintf(sname, sizeof(sname), "DR%d", rs);
            if (a->args && list_len(a->args) >= 2) {
                char *o0 = (char*)list_get(a->args, 0);
                char *o1 = (char*)list_get(a->args, 1);
                list_set(a->args, 0, strdup(dname));
                list_set(a->args, 1, strdup(sname));
                free(o0); free(o1);
            }
            keep[i + 1] = 0;
            changed = 1;
            i++;
            continue;
        }
        /* ② 高字 0 的 32 位常量 */
        if (a2[0] == '#' && b2[0] == '#') {
            int ok1 = 0, ok2 = 0;
            long v1 = parse_imm(a2, &ok1), v2 = parse_imm(b2, &ok2);
            if (ok1 && ok2 && (v1 & 0xFFFF) == 0 && v2 >= 0 && v2 <= 0xFFFF) {
                char dname[16], imm[32];
                snprintf(dname, sizeof(dname), "DR%d", rd);
                snprintf(imm, sizeof(imm), "#%ld", v2);
                if (a->args && list_len(a->args) >= 2) {
                    char *o0 = (char*)list_get(a->args, 0);
                    char *o1 = (char*)list_get(a->args, 1);
                    list_set(a->args, 0, strdup(dname));
                    list_set(a->args, 1, strdup(imm));
                    free(o0); free(o1);
                }
                keep[i + 1] = 0;
                changed = 1;
                i++;
                continue;
            }
        }
    }
    if (changed) {
        List *nl = make_list();
        for (int i = 0; i < cnt; i++) {
            if (keep[i]) list_push(nl, arr[i]);
            else free_asminstr_simple(arr[i]);
        }
        struct __ListNode *node = ((List*)sec->asminstrs)->head;
        while (node) { struct __ListNode *nxt = node->next; free(node); node = nxt; }
        free(sec->asminstrs);
        sec->asminstrs = nl;
    }
    free(arr);
    free(keep);
}

void c251_encode(C251GenContext* ctx, ObjFile* obj) {
    if (!obj) return;
    (void)ctx;
    if (getenv("C251_DBG_SYMS")) {
        for (Iter sit = list_iter(obj->symbols); !iter_end(sit);) {
            Symbol *s = iter_next(&sit);
            if (s && s->name && strstr(s->name, "spill_"))
                fprintf(stderr, "[sym] %s value=%d sec=%d\n", s->name, s->value, s->section);
        }
    }
    for (Iter sit = list_iter(obj->sections); !iter_end(sit);) {
        Section *sec = iter_next(&sit);
        if (!sec || sec->kind != SEC_CODE || !sec->asminstrs) continue;
        /* 迭代 3 轮: 后置规则 (dead_spill/spill_dup/ret_reg) 折叠前一轮刚暴露的机会 */
        for (int pz = 0; pz < 3; pz++) c251_peephole_section(sec);
        /* rel8 越界降级决策（跨轮次保留）：List<int*> 跳转序号 */
        List *degraded_seqs = make_list();
        for (int round = 0; round < 20; round++) {
            EncodeState st = { sec, obj, 0, make_dict(NULL), make_list(), make_list(),
                               make_list(), degraded_seqs, 0 };
            sec->bytes_len = 0;  /* 重置代码段，重新编码 */
            sec_clear_holes(sec);
            for (Iter ait = list_iter(sec->asminstrs); !iter_end(ait);) {
                AsmInstr *ai = iter_next(&ait);
                if (encode_instr(&st, ai) < 0) {
                    c251_error("c251_encode: unsupported instruction: %s", ai->op ? ai->op : "?");
                    if (ai->args) {
                        fprintf(stderr, " (");
                        int _k = 0;
                        for (Iter _it = list_iter(ai->args); !iter_end(_it);) {
                            const char *_a = iter_next(&_it);
                            if (_k) fprintf(stderr, ",");
                            fprintf(stderr, "%s", _a);
                            _k++;
                        }
                        fprintf(stderr, ")");
                    }
                    fprintf(stderr, "\n");
                }
            }
            int before = list_len(degraded_seqs);
            resolve_fixups(&st);
            resolve_abs_label_fixups(&st);
            resolve_abs_fixups(&st);
            int after = list_len(degraded_seqs);
            /* 释放本轮临时结构 */
            dict_free(st.label_pos, free_label_pos_entry);
            for (Iter it = list_iter(st.fixups); !iter_end(it);) {
                RelFixup *fx = iter_next(&it);
                if (fx) free(fx->label);
            }
            list_free(st.fixups);
            free(st.fixups);
            free_absfixups(st.absfixups);
            free_absfixups(st.abslabfixups);
            if (after == before) break;  /* 无新降级，稳定 */
        }
        /* 释放降级序号集：list_free 释放 int* 元素 + 节点，再释放 List 结构 */
        list_free(degraded_seqs);
        free(degraded_seqs);
    }
}
