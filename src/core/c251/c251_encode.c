#include "c251_encode.h"
#include "c251_gen.h"
#include <string.h>
#include <stdlib.h>
#include <ctype.h>

/* ============================================================
 * M1/M2 编码表（Source Mode，对照 functional.py / stc32g 指令表 / decode_impl.inc）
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

    if (!strcmp(op, "NOP"))            { emit1(st, 0x00); return 0; }
    if (!strcmp(op, "RET"))            { emit1(st, 0x22); return 0; }
    if (!strcmp(op, "RETI"))           { emit1(st, 0x32); return 0; }  /* 中断返回 */

    /* SETB/CLR/CPL bit: D2/C2/B2 + bit addr (8051 位寻址; sim251 bit_8051_decode) */
    if (!strcmp(op, "SETB") || !strcmp(op, "CLR") || !strcmp(op, "CPL")) {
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

    /* JB bit,label (0x20) / JNB bit,label (0x30): bit addr + rel8;
     * 越界降级: 反转位跳转 (rel=3) + LJMP 绝对跳转 */
    if (!strcmp(op, "JB") || !strcmp(op, "JNB")) {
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

    if (!strcmp(op, "MOV")) {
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
                /* MOV DRk,#imm16 (Keil g6: 7E180001 MOV DR4,#01H) — 高位字 0, 零扩展 */
                imm = parse_imm(a2, &ok);
                if (!ok || imm < 0 || imm > 0xFFFF) return -1;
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
        /* 位操作: MOV C,bit (0xA2) / MOV bit,C (0x92) — 8051 位寻址 */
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
        else return -1;
        return 0;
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
        /* 位操作: ORL C,bit (0x72) / ANL C,bit (0x82) — 8051 位寻址 */
        if (a1 && !strcmp(a1, "C") && (!strcmp(op, "ORL") || !strcmp(op, "ANL"))) {
            char *end = NULL; long ba = a2 ? strtol(a2, &end, 16) : -1;
            if (a2 && *a2 != '#' && end && *end == '\0' && ba >= 0 && ba <= 0xFF) {
                emit2(st, !strcmp(op, "ORL") ? 0x72 : 0x82, (unsigned char)(ba & 0xFF));
                return 0;
            }
            return -1;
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
            emit3(st, (unsigned char)(base + 1), (unsigned char)((r1 << 4) | 0x0), (unsigned char)(imm & 0xFF));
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
    int cnt = 0;
    for (Iter it = list_iter(sec->asminstrs); !iter_end(it);) {
        AsmInstr *ai = iter_next(&it);
        if (ai) arr[cnt++] = ai;
    }
    for (int i = 0; i < cnt; i++) {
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
            free(ai->op);
            ai->op = strdup("ORL");
            if (ai->args && list_len(ai->args) >= 2) {
                char *old = (char*)list_get(ai->args, 1);
                list_set(ai->args, 1, strdup(a1));
                free(old);
            }
        }
    }
    free(arr);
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
        if (e != a + 3 && v >= 0 && v <= 14 && (v % 2) == 0) mask |= 1u << (v / 2);
    }
    for (const char *p = a; *p; p++) {
        if ((p == a || !(isalnum((unsigned char)p[-1]) || p[-1] == '_'))) {
            if (p[0] == 'W' && p[1] == 'R' && isdigit((unsigned char)p[2])) {
                char *e; long v = strtol(p + 2, &e, 10);
                if (v >= 0 && v <= 14 && (v % 2) == 0) mask |= 1u << (v / 2);
            } else if (p[0] == 'D' && p[1] == 'R' && isdigit((unsigned char)p[2])) {
                char *e; long v = strtol(p + 2, &e, 10);
                if (v >= 0 && v <= 12 && (v % 4) == 0) {
                    mask |= 1u << (v / 2);
                    mask |= 1u << ((v + 2) / 2);
                }
            } else if (p[0] == 'R' && isdigit((unsigned char)p[1])) {
                char *e; long v = strtol(p + 1, &e, 10);
                if (v >= 0 && v <= 15) mask |= 1u << ((v & ~1) / 2);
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
    static const int wr[8] = { 0, 2, 4, 6, 8, 10, 12, 14 };
    for (int i = 0; i < 8; i++) m |= 1u << (wr[i] / 2);
    return m;
}

/* 解析 PUSH/POP 的 WR 名 ("WRx") → WR 起始号 (失败 -1) */
static int cs_push_wr(const char *a) {
    if (!a || a[0] != 'W' || a[1] != 'R' || !isdigit((unsigned char)a[2])) return -1;
    char *e; long v = strtol(a + 2, &e, 10);
    if (*e != '\0' || v < 0 || v > 14 || (v % 2) != 0) return -1;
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
        peephole_dead_spill(sec);   /* 未读溢出槽的存储删除 (幂等) */
        peephole_jumps(sec);   /* 贯穿 SJMP / Jcc+SJMP 反转 (幂等) */
        peephole_arith_short(sec);   /* ADD/SUB #1|2|4 → INC/DEC; CMP #0 → ORL (幂等) */
        peephole_call_saves(sec);    /* call 保存集按本地 callee clobber 裁剪 */
        peephole_ret_reg(sec);       /* RET 前 <op> WRx; MOV WR6,WRx → 直接写 WR6 */
        /* rel8 越界降级决策（跨轮次保留）：List<int*> 跳转序号 */
        List *degraded_seqs = make_list();
        for (int round = 0; round < 20; round++) {
            EncodeState st = { sec, obj, 0, make_dict(NULL), make_list(), make_list(),
                               make_list(), degraded_seqs, 0 };
            sec->bytes_len = 0;  /* 重置代码段，重新编码 */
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
