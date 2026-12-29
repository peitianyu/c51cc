#ifndef C251_GEN_H
#define C251_GEN_H

#include "../obj.h"
#include "../ssa.h"
#include "../dict.h"
#include "../list.h"

/* EDATA 布局基址：首 0x80 字节避开 IRAM 0x00-0x7F（寄存器文件 R0-R7/位区/数据区），
 * 变量与溢出槽从 0x80 起布局（与 hex 输出 type-04 0x0000 + off 一致） */
#define C251_EDATA_BASE 0x80

/* C251 代码生成上下文（M2：加 value_to_spill 溢出槽管理） */
typedef struct C251GenContext {
    ObjFile* obj;
    SSAUnit* unit;
    Func* current_func;
    Block* current_block;

    Dict* value_to_reg;     /* ValueName -> int* (WR 索引 0/2/4/6) */
    Dict* value_type;       /* ValueName -> Ctype* */
    Dict* value_to_const;   /* value -> int64_t* (记录常量值) */
    Dict* value_to_addr;    /* ValueName -> char* (ADDR 产物指向的全局符号名) */
    Dict* value_to_spill;   /* ValueName -> char* (__spill_N 符号名) */
    Dict* sym_size;         /* 全局符号名 -> int* (字节数, 供 STORE 宽度判定) */
    Dict* sfr_addr;         /* M3: sfr/sbit 符号名 -> int* (SFR 直接地址) */
    Dict* abs_xdata;        /* _at_ 绝对地址 XDATA 符号名 -> int* (1) */
    Dict* value_to_off;     /* ValueName -> OffInfo* {char* sym; int off} (OFFSET 折叠: 符号基址+常量偏移) */
    int next_spill_id;      /* 溢出槽编号 */
    int bit_next;           /* 普通 bit 全局变量下一个位号 (IRAM 位区 0..127) */
    int need_lmul;          /* 用到 32 位乘法 → 发射 ?C?LMUL */
    int need_sdiv16;        /* 用到有符号 16 位除/模 → 发射 ?C?SIDIV16 */
    int need_sldiv;         /* 用到有符号 32 位除/模 → 发射 ?C?SLDIV */
    int need_uldiv;         /* 用到无符号 32 位除/模 → 发射 ?C?ULDIV */
    int label_counter;
    List* temp_values;
} C251GenContext;

/* 值名 → dict key（公共，跨文件共享；返回 strdup，dict_free/remove 负责释放） */
char* c251_key(int n);

/* 后端致命诊断：isel/encode 遇到无法降级的形态必须调 c251_error（而不是只
 * fprintf）——main 依据计数返回非零，禁止"打印告警 + 退出码 0"的静默错码。 */
extern int c251_backend_errors;
void c251_error(const char* fmt, ...);

/* 发射 out-of-line 32 位库例程 (?C?LMUL/?C?SLDIV/?C?ULDIV, 仅用到时发射, 追加到 CODE 段末尾) */
void c251_emit_helpers(C251GenContext* ctx);

/* 溢出槽管理：为值分配/查询 EDATA 临时槽（u8/u16 每槽 2 字节, long 4 字节,
 * 符号 __spill_N）。返回符号名（strdup，ctx 持有）；已分配过则复用 */
char* c251_alloc_spill(C251GenContext* ctx, ValueName val);
char* c251_alloc_spill_sz(C251GenContext* ctx, ValueName val, int sz);

/* Keil 参数区符号 `?<fname>?BYTE` (EDATA, 声明序字节布局; long 第 3+ 形参放这里)。
 * 首次创建时分配 max(need, 64) 字节 (64 = 外部函数/多调用点的余量); 已存在直接复用。
 * 返回符号名 (strdup) */
char* c251_ensure_param_area(C251GenContext* ctx, const char* fname, int need);
char* c251_value_spill(C251GenContext* ctx, ValueName val);

/* 主入口 */
ObjFile *c251_gen(SSAUnit *unit);
ObjFile *c251_link_startup(const char *source_path, ObjFile *main_obj);

/* 上下文管理 */
C251GenContext* c251_ctx_new(void);
void c251_ctx_free(C251GenContext* ctx);

/* 汇编/HEX 输出 */
int c251_write_asm(FILE *fp, const ObjFile *obj);
int c251_write_hex(FILE *fp, const ObjFile *obj);

#endif
