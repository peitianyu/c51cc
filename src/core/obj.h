#ifndef C51CC_OBJ_H
#define C51CC_OBJ_H

#include <stdint.h>
#include <stdio.h>
#include "list.h"

typedef enum { SEC_CODE, SEC_DATA, SEC_IDATA, SEC_XDATA, SEC_BIT, SEC_BDATA, SEC_PDATA, SEC_EDATA } SectionKind;
typedef enum { SYM_FUNC, SYM_DATA, SYM_LABEL } SymbolKind;
typedef enum { RELOC_ABS8, RELOC_ABS16, RELOC_REL8, RELOC_REL16, RELOC_ABS16_LE } RelocKind;

enum {
	SYM_FLAG_GLOBAL = 1 << 0,
	SYM_FLAG_EXTERN = 1 << 1,
	SYM_FLAG_LOCAL  = 1 << 2,
	SYM_FLAG_BIT    = 1 << 3,
	SYM_FLAG_INIT   = 1 << 4   /* 带显式初值的数据符号 (XDATA 初始化拷贝用) */
};

typedef struct {
	char *name;
	SectionKind kind;
	int size;
	int align;
	unsigned char *bytes;
	int bytes_len;
	List *asminstrs; /* List<AsmInstr*> */
	/* 不写入 hex 的间隙字节区间 (中断向量表填隙 NOP): 编码时记录, hex 输出跳过;
	 * 模拟器代码区默认 0 (NOP), 与写入等价; 与 Keil L251 code= 口径一致 */
	int *hole_off, *hole_len;
	int n_holes, cap_holes;
} Section;

typedef struct {
	char *name;
	SymbolKind kind;
	int section; /* -1 for undefined */
	int value;
	int size;
	unsigned flags;
} Symbol;

typedef struct {
	int section;
	int offset;
	RelocKind kind;
	char *symbol;
	int addend;
} Reloc;

typedef struct {
	char *op;
	List *args; /* List<char*> */
	char *ssa;  /* SSA comment (optional) */
	int ret_width; /* RET 返回值字节数 (0=未知, 保守按 4) */
} AsmInstr;

typedef struct {
	List *sections, *symbols, *relocs; /* List<Section*>, List<Symbol*>, List<Reloc*> */ 
	int is_linked;   /* 已经过 obj_link (DATA/IDATA 基址已施加, 二次链接不重复加) */
} ObjFile;

ObjFile *obj_new(void);
void obj_free(ObjFile *obj);
int obj_add_section(ObjFile *obj, const char *name, SectionKind kind, int size, int align);
int obj_find_section(const ObjFile *obj, const char *name, SectionKind kind);
int obj_find_or_add_section(ObjFile *obj, const char *name, SectionKind kind, int align);
Section *obj_get_section(const ObjFile *obj, int index);

/* collection helpers */
void section_append_bytes(Section *sec, const unsigned char *bytes, int len);
void section_append_zeros(Section *sec, int count);

int obj_add_symbol(ObjFile *obj, const char *name, SymbolKind kind, int section, int value, int size, unsigned flags);
int obj_add_reloc(ObjFile *obj, int section, int offset, RelocKind kind, const char *symbol, int addend);

/* link */
ObjFile *obj_link(List *objs);
void print_link_summary(const ObjFile *out);

#endif /* C51CC_OBJ_H */
