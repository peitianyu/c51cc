#ifndef CC_H
#define CC_H

/* 调试开关: CC_DEBUG 为主, 兼容旧宏 C51CC_DEBUG */
#if defined(C51CC_DEBUG) && !defined(CC_DEBUG)
#define CC_DEBUG C51CC_DEBUG
#endif
#ifndef CC_DEBUG
#define CC_DEBUG 0
#endif

#include <stdbool.h>
#include <stdint.h>
#include <assert.h>
#include "dict.h"
#include "list.h"
#include "util.h"
#include "arch.h"

enum TokenType {
    TTYPE_NULL,
    TTYPE_IDENT,
    TTYPE_PUNCT,
    TTYPE_NUMBER,
    TTYPE_CHAR,
    TTYPE_STRING,
};

typedef struct {
    int type;
    uintptr_t priv;
} Token;

typedef struct {
    const char *file;
    int line, col, len;
} TokenInfo;

enum {
    AST_LITERAL = 256,
    AST_STRING,
    AST_LVAR,
    AST_GVAR,
    AST_FUNCALL,
    AST_FUNC_DECL,
    AST_FUNC_DEF,
    AST_DECL,
    AST_ARRAY_INIT,
    AST_ADDR,
    AST_DEREF,
    AST_IF,
    AST_TERNARY,
    AST_FOR,
    AST_WHILE,
    AST_DO_WHILE,
    AST_LABEL,
    AST_GOTO,
    AST_BREAK,
    AST_CONTINUE,
    AST_RETURN,
    AST_SWITCH,
    AST_COMPOUND_STMT,
    AST_STRUCT_REF,
    AST_BIT_REF,
    AST_STRUCT_DEF,
    AST_STRUCT_INIT,
    AST_ENUM_DEF,
    AST_TYPE_DEF,
    AST_CAST,
    AST_INTERRUPT_DEF,  /* 中断函数定义 */
    AST_ASM,            /* 顶层/语句 asm 块（由 __asm__/__asm__ 语法产生） */
    AST_COMPOUND_LIT,   /* C99 复合字面量 (int[]){...} */
    PUNCT_EQ,
    PUNCT_GE,        // >=
    PUNCT_LE,        // <=
    PUNCT_NE,        // !=
    PUNCT_ELLIPSIS,
    PUNCT_INC,
    PUNCT_DEC,
    PUNCT_LOGAND,
    PUNCT_LOGOR,
    PUNCT_ARROW,
    PUNCT_LSHIFT,
    PUNCT_RSHIFT,

    /* compound assignment operators */
    PUNCT_SHL_ASSIGN,  /* <<= */
    PUNCT_SHR_ASSIGN,  /* >>= */
    PUNCT_AND_ASSIGN,  /* &= */
    PUNCT_OR_ASSIGN,   /* |= */
    PUNCT_XOR_ASSIGN,  /* ^= */
    PUNCT_ADD_ASSIGN,  /* += */
    PUNCT_SUB_ASSIGN,  /* -= */
    PUNCT_MUL_ASSIGN,  /* *= */
    PUNCT_DIV_ASSIGN,  /* /= */
    PUNCT_MOD_ASSIGN,  /* %= */
    AST_POST_INC,
    AST_POST_DEC,
};

enum {
    CTYPE_VOID,
    CTYPE_BOOL,
    CTYPE_CHAR,
    CTYPE_INT,
    CTYPE_LONG,
    CTYPE_FLOAT,
    CTYPE_DOUBLE,
    CTYPE_ARRAY,
    CTYPE_PTR,
    CTYPE_STRUCT,
    CTYPE_ENUM
};

typedef struct __CtypeAttr {
    int ctype_const         : 1;
    int ctype_volatile      : 1;
    int ctype_restrict      : 1;
    int ctype_static        : 1;
    int ctype_extern        : 1;
    int ctype_unsigned      : 1;
    int ctype_register      : 1; /* 8051/MCS-251: 用 register 关键字声明 sfr/sfr16/sbit */ 
    unsigned int ctype_data : 3; /* NONE, DATA, IDATA, PDATA, XDATA, EDATA, CODE */
    int ctype_typedef       : 1; 

    /* 函数限定 */
    int ctype_inline        : 1;
    int ctype_noreturn      : 1;
} CtypeAttr;

typedef struct __Ctype {
    int attr;
    int type;
    int size;
    struct __Ctype *ptr; /* pointer or array */
    int len;             /* array length */
    /* struct */
    Dict *fields;
    int offset;
    bool is_union;

    int bit_offset;     /* 位域支持 */
    int bit_size;
} Ctype;

typedef struct __Ast {
    int type;
    Ctype *ctype;
    union {
        /* char, int, or long */
        long ival;

        /* float or double */
        struct {
            union {
                double fval;
                int lval[2];
            };
            char *flabel;
        };

        /* string literal */
        struct {
            char *sval;
            char *slabel;
        };

        /* Local/global variable */
        struct {
            char *varname;
            struct {
                int loff;
                char *glabel;
                struct __Ast *ginit; /* store global initializer AST if available */
            };
        };

        /* Binary operator */
        struct {
            struct __Ast *left;
            struct __Ast *right;
        };

        /* Unary operator */
        struct {
            struct __Ast *operand;
        };

        /* Function call or function declaration */
        struct {
            char *fname;
            struct {
                List *args;
                struct __Ast *fnexpr;
                struct {
                    List *params;
                    List *localvars;
                    List *labels;
                    struct __Ast *body;
                    /* 中断函数专用 */
                    int interrupt_id;
                    int bank_id;
                };
            };
        };

        /* Declaration */
        struct {
            struct __Ast *declvar;
            struct __Ast *declinit;
        };

        /* Array initializer */
        List *arrayinit;

        /* Struct initializer */
        List *structinit; 

        /* Typedef name */
        char* typename;

        /* if statement or ternary operator */
        struct {
            struct __Ast *cond;
            struct __Ast *then;
            struct __Ast *els;
        };

        /* for statement */
        struct {
            struct __Ast *forinit;
            struct __Ast *forcond;
            struct __Ast *forstep;
            struct __Ast *forbody;
        };

        /* while/do-while statement */
        struct {
            struct __Ast *while_cond;
            struct __Ast *while_body;
        };

        /* switch-case statement */
        struct {
            struct __Ast *ctrl;         
            List *cases;       /* List<SwitchCase*> */
            struct __Ast *default_stmt;
            struct __Ast *switch_body;
            char *default_label;
        };

        /* goto/label */
        char* label;

        /* return statement */
        struct __Ast *retval;

        /* Compound statement */
        List *stmts;

        /* Struct reference / Bit reference */
        struct {
            struct __Ast *struc;
            char *field; /* specific to ast_to_string only */
            int bit_index; /* for AST_BIT_REF */
        };

        /* cast */
        struct {
            struct __Ast *cast_expr;   
        };

        /* asm block (as raw text) */
        char *asm_text;
    };
    /* Keil _at_ 绝对地址声明 (int x _at_ 0x30;) */
    int has_at;
    long at_addr;
    /* 变参声明/调用: is_variadic=1; fixed_params=具名形参个数 */
    int is_variadic;
    int fixed_params;
} Ast;

typedef struct {
    long low, high;
    Ast *stmt;
    char *label;
} SwitchCase;

/* verbose.c */
extern char *token_to_string(const Token tok);
extern char *ast_to_string(Ast *ast);
extern char *ctype_to_string(Ctype *ctype);

/* lexer.c */
extern bool is_punct(const Token tok, int c);
extern void unget_token(const Token tok);
extern Token peek_token(void);
extern Token read_token(void);
extern TokenInfo get_current_token_info(void);
extern void set_current_filename(const char *filename);

#define get_priv(tok, type)                                       \
    ({                                                            \
        assert(__builtin_types_compatible_p(typeof(tok), Token)); \
        ((type) tok.priv);                                        \
    })

#define get_ttype(tok)                                            \
    ({                                                            \
        assert(__builtin_types_compatible_p(typeof(tok), Token)); \
        (tok.type);                                               \
    })

#define get_token(tok, ttype, priv_type) \
    ({                                   \
        assert(get_ttype(tok) == ttype); \
        get_priv(tok, priv_type);        \
    })

#define get_char(tok) get_token(tok, TTYPE_CHAR, char)
#define get_strtok(tok) get_token(tok, TTYPE_STRING, char *)
#define get_ident(tok) get_token(tok, TTYPE_IDENT, char *)
#define get_number(tok) get_token(tok, TTYPE_NUMBER, char *)
#define get_punct(tok) get_token(tok, TTYPE_PUNCT, int)

/* parser.c */
extern List *strings;
extern List *flonums;
extern List *ctypes;
extern void parser_reset(void);
extern void parser_set_tu_static_prefix(const char *prefix);
extern char *make_label(void);
extern List *read_toplevels(void);
extern bool is_inttype(Ctype *ctype);
extern bool is_flotype(Ctype *ctype);
extern CtypeAttr get_attr(int in_attr);

/* pp.c - 预处理器 */
extern bool pp_preprocess_to_stdin(const char *filename);
extern void pp_global_add_include_path(const char *path);
extern void pp_global_free(void);

/* debug */
#define error(...) errorf(__FILE__, __LINE__, __VA_ARGS__)
static inline void errorf(char *file, int line, char *fmt, ...)
{
    #if CC_DEBUG
    fprintf(stderr, "%s:%d: ", file, line);
    #else 
    TokenInfo info = get_current_token_info();
    fprintf(stderr, "%s:%d: ", info.file, info.line);
    #endif 
    va_list args;
    va_start(args, fmt);
    vfprintf(stderr, fmt, args);
    fprintf(stderr, "\n");
    va_end(args);
    exit(1);
}

#endif /* CC_H */
