#include <ctype.h>
#include <limits.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cc.h"

#define MAX_ARGS 16
#define MAX_OP_PRIO 16
#define MAX_ALIGN 16

List *ctypes = &EMPTY_LIST;
List *strings = &EMPTY_LIST;
List *flonums = &EMPTY_LIST;

static Dict *globalenv = &EMPTY_DICT;
static Dict *localenv = NULL;
static Dict *struct_defs = &EMPTY_DICT;
static Dict *union_defs = &EMPTY_DICT;
static Dict *enum_defs = &EMPTY_DICT;
static Dict *functionenv = &EMPTY_DICT;
static Dict *typedefenv = &EMPTY_DICT;
static List *localvars = NULL;
static List *labels = NULL;
static bool in_cond_expr = false;  // 标记是否在?:的then分支中
static Dict *parser_empty_dict = &EMPTY_DICT;

typedef struct SwitchParseCtx {
    Dict *seen;
    List *cases;
    char *default_label;
    struct SwitchParseCtx *parent;
} SwitchParseCtx;

static SwitchParseCtx *switch_ctx = NULL;

static Ctype *ctype_void = &(Ctype){0, CTYPE_VOID, 0, NULL};
static Ctype *ctype_int = &(Ctype){0, CTYPE_INT, 2, NULL};
static Ctype *ctype_short = &(Ctype){0, CTYPE_INT, 2, NULL}; /* short == int on MCS-51 */
static Ctype *ctype_long = &(Ctype){0, CTYPE_LONG, 4, NULL};
static Ctype *ctype_bool = &(Ctype){0, CTYPE_BOOL, 1, NULL};
static Ctype *ctype_char = &(Ctype){0, CTYPE_CHAR, 1, NULL};
static Ctype *ctype_float = &(Ctype){0, CTYPE_FLOAT, 4, NULL};
static Ctype *ctype_double = &(Ctype){0, CTYPE_DOUBLE, 8, NULL};

static int labelseq = 0;

/* 多文件汇聚为单一 IR (whole-program) 时, 各翻译单元的文件作用域 static
 * 符号必须彼此区分: 解析期按 TU 序号重命名 (如 __tu1_foo)。
 * globalenv/functionenv 仍以源码名索引, 引用侧复用同一 Ast 节点, 因此重命名
 * 自动跟随该 TU 内的所有引用, 其它 TU 看不到这个名字。NULL = 不重命名。 */
static const char *tu_static_prefix = NULL;

void parser_set_tu_static_prefix(const char *prefix)
{
    tu_static_prefix = prefix;
}

/* 给 file-scope static 符号名加 TU 前缀; 已内部命名的 (__sloc_/__libc_ 等) 保持原样 */
static char *mangle_static_name(char *name)
{
    if (!tu_static_prefix || !name) return name;
    if (strncmp(name, "__", 2) == 0) return name;
    size_t n = strlen(tu_static_prefix) + strlen(name) + 1;
    char *out = malloc(n);
    if (!out) return name;
    snprintf(out, n, "%s%s", tu_static_prefix, name);
    return out;
}

static Ast *read_expr(void);
static Ast *read_expr_int(int prec);
static Ctype *make_ptr_type(Ctype *ctype);
static Ctype *make_array_type(Ctype *ctype, int size);
static Ast *read_compound_stmt(void);
static Ast *read_decl_or_stmt(void);
static Ctype *result_type(int op, Ctype *a, Ctype *b);
static Ctype *convert_array(Ctype *ctype);
static Ast *read_stmt(void);
static Ast *read_postfix_expr_tail(Ast *ast);
static Ctype *clone_ctype_with_attr(Ctype *ctype, int attr);
static void expect(char punct);
static Ctype *read_decl_int(Token *name);
static int read_decl_ctype_attr(Token tok, int *attr_out);
static bool have_redefine_var(char* var_name);
static bool get_enum_val(char* key, int* val);
static bool is_type_keyword(const Token tok);
static Ctype *read_decl_spec(void);
static Ctype *read_array_dimensions(Ctype *basetype);
static void read_func_ptr_params(void);
static Ast *read_switch_case_stmt(void);
static Ast *read_switch_default_stmt(void);

/* 匿名 union 分组计数器: 每个匿名 union 一个唯一组号 (bit_offset 存负值),
 * 布局时同组共享偏移 (重叠), 不同组/普通字段顺序推进 (0047/0051 嵌套场景) */
static int anon_union_group_seq = 0;

void parser_reset(void)
{
    anon_union_group_seq = 0;
    globalenv = make_dict(parser_empty_dict);
    struct_defs = make_dict(parser_empty_dict);
    union_defs = make_dict(parser_empty_dict);
    enum_defs = make_dict(parser_empty_dict);
    functionenv = make_dict(parser_empty_dict);
    typedefenv = make_dict(parser_empty_dict);

    localenv = NULL;
    localvars = NULL;
    labels = NULL;
    switch_ctx = NULL;

    ctypes = make_list();
    strings = make_list();
    flonums = make_list();

    /* labelseq 不在此重置: 多文件汇聚到同一 IR 后, .L%d 标签与 __sloc_%d
     * 静态局部变量符号必须全局唯一, 因此保持跨文件单调递增。 */
    in_cond_expr = false;
}

static Ast *ast_uop(int type, Ctype *ctype, Ast *operand)
{
    Ast *r = malloc(sizeof(Ast));
    r->type = type;
    r->ctype = ctype;
    r->operand = operand;
    return r;
}

static Ast *ast_binop(int type, Ast *left, Ast *right)
{
    Ast *r = malloc(sizeof(Ast));
    r->type = type;
    r->ctype = result_type(type, left->ctype, right->ctype);
    if (type != '=' && convert_array(left->ctype)->type != CTYPE_PTR &&
        convert_array(right->ctype)->type == CTYPE_PTR) {
        r->left = right;
        r->right = left;
    } else {
        r->left = left;
        r->right = right;
    }
    return r;
}

static Ast *ast_inttype(Ctype *ctype, long val)
{
    Ast *r = malloc(sizeof(Ast));
    r->type = AST_LITERAL;
    r->ctype = ctype;
    r->ival = val;
    return r;
}

static Ast *ast_double(double val)
{
    Ast *r = malloc(sizeof(Ast));
    r->type = AST_LITERAL;
    r->ctype = ctype_double;
    r->fval = val;
    list_push(flonums, r);
    return r;
}

char *make_label(void)
{
    String s = make_string();
    string_appendf(&s, ".L%d", labelseq++);
    return get_cstring(s);
}

static bool dict_has_current(Dict *dict, char *key)
{
    if (!dict || !dict->list) return false;
    for (Iter i = list_iter(dict->list); !iter_end(i);) {
        DictEntry *e = iter_next(&i);
        if (e && e->key && !strcmp(key, e->key))
            return true;
    }
    return false;
}

static Ast *ast_lvar(Ctype *ctype, char *name)
{
    Ast *r = malloc(sizeof(Ast));
    r->type = AST_LVAR;
    r->ctype = ctype;
    r->varname = name;
    dict_put(localenv, name, r);
    if (localvars)
        list_push(localvars, r);
    return r;
}

static Ast *ast_gvar(Ctype *ctype, char *name, bool filelocal)
{
    // 支持 tentative definition：允许同一全局变量多次声明，最后一次带初始值的生效
    if (globalenv) {
        Ast *existing = dict_get(globalenv, name);
        if (existing) {
            // 允许重复声明（tentative definition）：返回已有节点
            // 调用方若有初始值会通过 ginit 字段更新
            return existing;
        }
    }
    Ast *r = malloc(sizeof(Ast));
    r->type = AST_GVAR;
    r->ctype = ctype;
    /* file-scope static 全局: 汇聚多文件时加 TU 前缀 (globalenv 仍以源码名索引) */
    if (ctype && get_attr(ctype->attr).ctype_static)
        r->varname = mangle_static_name(name);
    else
        r->varname = name;
    r->glabel = filelocal ? make_label() : r->varname;
    dict_put(globalenv, name, r);
    r->has_at = 0;
    r->at_addr = 0;
    return r;
}

static Ast *ast_string(char *str)
{
    Ast *r = malloc(sizeof(Ast));
    int code_attr = (6 << 7) | 1;
    Ctype *code_char = clone_ctype_with_attr(ctype_char, code_attr);
    r->type = AST_STRING;
    r->ctype = make_array_type(code_char, strlen(str) + 1);
    r->sval = str;
    r->slabel = make_label();
    return r;
}

static Ast *ast_funcall(Ctype *ctype, char *fname, List *args, Ast *fnexpr)
{
    Ast *r = malloc(sizeof(Ast));
    r->type = AST_FUNCALL;
    r->is_variadic = 0;
    r->fixed_params = 0;
    r->ctype = ctype;
    r->fname = fname;
    r->args = args;
    r->fnexpr = fnexpr;
    return r;
}

static Ast *ast_typedef(Ctype *ctype, char *typename) 
{
    Ast *r = malloc(sizeof(Ast));
    r->type = AST_TYPE_DEF;
    r->ctype = ctype;
    r->typename = typename;
    return r;
}

static Ast *ast_func_def(Ctype *rettype,
                     char *fname,
                     List *params,
                     Ast *body,
                     List *localvars, 
                     List *labels)
{
    Ast *r = malloc(sizeof(Ast));
    r->type = AST_FUNC_DEF;
    r->is_variadic = 0;
    r->fixed_params = 0;
    r->ctype = rettype;
    r->fname = fname;
    r->params = params;
    r->localvars = localvars;
    r->labels = labels;
    r->body = body;
    return r;
}

static Ast *ast_func_decl(Ctype *rettype, char *fname, List *params)
{
    Ast *r = malloc(sizeof(Ast));
    r->type = AST_FUNC_DECL;
    r->is_variadic = 0;
    r->fixed_params = 0;
    r->ctype = rettype;
    r->fname = fname;
    r->params = params;
    r->localvars = NULL;
    r->labels = NULL;
    r->body = NULL;
    return r;
}
                    

static bool valid_init_var(Ast *var, Ast *init)
{
    // NOTE: 未初始化, 则不判断
    if(!init) return true;
    /* 允许外层是 cast 的初始化（如 (int)&a 或 (void*)(int)0x4000） */
    if (init->type == AST_CAST) {
        if (is_inttype(var->ctype) && is_inttype(init->ctype)) return true;
        if (var->ctype->type == CTYPE_PTR) {
            if (init->ctype && (init->ctype->type == CTYPE_PTR || init->ctype->type == CTYPE_ARRAY)) return true;
            if (init->cast_expr && init->cast_expr->type == AST_ADDR) return true;
        }
    }
    if(init->type == AST_CAST) init = init->cast_expr;
    switch(var->ctype->type) {
        case CTYPE_BOOL ... CTYPE_DOUBLE:
            return (init->ctype->type <= CTYPE_DOUBLE);
        case CTYPE_ARRAY:
            // 支持数组初始化列表和字符串初始化字符数组
            if (init->type == AST_ARRAY_INIT) return true;
            if (init->type == AST_STRING && var->ctype->ptr->type == CTYPE_CHAR) return true;
            return false;
        case CTYPE_PTR:
            // 函数指针可以接受：其他指针、数组、函数声明、整数字面量、取地址表达式
            if (init->ctype->type == CTYPE_PTR || init->ctype->type == CTYPE_ARRAY ||
                init->ctype->type == CTYPE_INT || init->type == AST_ADDR)
                return true;
            // 函数名赋值给函数指针（AST_FUNC_DECL/AST_FUNC_DEF的ctype是返回类型）
            if (init->type == AST_FUNC_DECL || init->type == AST_FUNC_DEF)
                return true;
            return false;
        case CTYPE_STRUCT:
            return (init->ctype->type == CTYPE_STRUCT);
        case CTYPE_ENUM:
              return (init->ctype->type == CTYPE_ENUM || init->ctype->type == CTYPE_INT);
        default: return false;
    }
}

static Ast *ast_decl(Ast *var, Ast *init)
{
    if(!valid_init_var(var, init))
        error("Invalid var init: (%s) -> (%s)\n", ctype_to_string(init->ctype), ctype_to_string(var->ctype));

    Ast *r = malloc(sizeof(Ast));
    r->type = AST_DECL;
    r->ctype = NULL;
    r->declvar = var;
    r->declinit = init;
    return r;
}

/* C99 复合字面量: (type){ init } — 匿名局部变量, 表达式求值前完成初始化 */
static Ast *read_decl_array_init_recurse(Ctype *ctype);
static Ast *read_decl_struct_init(Ctype *ctype);
static Ast *read_compound_literal(Ctype *target)
{
    static int clit_no = 0;
    char name[64];
    snprintf(name, sizeof name, "__clit%d", clit_no++);

    Ast *var = ast_lvar(target, strdup(name));
    Ast *decl;

    if (target->type == CTYPE_ARRAY) {
        Ast *init = read_decl_array_init_recurse(target);
        if (target->len == -1) {
            int len = (init->type == AST_STRING) ? (int)strlen(init->sval) + 1
                                                 : list_len(init->arrayinit);
            target->len = len;
            target->size = len * target->ptr->size;
        }
        decl = ast_decl(var, init);
        /* 数组复合字面量在表达式中衰减为指向首元素的指针 */
        Ast *r = malloc(sizeof(Ast));
        r->type = AST_COMPOUND_LIT;
        r->ctype = make_ptr_type(target->ptr);
        r->left = decl;
        r->operand = var;
        return r;
    }

    if (target->type == CTYPE_STRUCT) {
        Ast *init = read_decl_struct_init(target);
        decl = ast_decl(var, init);
        Ast *r = malloc(sizeof(Ast));
        r->type = AST_COMPOUND_LIT;
        r->ctype = target;
        r->left = decl;
        r->operand = var;
        return r;
    }

    /* 标量复合字面量 (int){5} */
    Ast *init = read_expr();
    decl = ast_decl(var, init);
    Ast *r = malloc(sizeof(Ast));
    r->type = AST_COMPOUND_LIT;
    r->ctype = target;
    r->left = decl;
    r->operand = var;
    return r;
}

static Ast *ast_array_init(List *arrayinit)
{
    Ast *r = malloc(sizeof(Ast));
    r->type = AST_ARRAY_INIT;
    r->ctype = NULL;
    r->arrayinit = arrayinit;
    return r;
}

static Ast *ast_struct_init(Ctype *ctype, List *structinit) {
    Ast *r = malloc(sizeof(Ast));
    r->type = AST_STRUCT_INIT;
    r->ctype = ctype;
    r->structinit = structinit;
    return r;
}

static Ast *ast_if(Ast *cond, Ast *then, Ast *els)
{
    Ast *r = malloc(sizeof(Ast));
    r->type = AST_IF;
    r->ctype = NULL;
    r->cond = cond;
    r->then = then;
    r->els = els;
    return r;
}

static Ast *ast_ternary(Ctype *ctype, Ast *cond, Ast *then, Ast *els)
{
    Ast *r = malloc(sizeof(Ast));
    r->type = AST_TERNARY;
    r->ctype = ctype;
    r->cond = cond;
    r->then = then;
    r->els = els;
    return r;
}

static Ast *ast_switch(Ast *ctrl, List *cases, Ast *body, char *default_label)
{
    Ast *r = malloc(sizeof(Ast));
    r->type = AST_SWITCH;
    r->ctype = NULL;
    r->ctrl = ctrl;
    r->cases = cases;
    r->default_stmt = NULL;
    r->switch_body = body;
    r->default_label = default_label;
    return r;
}

static SwitchCase *make_switch_case(long low, long high, Ast *stmt, char *label)
{
    SwitchCase *c = malloc(sizeof(SwitchCase));
    c->low  = low;
    c->high  = high;
    c->stmt = stmt;
    c->label = label;
    return c;
}

static Ast *ast_for(Ast *init, Ast *cond, Ast *step, Ast *body)
{
    Ast *r = malloc(sizeof(Ast));
    r->type = AST_FOR;
    r->ctype = NULL;
    r->forinit = init;
    r->forcond = cond;
    r->forstep = step;
    r->forbody = body;
    return r;
}

static Ast *ast_while(Ast *cond, Ast *body)
{
    Ast *r = malloc(sizeof(Ast));
    r->type = AST_WHILE;
    r->while_cond = cond;
    r->while_body = body;
    return r;
}

static Ast *ast_dowhile(Ast *cond, Ast *body)
{
    Ast *r = malloc(sizeof(Ast));
    r->type = AST_DO_WHILE;
    r->while_cond = cond;
    r->while_body = body;
    return r;
}

static Ast *ast_goto(char* label)
{
    Ast *r = malloc(sizeof(Ast));
    r->type = AST_GOTO;
    r->label = label;
    return r;
}

static Ast *ast_asm(char *text)
{
    Ast *r = malloc(sizeof(Ast));
    r->type = AST_ASM;
    r->asm_text = text;
    return r;
}

static Ast *read_asm_stmt(void)
{
    expect('(');
    Token tok = peek_token();
    if (get_ttype(tok) != TTYPE_STRING)
        error("String literal expected in __asm__, but got %s", token_to_string(tok));

    String s = make_string();
    while (get_ttype(peek_token()) == TTYPE_STRING) {
        tok = read_token();
        string_appendf(&s, "%s", get_strtok(tok));
    }
    expect(')');
    expect(';');
    return ast_asm(get_cstring(s));
}

static Ast *ast_label(char* label)
{
    for (Iter i = list_iter(labels); !iter_end(i);) {
        char* v = iter_next(&i);
        if(!strcmp(v, label)) error("duplicate label: %s", label);
    }

    Ast *r = malloc(sizeof(Ast));
    r->type = AST_LABEL;
    r->label = strdup(label);
    list_push(labels, r->label);
    return r;
}

Ast *ast_break(void)
{
    Ast *r = malloc(sizeof(Ast));
    r->type = AST_BREAK;
    return r;
}

Ast *ast_continue(void)
{
    Ast *r = malloc(sizeof(Ast));
    r->type = AST_CONTINUE;
    return r;
}

static Ast *ast_return(Ast *retval)
{
    Ast *r = malloc(sizeof(Ast));
    r->type = AST_RETURN;
    r->ctype = NULL;
    r->retval = retval;
    return r;
}

static Ast *ast_compound_stmt(List *stmts)
{
    Ast *r = malloc(sizeof(Ast));
    r->type = AST_COMPOUND_STMT;
    r->ctype = NULL;
    r->stmts = stmts;
    return r;
}

static Ast *ast_struct_ref(Ctype *ctype, Ast *struc, char *name)
{
    Ast *r = malloc(sizeof(Ast));
    r->type = AST_STRUCT_REF;
    r->ctype = ctype;
    r->struc = struc;
    r->field = name;
    return r;
}

static Ast *ast_struct_def(Ctype *ctype) {
    Ast *r = malloc(sizeof(Ast));
    r->type = AST_STRUCT_DEF;
    r->ctype = ctype;
    return r;
};

static Ast *ast_enum_def(Ctype *ctype) {
    Ast *r = malloc(sizeof(Ast));
    r->type = AST_ENUM_DEF;
    r->ctype = ctype;
    return r;
};

static Ast *ast_cast(Ctype *target, Ast *expr)
{
    Ast *r = malloc(sizeof(Ast));
    r->type = AST_CAST;
    r->ctype = target;
    r->cast_expr = expr;
    return r;
}

static Ctype *make_ptr_type(Ctype *ctype)
{
    Ctype *r = malloc(sizeof(Ctype));
    r->type = CTYPE_PTR;
    r->ptr = ctype;
#if defined(CC_ARCH_C251)
    /* C251 far 指针 (ctype_data==7): 内部用 4 字节 (24 位地址 + 高字节 0)
     * 保存/传递; 指向 far 指针对象的指针本身仍是普通 2 字节 EDATA 指针。 */
    CtypeAttr ca = get_attr(ctype ? ctype->attr : 0);
    if (ctype && ctype->type == CTYPE_PTR && ca.ctype_data == 7) {
        ca.ctype_data = 0;
        r->attr = *(int *)&ca;
        r->size = 2;
    } else {
        r->attr = ctype ? ctype->attr : 0;
        r->size = (ca.ctype_data == 7) ? 4 : 2;
    }
#else
    r->size = 2;
    r->attr = ctype->attr;
#endif
    r->bit_offset = 0;
    r->bit_size = 0;
    list_push(ctypes, r);
    return r;
}

static Ctype *clone_ctype_with_attr(Ctype *ctype, int attr)
{
    Ctype *r = malloc(sizeof(Ctype));
    memcpy(r, ctype, sizeof(Ctype));
    /* 继承原始类型中的 unsigned 属性（通过 typedef 传递），但不继承 typedef/static/extern 等限定 */
    union { CtypeAttr c_attr; int i_attr; } old_a = {0};
    old_a.i_attr = ctype->attr;
    union { CtypeAttr c_attr; int i_attr; } new_a = {0};
    new_a.i_attr = attr;
    if (old_a.c_attr.ctype_unsigned) new_a.c_attr.ctype_unsigned = 1;
    r->attr = new_a.i_attr;
    list_push(ctypes, r);
    return r;
}

static Ctype *make_array_type(Ctype *ctype, int len)
{
    Ctype *r = malloc(sizeof(Ctype));
    r->type = CTYPE_ARRAY;
    r->ptr = ctype;
    r->attr = ctype->attr;
    r->bit_offset = 0;
    r->bit_size = 0;
    r->size = (len < 0) ? -1 : ctype->size * len;
    r->len = len;
    list_push(ctypes, r);
    return r;
}

static Ctype *make_struct_field_type(Ctype *ctype, int offset, int bit_offset, int bit_size)
{
    Ctype *r = malloc(sizeof(Ctype));
    memcpy(r, ctype, sizeof(Ctype));
    r->offset = offset;
    r->bit_offset = bit_offset;
    r->bit_size = bit_size;
    list_push(ctypes, r);
    return r;
}

static Ctype *make_struct_type(Dict *fields, int size, bool is_union)
{
    Ctype *r = malloc(sizeof(Ctype));
    r->type = CTYPE_STRUCT;
    r->fields = fields;
    r->size = size;
    r->bit_offset = 0;
    r->bit_size = 0;
    r->is_union = is_union;
    list_push(ctypes, r);
    return r;
}

static Ctype *make_enum_type(Dict *fields)
{
    Ctype *r = malloc(sizeof(Ctype));
    r->type = CTYPE_ENUM;
    r->fields = fields;
    list_push(ctypes, r);
    return r;
}

bool is_inttype(Ctype *ctype)
{
    return ctype->type == CTYPE_BOOL || ctype->type == CTYPE_CHAR || ctype->type == CTYPE_INT ||
           ctype->type == CTYPE_LONG || ctype->type == CTYPE_ENUM;
}

bool is_flotype(Ctype *ctype)
{
    return ctype->type == CTYPE_FLOAT || ctype->type == CTYPE_DOUBLE;
}

static void ensure_lvalue(Ast *ast)
{
    switch (ast->type) {
    case AST_LVAR:
    case AST_GVAR:
    case AST_DEREF:
    case AST_STRUCT_REF:
    case AST_FUNC_DECL:  /* &func_ptr: 函数地址是左值 (0097-tentative) */
    case AST_FUNC_DEF:   /* &zero: 已定义函数 (0091-fptr) */
        return;
    default:
        error("lvalue expected, but got %s", ast_to_string(ast));
    }
}

static void expect(char punct)
{
    Token tok = read_token();
    if (!is_punct(tok, punct))
        error("'%c' expected, but got %s", punct, token_to_string(tok));
}

static bool is_ident(const Token tok, char *s)
{
    return get_ttype(tok) == TTYPE_IDENT && !strcmp(get_ident(tok), s);
}

static SwitchParseCtx *current_switch_ctx(void)
{
    return switch_ctx;
}

static void switch_ctx_record_case(SwitchParseCtx *ctx, long low, long high)
{
    if (!ctx) return;
    for (long v = low; v <= high; ++v) {
        String buf = make_string();
        string_appendf(&buf, "%ld", v);
        char *key = get_cstring(buf);
        if (dict_get(ctx->seen, key))
            error("duplicate case value %ld in range", v);
        dict_put(ctx->seen, key, (void *)1);
    }
}

static bool is_right_assoc(const Token tok)
{
    int p = get_punct(tok);
    return p == '=' || p == PUNCT_SHL_ASSIGN || p == PUNCT_SHR_ASSIGN ||
           p == PUNCT_AND_ASSIGN || p == PUNCT_OR_ASSIGN  || p == PUNCT_XOR_ASSIGN ||
           p == PUNCT_ADD_ASSIGN || p == PUNCT_SUB_ASSIGN || p == PUNCT_MUL_ASSIGN ||
           p == PUNCT_DIV_ASSIGN || p == PUNCT_MOD_ASSIGN;
}

static bool is_assign_punct(int p)
{
    return p == '=' || p == PUNCT_SHL_ASSIGN || p == PUNCT_SHR_ASSIGN ||
           p == PUNCT_AND_ASSIGN || p == PUNCT_OR_ASSIGN  || p == PUNCT_XOR_ASSIGN ||
           p == PUNCT_ADD_ASSIGN || p == PUNCT_SUB_ASSIGN || p == PUNCT_MUL_ASSIGN ||
           p == PUNCT_DIV_ASSIGN || p == PUNCT_MOD_ASSIGN;
}

static bool is_compound_assign_punct(int p)
{
    return p == PUNCT_SHL_ASSIGN || p == PUNCT_SHR_ASSIGN ||
           p == PUNCT_AND_ASSIGN || p == PUNCT_OR_ASSIGN  || p == PUNCT_XOR_ASSIGN ||
           p == PUNCT_ADD_ASSIGN || p == PUNCT_SUB_ASSIGN || p == PUNCT_MUL_ASSIGN ||
           p == PUNCT_DIV_ASSIGN || p == PUNCT_MOD_ASSIGN;
}

static int compound_base_op(int p)
{
    switch (p) {
    case PUNCT_SHL_ASSIGN: return PUNCT_LSHIFT;
    case PUNCT_SHR_ASSIGN: return PUNCT_RSHIFT;
    case PUNCT_AND_ASSIGN: return '&';
    case PUNCT_OR_ASSIGN:  return '|';
    case PUNCT_XOR_ASSIGN: return '^';
    case PUNCT_ADD_ASSIGN: return '+';
    case PUNCT_SUB_ASSIGN: return '-';
    case PUNCT_MUL_ASSIGN: return '*';
    case PUNCT_DIV_ASSIGN: return '/';
    case PUNCT_MOD_ASSIGN: return '%';
    default: return p;
    }
}

static int eval_intexpr(Ast *ast)
{
    switch (ast->type) {
    case AST_CAST:
        /* 支持类似 (void*)(int)0x4000 的写法：如果内层表达式是整型常量，仍然可以求值 */
        if (is_inttype(ast->ctype)) return eval_intexpr(ast->cast_expr);
        if (ast->cast_expr && is_inttype(ast->cast_expr->ctype))
            return eval_intexpr(ast->cast_expr);
        error("Integer expression expected, but got %s", ast_to_string(ast));
    
    case AST_LITERAL:
        if (is_inttype(ast->ctype)) return ast->ival;
        error("Integer expression expected, but got %s", ast_to_string(ast));
    case AST_GVAR:
        if (ast->ginit) return eval_intexpr(ast->ginit);
        {
            Ast *g = dict_get(globalenv, ast->varname);
            if (g && g->ginit) return eval_intexpr(g->ginit);
        }
        error("Integer expression expected, but got %s", ast_to_string(ast));
    case AST_BIT_REF:
        {
            int idx = ast->bit_index;
            Ast *base = ast->struc;
            if (base->type == AST_LITERAL) {
                return (base->ival >> idx) & 1;
            }
            if (base->type == AST_GVAR) {
                Ast *g = base->ginit;
                if (!g) {
                    g = dict_get(globalenv, base->varname);
                    if (g) g = g->ginit;
                }
                if (g) {
                    if (g->type == AST_LITERAL) return (g->ival >> idx) & 1;
                    return (eval_intexpr(g) >> idx) & 1;
                }
                error("Integer expression expected, but got %s", ast_to_string(base));
            }
            int b = eval_intexpr(base);
            return (b >> idx) & 1;
        }
    case '+': return eval_intexpr(ast->left) + eval_intexpr(ast->right);
    case '-': return eval_intexpr(ast->left) - eval_intexpr(ast->right);
    case '*': return eval_intexpr(ast->left) * eval_intexpr(ast->right);
    case '/': return eval_intexpr(ast->left) / eval_intexpr(ast->right);
    case '%': return eval_intexpr(ast->left) % eval_intexpr(ast->right);
    case '^': return eval_intexpr(ast->left) % eval_intexpr(ast->right);
    case '|': return eval_intexpr(ast->left) | eval_intexpr(ast->right);
    case '&': return eval_intexpr(ast->left) & eval_intexpr(ast->right);
    case '>': return eval_intexpr(ast->left) > eval_intexpr(ast->right);
    case '<': return eval_intexpr(ast->left) < eval_intexpr(ast->right);
    case '!': return !eval_intexpr(ast->left);
    case '~': return ~eval_intexpr(ast->left);
    case PUNCT_LSHIFT: return eval_intexpr(ast->left) << eval_intexpr(ast->right);
    case PUNCT_RSHIFT: return eval_intexpr(ast->left) >> eval_intexpr(ast->right);
    case PUNCT_LOGAND: return eval_intexpr(ast->left) && eval_intexpr(ast->right);
    case PUNCT_LOGOR:  return eval_intexpr(ast->left) || eval_intexpr(ast->right);
    case PUNCT_EQ:     return eval_intexpr(ast->left) == eval_intexpr(ast->right);
    case PUNCT_GE:     return eval_intexpr(ast->left) >= eval_intexpr(ast->right);
    case PUNCT_LE:     return eval_intexpr(ast->left) <= eval_intexpr(ast->right);
    case PUNCT_NE:     return eval_intexpr(ast->left) != eval_intexpr(ast->right);
    default:
        error("Integer expression expected, but got %s", ast_to_string(ast));
        return 0; /* non-reachable */
    }
}

static float eval_floatexpr(Ast *ast) 
{
    switch (ast->type) {
    case AST_CAST:
        /* 支持将内层整/浮点常量通过 cast 后用于浮点常量求值 */
        if (is_flotype(ast->ctype) || is_inttype(ast->ctype))
            return eval_floatexpr(ast->cast_expr);
        if (ast->cast_expr && (is_flotype(ast->cast_expr->ctype) || is_inttype(ast->cast_expr->ctype)))
            return eval_floatexpr(ast->cast_expr);
        error("Float expression expected, but got %s", ast_to_string(ast));

    case AST_LITERAL:
        if (is_flotype(ast->ctype))
            return ast->fval;
        else if (is_inttype(ast->ctype))
            return ast->ival;
        error("Float expression expected, but got %s", ast_to_string(ast));
    case '+':
        return eval_floatexpr(ast->left) + eval_floatexpr(ast->right);
    case '-':
        return eval_floatexpr(ast->left) - eval_floatexpr(ast->right);
    case '*':
        return eval_floatexpr(ast->left) * eval_floatexpr(ast->right);
    case '/':
        return eval_floatexpr(ast->left) / eval_floatexpr(ast->right);
    default:
        error("Float expression expected, but got %s", ast_to_string(ast));
        return 0; /* non-reachable */
    }
}

static int priority(const Token tok)
{
    switch (get_punct(tok)) {
    case '[':
    case '.':
    case PUNCT_ARROW:
        return 1;
    case PUNCT_INC:
    case PUNCT_DEC:
        return 2;
    case '*':
    case '/':
    case '%':
        return 3;
    case '+':
    case '-':
        return 4;
    case PUNCT_LSHIFT:
    case PUNCT_RSHIFT:
        return 5;
    case '<':
    case '>':
        return 6;
    case '&':
        return 8;
    case '^':
        return 9;
    case '|':
        return 10;
    case PUNCT_EQ:
    case PUNCT_GE:
    case PUNCT_LE:
    case PUNCT_NE:
        return 7;
    case PUNCT_LOGAND:
        return 11;
    case PUNCT_LOGOR:
        return 12;
    case '?':
        return 13;
    case '=':
    case PUNCT_SHL_ASSIGN:
    case PUNCT_SHR_ASSIGN:
    case PUNCT_AND_ASSIGN:
    case PUNCT_OR_ASSIGN:
    case PUNCT_XOR_ASSIGN:
    case PUNCT_ADD_ASSIGN:
    case PUNCT_SUB_ASSIGN:
    case PUNCT_MUL_ASSIGN:
    case PUNCT_DIV_ASSIGN:
    case PUNCT_MOD_ASSIGN:
        return 14;
    default:
        return -1;
    }
}

static bool have_redefine_var(char* var_name) 
{
    if(localenv && dict_has_current(localenv, var_name)) return true;
    return false;
}

static bool have_redefine_func(char* func_name) 
{
    Ast *func = dict_get(functionenv, func_name);
    return func && func->type == AST_FUNC_DEF;
}

static Ast *read_func_args(char *fname, Ast *func_ptr)
{
    List *args = make_list();
    while (1) {
        Token tok = read_token();
        if (is_punct(tok, ')'))
            break;
        unget_token(tok);
        list_push(args, read_expr());
        tok = read_token();
        if (is_punct(tok, ')'))
            break;
        if (!is_punct(tok, ','))
            error("Unexpected token: '%s'", token_to_string(tok));
    }
    if (MAX_ARGS < list_len(args))
        error("Too many arguments: %s", fname);

    // 如果提供了函数指针，使用函数指针的类型
    if (func_ptr) {
        return ast_funcall(func_ptr->ctype->ptr, fname, args, func_ptr);
    }
    
    Ast *func = dict_get(functionenv, fname);
    if(!func) error("Undecl function: %s", fname);
    
    Ast *call = ast_funcall(func->ctype, func->fname ? func->fname : fname, args, NULL);
    call->is_variadic = func->is_variadic;
    call->fixed_params = func->params ? (int)list_len(func->params) : 0;
    return call;
}

static Ast *read_ident_or_func(char *name)
{
    Token tok = read_token();
    if (is_punct(tok, '(')) {
        // 检查是否是函数指针变量调用
        Ast *v = dict_get(localenv, name);
        if (!v) v = dict_get(globalenv, name);
        if (v && v->ctype && v->ctype->type == CTYPE_PTR) {
            // 可能是函数指针调用，检查返回类型是否有效
            return read_func_args(name, v);
        }
        return read_func_args(name, NULL);
    }
    
    // 只有在不在?:的then分支中，且下一个token是:时，才认为是标签
    if (!in_cond_expr && is_punct(tok, ':'))
        return ast_label(name);

    unget_token(tok);

    Ast *v = dict_get(localenv, name);
    if (!v) {
        v = dict_get(globalenv, name);
        if(!v) {
            // 检查是否是函数名（用于函数指针初始化）
            Ast *func = dict_get(functionenv, name);
            if(func) {
                // 返回函数声明/定义的AST，其ctype是返回类型
                return func;
            }
            error("Undefined varaible: %s", name);
        }
    }
        
    return v;
}

/* 剥离尾部整数字面量后缀 (u/U/l/L 任意组合), 返回剩余纯数字部分长度;
 * 含 l/L → has_l=true */
static bool strip_int_suffix(char *p, int *digits_len) {
    if (!p) return false;
    int n = (int)strlen(p);
    bool has_l = false;
    while (n > 0) {
        char c = p[n - 1];
        if (c == 'u' || c == 'U') { n--; continue; }
        if (c == 'l' || c == 'L') { has_l = true; n--; continue; }
        break;
    }
    if (n == 0) return false;
    for (int i = 0; i < n; i++)
        if (!isdigit((unsigned char)p[i])) return false;
    if (digits_len) *digits_len = n;
    return true;
}

static bool is_long_token(char *p) {
    int n = 0;
    return strip_int_suffix(p, &n) && (p[n] == 'l' || p[n] == 'L' || n < (int)strlen(p));
}

static bool is_int_token(char *p) {
    int n = 0;
    return strip_int_suffix(p, &n);
}

static bool is_float_token(char *p)
{
    for (; *p; p++)
        if (!isdigit(*p))
            break;
    if (*p++ != '.')
        return false;
    for (; *p; p++)
        if (!isdigit(*p))
            return false;
    return true;
}

static Ast *read_prim(void)
{
    Token tok = read_token();
    switch (get_ttype(tok)) {
    case TTYPE_NULL:
        return NULL;
    case TTYPE_IDENT: {
        int enum_val = 0;
        if(get_enum_val(get_ident(tok), &enum_val)) return ast_inttype(ctype_int, enum_val);
        else                                        return read_ident_or_func(get_ident(tok));
    }
    case TTYPE_NUMBER: {
        char *number = get_number(tok);
        if (is_long_token(number)) {
            /* 显式 L 后缀 → long (32 位); 值超出有符号 32 位 → unsigned long */
            long long v = atoll(number);
            if (v > 0x7FFFFFFFLL) {
                Ctype *ul = malloc(sizeof(Ctype));
                memcpy(ul, ctype_long, sizeof(Ctype));
                union { CtypeAttr a; int i; } un = {0};
                un.i = ul->attr;
                un.a.ctype_unsigned = 1;
                ul->attr = un.i;
                list_push(ctypes, ul);
                return ast_inttype(ul, v);
            }
            return ast_inttype(ctype_long, v);
        }
        if (is_int_token(number)) {
            long long val = atoll(number);
            /* 无后缀: C 字面量定型 (16 位 int 目标):
             * 0x8000-0xFFFF → unsigned int (16 位); 0x10000-0x7FFFFFFF → long;
             * 0x80000000-0xFFFFFFFF → unsigned long; >32 位 → long 截断 */
            if (val > 0x7FFFFFFFLL) {
                if (val > 0xFFFFFFFFLL)
                    return ast_inttype(ctype_long, (long)val);
                Ctype *ul = malloc(sizeof(Ctype));
                memcpy(ul, ctype_long, sizeof(Ctype));
                union { CtypeAttr a; int i; } un = {0};
                un.i = ul->attr;
                un.a.ctype_unsigned = 1;
                ul->attr = un.i;
                list_push(ctypes, ul);
                return ast_inttype(ul, val);
            }
            /* 16 位 int 后端 (ctype_int->size=2): 值超出 int 范围 (≥32768)
             * 按 C 规则字面量为 unsigned (0xFFFF → 65535 而非 -1)
             * (0106-bnot: ~0 = -1, 0xFFFF unsigned 则比较正确) */
            if (ctype_int->size <= 2 && val > 0) {
                long lo = 1L << (ctype_int->size * 8 - 1);  /* 16 位: 32768 */
                if (val >= lo) {
                    if (val <= 0xFFFFL) {
                        /* 0x8000-0xFFFF: unsigned int (16 位) */
                        Ctype *uc = malloc(sizeof(Ctype));
                        memcpy(uc, ctype_int, sizeof(Ctype));
                        union { CtypeAttr a; int i; } un = {0};
                        un.i = uc->attr;
                        un.a.ctype_unsigned = 1;
                        uc->attr = un.i;
                        list_push(ctypes, uc);
                        return ast_inttype(uc, val);
                    }
                    /* 0x10000-0x7FFFFFFF: long (32 位) */
                    return ast_inttype(ctype_long, val);
                }
            }
            return ast_inttype(ctype_int, val);
        }
        if (is_float_token(number))
            return ast_double(atof(number));
        error("Malformed number: %s", token_to_string(tok));
    }
    case TTYPE_CHAR:
        return ast_inttype(ctype_char, get_char(tok));
    case TTYPE_STRING: {
        /* 多字符串拼接: "abc" "def" → "abcdef" (0059-multistring) */
        char *str = get_strtok(tok);
        while (get_ttype(peek_token()) == TTYPE_STRING) {
            Token t2 = read_token();
            int l1 = (int)strlen(str);
            char *s2 = get_strtok(t2);
            int l2 = (int)strlen(s2);
            char *cat = malloc((size_t)(l1 + l2 + 1));
            memcpy(cat, str, (size_t)l1);
            memcpy(cat + l1, s2, (size_t)(l2 + 1));
            str = cat;
        }
        Ast *r = ast_string(str);
        list_push(strings, r);
        return r;
    }
    case TTYPE_PUNCT:
        unget_token(tok);
        return NULL;
    default:
        error("internal error: unknown token type: %d", get_ttype(tok));
        return NULL; /* non-reachable */
    }
}

#define swap(a, b)         \
    {                      \
        typeof(a) tmp = b; \
        b = a;             \
        a = tmp;           \
    }


static Ctype *arith_bin_type[CTYPE_DOUBLE+1][CTYPE_DOUBLE+1];
static void init_arith_table(void)
{
    #define T(a,b,res) arith_bin_type[a][b] = arith_bin_type[b][a] = (res)
    T(CTYPE_BOOL,   CTYPE_BOOL,   ctype_bool);
    T(CTYPE_BOOL,   CTYPE_CHAR,   ctype_char);
    T(CTYPE_BOOL,   CTYPE_INT,    ctype_int);
    T(CTYPE_BOOL,   CTYPE_LONG,   ctype_long);
    T(CTYPE_BOOL,   CTYPE_FLOAT,  ctype_float);
    T(CTYPE_BOOL,   CTYPE_DOUBLE, ctype_double);

    T(CTYPE_CHAR,   CTYPE_CHAR,   ctype_int);   /* C integer promotion: char+char→int */
    T(CTYPE_CHAR,   CTYPE_INT,    ctype_int);
    T(CTYPE_CHAR,   CTYPE_LONG,   ctype_long);
    T(CTYPE_CHAR,   CTYPE_FLOAT,  ctype_float);
    T(CTYPE_CHAR,   CTYPE_DOUBLE, ctype_double);

    T(CTYPE_INT,    CTYPE_INT,    ctype_int);
    T(CTYPE_INT,    CTYPE_LONG,   ctype_long);
    T(CTYPE_INT,    CTYPE_FLOAT,  ctype_float);
    T(CTYPE_INT,    CTYPE_DOUBLE, ctype_double);

    T(CTYPE_LONG,   CTYPE_LONG,   ctype_long);
    T(CTYPE_LONG,   CTYPE_FLOAT,  ctype_float);
    T(CTYPE_LONG,   CTYPE_DOUBLE, ctype_double);

    T(CTYPE_FLOAT,  CTYPE_FLOAT,  ctype_float);
    T(CTYPE_FLOAT,  CTYPE_DOUBLE, ctype_double);

    T(CTYPE_DOUBLE, CTYPE_DOUBLE, ctype_double);
    #undef T
}

static Ctype *result_type_int(jmp_buf *jmp, int op, Ctype *a, Ctype *b)
{
    static int arith_table_inited = 0;
    if (!arith_table_inited) {
        init_arith_table();
        arith_table_inited = 1;
    }

    if (a->type == CTYPE_PTR || b->type == CTYPE_PTR) {
        if (op == '=') return a->type == CTYPE_PTR ? a : b;

        if (op == PUNCT_EQ || op == PUNCT_NE || op == '<' || op == '>' ||
            op == PUNCT_LE || op == PUNCT_GE) {
            if (a->type == CTYPE_PTR && b->type == CTYPE_PTR)
                return ctype_int;
            goto err;
        }

        if (op == '-') {
            if (a->type == CTYPE_PTR && b->type == CTYPE_PTR)
                return ctype_int;
            if (a->type == CTYPE_PTR)
                return a;
            goto err;
        }

        if (op == '+') {
            if (a->type == CTYPE_PTR && b->type != CTYPE_PTR)
                return a;
            if (b->type == CTYPE_PTR && a->type != CTYPE_PTR)
                return b;
            goto err;
        }

        goto err;
    }
    if (a->type == CTYPE_ARRAY || b->type == CTYPE_ARRAY) goto err;

    /* C 语义: 移位的类型是【提升后的左操作数】类型 (unsigned long >> n 仍是
     * unsigned long), 不能用算术提升表 (表里 long 只有有符号一种)。 */
    if (op == PUNCT_LSHIFT || op == PUNCT_RSHIFT) {
        Ctype *lt = a;
        if (lt->type == CTYPE_BOOL || lt->type == CTYPE_CHAR) return ctype_int;
        return lt;
    }
    int ai = (a->type==CTYPE_ENUM) ? CTYPE_INT : a->type;
    int bi = (b->type==CTYPE_ENUM) ? CTYPE_INT : b->type;
    if ((unsigned)ai >= CTYPE_DOUBLE+1 || (unsigned)bi >= CTYPE_DOUBLE+1) goto err;

    Ctype *t = arith_bin_type[ai][bi];

    if (!t) goto err;
    return t;

err:
    longjmp(*jmp, 1);
    return ctype_void;
}

static Ast *read_subscript_expr(Ast *ast)
{
    Ast *sub = read_expr();
    expect(']');
    Ast *t = ast_binop('+', ast, sub);
    return ast_uop(AST_DEREF, t->ctype->ptr, t);
}

static Ctype *convert_array(Ctype *ctype)
{
    if (ctype->type != CTYPE_ARRAY)
        return ctype;
    return make_ptr_type(ctype->ptr);
}

static Ctype *result_type(int op, Ctype *a, Ctype *b)
{
    if (is_compound_assign_punct(op)) {
        // 复合赋值：先用底层二元运算检查合法性，结果类型按C语义取左值类型
        int base_op = compound_base_op(op);
        // 特殊：shift-assign 只允许整数
        if ((base_op == PUNCT_LSHIFT || base_op == PUNCT_RSHIFT) &&
            (!is_inttype(a) || !is_inttype(b))) {
            error("invalid operand to shift");
        }
        jmp_buf jmpbuf;
        if (setjmp(jmpbuf) == 0) {
            (void)result_type_int(&jmpbuf, base_op, convert_array(a), convert_array(b));
            return a;
        }
        error("incompatible operands in compound assignment");
        return NULL; /* non-reachable */
    }

    // 特殊处理：函数指针赋值
    if (op == '=') {
        // 允许将函数名赋值给函数指针
        // 或者允许指针之间的赋值
        if (a->type == CTYPE_PTR && b->type == CTYPE_PTR)
            return a;
        // 允许 int 赋值给指针（地址值）
        if (a->type == CTYPE_PTR && b->type <= CTYPE_LONG)
            return a;
    }
    /* 结构体/联合体赋值: 同类型允许 (按字节拷贝由 SSA/后端实现) */
    if (op == '=' && a->type == CTYPE_STRUCT && b->type == CTYPE_STRUCT)
        return a;
    
    jmp_buf jmpbuf;
    if (setjmp(jmpbuf) == 0)
        return result_type_int(&jmpbuf, op, convert_array(a), convert_array(b));
    error("incompatible operands: %d: <%s> and <%s>", op, ctype_to_string(a),
          ctype_to_string(b));
    return NULL; /* non-reachable */
}

static Ast *read_unary_expr(void)
{
    Token tok = read_token();
    if (get_ttype(tok) != TTYPE_PUNCT && get_ttype(tok) != TTYPE_IDENT) {
        unget_token(tok);
        return read_prim();
    }

    if (is_punct(tok, '(') && is_type_keyword(peek_token())) {
        Ctype *target = read_decl_spec();
        /* 复合字面量/类型转换支持数组维度: (int[]){..} */
        if (is_punct(peek_token(), '[')) {
            target = read_array_dimensions(target);
        }
        expect(')');
        if (is_punct(peek_token(), '{')) {
            /* C99 复合字面量 (type){...}：匿名局部变量 + 初始化, 返回地址 */
            return read_compound_literal(target);
        }
        Ast *expr = read_unary_expr();
        return ast_cast(target, expr);
    }

    if (is_ident(tok, "sizeof")) {
        Token t = read_token();
        if (is_punct(t, '(')) {
            if (is_type_keyword(peek_token())) {
                Ctype *target = read_decl_spec();
                expect(')');
                return ast_inttype(ctype_int, target->size);
            }
            Ast *e = read_expr();
            expect(')');
            return ast_inttype(ctype_int, e->ctype->size);
        }
        unget_token(t);
        Ast *e = read_unary_expr();
        return ast_inttype(ctype_int, e->ctype->size);
    }

    if (is_punct(tok, '(')) {
        Ast *r = read_expr();
        expect(')');
        return r;
    }
    if (is_punct(tok, '&')) {
        Ast *operand = read_unary_expr();
        ensure_lvalue(operand);
        return ast_uop(AST_ADDR, make_ptr_type(operand->ctype), operand);
    }
    if (is_punct(tok, '!')) {
        Ast *operand = read_unary_expr();
        return ast_uop('!', ctype_int, operand);
    }
    if (is_punct(tok, '~')) {
        Ast *operand = read_unary_expr();
        return ast_uop('~', ctype_int, operand);
    }
    if (is_punct(tok, '*')) {
        Ast *operand = read_unary_expr();
        Ctype *ctype = convert_array(operand->ctype);
        if (ctype->type != CTYPE_PTR)
            error("pointer type expected, but got %s", ast_to_string(operand));
        if (ctype->ptr == ctype_void)
            error("pointer to void can not be dereferenced, but got %s",
                  ast_to_string(operand));
        return ast_uop(AST_DEREF, operand->ctype->ptr, operand);
    }
    // 一元正号: +a 等同于 a
    if (is_punct(tok, '+')) {
        Ast *operand = read_unary_expr();
        return operand;
    }
    // 一元负号: -a 等同于 0 - a
    if (is_punct(tok, '-')) {
        Ast *operand = read_unary_expr();
        return ast_binop('-', ast_inttype(ctype_int, 0), operand);
    }
    // 前置自增: ++a
    if (is_punct(tok, PUNCT_INC)) {
        Ast *operand = read_unary_expr();
        ensure_lvalue(operand);
        return ast_uop(PUNCT_INC, operand->ctype, operand);
    }
    // 前置自减: --a
    if (is_punct(tok, PUNCT_DEC)) {
        Ast *operand = read_unary_expr();
        ensure_lvalue(operand);
        return ast_uop(PUNCT_DEC, operand->ctype, operand);
    }
    unget_token(tok);
    return read_postfix_expr_tail(read_prim());
}

static Ast *read_cond_expr(Ast *cond)
{
    // 三元运算符是右结合的
    // then 分支使用优先级14（高于?:的13），这样遇到:时会停止
    // 设置标志，防止read_ident_or_func将identifier:当作标签
    in_cond_expr = true;
    Ast *then = read_expr_int(14);
    in_cond_expr = false;
    expect(':');
    // else 分支使用优先级13（?:的优先级），支持右结合
    Ast *els = read_expr_int(13);
    // 三元运算符的类型是 then 和 else 分支的公共类型
    Ctype *ctype = result_type(':', then->ctype, els->ctype);
    return ast_ternary(ctype, cond, then, els);
}

static Ast *read_struct_field(Ast *struc)
{
    if (struc->ctype->type != CTYPE_STRUCT)
        error("struct expected, but got %s", ast_to_string(struc));
    Token name = read_token();
    if (get_ttype(name) != TTYPE_IDENT)
        error("field name expected, but got %s", token_to_string(name));
    char *ident = get_ident(name);
    Ctype *field = dict_get(struc->ctype->fields, ident);
    return ast_struct_ref(field, struc, ident);
}
static Ast *read_postfix_expr_tail(Ast *ast)
{
    if (!ast)
        return NULL;
    while (1) {
        Token tok = read_token();
        if (get_ttype(tok) != TTYPE_PUNCT) {
            unget_token(tok);
            return ast;
        }
        if (is_punct(tok, '.')) {
            Token next = peek_token();
            if (get_ttype(next) == TTYPE_NUMBER) {
                Token numtok = read_token();
                char *num = get_number(numtok);
                if (!is_int_token(num)) error("Invalid bit index: %s", token_to_string(numtok));
                int idx = atoi(num);
                Ast *r = malloc(sizeof(Ast));
                r->type = AST_BIT_REF;
                r->ctype = ctype_bool;
                r->struc = ast;
                r->bit_index = idx;
                ast = r;
                continue;
            }
            ast = read_struct_field(ast);
            continue;
        }
        if (is_punct(tok, PUNCT_ARROW)) {
            if (ast->ctype->type != CTYPE_PTR)
                error("pointer type expected, but got %s %s",
                      ctype_to_string(ast->ctype), ast_to_string(ast));
            ast = ast_uop(AST_DEREF, ast->ctype->ptr, ast);
            ast = read_struct_field(ast);
            continue;
        }
        if (is_punct(tok, '[')) {
            ast = read_subscript_expr(ast);
            continue;
        }
        if (is_punct(tok, '(')) {
            /* 函数调用: v.fptr() / (*fp)() 等 (0089-fptr) */
            ast = read_func_args("<indirect>", ast);
            continue;
        }
        if (is_punct(tok, PUNCT_INC) || is_punct(tok, PUNCT_DEC)) {
            ensure_lvalue(ast);
            int post_type = is_punct(tok, PUNCT_INC) ? AST_POST_INC : AST_POST_DEC;
            ast = ast_uop(post_type, ast->ctype, ast);
            continue;
        }
        unget_token(tok);
        return ast;
    }
}

static Ast *read_expr_int(int prec)
{
    Ast *ast = read_unary_expr();
    if (!ast)
        return NULL;
    while (1) {
        Token tok = read_token();
        if (get_ttype(tok) != TTYPE_PUNCT) {
            unget_token(tok);
            return ast;
        }
        int prec2 = priority(tok);
        if (prec2 < 0 || prec <= prec2) {
            unget_token(tok);
            return ast;
        }
        if (is_punct(tok, '?')) {
            ast = read_cond_expr(ast);
            continue;
        }
        if (is_punct(tok, '.')) {
            Token next = peek_token();
            if (get_ttype(next) == TTYPE_NUMBER) {
                Token numtok = read_token();
                char *num = get_number(numtok);
                if (!is_int_token(num)) error("Invalid bit index: %s", token_to_string(numtok));
                int idx = atoi(num);
                Ast *r = malloc(sizeof(Ast));
                r->type = AST_BIT_REF;
                r->ctype = ctype_bool;
                r->struc = ast;
                r->bit_index = idx;
                ast = r;
                continue;
            } else {
                ast = read_struct_field(ast);
                continue;
            }
        }
        if (is_punct(tok, PUNCT_ARROW)) {
            if (ast->ctype->type != CTYPE_PTR)
                error("pointer type expected, but got %s %s",
                      ctype_to_string(ast->ctype), ast_to_string(ast));
            ast = ast_uop(AST_DEREF, ast->ctype->ptr, ast);
            ast = read_struct_field(ast);
            continue;
        }
        if (is_punct(tok, '[')) {
            ast = read_subscript_expr(ast);
            continue;
        }
        // 支持 (*fp)(args) 形式的函数指针调用
        if (is_punct(tok, '(')) {
            // 检查左侧是否是解引用表达式（函数指针调用）
            if (ast->type == AST_DEREF && ast->operand &&
                ast->operand->ctype && ast->operand->ctype->type == CTYPE_PTR) {
                // (*fp)(args) 形式 - 获取函数指针变量名
                Ast *func_ptr = ast->operand;
                if (func_ptr->type == AST_LVAR || func_ptr->type == AST_GVAR) {
                    ast = read_func_args(func_ptr->varname, func_ptr);
                    continue;
                }
            }
            // 普通函数调用已在 read_ident_or_func 处理
            unget_token(tok);
            return ast;
        }
        if (is_punct(tok, PUNCT_INC) || is_punct(tok, PUNCT_DEC)) {
            ensure_lvalue(ast);
            int post_type = is_punct(tok, PUNCT_INC) ? AST_POST_INC : AST_POST_DEC;
            ast = ast_uop(post_type, ast->ctype, ast);
            continue;
        }
        if (is_assign_punct(get_punct(tok)))
            ensure_lvalue(ast);
        
        Ast *rest = read_expr_int(prec2 + (is_right_assoc(tok) ? 1 : 0));
        if (!rest)
            error("second operand missing");
        if (is_punct(tok, PUNCT_LSHIFT) || is_punct(tok, PUNCT_RSHIFT) ||
            is_punct(tok, PUNCT_SHL_ASSIGN) || is_punct(tok, PUNCT_SHR_ASSIGN)) {
            if (!is_inttype(ast->ctype) || !is_inttype(rest->ctype))
                error("invalid operand to shift");
        }
        ast = ast_binop(get_punct(tok), ast, rest);
    }
}

static Ast *read_expr_float(int prec)
{
    return NULL;
} 

static Ast *read_expr()
{
    return read_expr_int(MAX_OP_PRIO);
}

static Ctype *get_ctype(const Token tok)
{
    if (get_ttype(tok) != TTYPE_IDENT) return NULL;

    char *ident = get_ident(tok);
    if (!strcmp(ident, "void"))     return ctype_void;
    if (!strcmp(ident, "int"))      return ctype_int;
    if (!strcmp(ident, "short"))    return ctype_short;
    if (!strcmp(ident, "long"))     return ctype_long;
    if (!strcmp(ident, "bool"))     return ctype_bool;
    if (!strcmp(ident, "char"))     return ctype_char;
    if (!strcmp(ident, "float"))    return ctype_float;
    if (!strcmp(ident, "double"))   return ctype_double;
    return NULL;
}

static bool is_type_keyword(const Token tok)
{
    bool is_keyword = get_ctype(tok) || is_ident(tok, "struct") || is_ident(tok, "union") || is_ident(tok, "enum") || 
        is_ident(tok, "const") || is_ident(tok, "volatile") || is_ident(tok, "restrict") ||
        is_ident(tok, "static") || is_ident(tok, "extern") || is_ident(tok, "unsigned")|| 
        is_ident(tok, "register") || is_ident(tok, "typedef") || is_ident(tok, "inline") || is_ident(tok, "signed") || 
        is_ident(tok, "noreturn") || is_ident(tok, "short") || is_ident(tok, "data") || is_ident(tok, "idata") || 
        is_ident(tok, "pdata") || is_ident(tok, "xdata") || is_ident(tok, "edata") || 
        is_ident(tok, "code") || is_ident(tok, "sfr") || is_ident(tok, "sbit") || 
        is_ident(tok, "bit");   

    if(is_keyword) 
        return true;            
    
    if(get_ttype(tok) != TTYPE_IDENT) 
        return false;
    
    return dict_get(typedefenv, get_ident(tok));
}


static int array_n_elts(Ctype *ctype)
{
    if (ctype->type != CTYPE_ARRAY) return -1;
    return ctype->len;          /* -1 表示“未知” */
}

static Ast *read_decl_array_init_recurse(Ctype *ctype)
{
    Token tok = read_token();

    if (ctype->ptr->type == CTYPE_CHAR && get_ttype(tok) == TTYPE_STRING)
        return ast_string(get_strtok(tok));

    if (!is_punct(tok, '{'))
        error("Expected '{' for array initializer of %s, got %s",
              ctype_to_string(ctype), token_to_string(tok));

    List *row_list = make_list();   
    int expect_rows = array_n_elts(ctype);
    int actual_rows = 0;

    while (1) {
        if (is_punct(peek_token(), '}'))  
            break;

        Ast *one_row;
        if (ctype->ptr->type == CTYPE_ARRAY) {
            one_row = read_decl_array_init_recurse(ctype->ptr);
            list_push(row_list, one_row); actual_rows++;
        } else if (ctype->ptr->type == CTYPE_STRUCT) {
            /* struct 元素用结构体初始化器 (0093-arrayinit: S a[1]={{1,{2,3}}}) */
            one_row = read_decl_struct_init(ctype->ptr);
            list_push(row_list, one_row); actual_rows++;
        } else {
            Token t = read_token();
            /* C99 指定初始化器: [index] = value (0095-arrayselector) */
            if (is_punct(t, '[')) {
                Ast *idx_ast = read_expr();
                expect(']');
                expect('=');
                Ast *val = read_expr();
                result_type('=', val->ctype, ctype->ptr);
                int idx = (int)eval_intexpr(idx_ast);
                /* 填充 row_list 到 idx+1 长度 (缺位填 0) */
                while (list_len(row_list) <= idx) {
                    list_push(row_list, ast_inttype(ctype->ptr, 0));
                    actual_rows++;
                }
                list_set(row_list, idx, val);
            } else {
                unget_token(t);
                one_row = read_expr();
                result_type('=', one_row->ctype, ctype->ptr);
                list_push(row_list, one_row);
                actual_rows++;
            }
        }

        if (is_punct(peek_token(), ',')) {
            read_token();
            continue;
        }
        break;
    }

    expect('}');

    /* C 语义: 未显式初始化的尾部元素补 0 (支持部分初始化/指定初始化 [i]=v) */
    if (expect_rows != -1 && actual_rows < expect_rows) {
        while (actual_rows < expect_rows) {
            list_push(row_list, ast_inttype(ctype->ptr, 0));
            actual_rows++;
        }
    }
    if (expect_rows != -1 && actual_rows > expect_rows)
        error("Array row count mismatch: expect %d, got %d",
              expect_rows, actual_rows);

    return ast_array_init(row_list);
}

static List *init_empty_struct_init(Ctype *ctype) {
    List *initlist = make_list();
    for (Iter it = list_iter(ctype->fields->list); !iter_end(it);) {
        DictEntry *e = iter_next(&it);
        Ctype *type = dict_get(ctype->fields, e->key);
        switch(type->type) {
            case CTYPE_BOOL ... CTYPE_LONG:
                list_push(initlist, ast_inttype(type, 0));
                break;
            case CTYPE_FLOAT ... CTYPE_DOUBLE:
                list_push(initlist, ast_double(0.0));
                break;
            case CTYPE_ARRAY:
                list_push(initlist, ast_array_init(make_list()));
                break;
            case CTYPE_PTR:
                list_push(initlist, make_ptr_type(type));
                break;
            case CTYPE_STRUCT:
                list_push(initlist, ast_struct_init(ctype, make_list()));
                break;
            default:
                error("internal error: unknown field type %d", type->type);
        };
    }
    return initlist;
}

static int struct_field_index(Ctype *ctype, const char *name)
{
    int idx = 0;
    for (Iter it = list_iter(ctype->fields->list); !iter_end(it); idx++) {
        DictEntry *e = iter_next(&it);
        if (!strcmp(e->key, name))
            return idx;
    }
    return -1;
}

static Ast *read_decl_struct_init(Ctype *ctype)
{
    Token tok = read_token();
    if (!is_punct(tok, '{'))
        error("Expected an initializer struct for %s, but got %s",
              ctype_to_string(ctype), token_to_string(tok));
    List *initlist = init_empty_struct_init(ctype);
    Iter it = list_iter(initlist);
    int idx = 0;
    while (1) {
        Token tok = read_token();
        if (is_punct(tok, '}')) break;
        unget_token(tok);

        // 检查是否为指定初始化器 .field = value
        if(is_punct(tok, '.')) {
            read_token(); // 消费 '.'
            tok = read_token();
            if(get_ttype(tok) != TTYPE_IDENT)
                error("Expected identifier for struct: %s, but got: %s", ctype_to_string(ctype), token_to_string(tok));
            idx = struct_field_index(ctype, get_ident(tok));
            expect('=');
            // 获取该字段的类型，用于可能的嵌套初始化
            Iter field_it = list_iter(ctype->fields->list);
            Ctype *field_type = NULL;
            for (int i = 0; i <= idx && !iter_end(field_it); i++) {
                DictEntry *e = iter_next(&field_it);
                if (i == idx) field_type = dict_get(ctype->fields, e->key);
            }
            // 根据字段类型选择合适的初始化读取方式
            Ast *var;
            if (field_type && field_type->type == CTYPE_STRUCT) {
                var = read_decl_struct_init(field_type);
            } else if (field_type && field_type->type == CTYPE_ARRAY) {
                var = read_decl_array_init_recurse(field_type);
            } else {
                var = read_expr();
            }
            list_set(initlist, idx, var);
            tok = read_token();
        } else {
            // 顺序初始化
            if(iter_end(it))
                error("Expected value for struct: %s, out of range", ctype_to_string(ctype));
            // 获取当前字段的类型
            Iter field_it = list_iter(ctype->fields->list);
            Ctype *field_type = NULL;
            int current_idx = 0;
            for (; !iter_end(field_it) && current_idx <= idx; current_idx++) {
                DictEntry *e = iter_next(&field_it);
                if (current_idx == idx) field_type = dict_get(ctype->fields, e->key);
            }
            // 根据字段类型选择合适的初始化读取方式
            Ast *v;
            if (field_type && field_type->type == CTYPE_STRUCT) {
                v = read_decl_struct_init(field_type);
            } else if (field_type && field_type->type == CTYPE_ARRAY) {
                v = read_decl_array_init_recurse(field_type);
            } else {
                Token t = read_token();
                unget_token(t);
                v = read_expr();
            }
            list_set(initlist, idx, v);
            iter_next(&it);
            idx++;
            tok = read_token();
            if(iter_end(it) && !is_punct(tok, '}') && !is_punct(tok, ','))
                error("Expected value for struct: %s, out of range", ctype_to_string(ctype));
        }

        if (!is_punct(tok, ',')) unget_token(tok);
    }

    return ast_struct_init(ctype, initlist);
}

static char *read_struct_union_enum_tag(void)
{
    Token tok = read_token();
    if (get_ttype(tok) == TTYPE_IDENT)
        return get_ident(tok);
    unget_token(tok);
    return NULL;
}

static Dict *read_struct_union_fields(bool is_struct_type)
{
    Dict *r = make_dict(NULL);
    expect('{');
    int bit_offset = 0;
    while (1) {
        if (!is_type_keyword(peek_token()))
            break;
        
        // 读取类型说明符
        Ctype *decl_base = read_decl_spec();
        /* 后续逗号分隔声明符的基类型: 去掉首个声明符上的指针层 */
        Ctype *plain_base = decl_base;
        while (plain_base && plain_base->type == CTYPE_PTR) plain_base = plain_base->ptr;
        Ctype *ctype = decl_base;
        int first_decl = 1;
        while (1) {
            if (!first_decl) {
                /* 逗号后: 先消费可选的 '*' 指针层 */
                ctype = plain_base;
                while (is_punct(peek_token(), '*')) {
                    read_token();
                    ctype = make_ptr_type(ctype);
                }
            }
            first_decl = 0;
            Token name = read_token();

            /* 匿名 struct/union (非递归): 无名成员透传到父层
             *   匿名 struct (0047-anonexport): 顺序布局
             *   匿名 union   (0051-inits):   成员共享同一偏移 (重叠) */
            if (is_punct(name, ';') && ctype->type == CTYPE_STRUCT) {
                Dict *inner = ctype->fields;
                int ugid = ctype->is_union ? -(++anon_union_group_seq) : 0;
                if (inner) {
                    for (Iter fi = list_iter(inner->list); !iter_end(fi);) {
                        DictEntry *e = iter_next(&fi);
                        Ctype *field = dict_get(inner, e->key);
                        if (field) {
                            Ctype *fcopy = malloc(sizeof(Ctype));
                            memcpy(fcopy, field, sizeof(Ctype));
                            if (ctype->is_union) {
                                fcopy->offset = 0;
                                fcopy->bit_offset = ugid;
                            }
                            dict_put(r, e->key, fcopy);
                        }
                    }
                }
                bit_offset += ctype->size;
                break;  /* 匿名成员以 ';' 结束, 无后续逗号 */
            }

            // 检查是否是函数指针语法: type (*name)(params)
            if (is_punct(name, '(')) {
                Token next_tok = read_token();
                if (is_punct(next_tok, '*')) {
                    name = read_token();
                    if (get_ttype(name) != TTYPE_IDENT)
                        error("Identifier expected in function pointer, but got %s", token_to_string(name));
                    expect(')');
                    expect('(');
                    read_func_ptr_params();
                    ctype = make_ptr_type(ctype);
                } else {
                    unget_token(next_tok);
                    error("Identifier expected, but got %s", token_to_string(name));
                }
            } else if (get_ttype(name) != TTYPE_IDENT) {
                error("Identifier expected, but got %s", token_to_string(name));
            }

            // 读取数组维度
            ctype = read_array_dimensions(ctype);

            int bit_size = 0;
            Token tok = peek_token();
            if (is_struct_type && is_punct(tok, ':')) {
                read_token();
                Ast* bit_ast = read_expr();
                if (!is_inttype(bit_ast->ctype))
                    error("Bit field need int type, but got %s", ctype_to_string(bit_ast->ctype));
                bit_size = eval_intexpr(bit_ast);
            }

            dict_put(r, get_ident(name), make_struct_field_type(ctype, 0, bit_offset, bit_size));
            bit_offset += bit_size;

            if (is_punct(peek_token(), ',')) {
                read_token();
                continue;
            }
            expect(';');
            break;
        }
    }
    expect('}');
    return r;
}

static Ctype *read_union_def(void)
{
    char *tag = read_struct_union_enum_tag();
    Ctype *ctype = dict_get(union_defs, tag);
    if (ctype)
        return ctype;
    Dict *fields = read_struct_union_fields(false);
    int maxsize = 0;
    for (Iter i = list_iter(dict_values(fields)); !iter_end(i);) {
        Ctype *fieldtype = iter_next(&i);
        maxsize = (maxsize < fieldtype->size) ? fieldtype->size : maxsize;
    }
    Ctype *r = make_struct_type(fields, maxsize, true);
    if (tag)
        dict_put(union_defs, tag, r);
    return r;
}

static Ctype *read_struct_def(void)
{
    char *tag = read_struct_union_enum_tag();
    Ctype *ctype = tag ? dict_get(struct_defs, tag) : NULL;
    if (ctype) {
        /* 如果已注册的类型已有字段（完整类型），直接返回 */
        /* 如果是前向声明（没有字段），也直接返回占位符（字段后续填充） */
        Token next = peek_token();
        if (!is_punct(next, '{'))
            return ctype; /* 纯引用：struct S x; 或 struct S *p; */
        /* 否则是重新定义，继续解析字段（不报错，允许完成不完整类型） */
    }

    /* 如果没有 '{' 则是前向声明 struct T; 注册占位符 */
    Token next = peek_token();
    if (!is_punct(next, '{')) {
        /* 前向声明：创建不完整类型占位符 */
        if (tag && !ctype) {
            Ctype *fwd = malloc(sizeof(Ctype));
            memset(fwd, 0, sizeof(Ctype));
            fwd->type = CTYPE_STRUCT;
            fwd->fields = make_dict(NULL);
            fwd->size = 0;
            dict_put(struct_defs, tag, fwd);
            ctype = fwd;
        }
        if (!ctype)
            error("Type expected, but got %s", token_to_string(peek_token()));
        return ctype;
    }

    /* 在解析字段前，先注册占位符以支持自引用 */
    Ctype *placeholder = NULL;
    if (tag) {
        if (!ctype) {
            placeholder = malloc(sizeof(Ctype));
            memset(placeholder, 0, sizeof(Ctype));
            placeholder->type = CTYPE_STRUCT;
            placeholder->fields = make_dict(NULL);
            placeholder->size = 0;
            dict_put(struct_defs, tag, placeholder);
        } else {
            placeholder = ctype; /* 可能是前向声明的占位符 */
        }
    }

    Dict *fields = read_struct_union_fields(true);
    int offset = 0;
    Iter i = list_iter(dict_values(fields));
    Ctype *fieldtype = NULL;
    int cur_gid = 0;      /* 当前匿名 union 组号 (0 = 无) */
    int union_max = 0;
    for (; !iter_end(i);) {
        fieldtype = iter_next(&i);
        /* 匿名 union 成员: bit_offset<0, 组号 = -(bit_offset);
         * 同组共享当前 offset (重叠), 组结束按最大成员推进 (0047/0051) */
        int gid = (fieldtype->bit_offset < 0) ? -(fieldtype->bit_offset) : 0;
        if (gid != 0) {
            if (cur_gid != gid) {
                if (cur_gid) offset += union_max;
                union_max = 0;
                int sz = (fieldtype->size < MAX_ALIGN) ? fieldtype->size : MAX_ALIGN;
                if (sz > 0 && offset % sz != 0)
                    offset += sz - offset % sz;
                cur_gid = gid;
            }
            fieldtype->offset = offset;
            if (fieldtype->size > union_max) union_max = fieldtype->size;
            continue;
        }
        if (cur_gid) { offset += union_max; union_max = 0; cur_gid = 0; }
        int size = (fieldtype->size < MAX_ALIGN) ? fieldtype->size : MAX_ALIGN;
        if (fieldtype->type != CTYPE_STRUCT && fieldtype->type != CTYPE_ARRAY) {
            if (size > 0 && offset % size != 0)
                offset += size - offset % size;
        }
        fieldtype->offset = offset;
        offset += fieldtype->size;
    }
    if (cur_gid) offset += union_max;
    if (fieldtype && fieldtype->bit_size) {
        offset = (fieldtype->bit_offset+fieldtype->bit_size)/8;
        if((fieldtype->bit_offset+fieldtype->bit_size)%8) offset++;
    }

    if (placeholder) {
        /* 原地更新占位符，使所有持有该指针的自引用都能正确看到字段 */
        placeholder->fields = fields;
        placeholder->size = offset;
        return placeholder;
    }

    Ctype *r = make_struct_type(fields, offset, false);
    return r;
}

static bool get_enum_val(char* key, int* val) {
    for (Iter i = list_iter(enum_defs->list); !iter_end(i);) {
        DictEntry *e = iter_next(&i);
        Ctype *type = e->val;
        int *v = dict_get(type->fields, key);
        if (v) {
            *val = *v;  
            return true;
        }
    }
    return false;
}

static Dict *read_enum_fields(void) 
{
    Dict *r = make_dict(NULL);
    expect('{');
    int cnt = 0;
    while (1) {
        Token name = read_token();
        if(is_punct(name, '}')) {
            unget_token(name);
            break;
        }

        if(get_ttype(name) != TTYPE_IDENT) 
            error("Enum need identify, but got %s", token_to_string(name));
        
        Token tok = read_token(); 
        if(is_punct(tok, '=')) {
            tok = read_token();
            char *number = get_number(tok);
            if (is_int_token(number))   cnt = atoi(number);
            else                        error("Enum need int type: %s", token_to_string(tok));
        }else {
            unget_token(tok);
        }

        int *enum_val = malloc(sizeof(int));
        *enum_val = cnt;
        dict_put(r, get_ident(name), enum_val);
        
        cnt++;
        tok = peek_token(); 
        if(is_punct(tok, '}')) break;

        expect(',');
    }
    expect('}');
    return r;
}

static Ctype *read_enum_def(void)
{
    char *tag = read_struct_union_enum_tag();
    Ctype *ctype = dict_get(enum_defs, tag);
    if (ctype) 
        return ctype;

    Dict *fields = read_enum_fields();
    Ctype *r = make_enum_type(fields);
    if (tag)
        dict_put(enum_defs, tag, r);
    return r;
}

static int read_decl_ctype_attr(Token tok, int *attr_out) {
    if(get_ttype(tok) != TTYPE_IDENT) return 0;

    union { CtypeAttr c_attr; int i_attr; }attr = {0};
    
    if(is_ident(tok, "const"))          { attr.c_attr.ctype_const = 1; }
    else if(is_ident(tok, "volatile"))  { attr.c_attr.ctype_volatile = 1; }
    else if (is_ident(tok, "restrict")) { attr.c_attr.ctype_restrict = 1; }
    else if (is_ident(tok, "static"))   { attr.c_attr.ctype_static = 1; }
    else if (is_ident(tok, "extern"))   { attr.c_attr.ctype_extern = 1; }
    else if (is_ident(tok, "unsigned")) { attr.c_attr.ctype_unsigned = 1; }
    else if (is_ident(tok, "signed"))   { return 1; /* 默认有符号: 消费关键字 */ }
    else if (is_ident(tok, "register")) { attr.c_attr.ctype_register = 1; }
    else if (is_ident(tok, "typedef"))  { attr.c_attr.ctype_typedef = 1; }
    else if (is_ident(tok, "inline"))   { attr.c_attr.ctype_inline = 1; }
    else if (is_ident(tok, "noreturn")) { attr.c_attr.ctype_noreturn = 1; }

    /* mcs51单片机专用 */
    else if (is_ident(tok, "data"))     { attr.c_attr.ctype_data = 1; }
    else if (is_ident(tok, "idata"))    { attr.c_attr.ctype_data = 2; }
    else if (is_ident(tok, "pdata"))    { attr.c_attr.ctype_data = 3; }
    else if (is_ident(tok, "xdata"))    { attr.c_attr.ctype_data = 4; }
    else if (is_ident(tok, "edata"))    { attr.c_attr.ctype_data = 5; }
    else if (is_ident(tok, "code"))     { attr.c_attr.ctype_data = 6; }
    else if (is_ident(tok, "far"))      { attr.c_attr.ctype_data = 7; }
    *attr_out |= attr.i_attr;
    return attr.i_attr;
}

static Ctype *read_decl_spec(void)
{
    Token tok = read_token();
    int attr = 0;
    while(read_decl_ctype_attr(tok, &attr)) tok = read_token();
       
    Ctype *ctype =
        is_ident(tok, "struct") ? read_struct_def() : 
        is_ident(tok, "union") ? read_union_def() : 
        is_ident(tok, "enum") ? read_enum_def() : get_ctype(tok);

    /* long long → 按 long (32 位) 处理 (0083/84-longlong, C251 无 64 位) */
    if (ctype == ctype_long) {
        Token next = peek_token();
        if (is_ident(next, "long")) {
            read_token();  /* 消费第二个 long */
            /* ctype 保持 ctype_long (32 位): c251/c51 无 64 位, long long 按 32 位处理 */
            static int longlong_warned = 0;
            if (!longlong_warned) {
                longlong_warned = 1;
                fprintf(stderr, "warning: 'long long' treated as 32-bit 'long' (no 64-bit support)\n");
            }
        }
    }

    if (!ctype && get_ttype(tok) == TTYPE_IDENT && !get_attr(attr).ctype_typedef) 
        ctype = dict_get(typedefenv, get_ident(tok));

    if (!ctype) {
        /* 隐式 int 返回类型 (C89): main() { } 无类型声明时默认 int。
         * tok 是标识符且非 typedef → 默认 int (0026-implicitret) */
        if (get_ttype(tok) == TTYPE_IDENT && !dict_get(typedefenv, get_ident(tok))) {
            unget_token(tok);
            ctype = clone_ctype_with_attr(ctype_int, attr);
        } else {
            error("Type expected, but got %s", token_to_string(tok));
        }
    }
        
    while (1) {
        tok = read_token();
        if (!is_punct(tok, '*')) {
            while(read_decl_ctype_attr(tok, &attr)) tok = read_token();
            /* 属性循环可能消费到紧随属性的 '*' (如 `volatile *`/`far *`)：
             * 此时 tok 已是 '*'（已读出未 unget），直接进指针层，避免上层 expect(')')
             * 遇到未消费的 '*' 报错 (77_far_mem cast 解析)。 */
            if (is_punct(tok, '*')) {
                if (attr) ctype = clone_ctype_with_attr(ctype, attr);
                ctype = make_ptr_type(ctype);
                attr = 0;
                continue;
            }
            unget_token(tok);
            /* attr 为 0 时: 指针类型保留自身空间属性 (far/xdata 等, 否则
             * 77_far_mem 的 far 指针退化为 16 位指针); 其他类型仍按原逻辑清零。 */
            if (attr) return clone_ctype_with_attr(ctype, attr);
            if (ctype && ctype->type == CTYPE_PTR && get_attr(ctype->attr).ctype_data)
                return ctype;
            return clone_ctype_with_attr(ctype, 0);
        }
        /* C 语义: `unsigned char *` 的限定符修饰【被指向类型】。
         * 下推累积属性 (unsigned/volatile/far 等) 到 ctype, 指针类型继承。
         * 否则解引用 *p 的类型是 signed char (77_far_mem u8 读写回错)。 */
        if (attr) ctype = clone_ctype_with_attr(ctype, attr);
        ctype = make_ptr_type(ctype);
        attr = 0;
    }
}

static Ast *read_decl_init_val(Ast *var, bool consume_semicolon)
{
    if (var->ctype->type == CTYPE_ARRAY) {
        Ast *init = read_decl_array_init_recurse(var->ctype);
        int len = (init->type == AST_STRING) ? strlen(init->sval) + 1
                                             : list_len(init->arrayinit);
        if (var->ctype->len == -1) {
            var->ctype->len = len;
            var->ctype->size = len * var->ctype->ptr->size;
        } else if (var->ctype->len != len) {
            error("Invalid array initializer: expected %d items but got %d",
                  var->ctype->len, len);
        }
        if (consume_semicolon) expect(';');
        if (var->type == AST_GVAR) var->ginit = init;
        return ast_decl(var, init);
    } else if(var->ctype->type == CTYPE_STRUCT) {
        Ast *init;
        Token t = peek_token();
        if (is_punct(t, '{')) {
            init = read_decl_struct_init(var->ctype);
        } else {
            /* 结构体整体拷贝初始化: struct S y = x; / struct S y = f(); */
            init = read_expr();
            if (!init->ctype || init->ctype->type != CTYPE_STRUCT)
                error("Incompatible struct initializer: %s", token_to_string(t));
        }
        if (consume_semicolon) expect(';');
        if (var->type == AST_GVAR) var->ginit = init;
        return ast_decl(var, init);
    } else if(var->ctype->type == CTYPE_PTR) {
        Ast *init = read_expr();
        if (consume_semicolon) expect(';');
        if(init->type == AST_ADDR) return ast_decl(var, init);
        
        // 允许数组名直接赋值给指针（数组退化为指向首元素的指针）
        if(init->ctype->type == CTYPE_ARRAY) {
            // 将数组类型转换为指针类型。注意: 不能就地修改 init->ctype——
            // 若 init 是全局变量节点（如 `int *p = g_arr;` 中 g_arr 的 AST_GVAR
            // 直接取自 globalenv），就地降级会破坏 g_arr 的声明类型
            // （数组→指针, size 10→2, 初始化丢失）。克隆节点再降级。
            Ast *decayed = malloc(sizeof(Ast));
            *decayed = *init;
            decayed->ctype = make_ptr_type(init->ctype->ptr);
            return ast_decl(var, decayed);
        }
        
        // 允许函数名赋值给函数指针
        if(init->type == AST_FUNC_DECL || init->type == AST_FUNC_DEF) {
            // 函数名作为指针，使用函数标签作为地址
            return ast_decl(var, init);
        }

        // FIXME: 注意这里直接填地址有危险, 不建议这么做, 程序可能会飞, 后期将这部分限制住????
        // 常量折叠结果被丢弃 (死代码), 且对含 LVAR/数组衰减的 binop
        // (如 `unsigned char *f = fmt + 1;`) 会递归 eval_intexpr 报错。
        // 全局指针初始化的整型常量折叠由 SSA 层完成 (ginit 保持原始 AST)。
        // 直接移除：消除崩溃路径, 无语义变化。
        if (var->type == AST_GVAR) var->ginit = init;
        return ast_decl(var, init);
    }

    Ast *init = read_expr();
    if (consume_semicolon) expect(';');

    if (var->type == AST_GVAR) {
        if (is_inttype(var->ctype)) {
            CtypeAttr a = get_attr(var->ctype->attr);
            if (!(var->ctype->type == CTYPE_BOOL && a.ctype_register)) {
                init = ast_inttype(ctype_int, eval_intexpr(init));
            }
        } else {
            init = ast_double(eval_floatexpr(init));
        }
        var->ginit = init;
    }

    if (init->type == AST_LITERAL && is_inttype(init->ctype) && is_inttype(var->ctype))
        init->ctype = var->ctype;

    return ast_decl(var, init);
}

// 读取函数指针参数列表并跳过
static void read_func_ptr_params(void)
{
    // 读取参数列表，只处理到匹配的 ')'
    int depth = 1;
    while (depth > 0) {
        Token t = read_token();
        if (is_punct(t, '('))
            depth++;
        else if (is_punct(t, ')'))
            depth--;
        else if (get_ttype(t) == TTYPE_NULL)
            error("Unexpected end of input in function pointer declaration");
    }
}

static Ctype *read_array_dimensions_int(Ctype *basetype)
{
    Token tok = read_token();
    if (!is_punct(tok, '[')) {
        unget_token(tok);
        return NULL;
    }
    int dim = -1;
    if (!is_punct(peek_token(), ']')) {
        Ast *size = read_expr();
        dim = eval_intexpr(size);
    }
    expect(']');
    Ctype *sub = read_array_dimensions_int(basetype);
    if (sub) {
        if (sub->len == -1 && dim == -1)
            error("Array size is not specified");
        return make_array_type(sub, dim);
    }
    return make_array_type(basetype, dim);
}

static Ctype *read_array_dimensions(Ctype *basetype)
{
    Ctype *ctype = read_array_dimensions_int(basetype);
    return ctype ? ctype : basetype;
}

static Ast *read_decl_init(Ast *var)
{
    Token tok = read_token();
    if (is_punct(tok, '='))
        return read_decl_init_val(var, true);
    if (var->ctype->len == -1)
        error("Missing array initializer");
    unget_token(tok);
    expect(';');
    return ast_decl(var, NULL);
}


static Ctype *read_decl_int(Token *name)
{
    Ctype *ctype = read_decl_spec();
    *name = read_token();
    
    // 检查是否是函数指针语法: type (*name)(params)
    if (is_punct(*name, '(')) {
        Token next_tok = read_token();
        if (is_punct(next_tok, '*')) {
            // 函数指针: type (*name)(params)
            *name = read_token();
            if (get_ttype((*name)) != TTYPE_IDENT)
                error("Identifier expected in function pointer, but got %s", token_to_string((*name)));
            expect(')');
            expect('(');
            // 读取参数列表
            read_func_ptr_params();
            // 创建函数指针类型：作为指向函数的指针
            // 这里我们使用普通指针类型，运行时通过名称调用
            return make_ptr_type(ctype);
        } else {
            // 不是函数指针，回退token
            unget_token(next_tok);
            // 继续正常处理，但此时*name是'('
            error("Identifier expected, but got %s", token_to_string(*name));
        }
    }
    
    if (get_ttype((*name)) != TTYPE_IDENT)
        error("Identifier expected, but got %s", token_to_string(*name));
    return read_array_dimensions(ctype);
}

// 读取单个变量的初始化（不处理分号，由上层统一处理）
static Ast *read_decl_init_single(Ast *var)
{
    Token tok = read_token();
    if (is_punct(tok, '='))
        return read_decl_init_val(var, false);
    if (var->ctype->len == -1)
        error("Missing array initializer");
    unget_token(tok);
    return ast_decl(var, NULL);
}

static Ast *read_global_decl_multi(Ctype *ctype, char *first_ident)
{
    List *decls = make_list();
    /* 基类型 = 剥掉 read_decl_spec 已消费的(第一个变量的)指针层 */
    Ctype *base_ctype = ctype;
    while (base_ctype && base_ctype->type == CTYPE_PTR)
        base_ctype = base_ctype->ptr;
    char *ident = first_ident;
    Ctype *ident_ctype = ctype;

    while (1) {
        Ctype *var_ctype = read_array_dimensions(ident_ctype);
        Ast *var = ast_gvar(var_ctype, ident, false);
        Ast *decl = read_decl_init_single(var);
        list_push(decls, decl);

        Token tok = read_token();
        if (is_punct(tok, ';'))
            break;
        if (!is_punct(tok, ','))
            error("Comma expected, but got %s", token_to_string(tok));

        /* 下一个变量名前可能有 * (指针修饰符) */
        Ctype *next_ctype = base_ctype;
        Token next = read_token();
        while (is_punct(next, '*')) {
            next_ctype = make_ptr_type(next_ctype);
            next = read_token();
        }
        if (get_ttype(next) != TTYPE_IDENT)
            error("Identifier expected, but got %s", token_to_string(next));
        ident_ctype = next_ctype;
        ident = get_ident(next);
    }

    if (list_len(decls) == 1)
        return list_get(decls, 0);
    return ast_compound_stmt(decls);
}

// 读取逗号分隔的多个变量声明
static Ast *read_decl_multi(Ctype *ctype, Token first_name)
{
    List *decls = make_list();
    /* 基类型 = 剥掉 read_decl_spec 已消费的(第一个变量的)指针层,
     * 使 `T *x, *y` / `T *x, y` 中每个变量独立计算指针深度,
     * 避免 `*y` 在已有指针的基类型上重复嵌套。 */
    Ctype *base_ctype = ctype;
    int first_ptr_depth = 0;
    while (base_ctype && base_ctype->type == CTYPE_PTR && first_ptr_depth < 4) {
        base_ctype = base_ctype->ptr;
        first_ptr_depth++;
    }
    /* 前端把 const/volatile 限定符放在指针节点上; 剥指针时传回基类型,
     * 使 `const char *x, *y` 的 y 也带 const */
    if (first_ptr_depth > 0 && base_ctype) {
        union { CtypeAttr c_attr; int i_attr; } ba_u = {0}, ca_u = {0}, nb_u = {0};
        ba_u.i_attr = base_ctype->attr;
        ca_u.i_attr = ctype->attr;
        nb_u.i_attr = ba_u.i_attr;
        if ((ca_u.c_attr.ctype_const) && !(nb_u.c_attr.ctype_const))
            nb_u.c_attr.ctype_const = 1;   /* const */
        if ((ca_u.c_attr.ctype_volatile) && !(nb_u.c_attr.ctype_volatile))
            nb_u.c_attr.ctype_volatile = 1; /* volatile */
        if (nb_u.i_attr != ba_u.i_attr)
            base_ctype = clone_ctype_with_attr(base_ctype, nb_u.i_attr);
    }
    Token varname = first_name;
    Ctype *var_base = ctype;   /* 第一个变量: 用 read_decl_spec 的完整类型 */

    /* Detect static local variable: ctype_static==1 inside a function scope */
    bool is_static_local = localenv && get_attr(ctype->attr).ctype_static;
    
    while (1) {
        if (ctype->type == CTYPE_VOID)
            error("Storage size of '%s' is not known", token_to_string(varname));
        if (have_redefine_var(get_ident(varname)))
            error("Fuction redefine local val: %s", token_to_string(varname));
        
        Ctype *var_ctype = read_array_dimensions(var_base);

        Ast *var;
        if (is_static_local) {
            /* Static local variable: allocate as a global (persistent storage),
             * but register under original name in localenv for local scope lookup.
             * Use a unique internal name to avoid collisions across functions. */
            char namebuf[128];
            snprintf(namebuf, sizeof(namebuf), "__sloc_%d", labelseq++);
            char *gname = strdup(namebuf);
            var = ast_gvar(var_ctype, gname, false);
            var->varname = gname;  /* use unique name for global storage */
            /* Also register under original name in localenv */
            dict_put(localenv, get_ident(varname), var);
        } else {
            var = ast_lvar(var_ctype, get_ident(varname));
        }

        Ast *decl = read_decl_init_single(var);
        list_push(decls, decl);
        
        Token tok = read_token();
        if (!is_punct(tok, ',')) {
            unget_token(tok);
            break;
        }
        
        /* 下一个变量名前可能有 * (指针修饰符) */
        Ctype *next_ctype = base_ctype;
        varname = read_token();
        while (is_punct(varname, '*')) {
            next_ctype = make_ptr_type(next_ctype);
            varname = read_token();
        }
        var_base = next_ctype;
        if (get_ttype(varname) != TTYPE_IDENT)
            error("Identifier expected, but got %s", token_to_string(varname));
    }
    
    expect(';');
    
    if (list_len(decls) == 1)
        return list_get(decls, 0);
    
    // 返回复合声明语句
    return ast_compound_stmt(decls);
}

static Ast *read_decl(void)
{
    Ctype *ctype = read_decl_spec();
    Token varname = read_token();

    /* 仅类型声明（如 struct T; / enum E;） */
    if (is_punct(varname, ';')) {
        return ast_compound_stmt(make_list());
    }
    
    // 检查是否是函数指针语法: type (*name)(params)
    if (is_punct(varname, '(')) {
        Token next_tok = read_token();
        if (is_punct(next_tok, '*')) {
            // 函数指针: type (*name)(params)
            varname = read_token();
            if (get_ttype(varname) != TTYPE_IDENT)
                error("Identifier expected in function pointer, but got %s", token_to_string(varname));
            expect(')');
            expect('(');
            // 读取参数列表
            read_func_ptr_params();
            // 创建函数指针类型
            ctype = make_ptr_type(ctype);
            return read_decl_multi(ctype, varname);
        } else {
            unget_token(next_tok);
            error("Identifier expected, but got %s", token_to_string(varname));
        }
    }
    
    if (get_ttype(varname) != TTYPE_IDENT)
        error("Identifier expected, but got %s", token_to_string(varname));
    return read_decl_multi(ctype, varname);
}

static Ast *read_if_stmt(void)
{
    expect('(');
    Ast *cond = read_expr();
    expect(')');
    Ast *then = read_stmt();

    Token tok = read_token();
    if (get_ttype(tok) != TTYPE_IDENT || strcmp(get_ident(tok), "else")) {
        unget_token(tok);
        return ast_if(cond, then, NULL);
    }

    tok = read_token();
    if (get_ttype(tok) == TTYPE_IDENT && strcmp(get_ident(tok), "if") == 0) {
        Ast *els = read_if_stmt();
        return ast_if(cond, then, els);
    } else {
        unget_token(tok);
        Ast *els = read_stmt();
        return ast_if(cond, then, els);
    }
}

static Ast *read_switch_stmt(void)
{
    expect('(');
    Ast *ctrl = read_expr();
    expect(')');

    SwitchParseCtx ctx = {0};
    ctx.seen = make_dict(NULL);
    ctx.cases = make_list();
    ctx.default_label = NULL;
    ctx.parent = switch_ctx;
    switch_ctx = &ctx;

    Ast *body = read_stmt();

    switch_ctx = ctx.parent;
    return ast_switch(ctrl, ctx.cases, body, ctx.default_label);
}

static Ast *read_switch_case_stmt(void)
{
    SwitchParseCtx *ctx = current_switch_ctx();
    if (!ctx) error("case label not within switch");

    long low = eval_intexpr(read_expr());
    long high = low;

    Token tok = peek_token();
    if (is_punct(tok, PUNCT_ELLIPSIS)) {
        read_token();
        high = eval_intexpr(read_expr());
        if (high < low)
            error("case range end (%ld) < start (%ld)", high, low);
    }

    switch_ctx_record_case(ctx, low, high);
    expect(':');

    char *label = make_label();
    list_push(ctx->cases, make_switch_case(low, high, NULL, label));

    List *stmts = make_list();
    list_push(stmts, ast_label(label));
    Ast *stmt = read_stmt();
    if (stmt)
        list_push(stmts, stmt);
    return ast_compound_stmt(stmts);
}

static Ast *read_switch_default_stmt(void)
{
    SwitchParseCtx *ctx = current_switch_ctx();
    if (!ctx) error("default label not within switch");
    if (ctx->default_label) error("multiple default labels");

    expect(':');
    ctx->default_label = make_label();

    List *stmts = make_list();
    list_push(stmts, ast_label(ctx->default_label));
    Ast *stmt = read_stmt();
    if (stmt)
        list_push(stmts, stmt);
    return ast_compound_stmt(stmts);
}


static Ast *read_opt_decl_or_stmt(void)
{
    Token tok = read_token();
    if (is_punct(tok, ';'))
        return NULL;
    unget_token(tok);
    return read_decl_or_stmt();
}

static Ast *read_opt_expr(void)
{
    Token tok = read_token();
    if (is_punct(tok, ';'))
        return NULL;
    unget_token(tok);
    Ast *r = read_expr();
    expect(';');
    return r;
}

static Ast *read_for_stmt(void)
{
    expect('(');
    localenv = make_dict(localenv);
    Ast *init = read_opt_decl_or_stmt();
    Ast *cond = read_opt_expr();
    Ast *step = is_punct(peek_token(), ')') ? NULL : read_expr();
    expect(')');
    Ast *body = read_stmt();
    localenv = dict_parent(localenv);
    return ast_for(init, cond, step, body);
}

static Ast *read_while_stmt(void)
{
    expect('(');
    Ast *cond = read_expr();          
    expect(')');                      
    Ast *body = read_stmt();          
    return ast_while(cond, body);     
}

static Ast *read_dowhile_stmt(void)
{
    Ast *body = read_stmt(); 
    Token tok = read_token();
    if(!is_ident(tok, "while"))
        error("Do while need while, but got %s", token_to_string(tok));
    expect('(');
    Ast *cond = read_expr();   
    expect(')');
    expect(';');             
    return ast_dowhile(cond, body);
}

static Ast *read_goto_stmt(void) 
{
    Token tok = read_token();
    if(get_ttype(tok) != TTYPE_IDENT)
        error("Goto need a identify, but got %s", token_to_string(tok));

    // FIXME: 应该需要检查一下是否存在标签
    expect(';'); 
    return ast_goto(get_ident(tok));
}

static Ast *read_break_stmt(void)
{
    expect(';');
    return ast_break();
}

static Ast *read_continue_stmt(void)
{
    expect(';');
    return ast_continue();
}

static Ast *read_return_stmt(void)
{
    Ast *retval = read_expr();
    expect(';');
    return ast_return(retval);
}

static bool is_first = true;
static Ast *read_stmt(void)
{
    Token tok = peek_token();  
    if (current_switch_ctx()) {
        if (is_ident(tok, "case")) { read_token(); return read_switch_case_stmt(); }
        if (is_ident(tok, "default")) { read_token(); return read_switch_default_stmt(); }
    }
    if(!is_first) {
        if (is_ident(tok, "continue"))  { read_token(); return read_continue_stmt(); } 
        if (is_ident(tok, "break"))     { read_token(); return read_break_stmt(); }
    }
    is_first = false;

    // null statement: ';'
    if (is_punct(tok, ';')) {
        read_token();
        return ast_compound_stmt(make_list());
    }

    if (is_ident(tok, "if"))     { read_token(); return read_if_stmt(); }
    if (is_ident(tok, "switch")) { read_token(); return read_switch_stmt(); }
    if (is_ident(tok, "for"))    { read_token(); return read_for_stmt(); }
    if (is_ident(tok, "while"))  { read_token(); return read_while_stmt(); }
    if (is_ident(tok, "do"))     { read_token(); return read_dowhile_stmt(); }
    if (is_ident(tok, "return")) { read_token(); return read_return_stmt(); }
    if (is_ident(tok, "goto"))   { read_token(); return read_goto_stmt(); }
    if (is_punct(tok, '{'))      { read_token(); return read_compound_stmt(); }

    if (is_ident(tok, "__asm__") || is_ident(tok, "__asm")) {
        read_token();
        return read_asm_stmt();
    }

    Ast *r = read_expr();
    if(r->type != AST_LABEL) expect(';');
    return r;
}

static Ast *read_decl_or_stmt(void)
{
    Token tok = peek_token();
    if (get_ttype(tok) == TTYPE_NULL)
        return NULL;
    
    return is_type_keyword(tok) ? read_decl() : read_stmt();
}

static Ast *read_compound_stmt(void)
{
    localenv = make_dict(localenv);
    struct_defs = make_dict(struct_defs);
    union_defs = make_dict(union_defs);
    List *list = make_list();
    while (1) {
        Token tok = read_token();
        if (is_punct(tok, '}'))
            break;
        unget_token(tok);

        Ast *stmt = read_decl_or_stmt();

        if (stmt)
            list_push(list, stmt);
        if (!stmt)
            break;
    }
    localenv = dict_parent(localenv);
    struct_defs = dict_parent(struct_defs);
    union_defs = dict_parent(union_defs);
    return ast_compound_stmt(list);
}

static int last_params_variadic = 0;

static List *read_params(void)
{
    List *params = make_list();
    static int anon_param_seq = 0;
    last_params_variadic = 0;
    Token tok = read_token();

    if (is_punct(tok, PUNCT_ELLIPSIS)) {
        last_params_variadic = 1;
        expect(')');
        return params;
    }
    if (is_punct(tok, ')'))
        return params;
    unget_token(tok);
    while (1) {
        if (is_punct(peek_token(), PUNCT_ELLIPSIS)) {
            read_token();
            last_params_variadic = 1;
            expect(')');
            break;
        }
        Ctype *ctype = read_decl_spec();
        tok = read_token();
        
        // 检查是否是函数指针语法: type (*name)(params)
        if (is_punct(tok, '(')) {
            // 可能是函数指针，检查下一个token是否是 *
            Token next_tok = read_token();
            if (is_punct(next_tok, '*')) {
                // 读取函数指针名称
                Token name_tok = read_token();
                if (get_ttype(name_tok) != TTYPE_IDENT)
                    error("Identifier expected in function pointer, but got %s", token_to_string(name_tok));
                char *fn_name = get_ident(name_tok);
                expect(')');
                expect('(');
                // 读取函数指针的参数列表（忽略具体参数，只处理到右括号）
                int depth = 1;
                while (depth > 0) {
                    Token t = read_token();
                    if (is_punct(t, '('))
                        depth++;
                    else if (is_punct(t, ')'))
                        depth--;
                    else if (get_ttype(t) == TTYPE_NULL)
                        error("Unexpected end of input in function pointer declaration");
                }
                // 创建函数指针类型（作为普通指针处理）
                Ctype *fn_ptr_type = make_ptr_type(ctype);
                if(have_redefine_var(fn_name))
                    error("Function have redefined param: %s", fn_name);
                list_push(params, ast_lvar(fn_ptr_type, fn_name));
                
                tok = read_token();
                if (is_punct(tok, ')'))
                    return params;
                if (!is_punct(tok, ','))
                    error("Comma expected, but got %s", token_to_string(tok));
                continue;
            } else {
                // 不是函数指针，回退token
                unget_token(next_tok);
                unget_token(tok);
                tok = read_token();
            }
        }
        
        if (get_ttype(tok) != TTYPE_IDENT) {
            if(ctype->type == CTYPE_VOID && is_punct(tok, ')') && params->len == 0) {
                return params;
            } else if (is_punct(tok, ',') || is_punct(tok, ')')) {
                char anon_name[32];
                snprintf(anon_name, sizeof(anon_name), "__anon_param_%d", anon_param_seq++);
                list_push(params, ast_lvar(ctype, strdup(anon_name)));
                if (is_punct(tok, ')'))
                    return params;
                continue;
            } else  {
                error("Identifier expected, but got %s", token_to_string(tok));
            }
        }
            
        ctype = read_array_dimensions(ctype);
        if (ctype->type == CTYPE_ARRAY)
            ctype = make_ptr_type(ctype->ptr);
        if(have_redefine_var(get_ident(tok)))
            error("Function have redefined param: %s", token_to_string(tok));
        list_push(params, ast_lvar(ctype, get_ident(tok)));
        tok = read_token();
        if (is_punct(tok, ')'))
            return params;
        if (!is_punct(tok, ','))
            error("Comma expected, but got %s", token_to_string(tok));
    }
}

static Ast *ast_interrupt_def(Ctype *rettype, int int_id, int bank_id,
                               Ast *body, List *localvars, List *labels)
{
    Ast *r = malloc(sizeof(Ast));
    r->type = AST_INTERRUPT_DEF;
    r->ctype = rettype;
    r->interrupt_id = int_id;   // 使用专用字段
    r->bank_id = bank_id;
    r->body = body;
    r->localvars = localvars;
    r->labels = labels;
    return r;
}

static Ast *read_func_def(Ctype *rettype, char *fname)
{
    // 检测是否是 interrupt_func 特殊函数
    if (strcmp(fname, "interrupt_func") == 0) {
        expect('(');
        // 解析中断号 (常量表达式)
        Ast *id_ast = read_expr();
        int int_id = eval_intexpr(id_ast);
        expect(',');
        // 解析寄存器组号 (常量表达式)
        Ast *bank_ast = read_expr();
        int bank_id = eval_intexpr(bank_ast);
        expect(')');
        
        // 验证范围
        if (int_id < 0 || int_id > 7)
            error("Interrupt id must be 0-7, got %d", int_id);
        if (bank_id < 0 || bank_id > 3)
            error("Bank id must be 0-3, got %d", bank_id);
        
        // 读取函数体
        Token tok = read_token();
        if (!is_punct(tok, '{'))
            error("Expected '{' for interrupt function body");
        
        is_first = true;
        localenv = make_dict(globalenv);
        localenv = make_dict(localenv);
        localvars = make_list();
        labels = make_list();
        Ast *body = read_compound_stmt();
        
        Ast *r = ast_interrupt_def(rettype, int_id, bank_id, body, localvars, labels);
        
        localenv = dict_parent(dict_parent(localenv));
        localvars = NULL;
        labels = NULL;
        return r;
    }
    
    /* functionenv 仍以源码名索引 (TU 内引用与重定义检查); 写进 AST 的 fname
     * 对 file-scope static 加 TU 前缀, 使汇聚后的 IR 中符号唯一。 */
    const char *key_name = fname;
    if (rettype && get_attr(rettype->attr).ctype_static)
        fname = mangle_static_name(fname);
    if(have_redefine_func((char*)key_name))
        error("Redeclaration function: %s", key_name);
    
    expect('(');
    localenv = make_dict(globalenv);
    List *params = read_params();
    int fn_variadic = last_params_variadic;

    /* 8051/MCS-251 中断语法: void f(void) interrupt N [using M] { } — 参数后后缀 */
    int isr_id = -1;
    int bank_id = -1;
    Token nxt = peek_token();
    if (is_ident(nxt, "interrupt")) {
        read_token();
        Ast *id_ast = read_expr();
        isr_id = eval_intexpr(id_ast);
        /* 可选 using 寄存器组 */
        if (is_ident(peek_token(), "using")) {
            read_token();
            Ast *bank_ast = read_expr();
            bank_id = eval_intexpr(bank_ast);
            if (bank_id < 0 || bank_id > 3)
                error("Bank id must be 0-3, got %d", bank_id);
        }
    }

    Token tok = read_token();
    if(is_punct(tok, '{')) {
        is_first = true;
        /* 中断函数: 构建 AST_INTERRUPT_DEF 而非普通函数 */
        if (isr_id >= 0) {
            Ast *func_decl = ast_func_decl(rettype, fname, params);
                func_decl->is_variadic = fn_variadic;
            dict_put(functionenv, (char*)key_name, func_decl);
            localenv = make_dict(localenv);
            localvars = make_list();
            labels = make_list();
            Ast *body = read_compound_stmt();
            Ast *r = ast_interrupt_def(rettype, isr_id, bank_id, body, localvars, labels);
            localenv = dict_parent(localenv);
            localvars = NULL;
            labels = NULL;
            dict_put(functionenv, (char*)key_name, r);
            return r;
        }
        // 先创建函数声明并添加到符号表，支持递归调用
        Ast *func_decl = ast_func_decl(rettype, fname, params);
                func_decl->is_variadic = fn_variadic;
        dict_put(functionenv, (char*)key_name, func_decl);
        
        localenv = make_dict(localenv);
        localvars = make_list();
        labels = make_list();
        Ast *body = read_compound_stmt();
        Ast *r = ast_func_def(rettype, fname, params, body, localvars, labels);
        r->is_variadic = fn_variadic;
        localenv = dict_parent(localenv);
        localvars = NULL;
        labels = NULL;

        // 更新符号表中的函数定义
        dict_put(functionenv, (char*)key_name, r);
        return r;
    }else if (is_punct(tok, ';')) {
        Ast *r = ast_func_decl(rettype, fname, params);
        r->is_variadic = fn_variadic;
        dict_put(functionenv, (char*)key_name, r);
        return r;
    }

    return NULL;
}

static Ast *read_decl_or_func_def(void)
{
    Token tok = peek_token();
    if (get_ttype(tok) == TTYPE_NULL)
        return NULL;

    /* M3: sfr / sbit / bit 声明 (8051 扩展) — 在标准声明解析前拦截
     *   sfr P0 = 0x80;          → 特殊功能寄存器 (直接地址 8 位)
     *   sbit P1_0 = P1 ^ 0;     → 位 (sfr 地址 ^ 位号)
     *   bit g_bit = 0;          → 位变量
     * 这些不是标准 C 类型, 需特殊处理: 声明注册到 globalenv,
     * Ctype 用 ctype_register 标记 + bit_offset 存 sfr 地址 + bit_size 存位号。 */
    if (is_ident(tok, "sfr") || is_ident(tok, "sbit") || is_ident(tok, "bit")) {
        int kind = is_ident(tok, "sfr") ? 1 : (is_ident(tok, "sbit") ? 2 : 3);
        read_token();  /* 消费 sfr/sbit/bit */
        Token name_tok = read_token();
        if (get_ttype(name_tok) != TTYPE_IDENT)
            error("Identifier expected after %s", kind == 1 ? "sfr" : (kind == 2 ? "sbit" : "bit"));
        char *name = get_ident(name_tok);
        Token eq = read_token();
        if (!is_punct(eq, '='))
            error("'=' expected in sfr/sbit/bit declaration");

        Ctype *t = malloc(sizeof(Ctype));
        memset(t, 0, sizeof(Ctype));
        t->type = CTYPE_INT;
        t->size = 1;
        t->attr = 0;
        {
            union { CtypeAttr a; int i; } u = {0};
            u.a.ctype_register = 1;   /* 标记 sfr/sbit/bit */
            u.a.ctype_unsigned = 1;   /* sfr 是 8 位无符号 (读回 MOVZ 零扩展) */
            u.a.ctype_volatile = 1;   /* sfr/sbit 是内存映射, 优化器不可删除/折叠访问 */
            t->attr = u.i;
        }

        if (kind == 1) {
            /* sfr name = 0x80: 地址 */
            Ast *addr_expr = read_expr();
            t->bit_offset = (int)eval_intexpr(addr_expr);  /* sfr 地址 */
            t->bit_size = -1;  /* 标记 sfr 整字节 (非 sbit) */
        } else if (kind == 2) {
            /* sbit name = SFR ^ N: 读 sfr 名 + ^ 位号 */
            Token sfr_tok = read_token();
            if (get_ttype(sfr_tok) != TTYPE_IDENT)
                error("Expected SFR name in sbit declaration");
            Ast *sfr_var = dict_get(globalenv, get_ident(sfr_tok));
            if (!sfr_var || !sfr_var->ctype)
                error("Unknown SFR in sbit: %s", get_ident(sfr_tok));
            t->bit_offset = sfr_var->ctype->bit_offset;  /* sfr 地址 */
            Token caret = read_token();
            if (!is_punct(caret, '^'))
                error("'^' expected in sbit declaration");
            Ast *bit_expr = read_expr();
            t->bit_size = (int)eval_intexpr(bit_expr);    /* 位号 */
        } else {
            /* bit name = 0/1: 位变量 */
            Ast *val_expr = read_expr();
            t->bit_offset = -1;  /* 非 sfr, 普通位变量 */
            t->bit_size = 0;
            Ast *var = ast_gvar(t, name, false);
            var->ginit = val_expr;
            dict_put(globalenv, name, var);
            expect(';');
            return ast_decl(var, val_expr);  /* AST_DECL 注册为 global */
        }

        Ast *var = ast_gvar(t, name, false);
        dict_put(globalenv, name, var);
        expect(';');
        return ast_decl(var, NULL);  /* AST_DECL 让 ast_to_ssa 注册为 global */
    }

    /* 隐式 int 返回类型 (C89): main() { } 无类型时默认 int。
     * read_decl_spec 处理此情况 (标识符→默认 int) */
    Ctype *ctype = read_decl_spec();
    Token tok1 = read_token();
    char *ident;
    
    // 检查是否是typedef函数指针: typedef type (*name)(params);
    if (is_punct(tok1, '(')) {
        Token next_tok = read_token();
        if (is_punct(next_tok, '*')) {
            // type (*name)(params) — typedef 或普通变量声明 (0089/90-fptr)
            Token name_tok = read_token();
            if (get_ttype(name_tok) != TTYPE_IDENT)
                error("Identifier expected in function pointer, but got %s", token_to_string(name_tok));
            ident = get_ident(name_tok);
            /* 函数返回函数指针: T (*name(params))(params2) [body|;] */
            if (is_punct(peek_token(), '(')) {
                expect('(');
                List *params = read_params();
                int fptr_fn_variadic = last_params_variadic;
                expect(')');
                expect('(');
                read_func_ptr_params();
                Ctype *fnptr_ret = make_ptr_type(ctype);
                /* file-scope static: AST 中加 TU 前缀, functionenv 仍按源码名索引 */
                char *fptr_key = ident;
                char *fptr_name = get_attr(ctype->attr).ctype_static
                                      ? mangle_static_name(ident) : ident;
                if (have_redefine_func(fptr_key))
                    error("Redeclaration function: %s", fptr_key);
                Token t = read_token();
                if (is_punct(t, ';')) {
                    Ast *r = ast_func_decl(fnptr_ret, fptr_name, params);
                    r->is_variadic = fptr_fn_variadic;
                    dict_put(functionenv, fptr_key, r);
                    return r;
                }
                if (!is_punct(t, '{'))
                    error("Expected '{' or ';' after function returning function pointer");
                localenv = make_dict(globalenv);
                Ast *func_decl = ast_func_decl(fnptr_ret, fptr_name, params);
                func_decl->is_variadic = fptr_fn_variadic;
                dict_put(functionenv, fptr_key, func_decl);
                localenv = make_dict(localenv);
                localvars = make_list();
                labels = make_list();
                Ast *body = read_compound_stmt();
                Ast *r = ast_func_def(fnptr_ret, fptr_name, params, body, localvars, labels);
                r->is_variadic = fptr_fn_variadic;
                localenv = dict_parent(localenv);
                localvars = NULL;
                labels = NULL;
                dict_put(functionenv, fptr_key, r);
                return r;
            }
            expect(')');
            expect('(');
            read_func_ptr_params();
            // 创建函数指针类型
            Ctype *fptr_type = make_ptr_type(ctype);
            /* 非 typedef：普通全局变量声明 */
            Token next = peek_token();
            if (!is_punct(next, ';')) {
                fptr_type = read_array_dimensions(fptr_type);
                Ast *var = ast_gvar(fptr_type, ident, false);
                return read_decl_init(var);
            }
            /* typedef */
            expect(';');
            dict_put(typedefenv, ident, fptr_type);
            return ast_typedef(fptr_type, ident);
        } else {
            unget_token(next_tok);
            unget_token(tok1);
            tok1 = read_token();
        }
    }
    
    if (get_ttype(tok1) != TTYPE_IDENT) {
        if(is_punct(tok1, ';')) {
            if(ctype->type == CTYPE_STRUCT) return ast_struct_def(ctype);
            else if(ctype->type == CTYPE_ENUM) return ast_enum_def(ctype);
        }
        error("Identifier expected, but got %s", token_to_string(tok1));
    }
    ident = get_ident(tok1);
    tok = peek_token();
    if (is_punct(tok, '('))
        return read_func_def(ctype, ident);
    if (ctype->type == CTYPE_VOID)
        error("Storage size of '%s' is not known", token_to_string(tok1));
    ctype = read_array_dimensions(ctype);
    {
        /* Keil _at_ 绝对地址: int x _at_ 0x30; */
        Token at_tok = peek_token();
        if (is_ident(at_tok, "_at_")) {
            read_token();
            Ast *at_expr = read_expr();
            long at_addr = eval_intexpr(at_expr);
            tok = peek_token();
            if (is_punct(tok, '=') || ctype->type == CTYPE_ARRAY) {
                Ast *var = ast_gvar(ctype, ident, false);
                var->has_at = 1;
                var->at_addr = at_addr;
                return read_decl_init(var);
            }
            if (is_punct(tok, ';')) {
                if (get_attr(ctype->attr).ctype_typedef) {
                    dict_put(typedefenv, ident, ctype);
                    read_token();
                    return ast_typedef(ctype, ident);
                }
                read_token();
                Ast *var = ast_gvar(ctype, ident, false);
                var->has_at = 1;
                var->at_addr = at_addr;
                return ast_decl(var, NULL);
            }
            error("Unexpected token after _at_ address");
        }
    }
    if (is_punct(tok, '=') || ctype->type == CTYPE_ARRAY) {
        Ast *var = ast_gvar(ctype, ident, false);
        return read_decl_init(var);
    }
    if (is_punct(tok, ',')) {
        return read_global_decl_multi(ctype, ident);
    }
    if (is_punct(tok, ';')) {
        if(get_attr(ctype->attr).ctype_typedef) {
            dict_put(typedefenv, ident, ctype);
            read_token();
            return ast_typedef(ctype, ident);
        }

        read_token();
        Ast *var = ast_gvar(ctype, ident, false);
        return ast_decl(var, NULL);
    }
    error("Don't know how to handle %s", token_to_string(tok));
    return NULL; /* non-reachable */
}

List *read_toplevels(void)
{
    List *r = make_list();
    while (1) {
        Token tok = peek_token();
        if (get_ttype(tok) == TTYPE_NULL)
            return r;

        /* 顶层 asm：__asm__("..."); */
        if (is_ident(tok, "__asm__") || is_ident(tok, "__asm")) {
            read_token();
            Ast *a = read_asm_stmt();
            list_push(r, a);
            continue;
        }

        Ast *ast = read_decl_or_func_def();
        if (!ast)
            return r;
        if (ast->type == AST_COMPOUND_STMT && ast->stmts) {
            for (Iter it = list_iter(ast->stmts); !iter_end(it);) {
                Ast *item = iter_next(&it);
                if (item) list_push(r, item);
            }
        } else {
            list_push(r, ast);
        }
    }
    list_free(globalenv->list);
    return r;
}

CtypeAttr get_attr(int in_attr) 
{
    union { CtypeAttr c_attr; int i_attr; }attr = {0};
    attr.i_attr = in_attr;
    return attr.c_attr;
}