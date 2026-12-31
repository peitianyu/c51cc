#ifdef MINITEST_IMPLEMENTATION
#define MINITEST_MAIN  /* Windows: 在此定义 __t_begin 和全局存储 */
#include "core/minitest.h"

int g_argc;
char **g_argv;
int main(int argc, char **argv) {
    RUN_ALL_TESTS(argc, argv);
    return 0;
}

#else 

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "core/cc.h"
#include "core/ssa.h"

#if defined(CC_ARCH_C251)
#include "core/c251/c251_gen.h"
#define BACKEND_GEN       c251_gen
#define BACKEND_LINK      c251_link_startup
#define BACKEND_WRITE_ASM c251_write_asm
#define BACKEND_WRITE_HEX c251_write_hex
#elif defined(CC_ARCH_C51)
#include "core/c51/c51_gen.h"
#define BACKEND_GEN       c51_gen
#define BACKEND_LINK      c51_link_startup
#define BACKEND_WRITE_ASM c51_write_asm
#define BACKEND_WRITE_HEX c51_write_hex
#else
#error "no backend selected (define CC_ARCH_C51 or CC_ARCH_C251)"
#endif

/* ---------------------------------------------------------------
 * 用法:
 *   cc [options] <input0.c> <input1.c> ... [@list.txt]
 *
 * options:
 *   -ast        仅输出 AST（解析后，不做 SSA/代码生成）
 *   -ssa        输出 SSA IR（优化前后）
 *   -asm        输出汇编
 *   -hex        输出 Intel HEX
 *   -O0/-O1/-O2 优化级别（默认 O1）
 *   -o <file>   输出到文件（默认 stdout）
 *   -I<path>    头文件搜索路径
 *   @<file>     响应文件: 文件内容按空白分隔展开为参数 (支持引号、# 注释、嵌套 @)
 *
 * 若不带任何 flag，则默认等价于 -hex 输出。
 * --------------------------------------------------------------- */

static void usage(const char *prog) {
    fprintf(stderr,
        "Usage: %s [options] <input0.c> <input1.c> ... [@list.txt]\n"
        "Options:\n"
        "  -ast         Print AST\n"
        "  -ssa         Print SSA IR\n"
        "  -asm         Emit assembly (default)\n"
        "  -hex         Emit Intel HEX\n"
        "  -reg         Print register allocation debug info to stderr\n"
        "  -O0/-O1/-O2  Optimization level (default: O1)\n"
        "  -o <file>    Output file (default: stdout)\n"
        "               With -asm and -hex together, writes sibling .asm/.hex files\n"
        "  -I<path>     Add include search path\n"
        "  @<file>      Response file: whitespace-separated arguments\n"
        "               (quotes and # comments supported, @file may nest)\n",
        prog ? prog : "cc"
    );
}

/* ---------------------------------------------------------------
 * 参数列表 (支持 @list.txt 响应文件展开)
 * --------------------------------------------------------------- */
typedef struct {
    char **v;
    int n;
    int cap;
} ArgVec;

static void argvec_push(ArgVec *av, char *s) {
    if (av->n == av->cap) {
        av->cap = av->cap ? av->cap * 2 : 32;
        av->v = realloc(av->v, (size_t)av->cap * sizeof(char *));
        if (!av->v) {
            fprintf(stderr, "error: out of memory\n");
            exit(1);
        }
    }
    av->v[av->n++] = s;
}

static char *read_whole_file(const char *path) {
    FILE *fp = cc_fopen(path, "rb");
    if (!fp) return NULL;
    size_t cap = 4096, len = 0;
    char *buf = malloc(cap);
    if (!buf) { fclose(fp); return NULL; }
    for (;;) {
        if (len + 1024 + 1 > cap) {
            cap *= 2;
            char *nb = realloc(buf, cap);
            if (!nb) { free(buf); fclose(fp); return NULL; }
            buf = nb;
        }
        size_t got = fread(buf + len, 1, 1024, fp);
        len += got;
        if (got == 0) break;
    }
    fclose(fp);
    buf[len] = '\0';
    return buf;
}

/* 目录部分 (含结尾 '/' 或 '\'), 无目录返回空串 */
static char *dir_of(const char *path) {
    const char *slash = strrchr(path, '/');
    const char *bslash = strrchr(path, '\\');
    if (!slash || (bslash && bslash > slash)) slash = bslash;
    if (!slash) return strdup("");
    size_t n = (size_t)(slash - path) + 1;
    char *out = malloc(n + 1);
    if (!out) return strdup("");
    memcpy(out, path, n);
    out[n] = '\0';
    return out;
}

/* @file 相对当前目录找不到时, 再按引用它的 list 文件所在目录找 */
static char *resolve_list_file(const char *base_dir, const char *name) {
    if (!name || !*name) return strdup("");
    FILE *fp = cc_fopen(name, "rb");
    if (fp) { fclose(fp); return strdup(name); }
    if (!base_dir || !*base_dir) return strdup(name);
    char *joined = malloc(strlen(base_dir) + strlen(name) + 1);
    if (!joined) return strdup(name);
    sprintf(joined, "%s%s", base_dir, name);
    fp = cc_fopen(joined, "rb");
    if (fp) { fclose(fp); return joined; }
    free(joined);
    return strdup(name);
}

/* 展开 @list.txt: 空白分隔 token, 支持 "..." / '...' 引号, '#' 到行尾为注释 */
static void expand_arg_file(const char *path, ArgVec *out, int depth) {
    if (depth > 8) {
        fprintf(stderr, "error: @list nesting too deep: %s\n", path);
        exit(1);
    }
    char *text = read_whole_file(path);
    if (!text) {
        fprintf(stderr, "error: cannot read list file: %s\n", path);
        exit(1);
    }
    char *base_dir = dir_of(path);
    char *p = text;
    while (*p) {
        while (*p && isspace((unsigned char)*p)) p++;
        if (!*p) break;
        if (*p == '#') {
            while (*p && *p != '\n') p++;
            continue;
        }
        String tok = make_string();
        char quote = 0;
        if (*p == '"' || *p == '\'') quote = *p++;
        while (*p) {
            if (quote) {
                if (*p == quote) { p++; break; }
                if (*p == '\\' && p[1] == quote) { p++; string_append(&tok, *p++); continue; }
                string_append(&tok, *p++);
            } else {
                if (isspace((unsigned char)*p) || *p == '#') break;
                string_append(&tok, *p++);
            }
        }
        char *t = tok.body;
        if (!t || !*t) { free(t); continue; }
        if (t[0] == '@' && t[1] != '\0') {
            char *sub = resolve_list_file(base_dir, t + 1);
            expand_arg_file(sub, out, depth + 1);
            free(sub);
        } else {
            argvec_push(out, t);
        }
    }
    free(base_dir);
    free(text);
}

/* argv[1..] → 展开后的参数列表 (路径语义与命令行一致: 相对当前工作目录) */
static void expand_args(int argc, char **argv, ArgVec *out) {
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (a[0] == '@' && a[1] != '\0') {
            expand_arg_file(a + 1, out, 0);
        } else {
            argvec_push(out, strdup(a));
        }
    }
}

static int set_process_env_var(const char *name, const char *value)
{
    if (!name || !value) return -1;
#ifdef _WIN32
    return _putenv_s(name, value);
#else
    return setenv(name, value, 1);
#endif
}

static char *replace_extension(const char *path, const char *ext)
{
    const char *slash;
    const char *dot;
    size_t base_len;
    size_t ext_len;
    char *out;

    if (!path || !ext) return NULL;
    slash = strrchr(path, '/');
    if (!slash) slash = strrchr(path, '\\');
    dot = strrchr(path, '.');
    if (!dot || (slash && dot < slash)) dot = path + strlen(path);

    base_len = (size_t)(dot - path);
    ext_len = strlen(ext);
    out = calloc(base_len + ext_len + 1, 1);
    if (!out) return NULL;
    memcpy(out, path, base_len);
    memcpy(out + base_len, ext, ext_len);
    out[base_len + ext_len] = '\0';
    return out;
}

extern const char *cc_builtin_libc_src;

/* 内置 libc 导出的标准函数名 (自动按需补链) */
static const char *g_builtin_libc_funcs[] = {
    "strlen", "strcmp", "strcpy", "strcat", "memcpy", "memset", "memcmp",
    "calloc", "malloc", "printf", "sprintf", NULL
};

static bool unit_has_func_named(SSAUnit *unit, const char *name) {
    if (!unit || !unit->funcs || !name) return false;
    for (Iter it = list_iter(unit->funcs); !iter_end(it);) {
        Func *f = iter_next(&it);
        if (f && f->name && strcmp(f->name, name) == 0) return true;
    }
    return false;
}

static bool unit_references_name(SSAUnit *unit, const char *name) {
    if (!unit || !unit->funcs || !name) return false;
    for (Iter it = list_iter(unit->funcs); !iter_end(it);) {
        Func *f = iter_next(&it);
        if (!f || !f->blocks) continue;
        for (Iter bit = list_iter(f->blocks); !iter_end(bit);) {
            Block *blk = iter_next(&bit);
            if (!blk || !blk->instrs) continue;
            for (Iter iit = list_iter(blk->instrs); !iter_end(iit);) {
                Instr *ins = iter_next(&iit);
                if (!ins || !ins->labels || ins->labels->len == 0) continue;
                if (ins->op != IROP_CALL && ins->op != IROP_ADDR) continue;
                const char *lbl = (const char*)list_get(ins->labels, 0);
                if (!lbl) continue;
                if (lbl[0] == '@') lbl++;
                if (strcmp(lbl, name) == 0) return true;
            }
        }
    }
    return false;
}

/* 每个输入翻译单元的编译任务 (两阶段: 先全部解析建 SSA, 再统一补链/优化/代码生成) */
typedef struct {
    char *path;
    SSABuild *b;
    List *strings;      /* 本单元解析期的字符串/类型池 (代码生成前保持存活) */
    List *ctypes;
    List *libc_strings; /* 本单元内嵌内置 libc 时的池 (无内嵌则 NULL) */
    List *libc_ctypes;
} UnitJob;

/* 收集所有输入单元定义的函数名 (在优化/代码生成之前收集, 避免 SSA 释放后悬垂) */
static List *collect_unit_func_names(List *jobs) {
    List *names = make_list();
    for (Iter it = list_iter(jobs); !iter_end(it);) {
        UnitJob *j = iter_next(&it);
        if (!j || !j->b || !j->b->unit || !j->b->unit->funcs) continue;
        for (Iter fit = list_iter(j->b->unit->funcs); !iter_end(fit);) {
            Func *f = iter_next(&fit);
            if (f && f->name) list_push(names, strdup(f->name));
        }
    }
    return names;
}

static bool names_contain(List *names, const char *name) {
    if (!names || !name) return false;
    for (Iter it = list_iter(names); !iter_end(it);) {
        const char *n = iter_next(&it);
        if (n && strcmp(n, name) == 0) return true;
    }
    return false;
}

/* 收集本单元引用但所有输入单元都未定义的标准库函数名 (去重后追加到 needed);
 * 返回本单元是否引用了任何此类函数。 */
static bool collect_needed_libc(SSAUnit *unit, List *all_names, List *needed) {
    if (!unit) return false;
    bool found = false;
    for (int k = 0; g_builtin_libc_funcs[k]; k++) {
        const char *nm = g_builtin_libc_funcs[k];
        if (unit_has_func_named(unit, nm)) continue;
        if (names_contain(all_names, nm)) continue;
        if (!unit_references_name(unit, nm)) continue;
        found = true;
        if (!names_contain(needed, nm)) list_push(needed, strdup(nm));
    }
    return found;
}

/* 把 NEED_* 开关写进 defs (容量 n), 返回是否写入了任何内容 */
static bool build_need_defs(List *needed, char *defs, size_t n) {
    if (!defs || n == 0) return false;
    defs[0] = '\0';
    bool any = false;
    for (Iter it = list_iter(needed); !iter_end(it);) {
        const char *nm = iter_next(&it);
        if (!nm) continue;
        char line[64];
        snprintf(line, sizeof(line), "#define NEED_%s 1\n", nm);
        size_t cur = strlen(defs);
        if (cur + strlen(line) + 1 < n) {
            strcat(defs, line);
            any = true;
        }
    }
    return any;
}

/* 解析内置 libc 源码为 toplevels (临时文件, 带 NEED_* 开关) */
static List *parse_builtin_libc_toplevels(const char *need_defs) {
    const char *tmpdir = getenv("TMPDIR");
    if (!tmpdir || !*tmpdir) tmpdir = getenv("TEMP");
    if (!tmpdir || !*tmpdir) tmpdir = ".";
    static int seq = 0;
    char path[600];
    snprintf(path, sizeof(path), "%s/cc_libc_%d.c", tmpdir, seq++);
    FILE *fp = fopen(path, "w");
    if (!fp) return NULL;
    fputs(need_defs ? need_defs : "", fp);
    fputs(cc_builtin_libc_src, fp);
    fclose(fp);
    List *tl = NULL;
    if (pp_preprocess_to_stdin(path)) {
        set_current_filename(path);
        parser_reset();
        tl = read_toplevels();
    }
    remove(path);
    return tl;
}

int main(int argc, char **argv) {
    int opt_ast = 0;
    int opt_ssa = 0;
    int opt_asm = 0;
    int opt_hex = 0;
    int opt_reg = 0;
    int opt_level = OPT_O1;
    const char *output_file = NULL;

    /* 命令行参数 (含 @list.txt 响应文件展开) */
    ArgVec args = {0};
    expand_args(argc, argv, &args);

    /* Collect all input files (support multiple translation units) */
    List *input_paths = make_list();
    for (int i = 0; i < args.n; i++) {
        const char *a = args.v[i];
        if (strcmp(a, "-ast") == 0) {
            opt_ast = 1;
        } else if (strcmp(a, "-ssa") == 0) {
            opt_ssa = 1;
        } else if (strcmp(a, "-asm") == 0) {
            opt_asm = 1;
        } else if (strcmp(a, "-hex") == 0) {
            opt_hex = 1;
        } else if (strcmp(a, "-reg") == 0) {
            opt_reg = 1;
        } else if (strcmp(a, "-O0") == 0) {
            opt_level = OPT_O0;
        } else if (strcmp(a, "-O1") == 0) {
            opt_level = OPT_O1;
        } else if (strcmp(a, "-O2") == 0) {
            opt_level = OPT_O2;
        } else if (strcmp(a, "-o") == 0) {
            if (i + 1 < args.n) {
                output_file = args.v[++i];
            } else {
                fprintf(stderr, "error: -o requires an argument\n");
                return 1;
            }
        } else if (a[0] == '-' && a[1] == 'I') {
            /* -Ipath 或 -I path 两种形式 */
            const char *ipath = (a[2] != '\0') ? a + 2 : (i + 1 < args.n ? args.v[++i] : NULL);
            if (!ipath) {
                fprintf(stderr, "error: -I requires an argument\n");
                return 1;
            }
            pp_global_add_include_path(ipath);
        } else if (a[0] == '-') {
            fprintf(stderr, "error: unknown option: %s\n", a);
            usage(argv[0]);
            return 1;
        } else {
            list_push(input_paths, strdup(a));
        }
    }

    /* 没有输入文件 */
    if (list_empty(input_paths)) {
        usage(argv[0]);
        return 1;
    }

    if (opt_reg && set_process_env_var("CC_REGDEBUG", "1") != 0) {
        fprintf(stderr, "error: failed to enable register debug output\n");
        return 1;
    }

    /* 若没有指定任何输出模式，默认 -hex */
    if (!opt_ast && !opt_ssa && !opt_asm && !opt_hex) {
        opt_hex = 1;
    }

    FILE *out_fp = stdout;
    FILE *asm_fp = stdout;
    FILE *hex_fp = stdout;
    char *asm_path = NULL;
    char *hex_path = NULL;

    if (output_file && opt_asm && opt_hex) {
        asm_path = replace_extension(output_file, ".asm");
        hex_path = replace_extension(output_file, ".hex");
        if (!asm_path || !hex_path) {
            free(asm_path);
            free(hex_path);
            fprintf(stderr, "error: cannot allocate output paths\n");
            return 1;
        }
        asm_fp = cc_fopen(asm_path, "w");
        hex_fp = cc_fopen(hex_path, "w");
        if (!asm_fp || !hex_fp) {
            if (asm_fp && asm_fp != stdout) fclose(asm_fp);
            if (hex_fp && hex_fp != stdout) fclose(hex_fp);
            fprintf(stderr, "error: cannot open output files: %s / %s\n", asm_path, hex_path);
            free(asm_path);
            free(hex_path);
            return 1;
        }
        out_fp = asm_fp;
    } else if (output_file) {
        out_fp = cc_fopen(output_file, "w");
        if (!out_fp) {
            fprintf(stderr, "error: cannot open output file: %s\n", output_file);
            return 1;
        }
        asm_fp = out_fp;
        hex_fp = out_fp;
    }

    /* ---- 支持多文件编译/链接 ----
     * 阶段 1: 预处理 + 解析 + 构建 SSA (全部输入单元);
     * 阶段 2: 按需补链内置 libc (需看到所有单元的定义, 避免与显式传入的
     *         libc 源文件重复定义) → 优化 → 代码生成。 */
    List *objs = make_list();
    List *jobs = make_list();
    const char *first_input = NULL;

    for (Iter it = list_iter(input_paths); !iter_end(it);) {
        char *path = iter_next(&it);
        if (!path) continue;
        if (!first_input) first_input = path;

        /* 1. 预处理 */
        if (!pp_preprocess_to_stdin(path)) {
            fprintf(stderr, "error: preprocess failed: %s\n", path);
            goto fail_cleanup;
        }
        set_current_filename(path);

        /* 2. 解析 AST */
        parser_reset();
        List *toplevels = read_toplevels();
        if (!toplevels) {
            fprintf(stderr, "error: parse failed: %s\n", path);
            goto fail_cleanup;
        }

        /* If user requested AST only, print and continue to next file. */
        if (opt_ast) {
            for (Iter i = list_iter(toplevels); !iter_end(i);) {
                Ast *v = iter_next(&i);
                if (v) printf("ast: %s\n", ast_to_string(v));
            }
            list_free(strings);
            list_free(ctypes);
            continue; /* next input file */
        }

        /* 3. 构建 SSA */
        SSABuild *b = ssa_build_create();
        if (!b) {
            fprintf(stderr, "error: ssa_build_create failed\n");
            goto fail_cleanup;
        }
        for (Iter i = list_iter(toplevels); !iter_end(i);) {
            Ast *v = iter_next(&i);
            if (v) ast_to_ssa(b, v);
        }

        /* If user requested SSA dump, print before/after optimization and skip codegen */
        if (opt_ssa) {
            printf("\n=== SSA Before Optimization ===\n");
            ssa_print(stdout, b->unit);
            ssa_optimize(b->unit, opt_level);
            printf("\n=== Optimized SSA Output ===\n");
            ssa_print(stdout, b->unit);
            ssa_build_destroy(b);
            list_free(strings);
            list_free(ctypes);
            continue; /* next input file */
        }

        UnitJob *job = calloc(1, sizeof(UnitJob));
        if (!job) {
            fprintf(stderr, "error: out of memory\n");
            goto fail_cleanup;
        }
        job->path = path;
        job->b = b;
        job->strings = strings;
        job->ctypes = ctypes;
        list_push(jobs, job);
    }

    List *all_func_names = collect_unit_func_names(jobs);

    /* 内置 libc 补链: 汇总所有输入单元引用且均未定义的标准函数, 一次性嵌入
     * 第一个引用它们的单元 (使跨函数指针目标空间推断能看到用户调用点;
     * 每个函数只定义一份, 多文件链接不会重复定义)。 */
    {
        List *needed = make_list();
        UnitJob *host = NULL;
        for (Iter jt = list_iter(jobs); !iter_end(jt);) {
            UnitJob *job = iter_next(&jt);
            if (!job || !job->b) continue;
            if (collect_needed_libc(job->b->unit, all_func_names, needed) && !host) {
                host = job;
            }
        }
        char needs[1024];
        if (host && build_need_defs(needed, needs, sizeof(needs))) {
            List *lt = parse_builtin_libc_toplevels(needs);
            if (lt) {
                int before = host->b->unit->funcs ? host->b->unit->funcs->len : 0;
                for (Iter li = list_iter(lt); !iter_end(li);) {
                    Ast *lv = iter_next(&li);
                    if (lv) ast_to_ssa(host->b, lv);
                }
                if (host->b->unit->funcs) {
                    for (int fi = before; fi < host->b->unit->funcs->len; fi++) {
                        Func *lf = (Func*)list_get(host->b->unit->funcs, fi);
                        if (lf) lf->from_builtin_libc = true;
                    }
                }
                /* 内嵌 libc 的解析池需要活到该单元代码生成之后 */
                host->libc_strings = strings;
                host->libc_ctypes = ctypes;
            }
        }
        list_free(needed);
    }

    for (Iter jt = list_iter(jobs); !iter_end(jt);) {
        UnitJob *job = iter_next(&jt);
        if (!job) continue;

        /* 优化 */
        ssa_optimize(job->b->unit, opt_level);

        /* 4. 代码生成 */
        ObjFile *o = BACKEND_GEN(job->b->unit);
        ssa_build_destroy(job->b);
        list_free(job->strings);
        list_free(job->ctypes);
        if (job->libc_strings) list_free(job->libc_strings);
        if (job->libc_ctypes) list_free(job->libc_ctypes);

        if (!o) {
            fprintf(stderr, "error: code generation failed: %s\n", job->path);
            goto fail_cleanup;
        }
        list_push(objs, o);
    }
    list_free(all_func_names);

    if (opt_ssa) {
        /* SSA dump 已完成: 不进入代码生成/链接阶段 (避免误报 undefined main) */
        for (Iter it3 = list_iter(input_paths); !iter_end(it3);) free(iter_next(&it3));
        free(input_paths);
        free(objs);
        free(jobs);
        pp_global_free();
        return 0;
    }

    /* 如果只有一个输入文件，直接使用 objs[0] ，否则链接所有 objs */
    ObjFile *out = NULL;
    if (list_len(objs) == 1) {
        out = list_get(objs, 0);
    } else {
        /* 找到第一个含 main 定义的文件(保留其 main), 其余文件的 main 标 extern,
         * 避免重复定义。之前固定保留第一个文件, 但第一个文件可能没有 main
         * (如 SDCC 回归测试: 测试文件 + 生成 wrapper 的 main)。 */
        char *main_file = NULL;
        {
            Iter pit0 = list_iter(input_paths);
            Iter oit0 = list_iter(objs);
            while (!iter_end(pit0) && !iter_end(oit0)) {
                char *pp0 = iter_next(&pit0);
                ObjFile *oo0 = iter_next(&oit0);
                if (!pp0 || !oo0) continue;
                bool has_main = false;
                for (Iter sit0 = list_iter(oo0->symbols); !iter_end(sit0);) {
                    Symbol *s0 = iter_next(&sit0);
                    if (s0 && s0->name && s0->section >= 0 && strcmp(s0->name, "main") == 0) {
                        has_main = true; break;
                    }
                }
                if (has_main) { main_file = pp0; break; }
            }
        }

        Iter pit = list_iter(input_paths);
        Iter oit = list_iter(objs);
        while (!iter_end(pit) && !iter_end(oit)) {
            char *pp = iter_next(&pit);
            ObjFile *oo = iter_next(&oit);
            if (!pp || !oo) continue;
            if (main_file && strcmp(pp, main_file) == 0) continue;
            /* Scan symbols and mark 'main' as extern */
            for (Iter sit = list_iter(oo->symbols); !iter_end(sit);) {
                Symbol *s = iter_next(&sit);
                if (!s || !s->name) continue;
                if (strcmp(s->name, "main") == 0) {
                    s->section = -1;
                    s->flags |= SYM_FLAG_EXTERN;
                }
            }
                /* Also remove the assembly block for _main from sections (labels + body) */
                for (Iter secit = list_iter(oo->sections); !iter_end(secit);) {
                    Section *sec = iter_next(&secit);
                    if (!sec || !sec->asminstrs) continue;
                    List *new_list = make_list();
                    bool skip = false;
                    for (Iter ait = list_iter(sec->asminstrs); !iter_end(ait);) {
                        AsmInstr *ain = iter_next(&ait);
                        if (!ain) continue;
                        if (!skip) {
                            if (ain->op && strcmp(ain->op, "_main:") == 0) {
                                /* start skipping this function */
                                skip = true;
                                /* free this label instruction */
                                if (ain->args) { list_free(ain->args); free(ain->args); }
                                if (ain->ssa) free(ain->ssa);
                                free(ain->op);
                                free(ain);
                                continue;
                            } else {
                                /* keep instruction */
                                list_push(new_list, ain);
                            }
                        } else {
                            /* currently skipping until next label */
                            size_t oplen = ain->op ? strlen(ain->op) : 0;
                            bool is_label = (oplen > 0 && ain->op[oplen - 1] == ':');
                            if (is_label) {
                                /* stop skipping and keep this label */
                                skip = false;
                                list_push(new_list, ain);
                            } else {
                                /* free this instruction */
                                if (ain->args) { list_free(ain->args); free(ain->args); }
                                if (ain->ssa) free(ain->ssa);
                                if (ain->op) free(ain->op);
                                free(ain);
                            }
                        }
                    }
                    /* replace asminstrs list */
                    /* free old list node containers without freeing elem pointers (they were moved or freed above) */
                    if (sec->asminstrs) {
                        struct __ListNode *node = ((List *)sec->asminstrs)->head;
                        while (node) {
                            struct __ListNode *nxt = node->next;
                            free(node);
                            node = nxt;
                        }
                        free(sec->asminstrs);
                    }
                    sec->asminstrs = new_list;
                }
        }

        out = obj_link(objs);
        if (!out) {
            fprintf(stderr, "error: linking objects failed\n");
            goto fail_cleanup;
        }
        out->is_linked = 1;
        /* 释放原始对象列表（obj_link 不会释放输入对象） */
        for (Iter it2 = list_iter(objs); !iter_end(it2);) {
            ObjFile *o = iter_next(&it2);
            if (o) obj_free(o);
        }
    }

    /* 注入 startup / runtime */
    ObjFile *linked_obj = BACKEND_LINK(first_input, out);
    if (linked_obj && linked_obj != out) {
        obj_free(out);
        out = linked_obj;
    }

    /* 未定义符号诊断: 链接后仍有无法解析的重定位 → 报错退出, 避免静默调用地址 0 */
    {
        int unresolved = 0;
        if (out && out->relocs) {
            for (Iter rit = list_iter(out->relocs); !iter_end(rit);) {
                Reloc *rel = iter_next(&rit);
                if (!rel || !rel->symbol) continue;
                bool defined = false;
                for (Iter sit = list_iter(out->symbols); !iter_end(sit);) {
                    Symbol *sym = iter_next(&sit);
                    if (sym && sym->name && strcmp(sym->name, rel->symbol) == 0 &&
                        sym->section >= 0) { defined = true; break; }
                }
                if (!defined && rel->symbol[0] == '_') {
                    for (Iter sit = list_iter(out->symbols); !iter_end(sit);) {
                        Symbol *sym = iter_next(&sit);
                        if (sym && sym->name && sym->kind == SYM_FUNC &&
                            strcmp(sym->name, rel->symbol + 1) == 0 && sym->section >= 0) {
                            defined = true; break;
                        }
                    }
                }
                if (!defined) {
                    const char *nm = rel->symbol;
                    if (nm[0] == '_') nm++;
                    fprintf(stderr, "error: undefined symbol '%s'", nm);
                    fprintf(stderr, "\n");
                    unresolved++;
                    if (unresolved >= 8) break;
                }
            }
        }
        if (unresolved > 0) {
            if (out) obj_free(out);
            if (asm_fp != stdout) fclose(asm_fp);
            if (hex_fp != stdout && hex_fp != asm_fp) fclose(hex_fp);
            if (asm_path) remove(asm_path);
            if (hex_path && hex_path != asm_path) remove(hex_path);
            free(asm_path);
            free(hex_path);
            for (Iter it5 = list_iter(input_paths); !iter_end(it5);) free(iter_next(&it5));
            free(input_paths);
            free(objs);
            list_free(jobs);
            pp_global_free();
            return 1;
        }
    }

    /* 输出 */
    if (opt_asm) BACKEND_WRITE_ASM(asm_fp, out);
    if (opt_hex) BACKEND_WRITE_HEX(hex_fp, out);
#if defined(CC_ARCH_C251)
    /* 后端致命诊断（isel/encode 无法降级的形态）→ 非零退出，禁止静默错码 */
    if (c251_backend_errors > 0) {
        fprintf(stderr, "error: %d backend diagnostic(s); code generation incomplete\n",
                c251_backend_errors);
        if (asm_fp != stdout && asm_path) remove(asm_path);
        if (hex_fp != stdout && hex_fp != asm_fp && hex_path) remove(hex_path);
        goto fail_cleanup;
    }
#endif

    if (out) obj_free(out);
    if (asm_fp != stdout) fclose(asm_fp);
    if (hex_fp != stdout && hex_fp != asm_fp) fclose(hex_fp);
    free(asm_path);
    free(hex_path);

    /* 释放 input_paths 列表内存 */
    for (Iter it3 = list_iter(input_paths); !iter_end(it3);) free(iter_next(&it3));
    free(input_paths);
    free(objs);
    list_free(jobs);
    pp_global_free();
    return 0;

fail_cleanup:
    /* 清理 on error */
    for (Iter it4 = list_iter(objs); !iter_end(it4);) {
        ObjFile *o = iter_next(&it4);
        if (o) obj_free(o);
    }
    for (Iter it5 = list_iter(input_paths); !iter_end(it5);) free(iter_next(&it5));
    free(input_paths);
    free(objs);
    list_free(jobs);
    if (asm_fp != stdout) fclose(asm_fp);
    if (hex_fp != stdout && hex_fp != asm_fp) fclose(hex_fp);
    free(asm_path);
    free(hex_path);
    return 1;
}

#endif /* MINITEST_IMPLEMENTATION */