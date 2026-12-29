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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "core/cc.h"
#include "core/ssa.h"

#ifdef C251CC_BUILD
#include "core/c251/c251_gen.h"
#define BACKEND_GEN       c251_gen
#define BACKEND_LINK      c251_link_startup
#define BACKEND_WRITE_ASM c251_write_asm
#define BACKEND_WRITE_HEX c251_write_hex
#else
#include "core/c51/c51_gen.h"
#define BACKEND_GEN       c51_gen
#define BACKEND_LINK      c51_link_startup
#define BACKEND_WRITE_ASM c51_write_asm
#define BACKEND_WRITE_HEX c51_write_hex
#endif

/* ---------------------------------------------------------------
 * 用法:
 *   c51cc [options] <input0.c> <input1.c> ...
 *
 * options:
 *   -ast        仅输出 AST（解析后，不做 SSA/代码生成）
 *   -ssa        输出 SSA IR（优化前后）
 *   -asm        输出汇编（8051 助记符）
 *   -hex        输出 Intel HEX
 *   -O0/-O1/-O2 优化级别（默认 O1）
 *   -o <file>   输出到文件（默认 stdout）
 *
 * 若不带任何 flag，则默认等价于 -hex 输出。
 * --------------------------------------------------------------- */

static void usage(const char *prog) {
    fprintf(stderr,
        "Usage: %s [options] <input0.c> <input1.c> ...\n"
        "Options:\n"
        "  -ast         Print AST\n"
        "  -ssa         Print SSA IR\n"
        "  -asm         Emit 8051 assembly (default)\n"
        "  -hex         Emit Intel HEX\n"
        "  -reg         Print register allocation debug info to stderr\n"
        "  -O0/-O1/-O2  Optimization level (default: O1)\n"
        "  -o <file>    Output file (default: stdout)\n"
        "               With -asm and -hex together, writes sibling .asm/.hex files\n"
        "  -I<path>     Add include search path\n",
        prog ? prog : "c51cc"
    );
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

extern const char *c51_builtin_libc_src;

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

/* 检测 SSA 单元是否需要内置 libc (调用/取地址但本单元未定义) */
static int unit_needs_builtin_libc(SSAUnit *unit, char *defs, size_t n) {
    if (!unit || !defs || n == 0) return 0;
    defs[0] = '\0';
    int found = 0;
    for (int k = 0; g_builtin_libc_funcs[k]; k++) {
        const char *nm = g_builtin_libc_funcs[k];
        if (unit_has_func_named(unit, nm)) continue;
        if (!unit_references_name(unit, nm)) continue;
        char line[64];
        snprintf(line, sizeof(line), "#define NEED_%s 1\n", nm);
        size_t cur = strlen(defs);
        if (cur + strlen(line) + 1 < n) strcat(defs, line);
        found = 1;
    }
    return found;
}

/* 解析内置 libc 源码为 toplevels (临时文件, 带 NEED_* 开关) */
static List *parse_builtin_libc_toplevels(const char *need_defs) {
    const char *tmpdir = getenv("TMPDIR");
    if (!tmpdir || !*tmpdir) tmpdir = getenv("TEMP");
    if (!tmpdir || !*tmpdir) tmpdir = ".";
    static int seq = 0;
    char path[600];
    snprintf(path, sizeof(path), "%s/c51cc_libc_%d.c", tmpdir, seq++);
    FILE *fp = fopen(path, "w");
    if (!fp) return NULL;
    fputs(need_defs ? need_defs : "", fp);
    fputs("#include <stdarg.h>\n", fp);
    fputs(c51_builtin_libc_src, fp);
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
    const char *input_file = NULL;
    const char *output_file = NULL;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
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
            if (i + 1 < argc) {
                output_file = argv[++i];
            } else {
                fprintf(stderr, "error: -o requires an argument\n");
                return 1;
            }
        } else if (a[0] == '-' && a[1] == 'I') {
            /* -Ipath 或 -I path 两种形式 */
            const char *ipath = (a[2] != '\0') ? a + 2 : (i + 1 < argc ? argv[++i] : NULL);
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
            /* Collect input files (support multiple translation units) */
            if (!input_file) {
                /* use input_file to store first path for backward compatibility */
                input_file = a;
            }
            /* push path to a simple list via argv reuse: we'll handle multiple files later */
            /* For simplicity, store additional files into argv by moving index forward */
            /* We'll parse all non-option args from argv[1..argc-1] below */
            /* Nothing to do here now */
            /* Keep last non-option in input_file for startup lookup */
            input_file = input_file; /* no-op to silence possible warnings */
            /* Append processing will be done after argument parsing */
            /* To mark presence of multiple files we just continue */
        }
    }

    /* 没有输入文件 */
    if (!input_file) {
        usage(argv[0]);
        return 1;
    }

    if (opt_reg && set_process_env_var("C51CC_REGDEBUG", "1") != 0) {
        fprintf(stderr, "error: failed to enable register debug output\n");
        return 1;
    }

    /* Collect all non-option arguments as input files (preserve order) */
    List *input_paths = make_list();
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (a[0] == '-') {
            if (a[1] == 'I') {
                /* -I handled earlier; skip possible separate arg */
                if (a[2] == '\0') i++; /* skip next arg used by -I */
            } else if (strcmp(a, "-o") == 0) {
                i++; /* skip output file arg */
            }
            continue;
        }
        list_push(input_paths, strdup(a));
    }
    if (list_empty(input_paths)) {
        usage(argv[0]);
        return 1;
    }

    /* 若没有指定任何输出模式，默认 -asm */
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
        asm_fp = c51cc_fopen(asm_path, "w");
        hex_fp = c51cc_fopen(hex_path, "w");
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
        out_fp = c51cc_fopen(output_file, "w");
        if (!out_fp) {
            fprintf(stderr, "error: cannot open output file: %s\n", output_file);
            return 1;
        }
        asm_fp = out_fp;
        hex_fp = out_fp;
    }

    /* ---- 支持多文件编译/链接 ---- */
    List *objs = make_list();
    const char *first_input = NULL;
    bool libc_embedded = false;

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

        /* 按需把内置 libc 嵌入同一 SSA 单元: 使跨函数指针目标空间推断
         * (如 sprintf 的 dst / memcpy 的 src) 能看到用户调用点。 */
        if (!libc_embedded) {
            char needs[1024];
            if (unit_needs_builtin_libc(b->unit, needs, sizeof(needs))) {
                List *lt = parse_builtin_libc_toplevels(needs);
                if (lt) {
                    int before = b->unit->funcs ? b->unit->funcs->len : 0;
                    for (Iter li = list_iter(lt); !iter_end(li);) {
                        Ast *lv = iter_next(&li);
                        if (lv) ast_to_ssa(b, lv);
                    }
                    if (b->unit->funcs) {
                        for (int fi = before; fi < b->unit->funcs->len; fi++) {
                            Func *lf = (Func*)list_get(b->unit->funcs, fi);
                            if (lf) lf->from_builtin_libc = true;
                        }
                    }
                    libc_embedded = true;
                }
            }
        }

        /* 优化 */
        ssa_optimize(b->unit, opt_level);

        /* 4. 代码生成 */
        ObjFile *o = BACKEND_GEN(b->unit);
        ssa_build_destroy(b);
        list_free(strings);
        list_free(ctypes);

        if (!o) {
            fprintf(stderr, "error: code generation failed: %s\n", path);
            goto fail_cleanup;
        }
        list_push(objs, o);
    }

    if (opt_ssa) {
        /* SSA dump 已完成: 不进入代码生成/链接阶段 (避免误报 undefined main) */
        for (Iter it3 = list_iter(input_paths); !iter_end(it3);) free(iter_next(&it3));
        free(input_paths);
        free(objs);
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
            pp_global_free();
            return 1;
        }
    }

    /* 输出 */
    if (opt_asm) BACKEND_WRITE_ASM(asm_fp, out);
    if (opt_hex) BACKEND_WRITE_HEX(hex_fp, out);
#ifdef C251CC_BUILD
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
    if (asm_fp != stdout) fclose(asm_fp);
    if (hex_fp != stdout && hex_fp != asm_fp) fclose(hex_fp);
    free(asm_path);
    free(hex_path);
    return 1;
}

#endif /* MINITEST_IMPLEMENTATION */