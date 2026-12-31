/*
 * main.c — 统一仿真器 CLI（当前默认 mcs251/stc32g，兼容旧选项）
 *
 * 公共部分经 sim/core（sim_new/sim_load_firmware/sim_run_ex/sim_dump_state/
 * sim_dump_ram）完成；mcs251 专属 trace/符号/覆盖等选项在过渡期直接访问
 * MCS251 状态（sim_cpu），后续阶段再抽成 ArchOps/机器钩子。
 */
#include "sim.h"
#include "mcs251.h"
#include "stc32g_soc.h"

static char *sim_xstrdup(const char *s)
{
    size_t n = strlen(s) + 1;
    char *p = (char *)malloc(n);
    if (p) memcpy(p, s, n);
    return p;
}

/* UART RX 注入缓冲 (--input): 定义在 soc.c，CLI 负责填充/释放。 */
extern uint8_t *g_rx_buf;
extern size_t g_rx_n, g_rx_i;
extern uint64_t g_rx_last_cy;

/* 外部中断/LVD 激励注入 (--int0/--int2/--int3/--lvd, 周期数): */
uint64_t g_int0_cy = 0, g_int2_cy = 0, g_int3_cy = 0;
int      g_lvd_cy = -1;

/* 退出码: 0=clean, 1=escaped, 2=timeout, 3=violation.
 * Keil main 返回 → 弹空栈/变量重启 (restarts>0) 是固有行为,
 * 其后的跑飞不算真逃逸。 */
static int run_exit_code(const MCS251 *cpu)
{
    if (cpu->escaped && !cpu->restarts)
        return 1;
    if (cpu->ret_mismatch)
        return 3;
    return cpu->hit_cycle_limit ? 2 : 0;
}

/* ------------------------------------------------------------------ */
/* --run-list 批处理模式: 单进程顺序执行多个固件 (测试基础设施提速,   */
/* 免去每用例一次进程启动)。                                          */
/* 文件每行 (空白分隔): <bios> <cycles> <dump> [--input F] [--serial F] */
/*   [--trace-watch ADDR] [--int0 N] [--int2 N] [--int3 N] [--lvd N]   */
/* 每个 run 独立 mcs251_reset; 结果写各自 dump 文件; stdout 逐行       */
/* 打印 "BATCH <idx> <rc>" 供 harness 映射每用例退出码。               */
/* 返回: 首个非 0 退出码 (0=全部 clean)。                             */
static int run_batch(Sim *sim, const char *listpath)
{
    MCS251 *cpu = (MCS251 *)sim_cpu(sim);
    FILE *f = fopen(listpath, "r");
    if (!f) {
        fprintf(stderr, "mcs251: cannot open run-list %s\n", listpath);
        return 2;
    }
    char line[8192];
    int idx = 0, agg = 0;
    while (fgets(line, sizeof line, f)) {
        /* 简单空白分词 (测试路径不含空格) */
        char *tok[96];
        int nt = 0;
        char *p = line;
        for (;;) {
            while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
            if (!*p || nt >= 96) break;
            tok[nt++] = p;
            while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') p++;
            if (*p) *p++ = '\0';
        }
        if (nt < 3) continue;                    /* 空行/畸形行跳过 */
        const char *bios = tok[0];
        uint64_t cycles = strtoull(tok[1], NULL, 10);
        const char *dump = tok[2];
        const char *input = NULL, *serial = NULL;
        uint64_t int0 = 0, int2 = 0, int3 = 0;
        int lvd = -1;
        g_trace_watch = -1;
        for (int i = 3; i + 1 < nt; i += 2) {
            if      (!strcmp(tok[i], "--input"))       input  = tok[i + 1];
            else if (!strcmp(tok[i], "--serial"))      serial = tok[i + 1];
            else if (!strcmp(tok[i], "--trace-watch")) g_trace_watch = (int)strtol(tok[i+1], NULL, 0);
            else if (!strcmp(tok[i], "--int0"))        int0 = strtoull(tok[i+1], NULL, 0);
            else if (!strcmp(tok[i], "--int2"))        int2 = strtoull(tok[i+1], NULL, 0);
            else if (!strcmp(tok[i], "--int3"))        int3 = strtoull(tok[i+1], NULL, 0);
            else if (!strcmp(tok[i], "--lvd"))         lvd  = (int)strtol(tok[i+1], NULL, 0);
            else fprintf(stderr, "mcs251: run-list unknown option %s (ignored)\n", tok[i]);
        }
        /* 每 run 独立 CPU 状态 (reset 已设 int0_cycles=1000/lvd=-1) */
        sim_reset(sim);
        if (int0) cpu->int0_cycles = int0;
        if (int2) cpu->soc->exti.int2_cycles = int2;
        if (int3) cpu->soc->exti.int3_cycles = int3;
        if (lvd >= 0) cpu->soc->lvd.lvd_cy = lvd;
        if (g_rx_buf) { free(g_rx_buf); g_rx_buf = NULL; g_rx_n = g_rx_i = 0; }
        if (input) {
            FILE *if_ = fopen(input, "rb");
            if (if_) {
                uint8_t ibuf[4096];
                size_t n = fread(ibuf, 1, sizeof ibuf, if_);
                fclose(if_);
                g_rx_buf = malloc(n ? n : 1);
                memcpy(g_rx_buf, ibuf, n);
                g_rx_n = n; g_rx_i = 0;
            }
        }
        if (cpu->serial_out) { fclose(cpu->serial_out); cpu->serial_out = NULL; }
        if (serial) {
            cpu->serial_out = fopen(serial, "wb");
            if (!cpu->serial_out)
                fprintf(stderr, "mcs251: cannot open serial output %s\n", serial);
        }
        if (sim_load_firmware(sim, bios) != 0) {
            fprintf(stderr, "mcs251: cannot load firmware %s\n", bios);
            printf("BATCH %d 2\n", idx++);
            if (!agg) agg = 2;
            continue;
        }
        mcs251_update_trace_features();
        sim_run_ex(sim, cycles, UINT64_MAX, 0, NULL);
        sim_dump_ram(sim, dump);
        int rc = run_exit_code(cpu);
        printf("BATCH %d %d\n", idx, rc);
        idx++;
        if (!agg && rc) agg = rc;
    }
    if (g_rx_buf) { free(g_rx_buf); g_rx_buf = NULL; g_rx_n = g_rx_i = 0; }
    if (cpu->serial_out) { fclose(cpu->serial_out); cpu->serial_out = NULL; }
    fclose(f);
    return agg;
}

/* ------------------------------------------------------------------ */
/* CLI                                                                 */
/* ------------------------------------------------------------------ */

static int sym_cmp(const void *pa, const void *pb)
{
    const struct SymEntry *a = pa, *b = pb;
    return (a->addr > b->addr) - (a->addr < b->addr);
}
int main(int argc, char **argv)
{
    const char *arch_name = "mcs251";
    const char *machine_name = NULL;
    const char *bios = NULL;
    const char *logpath = NULL;
    const char *sympath = NULL;
    const char *sfrtrace = NULL;
    const char *xfrtrace = NULL;
    const char *covfile = NULL;
    const char *input = NULL;
    const char *serial = NULL;
    const char *dumpram = NULL;
    const char *runlist = NULL;
    int print_run_state = 0;
    FILE *logf = stdout;
    uint64_t max_cycles = 2000000;
    uint64_t max_steps = UINT64_MAX;
    uint64_t dump_every = 50000;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "--arch") && i + 1 < argc)     arch_name = argv[++i];
        else if (!strcmp(a, "--machine") && i + 1 < argc) machine_name = argv[++i];
        else if (!strcmp(a, "-bios") && i + 1 < argc)      bios = argv[++i];
        else if (!strcmp(a, "-D") && i + 1 < argc)    logpath = argv[++i];
        else if (!strcmp(a, "--cycles") && i+1 < argc) max_cycles = strtoull(argv[++i], NULL, 10);
        else if (!strcmp(a, "--steps") && i+1 < argc) max_steps = strtoull(argv[++i], NULL, 10);
        else if (!strcmp(a, "--dump-every") && i+1 < argc) dump_every = strtoull(argv[++i], NULL, 10);
        else if (!strcmp(a, "--op-stats")) g_op_stats = 1;
        else if (!strcmp(a, "--trace-stack")) g_trace_stack = 1;
        else if (!strcmp(a, "--trace-stkwr")) g_trace_stkwr = 1;
        else if (!strcmp(a, "--trace-watch") && i + 1 < argc) g_trace_watch = (int)strtol(argv[++i], NULL, 0);
        else if (!strcmp(a, "--dump-ram") && i + 1 < argc) dumpram = argv[++i];
        else if (!strcmp(a, "--run-list") && i + 1 < argc) runlist = argv[++i];
        else if (!strcmp(a, "-sym") && i + 1 < argc)  sympath = argv[++i];
        else if (!strcmp(a, "--trace-sfr") && i + 1 < argc) sfrtrace = argv[++i];
        else if (!strcmp(a, "--trace-xfr") && i + 1 < argc) xfrtrace = argv[++i];
        else if (!strcmp(a, "--coverage") && i + 1 < argc) covfile = argv[++i];
        else if (!strcmp(a, "--input") && i + 1 < argc) input = argv[++i];
        else if (!strcmp(a, "--serial") && i + 1 < argc) serial = argv[++i];
        else if (!strcmp(a, "--int0") && i + 1 < argc) g_int0_cy = strtoull(argv[++i], NULL, 0);
        else if (!strcmp(a, "--int2") && i + 1 < argc) g_int2_cy = strtoull(argv[++i], NULL, 0);
        else if (!strcmp(a, "--int3") && i + 1 < argc) g_int3_cy = strtoull(argv[++i], NULL, 0);
        else if (!strcmp(a, "--lvd") && i + 1 < argc) g_lvd_cy = (int)strtol(argv[++i], NULL, 0);
        else if (!strcmp(a, "--run-state")) print_run_state = 1;
        else if (!strcmp(a, "-d") && i + 1 < argc) {
            /* QEMU-compat: enable instruction trace for `-d in_asm`. */
            if (strstr(argv[i + 1], "in_asm"))
                g_trace_asm = 1;
            i++;
        }
        /* Silently ignore other QEMU-compat options. */
    }

    Sim *sim = sim_new(arch_name, machine_name);
    if (!sim) {
        fprintf(stderr, "c51sim: unknown arch/machine %s/%s\n",
                arch_name, machine_name ? machine_name : "(default)");
        return 2;
    }
    if (strcmp(sim_arch_name(sim), "mcs251") != 0) {
        /* 8051 / riscv 等通用路径 (load/run/dump/ram/retval) */
        if (bios && sim_load_firmware(sim, bios) != 0) {
            fprintf(stderr, "c51sim: cannot load firmware %s\n", bios);
            sim_free(sim);
            return 2;
        }
        FILE *lf = stdout;
        if (logpath) {
            lf = fopen(logpath, "w");
            if (!lf) {
                fprintf(stderr, "c51sim: cannot open log %s\n", logpath);
                sim_free(sim);
                return 2;
            }
        }
        FILE *serf = NULL;
        if (serial) {
            serf = fopen(serial, "wb");
            if (serf) sim_set_serial(sim, serf);
        }
        sim_run_ex(sim, max_cycles, max_steps, dump_every, lf);
        sim_dump_state(sim, lf, 0);
        if (print_run_state) sim_print_run_state(sim, stdout);
        sim_dump_ram(sim, dumpram);
        if (serf) fclose(serf);
        if (lf != stdout) fclose(lf);
        SimStopReason st = sim_stop_reason(sim);
        int rc = (st == SIM_STOP_CYCLE_LIMIT || st == SIM_STOP_STEP_LIMIT) ? 2 : 0;
        sim_free(sim);
        return rc;
    }
    if (strcmp(sim_arch_name(sim), "mcs251") != 0) {
        fprintf(stderr, "c51sim: unsupported arch %s\n", sim_arch_name(sim));
        sim_free(sim);
        return 2;
    }
    MCS251 *cpu = (MCS251 *)sim_cpu(sim);

    /* 批处理模式: 单进程顺序执行 run-list 中多个固件 (测试基础设施提速) */
    if (runlist) {
        int rc = run_batch(sim, runlist);
        sim_free(sim);
        return rc;
    }

    sim_reset(sim);
    cpu->code_lo = MCS251_CODE_SIZE;   /* 装载时记录实际代码范围 */
    /* 外部中断/LVD 激励覆盖 reset 默认 (默认 0 = 不覆盖) */
    if (g_int0_cy) cpu->int0_cycles = g_int0_cy;
    if (g_int2_cy) cpu->soc->exti.int2_cycles = g_int2_cy;
    if (g_int3_cy) cpu->soc->exti.int3_cycles = g_int3_cy;
    if (g_lvd_cy >= 0) cpu->soc->lvd.lvd_cy = g_lvd_cy;
    if (bios) {
        if (sim_load_firmware(sim, bios) != 0) {
            fprintf(stderr, "mcs251: cannot load firmware %s\n", bios);
            sim_free(sim);
            return 2;
        }
    }
    /* 函数符号表 (-sym): 启用函数级行为跟踪 */
    if (sympath) {
        FILE *sf = fopen(sympath, "r");
        if (sf) {
            char line[128];
            int cap = 64, n = 0;
            cpu->syms = malloc(cap * sizeof(*cpu->syms));
            while (fgets(line, sizeof line, sf)) {
                unsigned a;
                char nm[64];
                if (sscanf(line, "%x\t%63s", &a, nm) == 2) {
                    if (n >= cap) { cap *= 2; cpu->syms = realloc(cpu->syms, cap * sizeof(*cpu->syms)); }
                    cpu->syms[n].addr = (uint16_t)a;
                    cpu->syms[n].name = sim_xstrdup(nm);
                    n++;
                }
            }
            fclose(sf);
            if (n > 1)
                qsort(cpu->syms, n, sizeof(*cpu->syms), sym_cmp);   /* 防御: 保证二分查找升序 */
            cpu->sym_n = n;
            cpu->func_recs = calloc(n, sizeof(*cpu->func_recs));    /* 与 syms 同尺寸, 无 64 上限 */
            if (n) g_trace_func = 1;
        }
    }
    /* SFR 写日志缓冲 */
    if (sfrtrace) {
        cpu->sfr_trace_cap = 1 << 20;
        cpu->sfr_trace = malloc(cpu->sfr_trace_cap * sizeof(*cpu->sfr_trace));
        cpu->sfr_trace_n = 0;
    }
    if (xfrtrace) {
        cpu->xfr_trace_cap = 1 << 20;
        cpu->xfr_trace = malloc(cpu->xfr_trace_cap * sizeof(*cpu->xfr_trace));
        cpu->xfr_trace_n = 0;
    }
    /* 指令覆盖位图 */
    if (covfile) {
        cpu->cov_lo = 0;
        cpu->cov_hi = MCS251_CODE_SIZE - 1;
        cpu->cov_map = calloc((MCS251_CODE_SIZE + 7) / 8, 1);
        g_cov_on = 1;
    }
    if (logpath) {
        logf = fopen(logpath, "w");
        if (!logf) {
            fprintf(stderr, "mcs251: cannot open log %s\n", logpath);
            sim_free(sim);
            return 2;
        }
    }
    /* UART 输出: --serial FILE (多路 UART 共用, 逐字节) */
    if (serial) {
        cpu->serial_out = fopen(serial, "wb");
        if (!cpu->serial_out) {
            fprintf(stderr, "mcs251: cannot open serial output %s\n", serial);
            if (logf != stdout) fclose(logf);
            sim_free(sim);
            return 2;
        }
    }
    /* UART RX 注入: --input FILE (字节流 → UART1 RX, 每 800 周期 1 字节) */
/* UART RX 注入 (--input): 每 800 周期注 1 字节到 UART1.
 * 延迟注入: 模拟真实场景 (PC 在 MCU 完成 UART 初始化后才发数据),
 * 避免慢启动固件 (TCC) 在初始化前丢失全部注入。 */
    if (input) {
        FILE *if_ = fopen(input, "rb");
        if (if_) {
            uint8_t ibuf[4096];
            size_t n = fread(ibuf, 1, sizeof ibuf, if_);
            fclose(if_);
            g_rx_buf = malloc(n ? n : 1);
            memcpy(g_rx_buf, ibuf, n);
            g_rx_n = n; g_rx_i = 0;
            g_rx_last_cy = 20000;   /* 延迟注入起点 (周期) */
        }
    }

    /* 全部追踪开关已配置完成: 收拢为单一 features 掩码 (execute 热路径用) */
    mcs251_update_trace_features();

    /* Run with periodic dumps so the harness sees the final state. */
    sim_run_ex(sim, max_cycles, max_steps, dump_every, logf);
    sim_dump_state(sim, logf, 1);
    if (print_run_state) sim_print_run_state(sim, stdout);

    /* 全状态导出 (--dump-ram): 供功能测试验证任意内存/SFR/XFR 值。 */
    sim_dump_ram(sim, dumpram);

    /* 函数级行为报告 (依赖 -sym) */
    if (g_trace_func) {
        fprintf(logf, "\nFUNC-TRACE (%d syms):\n", cpu->sym_n);
        for (int f = 0; f < cpu->sym_n; f++) {
            const MCS251 *S = cpu;
            if (S->func_recs[f].reached) {
                char rb[8];
                if (S->func_recs[f].ret_done)
                    snprintf(rb, sizeof rb, "%04X", S->func_recs[f].ret_to);
                else
                    snprintf(rb, sizeof rb, "----");   /* 从未 RET (死循环) */
                fprintf(logf, "  %-28s entry=%04X cy=%llu wr=%u call=%u ret=%s\n",
                        S->syms[f].name, S->func_recs[f].entry,
                        (unsigned long long)S->func_recs[f].first_cy,
                        S->func_recs[f].sfr_writes, S->func_recs[f].calls, rb);
            }
        }
    }

    if (g_op_stats) {
        fprintf(logf, "\nOP-STATS (top 40):\n");
        int idx[256];
        for (int i = 0; i < 256; i++) idx[i] = i;
        for (int i = 0; i < 256; i++)
            for (int j = i + 1; j < 256; j++)
                if (cpu->op_stats[idx[j]] > cpu->op_stats[idx[i]]) {
                    int t = idx[i]; idx[i] = idx[j]; idx[j] = t;
                }
        for (int k = 0; k < 40 && k < 256; k++) {
            int o = idx[k];
            if (cpu->op_stats[o])
                fprintf(logf, "  %02X: %llu\n", o, (unsigned long long)cpu->op_stats[o]);
        }
    }

    if (logf != stdout)
        fclose(logf);

    /* 逃逸报告 + SFR 日志 + 覆盖位图输出 */
    if (cpu->escaped)
        fprintf(stderr, "ESCAPED: pc=%04X (src=%04X) cy=%llu\n",
                cpu->escape_pc, cpu->escape_src,
                (unsigned long long)cpu->cycles);
    if (cpu->ret_mismatch)
        fprintf(stderr, "RET-MISMATCH: %u 次 RET 目标在代码内但从未被 push (首个 RET@%04X->%04X SP=%04X 栈顶=%02X %02X %02X %02X %02X %02X) cy=%llu\n",
                (unsigned)cpu->ret_mismatch, cpu->ret_mismatch_src, cpu->ret_mismatch_pc,
                cpu->ret_mismatch_sp,
                cpu->ret_mismatch_stk[0], cpu->ret_mismatch_stk[1], cpu->ret_mismatch_stk[2],
                cpu->ret_mismatch_stk[3], cpu->ret_mismatch_stk[4], cpu->ret_mismatch_stk[5],
                (unsigned long long)cpu->cycles);
    if (cpu->restarts)
        fprintf(stderr, "RESTART: %u 次 main 返回重启 (RET 目标在代码外, 非违规)\n",
                (unsigned)cpu->restarts);
    if (cpu->restarts && cpu->restart_retval)
        fprintf(stderr, "RETVAL: 0x%04X\n", (unsigned)cpu->restart_retval);
    if (sfrtrace && cpu->sfr_trace) {
        FILE *tf = fopen(sfrtrace, "w");
        if (tf) {
            for (int i = 0; i < cpu->sfr_trace_n; i++)
                fprintf(tf, "%llu %02X %02X\n",
                        (unsigned long long)cpu->sfr_trace[i].cy,
                        cpu->sfr_trace[i].dir8, cpu->sfr_trace[i].val);
            fclose(tf);
        }
    }
    if (xfrtrace && cpu->xfr_trace) {
        FILE *tf = fopen(xfrtrace, "w");
        if (tf) {
            for (int i = 0; i < cpu->xfr_trace_n; i++)
                fprintf(tf, "%llu %04X %02X\n",
                        (unsigned long long)cpu->xfr_trace[i].cy,
                        cpu->xfr_trace[i].addr, cpu->xfr_trace[i].val);
            fclose(tf);
        }
    }
    if (covfile && cpu->cov_map) {
        FILE *cf = fopen(covfile, "w");
        if (cf) {
            for (uint64_t a = cpu->cov_lo; a <= cpu->cov_hi; a++)
                if (cpu->cov_map[(a - cpu->cov_lo) / 8] & (1 << ((a - cpu->cov_lo) % 8)))
                    fprintf(cf, "%04llx\n", (unsigned long long)a);
            fclose(cf);
        }
    }
    /* 退出码: 0=clean, 1=escaped, 2=timeout, 3=violation.
     * Keil main 返回 → 弹空栈/变量重启 (restarts>0) 是固有行为,
     * 其后的跑飞不算真逃逸。 */
    int rc = run_exit_code(cpu); sim_free(sim); return rc;
}
