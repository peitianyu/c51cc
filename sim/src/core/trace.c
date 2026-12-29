/* trace.c — 通用 trace/dump 辅助
 *
 * 架构专属寄存器格式由 ArchOps.dump_state/dump_ram 提供；这里提供通用的
 * 运行状态行格式化（供 CLI/测试复用，不影响 251 现有 QEMU 兼容输出）。
 */
#include "sim_internal.h"

void sim_print_run_state(const Sim *s, FILE *out)
{
    if (!s || !out) return;
    SimRunState st;
    sim_run_state(s, &st);
    fprintf(out, "arch=%s machine=%s pc=%04llX cycles=%llu icount=%llu stop=%d\n",
            sim_arch_name(s), sim_machine_name(s),
            (unsigned long long)st.pc,
            (unsigned long long)st.cycles,
            (unsigned long long)st.icount,
            (int)st.stop);
}
