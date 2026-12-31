/* registry.c — 架构/机器注册表
 *
 * 新增架构/机器：在对应目录定义 SimArchDesc/SimMachineDesc，并在此加入表项
 * （与编译器侧 compiler/main.c 的 BACKEND_* 选择对应，但支持运行期多架构共存）。
 */
#include "sim.h"
#include <string.h>

extern const SimArchDesc sim_arch_mcs251;
extern const SimArchDesc sim_arch_8051;
extern const SimArchDesc sim_arch_riscv;
extern const SimMachineDesc sim_machine_stc32g;
extern const SimMachineDesc sim_machine_plain8051;
extern const SimMachineDesc sim_machine_riscv_virt;

static const SimArchDesc *const arch_table[] = {
    &sim_arch_mcs251,
    &sim_arch_8051,
    &sim_arch_riscv,
    NULL,
};

static const SimMachineDesc *const machine_table[] = {
    &sim_machine_stc32g,
    &sim_machine_plain8051,
    &sim_machine_riscv_virt,
    NULL,
};

const SimArchDesc *sim_find_arch(const char *name)
{
    if (!name || !*name) return arch_table[0];
    for (int i = 0; arch_table[i]; i++)
        if (strcmp(arch_table[i]->name, name) == 0)
            return arch_table[i];
    return NULL;
}

const SimMachineDesc *sim_find_machine(const char *name, const char *arch_name)
{
    const SimMachineDesc *fallback = NULL;
    for (int i = 0; machine_table[i]; i++) {
        const SimMachineDesc *m = machine_table[i];
        if (arch_name && m->arch_name && strcmp(m->arch_name, arch_name) != 0)
            continue;
        if (!fallback) fallback = m;
        if (!name || !*name) return m;
        if (strcmp(m->name, name) == 0) return m;
        /* 兼容旧用法: -machine mcs251 视为该架构默认机器 */
        if (arch_name && strcmp(name, arch_name) == 0) return m;
    }
    return (name && *name) ? NULL : fallback;
}
