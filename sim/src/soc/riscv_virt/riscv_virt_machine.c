/* riscv_virt_machine.c — 最小 RV32I 机器 (RAM @ 0x10000000, 64KB)
 *
 * Phase 6 接口验证: 只注册平坦 RAM 区域；未来可在此挂接 CLINT/PLIC/UART 等
 * sim/devices 设备。
 */
#include "sim.h"
#include "riscv.h"
#include <stdlib.h>
#include <string.h>

typedef struct RiscvVirtState {
    uint8_t *ram;
} RiscvVirtState;

static void rv_build(SimMachine *m)
{
    if (!m || !m->sim) return;
    RiscvVirtState *st = calloc(1, sizeof(*st));
    if (!st) return;
    st->ram = calloc(1, RV32_RAM_SIZE);
    if (!st->ram) { free(st); return; }
    m->state = st;
    RV32 *cpu = (RV32 *)sim_cpu(m->sim);
    if (cpu) {
        cpu->ram = st->ram;
        cpu->ram_size = RV32_RAM_SIZE;
    }
    SimRegion reg = {
        .name = "ram",
        .base = RV32_RAM_BASE,
        .size = RV32_RAM_SIZE,
        .access = SIM_ACCESS_R | SIM_ACCESS_W | SIM_ACCESS_X,
        .owner = st->ram,
        .read = NULL,
        .write = NULL,
    };
    sim_bus_add_region(sim_bus(m->sim), &reg);
}

static void rv_reset(SimMachine *m)
{
    if (!m || !m->state) return;
    RiscvVirtState *st = (RiscvVirtState *)m->state;
    memset(st->ram, 0, RV32_RAM_SIZE);
}

static void rv_destroy(SimMachine *m)
{
    if (!m || !m->state) return;
    RiscvVirtState *st = (RiscvVirtState *)m->state;
    free(st->ram);
    free(st);
    m->state = NULL;
}

const SimMachineDesc sim_machine_riscv_virt = {
    .name = "riscv_virt",
    .arch_name = "riscv",
    .build = rv_build,
    .reset = rv_reset,
    .tick = NULL,
    .destroy = rv_destroy,
};
