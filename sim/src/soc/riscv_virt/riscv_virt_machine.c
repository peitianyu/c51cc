/* riscv_virt_machine.c — 最小 RISC-V 机器 (RAM + CLINT + UART16550)
 *
 * 内存映射:
 *   RAM       0x10000000, 64KB (SimBus Region, 默认大端总线由 arch 小端访问)
 *   CLINT     0x02000000, 64KB (mtime/mtimecmp/msip)
 *   UART16550 0x20000000, 256B
 */
#include "sim.h"
#include "riscv.h"
#include "clint.h"
#include "uart16550.h"
#include <stdlib.h>
#include <string.h>

typedef struct RiscvVirtState {
    uint8_t *ram;
    SimUart16550 uart;
    SimClint clint;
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

    SimBus *bus = sim_bus(m->sim);
    SimRegion ram_reg = {
        .name = "ram",
        .base = RV32_RAM_BASE,
        .size = RV32_RAM_SIZE,
        .access = SIM_ACCESS_R | SIM_ACCESS_W | SIM_ACCESS_X,
        .owner = st->ram,
        .read = NULL,
        .write = NULL,
    };
    sim_bus_add_region(bus, &ram_reg);

    sim_uart16550_init(&st->uart, SIM_UART16550_BASE, NULL);
    sim_machine_add_device(m, &st->uart.dev);
    SimRegion uart_reg = {
        .name = "uart16550",
        .base = SIM_UART16550_BASE,
        .size = SIM_UART16550_SIZE,
        .access = SIM_ACCESS_R | SIM_ACCESS_W,
        .owner = &st->uart,
        .read = sim_uart16550_read,
        .write = sim_uart16550_write,
    };
    sim_bus_add_region(bus, &uart_reg);

    sim_clint_init(&st->clint, SIM_CLINT_BASE, cpu ? &cpu->csr[RV_CSR_MIP] : NULL);
    sim_machine_add_device(m, &st->clint.dev);
    SimRegion clint_reg = {
        .name = "clint",
        .base = SIM_CLINT_BASE,
        .size = SIM_CLINT_SIZE,
        .access = SIM_ACCESS_R | SIM_ACCESS_W,
        .owner = &st->clint,
        .read = sim_clint_read,
        .write = sim_clint_write,
    };
    sim_bus_add_region(bus, &clint_reg);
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
