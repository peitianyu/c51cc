/* riscv_arch.c — RV32I SimArchOps 适配层 */
#include "riscv.h"
#include "sim.h"
#include <stdio.h>
#include <string.h>

static uint32_t rv_code_addr(RV32 *c, uint32_t addr)
{
    if (addr < c->ram_size) return RV32_RAM_BASE + addr;
    return addr;
}

static uint8_t rv_read8(RV32 *c, SimSpace sp, uint32_t addr)
{
    if (sp == SIM_SPACE_CODE) addr = rv_code_addr(c, addr);
    if (c->ram && addr >= RV32_RAM_BASE && addr < RV32_RAM_BASE + c->ram_size)
        return c->ram[addr - RV32_RAM_BASE];
    return 0;
}

static void rv_write8(RV32 *c, SimSpace sp, uint32_t addr, uint8_t v)
{
    if (sp == SIM_SPACE_CODE) addr = rv_code_addr(c, addr);
    if (c->ram && addr >= RV32_RAM_BASE && addr < RV32_RAM_BASE + c->ram_size)
        c->ram[addr - RV32_RAM_BASE] = v;
}

static int rv_read_mem(RV32 *c, SimSpace sp, uint32_t addr, void *buf, size_t n)
{
    uint8_t *p = (uint8_t *)buf;
    for (size_t i = 0; i < n; i++)
        p[i] = rv_read8(c, sp, addr + (uint32_t)i);
    return 0;
}

static int rv_write_mem(RV32 *c, SimSpace sp, uint32_t addr, const void *buf, size_t n)
{
    const uint8_t *p = (const uint8_t *)buf;
    for (size_t i = 0; i < n; i++)
        rv_write8(c, sp, addr + (uint32_t)i, p[i]);
    return 0;
}

static int rv_map_load_addr(RV32 *c, uint32_t linear, int base_seen,
                            SimSpace *sp, uint32_t *addr)
{
    (void)base_seen;
    *sp = SIM_SPACE_CODE;
    if (linear >= RV32_RAM_BASE && linear < RV32_RAM_BASE + c->ram_size)
        *addr = linear - RV32_RAM_BASE;
    else if (linear < c->ram_size)
        *addr = linear;
    else
        return 0;
    return 1;
}

static int arch_init(SimCpu *cpu, Sim *sim)
{
    RV32 *c = (RV32 *)cpu;
    c->sim = sim;
    return 0;
}

static void arch_reset(SimCpu *cpu)
{
    rv32_reset((RV32 *)cpu);
}

static void arch_destroy(SimCpu *cpu) { (void)cpu; }

static void arch_pre_step(SimCpu *cpu, Sim *sim)
{
    (void)sim;
    rv32_pre_step((RV32 *)cpu);
}

static int arch_step(SimCpu *cpu, Sim *sim)
{
    (void)sim;
    return rv32_step((RV32 *)cpu);
}

static void arch_tick(SimCpu *cpu, Sim *sim, uint32_t cycles)
{
    RV32 *c = (RV32 *)cpu;
    (void)sim;
    c->cycles = cycles;
}

static int arch_get_pc(SimCpu *cpu, uint64_t *pc)
{
    if (!pc) return -1;
    *pc = ((RV32 *)cpu)->pc;
    return 0;
}

static int arch_set_pc(SimCpu *cpu, uint64_t pc)
{
    ((RV32 *)cpu)->pc = (uint32_t)pc;
    return 0;
}

static int arch_reg_count(SimCpu *cpu) { (void)cpu; return 33; }

static int arch_reg_read(SimCpu *cpu, int idx, uint64_t *val)
{
    RV32 *c = (RV32 *)cpu;
    if (!val) return -1;
    if (idx >= 0 && idx < 32) { *val = c->x[idx]; return 0; }
    if (idx == 32) { *val = c->pc; return 0; }
    return -1;
}

static int arch_reg_write(SimCpu *cpu, int idx, uint64_t val)
{
    RV32 *c = (RV32 *)cpu;
    if (idx > 0 && idx < 32) { c->x[idx] = (uint32_t)val; return 0; }
    if (idx == 0) return 0; /* x0 恒 0 */
    if (idx == 32) { c->pc = (uint32_t)val; return 0; }
    return -1;
}

static void arch_dump_state(SimCpu *cpu, FILE *out, int qemu_compat)
{
    RV32 *c = (RV32 *)cpu;
    (void)qemu_compat;
    fprintf(out, "\n");
    fprintf(out, "PC:      %08x\n", c->pc);
    for (int i = 0; i < 32; i++)
        fprintf(out, "X%02d:    %08x%s", i, c->x[i], (i % 4 == 3) ? "\n" : "   ");
    fprintf(out, "\n");
    fflush(out);
}

static void arch_dump_ram(SimCpu *cpu, const char *path)
{
    RV32 *c = (RV32 *)cpu;
    if (!path) return;
    FILE *f = fopen(path, "w");
    if (!f) return;
    fprintf(f, "PC=%08X\n", c->pc);
    for (int i = 0; i < 32; i++)
        fprintf(f, "X%02d=%08X\n", i, c->x[i]);
    fprintf(f, "[RAM]\n");
    if (c->ram) {
        for (uint32_t a = 0; a < c->ram_size; a++)
            if (c->ram[a]) fprintf(f, "%04X=%02X\n", a, c->ram[a]);
    }
    fclose(f);
}

static int arch_stop_check(SimCpu *cpu, Sim *sim, SimStopReason *out)
{
    RV32 *c = (RV32 *)cpu;
    (void)sim;
    if (!out) return 0;
    if (!c->halted) { *out = SIM_STOP_NONE; return 0; }
    if (c->stop_kind == 2) *out = SIM_STOP_ILLEGAL_OPCODE;
    else if (c->stop_kind == 3) *out = SIM_STOP_ESCAPED;
    else if (c->stop_kind == 4) *out = SIM_STOP_EXCEPTION;
    else *out = SIM_STOP_HALTED;
    return 0;
}

static void arch_on_cycle_limit(SimCpu *cpu) { (void)cpu; }

static int arch_retval(SimCpu *cpu, uint64_t *val, int *width)
{
    if (val) *val = rv32_retval((RV32 *)cpu);
    if (width) *width = 4;
    return 0;
}

static const SimArchOps riscv_arch_ops = {
    .name = "riscv",
    .state_size = sizeof(RV32),
    .init = arch_init,
    .reset = arch_reset,
    .destroy = arch_destroy,
    .pre_step = arch_pre_step,
    .step = arch_step,
    .tick = arch_tick,
    .poll_interrupt = NULL,
    .get_pc = arch_get_pc,
    .set_pc = arch_set_pc,
    .reg_count = arch_reg_count,
    .reg_read = arch_reg_read,
    .reg_write = arch_reg_write,
    .dump_state = arch_dump_state,
    .dump_ram = arch_dump_ram,
    .disasm = NULL,
    .stop_check = arch_stop_check,
    .on_cycle_limit = arch_on_cycle_limit,
    .retval = arch_retval,
    .read8 = rv_read8,
    .write8 = rv_write8,
    .read_mem = rv_read_mem,
    .write_mem = rv_write_mem,
    .map_load_addr = rv_map_load_addr,
    .set_code_range = NULL,
};

const SimArchDesc sim_arch_riscv = {
    .name = "riscv",
    .ops = &riscv_arch_ops,
};
