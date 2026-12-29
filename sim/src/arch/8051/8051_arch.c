/*
 * 8051_arch.c — 8051 架构适配层：SimArchOps + dump/内存访问/终止策略
 *
 * 终止策略对齐 sim8051.py 的 run_until_halt_or_sjmp_self：
 *   - 首个 LCALL/ACALL 记录 baseline SP
 *   - RET 后 SP < baseline - 1 → main 返回 (SIM_STOP_RET_BELOW_SP)
 *   - SJMP $ (0x80 0xFE) → 停机 (SIM_STOP_HALTED)
 *   - RET 后 SP < 7 / 非法 opcode → halted
 * 返回值 ABI：R6:R7 (高:低)，与 c51cc/Keil 约定一致。
 */
#include "8051.h"
#include "sim.h"
#include <stdio.h>
#include <string.h>

#define SFR_SP  0x81
#define SFR_PSW 0xD0

static void dump_ram_8051(MCS51 *c, const char *path)
{
    if (!path) return;
    FILE *df = fopen(path, "w");
    if (!df) return;
    fprintf(df, "PC=%04X\n", c->pc);
    fprintf(df, "SP=%02X\n", c->sfr[SFR_SP - 0x80]);
    fprintf(df, "PSW=%02X\n", c->sfr[SFR_PSW - 0x80]);
    fprintf(df, "CYCLES=%llu\n", (unsigned long long)c->cycles);
    for (int i = 0; i < 8; i++)
        fprintf(df, "R%02X=%02X\n", i, mcs51_ld_reg8(c, i));
    fprintf(df, "[IRAM]\n");
    for (int a = 0; a < 0x100; a++)
        if (c->iram[a]) fprintf(df, "%02X=%02X\n", a, c->iram[a]);
    fprintf(df, "[SFR]\n");
    for (int i = 0; i < 0x80; i++)
        fprintf(df, "%02X=%02X\n", 0x80 + i, c->sfr[i]);
    fprintf(df, "[XRAM]\n");
    for (int a = 0; a < 0x10000; a++)
        if (c->xram[a]) fprintf(df, "%04X=%02X\n", a, c->xram[a]);
    fclose(df);
}

static void dump_state_8051(MCS51 *c, FILE *out, int qemu_compat)
{
    (void)qemu_compat;
    fprintf(out, "\n");
    fprintf(out, "PC:      %04x\n", c->pc);
    fprintf(out, "SP:      %02x\n", c->sfr[SFR_SP - 0x80]);
    fprintf(out, "A:       %02x   B:    %02x\n",
            c->sfr[0xE0 - 0x80], c->sfr[0xF0 - 0x80]);
    fprintf(out, "PSW:     %02x\n", c->sfr[SFR_PSW - 0x80]);
    fprintf(out, "DPTR:    %02x%02x\n",
            c->sfr[0x83 - 0x80], c->sfr[0x82 - 0x80]);
    fprintf(out, "PORTS:  P0=%02x P1=%02x P2=%02x P3=%02x\n",
            c->sfr[0x00], c->sfr[0x10], c->sfr[0x20], c->sfr[0x30]);
    fprintf(out, "\n");
    for (int i = 0; i < 8; i++)
        fprintf(out, "R[%02d]:  %02x   %s", i, mcs51_ld_reg8(c, i),
                (i % 8) == 7 ? "\n" : "");
    fprintf(out, "R6:R7=%02x%02x\n",
            mcs51_ld_reg8(c, 6), mcs51_ld_reg8(c, 7));
    fflush(out);
}

/* ------------------------------------------------------------------ */
/* 内存访问                                                           */
/* ------------------------------------------------------------------ */
static uint8_t sim8051_read8(MCS51 *c, SimSpace sp, uint32_t addr)
{
    switch (sp) {
    case SIM_SPACE_CODE:  return c->code[addr & 0xFFFF];
    case SIM_SPACE_IRAM:
    case SIM_SPACE_EDATA: return c->iram[addr & 0xFF];
    case SIM_SPACE_XDATA: return c->xram[addr & 0xFFFF];
    case SIM_SPACE_SFR:
        if (addr < 0x80 || addr > 0xFF) return 0;
        return c->sfr[addr - 0x80];
    default:
        return 0;
    }
}

static void sim8051_write8(MCS51 *c, SimSpace sp, uint32_t addr, uint8_t v)
{
    switch (sp) {
    case SIM_SPACE_CODE:
        c->code[addr & 0xFFFF] = v;
        break;
    case SIM_SPACE_IRAM:
    case SIM_SPACE_EDATA:
        c->iram[addr & 0xFF] = v;
        break;
    case SIM_SPACE_XDATA:
        c->xram[addr & 0xFFFF] = v;
        break;
    case SIM_SPACE_SFR:
        if (addr >= 0x80 && addr <= 0xFF) {
            c->sfr[addr - 0x80] = v;
            if (addr == 0xA8 || addr == 0xB8) c->irq_inhibit = 1;
            if (addr == 0xE0 || addr == 0xD0) {
                uint8_t a = c->sfr[0x60];
                int p = 0;
                for (int i = 0; i < 8; i++) p ^= (a >> i) & 1;
                if (p) c->sfr[0x50] |= 0x01;
                else   c->sfr[0x50] &= (uint8_t)~0x01;
            }
        }
        break;
    default:
        break;
    }
}

static int sim8051_read_mem(MCS51 *c, SimSpace sp, uint32_t addr, void *buf, size_t n)
{
    uint8_t *p = (uint8_t *)buf;
    for (size_t i = 0; i < n; i++)
        p[i] = sim8051_read8(c, sp, addr + (uint32_t)i);
    return 0;
}

static int sim8051_write_mem(MCS51 *c, SimSpace sp, uint32_t addr, const void *buf, size_t n)
{
    const uint8_t *p = (const uint8_t *)buf;
    for (size_t i = 0; i < n; i++)
        sim8051_write8(c, sp, addr + (uint32_t)i, p[i]);
    return 0;
}

static int sim8051_map_load_addr(MCS51 *c, uint32_t linear, int base_seen,
                                 SimSpace *sp, uint32_t *addr)
{
    (void)c;
    (void)base_seen;
    /* 8051 固件只有 CODE 空间 (与 sim8051.load_hex 一致: 16 位地址) */
    *sp = SIM_SPACE_CODE;
    *addr = linear & 0xFFFF;
    return 1;
}

/* ------------------------------------------------------------------ */
/* SimArchOps                                                         */
/* ------------------------------------------------------------------ */
static int arch_init(SimCpu *cpu, Sim *sim)
{
    MCS51 *c = (MCS51 *)cpu;
    c->sim = sim;
    return 0;
}

static void arch_reset(SimCpu *cpu)
{
    mcs51_reset((MCS51 *)cpu);
}

static void arch_destroy(SimCpu *cpu)
{
    (void)cpu;
}

static void arch_pre_step(SimCpu *cpu, Sim *sim)
{
    MCS51 *c = (MCS51 *)cpu;
    (void)sim;
    if (c->halted) return;
    if (!sim_in_run_loop(sim)) return;   /* step() 语义不拦截 SJMP$/baseline */
    uint8_t op = c->code[c->pc];
    if (!c->baseline_valid && (op == 0x12 || (op & 0x1F) == 0x11)) {
        c->baseline_sp = c->sfr[SFR_SP - 0x80];
        c->baseline_valid = 1;
    }
    if (op == 0x80 && c->code[(c->pc + 1) & 0xFFFF] == 0xFE) {
        c->sjmp_self = 1;
        c->halted = 1;
    }
}

static int arch_step(SimCpu *cpu, Sim *sim)
{
    (void)sim;
    return mcs51_step((MCS51 *)cpu);
}

static void arch_tick(SimCpu *cpu, Sim *sim, uint32_t cycles)
{
    MCS51 *c = (MCS51 *)cpu;
    (void)sim;
    c->cycles = cycles;
}

static int arch_poll_interrupt(SimCpu *cpu, Sim *sim)
{
    (void)cpu;
    (void)sim;
    return 0;
}

static int arch_get_pc(SimCpu *cpu, uint64_t *pc)
{
    if (!pc) return -1;
    *pc = ((MCS51 *)cpu)->pc;
    return 0;
}

static int arch_set_pc(SimCpu *cpu, uint64_t pc)
{
    ((MCS51 *)cpu)->pc = (uint16_t)pc;
    return 0;
}

static int arch_reg_count(SimCpu *cpu)
{
    (void)cpu;
    return 15;
}

static int arch_reg_read(SimCpu *cpu, int idx, uint64_t *val)
{
    MCS51 *c = (MCS51 *)cpu;
    if (!val) return -1;
    if (idx >= 0 && idx < 8) { *val = mcs51_ld_reg8(c, idx); return 0; }
    switch (idx) {
    case 8:  *val = c->pc; return 0;
    case 9:  *val = c->sfr[SFR_SP - 0x80]; return 0;
    case 10: *val = c->sfr[SFR_PSW - 0x80]; return 0;
    case 11: *val = c->sfr[0xE0 - 0x80]; return 0;
    case 12: *val = c->sfr[0xF0 - 0x80]; return 0;
    case 13: *val = c->sfr[0x83 - 0x80]; return 0;
    case 14: *val = c->sfr[0x82 - 0x80]; return 0;
    default: return -1;
    }
}

static int arch_reg_write(SimCpu *cpu, int idx, uint64_t val)
{
    MCS51 *c = (MCS51 *)cpu;
    if (idx >= 0 && idx < 8) { mcs51_st_reg8(c, idx, (uint8_t)val); return 0; }
    switch (idx) {
    case 8:  c->pc = (uint16_t)val; return 0;
    case 9:  c->sfr[SFR_SP - 0x80] = (uint8_t)val; return 0;
    case 10: c->sfr[SFR_PSW - 0x80] = (uint8_t)val; return 0;
    case 11: c->sfr[0xE0 - 0x80] = (uint8_t)val; return 0;
    case 12: c->sfr[0xF0 - 0x80] = (uint8_t)val; return 0;
    case 13: c->sfr[0x83 - 0x80] = (uint8_t)val; return 0;
    case 14: c->sfr[0x82 - 0x80] = (uint8_t)val; return 0;
    default: return -1;
    }
}

static void arch_dump_state(SimCpu *cpu, FILE *out, int qemu_compat)
{
    dump_state_8051((MCS51 *)cpu, out, qemu_compat);
}

static void arch_dump_ram(SimCpu *cpu, const char *path)
{
    dump_ram_8051((MCS51 *)cpu, path);
}

static int arch_stop_check(SimCpu *cpu, Sim *sim, SimStopReason *out)
{
    MCS51 *c = (MCS51 *)cpu;
    (void)sim;
    if (!out) return 0;
    if (c->halted) {
        *out = SIM_STOP_HALTED;
        return 0;
    }
    if (c->last_op == 0x22 && c->baseline_valid) {
        int sp = c->sfr[SFR_SP - 0x80];
        if (sp < (int)c->baseline_sp - 1) {
            c->halted = 1;
            *out = SIM_STOP_RET_BELOW_SP;
            return 0;
        }
    }
    *out = SIM_STOP_NONE;
    return 0;
}

static void arch_on_cycle_limit(SimCpu *cpu)
{
    (void)cpu;
}

static int arch_retval(SimCpu *cpu, uint64_t *val, int *width)
{
    if (val) *val = mcs51_retval((MCS51 *)cpu);
    if (width) *width = 2;
    return 0;
}

static const SimArchOps sim8051_arch_ops = {
    .name = "8051",
    .state_size = sizeof(MCS51),
    .init = arch_init,
    .reset = arch_reset,
    .destroy = arch_destroy,
    .pre_step = arch_pre_step,
    .step = arch_step,
    .tick = arch_tick,
    .poll_interrupt = arch_poll_interrupt,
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
    .read8 = sim8051_read8,
    .write8 = sim8051_write8,
    .read_mem = sim8051_read_mem,
    .write_mem = sim8051_write_mem,
    .map_load_addr = sim8051_map_load_addr,
    .set_code_range = NULL,
};

const SimArchDesc sim_arch_8051 = {
    .name = "8051",
    .ops = &sim8051_arch_ops,
};
