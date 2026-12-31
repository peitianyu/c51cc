/*
 * mcs251_arch.c — MCS-251 (Source Mode / STC32G) 架构适配层
 *
 * 把 MCS-251 实现包装成统一仿真内核的 SimArchOps：
 *   - 状态 = MCS251 (即 struct SimCpu)
 *   - 执行 = mcs251_execute_one (外设 tick 由机器设备表驱动)
 *   - 内存/加载/dump/返回值/终止判定 经 ops 暴露给 sim/core
 * 具体指令语义仍在 mem.c/alu.c/cpu.c/decode_impl.inc/stc32g_soc.c 中，保持逐字节一致。
 */
#include "mcs251.h"
#include "stc32g_soc.h"
#include "sim.h"
#include <string.h>

/* ------------------------------------------------------------------ */
/* dump_state — byte-compatible with QEMU target/mcs251/cpu.c          */
/* ------------------------------------------------------------------ */
void mcs251_dump_state(MCS251 *c, FILE *f)
{
    int i;
    uint8_t bank = c->psw & (PSW_RS1 | PSW_RS0);

    fprintf(f, "\n");
    fprintf(f, "PC:      %04x\n", c->pc);
    fprintf(f, "SP:      %04x\n",
            c->rf[RF_SPX] | (c->rf[RF_SPX + 1] << 8));
    fprintf(f, "A:       %02x   B:    %02x\n",
            c->rf[RF_ACC], c->rf[RF_B]);
    fprintf(f, "PSW:     %02x   PSW1: %02x\n", c->psw, c->psw1);
    fprintf(f, "DPTR0:   %02x%02x   DPTR1: %02x%02x\n",
            c->dph0, c->dpl0, c->dph1, c->dpl1);
    fprintf(f, "PORTS:  P0=%02x P1=%02x P2=%02x P3=%02x P4=%02x P5=%02x P6=%02x P7=%02x\n",
            c->sfr[0x00], c->sfr[0x10], c->sfr[0x20], c->sfr[0x30],
            c->sfr[0x40], c->sfr[0x48], c->sfr[0x68], c->sfr[0x78]);

    fprintf(f, "\n");
    for (i = 0; i < 16; i++) {
        uint8_t v = (i < 8) ? c->iram[bank + i] : c->rf[i];
        fprintf(f, "R[%02d]:  %02x   ", i, v);
        if ((i % 8) == 7)
            fprintf(f, "\n");
    }
    fprintf(f, "WR6=%02x%02x\n", c->iram[bank + 7], c->iram[bank + 6]);
    {
        int sp = c->rf[RF_SPX] | (c->rf[RF_SPX + 1] << 8);
        fprintf(f, "SP=%04X STK:", sp);
        for (int k = sp - 16; k < sp + 8; k++) {
            if (k >= 0 && k < MCS251_IRAM_SIZE)
                fprintf(f, " %02X", c->iram[k]);
            else
                fprintf(f, " --");
        }
        fprintf(f, "\n");
    }
    fprintf(f, "\n");
    fflush(f);
}

/* ------------------------------------------------------------------ */
/* --dump-ram 全状态导出                                             */
/* ------------------------------------------------------------------ */
static void write_dumpram(MCS251 *cpu, const char *dumpram)
{
    if (!dumpram) return;
    FILE *df = fopen(dumpram, "w");
    if (!df) return;
    fprintf(df, "PC=%04X\n", cpu->pc);
    fprintf(df, "SP=%04X\n",
            cpu->rf[RF_SPX] | (cpu->rf[RF_SPX + 1] << 8));
    fprintf(df, "PSW=%02X\n", cpu->psw);
    fprintf(df, "PSW1=%02X\n", cpu->psw1);
    fprintf(df, "CYCLES=%llu\n", (unsigned long long)cpu->cycles);
    for (int i = 0; i < 16; i++)
        fprintf(df, "R%02X=%02X\n", i, mcs251_ld_reg8(cpu, i));
    fprintf(df, "[IRAM]\n");
    for (int a = 0; a < MCS251_IRAM_SIZE; a++)
        if (cpu->iram[a])
            fprintf(df, "%04X=%02X\n", a, cpu->iram[a]);
    fprintf(df, "[SFR]\n");
    for (int i = 0; i < MCS251_SFR_SIZE; i++) {
        uint8_t v = cpu->sfr[i];
        switch (0x80 + i) {
        case 0x99: v = cpu->soc->uart.rx_sbuf[0]; break;
        case 0x9B: v = cpu->soc->uart.rx_sbuf[1]; break;
        case 0xAD: v = cpu->soc->uart.rx_sbuf[2]; break;
        case 0xFE: v = cpu->soc->uart.rx_sbuf[3]; break;
        default: break;
        }
        fprintf(df, "%02X=%02X\n", 0x80 + i, v);
    }
    fprintf(df, "[XFR]\n");
    for (int i = 0; i < MCS251_XFR_SIZE; i++)
        fprintf(df, "%04X=%02X\n", MCS251_XFR_LO + i, cpu->xfr[i]);
    fprintf(df, "[XRAM]\n");
    for (int a = 0; a < MCS251_XRAM_SIZE; a++)
        if (cpu->xram[a])
            fprintf(df, "%04X=%02X\n", a, cpu->xram[a]);
    fclose(df);
}

/* ------------------------------------------------------------------ */
/* 内存访问（API / 加载器）                                           */
/* ------------------------------------------------------------------ */
static uint8_t mcs251_read8(MCS251 *c, SimSpace sp, uint32_t addr)
{
    switch (sp) {
    case SIM_SPACE_CODE:  return c->code[addr & (MCS251_CODE_SIZE - 1)];
    case SIM_SPACE_IRAM:
    case SIM_SPACE_EDATA: return mcs251_ld_iram8(c, addr);
    case SIM_SPACE_XDATA: return c->xram[addr & (MCS251_XRAM_SIZE - 1)];
    case SIM_SPACE_SFR:
        if (addr < 0x80 || addr > 0xFF) return 0;
        return mcs251_ld_direct8(c, (uint8_t)addr);
    case SIM_SPACE_XFR:
        if (addr < MCS251_XFR_LO || addr >= 0x10000) return 0;
        return mcs251_ld_xfr8(c, (uint16_t)addr);
    case SIM_SPACE_EEPROM:
        return c->eeprom[addr & (MCS251_EEPROM_SIZE - 1)];
    default:
        return 0;
    }
}

static void mcs251_write8(MCS251 *c, SimSpace sp, uint32_t addr, uint8_t v)
{
    switch (sp) {
    case SIM_SPACE_CODE:
        addr &= (MCS251_CODE_SIZE - 1);
        c->code[addr] = v;
        if (addr < c->code_lo) c->code_lo = addr;
        if (addr > c->code_hi) c->code_hi = addr;
        break;
    case SIM_SPACE_IRAM:
    case SIM_SPACE_EDATA:
        mcs251_st_iram8(c, addr, v);
        break;
    case SIM_SPACE_XDATA:
        c->xram[addr & (MCS251_XRAM_SIZE - 1)] = v;
        break;
    case SIM_SPACE_SFR:
        if (addr >= 0x80 && addr <= 0xFF)
            mcs251_st_direct8(c, (uint8_t)addr, v);
        break;
    case SIM_SPACE_XFR:
        if (addr >= MCS251_XFR_LO && addr < 0x10000)
            mcs251_st_xfr8(c, (uint16_t)addr, v);
        break;
    case SIM_SPACE_EEPROM:
        c->eeprom[addr & (MCS251_EEPROM_SIZE - 1)] = v;
        break;
    default:
        break;
    }
}

static int mcs251_read_mem(MCS251 *c, SimSpace sp, uint32_t addr, void *buf, size_t n)
{
    uint8_t *p = (uint8_t *)buf;
    for (size_t i = 0; i < n; i++)
        p[i] = mcs251_read8(c, sp, addr + (uint32_t)i);
    return 0;
}

static int mcs251_write_mem(MCS251 *c, SimSpace sp, uint32_t addr, const void *buf, size_t n)
{
    const uint8_t *p = (const uint8_t *)buf;
    for (size_t i = 0; i < n; i++)
        mcs251_write8(c, sp, addr + (uint32_t)i, p[i]);
    return 0;
}

/* HEX 记录地址 → (space, addr)：保持旧 load_hex 的 STC32G 路由语义 */
static int mcs251_map_load_addr(MCS251 *c, uint32_t a, int base_seen,
                                SimSpace *sp, uint32_t *addr)
{
    (void)c;
    if ((a >> 24) == 0xFF || (a & 0xFF0000u) == 0xFF0000u) {
        *sp = SIM_SPACE_CODE;
        *addr = a & 0xFFFF;
        return 1;
    }
    if (!base_seen) {
        *sp = SIM_SPACE_CODE;
        *addr = a & 0xFFFF;
        return 1;
    }
    if (a < MCS251_IRAM_SIZE) {
        *sp = SIM_SPACE_EDATA;
        *addr = a;
        return 1;
    }
    if ((a >> 24) == 0x01 || (a & 0xFF0000u) == 0x010000u) {
        *sp = SIM_SPACE_XDATA;
        *addr = a & 0xFFFF;
        return 1;
    }
    return 0;
}

static void mcs251_set_code_range(MCS251 *c, uint32_t lo, uint32_t hi)
{
    c->code_lo = lo;
    c->code_hi = hi;
}

/* ------------------------------------------------------------------ */
/* SimArchOps 实现                                                    */
/* ------------------------------------------------------------------ */
static int arch_init(SimCpu *cpu, Sim *sim)
{
    MCS251 *c = (MCS251 *)cpu;
    c->sim = sim;
    return 0;
}

static void arch_reset(SimCpu *cpu)
{
    mcs251_reset((MCS251 *)cpu);
}

static void arch_destroy(SimCpu *cpu)
{
    (void)cpu;
}

static void arch_pre_step(SimCpu *cpu, Sim *sim)
{
    MCS251 *c = (MCS251 *)cpu;
    c->cycles = sim_cycles(sim);
    /* RETI 后的第一条指令执行前不响应中断 (8051 硬件规则) */
    if (c->irq_after_reti) {
        c->irq_after_reti = 0;
        return;
    }
    if (c->irq_requested)
        mcs251_poll_interrupt(c);
}

static int arch_step(SimCpu *cpu, Sim *sim)
{
    MCS251 *c = (MCS251 *)cpu;
    c->cycles = sim_cycles(sim);
    return mcs251_execute_one(c);
}

static void arch_tick(SimCpu *cpu, Sim *sim, uint32_t cycles)
{
    MCS251 *c = (MCS251 *)cpu;
    (void)sim;
    c->cycles = cycles;
    /* SoC 外设 tick 由机器设备 stc32g_soc 的 tick 回调驱动 (sim/core 分派) */
}

static int arch_poll_interrupt(SimCpu *cpu, Sim *sim)
{
    (void)sim;
    return mcs251_poll_interrupt((MCS251 *)cpu);
}

static int arch_get_pc(SimCpu *cpu, uint64_t *pc)
{
    if (!pc) return -1;
    *pc = ((MCS251 *)cpu)->pc;
    return 0;
}

static int arch_set_pc(SimCpu *cpu, uint64_t pc)
{
    ((MCS251 *)cpu)->pc = (uint16_t)pc;
    return 0;
}

static int arch_reg_count(SimCpu *cpu)
{
    (void)cpu;
    return 20;
}

static int arch_reg_read(SimCpu *cpu, int idx, uint64_t *val)
{
    MCS251 *c = (MCS251 *)cpu;
    if (!val) return -1;
    if (idx >= 0 && idx < 16) { *val = mcs251_ld_reg8(c, idx); return 0; }
    switch (idx) {
    case 16: *val = c->pc; return 0;
    case 17: *val = c->rf[RF_SPX] | (c->rf[RF_SPX + 1] << 8); return 0;
    case 18: *val = c->psw; return 0;
    case 19: *val = c->psw1; return 0;
    default: return -1;
    }
}

static int arch_reg_write(SimCpu *cpu, int idx, uint64_t val)
{
    MCS251 *c = (MCS251 *)cpu;
    if (idx >= 0 && idx < 16) { mcs251_st_reg8(c, idx, (uint8_t)val); return 0; }
    switch (idx) {
    case 16: c->pc = (uint16_t)val; return 0;
    case 17: c->rf[RF_SPX] = val & 0xFF; c->rf[RF_SPX + 1] = (val >> 8) & 0xFF; return 0;
    case 18: c->psw = (uint8_t)val; return 0;
    case 19: c->psw1 = (uint8_t)val; return 0;
    default: return -1;
    }
}

static void arch_dump_state(SimCpu *cpu, FILE *out, int qemu_compat)
{
    (void)qemu_compat;
    mcs251_dump_state((MCS251 *)cpu, out);
}

static void arch_dump_ram(SimCpu *cpu, const char *path)
{
    write_dumpram((MCS251 *)cpu, path);
}

static int arch_stop_check(SimCpu *cpu, Sim *sim, SimStopReason *out)
{
    MCS251 *c = (MCS251 *)cpu;
    (void)sim;
    if (!out) return 0;
    if (c->escaped) *out = SIM_STOP_ESCAPED;
    else if (c->restarts) *out = SIM_STOP_RET_ESCAPE;
    else *out = SIM_STOP_NONE;
    return 0;
}

static void arch_on_cycle_limit(SimCpu *cpu)
{
    ((MCS251 *)cpu)->hit_cycle_limit = 1;
}

static int arch_retval(SimCpu *cpu, uint64_t *val, int *width)
{
    MCS251 *c = (MCS251 *)cpu;
    if (val) *val = c->restarts ? c->restart_retval : mcs251_ld_wrj16(c, 6);
    if (width) *width = 2;
    return 0;
}

static const SimArchOps mcs251_arch_ops = {
    .name = "mcs251",
    .state_size = sizeof(MCS251),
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
    .read8 = mcs251_read8,
    .write8 = mcs251_write8,
    .read_mem = mcs251_read_mem,
    .write_mem = mcs251_write_mem,
    .map_load_addr = mcs251_map_load_addr,
    .set_code_range = mcs251_set_code_range,
};

const SimArchDesc sim_arch_mcs251 = {
    .name = "mcs251",
    .ops = &mcs251_arch_ops,
};
