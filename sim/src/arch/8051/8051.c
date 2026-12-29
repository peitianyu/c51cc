/*
 * 8051.c — 8051 架构核心（移植自 scripts/sim8051.py，语义逐条对齐）
 *
 * 状态 = struct SimCpu (8051.h)；对外通过 8051_arch.c 的 SimArchOps 接入
 * 统一仿真内核。保留 sim8051.py 的全部行为细节：寄存器 bank、PSW/P 标志、
 * 位寻址、MOVX/MOVC、T0/T1 定时器与中断、RET/SP<7、SJMP $ 等。
 */
#include "8051.h"
#include <string.h>

/* SFR 偏移 (SFR 地址 - 0x80) */
#define SFR_SP   0x01
#define SFR_DPL  0x02
#define SFR_DPH  0x03
#define SFR_TCON 0x08
#define SFR_TMOD 0x09
#define SFR_TL0  0x0A
#define SFR_TL1  0x0B
#define SFR_TH0  0x0C
#define SFR_TH1  0x0D
#define SFR_AUXR 0x0E
#define SFR_P2   0x20
#define SFR_IE   0x28
#define SFR_IP   0x38
#define SFR_PSW  0x50
#define SFR_ACC  0x60
#define SFR_B    0x70

static uint8_t bank_base(MCS51 *c)
{
    uint8_t psw = c->sfr[SFR_PSW];
    return (uint8_t)(((psw >> 3) & 0x03) * 8);
}

uint8_t mcs51_ld_reg8(MCS51 *c, int n)
{
    return c->iram[(bank_base(c) + n) & 0xFF];
}

void mcs51_st_reg8(MCS51 *c, int n, uint8_t v)
{
    c->iram[(bank_base(c) + n) & 0xFF] = v;
}

static uint8_t getr(MCS51 *c, int n) { return mcs51_ld_reg8(c, n); }
static void setr(MCS51 *c, int n, uint8_t v) { mcs51_st_reg8(c, n, v); }

static uint8_t acc_get(MCS51 *c) { return c->sfr[SFR_ACC]; }

static void set_cy(MCS51 *c, int v)
{
    if (v) c->sfr[SFR_PSW] |= 0x80;
    else   c->sfr[SFR_PSW] &= (uint8_t)~0x80;
}
static int get_cy(MCS51 *c) { return (c->sfr[SFR_PSW] >> 7) & 1; }

static void set_ac(MCS51 *c, int v)
{
    if (v) c->sfr[SFR_PSW] |= 0x40;
    else   c->sfr[SFR_PSW] &= (uint8_t)~0x40;
}

static void set_ov(MCS51 *c, int v)
{
    if (v) c->sfr[SFR_PSW] |= 0x04;
    else   c->sfr[SFR_PSW] &= (uint8_t)~0x04;
}

static void set_p(MCS51 *c)
{
    uint8_t a = c->sfr[SFR_ACC];
    int p = 0;
    for (int i = 0; i < 8; i++) p ^= (a >> i) & 1;
    if (p) c->sfr[SFR_PSW] |= 0x01;
    else   c->sfr[SFR_PSW] &= (uint8_t)~0x01;
}

static uint8_t read_sfr(MCS51 *c, uint8_t addr)
{
    if (addr == 0xD0) set_p(c);
    return c->sfr[(uint8_t)(addr - 0x80)];
}

static void write_sfr(MCS51 *c, uint8_t addr, uint8_t v)
{
    c->sfr[(uint8_t)(addr - 0x80)] = v;
    if (addr == 0xA8 || addr == 0xB8)
        c->irq_inhibit = 1;
    if (addr == 0xE0 || addr == 0xD0)
        set_p(c);
}

static void set_acc(MCS51 *c, uint8_t v)
{
    write_sfr(c, 0xE0, v);
}

static uint8_t read_direct(MCS51 *c, uint8_t addr)
{
    if (addr < 0x80) return c->iram[addr];
    return read_sfr(c, addr);
}

static void write_direct(MCS51 *c, uint8_t addr, uint8_t v)
{
    if (addr < 0x80) c->iram[addr] = v;
    else write_sfr(c, addr, v);
}

static uint8_t read_bit(MCS51 *c, uint8_t bit_addr)
{
    if (bit_addr < 0x80) {
        uint8_t byte_addr = (uint8_t)(0x20 + (bit_addr >> 3));
        int bit_n = bit_addr & 7;
        return (uint8_t)((c->iram[byte_addr] >> bit_n) & 1);
    } else {
        uint8_t sfr_addr = (uint8_t)(bit_addr & 0xF8);
        int bit_n = bit_addr & 7;
        return (uint8_t)((read_direct(c, sfr_addr) >> bit_n) & 1);
    }
}

static void write_bit(MCS51 *c, uint8_t bit_addr, uint8_t v)
{
    if (bit_addr < 0x80) {
        uint8_t byte_addr = (uint8_t)(0x20 + (bit_addr >> 3));
        int bit_n = bit_addr & 7;
        if (v) c->iram[byte_addr] |= (uint8_t)(1u << bit_n);
        else   c->iram[byte_addr] &= (uint8_t)~(1u << bit_n);
    } else {
        uint8_t sfr_addr = (uint8_t)(bit_addr & 0xF8);
        int bit_n = bit_addr & 7;
        uint8_t cur = read_direct(c, sfr_addr);
        if (v) cur |= (uint8_t)(1u << bit_n);
        else   cur &= (uint8_t)~(1u << bit_n);
        write_direct(c, sfr_addr, cur);
    }
}

static void push8(MCS51 *c, uint8_t v)
{
    uint8_t sp = (uint8_t)((c->sfr[SFR_SP] + 1) & 0xFF);
    c->sfr[SFR_SP] = sp;
    c->iram[sp] = v;
}

static uint8_t pop8(MCS51 *c)
{
    uint8_t sp = c->sfr[SFR_SP];
    uint8_t v = c->iram[sp];
    c->sfr[SFR_SP] = (uint8_t)((sp - 1) & 0xFF);
    return v;
}

static void push16(MCS51 *c, uint16_t v)
{
    push8(c, (uint8_t)(v & 0xFF));
    push8(c, (uint8_t)((v >> 8) & 0xFF));
}

static uint16_t pop16(MCS51 *c)
{
    uint8_t hi = pop8(c);
    uint8_t lo = pop8(c);
    return (uint16_t)(((uint16_t)hi << 8) | lo);
}

static uint8_t fetch8(MCS51 *c)
{
    uint8_t b = c->code[c->pc];
    c->pc = (uint16_t)((c->pc + 1) & 0xFFFF);
    return b;
}

static uint16_t fetch16(MCS51 *c)
{
    uint8_t hi = fetch8(c);
    uint8_t lo = fetch8(c);
    return (uint16_t)(((uint16_t)hi << 8) | lo);
}

static uint8_t add8(MCS51 *c, uint8_t a, uint8_t b, int cy)
{
    int r = (int)a + (int)b + cy;
    set_cy(c, r > 0xFF);
    set_ac(c, (((a & 0xF) + (b & 0xF) + cy) > 0xF));
    set_ov(c, (((a ^ r) & (b ^ r) & 0x80) != 0));
    return (uint8_t)(r & 0xFF);
}

static uint8_t sub8(MCS51 *c, uint8_t a, uint8_t b, int cy)
{
    int r = (int)a - (int)b - cy;
    set_cy(c, r < 0);
    set_ac(c, (((int)(a & 0xF) - (int)(b & 0xF) - cy) < 0));
    set_ov(c, (((a ^ b) & (a ^ r) & 0x80) != 0));
    return (uint8_t)(r & 0xFF);
}

/* ------------------------------------------------------------------ */
/* 定时器 / 中断 (逐条对齐 sim8051.py)                                */
/* ------------------------------------------------------------------ */
static void timer_tick(MCS51 *c, int which)
{
    uint8_t tmod = c->sfr[SFR_TMOD];
    uint8_t tcon = c->sfr[SFR_TCON];
    uint8_t tl_addr, th_addr, tf_bit;
    int mode;
    if (which == 0) {
        if (!(tcon & 0x10)) return;   /* TR0 */
        if (tmod & 0x04) return;      /* C/T0 */
        mode = tmod & 0x03;
        tl_addr = 0x8A; th_addr = 0x8C; tf_bit = 0x20;
    } else {
        if (!(tcon & 0x40)) return;   /* TR1 */
        if (tmod & 0x40) return;      /* C/T1 */
        mode = (tmod >> 4) & 0x03;
        tl_addr = 0x8B; th_addr = 0x8D; tf_bit = 0x80;
    }
    uint8_t tl = c->sfr[tl_addr - 0x80];
    uint8_t th = c->sfr[th_addr - 0x80];
    if (mode == 2) {
        uint8_t nv = (uint8_t)((tl + 1) & 0xFF);
        if (tl == 0xFF) {
            c->sfr[SFR_TCON] |= tf_bit;
            nv = th;
        }
        c->sfr[tl_addr - 0x80] = nv;
    } else if ((mode & 3) == 0) {
        uint8_t ntl = (uint8_t)((tl & 0x1F) + 1);
        if (ntl > 0x1F) {
            ntl = 0;
            uint8_t nth = (uint8_t)((th + 1) & 0xFF);
            if (th == 0xFF) c->sfr[SFR_TCON] |= tf_bit;
            th = nth;
        }
        c->sfr[th_addr - 0x80] = th;
        c->sfr[tl_addr - 0x80] = (uint8_t)((tl & 0xE0) | (ntl & 0x1F));
    } else {
        int cnt = ((th << 8) | tl) + 1;
        if (cnt > 0xFFFF) {
            c->sfr[SFR_TCON] |= tf_bit;
            cnt &= 0xFFFF;
        }
        c->sfr[th_addr - 0x80] = (uint8_t)((cnt >> 8) & 0xFF);
        c->sfr[tl_addr - 0x80] = (uint8_t)(cnt & 0xFF);
    }
}

static void soc_tick(MCS51 *c)
{
    if (c->in_isr) return;
    uint8_t auxr = c->sfr[SFR_AUXR];
    c->t0_sub++;
    int p0 = (auxr & 0x80) ? 1 : 12;
    if (c->t0_sub >= p0) {
        c->t0_sub = 0;
        timer_tick(c, 0);
    }
    c->t1_sub++;
    int p1 = (auxr & 0x40) ? 1 : 12;
    if (c->t1_sub >= p1) {
        c->t1_sub = 0;
        timer_tick(c, 1);
    }
}

static void check_interrupts(MCS51 *c)
{
    if (c->irq_inhibit) {
        c->irq_inhibit = 0;
        return;
    }
    if (c->in_isr || c->halted) return;
    uint8_t ie = c->sfr[SFR_IE];
    if (!(ie & 0x80)) return;
    uint8_t tcon = c->sfr[SFR_TCON];
    uint16_t vec = 0;
    if ((ie & 0x02) && (tcon & 0x20)) {
        vec = 0x000B;
        c->sfr[SFR_TCON] = (uint8_t)(tcon & ~0x20);
    } else if ((ie & 0x08) && (tcon & 0x80)) {
        vec = 0x001B;
        c->sfr[SFR_TCON] = (uint8_t)(tcon & ~0x80);
    }
    if (vec == 0) return;
    push16(c, c->pc);
    c->pc = vec;
    c->in_isr = 1;
}

/* ------------------------------------------------------------------ */
/* 复位 / 返回 / 单步执行                                             */
/* ------------------------------------------------------------------ */
void mcs51_reset(MCS51 *c)
{
    memset(c, 0, sizeof(*c));
    c->sfr[SFR_SP] = 0x07;
    c->last_op = -1;
}

uint16_t mcs51_retval(MCS51 *c)
{
    return (uint16_t)(((uint16_t)getr(c, 6) << 8) | getr(c, 7));
}

int mcs51_step(MCS51 *c)
{
    if (c->halted) return 0;
    uint8_t op = fetch8(c);
    c->last_op = op;

    if (op == 0x00) {                       /* NOP */
        /* nothing */
    } else if ((op & 0x1F) == 0x01) {       /* AJMP addr11 */
        uint8_t rel = fetch8(c);
        uint16_t page = (uint16_t)(c->pc & 0xF800);
        c->pc = (uint16_t)(page | ((op & 0xE0) << 3) | rel);
    } else if ((op & 0x1F) == 0x11) {       /* ACALL addr11 */
        uint8_t rel = fetch8(c);
        push16(c, c->pc);
        uint16_t page = (uint16_t)(c->pc & 0xF800);
        c->pc = (uint16_t)(page | ((op & 0xE0) << 3) | rel);
    } else if (op == 0x02) {                /* LJMP addr16 */
        c->pc = fetch16(c);
    } else if (op == 0x12) {                /* LCALL addr16 */
        uint16_t addr = fetch16(c);
        push16(c, c->pc);
        c->pc = addr;
    } else if (op == 0x22) {                /* RET */
        c->pc = pop16(c);
        if (c->sfr[SFR_SP] < 7) c->halted = 1;
        return 1;                           /* Python RET 提前返回 (不 tick) */
    } else if (op == 0x32) {                /* RETI */
        c->pc = pop16(c);
        c->in_isr = 0;
        c->irq_inhibit = 1;
    } else if (op == 0x03) {                /* RR A */
        uint8_t a = acc_get(c);
        uint8_t cy = a & 1;
        set_acc(c, (uint8_t)(((a >> 1) | (cy << 7)) & 0xFF));
    } else if (op == 0x13) {                /* RRC A */
        uint8_t cy = (uint8_t)get_cy(c);
        uint8_t a = acc_get(c);
        uint8_t new_cy = a & 1;
        set_acc(c, (uint8_t)(((a >> 1) | (cy << 7)) & 0xFF));
        set_cy(c, new_cy);
    } else if (op == 0x23) {                /* RL A */
        uint8_t a = acc_get(c);
        uint8_t cy = (uint8_t)((a >> 7) & 1);
        set_acc(c, (uint8_t)(((a << 1) | cy) & 0xFF));
    } else if (op == 0x33) {                /* RLC A */
        uint8_t cy = (uint8_t)get_cy(c);
        uint8_t a = acc_get(c);
        uint8_t new_cy = (uint8_t)((a >> 7) & 1);
        set_acc(c, (uint8_t)(((a << 1) | cy) & 0xFF));
        set_cy(c, new_cy);
    } else if (op == 0x04) {                /* INC A */
        set_acc(c, (uint8_t)((acc_get(c) + 1) & 0xFF));
    } else if (op == 0x14) {                /* DEC A */
        set_acc(c, (uint8_t)((acc_get(c) - 1) & 0xFF));
    } else if (op == 0x05) {                /* INC direct */
        uint8_t addr = fetch8(c);
        uint8_t v = read_direct(c, addr);
        write_direct(c, addr, (uint8_t)((v + 1) & 0xFF));
    } else if (op == 0x15) {                /* DEC direct */
        uint8_t addr = fetch8(c);
        uint8_t v = read_direct(c, addr);
        write_direct(c, addr, (uint8_t)((v - 1) & 0xFF));
    } else if (op == 0x06 || op == 0x07) {  /* INC @Ri */
        uint8_t ri = getr(c, op - 0x06);
        c->iram[ri] = (uint8_t)((c->iram[ri] + 1) & 0xFF);
    } else if (op == 0x16 || op == 0x17) {  /* DEC @Ri */
        uint8_t ri = getr(c, op - 0x16);
        c->iram[ri] = (uint8_t)((c->iram[ri] - 1) & 0xFF);
    } else if (op >= 0x08 && op <= 0x0F) { /* INC Rn */
        int n = op - 0x08;
        setr(c, n, (uint8_t)((getr(c, n) + 1) & 0xFF));
    } else if (op >= 0x18 && op <= 0x1F) { /* DEC Rn */
        int n = op - 0x18;
        setr(c, n, (uint8_t)((getr(c, n) - 1) & 0xFF));
    } else if (op == 0x10) {                /* JBC bit, rel */
        uint8_t bit = fetch8(c);
        int8_t rel = (int8_t)fetch8(c);
        if (read_bit(c, bit)) {
            write_bit(c, bit, 0);
            c->pc = (uint16_t)((c->pc + rel) & 0xFFFF);
        }
    } else if (op == 0x20) {                /* JB bit, rel */
        uint8_t bit = fetch8(c);
        int8_t rel = (int8_t)fetch8(c);
        if (read_bit(c, bit))
            c->pc = (uint16_t)((c->pc + rel) & 0xFFFF);
    } else if (op == 0x30) {                /* JNB bit, rel */
        uint8_t bit = fetch8(c);
        int8_t rel = (int8_t)fetch8(c);
        if (!read_bit(c, bit))
            c->pc = (uint16_t)((c->pc + rel) & 0xFFFF);
    } else if (op == 0x40) {                /* JC rel */
        int8_t rel = (int8_t)fetch8(c);
        if (get_cy(c)) c->pc = (uint16_t)((c->pc + rel) & 0xFFFF);
    } else if (op == 0x50) {                /* JNC rel */
        int8_t rel = (int8_t)fetch8(c);
        if (!get_cy(c)) c->pc = (uint16_t)((c->pc + rel) & 0xFFFF);
    } else if (op == 0x60) {                /* JZ rel */
        int8_t rel = (int8_t)fetch8(c);
        if (acc_get(c) == 0) c->pc = (uint16_t)((c->pc + rel) & 0xFFFF);
    } else if (op == 0x70) {                /* JNZ rel */
        int8_t rel = (int8_t)fetch8(c);
        if (acc_get(c) != 0) c->pc = (uint16_t)((c->pc + rel) & 0xFFFF);
    } else if (op == 0x80) {                /* SJMP rel */
        int8_t rel = (int8_t)fetch8(c);
        c->pc = (uint16_t)((c->pc + rel) & 0xFFFF);
    } else if (op == 0x72) {                /* ORL C, bit */
        uint8_t bit = fetch8(c);
        if (read_bit(c, bit)) set_cy(c, 1);
    } else if (op == 0xA0) {                /* ORL C, /bit */
        uint8_t bit = fetch8(c);
        if (!read_bit(c, bit)) set_cy(c, 1);
    } else if (op == 0x82) {                /* ANL C, bit */
        uint8_t bit = fetch8(c);
        if (!read_bit(c, bit)) set_cy(c, 0);
    } else if (op == 0xB0) {                /* ANL C, /bit */
        uint8_t bit = fetch8(c);
        if (read_bit(c, bit)) set_cy(c, 0);
    } else if (op == 0x92) {                /* MOV bit, C */
        uint8_t bit = fetch8(c);
        write_bit(c, bit, (uint8_t)get_cy(c));
    } else if (op == 0xA2) {                /* MOV C, bit */
        uint8_t bit = fetch8(c);
        set_cy(c, read_bit(c, bit));
    } else if (op == 0xB2) {                /* CPL bit */
        uint8_t bit = fetch8(c);
        uint8_t v = read_bit(c, bit);
        write_bit(c, bit, (uint8_t)(1 - v));
    } else if (op == 0xB3) {                /* CPL C */
        set_cy(c, 1 - get_cy(c));
    } else if (op == 0xC2) {                /* CLR bit */
        uint8_t bit = fetch8(c);
        write_bit(c, bit, 0);
    } else if (op == 0xC3) {                /* CLR C */
        set_cy(c, 0);
    } else if (op == 0xD2) {                /* SETB bit */
        uint8_t bit = fetch8(c);
        write_bit(c, bit, 1);
    } else if (op == 0xD3) {                /* SETB C */
        set_cy(c, 1);
    } else if (op == 0x73) {                /* JMP @A+DPTR */
        uint16_t dptr = (uint16_t)(((uint16_t)c->sfr[SFR_DPH] << 8) | c->sfr[SFR_DPL]);
        c->pc = (uint16_t)((acc_get(c) + dptr) & 0xFFFF);
    } else if (op == 0x83) {                /* MOVC A, @A+PC */
        set_acc(c, c->code[(c->pc + acc_get(c)) & 0xFFFF]);
        set_p(c);
    } else if (op == 0x93) {                /* MOVC A, @A+DPTR */
        uint16_t dptr = (uint16_t)(((uint16_t)c->sfr[SFR_DPH] << 8) | c->sfr[SFR_DPL]);
        set_acc(c, c->code[(dptr + acc_get(c)) & 0xFFFF]);
        set_p(c);
    } else if (op == 0x90) {                /* MOV DPTR, #imm16 */
        uint8_t hi = fetch8(c);
        uint8_t lo = fetch8(c);
        c->sfr[SFR_DPL] = lo;
        c->sfr[SFR_DPH] = hi;
    } else if (op == 0xA3) {                /* INC DPTR */
        uint8_t lo = c->sfr[SFR_DPL];
        uint8_t hi = c->sfr[SFR_DPH];
        int v = ((hi << 8) | lo) + 1;
        c->sfr[SFR_DPL] = (uint8_t)(v & 0xFF);
        c->sfr[SFR_DPH] = (uint8_t)((v >> 8) & 0xFF);
    } else if (op == 0x84) {                /* DIV AB */
        uint8_t a = acc_get(c);
        uint8_t b = c->sfr[SFR_B];
        if (b == 0) {
            set_ov(c, 1);
            set_cy(c, 0);
        } else {
            set_acc(c, (uint8_t)(a / b));
            c->sfr[SFR_B] = (uint8_t)(a % b);
            set_ov(c, 0);
            set_cy(c, 0);
        }
    } else if (op == 0xA4) {                /* MUL AB */
        int r = (int)acc_get(c) * (int)c->sfr[SFR_B];
        set_acc(c, (uint8_t)(r & 0xFF));
        c->sfr[SFR_B] = (uint8_t)((r >> 8) & 0xFF);
        set_cy(c, 0);
        set_ov(c, c->sfr[SFR_B] != 0);
    } else if (op == 0xA5) {                /* reserved */
        c->halted = 1;
    } else if (op == 0xD4) {                /* DA A */
        int a = acc_get(c);
        if ((a & 0xF) > 9 || read_bit(c, 0xD6))
            a += 6;
        if (a > 0x99 || get_cy(c)) {
            a += 0x60;
            set_cy(c, 1);
        }
        set_acc(c, (uint8_t)(a & 0xFF));
    } else if (op == 0x85) {                /* MOV direct, direct */
        uint8_t src = fetch8(c);
        uint8_t dst = fetch8(c);
        write_direct(c, dst, read_direct(c, src));
    } else if (op == 0x86 || op == 0x87) {  /* MOV direct, @Ri */
        uint8_t ri = getr(c, op - 0x86);
        uint8_t addr = fetch8(c);
        write_direct(c, addr, c->iram[ri]);
    } else if (op >= 0x88 && op <= 0x8F) {  /* MOV direct, Rn */
        int n = op - 0x88;
        uint8_t addr = fetch8(c);
        write_direct(c, addr, getr(c, n));
    } else if (op == 0x75) {                /* MOV direct, #imm */
        uint8_t addr = fetch8(c);
        uint8_t imm = fetch8(c);
        write_direct(c, addr, imm);
    } else if (op == 0x76 || op == 0x77) {  /* MOV @Ri, #imm */
        uint8_t ri = getr(c, op - 0x76);
        c->iram[ri] = fetch8(c);
    } else if (op >= 0x78 && op <= 0x7F) {  /* MOV Rn, #imm */
        int n = op - 0x78;
        setr(c, n, fetch8(c));
    } else if (op == 0xA6 || op == 0xA7) {  /* MOV @Ri, direct */
        uint8_t ri = getr(c, op - 0xA6);
        uint8_t addr = fetch8(c);
        c->iram[ri] = read_direct(c, addr);
    } else if (op >= 0xA8 && op <= 0xAF) {  /* MOV Rn, direct */
        int n = op - 0xA8;
        uint8_t addr = fetch8(c);
        setr(c, n, read_direct(c, addr));
    } else if (op == 0xE5) {                /* MOV A, direct */
        uint8_t addr = fetch8(c);
        set_acc(c, read_direct(c, addr));
        set_p(c);
    } else if (op == 0xE6 || op == 0xE7) {  /* MOV A, @Ri */
        uint8_t ri = getr(c, op - 0xE6);
        set_acc(c, c->iram[ri]);
        set_p(c);
    } else if (op >= 0xE8 && op <= 0xEF) {  /* MOV A, Rn */
        int n = op - 0xE8;
        set_acc(c, getr(c, n));
        set_p(c);
    } else if (op == 0x74) {                /* MOV A, #imm */
        set_acc(c, fetch8(c));
        set_p(c);
    } else if (op == 0xF5) {                /* MOV direct, A */
        uint8_t addr = fetch8(c);
        write_direct(c, addr, acc_get(c));
    } else if (op == 0xF6 || op == 0xF7) {  /* MOV @Ri, A */
        uint8_t ri = getr(c, op - 0xF6);
        c->iram[ri] = acc_get(c);
    } else if (op >= 0xF8) {                /* MOV Rn, A */
        int n = op - 0xF8;
        setr(c, n, acc_get(c));
    } else if (op == 0xE4) {                /* CLR A */
        set_acc(c, 0);
    } else if (op == 0xF4) {                /* CPL A */
        set_acc(c, (uint8_t)(~acc_get(c)));
        set_p(c);
    } else if (op == 0xC4) {                /* SWAP A */
        uint8_t a = acc_get(c);
        set_acc(c, (uint8_t)(((a << 4) | (a >> 4)) & 0xFF));
    } else if (op == 0xC5) {                /* XCH A, direct */
        uint8_t addr = fetch8(c);
        uint8_t v = read_direct(c, addr);
        write_direct(c, addr, acc_get(c));
        set_acc(c, v);
        set_p(c);
    } else if (op == 0xC6 || op == 0xC7) {  /* XCH A, @Ri */
        uint8_t ri = getr(c, op - 0xC6);
        uint8_t v = c->iram[ri];
        c->iram[ri] = acc_get(c);
        set_acc(c, v);
        set_p(c);
    } else if (op >= 0xC8 && op <= 0xCF) {  /* XCH A, Rn */
        int n = op - 0xC8;
        uint8_t v = getr(c, n);
        setr(c, n, acc_get(c));
        set_acc(c, v);
        set_p(c);
    } else if (op == 0xD6 || op == 0xD7) {  /* XCHD A, @Ri */
        uint8_t ri = getr(c, op - 0xD6);
        uint8_t v = c->iram[ri];
        c->iram[ri] = (uint8_t)((v & 0xF0) | (acc_get(c) & 0x0F));
        set_acc(c, (uint8_t)((acc_get(c) & 0xF0) | (v & 0x0F)));
    } else if (op == 0xC0) {                /* PUSH direct */
        uint8_t addr = fetch8(c);
        push8(c, read_direct(c, addr));
    } else if (op == 0xD0) {                /* POP direct */
        uint8_t addr = fetch8(c);
        write_direct(c, addr, pop8(c));
    } else if (op == 0x42 || op == 0x43) {  /* ORL direct, A / #imm */
        uint8_t addr = fetch8(c);
        uint8_t imm = (op == 0x43) ? fetch8(c) : acc_get(c);
        write_direct(c, addr, (uint8_t)(read_direct(c, addr) | imm));
    } else if (op == 0x52 || op == 0x53) {  /* ANL direct, A / #imm */
        uint8_t addr = fetch8(c);
        uint8_t imm = (op == 0x53) ? fetch8(c) : acc_get(c);
        write_direct(c, addr, (uint8_t)(read_direct(c, addr) & imm));
    } else if (op == 0x62 || op == 0x63) {  /* XRL direct, A / #imm */
        uint8_t addr = fetch8(c);
        uint8_t imm = (op == 0x63) ? fetch8(c) : acc_get(c);
        write_direct(c, addr, (uint8_t)(read_direct(c, addr) ^ imm));
    } else if (op == 0xE0) {                /* MOVX A, @DPTR */
        uint16_t dptr = (uint16_t)(((uint16_t)c->sfr[SFR_DPH] << 8) | c->sfr[SFR_DPL]);
        set_acc(c, c->xram[dptr]);
        set_p(c);
    } else if (op == 0xE2 || op == 0xE3) {  /* MOVX A, @Ri */
        uint8_t ri = getr(c, op - 0xE2);
        uint8_t p2 = read_sfr(c, 0xA0);
        uint16_t addr = (uint16_t)(((uint16_t)p2 << 8) | ri);
        set_acc(c, c->xram[addr]);
        set_p(c);
    } else if (op == 0xF0) {                /* MOVX @DPTR, A */
        uint16_t dptr = (uint16_t)(((uint16_t)c->sfr[SFR_DPH] << 8) | c->sfr[SFR_DPL]);
        c->xram[dptr] = acc_get(c);
    } else if (op == 0xF2 || op == 0xF3) {  /* MOVX @Ri, A */
        uint8_t ri = getr(c, op - 0xF2);
        uint8_t p2 = read_sfr(c, 0xA0);
        uint16_t addr = (uint16_t)(((uint16_t)p2 << 8) | ri);
        c->xram[addr] = acc_get(c);
    } else if (op == 0xB4 || op == 0xB5) {  /* CJNE A, #imm/direct, rel */
        uint8_t imm = fetch8(c);
        int8_t rel = (int8_t)fetch8(c);
        uint8_t v = (op == 0xB5) ? read_direct(c, imm) : imm;
        set_cy(c, acc_get(c) < v);
        if (acc_get(c) != v) c->pc = (uint16_t)((c->pc + rel) & 0xFFFF);
    } else if (op == 0xB6 || op == 0xB7) {  /* CJNE @Ri, #imm, rel */
        uint8_t ri = getr(c, op - 0xB6);
        uint8_t imm = fetch8(c);
        int8_t rel = (int8_t)fetch8(c);
        uint8_t v = c->iram[ri];
        set_cy(c, v < imm);
        if (v != imm) c->pc = (uint16_t)((c->pc + rel) & 0xFFFF);
    } else if (op >= 0xB8 && op <= 0xBF) {  /* CJNE Rn, #imm, rel */
        int n = op - 0xB8;
        uint8_t imm = fetch8(c);
        int8_t rel = (int8_t)fetch8(c);
        uint8_t v = getr(c, n);
        set_cy(c, v < imm);
        if (v != imm) c->pc = (uint16_t)((c->pc + rel) & 0xFFFF);
    } else if (op == 0xD5) {                /* DJNZ direct, rel */
        uint8_t addr = fetch8(c);
        int8_t rel = (int8_t)fetch8(c);
        uint8_t v = (uint8_t)((read_direct(c, addr) - 1) & 0xFF);
        write_direct(c, addr, v);
        if (v != 0) c->pc = (uint16_t)((c->pc + rel) & 0xFFFF);
    } else if (op >= 0xD8 && op <= 0xDF) {  /* DJNZ Rn, rel */
        int n = op - 0xD8;
        int8_t rel = (int8_t)fetch8(c);
        uint8_t v = (uint8_t)((getr(c, n) - 1) & 0xFF);
        setr(c, n, v);
        if (v != 0) c->pc = (uint16_t)((c->pc + rel) & 0xFFFF);
    } else if (op >= 0x24 && op <= 0x2F) {  /* ADD A, src */
        uint8_t lo = (uint8_t)(op & 0x0F);
        uint8_t v = (lo == 4) ? fetch8(c) :
                    (lo == 5) ? read_direct(c, fetch8(c)) :
                    (lo == 6) ? c->iram[getr(c, 0)] :
                    (lo == 7) ? c->iram[getr(c, 1)] : getr(c, lo - 8);
        set_acc(c, add8(c, acc_get(c), v, 0));
        set_p(c);
    } else if (op >= 0x34 && op <= 0x3F) {  /* ADDC A, src */
        uint8_t lo = (uint8_t)(op & 0x0F);
        uint8_t v = (lo == 4) ? fetch8(c) :
                    (lo == 5) ? read_direct(c, fetch8(c)) :
                    (lo == 6) ? c->iram[getr(c, 0)] :
                    (lo == 7) ? c->iram[getr(c, 1)] : getr(c, lo - 8);
        uint8_t cy = (uint8_t)get_cy(c);
        set_acc(c, add8(c, acc_get(c), v, cy));
        set_p(c);
    } else if (op >= 0x44 && op <= 0x4F) {  /* ORL A, src */
        uint8_t lo = (uint8_t)(op & 0x0F);
        uint8_t v = (lo == 4) ? fetch8(c) :
                    (lo == 5) ? read_direct(c, fetch8(c)) :
                    (lo == 6) ? c->iram[getr(c, 0)] :
                    (lo == 7) ? c->iram[getr(c, 1)] : getr(c, lo - 8);
        set_acc(c, (uint8_t)(acc_get(c) | v));
        set_p(c);
    } else if (op >= 0x54 && op <= 0x5F) {  /* ANL A, src */
        uint8_t lo = (uint8_t)(op & 0x0F);
        uint8_t v = (lo == 4) ? fetch8(c) :
                    (lo == 5) ? read_direct(c, fetch8(c)) :
                    (lo == 6) ? c->iram[getr(c, 0)] :
                    (lo == 7) ? c->iram[getr(c, 1)] : getr(c, lo - 8);
        set_acc(c, (uint8_t)(acc_get(c) & v));
        set_p(c);
    } else if (op >= 0x64 && op <= 0x6F) {  /* XRL A, src */
        uint8_t lo = (uint8_t)(op & 0x0F);
        uint8_t v = (lo == 4) ? fetch8(c) :
                    (lo == 5) ? read_direct(c, fetch8(c)) :
                    (lo == 6) ? c->iram[getr(c, 0)] :
                    (lo == 7) ? c->iram[getr(c, 1)] : getr(c, lo - 8);
        set_acc(c, (uint8_t)(acc_get(c) ^ v));
        set_p(c);
    } else if (op >= 0x94 && op <= 0x9F) {  /* SUBB A, src */
        uint8_t lo = (uint8_t)(op & 0x0F);
        uint8_t v = (lo == 4) ? fetch8(c) :
                    (lo == 5) ? read_direct(c, fetch8(c)) :
                    (lo == 6) ? c->iram[getr(c, 0)] :
                    (lo == 7) ? c->iram[getr(c, 1)] : getr(c, lo - 8);
        uint8_t cy = (uint8_t)get_cy(c);
        set_acc(c, sub8(c, acc_get(c), v, cy));
        set_p(c);
    } else {
        /* 未定义 opcode: 与 sim8051.py 一致 → halt */
        c->halted = 1;
    }

    soc_tick(c);
    check_interrupts(c);
    return !c->halted;
}
