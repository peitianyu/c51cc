/* timer8051.c — 8051 Timer0/Timer1 设备 (逐条对齐 sim8051.py 时序/行为) */
#include "timer8051.h"
#include <string.h>

#define SFR_TCON 0x08   /* 0x88 */
#define SFR_TMOD 0x09   /* 0x89 */
#define SFR_TL0  0x0A   /* 0x8A */
#define SFR_TL1  0x0B   /* 0x8B */
#define SFR_TH0  0x0C   /* 0x8C */
#define SFR_TH1  0x0D   /* 0x8D */
#define SFR_AUXR 0x0E   /* 0x8E */

static void timer_tick(SimTimer8051 *t, int which)
{
    uint8_t *sfr = t->sfr;
    uint8_t tmod = sfr[SFR_TMOD];
    uint8_t tcon = sfr[SFR_TCON];
    uint8_t tl_addr, th_addr, tf_bit;
    int mode;
    if (which == 0) {
        if (!(tcon & 0x10)) return;   /* TR0 */
        if (tmod & 0x04) return;      /* C/T0: counter mode (not modelled) */
        mode = tmod & 0x03;
        tl_addr = 0x8A; th_addr = 0x8C; tf_bit = 0x20;
    } else {
        if (!(tcon & 0x40)) return;   /* TR1 */
        if (tmod & 0x40) return;      /* C/T1 */
        mode = (tmod >> 4) & 0x03;
        tl_addr = 0x8B; th_addr = 0x8D; tf_bit = 0x80;
    }
    uint8_t tl = sfr[tl_addr - 0x80];
    uint8_t th = sfr[th_addr - 0x80];
    if (mode == 2) {
        uint8_t nv = (uint8_t)((tl + 1) & 0xFF);
        if (tl == 0xFF) {
            sfr[SFR_TCON] |= tf_bit;
            nv = th;
        }
        sfr[tl_addr - 0x80] = nv;
    } else if ((mode & 3) == 0) {
        uint8_t ntl = (uint8_t)((tl & 0x1F) + 1);
        if (ntl > 0x1F) {
            ntl = 0;
            uint8_t nth = (uint8_t)((th + 1) & 0xFF);
            if (th == 0xFF) sfr[SFR_TCON] |= tf_bit;
            th = nth;
        }
        sfr[th_addr - 0x80] = th;
        sfr[tl_addr - 0x80] = (uint8_t)((tl & 0xE0) | (ntl & 0x1F));
    } else {
        int cnt = ((th << 8) | tl) + 1;
        if (cnt > 0xFFFF) {
            sfr[SFR_TCON] |= tf_bit;
            cnt &= 0xFFFF;
        }
        sfr[th_addr - 0x80] = (uint8_t)((cnt >> 8) & 0xFF);
        sfr[tl_addr - 0x80] = (uint8_t)(cnt & 0xFF);
    }
}

void sim_timer8051_reset(SimTimer8051 *t)
{
    if (!t) return;
    t->t0_sub = 0;
    t->t1_sub = 0;
}

void sim_timer8051_tick(SimTimer8051 *t)
{
    if (!t || !t->sfr) return;
    uint8_t auxr = t->sfr[SFR_AUXR];
    t->t0_sub++;
    int p0 = (auxr & 0x80) ? 1 : 12;
    if (t->t0_sub >= p0) {
        t->t0_sub = 0;
        timer_tick(t, 0);
    }
    t->t1_sub++;
    int p1 = (auxr & 0x40) ? 1 : 12;
    if (t->t1_sub >= p1) {
        t->t1_sub = 0;
        timer_tick(t, 1);
    }
}

static int dev_reset(SimDevice *dev, Sim *sim)
{
    (void)sim;
    sim_timer8051_reset((SimTimer8051 *)dev->state);
    return 0;
}

void sim_timer8051_init(SimTimer8051 *t, uint8_t *sfr)
{
    memset(t, 0, sizeof(*t));
    t->sfr = sfr;
    t->dev.name = "timer8051";
    t->dev.state = t;
    t->dev.reset = dev_reset;
}
