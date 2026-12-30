/* stc32g_timer.c — STC32G Timer T0-T4 设备 (逐条对齐原 soc.c 行为) */
#include "stc32g_timer.h"
#include <string.h>

#define XFR_BASE 0xFA00u

#define TCON_TR0  0x10
#define TCON_TR1  0x40
#define TCON_TF0  0x20
#define TCON_TF1  0x80
#define AUXR_T0x12 0x80
#define AUXR_T1x12 0x40
#define AUXR_T2R   0x10
#define AUXR_T2x12 0x04
#define T4T3M_T4R   0x80
#define T4T3M_T4x12 0x20
#define T4T3M_T3R   0x08
#define T4T3M_T3x12 0x02
#define XFR_TM0PS   0xFEA0
#define XFR_TM1PS   0xFEA1
#define XFR_TM2PS   0xFEA2
#define XFR_TM3PS   0xFEA3
#define XFR_TM4PS   0xFEA4

static int timer_running(const SimTimer32G *t, int which)
{
    const uint8_t *sfr = t->sfr;
    switch (which) {
    case 0: return (sfr[0x88 - 0x80] & TCON_TR0) ? 1 : 0;
    case 1: return (sfr[0x88 - 0x80] & TCON_TR1) ? 1 : 0;
    case 2: return (sfr[0x8E - 0x80] & AUXR_T2R) ? 1 : 0;
    case 3: return (sfr[0xDD - 0x80] & T4T3M_T3R) ? 1 : 0;
    case 4: return (sfr[0xDD - 0x80] & T4T3M_T4R) ? 1 : 0;
    }
    return 0;
}

static uint32_t timer_period(const SimTimer32G *t, int which)
{
    const uint8_t *sfr = t->sfr;
    const uint8_t *xfr = t->xfr;
    int twelve = 0, ps = 0;
    switch (which) {
    case 0: twelve = !(sfr[0x8E - 0x80] & AUXR_T0x12);
            ps = xfr[XFR_TM0PS - XFR_BASE]; break;
    case 1: twelve = !(sfr[0x8E - 0x80] & AUXR_T1x12);
            ps = xfr[XFR_TM1PS - XFR_BASE]; break;
    case 2: twelve = !(sfr[0x8E - 0x80] & AUXR_T2x12);
            ps = xfr[XFR_TM2PS - XFR_BASE]; break;
    case 3: twelve = !(sfr[0xDD - 0x80] & T4T3M_T3x12);
            ps = xfr[XFR_TM3PS - XFR_BASE]; break;
    case 4: twelve = !(sfr[0xDD - 0x80] & T4T3M_T4x12);
            ps = xfr[XFR_TM4PS - XFR_BASE]; break;
    }
    return (uint32_t)(twelve ? 12 : 1) * (uint32_t)(ps + 1);
}

static uint16_t timer_cnt_get(const SimTimer32G *t, int which)
{
    const uint8_t *sfr = t->sfr;
    switch (which) {
    case 0: return (uint16_t)((sfr[0x8C - 0x80] << 8) | sfr[0x8A - 0x80]);
    case 1: return (uint16_t)((sfr[0x8D - 0x80] << 8) | sfr[0x8B - 0x80]);
    case 2: return (uint16_t)((sfr[0xD6 - 0x80] << 8) | sfr[0xD7 - 0x80]);
    case 3: return (uint16_t)((sfr[0xD4 - 0x80] << 8) | sfr[0xD5 - 0x80]);
    case 4: return (uint16_t)((sfr[0xD2 - 0x80] << 8) | sfr[0xD3 - 0x80]);
    }
    return 0;
}

static void timer_cnt_set(SimTimer32G *t, int which, uint16_t v)
{
    uint8_t *sfr = t->sfr;
    switch (which) {
    case 0: sfr[0x8C - 0x80] = v >> 8; sfr[0x8A - 0x80] = v & 0xFF; break;
    case 1: sfr[0x8D - 0x80] = v >> 8; sfr[0x8B - 0x80] = v & 0xFF; break;
    case 2: sfr[0xD6 - 0x80] = v >> 8; sfr[0xD7 - 0x80] = v & 0xFF; break;
    case 3: sfr[0xD4 - 0x80] = v >> 8; sfr[0xD5 - 0x80] = v & 0xFF; break;
    case 4: sfr[0xD2 - 0x80] = v >> 8; sfr[0xD3 - 0x80] = v & 0xFF; break;
    }
}

void sim_stc32g_timer_reset(SimTimer32G *t)
{
    if (!t) return;
    memset(t->t_reload, 0, sizeof(t->t_reload));
    memset(t->t_sub, 0, sizeof(t->t_sub));
    t->tf2 = t->tf3 = t->tf4 = 0;
}

void sim_stc32g_timer_reload_note(SimTimer32G *t, int which)
{
    if (!t || which < 0 || which > 4) return;
    t->t_reload[which] = timer_cnt_get(t, which);
}

static void timer_overflow(SimTimer32G *t, int which)
{
    switch (which) {
    case 0: t->sfr[0x88 - 0x80] |= TCON_TF0; break;
    case 1: t->sfr[0x88 - 0x80] |= TCON_TF1; break;
    case 2: t->tf2 = 1; break;
    case 3: t->tf3 = 1; break;
    case 4: t->tf4 = 1; break;
    }
    if (t->irq_requested) *t->irq_requested = 1;
}

static void timer_tick_once(SimTimer32G *t, int which)
{
    if (!timer_running(t, which))
        return;
    if (which == 0 || which == 1) {
        int tmod = t->sfr[0x89 - 0x80];
        int mode = (which == 0) ? (tmod & 0x03) : ((tmod >> 4) & 0x03);
        if (mode == 2) {
            uint16_t cnt = timer_cnt_get(t, which);
            uint8_t tl = (uint8_t)(cnt & 0xFF);
            uint8_t th = (uint8_t)(cnt >> 8);
            if (tl == 0xFF) {
                timer_overflow(t, which);
                tl = th;
            } else {
                tl++;
            }
            timer_cnt_set(t, which, (uint16_t)(((uint16_t)th << 8) | tl));
            return;
        }
    }
    uint16_t cnt = timer_cnt_get(t, which);
    cnt++;
    if (cnt == 0) {
        timer_overflow(t, which);
        timer_cnt_set(t, which, t->t_reload[which]);
    } else {
        timer_cnt_set(t, which, cnt);
    }
}

void sim_stc32g_timer_tick(SimTimer32G *t)
{
    if (!t || !t->sfr || !t->xfr) return;
    if (t->in_isr && *t->in_isr) return;
    for (int which = 0; which < 5; which++) {
        uint32_t period = timer_period(t, which);
        t->t_sub[which]++;
        if (t->t_sub[which] >= period) {
            t->t_sub[which] = 0;
            timer_tick_once(t, which);
        }
    }
}

int sim_stc32g_timer_tf(const SimTimer32G *t, int which)
{
    if (!t) return 0;
    switch (which) {
    case 2: return t->tf2;
    case 3: return t->tf3;
    case 4: return t->tf4;
    }
    return 0;
}

void sim_stc32g_timer_clear_tf(SimTimer32G *t, int which)
{
    if (!t) return;
    switch (which) {
    case 2: t->tf2 = 0; break;
    case 3: t->tf3 = 0; break;
    case 4: t->tf4 = 0; break;
    }
}

static int dev_reset(SimDevice *dev, Sim *sim)
{
    (void)sim;
    sim_stc32g_timer_reset((SimTimer32G *)dev->state);
    return 0;
}

static void dev_tick(SimDevice *dev, Sim *sim, uint32_t cycles)
{
    (void)sim;
    (void)cycles;
    sim_stc32g_timer_tick((SimTimer32G *)dev->state);
}

void sim_stc32g_timer_init(SimTimer32G *t, uint8_t *sfr, uint8_t *xfr,
                           int *irq_requested, const int *in_isr)
{
    memset(t, 0, sizeof(*t));
    t->sfr = sfr;
    t->xfr = xfr;
    t->irq_requested = irq_requested;
    t->in_isr = in_isr;
    t->dev.name = "stc32g_timer";
    t->dev.state = t;
    t->dev.reset = dev_reset;
    t->dev.tick = dev_tick;
}
