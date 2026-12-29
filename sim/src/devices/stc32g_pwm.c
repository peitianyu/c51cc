/* stc32g_pwm.c — STC32G PWMA/PWMB 设备 (逐条对齐原 soc.c 行为) */
#include "stc32g_pwm.h"
#include "stc32g_regs.h"
#include <string.h>

void sim_stc32g_pwm_write_cntr(SimStc32gPwm *p, int which, uint16_t v)
{
    if (!p || which < 0 || which > 1) return;
    p->cnt[which] = v;
}

void sim_stc32g_pwm_clear_pend(SimStc32gPwm *p, int which)
{
    if (!p || which < 0 || which > 1) return;
    p->pend &= (uint8_t)~(1u << which);
}

void sim_stc32g_pwm_tick_ch(SimStc32gPwm *p, int which)
{
    if (!p || !p->xfr || which < 0 || which > 1) return;
    uint16_t cr1_off = (which == 0) ? XFR_PWMA_CR1 : XFR_PWMB_CR1;
    uint16_t arrh_off = (which == 0) ? XFR_PWMA_ARRH : XFR_PWMB_ARRH;
    uint16_t arl_off = (which == 0) ? XFR_PWMA_ARRL : XFR_PWMB_ARRL;
    uint16_t sr1_off = (which == 0) ? XFR_PWMA_SR1 : XFR_PWMB_SR1;
    uint16_t ier_off = (which == 0) ? XFR_PWMA_IER : XFR_PWMB_IER;
    uint8_t cr1 = p->xfr[cr1_off - STC32G_XFR_LO];
    if (!(cr1 & 0x01))           /* CEN (计数器使能) */
        return;
    /* 预分频: PSC = PSCRH:PSCRL+1 */
    uint16_t psc = (uint16_t)((p->xfr[cr1_off + 0x0A - STC32G_XFR_LO] << 8)
                            | p->xfr[cr1_off + 0x0B - STC32G_XFR_LO]) + 1;
    p->pre[which]++;
    if (p->pre[which] < psc)
        return;
    p->pre[which] = 0;
    uint16_t arr = (uint16_t)((p->xfr[arrh_off - STC32G_XFR_LO] << 8)
                            | p->xfr[arl_off - STC32G_XFR_LO]);
    uint16_t cnt = p->cnt[which];
    cnt++;
    if (cnt > arr) {
        cnt = 0;
        /* 更新事件: 置 UIF (SR1.0), 若使能则中断 */
        p->xfr[sr1_off - STC32G_XFR_LO] |= 0x01;
        p->pend |= (uint8_t)(1 << which);
        if ((p->xfr[ier_off - STC32G_XFR_LO] & 0x01) && p->irq_requested)   /* UIE */
            *p->irq_requested = 1;
    }
    p->cnt[which] = cnt;
    /* 同步 CNTRH/CNTRL 可读 */
    p->xfr[(which == 0 ? XFR_PWMA_CNTRH : XFR_PWMB_CNTRH) - STC32G_XFR_LO] = (uint8_t)(cnt >> 8);
    p->xfr[(which == 0 ? XFR_PWMA_CNTRL : XFR_PWMB_CNTRL) - STC32G_XFR_LO] = (uint8_t)(cnt & 0xFF);
}

void sim_stc32g_pwm_tick(SimStc32gPwm *p)
{
    sim_stc32g_pwm_tick_ch(p, 0);
    sim_stc32g_pwm_tick_ch(p, 1);
}

void sim_stc32g_pwm_reset(SimStc32gPwm *p)
{
    if (!p) return;
    p->pend = 0;
    p->cnt[0] = p->cnt[1] = 0;
    p->pre[0] = p->pre[1] = 0;
}

static int dev_reset(SimDevice *dev, Sim *sim)
{
    (void)sim;
    sim_stc32g_pwm_reset((SimStc32gPwm *)dev->state);
    return 0;
}

static void dev_tick(SimDevice *dev, Sim *sim, uint32_t cycles)
{
    (void)sim;
    (void)cycles;
    sim_stc32g_pwm_tick((SimStc32gPwm *)dev->state);
}

void sim_stc32g_pwm_init(SimStc32gPwm *p)
{
    memset(p, 0, sizeof(*p));
    p->dev.name = "stc32g_pwm";
    p->dev.state = p;
    p->dev.reset = dev_reset;
    p->dev.tick = dev_tick;
}
