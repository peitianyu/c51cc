/*
 * stc32g_soc.c — STC32G 机器胶水: 外设设备聚合/绑定 + XFR 副作用 +
 *                中断控制器 (向量/优先级/入栈)。
 *
 * 外设行为已拆入 sim/src/devices/stc32g/stc32g_*.c 独立设备 (reset/tick 由 core
 * 设备表按注册顺序分派，顺序与原 mcs251_soc_cycle 一致):
 *   EXTI/LVD -> Timer T0-T4 -> UART -> WDT -> ADC -> SPI -> RTC ->
 *   PWM -> DMA -> CMP -> I2C -> IAP。
 *
 * 本文件只保留与 MCS251 CPU 状态强耦合的机器胶水:
 *   - XFR 写副作用分发 (DMA 启动 / PWM 计数同步 / I2C 启动)
 *   - 中断控制器 (irq_pending / poll_interrupt: 入栈 PC / 向量 / in_isr)
 *   - 设备绑定 (sfr/xfr/xram/eeprom/serial_out 等指针接线)
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "mcs251.h"
#include "stc32g_soc.h"
#include "stc32g_regs.h"
#include <string.h>

/* ------------------------------------------------------------------ */
/* 设备绑定 (指针接线)                                                 */
/* ------------------------------------------------------------------ */
static void wdt_reset_cb(void *ctx)
{
    if (ctx) mcs251_reset_keep_io((MCS251 *)ctx);
}

static void soc_bind(Stc32gSoc *s, MCS251 *c)
{
    if (!s) return;
    s->cpu = (struct SimCpu *)c;
    if (!c) return;

    s->timer.sfr = c->sfr;
    s->timer.xfr = c->xfr;
    s->timer.irq_requested = &c->irq_requested;
    s->timer.in_isr = &c->in_isr;

    s->exti.sfr = c->sfr;
    s->exti.irq_requested = &c->irq_requested;
    s->exti.int0_cycles = &c->int0_cycles;

    s->uart.sfr = c->sfr;
    s->uart.irq_requested = &c->irq_requested;
    s->uart.serial_out = &c->serial_out;
    s->uart.cycles = &c->cycles;

    s->wdt.sfr = c->sfr;
    s->wdt.on_reset = wdt_reset_cb;
    s->wdt.ctx = c;

    s->adc.sfr = c->sfr;
    s->adc.irq_requested = &c->irq_requested;

    s->spi.sfr = c->sfr;
    s->spi.irq_requested = &c->irq_requested;

    s->rtc.xfr = c->xfr;

    s->pwm.xfr = c->xfr;
    s->pwm.irq_requested = &c->irq_requested;

    s->dma.sfr = c->sfr;
    s->dma.xfr = c->xfr;
    s->dma.xram = c->xram;
    s->dma.irq_requested = &c->irq_requested;

    s->cmp.sfr = c->sfr;
    s->cmp.irq_requested = &c->irq_requested;

    s->i2c.xfr = c->xfr;
    s->i2c.irq_requested = &c->irq_requested;

    s->iap.sfr = c->sfr;
    s->iap.eeprom = c->eeprom;
    s->iap.eeprom_size = MCS251_EEPROM_SIZE;

    s->lvd.sfr = c->sfr;
    s->lvd.irq_requested = &c->irq_requested;
}

void mcs251_bind_devices(MCS251 *c)
{
    if (!c || !c->soc) return;
    soc_bind(c->soc, c);
    c->timer = &c->soc->timer;
}

void mcs251_timers_reset(MCS251 *c)
{
    if (c && c->timer) sim_stc32g_timer_reset(c->timer);
}

void mcs251_timer_reload_note(MCS251 *c, int which)
{
    if (c && c->timer) sim_stc32g_timer_reload_note(c->timer, which);
}

void mcs251_arm_timers(MCS251 *c)
{
    (void)c;
}

/* ------------------------------------------------------------------ */
/* 外设动作入口 (arch/mcs251 内存写副作用调用)                          */
/* ------------------------------------------------------------------ */
void mcs251_uart_send(MCS251 *c)
{
    if (c && c->soc) sim_stc32g_uart_send(&c->soc->uart, 0);
}
void mcs251_uart2_send(MCS251 *c)
{
    if (c && c->soc) sim_stc32g_uart_send(&c->soc->uart, 1);
}
void mcs251_uart3_send(MCS251 *c)
{
    if (c && c->soc) sim_stc32g_uart_send(&c->soc->uart, 2);
}
void mcs251_uart4_send(MCS251 *c)
{
    if (c && c->soc) sim_stc32g_uart_send(&c->soc->uart, 3);
}
void mcs251_uart_rx_inject(MCS251 *c, int uart_no, uint8_t ch)
{
    if (c && c->soc) sim_stc32g_uart_rx_inject(&c->soc->uart, uart_no, ch);
}
void mcs251_adc_start(MCS251 *c)
{
    if (c && c->soc) sim_stc32g_adc_start(&c->soc->adc);
}
void mcs251_spi_start(MCS251 *c)
{
    if (c && c->soc) sim_stc32g_spi_start(&c->soc->spi);
}
void mcs251_iap_trigger(MCS251 *c)
{
    if (c && c->soc) sim_stc32g_iap_trigger(&c->soc->iap);
}
void mcs251_cmp_enable(MCS251 *c)
{
    if (c && c->soc) sim_stc32g_cmp_enable(&c->soc->cmp);
}
void mcs251_i2c_start(MCS251 *c)
{
    if (c && c->soc) sim_stc32g_i2c_start(&c->soc->i2c);
}
void mcs251_lvd_trigger(MCS251 *c)
{
    if (c && c->soc) sim_stc32g_lvd_trigger(&c->soc->lvd);
}

/* ------------------------------------------------------------------ */
/* XFR 访问 (带副作用)                                                  */
/* ------------------------------------------------------------------ */

uint8_t mcs251_ld_xfr8(MCS251 *c, uint16_t xa)
{
    if (xa < MCS251_XFR_LO)
        return 0xFF;
    uint16_t off = xa - MCS251_XFR_LO;
    if (off >= MCS251_XFR_SIZE)
        return 0xFF;
    /* SPSTAT 读清零在 direct SFR (0xCD), 不走这里。 */
    return c->xfr[off];
}

void mcs251_st_xfr8(MCS251 *c, uint16_t xa, uint8_t v)
{
    if (xa < MCS251_XFR_LO)
        return;
    uint16_t off = xa - MCS251_XFR_LO;
    if (off >= MCS251_XFR_SIZE)
        return;
    /* XFR 写日志 (--trace-xfr) */
    if (c->xfr_trace) {
        if (c->xfr_trace_n < c->xfr_trace_cap) {
            c->xfr_trace[c->xfr_trace_n].cy = c->cycles;
            c->xfr_trace[c->xfr_trace_n].addr = xa;
            c->xfr_trace[c->xfr_trace_n].val = v & 0xFF;
            c->xfr_trace_n++;
        }
    }
    c->xfr[off] = v & 0xFF;
    if (!c->soc) return;

    /* 启动 DMA M2M: 写 DMA_M2M_CR 且 EN=1 */
    if (xa == XFR_DMA_M2M_CR && (v & 0x01))
        sim_stc32g_dma_start(&c->soc->dma);

    /* PWMA/PWMB 写 CNTR 同步内部计数 */
    if (xa == XFR_PWMA_CNTRL)
        sim_stc32g_pwm_write_cntr(&c->soc->pwm, 0,
            (uint16_t)((c->soc->pwm.cnt[0] & 0xFF00) | v));
    if (xa == XFR_PWMA_CNTRH)
        sim_stc32g_pwm_write_cntr(&c->soc->pwm, 0,
            (uint16_t)((c->soc->pwm.cnt[0] & 0x00FF) | ((uint16_t)v << 8)));
    if (xa == XFR_PWMB_CNTRL)
        sim_stc32g_pwm_write_cntr(&c->soc->pwm, 1,
            (uint16_t)((c->soc->pwm.cnt[1] & 0xFF00) | v));
    if (xa == XFR_PWMB_CNTRH)
        sim_stc32g_pwm_write_cntr(&c->soc->pwm, 1,
            (uint16_t)((c->soc->pwm.cnt[1] & 0x00FF) | ((uint16_t)v << 8)));

    /* 写 PWMA_SR1/SR2 清更新标志 */
    if (xa == XFR_PWMA_SR1) sim_stc32g_pwm_clear_pend(&c->soc->pwm, 0);
    if (xa == XFR_PWMB_SR1) sim_stc32g_pwm_clear_pend(&c->soc->pwm, 1);

    /* I2C 主模式发送: 写 I2CTXD (且 ENI2C) → 启动传输 */
    if (xa == XFR_I2CTXD)
        sim_stc32g_i2c_start(&c->soc->i2c);
}

/* ------------------------------------------------------------------ */
/* 中断控制器                                                           */
/* ------------------------------------------------------------------ */

/* 是否有挂起且使能的中断 (RETI 后检查: ISR 未清标志则立即重入 —
 * 8051 语义; 并发中断如 UART TX TI + RX RI 重叠不会丢失) */
int mcs251_irq_pending(MCS251 *c)
{
    if (!c || !c->soc) return 0;
    uint8_t ie   = c->sfr[0xA8 - 0x80];
    uint8_t ie2  = c->sfr[0xAF - 0x80];
    uint8_t tcon = c->sfr[0x88 - 0x80];
    uint8_t intclko = c->sfr[0x8F - 0x80];
    uint8_t auxif = c->sfr[0xEF - 0x80];
    uint8_t scon = c->sfr[0x98 - 0x80];
    uint8_t s2con = c->sfr[0x9A - 0x80];
    uint8_t s3con = c->sfr[0xAC - 0x80];
    uint8_t s4con = c->sfr[0xFD - 0x80];
    uint8_t adccon = c->sfr[0xBC - 0x80];
    uint8_t spstat = c->sfr[0xCD - 0x80];
    uint8_t cmpcr1 = c->sfr[0xE6 - 0x80];
    if ((ie & IE_EA) == 0)
        return 0;
    if ((ie & IE_EX0) && (tcon & TCON_IE0)) return 1;
    if ((ie & IE_ET0) && (tcon & TCON_TF0)) return 1;
    if ((ie & IE_EX1) && (tcon & TCON_IE1)) return 1;
    if ((ie & IE_ET1) && (tcon & TCON_TF1)) return 1;
    if ((ie & IE_ES) && (scon & 0x03)) return 1;
    if ((ie & IE_EADC) && (adccon & ADC_FLAG)) return 1;
    if ((ie & IE_ELVD) && (auxif & AUXINTIF_LVDIF)) return 1;
    if ((ie2 & IE2_ES2) && (s2con & 0x03)) return 1;
    if ((ie2 & IE2_ESPI) && (spstat & SPIF)) return 1;
    if ((intclko & INTCLKO_EX2) && (auxif & AUXINTIF_INT2IF)) return 1;
    if ((intclko & INTCLKO_EX3) && (auxif & AUXINTIF_INT3IF)) return 1;
    if ((ie2 & IE2_ET2) && sim_stc32g_timer_tf(c->timer, 2)) return 1;
    if ((intclko & INTCLKO_EX4) && (auxif & AUXINTIF_INT4IF)) return 1;
    if ((ie2 & IE2_ES3) && (s3con & 0x03)) return 1;
    if ((ie2 & IE2_ES4) && (s4con & 0x03)) return 1;
    if ((ie2 & IE2_ET3) && sim_stc32g_timer_tf(c->timer, 3)) return 1;
    if ((ie2 & IE2_ET4) && sim_stc32g_timer_tf(c->timer, 4)) return 1;
    if ((cmpcr1 & (CMP_PIE | CMP_NIE)) && (cmpcr1 & CMP_CMPIF)) return 1;
    if ((c->xfr[XFR_I2CMSCR - MCS251_XFR_LO] & 0x80) && c->soc->i2c.pend) return 1;
    if ((c->xfr[XFR_PWMA_IER - MCS251_XFR_LO] & 0x01) && (c->soc->pwm.pend & 1)) return 1;
    if ((c->xfr[XFR_PWMB_IER - MCS251_XFR_LO] & 0x01) && (c->soc->pwm.pend & 2)) return 1;
    return 0;
}

/* 取一个挂起且使能的中断。返回向量地址; 0 = 无。 */
int mcs251_poll_interrupt(MCS251 *c)
{
    if (!c || !c->soc || !c->irq_requested)
        return 0;
    /* ★ 中断处理中不重入 (8051: 中断响应硬件清 EA, RETI 恢复)。
       ISR 未执行完 (未清 RI/TI) 时新中断挂起, 不打断当前 ISR */
    if (c->in_isr)
        return 0;
    c->irq_requested = 0;

    uint8_t ie   = c->sfr[0xA8 - 0x80];
    uint8_t ie2  = c->sfr[0xAF - 0x80];
    uint8_t tcon = c->sfr[0x88 - 0x80];
    uint8_t intclko = c->sfr[0x8F - 0x80];
    uint8_t auxif = c->sfr[0xEF - 0x80];
    uint8_t scon = c->sfr[0x98 - 0x80];
    uint8_t s2con = c->sfr[0x9A - 0x80];
    uint8_t s3con = c->sfr[0xAC - 0x80];
    uint8_t s4con = c->sfr[0xFD - 0x80];
    uint8_t adccon = c->sfr[0xBC - 0x80];
    uint8_t spstat = c->sfr[0xCD - 0x80];
    uint8_t cmpcr1 = c->sfr[0xE6 - 0x80];
    uint16_t vec = 0;

    if ((ie & IE_EA) == 0)
        return 0;

    /* 固定优先级: 向量号小者优先 (STC32G 同级中断按向量序)。 */
    if ((ie & IE_EX0) && (tcon & TCON_IE0)) {
        vec = VEC_INT0; c->sfr[0x88 - 0x80] = tcon & ~TCON_IE0;
    } else if ((ie & IE_ET0) && (tcon & TCON_TF0)) {
        vec = VEC_T0;   c->sfr[0x88 - 0x80] = tcon & ~TCON_TF0;
    } else if ((ie & IE_EX1) && (tcon & TCON_IE1)) {
        vec = VEC_INT1; c->sfr[0x88 - 0x80] = tcon & ~TCON_IE1;
    } else if ((ie & IE_ET1) && (tcon & TCON_TF1)) {
        vec = VEC_T1;   c->sfr[0x88 - 0x80] = tcon & ~TCON_TF1;
    } else if ((ie & IE_ES) && (scon & 0x03)) {
        vec = VEC_SIO;   /* RI/TI 由 ISR 软件清 (8051 约定, 非硬件自动清) */
    } else if ((ie & IE_EADC) && (adccon & ADC_FLAG)) {
        vec = VEC_ADC;  c->sfr[0xBC - 0x80] = adccon & ~ADC_FLAG;
    } else if ((ie & IE_ELVD) && (auxif & AUXINTIF_LVDIF)) {
        vec = VEC_LVD;  c->sfr[0xEF - 0x80] = auxif & ~AUXINTIF_LVDIF;
    } else if ((ie2 & IE2_ES2) && (s2con & 0x03)) {
        vec = VEC_SIO2;  /* RI/TI 由 ISR 软件清 */
    } else if ((ie2 & IE2_ESPI) && (spstat & SPIF)) {
        vec = VEC_SPI;  c->sfr[0xCD - 0x80] = spstat & ~SPIF;
    } else if ((intclko & INTCLKO_EX2) && (auxif & AUXINTIF_INT2IF)) {
        vec = VEC_INT2; c->sfr[0xEF - 0x80] = auxif & ~AUXINTIF_INT2IF;
    } else if ((intclko & INTCLKO_EX3) && (auxif & AUXINTIF_INT3IF)) {
        vec = VEC_INT3; c->sfr[0xEF - 0x80] = auxif & ~AUXINTIF_INT3IF;
    } else if ((ie2 & IE2_ET2) && sim_stc32g_timer_tf(c->timer, 2)) {
        vec = VEC_T2;   sim_stc32g_timer_clear_tf(c->timer, 2);
    } else if ((intclko & INTCLKO_EX4) && (auxif & AUXINTIF_INT4IF)) {
        vec = VEC_INT4; c->sfr[0xEF - 0x80] = auxif & ~AUXINTIF_INT4IF;
    } else if ((ie2 & IE2_ES3) && (s3con & 0x03)) {
        vec = VEC_SIO3;  /* RI/TI 由 ISR 软件清 */
    } else if ((ie2 & IE2_ES4) && (s4con & 0x03)) {
        vec = VEC_SIO4;  /* RI/TI 由 ISR 软件清 */
    } else if ((ie2 & IE2_ET3) && sim_stc32g_timer_tf(c->timer, 3)) {
        vec = VEC_T3;   sim_stc32g_timer_clear_tf(c->timer, 3);
    } else if ((ie2 & IE2_ET4) && sim_stc32g_timer_tf(c->timer, 4)) {
        vec = VEC_T4;   sim_stc32g_timer_clear_tf(c->timer, 4);
    } else if ((cmpcr1 & (CMP_PIE | CMP_NIE)) && (cmpcr1 & CMP_CMPIF)) {
        vec = VEC_CMP;  c->sfr[0xE6 - 0x80] = cmpcr1 & ~CMP_CMPIF;
    } else if ((c->xfr[XFR_I2CMSCR - MCS251_XFR_LO] & 0x80) && c->soc->i2c.pend) {
        vec = VEC_I2C;  c->soc->i2c.pend = 0;
    } else if ((c->xfr[XFR_PWMA_IER - MCS251_XFR_LO] & 0x01) && (c->soc->pwm.pend & 1)) {
        vec = VEC_PWMA; c->soc->pwm.pend &= ~1;
        c->xfr[XFR_PWMA_SR1 - MCS251_XFR_LO] &= ~0x01;
    } else if ((c->xfr[XFR_PWMB_IER - MCS251_XFR_LO] & 0x01) && (c->soc->pwm.pend & 2)) {
        vec = VEC_PWMB; c->soc->pwm.pend &= ~2;
        c->xfr[XFR_PWMB_SR1 - MCS251_XFR_LO] &= ~0x01;
    } else {
        return 0;
    }

    /* Push PC (低字节, 再高字节) — 必须用 16 位 SPX (与 cpu.c push_pc 一致)。
     * 原实现只用 8 位 rf[RF_SPX], SP>0xFF 时低字节回绕写坏低地址 (栈底),
     * 且不回绕 SPH — 中断触发即栈破坏 → RET 逃逸 (Keil 2-12 等 RETVIO 根因)。 */
    {
        uint16_t sp = (uint16_t)(c->rf[RF_SPX] | (c->rf[RF_SPX + 1] << 8));
        sp++;
        c->iram[sp & (MCS251_IRAM_SIZE - 1)] = c->pc & 0xFF;
        sp++;
        c->iram[sp & (MCS251_IRAM_SIZE - 1)] = (c->pc >> 8) & 0xFF;
        c->rf[RF_SPX] = sp & 0xFF;
        c->rf[RF_SPX + 1] = (sp >> 8) & 0xFF;
    }
    if (g_trace_stkwr)
        fprintf(stderr, "[IRQ] vec=%04X pc=%04X SP=%04X cy=%llu\n",
                vec, c->pc,
                (unsigned)(c->rf[RF_SPX] | (c->rf[RF_SPX + 1] << 8)),
                (unsigned long long)c->cycles);
    /* RET 一致性: 中断入口 push 的 PC 也是合法 RETI 目标 */
    c->ret_pushed[c->pc >> 3] |= (uint8_t)(1 << (c->pc & 7));
    c->pc = vec;
    /* 中断响应: 硬件清 EA 等效 — 屏蔽后续中断直到 RETI (8051 语义) */
    c->in_isr = 1;
    return 1;
}

/* ------------------------------------------------------------------ */
/* SoC 容器设备 + 设备注册                                             */
/* ------------------------------------------------------------------ */
void stc32g_soc_reset(Stc32gSoc *s)
{
    if (!s) return;
    sim_stc32g_timer_reset(&s->timer);
    sim_stc32g_exti_reset(&s->exti);
    sim_stc32g_uart_reset(&s->uart);
    sim_stc32g_wdt_reset(&s->wdt);
    sim_stc32g_adc_reset(&s->adc);
    sim_stc32g_spi_reset(&s->spi);
    sim_stc32g_rtc_reset(&s->rtc);
    sim_stc32g_pwm_reset(&s->pwm);
    sim_stc32g_dma_reset(&s->dma);
    sim_stc32g_cmp_reset(&s->cmp);
    sim_stc32g_i2c_reset(&s->i2c);
    sim_stc32g_iap_reset(&s->iap);
    sim_stc32g_lvd_reset(&s->lvd);
}

static int soc_dev_reset(SimDevice *dev, Sim *sim)
{
    (void)sim;
    stc32g_soc_reset((Stc32gSoc *)dev->state);
    return 0;
}

void stc32g_soc_add_devices(SimMachine *m, Stc32gSoc *s)
{
    if (!m || !s) return;
    /* 注册顺序 = 原 mcs251_soc_cycle tick 顺序 (core 按注册序调用 tick) */
    sim_machine_add_device(m, &s->exti.dev);
    sim_machine_add_device(m, &s->timer.dev);
    sim_machine_add_device(m, &s->uart.dev);
    sim_machine_add_device(m, &s->wdt.dev);
    sim_machine_add_device(m, &s->adc.dev);
    sim_machine_add_device(m, &s->spi.dev);
    sim_machine_add_device(m, &s->rtc.dev);
    sim_machine_add_device(m, &s->pwm.dev);
    sim_machine_add_device(m, &s->dma.dev);
    sim_machine_add_device(m, &s->cmp.dev);
    sim_machine_add_device(m, &s->i2c.dev);
    sim_machine_add_device(m, &s->iap.dev);
    sim_machine_add_device(m, &s->lvd.dev);
    sim_machine_add_device(m, &s->dev);
}

void stc32g_soc_init(Stc32gSoc *s, struct SimCpu *cpu)
{
    memset(s, 0, sizeof(*s));
    s->cpu = cpu;
    s->dev.name = "stc32g_soc";
    s->dev.state = s;
    s->dev.reset = soc_dev_reset;
    s->dev.tick = NULL;     /* 子设备各自 tick (按注册顺序) */

    sim_stc32g_timer_init(&s->timer, NULL, NULL, NULL, NULL);
    sim_stc32g_exti_init(&s->exti);
    sim_stc32g_uart_init(&s->uart);
    sim_stc32g_wdt_init(&s->wdt);
    sim_stc32g_adc_init(&s->adc);
    sim_stc32g_spi_init(&s->spi);
    sim_stc32g_rtc_init(&s->rtc);
    sim_stc32g_pwm_init(&s->pwm);
    sim_stc32g_dma_init(&s->dma);
    sim_stc32g_cmp_init(&s->cmp);
    sim_stc32g_i2c_init(&s->i2c);
    sim_stc32g_iap_init(&s->iap);
    sim_stc32g_lvd_init(&s->lvd);

    soc_bind(s, (MCS251 *)cpu);
    stc32g_soc_reset(s);
}
