/* stc32g_exti.c — STC32G 外部中断脉冲与 LVD 设备 (逐条对齐原 soc.c 行为) */
#include "stc32g_exti.h"
#include "stc32g_regs.h"
#include <string.h>

void sim_stc32g_exti_reset(SimStc32gExti *e)
{
    if (!e) return;
    e->int2_cycles = 0;
    e->int3_cycles = 0;
}

void sim_stc32g_exti_tick(SimStc32gExti *e)
{
    if (!e || !e->sfr) return;
    /* 外部脉冲 (演示/激励) */
    if (e->int0_cycles && *e->int0_cycles > 0) {
        if (--(*e->int0_cycles) == 0) {
            e->sfr[0x88 - 0x80] |= TCON_IE0;
            if (e->irq_requested) *e->irq_requested = 1;
        }
    }
    if (e->int2_cycles > 0) {
        if (--e->int2_cycles == 0) {
            e->sfr[0xEF - 0x80] |= AUXINTIF_INT2IF;
            if (e->irq_requested) *e->irq_requested = 1;
        }
    }
    if (e->int3_cycles > 0) {
        if (--e->int3_cycles == 0) {
            e->sfr[0xEF - 0x80] |= AUXINTIF_INT3IF;
            if (e->irq_requested) *e->irq_requested = 1;
        }
    }
}

static int exti_dev_reset(SimDevice *dev, Sim *sim)
{
    (void)sim;
    sim_stc32g_exti_reset((SimStc32gExti *)dev->state);
    return 0;
}

static void exti_dev_tick(SimDevice *dev, Sim *sim, uint32_t cycles)
{
    (void)sim;
    (void)cycles;
    sim_stc32g_exti_tick((SimStc32gExti *)dev->state);
}

void sim_stc32g_exti_init(SimStc32gExti *e)
{
    memset(e, 0, sizeof(*e));
    e->dev.name = "stc32g_exti";
    e->dev.state = e;
    e->dev.reset = exti_dev_reset;
    e->dev.tick = exti_dev_tick;
}

/* ------------------------------------------------------------------ */
/* LVD 低压检测 (AUXINTIF.LVDIF)                                       */
/* ------------------------------------------------------------------ */

void sim_stc32g_lvd_trigger(SimStc32gLvd *l)
{
    if (!l || !l->sfr) return;
    l->sfr[0xEF - 0x80] |= AUXINTIF_LVDIF;
    if (l->irq_requested) *l->irq_requested = 1;
}

void sim_stc32g_lvd_reset(SimStc32gLvd *l)
{
    if (l) l->lvd_cy = -1;
}

void sim_stc32g_lvd_tick(SimStc32gLvd *l)
{
    if (!l || !l->sfr) return;
    if (l->lvd_cy < 0)
        return;
    if (--l->lvd_cy == 0) {
        l->lvd_cy = -1;
        sim_stc32g_lvd_trigger(l);
    }
}

static int lvd_dev_reset(SimDevice *dev, Sim *sim)
{
    (void)sim;
    sim_stc32g_lvd_reset((SimStc32gLvd *)dev->state);
    return 0;
}

static void lvd_dev_tick(SimDevice *dev, Sim *sim, uint32_t cycles)
{
    (void)sim;
    (void)cycles;
    sim_stc32g_lvd_tick((SimStc32gLvd *)dev->state);
}

void sim_stc32g_lvd_init(SimStc32gLvd *l)
{
    memset(l, 0, sizeof(*l));
    l->lvd_cy = -1;
    l->dev.name = "stc32g_lvd";
    l->dev.state = l;
    l->dev.reset = lvd_dev_reset;
    l->dev.tick = lvd_dev_tick;
}
