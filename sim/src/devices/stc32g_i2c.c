/* stc32g_i2c.c — STC32G I2C 设备 (逐条对齐原 soc.c 行为) */
#include "stc32g_i2c.h"
#include "stc32g_regs.h"
#include <string.h>

void sim_stc32g_i2c_start(SimStc32gI2c *i)
{
    if (!i || !i->xfr) return;
    if (!(i->xfr[XFR_I2CCFG - STC32G_XFR_LO] & 0x80))   /* ENI2C */
        return;
    i->busy = 1;
    i->cy = I2C_TX_CYCLES;
}

void sim_stc32g_i2c_reset(SimStc32gI2c *i)
{
    if (!i) return;
    i->pend = 0;
    i->cy = -1;
    i->busy = 0;
}

void sim_stc32g_i2c_tick(SimStc32gI2c *i)
{
    if (!i || !i->xfr) return;
    if (!i->busy)
        return;
    if (--i->cy > 0)
        return;
    i->busy = 0;
    /* 传输完成: 置 I2CMSST.I2CIF + 挂起中断 */
    i->xfr[XFR_I2CMSST - STC32G_XFR_LO] |= 0x01;
    i->pend = 1;
    if (i->irq_requested) *i->irq_requested = 1;
}

static int dev_reset(SimDevice *dev, Sim *sim)
{
    (void)sim;
    sim_stc32g_i2c_reset((SimStc32gI2c *)dev->state);
    return 0;
}

static void dev_tick(SimDevice *dev, Sim *sim, uint32_t cycles)
{
    (void)sim;
    (void)cycles;
    sim_stc32g_i2c_tick((SimStc32gI2c *)dev->state);
}

void sim_stc32g_i2c_init(SimStc32gI2c *i)
{
    memset(i, 0, sizeof(*i));
    i->cy = -1;
    i->dev.name = "stc32g_i2c";
    i->dev.state = i;
    i->dev.reset = dev_reset;
    i->dev.tick = dev_tick;
}
