/* stc32g_spi.c — STC32G SPI 设备 (逐条对齐原 soc.c 行为) */
#include "stc32g_spi.h"
#include "stc32g_regs.h"
#include <string.h>

int sim_stc32g_spi_busy(const SimStc32gSpi *s)
{
    return s && s->cy >= 0;
}

void sim_stc32g_spi_start(SimStc32gSpi *s)
{
    if (!s || !s->sfr) return;
    uint8_t speed = s->sfr[0xCE - 0x80] & 0x03;   /* SPR1:0 */
    uint32_t t = 8u << speed;
    if (t > 512) t = 512;
    s->cy = (int)t;
}

static void spi_finish(SimStc32gSpi *s)
{
    s->sfr[0xCD - 0x80] |= SPIF;
    /* 回环: SPDAT 内容回读 (从机回同一字节)。 */
    if ((s->sfr[0xAF - 0x80] & IE2_ESPI) && s->irq_requested)
        *s->irq_requested = 1;
}

void sim_stc32g_spi_reset(SimStc32gSpi *s)
{
    if (s) s->cy = -1;
}

void sim_stc32g_spi_tick(SimStc32gSpi *s)
{
    if (!s || !s->sfr) return;
    if (s->cy >= 0) {
        if (--s->cy == 0)
            spi_finish(s);
    }
}

static int dev_reset(SimDevice *dev, Sim *sim)
{
    (void)sim;
    sim_stc32g_spi_reset((SimStc32gSpi *)dev->state);
    return 0;
}

static void dev_tick(SimDevice *dev, Sim *sim, uint32_t cycles)
{
    (void)sim;
    (void)cycles;
    sim_stc32g_spi_tick((SimStc32gSpi *)dev->state);
}

void sim_stc32g_spi_init(SimStc32gSpi *s)
{
    memset(s, 0, sizeof(*s));
    s->cy = -1;
    s->dev.name = "stc32g_spi";
    s->dev.state = s;
    s->dev.reset = dev_reset;
    s->dev.tick = dev_tick;
}
