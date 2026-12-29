/* stc32g_dma.c — STC32G DMA M2M 设备 (逐条对齐原 soc.c 行为) */
#include "stc32g_dma.h"
#include "stc32g_regs.h"
#include <string.h>

void sim_stc32g_dma_start(SimStc32gDma *d)
{
    if (!d || !d->xfr) return;
    d->amt = (uint16_t)(d->xfr[XFR_DMA_M2M_AMT - STC32G_XFR_LO]
                      | (d->xfr[XFR_DMA_M2M_AMTH - STC32G_XFR_LO] << 8));
    d->src = (uint16_t)((d->xfr[XFR_DMA_M2M_TXAH - STC32G_XFR_LO] << 8)
                      | d->xfr[XFR_DMA_M2M_TXAL - STC32G_XFR_LO]);
    d->dst = (uint16_t)((d->xfr[XFR_DMA_M2M_RXAH - STC32G_XFR_LO] << 8)
                      | d->xfr[XFR_DMA_M2M_RXAL - STC32G_XFR_LO]);
    d->left = d->amt ? (int)d->amt : -1;
    d->xfr[XFR_DMA_M2M_AMT - STC32G_XFR_LO] = 0;
    d->xfr[XFR_DMA_M2M_AMTH - STC32G_XFR_LO] = 0;
}

void sim_stc32g_dma_reset(SimStc32gDma *d)
{
    if (!d) return;
    d->left = -1;
    d->src = d->dst = d->amt = 0;
}

void sim_stc32g_dma_tick(SimStc32gDma *d)
{
    if (!d || !d->xfr || !d->xram) return;
    if (d->left < 0)
        return;
    if (d->left == 0) {
        /* 完成 */
        d->left = -1;
        d->xfr[XFR_DMA_M2M_DONE - STC32G_XFR_LO] = (uint8_t)(d->amt & 0xFF);
        d->xfr[XFR_DMA_M2M_DONEH - STC32G_XFR_LO] = (uint8_t)(d->amt >> 8);
        d->xfr[XFR_DMA_M2M_STA - STC32G_XFR_LO] = 0x80;   /* ENF=1 */
        d->xfr[XFR_DMA_M2M_CR - STC32G_XFR_LO] = 0;       /* EN=0 */
        if ((d->sfr[0xED - 0x80] & 0x04) && d->irq_requested)   /* DMAIR.DMAIF_M2M */
            *d->irq_requested = 1;
        return;
    }
    /* 每次 tick 拷 4 字节 (加速) */
    for (int i = 0; i < 4 && d->left > 0; i++) {
        d->xram[d->dst & 0xFFFF] = d->xram[d->src & 0xFFFF];
        d->src++; d->dst++;
        d->left--;
    }
}

static int dev_reset(SimDevice *dev, Sim *sim)
{
    (void)sim;
    sim_stc32g_dma_reset((SimStc32gDma *)dev->state);
    return 0;
}

static void dev_tick(SimDevice *dev, Sim *sim, uint32_t cycles)
{
    (void)sim;
    (void)cycles;
    sim_stc32g_dma_tick((SimStc32gDma *)dev->state);
}

void sim_stc32g_dma_init(SimStc32gDma *d)
{
    memset(d, 0, sizeof(*d));
    d->left = -1;
    d->dev.name = "stc32g_dma";
    d->dev.state = d;
    d->dev.reset = dev_reset;
    d->dev.tick = dev_tick;
}
