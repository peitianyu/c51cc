/* stc32g_cmp.c — STC32G 比较器设备 (逐条对齐原 soc.c 行为) */
#include "stc32g_cmp.h"
#include "stc32g_regs.h"
#include <string.h>

void sim_stc32g_cmp_enable(SimStc32gCmp *c)
{
    if (!c || !c->sfr) return;
    c->sub = 0;
    uint8_t cr = c->sfr[0xE6 - 0x80];
    if (cr & CMP_CMPEN) {
        if (c->out) cr |= CMP_CMPRES;
        else        cr &= ~CMP_CMPRES;
        c->sfr[0xE6 - 0x80] = cr;
    }
}

void sim_stc32g_cmp_reset(SimStc32gCmp *c)
{
    if (!c) return;
    c->sub = 0;
    c->out = 0;
}

void sim_stc32g_cmp_tick(SimStc32gCmp *c)
{
    if (!c || !c->sfr) return;
    uint8_t cr = c->sfr[0xE6 - 0x80];
    if (!(cr & CMP_CMPEN))
        return;
    c->sub++;
    if (c->sub < CMP_TOGGLE_PERIOD)
        return;
    c->sub = 0;
    uint8_t old = c->out;
    c->out ^= 1;                                /* 输入跨阈值 → 结果翻转 */
    if (c->out) cr |= CMP_CMPRES;
    else        cr &= ~CMP_CMPRES;
    /* 边沿中断: 上升沿需 PIE, 下降沿需 NIE */
    if (old == 0 && c->out && (cr & CMP_PIE)) {
        cr |= CMP_CMPIF;
        if (c->irq_requested) *c->irq_requested = 1;
    } else if (old == 1 && !c->out && (cr & CMP_NIE)) {
        cr |= CMP_CMPIF;
        if (c->irq_requested) *c->irq_requested = 1;
    }
    c->sfr[0xE6 - 0x80] = cr;
}

static int dev_reset(SimDevice *dev, Sim *sim)
{
    (void)sim;
    sim_stc32g_cmp_reset((SimStc32gCmp *)dev->state);
    return 0;
}

static void dev_tick(SimDevice *dev, Sim *sim, uint32_t cycles)
{
    (void)sim;
    (void)cycles;
    sim_stc32g_cmp_tick((SimStc32gCmp *)dev->state);
}

void sim_stc32g_cmp_init(SimStc32gCmp *c)
{
    memset(c, 0, sizeof(*c));
    c->dev.name = "stc32g_cmp";
    c->dev.state = c;
    c->dev.reset = dev_reset;
    c->dev.tick = dev_tick;
}
