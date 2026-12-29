/* stc32g_wdt.c — STC32G 看门狗设备 (逐条对齐原 soc.c 行为) */
#include "stc32g_wdt.h"
#include "stc32g_regs.h"
#include <string.h>

static uint32_t wdt_timeout_cycles(const SimStc32gWdt *w)
{
    uint8_t ps = w->sfr[0xC1 - 0x80] & WDT_PS_MASK;
    /* WDT Timeout = (12 * 32768 * SCALE) / SYSclk, SCALE = 2^(PS+1),
       1 sim 周期 = 1/24MHz。=> 周期数 = 12 * 32768 * 2^(PS+1) / 24。 */
    return (uint32_t)(12u * 32768u << (ps + 1)) / 24u;
}

void sim_stc32g_wdt_clear(SimStc32gWdt *w)
{
    if (w) w->cnt = 0;
}

void sim_stc32g_wdt_reset(SimStc32gWdt *w)
{
    if (w) w->cnt = 0;
}

void sim_stc32g_wdt_tick(SimStc32gWdt *w)
{
    if (!w || !w->sfr) return;
    if (!(w->sfr[0xC1 - 0x80] & WDT_EN_WDT))
        return;
    w->cnt++;
    if (w->cnt >= wdt_timeout_cycles(w)) {
        /* 看门狗复位: 重启固件 (保留 code/符号表/输出)。 */
        if (w->on_reset) w->on_reset(w->ctx);
        w->cnt = 0;
    }
}

static int dev_reset(SimDevice *dev, Sim *sim)
{
    (void)sim;
    sim_stc32g_wdt_reset((SimStc32gWdt *)dev->state);
    return 0;
}

static void dev_tick(SimDevice *dev, Sim *sim, uint32_t cycles)
{
    (void)sim;
    (void)cycles;
    sim_stc32g_wdt_tick((SimStc32gWdt *)dev->state);
}

void sim_stc32g_wdt_init(SimStc32gWdt *w)
{
    memset(w, 0, sizeof(*w));
    w->dev.name = "stc32g_wdt";
    w->dev.state = w;
    w->dev.reset = dev_reset;
    w->dev.tick = dev_tick;
}
