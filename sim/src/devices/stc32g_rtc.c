/* stc32g_rtc.c — STC32G RTC 设备 (逐条对齐原 soc.c 行为) */
#include "stc32g_rtc.h"
#include "stc32g_regs.h"
#include <string.h>

void sim_stc32g_rtc_reset(SimStc32gRtc *r)
{
    if (r) r->ssec = 0;
}

void sim_stc32g_rtc_tick(SimStc32gRtc *r)
{
    if (!r || !r->xfr) return;
    uint8_t rtccr = r->xfr[XFR_RTCCR - STC32G_XFR_LO];
    if (!(rtccr & 0x80))          /* ENRTC */
        return;
    r->ssec++;
    /* 128 次 1/128s = 1s (sim 周期 ≈ 1/24MHz; 用 24000 周期 ≈ 1ms 标尺,
       1s ≈ 24000000 周期 — 太快。为可观测性, 1s = 128 * 480 周期)。 */
    if (r->ssec >= 128 * 480) {
        r->ssec = 0;
        uint8_t sec = r->xfr[XFR_SEC - STC32G_XFR_LO];
        sec++;
        if (sec >= 60) {
            sec = 0;
            uint8_t min = r->xfr[0xFE74 - STC32G_XFR_LO];
            min++;
            if (min >= 60) { min = 0; r->xfr[0xFE73 - STC32G_XFR_LO]++; }
            r->xfr[0xFE74 - STC32G_XFR_LO] = min;
        }
        r->xfr[XFR_SEC - STC32G_XFR_LO] = sec;
    }
    r->xfr[XFR_SSEC - STC32G_XFR_LO] = (uint8_t)(r->ssec / 480);
}

static int dev_reset(SimDevice *dev, Sim *sim)
{
    (void)sim;
    sim_stc32g_rtc_reset((SimStc32gRtc *)dev->state);
    return 0;
}

static void dev_tick(SimDevice *dev, Sim *sim, uint32_t cycles)
{
    (void)sim;
    (void)cycles;
    sim_stc32g_rtc_tick((SimStc32gRtc *)dev->state);
}

void sim_stc32g_rtc_init(SimStc32gRtc *r)
{
    memset(r, 0, sizeof(*r));
    r->dev.name = "stc32g_rtc";
    r->dev.state = r;
    r->dev.reset = dev_reset;
    r->dev.tick = dev_tick;
}
