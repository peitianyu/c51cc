/* stc32g_rtc.h — STC32G RTC 设备 (1/128s 秒计数)
 *
 * 状态 (rtc_ssec) 从 MCS251 移入；RTC 寄存器在 XFR 窗口。
 */
#ifndef SIM_DEVICE_STC32G_RTC_H
#define SIM_DEVICE_STC32G_RTC_H

#include "sim.h"
#include <stdint.h>

typedef struct SimStc32gRtc {
    SimDevice dev;
    uint8_t *xfr;
    uint32_t ssec;      /* 1/128 秒计数器 (SSEC) */
} SimStc32gRtc;

void sim_stc32g_rtc_init(SimStc32gRtc *r);
void sim_stc32g_rtc_reset(SimStc32gRtc *r);
void sim_stc32g_rtc_tick(SimStc32gRtc *r);

#endif /* SIM_DEVICE_STC32G_RTC_H */
