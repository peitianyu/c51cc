/* stc32g_wdt.h — STC32G 看门狗设备
 *
 * 状态 (wdt_cnt) 从 MCS251 移入；超时通过回调通知机器/架构复位 CPU
 * (不直接依赖 MCS251 结构)。
 */
#ifndef SIM_DEVICE_STC32G_WDT_H
#define SIM_DEVICE_STC32G_WDT_H

#include "sim.h"
#include <stdint.h>

typedef struct SimStc32gWdt {
    SimDevice dev;
    uint8_t *sfr;
    void (*on_reset)(void *ctx);
    void *ctx;
    uint32_t cnt;
} SimStc32gWdt;

void sim_stc32g_wdt_init(SimStc32gWdt *w);
void sim_stc32g_wdt_reset(SimStc32gWdt *w);
void sim_stc32g_wdt_tick(SimStc32gWdt *w);
void sim_stc32g_wdt_clear(SimStc32gWdt *w);

#endif /* SIM_DEVICE_STC32G_WDT_H */
