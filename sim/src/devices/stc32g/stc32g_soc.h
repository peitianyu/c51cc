/* stc32g_soc.h — STC32G 机器外设聚合 (设备层)
 *
 * 各外设状态已从 MCS251 移入独立设备 (sim/src/devices/stc32g/stc32g_*.c)：
 *   Timer T0-T4 (stc32g_timer) / UART1-4 / WDT / ADC / SPI / I2C / RTC /
 *   PWMA-PWMB / DMA / CMP / IAP / EXTI+LVD。
 * Stc32gSoc 仅作为机器实例化与设备接线容器，并保留 stc32g 机器级
 * 胶水 (XFR 副作用、中断控制器)；设备 reset/tick 由 core 设备表分派。
 */
#ifndef SIM_DEVICE_STC32G_SOC_H
#define SIM_DEVICE_STC32G_SOC_H

#include "sim.h"
#include "stc32g_timer.h"
#include "stc32g_uart.h"
#include "stc32g_wdt.h"
#include "stc32g_adc.h"
#include "stc32g_spi.h"
#include "stc32g_i2c.h"
#include "stc32g_rtc.h"
#include "stc32g_pwm.h"
#include "stc32g_dma.h"
#include "stc32g_cmp.h"
#include "stc32g_iap.h"
#include "stc32g_exti.h"
#include <stdint.h>
#include <stdio.h>

struct SimCpu;

typedef struct Stc32gSoc {
    SimDevice dev;              /* "stc32g_soc" 容器/胶水 (reset; tick 由子设备) */
    struct SimCpu *cpu;

    SimTimer32G timer;
    SimStc32gExti exti;
    SimStc32gUart uart;
    SimStc32gWdt wdt;
    SimStc32gAdc adc;
    SimStc32gSpi spi;
    SimStc32gRtc rtc;
    SimStc32gPwm pwm;
    SimStc32gDma dma;
    SimStc32gCmp cmp;
    SimStc32gI2c i2c;
    SimStc32gIap iap;
    SimStc32gLvd lvd;
} Stc32gSoc;

void stc32g_soc_init(Stc32gSoc *s, struct SimCpu *cpu);
void stc32g_soc_reset(Stc32gSoc *s);
void stc32g_soc_add_devices(SimMachine *m, Stc32gSoc *s);

#endif /* SIM_DEVICE_STC32G_SOC_H */
