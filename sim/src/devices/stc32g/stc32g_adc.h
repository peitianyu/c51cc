/* stc32g_adc.h — STC32G ADC 设备
 *
 * 转换倒计时 (adc_conv_cy) 从 MCS251 移入；寄存器即状态 (SFR 窗口)。
 */
#ifndef SIM_DEVICE_STC32G_ADC_H
#define SIM_DEVICE_STC32G_ADC_H

#include "sim.h"
#include <stdint.h>

typedef struct SimStc32gAdc {
    SimDevice dev;
    uint8_t *sfr;
    int *irq_requested;
    int conv_cy;        /* 转换剩余周期; <0 = 空闲 */
} SimStc32gAdc;

void sim_stc32g_adc_init(SimStc32gAdc *a);
void sim_stc32g_adc_reset(SimStc32gAdc *a);
void sim_stc32g_adc_tick(SimStc32gAdc *a);
void sim_stc32g_adc_start(SimStc32gAdc *a);

#endif /* SIM_DEVICE_STC32G_ADC_H */
