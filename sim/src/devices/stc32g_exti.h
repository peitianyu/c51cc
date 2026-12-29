/* stc32g_exti.h — STC32G 外部中断脉冲与 LVD 设备
 *
 * --int0/--int2/--int3/--lvd 激励计数从 MCS251/SoC 移入设备；到点后置
 * SFR 中断标志并请求中断。int0_cycles 仍由 CPU 复位路径设置 (通过指针共享)。
 */
#ifndef SIM_DEVICE_STC32G_EXTI_H
#define SIM_DEVICE_STC32G_EXTI_H

#include "sim.h"
#include <stdint.h>

typedef struct SimStc32gExti {
    SimDevice dev;
    uint8_t *sfr;
    int *irq_requested;
    uint64_t *int0_cycles;  /* CPU 结构内的 INT0 倒计时 */
    int int2_cycles;
    int int3_cycles;
} SimStc32gExti;

typedef struct SimStc32gLvd {
    SimDevice dev;
    uint8_t *sfr;
    int *irq_requested;
    int lvd_cy;             /* 距下次低压事件周期; <0 = 无 */
} SimStc32gLvd;

void sim_stc32g_exti_init(SimStc32gExti *e);
void sim_stc32g_exti_reset(SimStc32gExti *e);
void sim_stc32g_exti_tick(SimStc32gExti *e);

void sim_stc32g_lvd_init(SimStc32gLvd *l);
void sim_stc32g_lvd_reset(SimStc32gLvd *l);
void sim_stc32g_lvd_tick(SimStc32gLvd *l);
void sim_stc32g_lvd_trigger(SimStc32gLvd *l);

#endif /* SIM_DEVICE_STC32G_EXTI_H */
