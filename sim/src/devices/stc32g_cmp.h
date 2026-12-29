/* stc32g_cmp.h — STC32G 比较器设备 (CMPCR1 0xE6)
 *
 * 模拟输入无法真实采样, 采用周期翻转模型: CMPEN 后每 CMP_TOGGLE_PERIOD
 * 周期比较结果翻转一次 (模拟输入跨阈值), 按边沿类型 (PIE/NIE) 置 CMPIF。
 * CMPRES (bit3) 实时反映比较结果。状态 (cmp_sub/cmp_out) 从 MCS251 移入。
 */
#ifndef SIM_DEVICE_STC32G_CMP_H
#define SIM_DEVICE_STC32G_CMP_H

#include "sim.h"
#include <stdint.h>

typedef struct SimStc32gCmp {
    SimDevice dev;
    uint8_t *sfr;
    int *irq_requested;
    uint32_t sub;       /* 翻转子计数 */
    uint8_t out;        /* 当前比较结果 (CMPRES 镜像) */
} SimStc32gCmp;

void sim_stc32g_cmp_init(SimStc32gCmp *c);
void sim_stc32g_cmp_reset(SimStc32gCmp *c);
void sim_stc32g_cmp_tick(SimStc32gCmp *c);
void sim_stc32g_cmp_enable(SimStc32gCmp *c);

#endif /* SIM_DEVICE_STC32G_CMP_H */
