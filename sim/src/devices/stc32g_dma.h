/* stc32g_dma.h — STC32G DMA M2M 设备
 *
 * 状态 (dma_m2m_left/src/dst/amt) 从 MCS251 移入；xram 通过指针访问。
 */
#ifndef SIM_DEVICE_STC32G_DMA_H
#define SIM_DEVICE_STC32G_DMA_H

#include "sim.h"
#include <stdint.h>

typedef struct SimStc32gDma {
    SimDevice dev;
    uint8_t *sfr;
    uint8_t *xfr;
    uint8_t *xram;
    int *irq_requested;
    int left;               /* 剩余字节; <0 = 空闲 */
    uint16_t src, dst, amt;
} SimStc32gDma;

void sim_stc32g_dma_init(SimStc32gDma *d);
void sim_stc32g_dma_reset(SimStc32gDma *d);
void sim_stc32g_dma_tick(SimStc32gDma *d);
void sim_stc32g_dma_start(SimStc32gDma *d);

#endif /* SIM_DEVICE_STC32G_DMA_H */
