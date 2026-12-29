/* stc32g_spi.h — STC32G SPI 设备 (回环: 收 = 发)
 *
 * 传输倒计时 (spi_cy) 从 MCS251 移入；SPSTAT 读清零等寄存器语义仍在
 * arch 内存访问层通过 busy 查询判断。
 */
#ifndef SIM_DEVICE_STC32G_SPI_H
#define SIM_DEVICE_STC32G_SPI_H

#include "sim.h"
#include <stdint.h>

typedef struct SimStc32gSpi {
    SimDevice dev;
    uint8_t *sfr;
    int *irq_requested;
    int cy;             /* 传输剩余周期; <0 = 空闲 */
} SimStc32gSpi;

void sim_stc32g_spi_init(SimStc32gSpi *s);
void sim_stc32g_spi_reset(SimStc32gSpi *s);
void sim_stc32g_spi_tick(SimStc32gSpi *s);
void sim_stc32g_spi_start(SimStc32gSpi *s);
int  sim_stc32g_spi_busy(const SimStc32gSpi *s);

#endif /* SIM_DEVICE_STC32G_SPI_H */
