/* stc32g_i2c.h — STC32G I2C 硬件设备 (主模式发送)
 *
 * 状态 (i2c_pend/i2c_cy/i2c_busy) 从 MCS251 移入；XFR 窗口由 xfr 指针访问。
 */
#ifndef SIM_DEVICE_STC32G_I2C_H
#define SIM_DEVICE_STC32G_I2C_H

#include "sim.h"
#include <stdint.h>

typedef struct SimStc32gI2c {
    SimDevice dev;
    uint8_t *xfr;
    int *irq_requested;
    uint8_t pend;       /* I2C 中断挂起 */
    int cy;             /* 传输剩余周期; <0 = 空闲 */
    uint8_t busy;       /* 传输进行中 */
} SimStc32gI2c;

void sim_stc32g_i2c_init(SimStc32gI2c *i);
void sim_stc32g_i2c_reset(SimStc32gI2c *i);
void sim_stc32g_i2c_tick(SimStc32gI2c *i);
void sim_stc32g_i2c_start(SimStc32gI2c *i);

#endif /* SIM_DEVICE_STC32G_I2C_H */
