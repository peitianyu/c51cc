/* stc32g_iap.h — STC32G IAP/EEPROM 设备
 *
 * IAP 触发序列 (0x5A/0xA5) 状态移入设备；EEPROM 数组通过指针访问。
 */
#ifndef SIM_DEVICE_STC32G_IAP_H
#define SIM_DEVICE_STC32G_IAP_H

#include "sim.h"
#include <stdint.h>

typedef struct SimStc32gIap {
    SimDevice dev;
    uint8_t *sfr;
    uint8_t *eeprom;
    uint32_t eeprom_size;
    int seq;            /* 0x5A 已写入, 等待 0xA5 */
} SimStc32gIap;

void sim_stc32g_iap_init(SimStc32gIap *i);
void sim_stc32g_iap_reset(SimStc32gIap *i);
void sim_stc32g_iap_trigger(SimStc32gIap *i);

#endif /* SIM_DEVICE_STC32G_IAP_H */
