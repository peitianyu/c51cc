/* timer8051.h — 8051 风格 Timer0/Timer1 通用设备
 *
 * 状态即 SFR 寄存器 (TCON/TMOD/TL0/TH0/TL1/TH1/AUXR) + 1T/12T 预分频子计数。
 * 设备通过 sfr 指针访问 SFR 窗口 (addr 0x80..0xFF -> sfr[addr-0x80])，
 * 不依赖具体 CPU 结构；8051 与未来 8051 衍生机器可复用。
 */
#ifndef SIM_DEVICE_TIMER8051_H
#define SIM_DEVICE_TIMER8051_H

#include "sim.h"
#include <stdint.h>

typedef struct SimTimer8051 {
    SimDevice dev;
    uint8_t *sfr;       /* SFR 窗口基址 (0x80 映射到 sfr[0]) */
    int t0_sub;
    int t1_sub;
} SimTimer8051;

void sim_timer8051_init(SimTimer8051 *t, uint8_t *sfr);
void sim_timer8051_reset(SimTimer8051 *t);
void sim_timer8051_tick(SimTimer8051 *t);

#endif /* SIM_DEVICE_TIMER8051_H */
