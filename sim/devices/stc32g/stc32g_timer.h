/* stc32g_timer.h — STC32G Timer T0-T4 通用设备
 *
 * 16 位计数 + 自动重装 + 预分频 + 1T/12T；通过 SFR/XFR 指针访问寄存器窗口，
 * 不依赖具体 CPU 结构。状态 (重装影子/预分频子计数/T2-T4 溢出标志) 从
 * MCS251 结构移入本设备。
 */
#ifndef SIM_DEVICE_STC32G_TIMER_H
#define SIM_DEVICE_STC32G_TIMER_H

#include "sim.h"
#include <stdint.h>

typedef struct SimTimer32G {
    SimDevice dev;
    uint8_t *sfr;           /* SFR 窗口基址 (0x80 -> sfr[0]) */
    uint8_t *xfr;           /* XFR 窗口基址 (0xFA00 -> xfr[0]) */
    int *irq_requested;     /* 中断请求锁存标志 */
    const int *in_isr;      /* ISR 执行中冻结计时 (与 sim8051 一致) */

    uint16_t t_reload[5];   /* T0-T4 自动重装影子值 */
    uint32_t t_sub[5];      /* 预分频子计数 */
    uint8_t tf2, tf3, tf4;  /* T2/T3/T4 溢出标志 (无 SFR, 内部) */
} SimTimer32G;

void sim_stc32g_timer_init(SimTimer32G *t, uint8_t *sfr, uint8_t *xfr,
                           int *irq_requested, const int *in_isr);
void sim_stc32g_timer_reset(SimTimer32G *t);
void sim_stc32g_timer_reload_note(SimTimer32G *t, int which);
void sim_stc32g_timer_tick(SimTimer32G *t);
int  sim_stc32g_timer_tf(const SimTimer32G *t, int which);
void sim_stc32g_timer_clear_tf(SimTimer32G *t, int which);

#endif /* SIM_DEVICE_STC32G_TIMER_H */
