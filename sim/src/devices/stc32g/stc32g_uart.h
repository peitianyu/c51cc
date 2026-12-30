/* stc32g_uart.h — STC32G UART1-4 设备 (TX + RX 注入)
 *
 * 状态 (RX 缓冲/TI 延迟) 从 MCS251 移入本设备；通过 sfr 指针访问寄存器窗口，
 * 不依赖具体 CPU 结构。设备 reset/tick 由 core 机器设备表分派。
 */
#ifndef SIM_DEVICE_STC32G_UART_H
#define SIM_DEVICE_STC32G_UART_H

#include "sim.h"
#include <stdint.h>
#include <stdio.h>

typedef struct SimStc32gUart {
    SimDevice dev;
    uint8_t *sfr;
    int *irq_requested;
    FILE **serial_out;
    const uint64_t *cycles;

    uint8_t rx[4];          /* [0]=UART1 [1]=UART2 [2]=UART3 [3]=UART4 */
    uint8_t rx_pend[4];
    uint8_t rx_sbuf[4];     /* SBUF 读 = 接收缓冲 (与 TX 写缓冲独立) */
    uint16_t ti_delay[4];   /* TI 置位延迟剩余周期; 0 = 空闲 */
    uint8_t ti_con[4];      /* 对应 CON sfr 地址 (0x98/0x9A/0xAC/0xFD) */
    uint8_t ti_bit[4];      /* TI bit 位置 (UART1-4 均为 bit1) */
    uint8_t ti_irq[4];      /* 发送时 irq_en (ES/ES2/ES3/ES4) */
} SimStc32gUart;

void sim_stc32g_uart_init(SimStc32gUart *u);
void sim_stc32g_uart_reset(SimStc32gUart *u);
void sim_stc32g_uart_tick(SimStc32gUart *u);
void sim_stc32g_uart_send(SimStc32gUart *u, int uart_no);
void sim_stc32g_uart_rx_inject(SimStc32gUart *u, int uart_no, uint8_t ch);

#endif /* SIM_DEVICE_STC32G_UART_H */
