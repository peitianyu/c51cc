/* uart16550.h — NS16550 风格 UART 设备 (最小寄存器模型)
 *
 * MMIO 0x00 RBR/THR, 0x04 IER, 0x08 IIR/FCR, 0x0C LCR, 0x10 MCR,
 * 0x14 LSR, 0x18 MSR, 0x1C SCR, 0x20 DLL, 0x24 DLM。
 * 支持 loopback (MCR bit4) 与可选输出文件。
 */
#ifndef SIM_DEVICE_UART16550_H
#define SIM_DEVICE_UART16550_H

#include "sim.h"
#include <stdint.h>
#include <stdio.h>

#define SIM_UART16550_BASE  0x20000000u
#define SIM_UART16550_SIZE  0x100u

typedef struct SimUart16550 {
    SimDevice dev;
    uint64_t base;
    uint8_t ier, lcr, mcr, scr, dll, dlm;
    uint8_t lsr;            /* bit0=DR bit5=THRE bit6=TEMT */
    uint8_t rx[16];
    int rx_head, rx_tail;
    FILE *out;
} SimUart16550;

void sim_uart16550_init(SimUart16550 *u, uint64_t base, FILE *out);
void sim_uart16550_reset(SimUart16550 *u);
uint64_t sim_uart16550_read(void *owner, SimCpu *cpu, uint64_t addr, int width);
void     sim_uart16550_write(void *owner, SimCpu *cpu, uint64_t addr, uint64_t val, int width);

#endif /* SIM_DEVICE_UART16550_H */
