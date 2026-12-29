/* 8051.h — 8051 架构后端状态与内部接口 */
#ifndef SIM_ARCH_8051_H
#define SIM_ARCH_8051_H

#include "sim.h"
#include "timer8051.h"
#include <stdint.h>

/* 8051 架构状态即公共内核的不透明 SimCpu */
struct SimCpu {
    uint8_t code[0x10000];
    uint8_t iram[0x100];
    uint8_t xram[0x10000];
    uint8_t sfr[0x80];      /* SFR 0x80..0xFF -> sfr[0..0x7F] */

    uint16_t pc;
    int halted;
    int in_isr;
    int irq_inhibit;

    /* 机器设备绑定 (plain8051 machine 注册的 timer8051) */
    struct Sim *sim;
    SimTimer8051 *timer;

    /* 终止策略 (run_until_halt_or_sjmp_self) */
    int baseline_valid;
    uint8_t baseline_sp;
    int last_op;
    int sjmp_self;
    uint64_t cycles;        /* core tick 同步 (dump_ram 用) */
};
typedef struct SimCpu MCS51;

/* 内部执行接口 (8051.c) */
void mcs51_reset(MCS51 *c);
int  mcs51_step(MCS51 *c);
uint8_t mcs51_ld_reg8(MCS51 *c, int n);
void    mcs51_st_reg8(MCS51 *c, int n, uint8_t v);
uint16_t mcs51_retval(MCS51 *c);

#endif /* SIM_ARCH_8051_H */
