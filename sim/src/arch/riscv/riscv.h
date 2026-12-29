/* riscv.h — 最小 RV32I 架构后端状态 (Phase 6 接口验证)
 *
 * 目的: 用最小 RV32I 后端验证统一仿真器接口 (SimArchOps/SimBus/SimMachine)
 * 对 32 位、小端、平坦地址空间、无标志 ISA 的通用性；后续可扩展 C 扩展/CSR/
 * trap/MMU/ELF。
 */
#ifndef SIM_ARCH_RISCV_H
#define SIM_ARCH_RISCV_H

#include "sim.h"
#include <stdint.h>

#define RV32_RAM_BASE 0x10000000u
#define RV32_RAM_SIZE 0x10000u

struct SimCpu {
    uint32_t x[32];
    uint32_t pc;

    /* 机器提供的 RAM (riscv_virt) */
    uint8_t *ram;
    uint32_t ram_size;

    uint64_t cycles;
    struct Sim *sim;
    int halted;
    int stop_kind;      /* 1=halted(ecall/ebreak) 2=illegal 3=escaped */
};
typedef struct SimCpu RV32;

void rv32_reset(RV32 *c);
int  rv32_step(RV32 *c);
uint32_t rv32_retval(RV32 *c);

#endif /* SIM_ARCH_RISCV_H */
