/* clint.h — RISC-V CLINT (Core Local Interruptor) 设备
 *
 * MMIO: msip 0x0000 (4B), mtimecmp 0x4000 (8B), mtime 0xBFF8 (8B)。
 * tick 每周期 mtime++，达到 mtimecmp 时置 mip.MTIP (bit7)。
 */
#ifndef SIM_DEVICE_CLINT_H
#define SIM_DEVICE_CLINT_H

#include "sim.h"
#include <stdint.h>

#define SIM_CLINT_BASE  0x02000000u
#define SIM_CLINT_SIZE  0x10000u

typedef struct SimClint {
    SimDevice dev;
    uint64_t base;
    uint32_t *mip;          /* 指向 CPU CSR mip (0x344) */
    uint64_t mtime;
    uint64_t mtimecmp;
    uint32_t msip;
} SimClint;

void sim_clint_init(SimClint *c, uint64_t base, uint32_t *mip);
void sim_clint_reset(SimClint *c);
void sim_clint_tick(SimClint *c);
uint64_t sim_clint_read(void *owner, SimCpu *cpu, uint64_t addr, int width);
void     sim_clint_write(void *owner, SimCpu *cpu, uint64_t addr, uint64_t val, int width);

#endif /* SIM_DEVICE_CLINT_H */
