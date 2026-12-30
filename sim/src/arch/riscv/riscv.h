/* riscv.h — RV32IM(+C/CSR/trap/Sv32) 架构后端状态
 *
 * 最小 RV32I 后端 + C 扩展/CSR/trap/Sv32 MMU 子集；用于统一仿真器接口
 * 验证与 RISC-V 最小固件执行。RAM 由机器 (riscv_virt) 提供，MMIO 设备
 * (UART16550/CLINT) 经 SimBus Region 注册。
 */
#ifndef SIM_ARCH_RISCV_H
#define SIM_ARCH_RISCV_H

#include "sim.h"
#include <stdint.h>

#define RV32_RAM_BASE 0x10000000u
#define RV32_RAM_SIZE 0x10000u

#define RV32_NCSR 4096

struct SimCpu {
    uint32_t x[32];
    uint32_t pc;
    uint32_t csr[RV32_NCSR];
    uint32_t priv;          /* 0=U 1=S 3=M */

    /* 机器提供的 RAM (riscv_virt) */
    uint8_t *ram;
    uint32_t ram_size;

    uint64_t cycles;
    uint64_t instret;
    struct Sim *sim;
    int halted;
    int stop_kind;      /* 1=halted(ecall/ebreak) 2=illegal 3=escaped 4=exception */
};
typedef struct SimCpu RV32;

void rv32_reset(RV32 *c);
int  rv32_step(RV32 *c);
void rv32_pre_step(RV32 *c);     /* 中断检查/入口 */
uint32_t rv32_retval(RV32 *c);

/* 常用 CSR 地址 (实现/设备共享) */
#define RV_CSR_MSTATUS  0x300
#define RV_CSR_MISA     0x301
#define RV_CSR_MIE      0x304
#define RV_CSR_MTVEC    0x305
#define RV_CSR_MSCRATCH 0x340
#define RV_CSR_MEPC     0x341
#define RV_CSR_MCAUSE   0x342
#define RV_CSR_MTVAL    0x343
#define RV_CSR_MIP      0x344
#define RV_CSR_SATP     0x180
#define RV_CSR_MCYCLE   0xB00
#define RV_CSR_MINSTRET 0xB02
#define RV_CSR_CYCLE    0xC00
#define RV_CSR_TIME     0xC01
#define RV_CSR_INSTRET  0xC02

#endif /* SIM_ARCH_RISCV_H */
