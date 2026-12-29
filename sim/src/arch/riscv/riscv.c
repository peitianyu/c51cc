/* riscv.c — 最小 RV32I 解释器 (Phase 6 接口验证)
 *
 * 支持 RV32I 基础整数指令: LUI/AUIPC/JAL/JALR/BRANCH/LOAD/STORE/OP-IMM/OP/
 * FENCE/ECALL/EBREAK。小端取指/访存, 32 位通用寄存器 x0..x31 (x0 恒 0),
 * 无标志位 (分支直接比较)。未实现: C 扩展/CSR/trap/特权/MMU/乘除扩展。
 */
#include "riscv.h"
#include <string.h>

static inline uint32_t rv_bus_read8(RV32 *c, uint32_t addr)
{
    if (c->ram && addr >= RV32_RAM_BASE && addr < RV32_RAM_BASE + c->ram_size)
        return c->ram[addr - RV32_RAM_BASE];
    if (c->sim) {
        SimBus *bus = sim_bus(c->sim);
        if (bus) return (uint32_t)sim_bus_read(bus, (SimCpu *)c, addr, 1);
    }
    return 0;
}

static inline void rv_bus_write8(RV32 *c, uint32_t addr, uint8_t v)
{
    if (c->ram && addr >= RV32_RAM_BASE && addr < RV32_RAM_BASE + c->ram_size) {
        c->ram[addr - RV32_RAM_BASE] = v;
        return;
    }
    if (c->sim) {
        SimBus *bus = sim_bus(c->sim);
        if (bus) sim_bus_write(bus, (SimCpu *)c, addr, v, 1);
    }
}

static inline uint32_t rv_ld(RV32 *c, uint32_t addr, int size)
{
    uint32_t v = 0;
    for (int i = 0; i < size; i++)
        v |= rv_bus_read8(c, addr + (uint32_t)i) << (8 * i);
    return v;
}

static inline void rv_st(RV32 *c, uint32_t addr, uint32_t val, int size)
{
    for (int i = 0; i < size; i++)
        rv_bus_write8(c, addr + (uint32_t)i, (uint8_t)((val >> (8 * i)) & 0xFF));
}

static inline int32_t sext(uint32_t v, int bits)
{
    uint32_t m = 1u << (bits - 1);
    return (int32_t)((v ^ m) - m);
}

static inline void rv_wr(RV32 *c, int rd, uint32_t v)
{
    if (rd != 0) c->x[rd] = v;
}

void rv32_reset(RV32 *c)
{
    Sim *sim = c->sim;
    uint8_t *ram = c->ram;
    uint32_t ram_size = c->ram_size;
    memset(c, 0, sizeof(*c));
    c->sim = sim;
    c->ram = ram;
    c->ram_size = ram_size;
    c->pc = RV32_RAM_BASE;
}

uint32_t rv32_retval(RV32 *c)
{
    return c->x[10];
}

int rv32_step(RV32 *c)
{
    if (c->halted) return 0;
    uint32_t pc = c->pc;
    if (pc < RV32_RAM_BASE || pc + 4 > RV32_RAM_BASE + c->ram_size) {
        c->halted = 1;
        c->stop_kind = 3;
        return 0;
    }
    uint32_t insn = rv_ld(c, pc, 4);
    uint32_t opcode = insn & 0x7F;
    int rd = (int)((insn >> 7) & 31);
    int funct3 = (int)((insn >> 12) & 7);
    int rs1 = (int)((insn >> 15) & 31);
    int rs2 = (int)((insn >> 20) & 31);
    int funct7 = (int)((insn >> 25) & 0x7F);
    uint32_t next_pc = pc + 4;

    int32_t imm_i = sext(insn >> 20, 12);
    uint32_t imm_u = insn & 0xFFFFF000u;
    int32_t imm_s = sext(((insn >> 25) << 5) | ((insn >> 7) & 0x1F), 12);
    int32_t imm_b = sext((((insn >> 31) & 1) << 12) | (((insn >> 7) & 1) << 11)
                         | (((insn >> 25) & 0x3F) << 5) | (((insn >> 8) & 0xF) << 1),
                         13);
    int32_t imm_j = sext((((insn >> 31) & 1) << 20) | (((insn >> 12) & 0xFF) << 12)
                         | (((insn >> 20) & 1) << 11) | (((insn >> 21) & 0x3FF) << 1),
                         21);

    switch (opcode) {
    case 0x37:  /* LUI */
        rv_wr(c, rd, imm_u);
        break;
    case 0x17:  /* AUIPC */
        rv_wr(c, rd, pc + imm_u);
        break;
    case 0x6F: { /* JAL */
        rv_wr(c, rd, pc + 4);
        next_pc = pc + (uint32_t)imm_j;
        break;
    }
    case 0x67: { /* JALR */
        uint32_t t = pc + 4;
        uint32_t target = (c->x[rs1] + (uint32_t)imm_i) & ~1u;
        rv_wr(c, rd, t);
        next_pc = target;
        break;
    }
    case 0x63: { /* BRANCH */
        uint32_t a = c->x[rs1], b = c->x[rs2];
        int take = 0;
        switch (funct3) {
        case 0: take = (a == b); break;                     /* BEQ */
        case 1: take = (a != b); break;                     /* BNE */
        case 4: take = ((int32_t)a < (int32_t)b); break;    /* BLT */
        case 5: take = ((int32_t)a >= (int32_t)b); break;   /* BGE */
        case 6: take = (a < b); break;                      /* BLTU */
        case 7: take = (a >= b); break;                     /* BGEU */
        default: c->halted = 1; c->stop_kind = 2; return 0;
        }
        if (take) next_pc = pc + (uint32_t)imm_b;
        break;
    }
    case 0x03: { /* LOAD */
        uint32_t addr = c->x[rs1] + (uint32_t)imm_i;
        uint32_t v = 0;
        switch (funct3) {
        case 0: v = (uint32_t)sext(rv_ld(c, addr, 1), 8); break;    /* LB */
        case 1: v = (uint32_t)sext(rv_ld(c, addr, 2), 16); break;   /* LH */
        case 2: v = rv_ld(c, addr, 4); break;                       /* LW */
        case 4: v = rv_ld(c, addr, 1); break;                       /* LBU */
        case 5: v = rv_ld(c, addr, 2); break;                       /* LHU */
        default: c->halted = 1; c->stop_kind = 2; return 0;
        }
        rv_wr(c, rd, v);
        break;
    }
    case 0x23: { /* STORE */
        uint32_t addr = c->x[rs1] + (uint32_t)imm_s;
        switch (funct3) {
        case 0: rv_st(c, addr, c->x[rs2], 1); break; /* SB */
        case 1: rv_st(c, addr, c->x[rs2], 2); break; /* SH */
        case 2: rv_st(c, addr, c->x[rs2], 4); break; /* SW */
        default: c->halted = 1; c->stop_kind = 2; return 0;
        }
        break;
    }
    case 0x13: { /* OP-IMM */
        uint32_t a = c->x[rs1];
        uint32_t shamt = (insn >> 20) & 0x1F;
        uint32_t r = 0;
        switch (funct3) {
        case 0: r = a + (uint32_t)imm_i; break;                      /* ADDI */
        case 2: r = ((int32_t)a < imm_i) ? 1 : 0; break;             /* SLTI */
        case 3: r = (a < (uint32_t)imm_i) ? 1 : 0; break;            /* SLTIU */
        case 4: r = a ^ (uint32_t)imm_i; break;                      /* XORI */
        case 6: r = a | (uint32_t)imm_i; break;                      /* ORI */
        case 7: r = a & (uint32_t)imm_i; break;                      /* ANDI */
        case 1: r = a << shamt; break;                               /* SLLI */
        case 5:
            if (funct7 & 0x20) r = (uint32_t)((int32_t)a >> shamt);  /* SRAI */
            else r = a >> shamt;                                     /* SRLI */
            break;
        default: c->halted = 1; c->stop_kind = 2; return 0;
        }
        rv_wr(c, rd, r);
        break;
    }
    case 0x33: { /* OP */
        uint32_t a = c->x[rs1], b = c->x[rs2];
        uint32_t r = 0;
        switch (funct3) {
        case 0: r = (funct7 & 0x20) ? (a - b) : (a + b); break;      /* SUB/ADD */
        case 1: r = a << (b & 31); break;                            /* SLL */
        case 2: r = ((int32_t)a < (int32_t)b) ? 1 : 0; break;        /* SLT */
        case 3: r = (a < b) ? 1 : 0; break;                          /* SLTU */
        case 4: r = a ^ b; break;                                    /* XOR */
        case 5: r = (funct7 & 0x20) ? (uint32_t)((int32_t)a >> (b & 31))
                                    : (a >> (b & 31)); break;        /* SRA/SRL */
        case 6: r = a | b; break;                                    /* OR */
        case 7: r = a & b; break;                                    /* AND */
        default: c->halted = 1; c->stop_kind = 2; return 0;
        }
        rv_wr(c, rd, r);
        break;
    }
    case 0x0F:  /* FENCE / FENCE.I: no-op */
        break;
    case 0x73:  /* SYSTEM: ECALL/EBREAK 停机 (最小验证约定) */
        if (funct3 == 0) {
            c->pc = next_pc;
            c->halted = 1;
            c->stop_kind = 1;
            return 0;
        }
        c->halted = 1;
        c->stop_kind = 2;
        return 0;
    default:
        c->halted = 1;
        c->stop_kind = 2;
        return 0;
    }

    c->pc = next_pc;
    return 1;
}
