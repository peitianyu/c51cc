/* riscv.c — RV32IM + C 扩展 / CSR / trap / Sv32 MMU 最小实现
 *
 * 支持:
 *   - RV32IM 基础整数/乘除指令 + Zicsr (CSRRW/CSRRS/CSRRC/立即数形式)
 *   - C 扩展 (16 位压缩指令常用子集)
 *   - M/S/U 特权级状态, MRET, ECALL/EBREAK, 非法指令/缺页/定时器中断 trap
 *   - Sv32 两级页表地址翻译 (satp.MODE=1, S/U 模式生效)
 *   - 无符号/有符号分支、小端取指/访存, x0 恒 0
 *   - 机器 MMIO (UART16550/CLINT) 经 SimBus Region 访问
 *
 * 约定: mtvec==0 且无 trap handler 时保持原最小验证语义 (ECALL/EBREAK
 * 停机, 非法指令停机, 缺页异常停机)。
 */
#include "riscv.h"
#include <string.h>

/* ------------------------------------------------------------------ */
/* 物理访存 (Bus/Region)                                               */
/* ------------------------------------------------------------------ */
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

/* ------------------------------------------------------------------ */
/* CSR                                                                 */
/* ------------------------------------------------------------------ */
static uint32_t rv_csr_read(RV32 *c, uint32_t addr)
{
    switch (addr) {
    case RV_CSR_MISA:     return (1u << 30) | (1u << 12) | (1u << 8) | (1u << 2); /* RV32IMC */
    case RV_CSR_MCYCLE:
    case RV_CSR_CYCLE:    return (uint32_t)c->cycles;
    case RV_CSR_MINSTRET:
    case RV_CSR_INSTRET:  return (uint32_t)c->instret;
    case RV_CSR_TIME:     return (uint32_t)c->cycles;
    case 0xF11: case 0xF12: case 0xF13: case 0xF14: return 0;
    default:
        return (addr < RV32_NCSR) ? c->csr[addr] : 0;
    }
}

static void rv_csr_write(RV32 *c, uint32_t addr, uint32_t v)
{
    if (addr >= RV32_NCSR) return;
    switch (addr) {
    case RV_CSR_MISA:
    case RV_CSR_MCYCLE:
    case RV_CSR_MINSTRET:
    case RV_CSR_CYCLE:
    case RV_CSR_TIME:
    case RV_CSR_INSTRET:
    case 0xF11: case 0xF12: case 0xF13: case 0xF14:
        return;     /* 只读/忽略 */
    default:
        c->csr[addr] = v;
        break;
    }
}

/* ------------------------------------------------------------------ */
/* Trap / 异常                                                         */
/* ------------------------------------------------------------------ */
/* 返回 1 表示已跳转到 mtvec handler (继续执行); 0 表示无 handler 停机。 */
static int rv_trap(RV32 *c, uint32_t cause, uint32_t tval,
                   uint32_t epc, uint32_t next_pc)
{
    uint32_t mtvec = c->csr[RV_CSR_MTVEC];
    if (mtvec == 0) {
        uint32_t code = cause & 0x7FFFFFFFu;
        if (cause & 0x80000000u) {
            /* 无 handler 的中断: 不抢走控制权 */
            return 0;
        }
        if (code == 11 || code == 9 || code == 8 || code == 3) {
            c->pc = next_pc;
            c->halted = 1;
            c->stop_kind = 1;      /* ECALL/EBREAK 停机 (兼容旧约定) */
        } else if (code == 2) {
            c->halted = 1;
            c->stop_kind = 2;      /* 非法指令 */
        } else {
            c->halted = 1;
            c->stop_kind = 4;      /* 缺页等异常 */
        }
        return 0;
    }

    c->csr[RV_CSR_MEPC] = epc;
    c->csr[RV_CSR_MCAUSE] = cause;
    c->csr[RV_CSR_MTVAL] = tval;
    /* mstatus: MPIE <- MIE, MIE <- 0, MPP <- priv */
    uint32_t ms = c->csr[RV_CSR_MSTATUS];
    uint32_t mie = (ms >> 3) & 1u;
    ms = (ms & ~(1u << 7)) | (mie << 7);
    ms &= ~(1u << 3);
    ms = (ms & ~(3u << 11)) | ((c->priv & 3u) << 11);
    c->csr[RV_CSR_MSTATUS] = ms;

    uint32_t base = mtvec & ~3u;
    uint32_t target = base;
    if ((cause & 0x80000000u) && (mtvec & 3u) == 1u)
        target = base + 4u * (cause & 0x7FFFFFFFu);
    c->priv = 3;
    c->pc = target;
    return 1;
}

void rv32_pre_step(RV32 *c)
{
    if (!c || c->halted) return;
    uint32_t ms = c->csr[RV_CSR_MSTATUS];
    if (!(ms & (1u << 3))) return;       /* mstatus.MIE */
    uint32_t pending = c->csr[RV_CSR_MIE] & c->csr[RV_CSR_MIP];
    if (!pending) return;
    if (c->csr[RV_CSR_MTVEC] == 0) return;
    uint32_t code;
    if (pending & (1u << 11))      code = 11;   /* MEI */
    else if (pending & (1u << 3))  code = 3;    /* MSI */
    else if (pending & (1u << 7))  code = 7;    /* MTI */
    else return;
    rv_trap(c, 0x80000000u | code, 0, c->pc, c->pc);
}

/* ------------------------------------------------------------------ */
/* Sv32 MMU (access: 0=load 1=store 2=fetch)                           */
/* ------------------------------------------------------------------ */
static int rv_translate(RV32 *c, uint32_t vaddr, int access, uint32_t *paddr)
{
    uint32_t satp = c->csr[RV_CSR_SATP];
    if ((satp >> 31) == 0 || c->priv == 3) {
        *paddr = vaddr;
        return 0;
    }
    uint32_t a = (satp & 0x3FFFFFu) << 12;
    uint32_t vpn[2] = { (vaddr >> 12) & 0x3FFu, (vaddr >> 22) & 0x3FFu };
    int level = 1;
    uint32_t ms = c->csr[RV_CSR_MSTATUS];
    for (;;) {
        uint32_t pte_addr = a + vpn[level] * 4u;
        uint32_t pte = rv_ld(c, pte_addr, 4);
        int V = pte & 1;
        int R = (pte >> 1) & 1;
        int W = (pte >> 2) & 1;
        int X = (pte >> 3) & 1;
        if (!V || (R == 0 && W == 1)) return -1;
        if (R || X) {
            /* leaf PTE */
            int U = (pte >> 4) & 1;
            if (level == 1 && ((pte >> 10) & 0x3FFu) != 0) return -1;
            if (access == 0) {
                int ok = R || (X && ((ms >> 19) & 1)); /* MXR */
                if (!ok) return -1;
            } else if (access == 1) {
                if (!W) return -1;
            } else {
                if (!X) return -1;
            }
            if (c->priv == 0 && !U) return -1;
            if (c->priv == 1 && U && !((ms >> 18) & 1)) return -1; /* SUM */
            /* 置 A/D */
            if (!(pte & (1u << 6))) {
                pte |= (1u << 6);
                rv_st(c, pte_addr, pte, 4);
            }
            if (access == 1 && !(pte & (1u << 7))) {
                pte |= (1u << 7);
                rv_st(c, pte_addr, pte, 4);
            }
            uint32_t ppn = (pte >> 10) & 0x3FFFFFu;
            if (level == 1)
                *paddr = (ppn << 12) | (vaddr & 0x3FFFFFu);
            else
                *paddr = (ppn << 12) | (vaddr & 0xFFFu);
            return 0;
        }
        /* 非叶 PTE */
        if (level == 0) return -1;
        a = ((pte >> 10) & 0x3FFFFFu) << 12;
        level--;
    }
}

static int rv_fault_cause(int access)
{
    if (access == 2) return 12;   /* instruction page fault */
    if (access == 1) return 15;   /* store/AMO page fault */
    return 13;                    /* load page fault */
}

/* ------------------------------------------------------------------ */
/* 复位/返回值                                                         */
/* ------------------------------------------------------------------ */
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
    c->priv = 3;              /* M-mode */
    c->csr[RV_CSR_MSTATUS] = 0;
}

uint32_t rv32_retval(RV32 *c)
{
    return c->x[10];
}

/* ------------------------------------------------------------------ */
/* 压缩指令 (RV32C 常用子集)                                           */
/* ------------------------------------------------------------------ */
static int rv_exec_compressed(RV32 *c, uint32_t insn, uint32_t pc, uint32_t next_pc)
{
    int op = (int)(insn & 3);
    int funct3 = (int)((insn >> 13) & 7);
    c->pc = next_pc;

    if (op == 0) {
        int rd_p = 8 + (int)((insn >> 2) & 7);
        int rs1_p = 8 + (int)((insn >> 7) & 7);
        switch (funct3) {
        case 0: { /* C.ADDI4SPN */
            uint32_t imm = (((insn >> 11) & 3) << 4)
                         | (((insn >> 7) & 0xF) << 6)
                         | (((insn >> 6) & 1) << 2)
                         | (((insn >> 5) & 1) << 3);
            if (imm == 0) { rv_trap(c, 2, insn, pc, next_pc); return c->halted ? 0 : 1; }
            rv_wr(c, rd_p, c->x[2] + imm);
            return 1;
        }
        case 2: { /* C.LW */
            uint32_t off = (((insn >> 10) & 7) << 3)
                         | (((insn >> 6) & 1) << 2)
                         | (((insn >> 5) & 1) << 6);
            uint32_t addr = c->x[rs1_p] + off;
            uint32_t pa;
            if (rv_translate(c, addr, 0, &pa) != 0) {
                rv_trap(c, (uint32_t)rv_fault_cause(0), addr, pc, next_pc);
                return c->halted ? 0 : 1;
            }
            rv_wr(c, rd_p, rv_ld(c, pa, 4));
            return 1;
        }
        case 6: { /* C.SW */
            uint32_t off = (((insn >> 10) & 7) << 3)
                         | (((insn >> 6) & 1) << 2)
                         | (((insn >> 5) & 1) << 6);
            uint32_t addr = c->x[rs1_p] + off;
            uint32_t pa;
            if (rv_translate(c, addr, 1, &pa) != 0) {
                rv_trap(c, (uint32_t)rv_fault_cause(1), addr, pc, next_pc);
                return c->halted ? 0 : 1;
            }
            rv_st(c, pa, c->x[rd_p], 4);
            return 1;
        }
        default:
            rv_trap(c, 2, insn, pc, next_pc);
            return c->halted ? 0 : 1;
        }
    }

    if (op == 1) {
        int rd = (int)((insn >> 7) & 31);
        int imm6 = sext(((insn >> 12) & 1) << 5 | ((insn >> 2) & 0x1F), 6);
        switch (funct3) {
        case 0: /* C.NOP / C.ADDI */
            if (rd != 0) rv_wr(c, rd, c->x[rd] + (uint32_t)imm6);
            return 1;
        case 1: case 5: { /* C.JAL / C.J */
            int32_t off = sext((((insn >> 12) & 1) << 11)
                             | (((insn >> 11) & 1) << 4)
                             | (((insn >> 9) & 3) << 8)
                             | (((insn >> 8) & 1) << 10)
                             | (((insn >> 7) & 1) << 6)
                             | (((insn >> 6) & 1) << 7)
                             | (((insn >> 3) & 7) << 1)
                             | (((insn >> 2) & 1) << 5), 12);
            if (funct3 == 1) rv_wr(c, 1, pc + 2);
            c->pc = pc + (uint32_t)off;
            return 1;
        }
        case 2: /* C.LI */
            if (rd != 0) rv_wr(c, rd, (uint32_t)imm6);
            return 1;
        case 3: /* C.ADDI16SP / C.LUI */
            if (rd == 2) {
                int32_t off = sext((((insn >> 12) & 1) << 9)
                                 | (((insn >> 3) & 3) << 7)
                                 | (((insn >> 5) & 1) << 6)
                                 | (((insn >> 2) & 1) << 5)
                                 | (((insn >> 6) & 1) << 4), 10);
                if (off == 0) { rv_trap(c, 2, insn, pc, next_pc); return c->halted ? 0 : 1; }
                rv_wr(c, 2, c->x[2] + (uint32_t)off);
            } else if (rd != 0) {
                int32_t imm = sext(((insn >> 12) & 1) << 5 | ((insn >> 2) & 0x1F), 6);
                if (imm == 0) { rv_trap(c, 2, insn, pc, next_pc); return c->halted ? 0 : 1; }
                rv_wr(c, rd, (uint32_t)imm << 12);
            } else {
                rv_trap(c, 2, insn, pc, next_pc);
                return c->halted ? 0 : 1;
            }
            return 1;
        case 4: { /* C.SRLI/C.SRAI/C.ANDI/C.SUB/C.XOR/C.OR/C.AND */
            int funct2 = (int)((insn >> 10) & 3);
            int rd_p = 8 + (int)((insn >> 7) & 7);
            uint32_t a = c->x[rd_p];
            if (funct2 == 0 || funct2 == 1) {
                uint32_t sh = (((insn >> 12) & 1) << 5) | ((insn >> 2) & 0x1F);
                if (sh >= 32) { rv_trap(c, 2, insn, pc, next_pc); return c->halted ? 0 : 1; }
                rv_wr(c, rd_p, funct2 == 0 ? (a >> sh)
                                           : (uint32_t)((int32_t)a >> sh));
            } else if (funct2 == 2) {
                rv_wr(c, rd_p, a & (uint32_t)imm6);
            } else {
                if ((insn >> 12) & 1) { /* RV64 word ops: 非法 */
                    rv_trap(c, 2, insn, pc, next_pc);
                    return c->halted ? 0 : 1;
                }
                uint32_t b = c->x[8 + (int)((insn >> 2) & 7)];
                int subop = (int)((insn >> 5) & 3);
                switch (subop) {
                case 0: rv_wr(c, rd_p, a - b); break;
                case 1: rv_wr(c, rd_p, a ^ b); break;
                case 2: rv_wr(c, rd_p, a | b); break;
                case 3: rv_wr(c, rd_p, a & b); break;
                }
            }
            return 1;
        }
        case 6: case 7: { /* C.BEQZ / C.BNEZ */
            int rs1_p = 8 + (int)((insn >> 7) & 7);
            int32_t off = sext((((insn >> 12) & 1) << 8)
                             | (((insn >> 10) & 3) << 3)
                             | (((insn >> 5) & 3) << 6)
                             | (((insn >> 3) & 3) << 1)
                             | (((insn >> 2) & 1) << 5), 9);
            int zero = (c->x[rs1_p] == 0);
            if ((funct3 == 6 && zero) || (funct3 == 7 && !zero))
                c->pc = pc + (uint32_t)off;
            return 1;
        }
        default:
            rv_trap(c, 2, insn, pc, next_pc);
            return c->halted ? 0 : 1;
        }
    }

    /* op == 2 */
    int rd = (int)((insn >> 7) & 31);
    int rs2 = (int)((insn >> 2) & 31);
    switch (funct3) {
    case 0: /* C.SLLI */
        if (rd != 0) {
            uint32_t sh = (((insn >> 12) & 1) << 5) | (uint32_t)rs2;
            if (sh >= 32) { rv_trap(c, 2, insn, pc, next_pc); return c->halted ? 0 : 1; }
            rv_wr(c, rd, c->x[rd] << sh);
        }
        return 1;
    case 2: { /* C.LWSP */
        if (rd == 0) { rv_trap(c, 2, insn, pc, next_pc); return c->halted ? 0 : 1; }
        uint32_t off = (((insn >> 12) & 1) << 5)
                     | (((insn >> 4) & 7) << 2)
                     | (((insn >> 2) & 3) << 6);
        uint32_t addr = c->x[2] + off;
        uint32_t pa;
        if (rv_translate(c, addr, 0, &pa) != 0) {
            rv_trap(c, (uint32_t)rv_fault_cause(0), addr, pc, next_pc);
            return c->halted ? 0 : 1;
        }
        rv_wr(c, rd, rv_ld(c, pa, 4));
        return 1;
    }
    case 4: { /* C.JR/C.MV/C.EBREAK/C.JALR/C.ADD */
        int bit12 = (int)((insn >> 12) & 1);
        if (!bit12) {
            if (rs2 == 0) {
                if (rd == 0) { rv_trap(c, 2, insn, pc, next_pc); return c->halted ? 0 : 1; }
                c->pc = c->x[rd] & ~1u;
            } else if (rd != 0) {
                rv_wr(c, rd, c->x[rs2]);
            }
        } else {
            if (rd == 0 && rs2 == 0) {
                rv_trap(c, 3, 0, pc, next_pc);           /* C.EBREAK */
                return c->halted ? 0 : 1;
            } else if (rs2 == 0) {
                uint32_t t = pc + 2;
                uint32_t target = c->x[rd] & ~1u;
                rv_wr(c, 1, t);
                c->pc = target;
            } else if (rd != 0) {
                rv_wr(c, rd, c->x[rd] + c->x[rs2]);
            } else {
                rv_trap(c, 2, insn, pc, next_pc);
                return c->halted ? 0 : 1;
            }
        }
        return 1;
    }
    case 6: { /* C.SWSP */
        uint32_t off = (((insn >> 9) & 0xF) << 2)
                     | (((insn >> 7) & 3) << 6);
        uint32_t addr = c->x[2] + off;
        uint32_t pa;
        if (rv_translate(c, addr, 1, &pa) != 0) {
            rv_trap(c, (uint32_t)rv_fault_cause(1), addr, pc, next_pc);
            return c->halted ? 0 : 1;
        }
        rv_st(c, pa, c->x[rs2], 4);
        return 1;
    }
    default:
        rv_trap(c, 2, insn, pc, next_pc);
        return c->halted ? 0 : 1;
    }
}

/* ------------------------------------------------------------------ */
/* 主执行步                                                            */
/* ------------------------------------------------------------------ */
int rv32_step(RV32 *c)
{
    if (c->halted) return 0;
    uint32_t pc = c->pc;
    if (pc & 1u) {  /* 取指地址未对齐 */
        rv_trap(c, 0, pc, pc, pc);
        return c->halted ? 0 : 1;
    }

    uint32_t paddr;
    if (rv_translate(c, pc, 2, &paddr) != 0) {
        rv_trap(c, (uint32_t)rv_fault_cause(2), pc, pc, pc);
        return c->halted ? 0 : 1;
    }
    if (paddr < RV32_RAM_BASE || paddr + 2 > RV32_RAM_BASE + c->ram_size) {
        /* 取指越界 (但允许 MMIO 设备作为代码区? 这里沿用 RAM 范围约束) */
        c->halted = 1;
        c->stop_kind = 3;
        return 0;
    }
    uint32_t lo16 = rv_ld(c, paddr, 2);
    uint32_t insn, next_pc;
    int compressed = ((lo16 & 3u) != 3u);
    if (compressed) {
        insn = lo16;
        next_pc = pc + 2;
    } else {
        if (paddr + 4 > RV32_RAM_BASE + c->ram_size) {
            c->halted = 1;
            c->stop_kind = 3;
            return 0;
        }
        insn = lo16 | (rv_ld(c, paddr + 2, 2) << 16);
        next_pc = pc + 4;
    }

    if (compressed) {
        int ok = rv_exec_compressed(c, insn, pc, next_pc);
        if (ok) c->instret++;
        return c->halted ? 0 : 1;
    }

    uint32_t opcode = insn & 0x7F;
    int rd = (int)((insn >> 7) & 31);
    int funct3 = (int)((insn >> 12) & 7);
    int rs1 = (int)((insn >> 15) & 31);
    int rs2 = (int)((insn >> 20) & 31);
    int funct7 = (int)((insn >> 25) & 0x7F);
    int32_t imm_i = sext(insn >> 20, 12);
    uint32_t imm_u = insn & 0xFFFFF000u;
    int32_t imm_s = sext(((insn >> 25) << 5) | ((insn >> 7) & 0x1F), 12);
    int32_t imm_b = sext((((insn >> 31) & 1) << 12) | (((insn >> 7) & 1) << 11)
                         | (((insn >> 25) & 0x3F) << 5) | (((insn >> 8) & 0xF) << 1),
                         13);
    int32_t imm_j = sext((((insn >> 31) & 1) << 20) | (((insn >> 12) & 0xFF) << 12)
                         | (((insn >> 20) & 1) << 11) | (((insn >> 21) & 0x3FF) << 1),
                         21);

    c->pc = next_pc;
    switch (opcode) {
    case 0x37:  /* LUI */
        rv_wr(c, rd, imm_u);
        break;
    case 0x17:  /* AUIPC */
        rv_wr(c, rd, pc + imm_u);
        break;
    case 0x6F: { /* JAL */
        rv_wr(c, rd, pc + 4);
        c->pc = pc + (uint32_t)imm_j;
        break;
    }
    case 0x67: { /* JALR */
        uint32_t t = pc + 4;
        uint32_t target = (c->x[rs1] + (uint32_t)imm_i) & ~1u;
        rv_wr(c, rd, t);
        c->pc = target;
        break;
    }
    case 0x63: { /* BRANCH */
        uint32_t a = c->x[rs1], b = c->x[rs2];
        int take = 0;
        switch (funct3) {
        case 0: take = (a == b); break;
        case 1: take = (a != b); break;
        case 4: take = ((int32_t)a < (int32_t)b); break;
        case 5: take = ((int32_t)a >= (int32_t)b); break;
        case 6: take = (a < b); break;
        case 7: take = (a >= b); break;
        default: rv_trap(c, 2, insn, pc, next_pc); return c->halted ? 0 : 1;
        }
        if (take) c->pc = pc + (uint32_t)imm_b;
        break;
    }
    case 0x03: { /* LOAD */
        uint32_t addr = c->x[rs1] + (uint32_t)imm_i;
        uint32_t pa;
        if (rv_translate(c, addr, 0, &pa) != 0) {
            rv_trap(c, (uint32_t)rv_fault_cause(0), addr, pc, next_pc);
            return c->halted ? 0 : 1;
        }
        uint32_t v = 0;
        switch (funct3) {
        case 0: v = (uint32_t)sext(rv_ld(c, pa, 1), 8); break;
        case 1: v = (uint32_t)sext(rv_ld(c, pa, 2), 16); break;
        case 2: v = rv_ld(c, pa, 4); break;
        case 4: v = rv_ld(c, pa, 1); break;
        case 5: v = rv_ld(c, pa, 2); break;
        default: rv_trap(c, 2, insn, pc, next_pc); return c->halted ? 0 : 1;
        }
        rv_wr(c, rd, v);
        break;
    }
    case 0x23: { /* STORE */
        uint32_t addr = c->x[rs1] + (uint32_t)imm_s;
        uint32_t pa;
        if (rv_translate(c, addr, 1, &pa) != 0) {
            rv_trap(c, (uint32_t)rv_fault_cause(1), addr, pc, next_pc);
            return c->halted ? 0 : 1;
        }
        switch (funct3) {
        case 0: rv_st(c, pa, c->x[rs2], 1); break;
        case 1: rv_st(c, pa, c->x[rs2], 2); break;
        case 2: rv_st(c, pa, c->x[rs2], 4); break;
        default: rv_trap(c, 2, insn, pc, next_pc); return c->halted ? 0 : 1;
        }
        break;
    }
    case 0x13: { /* OP-IMM */
        uint32_t a = c->x[rs1];
        uint32_t shamt = (insn >> 20) & 0x1F;
        uint32_t r = 0;
        switch (funct3) {
        case 0: r = a + (uint32_t)imm_i; break;
        case 2: r = ((int32_t)a < imm_i) ? 1 : 0; break;
        case 3: r = (a < (uint32_t)imm_i) ? 1 : 0; break;
        case 4: r = a ^ (uint32_t)imm_i; break;
        case 6: r = a | (uint32_t)imm_i; break;
        case 7: r = a & (uint32_t)imm_i; break;
        case 1: r = a << shamt; break;
        case 5:
            if (funct7 & 0x20) r = (uint32_t)((int32_t)a >> shamt);
            else r = a >> shamt;
            break;
        default: rv_trap(c, 2, insn, pc, next_pc); return c->halted ? 0 : 1;
        }
        rv_wr(c, rd, r);
        break;
    }
    case 0x33: { /* OP (+ M 扩展: funct7=1) */
        uint32_t a = c->x[rs1], b = c->x[rs2];
        uint32_t r = 0;
        if (funct7 == 0x01) {   /* RV32M: MUL/DIV/REM 系列 */
            int32_t sa = (int32_t)a, sb = (int32_t)b;
            switch (funct3) {
            case 0: r = a * b; break;                                    /* MUL */
            case 1: r = (uint32_t)(((int64_t)sa * (int64_t)sb) >> 32); break; /* MULH */
            case 2: r = (uint32_t)(((int64_t)sa * (int64_t)(uint64_t)b) >> 32); break; /* MULHSU */
            case 3: r = (uint32_t)(((uint64_t)a * (uint64_t)b) >> 32); break; /* MULHU */
            case 4:                                                      /* DIV */
                if (b == 0) r = 0xFFFFFFFFu;
                else if (sa == (int32_t)0x80000000u && sb == -1) r = 0x80000000u;
                else r = (uint32_t)(sa / sb);
                break;
            case 5: r = b ? (a / b) : 0xFFFFFFFFu; break;                /* DIVU */
            case 6:                                                      /* REM */
                if (b == 0) r = a;
                else if (sa == (int32_t)0x80000000u && sb == -1) r = 0;
                else r = (uint32_t)(sa % sb);
                break;
            case 7: r = b ? (a % b) : a; break;                          /* REMU */
            }
            rv_wr(c, rd, r);
            break;
        }
        switch (funct3) {
        case 0: r = (funct7 & 0x20) ? (a - b) : (a + b); break;
        case 1: r = a << (b & 31); break;
        case 2: r = ((int32_t)a < (int32_t)b) ? 1 : 0; break;
        case 3: r = (a < b) ? 1 : 0; break;
        case 4: r = a ^ b; break;
        case 5: r = (funct7 & 0x20) ? (uint32_t)((int32_t)a >> (b & 31))
                                    : (a >> (b & 31)); break;
        case 6: r = a | b; break;
        case 7: r = a & b; break;
        default: rv_trap(c, 2, insn, pc, next_pc); return c->halted ? 0 : 1;
        }
        rv_wr(c, rd, r);
        break;
    }
    case 0x0F:  /* FENCE / FENCE.I */
        break;
    case 0x73: { /* SYSTEM / CSR */
        if (funct3 == 0) {
            if (insn == 0x30200073u) { /* MRET */
                uint32_t ms = c->csr[RV_CSR_MSTATUS];
                uint32_t mpie = (ms >> 7) & 1u;
                uint32_t mpp = (ms >> 11) & 3u;
                ms = (ms & ~(1u << 3)) | (mpie << 3);
                ms |= (1u << 7);
                ms &= ~(3u << 11);
                c->csr[RV_CSR_MSTATUS] = ms;
                c->priv = mpp;
                c->pc = c->csr[RV_CSR_MEPC];
            } else if (insn == 0x10500073u) { /* WFI */
                c->halted = 1;
                c->stop_kind = 1;
                return 0;
            } else if (insn == 0x00000073u || insn == 0x00100073u) {
                /* ECALL / EBREAK */
                uint32_t cause = (insn & 0x1000) ? 3u
                                : (c->priv == 3 ? 11u : (c->priv == 1 ? 9u : 8u));
                rv_trap(c, cause, 0, pc, next_pc);
                return c->halted ? 0 : 1;
            } else {
                rv_trap(c, 2, insn, pc, next_pc);
                return c->halted ? 0 : 1;
            }
        } else {
            uint32_t csr = (insn >> 20) & 0xFFFu;
            uint32_t src = (funct3 & 4) ? (uint32_t)rs1 : c->x[rs1];
            int op = funct3 & 3;
            int do_write = (op == 1) || (rs1 != 0);
            if (do_write && (csr & 0xC00u) == 0xC00u) {
                rv_trap(c, 2, insn, pc, next_pc);
                return c->halted ? 0 : 1;
            }
            uint32_t old = rv_csr_read(c, csr);
            uint32_t nv = old;
            if (op == 1) nv = src;
            else if (op == 2) nv = old | src;
            else if (op == 3) nv = old & ~src;
            if (do_write) rv_csr_write(c, csr, nv);
            rv_wr(c, rd, old);
        }
        break;
    }
    default:
        rv_trap(c, 2, insn, pc, next_pc);
        return c->halted ? 0 : 1;
    }

    c->instret++;
    return c->halted ? 0 : 1;
}
