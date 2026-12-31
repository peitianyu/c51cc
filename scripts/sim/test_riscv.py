#!/usr/bin/env python3
"""test_riscv.py — RV32IM(+C/CSR/trap/Sv32/ELF/MMIO) 后端验证

手工汇编少量程序 → build/c51sim --arch riscv --machine riscv_virt 执行 →
解析 dump 校验 a0 (X10) 返回值。覆盖: 基础 RV32I、压缩指令 C 扩展、
CSR、trap/mret、Sv32 页表翻译、ELF 加载、UART16550 loopback、CLINT
定时器与定时器中断。
"""
import os
import re
import struct
import sys
import subprocess
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SIM = os.environ.get('SIM', os.path.join(ROOT, 'build', 'c51sim'))

REGS = {f'x{i}': i for i in range(32)}
REGS.update({
    'zero': 0, 'ra': 1, 'sp': 2, 'gp': 3, 'tp': 4,
    't0': 5, 't1': 6, 't2': 7, 's0': 8, 's1': 9,
    'a0': 10, 'a1': 11, 'a2': 12, 'a3': 13, 'a4': 14, 'a5': 15,
    'a6': 16, 'a7': 17, 's2': 18, 's3': 19, 's4': 20, 's5': 21,
    's6': 22, 's7': 23, 's8': 24, 's9': 25, 's10': 26, 's11': 27,
    't3': 28, 't4': 29, 't5': 30, 't6': 31,
})


def r(r):
    return REGS[r] if isinstance(r, str) else r


def rtype(funct7, rs2, rs1, funct3, rd, opcode=0x33):
    return ((funct7 & 0x7F) << 25) | (r(rs2) << 20) | (r(rs1) << 15) \
        | (funct3 << 12) | (r(rd) << 7) | opcode


def itype(imm, rs1, funct3, rd, opcode=0x13):
    return ((imm & 0xFFF) << 20) | (r(rs1) << 15) | (funct3 << 12) \
        | (r(rd) << 7) | opcode


def stype(imm, rs2, rs1, funct3):
    return (((imm >> 5) & 0x7F) << 25) | (r(rs2) << 20) | (r(rs1) << 15) \
        | (funct3 << 12) | ((imm & 0x1F) << 7) | 0x23


def btype(imm, rs2, rs1, funct3):
    u = imm & 0x1FFF
    return (((u >> 12) & 1) << 31) | (((u >> 5) & 0x3F) << 25) \
        | (r(rs2) << 20) | (r(rs1) << 15) | (funct3 << 12) \
        | (((u >> 1) & 0xF) << 8) | (((u >> 11) & 1) << 7) | 0x63


def utype(imm, rd, opcode=0x37):
    return (imm & 0xFFFFF000) | (r(rd) << 7) | opcode


def jtype(imm, rd, opcode=0x6F):
    u = imm & 0x1FFFFF
    return (((u >> 20) & 1) << 31) | (((u >> 1) & 0x3FF) << 21) \
        | (((u >> 11) & 1) << 20) | (((u >> 12) & 0xFF) << 12) \
        | (r(rd) << 7) | opcode


def addi(rd, rs1, imm): return itype(imm, rs1, 0, rd)
def add(rd, rs1, rs2): return rtype(0, rs2, rs1, 0, rd)
def mop(funct3, rd, rs1, rs2): return rtype(1, rs2, rs1, funct3, rd)
def sub(rd, rs1, rs2): return rtype(0x20, rs2, rs1, 0, rd)
def lui(rd, imm): return utype(imm, rd)
def lw(rd, rs1, imm): return itype(imm, rs1, 2, rd, 0x03)
def lb(rd, rs1, imm): return itype(imm, rs1, 0, rd, 0x03)
def lbu(rd, rs1, imm): return itype(imm, rs1, 4, rd, 0x03)
def sw(rs2, rs1, imm): return stype(imm, rs2, rs1, 2)
def sb(rs2, rs1, imm): return stype(imm, rs2, rs1, 0)
def blt(rs1, rs2, imm): return btype(imm, rs2, rs1, 4)
def bge(rs1, rs2, imm): return btype(imm, rs2, rs1, 5)
def beq(rs1, rs2, imm): return btype(imm, rs2, rs1, 0)
def jal(rd, imm): return jtype(imm, rd)
def jalr(rd, rs1, imm): return itype(imm, rs1, 0, rd, 0x67)


def csrrw(rd, csr, rs1):
    return ((csr & 0xFFF) << 20) | (r(rs1) << 15) | (1 << 12) | (r(rd) << 7) | 0x73


def csrrs(rd, csr, rs1):
    return ((csr & 0xFFF) << 20) | (r(rs1) << 15) | (2 << 12) | (r(rd) << 7) | 0x73


def csrrc(rd, csr, rs1):
    return ((csr & 0xFFF) << 20) | (r(rs1) << 15) | (3 << 12) | (r(rd) << 7) | 0x73


def li_words(rd, val):
    """lui+addi 构造 32 位常量 (2 条指令)。"""
    val &= 0xFFFFFFFF
    hi = ((val + 0x800) >> 12) & 0xFFFFF
    lo = val - (hi << 12)
    return [utype(hi << 12, rd), addi(rd, rd, lo & 0xFFF)]


ECALL = 0x00000073
EBREAK = 0x00100073
MRET = 0x30200073
WFI = 0x10500073
ILLEGAL = 0xFFFFFFFF


# ---- RV32C 压缩指令编码 (常用子集) ----
def c_li(rd, imm):
    imm &= 0x3F
    return (2 << 13) | (((imm >> 5) & 1) << 12) | (r(rd) << 7) \
        | ((imm & 0x1F) << 2) | 1


def c_addi(rd, imm):
    imm &= 0x3F
    return (((imm >> 5) & 1) << 12) | (r(rd) << 7) \
        | ((imm & 0x1F) << 2) | 1


def c_mv(rd, rs2):
    return (4 << 13) | (r(rd) << 7) | (r(rs2) << 2) | 2


def c_add(rd, rs2):
    return (4 << 13) | (1 << 12) | (r(rd) << 7) | (r(rs2) << 2) | 2


def c_lw(rd_p, rs1_p, off=0):
    """rd_p/rs1_p 为 x8..x15 (压缩寄存器编号)。"""
    u = off & 0x7C
    return (2 << 13) | (((u >> 3) & 7) << 10) | ((r(rs1_p) - 8) << 7) \
        | (((u >> 2) & 1) << 6) | (((u >> 6) & 1) << 5) \
        | ((r(rd_p) - 8) << 2)


def c_sw(rs2_p, rs1_p, off=0):
    u = off & 0x7C
    return (6 << 13) | (((u >> 3) & 7) << 10) | ((r(rs1_p) - 8) << 7) \
        | (((u >> 2) & 1) << 6) | (((u >> 6) & 1) << 5) \
        | ((r(rs2_p) - 8) << 2)


C_EBREAK = 0x9002


def pack_words(words):
    return b''.join((w & 0xFFFFFFFF).to_bytes(4, 'little') for w in words)


def pack_halves(halves):
    return b''.join((h & 0xFFFF).to_bytes(2, 'little') for h in halves)


def run_image(code, cycles=10000, suffix='bin'):
    with tempfile.TemporaryDirectory() as d:
        binf = os.path.join(d, 'prog.' + suffix)
        dump = os.path.join(d, 'dump.txt')
        open(binf, 'wb').write(code)
        r = subprocess.run([SIM, '--arch', 'riscv', '--machine', 'riscv_virt',
                            '-bios', binf, '--cycles', str(cycles),
                            '-d', 'cpu', '-D', dump],
                           capture_output=True, text=True, timeout=30)
        if r.returncode != 0:
            raise RuntimeError('sim failed rc=%d: %s' % (r.returncode, r.stderr))
        txt = open(dump, encoding='utf-8', errors='replace').read()
        m = re.search(r'X10:\s*([0-9a-fA-F]{8})', txt)
        if not m:
            raise RuntimeError('X10 not found in dump:\n' + txt)
        return int(m.group(1), 16)


def run_prog(words, cycles=10000):
    return run_image(pack_words(words), cycles)


def make_elf64(entry, vaddr, code):
    ehdr = bytearray(64)
    ehdr[0:4] = b'ELF'
    ehdr[4] = 2        # ELFCLASS64
    ehdr[5] = 1        # ELFDATA2LSB
    ehdr[6] = 1
    struct.pack_into('<HHI', ehdr, 16, 2, 243, 1)
    struct.pack_into('<QQQ', ehdr, 24, entry, 64, 0)
    struct.pack_into('<IHHHHHH', ehdr, 48, 0, 64, 56, 1, 0, 0, 0)
    ph = bytearray(56)
    struct.pack_into('<IIQQQQQQ', ph, 0, 1, 7, 120, vaddr, vaddr,
                     len(code), len(code) + 16, 4)
    return bytes(ehdr) + bytes(ph) + code + b'\x00' * 16


def make_elf32(entry, vaddr, code):
    ehdr = bytearray(52)
    ehdr[0:4] = b'\x7fELF'
    ehdr[4] = 1        # ELFCLASS32
    ehdr[5] = 1        # ELFDATA2LSB
    ehdr[6] = 1        # EV_CURRENT
    struct.pack_into('<HHI', ehdr, 16, 2, 243, 1)      # ET_EXEC, EM_RISCV, ver
    struct.pack_into('<III', ehdr, 24, entry, 52, 0)   # entry, phoff, shoff
    struct.pack_into('<IHHHHHH', ehdr, 36, 0, 52, 32, 1, 0, 0, 0)
    ph = bytearray(32)
    struct.pack_into('<IIIIIIII', ph, 0, 1, 84, vaddr, vaddr,
                     len(code), len(code) + 16, 7, 4)
    return bytes(ehdr) + bytes(ph) + code + b'\x00' * 16


def main():
    tests = []   # (name, code_bytes, cycles, check)

    # 1. 基本 ALU + ecall
    tests.append(('alu', pack_words([addi('a0', 'x0', 42), addi('a0', 'a0', 8), ECALL]), 50, 0x32))

    # 2. 循环求和 1..10 (blt 回边)
    tests.append(('loop', pack_words([
        addi('a0', 'x0', 0),
        addi('t0', 'x0', 1),
        addi('t1', 'x0', 11),
        add('a0', 'a0', 't0'),
        addi('t0', 't0', 1),
        blt('t0', 't1', -8),
        ECALL,
    ]), 55, 0x37))

    # 3. 内存 load/store + lui + 符号/零扩展
    tests.append(('mem', pack_words([
        lui('t0', 0x10000000),
        addi('t1', 'x0', 0x123),
        sw('t1', 't0', 0),
        lw('a0', 't0', 0),
        lbu('t2', 't0', 0),
        add('a0', 'a0', 't2'),
        addi('t3', 'x0', -1),
        sb('t3', 't0', 1),
        lb('t4', 't0', 1),
        add('a0', 'a0', 't4'),
        ECALL,
    ]), 55, 0x145))

    # 4. jal / jalr 函数调用
    tests.append(('call', pack_words([
        addi('a0', 'x0', 7),
        jal('ra', 12),
        ECALL,
        addi('x0', 'x0', 0),
        addi('a0', 'a0', 1),
        jalr('x0', 'ra', 0),
    ]), 55, 8))

    # 5. 有符号/无符号分支与 sub/sltu
    tests.append(('branch', pack_words([
        addi('t0', 'x0', -1),
        addi('t1', 'x0', 1),
        addi('a0', 'x0', 0),
        blt('t0', 't1', 8),
        addi('a0', 'a0', 100),
        addi('a0', 'a0', 1),
        bge('t0', 't1', 8),
        addi('a0', 'a0', 2),
        addi('a0', 'a0', 4),
        ECALL,
    ]), 55, 7))

    # 6. CSR: mscratch 写/读/清位
    tests.append(('csr', pack_words([
        addi('t0', 'x0', 0x55),
        csrrw('x0', 0x340, 't0'),
        csrrs('a0', 0x340, 'x0'),        # a0 = 0x55
        addi('t1', 'x0', 0x0F),
        csrrc('t2', 0x340, 't1'),        # t2 = 0x55, mscratch = 0x50
        csrrs('a0', 0x340, 'x0'),        # a0 = 0x50
        ECALL,
    ]), 55, 0x50))

    # 7. trap: 非法指令 → mtvec handler → mepc+4 → mret → WFI
    main_words = []
    main_words += li_words('t0', 0x10000040)
    main_words.append(csrrw('x0', 0x305, 't0'))   # mtvec = 0x10000040
    main_words.append(addi('a0', 'x0', 0))
    main_words.append(ILLEGAL)
    main_words.append(WFI)
    while len(main_words) < 16:
        main_words.append(addi('x0', 'x0', 0))
    handler_words = [
        addi('a0', 'x0', 0x123),
        csrrs('t2', 0x341, 'x0'),     # t2 = mepc
        addi('t2', 't2', 4),
        csrrw('x0', 0x341, 't2'),     # mepc += 4
        MRET,
    ]
    tests.append(('trap', pack_words(main_words + handler_words), 200, 0x123))

    # 8. C 扩展: 32 位 lui + 压缩 li/sw/lw/li/add/ebreak
    code = pack_words([lui('s0', 0x10000000)]) + pack_halves([
        c_li('s1', 30),
        c_sw('s1', 's0', 0),
        c_lw('a0', 's0', 0),          # a0 = 30
        c_li('a1', 8),
        c_add('a0', 'a1'),            # a0 = 38
        C_EBREAK,
    ])
    tests.append(('rvc', code, 100, 38))

    # 9. UART16550 loopback (MCR bit4, 写 THR 后读 RBR)
    tests.append(('uart', pack_words(
        li_words('t0', 0x20000000) + [
            addi('t1', 'x0', 0x10),
            sw('t1', 't0', 0x10),     # MCR loopback
            addi('t2', 'x0', 0x41),
            sw('t2', 't0', 0),        # THR -> loopback
            lw('a0', 't0', 0),        # RBR
            ECALL,
        ]), 100, 0x41))

    # 10. CLINT mtime 可读且随周期递增 (>0)
    tests.append(('clint', pack_words(
        li_words('t0', 0x0200BFF8) + [
            lw('a0', 't0', 0),
            ECALL,
        ]), 100, lambda v: v > 0))

    # 11. CLINT 定时器中断 → mtvec handler → a0=0x77 → WFI
    main_words = []
    main_words += li_words('t0', 0x02004000)      # mtimecmp
    main_words.append(addi('t1', 'x0', 1))
    main_words.append(sw('t1', 't0', 0))
    main_words.append(sw('x0', 't0', 4))
    main_words += li_words('t0', 0x10000040)      # mtvec handler
    main_words.append(csrrw('x0', 0x305, 't0'))
    main_words.append(addi('t2', 'x0', 0x80))     # mie.MTIE
    main_words.append(csrrw('x0', 0x304, 't2'))
    main_words.append(addi('t2', 'x0', 0x8))      # mstatus.MIE
    main_words.append(csrrw('x0', 0x300, 't2'))
    main_words.append(jal('x0', 0))               # 自旋等待中断
    while len(main_words) < 16:
        main_words.append(addi('x0', 'x0', 0))
    handler_words = [addi('a0', 'x0', 0x77), WFI]
    tests.append(('timer_irq', pack_words(main_words + handler_words), 300, 0x77))

    # 12. Sv32 MMU: M-mode 建页表 → mret 到 S-mode → 虚地址 0x40000000 映射物理 0x10005000
    w = []
    w += li_words('t0', 0x10002100); w += li_words('t1', (0x10003 << 10) | 1); w.append(sw('t1', 't0', 0))
    w += li_words('t0', 0x10002400); w += li_words('t1', (0x10004 << 10) | 1); w.append(sw('t1', 't0', 0))
    w += li_words('t0', 0x10003000); w += li_words('t1', (0x10000 << 10) | 0x0F); w.append(sw('t1', 't0', 0))
    w += li_words('t0', 0x10004000); w += li_words('t1', (0x10005 << 10) | 0x0F); w.append(sw('t1', 't0', 0))
    w += li_words('t0', 0x10005000); w.append(addi('t1', 'x0', 0x7AB)); w.append(sw('t1', 't0', 0))
    w += li_words('t0', 0x80010002); w.append(csrrw('x0', 0x180, 't0'))  # satp Sv32
    w += li_words('t0', 0x800); w.append(csrrw('x0', 0x300, 't0'))       # mstatus.MPP=S
    w += li_words('t0', 0x10000100); w.append(csrrw('x0', 0x341, 't0'))  # mepc
    w.append(MRET)
    while len(w) < 64:
        w.append(addi('x0', 'x0', 0))
    w += li_words('t0', 0x40000000)   # S-mode: 虚地址 → 物理 0x10005000
    w += [lw('a0', 't0', 0), ECALL]
    tests.append(('mmu', pack_words(w), 500, 0x7AB))

    # 12b. RV32M: MUL/DIV/REM
    tests.append(('rv32m', pack_words([
        addi('t0', 'x0', 1234),
        addi('t1', 'x0', 56),
        mop(0, 'a0', 't0', 't1'),        # MUL 69104
        addi('t2', 'x0', 1000),
        addi('t3', 'x0', 7),
        mop(4, 't4', 't2', 't3'),        # DIV 142
        mop(6, 't5', 't2', 't3'),        # REM 6
        add('a0', 'a0', 't4'),
        add('a0', 'a0', 't5'),
        ECALL,
    ]), 100, 69104 + 142 + 6))
    tests.append(('rv32m_neg', pack_words([
        addi('t0', 'x0', -7),
        addi('t1', 'x0', 2),
        mop(4, 'a0', 't0', 't1'),        # DIV -3 (向零截断)
        ECALL,
    ]), 50, 0xFFFFFFFD))

    # 13. ELF32 加载 (PT_LOAD + BSS 清零)
    elf_code = pack_words([addi('a0', 'x0', 0x77), ECALL])
    tests.append(('elf', make_elf32(0x10000000, 0x10000000, elf_code), 100, 0x77))

    # 14. ELF64 加载
    elf64_code = pack_words([addi('a0', 'x0', 0x88), ECALL])
    tests.append(('elf64', make_elf64(0x10000000, 0x10000000, elf64_code), 100, 0x88))

    bad = 0
    for name, code, cycles, expect in tests:
        try:
            got = run_image(code, cycles, suffix='elf' if name.startswith('elf') else 'bin')
        except Exception as e:
            print('FAIL %-10s %s' % (name, e))
            bad += 1
            continue
        ok = expect(got) if callable(expect) else (got == expect)
        if not ok:
            exp_s = 'check' if callable(expect) else '0x%X' % expect
            print('FAIL %-10s got=0x%X expect=%s' % (name, got, exp_s))
            bad += 1
        else:
            print('PASS %-10s a0=0x%X' % (name, got))
    print('riscv total=%d bad=%d' % (len(tests), bad))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
