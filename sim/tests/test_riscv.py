#!/usr/bin/env python3
"""test_riscv.py — 最小 RV32I 后端接口验证 (Phase 6)

手工汇编少量 RV32I 程序 → sim/c51sim --arch riscv --machine riscv_virt 执行 →
解析 dump 校验 a0 (X10) 返回值。验证核心接口对 32 位/小端/平坦地址/无标志 ISA
的通用性 (非完整 RISC-V 工具链)。
"""
import os
import re
import sys
import subprocess
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SIM = os.environ.get('SIM', os.path.join(ROOT, 'sim', 'c51sim'))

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
ECALL = 0x00000073


def run_prog(words, cycles=10000):
    code = b''.join((w & 0xFFFFFFFF).to_bytes(4, 'little') for w in words)
    with tempfile.TemporaryDirectory() as d:
        binf = os.path.join(d, 'prog.bin')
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


def main():
    tests = []

    # 1. 基本 ALU + ecall
    tests.append(('alu', [addi('a0', 'x0', 42), addi('a0', 'a0', 8), ECALL], 50))

    # 2. 循环求和 1..10 (blt 回边)
    tests.append(('loop', [
        addi('a0', 'x0', 0),
        addi('t0', 'x0', 1),
        addi('t1', 'x0', 11),
        add('a0', 'a0', 't0'),      # pc=12
        addi('t0', 't0', 1),        # pc=16
        blt('t0', 't1', -8),        # pc=20 -> 12
        ECALL,
    ], 55))

    # 3. 内存 load/store + lui + 符号/零扩展
    tests.append(('mem', [
        lui('t0', 0x10000000),
        addi('t1', 'x0', 0x123),
        sw('t1', 't0', 0),
        lw('a0', 't0', 0),          # 0x123
        lbu('t2', 't0', 0),         # 0x23
        add('a0', 'a0', 't2'),      # 0x146
        addi('t3', 'x0', -1),
        sb('t3', 't0', 1),
        lb('t4', 't0', 1),          # -1 (0xFFFFFFFF)
        add('a0', 'a0', 't4'),      # 0x145
        ECALL,
    ], 0x145))

    # 4. jal / jalr 函数调用
    tests.append(('call', [
        addi('a0', 'x0', 7),        # pc=0
        jal('ra', 12),              # pc=4 -> target 16
        ECALL,                      # pc=8
        addi('x0', 'x0', 0),        # pc=12 nop
        addi('a0', 'a0', 1),        # pc=16
        jalr('x0', 'ra', 0),        # pc=20 -> 8
    ], 8))

    # 5. 有符号/无符号分支与 sub/sltu
    tests.append(('branch', [
        addi('t0', 'x0', -1),
        addi('t1', 'x0', 1),
        addi('a0', 'x0', 0),
        blt('t0', 't1', 8),         # pc=12 -> target 20
        addi('a0', 'a0', 100),      # pc=16 skipped
        addi('a0', 'a0', 1),        # pc=20
        bge('t0', 't1', 8),         # pc=24 -> target 32 (not taken, signed -1<1)
        addi('a0', 'a0', 2),        # pc=28
        addi('a0', 'a0', 4),        # pc=32
        ECALL,
    ], 7))

    bad = 0
    for name, words, expect in tests:
        try:
            got = run_prog(words)
        except Exception as e:
            print('FAIL %-10s %s' % (name, e))
            bad += 1
            continue
        if got != expect:
            print('FAIL %-10s got=0x%X expect=0x%X' % (name, got, expect))
            bad += 1
        else:
            print('PASS %-10s a0=0x%X' % (name, got))
    print('riscv total=%d bad=%d' % (len(tests), bad))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
