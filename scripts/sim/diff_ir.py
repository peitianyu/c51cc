#!/usr/bin/env python3
"""diff_ir.py — 跨层 oracle: IR/SSA 仿真 vs 机器仿真 (8051 / mcs251)

同一 C 源文件:
  (1) IR 层: scripts/sim/irsim.py 编译 -ssa + 解释执行 → ret_ir
  (2) 机器层: -hex → 8051 用 scripts/sim8051 (原生 ctypes) / mcs251 用 build/c51sim
比较返回值与超时。用于区分优化器/前端问题 (IR 层) 与后端/编码/机器仿真问题。

用法: python scripts/sim/diff_ir.py [--target 8051|mcs251] [file.c ...]
"""
import os
import re
import sys
import glob
import subprocess
import argparse

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HERE = os.path.dirname(os.path.abspath(__file__))
os.chdir(ROOT)
if HERE not in sys.path:
    sys.path.insert(0, HERE)
if os.path.join(ROOT, 'scripts') not in sys.path:
    sys.path.insert(0, os.path.join(ROOT, 'scripts'))

import irsim  # noqa: E402
from irsim import get_target  # noqa: E402

SIM = os.environ.get('MCS251', os.path.join(ROOT, 'build', 'c51sim'))
MAXC = int(os.environ.get('DIFF_IR_MAX_STEPS', '2000000'))
SKIP_NAMES = {
    '0041-queen.c', '0042-prime.c',   # 慢基线
    '0106-bnot.c',                    # c51 64 位字面量不支持
    '0039-sizeof.c',                  # c51 int=4 期望不适用
}


def expected(name, src_text):
    m = re.search(r'/\*\s*EXPECT\s+(-?\d+)\s*\*/', src_text)
    if m:
        return int(m.group(1))
    m = re.search(r'return\s+[^;]*;\s*/\*\s*(-?\d+)\s*\*/', src_text)
    if m:
        return int(m.group(1))
    if re.match(r'^[0-9]', name) and int(name.split('_')[0]) >= 72:
        return 0
    return None


def ir_result(src, target):
    irsim.configure_target(target)
    extra = irsim.extra_sources(src)      # 多文件用例 (/* EXTRA: */)
    text, err = irsim.compile_ssa([src] + extra, '-O1')
    if text is None:
        return None, 'COMPILE-ERR:' + (err.splitlines()[-1] if err else '')
    try:
        g, funcs = irsim.parse_ssa_text(text, False)
    except Exception as e:
        return None, 'PARSE-ERR:' + str(e)
    missing = irsim.find_undefined_calls(funcs)
    if missing:
        text2, err2 = irsim.compile_ssa([src] + extra + [irsim.ACTIVE_LIBC], '-O1')
        if text2 is None:
            return None, 'LIBC-ERR'
        try:
            g, funcs = irsim.parse_ssa_text(text2, False)
        except Exception as e:
            return None, 'PARSE-ERR:' + str(e)
    sim = irsim.Sim(g, funcs)
    ret, run_err = sim.run_main()
    if run_err:
        return None, 'RUN-ERR:' + run_err
    return ret, ''


def machine_result(src, target, hexf):
    cc = irsim.ACTIVE_CC
    r = subprocess.run([cc, '-O1', '-hex', '-o', hexf, src] + irsim.extra_sources(src),
                       capture_output=True, text=True, errors='replace', timeout=120)
    if r.returncode != 0:
        return None, 'COMPILE-ERR'
    if target == '8051':
        import sim8051
        cpu = sim8051.CPU8051(sim8051.load_hex(hexf))
        to = cpu.run_until_halt_or_sjmp_self(MAXC)
        return cpu.get_return_signed(), ('TIMEOUT' if to else '')
    # mcs251: build/c51sim CLI dump
    dump = hexf + '.dump'
    p = subprocess.run([SIM, '--arch', 'mcs251', '-bios', hexf, '-d', 'cpu',
                        '-D', dump, '--cycles', str(MAXC)],
                       capture_output=True, text=True, errors='replace', timeout=120)
    if p.returncode != 0:
        return None, ('TIMEOUT' if p.returncode == 2 else 'SIM-ERR')
    regs = {}
    if os.path.exists(dump):
        for ln in open(dump, encoding='utf-8', errors='replace'):
            for m in re.finditer(r'R\[(\d+)\]:\s*([0-9a-fA-F]{2})', ln):
                regs[int(m.group(1))] = int(m.group(2), 16)
    v = (regs.get(6, 0) << 8) | regs.get(7, 0)
    if v >= 0x8000:
        v -= 0x10000
    return v, ''


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--target', default='mcs251', choices=['8051', 'mcs251'])
    ap.add_argument('files', nargs='*')
    args = ap.parse_args()
    irsim.configure_target(args.target)
    target = get_target(args.target)
    files = args.files or (sorted(glob.glob('test/suite/*.c'))
                           + sorted(glob.glob('test/execute/*.c')))
    tmp = os.path.join(ROOT, 'build', 'tmp', 'diff_ir_' + args.target)
    os.makedirs(tmp, exist_ok=True)
    bad = skipped = 0
    for src in files:
        name = os.path.basename(src)
        if name in SKIP_NAMES:
            skipped += 1
            continue
        src_text = open(src, encoding='utf-8', errors='replace').read()
        if re.search(r'interrupt\s+\d+', src_text):
            skipped += 1
            continue
        hexf = os.path.join(tmp, name[:-2] + '.hex')
        mret, merr = machine_result(src, args.target, hexf)
        iret, ierr = ir_result(src, args.target)
        if merr.startswith('COMPILE-ERR') or ierr.startswith('COMPILE-ERR'):
            skipped += 1
            continue
        if merr or ierr:
            bad += 1
            print('ERR  %-32s machine=%s ir=%s' % (name, merr or mret, ierr or iret))
            continue
        if (mret & 0xFFFF) != (iret & 0xFFFF):
            bad += 1
            print('DIFF %-32s machine=%d ir=%d' % (name, mret, iret))
    print('target=%s total=%d bad=%d skipped=%d' % (args.target, len(files), bad, skipped))
    sys.exit(1 if bad else 0)


if __name__ == '__main__':
    main()
