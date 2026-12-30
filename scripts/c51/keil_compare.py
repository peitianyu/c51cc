#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""keil_compare.py — 8051 后端 c51cc vs Keil C51 代码尺寸/指令数对比

对 test/suite 与 test/execute 中每个 .c：
  1. Keil C51: C51.EXE -> A51 STARTUP -> BL51 + C51S.LIB -> OH51 HEX
     解析 BL51 "Program Size: ... code=N"
  2. c51cc: c51cc -O1 -hex（HEX 数据记录总字节，含代码+数据初值）
  3. 用 sim8051 原生后端分别执行两份 HEX，比较返回值与执行指令数 (icount)

用法:
  python scripts/c51/keil_compare.py [suite|execute|all] [--limit N]
  python scripts/c51/keil_compare.py --max-steps 2000000

Keil 自动探测 Windows C:\\Keil_v5\\C51\\BIN 与 WSL /mnt/c/Keil_v5/C51/BIN，
也可用 KEIL_C51 / KEIL_A51 / KEIL_BL51 / KEIL_OH51 覆盖；不可用时跳过。
"""
import glob
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, 'scripts'))
from sim8051 import load_hex, CPU8051  # noqa: E402

SUITE = os.path.join(ROOT, 'test', 'suite')
EXEC = os.path.join(ROOT, 'test', 'execute')
C51CC = os.environ.get(
    'C51CC',
    os.path.join(ROOT, '.tmp', 'build', 'c51cc')
    if os.path.exists(os.path.join(ROOT, '.tmp', 'build', 'c51cc'))
    else os.path.join(ROOT, 'scripts', 'c51cc_clang'))


def _find_keil_bin(name, env_name=None):
    if env_name:
        v = os.environ.get(env_name)
        if v and os.path.exists(v):
            return v
    cands = []
    if os.name == 'nt':
        cands.append(os.path.join(r'C:\Keil_v5', 'C51', 'BIN', name))
    else:
        for base in ('/mnt/c/Keil_v5/C51/BIN', '/c/Keil_v5/C51/BIN'):
            cands.append(os.path.join(base, name))
            if os.path.isdir(base):
                for f in os.listdir(base):
                    if f.lower() == name.lower():
                        cands.append(os.path.join(base, f))
    for c in cands:
        if os.path.isfile(c):
            return c
    return cands[-1] if cands else name


C51 = _find_keil_bin('C51.exe', 'KEIL_C51')
A51 = _find_keil_bin('A51.EXE', 'KEIL_A51')
BL51 = _find_keil_bin('BL51.EXE', 'KEIL_BL51')
OH51 = _find_keil_bin('OH51.EXE', 'KEIL_OH51')
KEIL_ROOT = os.path.dirname(os.path.dirname(C51))
KEIL_INC = os.path.join(KEIL_ROOT, 'INC')
KEIL_LIB = os.path.join(KEIL_ROOT, 'LIB')
KEIL_STARTUP = os.path.join(KEIL_LIB, 'STARTUP.A51')
KEIL_AVAILABLE = all(os.path.isfile(p) for p in (C51, A51, BL51, OH51, KEIL_STARTUP))


def _win_path(p):
    if os.name == 'nt':
        return p
    try:
        r = subprocess.run(['wslpath', '-w', p], capture_output=True,
                           text=True, timeout=10)
        if r.returncode == 0 and r.stdout.strip():
            return r.stdout.strip()
    except Exception:
        pass
    return p


def _has_error(out):
    return ('*** ERROR' in out) or ('FATAL-ERROR' in out)


def _parse_hex_bytes(path):
    total = 0
    try:
        for ln in open(path, encoding='utf-8', errors='replace'):
            ln = ln.strip()
            if ln.startswith(':') and len(ln) >= 11 and ln[7:9] == '00':
                total += int(ln[1:3], 16)
    except OSError:
        return None
    return total


def _run_keil(src, workdir, startup_size, startup_run):
    """返回 (keil_code, keil_runtime_hex_path) 或 (None, None)。

    startup_size: Keil 默认 STARTUP.A51 (code 尺寸口径)
    startup_run:  测试用 startup (LCALL ?C_START; SJMP $, 便于仿真停机)
    """
    base = 'k'
    obj = os.path.join(workdir, base + '.obj')
    lst = os.path.join(workdir, base + '.LST')
    for f in (obj, lst):
        try:
            os.remove(f)
        except OSError:
            pass
    r = subprocess.run(
        [C51, _win_path(src), 'INCDIR(%s)' % _win_path(KEIL_INC),
         'OBJECT(%s)' % _win_path(obj),
         'PRINT(%s)' % _win_path(lst)],
        capture_output=True, text=True, encoding='utf-8', errors='replace',
        timeout=120)
    out = (r.stdout or '') + (r.stderr or '')
    if not os.path.exists(obj) or _has_error(out):
        return None, None

    def link(startup_obj, tag):
        absf = os.path.join(workdir, base + '_' + tag + '.abs')
        m51 = os.path.join(workdir, base + '_' + tag + '.M51')
        for f in (absf, m51):
            try:
                os.remove(f)
            except OSError:
                pass
        rr = subprocess.run(
            [BL51, _win_path(obj) + ',' + _win_path(startup_obj) + ',' +
             _win_path(os.path.join(KEIL_LIB, 'C51S.LIB')),
             'TO', _win_path(absf)],
            capture_output=True, text=True, encoding='utf-8', errors='replace',
            timeout=120)
        oo = (rr.stdout or '') + (rr.stderr or '')
        mm = re.search(r'code=(\d+)', oo)
        if not os.path.exists(absf) or _has_error(oo) or not mm:
            return None, None
        return int(mm.group(1)), absf

    code, _ = link(startup_size, 'size')
    if code is None:
        return None, None
    _, abs_run = link(startup_run, 'run')
    if abs_run is None:
        return None, None
    hexf = os.path.join(workdir, base + '_run.hex')
    try:
        os.remove(hexf)
    except OSError:
        pass
    r = subprocess.run(
        [OH51, _win_path(abs_run)],
        capture_output=True, text=True, encoding='utf-8', errors='replace',
        timeout=120)
    if not os.path.exists(hexf):
        return None, None
    return code, hexf


def _run_cc(src, workdir):
    hexf = os.path.join(workdir, 'c.hex')
    try:
        os.remove(hexf)
    except OSError:
        pass
    r = subprocess.run([C51CC, '-O1', '-hex', '-o', hexf, src],
                       capture_output=True, text=True, encoding='utf-8',
                       errors='replace', timeout=120)
    if r.returncode != 0 or not os.path.exists(hexf):
        return None, None
    return _parse_hex_bytes(hexf), hexf


def _sim(hexf, max_steps):
    cpu = CPU8051(load_hex(hexf))
    to = cpu.run_until_halt_or_sjmp_self(max_steps)
    return cpu.get_return_signed(), int(cpu._icount), bool(to)


def compare_group(name, files, workdir, startup_size, startup_run,
                  limit=None, max_steps=2000000):
    print('=== %s (%d tests) ===' % (name, len(files)))
    if limit:
        files = files[:limit]
    if not KEIL_AVAILABLE:
        print('Keil C51 工具链不可用 (C51=%s) — 跳过' % C51)
        return None
    print('%-26s %7s %7s %7s %8s %8s %7s %s' % (
        'test', 'K-code', 'cc-hex', 'cc/K', 'K-insn', 'cc-insn', 'cc/Ki', 'ret'))
    tot = dict(kcode=0, cchex=0, kins=0, ccins=0, n=0)
    kfail = cfail = mismatch = timeout = 0
    for f in files:
        t = os.path.basename(f)[:-2]
        kcode, khex = _run_keil(f, workdir, startup_size, startup_run)
        if kcode is None:
            kfail += 1
            continue
        cchex, chex = _run_cc(f, workdir)
        if cchex is None:
            cfail += 1
            continue
        try:
            kret, kins, kto = _sim(khex, max_steps)
            cret, cins, cto = _sim(chex, max_steps)
        except Exception as e:
            cfail += 1
            continue
        match = (kret == cret)
        status = 'OK'
        if kto or cto:
            timeout += 1
            status = 'TIMEOUT'
        elif not match:
            mismatch += 1
            status = 'MISMATCH(%d/%d)' % (kret, cret)
        if status == 'OK':
            tot['kcode'] += kcode
            tot['cchex'] += cchex
            tot['kins'] += kins
            tot['ccins'] += cins
            tot['n'] += 1
        print('%-26s %7d %7d %6.1f%% %8d %8d %6.1f%% %s' % (
            t, kcode, cchex, cchex / kcode * 100 if kcode else 0,
            kins, cins, cins / kins * 100 if kins else 0, status))
    if tot['n']:
        print('%-26s %7d %7d %6.1f%% %8d %8d %6.1f%% %s' % (
            'TOTAL(OK only)', tot['kcode'], tot['cchex'],
            tot['cchex'] / tot['kcode'] * 100 if tot['kcode'] else 0,
            tot['kins'], tot['ccins'],
            tot['ccins'] / tot['kins'] * 100 if tot['kins'] else 0,
            'n=%d mismatch=%d timeout=%d' % (tot['n'], mismatch, timeout)))
    print('(Keil 编译失败跳过: %d, c51cc 失败跳过: %d, ret 不一致: %d, 超时: %d)' % (
        kfail, cfail, mismatch, timeout))
    return tot


def main():
    argv = sys.argv[1:]
    limit = None
    max_steps = 2000000
    filtered = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a.startswith('--limit='):
            limit = int(a.split('=', 1)[1])
        elif a == '--limit':
            if i + 1 < len(argv) and argv[i + 1].isdigit():
                limit = int(argv[i + 1])
                i += 1
            else:
                limit = 20
        elif a.startswith('--max-steps='):
            max_steps = int(a.split('=', 1)[1])
        elif a == '--max-steps' and i + 1 < len(argv):
            max_steps = int(argv[i + 1])
            i += 1
        else:
            filtered.append(a)
        i += 1
    which = filtered[0] if filtered else 'all'
    workroot = os.path.join(ROOT, 'tmp')
    os.makedirs(workroot, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='c51kcmp_', dir=workroot) as workdir:
        if not KEIL_AVAILABLE:
            print('Keil C51 工具链不可用 (C51=%s) — 跳过' % C51)
            return 0
        # 1) Keil 默认 STARTUP.A51 (代码尺寸口径)
        startup_src = os.path.join(workdir, 'STARTUP.A51')
        startup_size = os.path.join(workdir, 'STARTUP.obj')
        shutil.copy(KEIL_STARTUP, startup_src)
        r = subprocess.run(
            [A51, _win_path(startup_src), 'OBJECT(%s)' % _win_path(startup_size)],
            capture_output=True, text=True, encoding='utf-8', errors='replace',
            timeout=120)
        if not os.path.exists(startup_size):
            print('A51 STARTUP 失败: %s' % ((r.stdout or '') + (r.stderr or ''))[-400:])
            return 0
        # 2) 测试用 startup: LCALL ?C_START; SJMP $ (保证仿真能停在 main 返回)
        run_src = os.path.join(workdir, 'RUNSTART.A51')
        startup_run = os.path.join(workdir, 'RUNSTART.obj')
        open(run_src, 'w', encoding='utf-8').write(
            "NAME ?C_STARTUP\n"
            "?C_C51STARTUP SEGMENT CODE\n"
            "?STACK SEGMENT IDATA\n"
            "RSEG ?STACK\n"
            "        DS 1\n"
            "RSEG ?C_C51STARTUP\n"
            "EXTRN CODE (?C_START)\n"
            "PUBLIC ?C_STARTUP\n"
            "CSEG AT 0\n"
            "?C_STARTUP: LJMP STARTUP1\n"
            "RSEG ?C_C51STARTUP\n"
            "STARTUP1:\n"
            "    MOV R0, #07FH\n"
            "    CLR A\n"
            "?C_IDATALOOP:\n"
            "    MOV @R0, A\n"
            "    DJNZ R0, ?C_IDATALOOP\n"
            "    MOV SP, #?STACK-1\n"
            "    LCALL ?C_START\n"
            "    SJMP $\n"
            "    END\n")
        r = subprocess.run(
            [A51, _win_path(run_src), 'OBJECT(%s)' % _win_path(startup_run)],
            capture_output=True, text=True, encoding='utf-8', errors='replace',
            timeout=120)
        if not os.path.exists(startup_run):
            print('A51 RUNSTART 失败: %s' % ((r.stdout or '') + (r.stderr or ''))[-400:])
            return 0
        if which in ('suite', 'all'):
            compare_group('suite', sorted(glob.glob(os.path.join(SUITE, '*.c'))),
                          workdir, startup_size, startup_run, limit, max_steps)
        if which in ('execute', 'all'):
            compare_group('execute', sorted(glob.glob(os.path.join(EXEC, '*.c'))),
                          workdir, startup_size, startup_run, limit, max_steps)
    return 0


if __name__ == '__main__':
    sys.exit(main())
