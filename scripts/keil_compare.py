#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""keil_compare.py — c51cc / c251cc vs Keil C51 / C251 代码尺寸与执行对比

后端: --arch c251 (默认) 或 --arch c51

每个 .c 用例:
  1. Keil C251: C251.EXE (MODSRC XSMALL OPTIMIZE(9,SIZE)) -> L251 -> OH251 -> hex
     Keil C51 : C51.EXE -> A51 STARTUP -> BL51 + C51S.LIB -> OH51 -> hex
     代码尺寸 = 链接输出 "code=N" (含启动代码)
  2. c51cc / c251cc: -O1 -hex (HEX 数据记录总字节)
  3. sim/c51sim 分别执行两份 HEX, 比较返回值 (R6:R7 大端) 与执行指令数 (icount)
  --size 模式只比较代码尺寸 (c251cc/c51cc -O1/-O2 vs Keil code), 不跑仿真

用法:
  python scripts/keil_compare.py                     # c251 suite + execute
  python scripts/keil_compare.py suite               # 只 suite
  python scripts/keil_compare.py execute             # 只 execute
  python scripts/keil_compare.py --arch c51          # 8051 后端
  python scripts/keil_compare.py --arch c51 suite --limit 20
  python scripts/keil_compare.py 127 0042            # 按名字过滤
  python scripts/keil_compare.py --size              # 只比代码尺寸 (O1/O2)
  python scripts/keil_compare.py --no-cache
  python scripts/keil_compare.py --max-cycles 5000000000

Keil 自动探测 Windows C:\\Keil_v5 与 WSL /mnt/c/Keil_v5 (C251 / C51 子目录),
可用 KEIL_C251 / KEIL_L251 / KEIL_OH251 / KEIL_C51 / KEIL_A51 / KEIL_BL51 /
KEIL_OH51 覆盖; 不可用时跳过。c251 结果缓存在 .tmp/c251_keil_cache.json。
"""
import glob
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

sys.stdout.reconfigure(encoding='utf-8', errors='replace')
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SUITE = os.path.join(ROOT, 'test', 'suite')
EXEC = os.path.join(ROOT, 'test', 'execute')
LIBC = os.environ.get('CC_LIBC', os.path.join(ROOT, 'src', 'libc', 'libc.c'))
SIM = os.environ.get(
    'MCS251',
    os.path.join(ROOT, 'sim', 'c51sim.exe' if os.name == 'nt' else 'c51sim'))
# Keil (Windows exe) 无法访问 WSL /tmp 下的 \\wsl$ 路径 → 统一用仓库 .tmp 作工作目录
WORKROOT = os.path.join(ROOT, '.tmp')
CACHE_PATH = os.path.join(WORKROOT, 'c251_keil_cache.json')


def _find_tool(env_name, name):
    v = os.environ.get(env_name)
    if v:
        return v
    exe = name + ('.exe' if os.name == 'nt' else '')
    for cand in (os.path.join(ROOT, '.tmp', 'build', exe),
                 os.path.join(ROOT, 'scripts', exe)):
        if os.path.exists(cand):
            return cand
    return os.path.join(ROOT, '.tmp', 'build', exe)


def _find_keil_bin(subdir, name, env_name=None):
    if env_name:
        v = os.environ.get(env_name)
        if v and os.path.exists(v):
            return v
    cands = []
    if os.name == 'nt':
        cands.append(os.path.join(r'C:\Keil_v5', subdir, 'BIN', name))
    else:
        for base in ('/mnt/c/Keil_v5/%s/BIN' % subdir, '/c/Keil_v5/%s/BIN' % subdir):
            cands.append(os.path.join(base, name))
            if os.path.isdir(base):
                for f in os.listdir(base):
                    if f.lower() == name.lower():
                        cands.append(os.path.join(base, f))
    for c in cands:
        if os.path.isfile(c):
            return c
    return cands[-1] if cands else name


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
            # :LLAAAATT<data>CC — 只统计数据记录 (type 00)
            if ln.startswith(':') and len(ln) >= 11 and ln[7:9] == '00':
                total += int(ln[1:3], 16)
    except OSError:
        return None
    return total


def _run_cc(src, workdir, cc, opt='-O1'):
    """cc 编译 src → (hex 字节数, hex 路径); 失败 (None, None)。"""
    hexf = os.path.join(workdir, 'c.hex')
    try:
        os.remove(hexf)
    except OSError:
        pass

    def compile_with(sources):
        return subprocess.run([cc, opt, '-hex', '-o', hexf] + sources,
                              capture_output=True, text=True, encoding='utf-8',
                              errors='replace', timeout=180)

    r = compile_with([src])
    if r.returncode != 0 and os.path.exists(LIBC):
        err = (r.stderr or '') + (r.stdout or '')
        if 'unknown abs target' in err or 'unknown symbol' in err:
            r2 = compile_with([src, LIBC])
            if r2.returncode == 0:
                r = r2
    if r.returncode != 0 or not os.path.exists(hexf):
        return None, None
    return _parse_hex_bytes(hexf), hexf


# ── 仿真 (sim/c51sim) ──────────────────────────────────────
def _run_sim(arch, hexf, limit, extra):
    """跑 c51sim → (ret, icount, timeout)。ret 为 R6:R7 有符号; 失败返回 (None, 0, True)。"""
    with tempfile.TemporaryDirectory(prefix='ccsim_') as d:
        dump = os.path.join(d, 'dump.txt')
        cmd = [SIM]
        if arch == 'c51':
            cmd += ['--arch', '8051']
        cmd += ['-bios', hexf, '--dump-every', '0', '--dump-ram', dump,
                '--run-state', extra, str(limit)]
        try:
            p = subprocess.run(cmd, capture_output=True, text=True,
                               encoding='utf-8', errors='replace', timeout=300)
        except subprocess.TimeoutExpired:
            return None, 0, True
        out = p.stdout or ''
        m = re.search(r'icount=(\d+)', out)
        icount = int(m.group(1)) if m else 0
        ms = re.search(r'stop=(\d+)', out)
        stop = int(ms.group(1)) if ms else -1
        regs = {}
        if os.path.exists(dump):
            for line in open(dump, encoding='utf-8', errors='replace'):
                for mm in re.finditer(r'R\[?(\d+)\]?\s*[:=]\s*([0-9a-fA-F]{2,4})', line):
                    regs[int(mm.group(1))] = int(mm.group(2), 16)
        ret = (regs.get(6, 0) << 8) | regs.get(7, 0)
        if ret > 0x7FFF:
            ret -= 0x10000
        to = stop in (1, 2, -1)
        return ret, icount, to


def _sim_c251(hexf, max_cycles):
    # timeout 以 run-state 的 stop 码判定 (1=cycle limit, 2=step limit);
    # Keil 启动代码用 LJMP main, main RET 弹到代码内地址会触发 RET-MISMATCH
    # 警告 (rc=3), 但返回值仍正确, 因此不看退出码。
    return _run_sim('c251', hexf, max_cycles, '--cycles')


def _sim_c51(hexf, max_steps):
    return _run_sim('c51', hexf, max_steps, '--steps')


# ── C251 流程 ──────────────────────────────────────────────
C251 = _find_keil_bin('C251', 'C251.EXE', 'KEIL_C251')
L251 = _find_keil_bin('C251', 'L251.EXE', 'KEIL_L251')
OH251 = _find_keil_bin('C251', 'OH251.EXE', 'KEIL_OH251')
KEIL_C251_OK = all(os.path.isfile(p) for p in (C251, L251, OH251))


def _run_keil_c251(src, workdir):
    base = 'k'
    obj = os.path.join(workdir, base + '.obj')
    lst = os.path.join(workdir, base + '.lst')
    absf = os.path.join(workdir, base + '.abs')
    hexf = os.path.join(workdir, base + '.hex')
    for f in (obj, lst, absf, hexf):
        try:
            os.remove(f)
        except OSError:
            pass
    r = subprocess.run(
        [C251, _win_path(src), 'MODSRC', 'XSMALL', 'OPTIMIZE(9, SIZE)',
         'OBJECT(%s)' % _win_path(obj), 'PRINT(%s)' % _win_path(lst)],
        capture_output=True, text=True, encoding='utf-8', errors='replace',
        timeout=180)
    if not os.path.exists(obj) or _has_error((r.stdout or '') + (r.stderr or '')):
        return None, None
    r = subprocess.run([L251, _win_path(obj), 'TO', _win_path(absf)],
                       capture_output=True, text=True, encoding='utf-8',
                       errors='replace', timeout=180)
    out = (r.stdout or '') + (r.stderr or '')
    m = re.search(r'code=(\d+)', out)
    if not os.path.exists(absf) or _has_error(out) or not m:
        return None, None
    code = int(m.group(1))
    subprocess.run([OH251, _win_path(absf)], capture_output=True, text=True,
                   encoding='utf-8', errors='replace', timeout=180)
    if not os.path.exists(hexf):
        return None, None
    return code, hexf


def keil_cached(src, cache, max_cycles):
    """Keil C251 侧 (code, ret, ins, to), 带磁盘缓存 (源变化即失效)。"""
    data = open(src, 'rb').read()
    SIMVER = 'v3'  # 仿真器语义变化时递增, 使旧缓存失效
    key = SIMVER + ':' + os.path.basename(src) + ':' + hashlib.sha1(data).hexdigest()[:12]
    ent = cache.get(key)
    if ent is not None:
        return ent
    os.makedirs(WORKROOT, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='c251k_', dir=WORKROOT) as wd:
        code, hexf = _run_keil_c251(src, wd)
        if code is None:
            ent = {'fail': True}
        else:
            ret, ins, to = _sim_c251(hexf, max_cycles)
            ent = {'code': code, 'ret': ret, 'ins': ins, 'to': to}
    cache[key] = ent
    return ent


def compare_c251(files, opt, max_cycles, cache, limit):
    if limit:
        files = files[:limit]
    if not KEIL_C251_OK:
        print('Keil C251 工具链不可用 (C251=%s / L251=%s / OH251=%s) — 跳过' %
              (C251, L251, OH251))
        return
    cc = _find_tool('C251CC', 'c251cc')
    print('%-26s %7s %7s %6s %9s %9s %6s %6s %s' % (
        'test', 'K-code', 'cc-code', 'cc/K', 'K-ins', 'cc-ins', 'cc/Ki', 'ret', 'note'))
    tot = dict(kcode=0, cccode=0, kins=0, ccins=0, n=0)
    over = []
    kfail = cfail = mismatch = timeout = 0
    for f in files:
        t = os.path.basename(f)[:-2]
        k = keil_cached(f, cache, max_cycles)
        if k.get('fail'):
            kfail += 1
            continue
        with tempfile.TemporaryDirectory(prefix='c251c_', dir=WORKROOT) as wd:
            ccode, chex = _run_cc(f, wd, cc, opt)
            if ccode is None:
                cfail += 1
                continue
            cret, cins, cto = _sim_c251(chex, max_cycles)
        kcode, kret, kins, kto = k['code'], k['ret'], k['ins'], k['to']
        note = ''
        if kto or cto or cret is None:
            timeout += 1
            note = 'TIMEOUT(%d/%d)' % (int(kto), int(cto))
        elif kret != cret:
            mismatch += 1
            note = 'MISMATCH(%d/%d)' % (kret, cret)
        if note:
            print('%-26s %7d %7d %5.1f%% %9d %9d %5s %s %s' % (
                t, kcode, ccode, ccode / kcode * 100, kins, cins, '-', '-', note))
            continue
        tot['kcode'] += kcode
        tot['cccode'] += ccode
        tot['kins'] += kins
        tot['ccins'] += cins
        tot['n'] += 1
        cr = ccode / kcode if kcode else 0
        ir = cins / kins if kins else 0
        flag = ''
        if cr > 1.0 or ir > 1.0:
            flag = 'OVER'
            over.append((t, kcode, ccode, cr, kins, cins, ir))
        print('%-26s %7d %7d %5.1f%% %9d %9d %5.2f %6s %s' % (
            t, kcode, ccode, cr * 100, kins, cins, ir, 'OK', flag))
    if tot['n']:
        print('%-26s %7d %7d %5.1f%% %9d %9d %5.2f %s' % (
            'TOTAL', tot['kcode'], tot['cccode'],
            tot['cccode'] / tot['kcode'] * 100,
            tot['kins'], tot['ccins'], tot['ccins'] / tot['kins'],
            '(n=%d)' % tot['n']))
    if over:
        print('高于 Keil 的用例 (%d):' % len(over))
        for t, kc, cc_, cr, ki, ci, ir in sorted(over, key=lambda x: -max(x[3], x[6])):
            print('  %-26s code %5.1f%%  ins %5.2f' % (t, cr * 100, ir))
    print('(Keil 失败跳过 %d, cc 失败跳过 %d, ret 不一致 %d, 超时 %d)' % (
        kfail, cfail, mismatch, timeout))


def size_c251(files, limit, cache, max_cycles):
    if limit:
        files = files[:limit]
    if not KEIL_C251_OK:
        print('Keil C251 工具链不可用 (C251=%s / L251=%s) — 跳过' % (C251, L251))
        return
    cc = _find_tool('C251CC', 'c251cc')
    print('%-30s %5s %8s %8s %7s %7s' % ('test', 'Keil', 'cc-O1', 'cc-O2', 'O1/K', 'O2/K'))
    tot = dict(k=0, o1=0, o2=0)
    n = kfail = cfail = 0
    for f in files:
        t = os.path.basename(f)[:-2]
        k = keil_cached(f, cache, max_cycles)
        if k.get('fail'):
            kfail += 1
            continue
        with tempfile.TemporaryDirectory(prefix='c251s_', dir=WORKROOT) as wd:
            o1, _ = _run_cc(f, wd, cc, '-O1')
            o2, _ = _run_cc(f, wd, cc, '-O2')
        if o1 is None or o2 is None:
            cfail += 1
            continue
        n += 1
        kcode = k['code']
        tot['k'] += kcode
        tot['o1'] += o1
        tot['o2'] += o2
        print('%-30s %5d %8d %8d %6.1f%% %6.1f%%' % (
            t, kcode, o1, o2, o1 / kcode * 100, o2 / kcode * 100))
    if n:
        print('%-30s %5d %8d %8d %6.1f%% %6.1f%%' % (
            'TOTAL', tot['k'], tot['o1'], tot['o2'],
            tot['o1'] / tot['k'] * 100, tot['o2'] / tot['k'] * 100))
    print('(Keil 编译失败跳过: %d, c251cc 编译失败跳过: %d)' % (kfail, cfail))


# ── C51 流程 ───────────────────────────────────────────────
C51 = _find_keil_bin('C51', 'C51.exe', 'KEIL_C51')
A51 = _find_keil_bin('C51', 'A51.EXE', 'KEIL_A51')
BL51 = _find_keil_bin('C51', 'BL51.EXE', 'KEIL_BL51')
OH51 = _find_keil_bin('C51', 'OH51.EXE', 'KEIL_OH51')
KEIL_ROOT = os.path.dirname(os.path.dirname(C51))
KEIL_INC = os.path.join(KEIL_ROOT, 'INC')
KEIL_LIB = os.path.join(KEIL_ROOT, 'LIB')
KEIL_STARTUP = os.path.join(KEIL_LIB, 'STARTUP.A51')
KEIL_C51_OK = all(os.path.isfile(p) for p in (C51, A51, BL51, OH51, KEIL_STARTUP))

RUNSTART_A51 = (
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


def _prep_startup(workdir):
    """汇编两份 STARTUP: Keil 默认 (代码尺寸口径) 与测试用 (LCALL ?C_START; SJMP $)。
    返回 (startup_size_obj, startup_run_obj); 失败返回 (None, None)。"""
    startup_src = os.path.join(workdir, 'STARTUP.A51')
    startup_size = os.path.join(workdir, 'STARTUP.obj')
    shutil.copy(KEIL_STARTUP, startup_src)
    r = subprocess.run([A51, _win_path(startup_src),
                        'OBJECT(%s)' % _win_path(startup_size)],
                       capture_output=True, text=True, encoding='utf-8',
                       errors='replace', timeout=120)
    if not os.path.exists(startup_size):
        print('A51 STARTUP 失败: %s' % ((r.stdout or '') + (r.stderr or ''))[-400:])
        return None, None
    run_src = os.path.join(workdir, 'RUNSTART.A51')
    startup_run = os.path.join(workdir, 'RUNSTART.obj')
    open(run_src, 'w', encoding='utf-8').write(RUNSTART_A51)
    r = subprocess.run([A51, _win_path(run_src),
                        'OBJECT(%s)' % _win_path(startup_run)],
                       capture_output=True, text=True, encoding='utf-8',
                       errors='replace', timeout=120)
    if not os.path.exists(startup_run):
        print('A51 RUNSTART 失败: %s' % ((r.stdout or '') + (r.stderr or ''))[-400:])
        return None, None
    return startup_size, startup_run


def _run_keil_c51(src, workdir, startup_size, startup_run):
    """返回 (keil_code, keil_run_hex_path) 或 (None, None)。"""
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
         'OBJECT(%s)' % _win_path(obj), 'PRINT(%s)' % _win_path(lst)],
        capture_output=True, text=True, encoding='utf-8', errors='replace',
        timeout=120)
    if not os.path.exists(obj) or _has_error((r.stdout or '') + (r.stderr or '')):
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
    subprocess.run([OH51, _win_path(abs_run)], capture_output=True, text=True,
                   encoding='utf-8', errors='replace', timeout=120)
    if not os.path.exists(hexf):
        return None, None
    return code, hexf


def compare_c51(files, workdir, startup_size, startup_run, limit, max_steps):
    if limit:
        files = files[:limit]
    cc = _find_tool('C51CC', 'c51cc')
    print('%-26s %7s %7s %7s %8s %8s %7s %s' % (
        'test', 'K-code', 'cc-hex', 'cc/K', 'K-insn', 'cc-insn', 'cc/Ki', 'ret'))
    tot = dict(kcode=0, cchex=0, kins=0, ccins=0, n=0)
    kfail = cfail = mismatch = timeout = 0
    for f in files:
        t = os.path.basename(f)[:-2]
        kcode, khex = _run_keil_c51(f, workdir, startup_size, startup_run)
        if kcode is None:
            kfail += 1
            continue
        cchex, chex = _run_cc(f, workdir, cc)
        if cchex is None:
            cfail += 1
            continue
        kret, kins, kto = _sim_c51(khex, max_steps)
        cret, cins, cto = _sim_c51(chex, max_steps)
        status = 'OK'
        if kto or cto or kret is None or cret is None:
            timeout += 1
            status = 'TIMEOUT'
        elif kret != cret:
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


def size_c51(files, workdir, startup_size, startup_run, limit):
    if limit:
        files = files[:limit]
    cc = _find_tool('C51CC', 'c51cc')
    print('%-30s %5s %8s %8s %7s %7s' % ('test', 'Keil', 'cc-O1', 'cc-O2', 'O1/K', 'O2/K'))
    tot = dict(k=0, o1=0, o2=0)
    n = kfail = cfail = 0
    for f in files:
        t = os.path.basename(f)[:-2]
        kcode, _ = _run_keil_c51(f, workdir, startup_size, startup_run)
        if kcode is None:
            kfail += 1
            continue
        o1, _ = _run_cc(f, workdir, cc, '-O1')
        o2, _ = _run_cc(f, workdir, cc, '-O2')
        if o1 is None or o2 is None:
            cfail += 1
            continue
        n += 1
        tot['k'] += kcode
        tot['o1'] += o1
        tot['o2'] += o2
        print('%-30s %5d %8d %8d %6.1f%% %6.1f%%' % (
            t, kcode, o1, o2, o1 / kcode * 100, o2 / kcode * 100))
    if n:
        print('%-30s %5d %8d %8d %6.1f%% %6.1f%%' % (
            'TOTAL', tot['k'], tot['o1'], tot['o2'],
            tot['o1'] / tot['k'] * 100, tot['o2'] / tot['k'] * 100))
    print('(Keil 编译失败跳过: %d, c51cc 编译失败跳过: %d)' % (kfail, cfail))


# ── 入口 ───────────────────────────────────────────────────
def main():
    argv = sys.argv[1:]
    arch = 'c251'
    limit = None
    max_cycles = 50000000
    max_steps = 2000000
    opt = '-O1'
    no_cache = False
    size_only = False
    which = 'all'
    pats = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in ('-h', '--help'):
            print(__doc__)
            return 0
        if a == '--arch' and i + 1 < len(argv):
            arch = argv[i + 1]; i += 1
        elif a.startswith('--arch='):
            arch = a.split('=', 1)[1]
        elif a == '--limit' and i + 1 < len(argv):
            limit = int(argv[i + 1]); i += 1
        elif a.startswith('--limit='):
            limit = int(a.split('=', 1)[1])
        elif a == '--max-cycles' and i + 1 < len(argv):
            max_cycles = int(argv[i + 1]); i += 1
        elif a.startswith('--max-cycles='):
            max_cycles = int(a.split('=', 1)[1])
        elif a == '--max-steps' and i + 1 < len(argv):
            max_steps = int(argv[i + 1]); i += 1
        elif a.startswith('--max-steps='):
            max_steps = int(a.split('=', 1)[1])
        elif a.startswith('--O'):
            opt = a
        elif a == '--no-cache':
            no_cache = True
        elif a == '--size':
            size_only = True
        elif a in ('c51', 'c251'):
            arch = a
        elif a in ('suite', 'execute', 'all'):
            which = a
        else:
            pats.append(a)
        i += 1

    def pick(dirpath):
        files = sorted(glob.glob(os.path.join(dirpath, '*.c')))
        if pats:
            files = [f for f in files
                     if any(p in os.path.basename(f) for p in pats)]
        return files

    groups = []
    if which in ('suite', 'all'):
        groups.append(('suite', pick(SUITE)))
    if which in ('execute', 'all'):
        groups.append(('execute', pick(EXEC)))

    if arch == 'c251':
        cache = {}
        if os.path.exists(CACHE_PATH) and not no_cache:
            try:
                cache = json.load(open(CACHE_PATH, encoding='utf-8'))
            except Exception:
                cache = {}
        if not KEIL_C251_OK:
            print('Keil C251 工具链不可用 — 跳过')
            return 0
        for name, files in groups:
            print('=== %s (%d tests) ===' % (name, len(files)))
            if size_only:
                size_c251(files, limit, cache, max_cycles)
            else:
                compare_c251(files, opt, max_cycles, cache, limit)
        if not size_only:
            os.makedirs(os.path.dirname(CACHE_PATH), exist_ok=True)
            json.dump(cache, open(CACHE_PATH, 'w', encoding='utf-8'))
        return 0

    # C51
    if not KEIL_C51_OK:
        print('Keil C51 工具链不可用 (C51=%s) — 跳过' % C51)
        return 0
    os.makedirs(WORKROOT, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='c51kcmp_', dir=WORKROOT) as workdir:
        startup_size, startup_run = _prep_startup(workdir)
        if startup_size is None:
            return 0
        for name, files in groups:
            print('=== %s (%d tests) ===' % (name, len(files)))
            if size_only:
                size_c51(files, workdir, startup_size, startup_run, limit)
            else:
                compare_c51(files, workdir, startup_size, startup_run,
                            limit, max_steps)
    return 0


if __name__ == '__main__':
    sys.exit(main())
