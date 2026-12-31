#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""keil_compare.py — c251cc vs Keil C251 代码尺寸 + 运行指令数对比

每个 .c 用例:
  1. Keil C251: C251.EXE (MODSRC XSMALL OPTIMIZE(9,SIZE)) -> L251 -> OH251 -> hex
     代码尺寸 = L251 "code=N" (含 C2SXS.LIB 启动代码)
  2. c251cc: c251cc -O1 -hex  (HEX 数据记录总字节)
  3. sim/c51sim 分别执行两份 HEX (从复位到 main 返回), 比较返回值 (R6:R7) 与
     执行指令数 (icount, 含双方启动开销)

用法:
  python scripts/c251/keil_compare.py                # suite + execute
  python scripts/c251/keil_compare.py suite          # 只 suite
  python scripts/c251/keil_compare.py execute        # 只 execute
  python scripts/c251/keil_compare.py 127 0042       # 按名字过滤
  python scripts/c251/keil_compare.py --limit 20
  python scripts/c251/keil_compare.py --max-cycles 5000000000
  python scripts/c251/keil_compare.py --no-cache

Keil 结果缓存在 .tmp/c251_keil_cache.json (key = 文件名 + 源内容 hash)。
"""
import glob
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile

sys.stdout.reconfigure(encoding='utf-8', errors='replace')
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _find_keil_bin(name, env_name):
    v = os.environ.get(env_name)
    if v and os.path.exists(v):
        return v
    cands = []
    if os.name == 'nt':
        cands.append(os.path.join(r'C:\Keil_v5', 'C251', 'BIN', name))
    else:
        for base in ('/mnt/c/Keil_v5/C251/BIN', '/c/Keil_v5/C251/BIN'):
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


C251 = _find_keil_bin('C251.EXE', 'KEIL_C251')
L251 = _find_keil_bin('L251.EXE', 'KEIL_L251')
OH251 = _find_keil_bin('OH251.EXE', 'KEIL_OH251')
_cc = os.path.join(ROOT, '.tmp', 'build', 'c251cc')
C251CC = os.environ.get(
    'C251CC',
    _cc if os.path.exists(_cc) else os.path.join(ROOT, 'scripts', 'c251cc.exe'))
SIM = os.environ.get(
    'MCS251',
    os.path.join(ROOT, 'sim', 'c51sim.exe' if os.name == 'nt' else 'c51sim'))
LIBC = os.path.join(ROOT, 'src', 'core', 'c251', 'c251_libc.c')
SUITE = os.path.join(ROOT, 'test', 'suite')
EXEC = os.path.join(ROOT, 'test', 'execute')
KEIL_AVAILABLE = all(os.path.isfile(p) for p in (C251, L251, OH251))
CACHE_PATH = os.path.join(ROOT, '.tmp', 'c251_keil_cache.json')
# Keil (Windows exe) 无法访问 WSL /tmp 下的 \wsl$ 路径 → 统一用仓库 .tmp 作工作目录
WORKROOT = os.path.join(ROOT, '.tmp')


def _parse_hex_bytes(path):
    total = 0
    with open(path, encoding='utf-8', errors='replace') as f:
        for ln in f:
            ln = ln.strip()
            if ln.startswith(':') and len(ln) >= 11 and ln[7:9] == '00':
                total += int(ln[1:3], 16)
    return total


def _has_error(out):
    return ('*** ERROR' in out) or ('FATAL-ERROR' in out)


def _sim(hexf, max_cycles):
    """跑 c51sim, 返回 (ret, icount, timeout)。ret 为 WR6 (R6:R7 大端) 有符号。

    timeout 以 run-state 的 stop 码判定 (1=cycle limit, 2=step limit);
    退出码不可靠: Keil 启动代码用 LJMP main, main RET 弹到代码内地址会触发
    RET-MISMATCH 警告 (rc=3), 但返回值仍正确。
    """
    with tempfile.TemporaryDirectory(prefix='c251sim_') as d:
        dump = os.path.join(d, 'dump.txt')
        try:
            p = subprocess.run(
                [SIM, '-bios', hexf, '-d', 'cpu', '-D', dump,
                 '--cycles', str(max_cycles), '--run-state'],
                capture_output=True, text=True, encoding='utf-8', errors='replace',
                timeout=300)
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
                for mm in re.finditer(r'R\[(\d+)\]:\s*([0-9a-fA-F]{2})', line):
                    regs[int(mm.group(1))] = int(mm.group(2), 16)
        ret = (regs.get(6, 0) << 8) | regs.get(7, 0)
        if ret > 0x7FFF:
            ret -= 0x10000
        to = stop in (1, 2, -1)
        return ret, icount, to


def _run_keil(src, workdir):
    """Keil 编译+链接+hex。返回 (code, hexpath) 或 (None, None)。"""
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
    out = (r.stdout or '') + (r.stderr or '')
    if not os.path.exists(obj) or _has_error(out):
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


def _run_cc(src, workdir, opt):
    hexf = os.path.join(workdir, 'c.hex')
    try:
        os.remove(hexf)
    except OSError:
        pass

    def compile_with(sources):
        return subprocess.run([C251CC, opt, '-hex', '-o', hexf] + sources,
                              capture_output=True, text=True, encoding='utf-8',
                              errors='replace', timeout=180)
    r = compile_with([src])
    err = (r.stderr or '') + (r.stdout or '')
    if r.returncode != 0 and ('unknown abs target' in err or 'unknown symbol' in err):
        r2 = compile_with([src, LIBC])
        if r2.returncode == 0:
            r = r2
    if r.returncode != 0 or not os.path.exists(hexf):
        return None, None
    return _parse_hex_bytes(hexf), hexf


def keil_cached(src, cache, max_cycles):
    """Keil 侧 (code, ret, icount, timeout), 带磁盘缓存 (源变化即失效)。"""
    data = open(src, 'rb').read()
    # SIMVER: 仿真器语义（MUL/DIV 布局等）变化时递增, 使旧缓存失效
    SIMVER = 'v3'
    key = SIMVER + ':' + os.path.basename(src) + ':' + hashlib.sha1(data).hexdigest()[:12]
    ent = cache.get(key)
    if ent is not None:
        return ent
    os.makedirs(WORKROOT, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='c251k_', dir=WORKROOT) as wd:
        code, hexf = _run_keil(src, wd)
        if code is None:
            ent = {'fail': True}
        else:
            ret, ins, to = _sim(hexf, max_cycles)
            ent = {'code': code, 'ret': ret, 'ins': ins, 'to': to}
    cache[key] = ent
    return ent


def compare_group(name, files, opt, max_cycles, cache, pats, limit):
    print('=== %s (%d tests) ===' % (name, len(files)))
    if pats:
        files = [f for f in files
                 if any(p in os.path.basename(f) for p in pats)]
    if limit:
        files = files[:limit]
    if not KEIL_AVAILABLE:
        print('Keil 工具链不可用 (C251=%s / L251=%s / OH251=%s) — 跳过' % (C251, L251, OH251))
        return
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
            ccode, chex = _run_cc(f, wd, opt)
            if ccode is None:
                cfail += 1
                continue
            cret, cins, cto = _sim(chex, max_cycles)
        kcode, kret, kins, kto = k['code'], k['ret'], k['ins'], k['to']
        note = ''
        if kto or cto:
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
            t, kcode, ccode, cr * 100, kins, cins, ir,
            'OK' if kret == cret else 'BAD', flag))
    if tot['n']:
        print('%-26s %7d %7d %5.1f%% %9d %9d %5.2f %s' % (
            'TOTAL', tot['kcode'], tot['cccode'],
            tot['cccode'] / tot['kcode'] * 100,
            tot['kins'], tot['ccins'], tot['ccins'] / tot['kins'],
            '(n=%d)' % tot['n']))
    if over:
        print('高于 Keil 的用例 (%d):' % len(over))
        for t, kc, cc, cr, ki, ci, ir in sorted(over, key=lambda x: -max(x[3], x[6])):
            print('  %-26s code %5.1f%%  ins %5.2f' % (t, cr * 100, ir))
    print('(Keil 失败跳过 %d, cc 失败跳过 %d, ret 不一致 %d, 超时 %d)' % (
        kfail, cfail, mismatch, timeout))


def main():
    argv = sys.argv[1:]
    limit = None
    max_cycles = 50000000
    opt = '-O1'
    no_cache = False
    pats = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == '--limit' and i + 1 < len(argv):
            limit = int(argv[i + 1]); i += 1
        elif a.startswith('--limit='):
            limit = int(a.split('=', 1)[1])
        elif a == '--max-cycles' and i + 1 < len(argv):
            max_cycles = int(argv[i + 1]); i += 1
        elif a.startswith('--max-cycles='):
            max_cycles = int(a.split('=', 1)[1])
        elif a.startswith('--O'):
            opt = a
        elif a == '--no-cache':
            no_cache = True
        elif a in ('suite', 'execute', 'all'):
            pass
        else:
            pats.append(a)
        i += 1
    which = next((a for a in argv if a in ('suite', 'execute', 'all')), 'all')
    cache = {}
    if os.path.exists(CACHE_PATH) and not no_cache:
        try:
            cache = json.load(open(CACHE_PATH, encoding='utf-8'))
        except Exception:
            cache = {}
    if not KEIL_AVAILABLE:
        print('Keil 工具链不可用 — 跳过')
        return 0
    if which in ('suite', 'all'):
        compare_group('suite', sorted(glob.glob(os.path.join(SUITE, '*.c'))),
                      opt, max_cycles, cache, pats, limit)
    if which in ('execute', 'all'):
        compare_group('execute', sorted(glob.glob(os.path.join(EXEC, '*.c'))),
                      opt, max_cycles, cache, pats, limit)
    os.makedirs(os.path.dirname(CACHE_PATH), exist_ok=True)
    json.dump(cache, open(CACHE_PATH, 'w', encoding='utf-8'))
    return 0


if __name__ == '__main__':
    sys.exit(main())
