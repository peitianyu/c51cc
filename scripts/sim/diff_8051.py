#!/usr/bin/env python3
"""diff_8051.py — 8051 C 后端 vs scripts/sim8051.py 差分测试

对每个 C 源文件：
  c51cc -O1 -hex → (1) 旧 Python CPU8051.run_until_halt_or_sjmp_self
                   (2) 新 build/c51sim --arch 8051 --steps N --dump-ram
比较返回值、超时标志、PC/SP/PSW/IRAM/SFR/XRAM 全状态。
用法: python scripts/sim/diff_8051.py [file.c ...]
环境变量: C51CC=编译器路径 MCS251=sim 二进制路径 DIFF_MAX_STEPS=N
"""
import os
import re
import sys
import glob
import subprocess

ARGS = [os.path.abspath(a) for a in sys.argv[1:]]
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.chdir(ROOT)
sys.path.insert(0, os.path.join(ROOT, 'scripts'))
# 差分测试必须用旧纯 Python 解释器作 oracle (否则 sim8051 会优先加载 native C 后端)
os.environ['SIM8051_BACKEND'] = 'python'
from sim8051 import CPU8051, load_hex  # noqa: E402

CC = os.environ.get('C51CC', os.path.join(ROOT, 'build', 'c51cc'))
SIM = os.environ.get('MCS251', os.path.join(ROOT, 'build', 'c51sim'))
MAXC = int(os.environ.get('DIFF_MAX_STEPS', '500000'))
TMP = os.path.join(ROOT, 'build', 'tmp', 'diff8051')
os.makedirs(TMP, exist_ok=True)
SKIP = {
    '0041-queen.c', '0042-prime.c',  # c51 慢基线
    '0106-bnot.c',                   # c51 不支持 64 位字面量 (已知不适用项)
}


def parse_dump(path):
    d = {'iram': {}, 'sfr': {}, 'xram': {}}
    cur = None
    for ln in open(path, encoding='utf-8', errors='replace'):
        ln = ln.strip()
        if ln.startswith('['):
            cur = ln.strip('[]').lower()
            continue
        m = re.match(r'^([0-9A-F]+)=([0-9A-F]+)$', ln)
        if not m:
            m2 = re.match(r'^([A-Z0-9]+)=([0-9A-F]+)$', ln)
            if m2:
                d[m2.group(1)] = int(m2.group(2), 16)
            continue
        a = int(m.group(1), 16)
        v = int(m.group(2), 16)
        if cur in d:
            d[cur][a] = v
    return d


def c_run(hexf, dump):
    cmd = [SIM, '--arch', '8051', '-bios', hexf, '--steps', str(MAXC),
           '--dump-every', '0', '--dump-ram', dump]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    return r.returncode, parse_dump(dump)


def py_run(hexf):
    cpu = CPU8051(load_hex(hexf))
    to = cpu.run_until_halt_or_sjmp_self(MAXC)
    ret = (cpu._getr(6) << 8) | cpu._getr(7)
    return ret, to, cpu


def extra_sources(src):
    """多文件用例: 源码注释 /* EXTRA: b.c */ 声明同用例的其它翻译单元"""
    try:
        text = open(src, encoding='utf-8', errors='replace').read()
    except OSError:
        return []
    base = os.path.dirname(src)
    out = []
    for m in re.finditer(r"/\*\s*EXTRA:\s*([^*]*?)\s*\*/", text):
        for nm in m.group(1).split():
            out.append(os.path.join(base, nm))
    return out


def check_file(src):
    name = os.path.basename(src)[:-2]
    hexf = os.path.join(TMP, name + '.hex')
    r = subprocess.run([CC, '-O1', '-hex', '-o', hexf, src] + extra_sources(src),
                       capture_output=True, text=True, errors='replace', timeout=120)
    if r.returncode != 0:
        return 'COMPILE-ERR', ''
    try:
        pyret, pyto, pycpu = py_run(hexf)
    except Exception as e:
        return 'PY-ERR', str(e)
    dump = os.path.join(TMP, name + '.dump')
    rc, cd = c_run(hexf, dump)
    cret = (cd.get('R06', 0) << 8) | cd.get('R07', 0)
    cto = (rc == 2)
    if pyret != cret or pyto != cto:
        return 'RET-MISMATCH', 'py=%04X to=%s | c=%04X to=%s rc=%d' % (
            pyret, pyto, cret, cto, rc)
    diffs = []
    if pycpu.pc != cd.get('PC', -1):
        diffs.append('PC %04X/%04X' % (pycpu.pc, cd.get('PC', 0)))
    sp = pycpu.sfr[0x81 - 0x80]
    if sp != cd.get('SP', -1):
        diffs.append('SP %02X/%02X' % (sp, cd.get('SP', 0)))
    psw = pycpu.sfr[0xD0 - 0x80]
    if psw != cd.get('PSW', -1):
        diffs.append('PSW %02X/%02X' % (psw, cd.get('PSW', 0)))
    for a, v in enumerate(pycpu.iram):
        if v != cd['iram'].get(a, 0):
            diffs.append('IRAM[%02X] %02X/%02X' % (a, v, cd['iram'].get(a, 0)))
            if len(diffs) > 5:
                break
    if not diffs:
        for i in range(0x80):
            if pycpu.sfr[i] != cd['sfr'].get(0x80 + i, 0):
                diffs.append('SFR[%02X] %02X/%02X' % (
                    0x80 + i, pycpu.sfr[i], cd['sfr'].get(0x80 + i, 0)))
                if len(diffs) > 5:
                    break
    if not diffs:
        for a, v in enumerate(pycpu.xram):
            if v != cd['xram'].get(a, 0):
                diffs.append('XRAM[%04X] %02X/%02X' % (a, v, cd['xram'].get(a, 0)))
                if len(diffs) > 5:
                    break
    if diffs:
        return 'STATE-MISMATCH', '; '.join(diffs)
    return 'OK', ''


def main():
    files = ARGS or sorted(glob.glob('test/suite/*.c'))
    files = [f for f in files if os.path.basename(f) not in SKIP]
    bad = 0
    for f in files:
        st, msg = check_file(f)
        if st != 'OK':
            bad += 1
            print('%-12s %-32s %s' % (st, os.path.basename(f), msg))
    print('total=%d bad=%d' % (len(files), bad))
    sys.exit(1 if bad else 0)


if __name__ == '__main__':
    main()
