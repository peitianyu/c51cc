#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""run.py — 统一测试运行器 (编译器 suite/execute + 仿真器 sim)

suite:   test/suite/*.c   按源码注释断言返回值
         (/* EXPECT N */ 或 return EXPR; /* N */; 无注释的硬件风格用例期望 0)
         多文件用例用注释 /* EXTRA: b.c */ 声明同用例的其它翻译单元
         (路径相对用例所在目录), 编译器将其汇聚到单一 IR 一起编译
execute: test/execute/*.c main 返回 0 = 通过
sim:     仿真器测试套件 (functional / diff8051 / ir / riscv / periph)

用法:
  python scripts/run.py                          # c251 suite (默认)
  python scripts/run.py suite                    # 同上
  python scripts/run.py execute                  # c251 execute 功能测试
  python scripts/run.py --arch c51 suite         # 8051 后端 suite
  python scripts/run.py --arch c51 execute       # 8051 后端 execute
  python scripts/run.py sim                      # 仿真器全部测试
  python scripts/run.py sim periph               # 只跑仿真器某组测试
  python scripts/run.py 112_long_stress          # 按名字过滤 (子串)
  python scripts/run.py --filter "1[0-2]"        # 正则过滤
  python scripts/run.py --limit 20 --O0
  python scripts/run.py --arch c251 --ret-reg A  # 断言 8 位返回值 (A 寄存器)

选项:
  --arch c51|c251   后端 (默认 c251)
  --filter REGEX    用例名正则过滤
  --limit N         只跑前 N 个
  --O0/--O1/--O2    优化级别 (默认 -O1)
  --ret-reg A|WR6   suite 返回寄存器 (仅 c251; 默认 WR6, 文件 /* RETREG A */ 优先)
  --include-slow    包含慢基线用例 (c251: 0041-queen; c51: 0041-queen/0042-prime)
  --max-cycles N    c251 c51sim 周期上限 (suite 2e6 / execute 5e9)
  --max-steps N     c51 c51sim --arch 8051 步数上限 (默认 2e6)
  --report          结果写入 build/tmp/<arch>_<kind>_report.txt

工具路径: C51CC / C251CC / MCS251 环境变量可覆盖, 否则用 build/ 下产物
  (scripts/build.sh 生成 build/c51cc、build/c251cc、build/c51sim)
"""
import argparse
import glob
import os
import re
import subprocess
import sys
import tempfile

sys.stdout.reconfigure(encoding='utf-8', errors='replace')
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SUITE_DIR = os.path.join(ROOT, 'test', 'suite')
EXEC_DIR = os.path.join(ROOT, 'test', 'execute')
LIBC = os.environ.get('CC_LIBC', os.path.join(ROOT, 'src', 'libc', 'libc.c'))
def _find_sim():
    v = os.environ.get('MCS251')
    if v:
        return v
    exe = 'c51sim.exe' if os.name == 'nt' else 'c51sim'
    return os.path.join(ROOT, 'build', exe)


SIM = _find_sim()
# 慢基线: 默认跳过, --include-slow 才跑
SLOW = {
    'c251': {'0041-queen'},
    'c51': {'0041-queen', '0042-prime'},
}
# 仿真器测试套件组名 (python scripts/run.py sim [组名...])
SIM_SUITES = ['functional', 'diff8051', 'ir', 'riscv', 'periph']


def _find_tool(env_name, *candidates):
    v = os.environ.get(env_name)
    if v:
        return v
    for c in candidates:
        if os.path.exists(c):
            return c
    return candidates[-1]


def compiler_for(arch):
    name = 'c51cc' if arch == 'c51' else 'c251cc'
    exe = name + ('.exe' if os.name == 'nt' else '')
    return _find_tool('C51CC' if arch == 'c51' else 'C251CC',
                      os.path.join(ROOT, 'build', exe))


# ── 期望值解析 ─────────────────────────────────────────────
def parse_expected(src_text):
    """期望返回值, 优先级从高到低:
    1. /* EXPECT N */
    2. return EXPR; /* N */ (同行)
    3. return EXPR; /* ... = N ... */ (同行, 取注释内最后一个 `= N`)
    4. 检查点风格 (`return e ? 0 : N` / 多个 return N + 末尾 return 0) → 0
    5. main 体内最后一个 `/* ... = N ... */` 注释 → N
    """
    def nums_in_comment(comment):
        nums = re.findall(r"(?<![<>=!])=\s*(?!0[xX])(-?\d+)", comment)
        return int(nums[-1]) if nums else None

    m = re.search(r"/\*\s*EXPECT\s+(-?\d+)\s*\*/", src_text)
    if m:
        return int(m.group(1))
    m = re.search(r"return[ \t]+[^;\n]*;[ \t]*/\*[ \t]*(-?\d+)[ \t]*\*/", src_text)
    if m:
        return int(m.group(1))
    for cm in re.finditer(r"return[ \t]+[^;\n]*;[ \t]*/\*([^\n]*?)\*/", src_text):
        v = nums_in_comment(cm.group(1))
        if v is not None:
            return v
    if re.search(r"return\s+[^;]*\?\s*0\s*:", src_text):
        return 0
    rets = re.findall(r"return\s+(-?\d+)\s*;", src_text)
    if len(rets) >= 2 and rets[-1] == "0":
        return 0
    main_body = src_text[src_text.find("main"):]
    best = None
    for cm in re.finditer(r"/\*(.*?)\*/", main_body, re.S):
        v = nums_in_comment(cm.group(1))
        if v is not None:
            best = v
    return best


def parse_retreg(src_text):
    m = re.search(r"/\*\s*RETREG\s+(A|WR6)\s*\*/", src_text)
    return m.group(1) if m else None


def parse_extra(src_text, base_dir):
    """多文件用例: 注释  声明同一用例的其它翻译单元
    (路径相对用例所在目录)。汇聚到单一 IR (whole-program) 后一起编译。"""
    out = []
    for m in re.finditer(r"/\*\s*EXTRA:\s*([^*]*?)\s*\*/", src_text):
        for name in m.group(1).split():
            out.append(os.path.join(base_dir, name))
    return out


# ── 编译 / 仿真 ────────────────────────────────────────────
def compile_c(cc, opt, src, outdir, extra=None):
    """编译 .c (及 extra 声明的其它翻译单元) → hex 路径; 失败返回 (None, 错误文本)。
    未定义标准库函数 (unknown symbol) 时附加通用系统库 compiler/libc/libc.c 重试。"""
    hexf = os.path.join(outdir, os.path.splitext(os.path.basename(src))[0] + '.hex')
    sources = [src] + list(extra or [])

    def run(srcs):
        return subprocess.run([cc, opt, '-hex', '-o', hexf] + srcs,
                              capture_output=True, text=True, encoding='utf-8',
                              errors='replace', timeout=180)

    r = run(sources)
    if r.returncode != 0 and os.path.exists(LIBC):
        err = (r.stderr or '') + (r.stdout or '')
        if 'unknown abs target' in err or 'unknown symbol' in err:
            r2 = run(sources + [LIBC])
            if r2.returncode == 0:
                r = r2
    if r.returncode != 0:
        return None, (r.stderr or r.stdout or '')
    return hexf, ''


def sim_c251(hexf, max_cycles, ret_reg):
    """c51sim 跑 C251 HEX → (ret, 错误文本); ret 为 None 表示仿真失败/超时。"""
    with tempfile.TemporaryDirectory(prefix='ccsim_') as d:
        dump = os.path.join(d, 'dump.txt')
        r = subprocess.run(
            [SIM, '-bios', hexf, '-d', 'cpu', '-D', dump,
             '--cycles', str(max_cycles)],
            capture_output=True, text=True, encoding='utf-8', errors='replace',
            timeout=300)
        if r.returncode != 0:
            return None, ('TIMEOUT' if r.returncode == 2
                          else 'c51sim 错误(rc=%d)' % r.returncode)
        regs = {}
        if os.path.exists(dump):
            for line in open(dump, encoding='utf-8', errors='replace'):
                for m in re.finditer(r'R\[(\d+)\]\s*:\s*([0-9a-fA-F]{2})', line):
                    regs[int(m.group(1))] = int(m.group(2), 16)
        if ret_reg == 'A':
            return regs.get(11, 0), ''
        ret = (regs.get(6, 0) << 8) | regs.get(7, 0)
        if ret > 0x7FFF:
            ret -= 0x10000
        return ret, ''


def sim_c51(hexf, max_steps):
    """c51sim --arch 8051 跑 8051 HEX → (ret, 错误文本)。"""
    with tempfile.TemporaryDirectory(prefix='ccsim_') as d:
        dump = os.path.join(d, 'dump.txt')
        r = subprocess.run(
            [SIM, '--arch', '8051', '-bios', hexf, '--steps', str(max_steps),
             '--dump-every', '0', '--dump-ram', dump],
            capture_output=True, text=True, encoding='utf-8', errors='replace',
            timeout=300)
        if r.returncode == 2:
            return None, 'TIMEOUT'
        if r.returncode != 0:
            return None, 'c51sim 错误(rc=%d)' % r.returncode
        regs = {}
        if os.path.exists(dump):
            for line in open(dump, encoding='utf-8', errors='replace'):
                m = re.match(r'^R(\d+)=([0-9A-Fa-f]+)$', line.strip())
                if m:
                    regs[int(m.group(1))] = int(m.group(2), 16)
        ret = (regs.get(6, 0) << 8) | regs.get(7, 0)
        if ret > 0x7FFF:
            ret -= 0x10000
        return ret, ''


def simulate(arch, hexf, args, ret_reg):
    if arch == 'c51':
        return sim_c51(hexf, args.max_steps)
    return sim_c251(hexf, args.max_cycles, ret_reg)


# ── 用例收集 ───────────────────────────────────────────────
def collect_tests(kind, args):
    base = SUITE_DIR if kind == 'suite' else EXEC_DIR
    files = sorted(glob.glob(os.path.join(base, '*.c')))
    if args.tests:
        paths = [t for t in args.tests if os.path.isfile(t)]
        if paths:
            files = paths
        else:
            files = [f for f in files
                     if any(t in os.path.basename(f) for t in args.tests)]
    if args.filter:
        files = [f for f in files if re.search(args.filter, os.path.basename(f))]
    if args.limit:
        files = files[:args.limit]
    return files


def last_line(text):
    lines = [l for l in (text or '').splitlines() if l.strip()]
    return lines[-1][:100] if lines else ''


# ── suite / execute ────────────────────────────────────────
def run_suite(args):
    cc = compiler_for(args.arch)
    files = collect_tests('suite', args)
    rows = []
    ok = fail = skip = 0
    with tempfile.TemporaryDirectory(prefix='ccsuite_') as workdir:
        for src in files:
            bn = os.path.basename(src)
            txt = open(src, encoding='utf-8', errors='replace').read()
            exp = parse_expected(txt)
            if exp is None:
                # M3 硬件测试 (编号 >=72) 约定: 返回 0 = 通过
                is_m3 = len(bn) >= 2 and bn[:2].isdigit() and int(bn[:2]) >= 72
                if is_m3:
                    exp = 0
                else:
                    print('SKIP %-40s (无期望值注释)' % bn)
                    rows.append((bn, 'SKIP', '', ''))
                    skip += 1
                    continue
            hexf, cerr = compile_c(cc, args.opt, src, workdir,
                                   parse_extra(txt, os.path.dirname(src)))
            if hexf is None:
                print('FAIL %-40s 编译错误: %s' % (bn, last_line(cerr)))
                rows.append((bn, 'FAIL', 'compile', last_line(cerr)))
                fail += 1
                continue
            ret_reg = parse_retreg(txt) or args.ret_reg
            ret, rerr = simulate(args.arch, hexf, args, ret_reg)
            if ret is None:
                print('FAIL %-40s %s' % (bn, rerr))
                rows.append((bn, 'FAIL', rerr, ''))
                fail += 1
                continue
            if ret == exp:
                print('OK   %-40s ret=%s (%s)' % (bn, ret, ret_reg))
                rows.append((bn, 'OK', 'ret=%s' % ret, ''))
                ok += 1
            else:
                print('FAIL %-40s ret=%s 期望=%s (%s)' % (bn, ret, exp, ret_reg))
                rows.append((bn, 'FAIL', 'ret=%s' % ret, '期望=%s' % exp))
                fail += 1
    print('\n结果: %d OK / %d FAIL / %d SKIP' % (ok, fail, skip))
    return rows, fail


def run_execute(args):
    cc = compiler_for(args.arch)
    files = collect_tests('execute', args)
    if not args.include_slow:
        files = [f for f in files
                 if os.path.basename(f)[:-2] not in SLOW[args.arch]]
    rows = []
    with tempfile.TemporaryDirectory(prefix='ccexec_') as workdir:
        for src in files:
            t = os.path.basename(src)[:-2]
            extra = parse_extra(open(src, encoding='utf-8', errors='replace').read(),
                                os.path.dirname(src))
            hexf, cerr = compile_c(cc, args.opt, src, workdir, extra)
            if hexf is None:
                err = cerr or ''
                cat = 'ERR'
                if 'encode: unsupported' in err:
                    cat = 'ENCODE-UNSUPPORTED'
                elif 'error:' in err or 'expected' in err or 'failed' in err:
                    cat = 'FRONTEND'
                print('%-28s %-12s %-20s %s' % (t, 'COMPILE-ERR', cat, last_line(err)))
                rows.append((t, 'COMPILE-ERR', cat, last_line(err)))
                continue
            ret, rerr = simulate(args.arch, hexf, args, args.ret_reg)
            if ret is None:
                print('%-28s %-12s %-20s %s' % (t, 'FAIL', rerr, '仿真失败/超时'))
                rows.append((t, 'FAIL', rerr, '仿真失败/超时'))
                continue
            if ret == 0:
                print('%-28s %-12s' % (t, 'PASS'))
                rows.append((t, 'PASS', '', ''))
            else:
                print('%-28s %-12s %-20s %s' % (t, 'FAIL', 'ret=%d' % ret, '返回非 0'))
                rows.append((t, 'FAIL', 'ret=%d' % ret, '返回非 0'))
    n = len(rows)
    p = sum(1 for r in rows if r[1] == 'PASS')
    fl = [r for r in rows if r[1] == 'FAIL']
    ce = [r for r in rows if r[1] == 'COMPILE-ERR']
    print('\n===== execute 总结 (arch=%s, opt=%s, %d tests) =====' %
          (args.arch, args.opt, n))
    print('PASS %d/%d, FAIL %d, COMPILE-ERR %d' % (p, n, len(fl), len(ce)))
    for r in fl:
        print('  FAIL %-28s %s %s' % (r[0], r[2], r[3]))
    if ce:
        cats = {}
        for r in ce:
            cats[r[2]] = cats.get(r[2], 0) + 1
        print('  COMPILE-ERR 分类: %s' % sorted(cats.items()))
    return rows, len(fl)


def run_sim(args):
    """依次运行仿真器测试套件 (scripts/sim/*.py), 返回 (rows, 失败数)。"""
    py = sys.executable
    env = dict(os.environ)
    env.setdefault('MCS251', SIM)
    env.setdefault('C251CC', compiler_for('c251'))
    env.setdefault('C51CC', compiler_for('c51'))
    names = args.tests or SIM_SUITES
    cmds = {
        'functional': [[py, 'scripts/sim/functional.py']],
        'diff8051': [[py, 'scripts/sim/diff_8051.py'],
                     [py, 'scripts/sim/diff_8051.py']
                     + sorted(glob.glob('test/execute/*.c'))],
        'ir': [[py, 'scripts/sim/irsim.py', '--target', 'mcs251', '--suite'],
               [py, 'scripts/sim/irsim.py', '--target', 'mcs251', '--execute'],
               [py, 'scripts/sim/diff_ir.py', '--target', 'mcs251']],
        'riscv': [[py, 'scripts/sim/test_riscv.py']],
        'periph': [[py, 'scripts/sim/run_periph.py']],
    }
    rows = []
    failed = 0
    for name in names:
        if name not in cmds:
            print('unknown sim test: %s (available: %s)' %
                  (name, ', '.join(SIM_SUITES)))
            failed += 1
            continue
        print('===== sim: %s =====' % name)
        ok = True
        for cmd in cmds[name]:
            if subprocess.run(cmd, cwd=ROOT, env=env).returncode != 0:
                ok = False
        rows.append((name, 'PASS' if ok else 'FAIL', '', ''))
        if not ok:
            failed += 1
    print('\n===== sim 总结 =====')
    for r in rows:
        print('  %-12s %s' % (r[0], r[1]))
    print('PASS %d/%d, FAIL %d' % (
        sum(1 for r in rows if r[1] == 'PASS'), len(rows), failed))
    return rows, failed


def main():
    ap = argparse.ArgumentParser(
        description='统一测试运行器 (suite / execute / sim)')
    ap.add_argument('kind', nargs='?', default=None,
                    help="suite (默认) / execute / sim; 其他值视为测试名过滤")
    ap.add_argument('tests', nargs='*', help='测试文件、名字子串或 sim 组名')
    ap.add_argument('--arch', choices=['c51', 'c251'], default='c251')
    ap.add_argument('--filter', default=None, help='用例名正则过滤')
    ap.add_argument('--limit', type=int, default=None)
    ap.add_argument('--O0', dest='opt', action='store_const', const='-O0')
    ap.add_argument('--O1', dest='opt', action='store_const', const='-O1')
    ap.add_argument('--O2', dest='opt', action='store_const', const='-O2')
    ap.add_argument('--ret-reg', choices=['A', 'WR6'], default='WR6')
    ap.add_argument('--include-slow', action='store_true')
    ap.add_argument('--max-cycles', type=int, default=None)
    ap.add_argument('--max-steps', type=int, default=2000000)
    ap.add_argument('--report', action='store_true')
    args = ap.parse_args()
    if args.kind is None:
        args.kind = 'suite'
    elif args.kind not in ('suite', 'execute', 'sim'):
        args.tests = [args.kind] + args.tests
        args.kind = 'suite'
    if args.opt is None:
        args.opt = '-O1'
    if args.max_cycles is None:
        args.max_cycles = 2000000 if args.kind == 'suite' else 5000000000

    if args.kind == 'sim':
        rows, failed = run_sim(args)
    elif args.kind == 'suite':
        rows, failed = run_suite(args)
    else:
        rows, failed = run_execute(args)

    if args.report:
        path = os.path.join(ROOT, 'build', 'tmp', '%s_%s_report.txt' % (args.arch, args.kind))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w', encoding='utf-8') as f:
            f.write('# %s %s report (arch=%s opt=%s)\n' %
                    (args.arch, args.kind, args.arch, args.opt))
            for r in rows:
                f.write('\t'.join(str(x) for x in r) + '\n')
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
