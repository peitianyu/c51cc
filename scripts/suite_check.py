import subprocess, glob, os, re, sys
sys.path.insert(0, 'scripts')
from sim8051 import load_hex, CPU8051
_default_cc = '.tmp/build/c51cc' if os.path.exists('.tmp/build/c51cc') else 'scripts/c51cc_clang'
CC = (sys.argv[1] if len(sys.argv) > 1
      else os.environ.get('C51CC', _default_cc))


def expected_return(txt):
    """解析 suite 用例期望返回值: EXPECT 注释 > 末尾 return 字面量/行尾注释 > 返回 N=通过"""
    m = re.search(r'EXPECT\s+(-?\d+)', txt)
    if m:
        return int(m.group(1))
    rets = list(re.finditer(r'return[^;]*;', txt))
    if rets:
        stmt = rets[-1].group(0)
        m = re.match(r'return\s+(-?\d+)\s*;', stmt)
        if m:
            return int(m.group(1))
        tail = txt[rets[-1].end():rets[-1].end() + 40]
        m = re.search(r'/\*\s*(-?\d+)\s*\*/', tail)
        if m:
            return int(m.group(1))
    m = re.search(r'返回\s*(-?\d+)', txt)
    if m:
        return int(m.group(1))
    return None
passed = failed = 0
fails = []
for f in sorted(glob.glob('test/suite/*.c')):
    name = os.path.basename(f)
    txt = open(f, encoding='utf-8', errors='replace').read()
    r = subprocess.run([CC, '-hex', f], capture_output=True, text=True, timeout=30)
    if r.returncode != 0:
        fails.append((name, 'compile')); failed += 1; continue
    open('out.hex','w').write(r.stdout)
    cpu = CPU8051(load_hex('out.hex'))
    to = cpu.run_until_halt_or_sjmp_self(2000000)
    if to:
        fails.append((name, 'hang')); failed += 1; continue
    v = (cpu._getr(6)<<8)|cpu._getr(7)
    exp = expected_return(txt)
    if exp is not None and v != (exp & 0xFFFF):
        fails.append((name, f'ret={v} expect={exp}')); failed += 1; continue
    passed += 1
print(f"suite({os.path.basename(CC)}): PASS {passed} / FAIL {failed}")
for n, w in fails: print("  ", n, w)
