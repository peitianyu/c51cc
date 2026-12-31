#!/usr/bin/env python3
"""Generate compiler/core/builtin_libc.c from compiler/libc/libc.c.

compiler/libc/libc.c 是通用系统库源码 (c51cc / c251cc 共用, 未定义 NEED_* 时启用全部
函数); 这里把它转成 C 字符串嵌入编译器二进制, 供 main.c 按需内嵌编译。
"""
import os

root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
src_path = os.path.join(root, 'compiler', 'libc', 'libc.c')
src = open(src_path, encoding='utf-8').read()


def cstr(s):
    out = []
    for line in s.splitlines(True):
        esc = line.replace('\\', '\\\\').replace('"', '\\"').replace('\r', '')
        esc = esc.replace('\n', '\\n')
        out.append('    "' + esc + '"')
    return '\n'.join(out)


out = ('/* Auto-generated from compiler/libc/libc.c by scripts/gen_builtin_libc.py */\n'
       'const char *cc_builtin_libc_src =\n' + cstr(src) + ';\n')
open(os.path.join(root, 'compiler', 'core', 'builtin_libc.c'), 'w', encoding='utf-8').write(out)
print('generated compiler/core/builtin_libc.c (%d bytes source)' % len(src))
