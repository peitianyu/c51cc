#!/usr/bin/env python3
"""Generate src/core/builtin_libc.c from docs/builtin_libc.template.c."""
import os
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
src = open(os.path.join(root, 'docs', 'builtin_libc.template.c'), encoding='utf-8').read()
def cstr(s):
    out = []
    for line in s.splitlines(True):
        esc = line.replace('\\', '\\\\').replace('"', '\\"').replace('\r', '')
        esc = esc.replace('\n', '\\n')
        out.append('    "' + esc + '"')
    return '\n'.join(out)
out = ('/* Auto-generated from docs/builtin_libc.template.c by scripts/gen_builtin_libc.py */\n'
       'const char *c51_builtin_libc_src =\n' + cstr(src) + ';\n')
open(os.path.join(root, 'src', 'core', 'builtin_libc.c'), 'w', encoding='utf-8').write(out)
print('generated src/core/builtin_libc.c (%d bytes source)' % len(src))
