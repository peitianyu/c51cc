#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""simssa.py — 兼容入口：转发到统一仿真器通用 IR 层 sim/ir/irsim.py。

保留原模块名/API (compile_ssa / parse_ssa_text / Sim / run_main 等) 供旧脚本
与 tests/c251/inline_check.py 使用；新功能在 sim/ir/irsim.py 维护。
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from sim.ir.irsim import *  # noqa: F401,F403,E402


if __name__ == "__main__":
    main()
