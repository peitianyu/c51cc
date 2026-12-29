"""sim8051_native.py — scripts/sim8051.py 的 C 内核 (libc51sim) ctypes 后端。

保持 CPU8051 / run_hex 的公开 API 与属性，供旧脚本无感切换到统一仿真内核；
库不存在或 SIM8051_BACKEND=python 时由 sim8051.py 回退到纯 Python 实现。
"""
import ctypes
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

SPACE_CODE = 0
SPACE_IRAM = 1
SPACE_EDATA = 2
SPACE_XDATA = 3
SPACE_SFR = 4
SPACE_XFR = 5
SPACE_EEPROM = 6

STOP_NONE = 0
STOP_CYCLE_LIMIT = 1
STOP_STEP_LIMIT = 2
STOP_HALTED = 3
STOP_RET_ESCAPE = 4
STOP_RET_BELOW_SP = 5

_LIB = None


def _find_lib():
    env = os.environ.get("SIM8051_LIB")
    cands = []
    if env:
        cands.append(env)
    cands += [
        os.path.join(ROOT, "sim", "libc51sim.so"),
        os.path.join(ROOT, "sim", "libc51sim.dylib"),
        os.path.join(ROOT, "sim", "c51sim.dll"),
        os.path.join(ROOT, "sim", "libc51sim.dll"),
    ]
    for p in cands:
        if p and os.path.exists(p):
            return p
    return None


def _load():
    global _LIB
    if _LIB is not None:
        return _LIB
    p = _find_lib()
    if not p:
        return None
    try:
        lib = ctypes.CDLL(p)
    except OSError:
        return None
    u64p = ctypes.POINTER(ctypes.c_uint64)
    intp = ctypes.POINTER(ctypes.c_int)
    lib.sim_new.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
    lib.sim_new.restype = ctypes.c_void_p
    lib.sim_free.argtypes = [ctypes.c_void_p]
    lib.sim_free.restype = None
    lib.sim_reset.argtypes = [ctypes.c_void_p]
    lib.sim_reset.restype = None
    lib.sim_load_hex.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    lib.sim_load_hex.restype = ctypes.c_int
    lib.sim_write_mem.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_uint32,
                                  ctypes.c_void_p, ctypes.c_size_t]
    lib.sim_write_mem.restype = ctypes.c_int
    lib.sim_read_mem.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_uint32,
                                 ctypes.c_void_p, ctypes.c_size_t]
    lib.sim_read_mem.restype = ctypes.c_int
    lib.sim_step.argtypes = [ctypes.c_void_p]
    lib.sim_step.restype = ctypes.c_int
    lib.sim_run_ex.argtypes = [ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint64,
                               ctypes.c_uint64, ctypes.c_void_p]
    lib.sim_run_ex.restype = ctypes.c_int
    lib.sim_pc.argtypes = [ctypes.c_void_p]
    lib.sim_pc.restype = ctypes.c_uint64
    lib.sim_set_pc.argtypes = [ctypes.c_void_p, ctypes.c_uint64]
    lib.sim_set_pc.restype = ctypes.c_int
    lib.sim_icount.argtypes = [ctypes.c_void_p]
    lib.sim_icount.restype = ctypes.c_uint64
    lib.sim_cycles.argtypes = [ctypes.c_void_p]
    lib.sim_cycles.restype = ctypes.c_uint64
    lib.sim_stop_reason.argtypes = [ctypes.c_void_p]
    lib.sim_stop_reason.restype = ctypes.c_int
    lib.sim_retval.argtypes = [ctypes.c_void_p, u64p, intp]
    lib.sim_retval.restype = ctypes.c_int
    _LIB = lib
    return _LIB


def native_available():
    return _load() is not None


class _MemView:
    """按需读写 C 内核内存空间的轻量序列（避免每次快照 64KB）。"""
    def __init__(self, cpu, space, base, size):
        self._cpu = cpu
        self._space = space
        self._base = base
        self._size = size

    def __len__(self):
        return self._size

    def __getitem__(self, idx):
        if isinstance(idx, slice):
            start, stop, step = idx.indices(self._size)
            return bytearray(self._cpu._read(self._space, self._base + start,
                                             max(0, stop - start)))[::step]
        if idx < 0:
            idx += self._size
        if idx < 0 or idx >= self._size:
            raise IndexError(idx)
        return self._cpu._read(self._space, self._base + idx, 1)[0]

    def __setitem__(self, idx, val):
        if isinstance(idx, slice):
            start, stop, step = idx.indices(self._size)
            data = bytes(val)
            if step != 1:
                for k, b in zip(range(start, stop, step), data):
                    self._cpu._write8(self._space, self._base + k, b)
            else:
                self._cpu._write(self._space, self._base + start, data[:max(0, stop - start)])
            return
        if idx < 0:
            idx += self._size
        if idx < 0 or idx >= self._size:
            raise IndexError(idx)
        self._cpu._write8(self._space, self._base + idx, int(val) & 0xFF)

    def __iter__(self):
        data = self._cpu._read(self._space, self._base, self._size)
        return iter(data)

    def __bytes__(self):
        return bytes(self._cpu._read(self._space, self._base, self._size))


class CPU8051:
    SP_ADDR = 0x81 - 0x80
    PSW_ADDR = 0xD0 - 0x80
    ACC_ADDR = 0xE0 - 0x80
    B_ADDR = 0xF0 - 0x80

    def __init__(self, code_mem):
        lib = _load()
        if lib is None:
            raise RuntimeError("libc51sim not available")
        self._lib = lib
        self._sim = lib.sim_new(b"8051", b"plain8051")
        if not self._sim:
            raise RuntimeError("sim_new(8051, plain8051) failed")
        data = bytes(code_mem)
        if data:
            n = min(len(data), 0x10000)
            self._write(SPACE_CODE, 0, data[:n])
        self._max_insn = 500_000
        self._iram = _MemView(self, SPACE_IRAM, 0, 256)
        self._sfr = _MemView(self, SPACE_SFR, 0x80, 128)
        self._xram = _MemView(self, SPACE_XDATA, 0, 0x10000)
        self._code = _MemView(self, SPACE_CODE, 0, 0x10000)

    def __del__(self):
        sim = getattr(self, "_sim", None)
        if sim:
            try:
                self._lib.sim_free(sim)
            except Exception:
                pass
            self._sim = None

    # ---------- raw memory helpers ----------
    def _read(self, space, addr, n):
        if n <= 0:
            return b""
        buf = (ctypes.c_ubyte * n)()
        self._lib.sim_read_mem(self._sim, space, addr, buf, n)
        return bytes(buf)

    def _write(self, space, addr, data):
        if not data:
            return
        buf = (ctypes.c_ubyte * len(data)).from_buffer_copy(bytes(data))
        self._lib.sim_write_mem(self._sim, space, addr, buf, len(data))

    def _write8(self, space, addr, val):
        self._write(space, addr, bytes((val & 0xFF,)))

    # ---------- compatible properties ----------
    @property
    def code(self):
        return self._code

    @property
    def iram(self):
        return self._iram

    @property
    def sfr(self):
        return self._sfr

    @property
    def xram(self):
        return self._xram

    @property
    def pc(self):
        return int(self._lib.sim_pc(self._sim))

    @pc.setter
    def pc(self, v):
        self._lib.sim_set_pc(self._sim, int(v) & 0xFFFF)

    @property
    def halted(self):
        st = self._lib.sim_stop_reason(self._sim)
        return st in (STOP_HALTED, STOP_RET_BELOW_SP, STOP_RET_ESCAPE)

    @property
    def _icount(self):
        return int(self._lib.sim_icount(self._sim))

    @property
    def cycles(self):
        return int(self._lib.sim_cycles(self._sim))

    @property
    def acc(self):
        return self._read(SPACE_SFR, 0xE0, 1)[0]

    @acc.setter
    def acc(self, v):
        self._write8(SPACE_SFR, 0x80 + self.ACC_ADDR, v)

    @property
    def b_reg(self):
        return self._read(SPACE_SFR, 0xF0, 1)[0]

    @b_reg.setter
    def b_reg(self, v):
        self._write8(SPACE_SFR, 0xF0, v)

    @property
    def sp(self):
        return self._read(SPACE_SFR, 0x81, 1)[0]

    @sp.setter
    def sp(self, v):
        self._write8(SPACE_SFR, 0x81, v)

    @property
    def psw(self):
        return self._read_sfr(0xD0)

    @psw.setter
    def psw(self, v):
        self._write_sfr(0xD0, v)

    # ---------- bank/register helpers ----------
    def _bank_base(self):
        psw = self._read(SPACE_SFR, 0xD0, 1)[0]
        return ((psw >> 3) & 0x03) * 8

    def _getr(self, n):
        return self._read(SPACE_IRAM, self._bank_base() + n, 1)[0]

    def _setr(self, n, v):
        self._write8(SPACE_IRAM, self._bank_base() + n, v)

    def _set_cy(self, v):
        psw = self._read(SPACE_SFR, 0xD0, 1)[0]
        psw = (psw | 0x80) if v else (psw & 0x7F)
        self._write8(SPACE_SFR, 0xD0, psw)

    def _get_cy(self):
        return (self._read(SPACE_SFR, 0xD0, 1)[0] >> 7) & 1

    def _set_ac(self, v):
        psw = self._read(SPACE_SFR, 0xD0, 1)[0]
        psw = (psw | 0x40) if v else (psw & 0xBF)
        self._write8(SPACE_SFR, 0xD0, psw)

    def _set_ov(self, v):
        psw = self._read(SPACE_SFR, 0xD0, 1)[0]
        psw = (psw | 0x04) if v else (psw & 0xFB)
        self._write8(SPACE_SFR, 0xD0, psw)

    def _set_p(self):
        psw = self._read(SPACE_SFR, 0xD0, 1)[0]
        p = bin(self.acc).count("1") & 1
        psw = (psw | 0x01) if p else (psw & 0xFE)
        self._write8(SPACE_SFR, 0xD0, psw)

    def _read_sfr(self, addr):
        v = self._read(SPACE_SFR, addr, 1)[0]
        if addr == 0xD0:
            a = self.acc
            p = bin(a).count("1") & 1
            v = (v | 1) if p else (v & 0xFE)
            self._write8(SPACE_SFR, 0xD0, v)
        return v

    def _write_sfr(self, addr, v):
        self._write8(SPACE_SFR, addr, v)

    def _read_direct(self, addr):
        if addr < 0x80:
            return self._read(SPACE_IRAM, addr, 1)[0]
        return self._read_sfr(addr)

    def _write_direct(self, addr, v):
        if addr < 0x80:
            self._write8(SPACE_IRAM, addr, v)
        else:
            self._write_sfr(addr, v)

    # ---------- bit access ----------
    def _read_bit(self, bit_addr):
        if bit_addr < 0x80:
            byte_addr = 0x20 + (bit_addr >> 3)
            bit_n = bit_addr & 7
            return (self._read(SPACE_IRAM, byte_addr, 1)[0] >> bit_n) & 1
        sfr_addr = bit_addr & 0xF8
        bit_n = bit_addr & 7
        return (self._read_direct(sfr_addr) >> bit_n) & 1

    def _write_bit(self, bit_addr, v):
        if bit_addr < 0x80:
            byte_addr = 0x20 + (bit_addr >> 3)
            bit_n = bit_addr & 7
            cur = self._read(SPACE_IRAM, byte_addr, 1)[0]
            cur = (cur | (1 << bit_n)) if v else (cur & ~(1 << bit_n))
            self._write8(SPACE_IRAM, byte_addr, cur)
        else:
            sfr_addr = bit_addr & 0xF8
            bit_n = bit_addr & 7
            cur = self._read_direct(sfr_addr)
            cur = (cur | (1 << bit_n)) if v else (cur & ~(1 << bit_n))
            self._write_direct(sfr_addr, cur)

    # ---------- stack ----------
    def _push(self, v):
        self.sp = (self.sp + 1) & 0xFF
        self._write8(SPACE_IRAM, self.sp, v & 0xFF)

    def _pop(self):
        v = self._read(SPACE_IRAM, self.sp, 1)[0]
        self.sp = (self.sp - 1) & 0xFF
        return v

    def _push16(self, v):
        self._push(v & 0xFF)
        self._push((v >> 8) & 0xFF)

    def _pop16(self):
        hi = self._pop()
        lo = self._pop()
        return (hi << 8) | lo

    # ---------- fetch ----------
    def _fetch(self):
        b = self._read(SPACE_CODE, self.pc, 1)[0]
        self.pc = (self.pc + 1) & 0xFFFF
        return b

    def _fetch16(self):
        hi = self._fetch()
        lo = self._fetch()
        return (hi << 8) | lo

    # ---------- arithmetic helpers ----------
    def _add8(self, a, b, cy=0):
        r = a + b + cy
        self._set_cy(r > 0xFF)
        self._set_ac(((a & 0xF) + (b & 0xF) + cy) > 0xF)
        self._set_ov(((a ^ r) & (b ^ r) & 0x80) != 0)
        return r & 0xFF

    def _sub8(self, a, b, cy=0):
        r = a - b - cy
        self._set_cy(r < 0)
        self._set_ac(((a & 0xF) - (b & 0xF) - cy) < 0)
        self._set_ov(((a ^ b) & (a ^ r) & 0x80) != 0)
        return r & 0xFF

    # ---------- execution ----------
    def step(self):
        if self.halted:
            return False
        return bool(self._lib.sim_step(self._sim))

    def run(self, max_steps=200_000):
        for _ in range(max_steps):
            if not self.step():
                break
        return not self.halted

    def get_return_val(self):
        hi = self._getr(6)
        lo = self._getr(7)
        return (hi << 8) | lo

    def get_return_signed(self):
        v = self.get_return_val()
        if v >= 0x8000:
            v -= 0x10000
        return v

    def run_until_halt_or_sjmp_self(self, max_steps=500_000):
        stop = self._lib.sim_run_ex(self._sim, 0xFFFFFFFFFFFFFFFF,
                                    int(max_steps), 0, None)
        return stop in (STOP_STEP_LIMIT, STOP_CYCLE_LIMIT)


def make_run_hex(load_hex_fn):
    def run_hex(path, max_steps=500_000):
        code = load_hex_fn(path)
        cpu = CPU8051(code)
        timed_out = cpu.run_until_halt_or_sjmp_self(max_steps)
        return cpu.get_return_signed(), cpu._icount, timed_out
    return run_hex
