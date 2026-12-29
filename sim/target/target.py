"""sim/target/target.py — 目标模型 / ABI 契约 (IR 仿真与机器仿真共享)

描述目标的数据布局与 ABI：端序、指针/类型大小、虚拟内存布局、返回值约定。
IR/SSA 仿真器 (sim/ir) 与机器仿真器 (sim/arch/*) 都按同一份模型解释程序；
未来 RISC-V 等新架构只需增加 TargetModel 条目。
"""
from dataclasses import dataclass, field
from typing import Dict


@dataclass
class TargetModel:
    name: str
    endian: str = "little"       # 'little' | 'big'
    ptr_size: int = 2            # 存储到内存/全局指针字段时的宽度
    char_size: int = 1
    short_size: int = 2
    int_size: int = 2
    long_size: int = 4
    long_long_size: int = 4
    mem_size: int = 1 << 26
    data_base: int = 0x2000      # 全局变量虚拟地址起点
    mmio_hole: tuple = (0x4000, 0x4FFF)
    local_base: int = 0x5000     # 局部变量池
    local_chunk: int = 0x200     # 每个局部槽大小
    func_base: int = 0xF000      # 函数地址区
    func_stride: int = 64
    sbit_base: int = 0x400       # sbit 虚拟地址区
    abi_return: str = "r6r7"     # 'r6r7' | 'wr6' | 'a0'
    abi_args: str = "regs"       # 说明性字段 (IR 层按 SSA param 处理)
    extra: Dict[str, object] = field(default_factory=dict)

    def type_size(self, name: str) -> int:
        return {
            "char": self.char_size,
            "short": self.short_size,
            "int": self.int_size,
            "long": self.long_size,
            "long long": self.long_long_size,
            "bool": 1,
            "float": 4,
            "double": 8,
            "ptr": self.ptr_size,
        }.get(name, self.int_size)


TARGETS = {
    "8051": TargetModel(
        name="8051",
        endian="little",
        ptr_size=2,
        int_size=2,
        long_size=4,
        abi_return="r6r7",
        # 8051 虚拟地址布局保持 16 位兼容 (与旧 simssa 一致)
    ),
    "mcs251": TargetModel(
        name="mcs251",
        endian="little",  # SSA IR 内存/blobs 采用小端约定 (与编译器优化器一致)
        ptr_size=2,
        int_size=2,
        long_size=4,
        abi_return="wr6",
    ),
    "riscv32": TargetModel(
        name="riscv32",
        endian="little",
        ptr_size=4,
        int_size=4,
        long_size=4,
        long_long_size=8,
        data_base=0x10000000,
        mmio_hole=(0x10000000, 0x1000FFFF),
        local_base=0x20000000,
        func_base=0x00100000,
        func_stride=64,
        sbit_base=0,
        abi_return="a0",
    ),
    "riscv64": TargetModel(
        name="riscv64",
        endian="little",
        ptr_size=8,
        int_size=4,
        long_size=8,
        long_long_size=8,
        data_base=0x10000000,
        mmio_hole=(0x10000000, 0x1000FFFF),
        local_base=0x20000000,
        func_base=0x00100000,
        func_stride=64,
        sbit_base=0,
        abi_return="a0",
    ),
}


def get_target(name: str) -> TargetModel:
    key = (name or "mcs251").lower()
    if key not in TARGETS:
        raise KeyError(f"unknown target model: {name} (available: {', '.join(TARGETS)})")
    return TARGETS[key]
