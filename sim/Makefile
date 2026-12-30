# sim/Makefile — 统一 8051 / MCS-251 仿真器（公共 core + 架构后端）
#
# Build:  make            -> ./c51sim
#         make debug      -> ./c51sim_o0
# Test:   make test-251   (测试脚本在 sim/tests/，指向 ./c51sim)

CC      ?= cc
CFLAGS  ?= -O2 -Wall -Wextra -std=c99
PYTHON  ?= python3
C251CC  ?= $(abspath ../.tmp/build/c251cc)
C51CC   ?= $(abspath ../.tmp/build/c51cc)
BIN     := c51sim
BIN_DBG := c51sim_o0
UNAME_S := $(shell uname -s)
ifneq (,$(findstring MINGW,$(UNAME_S)))
  PICFLAG :=
  LIB     := c51sim.dll
  LIBFLAGS := -shared -Wl,--export-all-symbols
else ifneq (,$(findstring MSYS,$(UNAME_S)))
  PICFLAG :=
  LIB     := c51sim.dll
  LIBFLAGS := -shared -Wl,--export-all-symbols
else
  PICFLAG := -fPIC
  LIB     := libc51sim.so
  LIBFLAGS := -shared
endif

INCLUDES := -Iinclude -Isrc/core -Isrc/arch/mcs251 -Isrc/arch/8051 \
	-Isrc/arch/riscv -Isrc/devices/8051 -Isrc/devices/stc32g \
	-Isrc/devices/riscv -Isrc/soc/stc32g -Isrc/soc/plain8051 \
	-Isrc/soc/riscv_virt

CORE_SRCS := \
	src/core/sim.c \
	src/core/bus.c \
	src/core/device.c \
	src/core/load.c \
	src/core/trace.c

ARCH_SRCS := \
	src/arch/registry.c \
	src/arch/mcs251/mcs251_arch.c \
	src/arch/mcs251/mem.c \
	src/arch/mcs251/alu.c \
	src/arch/mcs251/cpu.c \
	src/arch/8051/8051_arch.c \
	src/arch/8051/8051.c \
	src/arch/riscv/riscv_arch.c \
	src/arch/riscv/riscv.c

DEVICE_SRCS := \
	src/devices/8051/timer8051.c \
	src/devices/stc32g/stc32g_timer.c \
	src/devices/stc32g/stc32g_uart.c \
	src/devices/stc32g/stc32g_wdt.c \
	src/devices/stc32g/stc32g_adc.c \
	src/devices/stc32g/stc32g_spi.c \
	src/devices/stc32g/stc32g_i2c.c \
	src/devices/stc32g/stc32g_rtc.c \
	src/devices/stc32g/stc32g_pwm.c \
	src/devices/stc32g/stc32g_dma.c \
	src/devices/stc32g/stc32g_cmp.c \
	src/devices/stc32g/stc32g_iap.c \
	src/devices/stc32g/stc32g_exti.c \
	src/devices/stc32g/stc32g_soc.c \
	src/devices/riscv/clint.c \
	src/devices/riscv/uart16550.c

SOC_SRCS := \
	src/soc/stc32g/stc32g_machine.c \
	src/soc/plain8051/plain8051_machine.c \
	src/soc/riscv_virt/riscv_virt_machine.c

ALL_LIB_SRCS := $(CORE_SRCS) $(ARCH_SRCS) $(DEVICE_SRCS) $(SOC_SRCS)

CLI_SRCS := src/cli/main.c

SRCS := $(CORE_SRCS) $(ARCH_SRCS) $(DEVICE_SRCS) $(SOC_SRCS) $(CLI_SRCS)
LIB_SRCS := $(CORE_SRCS) $(ARCH_SRCS) $(DEVICE_SRCS) $(SOC_SRCS)
OBJDIR := obj
OBJS := $(patsubst src/%.c,$(OBJDIR)/%.o,$(SRCS))
LIB_OBJS := $(patsubst src/%.c,$(OBJDIR)/%.o,$(LIB_SRCS))

.DEFAULT_GOAL := all

all: $(BIN) $(LIB)

$(OBJDIR)/arch/mcs251/cpu.o: src/arch/mcs251/cpu.c src/arch/mcs251/decode_impl.inc src/arch/mcs251/mcs251.h

$(OBJDIR)/%.o: src/%.c include/sim.h | $(OBJDIR)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(PICFLAG) $(INCLUDES) -c $< -o $@

$(OBJDIR):
	mkdir -p $(OBJDIR)

$(BIN): $(OBJS)
	$(CC) $(CFLAGS) $(OBJS) -o $@

$(LIB): $(LIB_OBJS)
	$(CC) $(LIBFLAGS) $(LIB_OBJS) -o $@

debug: $(SRCS) include/sim.h
	$(CC) -O0 -g -Wall -Wextra -std=c99 $(INCLUDES) $(SRCS) -o $(BIN_DBG)

# 用新二进制跑现有 251 回归（functional + c251_sim + execute）
# 注意: 测试脚本按仓库根目录相对路径工作, 因此先 cd .. 再运行。
test-251: $(BIN)
	cd .. && MCS251=$(abspath $(BIN)) $(PYTHON) sim/tests/functional.py
	cd .. && MCS251=$(abspath $(BIN)) C251CC=$(C251CC) $(PYTHON) scripts/c251/c251_sim.py
	cd .. && MCS251=$(abspath $(BIN)) C251CC=$(C251CC) $(PYTHON) scripts/c251/execute_runner.py

# 8051 差分测试：C 内核 vs 旧 scripts/sim8051.py（suite + execute）
test-8051: $(BIN)
	cd .. && C51CC=$(C51CC) $(PYTHON) sim/tests/diff_8051.py
	cd .. && C51CC=$(C51CC) $(PYTHON) sim/tests/diff_8051.py test/execute/*.c

# IR/SSA 层测试：mcs251 目标 suite/execute + IR vs 机器仿真 oracle
test-ir: $(BIN) $(LIB)
	cd .. && C251CC=$(C251CC) $(PYTHON) sim/ir/irsim.py --target mcs251 --suite
	cd .. && C251CC=$(C251CC) $(PYTHON) sim/ir/irsim.py --target mcs251 --execute
	cd .. && C251CC=$(C251CC) $(PYTHON) sim/tests/diff_ir.py --target mcs251

# RISC-V 最小后端接口验证 (RV32I + riscv_virt 机器)
test-riscv: $(BIN)
	cd .. && $(PYTHON) sim/tests/test_riscv.py

# STC32G 外设模型测试 (sim/tests/periph/*, 用 c251cc 编译 + c51sim 运行)
test-periph: $(BIN)
	cd .. && SIM=$(abspath $(BIN)) C251CC=$(C251CC) $(PYTHON) sim/tests/periph/run_periph.py

# 全量回归 (需要 c251cc/c51cc 位于 .tmp/build/)
test-all: test-251 test-8051 test-ir test-riscv test-periph

.PHONY: all clean debug test-251 test-8051 test-ir test-riscv test-periph test-all
clean:
	rm -rf $(OBJDIR) $(BIN) $(BIN_DBG) $(LIB)
