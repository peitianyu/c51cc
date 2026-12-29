# sim/Makefile — 统一 8051 / MCS-251 仿真器（公共 core + 架构后端）
#
# Build:  make            -> ./c51sim
#         make debug      -> ./c51sim_o0
# Test:   make test-251   (使用 ../sim251 的测试脚本，指向 ./c51sim)

CC      ?= cc
CFLAGS  ?= -O2 -Wall -Wextra -std=c99
PYTHON  ?= python3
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
	-Isrc/devices -Isrc/soc/stc32g -Isrc/soc/plain8051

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
	src/arch/8051/8051.c

DEVICE_SRCS := \
	src/devices/timer8051.c

SOC_SRCS := \
	src/soc/stc32g/soc.c \
	src/soc/stc32g/stc32g_machine.c \
	src/soc/plain8051/plain8051_machine.c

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

# 兼容入口: 以 mcs251 名称输出一份（旧脚本硬编码 sim251/mcs251 时可直接复制）
mcs251: $(BIN)
	cp $(BIN) $(BIN).mcs251.tmp && mv $(BIN).mcs251.tmp mcs251

# 用新二进制跑现有 251 回归（functional + c251_sim + execute）
test-251: $(BIN)
	MCS251=$(abspath $(BIN)) $(PYTHON) ../sim251/tests/functional.py
	MCS251=$(abspath $(BIN)) $(PYTHON) ../scripts/c251/c251_sim.py
	MCS251=$(abspath $(BIN)) $(PYTHON) ../scripts/c251/execute_runner.py

# 8051 差分测试：C 内核 vs 旧 scripts/sim8051.py（suite + execute）
test-8051: $(BIN)
	$(PYTHON) tests/diff_8051.py
	$(PYTHON) tests/diff_8051.py ../test/execute/*.c

# IR/SSA 层测试：mcs251 目标 suite/execute + IR vs 机器仿真 oracle
test-ir: $(BIN) $(LIB)
	$(PYTHON) ir/irsim.py --target mcs251 --suite
	$(PYTHON) ir/irsim.py --target mcs251 --execute
	$(PYTHON) tests/diff_ir.py --target mcs251

.PHONY: all clean debug test-251 test-8051 test-ir mcs251
clean:
	rm -rf $(OBJDIR) $(BIN) $(BIN_DBG) $(LIB) mcs251
