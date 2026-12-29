# sim/Makefile — 统一 8051 / MCS-251 仿真器（公共 core + 架构后端）
#
# Build:  make            -> ./c51sim
#         make debug      -> ./c51sim_o0
# Test:   make test-251   (使用 ../sim251 的测试脚本，指向 ./c51sim)

CC      ?= cc
CFLAGS  ?= -O2 -Wall -Wextra -std=c99
PYTHON  ?= python
BIN     := c51sim
BIN_DBG := c51sim_o0

INCLUDES := -Iinclude -Isrc/core -Isrc/arch/mcs251 -Isrc/soc/stc32g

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
	src/arch/mcs251/cpu.c

SOC_SRCS := \
	src/soc/stc32g/soc.c \
	src/soc/stc32g/stc32g_machine.c

CLI_SRCS := src/cli/main.c

SRCS := $(CORE_SRCS) $(ARCH_SRCS) $(SOC_SRCS) $(CLI_SRCS)
OBJDIR := obj
OBJS := $(patsubst src/%.c,$(OBJDIR)/%.o,$(SRCS))

.DEFAULT_GOAL := $(BIN)

$(OBJDIR)/arch/mcs251/cpu.o: src/arch/mcs251/cpu.c src/arch/mcs251/decode_impl.inc src/arch/mcs251/mcs251.h

$(OBJDIR)/%.o: src/%.c include/sim.h | $(OBJDIR)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

$(OBJDIR):
	mkdir -p $(OBJDIR)

$(BIN): $(OBJS)
	$(CC) $(CFLAGS) $(OBJS) -o $@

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

.PHONY: clean debug test-251 mcs251
clean:
	rm -rf $(OBJDIR) $(BIN) $(BIN_DBG) mcs251
