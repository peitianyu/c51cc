# sim251 — 兼容入口 (统一仿真器已迁移到 ../sim)
#
# 旧独立 C 解释器实现已移除；本目录保留 mcs251 兼容二进制、
# MCS-251 功能/外设测试集与文档入口。

PYTHON ?= python3
BIN    := mcs251
BIN_DBG := mcs251_o0

.DEFAULT_GOAL := $(BIN)

$(BIN):
	$(MAKE) -C ../sim c51sim
	cp ../sim/c51sim ./$(BIN)

debug:
	$(MAKE) -C ../sim debug
	cp ../sim/c51sim_o0 ./$(BIN_DBG)

test: $(BIN)
	$(MAKE) -C ../sim test-251
	$(MAKE) -C ../sim test-periph

clean:
	rm -f $(BIN) $(BIN_DBG)

.PHONY: all debug test clean
all: $(BIN)
