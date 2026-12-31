/*
 * sim.h — 统一仿真器公共接口（架构无关核心 + 可插拔架构后端）
 *
 * 分层（对齐编译器侧 compiler/core + compiler/core/<arch>）：
 *   sim/core      公共底座：Sim 生命周期、总线 Region、设备、运行循环、
 *                 HEX/BIN 加载、停止原因、dump/trace、C API
 *   sim/arch/<isa> 独立架构后端：实现 SimArchOps（8051 / mcs251 / 未来 riscv）
 *   sim/soc/<machine> 机器/外设组合：内存映射 + 设备 + 中断接线
 *
 * 依赖方向：arch/soc 依赖 core；core 不依赖任何具体 arch/soc。
 */
#ifndef SIM_H
#define SIM_H

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct Sim Sim;
typedef struct SimCpu SimCpu;        /* 不透明：具体状态结构由 arch 后端定义 */
typedef struct SimBus SimBus;
typedef struct SimMachine SimMachine;
typedef struct SimArchDesc SimArchDesc;
typedef struct SimMachineDesc SimMachineDesc;
typedef struct SimDevice SimDevice;

/* ---------------------------------------------------------------- */
/* 通用枚举                                                         */
/* ---------------------------------------------------------------- */

typedef enum {
    SIM_STOP_NONE = 0,
    SIM_STOP_CYCLE_LIMIT,      /* 达到 max_cycles */
    SIM_STOP_STEP_LIMIT,       /* 达到 max_steps */
    SIM_STOP_HALTED,           /* 架构自然停机 (SJMP $ / WFI 等) */
    SIM_STOP_RET_ESCAPE,       /* 251: main RET 弹到代码外 (restart) */
    SIM_STOP_RET_BELOW_SP,     /* 8051: baseline-SP 判定 main 返回 */
    SIM_STOP_ESCAPED,          /* 取指/执行越界 */
    SIM_STOP_ILLEGAL_OPCODE,
    SIM_STOP_WATCHDOG,
    SIM_STOP_BREAKPOINT,
    SIM_STOP_EXCEPTION,        /* 未处理异常/trap (未来 RISC-V) */
} SimStopReason;

/* 兼容地址空间视图（机器内部可用 SimBus Region 实现） */
typedef enum {
    SIM_SPACE_CODE = 0,
    SIM_SPACE_IRAM,            /* 8051 IRAM / 251 EDATA */
    SIM_SPACE_EDATA,           /* 251 EDATA (同 IRAM) */
    SIM_SPACE_XDATA,           /* XRAM */
    SIM_SPACE_SFR,             /* SFR 窗口 (地址 0x80-0xFF) */
    SIM_SPACE_XFR,             /* 扩展 SFR (地址 0xFA00-0xFFFF) */
    SIM_SPACE_EEPROM,
    SIM_SPACE_COUNT
} SimSpace;

enum {
    SIM_ACCESS_R = 1,
    SIM_ACCESS_W = 2,
    SIM_ACCESS_X = 4,
};

/* ---------------------------------------------------------------- */
/* 通用总线 / Region / 设备                                         */
/* ---------------------------------------------------------------- */

typedef struct SimRegion {
    const char *name;
    uint64_t base;
    uint64_t size;
    int      access;           /* SIM_ACCESS_* 位图 */
    void    *owner;
    uint64_t (*read)(void *owner, SimCpu *cpu, uint64_t addr, int width);
    void     (*write)(void *owner, SimCpu *cpu, uint64_t addr, uint64_t val, int width);
} SimRegion;

struct SimBus {
    SimRegion *regions;
    int count;
    int cap;
};

void     sim_bus_init(SimBus *bus);
void     sim_bus_free(SimBus *bus);
int      sim_bus_add_region(SimBus *bus, const SimRegion *region);
uint64_t sim_bus_read(SimBus *bus, SimCpu *cpu, uint64_t addr, int width);
void     sim_bus_write(SimBus *bus, SimCpu *cpu, uint64_t addr, uint64_t val, int width);

struct SimDevice {
    const char *name;
    void *state;
    int  (*reset)(SimDevice *dev, Sim *sim);
    void (*tick)(SimDevice *dev, Sim *sim, uint32_t cycles);
    uint64_t (*read)(SimDevice *dev, Sim *sim, uint64_t addr, int width);
    void     (*write)(SimDevice *dev, Sim *sim, uint64_t addr, uint64_t val, int width);
    void     (*set_serial)(SimDevice *dev, FILE *out);  /* 可选: 串口输出重定向 */
};

/* 机器设备注册/查找 (由 machine build 调用) */
int        sim_machine_add_device(SimMachine *m, SimDevice *dev);
SimDevice *sim_machine_find_device(SimMachine *m, const char *name);
SimDevice *sim_find_device(Sim *s, const char *name);
int        sim_machine_reset_devices(SimMachine *m);
void       sim_machine_tick_devices(SimMachine *m, uint32_t cycles);
int        sim_set_serial(Sim *s, FILE *out);   /* 通知设备串口输出文件 */

/* ---------------------------------------------------------------- */
/* 架构后端契约（类比编译器后端的 gen/link/write 函数集合）          */
/* ---------------------------------------------------------------- */

typedef struct SimArchOps {
    const char *name;
    size_t      state_size;    /* SimCpu 具体结构大小 */

    /* 生命周期 */
    int  (*init)(SimCpu *cpu, Sim *sim);
    void (*reset)(SimCpu *cpu);
    void (*destroy)(SimCpu *cpu);

    /* 执行：pre_step (如中断采样) → step (一条指令) → tick (周期推进) */
    void (*pre_step)(SimCpu *cpu, Sim *sim);
    int  (*step)(SimCpu *cpu, Sim *sim);
    void (*tick)(SimCpu *cpu, Sim *sim, uint32_t cycles);
    int  (*poll_interrupt)(SimCpu *cpu, Sim *sim);

    /* 调试/通用寄存器访问 */
    int  (*get_pc)(SimCpu *cpu, uint64_t *pc);
    int  (*set_pc)(SimCpu *cpu, uint64_t pc);
    int  (*reg_count)(SimCpu *cpu);
    int  (*reg_read)(SimCpu *cpu, int idx, uint64_t *val);
    int  (*reg_write)(SimCpu *cpu, int idx, uint64_t val);

    /* dump / 反汇编 */
    void (*dump_state)(SimCpu *cpu, FILE *out, int qemu_compat);
    void (*dump_ram)(SimCpu *cpu, const char *path);
    int  (*disasm)(SimCpu *cpu, uint64_t addr, char *buf, size_t n);

    /* 终止判定 / 返回值 ABI / 周期上限通知 */
    int  (*stop_check)(SimCpu *cpu, Sim *sim, SimStopReason *out);
    void (*on_cycle_limit)(SimCpu *cpu);
    int  (*retval)(SimCpu *cpu, uint64_t *val, int *width);

    /* 内存访问（API/加载器/测试用；空间地址按各自空间原生地址） */
    uint8_t (*read8)(SimCpu *cpu, SimSpace sp, uint32_t addr);
    void    (*write8)(SimCpu *cpu, SimSpace sp, uint32_t addr, uint8_t v);
    int     (*read_mem)(SimCpu *cpu, SimSpace sp, uint32_t addr, void *buf, size_t n);
    int     (*write_mem)(SimCpu *cpu, SimSpace sp, uint32_t addr, const void *buf, size_t n);

    /* 固件地址映射：linear(HEX 记录地址) → (space, addr)；返回 0 表示忽略 */
    int  (*map_load_addr)(SimCpu *cpu, uint32_t linear, int base_seen,
                          SimSpace *sp, uint32_t *addr);
    void (*set_code_range)(SimCpu *cpu, uint32_t lo, uint32_t hi);
} SimArchOps;

struct SimArchDesc {
    const char *name;
    const SimArchOps *ops;
};

/* ---------------------------------------------------------------- */
/* 机器/SoC 描述                                                    */
/* ---------------------------------------------------------------- */

struct SimMachineDesc {
    const char *name;
    const char *arch_name;
    void (*build)(SimMachine *m);
    void (*reset)(SimMachine *m);
    void (*tick)(SimMachine *m, uint32_t cycles);
    void (*destroy)(SimMachine *m);
};

struct SimMachine {
    Sim *sim;
    const SimMachineDesc *desc;
    void *state;
    SimDevice **devices;
    int device_count;
    int device_cap;
    int has_device_tick;    /* 是否有设备实现了 tick 回调 */
};

/* ---------------------------------------------------------------- */
/* 运行状态与公共 C API                                             */
/* ---------------------------------------------------------------- */

typedef struct {
    uint64_t cycles;
    uint64_t icount;
    uint64_t pc;
    SimStopReason stop;
} SimRunState;

/* 架构/机器发现（由 sim/arch/registry.c 提供注册表） */
const SimArchDesc *sim_find_arch(const char *name);
const SimMachineDesc *sim_find_machine(const char *name, const char *arch_name);

/* 生命周期 */
Sim *sim_new(const char *arch_name, const char *machine_name);
void sim_free(Sim *s);
void sim_reset(Sim *s);

/* 固件加载：HEX / 裸 bin / ELF / 自动识别（按文件头） */
int sim_load_hex(Sim *s, const char *path);
int sim_load_bin(Sim *s, const char *path, uint32_t addr);
int sim_load_elf(Sim *s, const char *path);
int sim_load_firmware(Sim *s, const char *path);

/* 执行 */
int sim_step(Sim *s);                       /* 1 = 继续运行，0 = 已停机 */
int sim_run(Sim *s, uint64_t max_cycles, uint64_t max_steps);
SimStopReason sim_run_ex(Sim *s, uint64_t max_cycles, uint64_t max_steps,
                         uint64_t dump_every, FILE *logf);

/* 状态查询 */
int sim_set_pc(Sim *s, uint64_t pc);
int sim_in_run_loop(const Sim *s);
uint64_t sim_cycles(const Sim *s);
uint64_t sim_icount(const Sim *s);
uint64_t sim_pc(const Sim *s);
SimStopReason sim_stop_reason(const Sim *s);
void sim_run_state(const Sim *s, SimRunState *out);
const char *sim_arch_name(const Sim *s);
const char *sim_machine_name(const Sim *s);
SimCpu *sim_cpu(Sim *s);                    /* 供架构专属 CLI/调试使用（过渡） */
Sim *sim_machine_sim(SimMachine *m);
SimBus *sim_bus(Sim *s);

/* 返回值（按架构 ABI；width 输出字节宽度 1/2/4/8） */
int sim_retval(Sim *s, uint64_t *val, int *width);

/* 内存/状态访问 */
uint8_t sim_read8(Sim *s, SimSpace sp, uint32_t addr);
void    sim_write8(Sim *s, SimSpace sp, uint32_t addr, uint8_t v);
int     sim_read_mem(Sim *s, SimSpace sp, uint32_t addr, void *buf, size_t n);
int     sim_write_mem(Sim *s, SimSpace sp, uint32_t addr, const void *buf, size_t n);

/* dump/trace */
void sim_dump_state(Sim *s, FILE *out, int qemu_compat);
/* 打印一行跑完状态: arch=.. machine=.. pc=.. cycles=.. icount=.. stop=.. (--run-state) */
void sim_print_run_state(const Sim *s, FILE *out);
void sim_dump_ram(Sim *s, const char *path);

#ifdef __cplusplus
}
#endif

#endif /* SIM_H */
