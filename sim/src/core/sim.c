/* sim.c — 公共仿真内核：Sim 生命周期、执行循环、状态/内存 API
 *
 * 不含任何具体架构语义：所有 ISA 行为经 SimArchOps 分派，机器/外设经
 * SimMachineDesc 绑定。依赖方向：arch/soc → core，core 不依赖具体 arch。
 */
#include "sim_internal.h"
#include <stdlib.h>
#include <string.h>

const SimArchOps *sim_ops(const Sim *s)
{
    return (s && s->arch) ? s->arch->ops : NULL;
}

Sim *sim_new(const char *arch_name, const char *machine_name)
{
    const SimArchDesc *ad = sim_find_arch(arch_name);
    if (!ad || !ad->ops) return NULL;
    const SimMachineDesc *md = sim_find_machine(machine_name, ad->name);

    Sim *s = calloc(1, sizeof(*s));
    if (!s) return NULL;
    s->arch = ad;
    s->machine = md;
    s->stop = SIM_STOP_NONE;
    sim_bus_init(&s->bus);

    const SimArchOps *ops = ad->ops;
    size_t sz = ops->state_size ? ops->state_size : sizeof(void *);
    s->cpu = calloc(1, sz);
    if (!s->cpu) {
        free(s);
        return NULL;
    }
    s->mach.sim = s;
    s->mach.desc = md;
    s->mach.state = NULL;
    s->mach.devices = NULL;
    s->mach.device_count = 0;
    s->mach.device_cap = 0;

    if (ops->init && ops->init(s->cpu, s) != 0) {
        sim_free(s);
        return NULL;
    }
    /* 先让机器 build 注册设备 (可访问 sim_cpu)，再 reset 架构/机器/设备 */
    if (md && md->build) md->build(&s->mach);
    if (ops->reset) ops->reset(s->cpu);
    if (md && md->reset) md->reset(&s->mach);
    sim_machine_reset_devices(&s->mach);
    return s;
}

void sim_free(Sim *s)
{
    if (!s) return;
    const SimArchOps *ops = sim_ops(s);
    if (s->machine && s->machine->destroy) s->machine->destroy(&s->mach);
    free(s->mach.devices);
    if (ops && ops->destroy) ops->destroy(s->cpu);
    free(s->cpu);
    sim_bus_free(&s->bus);
    free(s);
}

void sim_reset(Sim *s)
{
    if (!s) return;
    const SimArchOps *ops = sim_ops(s);
    s->cycles = 0;
    s->icount = 0;
    s->stop = SIM_STOP_NONE;
    if (ops && ops->reset) ops->reset(s->cpu);
    if (s->machine && s->machine->reset) s->machine->reset(&s->mach);
    sim_machine_reset_devices(&s->mach);
}

int sim_step(Sim *s)
{
    if (!s || s->stop != SIM_STOP_NONE) return 0;
    const SimArchOps *ops = sim_ops(s);
    if (!ops || !ops->step) return 0;

    if (ops->pre_step) ops->pre_step(s->cpu, s);
    /* pre_step 可判定停机 (如 8051 SJMP $ / 非法 opcode): 在取指前停止,
     * 不计入 cycles/icount (与 sim8051.py 的 SJMP$ 检测一致)。 */
    {
        SimStopReason st0 = SIM_STOP_NONE;
        if (ops->stop_check) ops->stop_check(s->cpu, s, &st0);
        if (st0 != SIM_STOP_NONE) {
            s->stop = st0;
            return 0;
        }
    }
    ops->step(s->cpu, s);
    s->cycles++;
    s->icount++;
    if (ops->tick) ops->tick(s->cpu, s, (uint32_t)s->cycles);
    if (s->machine && s->machine->tick)
        s->machine->tick(&s->mach, (uint32_t)s->cycles);
    if (s->mach.has_device_tick)
        sim_machine_tick_devices(&s->mach, (uint32_t)s->cycles);

    SimStopReason st = SIM_STOP_NONE;
    if (ops->stop_check) ops->stop_check(s->cpu, s, &st);
    if (st != SIM_STOP_NONE) s->stop = st;
    return s->stop == SIM_STOP_NONE ? 1 : 0;
}

SimStopReason sim_run_ex(Sim *s, uint64_t max_cycles, uint64_t max_steps,
                         uint64_t dump_every, FILE *logf)
{
    if (!s) return SIM_STOP_NONE;
    const SimArchOps *ops = sim_ops(s);
    uint64_t next_dump = dump_every;

    s->in_run_loop = 1;
    while (s->cycles < max_cycles && s->icount < max_steps
           && s->stop == SIM_STOP_NONE) {
        if (!sim_step(s)) break;
        if (logf && dump_every && s->cycles >= next_dump) {
            sim_dump_state(s, logf, 1);
            next_dump += dump_every;
        }
    }
    s->in_run_loop = 0;

    /* 与旧 run_loop 一致：达到 cycle 上限且未 escaped 时标记 hit_cycle_limit；
     * restarts 恰好发生在最后一周期时旧逻辑同样会置位 (exit code 2)。 */
    if (ops && ops->on_cycle_limit && s->stop != SIM_STOP_ESCAPED
        && s->cycles >= max_cycles) {
        ops->on_cycle_limit(s->cpu);
        if (s->stop == SIM_STOP_NONE) s->stop = SIM_STOP_CYCLE_LIMIT;
    } else if (s->stop == SIM_STOP_NONE && s->icount >= max_steps) {
        s->stop = SIM_STOP_STEP_LIMIT;
    }
    return s->stop;
}

int sim_run(Sim *s, uint64_t max_cycles, uint64_t max_steps)
{
    return (int)sim_run_ex(s, max_cycles, max_steps, 0, NULL);
}

/* ---------------------------------------------------------------- */
/* 状态查询                                                         */
/* ---------------------------------------------------------------- */

uint64_t sim_cycles(const Sim *s) { return s ? s->cycles : 0; }
int sim_in_run_loop(const Sim *s) { return s ? s->in_run_loop : 0; }

int sim_set_pc(Sim *s, uint64_t pc)
{
    if (!s) return -1;
    const SimArchOps *ops = sim_ops(s);
    if (!ops || !ops->set_pc) return -1;
    return ops->set_pc(s->cpu, pc);
}
uint64_t sim_icount(const Sim *s) { return s ? s->icount : 0; }
SimStopReason sim_stop_reason(const Sim *s)
{
    return s ? s->stop : SIM_STOP_NONE;
}

uint64_t sim_pc(const Sim *s)
{
    if (!s) return 0;
    const SimArchOps *ops = sim_ops(s);
    uint64_t pc = 0;
    if (ops && ops->get_pc) ops->get_pc(s->cpu, &pc);
    return pc;
}

void sim_run_state(const Sim *s, SimRunState *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!s) return;
    out->cycles = s->cycles;
    out->icount = s->icount;
    out->pc = sim_pc(s);
    out->stop = s->stop;
}

const char *sim_arch_name(const Sim *s)
{
    return (s && s->arch) ? s->arch->name : "";
}

const char *sim_machine_name(const Sim *s)
{
    return (s && s->machine) ? s->machine->name : "";
}

SimCpu *sim_cpu(Sim *s) { return s ? s->cpu : NULL; }
Sim *sim_machine_sim(SimMachine *m) { return m ? m->sim : NULL; }
SimBus *sim_bus(Sim *s) { return s ? &s->bus : NULL; }

int sim_retval(Sim *s, uint64_t *val, int *width)
{
    if (!s) return -1;
    const SimArchOps *ops = sim_ops(s);
    if (!ops || !ops->retval) return -1;
    return ops->retval(s->cpu, val, width);
}

/* ---------------------------------------------------------------- */
/* 内存访问                                                         */
/* ---------------------------------------------------------------- */

uint8_t sim_read8(Sim *s, SimSpace sp, uint32_t addr)
{
    if (!s) return 0;
    const SimArchOps *ops = sim_ops(s);
    if (ops && ops->read8) return ops->read8(s->cpu, sp, addr);
    return (uint8_t)sim_bus_read(&s->bus, s->cpu, addr, 1);
}

void sim_write8(Sim *s, SimSpace sp, uint32_t addr, uint8_t v)
{
    if (!s) return;
    const SimArchOps *ops = sim_ops(s);
    if (ops && ops->write8) {
        ops->write8(s->cpu, sp, addr, v);
        return;
    }
    sim_bus_write(&s->bus, s->cpu, addr, v, 1);
}

int sim_read_mem(Sim *s, SimSpace sp, uint32_t addr, void *buf, size_t n)
{
    if (!s || !buf) return -1;
    const SimArchOps *ops = sim_ops(s);
    if (ops && ops->read_mem) return ops->read_mem(s->cpu, sp, addr, buf, n);
    uint8_t *p = (uint8_t *)buf;
    for (size_t i = 0; i < n; i++)
        p[i] = sim_read8(s, sp, addr + (uint32_t)i);
    return 0;
}

int sim_write_mem(Sim *s, SimSpace sp, uint32_t addr, const void *buf, size_t n)
{
    if (!s || !buf) return -1;
    const SimArchOps *ops = sim_ops(s);
    if (ops && ops->write_mem) return ops->write_mem(s->cpu, sp, addr, buf, n);
    const uint8_t *p = (const uint8_t *)buf;
    for (size_t i = 0; i < n; i++)
        sim_write8(s, sp, addr + (uint32_t)i, p[i]);
    return 0;
}

void sim_dump_state(Sim *s, FILE *out, int qemu_compat)
{
    if (!s || !out) return;
    const SimArchOps *ops = sim_ops(s);
    if (ops && ops->dump_state) ops->dump_state(s->cpu, out, qemu_compat);
}

void sim_dump_ram(Sim *s, const char *path)
{
    if (!s || !path) return;
    const SimArchOps *ops = sim_ops(s);
    if (ops && ops->dump_ram) ops->dump_ram(s->cpu, path);
}
