/* plain8051_machine.c — 最小 8051 机器描述
 *
 * 机器负责实例化并注册外设设备 (当前: timer8051)；CPU 架构通过
 * sim_find_device(sim, "timer8051") 绑定设备并在 step 内按 sim8051 语义驱动
 * (RET 提前返回不 tick / ISR 内不 tick)。
 */
#include "sim.h"
#include "8051.h"
#include "timer8051.h"
#include <stdlib.h>

typedef struct Plain8051State {
    SimTimer8051 timer;
} Plain8051State;

static void plain8051_build(SimMachine *m)
{
    if (!m || !m->sim) return;
    MCS51 *cpu = (MCS51 *)sim_cpu(m->sim);
    Plain8051State *st = calloc(1, sizeof(*st));
    if (!st) return;
    sim_timer8051_init(&st->timer, cpu ? cpu->sfr : NULL);
    m->state = st;
    sim_machine_add_device(m, &st->timer.dev);
}

static void plain8051_destroy(SimMachine *m)
{
    if (!m) return;
    free(m->state);
    m->state = NULL;
}

const SimMachineDesc sim_machine_plain8051 = {
    .name = "plain8051",
    .arch_name = "8051",
    .build = plain8051_build,
    .reset = NULL,
    .tick = NULL,
    .destroy = plain8051_destroy,
};
