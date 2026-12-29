/* stc32g_machine.c — STC32G 机器描述
 *
 * 负责实例化并注册外设设备 (当前: stc32g_timer T0-T4)；其余外设仍在
 * soc.c 中，后续继续拆为 sim/devices 通用设备。
 */
#include "sim.h"
#include "mcs251.h"
#include "stc32g_timer.h"
#include <stdlib.h>

typedef struct Stc32gState {
    SimTimer32G timer;
} Stc32gState;

static void stc32g_build(SimMachine *m)
{
    if (!m || !m->sim) return;
    MCS251 *cpu = (MCS251 *)sim_cpu(m->sim);
    Stc32gState *st = calloc(1, sizeof(*st));
    if (!st) return;
    m->state = st;
    if (!cpu) return;
    sim_stc32g_timer_init(&st->timer, cpu->sfr, cpu->xfr,
                          &cpu->irq_requested, &cpu->in_isr);
    cpu->timer = &st->timer;
    sim_machine_add_device(m, &st->timer.dev);
}

static void stc32g_destroy(SimMachine *m)
{
    if (!m) return;
    free(m->state);
    m->state = NULL;
}

const SimMachineDesc sim_machine_stc32g = {
    .name = "stc32g",
    .arch_name = "mcs251",
    .build = stc32g_build,
    .reset = NULL,
    .tick = NULL,
    .destroy = stc32g_destroy,
};
