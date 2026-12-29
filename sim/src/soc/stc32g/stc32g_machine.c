/* stc32g_machine.c — STC32G 机器描述
 *
 * 实例化并注册外设设备: stc32g_soc 聚合容器内的各独立设备 (EXTI/LVD、
 * Timer T0-T4、UART1-4、WDT、ADC、SPI、I2C、RTC、PWM、DMA、CMP、IAP)。
 * 注册顺序即每周期 tick 顺序 (与原 mcs251_soc_cycle 一致)。
 */
#include "sim.h"
#include "mcs251.h"
#include "stc32g_soc.h"
#include <stdlib.h>

typedef struct Stc32gState {
    Stc32gSoc soc;
} Stc32gState;

static void stc32g_build(SimMachine *m)
{
    if (!m || !m->sim) return;
    MCS251 *cpu = (MCS251 *)sim_cpu(m->sim);
    Stc32gState *st = calloc(1, sizeof(*st));
    if (!st) return;
    m->state = st;
    if (!cpu) return;
    stc32g_soc_init(&st->soc, (struct SimCpu *)cpu);
    cpu->soc = &st->soc;
    cpu->timer = &st->soc.timer;
    stc32g_soc_add_devices(m, &st->soc);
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
