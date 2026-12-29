/* plain8051_machine.c — 最小 8051 机器描述 */
#include "sim.h"

const SimMachineDesc sim_machine_plain8051 = {
    .name = "plain8051",
    .arch_name = "8051",
    .build = NULL,
    .reset = NULL,
    .tick = NULL,
};
