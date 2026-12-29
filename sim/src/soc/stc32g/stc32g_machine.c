/* stc32g_machine.c — STC32G 机器描述
 *
 * 当前 STC32G SoC 状态仍与 MCS251 状态共置（soc.c 直接操作 MCS251 字段），
 * 因此本阶段机器描述只做绑定声明；Phase 3 拆分 sim/devices 后在此 build/tick
 * 中注册外设与中断接线。
 */
#include "sim.h"

const SimMachineDesc sim_machine_stc32g = {
    .name = "stc32g",
    .arch_name = "mcs251",
    .build = NULL,
    .reset = NULL,
    .tick = NULL,
};
