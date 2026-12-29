/* sim_internal.h — core 内部共享定义（不对外暴露） */
#ifndef SIM_INTERNAL_H
#define SIM_INTERNAL_H

#include "sim.h"

struct Sim {
    const SimArchDesc *arch;
    const SimMachineDesc *machine;
    SimCpu *cpu;
    SimBus bus;
    SimMachine mach;
    uint64_t cycles;
    uint64_t icount;
    SimStopReason stop;
    int in_run_loop;
};

const SimArchOps *sim_ops(const Sim *s);

#endif /* SIM_INTERNAL_H */
