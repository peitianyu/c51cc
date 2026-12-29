/* device.c — 通用设备辅助（reset/tick/read/write 分派）
 *
 * 设备模型（timer/uart/gpio/intc/...）在后续阶段从 soc.c 拆出后挂到这里；
 * 本阶段先提供稳定的公共分派函数，mcs251 仍走自身 soc.c 实现。
 */
#include "sim_internal.h"

int sim_device_reset(SimDevice *dev, Sim *sim)
{
    if (!dev || !dev->reset) return 0;
    return dev->reset(dev, sim);
}

void sim_device_tick(SimDevice *dev, Sim *sim, uint32_t cycles)
{
    if (dev && dev->tick) dev->tick(dev, sim, cycles);
}

uint64_t sim_device_read(SimDevice *dev, Sim *sim, uint64_t addr, int width)
{
    if (!dev || !dev->read) return 0;
    return dev->read(dev, sim, addr, width);
}

void sim_device_write(SimDevice *dev, Sim *sim, uint64_t addr, uint64_t val, int width)
{
    if (dev && dev->write) dev->write(dev, sim, addr, val, width);
}
