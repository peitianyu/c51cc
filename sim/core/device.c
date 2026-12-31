/* device.c — 通用设备辅助（reset/tick/read/write 分派 + 机器设备表）
 *
 * 设备模型（timer/uart/gpio/intc/...）由 sim/devices 提供，经
 * sim_machine_add_device 挂到机器上；core 负责 reset/tick 分派，
 * 机器描述负责实例化与接线。
 */
#include "sim_internal.h"
#include <stdlib.h>
#include <string.h>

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

int sim_machine_add_device(SimMachine *m, SimDevice *dev)
{
    if (!m || !dev) return -1;
    if (m->device_count >= m->device_cap) {
        int ncap = m->device_cap ? m->device_cap * 2 : 8;
        SimDevice **nd = realloc(m->devices, (size_t)ncap * sizeof(*nd));
        if (!nd) return -1;
        m->devices = nd;
        m->device_cap = ncap;
    }
    m->devices[m->device_count++] = dev;
    if (dev->tick) m->has_device_tick = 1;
    return 0;
}

SimDevice *sim_machine_find_device(SimMachine *m, const char *name)
{
    if (!m || !name) return NULL;
    for (int i = 0; i < m->device_count; i++) {
        SimDevice *d = m->devices[i];
        if (d && d->name && strcmp(d->name, name) == 0) return d;
    }
    return NULL;
}

SimDevice *sim_find_device(Sim *s, const char *name)
{
    if (!s) return NULL;
    return sim_machine_find_device(&s->mach, name);
}

int sim_machine_reset_devices(SimMachine *m)
{
    if (!m) return 0;
    int rc = 0;
    for (int i = 0; i < m->device_count; i++)
        if (sim_device_reset(m->devices[i], m->sim) != 0) rc = -1;
    return rc;
}

void sim_machine_tick_devices(SimMachine *m, uint32_t cycles)
{
    if (!m) return;
    for (int i = 0; i < m->device_count; i++)
        sim_device_tick(m->devices[i], m->sim, cycles);
}

int sim_set_serial(Sim *s, FILE *out)
{
    if (!s) return -1;
    int n = 0;
    for (int i = 0; i < s->mach.device_count; i++) {
        SimDevice *d = s->mach.devices[i];
        if (d && d->set_serial) { d->set_serial(d, out); n++; }
    }
    return n;
}
