/* bus.c — 通用内存总线：Region 映射 + 读写回调
 *
 * 架构后端/机器描述用 sim_bus_add_region() 注册 RAM/ROM/MMIO 区域；
 * 未来 RISC-V 等 32/64 位平坦地址空间直接使用；8051/251 在迁移期可继续
 * 使用自身紧凑数组，逐步把特殊窗口 (SFR/XFR/far) 注册为 Region。
 */
#include "sim_internal.h"
#include <stdlib.h>
#include <string.h>

void sim_bus_init(SimBus *bus)
{
    if (!bus) return;
    bus->regions = NULL;
    bus->count = 0;
    bus->cap = 0;
}

void sim_bus_free(SimBus *bus)
{
    if (!bus) return;
    free(bus->regions);
    bus->regions = NULL;
    bus->count = 0;
    bus->cap = 0;
}

int sim_bus_add_region(SimBus *bus, const SimRegion *region)
{
    if (!bus || !region || region->size == 0) return -1;
    if (bus->count >= bus->cap) {
        int ncap = bus->cap ? bus->cap * 2 : 8;
        SimRegion *nr = realloc(bus->regions, (size_t)ncap * sizeof(*nr));
        if (!nr) return -1;
        bus->regions = nr;
        bus->cap = ncap;
    }
    bus->regions[bus->count++] = *region;
    return 0;
}

static const SimRegion *bus_find(const SimBus *bus, uint64_t addr, int width,
                                 int access)
{
    if (!bus) return NULL;
    for (int i = 0; i < bus->count; i++) {
        const SimRegion *r = &bus->regions[i];
        if (!(r->access & access)) continue;
        if (addr < r->base) continue;
        uint64_t off = addr - r->base;
        if (off + (uint64_t)(width > 0 ? width : 1) > r->size) continue;
        return r;
    }
    return NULL;
}

uint64_t sim_bus_read(SimBus *bus, SimCpu *cpu, uint64_t addr, int width)
{
    const SimRegion *r = bus_find(bus, addr, width, SIM_ACCESS_R);
    if (!r) return 0;
    if (r->read) return r->read(r->owner, cpu, addr, width);
    /* 默认 Region：owner 指向可读字节数组（无回调的 RAM/ROM） */
    if (!r->owner) return 0;
    const uint8_t *mem = (const uint8_t *)r->owner;
    uint64_t off = addr - r->base;
    uint64_t v = 0;
    if (width <= 0 || width > 8) return 0;
    /* 大端组装（251/8051 约定；RISC-V 后端可通过 read 回调覆盖为小端） */
    for (int i = 0; i < width; i++)
        v = (v << 8) | mem[off + (uint64_t)i];
    return v;
}

void sim_bus_write(SimBus *bus, SimCpu *cpu, uint64_t addr, uint64_t val, int width)
{
    const SimRegion *r = bus_find(bus, addr, width, SIM_ACCESS_W);
    if (!r) return;
    if (r->write) {
        r->write(r->owner, cpu, addr, val, width);
        return;
    }
    if (!r->owner) return;
    uint8_t *mem = (uint8_t *)r->owner;
    uint64_t off = addr - r->base;
    if (width <= 0 || width > 8) return;
    for (int i = width - 1; i >= 0; i--) {
        mem[off + (uint64_t)i] = (uint8_t)(val & 0xFF);
        val >>= 8;
    }
}
