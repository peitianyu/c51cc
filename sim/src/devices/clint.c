/* clint.c — RISC-V CLINT 设备 */
#include "clint.h"
#include <string.h>

void sim_clint_reset(SimClint *c)
{
    if (!c) return;
    c->mtime = 0;
    c->mtimecmp = 0;
    c->msip = 0;
    if (c->mip) *c->mip &= ~(1u << 7);
}

void sim_clint_tick(SimClint *c)
{
    if (!c) return;
    c->mtime++;
    if (c->mip) {
        if (c->mtime >= c->mtimecmp) *c->mip |= (1u << 7);
        else                         *c->mip &= ~(1u << 7);
        if (c->msip & 1) *c->mip |= (1u << 3);
        else             *c->mip &= ~(1u << 3);
    }
}

static uint64_t clint_load(const SimClint *c, uint64_t off, int width)
{
    uint64_t v = 0;
    if (off >= 0x4000 && off < 0x4008) {
        int lane = (int)(off - 0x4000);
        for (int i = 0; i < width && lane + i < 8; i++)
            v |= ((c->mtimecmp >> (8 * (lane + i))) & 0xFF) << (8 * i);
        return v;
    }
    if (off >= 0xBFF8 && off < 0xC000) {
        int lane = (int)(off - 0xBFF8);
        for (int i = 0; i < width && lane + i < 8; i++)
            v |= ((c->mtime >> (8 * (lane + i))) & 0xFF) << (8 * i);
        return v;
    }
    if (off == 0x0000)
        return c->msip & 0xFF;
    return 0;
}

uint64_t sim_clint_read(void *owner, SimCpu *cpu, uint64_t addr, int width)
{
    SimClint *c = (SimClint *)owner;
    (void)cpu;
    if (!c || width <= 0 || width > 8) return 0;
    if (addr < c->base) return 0;
    uint64_t off = addr - c->base;
    if (off + (uint64_t)width > SIM_CLINT_SIZE) return 0;
    return clint_load(c, off, width);
}

void sim_clint_write(void *owner, SimCpu *cpu, uint64_t addr, uint64_t val, int width)
{
    SimClint *c = (SimClint *)owner;
    (void)cpu;
    if (!c || width <= 0 || width > 8) return;
    if (addr < c->base) return;
    uint64_t off = addr - c->base;
    if (off + (uint64_t)width > SIM_CLINT_SIZE) return;
    if (off >= 0x4000 && off < 0x4008) {
        int lane = (int)(off - 0x4000);
        for (int i = 0; i < width && lane + i < 8; i++) {
            uint64_t sh = 8u * (unsigned)(lane + i);
            c->mtimecmp = (c->mtimecmp & ~(0xFFull << sh))
                        | (((val >> (8 * i)) & 0xFFull) << sh);
        }
        return;
    }
    if (off >= 0xBFF8 && off < 0xC000) {
        int lane = (int)(off - 0xBFF8);
        for (int i = 0; i < width && lane + i < 8; i++) {
            uint64_t sh = 8u * (unsigned)(lane + i);
            c->mtime = (c->mtime & ~(0xFFull << sh))
                     | (((val >> (8 * i)) & 0xFFull) << sh);
        }
        return;
    }
    if (off == 0x0000) c->msip = (uint32_t)(val & 1);
}

static int dev_reset(SimDevice *dev, Sim *sim)
{
    (void)sim;
    sim_clint_reset((SimClint *)dev->state);
    return 0;
}

static void dev_tick(SimDevice *dev, Sim *sim, uint32_t cycles)
{
    (void)sim;
    (void)cycles;
    sim_clint_tick((SimClint *)dev->state);
}

void sim_clint_init(SimClint *c, uint64_t base, uint32_t *mip)
{
    memset(c, 0, sizeof(*c));
    c->base = base;
    c->mip = mip;
    c->dev.name = "clint";
    c->dev.state = c;
    c->dev.reset = dev_reset;
    c->dev.tick = dev_tick;
}
