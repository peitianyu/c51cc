/* uart16550.c — 最小 NS16550 UART 设备 */
#include "uart16550.h"
#include <string.h>

static int rx_empty(const SimUart16550 *u) { return u->rx_head == u->rx_tail; }

static void rx_push(SimUart16550 *u, uint8_t ch)
{
    int next = (u->rx_tail + 1) % (int)sizeof(u->rx);
    if (next == u->rx_head) return;   /* full: drop */
    u->rx[u->rx_tail] = ch;
    u->rx_tail = next;
    u->lsr |= 0x01;
}

static uint8_t rx_pop(SimUart16550 *u)
{
    if (rx_empty(u)) return 0;
    uint8_t ch = u->rx[u->rx_head];
    u->rx_head = (u->rx_head + 1) % (int)sizeof(u->rx);
    if (rx_empty(u)) u->lsr &= (uint8_t)~0x01;
    return ch;
}

void sim_uart16550_reset(SimUart16550 *u)
{
    if (!u) return;
    u->ier = u->lcr = u->mcr = u->scr = u->dll = u->dlm = 0;
    u->lsr = 0x60;      /* THRE | TEMT */
    u->rx_head = u->rx_tail = 0;
}

uint64_t sim_uart16550_read(void *owner, SimCpu *cpu, uint64_t addr, int width)
{
    SimUart16550 *u = (SimUart16550 *)owner;
    (void)cpu;
    if (!u || width != 1 || addr < u->base) return 0;
    uint64_t off = addr - u->base;
    if (off >= SIM_UART16550_SIZE) return 0;
    int dlab = (u->lcr & 0x80) != 0;
    switch (off) {
    case 0x00: return dlab ? u->dll : rx_pop(u);          /* RBR / DLL */
    case 0x04: return dlab ? u->dlm : u->ier;             /* IER / DLM */
    case 0x08: return (rx_empty(u) ? 0x01 : 0x04);        /* IIR */
    case 0x0C: return u->lcr;
    case 0x10: return u->mcr;
    case 0x14: return u->lsr;
    case 0x18: return 0;                                  /* MSR */
    case 0x1C: return u->scr;
    default:   return 0;
    }
}

void sim_uart16550_write(void *owner, SimCpu *cpu, uint64_t addr, uint64_t val, int width)
{
    SimUart16550 *u = (SimUart16550 *)owner;
    (void)cpu;
    if (!u || width != 1 || addr < u->base) return;
    uint64_t off = addr - u->base;
    if (off >= SIM_UART16550_SIZE) return;
    uint8_t v = (uint8_t)(val & 0xFF);
    int dlab = (u->lcr & 0x80) != 0;
    switch (off) {
    case 0x00:  /* THR / DLL */
        if (dlab) { u->dll = v; break; }
        if (u->mcr & 0x10) rx_push(u, v);                 /* loopback */
        else if (u->out) { fputc(v, u->out); fflush(u->out); }
        u->lsr |= 0x60;
        break;
    case 0x04:
        if (dlab) u->dlm = v;
        else      u->ier = v;
        break;
    case 0x08:  /* FCR */
        u->rx_head = u->rx_tail = 0;
        u->lsr &= (uint8_t)~0x01;
        u->lsr |= 0x60;
        break;
    case 0x0C: u->lcr = v; break;
    case 0x10: u->mcr = v; break;
    case 0x1C: u->scr = v; break;
    default: break;
    }
}

static int dev_reset(SimDevice *dev, Sim *sim)
{
    (void)sim;
    sim_uart16550_reset((SimUart16550 *)dev->state);
    return 0;
}

static void dev_set_serial(SimDevice *dev, FILE *out)
{
    ((SimUart16550 *)dev->state)->out = out;
}

void sim_uart16550_init(SimUart16550 *u, uint64_t base, FILE *out)
{
    memset(u, 0, sizeof(*u));
    u->base = base;
    u->out = out;
    u->lsr = 0x60;
    u->dev.name = "uart16550";
    u->dev.state = u;
    u->dev.reset = dev_reset;
    u->dev.set_serial = dev_set_serial;
}
