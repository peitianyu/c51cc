/* stc32g_uart.c — STC32G UART1-4 设备 (逐条对齐原 soc.c 行为) */
#include "stc32g_uart.h"
#include "stc32g_regs.h"
#include <string.h>

/* --input 注入缓冲 (main.c 填充/释放) */
uint8_t *g_rx_buf = NULL;
size_t g_rx_n = 0, g_rx_i = 0;
uint64_t g_rx_last_cy = 0;

/* UART TX TI 延迟: 模拟串行发送耗时 (真实硬件 TI 在波特率周期后置位)。
 * 需大于阻塞式发送从写 SBUF 到进入等待循环的指令周期数 (约 10-20),
 * 且足够小以免拖慢大量输出测试 (05 等 21769B × 64 ≈ 1.4M < 20M cycles)。 */
#define UART_TI_DELAY  64

static const uint8_t uart_sbuf_addr[4] = { 0x99, 0x9B, 0xAD, 0xFE };
static const uint8_t uart_con_addr[4]   = { 0x98, 0x9A, 0xAC, 0xFD };

static int uart_tx_irq_en(const SimStc32gUart *u, int uart_no)
{
    if (uart_no == 0)
        return u->sfr[0xA8 - 0x80] & IE_ES;
    if (uart_no == 1)
        return u->sfr[0xAF - 0x80] & IE2_ES2;
    if (uart_no == 2)
        return u->sfr[0xAF - 0x80] & IE2_ES3;
    return u->sfr[0xAF - 0x80] & IE2_ES4;
}

void sim_stc32g_uart_send(SimStc32gUart *u, int uart_no)
{
    if (!u || !u->sfr || uart_no < 0 || uart_no >= 4) return;
    uint8_t ch = u->sfr[uart_sbuf_addr[uart_no] - 0x80];
    if (u->serial_out && *u->serial_out)
        fputc(ch, *u->serial_out);
    /* 模拟串行发送耗时: TI 延迟置位 (真实硬件在波特率周期后置 TI)。
     * 立即置 TI 会在阻塞式发送 (while(!TI)/while(B_TX1)) 进入等待循环前
     * 触发中断 → RETI 后重设忙标志 → 死等 (03-外中断 1B bug)。
     * 输出字节立即写串口文件 (顺序正确), 仅 TI 置位延迟。 */
    u->ti_delay[uart_no] = UART_TI_DELAY;
    u->ti_con[uart_no] = uart_con_addr[uart_no];
    u->ti_bit[uart_no] = 1;
    u->ti_irq[uart_no] = uart_tx_irq_en(u, uart_no) ? 1 : 0;
}

/* RX 注入 (--input): 字节入 SBUF RX 缓冲 + RI + 中断.
 * ★ SBUF 读缓冲独立: 写 sfr[0x99] 是 TX 发送缓冲, RX 字节不能覆盖它
 * (真实 8051 SBUF 读写分离; 共享会令 ISR 读 SBUF 得到 TX 字符). */
static void uart_rx_common(SimStc32gUart *u, int uart_no, uint8_t ch)
{
    static const uint8_t ri_addr[4] = { 0x98, 0x9A, 0xAC, 0xFD };
    if (!u || !u->sfr || uart_no < 0 || uart_no >= 4) return;
    u->rx_sbuf[uart_no] = ch;
    u->sfr[ri_addr[uart_no] - 0x80] |= 0x01;
    if (u->irq_requested) *u->irq_requested = 1;
}

void sim_stc32g_uart_rx_inject(SimStc32gUart *u, int uart_no, uint8_t ch)
{
    if (!u || uart_no < 0 || uart_no >= 4) return;
    u->rx[uart_no] = ch;
    u->rx_pend[uart_no] = 1;
}

void sim_stc32g_uart_reset(SimStc32gUart *u)
{
    if (!u) return;
    memset(u->rx, 0, sizeof(u->rx));
    memset(u->rx_pend, 0, sizeof(u->rx_pend));
    memset(u->rx_sbuf, 0, sizeof(u->rx_sbuf));
    memset(u->ti_delay, 0, sizeof(u->ti_delay));
    memset(u->ti_con, 0, sizeof(u->ti_con));
    memset(u->ti_bit, 0, sizeof(u->ti_bit));
    memset(u->ti_irq, 0, sizeof(u->ti_irq));
}

void sim_stc32g_uart_tick(SimStc32gUart *u)
{
    if (!u || !u->sfr) return;

    /* UART TX: TI 延迟置位 (模拟串行发送耗时, 见 uart_tx_common) */
    for (int i = 0; i < 4; i++) {
        if (u->ti_delay[i]) {
            if (--u->ti_delay[i] == 0) {
                u->sfr[u->ti_con[i] - 0x80] |= (uint8_t)(1 << u->ti_bit[i]);
                if (u->ti_irq[i] && u->irq_requested)
                    *u->irq_requested = 1;
            }
        }
    }

    /* UART RX 注入 (排队字节) */
    for (int i = 0; i < 4; i++) {
        if (u->rx_pend[i]) {
            u->rx_pend[i] = 0;
            uart_rx_common(u, i, u->rx[i]);
        }
    }

    /* UART RX 注入 (--input): 每 800 周期注 1 字节到 UART1。
     * g_rx_last_cy 可为延迟起点 (>0), 需防无符号下溢: cycles < 起点时不注入。
     * ★ 等 UART1 使能 (EA=1 且 ES=1) 再开始注入 — 模拟真实场景 (PC 在
     *   MCU 初始化完成后才发数据)。注入过早 (TCC 编译慢, UART 配置完成晚
     *   — 09 双串口 EA=1 在 26880, 注入 20000 起) 会在 EA=0 前置位 RI,
     *   poll 忽略 (EA=0 return 0), 6 字节注入只处理最后 1 个 (09 只回显
     *   1B 根因)。 */
    if (g_rx_buf && g_rx_i < g_rx_n && u->cycles) {
        uint64_t cy = *u->cycles;
        uint8_t ie_ = u->sfr[0xA8 - 0x80];
        /* 轮询接收只需 SCON.REN=1 (无需 EA/ES 中断使能); 中断方式兼容 EA&ES */
        int uart1_ready = ((u->sfr[0x98 - 0x80] & 0x10) != 0)
                          || ((ie_ & IE_EA) && (ie_ & IE_ES));
        if (uart1_ready && cy >= g_rx_last_cy
            && (uint64_t)(cy - g_rx_last_cy) >= 800) {
            g_rx_last_cy = cy;
            sim_stc32g_uart_rx_inject(u, 0, g_rx_buf[g_rx_i++]);
        }
    }
}

static int dev_reset(SimDevice *dev, Sim *sim)
{
    (void)sim;
    sim_stc32g_uart_reset((SimStc32gUart *)dev->state);
    return 0;
}

static void dev_tick(SimDevice *dev, Sim *sim, uint32_t cycles)
{
    (void)sim;
    (void)cycles;
    sim_stc32g_uart_tick((SimStc32gUart *)dev->state);
}

void sim_stc32g_uart_init(SimStc32gUart *u)
{
    memset(u, 0, sizeof(*u));
    u->dev.name = "stc32g_uart";
    u->dev.state = u;
    u->dev.reset = dev_reset;
    u->dev.tick = dev_tick;
}
