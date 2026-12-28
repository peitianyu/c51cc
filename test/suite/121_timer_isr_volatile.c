/* 121_timer_isr_volatile: Timer0 中断 + volatile 标志轮询 (硬件测试)
 * 覆盖: 中断进入/返回、ISR 内 16 位自增、volatile 跨中断共享、主循环等待。 */
typedef unsigned char u8;
typedef unsigned int u16;
sfr AUXR = 0x8E; sfr TCON = 0x88; sfr TMOD = 0x89;
sfr TL0 = 0x8A; sfr TH0 = 0x8C; sfr IE = 0xA8;
sfr P_SW2 = 0xBA; sfr WTST = 0xE9;
sbit T0x12 = AUXR ^ 7; sbit TR0 = TCON ^ 4;
sbit EA = IE ^ 7; sbit ET0 = IE ^ 1; sbit EAXFR = P_SW2 ^ 7;
volatile u16 g_t0 = 0;
volatile u8 g_flag = 0;
void t0_isr(void) interrupt 1 {
    g_t0++;
    if (g_t0 == 3) g_flag = 1;
}
int main(void) {
    WTST = 0; EAXFR = 1; T0x12 = 1;
    TMOD = 0x02; TH0 = 0xF0; TL0 = 0xF0;
    g_t0 = 0; g_flag = 0;
    TR0 = 1; ET0 = 1; EA = 1;
    while (!g_flag) ;
    TR0 = 0; EA = 0;
    if (g_t0 < 3) return 1;
    if (g_flag != 1) return 2;
    return 0;
}
/* EXPECT 0 */
