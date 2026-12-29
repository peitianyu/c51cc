/* 127_isr_long_scratch: Timer0 ISR 内 long 运算与主程序 long 运算并发
 * 覆盖: ISR 保存/恢复 long 暂存区与乘除 helper scratch, 主循环 long 运算不被中断破坏。 */
typedef unsigned char u8; typedef unsigned int u16;
sfr AUXR=0x8E; sfr TCON=0x88; sfr TMOD=0x89; sfr TL0=0x8A; sfr TH0=0x8C;
sfr IE=0xA8; sfr P_SW2=0xBA; sfr WTST=0xE9;
sbit T0x12=AUXR^7; sbit TR0=TCON^4; sbit EA=IE^7; sbit ET0=IE^1; sbit EAXFR=P_SW2^7;
volatile u8 isr_cnt = 0;
volatile long isr_res = 0;
long main_res = 0;
void isr(void) interrupt 1 {
    long a = 123456L, b = 7L;
    long q = a / b;
    long p = a * 3L;
    isr_res = q + p;          /* 17636 + 370368 = 388004 */
    isr_cnt++;
}
int main(void) {
    u8 i;
    long sum = 0;
    WTST=0; EAXFR=1; T0x12=1; TMOD=0x02; TH0=0xF0; TL0=0;
    isr_cnt=0; isr_res=0;
    ET0=1; EA=1; TR0=1;
    for (i=0; i<40; i++) {
        long x = (long)i * 1000L + 7L;
        sum = sum + x / 3L + x % 3L;
    }
    TR0=0; EA=0;
    main_res = sum;
    if (isr_cnt < 1) return 1;
    if (isr_res != 388004L) return 2;
    if (main_res != 260120L) return 3;
    return 0;
}
/* EXPECT 0 */
