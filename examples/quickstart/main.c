/* quickstart — 8051 / MCS-251 通用示例
 *
 * 演示: SFR 端口读写、sbit 位操作、局部数组与循环、函数调用与返回值。
 * 编译: c251cc @c251.list  /  c51cc @c51.list  (见 README.md)
 * 期望: main 返回 92 (0x5C), 且 P0 = 0x5C、P1.0 = 1。
 */
typedef unsigned char u8;

sfr P0 = 0x80;      /* 端口 0: 输出累加结果 */
sfr P1 = 0x90;      /* 端口 1 */
sbit LED = P1^0;    /* 位寻址引脚: 点亮 */

static int sum_to(int n)
{
    int i;
    int s = 0;
    for (i = 1; i <= n; i = i + 1)
        s = s + i;
    return s;
}

int main(void)
{
    u8 buf[8];
    int i;
    int total = 0;

    for (i = 0; i < 8; i = i + 1)
        buf[i] = (u8)(i * 3 + 1);           /* 1,4,7,10,13,16,19,22 */
    for (i = 0; i < 8; i = i + 1)
        total = total + buf[i];             /* 92 */

    P0 = (u8)total;
    LED = 1;
    if (P0 != (u8)total) return 1;
    if (LED != 1) return 2;
    if (sum_to(4) != 10) return 3;
    return total;                           /* 92 */
}
