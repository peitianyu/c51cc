/* quickstart — 8051 / MCS-251 通用多文件示例
 *
 * 演示: SFR 端口读写、sbit 位操作、局部数组与循环、多文件函数调用
 *       (util.c 的 sum_to) 与跨文件全局变量 (util.c 的 g_base)。
 * 编译: c251cc @c251.list  /  c51cc @c51.list  (同时编译 main.c + util.c)
 * 期望: main 返回 92 (0x5C), 且 P0 = 0x5C、P1.0 (LED) = 1。
 */
#include "util.h"

typedef unsigned char u8;

sfr P0 = 0x80;      /* 端口 0: 输出累加结果 */
sfr P1 = 0x90;      /* 端口 1 */
sbit LED = P1^0;    /* 位寻址引脚: 点亮 */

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
    if (sum_to(4) != 10) return 3;          /* 跨文件函数 (util.c) */
    if (g_base + sum_to(4) != 50) return 4; /* 跨文件全局变量 (util.c) */
    return total;                           /* 92 */
}
