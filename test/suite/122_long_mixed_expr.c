/* 122_long_mixed_expr: 32/16/8 位混合算术/比较/移位 (硬件测试) */
typedef unsigned char u8;
typedef unsigned int u16;
typedef unsigned long u32;
typedef long i32;
static u32 scale1000(u8 k) { return (u32)k * 1000UL; }
static u32 sum_loop(void) {
    u32 s = 0;
    u8 k;
    for (k = 0; k < 10; k++) s += scale1000(k);
    return s;
}
int main(void) {
    i32 a = -5;
    u16 b = 3;
    i32 r1 = a * b;
    if (r1 != -15) return 1;
    u32 u = 0x80000000UL;
    if ((u >> 31) != 1UL) return 2;
    i32 m = 100000;
    if (m / b != 33333) return 3;
    if (m % 7 != 5) return 4;
    if ((u8)(m & 0xFF) != 160) return 5;
    if (sum_loop() != 45000UL) return 6;
    i32 neg = -1;
    if ((u32)neg != 0xFFFFFFFFUL) return 7;
    if ((i32)(u32)neg != -1) return 8;
    u16 hi = (u16)(m >> 16);
    if (hi != 1) return 9;
    return 0;
}
/* EXPECT 0 */
