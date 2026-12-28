/* 114_long_keil_abi: 按 Keil C251 golden 实测的 long ABI/编码 (硬件测试, 返回 0=通过)
 * 覆盖 (对照 .tmp/keil_src/g2..g5 + docs/keil-c251-long-golden.md):
 *  - long 形参 DR4/DR0; 第 3+ 个 long 形参经 ?fn?BYTE 内存参数区 (偏移=声明序字节和)
 *  - 4/5 个 long 形参 (f4/f5); int+long 混合形参 (h1: d@+8 e@+12; h2: b@+6 c@+10)
 *  - 32 位运算: Keil 验证序列 (ADD DRk 移位 / 2×16 位逻辑 / SUB DRk 取负 / 比较)
 *  - int<->long 转换 (符号扩展 / 截断) */
long out[24];
unsigned long uout[8];
long garr[4];

long f4(long a, long b, long c, long d) {
    long i, t;
    t = a + b;
    for (i = 0; i < 1; i = i + 1) t = t + 0;   /* 循环 → 不自动内联 (覆盖真实 ABI) */
    t = t + c;
    t = t + d;
    return t;
}

long f5(long a, long b, long c, long d, long e) {
    long i, t;
    t = a + b;
    for (i = 0; i < 1; i = i + 1) t = t + 0;
    t = t + c;
    t = t + d;
    t = t + e;
    return t;
}

long h1(int a, int b, long c, long d, long e) {   /* c→DR0, d@?h1?BYTE+8, e@+12 */
    long i, t;
    t = a + b;
    for (i = 0; i < 1; i = i + 1) t = t + 0;
    t = t + c;
    t = t + d;
    t = t + e;
    return t;
}

long h2(long a, int n, long b, long c) {          /* a→DR4, n→WR2, b@+6, c@+10 */
    long i, t;
    t = a + b;
    for (i = 0; i < 1; i = i + 1) t = t + 0;
    t = t + c;
    t = t + n;
    return t;
}

void ops(long a, long b) {
    out[0] = a + b;
    out[1] = a - b;
    out[2] = a * b;
    out[3] = a / b;
    out[4] = a % b;
    out[5] = a << 4;
    out[6] = a >> 4;
    out[7] = a & b;
    out[8] = a | b;
    out[9] = a ^ b;
    out[10] = -a;
    out[11] = ~a;
    out[12] = (a < b) ? a : b;
    out[13] = (a == b) ? 1L : 0L;
}

void uops(unsigned long a, unsigned long b) {
    uout[0] = a / b;
    uout[1] = a % b;
    uout[2] = a >> 4;
    uout[3] = a << 4;
}

long conv(int i) {
    long a;
    int b;
    a = i;                     /* int → long 符号扩展 */
    b = (int)out[0];           /* long → int 截断 */
    return a + b;
}

int main(void) {
    if (f4(1L, 2L, 3L, 4L) != 10L) return 1;
    if (f5(1L, 2L, 3L, 4L, 5L) != 15L) return 2;
    if (h1(1, 2, 3L, 4L, 5L) != 15L) return 3;
    if (h2(1L, 2, 3L, 4L) != 10L) return 4;

    ops(100000L, 300L);
    if (out[0] != 100300L) return 5;
    if (out[1] != 99700L) return 6;
    if (out[2] != 30000000L) return 7;
    if (out[3] != 333L) return 8;
    if (out[4] != 100L) return 9;
    if (out[5] != 1600000L) return 10;
    if (out[6] != 6250L) return 11;
    if (out[7] != 32L) return 12;
    if (out[8] != 100268L) return 13;
    if (out[9] != 100236L) return 14;
    if (out[10] != -100000L) return 15;
    if (out[11] != -100001L) return 16;
    if (out[12] != 300L) return 17;
    if (out[13] != 0L) return 18;

    uops(100000UL, 300UL);
    if (uout[0] != 333UL) return 19;
    if (uout[1] != 100UL) return 20;
    if (uout[2] != 6250UL) return 21;
    if (uout[3] != 1600000UL) return 22;
    uops(0x80000000UL, 2UL);
    if (uout[0] != 0x40000000UL) return 23;
    if (uout[1] != 0UL) return 24;
    if (uout[2] != 0x08000000UL) return 25;
    if (uout[3] != 0UL) return 26;

    if (conv(-5) != -5L + (long)(int)out[0]) return 27;
    if (conv(300) != 300L + (long)(int)out[0]) return 28;

    if ((-8L >> 1) != -4L) return 29;
    if ((-16L >> 2) != -4L) return 30;
    return 0;
}
