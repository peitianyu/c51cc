/* 113_long_abi: long 形参/返回值 ABI (硬件测试, 返回 0=通过)
 * 覆盖: 非内联调用下 long 形参 (本编译器 ABI: DR4/DR0/DR12) 与 long 返回值 (DR4),
 *       long + int 混合形参 (WR6 与 DR4 重叠 → 溢出到 DR0)。 */
long sink;

long add3(long a, long b, long c) {
    long i, t;
    t = 0;
    for (i = 0; i < 2; i = i + 1) t = t + a;   /* 循环 → 不自动内联 */
    sink = sink + 1L;
    return t + b + c;
}

long mix(int n, long v) {
    long i, t;
    t = n;
    for (i = 0; i < 3; i = i + 1) t = t + v;
    return t;
}

int main(void) {
    sink = 1L;
    if (add3(100000L, 200000L, 300000L) != 700000L) return 1;
    if (mix(7, 100000L) != 300007L) return 2;
    if (sink != 2L) return 3;
    if (add3(-1L, -2L, -3L) != -7L) return 4;
    if (mix(-5, -100000L) != -300005L) return 5;
    return 0;
}
