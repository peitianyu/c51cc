/* 125_long_ternary_loop: 32 位三元/复杂 long 循环/形参跨块 (硬件测试) */
long gsink;
long add3(long a, long b, long c) {
    long i, t;
    t = 0;
    for (i = 0; i < 2; i++) t = t + a;
    gsink = gsink + 1L;
    return t + b + c;
}
long mix(int n, long v) {
    long i, t;
    t = n;
    for (i = 0; i < 3; i++) t = t + v;
    return t;
}
long selmax(long a, long b) { return a > b ? a : b; }
int main(void) {
    long x = 1L << 20;
    long y;
    gsink = 1;
    if (add3(100000L, 200000L, 300000L) != 700000L) return 1;
    if (mix(7, 100000L) != 300007L) return 2;
    if (selmax(-5L, 3L) != 3L) return 3;
    if (selmax(-9L, -2L) != -2L) return 4;
    y = x ? (x + 7L) : -1L;
    if (y != 1048583L) return 5;
    return 0;
}
/* EXPECT 0 */
