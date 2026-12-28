/* Keil C251 golden 5: 内存参数区偏移规则（int + long 混合, 3~5 个 long） */
long out[8];

long h1(int a, int b, long c, long d, long e) {
    long t;
    t = a;
    t = t + b;
    t = t + c;
    t = t + d;
    t = t + e;
    return t;
}

long h2(long a, int n, long b, long c) {
    long t;
    t = a + b;
    t = t + c;
    t = t + n;
    return t;
}

int main(void) {
    out[0] = h1(1, 2, 3L, 4L, 5L);
    out[1] = h2(1L, 2, 3L, 4L);
    return 0;
}
