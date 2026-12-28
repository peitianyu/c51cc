/* Keil C251 golden 3: 4 long 形参 / 与 0 比较 / 变量移位 / 指针 / 类型转换 */
long out[16];
long g;
long *gp;

long f4(long a, long b, long c, long d) {
    long t;
    t = a + b;
    t = t + c;
    t = t + d;
    return t;
}

long f5(long a, long b, long c, long d, long e) {
    long t;
    t = a + b;
    t = t + c;
    t = t + d;
    t = t + e;
    return t;
}

void cmp0(long a) {
    out[0] = a == 0L;
    out[1] = a != 0L;
    out[2] = a < 0L;
    if (a) out[3] = 1L;
    if (a == 0L) out[4] = 2L;
}

long shl_var(long a, int n) { return a << n; }
long shr_var(long a, int n) { return a >> n; }

long ptr_test(long *p, long v) {
    long r;
    r = *p;
    *p = v;
    gp = p;
    return r + *gp;
}

long conv(int i) {
    long a;
    int b;
    a = i;          /* int -> long (sign extend) */
    b = (int)out[0];/* long -> int (trunc) */
    return a + b;
}

int main(void) {
    out[0] = f4(1L, 2L, 3L, 4L);
    out[1] = f5(1L, 2L, 3L, 4L, 5L);
    cmp0(out[0]);
    out[5] = shl_var(out[0], 3);
    out[6] = shr_var(out[0], 3);
    out[7] = ptr_test(&g, 7L);
    out[8] = conv(9);
    return 0;
}
