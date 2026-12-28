/* Keil C251 golden 2: 各 32 位运算 / 比较 / 数组 / 4 个 long 形参 */
long out[24];
unsigned long uout[8];
long garr[8];

long f4(long a, long b, long c, long d) {
    long t;
    t = a + b;
    t = t + c;
    t = t + d;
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

long arr_test(int i, long v) {
    garr[i] = v;
    return garr[i + 1];
}

int main(void) {
    ops(out[0], out[1]);
    uops(uout[0], uout[1]);
    out[2] = f4(1L, 2L, 3L, 4L);
    out[3] = arr_test(1, 5L);
    return 0;
}
