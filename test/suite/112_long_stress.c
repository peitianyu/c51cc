/* 112_long_stress: long 寄存器压力与 16/32 位混合 (硬件测试, 返回 0=通过)
 * 覆盖: 多个 long 同时保活 + 反复 DIV/MOD/MUL; 32 位活值跨越 16 位有符号除法
 *       (旧实现用 R0/R1 存符号 → 与 DR0 冲突); 同函数多次 DIV/MOD (标签唯一);
 *       long 比较结果参与逻辑运算 (比较结果类型必须为 int)。 */
long ga, gb, gc, gd, ge;

int div16(int x, int y) { return x / y; }

int main(void) {
    int i;
    long p, q, r, s, t;
    ga = 100000L;
    gb = -900000L;
    gc = 300L;
    gd = 0x12345678L;
    ge = -123456789L;
    for (i = 0; i < 3; i++) {
        p = ga * gc;                 /* 30000000 */
        q = gb / gc;                 /* -3000 */
        r = ga % gc;                 /* 100 */
        s = p + q + r;               /* 29997100 */
        if (s != 29997100L) return 1;
        t = gd / 1000L;              /* 305419 */
        if (t != 305419L) return 2;
        t = gd % 1000L;              /* 896 */
        if (t != 896L) return 3;
        /* 32 位活值 (p/s) 跨越 16 位有符号除法 */
        if (div16(-1000 + i, 3) != (-1000 + i) / 3) return 4;
        if (s != 29997100L) return 5;
        if (ge / 1000L != -123456L) return 6;
        if (ge % 1000L != -789L) return 7;
        /* 32 位比较结果参与逻辑运算 */
        if (!((p > 1000L) && (q < 0L))) return 8;
        if ((p < q) || (r != 100L)) return 9;
        p = p + t;                   /* 跨迭代活值 */
        if (p != 30000896L) return 10;
    }
    return 0;
}
