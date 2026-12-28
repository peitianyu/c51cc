/* 115_long_vshift: 变量移位量 (32 位 & 16 位) — Keil 写法 A 计数循环 (硬件测试, 返回 0=通过)
 * 覆盖: long/int/unsigned 变量移位量; 移位量 >= 32 饱和 (逻辑/左移 → 0, 算术右移 → 符号位);
 *       含 int 16 位变量移位。 */
long out[8];
int iout[8];

long lsh(long a, int n) { return a << n; }
long lshu(unsigned long a, int n) { return a >> n; }
long lshr(long a, int n) { return a >> n; }
int sh16(int a, int n) { return a << n; }
int shr16(int a, int n) { return a >> n; }
unsigned int shru16(unsigned int a, int n) { return a >> n; }

int main(void) {
    out[0] = lsh(1L, 16);          /* 0x10000 */
    if (out[0] != 0x10000L) return 1;
    out[1] = lshu(0x80000000UL, 31); /* 1 */
    if (out[1] != 1L) return 2;
    out[2] = lshr(-16L, 2);        /* -4 */
    if (out[2] != -4L) return 3;
    out[3] = lshr(0x12345678L, 8); /* 0x00123456 */
    if (out[3] != 0x00123456L) return 4;
    out[4] = lsh(1L, 32);          /* 0 (移出) */
    if (out[4] != 0L) return 5;
    out[5] = lshu(0x80000000UL, 32); /* 0 */
    if (out[5] != 0L) return 6;
    out[6] = lshr(-8L, 40);        /* -1 (饱和) */
    if (out[6] != -1L) return 7;
    iout[0] = sh16(1, 4);          /* 16 */
    if (iout[0] != 16) return 8;
    iout[1] = shr16(-8, 1);        /* -4 */
    if (iout[1] != -4) return 9;
    iout[2] = shru16(0x8000, 15);  /* 1 */
    if (iout[2] != 1) return 10;
    iout[3] = sh16(1, 16);         /* 0 */
    if (iout[3] != 0) return 11;
    return 0;
}
