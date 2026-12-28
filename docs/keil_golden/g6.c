/* Keil C251 golden 6: long 与小常量运算 / 与常量比较 / 常量逻辑 */
long out[16];
void f(long a) {
    out[0] = a + 1L;
    out[1] = a - 1L;
    out[2] = a * 2L;
    out[3] = a + 100000L;
    out[4] = a == 0L;
    out[5] = a != 0L;
    out[6] = a < 1000L;
    out[7] = a == 300L;
    out[8] = a & 0xFFL;
    out[9] = a | 0x100L;
    out[10] = a ^ 7L;
    out[11] = a << 1;
    out[12] = a >> 1;
    out[13] = (a < 0L) ? 1L : 0L;
    out[14] = a >= 256L;
    out[15] = -a;
}
int main(void) { f(out[0]); return 0; }
