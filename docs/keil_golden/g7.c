/* Keil C251 golden 7: DRk,#data16 的 0data16 / 1data16 形态 (高位 0 / 0xFFFF?) */
long out[12];
void f(long a) {
    out[0] = a + (-1L);
    out[1] = a - (-2L);
    out[2] = a & 0xFFFF0000L;
    out[3] = a | 0x80000000L;
    out[4] = a ^ 0xFFFF0000L;
    out[5] = a == (-1L);
    out[6] = a < (-5L);
    out[7] = a - 0x10000L;
    out[8] = a + 0x7FFF0000L;
    out[9] = a & (-256L);
    out[10] = a | (-65536L);
    out[11] = a ^ (-1L);
}
int main(void) { f(out[0]); return 0; }
