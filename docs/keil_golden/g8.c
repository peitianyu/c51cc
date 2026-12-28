/* Keil C251 golden 8: SUB/ORL/ANL/XRL DRk,#data16 形态 */
long out[8];
void f(long a) {
    out[0] = a - 1000L;
    out[1] = a + 1000L;
    out[2] = a | 0x1234L;
    out[3] = a & 0x1234L;
    out[4] = a ^ 0x1234L;
    out[5] = a - 0x12345L;
    out[6] = a + 0x12345L;
    out[7] = a | 0x12345L;
}
int main(void) { f(out[0]); return 0; }
