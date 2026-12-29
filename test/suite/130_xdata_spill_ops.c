/* 130_xdata_spill_ops: IRAM 饱和后溢出槽/局部数组降级 XDATA 的运算路径 */
unsigned char pad[60];
int work(int n) {
    int a = n + 1, b = n + 2, c = n + 3, d = n + 4;
    int e = a + b, f = c + d, g = a ^ d, h = b | c;
    int m = (e < f) ? e : f;
    unsigned char loc[8];
    int i;
    long l;
    for (i = 0; i < 8; i++) loc[i] = (unsigned char)(a + i);
    l = (long)m * 3L + (long)g + (long)loc[5];
    if (l > 0x7FFFFFFFL) return -1;
    return (int)(l & 0xFFFF) + h;
}
int main(void) {
    int i;
    for (i = 0; i < 60; i++) pad[i] = (unsigned char)i;
    /* n=10: e=23, f=27, m=23; g=11^14=5; loc[5]=16;
       l=23*3+5+16=90; h=12|13=13; result=103 */
    if (work(10) != 103) return 1;
    if (pad[59] != 59) return 2;
    return 0;
}
/* EXPECT 0 */
