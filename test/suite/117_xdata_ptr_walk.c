/* 117_xdata_ptr_walk: xdata 变量读写 + EDATA 数组动态遍历 (硬件测试) */
typedef unsigned char u8;
typedef unsigned int u16;
u8 xdata xb[4];
int main(void) {
    u8 i;
    u16 s = 0;
    xb[0] = 0x11; xb[1] = 0x22; xb[2] = 0x33; xb[3] = 0x44;
    if (xb[0] != 0x11) return 1;
    if (xb[3] != 0x44) return 2;
    xb[2] = xb[1];
    if (xb[2] != 0x22) return 3;
    u8 arr[8];
    for (i = 0; i < 8; i++) arr[i] = (u8)(i * 3 + 1);
    for (i = 0; i < 8; i++) s += arr[i];
    if (s != 92) return 4;                /* 1+4+7+10+13+16+19+22 */
    if (arr[0] != 1 || arr[7] != 22) return 5;
    arr[2] = arr[5];
    if (arr[2] != 16) return 6;
    u16 t = 0;
    for (i = 0; i < 8; i++) if (arr[i] & 1) t++;
    if (t != 3) return 7;                 /* arr[2] 改为 16 后: 1,13,19 三个奇数 */
    return 0;
}
/* EXPECT 0 */
