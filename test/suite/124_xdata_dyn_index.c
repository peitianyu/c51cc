/* 124_xdata_dyn_index: xdata 动态索引访问 (XDATA 独立段 + DPTR/MOVX 字节序列) */
typedef unsigned char u8;
typedef unsigned int u16;
u8 xdata xb[8];
u16 xdata xw[4];
static u8 get(u8 i) { return xb[i]; }
static void set(u8 i, u8 v) { xb[i] = v; }
int main(void) {
    u8 i;
    u16 s = 0;
    u16 t = 0;
    u8 xdata *p = xb;
    u8 sum = 0;
    u8 g = 0;
    for (i = 0; i < 8; i++) xb[i] = (u8)(i * 3 + 1);
    for (i = 0; i < 8; i++) s += xb[i];
    if (s != 92) return 1;
    for (i = 0; i < 4; i++) xw[i] = (u16)(i * 100 + 1);
    for (i = 0; i < 4; i++) t += xw[i];
    if (t != 604) return 2;
    for (i = 0; i < 8; i++) sum += p[i];
    if (sum != 92) return 3;
    for (i = 0; i < 8; i++) set(i, (u8)(i + 1));
    for (i = 0; i < 8; i++) g += get(i);
    if (g != 36) return 4;
    return 0;
}
/* EXPECT 0 */
