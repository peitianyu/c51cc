/* 120_switch_dense: 密集 switch 分派 (硬件/软件通用) */
typedef unsigned char u8;
typedef unsigned int u16;
static u16 sw(int x) {
    switch (x) {
    case 0: return 10;
    case 1: return 21;
    case 2: return 32;
    case 3: return 43;
    case 4: return 54;
    case 5: return 65;
    case 6: return 76;
    case 7: return 87;
    default: return 99;
    }
}
int main(void) {
    u8 i;
    u16 s = 0;
    for (i = 0; i < 8; i++) s += sw(i);
    if (s != (10+21+32+43+54+65+76+87)) return 1;  /* 388 */
    if (sw(9) != 99) return 2;
    if (sw(3) != 43) return 3;
    if (sw((int)7) != 87) return 4;
    return 0;
}
/* EXPECT 0 */
