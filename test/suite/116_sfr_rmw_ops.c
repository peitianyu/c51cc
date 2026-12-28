/* 116_sfr_rmw_ops: SFR 读改写/复合赋值/* 硬件测试, 返回 0=通过 */
typedef unsigned char u8;
sfr P1 = 0x90; sfr P2 = 0xA0; sfr P3 = 0xB0;
sbit P1_0 = P1 ^ 0; sbit P1_3 = P1 ^ 3; sbit P2_7 = P2 ^ 7;
int main(void) {
    P1 = 0x55;
    P1 |= 0x0A;  if (P1 != 0x5F) return 1;
    P1 &= 0xF0;  if (P1 != 0x50) return 2;
    P1 ^= 0xFF;  if (P1 != 0xAF) return 3;
    P2 = 0; P2_7 = 1;  if (P2 != 0x80) return 4;
    P2_7 = 0;          if (P2 != 0x00) return 5;
    P1 = 0; P1_0 = 1; P1_3 = 1;  if ((P1 & 0x09) != 0x09) return 6;
    P1_0 = 0;                    if ((P1 & 0x09) != 0x08) return 7;
    P3 = 0x12; P3 += 0x34;       if (P3 != 0x46) return 8;
    P3 -= 0x06;                  if (P3 != 0x40) return 9;
    return 0;
}
/* EXPECT 0 */
