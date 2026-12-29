/* 126_signed_divmod: 有符号 16/32 位除法/取模 (负数/INT_MIN; ?C?SIDIV16 路径) */
int main(void) {
    volatile int a, b;
    volatile long la, lb;
    int mn;
    int q, r;

    a = 7; b = -1000;
    if (a / b != 0 || a % b != 7) return 1;
    a = -7; b = 3;
    if (a / b != -2 || a % b != -1) return 2;
    a = 7; b = -3;
    if (a / b != -2 || a % b != 1) return 3;
    a = -7; b = -3;
    if (a / b != 2 || a % b != -1) return 4;
    a = -1000; b = 2;
    if (a / b != -500 || a % b != 0) return 5;
    a = 2; b = -32767;
    if (a / b != 0 || a % b != 2) return 6;

    /* INT_MIN 边界 (避免 INT_MIN / -1 UB) */
    a = -32768;
    b = 2;
    if (a / b != -16384 || a % b != 0) return 7;
    b = 3;
    if (a / b != -10922 || a % b != -2) return 8;
    b = -32768;
    if (a / b != 1 || a % b != 0) return 9;

    /* 32 位有符号除法/取模 */
    la = -1000000L; lb = 7L;
    if (la / lb != -142857L || la % lb != -1L) return 12;
    la = 1000000L; lb = -7L;
    if (la / lb != -142857L || la % lb != 1L) return 13;
    la = -1000000L; lb = -7L;
    if (la / lb != 142857L || la % lb != -1L) return 14;
    /* 有符号除 2^k 常量: 负值向零截断 */
    a = -17; if (a / 16 != -1) return 15;
    a = 17;  if (a / 16 != 1) return 16;
    a = -32767; if (a / 2 != -16383) return 17;
    a = -16; if (a / 16 != -1) return 18;
    a = 0;   if (a / 16 != 0) return 19;
    return 0;
}
/* EXPECT 0 */
