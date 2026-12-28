/* 123_const_code_table: const/code 常量表与字符串查表 (硬件测试) */
typedef unsigned char u8;
typedef unsigned int u16;
static const u8 tab[16] = {3,1,4,1,5,9,2,6,5,3,5,8,9,7,9,3};
static const char msg[] = "C251";
int main(void) {
    u8 i;
    u16 s = 0;
    for (i = 0; i < 16; i++) s += tab[i];
    if (s != 80) return 1;
    if (msg[0] != 'C' || msg[3] != '1') return 2;
    if (tab[7] != 6) return 3;
    if (tab[15] != 3) return 4;
    u16 t = 0;
    for (i = 0; i < 16; i++) if (tab[i] >= 5) t++;
    if (t != 9) return 5;
    return 0;
}
/* EXPECT 0 */
