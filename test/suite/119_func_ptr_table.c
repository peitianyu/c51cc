/* 119_func_ptr_table: 函数指针数组分派 (硬件/软件通用) */
typedef unsigned char u8;
typedef int (*fn_t)(int);
static int f0(int x) { return x + 1; }
static int f1(int x) { return x * 2; }
static int f2(int x) { return x - 3; }
static int f3(int x) { return x + 10; }
fn_t tab[4];
int main(void) {
    u8 i;
    int s = 0;
    tab[0] = f0; tab[1] = f1; tab[2] = f2; tab[3] = f3;
    for (i = 0; i < 4; i++) s += tab[i](10);
    if (s != (11 + 20 + 7 + 20)) return 1;   /* 58 */
    if (tab[1](7) != 14) return 2;
    if (tab[2](5) != 2) return 3;
    return 0;
}
/* EXPECT 0 */
