/* 133_far_ptr: far 非常量指针 — 赋值/传参/返回/算术/索引/比较 (c251 32 位 far 表示) */
char far *gp;

char far *getp(char far *p)
{
    return p;
}

int put7(char far *p)
{
    *p = 7;
    return *p;
}

int main(void)
{
    char far *p;
    char far *q;
    int i;
    int sum;

    gp = (char far *)0x000100;
    p = getp(gp);
    if (put7(p) != 7) return 1;
    p = p + 1;
    *p = 9;
    if (*(p - 1) != 7 || *p != 9) return 2;

    p = (char far *)0x000200;
    for (i = 0; i < 4; i++) p[i] = (char)(i + 1);
    if (p[0] != 1 || p[3] != 4) return 3;
    sum = p[0] + p[1] * 10 + p[2] * 100 + p[3] * 1000;
    if (sum != 4321) return 4;

    q = p;
    if (p != q) return 5;
    if (q + 1 != p + 1) return 6;
    return 0;
}
/* EXPECT 0 */
