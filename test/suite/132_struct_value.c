/* 132_struct_value: 结构体值语义 — 赋值/初始化拷贝、按值传参、按值返回、嵌套结构体 */
struct P { int x; int y; };
struct Q { struct P p; int z; };

static int sum_p(struct P v)
{
    v.x = v.x + 100;
    return v.x + v.y;
}

static struct P make_p(int a, int b)
{
    struct P p;
    p.x = a;
    p.y = b;
    return p;
}

static struct Q copy_q(struct Q q)
{
    q.z = q.z + 1;
    return q;
}

int main(void)
{
    struct P a, b, c;
    struct Q q, r;

    a.x = 3; a.y = 4;
    b = a;
    if (b.x != 3 || b.y != 4) return 1;

    c = make_p(5, 6);
    if (c.x != 5 || c.y != 6) return 2;

    if (sum_p(a) != 107) return 3;
    if (a.x != 3 || a.y != 4) return 4;

    q.p.x = 7; q.p.y = 8; q.z = 9;
    r = copy_q(q);
    if (r.p.x != 7 || r.p.y != 8 || r.z != 10) return 5;
    if (q.z != 9) return 6;

    if (make_p(1, 2).x != 1 || make_p(1, 2).y != 2) return 7;

    {
        struct P d = a;
        if (d.x != 3 || d.y != 4) return 8;
    }
    return 0;
}
/* EXPECT 0 */
