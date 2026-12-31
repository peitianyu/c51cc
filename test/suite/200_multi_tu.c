/* 多文件汇聚到单一 IR (whole-program) 回归:
 *   - 跨 TU 函数调用 (t2_compute / t2_name)
 *   - 跨 TU 全局变量 (g_counter 定义在本文件, 另一 TU 用 extern 引用)
 *   - 两个 TU 中同名 static 全局 / static 函数 (calls / twice) 互不干扰
 *   - 静态局部变量 (每个 TU 独立计数)
 *   - 字符串常量 + 内置 libc 按需补链 (strlen)
 */
/* EXTRA: multi/200_multi_tu.b.c */
/* EXPECT 30 */
int strlen(char *);

extern int t2_compute(int n);
extern char *t2_name(void);

int g_counter = 10;

static int bump(void) {
    static int calls = 0;        /* 静态局部变量 (每个 TU 独立) */
    calls = calls + 1;
    return calls;
}

int t1_sum(int n) {
    int s = 0;
    int i;
    for (i = 0; i < n; i++) s = s + bump();
    return s;                    /* 1+2+...+n */
}

int main(void) {
    char *nm = t2_name();
    int len = strlen(nm);
    /* t2_compute(4) = 8; t1_sum(4) = 10; len("ab") = 2; g_counter = 10 */
    return t2_compute(4) + t1_sum(4) + len + g_counter;
}
