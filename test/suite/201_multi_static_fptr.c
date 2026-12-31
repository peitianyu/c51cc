/* 多文件汇聚: file-scope static 函数 / 函数指针 / 内置 libc 跨 TU 各引用一次
 */
/* EXTRA: multi/201_multi_static_fptr.b.c */
/* EXPECT 7 */
int strlen(char *);

extern int other(void);

static int local_fn(void) { return 3; }   /* 与 b.c 中 static 函数同名 */

int main(void) {
    int (*fp)(void) = local_fn;      /* 本 TU 的 static 函数指针 */
    int a = fp();                    /* 3 */
    int b = other();                 /* 1 (另一 TU 的同名 static 函数) */
    int c = strlen("xyz");           /* 3 */
    return a + b + c;
}
