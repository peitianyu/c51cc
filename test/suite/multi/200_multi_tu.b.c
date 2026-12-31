/* 200_multi_tu.c 的第二个翻译单元: 同名 static 全局/函数与主文件互不干扰 */
extern int g_counter;

static int calls = 0;            /* 与 200_multi_tu.c 中同名 static 全局 */

static int twice(int x) { return x + x; }   /* 与 200_multi_tu.c 中 static 函数同名 */

char *t2_name(void) { return "ab"; }

int t2_compute(int n) {
    calls = calls + 1;
    return twice(n) + g_counter - 10 + (calls - 1);   /* 8 */
}
