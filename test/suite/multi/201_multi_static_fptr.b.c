/* 201_multi_static_fptr.c 的第二个翻译单元 */
static int local_fn(void) { return 1; }   /* 与主文件同名 static 函数 */

static int helper(void) { return local_fn() + 4; }

int other(void) { return helper() - 4; }  /* 1 */
