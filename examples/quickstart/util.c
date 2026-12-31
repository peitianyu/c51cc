/* util.c — 与 main.c 一起编译/链接的第二个翻译单元
 *
 * 验证: 跨文件函数调用 (sum_to) 与跨文件全局变量 (g_base) 的链接。
 */
#include "util.h"

int g_base = 40;

int sum_to(int n)
{
    int i;
    int s = 0;
    for (i = 1; i <= n; i = i + 1)
        s = s + i;
    return s;
}
