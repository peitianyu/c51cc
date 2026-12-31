/* util.h — 跨文件函数与全局变量声明 (多文件编译示例) */
#ifndef UTIL_H
#define UTIL_H

extern int g_base;      /* 定义在 util.c 的全局变量 */
int sum_to(int n);      /* 定义在 util.c 的函数 */

#endif /* UTIL_H */
