/* 129_mutual_recursion: 互递归与深递归 (XRAM 局部栈帧 + 软件返回地址栈) */
int bsum(int n);
int asum(int n) { int acc = n + 1; if (n > 0) acc += bsum(n - 1); return acc; }
int bsum(int n) { int acc = 2 * n; if (n > 0) acc += asum(n - 1); return acc; }
int sum_to(int n) { int acc = n; if (n > 0) acc += sum_to(n - 1); return acc; }
int main(void) {
    if (asum(3) != 10) return 1;
    if (bsum(3) != 12) return 2;
    if (asum(4) != 17) return 3;
    if (sum_to(100) != 5050) return 4;
    return 0;
}
/* EXPECT 0 */
