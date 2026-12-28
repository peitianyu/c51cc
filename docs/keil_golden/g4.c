/* Keil C251 golden 4: 16 位 MUL/DIV 编码 / int<->long 转换 / long 变量移位 */
int iout[16];
long lout[8];

int mul16(int a, int b) { return a * b; }
unsigned int umul16(unsigned int a, unsigned int b) { return a * b; }
int div16(int a, int b) { return a / b; }
unsigned int udiv16(unsigned int a, unsigned int b) { return a / b; }
int mod16(int a, int b) { return a % b; }

long i2l(int a) { return (long)a; }
unsigned long u2l(unsigned int a) { return (unsigned long)a; }
int l2i(long a) { return (int)a; }

long lsh(long a, int n) { return a << n; }
unsigned long lshr(unsigned long a, int n) { return a >> n; }

int main(void) {
    iout[0] = mul16(100, 200);
    iout[1] = umul16(60000, 2);
    iout[2] = div16(-100, 3);
    iout[3] = udiv16(1000, 7);
    iout[4] = mod16(-100, 3);
    lout[0] = i2l(iout[0]);
    lout[1] = u2l(iout[2]);
    iout[5] = l2i(lout[0]);
    lout[2] = lsh(lout[0], 3);
    lout[3] = lshr(lout[0], iout[1]);
    return 0;
}
