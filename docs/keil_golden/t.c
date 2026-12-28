/* Keil C251 golden: long 运算 + long 形参/返回值 ABI */
long g;

long add3(long a, long b, long c) { return a + b + c; }
long sub2(long a, long b) { return a - b; }
long mul2(long a, long b) { return a * b; }
long div2(long a, long b) { return a / b; }
long mod2(long a, long b) { return a % b; }
long mix(int n, long v) { return (long)n + v; }

long garr[4];

struct S { long x; int y; };

int main(void) {
    long a, b, r;
    int i;
    a = 100000L; b = 300L;
    r = a + b;
    r = a - b;
    r = a * b;
    r = a / b;
    r = a % b;
    r = a << 4;
    r = a >> 4;
    r = a & b;
    r = a | b;
    r = a ^ b;
    r = -a;
    r = ~a;
    if (a < b) r = a;
    if (a == b) r = b;
    g = add3(a, b, 1L);
    g = sub2(a, b);
    g = mul2(a, b);
    g = div2(a, b);
    g = mod2(a, b);
    g = mix(7, a);
    for (i = 0; i < 4; i++) garr[i] = a + i;
    r = garr[2];
    {
        struct S s;
        s.x = a; s.y = 3;
        r = s.x + s.y;
    }
    g = r;
    return 0;
}
