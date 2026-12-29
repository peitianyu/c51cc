/* builtin libc template (auto-linked on demand by c51cc/c251cc)
 * 由 scripts/gen_builtin_libc.py 生成 src/core/builtin_libc.c 内嵌字符串。
 * 仅编译 #define NEED_<name> 选中的函数, 避免未使用函数引入额外依赖 (putchar 等)。
 * 注意: 后端 ABI 形参寄存器有限 (c251 u16 最多 4 个, c51 每类 3 个), 内部辅助
 * 函数一律使用 <=2 个形参, 多状态走文件级静态变量。 */
/* c51 2 字节指针无法区分 DATA/CODE/XDATA: 使用无限定 char *, 由同 TU 指针
 * 空间推断根据调用点确定 (内置 libc 与用户源码合并编译)。 */
#define LIBC_FMT char *
#define LIBC_STRPTR char *

#ifdef NEED_printf
extern char putchar(char c);
#endif

#ifdef NEED_strlen
int strlen(LIBC_STRPTR s)
{
    int n = 0;
    while (*s) {
        n = n + 1;
        s = s + 1;
    }
    return n;
}
#endif

#ifdef NEED_strcmp
int strcmp(LIBC_STRPTR a, LIBC_STRPTR b)
{
    while (*a && *a == *b) {
        a = a + 1;
        b = b + 1;
    }
    return (int)(*a) - (int)(*b);
}
#endif

#ifdef NEED_strcpy
char *strcpy(char *dst, LIBC_STRPTR src)
{
    char *d = dst;
    while (*src) {
        *d = *src;
        d = d + 1;
        src = src + 1;
    }
    *d = 0;
    return dst;
}
#endif

#ifdef NEED_strcat
char *strcat(char *dst, LIBC_STRPTR src)
{
    char *d = dst;
    while (*d) d = d + 1;
    while (*src) {
        *d = *src;
        d = d + 1;
        src = src + 1;
    }
    *d = 0;
    return dst;
}
#endif

#ifdef NEED_memcpy
char *memcpy(char *dst, char *src, int n)
{
    char *d = dst;
    char *s = src;
    int i = 0;
    while (i < n) {
        d[i] = s[i];
        i = i + 1;
    }
    return dst;
}
#endif

#ifdef NEED_memset
char *memset(char *dst, int c, int n)
{
    int i = 0;
    while (i < n) {
        dst[i] = (char)c;
        i = i + 1;
    }
    return dst;
}
#endif

#ifdef NEED_memcmp
int memcmp(char *a, char *b, int n)
{
    int i = 0;
    while (i < n) {
        if (a[i] != b[i]) return (int)a[i] - (int)b[i];
        i = i + 1;
    }
    return 0;
}
#endif

#if defined(NEED_calloc) || defined(NEED_malloc)
static char __libc_heap_guard[16]; /* 使堆起始地址非 0, 避免与 NULL 混淆 */
static char __libc_heap[1024];
static int __libc_heap_top;

char *malloc(int size)
{
    char *base = __libc_heap;
    int total = size;
    base = base + __libc_heap_top;
    __libc_heap_top = __libc_heap_top + total;
    return base;
}

int *calloc(int n, int size)
{
    int total = n * size;
    char *base = __libc_heap;
    int i = 0;
    base = base + __libc_heap_top;
    __libc_heap_top = __libc_heap_top + total;
    while (i < total) {
        base[i] = 0;
        i = i + 1;
    }
    return (int *)base;
}
#endif

#if defined(NEED_printf) || defined(NEED_sprintf)
static char *__libc_out;
static int __libc_len;
static unsigned int __libc_ap;
static int __libc_width;
static int __libc_zero;
static int __libc_upper;
static int __libc_neg;
static unsigned int __libc_base;

static void __libc_emit(char c)
{
#ifdef NEED_printf
    if (__libc_out) {
        __libc_out[__libc_len] = c;
    } else {
        putchar(c);
    }
#else
    __libc_out[__libc_len] = c;
#endif
    __libc_len = __libc_len + 1;
}

static void __libc_emit_u32(unsigned long v)
{
    char buf[16];
    int n = 0;
    int pad;
    int sign = __libc_neg ? 1 : 0;
    if (v == 0) {
        buf[n] = '0';
        n = n + 1;
    }
    while (v != 0) {
        unsigned int d;
        if (__libc_base == 16) {
            d = (unsigned int)(v & 0xF);
            v = v >> 4;
        } else {
            d = (unsigned int)(v % 10);
            v = v / 10;
        }
        if (d < 10) buf[n] = (char)('0' + d);
        else if (__libc_upper) buf[n] = (char)('A' + (d - 10));
        else buf[n] = (char)('a' + (d - 10));
        n = n + 1;
    }
    pad = __libc_width - (n + sign);
    if (pad < 0) pad = 0;
    if (!__libc_zero) {
        while (pad > 0) {
            __libc_emit(' ');
            pad = pad - 1;
        }
    }
    if (__libc_neg) __libc_emit('-');
    if (__libc_zero) {
        while (pad > 0) {
            __libc_emit('0');
            pad = pad - 1;
        }
    }
    while (n > 0) {
        n = n - 1;
        __libc_emit(buf[n]);
    }
}

static int __libc_vformat(LIBC_FMT fmt)
{
    while (*fmt) {
        char c = *fmt;
        fmt = fmt + 1;
        if (c != '%') {
            __libc_emit(c);
            continue;
        }
        {
            int is_long = 0;
            char spec;
            __libc_zero = 0;
            __libc_width = 0;
            __libc_upper = 0;
            __libc_neg = 0;
            if (*fmt == '0') {
                __libc_zero = 1;
                fmt = fmt + 1;
            }
            while (*fmt >= '0' && *fmt <= '9') {
                __libc_width = __libc_width * 10 + (int)(*fmt - '0');
                fmt = fmt + 1;
            }
            if (*fmt == 'l') {
                is_long = 1;
                fmt = fmt + 1;
            }
            spec = *fmt;
            if (*fmt) fmt = fmt + 1;
            if (spec == 'd' || spec == 'i') {
                if (is_long) {
                    long sv = va_arg(__libc_ap, long);
                    unsigned long uv;
                    if (sv < 0) {
                        uv = (unsigned long)0 - (unsigned long)sv;
                        __libc_neg = 1;
                    } else {
                        uv = (unsigned long)sv;
                    }
                    __libc_base = 10;
                    __libc_emit_u32(uv);
                } else {
                    int sv = va_arg(__libc_ap, int);
                    unsigned int uv;
                    if (sv < 0) {
                        uv = (unsigned int)0 - (unsigned int)sv;
                        __libc_neg = 1;
                    } else {
                        uv = (unsigned int)sv;
                    }
                    __libc_base = 10;
                    __libc_emit_u32((unsigned long)uv);
                }
            } else if (spec == 'u' || spec == 'x' || spec == 'X') {
                __libc_base = (spec == 'u') ? 10 : 16;
                __libc_upper = (spec == 'X');
                if (is_long) {
                    unsigned long uv = va_arg(__libc_ap, unsigned long);
                    __libc_emit_u32(uv);
                } else {
                    unsigned int uv = va_arg(__libc_ap, unsigned int);
                    __libc_emit_u32((unsigned long)uv);
                }
            } else if (spec == 'c') {
                int cv = va_arg(__libc_ap, int);
                __libc_emit((char)(cv & 0xFF));
            } else if (spec == 's') {
                unsigned int pv = va_arg(__libc_ap, unsigned int);
                LIBC_STRPTR s = (LIBC_STRPTR)pv;
                while (*s) {
                    __libc_emit(*s);
                    s = s + 1;
                }
            } else if (spec == '%') {
                __libc_emit('%');
            } else if (spec) {
                __libc_emit(spec);
            }
        }
    }
    return __libc_len;
}
#endif

#ifdef NEED_printf
int printf(LIBC_FMT fmt, ...)
{
    __libc_out = (char *)0;
    __libc_len = 0;
    __libc_ap = 0;
    va_start(__libc_ap, fmt);
    return __libc_vformat(fmt);
}
#endif

#ifdef NEED_sprintf
int sprintf(char *dst, LIBC_FMT fmt, ...)
{
    int n;
    __libc_out = dst;
    __libc_len = 0;
    __libc_ap = 0;
    va_start(__libc_ap, fmt);
    n = __libc_vformat(fmt);
    dst[n] = 0;
    return n;
}
#endif
