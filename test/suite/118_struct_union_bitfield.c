/* 118_struct_union_bitfield: 结构体/联合/位域 (硬件测试) */
typedef unsigned char u8;
typedef unsigned int u16;
struct S { u8 a; u16 b; u8 c; };
union U { u16 w; u8 b[2]; };
struct S gs;
union U gu;
struct B { u8 x : 3; u8 y : 5; };
int main(void) {
    gs.a = 1; gs.b = 0x1234; gs.c = 5;
    if (gs.a + gs.c != 6) return 1;
    if (gs.b != 0x1234) return 2;
    gu.w = 0xA1B2;
    if ((u8)(gu.b[0] ^ gu.b[1]) != (u8)(0xA1 ^ 0xB2)) return 3;
    struct B b;
    b.x = 5; b.y = 17;
    if (b.x != 5 || b.y != 17) return 4;
    b.y = 31;
    if (b.y != 31 || b.x != 5) return 5;
    return 0;
}
/* EXPECT 0 */
