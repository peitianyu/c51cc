
#if defined(__C251__) || defined(__C51__)
/* C251 / C51: int = 16 bit, long = 32 bit (long long 按 32 位 long 处理) */
int
main()
{
	int x;
	long l;
	x = 0;
	x = ~x;
	if (x != 0xffff)
		return 1;
	l = 0;
	l = ~l;
	if (l != 0xffffffff)
		return 2;
	return 0;
}
#else
int
main()
{
	int x;
	long long l;

	x = 0;
	l = 0;

	x = ~x;
	if (x != 0xffffffff)
		return 1;

	l = ~l;
	if (x != 0xffffffffffffffff)
		return 2;

	return 0;
}
#endif
