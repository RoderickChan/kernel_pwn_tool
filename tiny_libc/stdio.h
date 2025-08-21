#pragma once
#include "string.h"

//-----------------------other------------------------
STATIC_INLINE int puts(const char *s)
{
	int r = write(1, s, strlen(s));
	write(1, "\n", 1);
	return r+1;
}

// output a number
STATIC_INLINE int putn(long int num, int base)
{
	u8 _buf[0x15] = {0};
	u8 len = 0;
	if (num == 0)
	{
		write(1, "0", 1);
		write(1, "\n", 1);
		return 2;
	}
	else if (num < 0)
	{
		num = abs(num);
		write(1, "-", 1);
	}
	if (base == 16) {
		write(1, (char [2]){'0', 'x'}, 2);
	}
	int idx = 0x14;
	char nums[] = {'0','1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd','e', 'f', 0};
	while (num)
	{
		u8 y = num % base;
		_buf[idx--] = nums[y];
		num /= base;
	}
	u8 i = 0;
	for (; i < 0x15; i++)
	{
		if (_buf[i] == 0)
		{
			continue;
		}
		break;
	}
	write(1, &_buf[i], 0x15 - i);
	write(1, "\n", 1);
	return 0x15 - i + 1;
}

STATIC_INLINE int printf(const char *s)
{
	return write(1, s, strlen(s));
}

STATIC_INLINE int put_ex(const char *var_name, ssize_t num, int base)
{
	return printf(var_name) + write(1, " ---> ", 6) + putn(num, base);
}


STATIC_INLINE int leak(const char *var_name, ssize_t num)
{
	return put_ex(var_name, num, 16);
}
