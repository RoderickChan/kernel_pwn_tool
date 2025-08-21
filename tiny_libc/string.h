#pragma once

#include "syscall.h"
#include "stdint.h"

STATIC_INLINE unsigned long abs(long n)
{
	if (n < 0)
	{
		n = ~n;
		n++;
	}
	return n;
}

STATIC_INLINE int strlen(const char *buf)
{
	if (buf == NULL)
	{
		return 0;
	}
	int l = 0;
	while (*buf)
	{
		buf++;
		l++;
	}
	return l;
}

STATIC_INLINE char *strcpy(char *dest, const char *src)
{
	u8 *d = (u8 *)dest;
	while (*src)
	{
		*d++ = *src++;
	}
	return dest;
}

STATIC_INLINE int strncmp(const char *dest, const char *src, size_t len)
{
	while (len-- && *dest && *src)
	{
		if (*dest < *src)
		{
			return -1;
		}
		else if (*dest > *src)
		{
			return 1;
		}
		dest++;
		src++;
	}
	if (len != 0)
	{
		if (*dest == *src)
		{
			return 0;
		}
		return *dest ? 1 : -1;
	}
	return 0;
}

STATIC_INLINE int strcmp(const char *dest, const char *src)
{
	while (*dest && *src)
	{
		if (*dest < *src)
		{
			return -1;
		}
		else if (*dest > *src)
		{
			return 1;
		}
		dest++;
		src++;
	}
	if (*dest == *src)
	{
		return 0;
	}
	return *dest ? 1 : -1;
}

STATIC_INLINE void *memcpy(void *dest, const char *src, size_t len)
{
	u8 *d = (u8 *)dest;
	while (len--)
	{
		*d++ = *src++;
	}
	return dest;
}

STATIC_INLINE void *memset(u8 *dest, u8 c, size_t len)
{
	u8 *d = (u8 *)dest;
	while (len--)
	{
		*d++ = c;
	}
	return dest;
}

STATIC_INLINE int memcmp(const char *dest, const char *src, size_t len)
{
	while (len--)
	{
		if (*dest < *src)
		{
			return -1;
		}
		else if (*dest > *src)
		{
			return 1;
		}
		dest++;
		src++;
	}
	return 0;
}


// #endif