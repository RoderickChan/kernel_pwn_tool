#pragma once

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned int uint;
typedef unsigned long int u64;
typedef unsigned long int size_t;
typedef long int ssize_t;

#define NULL 0

#define SUCCESS 0

#define FAILURE -1

#define EXIT_FAILURE 1

#define EXIT_SUCCESS 0

#ifndef STATIC_INLINE
#define STATIC_INLINE static inline
#endif

#define die(s) \
	puts(s);   \
	exit(FAILURE)

#define error_return(s) \
	puts(s);            \
	return FAILURE


STATIC_INLINE long atoi(const char *s)
{
	long n = 0, neg = 0;
	while (*s == ' ')
		s++;
	switch (*s)
	{
	case '-':
		neg = 1;
	case '+':
		s++;
	}
	while (*s >= '0' && *s <= '9')
		n = 10 * n - (*s++ - '0');
	return neg ? n : -n;
}

#define atol atoi

