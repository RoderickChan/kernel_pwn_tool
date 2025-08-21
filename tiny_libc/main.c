#include "all_in_one.h"

void _start()
{
	char *s = popen_r("echo $$");
	printf("Current shell's pid: ");
	puts(s);
	exit(0);
}
