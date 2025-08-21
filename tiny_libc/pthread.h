#pragma once
#include "syscall.h"
#include "stdint.h"
#include "stdio.h"

typedef long int pthread_t;

static size_t **thread_info = (size_t **)-1;
static int curpid = -1;

STATIC_INLINE void _thread_create()
{
	__asm__ __volatile__("sub rsp, 0x10;pop rdi;sub rsp, 0x20; ret;");
}

int pthread_create(pthread_t *t, void *(*start_routine) (void *), void *args)
{
    void *page = (void *)mmap(NULL, 0x21000, 3, 0x20022, -1, 0);
    if (page == (void *)-1) {
        error_return("mmap error!");
    }
    while (thread_info == (size_t **)-1) {
        thread_info = (size_t **)get_mmap_rw(0x40000);
    }
    size_t stack_end = (size_t)page + 0x20af8;
    size_t stack_start = (size_t)page + 0x20b00;
    size_t addr2 = 0x20b68 + (size_t)page;
    size_t addr4 = 0x20b38 + (size_t)page;

    ((size_t *)stack_end)[0] = (size_t)stack_start;

    ((size_t *)stack_start)[0] = (size_t)start_routine;
    ((size_t *)stack_start)[1] = (size_t)exit;
    ((size_t *)stack_start)[3] = (size_t)args;
    ((size_t *)stack_start)[4] = (size_t)_thread_create;
    ((size_t *)stack_start)[5] = (size_t)0;
    ((size_t *)addr2)[0] = 0;

    while (curpid < 0)
    {
        curpid = getpid();
    }
    pthread_t res =  clone(0x7d0f00, stack_end, addr2, &curpid, addr4, &curpid + 1);
    if (res < 0) {
        error_return("clone error!");
    }
    *t = res;
    thread_info[res] = (size_t *)page;
    return 0;
}

// int pthread_join(pthread_t t)
// {
//     if ((uint)t >= 0x8000) {
//         error_return("Invalid thread id!");
//     }
//     size_t *page = thread_info[t];
//     if (page == NULL) {
//         error_return("Cannot find thread!");
//     }
//     size_t *target = (size_t *)((size_t)page + 0x7ff9d0);
//     size_t *target2 = (size_t *)((size_t)page + 0x7ff700);
//     futex((long)target, 0, t, 0, 0, (long)target2);

// }