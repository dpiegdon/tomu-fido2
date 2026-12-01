/* Host stub of chopstx.h: only what the u2f transport uses.  Threads are
   pthreads (see hidsim.c). */
#ifndef HOST_CHOPSTX_H
#define HOST_CHOPSTX_H
#include <stdint.h>
#include <stddef.h>

typedef void *(*voidfunc) (void *);
typedef uintptr_t chopstx_t;

chopstx_t chopstx_create (uint32_t flags_and_prio, uintptr_t stack_addr,
                          size_t size, voidfunc thread_entry, void *arg);
void chopstx_usec_wait (uint32_t usec);
#endif
