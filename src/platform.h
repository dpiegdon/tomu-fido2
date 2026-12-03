#ifndef __U2F_PLATFORM_H__

#define __U2F_PLATFORM_H__

void
platform_init (void);

/* Tell the bootloader that the firmware is up (clears boot_count). */
void
platform_started (void);

/* Feed the watchdog.  To be called from the request loop only, at least
   every few seconds, so that a firmware that hangs is reset. */
void
platform_alive (void);

#endif /* __U2F_PLATFORM_H__ */
