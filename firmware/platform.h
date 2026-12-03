#ifndef __U2F_PLATFORM_H__

#define __U2F_PLATFORM_H__

void
platform_init (void);

/* Tell the bootloader that the firmware is up (clears boot_count). */
void
platform_started (void);

#endif /* __U2F_PLATFORM_H__ */
