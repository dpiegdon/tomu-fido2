/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
 * Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
 */
/* Host stub of chopstx sys.h: flash and LED are provided by hostlib.c. */
#ifndef HOST_SYS_H
#define HOST_SYS_H
#include <stdint.h>
#include <stddef.h>

extern const uint8_t sys_version[8];
void set_led (int on);
void flash_unlock (void);
int flash_erase_page (uintptr_t addr);
int flash_write (uintptr_t dst_addr, const uint8_t *src, size_t len);
const uint8_t *unique_device_id (void);
#endif
