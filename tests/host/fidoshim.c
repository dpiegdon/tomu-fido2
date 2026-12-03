/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
 * Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
 */
/*
 * fidoshim.c - make unmodified libfido2 programs (ssh-keygen through
 * ssh-sk-helper, fido2-token) talk to the simulator.
 *
 *   LD_PRELOAD=build/fidoshim.so TOMU_SIM_SOCKET=/path/to/socket prog ...
 *
 * libfido2 then lists exactly one device, "tomusim:", and opens it with
 * its own HID framing over I/O functions that exchange 64-byte reports
 * with the unix socket (tests/test_openssh.py relays them to hidsim).
 * Everything above the HID reports is libfido2's and the program's own
 * code.  Only the libfido2 API is used: fido_dev_info_set and
 * fido_dev_set_io_functions, which exist for custom transports.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define RPT 64
#define PREFIX "tomusim:"

typedef struct
{
  void *(*open) (const char *);
  void (*close) (void *);
  int (*read) (void *, unsigned char *, size_t, int);
  int (*write) (void *, const unsigned char *, size_t);
} io_t;

static void *
sim_open (const char *path)
{
  struct sockaddr_un sa;
  const char *s = getenv ("TOMU_SIM_SOCKET");
  int *fd;

  (void)path;
  if (!s || !(fd = malloc (sizeof (*fd))))
    return NULL;
  *fd = socket (AF_UNIX, SOCK_STREAM, 0);
  memset (&sa, 0, sizeof (sa));
  sa.sun_family = AF_UNIX;
  strncpy (sa.sun_path, s, sizeof (sa.sun_path) - 1);
  if (*fd < 0 || connect (*fd, (struct sockaddr *)&sa, sizeof (sa)))
    {
      if (*fd >= 0)
        close (*fd);
      free (fd);
      return NULL;
    }
  return fd;
}

static void
sim_close (void *h)
{
  close (*(int *)h);
  free (h);
}

static int
sim_read (void *h, unsigned char *buf, size_t len, int ms)
{
  struct pollfd p = { *(int *)h, POLLIN, 0 };
  unsigned char f[RPT];
  size_t got = 0;
  ssize_t r;

  if (poll (&p, 1, ms < 0 ? -1 : ms) <= 0)
    return -1;
  while (got < RPT)
    {
      r = read (*(int *)h, f + got, RPT - got);
      if (r <= 0)
        return -1;
      got += r;
    }
  if (len > RPT)
    len = RPT;
  memcpy (buf, f, len);
  return len;
}

static int
sim_write (void *h, const unsigned char *buf, size_t len)
{
  /* libfido2 hands over the report ID (0) and 64 bytes. */
  if (len != RPT + 1 || buf[0] != 0
      || write (*(int *)h, buf + 1, RPT) != RPT)
    return -1;
  return len;
}

static const io_t io = { sim_open, sim_close, sim_read, sim_write };

int
fido_dev_info_manifest (void *devlist, size_t ilen, size_t *olen)
{
  int (*set) (void *, size_t, const char *, const char *, const char *,
              const io_t *, const void *)
    = dlsym (RTLD_NEXT, "fido_dev_info_set");

  *olen = 0;
  if (ilen && set && set (devlist, 0, PREFIX, "tomu-fido2", "simulator",
                          &io, NULL) == 0)
    *olen = 1;
  return 0;                     /* FIDO_OK */
}

int
fido_dev_open (void *dev, const char *path)
{
  int (*real) (void *, const char *) = dlsym (RTLD_NEXT, "fido_dev_open");
  int (*set_io) (void *, const io_t *)
    = dlsym (RTLD_NEXT, "fido_dev_set_io_functions");

  if (path && strncmp (path, PREFIX, strlen (PREFIX)) == 0)
    set_io (dev, &io);
  return real (dev, path);
}
