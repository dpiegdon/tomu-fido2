/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
 * Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
 */
/*
 * hidsim.c - run the real u2f-hid.c / u2f-apdu.c / ctap2.c stack on the
 * host, with the USB HID endpoint replaced by a unix socket.
 *
 * Usage: hidsim SOCKET FLASHFILE RK_PAGES
 *
 * Listens on SOCKET, serves one connection, exits when it closes.
 * Messages on the stream:
 *   host -> sim: 'F' + 64-byte OUT report
 *                'C' + op (1) + arg (4, LE)   control, answered by 'A'
 *   sim -> host: 'F' + 64-byte IN report
 *                'A' + keepalives sent so far (4, LE); for 'L' the
 *                LEDs that signal (led_select: 1 red, 2 green)
 * Control ops:
 *   'n' touch never         'a' touch always (sticky button)
 *   'p' press once (holds until user_presence_reset)
 *   'k' touch after ARG keepalive frames counted since the last reset
 *   'r' ctap_reset_allowed = ARG
 *   's' time scale: hid_recv timeouts below 500 ms (the polls while the
 *       firmware waits for a touch) are divided by ARG; the 500 ms of the
 *       main loop, which is also the time the host has for the next frame
 *       of a message, are not: a test process under load can take more
 *       than 5 ms for that
 *   'L' answer with led_select instead of the keepalive count
 *   'q' quit
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <chopstx.h>
#include "hostlib.h"
#include "usb-hid.h"
#include "u2f-hid.h"
#include "ctap2.h"

#define RPT 64

/* Symbols the firmware expects from u2f.c / the linker script */
uint8_t blink_is_on;
uint8_t led_select;
uint8_t __process4_stack_base__[1], __process4_stack_size__[1];

static int sock = -1;
static pthread_mutex_t mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cnd = PTHREAD_COND_INITIALIZER;
static pthread_mutex_t wmtx = PTHREAD_MUTEX_INITIALIZER;

#define QLEN 512
static uint8_t queue[QLEN][RPT];
static unsigned q_head, q_tail;
static int eof;

static int touch_mode;          /* 0 never, 1 always, 2 after N keepalives */
static int touched;
static uint32_t touch_after;
static uint32_t ka_since_reset, ka_total;
static uint32_t time_scale = 1;

static void
die (const char *s)
{
  perror (s);
  exit (2);
}

static void
write_all (const void *buf, size_t len)
{
  const uint8_t *p = buf;
  while (len)
    {
      ssize_t r = write (sock, p, len);
      if (r < 0 && errno == EINTR)
        continue;
      if (r <= 0)
        exit (0);               /* host went away */
      p += r;
      len -= r;
    }
}

static int
read_all (void *buf, size_t len)
{
  uint8_t *p = buf;
  while (len)
    {
      ssize_t r = read (sock, p, len);
      if (r < 0 && errno == EINTR)
        continue;
      if (r <= 0)
        return -1;
      p += r;
      len -= r;
    }
  return 0;
}

static void
send_msg (uint8_t type, const void *data, size_t len)
{
  pthread_mutex_lock (&wmtx);
  write_all (&type, 1);
  write_all (data, len);
  pthread_mutex_unlock (&wmtx);
}

static void *
reader (void *arg)
{
  (void)arg;
  for (;;)
    {
      uint8_t type, buf[RPT];

      if (read_all (&type, 1))
        break;
      if (type == 'F')
        {
          if (read_all (buf, RPT))
            break;
          pthread_mutex_lock (&mtx);
          if (q_tail - q_head == QLEN)
            {
              fprintf (stderr, "hidsim: OUT queue overflow\n");
              abort ();
            }
          memcpy (queue[q_tail++ % QLEN], buf, RPT);
          pthread_cond_broadcast (&cnd);
          pthread_mutex_unlock (&mtx);
        }
      else if (type == 'C')
        {
          uint8_t op;
          uint32_t a;

          if (read_all (&op, 1) || read_all (&a, 4))
            break;
          pthread_mutex_lock (&mtx);
          switch (op)
            {
            case 'n': touch_mode = 0; touched = 0; break;
            case 'a': touch_mode = 1; break;
            case 'p': touch_mode = 0; touched = 1; break;
            case 'k': touch_mode = 2; touch_after = a; break;
            case 'r': ctap_reset_allowed = a; break;
            case 's': time_scale = a ? a : 1; break;
            case 'L': break;
            case 'q': exit (0);
            default:
              fprintf (stderr, "hidsim: bad control %c\n", op);
              abort ();
            }
          a = op == 'L' ? led_select : ka_total;
          pthread_mutex_unlock (&mtx);
          send_msg ('A', &a, 4);
        }
      else
        {
          fprintf (stderr, "hidsim: bad message type %#x\n", type);
          abort ();
        }
    }
  pthread_mutex_lock (&mtx);
  eof = 1;
  pthread_cond_broadcast (&cnd);
  pthread_mutex_unlock (&mtx);
  return NULL;
}

/* ------------------------------------------------------------------ */
/* usb-hid.h */

int
hid_send (struct usb_hid *usb_hid, uint8_t *buf, uint16_t len)
{
  (void)usb_hid;
  if (len != RPT)
    {
      fprintf (stderr, "hidsim: hid_send of %u bytes\n", len);
      abort ();
    }
  if (buf[4] == 0xbb)           /* CTAPHID_KEEPALIVE */
    {
      pthread_mutex_lock (&mtx);
      ka_total++;
      ka_since_reset++;
      pthread_mutex_unlock (&mtx);
    }
  send_msg ('F', buf, RPT);
  return len;
}

/* platform.c: on the key, clears the bootloader's boot_count.  It must be
   called exactly once, after the storage is initialised and before the
   first request is read. */
static int started;

void
platform_started (void)
{
  if (started++)
    die ("platform_started called twice");
}

/* platform.c: on the key, feeds the watchdog.  The firmware must do so
   before every wait for a frame. */
static int alive;

void
platform_alive (void)
{
  alive = 1;
}

int
hid_recv (struct usb_hid *usb_hid, uint8_t *buf, uint16_t len,
          uint32_t timeout)
{
  struct timespec ts;
  uint64_t ns;
  int r = -1;

  (void)usb_hid;
  if (started != 1)
    die ("hid_recv before platform_started");
  if (!alive)
    die ("hid_recv without platform_alive since the last one");
  alive = 0;
  pthread_mutex_lock (&mtx);
  clock_gettime (CLOCK_REALTIME, &ts);
  ns = (uint64_t)timeout * 1000 / (timeout < 500000 ? time_scale : 1);
  ts.tv_sec += ns / 1000000000;
  ts.tv_nsec += ns % 1000000000;
  if (ts.tv_nsec >= 1000000000)
    {
      ts.tv_sec++;
      ts.tv_nsec -= 1000000000;
    }
  while (q_head == q_tail && !eof)
    if (pthread_cond_timedwait (&cnd, &mtx, &ts) == ETIMEDOUT)
      break;
  if (q_head != q_tail)
    {
      if (len < RPT)
        {
          fprintf (stderr, "hidsim: hid_recv buffer %u < 64\n", len);
          abort ();
        }
      memcpy (buf, queue[q_head++ % QLEN], RPT);
      r = RPT;
    }
  else if (eof)
    {
      pthread_mutex_unlock (&mtx);
      exit (0);
    }
  pthread_mutex_unlock (&mtx);
  return r;
}

/* ------------------------------------------------------------------ */
/* Touch button (csn.h) */

int
user_presence_get (void)
{
  int r;

  pthread_mutex_lock (&mtx);
  r = touched || touch_mode == 1
      || (touch_mode == 2 && ka_since_reset >= touch_after);
  pthread_mutex_unlock (&mtx);
  return r;
}

void
user_presence_reset (void)
{
  pthread_mutex_lock (&mtx);
  touched = 0;
  ka_since_reset = 0;
  pthread_mutex_unlock (&mtx);
}

/* ------------------------------------------------------------------ */
/* chopstx */

static pthread_t fw_thread;

chopstx_t
chopstx_create (uint32_t flags_and_prio, uintptr_t stack_addr, size_t size,
                voidfunc thread_entry, void *arg)
{
  (void)flags_and_prio;
  (void)stack_addr;
  (void)size;
  if (pthread_create (&fw_thread, NULL, thread_entry, arg))
    die ("pthread_create");
  return 1;
}

void
chopstx_usec_wait (uint32_t usec)
{
  usleep (usec / time_scale);
}

int
main (int argc, char **argv)
{
  struct sockaddr_un sa;
  pthread_t rd;
  int ls;

  if (argc < 4)
    {
      fprintf (stderr, "usage: %s SOCKET FLASHFILE RK_PAGES\n", argv[0]);
      return 1;
    }
  host_flash_open (argv[2], atoi (argv[3]));

  ls = socket (AF_UNIX, SOCK_STREAM, 0);
  memset (&sa, 0, sizeof (sa));
  sa.sun_family = AF_UNIX;
  strncpy (sa.sun_path, argv[1], sizeof (sa.sun_path) - 1);
  unlink (argv[1]);
  if (bind (ls, (struct sockaddr *)&sa, sizeof (sa)) || listen (ls, 1))
    die ("bind");
  sock = accept (ls, NULL, NULL);
  if (sock < 0)
    die ("accept");
  close (ls);
  unlink (argv[1]);

  if (pthread_create (&rd, NULL, reader, NULL))
    die ("pthread_create");
  u2f_hid_open (NULL);
  pthread_join (fw_thread, NULL);
  return 0;
}
