# Makefile for example application of Chopstx

PROJECT = tomu-fido2

CHOPSTX = ..
LDSCRIPT= tomu-fido2.ld
CSRC = u2f.c usb-hid.c u2f-hid.c u2f-apdu.c \
	sha256.c neug.c random.c ec_p256r1.c bn.c jpc_p256r1.c \
	call-ec_p256r1.c modp256r1.c mod.c hmac.c csn.c platform.c \
	ctap2.c cbor.c aes.c store.c

# Flash pages (1 KiB, 4 slots each, one page's worth kept free; 2 to 16)
# for resident credentials.  The default, 9, stores 32 passkeys.
# Storage is 3 + RK_PAGES pages at the top of the flash; it is used by
# the linker script (via build/rk_pages.ld), which checks that the code
# still fits.  Override with "make RK_PAGES=n".
RK_PAGES = 9

CHIP=efm32

USE_SYS = yes
USE_USB = yes
USE_ADC = yes
USE_EVENTFLAG = yes
ENFORCE_DEBUG_LOCK = 1

###################################
CROSS = arm-none-eabi-
CC   = $(CROSS)gcc
LD   = $(CROSS)gcc
OBJCOPY   = $(CROSS)objcopy

MCU   = cortex-m0plus
CWARN = -Wall -Wextra -Wstrict-prototypes
DEFS  = -DMAKE_ENTRY_PUBLIC -DUSE_SYS3 -DFREE_STANDING -DMHZ=21 \
	-DRK_PAGES=$(RK_PAGES)
OPT   = -O3 -Os -fstack-usage
LIBS  =

# The watchdog resets a firmware that hangs for about a minute.
# "make WATCHDOG=0" (after "make clean") switches it off, as upstream
# did; the product string then ends in "-nowdog".
WATCHDOG = 1
ifneq ($(WATCHDOG),1)
DEFS += -DNO_WATCHDOG
endif

ifeq ($(ENFORCE_DEBUG_LOCK),1)
DEFS += -DENFORCE_DEBUG_LOCK
endif

####################
include ../rules.mk

# Regenerated only when RK_PAGES changes, so that the ELF and
# platform.o are rebuilt exactly when needed.
$(BUILDDIR)/rk_pages.ld: FORCE | $(BUILDDIR)
	@echo 'RK_PAGES = $(RK_PAGES);' | cmp -s - $@ || \
	  echo 'RK_PAGES = $(RK_PAGES);' > $@

$(BUILDDIR)/$(PROJECT).elf: $(BUILDDIR)/rk_pages.ld
$(BUILDDIR)/platform.o: $(BUILDDIR)/rk_pages.ld

.PHONY: FORCE
FORCE:

board.h:
	@echo Please make a symbolic link \'board.h\' to a file in ../board;
	@exit 1

cert/certificates.c:
	cd cert && ./gen.sh && cd ..

sys.c: board.h

u2f-apdu.c: cert/certificates.c

distclean: clean
	rm -f board.h

certclean:
	rm -f cert/certificates.c
	rm -f cert/opnssl.cnf
	rm -f cert/*.der
	rm -f cert/*.pem
	rm -f cert/*.csr
