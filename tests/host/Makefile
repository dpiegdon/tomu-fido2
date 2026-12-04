# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
# Part of tomu-fido2, a FIDO2 / U2F firmware for the Tomu.
# Native (x86-64) test build of the tomu-fido2 firmware.
#
#   make            build the direct-level driver (and the HID-level one
#                   when the transport sources are ready)
#   make test       build and run the whole pytest suite, one process per
#                   test file in parallel (run_tests.sh; logs in build/logs)
#   make test-serial  the same in a single pytest process
#   FUZZ_ITERS=n    fuzz iterations per fuzz test (default 150000)
#   make clean

ROOT    = ../..
FW      = $(ROOT)/src
include $(ROOT)/version.mk
OUT     = build
CC      = gcc
SAN     = -fsanitize=address,undefined -fno-sanitize-recover=all
CFLAGS  = -g -O1 -fno-omit-frame-pointer $(SAN) -Wall -Wextra \
          -Wno-unused-parameter -DHOST_BUILD $(VERSION_DEFS) \
          -Istubs -I$(FW) -I$(ROOT)/tools
LDFLAGS = $(SAN)

# Existing crypto, compiled as-is (portable C paths).
CRYPTO  = sha256.c hmac.c bn.c mod.c modp256r1.c jpc_p256r1.c \
          ec_p256r1.c call-ec_p256r1.c
# Ed25519: SHA-512 written for tomu-fido2, the rest from Gnuk, modified.
ED25519 = sha512.c mod25638.c ecc-ed25519.c
# The CTAP2 modules under test.
CTAP    = ctap2.c store.c cbor.c aes.c

FW_OBJ  = $(addprefix $(OUT)/fw_,$(CRYPTO:.c=.o) $(ED25519:.c=.o) \
          $(CTAP:.c=.o))
HOST_OBJ = $(OUT)/hostlib.o

all: $(OUT)/direct hid $(OUT)/fidoshim.so $(OUT)/storecheck

$(OUT):
	mkdir -p $(OUT)

# Files we do not own get -fno-sanitize=shift: sha256.c has
# "0x00000080 << 24" (int overflow, UB, see report); everything else keeps
# the full UBSan set.
CRYPTO_OBJ = $(addprefix $(OUT)/fw_,$(CRYPTO:.c=.o))
$(CRYPTO_OBJ): CFLAGS += -fno-sanitize=shift

$(OUT)/fw_%.o: $(FW)/%.c $(wildcard $(FW)/*.h) Makefile | $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

# getInfo's firmwareVersion: rebuilt when the version changes.
$(OUT)/fw_ctap2.o: $(ROOT)/version.mk

$(OUT)/%.o: %.c hostlib.h $(wildcard $(FW)/*.h) Makefile | $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/direct: $(OUT)/direct.o $(HOST_OBJ) $(FW_OBJ)
	$(CC) $(LDFLAGS) $^ -o $@

# ------------------------------------------------------------------
# HID level: the real u2f-hid.c / u2f-apdu.c main loop over a unix
# socket.  Built only if the transport already knows CTAPHID_CBOR.
HID_FW  = u2f-hid.c u2f-apdu.c
HID_OBJ = $(addprefix $(OUT)/hid_,$(HID_FW:.c=.o))

hid:
	@if grep -q ctap2_process $(FW)/u2f-hid.c; then \
	  $(MAKE) --no-print-directory $(OUT)/hidsim; \
	else \
	  echo "NOTE: u2f-hid.c has no CTAPHID_CBOR yet, HID-level sim not built"; \
	fi

# Rebuilt whenever any firmware header changes (the other files move
# under us).
$(OUT)/hid_%.o: $(FW)/%.c $(wildcard $(FW)/*.h) $(ROOT)/tools/cert/certificates.c $(ROOT)/version.mk \
                stubs/chopstx.h Makefile | $(OUT)
	$(CC) $(CFLAGS) -c $< -o $@

# Generated on first use, as by the firmware build.
$(ROOT)/tools/cert/certificates.c:
	cd $(ROOT)/tools/cert && ./gen.sh

$(OUT)/hidsim.o: stubs/chopstx.h $(FW)/usb-hid.h $(FW)/u2f-hid.h $(FW)/ctap2.h

$(OUT)/hidsim: $(OUT)/hidsim.o $(HOST_OBJ) $(FW_OBJ) $(HID_OBJ)
	$(CC) $(LDFLAGS) $^ -lpthread -o $@

# Model-based check of the resident credential store (storecheck.c):
# a bounded run in "make test" (tests/test_storecheck.py), a long one in
# "make stress".
# Built without sanitizers, for speed: it has an oracle of its own.
SC_CFLAGS = -g -O2 -Wall -Wextra -Wno-unused-parameter -DHOST_BUILD \
            -Istubs -I$(FW)
SC_SRC    = $(FW)/store.c $(addprefix $(FW)/,$(CRYPTO)) hostlib.c storecheck.c
SC_OBJ    = $(addprefix $(OUT)/sc_,$(notdir $(SC_SRC:.c=.o)))
$(OUT)/sc_%.o: $(FW)/%.c $(wildcard $(FW)/*.h) Makefile | $(OUT)
	$(CC) $(SC_CFLAGS) -w -c $< -o $@
$(OUT)/sc_%.o: %.c hostlib.h $(wildcard $(FW)/*.h) Makefile | $(OUT)
	$(CC) $(SC_CFLAGS) -c $< -o $@
$(OUT)/storecheck: $(SC_OBJ)
	$(CC) $^ -o $@

stress: $(OUT)/storecheck
	./stress.sh

# LD_PRELOAD shim that points unmodified libfido2 programs (ssh-keygen,
# fido2-token) at the simulator; used by tests/test_openssh.py.
$(OUT)/fidoshim.so: fidoshim.c Makefile | $(OUT)
	$(CC) -shared -fPIC -O1 -Wall -Wextra -o $@ $< -ldl

test: all
	./run_tests.sh

test-serial: all
	python3 -m pytest -q -p no:warnings tests

clean:
	rm -rf $(OUT)

.PHONY: all hid test test-serial stress clean
