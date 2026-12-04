# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 David Piegdon <dgit@piegdon.de>
#
# The version of the tomu-fido2 firmware, set here and nowhere else.  A key
# reports it in the USB product string ("FIDO2/U2F key (Tomu) v1.0.1"), in
# bcdDevice (major.minor), in the version bytes of CTAPHID_INIT and in
# getInfo's firmwareVersion (0x00MMmmbb: 0x10001 for 1.0.1, which must grow
# with every release); the release images are named after it.  Each number
# must be 0 to 9.

VERSION_MAJOR = 1
VERSION_MINOR = 0
VERSION_BUILD = 1

VERSION      = $(VERSION_MAJOR).$(VERSION_MINOR).$(VERSION_BUILD)
VERSION_DEFS = -DFW_VERSION_MAJOR=$(VERSION_MAJOR) \
               -DFW_VERSION_MINOR=$(VERSION_MINOR) \
               -DFW_VERSION_BUILD=$(VERSION_BUILD)
