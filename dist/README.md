# Released images

One directory per released version, `v<version>/`, holding the firmware
image that was built and tested for that version:

| File | What |
|---|---|
| `tomu-fido2-v<version>.bin` | the image to flash with `dfu-util -D` |
| `tomu-fido2-v<version>.elf` | the same as ELF, for `tools/inject_key.py --elf` |
| `SHA256SUMS` | checksums of both |
| `BUILDINFO` | the compiler and linker that built them |

They are kept in git because flash and RAM of the Tomu are nearly full: the
same sources built with another compiler may no longer fit, or behave
differently.  Use the stored image of a version rather than your own build
unless you intend to test it yourself.

A directory is added when a version is tagged: `make dist` builds the
firmware, runs the tests and stores the result here.  It refuses to replace
a stored image with a different one (`FORCE=1` overrides that).

Every key flashed from one image shares that image's U2F attestation key,
which is generated at build time (see DESIGN.md).
