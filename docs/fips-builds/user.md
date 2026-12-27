# FIPS-mode builds

> **Status: NORMATIVE** · Scope: building the frost command and the C library with Go's FIPS 140 mode · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

These builds use the Go Cryptographic Module through `GOFIPS140=latest`. They change which ciphersuite you get by default. With `GODEBUG=fips140=only` they also change which ones go-frost will hand out.

**They are not FIPS-compliant and not FIPS-validated.** FROST is not a FIPS-approved signature scheme, and go-frost is not a validated module. See [FIPS 140-3 in the README](../../README.md#fips-140-3).

## Prerequisites

- A clone of the repository, `make`, and the Go version in [go.mod](../../go.mod).
- For the C library: a C compiler. Those builds use cgo. To run a program that uses the library, use a glibc system; see [Troubleshooting](#troubleshooting).

## First run

```bash
make build-fips
GODEBUG=fips140=only ./dist/fips/frost-fips keygen --min 2 --max 3 --output keys.json
```

No `--ciphersuite` is given, so the command uses P-256. `keys.json` holds secret shares. Git does not ignore it: do not commit it, and delete it after the trial.

## What each target makes

| Target | Output | cgo |
|---|---|---|
| `make build` | `./frost` | Go default |
| `make build-release` | `./frost`, with version, commit and date | Off |
| `make build-lib` | `dist/libfrost.so`, `dist/libfrost.a` | On |
| `make build-fips` | `dist/fips/frost-fips` | Off |
| `make build-lib-fips` | `dist/fips/libfrost-fips.so`, `dist/fips/libfrost-fips.a` | On |
| `make build-all-fips` | The two FIPS targets | |
| `make build-all` | `build`, `build-lib` and the two FIPS targets | |

Go writes a C header next to each library: `libfrost.h`, or `libfrost-fips.h` for the FIPS build.

A release also carries FIPS builds: the command for Linux on amd64 and arm64, and the libraries for Linux on amd64.

## Choose the mode at run time

| `GODEBUG` | Default suite | Another suite, chosen by name |
|---|---|---|
| Not set, in a FIPS build | P-256 | Works |
| `fips140=on` | P-256 | Works |
| `fips140=only` | P-256 | Refused |
| `fips140=off` | ristretto255 | Works |

Shares belong to the suite that made them. Changing the mode does not convert existing shares, and the key file does not record the suite. When you use keys in a mode with a different default, name their suite with `--ciphersuite`:

```bash
GODEBUG=fips140=off ./dist/fips/frost-fips sign --keys keys.json --message hello --ciphersuite p256
```

## Common tasks

### Link a C program

Save this as `main.c`. It makes a 2-of-3 key set and prints the size of the group public key:

```c
#include <stdio.h>
#include "libfrost-fips.h"

int main(void) {
    char *keys = NULL;
    uint8_t *pub = NULL;
    size_t keys_len = 0, pub_len = 0;

    frost_error_t err = frost_generate_keys(FROST_CIPHERSUITE_P256_SHA256, 2, 3,
                                            &keys, &keys_len, &pub, &pub_len);
    if (err != FROST_OK) {
        fprintf(stderr, "frost error %d\n", (int)err);
        return 1;
    }
    printf("group public key: %zu bytes\n", pub_len);
    frost_free_string(keys);
    frost_free_bytes(pub);
    return 0;
}
```

Build the libraries, then link the program with the shared one and run it:

```bash
make build-lib-fips
cc main.c -I dist/fips -L dist/fips -lfrost-fips -o app
LD_LIBRARY_PATH=dist/fips ./app
```

It prints `group public key: 33 bytes`.

Link the shared library, not `libfrost-fips.a`. A program linked with the static library stops at start while a FIPS mode is on; see [Troubleshooting](#troubleshooting).

The functions are the same as in the normal library; see [C Library](../api/reference.md#c-library).

A C caller always names the suite, so the default does not apply. Pass `FROST_CIPHERSUITE_P256_SHA256` when `fips140=only` is set.

### Identify a build

`frost-fips version` prints the version number only, which does not say whether the build is a FIPS build. To see the build settings of the command or of the shared library, use `go version -m`:

```bash
go version -m dist/fips/frost-fips
```

A FIPS build lists `GOFIPS140=latest` and `DefaultGODEBUG=fips140=on`.

Do not use `frost_version` from the C library to identify a release: it returns the fixed text `1.0.0`.

## Troubleshooting

| Error | Cause | What to do |
|---|---|---|
| `ciphersuite is not selectable under FIPS 140-3 enforcement` (`ErrNotFIPSSelectable` in Go) | `fips140=only` is set and the suite is not P-256 | Use P-256, or a different mode |
| `FROST_ERR_CIPHERSUITE_NOT_ALLOWED` (7) from C | The same | The same |
| `FROST_ERR_INVALID_PARAMS` (1) from C | Among other causes, the suite number is unknown | Use a value of `frost_ciphersuite_t` |
| `Error deserializing group public key` from `sign`, or `Error deserializing public key` from `verify` | Among other causes, the suite in use is not the one that made the keys or the signature, for example after a mode change | Name the suite with `--ciphersuite` |
| `cgo: C compiler ... not found` from a library build | cgo needs a C compiler | Install one |
| `panic: fips140: no verification checksum found` when a C program starts | The program is linked with a static library (`.a`), and a FIPS mode is on. This happens with the normal and the FIPS library | Link the shared library (`.so`) |
| A C program that links the library ends with a segmentation fault at start | Seen on Alpine (musl libc), with the normal and the FIPS library | Build and run on a glibc system |
