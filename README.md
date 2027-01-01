# Fenecs

**Fenecs** is a symmetric encryption library written in plain C. Version **v2.5 - 2027-01**.

The library encrypts and decrypts buffers and files with a password, verifies integrity through an
embedded message hash and CRC, protects against side-channel analysis, and can serialize an
encrypted state to memory or to a file so it can be stored and reopened later.

## Paper

The design whitepaper is published on IACR ePrint:
**[FENECS design whitepaper (IACR ePrint 2027/114985)](https://eprint.iacr.org/2027/114985)**

## Features

- **Two cipher types** — `FENECS` (full: diffusion, permutation, Feistel) and `FENECS_LIGHT`
  (lightweight variant).
- **Password-based** encryption and decryption; no keys to manage.
- **Temporal binding** — an encrypted state expires and refuses to decrypt after a configurable
  lifetime.
- **Integrity** — built-in message hash and CRC; corrupted ciphertext or metadata is detected and
  reported instead of silently decrypted.
- **MAC** — message authentication via the `GET_MAC` ioctl.
- **Serialization** — export the encrypted state to a memory buffer (`serialize_buffer`) or to a
  file (`serialize_file`), and reopen it later with `fenecs_open` / `fenecs_fopen`.
- **Per-feature switches** — diffusion, permutation and Feistel rounds can each be enabled or
  disabled independently (`SET_FLAGS`), including a side-channel protection flag.
- **Thread-safe error reporting** — `get_fenecs_last_return_code()` returns the last error code
  for the calling thread.

## API overview

All public functions are declared in [fenecs.h](fenecs.h); error codes and their composition live
in [return_code.h](return_code.h).

| Function | Purpose |
|---|---|
| `fenecs_create` | Create a new cipher instance in memory |
| `fenecs_open` / `fenecs_fopen` | Reopen a previously serialized state from a buffer / a file |
| `fenecs_close` | Destroy a cipher instance |
| `fenecs_read` | Decrypt a buffer |
| `fenecs_write` | Encrypt a buffer |
| `serialize_buffer` / `serialize_file` | Export the encrypted state |
| `fenecs_ioctl` | Runtime configuration and queries (flags, rounding, state, message length, hashes, MAC, last error code) |

Each function returns a `RC_HANDLE` status code; failure codes are composed from an error class
and a detail flag (for example `INVALID_ARGUMENT + FILE_HANDLE`). See `return_code.h` for the
complete table.

## Building

The library builds with any C99 compiler. On Windows with MSVC:

```
cl /O2 /W4 /c *.c
```

The code is portable: MSVC-specific suffixes are avoided in favor of standard `LL` constants and a
`platform_sleep_ms()` abstraction, so gcc/clang builds on Linux and macOS are expected to work.

## Regression test suite

`RegressionTest.exe` runs **63 tests** covering round-trips (1 byte to 16 MB), pattern inputs,
password variants, determinism, avalanche, temporal binding, wrong passwords, serialization
(memory and file), the full ioctl surface including invalid-parameter and return-code contracts,
edge cases, stress tests, fuzzing (bit flips, corrupted metadata, random ioctls) and per-mode
latency benchmarks.

```
D:\Publish\Fenecs\bin>RegressionTest.exe
Seed: FenecsExtendedTestSeed_v2
...
Test Summary:
  Total:   63
  Passed:  63 (100.0%)
```

Build the test suite from `main.c` together with the library sources; it prints a per-test pass/fail
table and a summary.

## Indicative performance

Measured on the bundled benchmark (80 iterations, 13 MB buffers):

| Configuration | Throughput |
|---|---|
| Base (all features enabled) | ~187 MB/s |
| Diffusion disabled | ~24 MB/s |
| Permutation disabled | ~13 MB/s |
| Feistel only | ~4 MB/s |

Numbers depend strongly on hardware and compiler flags; treat them as relative, not absolute.

## Binaries

Prebuilt `fenecs.dll`, the import library and `RegressionTest.exe` are attached to each
[release](../../releases). To build from source instead, see *Building* above.

## License

Licensed under the [Apache License 2.0](LICENSE).

Copyright 2027 Christophe Yves Marie Auguste Hannosset
