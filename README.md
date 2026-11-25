# neobyter

**neobyter** (`v3.1.1`) is a single-file, zero-dependency, multi-threaded streaming compression and archiving utility written in portable POSIX C (`neobyter.c`). It produces `.nbz` single-file streams and `.tar.nbz` multi-file archives without linking against external compression or cryptography libraries (`zlib`, `zstd`, `liblzma`, or `OpenSSL`).

At its core, `neobyter` combines a multi-round [FIPS PUB 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) SHA-256 rainbow dictionary engine, hash-chain lookahead matching, 16 reversible mathematical and structural pre-transforms (including floating-point tensor plane splits for `.safetensors` weights), and bounded-memory Content-Defined Chunking (CDC) deduplication.

## Key Capabilities

- **Single-File Zero-Dependency Build**: Compiles cleanly from a single C source file (`neobyter.c`) using only standard POSIX headers, `pthread`, and `libm`.
- **Multi-Round SHA-256 Default Engine**: Iteratively applies lookahead matching, 16 orthogonal sequence pre-transforms, and 3-plane 16-bit SHA-256 rainbow dictionary coding (`RLE0` + `rANS`), feeding each round's output into the next strictly until compression converges.
- **8-Algorithm Ultra Mode (`-u` / `--ultra`)**: Races eight distinct compression families plus adaptive `64 KiB` / `256 KiB` sub-block splits on every block for maximum density.
- **O(1) Bounded-Memory Streaming & WSL2/Linux RAM Guard**: Streams arbitrarily large multi-gigabyte or multi-terabyte files, directories, and `stdin`/`stdout` pipes without whole-file RAM buffering, automatically throttling worker concurrency against `/proc/meminfo` and Linux cgroup limits.
- **End-to-End Cryptographic Integrity**: Verifies headers, metadata frames, CDC recipes, 128-bit per-block digests, and full-stream SHA-256 trailers during testing (`-t`) and extraction (`-x`).
- **Conflict-Free Live Session Hotkeys**: Assigns immutable sequential IDs (`[#1]`, `[#2]`, ...) to every file in a session so interactive skip and fast-finish commands never collide with a shifting queue.

## Basic Concepts & Architecture

### 1. Multi-Round SHA-256 Rainbow Dictionary Engine (Default)

On startup, `neobyter` deterministically constructs a 65,536-entry (`16-bit` word) rainbow table by hashing every possible 16-bit word `w` (`0x0000..0xFFFF`) with SHA-256 and grouping inputs by their leading 16-bit digest prefix (`H(w)[0..1]`). That mapping yields approximately 41,400 occupied digest buckets (over 24,000 of which are collision-free singletons) with maximum bucket multiplicity `<= 8`.

To compress a block, the default engine executes four coordinated stages:

1. **Sequence Lookahead Selection**: Evaluates 16 reversible pre-transforms on fast stratified block samples (including `BF16`/`FP16` and `FP32` sign/exponent/mantissa plane splits, stride transposes, `x86` `E8`/`E9` call/jump filtering, and prime/Fibonacci/Lucas predictors) and retains the lowest-entropy candidates.
2. **Lookahead LZ77 Match & Run Extraction**: Extracts repeating byte phrases and runs into planar command, length, offset, and residual literal streams (`-1` through `-9` control hash-chain depth and lazy lookahead).
3. **Singleton-Aligned 3-Plane SHA-256 Decomposition**: Permutes the block's most frequent 16-bit residual words onto singleton SHA-256 buckets (requiring zero disambiguation bits), splits each word into `(rank_hi, rank_lo, packed_ordinals)`, and entropy-codes all three planes via zero-run-length (`RLE0`) + range Asymmetric Numeral Systems (`rANS`).
4. **Multi-Round Convergence**: Feeds the resulting compressed payload back into the next compression round—verifying bit-exact round-trip decoding in memory after every pass—and stops automatically as soon as an additional round fails to reduce total byte size (capped at 24 rounds; incompressible blocks fall back to zero-expansion raw storage).

### 2. 16 Reversible Pre-Transform Sequences

Before entropy coding, `neobyter` tests 16 non-redundant reversible transforms tailored to structured binaries, numerical arrays, executables, and neural-network weights:

| ID | Pre-Transform | Target Data Structure |
| :--- | :--- | :--- |
| `0` | Identity (raw bytes) | General text and unstructured streams |
| `1` | Prime-lag modular delta | Periodic binary records with irregular strides |
| `2` | Twin-prime midpoint XOR predictor | Smoothly varying 8-bit signal and sensor data |
| `3` | Fibonacci-lag modular delta | Multi-scale repeating structures (`1..34` byte lags) |
| `4` | Lucas-XOR 256-entry context delta | Context-correlated bytecode and structured tables |
| `5` | 2nd-order linear byte extrapolation (`2*p1 - p2`) | Linearly ramping counters, timestamps, and gradients |
| `6` | Packed high/low nibble plane split | BCD, hex-like tables, and 4-bit quantized tensors |
| `7` | Gray-code Walsh butterfly + XOR delta | Noisy integers crossing binary power-of-two boundaries |
| `8` | 1st-order ZigZag signed delta | Small signed oscillations concentrated around zero |
| `9` | 16-bit stride-2 byte-plane split + XOR delta | 16-bit PCM audio, `uint16` arrays, and UTF-16 text |
| `10` | 32-bit stride-4 byte-plane split + byte delta | 32-bit integer tables, RGBA pixels, and `uint32` offsets |
| `11` | `BF16` / `FP16` exponent + sign/mantissa split | `.safetensors` / PyTorch 16-bit model weight shards |
| `12` | `FP32` 8-bit exponent + 3 mantissa planes split | 32-bit IEEE-754 floating-point checkpoints and arrays |
| `13` | `x86` `E8`/`E9` relative-to-absolute branch filter | Compiled `x86`/`x86-64` ELF/PE executables and shared libraries |
| `14` | `8x8` bit-matrix transpose | Bitmasks, monochrome bitmaps, and flag arrays |
| `15` | 64-bit stride-8 column transpose | `uint64` / `double` arrays and 64-bit relocation tables |

### 3. Streaming Gear + 256-Bit SHA-256 CDC Deduplication

Prior to block compression, `neobyter` passes the input stream through a Content-Defined Chunking (CDC) stage:

- **Shift-Resistant Chunking**: A 64-bit Gear rolling hash cuts chunks at natural content boundaries (`2 KiB` minimum, `~8 KiB` average, `32 KiB` maximum), aligning block slices so inserted or deleted bytes in one file do not invalidate downstream chunks.
- **Cryptographic Exact Matching**: Chunks `>= 1 KiB` are indexed by their full 256-bit SHA-256 digest and verified byte-for-byte against a bounded sliding ring buffer (`4–32 MiB` depending on available RAM), deduplicating repeated sections across large archives while keeping memory usage constant.

### 4. Ultra Mode (`-u` / `--ultra`)

Passing `-u` or `--ultra` expands each multi-round pass from the default SHA-256 engine into a full 8-codec tournament plus adaptive sub-block partitioning (`64 KiB` sub-blocks for `<= 4 MiB` blocks, `256 KiB` sub-blocks for `> 4 MiB` blocks):

| Codec ID | Name | Technique |
| :--- | :--- | :--- |
| `0` | `sha256-multiround` | Lookahead LZ + 16 sequences + singleton-aligned 3-plane SHA-256 rainbow `RLE0`/`rANS` |
| `1` | `lz77-fast` | Fast single-probe LZ77 + planar `rANS` |
| `2` | `lz-huffman` | Deep hash-chain LZ77 + canonical Huffman literal/command coding |
| `3` | `bwt-mtf-rans` | Induced/doubling Burrows-Wheeler Transform + Move-To-Front + `RLE0` + `rANS` |
| `4` | `lz-rans-planar` | Maximum-depth lazy lookahead LZ77 + decoupled 4-plane `RLE0`/`rANS` |
| `5` | `shuffle-delta` | Multi-width byte/float plane shuffles (`16`/`32`-bit & `BF16`/`FP32`) + LZ/SHA-256 |
| `6` | `order1-rans` | 64-bucket context-adaptive Order-1 Markov `rANS` |
| `7` | `bittuple-sieve` | Bit-plane transpose + nibble run/entropy sieve |

### 5. Streaming `NBZ3` Container & Session-Numbered Hotkeys

- **Container Layout**: Every `.nbz` and `.tar.nbz` stream uses the big-endian `NBZ3` v3 framing format: a 32-byte `NBZ3` header, an optional `META` single-file attribute frame, sequential `BLK3` compressed block frames (each carrying a 128-bit SHA-256 digest and optional `CDC` recipe), an optional compressed `NBZI` tar member directory for fast `-l` listing, and a 24-byte `END3` trailer with total block/byte counts and an end-to-end stream SHA-256 digest. Multi-file `.tar.nbz` streams encapsulate standard POSIX `USTAR` headers with `PAX` extended headers (`path`, `linkpath`, `size`) for long paths and files `> 8 GiB`.
- **Immutable Session File IDs**: Multi-file runs register every discovered path sequentially as `[#1]`, `[#2]`, ..., `[#N]` for the lifetime of the process. Because IDs never renumber when earlier files finish, interactive hotkeys always target the exact file you intended.

## Compilation Procedure

### Prerequisites

- **Operating System**: Linux, WSL2, FreeBSD/OpenBSD/NetBSD, or macOS (any POSIX.1-2008 environment)
- **Compiler**: `gcc` (4.9+) or `clang` (3.8+)
- **System Libraries**: Standard C library (`libc`), POSIX threads (`-pthread`), and math library (`-lm`)

### Standard Release Build

Compile an optimized binary with GCC:

```bash
gcc -O3 -Wall -Wextra -Wpedantic -pthread neobyter.c -o neobyter -lm
```

Or with Clang:

```bash
clang -O3 -Wall -Wextra -Wpedantic -pthread neobyter.c -o neobyter -lm
```

### Native CPU Tuning & Static Builds

For maximum throughput on the local machine:

```bash
gcc -O3 -march=native -flto -pthread neobyter.c -o neobyter -lm
```

For a self-contained static Linux executable (using `musl-gcc` or static `glibc`/`pthread` where installed):

```bash
musl-gcc -O3 -static -pthread neobyter.c -o neobyter -lm
```

### Verification & Built-In Self-Test

After compiling, confirm the binary version and run the built-in 5-stage self-test suite (validates the [FIPS PUB 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) SHA-256 vector and 65,536-word rainbow bijection, `BF16` `.safetensors` multi-round compression, streaming CDC ring deduplication, `-u` 8-codec tournament round-trips, and `NBZ3` bit-rot detection):

```bash
./neobyter -V
./neobyter --test
```

### Optional Sanitizer Build (For Development & Auditing)

```bash
gcc -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer \
    -Wall -Wextra -Wpedantic -pthread neobyter.c -o neobyter_san -lm
./neobyter_san --test
```

### System-Wide Installation

```bash
sudo install -m 0755 neobyter /usr/local/bin/neobyter
```

## Quick-Start Usage

```bash
# Compress a single file with the default multi-round SHA-256 engine (-> weights.safetensors.nbz)
./neobyter -c weights.safetensors

# Compress a multi-GB model shard using 64 MiB blocks, max lookahead (--best), and verbose stats
./neobyter -a --best -b 64 -v model-00001-of-00062.safetensors

# Compress a directory into a multi-file .tar.nbz archive using Ultra 8-codec mode (-u)
./neobyter -c -u src_project/ -o src_project.tar.nbz

# Append new files to an existing .tar.nbz archive
./neobyter -a notes.md benchmarks.csv src_project.tar.nbz

# List archive metadata, member IDs, permissions, and per-block codecs
./neobyter -l -v src_project.tar.nbz

# Verify archive SHA-256 integrity without writing files to disk
./neobyter -t src_project.tar.nbz

# Extract an archive into a target directory
./neobyter -x src_project.tar.nbz -C ./restored/

# Extract a specific member or byte slice [offset:length] to stdout
./neobyter --extract-file "*.csv" --byte-range 0:4096 --stdout src_project.tar.nbz

# Remove matching members from an existing .tar.nbz archive
./neobyter --remove "*.tmp" src_project.tar.nbz

# Stream via standard input and standard output pipes
cat dataset.jsonl | ./neobyter -c --stdout > dataset.jsonl.nbz
./neobyter -t - < dataset.jsonl.nbz
./neobyter -x --stdout < dataset.jsonl.nbz > dataset.restored.jsonl
```

## Command-Line Options

| Option | Description |
| :--- | :--- |
| `-c`, `--create` | Create a new `.nbz` or `.tar.nbz` archive |
| `-a`, `--add`, `--append` | Create a new archive or append inputs to an existing `.tar.nbz` |
| `-x`, `--extract` | Extract files from an archive |
| `-l`, `--list` | List archive header details and indexed member entries |
| `-t`, `--test`, `--self-test` | Verify archive SHA-256 integrity, or run the built-in self-test when no archive is given (use `-t -` for piped `stdin`) |
| `--remove <GLOB>` | Remove matching member(s) from an existing `.tar.nbz` archive |
| `-u`, `--ultra` | Race all 8 compression algorithms + sub-block splits across rounds |
| `-1` .. `-9`, `--fast`, `--best` | Set lookahead effort level (`-1` fastest, `-6` default, `-9` deepest) |
| `-j`, `--threads <N>` | Maximum worker threads for compression and decompression (`0` = auto cores) |
| `-b`, `--block-size <SIZE>` | Uncompressed block size from `64K` to `64M` (bare integer = MiB; default `4M`) |
| `-o`, `--output <PATH>` | Explicit output archive path (create) or destination file/dir (extract) |
| `-C`, `--directory <DIR>` | Change to `<DIR>` before archiving or extracting |
| `--stdout` | Write compressed or extracted data to standard output |
| `-f`, `--force` | Overwrite existing output targets without prompting |
| `-n`, `--no-clobber` | Skip existing destination files during extraction |
| `--extract-file <GLOB>` | Extract only member paths matching `<GLOB>` from a `.tar.nbz` archive |
| `--byte-range <OFF:LEN>` | Emit only byte range `[OFF, OFF + LEN)` of extracted content |
| `-r`, `--recursive` / `--no-recursive` | Enable (default) or disable directory recursion |
| `-P`, `--no-dereference` | Store symbolic links as links rather than following targets (default) |
| `-L`, `--dereference` | Follow symbolic links with ancestor cycle detection |
| `--include <GLOB>` / `--exclude <GLOB>` | Filter archived or extracted paths by comma-separated or repeatable globs |
| `--no-hidden` | Skip hidden dotfiles and dot-directories |
| `--no-metadata` | Omit POSIX `uid`/`gid`, permissions, and `mtime` metadata |
| `--no-checksum` | Skip SHA-256 verification during extraction |
| `--dry-run` | Print the sequential `[#1..#N]` execution plan without writing to disk |
| `-q`, `--quiet` / `-v`, `--verbose` | Suppress progress output (`-q`) or print per-block codec diagnostics (`-v`) |
| `-h`, `--help` / `-V`, `--version` | Print CLI help or version banner and exit |

## Interactive Live Hotkeys

When running interactively in a terminal (`TTY`), `neobyter` listens on `/dev/tty` without interfering with `stdin`/`stdout` data streams:

| Key Sequence | Action |
| :--- | :--- |
| `f` or `<digits>f` | Finish active file (or session file `#<digits>`) after its first compression round |
| `k` or `<digits>k` | Skip the next queued file (or queued session file `#<digits>`) before archiving |
| `l` | Print recent sequential session entries (`[#1..#N]`) and their current states |
| `p` | Pause or resume worker threads cleanly between blocks |
| `s` | Stop after active blocks finish and finalize a valid archive on disk |
| `h` or `?` | Display the live hotkey cheat sheet |
| `Backspace` / `Esc` | Edit or clear the typed `<digits>` target prefix |
| `Ctrl+C` | Abort immediately, restore terminal settings, and unlink temporary output |

## License Information

`neobyter` is dual-licensed under **`MIT OR 0BSD`** (`SPDX-License-Identifier: MIT OR 0BSD`), Copyright (c) 2026 neobyter contributors. You may use, copy, modify, merge, publish, distribute, or embed `neobyter.c` under the terms of **either** license at your option:

- **[MIT License](https://spdx.org/licenses/MIT.html) (`MIT`)**: Standard permissive open-source license requiring preservation of the copyright and permission notice in substantial copies.
- **[BSD Zero Clause License](https://spdx.org/licenses/0BSD.html) (`0BSD`)**: Public-domain-equivalent permissive license granting unrestricted use, modification, and redistribution—in source or binary form—without requiring attribution notices.

For a [Codeberg repository](https://docs.codeberg.org/getting-started/first-repository/), keep the `SPDX-License-Identifier: MIT OR 0BSD` tag at the top of `neobyter.c` and commit either separate `LICENSE-MIT` and `LICENSE-0BSD` files in the repository root or a combined `LICENSE` file containing the two texts below.

### Option A: BSD Zero Clause License (`0BSD`)

```text
BSD Zero Clause License

Copyright (c) 2026 neobyter contributors

Permission to use, copy, modify, and/or distribute this software for any
purpose with or without fee is hereby granted.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES WITH
REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY
AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT,
INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM
LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR
OTHER TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR
PERFORMANCE OF THIS SOFTWARE.
```

### Option B: MIT License (`MIT`)

```text
MIT License

Copyright (c) 2026 neo

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```