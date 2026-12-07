# neobyter

`neobyter` (version `5.0.0`) is a single-file, 100% pure-`C` cross-platform streaming archiver, multi-codec compressor, content-defined & content-addressed clone deduplicator, multi-`GPU` compute engine, and bit-exact 30-format nested archive recompressor using the `NBZ3` container format (version 3). it combines whole-file/archive-capsule zero-payload `SHA-256` clone deduplication (`'C'` / `'c'`) with compact `USTAR` + `NBZI` V2 front-coded path metadata (adding `< 100 B` for identical files or nested archives of any size), 1024-bit `FIPS` 202 `SHAKE-256` content-defined chunking (`CDC`), `SHA-256` and `SHA-512` rainbow dictionaries (16-bit, 20-bit, and 24-bit `mmap` tables with `BF16` and `FP8` floating-point submodes), 64-bit big-hash `LZ` with `ARM64` and x86 executable filters, `BWT` + `MTF` + `rANS`, an 11-model context mixer (`CM`), live multi-level embedded filename progress (`outer.iso > pkg.rar > inner.zip > ...`), configurable 5-layer default or unlimited embedded archive depth, and zero-`SDK` heterogeneous multi-`GPU` compute acceleration in bounded `O(1)` streaming `RAM`.

## table of contents.

1. [building from source (linux, macos, and windows).](#building-from-source-linux-macos-and-windows)
2. [quick start examples.](#quick-start-examples)
3. [operation modes.](#operation-modes)
4. [compression levels, codecs, gpu pool, and tuning flags.](#compression-levels-codecs-gpu-pool-and-tuning-flags)
5. [input, output, filtering, and random-access flags.](#input-output-filtering-and-random-access-flags)
6. [bit-exact 30-format nested archive recompression & multi-level depth.](#bit-exact-30-format-nested-archive-recompression--multi-level-depth)
7. [multi-gpu, industrial, and chinese gpu acceleration.](#multi-gpu-industrial-and-chinese-gpu-acceleration)
8. [interactive terminal hotkeys.](#interactive-terminal-hotkeys)
9. [environment variables and exit status.](#environment-variables-and-exit-status)
10. [copyright and license of neobyter.](#copyright-and-license-of-neobyter)
11. [third-party external archive utilities: copyright and copyleft notices.](#third-party-external-archive-utilities-copyright-and-copyleft-notices)

## building from source (linux, macos, and windows).

`neobyter` is 100% pure `C` (zero embedded `Python` code or runtime scripting dependencies) and self-contained in a single file `neobyter.c`. no external compression headers or `GPU` `SDK` headers are required at compile time (`zlib`/`bz2`/`zstd` and all 13 `GPU` compute driver `API`s are resolved dynamically at runtime via `dlopen` / `LoadLibraryA`, with built-in pure-`C` `RFC` 1951 `inflate`/`deflate`, `CRC-32`, `Adler-32`, and `LZW` fallbacks).

- **linux and `BSD`/`POSIX` (`GCC` or `Clang`):**

```sh
gcc -O3 -Wall -Wextra -Wpedantic -pthread neobyter.c -o neobyter -lm
```

- **macOS (`Apple Silicon` `M1`–`M4` and `Intel` `x86_64`):**

```sh
clang -O3 -Wall -Wextra -Wpedantic -pthread neobyter.c -o neobyter -lm
```

- **windows (`MinGW-w64`, `Clang`, or `MSVC` `cl.exe` — zero external `SDK`s required):**

```sh
x86_64-w64-mingw32-gcc -O3 -Wall -Wextra neobyter.c -o neobyter.exe
cl /O2 /W3 neobyter.c /Fe:neobyter.exe
```

on `x86`/`x86_64` and `ARM64` hosts across linux, macOS, and windows, `neobyter.c` automatically detects hardware `SHA-256` instructions at runtime (`x86` `SHA-NI` via `CPUID` and `ARMv8` `FEAT_SHA256` via `getauxval`, `sysctlbyname`, or `IsProcessorFeaturePresent`), enables 64-bit large-file offsets (`_FILE_OFFSET_BITS = 64` / `_stat64`), and falls back cleanly to portable scalar `C` on all other architectures.

to run all 13 built-in codec, `CDC`, container bit-rot, pure-`C` archive recompression, and multi-`GPU` compute pool self-tests after building:

```sh
./neobyter --test
./neobyter --gpu=all --test
```

## quick start examples.

- compress a single file into `report.pdf.nbz` at default level `-6`:

```sh
./neobyter -c report.pdf
```

- archive a directory tree into `project.tar.nbz` using level `-9` and 8 worker threads:

```sh
./neobyter -9 -j 8 -c -o project.tar.nbz ./project
```

- archive multiple directories and package files using ultra 15-codec tournament mode (`-u`):

```sh
./neobyter -u -9 -c -o release.tar.nbz ./src ./docs ./packages
```

- list archive contents (`-l`), or include per-block codec and `CDC` diagnostics (`-l -v`):

```sh
./neobyter -l release.tar.nbz
./neobyter -l -v release.tar.nbz
```

- verify archive integrity (`SHA-256` header, per-block `SHA-256` digests, global stream `SHA-256`, `USTAR`/`PAX` headers, and nested recompression capsules) without writing to disk:

```sh
./neobyter -t release.tar.nbz
```

- extract an archive into a target directory (`-C`):

```sh
./neobyter -x release.tar.nbz -C ./unpacked
```

- stream data from standard input to standard output in `O(1)` `RAM`:

```sh
cat dataset.bin | ./neobyter -3 -c - --stdout > dataset.bin.nbz
./neobyter -x dataset.bin.nbz --stdout > dataset.restored.bin
```

- extract a single matching member (`--extract-file`) or a specific byte slice (`--byte-range` in `offset:length` bytes) directly to standard output:

```sh
./neobyter --extract-file "src/*.c" release.tar.nbz --stdout > combined.c
./neobyter --extract-file "packages/image.iso" --byte-range 32768:2048 release.tar.nbz -o pvd.bin
```

- append new files to an existing `.tar.nbz` archive (`-a`) while deduplicating against existing `CDC` chunks, or remove members (`--remove`):

```sh
./neobyter -a -o project.tar.nbz ./new_module
./neobyter --remove "*.log" project.tar.nbz
```

## operation modes.

exactly one primary operation mode must be selected per invocation:

- `-c`, `--create`: create a new `.nbz` (single regular file or `stdin` stream) or `.tar.nbz` (directory or multi-file `USTAR`/`PAX` archive). if `-o <path>` is omitted:
  - with one input `<file>`, output defaults to `<file>.nbz` (or `<dir>.tar.nbz` for a directory).
  - with multiple positional arguments, the final argument is treated as the output archive path; `neobyter` refuses to overwrite an existing non-`.nbz` file unless `-f` is supplied.
- `-a`, `--add`, `--append`: add a single file or `.iso` image to `<file>.nbz` (`./neobyter -a image.iso`), or append one or more files or directories (`-a <archive.tar.nbz> <inputs...>` or `-a -o <archive.tar.nbz> <inputs...>`) to a `.tar.nbz` archive, preserving cross-archive `CDC` deduplication, nested archive recompression, and atomic `NBZI` footer updates.
- `-x`, `--extract`: extract all or selected members from an `.nbz` or `.tar.nbz` archive, verifying `SHA-256` digests on every block and reconstructing any recompressed nested archives bit-for-bit.
- `-l`, `--list`: list archive header metadata, compression settings, and member entries in `O(1)` `RAM` using the `NBZI` trailer index (supports both compact V2 front-coded delta indexes and legacy V1 indexes). combine with `-v` to inspect `[recompressed]` capsules, `[dedup-clone]` zero-payload content-addressed duplicates, and each block's uncompressed size, compressed size, round count, and winning codec.
- `-t`, `--test`, `--self-test`:
  - when invoked with no archive path (`./neobyter --test`), runs the 13 built-in internal codec, `CDC`, recompression, and `GPU` pool self-tests.
  - when invoked with one or more archive paths (`./neobyter -t archive.tar.nbz` or `./neobyter -t -` for `stdin`), performs a full streaming decompression and `SHA-256` integrity check without modifying the filesystem.
- `--remove <glob>`: stream-repack an existing `.tar.nbz` archive atomically while removing all members matching `<glob>` (repeatable). if a removed member is the primary source of one or more surviving `[dedup-clone]` entries, `neobyter` automatically promotes the first surviving clone into a full primary member and retargets any remaining clones so the archive stays 100% self-contained.

## compression levels, codecs, gpu pool, and tuning flags.

`neobyter` always attempts compression on every block first (even when zero-order entropy `H0` is near `8.0` bits/B, such as byte-shuffled or `XOR`/floating-point data) and stores a block uncompressed (raw stored, `rounds = 0`) if and only if no enabled codec reduces its byte length below the input block size.

- `-1` .. `-9` (`--fast` = `-1`, `--best` = `-9`; default: `-6`): select compression effort, search depth, and active codecs:
  - `-1` .. `-3`: fast `SHA-512` / `SHA-256` rainbow passes and 64-bit big-hash `LZ` with adaptive `rANS` / huffman back-ends.
  - `-4` .. `-7`: adds 24-bit `SHAKE-256` rainbow (`BF16`, `FP8`, and 24-bit tuple submodes), x86 `E8`/`E9` and `ARM64` `BL`+`ADRP` executable filters (`-5`+), and clustered order-1 / big-hash order-2 context `rANS` with 64-bit order-8 `LZP`.
  - `-8` .. `-9`: adds 4 `MiB` large-window `BWT` + `MTF` + bijective run-a/run-b context `rANS` (`-8`+) and the 11-model big-hash context mixer (`CM`) with match model (`-9`).
- `-u`, `--ultra`: enable the full 15-codec tournament (`SHA-512` rainbow, 24-bit `SHAKE-256` rainbow, `SHA-256` rainbow, big-hash `LZ` across raw/executable/2B/4B/8B/16B byte-plane shuffles, order-2/`LZP` context `rANS`, 4 `MiB` `BWT`, `BWT`+`MTF`+`rANS`, `LZ77`-fast, `LZ`-huffman, order-1 `rANS`, bit-tuple sieve, and 11-model big-hash `CM`) plus 256 `KiB` heterogeneous sub-block splitting.
- `-b`, `--block-size <size>`: set uncompressed block size from `64K` (`64 KiB`) up to `64M` (`64 MiB`); bare integers denote `MiB` (default: `4M`, i.e., `4 MiB`).
- `-j`, `--threads <n>`: set worker thread count (`0` = auto-detect online `CPU` cores, `1..256` explicit; default: auto-detected cores).
- `--cdc-avg <size>`: set average `SHAKE-256` gear `CDC` chunk size (`1K`, `2K`, `4K`, `8K`, or `16K`; default: `4K`, i.e., `4 KiB`).
- `--hash-bits <16..29>`: override context-mixer hash table log2 size (`2^16` to `2^29` slots).
- `--digest-bits <256..4096>`: set `SHAKE-256` `CDC` chunk fingerprint width in bits (must be a multiple of 8; default: `1024`).
- `--disk-cache <dir>`: directory used for persistent `mmap` rainbow lookup tables and helper caches (default: `.nb5_cache` or `$HOME/.cache/neobyter`).
- `--recompress` / `--no-recompress`: enable (default) or disable unpacking and bit-exact recompression of recognized nested archive, package, and filesystem formats.
- `--archive-depth <N|unlimited>` (alias `--embed-depth <N|unlimited>`): maximum embedded archive recursion depth inside outer archives (default: `5` embedded archive layers deep; `0` = unpack outer archive only; `unlimited` / `inf` / `-1` = unlimited depth).
- `--unlimited-depth`: shorthand for `--archive-depth=unlimited`, recursing through arbitrarily deep embedded archive hierarchies backed by a dynamic heap capsule stack.
- `--gpu[=SPEC]`: configure the `GPU` compute pool (`auto` default, `all`, `metal`, `cuda`, `musa`, `ixuca`, `dlgpu`, `hip`, `dtk`, `maca`, `supa`, `tops`, `vulkan`, `opencl`, `d3d12`, or heterogeneous combinations such as `--gpu=cuda+vulkan`, `--gpu=musa+opencl`, `--gpu=vulkan+opencl`).
- `--gpu-devices <LIST>`: select specific active `GPU` pool device indices (e.g., `--gpu-devices 0,1,2`).
- `--no-gpu`: disable `GPU` compute offload and use pure `SIMD` multi-threaded `CPU` execution.
- `--gpu-info`: display detected `GPU`s/accelerators (consumer, workstation, datacenter, and Chinese `GPU`s), `VRAM`, compute units, load-balance weights, and `NIST` canary status, then exit.

## input, output, filtering, and random-access flags.

- `-o`, `--output <path>`: explicit output archive path (for `-c` / `-a`) or destination file/directory path (for `-x`; pass `-` for standard output).
- `-C`, `--directory <dir>`: change working directory to `<dir>` before reading inputs or extracting outputs.
- `--stdout`: write compressed archive bytes or extracted file data to standard output (`stdout`).
- `-f`, `--force`: overwrite existing destination files or archives without prompting.
- `-n`, `--no-clobber`: skip existing files during extraction or creation instead of overwriting them.
- `--extract-file <glob>`: extract only archive member(s) matching `<glob>` (implies `-x`; repeatable or comma-separated).
- `--byte-range <off:len>`: output only the half-open byte interval `[off, off + len)` (in bytes, `B`) of the extracted file or matched `--extract-file` member. uses the `NBZI` block index to skip unrelated blocks in `O(1)` time.
- `-r`, `--recursive` / `--no-recursive`: recurse into input directories (default: enabled) or store directory entries without descending.
- `-P`, `--no-dereference`: store symbolic links as symbolic links (default).
- `-L`, `--dereference`: follow symbolic links and archive their target files (with filesystem cycle detection).
- `--include <glob>`: archive or extract only paths matching `<glob>` (repeatable or comma-separated).
- `--exclude <glob>`: skip paths matching `<glob>` (repeatable or comma-separated).
- `--no-hidden`: skip hidden dot-files and dot-directories (names starting with `.`).
- `--no-metadata`: omit `UID`, `GID`, ownership names, file modes, and modification timestamps (`mtime` = `0`) for deterministic reproducible archives, or skip restoring permissions/timestamps on extraction.
- `--no-checksum`: skip `SHA-256` block digest verification during extraction (not recommended except for benchmarking).
- `--dry-run`: print the numbered `[#1..#n]` execution plan without creating or modifying any files on disk.
- `-q`, `--quiet`: suppress progress indicators and non-error diagnostic output.
- `-v`, `--verbose`: print per-file `[#seq]` progress and per-block codec selection diagnostics.
- `-h`, `--help`: display command-line usage summary and exit.
- `-V`, `--version`: display `neobyter` version, `NBZ3` protocol version, and copyright notice, then exit.

## bit-exact 30-format nested archive recompression & multi-level depth.

unless `--no-recompress` is specified, `neobyter` inspects input files (up to `1 TiB` for streaming `.iso` optical images and `32 GiB` for other archive formats) by magic header and transparently unpacks **30** archive, compressed-stream, package, and read-only filesystem formats into `NBZR` recompression capsules. by default, `neobyter` traverses **5 layers of embedded archives** deep inside any outer archive (e.g., `outer.iso > box.rar > mod.zip > pkg.deb > data.tar.xz > bundle.tar`), configurable to any chosen depth `--archive-depth=<N>` or `--unlimited-depth`.

as compression progresses, `neobyter` continuously displays the currently compressing filename — including full multi-level embedded archive breadcrumbs (`a.iso > b.tar.gz > c.af > d.z.z > d.z`) — across live `TTY` progress bars, `[recompress]` announcements, and verbose `[block N]` diagnostics. inner files with restrictive modes (such as `0000` or `0007`) are safely staged with owner read/write permissions on scratch storage while preserving their exact original `POSIX` mode bits in the container metadata.

supported formats (with pure-`C` in-process `@nbz-c` analyzers/builders and cryptographically verified tools in `./tools/bin`):

1. `.gz` / `.tgz` / `.svgz` / `.zabw` (100% pure-`C` `NGM1` `RFC` 1952 `zlib` window-bits/memory-level/strategy analyzer & rebuilder + `gzip` 1.14 / `pigz` 2.8).
2. `.zlib` / `.zz` (100% pure-`C` `NZL1` `RFC` 1950 raw `zlib` stream + `Adler-32` analyzer & rebuilder).
3. `.bz2` / `.tbz2` (`bzip2` 1.0.8, `pbzip2` 1.1.13, `lbzip2` 2.5, and dynamic `libbz2`).
4. `.xz` / `.txz` (`xz` 5.8.5 single-stream, multi-threaded `-T`, and low-`RAM` `-M` streams).
5. `.lzma` / `.tlz` (standalone `LZMA` streams via `xz` 5.8.5).
6. `.zst` / `.tzst` (`zstd` 1.6.0 standard, `--ultra`, and `--long` frames).
7. `.lz4` / `.tlz4` (`lz4` 1.11.1 `RFC` 8878 and legacy frames).
8. `.Z` / `.taz` (100% pure-`C` `LZW` decoder + `ncompress` 5.0).
9. `.lz` (`lzip` 1.25 and `plzip` 1.12 members).
10. `.lzo` / `.tzo` (`lzop` 1.04 `LZO1X` streams).
11. `.br` / `.tbr` (`brotli` 1.1.0 streams across window sizes `10..24` and qualities `0..11`).
12. `.lrz` (`lrzip` 0.660 long-range `ZIP` across `lzma`/`bzip2`/`gzip`/`lzo`/`zpaq` back-ends).
13. `.rz` (`rzip` 2.1 large-window dictionary streams).
14. `.tar` / `.ustar` / `.pax` / `.gnutar` (100% pure-`C` standalone `TAR` decomposer & skeleton rebuilder).
15. `.zip` / `.jar` / `.war` / `.apk` / `.whl` / `.nupkg` / `.epub` / `.docx` / `.odt` (100% pure-`C` `NZM2` `ZIP`/`ZIP64` analyzer & rebuilder supporting `stored`, `deflate`, `bzip2`, `LZMA`, and `zstd` + Info-`ZIP` 3.0).
16. `.rar` / `.cbr` (100% pure-`C` `RAR4` and `RAR5` `NRR1` stored-extent splicer for `-m0` and mixed multimedia/archive `RAR`s + `unrar` 7.3.2 / `bsdtar` 3.8.11 + `rar` candidate search).
17. `.cab` / `.msu` / `.diagcab` (100% pure-`C` `NCB1` Microsoft Cabinet `Stored` and `MSZIP` `RFC` 1951 analyzer & rebuilder + `cabextract` 1.11 / `lcab` 1.0b12).
18. `.7z` (`7zz` 26.06 solid and non-solid `LZMA2`, `LZMA`, `bzip2`, `PPMd`, and `BCJ2` archives).
19. `.cpio` / `.af` (100% pure-`C` `NCM1` `SVR4` `newc`/`crc`, `POSIX` `odc`, and binary `0x71C7` `cpio` & `afio` 2.5.2 containers).
20. `.deb` / `.udeb` / `.ipk` / `.ar` / `.a` (100% pure-`C` `NAM1` `Unix` `!<arch>` and `BSD` `#1/` extended-name analyzer & rebuilder).
21. `.rpm` / `.srpm` (100% pure-`C` `NRM1` `RPM` v3/v4 lead/signature/header + compressed `cpio` payload splicer).
22. `.xar` / `.pkg` (100% pure-`C` `NXR1` `XAR` `zlib`-compressed `XML` `TOC` + heap extent splicer).
23. `.warc` (100% pure-`C` `NWC1` `ISO` 28500 `WARC/1.0` & `WARC/1.1` record payload splicer).
24. `.arj` (100% pure-`C` `NAJ1` stored-extent splicer + `arj` 3.10.22 `-m1..-m4` search).
25. `.lzh` / `.lha` (100% pure-`C` `NLH1` `-lh0-`/`-lz4-` stored-extent splicer + `lhasa` 0.5.0).
26. `.zpaq` (`zpaq` 7.15 journaling/deduplicating archives across `-m1..-m5`).
27. `.wim` / `.esd` / `.swm` (Windows Imaging Format via `wimlib-imagex`).
28. `.erofs` (Linux Enhanced Read-Only File System via `fsck.erofs` / `mkfs.erofs`).
29. `.squashfs` / `.sfs` / `.snap` (`squashfs-tools` 4.7.5 across `gzip`, `xz`, `lzo`, `lz4`, and `zstd`).
30. `.iso` / `.udf` (100% pure-`C` `NISO\x02` streaming `ISO` 9660 / Joliet / Rock Ridge / El Torito / `UDF` extent decomposition).

during creation (`-c` / `-a`), `neobyter` extracts inner payloads so identical data shared across different archive formats deduplicates globally via `SHAKE-256` `CDC` and `NBZ3` block codecs, probes pure-`C` `@nbz-c` builders or external tool flags + `LD_PRELOAD`-emulated `RAM`/`CPU` budgets for a bit-exact reconstruction recipe (while maintaining full backward compatibility on extraction with legacy `__NBZ_HELPER__` archives without needing `python3`), and stores a compact `LZ` byte-delta patch whenever minor encoder drift remains. during verification (`-t`) or extraction (`-x`), `neobyter` reconstructs every nested layer and verifies its 256-bit `SHA-256` digest before emitting a single byte.

## multi-gpu, industrial, and chinese gpu acceleration.

`neobyter` includes a zero-`SDK` dynamic multi-`GPU` compute pool engine (`NBZ_MAX_GPU_DEVS = 32`) that accelerates 24-bit `SHAKE-256` and 20-bit `SHA-512` rainbow generation, batch 1024-bit `SHAKE-256` `CDC` chunk hashing, batch per-block `SHA-256` digests, and 16-sequence multi-window byte-plane transforms while producing 100% bit-exact `NBZ3` streams identical to `CPU`-only builds:

- **compute `API`s (dynamically loaded at runtime):** Apple `Metal`, `NVIDIA` `CUDA`, Moore Threads `MUSA`, Iluvatar CoreX `IXUCA`, Denglin `DLGPU`, `AMD` `HIP`/`ROCm`, Hygon `DTK`, MetaX `MACA`, Biren `SUPA`, Enflame `Tops`, `Vulkan` 1.0+, `OpenCL` 1.2+, and Windows `Direct3D 12`.
- **industrial, workstation, and consumer `GPU`s:** `NVIDIA` (`Tesla`, `A100`, `H100`, `H200`, `B200`, `L40S`, `RTX`), `AMD` (`Instinct` `MI100`/`MI250X`/`MI300X`, `Radeon Pro`/`RX`), `Intel` (`Data Center GPU Max`/`Flex`, `Arc`), `Apple` (`M1`–`M4` `Ultra`), `ARM` `Mali`/`Immortalis`, `Qualcomm` `Adreno`, and `Imagination` `PowerVR`.
- **chinese `GPU`s and datacenter accelerators:** Moore Threads (`MTT` `S4000`/`S3000`/`S80`), MetaX (`MXC500`/`C550`/`N260`), Biren (`BR100`/`BR104`/`BR106`), Iluvatar CoreX (`Tiangai` `BI-V100`/`V150`, `Zhikai` `MR-V100`), Hygon `DCU` (`Z100`/`K100`), Enflame (`CloudBlazer` `T20`/`S60`), Denglin (`Goldwasser`), Zhaoxin/Glenfly (`Arise`), Jingjia Micro (`JM9`/`JM7`), Innosilicon (`Fenghua`), Loongson (`LG100`/`LG200`), Huawei (`Maleoon`/`Ascend`), Cambricon (`MLU`), Kunlunxin (`XPU`), and Vastai.
- **heterogeneous multi-`GPU` pooling:** multiple `GPU`s — including mixed vendors and mixed `API`s simultaneously (e.g., `--gpu=cuda+vulkan`, `--gpu=musa+opencl`, `--gpu=vulkan+opencl`) — are deduplicated by `PCI` bus/domain or `UUID`, verified individually on startup against `NIST` `SHA-256`, `SHA-512`, and 1024-bit `SHAKE-256` hardware canary vectors, and striped proportionally across worker threads by compute-unit weight with instant transparent `CPU` fallback.

## interactive terminal hotkeys.

when running interactively in a terminal (`TTY`) during `-c`, `-a`, or `--remove`, `neobyter` listens on `/dev/tty` for non-destructive single-keystroke controls (optionally prefixed by a file sequence number `<n>`, e.g., typing `12f` targets file `[#12]`):

- `p`: pause or resume worker threads cleanly between operations.
- `[n]f`: switch the active file (or queued file `#n`) to fast single-round completion.
- `<n>k`: skip queued file `#n` before it begins archiving.
- `l`: print the current session file table (`#1..#n`) and each entry's status.
- `s`: stop reading further queued files after active blocks finish and save a valid, finalized `.nbz` / `.tar.nbz` archive.
- `h` or `?`: display the interactive hotkey summary on `stderr`.

## environment variables and exit status.

- `NBZ_TOOLS_DIR`: optional path to a directory containing external archiver binaries (checked first before `<binary_dir>/tools/bin` and standard `$PATH`).
- `TMPDIR`: directory used for temporary isolated workspaces during nested archive probing and reconstruction (cleaned automatically on exit or signal).
- `HOME`: used to locate `$HOME/.cache/neobyter` when `--disk-cache` is not specified and local `.nb5_cache` is unavailable.

exit codes:

- `0`: success (all requested archive, test, list, or extraction operations completed and all `SHA-256` checks passed).
- `1`: error (invalid arguments, `I/O` failure, path-traversal rejection, missing member, or `SHA-256` corruption/bit-rot detected).

## copyright and license of neobyter.

`neobyter` itself (`neobyter.c`) is original standalone software licensed permissively under either the `MIT` license or the `BSD` zero-clause license (`0BSD`), at your option:

```text
Copyright (c) neo
SPDX-License-Identifier: MIT OR 0BSD
```

## third-party external archive utilities: copyright and copyleft notices.

important licensing note on external program invocation: `neobyter` contains **zero** source code, header files, or linked object/library code from any of the third-party compression or archive projects listed below. `neobyter` is compiled solely against the host c standard library (`libc`, `libpthread`, and `libm`). when optional archive recompression is active, `neobyter` merely detects standard container headers and invokes separate external command-line programs out-of-process (`fork` and `execve`) via `NBZ_TOOLS_DIR`, `./tools/bin`, or `$PATH`. because `neobyter` does not copy, modify, or link against any code from these external programs, `neobyter` is not a derivative work of them and its permissive `MIT` or `0BSD` license is completely unaffected by their copyleft (`GPL`, `LGPL`) or permissive licenses.

nevertheless, to credit the authors of every external archiver, library, and toolchain utility that `neobyter` may invoke or interoperate with — and to avoid any ambiguity with legal notices — their exact upstream copyright and license/copyleft statements are reproduced below verbatim with their original capitalisation unmodified:

### 1. `GNU` `gzip` (`gzip` — copyleft: `GPL-3+`).

```text
Copyright (C) 1999, 2009-2023 Free Software Foundation, Inc.
Copyright (C) 1992-1993 Jean-loup Gailly

This program is free software; you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation; either version 3, or (at your option)
any later version.
```

### 2. `pigz` and `zlib` (`pigz`, `unpigz`, `zlib` — permissive: `zlib` license).

```text
Copyright (C) 2007-2023 Mark Adler
Copyright (C) 1995-2024 Jean-loup Gailly and Mark Adler

This software is provided 'as-is', without any express or implied
warranty.  In no event will the authors be held liable for any damages
arising from the use of this software.

Permission is granted to anyone to use this software for any purpose,
including commercial applications, and to alter it and redistribute it
freely, subject to the following restrictions:

1. The origin of this software must not be misrepresented; you must not
   claim that you wrote the original software. If you use this software
   in a product, an acknowledgment in the product documentation would be
   appreciated but is not required.
2. Altered source versions must be plainly marked as such, and must not be
   misrepresented as being the original software.
3. This notice may not be removed or altered from any source distribution.
```

### 3. `bzip2` (`bzip2`, `libbzip2` — permissive: `bzip2` `BSD`-style license).

```text
This program, "bzip2", the associated library "libbzip2", and all
documentation, are copyright (C) 1996-2019 Julian R Seward.  All
rights reserved.
```

### 4. `pbzip2` (`pbzip2` — permissive: `BSD` 4-clause).

```text
This program, "pbzip2" is copyright (C) 2003-2011 Jeff Gilchrist.
Copyright: 2003-2015 Jeff Gilchrist <pbzip2@compression.ca>
```

### 5. `lbzip2` (`lbzip2` — copyleft: `GPL-3+`).

```text
Copyright (C) 2011, 2012, 2013, 2014 Mikolaj Izdebski
Copyright (C) 2008, 2009, 2010 Laszlo Ersek

This program is free software; you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation; either version 3, or (at your option)
any later version.
```

### 6. `XZ` utilities (`xz`, `lzma`, `liblzma` — permissive `0BSD` / public domain, with `LGPL-2.1+` and `GPL-2+` helper parts).

```text
Copyright (C) The XZ Utils authors and contributors

  - liblzma is under the BSD Zero Clause License (0BSD).
  - The command line tools xz, xzdec, lzmadec, and lzmainfo are
    under 0BSD except that, on systems that don't have a usable
    getopt_long, GNU getopt_long is compiled and linked in from the
    'lib' directory. The getopt_long code is under GNU LGPLv2.1+.
```

### 7. zstandard (`zstd`, `libzstd` — dual `BSD` 3-clause / copyleft `GPL-2`).

```text
Copyright (c) Meta Platforms, Inc. and affiliates. All rights reserved.

This source code is licensed under both the BSD-style license (found in the
LICENSE file in the root directory of this source tree) and the GPLv2 (found
in the COPYING file in the root directory of this source tree).
You may select, at your option, one of the above-listed licenses.
```

### 8. `LZ4` (`lz4`, `liblz4` — copyleft `GPL-2+` `CLI` and permissive `BSD` 2-clause library).

```text
LZ4cli - LZ4 Command Line Interface
Copyright (C) Yann Collet 2011-2023

LZ4 - Fast LZ compression algorithm
Copyright (C) 2011-2023, Yann Collet.
```

### 9. `lzip`, `lzlib`, and `plzip` (`lzip`, `plzip` — copyleft: `GPL-2+`).

```text
Copyright (C) 2006-2025 Antonio Diaz Diaz.
Copyright (C) 2009 Laszlo Ersek <lacos@caesar.elte.hu>

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 2 of the License, or
(at your option) any later version.
```

### 10. `lzop` and `LZO` (`lzop`, `liblzo2` — copyleft: `GPL-2+`).

```text
Copyright (C) 1996-2017 Markus Franz Xaver Johannes Oberhumer
All Rights Reserved.

lzop and the LZO library are free software; you can redistribute them
and/or modify them under the terms of the GNU General Public License as
published by the Free Software Foundation; either version 2 of
the License, or (at your option) any later version.
```

### 11. brotli (`brotli` — permissive: `MIT` license).

```text
Copyright (c) 2009, 2010, 2013-2016 by the Brotli Authors.
```

### 12. `ncompress` (`compress`, `uncompress` — public domain / unlicense).

```text
Copyright: Public Domain
Placed in the public domain by Spencer W. Thomas and James A. Woods.  Other
authors include: Jim McKie, Steve Davies, Ken Turkowski, Joe Orost, Dave Mack,
and Peter Jannesen, as well as the current maintainer Mike Frysinger.
```

### 13. info-`ZIP` (`zip`, `unzip` — permissive: info-`ZIP` license).

```text
Copyright (c) 1990-2007 Info-ZIP.  All rights reserved.
Copyright (c) 1990-2009 Info-ZIP.  All rights reserved.
```

### 14. 7-`ZIP` (`7zz` — copyleft `LGPL-2.1+`, `BSD` 3-clause, `BSD` 2-clause, and public domain; non-free unrar code excluded in `DFSG` tarball).

```text
7-Zip Copyright (C) 1999-2025 Igor Pavlov.

This library is free software; you can redistribute it and/or
modify it under the terms of the GNU Lesser General Public
License as published by the Free Software Foundation; either
version 2.1 of the License, or (at your option) any later version.
```

### 15. `GNU` `tar` (`tar` — copyleft: `GPL-3+`).

```text
Copyright (C) 1988, 1992, 1993, 1994, 1995, 1996, 1997, 1999, 2000,
2001, 2003, 2004, 2005, 2006, 2007, 2014-2023 Free Software Foundation, Inc.

This program is free software; you can redistribute it and/or modify it
under the terms of the GNU General Public License as published by the
Free Software Foundation; either version 3, or (at your option) any later
version.
```

### 16. `GNU` `cpio` (`cpio` — copyleft: `GPL-3+`).

```text
Copyright (C) 2003-2024 Free Software Foundation, Inc.
Copyright: (C) 1984-2019 Free Software Foundation, Inc.

This program is free software; you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation; either version 3, or (at your option)
any later version.
```

### 17. `squashfs-tools` (`mksquashfs`, `unsquashfs` — copyleft: `GPL-2+`).

```text
Copyright (c) 2002, 2003, 2004, 2005, 2006, 2007, 2008, 2009, 2010, 2011,
2012, 2013, 2014, 2017, 2019, 2021, 2022, 2023
Phillip Lougher <phillip@squashfs.org.uk>

This program is free software; you can redistribute it and/or
modify it under the terms of the GNU General Public License
as published by the Free Software Foundation; either version 2,
or (at your option) any later version.
```

### 18. `GNU` `xorriso`, `libisoburn`, `libisofs`, and `libburn` / `cdrskin` (copyleft: `GPL-2+` / `GPL-3+`).

```text
Copyright (C) 2006-2009 Vreixo Formoso,
Copyright (C) 2006-2023 Thomas Schmitt.
Copyright 2007-2023 Thomas Schmitt, <scdbackup@gmx.net>
Copyright (C) 2008 - 2021 Vreixo Formoso,
Copyright: 2007-2023, Thomas Schmitt <scdbackup@gmx.net>
Copyright: 2007, 2008, Mario Danic <mario.danic@gmail.com>
Copyright: 2012, Vladimir Serbinenko
Copyright (C) 2006-2023 Mario Danic, Thomas Schmitt
Copyright (C) 2002-2006  Derek Foreman and Ben Jansens

This program is free software; you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation; version 2 dated June, 1991, or (at
your option) any later version.
```

### 19. `lrzip` (`lrzip` — copyleft: `GPL-2+` / `GPL-3+`).

```text
Copyright (C) 2006-2011 Con Kolivas
Copyright (C) 2011 Peter Hyman
Copyright (C) 1998-2003 Andrew Tridgell

This program is free software; you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation; either version 2 of the License, or
(at your option) any later version.
```

### 20. `libarchive` (`bsdtar`, `bsdcpio` — permissive: `BSD` 2-clause), `unrar` (RARLab `unrar` license), `cabextract` (`GPL-2+`), `lcab` (`GPL-2+`), `lhasa` (`ISC`), `zpaq` (public domain / `MIT`), `rzip` (`GPL-2+`), `afio` (permissive `afio` license), `GNU` compiler collection (`gcc` — `GPL-3+` with runtime exception), `GNU` `binutils` (`ar` — `GPL-3+`), and `dpkg` (`GPL-2+`).

```text
libarchive / bsdtar / bsdcpio: Copyright (c) 2003-2025 Tim Kientzle and contributors (BSD-2-Clause)
UnRAR source: Copyright (c) 1993-2026 Alexander Roshal (RARLab UnRAR freeware source license)
cabextract: Copyright (C) 2000-2023 Stuart Caie (GPL-2+)
lcab: Copyright (C) 2003 Rien (GPL-2+)
lhasa: Copyright (c) 2011-2023 Simon Howard (ISC License)
zpaq / libzpaq:Placed in the public domain / MIT License by Matt Mahoney (2009-2016)
rzip: Copyright (C) Andrew Tridgell 1998-2003 (GPL-2+)
afio: Copyright (c) 1985 Mark Brukhartz; Koen Holtman

gcc (Debian 14.2.0-19) 14.2.0
Copyright (C) 2024 Free Software Foundation, Inc.

GNU Binutils is Copyright (C) 1990-2025 Free Software Foundation, Inc.

Copyright © 1994 Ian Murdock <imurdock@debian.org>
Copyright © 1994-1999, 2007-2008 Ian Jackson <ijackson@chiark.greenend.org.uk>
```
