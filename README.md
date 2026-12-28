# neobyter

`neobyter` (version `5.3.0`) is a single-file pure-c cross-platform archiver and
17-codec compressor, visual 2.d. vector-image engine (`--visual-vec`), live o.s.
mountable `.nbz` folder system, and 30-format nested archive recompressor in the
n.b.z.3 container. compiled from `neobyter.c` with standard c, math, thread, and
`dlopen` libraries (zero external c headers), `5.3.0` adds `visual-vec2d-536m` a
536,870,912-equation x 16-window (`8.59b`-representation) 2.d. vector-field mode
(`codec 16`), live f.u.s.e.3 plus r.f.c. 4918 webdav `.nbz` folder mounts, win32
plus macos `Neobyter.app` g.u.i.s with explorer/finder new-`.nbz` menus, and the
`47`-k.i.b. `neobyterx` extractor powering small self-extracting `./bin/` tools.

## table of contents.

1. [guarantees, memory, and risks.](#guarantees-memory-and-risks) -- exact scope
2. [evidence, benchmarks, and matrix.](#evidence-benchmarks-and-matrix) -- tests
3. [building and precompiled binaries.](#building-and-precompiled-binaries) -- c
4. [optional drivers and archive tools.](#optional-drivers-and-archive-tools) --
5. [quick start examples.](#quick-start-examples) -- everyday c.l.i. invocations
6. [operation modes.](#operation-modes) -- create, append, extract, list, verify
7. [levels, codecs, g.p.u., and tuning.](#levels-codecs-gpu-and-tuning) -- flags
8. [input, output, and filtering flags.](#input-output-and-filtering-flags) path
9. [clone deduplication (n.b.z.i. v2).](#clone-deduplication-nbzi-v2) -- +19..86
10. [truncated s.h.a.-256 dyadic codec.](#truncated-sha-256-dyadic-codec) -- x4!
11. [nested archive recompression.](#nested-archive-recompression) -- 30 formats
12. [multi-g.p.u. compute acceleration.](#multi-gpu-compute-acceleration) - card
13. [interactive hotkeys and consoles.](#interactive-hotkeys-and-consoles) - key
14. [visual 2.d. vector-image codec.](#visual-2d-vector-image-codec) -- 536.87m!
15. [mountable .nbz folders and g.u.i.s.](#mountable-nbz-folders-and-guis) - dir
16. [neobyterx and compact binaries.](#neobyterx-and-compact-binaries) -- unpack
17. [environment and exit status.](#environment-and-exit-status) -- vars & codes
18. [copyright and license of neobyter.](#copyright-and-license-of-neobyter) --!
19. [third-party archive utility notices.](#third-party-archive-utility-notices)

## guarantees, memory, and risks.

clear definitions of what `neobyter` guarantees, where combinatorics pushes back
against ambition, and which operational caveats matter before archiving backups:

- bit-exact payload restoration and metadata scope: `-t` and `-x` verify 128-bit
  per-block s.h.a.-256 tags, 256-bit whole-stream s.h.a.-256 digests, and nested
  capsule s.h.a.-256 digests before committing output files. regular file bytes,
  symlink targets, and p.o.s.i.x. `mode`, `uid`, `gid`, and `mtime` (with p.a.x.
  nanoseconds inside capsules) restore identically; extended file attributes and
  p.o.s.i.x. a.c.l.s, hard-link inode sharing, and sparse file hole maps are not
  recorded, and unmatched external containers fall back safely to raw byte copy.
- pigeonhole floor on uniform random inputs (bittersweet realization): adding up
  shorter bitstrings `1 + 2 + 4 + ... + 2^(n-1)` yields `2^n - 1`, missing `2^n`
  by one stubborn pigeon -- an off-by-one coincidence proving no hash search nor
  codec shrinks true random noise; `neobyter` stores noise as `rounds = 0` copy.
- build and runtime dependencies: `-static` `musl` linux binaries need zero o.s.
  shared `.so` libraries (disabling `dlopen`), and dynamic binaries link host c,
  c, thread, math, and dynamic loader libraries (`-pthread -lm -ldl`) on demand,
  loading g.p.u. drivers or `zlib`/`bz2`/`zstd` if present. building c11 sources
  requires a c11 compiler (`gcc`, `clang`, `zig cc`, `cl.exe`), python tests use
  `python3`, and non-built-in external archive formats run utilities on `$PATH`.
- stream-length-independent `o(1)` memory: r.a.m. does not scale with archive or
  `.iso` length (`64` m.i.b. vs `24` g.i.b.), scaling instead as `2 * j * block`
  plus active codec tables (`~160` m.i.b. per active 25-bit c.m. worker, a `256`
  m.i.b. `mmap` for 24-bit s.h.a.k.e. rainbow, `<= 160` m.i.b. memoized `sha-bf`
  collision graphs) plus `~48` bytes per unique file or fast c.d.c. chunk entry.
- practical cache, `--no-checksum`, and `SIGKILL` risks: `--disk-cache <folder>`
  unlinks `neobyter`'s own `nbz_*.bin` table files upon every exit (leaving user
  files in shared folders intact, so rainbow tables never persist); passing flag
  `--no-checksum` disables s.h.a.-256 tamper checks; and while `SIGINT` together
  with `SIGTERM` sweeps scratch trees, untrappable `SIGKILL` (`kill -9`) or host
  power-off can leave `nbz_rcmp_*` or `.nb5_cache` directories inside `$TMPDIR`.

## evidence, benchmarks, and matrix.

every claim in this readme can be audited from `neobyter.c` via the built-in 14-
stage self-test, white-box sanitizer test suites, and archive `-t` verification:

```sh
gcc -O3 -Wall -Wextra -Wpedantic -Werror -Werror=frame-larger-than=32768 \
  -pthread neobyter.c -o neobyter -lm -ldl && ./neobyter --test
gcc -O1 -g -fsanitize=address,undefined -Wall -Wextra -Wpedantic -Werror \
  -pthread neobyter.c -o neobyter-asan -lm -ldl && ./neobyter-asan --test
```

- empirical `v5.2.0` benchmarks on `aarch64` linux (`rk3588` 4x `a76` + 4x `a55`
  cores, 100% s.h.a.-256 `-t`/`-x` verified): `21` cross-platform binaries under
  `./bin/` (`19,814,912` b) compress to `7,197,344` b (`36.32%`) at `-6`; adding
  a second identical `64` k.i.b. file clone adds `+24` bytes; `debian-13.8.0` b.
  `.iso` `4` m.i.b. blocks `3207` and `3208` shrink to `1,480,041` b (`35.29%`),
  plus `2,659,667` b (`63.41%`); `4.1` m.i.b. mixed c+binary at `-u -9 --sha-bf`
  (`-b 1m`) finishes encode+extract in `10.4` s (`< 25%` output, `> 25x` quicker
  than `5.1.0`); and `1` m.i.b. `/dev/urandom` noise measures `100.01%` (`+68` b
  n.b.z.3 framing at `rounds = 0`), verifying zero imaginary random compression.
- runtime-tested vs header-verified platform matrix: `linux-arm64` (`glibc` plus
  `-static` `musl`) runs natively under `gcc 14`, a.s.a.n., + u.b.s.a.n.; `x64`,
  32-bit `i686`, `armv7hf`, `riscv64`, `ppc64le`, `mips64el`, plus a 64-bit big-
  endian `mips64` static linux binary pass `--test` and cross-endian `.nbz` i.o.
  round-trips under `qemu-user`; `windows-arm64.exe` and `windows-x86_64.exe` do
  pass console and n.t.f.s. tests under `wine64`; whereas `macos-*` mach-o files
  (`0xcafebabe` 16-k.i.b. universal2) and discrete vendor g.p.u. runtimes absent
  from this a.r.m.64 board are compiler-checked (`-Werror`) and header-verified,
  validating kernel dispatch math against software/c.p.u. n.i.s.t. test vectors.

## building and precompiled binaries.

`neobyter` is 100% pure c (zero embedded python or runtime scripting engines) in
one single file `neobyter.c`. no external codec headers or g.p.u. s.d.k. headers
are required at build time (`zlib`, `bz2`, `zstd`, and all 13 g.p.u. a.p.i.s are
loaded dynamically at runtime via `dlopen` or `LoadLibraryA`, with pure-c r.f.c.
1951 `inflate` and `deflate`, c.r.c.-32, adler-32, and l.z.w. built-in support).

- linux, w.s.l.2 (a.r.m.64 and `x86_64`), and b.s.d. or p.o.s.i.x. (g.c.c. 10 or
  clang 14+; build without `-static` so `dlopen` loads g.p.u. and codec `.so`s):

```sh
gcc -O3 -Wall -Wextra -Wpedantic -Werror=frame-larger-than=32768 -pthread \
  neobyter.c -o neobyter -lm -ldl
# or compile with clang:
clang -O3 -Wall -Wextra -Wpedantic -pthread neobyter.c -o neobyter -lm -ldl
# on w.s.l.2 (/dev/dxg), inspect native direct3d 12 and mesa dozen adapters:
./neobyter --gpu-info
```

- macos (apple silicon `m1..m4`, intel `x86_64`, and 16-kib universal2 bundles):

```sh
clang -O3 -Wall -Wextra -Wpedantic -Wl,-stack_size,0x1000000 -pthread \
  neobyter.c -o neobyter -lm
# cross-compile arm64 and x86_64 slices into a 16-kib universal2 fat binary:
zig cc -target aarch64-macos -O3 -Wall -Wextra -Wpedantic -pthread \
  neobyter.c -o neobyter-macos-arm64
zig cc -target x86_64-macos  -O3 -Wall -Wextra -Wpedantic -pthread \
  neobyter.c -o neobyter-macos-x86_64
lipo -create -segalign arm64 0x4000 -segalign x86_64 0x4000 \
  neobyter-macos-arm64 neobyter-macos-x86_64 -output neobyter-macos-universal
```

- windows (mingw-w64, clang, `zig cc`, and m.s.v.c. `cl.exe` on `x86_64`, `x86`,
  and a.r.m.64, needing zero external s.d.k. headers or static import archives):

```sh
x86_64-w64-mingw32-gcc -O3 -Wall -Wextra -Wpedantic -Wl,--subsystem,console \
  -Wl,--stack,16777216 neobyter.c -o neobyter-windows-x86_64.exe
zig cc -target aarch64-windows-gnu -O3 -Wall -Wextra -Wpedantic \
  -Wl,--subsystem,console -Wl,--stack,16777216 neobyter.c \
  -o neobyter-windows-arm64.exe
zig cc -target x86-windows-gnu -O3 -Wall -Wextra -Wpedantic \
  -Wl,--subsystem,console -Wl,--stack,8388608 neobyter.c \
  -o neobyter-windows-x86.exe
cl /O2 /W3 /F16777216 neobyter.c /Fe:neobyter.exe
```

- portable dynamic (`glibc 2.28+`) and zero-dependency `-static` (`musl`) builds
  cross-compiled across linux c.p.u. targets using `zig cc` version `0.13` plus:

```sh
# dynamic glibc 2.28+ builds (retain dlopen() for runtime g.p.u. drivers):
zig cc -target x86_64-linux-gnu.2.28 -O3 -Wall -Wextra -Wpedantic -pthread \
  neobyter.c -o neobyter-linux-x86_64 -lm -ldl
zig cc -target aarch64-linux-gnu.2.28 -O3 -Wall -Wextra -Wpedantic -pthread \
  neobyter.c -o neobyter-linux-arm64 -lm -ldl
zig cc -target powerpc64le-linux-gnu.2.28 -O3 -Wall -Wextra -Wpedantic \
  -pthread neobyter.c -o neobyter-linux-ppc64le -lm -ldl
zig cc -target mips64-linux-gnuabi64.2.28 -O3 -Wall -Wextra -Wpedantic \
  -pthread neobyter.c -o neobyter-linux-mips64 -lm -ldl

# static musl builds (zero dependencies; use dynamic builds for g.p.u.s):
zig cc -target x86_64-linux-musl -static -O3 -Wall -Wextra -Wpedantic \
  -pthread neobyter.c -o neobyter-linux-x86_64-static -lm
zig cc -target aarch64-linux-musl -static -O3 -Wall -Wextra -Wpedantic \
  -pthread neobyter.c -o neobyter-linux-arm64-static -lm
zig cc -target riscv64-linux-musl -static -O3 -Wall -Wextra -Wpedantic \
  -pthread neobyter.c -o neobyter-linux-riscv64-static -lm
zig cc -target arm-linux-musleabihf -static -O3 -Wall -Wextra -Wpedantic \
  -pthread neobyter.c -o neobyter-linux-armhf-static -lm
```

- sanitizer and white-box unit-test builds (a.s.a.n. + u.b.s.a.n. via macro gate
  `#define NBZ_NO_MAIN` to embed `neobyter.c` directly inside c test harnesses):

```sh
# standalone c.l.i. under a.s.a.n. and u.b.s.a.n.:
gcc -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wall \
  -Wextra -Wpedantic -pthread neobyter.c -o neobyter-asan -lm -ldl
# include neobyter.c directly in a white-box c unit test suite:
gcc -O1 -g -fsanitize=address,undefined -DNBZ_NO_MAIN my_unit_tests.c \
  -lpthread -ldl -lm -o my_unit_tests
```

on `x86`, `x86_64`, and a.r.m.64 hosts across linux, macos, and windows, runtime
checks detect hardware s.h.a.-256 instructions (`x86` s.h.a.-n.i. via c.p.u.i.d.
and a.r.m.v8 `FEAT_SHA256` through `getauxval`, `sysctlbyname`, and win32 kernel
feature queries), enable 64-bit offsets (`_FILE_OFFSET_BITS=64` + `_stat64`), or
fall back cleanly to portable scalar c code on all other hardware architectures.

to execute all 14 built-in codec, c.d.c., truncated s.h.a.-256 dyadic collision,
container bit-rot, pure-c archive recompression, and g.p.u. pool self-tests now:

```sh
./neobyter --test
./neobyter --gpu=all --test
```

precompiled release binaries across 21 platform and architecture targets, listed
inside `SHA256SUMS` and packed in `neobyter-bin.tar.nbz`, reside under `./bin/`:

- linux (`glibc 2.28+` dynamic with `dlopen` g.p.u. offload and static `musl` on
  8 little- and big-endian c.p.u. architectures): `neobyter-linux-arm64` and its
  `-static` twin, `neobyter-linux-x86_64` and `-static`, `neobyter-linux-x86` or
  `-static` (32-bit `i686`), `neobyter-linux-armhf` plus `-static` for a.r.m.v7,
  `neobyter-linux-riscv64-static`, `neobyter-linux-ppc64le` and `-static`, along
  with `neobyter-linux-mips64el`, `neobyter-linux-mips64`, and `-static` builds.
- windows (p.e.32 and p.e.32+ console binaries for windows terminal, powershell,
  `cmd.exe`, legacy `conhost.exe`, conemu, `ansicon`, m.s.y.s.2, plus `mintty`):
  in native a.r.m.64 `neobyter-windows-arm64.exe`, `neobyter-windows-x86_64.exe`
  for 64-bit `x64`, plus 32-bit `x86` console binary `neobyter-windows-x86.exe`.
- macos (64-bit mach-o binaries for `terminal.app`, `iterm2`, `ghostty`, `tmux`,
  `kitty`, `alacritty`, `wezterm`, plus `screen`): `neobyter-macos-arm64` (apple
  silicon), `neobyter-macos-x86_64` (intel), and `neobyter-macos-universal` fat.
- universal terminal rendering (`--term <auto|ansi|dumb|plain>` and `NBZ_TERM`):
  adapts across a.n.s.i. and v.t. consoles, narrow split panes (`>= 20` columns,
  with live `SIGWINCH` resize), detached container p.t.y.s (`docker`, `kubectl`,
  plus `tmux` hotkey fallback), `TERM=dumb`, `NO_ANSI=1`, legacy `conhost` (`\r`
  space-wiped rows with zero a.n.s.i. escape bytes), and non-t.t.y. pipes, using
  monotonic `[xx.x%]` progress on `-c`, `-x`, `-t`, and `-v` without file loops.

## optional drivers and archive tools.

`neobyter` needs zero external drivers, helper tools, or shared libraries to run
its 16-codec compressor, content-addressed `'C'` plus `'c'` clone deduplication,
s.h.a.k.e.-256 fast c.d.c. engine, built-in pure-c container decomposers (`.tar`
and `.gz`, `.zlib`, `.zip`/z.i.p.64, `.cpio`, `.ar`/`.deb`, `.rpm`, `.xar`, `.Z`
streams, `.warc`, and `.iso`/u.d.f.), or `--test` suite. optional runtime g.p.u.
drivers, i.c.d. loaders, and external archivers load dynamically when installed:

### 1. g.p.u. compute drivers, i.c.d. manifests, and kernel device nodes.

to enable g.p.u. offload (`auto` by default, or inspected via `--gpu-info`), run
a dynamically linked build (`neobyter-linux-*` on linux/w.s.l.2, windows `.exe`,
or `neobyter-macos-*` on macos; `-static` `musl` stubs out `dlopen()`) alongside
any one or more of the userspace compute drivers and kernel device nodes listed:

- nvidia c.u.d.a. (`--gpu=cuda`): loads `libcuda.so.1` or `libcuda.so` on linux,
  and `nvcuda.dll` on windows `System32`, over `nvidia` and `nvidia_uvm` modules
  exposing `/dev/nvidiactl`, `/dev/nvidia0..n`, plus `/dev/nvidia-uvm`. headless
  linux hosts without `nvidia-persistenced` should call `nvidia-smi` one time or
  run `nvidia-modprobe -u -c=0` at boot so `/dev/nvidia-uvm` exists for compute.
- a.m.d. r.o.c.m. and h.i.p. (`--gpu=hip`): loads `libamdhip64.so.6` or `.so` on
  linux (normally `/opt/rocm/lib`) or `amdhip64_6.dll` and `amdhip64.dll` on x64
  hosts, backed by `amdgpu` nodes `/dev/kfd` and `/dev/dri/renderD128+` with the
  account added to `render` and `video` (`usermod -aG render,video $USER` once).
- vulkan `1.0` and `1.1+` compute (`--gpu=vulkan`): loads `libvulkan.so.1`, host
  windows `vulkan-1.dll`, or `libvulkan.1.dylib` and `libMoltenVK.dylib` from an
  i.c.d. j.s.o.n. manifest in `/usr/share/vulkan/icd.d` or `/etc/vulkan/icd.d/`,
  windows registry `Vulkan\Drivers`, or `VK_ICD_FILENAMES`. on linux w.s.l.2, it
  defines `DZN_DEBUG=experimental` into `vkCreateInstance` so mesa dozen exposes
  paravirtualised direct3d 12 adapters without requiring manual shell variables.
- direct3d 12 compute (`--gpu=d3d12` on windows and linux w.s.l.2): loads native
  `d3d12.dll` plus `dxgi.dll` or `dxcore.dll` (`D3D12Core.dll`) with signed s.m.
  `6.0` d.x.i.l. blobs embedded inside the binary (needing zero f.x.c. or d.x.c.
  s.d.k. files) and 4-level win32 s.e.h. shim guards. on linux w.s.l.2 with host
  w.d.d.m. `2.9+` driver with `/dev/dxg`, it preloads `/usr/lib/wsl/lib/*.so` by
  absolute path (`libdxcore.so`, `libd3d12.so`, `libd3d12core.so`) at init time.
- open-c.l. `1.2..3.0` (`--gpu=opencl`): loads `libOpenCL.so.1` or `OpenCL.dll`,
  or macos `OpenCL.framework` using `/etc/OpenCL/vendors/*.icd` vendor manifests
  (`intel-opencl-icd` n.e.o., `rocm-opencl-runtime`, `nvidia.icd`, `pocl`, along
  with mesa `rusticl.icd` `RUSTICL_ENABLE=radeonsi,iris,panfrost,asahi`) or host
  windows `OpenCL\Vendors` keys (covering qualcomm adreno and openclon12 `1.2`).
- apple metal (`--gpu=metal`): binds macos `Metal.framework`, `libobjc.A.dylib`,
  and `Foundation.framework`, compiling metal compute kernels in-process on init
  through `MTLDevice newLibraryWithSource:` on every apple silicon or intel mac.
- chinese and industrial g.p.u. runtimes (`--gpu=musa|ixuca|dlgpu|maca|supa|dtk`
  or `tops`): moore threads m.u.s.a. (`libmusa.so` or `musa.dll` + `/dev/mtgpu*`
  device nodes), iluvatar corex i.x.u.c.a. (`/usr/local/corex/lib64/libcuda.so`,
  + `/dev/iluvatar*`), denglin d.l.g.p.u. (`libdlgpu.so` or `libdlcuda.so`), the
  metax m.a.c.a. runtime (`/opt/maca/lib/libmcruntime.so`), biren s.u.p.a. using
  `libbr_runtime.so` plus `/dev/biren*`, hygon d.c.u. d.t.k. (`libgalaxyhip.so`,
  `/opt/dtk/lib/libamdhip64.so`, `/dev/kfd`), and enflame tops (`libtopsrt.so`).

### 2. optional codec libraries, archive tools, and r.a.m. shim helpers.

- optional in-process c codec libraries (`dlopen` or `LoadLibraryA`): loads host
  `libz.so.1`, `zlib1.dll`, or `libz.1.dylib` (accelerates `libz` grid scans for
  `.gz`, `.zlib`, `.zip`, and m.s.z.i.p. `.cab`, falling back to built-in pure-c
  r.f.c. 1951 `inflate` and deterministic l.z.77 fixed-huffman or stored deflate
  on stock windows and `-static` `musl`), `libbz2.so.1.0` and `libbz2-1.dll` for
  z.i.p. method-12 `bzip2`, and `libzstd.so.1` or `libzstd.dll` for z.i.p. zstd.
- optional external archiver tools (probed in `NBZ_TOOLS_DIR`, `./tools/bin`, or
  `$PATH` and checked for host e.l.f., p.e. m.z., or mach-o headers before run):
  stream codecs `xz`, `lzma`, `zstd`, `bzip2`, `pbzip2`, `lbzip2`, `gzip`, `lz4`
  plus `pigz`, `lzip`, `plzip`, `lzop`, `brotli`, `compress` (`.Z`), `lrzip`, or
  `rzip`; container and image utilities `7zz`, `7z`, `zip`, `unrar`, `rar`, plus
  `bsdtar`, `cabextract`, `lcab`, `arj`, `lha`, `lhasa`, `zpaq`, `wimlib-imagex`
  on `.wim`/`.esd`, `fsck.erofs` + `mkfs.erofs`, `unsquashfs`, and `mksquashfs`.
- optional linux `LD_PRELOAD` r.a.m. and c.p.u. shim: when probing memory-capped
  external encoders (`xz -9 -M ...`, `7zz`, `plzip`) on linux, `neobyter` spawns
  `cc` or `gcc` (`-shared -fPIC -ldl`) once per session inside `$TMPDIR` to make
  a small shim emulating `sysconf`, `sysinfo`, `sched_getaffinity`, plus `/proc`
  `meminfo` (falling back to plain c.l.i. flag scans when no c compiler exists).
- ephemeral `.nb5_cache` folder lifecycle: temporary 20- or 24-bit `mmap` tables
  placed under `<exe_dir>/.nb5_cache` (or `--disk-cache <dir>`) are unmapped and
  unlinked automatically before exit across normal runs, `--test`, `--gpu-info`,
  error paths, `SIGINT`, `SIGTERM`, or win32 console events, while leaving other
  pre-existing user files untouched whenever a shared cache folder is specified.

## quick start examples.

- compress one input file into `report.pdf.nbz` using default effort level `-6`:

```sh
./neobyter -c report.pdf
```

- archive a folder tree into `project.tar.nbz` at level `-9` with 8 c.p.u. jobs:

```sh
./neobyter -9 -j 8 -c -o project.tar.nbz ./project
```

- archive multiple trees and packages using ultra 16-codec tournament mode `-u`:

```sh
./neobyter -u -9 -c -o release.tar.nbz ./src ./docs ./packages
```

- compress with the truncated s.h.a.-256 inner-loop and dyadic brute-force codec
  (`--sha-bf`, including planar base-16 nibble submode 4) or exhaustive 32-round
  16-codec `--round-robin` convergence using a `1m` (`1,048,576`) search budget:

```sh
./neobyter --sha-bf --sha-bf-budget 1M -v -c dataset.bin -o dataset.nbz
./neobyter --round-robin -9 -v -c dataset.iso -o dataset.iso.nbz
```

- list archive members (`-l`), or print per-block codec and c.d.c. stats (`-v`):

```sh
./neobyter -l release.tar.nbz
./neobyter -l -v release.tar.nbz
```

- verify archive integrity (header, per-block, and stream s.h.a.-256, u.s.t.a.r.
  and p.a.x. headers, plus nested recompression capsules) with zero disk writes:

```sh
./neobyter -t release.tar.nbz
```

- extract an archive into a chosen destination directory via `-C <target_path>`:

```sh
./neobyter -x release.tar.nbz -C ./unpacked
```

- stream data from standard input to standard output in bounded o(1) r.a.m. use:

```sh
cat dataset.bin | ./neobyter -3 -c - --stdout > dataset.bin.nbz
./neobyter -x dataset.bin.nbz --stdout > dataset.restored.bin
```

- extract a matching archive member (`--extract-file`) or a specific byte window
  (`--byte-range` as `offset:length` byte counts) directly to `stdout` or files:

```sh
./neobyter --extract-file "src/*.c" release.tar.nbz --stdout > combined.c
./neobyter --extract-file "packages/image.iso" --byte-range 32768:2048 \
  release.tar.nbz -o pvd.bin
```

- append new files to an existing `.tar.nbz` archive (`-a`) with c.d.c. or `'C'`
  clone deduplication against stored blocks, or discard members with `--remove`:

```sh
./neobyter -a -o project.tar.nbz ./new_module
./neobyter --remove "*.log" project.tar.nbz
```

## operation modes.

exactly one primary operation mode must be selected for each command invocation:

- `-c`, `--create`: create a new `.nbz` file for one file or stream, or build an
  `n.b.z.3` `.tar.nbz` container for directories and multi-file inputs. omitting
  `-o <path>` selects `<file>.nbz` or `<dir>.tar.nbz`, or uses the last argument
  as the archive path and refuses non-`.nbz` overwrites unless `-f` is supplied.
- `-a`, `--add`, `--append`: add a file or `.iso` image to `<file>.nbz`, or tack
  files and trees onto `<archive.tar.nbz>`. `-a` scans prior u.s.t.a.r. / p.a.x.
  entries and s.h.a.-256 digests so identical new files or nested archives write
  zero-payload `[dedup-clone]` entries (`< 100` bytes) while retaining cross-run
  c.d.c. deduplication, capsule recompression, and atomic n.b.z.i. v2 rewriting.
- `-x`, `--extract`: extract all or matched members from an `.nbz` or `.tar.nbz`
  archive, verifying s.h.a.-256 digests on every block and rebuilding any nested
  recompressed archive capsules bit-for-bit prior to writing final output files.
- `-l`, `--list`: print header metadata, codec flags, and member entries in o(1)
  r.a.m. from the n.b.z.i. trailer index (v2 front-coded delta and legacy v1). a
  `-v` flag adds `[recompressed]` capsules, `[dedup-clone]` duplicates, and each
  block's original size, compressed size, round count, and winning codec string.
- `-t`, `--test`, `--self-test`: with no path (`./neobyter --test`), runs all 14
  internal codec, c.d.c., truncated s.h.a.-256 dyadic brute-force, capsules, and
  multi-g.p.u. pool self-tests; given archive paths (or `-` for `stdin`), runs a
  full streaming decompression and s.h.a.-256 digest checks without disk writes.
- `--remove <glob>`: atomically stream-repack an existing `.tar.nbz` archive and
  exclude every member matching `<glob>` (repeatable). whenever a removed file's
  content backs surviving `[dedup-clone]` entries, `neobyter` promotes the first
  surviving clone into a full primary member and retargets all remaining clones.

## levels, codecs, g.p.u., and tuning.


`neobyter` attempts compression on every block first (even when order-0 entropy,
`h0`, nears `8.0` bits per byte on byte-shuffled, x.o.r., or float payloads) and
stores a block uncompressed (`rounds = 0`) only when no active codec shrinks it.
two small arithmetic coincidences quietly speed up its core transforms: `65,536`
16-bit radix buckets split a `4,194,304`-byte `b.w.t.` block into a mean of `64`
rotations (`64 * 65536 = 4194304`, matching 64-bit c.p.u. words), while `x86_64`
(`0xe8`/`0xe9`) plus a.r.m.64 (`0x94` `bl`) call opcodes both sign-extend nearby
branch targets into `0x00`/`0xff` byte runs feeding a single shared l.z. filter.

- `-1` .. `-9` (`--fast` = `-1`, `--best` = `-9`, default `-6`): sets lookahead,
  search depth, and active codecs: `-1..-3` run s.h.a.-512 + s.h.a.-256 rainbows
  plus 64-bit big-hash l.z. with r.a.n.s. or huffman coding; `-4..-7` add 24-bit
  s.h.a.k.e.-256 rainbow (b.f.16, f.p.8, 24-bit tuples), `sha256-dyadic-bf`, x86
  `e8`/`e9` plus a.r.m.64 `bl`+`adrp` branch filters (`-5`+), and order-1/2 plus
  l.z.p. context r.a.n.s.; `-8..-9` add `4m` b.w.t., m.t.f., + bijective `run-a`
  and run-b r.a.n.s., two-stage l.z.->b.w.t./c.m., and 11-model big-hash mixing.
- `-u`, `--ultra`: activates the 16-codec tournament (s.h.a.-512, s.h.a.k.e.-256
  24-bit, and s.h.a.-256 rainbows, `sha256-dyadic-bf` up to `64m` possibilities,
  big-hash l.z. across raw, executable, and 2/4/8/16-byte shuffles, stride/delta
  into order-2 and l.z.p. context r.a.n.s., 4-mib b.w.t., b.w.t.+m.t.f.+r.a.n.s.
  l.z.77-fast, l.z.-huffman, order-1 r.a.n.s., bit-tuple sieve, and 25-bit c.m.)
  plus 3-regime and `512`-byte u.s.t.a.r.-aligned heterogeneous sub-block split.
- `--round-robin`: activates un-gated 32-round 16-codec round-robin convergence,
  disabling fast white-noise skips, single-round early exits, and `.xz` or `.gz`
  prefix pre-screen cutoffs up to `2` gib so every block iterates to a fixpoint.
- `--sha-bf`: prioritizes and races the truncated s.h.a.-256 inner-loop + dyadic
  collision brute-force codec (`sha256-dyadic-bf`) over `8k..64m` possibilities,
  using 16-round inner-loop `h1` (`8..14` bits) + round-60 f.i.p.s. 180-4 `H[3]`
  plus `H[7]` `h2` (`8..13` bits, up to `27` tag bits), planar base-16 no-escape
  nibble submode 4, and dyadic byte disambiguation (`0%`, `100%`, `50%`, `25%`).
- `--sha-bf-budget <8k..64m>`: sets per-block brute-force search budgets between
  `8,192` up to `67,108,864` (default: auto-scaled by level and active g.p.u.s).
- `-b`, `--block-size <size>`: sets uncompressed block sizes between `64k` (`64`
  kib) and `64m` (`64` mib); bare integers denote mib (`4m` = `4` mib, default).
- `-j`, `--threads <n>`: sets worker thread count (`0` = auto-detect online host
  c.p.u. cores, or `1..256` explicit threads; default uses online host c.p.u.s).
- `--cdc-avg <size>`: sets average s.h.a.k.e.-256 gear c.d.c. chunk target sizes
  to `1k`, `2k`, `4k`, `8k`, or `16k` (defaults to `4k`, giving `4` kib chunks).
- `--hash-bits <16..29>`: selects context-mixer table log2 width (`2^16..2^29`).
- `--digest-bits <256..4096>`: sets s.h.a.k.e.-256 c.d.c. digest width (`1024`).
- `--disk-cache <dir>`: routes temporary runtime workspace for 20-bit and 24-bit
  `mmap` rainbow tables (defaults: `<exe_dir>/.nb5_cache`, local `TEMP` over any
  u.n.c. network shares, or `$HOME/.cache/neobyter`), unmapping and deleting all
  `nbz_*.bin` files and `.nb5_cache` folders automatically on exit or on signal.
- `--recompress` / `--no-recompress`: enables (by default) or disables unpacking
  and bit-exact recompression across 30 recognized nested archive/image formats.
- `--archive-depth <n|unlimited>` (`--embed-depth`) or `--unlimited-depth` flag:
  sets maximum embedded archive recursion depth (default `5`; `0` = outer only).
- `--gpu[=spec]`, `--gpu-devices <list>`, `--no-gpu`, and `--gpu-info`: controls
  g.p.u. backends (`auto`, `all`, `metal`, `cuda`, `musa`, `ixuca`, `dlgpu`, and
  `hip`, `dtk`, `maca`, `supa`, `tops`, `vulkan`, `opencl`, `d3d12`, plus hybrid
  pools like `--gpu=cuda+vulkan`), device indices, pure s.i.m.d. c.p.u. mode, or
  prints detected accelerators, v.r.a.m., weights, and n.i.s.t. canary statuses.

## input, output, and filtering flags.

- `-o`, `--output <path>`: sets explicit output archive paths (for `-c` or `-a`)
  or extraction target path (for `-x`; pass `-` to stream directly to `stdout`).
- `-C`, `--directory <dir>`: switches working folder to `<dir>` before file i.o.
- `--stdout`: writes compressed archive bytes or extracted payloads to `stdout`.
- `-f`, `--force` / `-n`, `--no-clobber`: overwrites or preserves existing data.
- `--extract-file <glob>`: extracts only archive members matching `<glob>` (sets
  `-x` implicitly; repeatable or comma-separated across multiple glob patterns).
- `--byte-range <off:len>`: outputs only half-open byte slice `[off, off + len)`
  of the extracted file or `--extract-file` match, skipping blocks in o(1) time.
- `-r`, `--recursive` / `--no-recursive`, `-P`, `--no-dereference` (default), or
  `-L`, `--dereference`: governs directory descent and cycle-safe symlink reads.
- `--include <glob>`, `--exclude <glob>`, and `--no-hidden`: filters archived or
  extracted paths by repeatable globs or omits dot-files starting with `.` char.
- `--no-metadata` and `--no-checksum`: clears u.i.d., g.i.d., owner names, modes
  and `mtime` for reproducible outputs, or skips s.h.a.-256 verification checks.
- `--dry-run`: prints the `[#1..#n]` plan without creating or editing disk data.
- `--term <auto|ansi|dumb|plain>`: controls live progress modes (`auto` default;
  `ansi` forces `\r\033[2K` c.s.i. clears through c.i. or `mintty` pipes; `dumb`
  uses `\r` space-wiped rows with zero a.n.s.i. escapes; `plain` disables `\r`).
- `-q`, `--quiet`, `-v`, `--verbose`, `-h`, `--help`, and `-V`, `--version`: set
  quiet or per-block diagnostic output, print c.l.i. help, or show n.b.z.3 info.

## clone deduplication (n.b.z.i. v2).

when archiving folder trees, multi-file sets, nested capsules, or appending with
`-a` to `.tar.nbz` containers, `neobyter` tracks 256-bit s.h.a.-256 digests over
every regular file, recompressed archive capsule, and inner decomposed payloads:

- whole-file and whole-capsule clones (`NBZ_TAR_TYPE_CLONE` `'C'`): any repeated
  identical file (`256` bytes to `128+` mib) or identical nested archive (`.zip`
  and `.tar.gz`, `.7z`, `.squashfs`, `.iso`) writes a zero-payload `'C'` pointer
  to its primary member, avoiding duplicate storage and redundant trial probing.
- intra-capsule clone deduplication (`NBZ_TAR_TYPE_INNER_CLONE` `'c'`): repeated
  identical files inside the same nested archive or `.iso` image emit `'c'` refs
  during decomposition and rebuild bit-for-bit prior to outer capsule re-encode.
- sub-100-byte duplicate overhead: combining u.s.t.a.r.-512 filter `18`, aligned
  `512`-byte header/payload splitting, mode-3 bitpacking, plus n.b.z.i. v2 delta
  `5/9/13`-bit front-coded path indexes (backward-compatible with v1 indexes), a
  second identical copy adds `+19..20` bytes (`256` bytes..`64` kib), `+72..74`,
  bytes (`5..128` mib), or `+85..86` bytes (`afio_2.5.2.orig.tar.gz`), while any
  third or subsequent identical copy adds `+23..37` extra archive bytes overall.
- 1-byte shift-invariant fast c.d.c. across modified files: 1-byte rolling gears
  (`0x07FF000000000000ULL`, `4` kib average) plus a 64-byte block-tail cut point
  resynchronize right after non-8-byte edits across multi-block files and nested
  archives, plus trailing `/` or `\` c.l.i. directory slashes normalize cleanly.
- self-contained lifecycle safety: `--extract-file`, `--exclude`, `--no-clobber`
  (even when a modified file occupies the primary disk location), `--stdout`, or
  `--byte-range`, and non-seekable `stdin` pipes stage primary clone payloads in
  isolated scratch space, while `--remove` promotes the first surviving clone if
  a primary member is deleted so the archive always remains 100% self-contained.
- fermat-prime header phase and half-page gear coincidences: `p.o.s.i.x.` parked
  `"ustar"` at byte `257` (`2^8 + 1`, the third fermat prime), letting `(p-257)`
  `& 511` realign `512`-byte blocks across shifted cuts; skipping `2,048` bytes,
  then requiring `11` top zero bits (`2^11 = 2048`) in mask `0x07ff000000000000`
  lands fast c.d.c. cuts at `2048 + 2048 = 4096` bytes, an exact `4-k.i.b.` v.m.
  page, as if tape headers and coin flips colluded with virtual memory hardware.

## truncated s.h.a.-256 dyadic codec.

codec `15` (`NBZ_CODEC_SHA256_DYADIC_BF`, logged as `sha256-dyadic-bf` via `-v`)
compresses multi-byte chunks without persistent disk rainbow tables by combining
memoized canonical collision graphs (`8k..64m` candidates), two-stage truncated,
s.h.a.-256 s.i.m.d. filters, planar base-16 nibbles, plus dyadic disambiguation:

1. exhaustive `8k..64m` search space (`--sha-bf-budget`): splits blocks into `l`
   symbols (`l = 2..26`) over radix `a` (`2 <= a <= 16`) so `a^l` stays within a
   block budget (`2^13` at `-1` to `2^26` at `-9`/`-u`). submode `0` maps `<=16`
   unique raw bytes directly; submodes `1..3` clamp order-2 m.t.f. ranks (`a` in
   `2, 4, 8`) pruning whenever escapes exceed `best_len`; submode `4` transposes
   planar upper/lower nibbles (`a = 16`, zero escapes). at `t = k` hash bits, an
   odd poisson `1/e` (`36.79%`) coincidence leaves empty buckets plus singletons
   tied in an exact dead heat, while the colliding `26.42%` politely charge back
   every saved `0.662` bit of uniform noise entropy right when checkout arrives.
2. two-stage 4-lane s.i.m.d. s.h.a.-256 (`t1 + t2 <= 27` bits) plus memoization:
   stage 1 runs rounds `0..15` on `W[0..15]`, and stage 2 runs 4-lane n.e.o.n. /
   s.s.e.2 `finish60_x4` through round `60`. by an amusing f.i.p.s. 180-4 ladder
   coincidence, registers `a` and `e` after round `60` slide three rungs down to
   `d` (`H[3]`) and `h` (`H[7]`) at round `63` completely untouched, gifting one
   official cryptographic hash a three-round early retirement; canonical `(a,l)`
   collision tables memoize once per run so later blocks finish in milliseconds.
3. dyadic fractional collision disambiguation: when candidates in `[0, a^l)` tie
   on `(h1, h2)`, the encoder emits literal symbols in dyadic midpoint ordering,
   (`0%`, `100%`, `50%`, `25%`, `75%`, `12.5%`, `87.5%`), halting once `k` bytes
   isolate our preimage -- a discrete cousin of zeno's halving tortoise, whereas
   `l <= 26` runs out of integer indices long before infinity can file a motion.

## nested archive recompression.

unless `--no-recompress` is given, `neobyter` scans inputs (up to `1` tib `.iso`
optical images and `32` gib for other formats) by magic bytes and unpacks all 30
archive, stream, package, and read-only filesystem formats into n.b.z.r. capsule
records. by default, it descends 5 embedded archive layers deep inside any outer
container (configurable via `--archive-depth=<n>` or `--unlimited-depth` flags).

during compression, `neobyter` draws an instant `[0.0%]` or `[0.00%]` first line
(selecting two-decimal `[xx.xx%]` precision on inputs `>= 1` gib so large `.iso`
images progress every ~`2` mib), reports true original input byte counts instead
of unpacked stream sizes, and renders a wrap-free single-line status bar (`cols`
minus `2` safety margin with single-column a.s.c.i.i. sanitization and monotonic
high-water clamping) displaying per-layer `[xx.x%]` completion with uniform `..`
path truncation. restrictive inner modes (`0000` or `0007`) stage safely on temp
storage with owner read/write access while keeping exact p.o.s.i.x. header bits.

for small standalone archives (`<= 4` mib), `neobyter` gauges recompression with
compressibility-weighted trial scaling before committing: whenever recompression
is strictly smaller (standalone or with cross-file c.d.c. overlap), the n.b.z.r.
capsule is committed; otherwise the file is stored raw with 64-bit c.d.c. hashes
in an n.b.z.c. deferred catalog for automatic promotion on subsequent `-a` runs.
for `.iso` images and larger archives (`> 4` mib), `neobyter` streams `NISO\x02`
and n.b.z.r. decomposition in a single pass (pre-screening large `.xz` and `.gz`
slices up to `1.5..2` gib and pairing multi-version package siblings), and keeps
nested `> 32`-file `.tar` streams contiguous for u.s.t.a.r.-512 filter `18`, and
aborts unmatched candidate re-encoders right at the first `8` kib byte mismatch.

supported formats (with pure-c in-process `@nbz-c` builders and optional tools):

1. `.gz`, `.tgz`, `.svgz`, `.zabw`: pure-c `ngm1` r.f.c. 1952 `zlib` stream flag
   analyzer and builder plus `gzip` `1.14` and multi-threaded `pigz` `2.8` runs.
2. `.zlib`, `.zz`: pure-c `nzl1` r.f.c. 1950 raw `zlib` frame and adler-32 check
   analyzer and deterministic rebuilder with optional dynamic `libz` grid scans.
3. `.bz2`, `.tbz2`: `bzip2` `1.0.8`, `pbzip2` `1.1.13`, `lbzip2` `2.5`, plus in-
   process dynamic `libbz2` block-size `100k..900k` candidate stream rebuilding.
4. `.xz`, `.txz`: `xz` `5.8.5` single-stream, multi-threaded `-T`, plus clamped-
   memory `-M` l.z.m.a.2 dictionary streams with o(1) header dictionary pruning.
5. `.lzma`, `.tlz`: standalone legacy l.z.m.a. streams reconstructed bit-exactly
   across dictionary sizes and preset levels via external `xz` `5.8.5` / `lzma`.
6. `.zst`, `.tzst`: zstandard `1.6.0` standard, `--ultra`, and `--long` windowed
   frames probed across compression levels with optional `libzstd` acceleration.
7. `.lz4`, `.tlz4`: `lz4` `1.11.1` r.f.c. 8878 standard and legacy frame streams
   reconstructed across fast and high-compression block-checksum configurations.
8. `.Z`, `.taz`: built-in pure-c l.z.w. stream decompressor paired with external
   `ncompress` `5.0` (`compress`) code-width `9..16`-bit bit-exact stream tests.
9. `.lz`: `lzip` `1.25` single-member plus `plzip` `1.12` multi-member l.z.m.a.1
   containers with dictionary-size and match-length parameter grid verification.
10. `.lzo`, `.tzo`: `lzop` `1.04` l.z.o.1x compressed frame streams unpacked and
    reconstructed bit-for-bit across levels `-1..-9` plus header checksum modes.
11. `.br`, `.tbr`: `brotli` `1.1.0` compressed payloads probed over sliding l.z.
    window widths from `10..24` bits plus encoder quality levels `0` up to `11`.
12. `.lrz`: `lrzip` `0.660` long-range z.i.p. archives supporting `lzma`/`zpaq`,
    `bzip2`, `gzip`, plus `lzo` back-ends using large-window rzip preprocessing.
13. `.rz`: `rzip` `2.1` large-window rolling-hash dictionary plus `bzip2` stream
    containers unpacked for c.d.c. deduplication and verified while re-encoding.
14. `.tar`, `.ustar`, `.pax`, `.gnutar`: pure-c standalone t.a.r. header scanner
    and sparse-span decomposer with deterministic byte-exact skeleton rebuilder.
15. `.zip`, `.jar`, `.war`, `.apk`, `.whl`, `.nupkg`, `.epub`, `.docx`, `.pptx`,
    plus `.odt`: pure-c `nzm2` z.i.p./z.i.p.64 (`stored`, `deflate`, `bzip2`, or
    `lzma` and `zstd`) with info-z.i.p. `3.0` matching without external scripts.
16. `.rar`, `.cbr`: pure-c `nrr1` r.a.r.4 plus r.a.r.5 stored-extent `-m0` media
    splicer paired with `unrar` `7.3.2`, `bsdtar` `3.8.11`, plus `rar` rebuilds.
17. `.cab`, `.msu`, `.diagcab`: pure-c `ncb1` microsoft cabinet `stored` streams
    and m.s.z.i.p. r.f.c. 1951 builder with `cabextract` `1.11` + `lcab` probes.
18. `.7z`: `7zz` `26.06` solid plus non-solid l.z.m.a.2, l.z.m.a., `bzip2`, with
    p.p.m.d. and b.c.j.2 executable-filtered multi-stream archive rebuild grids.
19. `.cpio`, `.af`: pure-c `ncm1` s.v.r.4 `newc` and `crc`, p.o.s.i.x. `odc`, or
    binary `0x71c7` `cpio` plus `afio` `2.5.2` archive decomposer and rebuilder.
20. `.deb`, `.udeb`, `.ipk`, `.ar`, `.a`: pure-c `nam1` unix `!<arch>` or b.s.d.
    `#1/` extended-filename archive splicer for nested `control` + `data.tar.*`.
21. `.rpm`, `.srpm`: pure-c `nrm1` r.p.m. v3 and v4 lead, signature, plus header
    splicer unpacking and recompressing inner compressed `cpio` payload streams.
22. `.xar`, `.pkg`: pure-c `nxr1` x.a.r. `zlib`-compressed x.m.l. t.o.c. scanner
    and heap extent splicer across macos installer packages and nested payloads.
23. `.warc`: pure-c `nwc1` i.s.o. 28500 `warc/1.0` plus `warc/1.1` web container
    record payload splicer exposing inner h.t.t.p. bodies and gzipped responses.
24. `.arj`: pure-c `naj1` stored-extent splicer working alongside external `arj`
    (`3.10.22`) `-m1..-m4` compression method search and delta fallback patches.
25. `.lzh`, `.lha`: pure-c `nlh1` `-lh0-` plus `-lz4-` stored-extent splicer run
    with `lhasa` `0.5.0` and `lha` extraction for compressed l.z.h. member sets.
26. `.zpaq`: `zpaq` `7.15` journaling and deduplicating context-mixing archives,
    probed and rebuilt bit-for-bit across journaled method presets `-m1`..`-m5`.
27. `.wim`, `.esd`, `.swm`: windows imaging format containers decomposed cleanly
    and reconstructed through `wimlib-imagex` or `7zz` using s.h.a.-256 digests.
28. `.erofs`: linux enhanced read-only filesystem images unpacked and re-encoded
    bit-identically using `fsck.erofs` and `mkfs.erofs` with delta-patch backup.
29. `.squashfs`, `.sfs`, `.snap`: `squashfs-tools` `4.7.5` images unpacked, then
    reconstructed over `gzip`, `xz`, `lzo`, `lz4`, and `zstd` block compressors.
30. `.iso`, `.udf`: pure-c `NISO\x02` streaming i.s.o. 9660, joliet, rock ridge,
    el torito, and hybrid u.d.f. optical extent decomposer up to `1` tib images.

during `-c` and `-a`, `neobyter` extracts inner payloads so shared data spanning
distinct archive formats deduplicates globally through s.h.a.k.e.-256 c.d.c. and
n.b.z.3 block codecs, probes pure-c `@nbz-c` builders or external tool flags and
`LD_PRELOAD` r.a.m. and c.p.u. shims for bit-exact rebuilds (retaining v1 legacy
`__NBZ_HELPER__` extraction compatibility without `python3`), and writes a small
l.z. byte-delta patch whenever minor encoder drift remains. on `-t` or `-x`, all
nested capsules rebuild and verify against their 256-bit s.h.a.-256 file hashes.

## multi-g.p.u. compute acceleration.

`neobyter` includes a zero-s.d.k. dynamic multi-g.p.u. compute pool (`32` active
devices max) accelerating 24-bit s.h.a.k.e.-256 plus 20-bit s.h.a.-512 rainbows,
batch 1024-bit s.h.a.k.e.-256 c.d.c. hashing, per-block s.h.a.-256 digests, plus
16-sequence planar transforms while producing bit-exact n.b.z.3 streams matching
pure c.p.u. builds across all 21 supported operating systems and c.p.u. targets:

- compute a.p.i.s (loaded dynamically at runtime): apple metal, nvidia c.u.d.a.,
  moore threads m.u.s.a., iluvatar corex i.x.u.c.a., denglin d.l.g.p.u., a.m.d.,
  h.i.p. + r.o.c.m., hygon d.t.k., metax m.a.c.a., biren s.u.p.a., enflame tops,
  vulkan `1.0+` (automatically setting `DZN_DEBUG=experimental` on w.s.l.2) plus
  open-c.l. `1.2+` and direct3d 12 (windows d.x.g.i., `dxcore`, or linux w.s.l.2
  `/dev/dxg` with embedded signed s.m. `6.0` d.x.i.l. shaders and zero s.d.k.s).
- industrial, workstation, and consumer g.p.u.s: nvidia (`tesla`, `a100`, `h100`
  to `b200`, `l40s`, `rtx`), a.m.d. (`instinct` `mi100..mi300x`, `radeon pro` or
  `rx`), intel (`data center max`/`flex`, `arc`), apple (`m1..m4` `ultra`), plus
  a.r.m. `mali`/`immortalis`, qualcomm `adreno`, and imagination `powervr` dies.
- chinese g.p.u.s and datacenter accelerators: moore threads (`mtt` `s4000` plus
  `s3000`/`s80`), metax (`mxc500`/`c550`/`n260`), biren (`br100..br106`), corex,
  (`tiangai` `bi-v100`/`v150`, `zhikai` `mr-v100`), hygon d.c.u. (`z100`/`k100`)
  plus enflame (`t20`/`s60`), denglin (`goldwasser`), zhaoxin/glenfly (`arise`),
  jingjia (`jm9`/`jm7`), innosilicon (`fenghua`), loongson (`lg100`/`lg200`), or
  huawei (`maleoon`, `ascend`), cambricon m.l.u., kunlunxin x.p.u., plus vastai.
- seven unified zero-s.d.k. compute kernels (`op 0` through `op 6`): `op 0` plus
  `op 1` build 2-slot pipelined 24-bit s.h.a.k.e.-256 (`16.7m`) plus 20-bit `1m`
  s.h.a.-512 rainbow tables; `op 2` and `op 3` batch 1024-bit s.h.a.k.e.-256 and
  s.h.a.-256 c.d.c. or block digests; `op 4` runs 16-sequence planar shuffles on
  `64` kib..`4` mib blocks; `op 5` sweeps truncated s.h.a.-256 16-round/round-60
  `sha256-dyadic-bf` preimages (`8k..64m`); `op 6` runs massively parallel dense
  local l.z.77 match-finding across `2m` threads feeding 64-bit big-hash l.z.77.
- full-device queue and v.r.a.m. scheduling: direct3d 12 stages buffers directly
  into `D3D12_HEAP_TYPE_DEFAULT` v.r.a.m. via `DIRECT` command queues and vulkan
  binds primary `graphics+compute` queues for full s.m. plus c.u. occupancy free
  of secondary a.c.e. throttling; `-v` logs per-device dispatches and lane sums.
- heterogeneous multi-g.p.u. pooling: mixed vendors plus mixed a.p.i.s together,
  such as `--gpu=cuda+vulkan` and `--gpu=musa+opencl`, deduplicate by p.c.i. bus
  or u.u.i.d., verify at start against n.i.s.t. s.h.a.-256, s.h.a.-512, 1024-bit
  s.h.a.k.e.-256, transform, and l.z.77 canaries, and stripe jobs by c.u. share.

## interactive hotkeys and consoles.

when running interactively on a t.t.y. during `-c`, `-a`, or `--remove`, hotkeys
are polled on `/dev/tty` (falling back to non-blocking `dup(STDIN_FILENO)` under
detached container p.t.y.s like `docker exec -it`, `kubectl exec -it`, `setsid`,
and restoring `termios` `ICANON | ECHO` plus `O_NONBLOCK` on exit or signals; on
windows, `_kbhit()` and `_getch()` verify real console handles) using single-key
controls optionally prefixed by a sequence number `<n>` (e.g., `12f` for `#12`):

- `p`: pause or resume all active background worker threads cleanly mid-session.
- `[n]f`: switch the active file (or queued `#n`) into fast single-round finish.
- `<n>k`: skip queued file `#n` cleanly before it begins entering the container.
- `l`: print the current session file table (`#1..#n`) and each member's status.
- `s`: stop reading new queued files once active blocks finish and write a valid
  finalized `.nbz` or `.tar.nbz` archive with complete n.b.z.i. trailer indexes.
- `h` or `?`: display the interactive single-keystroke hotkey guide on `stderr`.
- `ctrl+c` (two-stage `SIGINT` on interactive t.t.y.s): first press displays the
  `[h]` hotkey banner without aborting (`s` to save, or `ctrl+c` twice); the 2nd
  press aborts immediately, removes temporary scratch dirs, and exits via `130`.

## visual 2.d. vector-image codec.

`NBZ_CODEC_VEC2D` (`codec 16`, `"visual-vec2d-536m"`, enabled via `--visual-vec`
or automatically inside `-7..ultra` and `--round-robin` block tournaments) folds
1.d. binary blocks (`256` b..`512` k.i.b.) into 2.d. multi-channel `(c, w, h)` a
canvas (`c` in `1..4`) whenever 2.d. spatial gradients beat 1.d. byte-delta sum:

- 536,870,912-equation x 16-window (`8,589,934,592`-representation) 2.d. vectors
  manifold: evaluates 16 deterministic integer coordinate warps (cartesian, log,
  polar, radial polar, rotated grids, perspective, conformal `z^2`, parabolic, +
  vortex) crossed with `4,096 x 4,096` separable bases (`2,048` boxcars, `1,024`
  tent/ramp splines, `512` walsh-hadamard dyadics, `512` harmonics/chebyshev and
  gabor chirps) plus `268.4m` radon ridgelets and conic contours in fixed point.
- exact cauchy-schwarz branch-and-bound + 1-pass gauss-seidel o.m.p. polish: all
  `16,777,216` equations per warp are pruned against parseval energy floors with
  dedicated per-warp candidate pools, back-polished across up to 12 overlapping,
  feathered windows, refined by `16x16` affine vector tiles, and closed modulo a
  `z_256` ring (`30,739` b 2-channel scene -> `2,742` b vs `10,784` b 1.d. l.z.)

```sh
# force or prioritize visual 2.d. vector-image synthesis on structured data
./neobyter -c --visual-vec -7 sensor_dump.bin -o sensor_dump.bin.nbz
./neobyterx -x sensor_dump.bin.nbz -o restored_sensor_dump.bin
```

## mountable .nbz folders and g.u.i.s.

every `.nbz` archive can be created empty (`--new-archive` or `--shell-new`) and
mounted directly as a read/write or read-only o.s. directory across linux, macos
finder, and windows explorer, backed by transactional s.h.a.-256 commit on sync:

- linux f.u.s.e.3 (`dlopen("libfuse3.so.3")`) + universal r.f.c. 4918 level-2 os
  loopback webdav daemon (`--mount <a.nbz> <dir>`, `--webdav-port <p>`): mounts,
  via native f.u.s.e.3 on linux, `mount_webdav` on macos, and `net use` / webdav
  `\\127.0.0.1` shares on windows without kernel drivers or third-party s.d.k.s!
- windows win32 explorer g.u.i. (`bin/neobyter-gui-windows-*.exe`) plus a macos,
  universal2 cocoa `gui/macos/Neobyter.app` (`neobyter_gui.c`): provides 1-click
  create/open/add/extract/verify/mount plus o.s. context-menu installers (`--in`
  `--install-shell` and `--export-shell-assets`) for right-click new `.nbz` dir.

```sh
# create a new mountable .nbz folder and mount it as a live directory
./neobyter --new-archive project.nbz
./neobyter --mount project.nbz ./mnt_project
```

## neobyterx and compact binaries.

`neobyterx` (`neobyterx.c`, `~47` k.i.b. native binary -- `~20x` smaller than an
unpacked `neobyter` executable) is a dedicated pure-c11 `.nbz` extractor (`-x`),
content lister (`-l`), s.h.a.-256 archive verifier (`-t`), and self-extracting c
binary packer plus verified runtime unpacker (`--pack-exe` plus `--unpack-sfx`):

- standalone `.nbz` extraction: decodes `NBZ3` single-file plus ustar512 folders
  archives (including `visual-vec2d-536m`, `bighash-lz`, `bighash-ctx`, `rans0`,
  `subblock-split`, and p.a.x. long paths) with strict `..` traversal rejection.
- self-extracting `n.b.x.p.` executables (`neobyter_sfx_stub.c`, `10.2` k.i.b.):
  shipped binaries in `./bin/` prepend a tiny native o.s. stub to a.r.m.64/x86 +
  l.z.77 + 16-cluster context-r.a.n.s. streams (`neobyter` `921` -> `504` k.i.b.
  and `neobyterv` `658` k.i.b. -> `287..363` k.i.b.), running `neobyterx` once a
  version into a 256-bit s.h.a.-256-verified `0700` cache directory before exec.

```sh
# extract or verify any .nbz archive directly with ultra-small neobyterx
./neobyterx -t backup.nbz && ./neobyterx -x backup.nbz -C ./restored_dir
```

## environment and exit status.

- `NBZ_TOOLS_DIR`: optional directory searched first for external archiver tools
  ahead of `<binary_dir>/tools/bin` and standard `$PATH` executable search dirs.
- `NBZ_TERM` and `NO_ANSI`: override terminal modes (`auto`, `ansi`, `dumb`, and
  `plain`, matching `--term`) or suppress a.n.s.i. c.s.i. escapes when non-zero.
- `COLUMNS`: explicit terminal column width (`20..1000`) overriding `TIOCGWINSZ`
  plus win32 console screen-buffer width queries for single-line bar truncation.
- `TMPDIR` and `HOME`: scratch workspaces for nested archive probing (preferring
  `/mnt/n/scratch`, output volume, or `/mnt/n` on `>= 32` mib jobs if unset) and
  fallback root for `$HOME/.cache/neobyter`; every `nbz_rcmp_*` and `.nb5_cache`
  directory is unmapped and unlinked automatically on normal exit or interrupts.

the command returns one of three standard p.o.s.i.x. process exit status values:

- `0`: success (all requested archive, test, list, or extract tasks finished and
  every block, header, and stream s.h.a.-256 integrity verification check held).
- `1`: error (invalid flags, i.o. failure, path-traversal block, missing member,
  or s.h.a.-256 bit-rot or corrupted container frame discovered while decoding).
- `130`: interrupted (`SIGINT` on second `ctrl+c` in an interactive t.t.y. or on
  first `SIGINT` when non-interactive, after removing all temporary workspaces).

## copyright and license of neobyter.

`neobyter` (`neobyter.c`) is original standalone source distributed permissively
under either the m.i.t. license or the zero-clause b.s.d. (`0.b.s.d.`) variants:

```text
Copyright (c) neo
SPDX-License-Identifier: MIT OR 0BSD
```

## third-party archive utility notices.

component inventory and redistribution notice: `neobyter.c` plus the executables
under `./bin/` compile solely from `neobyter.c` against standard system c, math,
thread, and loader interfaces (`libc`, `libpthread`, `libm`, `libdl`), embedding
zero source or object code from the external projects below. at runtime, archive
recompression may invoke separate binaries installed on `$PATH`, `NBZ_TOOLS_DIR`
or `./tools/bin`. this readme gives a technical software inventory rather than a
formal legal opinion: anyone redistributing `neobyter` with a bundled `./tools/`
tree or shared libraries must review the distributed files and satisfy each tool
or library's license terms (g.p.l., l.g.p.l., b.s.d., m.i.t., `0.b.s.d.`, etc.).

to credit the authors of every external archiver, library, and toolchain utility
that `neobyter` may invoke or interoperate with, plus to preserve upstream legal
notices without ambiguity, their exact upstream copyright and license statements
are reproduced verbatim below with all original upstream letter cases preserved:

### 1. g.n.u. `gzip` (`gzip`, copyleft: g.p.l.-3+).

```text
Copyright (C) 1999, 2009-2023 Free Software Foundation, Inc.
Copyright (C) 1992-1993 Jean-loup Gailly

This program is free software; you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation; either version 3, or (at your option)
any later version.
```

### 2. `pigz` and `zlib` (`pigz`, `unpigz`, `zlib`, permissive: `zlib`).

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

### 3. `bzip2` (`bzip2`, `libbzip2`, permissive: `bzip2` b.s.d.-style).

```text
This program, "bzip2", the associated library "libbzip2", and all
documentation, are copyright (C) 1996-2019 Julian R Seward.  All
rights reserved.
```

### 4. `pbzip2` (`pbzip2`, permissive: b.s.d. 4-clause).

```text
This program, "pbzip2" is copyright (C) 2003-2011 Jeff Gilchrist.
Copyright: 2003-2015 Jeff Gilchrist <pbzip2@compression.ca>
```

### 5. `lbzip2` (`lbzip2`, copyleft: g.p.l.-3+).

```text
Copyright (C) 2011, 2012, 2013, 2014 Mikolaj Izdebski
Copyright (C) 2008, 2009, 2010 Laszlo Ersek

This program is free software; you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation; either version 3, or (at your option)
any later version.
```

### 6. x.z. utilities (`xz`, `lzma`, `liblzma`, 0.b.s.d. and l.g.p.l.-2.1+).

```text
Copyright (C) The XZ Utils authors and contributors

  - liblzma is under the BSD Zero Clause License (0BSD).
  - The command line tools xz, xzdec, lzmadec, and lzmainfo are
    under 0BSD except that, on systems that don't have a usable
    getopt_long, GNU getopt_long is compiled and linked in from the
    'lib' directory. The getopt_long code is under GNU LGPLv2.1+.
```

### 7. zstandard (`zstd`, `libzstd`, dual b.s.d. 3-clause and g.p.l.-2).

```text
Copyright (c) Meta Platforms, Inc. and affiliates. All rights reserved.

This source code is licensed under both the BSD-style license (found in the
LICENSE file in the root directory of this source tree) and the GPLv2 (found
in the COPYING file in the root directory of this source tree).
You may select, at your option, one of the above-listed licenses.
```

### 8. l.z.4 (`lz4`, `liblz4`, g.p.l.-2+ c.l.i. and b.s.d. 2-clause library).

```text
LZ4cli - LZ4 Command Line Interface
Copyright (C) Yann Collet 2011-2023

LZ4 - Fast LZ compression algorithm
Copyright (C) 2011-2023, Yann Collet.
```

### 9. `lzip`, `lzlib`, and `plzip` (`lzip`, `plzip`, copyleft: g.p.l.-2+).

```text
Copyright (C) 2006-2025 Antonio Diaz Diaz.
Copyright (C) 2009 Laszlo Ersek <lacos@caesar.elte.hu>

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 2 of the License, or
(at your option) any later version.
```

### 10. `lzop` and l.z.o. (`lzop`, `liblzo2`, copyleft: g.p.l.-2+).

```text
Copyright (C) 1996-2017 Markus Franz Xaver Johannes Oberhumer
All Rights Reserved.

lzop and the LZO library are free software; you can redistribute them
and/or modify them under the terms of the GNU General Public License as
published by the Free Software Foundation; either version 2 of
the License, or (at your option) any later version.
```

### 11. brotli (`brotli`, permissive: m.i.t. license).

```text
Copyright (c) 2009, 2010, 2013-2016 by the Brotli Authors.
```

### 12. `ncompress` (`compress`, `uncompress`, public domain / unlicense).

```text
Copyright: Public Domain
Placed in the public domain by Spencer W. Thomas and James A. Woods.  Other
authors include: Jim McKie, Steve Davies, Ken Turkowski, Joe Orost, Dave Mack,
and Peter Jannesen, as well as the current maintainer Mike Frysinger.
```

### 13. info-z.i.p. (`zip`, `unzip`, permissive: info-z.i.p. license).

```text
Copyright (c) 1990-2007 Info-ZIP.  All rights reserved.
Copyright (c) 1990-2009 Info-ZIP.  All rights reserved.
```

### 14. 7-z.i.p. (`7zz`, l.g.p.l.-2.1+, b.s.d., public domain, d.f.s.g. clean).

```text
7-Zip Copyright (C) 1999-2025 Igor Pavlov.

This library is free software; you can redistribute it and/or
modify it under the terms of the GNU Lesser General Public
License as published by the Free Software Foundation; either
version 2.1 of the License, or (at your option) any later version.
```

### 15. g.n.u. `tar` (`tar`, copyleft: g.p.l.-3+).

```text
Copyright (C) 1988, 1992, 1993, 1994, 1995, 1996, 1997, 1999, 2000,
2001, 2003, 2004, 2005, 2006, 2007, 2014-2023 Free Software Foundation, Inc.

This program is free software; you can redistribute it and/or modify it
under the terms of the GNU General Public License as published by the
Free Software Foundation; either version 3, or (at your option) any later
version.
```

### 16. g.n.u. `cpio` (`cpio`, copyleft: g.p.l.-3+).

```text
Copyright (C) 2003-2024 Free Software Foundation, Inc.
Copyright: (C) 1984-2019 Free Software Foundation, Inc.

This program is free software; you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation; either version 3, or (at your option)
any later version.
```

### 17. `squashfs-tools` (`mksquashfs`, `unsquashfs`, copyleft: g.p.l.-2+).

```text
Copyright (c) 2002, 2003, 2004, 2005, 2006, 2007, 2008, 2009, 2010, 2011,
2012, 2013, 2014, 2017, 2019, 2021, 2022, 2023
Phillip Lougher <phillip@squashfs.org.uk>

This program is free software; you can redistribute it and/or
modify it under the terms of the GNU General Public License
as published by the Free Software Foundation; either version 2,
or (at your option) any later version.
```

### 18. g.n.u. `xorriso`, `libisoburn`, `libisofs`, `libburn` (g.p.l.-2+/3+).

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

### 19. `lrzip` (`lrzip`, copyleft: g.p.l.-2+ and g.p.l.-3+).

```text
Copyright (C) 2006-2011 Con Kolivas
Copyright (C) 2011 Peter Hyman
Copyright (C) 1998-2003 Andrew Tridgell

This program is free software; you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation; either version 2 of the License, or
(at your option) any later version.
```

### 20. `libarchive`, `unrar`, `cabextract`, `lcab`, `lhasa`, `zpaq`, and more.

```text
libarchive / bsdtar / bsdcpio:
  Copyright (c) 2003-2025 Tim Kientzle and contributors (BSD-2-Clause)
UnRAR source:
  Copyright (c) 1993-2026 Alexander Roshal (RARLab UnRAR freeware license)
cabextract: Copyright (C) 2000-2023 Stuart Caie (GPL-2+)
lcab: Copyright (C) 2003 Rien (GPL-2+)
lhasa: Copyright (c) 2011-2023 Simon Howard (ISC License)
zpaq / libzpaq: Public domain / MIT License by Matt Mahoney (2009-2016)
rzip: Copyright (C) Andrew Tridgell 1998-2003 (GPL-2+)
afio: Copyright (c) 1985 Mark Brukhartz; Koen Holtman

gcc (Debian 14.2.0-19) 14.2.0
Copyright (C) 2024 Free Software Foundation, Inc.

GNU Binutils is Copyright (C) 1990-2025 Free Software Foundation, Inc.

Copyright (C) 1994 Ian Murdock <imurdock@debian.org>
Copyright (C) 1994-1999, 2007-2008 Ian Jackson <ijackson@chiark.greenend.org.uk>

24-hour libraries are totally and unequivocally underrated in my honest opinion.
```
