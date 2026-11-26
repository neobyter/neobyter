/*
 * neobyter.c — Streaming Multi-Threaded SHA-256 Multi-Round & Ultra-Tournament Archiver (.nbz / .tar.nbz)
 *
 * SPDX-License-Identifier: MIT OR 0BSD
 * Copyright (c) 2026 neobyter contributors
 *
 * Build:
 *   gcc -O3 -Wall -Wextra -Wpedantic -pthread neobyter.c -o neobyter -lm
 *
 * Architecture Overview:
 *   1. Default Codec (SHA-256 Multi-Round Engine):
 *      - Bounded-memory streaming Gear-hash + 256-bit SHA-256 Content-Defined Chunking (CDC)
 *        ring deduplication across arbitrarily large multi-GB/TB files and archives.
 *      - Lookahead match/run extraction + 16 non-redundant mathematical & structural sequence
 *        pre-transforms (including BF16/FP32 exponent-mantissa plane splits for .safetensors).
 *      - Empirical-frequency singleton-aligned 16-bit SHA-256 Rainbow Dictionary decomposition
 *        into (rank_hi, rank_lo, packed_ordinals) with ALL THREE planes compressed via RLE0/rANS.
 *      - True multi-round convergence loop: feeds each round's compressed output back into the
 *        next round strictly until an additional round produces no further byte reduction.
 *   2. Ultra Mode (-u / --ultra):
 *      - Multi-round tournament across 8 genuinely distinct compression algorithms:
 *        [0] SHA256-Rainbow   [1] LZ77-Fast       [2] LZ-Huffman      [3] BWT-MTF-RLE0-rANS
 *        [4] LZ-rANS-Planar   [5] Shuffle-Delta   [6] Order1-rANS     [7] BitTuple-Sieve
 *        plus adaptive 64 KiB / 256 KiB sub-block partitioning, iterating until convergence.
 *   3. Bounded-Memory Streaming NBZ3 v3 Container + RAM-Aware Worker Pool + Built-In Self-Test:
 *      - Zero whole-file RAM buffering on compress, extract, list, test, append, or remove.
 *      - Automatic Linux/WSL2/cgroup MemAvailable budget guard prevents OOM even at -b 64.
 *      - Running `./neobyter --test` with no archive runs a fast built-in codec/container self-test;
 *        running `./neobyter -t <archive>` (or piped stdin) verifies archive SHA-256 integrity.
 *      - Immutable sequential session file numbering ([#1], [#2], ...) for conflict-free hotkeys.
 */

#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <getopt.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#ifdef __GLIBC__
#include <malloc.h>
#endif

#define NBZ_VERSION_STR        "3.1.1"
#define NBZ_FORMAT_VERSION     3U
#define NBZ_MAGIC_HDR          0x4E425A33U /* "NBZ3" */
#define NBZ_MAGIC_META         0x4D455441U /* "META" */
#define NBZ_MAGIC_BLK3         0x424C4B33U /* "BLK3" */
#define NBZ_MAGIC_NBZI         0x4E425A49U /* "NBZI" */
#define NBZ_MAGIC_END3         0x454E4433U /* "END3" */

#define NBZ_FLAG_IS_TAR        0x01U
#define NBZ_FLAG_HAS_CDC       0x02U
#define NBZ_FLAG_HAS_CHECKSUM  0x04U
#define NBZ_FLAG_ULTRA_MODE    0x08U
#define NBZ_FLAG_NO_METADATA   0x10U

#define NBZ_BLK_FLAG_CDC       0x01U

#define NBZ_MIN_BLOCK_SIZE     (64U * 1024U)
#define NBZ_DEFAULT_BLOCK_SIZE (4U * 1024U * 1024U)
#define NBZ_MAX_BLOCK_SIZE     (64U * 1024U * 1024U)
#define NBZ_MAX_ROUNDS         24U
#define NBZ_NUM_SEQS           16U
#define NBZ_NUM_ULTRA_ALGOS    8U

/* ============================================================================
 * 1. Big-Endian Wire Helpers, Varints, Robust I/O & System RAM Budget Guard
 * ============================================================================ */

static inline uint16_t read_be16(const uint8_t *p) {
  return (uint16_t)(((uint16_t)p[0] << 8U) | (uint16_t)p[1]);
}

static inline void write_be16(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)((v >> 8U) & 0xFFU);
  p[1] = (uint8_t)(v & 0xFFU);
}

static inline uint32_t read_be32(const uint8_t *p) {
  return ((uint32_t)p[0] << 24U) | ((uint32_t)p[1] << 16U) |
         ((uint32_t)p[2] << 8U)  | (uint32_t)p[3];
}

static inline void write_be32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)((v >> 24U) & 0xFFU);
  p[1] = (uint8_t)((v >> 16U) & 0xFFU);
  p[2] = (uint8_t)((v >> 8U)  & 0xFFU);
  p[3] = (uint8_t)(v & 0xFFU);
}

static inline uint64_t read_be64(const uint8_t *p) {
  return ((uint64_t)read_be32(p) << 32U) | (uint64_t)read_be32(p + 4U);
}

static inline void write_be64(uint8_t *p, uint64_t v) {
  write_be32(p,      (uint32_t)(v >> 32U));
  write_be32(p + 4U, (uint32_t)(v & 0xFFFFFFFFULL));
}

static inline size_t put_uvarint(uint8_t *dst, uint64_t v) {
  size_t n = 0U;
  while (v >= 0x80ULL) {
    dst[n++] = (uint8_t)((v & 0x7FULL) | 0x80ULL);
    v >>= 7U;
  }
  dst[n++] = (uint8_t)v;
  return n;
}

static inline int get_uvarint(const uint8_t *src, size_t len, size_t *pos, uint64_t *out) {
  uint64_t v = 0ULL;
  unsigned int shift = 0U;
  size_t p = *pos;
  while (p < len && shift <= 63U) {
    uint8_t b = src[p++];
    v |= ((uint64_t)(b & 0x7FU)) << shift;
    if ((b & 0x80U) == 0U) {
      *pos = p;
      *out = v;
      return 1;
    }
    shift += 7U;
  }
  return 0;
}

static size_t fread_full(void *ptr, size_t count, FILE *fp) {
  uint8_t *buf = (uint8_t *)ptr;
  size_t total = 0U;
  while (total < count) {
    size_t r = fread(buf + total, 1U, count - total, fp);
    if (r == 0U) {
      if (ferror(fp) && errno == EINTR) {
        clearerr(fp);
        continue;
      }
      break;
    }
    total += r;
  }
  return total;
}

static int fwrite_full(const void *ptr, size_t count, FILE *fp) {
  const uint8_t *buf = (const uint8_t *)ptr;
  size_t total = 0U;
  while (total < count) {
    size_t w = fwrite(buf + total, 1U, count - total, fp);
    if (w == 0U) {
      if (ferror(fp) && errno == EINTR) {
        clearerr(fp);
        continue;
      }
      return 0;
    }
    total += w;
  }
  return 1;
}

static int fskip_bytes(FILE *fp, uint64_t count) {
  if (count == 0ULL) return 1;
  if (count <= (uint64_t)LLONG_MAX && fseeko(fp, (off_t)count, SEEK_CUR) == 0) {
    return 1;
  }
  uint8_t scratch[16384];
  uint64_t rem = count;
  while (rem > 0ULL) {
    size_t chunk = (rem > sizeof(scratch)) ? sizeof(scratch) : (size_t)rem;
    if (fread_full(scratch, chunk, fp) != chunk) return 0;
    rem -= (uint64_t)chunk;
  }
  return 1;
}

static void format_bytes(uint64_t b, char *out, size_t cap) {
  if (b < 1024ULL) {
    snprintf(out, cap, "%" PRIu64 " B", b);
  } else if (b < 1024ULL * 1024ULL) {
    snprintf(out, cap, "%.2f KiB", (double)b / 1024.0);
  } else if (b < 1024ULL * 1024ULL * 1024ULL) {
    snprintf(out, cap, "%.2f MiB", (double)b / (1024.0 * 1024.0));
  } else {
    snprintf(out, cap, "%.2f GiB", (double)b / (1024.0 * 1024.0 * 1024.0));
  }
}

static uint64_t read_u64_sysfile(const char *path) {
  FILE *fp = fopen(path, "r");
  if (!fp) return 0ULL;
  char line[128];
  uint64_t val = 0ULL;
  if (fgets(line, (int)sizeof(line), fp)) {
    if (strncmp(line, "max", 3U) != 0) {
      errno = 0;
      char *ep = NULL;
      unsigned long long v = strtoull(line, &ep, 10);
      if (errno == 0 && ep != line && v < (1ULL << 60U)) val = (uint64_t)v;
    }
  }
  fclose(fp);
  return val;
}

/* Detect available RAM across Linux /proc/meminfo, WSL2, and cgroup v1/v2 limits */
static uint64_t nbz_detect_avail_memory_bytes(void) {
  uint64_t avail = 0ULL;
  FILE *fp = fopen("/proc/meminfo", "r");
  if (fp) {
    char line[256];
    uint64_t mem_free_kb = 0ULL, cached_kb = 0ULL;
    while (fgets(line, (int)sizeof(line), fp)) {
      unsigned long long kb = 0ULL;
      if (sscanf(line, "MemAvailable: %llu kB", &kb) == 1) {
        avail = (uint64_t)kb * 1024ULL;
        break;
      }
      if (sscanf(line, "MemFree: %llu kB", &kb) == 1) mem_free_kb = (uint64_t)kb;
      else if (sscanf(line, "Cached: %llu kB", &kb) == 1) cached_kb = (uint64_t)kb;
    }
    fclose(fp);
    if (avail == 0ULL && (mem_free_kb + cached_kb) > 0ULL) {
      avail = (mem_free_kb + cached_kb) * 1024ULL;
    }
  }
  if (avail == 0ULL) {
    long pages = sysconf(_SC_PHYS_PAGES);
    long psize = sysconf(_SC_PAGESIZE);
    if (pages > 0L && psize > 0L) avail = ((uint64_t)pages * (uint64_t)psize) / 2ULL;
  }
  if (avail == 0ULL) avail = 2ULL * 1024ULL * 1024ULL * 1024ULL;

  uint64_t cg2_max = read_u64_sysfile("/sys/fs/cgroup/memory.max");
  if (cg2_max > 0ULL) {
    uint64_t cg2_cur = read_u64_sysfile("/sys/fs/cgroup/memory.current");
    uint64_t cg2_rem = (cg2_max > cg2_cur + (64ULL << 20U)) ? (cg2_max - cg2_cur) : (cg2_max / 2ULL);
    if (cg2_rem < avail) avail = cg2_rem;
  }
  uint64_t cg1_max = read_u64_sysfile("/sys/fs/cgroup/memory/memory.limit_in_bytes");
  if (cg1_max > 0ULL && cg1_max < avail) {
    uint64_t cg1_cur = read_u64_sysfile("/sys/fs/cgroup/memory/memory.usage_in_bytes");
    uint64_t cg1_rem = (cg1_max > cg1_cur + (64ULL << 20U)) ? (cg1_max - cg1_cur) : (cg1_max / 2ULL);
    if (cg1_rem < avail) avail = cg1_rem;
  }
  return avail;
}

static uint32_t nbz_compute_batch_workers(size_t block_size, int requested_threads,
                                          int is_decompress, size_t reserve_bytes) {
  if (requested_threads <= 1) return 1U;
  uint64_t avail = nbz_detect_avail_memory_bytes();
  /* Conservative 35% available-RAM ceiling so WSL2 host pressure never triggers OOM */
  uint64_t budget = (avail * 35ULL) / 100ULL;
  if (budget > (uint64_t)reserve_bytes + (32ULL << 20U)) {
    budget -= (uint64_t)reserve_bytes;
  } else {
    budget = 32ULL << 20U;
  }
  uint64_t mult = is_decompress ? 3ULL : 6ULL;
  uint64_t per_worker = mult * (uint64_t)block_size + (16ULL << 20U);
  uint64_t safe_workers = budget / per_worker;
  if (safe_workers < 1ULL) safe_workers = 1ULL;
  if (safe_workers > (uint64_t)requested_threads) safe_workers = (uint64_t)requested_threads;
  if (!is_decompress && block_size >= (32U << 20U) && safe_workers > 4ULL && avail < (16ULL << 30U)) {
    safe_workers = 4ULL;
  }
  if (safe_workers > 64ULL) safe_workers = 64ULL;
  return (uint32_t)safe_workers;
}

/* ============================================================================
 * 2. Clean-Room FIPS 180-4 SHA-256 & 16-Bit SHA-256 Rainbow Dictionary
 * ============================================================================ */

static const uint32_t k_sha256_rc[64] = {
  0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
  0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
  0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
  0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
  0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
  0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
  0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
  0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

static inline uint32_t rotr32(uint32_t x, unsigned int n) {
  return (x >> n) | (x << (32U - n));
}

#define SHA_S0(x) (rotr32((x), 2U)  ^ rotr32((x), 13U) ^ rotr32((x), 22U))
#define SHA_S1(x) (rotr32((x), 6U)  ^ rotr32((x), 11U) ^ rotr32((x), 25U))
#define SHA_s0(x) (rotr32((x), 7U)  ^ rotr32((x), 18U) ^ ((x) >> 3U))
#define SHA_s1(x) (rotr32((x), 17U) ^ rotr32((x), 19U) ^ ((x) >> 10U))

typedef struct {
  uint32_t state[8];
  uint64_t bitcount;
  uint8_t  buffer[64];
  size_t   buflen;
} nbz_sha256_ctx_t;

static void nbz_sha256_transform(uint32_t state[8], const uint8_t block[64]) {
  uint32_t W[64];
  for (int i = 0; i < 16; ++i) {
    W[i] = read_be32(block + (size_t)i * 4U);
  }
  for (int i = 16; i < 64; ++i) {
    W[i] = W[i - 16] + SHA_s0(W[i - 15]) + W[i - 7] + SHA_s1(W[i - 2]);
  }
  uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
  uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
  for (int i = 0; i < 64; ++i) {
    uint32_t ch  = (e & f) ^ ((~e) & g);
    uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
    uint32_t t1  = h + SHA_S1(e) + ch + k_sha256_rc[i] + W[i];
    uint32_t t2  = SHA_S0(a) + maj;
    h = g; g = f; f = e; e = d + t1;
    d = c; c = b; b = a; a = t1 + t2;
  }
  state[0] += a; state[1] += b; state[2] += c; state[3] += d;
  state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

static void nbz_sha256_init(nbz_sha256_ctx_t *ctx) {
  ctx->state[0] = 0x6a09e667U; ctx->state[1] = 0xbb67ae85U;
  ctx->state[2] = 0x3c6ef372U; ctx->state[3] = 0xa54ff53aU;
  ctx->state[4] = 0x510e527fU; ctx->state[5] = 0x9b05688cU;
  ctx->state[6] = 0x1f83d9abU; ctx->state[7] = 0x5be0cd19U;
  ctx->bitcount = 0ULL;
  ctx->buflen   = 0U;
}

static void nbz_sha256_update(nbz_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
  if (len == 0U) return;
  ctx->bitcount += (uint64_t)len * 8ULL;
  size_t off = 0U;
  if (ctx->buflen > 0U) {
    size_t take = 64U - ctx->buflen;
    if (take > len) take = len;
    memcpy(ctx->buffer + ctx->buflen, data, take);
    ctx->buflen += take;
    off += take;
    if (ctx->buflen == 64U) {
      nbz_sha256_transform(ctx->state, ctx->buffer);
      ctx->buflen = 0U;
    }
  }
  while (off + 64U <= len) {
    nbz_sha256_transform(ctx->state, data + off);
    off += 64U;
  }
  if (off < len) {
    memcpy(ctx->buffer, data + off, len - off);
    ctx->buflen = len - off;
  }
}

static void nbz_sha256_final(nbz_sha256_ctx_t *ctx, uint8_t digest[32]) {
  ctx->buffer[ctx->buflen++] = 0x80U;
  if (ctx->buflen > 56U) {
    memset(ctx->buffer + ctx->buflen, 0, 64U - ctx->buflen);
    nbz_sha256_transform(ctx->state, ctx->buffer);
    ctx->buflen = 0U;
  }
  memset(ctx->buffer + ctx->buflen, 0, 56U - ctx->buflen);
  write_be64(ctx->buffer + 56U, ctx->bitcount);
  nbz_sha256_transform(ctx->state, ctx->buffer);
  for (size_t i = 0U; i < 8U; ++i) {
    write_be32(digest + i * 4U, ctx->state[i]);
  }
}

static void nbz_sha256_buf(const uint8_t *data, size_t len, uint8_t digest[32]) {
  nbz_sha256_ctx_t ctx;
  nbz_sha256_init(&ctx);
  if (data && len > 0U) nbz_sha256_update(&ctx, data, len);
  nbz_sha256_final(&ctx, digest);
}

static inline uint16_t nbz_sha256_u16_top16(uint16_t w16) {
  uint32_t W[64];
  W[0] = ((uint32_t)w16 << 16U) | 0x00008000U;
  for (int i = 1; i < 15; ++i) W[i] = 0U;
  W[15] = 16U;
  for (int i = 16; i < 64; ++i) {
    W[i] = W[i - 16] + SHA_s0(W[i - 15]) + W[i - 7] + SHA_s1(W[i - 2]);
  }
  uint32_t a = 0x6a09e667U, b = 0xbb67ae85U, c = 0x3c6ef372U, d = 0xa54ff53aU;
  uint32_t e = 0x510e527fU, f = 0x9b05688cU, g = 0x1f83d9abU, h = 0x5be0cd19U;
  for (int i = 0; i < 64; ++i) {
    uint32_t ch  = (e & f) ^ ((~e) & g);
    uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
    uint32_t t1  = h + SHA_S1(e) + ch + k_sha256_rc[i] + W[i];
    uint32_t t2  = SHA_S0(a) + maj;
    h = g; g = f; f = e; e = d + t1;
    d = c; c = b; b = a; a = t1 + t2;
  }
  return (uint16_t)((0x6a09e667U + a) >> 16U);
}

typedef struct {
  uint16_t input_to_bucket[65536];
  uint16_t input_to_rank[65536];
  uint8_t  input_to_ord[65536];
  uint8_t  bucket_count[65536];
  uint32_t bucket_head[65537];
  uint16_t colliding_inputs[65536];
  uint16_t rank_to_bucket[65536];
  uint16_t singleton_words[32768];
  uint32_t occupied_buckets;
  uint32_t num_singletons;
} nbz_sha256_dict_t;

static nbz_sha256_dict_t g_sha_dict;
static pthread_once_t    g_sha_dict_once = PTHREAD_ONCE_INIT;

static void nbz_init_sha256_dict_once(void) {
  memset(&g_sha_dict, 0, sizeof(g_sha_dict));
  for (uint32_t w = 0U; w < 65536U; ++w) {
    uint16_t b = nbz_sha256_u16_top16((uint16_t)w);
    g_sha_dict.input_to_bucket[w] = b;
    g_sha_dict.bucket_count[b]++;
  }
  uint32_t sum = 0U;
  uint8_t max_c = 0U;
  for (uint32_t b = 0U; b < 65536U; ++b) {
    g_sha_dict.bucket_head[b] = sum;
    uint8_t c = g_sha_dict.bucket_count[b];
    if (c > max_c) max_c = c;
    sum += (uint32_t)c;
  }
  g_sha_dict.bucket_head[65536] = sum;

  uint8_t cur_fill[65536];
  memset(cur_fill, 0, sizeof(cur_fill));
  for (uint32_t w = 0U; w < 65536U; ++w) {
    uint16_t b = g_sha_dict.input_to_bucket[w];
    uint8_t ord = cur_fill[b]++;
    g_sha_dict.input_to_ord[w] = ord;
    g_sha_dict.colliding_inputs[g_sha_dict.bucket_head[b] + ord] = (uint16_t)w;
  }

  uint32_t rank = 0U;
  for (uint32_t c = 1U; c <= (uint32_t)max_c; ++c) {
    for (uint32_t b = 0U; b < 65536U; ++b) {
      if (g_sha_dict.bucket_count[b] == (uint8_t)c) {
        g_sha_dict.rank_to_bucket[rank] = (uint16_t)b;
        uint32_t hd = g_sha_dict.bucket_head[b];
        for (uint32_t k = 0U; k < c; ++k) {
          uint16_t w = g_sha_dict.colliding_inputs[hd + k];
          g_sha_dict.input_to_rank[w] = (uint16_t)rank;
        }
        if (c == 1U && g_sha_dict.num_singletons < 32768U) {
          g_sha_dict.singleton_words[g_sha_dict.num_singletons++] = g_sha_dict.colliding_inputs[hd];
        }
        rank++;
      }
    }
  }
  g_sha_dict.occupied_buckets = rank;
}

static inline const nbz_sha256_dict_t *nbz_get_sha256_dict(void) {
  pthread_once(&g_sha_dict_once, nbz_init_sha256_dict_once);
  return &g_sha_dict;
}

/* ============================================================================
 * 3. Entropy Coders: RLE0, 256-Symbol Order-0 rANS & Canonical Huffman
 * ============================================================================ */

#define RANS_SCALE_BITS 12U
#define RANS_SCALE      (1U << RANS_SCALE_BITS)
#define RANS_BYTE_L     (1U << 23U)

static size_t nbz_rle0_encode(const uint8_t *in_buf, size_t in_len, uint8_t *out_buf, size_t out_cap) {
  size_t ip = 0U, op = 0U;
  while (ip < in_len) {
    if (in_buf[ip] == 0U) {
      size_t run = 1U;
      while (ip + run < in_len && in_buf[ip + run] == 0U) run++;
      ip += run;
      size_t n = run;
      while (n > 0U) {
        if (op >= out_cap) return 0U;
        n -= 1U;
        out_buf[op++] = (uint8_t)(n & 1U);
        n >>= 1U;
      }
    } else {
      uint8_t sym = in_buf[ip++];
      if (sym >= 0xFEU) {
        if (op + 2U > out_cap) return 0U;
        out_buf[op++] = 0xFFU;
        out_buf[op++] = (uint8_t)(sym - 0xFEU);
      } else {
        if (op >= out_cap) return 0U;
        out_buf[op++] = (uint8_t)(sym + 1U);
      }
    }
  }
  return op;
}

static int nbz_rle0_decode_safe(const uint8_t *in_buf, size_t in_len, uint8_t *out_buf, size_t orig_len) {
  size_t ip = 0U, op = 0U;
  while (ip < in_len) {
    if (in_buf[ip] <= 1U) {
      size_t run = 0U;
      size_t mult = 1U;
      while (ip < in_len && in_buf[ip] <= 1U) {
        size_t add = (in_buf[ip] == 0U) ? mult : (2U * mult);
        if (add > orig_len - op || run > orig_len - op - add) return 0;
        run += add;
        ip++;
        if (ip < in_len && in_buf[ip] <= 1U) {
          if (mult > (orig_len >> 1U) + 1U) return 0;
          mult <<= 1U;
        }
      }
      memset(out_buf + op, 0, run);
      op += run;
    } else if (in_buf[ip] == 0xFFU) {
      ip++;
      if (ip >= in_len || in_buf[ip] > 1U || op >= orig_len) return 0;
      out_buf[op++] = (uint8_t)(0xFEU + in_buf[ip++]);
    } else {
      if (op >= orig_len) return 0;
      out_buf[op++] = (uint8_t)(in_buf[ip++] - 1U);
    }
  }
  return (op == orig_len && ip == in_len) ? 1 : 0;
}

static void nbz_rans_normalize_counts(const uint32_t raw_cnt[256], size_t total, uint16_t norm[256]) {
  memset(norm, 0, 256U * sizeof(uint16_t));
  if (total == 0U) return;
  uint32_t active = 0U;
  uint32_t max_c = 0U;
  int max_sym = 0;
  for (int s = 0; s < 256; ++s) {
    if (raw_cnt[s] > 0U) {
      active++;
      if (raw_cnt[s] > max_c) {
        max_c = raw_cnt[s];
        max_sym = s;
      }
    }
  }
  if (active == 1U) {
    norm[max_sym] = (uint16_t)RANS_SCALE;
    return;
  }
  uint32_t sum = 0U;
  for (int s = 0; s < 256; ++s) {
    if (raw_cnt[s] > 0U) {
      uint64_t scaled = ((uint64_t)raw_cnt[s] * (uint64_t)RANS_SCALE + (uint64_t)(total / 2U)) / (uint64_t)total;
      if (scaled < 1ULL) scaled = 1ULL;
      if (scaled > (uint64_t)(RANS_SCALE - active + 1U)) scaled = (uint64_t)(RANS_SCALE - active + 1U);
      norm[s] = (uint16_t)scaled;
      sum += (uint32_t)scaled;
    }
  }
  while (sum > RANS_SCALE) {
    int best = -1;
    uint16_t best_v = 1U;
    for (int s = 0; s < 256; ++s) {
      if (norm[s] > best_v) { best_v = norm[s]; best = s; }
    }
    if (best < 0) break;
    norm[best]--;
    sum--;
  }
  if (sum < RANS_SCALE) {
    norm[max_sym] = (uint16_t)(norm[max_sym] + (uint16_t)(RANS_SCALE - sum));
  }
}

static size_t nbz_rans0_encode_raw(const uint8_t *in_buf, size_t in_len, uint8_t *out_buf, size_t out_cap) {
  if (in_len == 0U || out_cap < 8U) return 0U;
  uint32_t cnt[256];
  memset(cnt, 0, sizeof(cnt));
  for (size_t i = 0U; i < in_len; ++i) cnt[in_buf[i]]++;

  uint32_t n_act = 0U;
  uint8_t single_sym = 0U;
  for (int s = 0; s < 256; ++s) {
    if (cnt[s] > 0U) { n_act++; single_sym = (uint8_t)s; }
  }
  if (n_act == 1U) {
    out_buf[0] = 0x01U;
    out_buf[1] = single_sym;
    return 2U;
  }
  if (in_len < 16U) return 0U;

  uint16_t freq[256], cum[257];
  nbz_rans_normalize_counts(cnt, in_len, freq);
  cum[0] = 0U;
  for (int s = 0; s < 256; ++s) cum[s + 1] = (uint16_t)(cum[s] + freq[s]);

  size_t op = 1U;
  out_buf[0] = 0x02U;
  if (op + 32U + n_act * 2U + 32U > out_cap) return 0U;
  memset(out_buf + op, 0, 32U);
  for (uint32_t s = 0U; s < 256U; ++s) {
    if (freq[s] > 0U) out_buf[op + (s >> 3U)] |= (uint8_t)(1U << (s & 7U));
  }
  op += 32U;
  for (int s = 0; s < 256; ++s) {
    if (freq[s] > 0U) op += put_uvarint(out_buf + op, (uint64_t)(freq[s] - 1U));
  }

  /* Cap reverse stream buffer to in_len since any expansion >= in_len aborts immediately */
  size_t rev_cap = in_len;
  uint8_t *rev = (uint8_t *)malloc(rev_cap);
  if (!rev) return 0U;
  size_t rp = 0U;

  uint32_t st[4] = { RANS_BYTE_L, RANS_BYTE_L, RANS_BYTE_L, RANS_BYTE_L };
  for (size_t idx = in_len; idx > 0U; --idx) {
    size_t i = idx - 1U;
    size_t lane = i & 3U;
    uint8_t sym = in_buf[i];
    uint32_t f = freq[sym];
    uint32_t c = cum[sym];
    uint32_t x = st[lane];
    uint32_t x_max = ((RANS_BYTE_L >> RANS_SCALE_BITS) << 8U) * f;
    while (x >= x_max) {
      if (op + 16U + rp + 1U >= in_len || rp >= rev_cap) { free(rev); return 0U; }
      rev[rp++] = (uint8_t)(x & 0xFFU);
      x >>= 8U;
    }
    st[lane] = ((x / f) << RANS_SCALE_BITS) + (x % f) + c;
  }

  if (op + 16U + rp > out_cap || op + 16U + rp >= in_len) {
    free(rev);
    return 0U;
  }
  for (int lane = 0; lane < 4; ++lane) {
    write_be32(out_buf + op, st[lane]);
    op += 4U;
  }
  for (size_t k = 0U; k < rp; ++k) {
    out_buf[op++] = rev[rp - 1U - k];
  }
  free(rev);
  return op;
}

static size_t nbz_rans_compress(const uint8_t *in_buf, size_t in_len, uint8_t *out_buf, size_t out_cap) {
  if (in_len == 0U || out_cap < 8U) return 0U;
  size_t best_len = nbz_rans0_encode_raw(in_buf, in_len, out_buf, out_cap);

  size_t zcnt = 0U;
  size_t step = (in_len > 4096U) ? (in_len / 1024U) : 1U;
  size_t sampled = 0U;
  for (size_t i = 0U; i < in_len; i += step) {
    if (in_buf[i] == 0U) zcnt++;
    sampled++;
  }
  if (in_len >= 16U && zcnt * 8U >= sampled) {
    /* Only retain RLE0 if it does not expand beyond in_len */
    size_t rle_cap = in_len + 16U;
    uint8_t *rle_buf = (uint8_t *)malloc(rle_cap);
    if (rle_buf) {
      size_t rle_len = nbz_rle0_encode(in_buf, in_len, rle_buf, rle_cap);
      if (rle_len > 0U && rle_len <= in_len) {
        size_t cand_cap = (best_len > 0U && best_len < out_cap) ? best_len : ((in_len < out_cap) ? in_len : out_cap);
        uint8_t *cand = (uint8_t *)malloc(cand_cap);
        if (cand) {
          size_t hdr = 1U;
          cand[0] = 0x03U;
          hdr += put_uvarint(cand + hdr, (uint64_t)rle_len);
          if (hdr + 8U < cand_cap) {
            size_t c_len = nbz_rans0_encode_raw(rle_buf, rle_len, cand + hdr, cand_cap - hdr);
            if (c_len > 0U && (hdr + c_len) < in_len && (best_len == 0U || (hdr + c_len) < best_len)) {
              best_len = hdr + c_len;
              memcpy(out_buf, cand, best_len);
            }
          }
          free(cand);
        }
      }
      free(rle_buf);
    }
  }
  return (best_len > 0U && best_len < in_len) ? best_len : 0U;
}

static int nbz_rans0_decode_raw_safe(const uint8_t *in_buf, size_t in_len, uint8_t *out_buf, size_t orig_len) {
  if (orig_len == 0U) return (in_len == 0U) ? 1 : 0;
  if (!in_buf || in_len < 2U || !out_buf) return 0;
  if (in_buf[0] == 0x01U) {
    if (in_len != 2U) return 0;
    memset(out_buf, in_buf[1], orig_len);
    return 1;
  }
  if (in_buf[0] != 0x02U || in_len < 1U + 32U + 16U) return 0;

  size_t ip = 1U;
  uint8_t bmap[32];
  memcpy(bmap, in_buf + ip, 32U);
  ip += 32U;

  uint16_t freq[256], cum[257];
  memset(freq, 0, sizeof(freq));
  uint32_t sum = 0U;
  for (uint32_t s = 0U; s < 256U; ++s) {
    if (((unsigned int)bmap[s >> 3U] >> (s & 7U)) & 1U) {
      uint64_t v = 0ULL;
      if (!get_uvarint(in_buf, in_len, &ip, &v) || v + 1ULL > RANS_SCALE) return 0;
      freq[s] = (uint16_t)(v + 1ULL);
      sum += freq[s];
      if (sum > RANS_SCALE) return 0;
    }
  }
  if (sum != RANS_SCALE || ip + 16U > in_len) return 0;

  uint8_t slot2sym[RANS_SCALE];
  cum[0] = 0U;
  for (int s = 0; s < 256; ++s) {
    cum[s + 1] = (uint16_t)(cum[s] + freq[s]);
    for (uint16_t j = cum[s]; j < cum[s + 1]; ++j) {
      slot2sym[j] = (uint8_t)s;
    }
  }

  uint32_t st[4];
  for (int lane = 0; lane < 4; ++lane) {
    st[lane] = read_be32(in_buf + ip);
    ip += 4U;
    if (st[lane] < RANS_BYTE_L) return 0;
  }

  const uint32_t mask = RANS_SCALE - 1U;
  for (size_t i = 0U; i < orig_len; ++i) {
    size_t lane = i & 3U;
    uint32_t x = st[lane];
    uint32_t slot = x & mask;
    uint8_t sym = slot2sym[slot];
    out_buf[i] = sym;
    x = (uint32_t)freq[sym] * (x >> RANS_SCALE_BITS) + slot - (uint32_t)cum[sym];
    while (x < RANS_BYTE_L) {
      if (ip >= in_len) return 0;
      x = (x << 8U) | (uint32_t)in_buf[ip++];
    }
    st[lane] = x;
  }
  if (ip != in_len) return 0;
  for (int lane = 0; lane < 4; ++lane) {
    if (st[lane] != RANS_BYTE_L) return 0;
  }
  return 1;
}

static int nbz_rans_decompress_safe(const uint8_t *in_buf, size_t in_len, uint8_t *out_buf, size_t orig_len) {
  if (!in_buf || in_len < 2U || !out_buf) return 0;
  if (in_buf[0] == 0x01U || in_buf[0] == 0x02U) {
    return nbz_rans0_decode_raw_safe(in_buf, in_len, out_buf, orig_len);
  }
  if (in_buf[0] == 0x03U) {
    size_t ip = 1U;
    uint64_t rle_len64 = 0ULL;
    if (!get_uvarint(in_buf, in_len, &ip, &rle_len64)) return 0;
    if (rle_len64 == 0ULL || rle_len64 > (uint64_t)orig_len * 2ULL + 64ULL) return 0;
    size_t rle_len = (size_t)rle_len64;
    uint8_t *rle_buf = (uint8_t *)malloc(rle_len);
    if (!rle_buf) return 0;
    if (!nbz_rans0_decode_raw_safe(in_buf + ip, in_len - ip, rle_buf, rle_len)) {
      free(rle_buf);
      return 0;
    }
    int ok = nbz_rle0_decode_safe(rle_buf, rle_len, out_buf, orig_len);
    free(rle_buf);
    return ok;
  }
  return 0;
}

/* In-place sub-plane packer (writes directly into dst + 12B headroom to avoid extra O(plen) malloc!) */
static size_t nbz_pack_subplane(const uint8_t *plane, size_t plen, uint8_t *dst, size_t dst_cap) {
  if (plen == 0U) {
    if (dst_cap < 2U) return 0U;
    dst[0] = 0U;
    dst[1] = 0U;
    return 2U;
  }
  if (dst_cap > 16U) {
    size_t clen = nbz_rans_compress(plane, plen, dst + 12U, dst_cap - 12U);
    if (clen > 0U && clen < plen) {
      uint8_t hdr[12];
      size_t hl = 0U;
      hdr[hl++] = 1U;
      hl += put_uvarint(hdr + hl, (uint64_t)clen);
      memmove(dst + hl, dst + 12U, clen);
      memcpy(dst, hdr, hl);
      return hl + clen;
    }
  }
  size_t op = 0U;
  if (op + 12U + plen > dst_cap) return 0U;
  dst[op++] = 0U;
  op += put_uvarint(dst + op, (uint64_t)plen);
  memcpy(dst + op, plane, plen);
  return op + plen;
}

static int nbz_unpack_subplane_safe(const uint8_t *src, size_t src_len, size_t *ip_io,
                                    uint8_t *plane_out, size_t expected_plen) {
  size_t ip = *ip_io;
  if (ip >= src_len) return 0;
  uint8_t mode = src[ip++];
  uint64_t clen64 = 0ULL;
  if (!get_uvarint(src, src_len, &ip, &clen64)) return 0;
  if (clen64 > (uint64_t)(src_len - ip)) return 0;
  size_t clen = (size_t)clen64;
  if (expected_plen == 0U) {
    if (mode != 0U || clen != 0U) return 0;
    *ip_io = ip;
    return 1;
  }
  if (mode == 0U) {
    if (clen != expected_plen) return 0;
    memcpy(plane_out, src + ip, expected_plen);
  } else if (mode == 1U) {
    if (!nbz_rans_decompress_safe(src + ip, clen, plane_out, expected_plen)) return 0;
  } else {
    return 0;
  }
  *ip_io = ip + clen;
  return 1;
}

#define HUFF_MAX_BITS 14U
#define HUFF_TAB_SIZE (1U << HUFF_MAX_BITS)

typedef struct {
  int      sym;
  uint64_t freq;
} nbz_sym_freq_t;

static int cmp_sym_freq_desc(const void *a, const void *b) {
  const nbz_sym_freq_t *pa = (const nbz_sym_freq_t *)a;
  const nbz_sym_freq_t *pb = (const nbz_sym_freq_t *)b;
  if (pa->freq != pb->freq) return (pb->freq > pa->freq) ? 1 : -1;
  return pa->sym - pb->sym;
}

static void nbz_build_bounded_huff_lens(const uint32_t cnt[256], uint8_t code_len[256]) {
  memset(code_len, 0, 256U);
  nbz_sym_freq_t sf[256];
  int n = 0;
  for (int s = 0; s < 256; ++s) {
    if (cnt[s] > 0U) {
      sf[n].sym  = s;
      sf[n].freq = cnt[s];
      n++;
    }
  }
  if (n == 0) return;
  if (n == 1) { code_len[sf[0].sym] = 1U; return; }
  qsort(sf, (size_t)n, sizeof(nbz_sym_freq_t), cmp_sym_freq_desc);

  uint64_t tot = 0ULL;
  for (int i = 0; i < n; ++i) tot += sf[i].freq;
  uint8_t lens[256];
  uint32_t kraft = 0U;
  const uint32_t target = HUFF_TAB_SIZE;
  for (int i = 0; i < n; ++i) {
    double p = (double)sf[i].freq / (double)tot;
    int bits = (int)floor(-log2(p) + 0.5);
    if (bits < 1) bits = 1;
    if (bits > (int)HUFF_MAX_BITS) bits = (int)HUFF_MAX_BITS;
    lens[i] = (uint8_t)bits;
    kraft += (1U << (HUFF_MAX_BITS - (uint32_t)bits));
  }
  while (kraft > target) {
    for (int i = n - 1; i >= 0 && kraft > target; --i) {
      if (lens[i] < HUFF_MAX_BITS) {
        uint32_t delta = 1U << (HUFF_MAX_BITS - 1U - lens[i]);
        lens[i]++;
        kraft -= delta;
      }
    }
  }
  int changed = 1;
  while (changed && kraft < target) {
    changed = 0;
    for (int i = 0; i < n; ++i) {
      if (lens[i] > 1U) {
        uint32_t add = 1U << (HUFF_MAX_BITS - lens[i]);
        if (kraft + add <= target) {
          lens[i]--;
          kraft += add;
          changed = 1;
        }
      }
    }
  }
  for (int i = 0; i < n; ++i) {
    code_len[sf[i].sym] = lens[i];
  }
}

static size_t nbz_huffman_compress(const uint8_t *in_buf, size_t in_len, uint8_t *out_buf, size_t out_cap) {
  if (in_len < 8U || out_cap < 140U) return 0U;
  uint32_t cnt[256];
  memset(cnt, 0, sizeof(cnt));
  for (size_t i = 0U; i < in_len; ++i) cnt[in_buf[i]]++;

  uint8_t clen[256];
  nbz_build_bounded_huff_lens(cnt, clen);

  uint32_t bl_count[HUFF_MAX_BITS + 1U];
  uint32_t next_code[HUFF_MAX_BITS + 1U];
  uint16_t codes[256];
  memset(bl_count, 0, sizeof(bl_count));
  memset(codes, 0, sizeof(codes));
  for (int s = 0; s < 256; ++s) {
    if (clen[s] > 0U) bl_count[clen[s]]++;
  }
  uint32_t code = 0U;
  next_code[0] = 0U;
  for (uint32_t bits = 1U; bits <= HUFF_MAX_BITS; ++bits) {
    code = (code + bl_count[bits - 1U]) << 1U;
    next_code[bits] = code;
  }
  for (int s = 0; s < 256; ++s) {
    uint8_t l = clen[s];
    if (l > 0U) codes[s] = (uint16_t)(next_code[l]++);
  }

  for (size_t k = 0U; k < 128U; ++k) {
    out_buf[k] = (uint8_t)(((unsigned int)clen[2U * k] << 4U) | ((unsigned int)clen[2U * k + 1U] & 0x0FU));
  }
  size_t op = 128U;
  uint64_t acc = 0ULL;
  unsigned int acc_bits = 0U;
  for (size_t i = 0U; i < in_len; ++i) {
    uint8_t s = in_buf[i];
    uint8_t l = clen[s];
    acc = (acc << l) | (uint64_t)codes[s];
    acc_bits += l;
    while (acc_bits >= 8U) {
      if (op >= out_cap || op >= in_len) return 0U;
      acc_bits -= 8U;
      out_buf[op++] = (uint8_t)((acc >> acc_bits) & 0xFFU);
    }
  }
  if (acc_bits > 0U) {
    if (op >= out_cap || op >= in_len) return 0U;
    out_buf[op++] = (uint8_t)((acc << (8U - acc_bits)) & 0xFFU);
  }
  return (op < in_len) ? op : 0U;
}

static int nbz_huffman_decompress_safe(const uint8_t *in_buf, size_t in_len, uint8_t *out_buf, size_t orig_len) {
  if (!in_buf || in_len < 128U || !out_buf || orig_len == 0U) return 0;
  uint8_t clen[256];
  uint32_t bl_count[HUFF_MAX_BITS + 1U];
  uint32_t next_code[HUFF_MAX_BITS + 1U];
  memset(bl_count, 0, sizeof(bl_count));
  uint32_t kraft = 0U;
  int active = 0;
  for (size_t k = 0U; k < 128U; ++k) {
    clen[2U * k]      = (uint8_t)((in_buf[k] >> 4U) & 0x0FU);
    clen[2U * k + 1U] = (uint8_t)(in_buf[k] & 0x0FU);
  }
  for (int s = 0; s < 256; ++s) {
    if (clen[s] > HUFF_MAX_BITS) return 0;
    if (clen[s] > 0U) {
      bl_count[clen[s]]++;
      kraft += (1U << (HUFF_MAX_BITS - clen[s]));
      active++;
    }
  }
  if (active == 0 || kraft > HUFF_TAB_SIZE) return 0;

  uint32_t code = 0U;
  next_code[0] = 0U;
  for (uint32_t bits = 1U; bits <= HUFF_MAX_BITS; ++bits) {
    code = (code + bl_count[bits - 1U]) << 1U;
    next_code[bits] = code;
  }

  uint8_t *tab_sym = (uint8_t *)malloc(HUFF_TAB_SIZE);
  uint8_t *tab_len = (uint8_t *)calloc(HUFF_TAB_SIZE, 1U);
  if (!tab_sym || !tab_len) { free(tab_sym); free(tab_len); return 0; }

  for (int s = 0; s < 256; ++s) {
    uint8_t l = clen[s];
    if (l > 0U) {
      uint32_t c = next_code[l]++;
      uint32_t shift = HUFF_MAX_BITS - l;
      uint32_t base  = c << shift;
      uint32_t span  = 1U << shift;
      if (base + span > HUFF_TAB_SIZE) { free(tab_sym); free(tab_len); return 0; }
      memset(tab_sym + base, s, span);
      memset(tab_len + base, l, span);
    }
  }

  size_t ip = 128U;
  uint64_t acc = 0ULL;
  unsigned int acc_bits = 0U;
  size_t total_bits_avail = (in_len - 128U) * 8U;
  size_t bits_used = 0U;

  for (size_t i = 0U; i < orig_len; ++i) {
    while (acc_bits < HUFF_MAX_BITS && ip < in_len) {
      acc = (acc << 8U) | (uint64_t)in_buf[ip++];
      acc_bits += 8U;
    }
    uint32_t peek;
    if (acc_bits >= HUFF_MAX_BITS) {
      peek = (uint32_t)((acc >> (acc_bits - HUFF_MAX_BITS)) & (HUFF_TAB_SIZE - 1U));
    } else {
      peek = (uint32_t)((acc << (HUFF_MAX_BITS - acc_bits)) & (HUFF_TAB_SIZE - 1U));
    }
    uint8_t l = tab_len[peek];
    if (l == 0U || l > acc_bits || bits_used + l > total_bits_avail) {
      free(tab_sym); free(tab_len);
      return 0;
    }
    out_buf[i] = tab_sym[peek];
    acc_bits -= l;
    bits_used += l;
  }
  free(tab_sym);
  free(tab_len);
  return (((bits_used + 7U) >> 3U) == (in_len - 128U)) ? 1 : 0;
}

/* ============================================================================
 * 4. 16 Orthogonal Sequences/Transforms, Lookahead LZ77, & Genuine BWT+MTF
 * ============================================================================ */

static const uint16_t k_primes16[32] = {
  2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53,
  59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131
};
static const uint8_t k_lucas_mod[32] = {
  2, 1, 3, 4, 7, 11, 18, 29, 47, 76, 123, 199, 66, 9, 75, 84,
  159, 243, 146, 133, 23, 156, 179, 79, 2, 81, 83, 164, 247, 155, 146, 45
};

static inline int nbz_is_planar_seq(uint8_t seq_id) {
  switch (seq_id & 15U) {
    case 6U: case 9U: case 10U: case 11U: case 12U: case 14U: case 15U:
      return 1;
    default:
      return 0;
  }
}

/* Zero-malloc forward sequence transform when in_buf != out_buf (saves 64 MiB per worker at -b 64!) */
static void nbz_seq_transform_fwd(uint8_t seq_id, const uint8_t *in_buf, uint8_t *out_buf, size_t len) {
  if (len == 0U) return;
  uint8_t *src_copy = NULL;
  if (in_buf == out_buf && (seq_id & 15U) != 0U && (seq_id & 15U) != 13U) {
    src_copy = (uint8_t *)malloc(len);
    if (!src_copy) return;
    memcpy(src_copy, in_buf, len);
    in_buf = src_copy;
  }
  switch (seq_id & 15U) {
    case 0U:
      if (in_buf != out_buf) memcpy(out_buf, in_buf, len);
      break;
    case 1U: {
      for (size_t i = 0U; i < len; ++i) {
        size_t lag = k_primes16[i & 31U];
        uint8_t pred = (i >= lag) ? in_buf[i - lag] : ((i > 0U) ? in_buf[i - 1U] : 0U);
        out_buf[i] = (uint8_t)(in_buf[i] - pred);
      }
      break;
    }
    case 2U: {
      for (size_t i = 0U; i < len; ++i) {
        size_t p1 = k_primes16[i & 15U];
        size_t p2 = p1 + 2U;
        uint8_t a = (i >= p1) ? in_buf[i - p1] : 0U;
        uint8_t b = (i >= p2) ? in_buf[i - p2] : 0U;
        out_buf[i] = (uint8_t)(in_buf[i] ^ (uint8_t)((a + b) >> 1U));
      }
      break;
    }
    case 3U: {
      static const size_t fib_lags[8] = { 1U, 2U, 3U, 5U, 8U, 13U, 21U, 34U };
      for (size_t i = 0U; i < len; ++i) {
        size_t lag = fib_lags[i & 7U];
        uint8_t pred = (i >= lag) ? in_buf[i - lag] : 0U;
        out_buf[i] = (uint8_t)(in_buf[i] - pred);
      }
      break;
    }
    case 4U: {
      uint8_t ctx[256];
      memset(ctx, 0, sizeof(ctx));
      uint8_t p1 = 0U;
      for (size_t i = 0U; i < len; ++i) {
        uint8_t h = (uint8_t)(p1 ^ k_lucas_mod[i & 31U]);
        uint8_t v = in_buf[i];
        out_buf[i] = (uint8_t)(v - ctx[h]);
        ctx[h] = v;
        p1 = v;
      }
      break;
    }
    case 5U: {
      uint8_t p1 = 0U, p2 = 0U;
      for (size_t i = 0U; i < len; ++i) {
        uint8_t v = in_buf[i];
        uint8_t pred = (uint8_t)(2U * p1 - p2);
        out_buf[i] = (uint8_t)(v - pred);
        p2 = p1;
        p1 = v;
      }
      break;
    }
    case 6U: { /* Nibble plane split */
      size_t half = len / 2U;
      for (size_t i = 0U; i < half; ++i) {
        uint8_t b0 = in_buf[2U * i], b1 = in_buf[2U * i + 1U];
        out_buf[i]        = (uint8_t)((b0 & 0xF0U) | (b1 >> 4U));
        out_buf[half + i] = (uint8_t)(((b0 & 0x0FU) << 4U) | (b1 & 0x0FU));
      }
      if (len & 1U) out_buf[len - 1U] = in_buf[len - 1U];
      break;
    }
    case 7U: { /* Gray-code Walsh butterfly + XOR delta */
      uint8_t prev = 0U;
      for (size_t i = 0U; i < len; ++i) {
        uint8_t g = (uint8_t)(in_buf[i] ^ (in_buf[i] >> 1U));
        out_buf[i] = (uint8_t)(g ^ prev);
        prev = g;
      }
      break;
    }
    case 8U: { /* 1st-order ZigZag byte delta */
      uint8_t prev = 0U;
      for (size_t i = 0U; i < len; ++i) {
        uint8_t v = in_buf[i];
        int8_t d = (int8_t)(uint8_t)(v - prev);
        out_buf[i] = (uint8_t)(((uint8_t)d << 1U) ^ (uint8_t)(d >> 7));
        prev = v;
      }
      break;
    }
    case 9U: { /* 16-bit Stride-2 Byte-Plane Split + XOR delta */
      size_t half = len / 2U;
      uint8_t ph = 0U, pl = 0U;
      for (size_t i = 0U; i < half; ++i) {
        uint8_t h = in_buf[2U * i], l = in_buf[2U * i + 1U];
        out_buf[i]        = (uint8_t)(h ^ ph);
        out_buf[half + i] = (uint8_t)(l ^ pl);
        ph = h; pl = l;
      }
      if (len & 1U) out_buf[len - 1U] = in_buf[len - 1U];
      break;
    }
    case 10U: { /* 32-bit Stride-4 Byte-Plane Split + byte delta */
      size_t q = len / 4U;
      uint8_t p0 = 0U, p1 = 0U, p2 = 0U, p3 = 0U;
      for (size_t i = 0U; i < q; ++i) {
        uint8_t b0 = in_buf[4U * i], b1 = in_buf[4U * i + 1U];
        uint8_t b2 = in_buf[4U * i + 2U], b3 = in_buf[4U * i + 3U];
        out_buf[i]          = (uint8_t)(b0 - p0);
        out_buf[q + i]      = (uint8_t)(b1 - p1);
        out_buf[2U * q + i] = (uint8_t)(b2 - p2);
        out_buf[3U * q + i] = (uint8_t)(b3 - p3);
        p0 = b0; p1 = b1; p2 = b2; p3 = b3;
      }
      for (size_t r = 4U * q; r < len; ++r) out_buf[r] = in_buf[r];
      break;
    }
    case 11U: { /* BF16/FP16 Sign-Separated 8-bit Exponent + Sign/Mantissa Plane Split (.safetensors!) */
      size_t half = len / 2U;
      for (size_t i = 0U; i < half; ++i) {
        uint8_t lo = in_buf[2U * i], hi = in_buf[2U * i + 1U];
        out_buf[i]        = (uint8_t)(((hi & 0x7FU) << 1U) | (lo >> 7U));
        out_buf[half + i] = (uint8_t)((hi & 0x80U) | (lo & 0x7FU));
      }
      if (len & 1U) out_buf[len - 1U] = in_buf[len - 1U];
      break;
    }
    case 12U: { /* FP32 Sign-Separated 8-bit Exponent + 3 Mantissa Planes Split */
      size_t q = len / 4U;
      for (size_t i = 0U; i < q; ++i) {
        uint8_t b0 = in_buf[4U * i], b1 = in_buf[4U * i + 1U];
        uint8_t b2 = in_buf[4U * i + 2U], b3 = in_buf[4U * i + 3U];
        out_buf[i]          = (uint8_t)(((b3 & 0x7FU) << 1U) | (b2 >> 7U));
        out_buf[q + i]      = (uint8_t)((b3 & 0x80U) | (b2 & 0x7FU));
        out_buf[2U * q + i] = b1;
        out_buf[3U * q + i] = b0;
      }
      for (size_t r = 4U * q; r < len; ++r) out_buf[r] = in_buf[r];
      break;
    }
    case 13U: { /* x86 E8/E9 CALL/JMP relative-to-absolute filter */
      if (in_buf != out_buf) memcpy(out_buf, in_buf, len);
      for (size_t i = 0U; i + 5U <= len; ++i) {
        if (out_buf[i] == 0xE8U || out_buf[i] == 0xE9U) {
          uint32_t rel = read_be32(out_buf + i + 1U);
          write_be32(out_buf + i + 1U, rel + (uint32_t)i);
          i += 4U;
        }
      }
      break;
    }
    case 14U: { /* 8x8 Bit-Matrix Transpose */
      size_t groups = len / 8U;
      for (size_t g = 0U; g < groups; ++g) {
        const uint8_t *s = in_buf + g * 8U;
        for (unsigned int bit = 0U; bit < 8U; ++bit) {
          uint8_t acc = 0U;
          for (unsigned int b = 0U; b < 8U; ++b) {
            acc |= (uint8_t)(((s[b] >> (7U - bit)) & 1U) << (7U - b));
          }
          out_buf[bit * groups + g] = acc;
        }
      }
      for (size_t r = groups * 8U; r < len; ++r) out_buf[r] = in_buf[r];
      break;
    }
    default: { /* Case 15: Stride-8 Record Column Transpose */
      size_t rows = len / 8U;
      for (size_t c = 0U; c < 8U; ++c) {
        for (size_t r = 0U; r < rows; ++r) {
          out_buf[c * rows + r] = in_buf[r * 8U + c];
        }
      }
      for (size_t r = rows * 8U; r < len; ++r) out_buf[r] = in_buf[r];
      break;
    }
  }
  free(src_copy);
}

static void nbz_seq_transform_inv(uint8_t seq_id, const uint8_t *in_buf, uint8_t *out_buf, size_t len) {
  if (len == 0U) return;
  uint8_t *src_copy = NULL;
  if (in_buf == out_buf && (seq_id & 15U) != 0U && (seq_id & 15U) != 13U) {
    src_copy = (uint8_t *)malloc(len);
    if (!src_copy) return;
    memcpy(src_copy, in_buf, len);
    in_buf = src_copy;
  }
  switch (seq_id & 15U) {
    case 0U:
      if (in_buf != out_buf) memcpy(out_buf, in_buf, len);
      break;
    case 1U: {
      for (size_t i = 0U; i < len; ++i) {
        size_t lag = k_primes16[i & 31U];
        uint8_t pred = (i >= lag) ? out_buf[i - lag] : ((i > 0U) ? out_buf[i - 1U] : 0U);
        out_buf[i] = (uint8_t)(in_buf[i] + pred);
      }
      break;
    }
    case 2U: {
      for (size_t i = 0U; i < len; ++i) {
        size_t p1 = k_primes16[i & 15U];
        size_t p2 = p1 + 2U;
        uint8_t a = (i >= p1) ? out_buf[i - p1] : 0U;
        uint8_t b = (i >= p2) ? out_buf[i - p2] : 0U;
        out_buf[i] = (uint8_t)(in_buf[i] ^ (uint8_t)((a + b) >> 1U));
      }
      break;
    }
    case 3U: {
      static const size_t fib_lags[8] = { 1U, 2U, 3U, 5U, 8U, 13U, 21U, 34U };
      for (size_t i = 0U; i < len; ++i) {
        size_t lag = fib_lags[i & 7U];
        uint8_t pred = (i >= lag) ? out_buf[i - lag] : 0U;
        out_buf[i] = (uint8_t)(in_buf[i] + pred);
      }
      break;
    }
    case 4U: {
      uint8_t ctx[256];
      memset(ctx, 0, sizeof(ctx));
      uint8_t p1 = 0U;
      for (size_t i = 0U; i < len; ++i) {
        uint8_t h = (uint8_t)(p1 ^ k_lucas_mod[i & 31U]);
        uint8_t v = (uint8_t)(in_buf[i] + ctx[h]);
        out_buf[i] = v;
        ctx[h] = v;
        p1 = v;
      }
      break;
    }
    case 5U: {
      uint8_t p1 = 0U, p2 = 0U;
      for (size_t i = 0U; i < len; ++i) {
        uint8_t pred = (uint8_t)(2U * p1 - p2);
        uint8_t v = (uint8_t)(in_buf[i] + pred);
        out_buf[i] = v;
        p2 = p1;
        p1 = v;
      }
      break;
    }
    case 6U: {
      size_t half = len / 2U;
      for (size_t i = 0U; i < half; ++i) {
        uint8_t hi = in_buf[i], lo = in_buf[half + i];
        out_buf[2U * i]      = (uint8_t)((hi & 0xF0U) | ((lo >> 4U) & 0x0FU));
        out_buf[2U * i + 1U] = (uint8_t)(((hi & 0x0FU) << 4U) | (lo & 0x0FU));
      }
      if (len & 1U) out_buf[len - 1U] = in_buf[len - 1U];
      break;
    }
    case 7U: {
      uint8_t prev = 0U;
      for (size_t i = 0U; i < len; ++i) {
        uint8_t g = (uint8_t)(in_buf[i] ^ prev);
        prev = g;
        uint8_t v = g;
        v ^= (uint8_t)(v >> 4U);
        v ^= (uint8_t)(v >> 2U);
        v ^= (uint8_t)(v >> 1U);
        out_buf[i] = v;
      }
      break;
    }
    case 8U: {
      uint8_t prev = 0U;
      for (size_t i = 0U; i < len; ++i) {
        uint8_t zz = in_buf[i];
        int8_t d = (int8_t)((zz >> 1U) ^ (uint8_t)(-(int8_t)(zz & 1U)));
        prev = (uint8_t)(prev + (uint8_t)d);
        out_buf[i] = prev;
      }
      break;
    }
    case 9U: {
      size_t half = len / 2U;
      uint8_t ph = 0U, pl = 0U;
      for (size_t i = 0U; i < half; ++i) {
        ph ^= in_buf[i];
        pl ^= in_buf[half + i];
        out_buf[2U * i]      = ph;
        out_buf[2U * i + 1U] = pl;
      }
      if (len & 1U) out_buf[len - 1U] = in_buf[len - 1U];
      break;
    }
    case 10U: {
      size_t q = len / 4U;
      uint8_t p0 = 0U, p1 = 0U, p2 = 0U, p3 = 0U;
      for (size_t i = 0U; i < q; ++i) {
        p0 = (uint8_t)(p0 + in_buf[i]);
        p1 = (uint8_t)(p1 + in_buf[q + i]);
        p2 = (uint8_t)(p2 + in_buf[2U * q + i]);
        p3 = (uint8_t)(p3 + in_buf[3U * q + i]);
        out_buf[4U * i]      = p0;
        out_buf[4U * i + 1U] = p1;
        out_buf[4U * i + 2U] = p2;
        out_buf[4U * i + 3U] = p3;
      }
      for (size_t r = 4U * q; r < len; ++r) out_buf[r] = in_buf[r];
      break;
    }
    case 11U: {
      size_t half = len / 2U;
      for (size_t i = 0U; i < half; ++i) {
        uint8_t e = in_buf[i], ms = in_buf[half + i];
        out_buf[2U * i]      = (uint8_t)(((e & 1U) << 7U) | (ms & 0x7FU));
        out_buf[2U * i + 1U] = (uint8_t)((ms & 0x80U) | (e >> 1U));
      }
      if (len & 1U) out_buf[len - 1U] = in_buf[len - 1U];
      break;
    }
    case 12U: {
      size_t q = len / 4U;
      for (size_t i = 0U; i < q; ++i) {
        uint8_t e = in_buf[i], ms = in_buf[q + i];
        uint8_t b1 = in_buf[2U * q + i], b0 = in_buf[3U * q + i];
        out_buf[4U * i]      = b0;
        out_buf[4U * i + 1U] = b1;
        out_buf[4U * i + 2U] = (uint8_t)(((e & 1U) << 7U) | (ms & 0x7FU));
        out_buf[4U * i + 3U] = (uint8_t)((ms & 0x80U) | (e >> 1U));
      }
      for (size_t r = 4U * q; r < len; ++r) out_buf[r] = in_buf[r];
      break;
    }
    case 13U: {
      if (in_buf != out_buf) memcpy(out_buf, in_buf, len);
      for (size_t i = 0U; i + 5U <= len; ++i) {
        if (out_buf[i] == 0xE8U || out_buf[i] == 0xE9U) {
          uint32_t abs_v = read_be32(out_buf + i + 1U);
          write_be32(out_buf + i + 1U, abs_v - (uint32_t)i);
          i += 4U;
        }
      }
      break;
    }
    case 14U: {
      size_t groups = len / 8U;
      for (size_t g = 0U; g < groups; ++g) {
        uint8_t *d = out_buf + g * 8U;
        for (unsigned int b = 0U; b < 8U; ++b) {
          uint8_t acc = 0U;
          for (unsigned int bit = 0U; bit < 8U; ++bit) {
            uint8_t src_byte = in_buf[bit * groups + g];
            acc |= (uint8_t)((((unsigned int)src_byte >> (7U - b)) & 1U) << (7U - bit));
          }
          d[b] = acc;
        }
      }
      for (size_t r = groups * 8U; r < len; ++r) out_buf[r] = in_buf[r];
      break;
    }
    default: {
      size_t rows = len / 8U;
      for (size_t r = 0U; r < rows; ++r) {
        for (size_t c = 0U; c < 8U; ++c) {
          out_buf[r * 8U + c] = in_buf[c * rows + r];
        }
      }
      for (size_t r = rows * 8U; r < len; ++r) out_buf[r] = in_buf[r];
      break;
    }
  }
  free(src_copy);
}

/* Partition-aware entropy + run-length bit cost probe (scores planar halves separately!) */
static uint64_t nbz_estimate_part_bits(const uint8_t *buf, size_t len) {
  if (len == 0U) return 0ULL;
  uint32_t cnt[256];
  memset(cnt, 0, sizeof(cnt));
  size_t runs_saved = 0U;
  for (size_t i = 0U; i < len; ++i) {
    cnt[buf[i]]++;
    if (i >= 3U && buf[i] == buf[i - 1U] && buf[i] == buf[i - 2U]) runs_saved += 3U;
  }
  double h_bits = 0.0;
  double inv_n = 1.0 / (double)len;
  for (int s = 0; s < 256; ++s) {
    if (cnt[s] > 0U) {
      double p = (double)cnt[s] * inv_n;
      h_bits -= (double)cnt[s] * log2(p);
    }
  }
  uint64_t est = (uint64_t)(h_bits + 64.0);
  return (est > runs_saved) ? (est - runs_saved) : (est / 2ULL);
}

static uint64_t nbz_estimate_stream_bits(const uint8_t *buf, size_t len) {
  if (len >= 512U) {
    size_t h = len / 2U;
    return nbz_estimate_part_bits(buf, h) + nbz_estimate_part_bits(buf + h, len - h);
  }
  return nbz_estimate_part_bits(buf, len);
}

static inline uint32_t nbz_hash4(const uint8_t *p, unsigned int hbits) {
  uint32_t v = read_be32(p);
  return (v * 2654435761U) >> (32U - hbits);
}

/* Fast detector for high-entropy incompressible noise / float mantissa sub-blocks */
static int nbz_is_incompressible_noise(const uint8_t *buf, size_t len) {
  if (len < 16384U) return 0;
  uint32_t cnt[256];
  memset(cnt, 0, sizeof(cnt));
  size_t step = (len > 32768U) ? (len / 16384U) : 1U;
  size_t n_samp = 0U;
  for (size_t i = 0U; i < len; i += step) {
    cnt[buf[i]]++;
    n_samp++;
  }
  double h = 0.0;
  double inv = 1.0 / (double)n_samp;
  for (int s = 0; s < 256; ++s) {
    if (cnt[s] > 0U) {
      double p = (double)cnt[s] * inv;
      h -= p * log2(p);
    }
  }
  if (h < 7.975) return 0;
  /* Also verify negligible 4-byte LZ repeats */
  int32_t htab[1024];
  for (int i = 0; i < 1024; ++i) htab[i] = -1;
  size_t hits = 0U, probes = 0U;
  size_t pstep = (len > 32768U) ? 8U : 4U;
  for (size_t i = 0U; i + 4U <= len && probes < 2048U; i += pstep, probes++) {
    uint32_t hv = nbz_hash4(buf + i, 10U);
    int32_t prev = htab[hv];
    htab[hv] = (int32_t)i;
    if (prev >= 0 && memcmp(buf + (size_t)prev, buf + i, 4U) == 0) hits++;
  }
  return (hits * 100U < probes) ? 1 : 0;
}

typedef struct {
  uint8_t *cmd; size_t cmd_len; size_t cmd_cap;
  uint8_t *off; size_t off_len; size_t off_cap;
  uint8_t *lit; size_t lit_len;
  size_t   matches_found;
} nbz_lz_planes_t;

static void nbz_free_lz_planes(nbz_lz_planes_t *p) {
  if (!p) return;
  free(p->cmd); p->cmd = NULL;
  free(p->off); p->off = NULL;
  free(p->lit); p->lit = NULL;
}

static int nbz_lz_extract_lookahead(const uint8_t *in_buf, size_t in_len, int level, nbz_lz_planes_t *out) {
  memset(out, 0, sizeof(*out));
  if (in_len < 16U) return 0;

  unsigned int hbits = (level <= 2) ? 13U : ((level <= 5) ? 14U : 15U);
  uint32_t h_size = 1U << hbits;
  uint32_t max_chain = (level <= 2) ? 2U : ((level <= 5) ? 8U : ((level <= 7) ? 20U : 48U));
  int use_lazy = (level >= 4) ? 1 : 0;
  const size_t max_dist = 131071U;

  int32_t *head  = (int32_t *)malloc((size_t)h_size * sizeof(int32_t));
  size_t chain_mask = 131071U;
  int32_t *chain = (int32_t *)malloc((chain_mask + 1U) * sizeof(int32_t));
  /* Each match covers >= 3 bytes, so cmd/off need at most ~in_len/2 + 256 bytes */
  out->cmd_cap = (in_len / 2U) + 256U;
  out->off_cap = (in_len / 2U) + 256U;
  out->cmd = (uint8_t *)malloc(out->cmd_cap);
  out->off = (uint8_t *)malloc(out->off_cap);
  out->lit = (uint8_t *)malloc(in_len + 16U);
  if (!head || !chain || !out->cmd || !out->off || !out->lit) {
    free(head); free(chain); nbz_free_lz_planes(out);
    return 0;
  }
  for (uint32_t i = 0U; i < h_size; ++i) head[i] = -1;
  for (size_t i = 0U; i <= chain_mask; ++i) chain[i] = -1;

  size_t rep[3] = { 1U, 4U, 8U };
  size_t ip = 0U, anchor = 0U;

  while (ip + 4U <= in_len) {
    size_t best_len = 3U;
    size_t best_dist = 0U;
    int    best_rep_idx = -1;

    for (int r = 0; r < 3; ++r) {
      size_t d = rep[r];
      if (d <= ip && memcmp(in_buf + ip - d, in_buf + ip, 3U) == 0) {
        size_t ml = 3U;
        while (ip + ml < in_len && in_buf[ip - d + ml] == in_buf[ip + ml] && ml < 65535U) ml++;
        if (ml > best_len) {
          best_len = ml;
          best_dist = d;
          best_rep_idx = r;
        }
      }
    }

    uint32_t h = nbz_hash4(in_buf + ip, hbits);
    int32_t cand = head[h];
    chain[ip & chain_mask] = cand;
    head[h] = (int32_t)ip;

    uint32_t steps = 0U;
    while (cand >= 0 && steps < max_chain) {
      size_t dist = ip - (size_t)cand;
      if (dist == 0U || dist > max_dist) break;
      if (in_buf[(size_t)cand + best_len - 1U] == in_buf[ip + best_len - 1U] &&
          memcmp(in_buf + (size_t)cand, in_buf + ip, 4U) == 0) {
        size_t ml = 4U;
        while (ip + ml < in_len && in_buf[(size_t)cand + ml] == in_buf[ip + ml] && ml < 65535U) ml++;
        if (ml > best_len + ((best_rep_idx >= 0) ? 1U : 0U)) {
          best_len = ml;
          best_dist = dist;
          best_rep_idx = -1;
          if (ml >= 256U) break;
        }
      }
      cand = chain[(size_t)cand & chain_mask];
      steps++;
    }

    if (use_lazy && best_len >= 4U && best_len < 64U && ip + 5U <= in_len) {
      uint32_t h2 = nbz_hash4(in_buf + ip + 1U, hbits);
      int32_t c2 = head[h2];
      if (c2 >= 0 && (ip + 1U - (size_t)c2) <= max_dist &&
          memcmp(in_buf + (size_t)c2, in_buf + ip + 1U, 4U) == 0) {
        size_t ml2 = 4U;
        while (ip + 1U + ml2 < in_len && in_buf[(size_t)c2 + ml2] == in_buf[ip + 1U + ml2] && ml2 < 128U) ml2++;
        if (ml2 >= best_len + 2U) {
          ip++;
          continue;
        }
      }
    }

    if ((best_rep_idx >= 0 && best_len >= 3U) || (best_rep_idx < 0 && best_len >= 4U)) {
      if (out->cmd_len + 32U > out->cmd_cap) {
        size_t nc = out->cmd_cap * 2U;
        uint8_t *nb = (uint8_t *)realloc(out->cmd, nc);
        if (!nb) { free(head); free(chain); nbz_free_lz_planes(out); return 0; }
        out->cmd = nb; out->cmd_cap = nc;
      }
      if (out->off_len + 16U > out->off_cap) {
        size_t nc = out->off_cap * 2U;
        uint8_t *nb = (uint8_t *)realloc(out->off, nc);
        if (!nb) { free(head); free(chain); nbz_free_lz_planes(out); return 0; }
        out->off = nb; out->off_cap = nc;
      }

      size_t lit_len = ip - anchor;
      if (lit_len > 0U) {
        memcpy(out->lit + out->lit_len, in_buf + anchor, lit_len);
        out->lit_len += lit_len;
      }
      size_t m_adj = best_len - 3U;
      uint8_t l_tok = (lit_len >= 15U) ? 15U : (uint8_t)lit_len;
      uint8_t m_tok = (m_adj >= 15U) ? 15U : (uint8_t)m_adj;
      out->cmd[out->cmd_len++] = (uint8_t)((l_tok << 4U) | m_tok);
      if (lit_len >= 15U) out->cmd_len += put_uvarint(out->cmd + out->cmd_len, (uint64_t)(lit_len - 15U));
      if (m_adj >= 15U)   out->cmd_len += put_uvarint(out->cmd + out->cmd_len, (uint64_t)(m_adj - 15U));

      if (best_rep_idx >= 0) {
        out->off[out->off_len++] = (uint8_t)best_rep_idx;
        size_t d = rep[best_rep_idx];
        for (int r = best_rep_idx; r > 0; --r) rep[r] = rep[r - 1];
        rep[0] = d;
      } else {
        out->off_len += put_uvarint(out->off + out->off_len, (uint64_t)(best_dist + 2U));
        rep[2] = rep[1]; rep[1] = rep[0]; rep[0] = best_dist;
      }
      out->matches_found++;

      size_t end_ip = ip + best_len;
      ip++;
      size_t step_u = (best_len > 64U) ? 4U : 1U;
      for (; ip + 4U <= in_len && ip < end_ip; ip += step_u) {
        uint32_t hu = nbz_hash4(in_buf + ip, hbits);
        chain[ip & chain_mask] = head[hu];
        head[hu] = (int32_t)ip;
      }
      ip = end_ip;
      anchor = ip;
      continue;
    }
    ip += (level <= 1 && (ip - anchor) > 64U) ? 2U : 1U;
  }

  if (anchor < in_len) {
    size_t tail = in_len - anchor;
    memcpy(out->lit + out->lit_len, in_buf + anchor, tail);
    out->lit_len += tail;
  }
  free(head);
  free(chain);
  if (out->matches_found == 0U) {
    nbz_free_lz_planes(out);
    return 0;
  }
  return 1;
}

static int nbz_lz_reconstruct_safe(const uint8_t *cmd, size_t cmd_len,
                                   const uint8_t *off, size_t off_len,
                                   const uint8_t *lit, size_t lit_len,
                                   uint8_t *out_buf, size_t orig_len) {
  size_t c_ip = 0U, o_ip = 0U, l_ip = 0U, op = 0U;
  size_t rep[3] = { 1U, 4U, 8U };

  while (c_ip < cmd_len) {
    uint8_t tok = cmd[c_ip++];
    size_t l_cnt = (size_t)(tok >> 4U);
    size_t m_cnt = (size_t)(tok & 0x0FU);
    if (l_cnt == 15U) {
      uint64_t ex = 0ULL;
      if (!get_uvarint(cmd, cmd_len, &c_ip, &ex) || ex > orig_len) return 0;
      l_cnt += (size_t)ex;
    }
    if (m_cnt == 15U) {
      uint64_t ex = 0ULL;
      if (!get_uvarint(cmd, cmd_len, &c_ip, &ex) || ex > orig_len) return 0;
      m_cnt += (size_t)ex;
    }
    m_cnt += 3U;

    if (l_cnt > lit_len - l_ip || l_cnt > orig_len - op) return 0;
    if (l_cnt > 0U) {
      memcpy(out_buf + op, lit + l_ip, l_cnt);
      l_ip += l_cnt;
      op   += l_cnt;
    }

    uint64_t raw_off = 0ULL;
    if (!get_uvarint(off, off_len, &o_ip, &raw_off)) return 0;
    size_t dist = 0U;
    if (raw_off <= 2ULL) {
      int r_idx = (int)raw_off;
      dist = rep[r_idx];
      for (int r = r_idx; r > 0; --r) rep[r] = rep[r - 1];
      rep[0] = dist;
    } else {
      dist = (size_t)(raw_off - 2ULL);
      rep[2] = rep[1]; rep[1] = rep[0]; rep[0] = dist;
    }

    if (dist == 0U || dist > op || m_cnt > orig_len - op) return 0;
    if (raw_off > 2ULL && m_cnt < 4U) return 0;
    size_t ref = op - dist;
    for (size_t k = 0U; k < m_cnt; ++k) {
      out_buf[op + k] = out_buf[ref + k];
    }
    op += m_cnt;
  }

  size_t rem_lit = lit_len - l_ip;
  if (o_ip != off_len || rem_lit != orig_len - op) return 0;
  if (rem_lit > 0U) {
    memcpy(out_buf + op, lit + l_ip, rem_lit);
    op += rem_lit;
  }
  return (op == orig_len) ? 1 : 0;
}

typedef struct {
  uint64_t pair;
  uint32_t idx;
} nbz_bwt_rot_t;

static int cmp_bwt_rot(const void *a, const void *b) {
  const nbz_bwt_rot_t *ra = (const nbz_bwt_rot_t *)a;
  const nbz_bwt_rot_t *rb = (const nbz_bwt_rot_t *)b;
  if (ra->pair != rb->pair) return (ra->pair < rb->pair) ? -1 : 1;
  return (ra->idx < rb->idx) ? -1 : ((ra->idx > rb->idx) ? 1 : 0);
}

#define BWT_CHUNK_MAX 65536U

static size_t nbz_bwt_mtf_rans_compress(const uint8_t *in_buf, size_t in_len, uint8_t *out_buf, size_t out_cap) {
  if (in_len < 32U || out_cap < in_len + 64U) return 0U;
  size_t n_chunks = (in_len + BWT_CHUNK_MAX - 1U) / BWT_CHUNK_MAX;
  if (n_chunks > 1024U) return 0U;

  size_t max_c = (in_len < BWT_CHUNK_MAX) ? in_len : BWT_CHUNK_MAX;
  uint8_t *mtf_all = (uint8_t *)malloc(in_len);
  uint32_t *prim_idxs = (uint32_t *)malloc(n_chunks * sizeof(uint32_t));
  nbz_bwt_rot_t *rots = (nbz_bwt_rot_t *)malloc(max_c * sizeof(nbz_bwt_rot_t));
  uint32_t *rank = (uint32_t *)malloc(max_c * sizeof(uint32_t));
  uint32_t *tmp_rank = (uint32_t *)malloc(max_c * sizeof(uint32_t));
  if (!mtf_all || !prim_idxs || !rots || !rank || !tmp_rank) {
    free(mtf_all); free(prim_idxs); free(rots); free(rank); free(tmp_rank);
    return 0U;
  }

  uint8_t mtf[256];
  for (int i = 0; i < 256; ++i) mtf[i] = (uint8_t)i;

  for (size_t c = 0U; c < n_chunks; ++c) {
    size_t off = c * BWT_CHUNK_MAX;
    size_t clen = (in_len - off > BWT_CHUNK_MAX) ? BWT_CHUNK_MAX : (in_len - off);
    const uint8_t *s = in_buf + off;
    for (size_t i = 0U; i < clen; ++i) {
      uint32_t k4 = ((uint32_t)s[i] << 24U) | ((uint32_t)s[(i + 1U) % clen] << 16U) |
                    ((uint32_t)s[(i + 2U) % clen] << 8U) | (uint32_t)s[(i + 3U) % clen];
      rots[i].pair = (uint64_t)k4;
      rots[i].idx  = (uint32_t)i;
    }
    qsort(rots, clen, sizeof(nbz_bwt_rot_t), cmp_bwt_rot);
    uint32_t max_r = 0U;
    rank[rots[0].idx] = 0U;
    for (size_t i = 1U; i < clen; ++i) {
      if (rots[i].pair != rots[i - 1U].pair) max_r++;
      rank[rots[i].idx] = max_r;
    }
    for (size_t step = 4U; step < clen && max_r + 1U < (uint32_t)clen; step <<= 1U) {
      for (size_t i = 0U; i < clen; ++i) {
        rots[i].pair = ((uint64_t)rank[i] << 32U) | (uint64_t)rank[(i + step) % clen];
        rots[i].idx  = (uint32_t)i;
      }
      qsort(rots, clen, sizeof(nbz_bwt_rot_t), cmp_bwt_rot);
      max_r = 0U;
      tmp_rank[rots[0].idx] = 0U;
      for (size_t i = 1U; i < clen; ++i) {
        if (rots[i].pair != rots[i - 1U].pair) max_r++;
        tmp_rank[rots[i].idx] = max_r;
      }
      memcpy(rank, tmp_rank, clen * sizeof(uint32_t));
    }
    if (max_r + 1U < (uint32_t)clen) {
      for (size_t i = 0U; i < clen; ++i) {
        rots[i].pair = (uint64_t)rank[i];
        rots[i].idx  = (uint32_t)i;
      }
      qsort(rots, clen, sizeof(nbz_bwt_rot_t), cmp_bwt_rot);
    }

    prim_idxs[c] = 0U;
    for (size_t i = 0U; i < clen; ++i) {
      if (rots[i].idx == 0U) prim_idxs[c] = (uint32_t)i;
      uint8_t last_ch = s[(rots[i].idx + clen - 1U) % clen];
      unsigned int rk = 0U;
      while (rk < 255U && mtf[rk] != last_ch) rk++;
      mtf_all[off + i] = (uint8_t)rk;
      if (rk > 0U) {
        memmove(mtf + 1U, mtf, rk);
        mtf[0] = last_ch;
      }
    }
  }
  free(rots);
  free(rank);
  free(tmp_rank);

  size_t op = 0U;
  op += put_uvarint(out_buf + op, (uint64_t)n_chunks);
  for (size_t c = 0U; c < n_chunks; ++c) {
    if (op + 8U > out_cap) { free(mtf_all); free(prim_idxs); return 0U; }
    op += put_uvarint(out_buf + op, (uint64_t)prim_idxs[c]);
  }
  free(prim_idxs);

  size_t payload_len = nbz_pack_subplane(mtf_all, in_len, out_buf + op, out_cap - op);
  free(mtf_all);
  if (payload_len == 0U || op + payload_len >= in_len) return 0U;
  return op + payload_len;
}

static int nbz_bwt_mtf_rans_decompress_safe(const uint8_t *in_buf, size_t in_len, uint8_t *out_buf, size_t orig_len) {
  if (!in_buf || in_len < 4U || !out_buf || orig_len == 0U) return 0;
  size_t ip = 0U;
  uint64_t n_chunks64 = 0ULL;
  if (!get_uvarint(in_buf, in_len, &ip, &n_chunks64)) return 0;
  size_t expected_chunks = (orig_len + BWT_CHUNK_MAX - 1U) / BWT_CHUNK_MAX;
  if (n_chunks64 != expected_chunks || expected_chunks == 0U) return 0;

  uint32_t *prim_idxs = (uint32_t *)malloc(expected_chunks * sizeof(uint32_t));
  uint8_t  *mtf_all   = (uint8_t *)malloc(orig_len);
  uint32_t *lf_next   = (uint32_t *)malloc(((orig_len < BWT_CHUNK_MAX) ? orig_len : BWT_CHUNK_MAX) * sizeof(uint32_t));
  if (!prim_idxs || !mtf_all || !lf_next) {
    free(prim_idxs); free(mtf_all); free(lf_next);
    return 0;
  }

  for (size_t c = 0U; c < expected_chunks; ++c) {
    uint64_t pidx = 0ULL;
    if (!get_uvarint(in_buf, in_len, &ip, &pidx)) {
      free(prim_idxs); free(mtf_all); free(lf_next);
      return 0;
    }
    prim_idxs[c] = (uint32_t)pidx;
  }
  if (!nbz_unpack_subplane_safe(in_buf, in_len, &ip, mtf_all, orig_len) || ip != in_len) {
    free(prim_idxs); free(mtf_all); free(lf_next);
    return 0;
  }

  uint8_t mtf[256];
  for (int i = 0; i < 256; ++i) mtf[i] = (uint8_t)i;

  for (size_t c = 0U; c < expected_chunks; ++c) {
    size_t off = c * BWT_CHUNK_MAX;
    size_t clen = (orig_len - off > BWT_CHUNK_MAX) ? BWT_CHUNK_MAX : (orig_len - off);
    if (prim_idxs[c] >= clen) {
      free(prim_idxs); free(mtf_all); free(lf_next);
      return 0;
    }
    uint8_t *L = mtf_all + off;
    uint32_t cnt[256];
    memset(cnt, 0, sizeof(cnt));
    for (size_t i = 0U; i < clen; ++i) {
      uint8_t rk = L[i];
      uint8_t ch = mtf[rk];
      if (rk > 0U) {
        memmove(mtf + 1U, mtf, rk);
        mtf[0] = ch;
      }
      L[i] = ch;
      cnt[ch]++;
    }
    uint32_t cum[256];
    uint32_t sum = 0U;
    for (int s = 0; s < 256; ++s) {
      cum[s] = sum;
      sum += cnt[s];
    }
    for (size_t i = 0U; i < clen; ++i) {
      lf_next[cum[L[i]]++] = (uint32_t)i;
    }
    uint32_t p = prim_idxs[c];
    for (size_t i = 0U; i < clen; ++i) {
      p = lf_next[p];
      out_buf[off + i] = L[p];
    }
  }
  free(prim_idxs);
  free(mtf_all);
  free(lf_next);
  return 1;
}

/* ============================================================================
 * 5. Audited SHA-256 Multi-Round Engine (Default) & 8-Algo Ultra Tournament (-u)
 * ============================================================================ */

typedef enum {
  NBZ_CODEC_SHA256_RAINBOW = 0,
  NBZ_CODEC_LZ77_FAST      = 1,
  NBZ_CODEC_LZ_HUFFMAN     = 2,
  NBZ_CODEC_BWT_MTF_RANS   = 3,
  NBZ_CODEC_LZ_RANS_PLANAR = 4,
  NBZ_CODEC_SHUFFLE_DELTA  = 5,
  NBZ_CODEC_ORDER1_RANS    = 6,
  NBZ_CODEC_BITTUPLE_SIEVE = 7,
  NBZ_CODEC_SUBBLOCK_SPLIT = 8
} nbz_codec_id_t;

static const char *nbz_codec_name(uint8_t id) {
  static const char *const names[9] = {
    "sha256-multiround", "lz77-fast",      "lz-huffman",     "bwt-mtf-rans",
    "lz-rans-planar",    "shuffle-delta",  "order1-rans",    "bittuple-sieve",
    "subblock-split"
  };
  return (id < 9U) ? names[id] : "raw-stored";
}

typedef struct {
  uint16_t word;
  uint32_t count;
} nbz_word16_freq_t;

static int cmp_word16_freq_desc(const void *a, const void *b) {
  const nbz_word16_freq_t *wa = (const nbz_word16_freq_t *)a;
  const nbz_word16_freq_t *wb = (const nbz_word16_freq_t *)b;
  if (wa->count != wb->count) return (wb->count > wa->count) ? 1 : -1;
  return (int)wa->word - (int)wb->word;
}

static void nbz_build_singleton_alignment_perm(const uint16_t *top_words, uint8_t k_cnt,
                                               const nbz_sha256_dict_t *dict,
                                               uint16_t fwd_perm[65536],
                                               uint16_t inv_perm[65536]) {
  for (uint32_t w = 0U; w < 65536U; ++w) {
    fwd_perm[w] = (uint16_t)w;
    inv_perm[w] = (uint16_t)w;
  }
  for (uint8_t k = 0U; k < k_cnt; ++k) {
    uint16_t w_freq = top_words[k];
    uint16_t w_sing = dict->singleton_words[k];
    uint16_t cur_target = fwd_perm[w_freq];
    uint16_t cur_owner  = inv_perm[w_sing];
    fwd_perm[w_freq]     = w_sing;
    fwd_perm[cur_owner]  = cur_target;
    inv_perm[w_sing]     = w_freq;
    inv_perm[cur_target] = cur_owner;
  }
}

static size_t nbz_sha256_rainbow_core_encode(const uint8_t *in_buf, size_t in_len,
                                             uint8_t *out_buf, size_t out_cap) {
  if (in_len < 8U || out_cap < 64U) return 0U;
  const nbz_sha256_dict_t *dict = nbz_get_sha256_dict();
  size_t n_words = in_len / 2U;

  uint32_t *freq16 = (uint32_t *)calloc(65536U, sizeof(uint32_t));
  if (!freq16) return 0U;
  for (size_t i = 0U; i < n_words; ++i) {
    uint16_t w = read_be16(in_buf + 2U * i);
    freq16[w]++;
  }

  nbz_word16_freq_t top[64];
  uint8_t k_cnt = 0U;
  for (uint32_t w = 0U; w < 65536U; ++w) {
    uint32_t c = freq16[w];
    if (c < 3U) continue;
    if (k_cnt < 64U) {
      top[k_cnt].word  = (uint16_t)w;
      top[k_cnt].count = c;
      k_cnt++;
      if (k_cnt == 64U) qsort(top, 64U, sizeof(nbz_word16_freq_t), cmp_word16_freq_desc);
    } else if (c > top[63].count) {
      top[63].word  = (uint16_t)w;
      top[63].count = c;
      for (int j = 63; j > 0 && top[j].count > top[j - 1].count; --j) {
        nbz_word16_freq_t tmp = top[j];
        top[j] = top[j - 1];
        top[j - 1] = tmp;
      }
    }
  }
  free(freq16);
  if (k_cnt > 1U && k_cnt < 64U) {
    qsort(top, k_cnt, sizeof(nbz_word16_freq_t), cmp_word16_freq_desc);
  }

  uint16_t top_words[64];
  for (uint8_t k = 0U; k < k_cnt; ++k) top_words[k] = top[k].word;

  uint16_t *fwd_perm = (uint16_t *)malloc(65536U * sizeof(uint16_t));
  uint16_t *inv_perm = (uint16_t *)malloc(65536U * sizeof(uint16_t));
  uint8_t  *rank_hi  = (uint8_t *)malloc(n_words);
  uint8_t  *rank_lo  = (uint8_t *)malloc(n_words);
  size_t    ord_cap  = (n_words * 5U) / 8U + 64U;
  uint8_t  *ord_buf  = (uint8_t *)calloc(ord_cap, 1U);
  if (!fwd_perm || !inv_perm || !rank_hi || !rank_lo || !ord_buf) {
    free(fwd_perm); free(inv_perm); free(rank_hi); free(rank_lo); free(ord_buf);
    return 0U;
  }

  nbz_build_singleton_alignment_perm(top_words, k_cnt, dict, fwd_perm, inv_perm);
  free(inv_perm);

  uint64_t acc = 0ULL;
  unsigned int acc_bits = 0U;
  size_t ord_len = 0U;

  for (size_t i = 0U; i < n_words; ++i) {
    uint16_t w_orig = read_be16(in_buf + 2U * i);
    uint16_t u      = fwd_perm[w_orig];
    uint16_t r      = dict->input_to_rank[u];
    uint16_t b      = dict->input_to_bucket[u];
    uint8_t  c      = dict->bucket_count[b];
    uint8_t  ord    = dict->input_to_ord[u];

    rank_hi[i] = (uint8_t)((r >> 8U) & 0xFFU);
    rank_lo[i] = (uint8_t)(r & 0xFFU);

    if (c == 2U) {
      acc = (acc << 1U) | (uint64_t)(ord & 1U);
      acc_bits += 1U;
    } else if (c >= 3U) {
      unsigned int lg = 31U - (unsigned int)__builtin_clz((unsigned int)c);
      uint32_t max_p = (1U << (lg + 1U)) - (uint32_t)c;
      if ((uint32_t)ord < max_p) {
        acc = (acc << lg) | (uint64_t)ord;
        acc_bits += lg;
      } else {
        acc = (acc << (lg + 1U)) | (uint64_t)((uint32_t)ord + max_p);
        acc_bits += lg + 1U;
      }
    }
    while (acc_bits >= 8U) {
      acc_bits -= 8U;
      ord_buf[ord_len++] = (uint8_t)((acc >> acc_bits) & 0xFFU);
    }
  }
  if (acc_bits > 0U) {
    ord_buf[ord_len++] = (uint8_t)((acc << (8U - acc_bits)) & 0xFFU);
  }
  free(fwd_perm);

  size_t op = 0U;
  if (op + 4U + (size_t)k_cnt * 2U + 16U > out_cap) {
    free(rank_hi); free(rank_lo); free(ord_buf);
    return 0U;
  }
  out_buf[op++] = k_cnt;
  for (uint8_t k = 0U; k < k_cnt; ++k) {
    write_be16(out_buf + op, top_words[k]);
    op += 2U;
  }
  if (in_len & 1U) {
    out_buf[op++] = in_buf[in_len - 1U];
  }
  op += put_uvarint(out_buf + op, (uint64_t)ord_len);

  size_t s1 = nbz_pack_subplane(rank_hi, n_words, out_buf + op, out_cap - op);
  free(rank_hi);
  if (s1 == 0U || op + s1 >= in_len) { free(rank_lo); free(ord_buf); return 0U; }
  op += s1;

  size_t s2 = nbz_pack_subplane(rank_lo, n_words, out_buf + op, out_cap - op);
  free(rank_lo);
  if (s2 == 0U || op + s2 >= in_len) { free(ord_buf); return 0U; }
  op += s2;

  size_t s3 = nbz_pack_subplane(ord_buf, ord_len, out_buf + op, out_cap - op);
  free(ord_buf);
  if (s3 == 0U || op + s3 >= in_len) return 0U;
  op += s3;

  return (op < in_len) ? op : 0U;
}

static int nbz_sha256_rainbow_core_decode_safe(const uint8_t *in_buf, size_t in_len,
                                               uint8_t *out_buf, size_t orig_len) {
  if (!in_buf || in_len < 4U || !out_buf || orig_len < 8U) return 0;
  const nbz_sha256_dict_t *dict = nbz_get_sha256_dict();
  size_t n_words = orig_len / 2U;

  size_t ip = 0U;
  uint8_t k_cnt = in_buf[ip++];
  if (k_cnt > 64U || ip + (size_t)k_cnt * 2U + (orig_len & 1U) > in_len) return 0;

  uint16_t top_words[64];
  for (uint8_t k = 0U; k < k_cnt; ++k) {
    top_words[k] = read_be16(in_buf + ip);
    ip += 2U;
    for (uint8_t j = 0U; j < k; ++j) {
      if (top_words[j] == top_words[k]) return 0;
    }
  }
  uint8_t tail_byte = 0U;
  if (orig_len & 1U) {
    tail_byte = in_buf[ip++];
  }
  uint64_t ord_len64 = 0ULL;
  if (!get_uvarint(in_buf, in_len, &ip, &ord_len64) || ord_len64 > n_words + 64U) return 0;
  size_t ord_len = (size_t)ord_len64;

  uint8_t  *rank_hi  = (uint8_t *)malloc(n_words);
  uint8_t  *rank_lo  = (uint8_t *)malloc(n_words);
  uint8_t  *ord_buf  = (uint8_t *)malloc(ord_len > 0U ? ord_len : 1U);
  uint16_t *fwd_perm = (uint16_t *)malloc(65536U * sizeof(uint16_t));
  uint16_t *inv_perm = (uint16_t *)malloc(65536U * sizeof(uint16_t));
  if (!rank_hi || !rank_lo || !ord_buf || !fwd_perm || !inv_perm) {
    free(rank_hi); free(rank_lo); free(ord_buf); free(fwd_perm); free(inv_perm);
    return 0;
  }

  if (!nbz_unpack_subplane_safe(in_buf, in_len, &ip, rank_hi, n_words) ||
      !nbz_unpack_subplane_safe(in_buf, in_len, &ip, rank_lo, n_words) ||
      !nbz_unpack_subplane_safe(in_buf, in_len, &ip, ord_buf, ord_len) ||
      ip != in_len) {
    free(rank_hi); free(rank_lo); free(ord_buf); free(fwd_perm); free(inv_perm);
    return 0;
  }

  nbz_build_singleton_alignment_perm(top_words, k_cnt, dict, fwd_perm, inv_perm);
  free(fwd_perm);

  size_t o_ip = 0U;
  uint64_t acc = 0ULL;
  unsigned int acc_bits = 0U;

  for (size_t i = 0U; i < n_words; ++i) {
    uint32_t r = ((uint32_t)rank_hi[i] << 8U) | (uint32_t)rank_lo[i];
    if (r >= dict->occupied_buckets) {
      free(rank_hi); free(rank_lo); free(ord_buf); free(inv_perm);
      return 0;
    }
    uint16_t b = dict->rank_to_bucket[r];
    uint8_t  c = dict->bucket_count[b];
    uint32_t ord = 0U;

    if (c == 2U) {
      while (acc_bits < 1U && o_ip < ord_len) {
        acc = (acc << 8U) | (uint64_t)ord_buf[o_ip++];
        acc_bits += 8U;
      }
      if (acc_bits < 1U) {
        free(rank_hi); free(rank_lo); free(ord_buf); free(inv_perm);
        return 0;
      }
      acc_bits -= 1U;
      ord = (uint32_t)((acc >> acc_bits) & 1U);
    } else if (c >= 3U) {
      unsigned int lg = 31U - (unsigned int)__builtin_clz((unsigned int)c);
      uint32_t max_p = (1U << (lg + 1U)) - (uint32_t)c;
      while (acc_bits < lg + 1U && o_ip < ord_len) {
        acc = (acc << 8U) | (uint64_t)ord_buf[o_ip++];
        acc_bits += 8U;
      }
      if (acc_bits < lg) {
        free(rank_hi); free(rank_lo); free(ord_buf); free(inv_perm);
        return 0;
      }
      acc_bits -= lg;
      uint32_t v = (uint32_t)((acc >> acc_bits) & ((1U << lg) - 1U));
      if (v < max_p) {
        ord = v;
      } else {
        if (acc_bits < 1U) {
          free(rank_hi); free(rank_lo); free(ord_buf); free(inv_perm);
          return 0;
        }
        acc_bits -= 1U;
        uint32_t nb = (uint32_t)((acc >> acc_bits) & 1U);
        ord = ((v << 1U) | nb) - max_p;
      }
    }
    if (ord >= (uint32_t)c) {
      free(rank_hi); free(rank_lo); free(ord_buf); free(inv_perm);
      return 0;
    }
    uint16_t u = dict->colliding_inputs[dict->bucket_head[b] + ord];
    uint16_t w_orig = inv_perm[u];
    write_be16(out_buf + 2U * i, w_orig);
  }
  if (o_ip != ord_len) {
    free(rank_hi); free(rank_lo); free(ord_buf); free(inv_perm);
    return 0;
  }
  if (orig_len & 1U) {
    out_buf[orig_len - 1U] = tail_byte;
  }
  free(rank_hi);
  free(rank_lo);
  free(ord_buf);
  free(inv_perm);
  return 1;
}

/* Memory-lean Lookahead LZ77 + SHA-256 Rainbow / Huffman / rANS encoder */
static size_t nbz_encode_lz_plus_sha256(const uint8_t *seq_buf, size_t len, int level,
                                        int allow_sha_lit, int use_huffman,
                                        uint8_t *out_buf, size_t out_cap) {
  nbz_lz_planes_t lzp;
  if (!nbz_lz_extract_lookahead(seq_buf, len, level, &lzp)) return 0U;

  size_t op = 0U;
  if (op + 32U > out_cap) { nbz_free_lz_planes(&lzp); return 0U; }
  uint8_t lit_mode = 0U;
  size_t hdr_mode_pos = op++;
  op += put_uvarint(out_buf + op, (uint64_t)lzp.cmd_len);
  op += put_uvarint(out_buf + op, (uint64_t)lzp.off_len);
  op += put_uvarint(out_buf + op, (uint64_t)lzp.lit_len);

  size_t c1 = nbz_pack_subplane(lzp.cmd, lzp.cmd_len, out_buf + op, out_cap - op);
  free(lzp.cmd); lzp.cmd = NULL;
  if (c1 == 0U || op + c1 >= len) { nbz_free_lz_planes(&lzp); return 0U; }
  op += c1;

  size_t c2 = nbz_pack_subplane(lzp.off, lzp.off_len, out_buf + op, out_cap - op);
  free(lzp.off); lzp.off = NULL;
  if (c2 == 0U || op + c2 >= len) { nbz_free_lz_planes(&lzp); return 0U; }
  op += c2;

  if (use_huffman && lzp.cmd_len >= 16U) {
    uint8_t *h_lit = (uint8_t *)malloc(lzp.lit_len + 256U);
    size_t h_len = h_lit ? nbz_huffman_compress(lzp.lit, lzp.lit_len, h_lit, lzp.lit_len + 256U) : 0U;
    if (h_len > 0U && h_len < lzp.lit_len && op + 12U + h_len <= out_cap) {
      lit_mode = 2U;
      op += put_uvarint(out_buf + op, (uint64_t)h_len);
      memcpy(out_buf + op, h_lit, h_len);
      op += h_len;
      free(h_lit);
    } else {
      free(h_lit);
      size_t c3 = nbz_pack_subplane(lzp.lit, lzp.lit_len, out_buf + op, out_cap - op);
      if (c3 == 0U) { nbz_free_lz_planes(&lzp); return 0U; }
      op += c3;
    }
    out_buf[hdr_mode_pos] = lit_mode;
    nbz_free_lz_planes(&lzp);
    return (op < len) ? op : 0U;
  }

  /* Pack direct rANS subplane into out_buf + op first (zero extra buffer!) */
  size_t rans_lit_len = nbz_pack_subplane(lzp.lit, lzp.lit_len, out_buf + op, out_cap - op);
  if (allow_sha_lit && lzp.lit_len >= 16U) {
    size_t cap_s = lzp.lit_len + 128U;
    uint8_t *sha_lit = (uint8_t *)malloc(cap_s);
    if (sha_lit) {
      size_t sha_lit_len = nbz_sha256_rainbow_core_encode(lzp.lit, lzp.lit_len, sha_lit, cap_s);
      uint8_t vbuf[12];
      size_t vlen = put_uvarint(vbuf, (uint64_t)sha_lit_len);
      if (sha_lit_len > 0U && op + vlen + sha_lit_len <= out_cap &&
          (rans_lit_len == 0U || vlen + sha_lit_len < rans_lit_len)) {
        lit_mode = 1U;
        memcpy(out_buf + op, vbuf, vlen);
        memcpy(out_buf + op + vlen, sha_lit, sha_lit_len);
        op += vlen + sha_lit_len;
        free(sha_lit);
        nbz_free_lz_planes(&lzp);
        out_buf[hdr_mode_pos] = lit_mode;
        return (op < len) ? op : 0U;
      }
      free(sha_lit);
    }
  }
  nbz_free_lz_planes(&lzp);
  if (rans_lit_len == 0U) return 0U;
  op += rans_lit_len;
  out_buf[hdr_mode_pos] = 0U;
  return (op < len) ? op : 0U;
}

static int nbz_decode_lz_plus_sha256_safe(const uint8_t *in_buf, size_t in_len,
                                          uint8_t *out_buf, size_t orig_len) {
  if (!in_buf || in_len < 6U || !out_buf || orig_len == 0U) return 0;
  size_t ip = 0U;
  uint8_t lit_mode = in_buf[ip++];
  uint64_t cmd_l64 = 0ULL, off_l64 = 0ULL, lit_l64 = 0ULL;
  if (!get_uvarint(in_buf, in_len, &ip, &cmd_l64) ||
      !get_uvarint(in_buf, in_len, &ip, &off_l64) ||
      !get_uvarint(in_buf, in_len, &ip, &lit_l64)) {
    return 0;
  }
  if (cmd_l64 > orig_len + 64ULL || off_l64 > orig_len + 64ULL || lit_l64 > orig_len) return 0;
  size_t cmd_len = (size_t)cmd_l64, off_len = (size_t)off_l64, lit_len = (size_t)lit_l64;

  uint8_t *cmd = (uint8_t *)malloc(cmd_len > 0U ? cmd_len : 1U);
  uint8_t *off = (uint8_t *)malloc(off_len > 0U ? off_len : 1U);
  uint8_t *lit = (uint8_t *)malloc(lit_len > 0U ? lit_len : 1U);
  if (!cmd || !off || !lit) {
    free(cmd); free(off); free(lit);
    return 0;
  }
  if (!nbz_unpack_subplane_safe(in_buf, in_len, &ip, cmd, cmd_len) ||
      !nbz_unpack_subplane_safe(in_buf, in_len, &ip, off, off_len)) {
    free(cmd); free(off); free(lit);
    return 0;
  }

  int lit_ok = 0;
  if (lit_mode == 0U) {
    lit_ok = nbz_unpack_subplane_safe(in_buf, in_len, &ip, lit, lit_len) && (ip == in_len);
  } else if (lit_mode == 1U) {
    uint64_t slen64 = 0ULL;
    if (get_uvarint(in_buf, in_len, &ip, &slen64) && slen64 == (uint64_t)(in_len - ip)) {
      lit_ok = nbz_sha256_rainbow_core_decode_safe(in_buf + ip, (size_t)slen64, lit, lit_len);
      ip += (size_t)slen64;
    }
  } else if (lit_mode == 2U) {
    uint64_t hlen64 = 0ULL;
    if (get_uvarint(in_buf, in_len, &ip, &hlen64) && hlen64 == (uint64_t)(in_len - ip)) {
      lit_ok = nbz_huffman_decompress_safe(in_buf + ip, (size_t)hlen64, lit, lit_len);
      ip += (size_t)hlen64;
    }
  }
  if (!lit_ok || ip != in_len) {
    free(cmd); free(off); free(lit);
    return 0;
  }
  int ok = nbz_lz_reconstruct_safe(cmd, cmd_len, off, off_len, lit, lit_len, out_buf, orig_len);
  free(cmd); free(off); free(lit);
  return ok;
}

/* Multi-window lookahead sequence ranker (samples 4 spread windows on large blocks so headers don't bias tensors!) */
static void nbz_rank_sequences_lookahead(const uint8_t *in_buf, size_t in_len,
                                         uint8_t top_seqs[5], uint64_t top_costs[5], size_t n_try,
                                         uint64_t *id_cost_out) {
  for (size_t i = 0U; i < 5U; ++i) {
    top_seqs[i]  = 0U;
    top_costs[i] = UINT64_MAX;
  }
  size_t win_len = (in_len > 8192U) ? 2048U : in_len;
  size_t n_wins  = (in_len > 16384U) ? 4U : 1U;
  uint8_t *pbuf = (uint8_t *)malloc(win_len);
  if (!pbuf) {
    if (id_cost_out) *id_cost_out = UINT64_MAX;
    return;
  }

  uint64_t id_cost = 0ULL;
  for (size_t w = 0U; w < n_wins; ++w) {
    size_t off = ((in_len - win_len) * w) / (n_wins > 1U ? (n_wins - 1U) : 1U);
    off &= ~7ULL; /* Maintain 8-byte alignment for float16/float32/stride8 probes! */
    id_cost += nbz_estimate_stream_bits(in_buf + off, win_len);
  }
  if (id_cost_out) *id_cost_out = id_cost;
  top_seqs[0]  = 0U;
  top_costs[0] = id_cost;

  for (uint8_t s = 1U; s < NBZ_NUM_SEQS; ++s) {
    uint64_t c = 0ULL;
    for (size_t w = 0U; w < n_wins; ++w) {
      size_t off = ((in_len - win_len) * w) / (n_wins > 1U ? (n_wins - 1U) : 1U);
      off &= ~7ULL;
      nbz_seq_transform_fwd(s, in_buf + off, pbuf, win_len);
      c += nbz_estimate_stream_bits(pbuf, win_len);
    }
    for (size_t pos = 1U; pos < n_try; ++pos) {
      if (c < top_costs[pos]) {
        for (size_t j = n_try - 1U; j > pos; --j) {
          top_costs[j] = top_costs[j - 1U];
          top_seqs[j]  = top_seqs[j - 1U];
        }
        top_costs[pos] = c;
        top_seqs[pos]  = s;
        break;
      }
    }
  }
  free(pbuf);
}

static uint8_t *nbz_sha256_single_round_encode(const uint8_t *in_buf, size_t in_len, int level, size_t *out_len) {
  *out_len = 0U;
  if (!in_buf || in_len < 8U) return NULL;
  if (nbz_is_incompressible_noise(in_buf, in_len)) return NULL;

  uint8_t cand_seqs[5];
  uint64_t cand_costs[5];
  size_t n_try = (level <= 2) ? 2U : ((level <= 6) ? 3U : 4U);
  nbz_rank_sequences_lookahead(in_buf, in_len, cand_seqs, cand_costs, n_try, NULL);

  size_t cap = in_len + 256U;
  uint8_t *seq_buf  = (uint8_t *)malloc(in_len);
  uint8_t *work_buf = (uint8_t *)malloc(cap);
  uint8_t *best_pkt = NULL;
  size_t   best_len = in_len;
  if (!seq_buf || !work_buf) {
    free(seq_buf); free(work_buf);
    return NULL;
  }

  for (size_t ci = 0U; ci < n_try; ++ci) {
    if (ci > 0U && cand_costs[ci] == UINT64_MAX) break;
    uint8_t seq_id = cand_seqs[ci];
    const uint8_t *s_in = in_buf;
    if (seq_id != 0U) {
      nbz_seq_transform_fwd(seq_id, in_buf, seq_buf, in_len);
      s_in = seq_buf;
    }

    size_t slen = nbz_sha256_rainbow_core_encode(s_in, in_len, work_buf + 2U, cap - 2U);
    if (slen > 0U && (2U + slen) < best_len) {
      uint8_t *nb = (uint8_t *)malloc(2U + slen);
      if (nb) {
        nb[0] = (uint8_t)NBZ_CODEC_SHA256_RAINBOW;
        nb[1] = (uint8_t)(seq_id & 0x0FU);
        memcpy(nb + 2U, work_buf + 2U, slen);
        free(best_pkt);
        best_pkt = nb;
        best_len = 2U + slen;
      }
    }

    if (in_len >= 16U) {
      size_t lz_slen = nbz_encode_lz_plus_sha256(s_in, in_len, level, 1, 0, work_buf + 2U, cap - 2U);
      if (lz_slen > 0U && (2U + lz_slen) < best_len) {
        uint8_t *nb = (uint8_t *)malloc(2U + lz_slen);
        if (nb) {
          nb[0] = (uint8_t)NBZ_CODEC_SHA256_RAINBOW;
          nb[1] = (uint8_t)(0x80U | (seq_id & 0x0FU));
          memcpy(nb + 2U, work_buf + 2U, lz_slen);
          free(best_pkt);
          best_pkt = nb;
          best_len = 2U + lz_slen;
        }
      }
    }
  }

  free(seq_buf);
  free(work_buf);
  if (best_pkt) *out_len = best_len;
  return best_pkt;
}

static size_t nbz_order1_rans_encode(const uint8_t *in_buf, size_t in_len, uint8_t *out_buf, size_t out_cap) {
  if (in_len < 16U || out_cap < 32U) return 0U;
  uint8_t *res = (uint8_t *)malloc(in_len);
  if (!res) return 0U;
  uint8_t pred_tbl[256];
  memset(pred_tbl, 0, sizeof(pred_tbl));
  uint8_t prev = 0U;
  for (size_t i = 0U; i < in_len; ++i) {
    uint8_t v = in_buf[i];
    res[i] = (uint8_t)(v - pred_tbl[prev]);
    pred_tbl[prev] = v;
    prev = v;
  }
  size_t clen = nbz_pack_subplane(res, in_len, out_buf, out_cap);
  free(res);
  return (clen > 0U && clen < in_len) ? clen : 0U;
}

static int nbz_order1_rans_decode_safe(const uint8_t *in_buf, size_t in_len, uint8_t *out_buf, size_t orig_len) {
  uint8_t *res = (uint8_t *)malloc(orig_len > 0U ? orig_len : 1U);
  if (!res) return 0;
  size_t ip = 0U;
  if (!nbz_unpack_subplane_safe(in_buf, in_len, &ip, res, orig_len) || ip != in_len) {
    free(res);
    return 0;
  }
  uint8_t pred_tbl[256];
  memset(pred_tbl, 0, sizeof(pred_tbl));
  uint8_t prev = 0U;
  for (size_t i = 0U; i < orig_len; ++i) {
    uint8_t v = (uint8_t)(res[i] + pred_tbl[prev]);
    out_buf[i] = v;
    pred_tbl[prev] = v;
    prev = v;
  }
  free(res);
  return 1;
}

static size_t nbz_bittuple_sieve_encode(const uint8_t *in_buf, size_t in_len, uint8_t *out_buf, size_t out_cap) {
  if (in_len < 32U || out_cap < 32U) return 0U;
  uint8_t *xbuf = (uint8_t *)malloc(in_len);
  if (!xbuf) return 0U;
  uint8_t best_seq = 14U;
  nbz_seq_transform_fwd(14U, in_buf, xbuf, in_len);
  uint64_t c14 = nbz_estimate_stream_bits(xbuf, (in_len > 4096U) ? 4096U : in_len);
  nbz_seq_transform_fwd(6U, in_buf, xbuf, in_len);
  uint64_t c6 = nbz_estimate_stream_bits(xbuf, (in_len > 4096U) ? 4096U : in_len);
  if (c14 < c6) {
    best_seq = 14U;
    nbz_seq_transform_fwd(14U, in_buf, xbuf, in_len);
  } else {
    best_seq = 6U;
  }
  out_buf[0] = best_seq;
  size_t clen = nbz_pack_subplane(xbuf, in_len, out_buf + 1U, out_cap - 1U);
  free(xbuf);
  return (clen > 0U && (1U + clen) < in_len) ? (1U + clen) : 0U;
}

static int nbz_bittuple_sieve_decode_safe(const uint8_t *in_buf, size_t in_len, uint8_t *out_buf, size_t orig_len) {
  if (!in_buf || in_len < 3U || !out_buf) return 0;
  uint8_t seq = in_buf[0];
  if (seq != 6U && seq != 14U) return 0;
  uint8_t *xbuf = (uint8_t *)malloc(orig_len);
  if (!xbuf) return 0;
  size_t ip = 1U;
  if (!nbz_unpack_subplane_safe(in_buf, in_len, &ip, xbuf, orig_len) || ip != in_len) {
    free(xbuf);
    return 0;
  }
  nbz_seq_transform_inv(seq, xbuf, out_buf, orig_len);
  free(xbuf);
  return 1;
}

static uint8_t *nbz_single_round_encode_any(const uint8_t *in_buf, size_t in_len,
                                            int level, int ultra_mode,
                                            int allow_subblock_split,
                                            uint8_t *win_codec_out,
                                            size_t *out_len) {
  *out_len = 0U;
  if (win_codec_out) *win_codec_out = 0xFFU;
  if (!in_buf || in_len < 8U) return NULL;

  size_t best_len = in_len;
  uint8_t best_codec = 0xFFU;
  uint8_t *best_pkt = NULL;

  /*
   * For blocks <= 4 MiB (or inner sub-blocks), run full-block SHA-256 Rainbow (+ Ultra tournament).
   * For huge blocks (> 4 MiB, e.g. -b 16 .. -b 64), go straight to whole-block planar screening +
   * 256 KiB sub-block encoding so per-worker scratch stays < 2 MiB instead of 400 MiB and
   * exponent/mantissa planes in .safetensors get dedicated probability tables!
   */
  if (!allow_subblock_split || in_len <= (4U * 1024U * 1024U)) {
    size_t sha_len = 0U;
    best_pkt = nbz_sha256_single_round_encode(in_buf, in_len, level, &sha_len);
    if (best_pkt && sha_len < best_len) {
      best_len   = sha_len;
      best_codec = (uint8_t)NBZ_CODEC_SHA256_RAINBOW;
    } else {
      free(best_pkt);
      best_pkt = NULL;
    }

    if (ultra_mode && !nbz_is_incompressible_noise(in_buf, in_len)) {
      size_t cap = in_len + 256U;
      uint8_t *cand = (uint8_t *)malloc(cap);
      if (cand) {
        cand[0] = (uint8_t)NBZ_CODEC_LZ77_FAST;
        size_t l1 = nbz_encode_lz_plus_sha256(in_buf, in_len, 1, 0, 0, cand + 1U, cap - 1U);
        if (l1 > 0U && (1U + l1) < best_len) {
          uint8_t *nb = (uint8_t *)malloc(1U + l1);
          if (nb) { memcpy(nb, cand, 1U + l1); free(best_pkt); best_pkt = nb; best_len = 1U + l1; best_codec = cand[0]; }
        }

        cand[0] = (uint8_t)NBZ_CODEC_LZ_HUFFMAN;
        size_t l2 = nbz_encode_lz_plus_sha256(in_buf, in_len, level, 0, 1, cand + 1U, cap - 1U);
        if (l2 > 0U && (1U + l2) < best_len) {
          uint8_t *nb = (uint8_t *)malloc(1U + l2);
          if (nb) { memcpy(nb, cand, 1U + l2); free(best_pkt); best_pkt = nb; best_len = 1U + l2; best_codec = cand[0]; }
        }

        if (in_len <= 1048576U || level >= 6) {
          cand[0] = (uint8_t)NBZ_CODEC_BWT_MTF_RANS;
          size_t l3 = nbz_bwt_mtf_rans_compress(in_buf, in_len, cand + 1U, cap - 1U);
          if (l3 > 0U && (1U + l3) < best_len) {
            uint8_t *nb = (uint8_t *)malloc(1U + l3);
            if (nb) { memcpy(nb, cand, 1U + l3); free(best_pkt); best_pkt = nb; best_len = 1U + l3; best_codec = cand[0]; }
          }
        }

        cand[0] = (uint8_t)NBZ_CODEC_LZ_RANS_PLANAR;
        size_t l4 = nbz_encode_lz_plus_sha256(in_buf, in_len, 9, 0, 0, cand + 1U, cap - 1U);
        if (l4 > 0U && (1U + l4) < best_len) {
          uint8_t *nb = (uint8_t *)malloc(1U + l4);
          if (nb) { memcpy(nb, cand, 1U + l4); free(best_pkt); best_pkt = nb; best_len = 1U + l4; best_codec = cand[0]; }
        }

        uint8_t *sbuf = (uint8_t *)malloc(in_len);
        if (sbuf) {
          static const uint8_t shuf_seqs[4] = { 9U, 10U, 11U, 12U };
          for (int k = 0; k < 4; ++k) {
            nbz_seq_transform_fwd(shuf_seqs[k], in_buf, sbuf, in_len);
            cand[0] = (uint8_t)NBZ_CODEC_SHUFFLE_DELTA;
            cand[1] = shuf_seqs[k];
            size_t l5 = nbz_encode_lz_plus_sha256(sbuf, in_len, level, 0, 0, cand + 2U, cap - 2U);
            if (l5 > 0U && (2U + l5) < best_len) {
              uint8_t *nb = (uint8_t *)malloc(2U + l5);
              if (nb) { memcpy(nb, cand, 2U + l5); free(best_pkt); best_pkt = nb; best_len = 2U + l5; best_codec = cand[0]; }
            }
          }
          free(sbuf);
        }

        cand[0] = (uint8_t)NBZ_CODEC_ORDER1_RANS;
        size_t l6 = nbz_order1_rans_encode(in_buf, in_len, cand + 1U, cap - 1U);
        if (l6 > 0U && (1U + l6) < best_len) {
          uint8_t *nb = (uint8_t *)malloc(1U + l6);
          if (nb) { memcpy(nb, cand, 1U + l6); free(best_pkt); best_pkt = nb; best_len = 1U + l6; best_codec = cand[0]; }
        }

        cand[0] = (uint8_t)NBZ_CODEC_BITTUPLE_SIEVE;
        size_t l7 = nbz_bittuple_sieve_encode(in_buf, in_len, cand + 1U, cap - 1U);
        if (l7 > 0U && (1U + l7) < best_len) {
          uint8_t *nb = (uint8_t *)malloc(1U + l7);
          if (nb) { memcpy(nb, cand, 1U + l7); free(best_pkt); best_pkt = nb; best_len = 1U + l7; best_codec = cand[0]; }
        }

        free(cand);
      }
    }
  }

  /* Adaptive Sub-Block Lookahead Split (with whole-block planar pre-transform support!) */
  if (allow_subblock_split && in_len >= 131072U) {
    const size_t sub_sz = (in_len > (4U * 1024U * 1024U)) ? 262144U : 65536U;
    size_t n_subs = (in_len + sub_sz - 1U) / sub_sz;
    if (n_subs >= 2U && n_subs <= 2048U) {
      uint8_t top_seqs[5];
      uint64_t top_costs[5];
      uint64_t id_cost = UINT64_MAX;
      nbz_rank_sequences_lookahead(in_buf, in_len, top_seqs, top_costs, 3U, &id_cost);

      uint8_t pre_seq = 0U;
      if (top_seqs[1] != 0U && nbz_is_planar_seq(top_seqs[1]) &&
          top_costs[1] + (id_cost / 32ULL) < id_cost) {
        pre_seq = top_seqs[1];
      }

      uint8_t *pre_buf = NULL;
      const uint8_t *split_src = in_buf;
      if (pre_seq != 0U) {
        pre_buf = (uint8_t *)malloc(in_len);
        if (pre_buf) {
          nbz_seq_transform_fwd(pre_seq, in_buf, pre_buf, in_len);
          split_src = pre_buf;
        } else {
          pre_seq = 0U;
        }
      }

      size_t sp_cap = 24U + in_len + n_subs * 12U;
      uint8_t *sp_buf = (uint8_t *)malloc(sp_cap);
      if (sp_buf) {
        size_t sop = 0U;
        sp_buf[sop++] = (uint8_t)NBZ_CODEC_SUBBLOCK_SPLIT;
        sp_buf[sop++] = pre_seq;
        sop += put_uvarint(sp_buf + sop, (uint64_t)n_subs);
        int any_shrank = 0;
        for (size_t s = 0U; s < n_subs; ++s) {
          size_t off = s * sub_sz;
          size_t slen = (in_len - off > sub_sz) ? sub_sz : (in_len - off);
          size_t sc_len = 0U;
          uint8_t *sc = nbz_single_round_encode_any(split_src + off, slen, level, ultra_mode, 0, NULL, &sc_len);
          sop += put_uvarint(sp_buf + sop, (uint64_t)slen);
          if (sc && sc_len + 3U < slen) {
            sp_buf[sop++] = 1U;
            sop += put_uvarint(sp_buf + sop, (uint64_t)sc_len);
            memcpy(sp_buf + sop, sc, sc_len);
            sop += sc_len;
            any_shrank = 1;
          } else {
            sp_buf[sop++] = 0U;
            memcpy(sp_buf + sop, split_src + off, slen);
            sop += slen;
          }
          free(sc);
        }
        free(pre_buf);
        if (any_shrank && sop < best_len) {
          free(best_pkt);
          best_pkt   = sp_buf;
          best_len   = sop;
          best_codec = (uint8_t)NBZ_CODEC_SUBBLOCK_SPLIT;
        } else {
          free(sp_buf);
        }
      } else {
        free(pre_buf);
      }
    }
  }

  if (best_pkt && best_len < in_len) {
    *out_len = best_len;
    if (win_codec_out) *win_codec_out = best_codec;
    return best_pkt;
  }
  free(best_pkt);
  return NULL;
}

static int nbz_single_round_decode_safe(const uint8_t *in_buf, size_t in_len,
                                        uint8_t *out_buf, size_t expected_orig_len) {
  if (!in_buf || in_len < 2U || !out_buf || expected_orig_len == 0U) return 0;
  uint8_t codec = in_buf[0];

  switch (codec) {
    case NBZ_CODEC_SHA256_RAINBOW: {
      if (in_len < 3U) return 0;
      uint8_t has_lz = (in_buf[1] >> 7U) & 1U;
      uint8_t seq_id = in_buf[1] & 0x0FU;
      int ok = has_lz
               ? nbz_decode_lz_plus_sha256_safe(in_buf + 2U, in_len - 2U, out_buf, expected_orig_len)
               : nbz_sha256_rainbow_core_decode_safe(in_buf + 2U, in_len - 2U, out_buf, expected_orig_len);
      if (!ok) return 0;
      if (seq_id != 0U) nbz_seq_transform_inv(seq_id, out_buf, out_buf, expected_orig_len);
      return 1;
    }
    case NBZ_CODEC_LZ77_FAST:
    case NBZ_CODEC_LZ_HUFFMAN:
    case NBZ_CODEC_LZ_RANS_PLANAR:
      return nbz_decode_lz_plus_sha256_safe(in_buf + 1U, in_len - 1U, out_buf, expected_orig_len);
    case NBZ_CODEC_BWT_MTF_RANS:
      return nbz_bwt_mtf_rans_decompress_safe(in_buf + 1U, in_len - 1U, out_buf, expected_orig_len);
    case NBZ_CODEC_SHUFFLE_DELTA: {
      if (in_len < 3U) return 0;
      uint8_t seq_id = in_buf[1];
      if (!nbz_decode_lz_plus_sha256_safe(in_buf + 2U, in_len - 2U, out_buf, expected_orig_len)) return 0;
      nbz_seq_transform_inv(seq_id, out_buf, out_buf, expected_orig_len);
      return 1;
    }
    case NBZ_CODEC_ORDER1_RANS:
      return nbz_order1_rans_decode_safe(in_buf + 1U, in_len - 1U, out_buf, expected_orig_len);
    case NBZ_CODEC_BITTUPLE_SIEVE:
      return nbz_bittuple_sieve_decode_safe(in_buf + 1U, in_len - 1U, out_buf, expected_orig_len);
    case NBZ_CODEC_SUBBLOCK_SPLIT: {
      if (in_len < 4U) return 0;
      uint8_t pre_seq = in_buf[1] & 0x0FU;
      size_t ip = 2U, op = 0U;
      uint64_t n_subs64 = 0ULL;
      if (!get_uvarint(in_buf, in_len, &ip, &n_subs64) || n_subs64 == 0ULL || n_subs64 > 4096ULL) return 0;
      for (uint64_t s = 0ULL; s < n_subs64; ++s) {
        uint64_t slen64 = 0ULL;
        if (!get_uvarint(in_buf, in_len, &ip, &slen64) || slen64 == 0ULL || slen64 > expected_orig_len - op) return 0;
        size_t slen = (size_t)slen64;
        if (ip >= in_len) return 0;
        uint8_t comp_flag = in_buf[ip++];
        if (comp_flag == 0U) {
          if (slen > in_len - ip) return 0;
          memcpy(out_buf + op, in_buf + ip, slen);
          ip += slen;
        } else if (comp_flag == 1U) {
          uint64_t clen64 = 0ULL;
          if (!get_uvarint(in_buf, in_len, &ip, &clen64) || clen64 == 0ULL || clen64 > (uint64_t)(in_len - ip)) return 0;
          if (!nbz_single_round_decode_safe(in_buf + ip, (size_t)clen64, out_buf + op, slen)) return 0;
          ip += (size_t)clen64;
        } else {
          return 0;
        }
        op += slen;
      }
      if (op != expected_orig_len || ip != in_len) return 0;
      if (pre_seq != 0U) nbz_seq_transform_inv(pre_seq, out_buf, out_buf, expected_orig_len);
      return 1;
    }
    default:
      return 0;
  }
}

static uint8_t *nbz_compress_block_multiround(const uint8_t *raw_buf, size_t raw_len,
                                              int level, int ultra_mode,
                                              volatile int *fast_finish_flag,
                                              uint16_t *rounds_out,
                                              uint8_t *top_codec_out,
                                              size_t *comp_len_out) {
  *rounds_out    = 0U;
  *top_codec_out = 0xFFU;
  *comp_len_out  = raw_len;

  uint8_t *cur_buf = (uint8_t *)malloc(raw_len > 0U ? raw_len : 1U);
  if (!cur_buf) return NULL;
  if (raw_len > 0U) memcpy(cur_buf, raw_buf, raw_len);
  size_t cur_len = raw_len;
  uint16_t rounds = 0U;
  uint8_t first_codec = 0xFFU;

  while (rounds < NBZ_MAX_ROUNDS && cur_len >= 12U) {
    if (fast_finish_flag && *fast_finish_flag && rounds >= 1U) break;
    size_t step_len = 0U;
    uint8_t step_codec = 0xFFU;
    uint8_t *step_buf = nbz_single_round_encode_any(cur_buf, cur_len, level, ultra_mode,
                                                    (rounds == 0U) ? 1 : 0, &step_codec, &step_len);
    if (!step_buf) break;

    size_t framed_len = (rounds == 0U) ? step_len : (4U + step_len);
    if (framed_len >= cur_len) {
      free(step_buf);
      break;
    }

    uint8_t *verify_buf = (uint8_t *)malloc(cur_len);
    if (!verify_buf || !nbz_single_round_decode_safe(step_buf, step_len, verify_buf, cur_len) ||
        memcmp(verify_buf, cur_buf, cur_len) != 0) {
      free(verify_buf);
      free(step_buf);
      break;
    }
    free(verify_buf);

    uint8_t *framed = step_buf;
    if (rounds >= 1U) {
      framed = (uint8_t *)malloc(framed_len);
      if (!framed) {
        free(step_buf);
        break;
      }
      write_be32(framed, (uint32_t)cur_len);
      memcpy(framed + 4U, step_buf, step_len);
      free(step_buf);
    }

    free(cur_buf);
    cur_buf = framed;
    cur_len = framed_len;
    if (rounds == 0U) first_codec = step_codec;
    rounds++;
  }

  *rounds_out    = rounds;
  *top_codec_out = first_codec;
  *comp_len_out  = cur_len;
  return cur_buf;
}

static uint8_t *nbz_decompress_block_multiround_safe(const uint8_t *comp_buf, size_t comp_len,
                                                     uint32_t orig_len, uint16_t rounds) {
  if (orig_len == 0U) {
    if (rounds != 0U || comp_len != 0U) return NULL;
    return (uint8_t *)calloc(1U, 1U);
  }
  if (rounds == 0U) {
    if (comp_len != (size_t)orig_len) return NULL;
    uint8_t *out = (uint8_t *)malloc(orig_len);
    if (out) memcpy(out, comp_buf, orig_len);
    return out;
  }
  if (rounds > NBZ_MAX_ROUNDS || comp_len == 0U) return NULL;

  uint8_t *cur_buf = (uint8_t *)malloc(comp_len);
  if (!cur_buf) return NULL;
  memcpy(cur_buf, comp_buf, comp_len);
  size_t cur_len = comp_len;

  for (uint16_t r = rounds; r >= 2U; --r) {
    if (cur_len < 6U) { free(cur_buf); return NULL; }
    uint32_t target_len = read_be32(cur_buf);
    if (target_len == 0U || target_len > orig_len) { free(cur_buf); return NULL; }
    uint8_t *nxt = (uint8_t *)malloc(target_len);
    if (!nxt) { free(cur_buf); return NULL; }
    if (!nbz_single_round_decode_safe(cur_buf + 4U, cur_len - 4U, nxt, target_len)) {
      free(nxt);
      free(cur_buf);
      return NULL;
    }
    free(cur_buf);
    cur_buf = nxt;
    cur_len = target_len;
  }

  uint8_t *final_out = (uint8_t *)malloc(orig_len);
  if (!final_out) { free(cur_buf); return NULL; }
  if (!nbz_single_round_decode_safe(cur_buf, cur_len, final_out, orig_len)) {
    free(final_out);
    free(cur_buf);
    return NULL;
  }
  free(cur_buf);
  return final_out;
}

/* ============================================================================
 * 6. Bounded-Memory Streaming Gear-Hash + 256-Bit SHA-256 CDC Ring Deduplicator
 * ============================================================================ */

#define CDC_MIN_CHUNK   2048U
#define CDC_AVG_MASK    0x00001FFFULL /* ~8 KiB average chunk boundary (resyncs fast even on small blocks) */
#define CDC_MAX_CHUNK   32768U
#define CDC_MAX_SLOTS   8192U         /* Power of two: up to 8,192 active chunks in ring */
#define CDC_BUCKET_CNT  4096U         /* 4-way set-associative index (zero tombstone overhead) */

static uint64_t g_cdc_gear[256];
static pthread_once_t g_cdc_gear_once = PTHREAD_ONCE_INIT;

static void nbz_init_cdc_gear_once(void) {
  uint64_t st = 0x9E3779B97F4A7C15ULL;
  for (int i = 0; i < 256; ++i) {
    st ^= st >> 12U;
    st ^= st << 25U;
    st ^= st >> 27U;
    g_cdc_gear[i] = st * 0x2545F4914F6CDD1DULL;
  }
}

typedef struct {
  uint64_t virt_off;
  uint32_t len;
  uint8_t  sha256[32];
} nbz_cdc_slot_t;

typedef struct {
  uint8_t        *ring_buf;
  size_t          ring_cap;
  uint64_t        virt_write_off;
  uint64_t        head_seq; /* 1-based oldest active chunk seq */
  uint64_t        tail_seq; /* 1-based next chunk seq to assign */
  nbz_cdc_slot_t *slots;
  uint64_t       *buckets;  /* CDC_BUCKET_CNT * 4 ways of 1-based seq (0 = empty) */
  int             need_hash_index;
} nbz_cdc_ring_t;

static size_t nbz_default_cdc_ring_bytes(void) {
  uint64_t avail = nbz_detect_avail_memory_bytes();
  if (avail >= (1024ULL << 20U)) return 32U * 1024U * 1024U;
  if (avail >= (256ULL << 20U))  return 16U * 1024U * 1024U;
  return 4U * 1024U * 1024U;
}

static int nbz_cdc_ring_init(nbz_cdc_ring_t *r, size_t ring_cap, int need_hash_index) {
  pthread_once(&g_cdc_gear_once, nbz_init_cdc_gear_once);
  memset(r, 0, sizeof(*r));
  if (ring_cap < 1048576U) ring_cap = 1048576U;
  r->ring_cap        = ring_cap;
  r->head_seq        = 1ULL;
  r->tail_seq        = 1ULL;
  r->need_hash_index = need_hash_index;
  r->ring_buf        = (uint8_t *)malloc(ring_cap);
  r->slots           = (nbz_cdc_slot_t *)calloc(CDC_MAX_SLOTS, sizeof(nbz_cdc_slot_t));
  if (need_hash_index) {
    r->buckets = (uint64_t *)calloc((size_t)CDC_BUCKET_CNT * 4U, sizeof(uint64_t));
  }
  if (!r->ring_buf || !r->slots || (need_hash_index && !r->buckets)) {
    free(r->ring_buf); free(r->slots); free(r->buckets);
    memset(r, 0, sizeof(*r));
    return 0;
  }
  return 1;
}

static void nbz_cdc_ring_free(nbz_cdc_ring_t *r) {
  if (!r) return;
  free(r->ring_buf);
  free(r->slots);
  free(r->buckets);
  memset(r, 0, sizeof(*r));
}

static inline size_t nbz_cdc_next_chunk_len(const uint8_t *buf, size_t rem) {
  if (rem <= CDC_MIN_CHUNK) return rem;
  size_t limit = (rem > CDC_MAX_CHUNK) ? CDC_MAX_CHUNK : rem;
  uint64_t fp = 0ULL;
  for (size_t i = CDC_MIN_CHUNK; i < limit; ++i) {
    fp = (fp << 1U) + g_cdc_gear[buf[i]];
    if ((fp & CDC_AVG_MASK) == 0ULL) return i + 1U;
  }
  return limit;
}

static uint64_t nbz_cdc_ring_lookup(const nbz_cdc_ring_t *r, const uint8_t *chunk, size_t clen, const uint8_t dig[32]) {
  if (!r->buckets || clen < 1024U || clen > r->ring_cap) return 0ULL;
  uint32_t b = read_be32(dig) & (CDC_BUCKET_CNT - 1U);
  const uint64_t *ways = r->buckets + (size_t)b * 4U;
  for (size_t w = 0U; w < 4U; ++w) {
    uint64_t seq = ways[w];
    if (seq >= r->head_seq && seq < r->tail_seq) {
      const nbz_cdc_slot_t *sl = &r->slots[seq & (CDC_MAX_SLOTS - 1U)];
      if (sl->len == (uint32_t)clen && memcmp(sl->sha256, dig, 32U) == 0) {
        size_t phys = (size_t)(sl->virt_off % (uint64_t)r->ring_cap);
        if (memcmp(r->ring_buf + phys, chunk, clen) == 0) {
          return seq;
        }
      }
    }
  }
  return 0ULL;
}

static void nbz_cdc_ring_insert(nbz_cdc_ring_t *r, const uint8_t *chunk, size_t clen, const uint8_t *opt_dig) {
  if (!r->ring_buf || clen == 0U || clen > r->ring_cap) return;
  size_t phys = (size_t)(r->virt_write_off % (uint64_t)r->ring_cap);
  if (phys + clen > r->ring_cap) {
    r->virt_write_off += (uint64_t)(r->ring_cap - phys);
    phys = 0U;
  }
  uint64_t new_end = r->virt_write_off + (uint64_t)clen;
  while (r->head_seq < r->tail_seq) {
    const nbz_cdc_slot_t *old = &r->slots[r->head_seq & (CDC_MAX_SLOTS - 1U)];
    if ((r->tail_seq - r->head_seq) < CDC_MAX_SLOTS &&
        (new_end - old->virt_off) <= (uint64_t)r->ring_cap) {
      break;
    }
    r->head_seq++;
  }

  uint64_t seq = r->tail_seq++;
  nbz_cdc_slot_t *sl = &r->slots[seq & (CDC_MAX_SLOTS - 1U)];
  sl->virt_off = r->virt_write_off;
  sl->len      = (uint32_t)clen;
  memcpy(r->ring_buf + phys, chunk, clen);
  r->virt_write_off = new_end;

  if (r->buckets) {
    uint8_t local_dig[32];
    const uint8_t *d = opt_dig;
    if (!d) {
      nbz_sha256_buf(chunk, clen, local_dig);
      d = local_dig;
    }
    memcpy(sl->sha256, d, 32U);
    uint32_t b = read_be32(d) & (CDC_BUCKET_CNT - 1U);
    uint64_t *ways = r->buckets + (size_t)b * 4U;
    ways[3] = ways[2];
    ways[2] = ways[1];
    ways[1] = ways[0];
    ways[0] = seq;
  }
}

/* Feed a contiguous literal span into the CDC ring using the deterministic Gear boundary splitter */
static void nbz_cdc_ring_ingest_span(nbz_cdc_ring_t *r, const uint8_t *span, size_t span_len) {
  size_t pos = 0U;
  while (pos < span_len) {
    size_t clen = nbz_cdc_next_chunk_len(span + pos, span_len - pos);
    nbz_cdc_ring_insert(r, span + pos, clen, NULL);
    pos += clen;
  }
}

/*
 * Deduplicate one raw block slice `in_buf[0..in_len]` against persistent `ring`:
 *   - Updates `ring` in place with all unique chunks.
 *   - If >= 1 duplicate chunk hit saves bytes, returns 1 and outputs `canon_out` + `recipe_pkt_out`.
 *   - Otherwise returns 0 (zero overhead; `in_buf` is compressed directly).
 */
static int nbz_cdc_dedup_slice(nbz_cdc_ring_t *ring, const uint8_t *in_buf, size_t in_len,
                               uint8_t **canon_out, size_t *canon_len_out,
                               uint8_t **recipe_pkt_out, size_t *recipe_pkt_len_out) {
  *canon_out = NULL; *canon_len_out = 0U;
  *recipe_pkt_out = NULL; *recipe_pkt_len_out = 0U;
  if (!ring || !ring->ring_buf || !in_buf || in_len < CDC_MIN_CHUNK) {
    if (ring && ring->ring_buf && in_buf && in_len > 0U) {
      nbz_cdc_ring_ingest_span(ring, in_buf, in_len);
    }
    return 0;
  }

  size_t max_cmds = (in_len / 1024U) + 4U;
  size_t *cmd_lits  = (size_t *)malloc(max_cmds * sizeof(size_t));
  uint64_t *cmd_dists = (uint64_t *)malloc(max_cmds * sizeof(uint64_t));
  uint8_t *canon    = (uint8_t *)malloc(in_len);
  if (!cmd_lits || !cmd_dists || !canon) {
    free(cmd_lits); free(cmd_dists); free(canon);
    nbz_cdc_ring_ingest_span(ring, in_buf, in_len);
    return 0;
  }

  size_t n_cmds = 0U, cur_lit_run = 0U, canon_len = 0U, dup_saved = 0U;
  size_t pos = 0U;
  while (pos < in_len) {
    size_t clen = nbz_cdc_next_chunk_len(in_buf + pos, in_len - pos);
    uint8_t dig[32];
    uint64_t hit_seq = 0ULL;
    if (clen >= 1024U) {
      nbz_sha256_buf(in_buf + pos, clen, dig);
      hit_seq = nbz_cdc_ring_lookup(ring, in_buf + pos, clen, dig);
    }
    if (hit_seq > 0ULL && hit_seq < ring->tail_seq) {
      uint64_t dist = ring->tail_seq - hit_seq;
      cmd_lits[n_cmds]  = cur_lit_run;
      cmd_dists[n_cmds] = dist;
      n_cmds++;
      cur_lit_run = 0U;
      dup_saved  += clen;
    } else {
      if (clen < 1024U) nbz_sha256_buf(in_buf + pos, clen, dig);
      nbz_cdc_ring_insert(ring, in_buf + pos, clen, dig);
      memcpy(canon + canon_len, in_buf + pos, clen);
      canon_len   += clen;
      cur_lit_run += clen;
    }
    pos += clen;
  }

  if (n_cmds == 0U || dup_saved < 512U) {
    free(cmd_lits); free(cmd_dists); free(canon);
    return 0;
  }

  size_t raw_cap = 32U + n_cmds * 20U;
  uint8_t *raw_rcp = (uint8_t *)malloc(raw_cap);
  if (!raw_rcp) {
    free(cmd_lits); free(cmd_dists); free(canon);
    return 0;
  }
  size_t rop = 0U;
  rop += put_uvarint(raw_rcp + rop, (uint64_t)n_cmds);
  for (size_t i = 0U; i < n_cmds; ++i) {
    rop += put_uvarint(raw_rcp + rop, (uint64_t)cmd_lits[i]);
    rop += put_uvarint(raw_rcp + rop, cmd_dists[i]);
  }
  rop += put_uvarint(raw_rcp + rop, (uint64_t)cur_lit_run);
  free(cmd_lits);
  free(cmd_dists);

  size_t pkt_cap = rop + 64U;
  uint8_t *pkt = (uint8_t *)malloc(pkt_cap);
  if (!pkt) {
    free(raw_rcp); free(canon);
    return 0;
  }
  size_t pop = 0U;
  pop += put_uvarint(pkt + pop, (uint64_t)rop);
  size_t sub = nbz_pack_subplane(raw_rcp, rop, pkt + pop, pkt_cap - pop);
  free(raw_rcp);
  if (sub == 0U) {
    free(pkt); free(canon);
    return 0;
  }
  pop += sub;

  *canon_out          = canon;
  *canon_len_out      = canon_len;
  *recipe_pkt_out     = pkt;
  *recipe_pkt_len_out = pop;
  return 1;
}

static uint8_t *nbz_cdc_restore_slice_safe(nbz_cdc_ring_t *ring,
                                           const uint8_t *canon_buf, size_t canon_len,
                                           const uint8_t *recipe_pkt, size_t recipe_pkt_len,
                                           size_t expected_raw_len) {
  if (!ring || !ring->ring_buf || (!canon_buf && canon_len > 0U) || !recipe_pkt || recipe_pkt_len < 2U) {
    return NULL;
  }
  size_t ip = 0U;
  uint64_t raw_rcp_len64 = 0ULL;
  if (!get_uvarint(recipe_pkt, recipe_pkt_len, &ip, &raw_rcp_len64) ||
      raw_rcp_len64 == 0ULL || raw_rcp_len64 > 67108864ULL) {
    return NULL;
  }
  size_t raw_rcp_len = (size_t)raw_rcp_len64;
  uint8_t *raw_rcp = (uint8_t *)malloc(raw_rcp_len);
  if (!raw_rcp) return NULL;
  if (!nbz_unpack_subplane_safe(recipe_pkt, recipe_pkt_len, &ip, raw_rcp, raw_rcp_len) || ip != recipe_pkt_len) {
    free(raw_rcp);
    return NULL;
  }

  uint8_t *out = (uint8_t *)malloc(expected_raw_len > 0U ? expected_raw_len : 1U);
  if (!out) { free(raw_rcp); return NULL; }

  size_t rip = 0U, c_pos = 0U, op = 0U;
  uint64_t n_cmds64 = 0ULL;
  if (!get_uvarint(raw_rcp, raw_rcp_len, &rip, &n_cmds64) || n_cmds64 > (uint64_t)expected_raw_len) {
    free(out); free(raw_rcp);
    return NULL;
  }

  for (uint64_t i = 0ULL; i < n_cmds64; ++i) {
    uint64_t lit_l64 = 0ULL, dist = 0ULL;
    if (!get_uvarint(raw_rcp, raw_rcp_len, &rip, &lit_l64) ||
        !get_uvarint(raw_rcp, raw_rcp_len, &rip, &dist)) {
      free(out); free(raw_rcp);
      return NULL;
    }
    if (lit_l64 > (uint64_t)(canon_len - c_pos) || lit_l64 > (uint64_t)(expected_raw_len - op)) {
      free(out); free(raw_rcp);
      return NULL;
    }
    size_t lit_l = (size_t)lit_l64;
    if (lit_l > 0U) {
      memcpy(out + op, canon_buf + c_pos, lit_l);
      nbz_cdc_ring_ingest_span(ring, canon_buf + c_pos, lit_l);
      c_pos += lit_l;
      op    += lit_l;
    }
    if (dist == 0ULL || dist >= ring->tail_seq) {
      free(out); free(raw_rcp);
      return NULL;
    }
    uint64_t seq = ring->tail_seq - dist;
    if (seq < ring->head_seq || seq >= ring->tail_seq) {
      free(out); free(raw_rcp);
      return NULL;
    }
    const nbz_cdc_slot_t *sl = &ring->slots[seq & (CDC_MAX_SLOTS - 1U)];
    if ((size_t)sl->len > expected_raw_len - op) {
      free(out); free(raw_rcp);
      return NULL;
    }
    size_t phys = (size_t)(sl->virt_off % (uint64_t)ring->ring_cap);
    memcpy(out + op, ring->ring_buf + phys, sl->len);
    op += sl->len;
  }

  uint64_t tail_lit64 = 0ULL;
  if (!get_uvarint(raw_rcp, raw_rcp_len, &rip, &tail_lit64) || rip != raw_rcp_len) {
    free(out); free(raw_rcp);
    return NULL;
  }
  if (tail_lit64 != (uint64_t)(canon_len - c_pos) || tail_lit64 != (uint64_t)(expected_raw_len - op)) {
    free(out); free(raw_rcp);
    return NULL;
  }
  size_t tail_lit = (size_t)tail_lit64;
  if (tail_lit > 0U) {
    memcpy(out + op, canon_buf + c_pos, tail_lit);
    nbz_cdc_ring_ingest_span(ring, canon_buf + c_pos, tail_lit);
    op += tail_lit;
  }
  free(raw_rcp);
  return out;
}

/* ============================================================================
 * 7. Sequential Session File Registry, Safe TTY Hotkeys & Progress Reporting
 * ============================================================================ */

typedef enum {
  NBZ_SF_QUEUED  = 0,
  NBZ_SF_ACTIVE  = 1,
  NBZ_SF_DONE    = 2,
  NBZ_SF_SKIPPED = 3,
  NBZ_SF_FAST    = 4
} nbz_sf_state_t;

typedef struct {
  uint32_t       seq_no;      /* Permanent 1-based sequential number for the entire session */
  char           fs_path[512];
  char           arc_path[512];
  uint64_t       size_bytes;
  char           typeflag;
  volatile int   state;
  volatile int   req_skip;
  volatile int   req_fast;
} nbz_session_file_t;

static pthread_mutex_t     g_session_mutex = PTHREAD_MUTEX_INITIALIZER;
static nbz_session_file_t *g_session_files = NULL;
static uint32_t            g_session_count = 0U;
static uint32_t            g_session_cap   = 0U;
static volatile uint32_t   g_active_seq_no = 0U;

static volatile sig_atomic_t g_abort_signal     = 0;
static volatile int          g_stop_and_save    = 0;
static volatile int          g_paused           = 0;
static volatile int          g_global_fast_req  = 0;

static int            g_opt_quiet       = 0;
static int            g_opt_verbose     = 0;
static int            g_tty_fd          = -1;
static int            g_termios_saved   = 0;
static struct termios g_orig_termios;
static char           g_temp_unlink_path[PATH_MAX + 64] = "";

static char           g_hotkey_digits[16] = "";
static size_t         g_hotkey_digit_len  = 0U;

static const char *nbz_sf_state_str(int st) {
  switch (st) {
    case NBZ_SF_QUEUED:  return "QUEUED";
    case NBZ_SF_ACTIVE:  return "ACTIVE";
    case NBZ_SF_DONE:    return "DONE";
    case NBZ_SF_SKIPPED: return "SKIPPED";
    case NBZ_SF_FAST:    return "FAST-DONE";
    default:             return "UNKNOWN";
  }
}

static uint32_t nbz_session_register_file(const char *fs_path, const char *arc_path,
                                          uint64_t size_bytes, char typeflag) {
  pthread_mutex_lock(&g_session_mutex);
  if (g_session_count >= g_session_cap) {
    uint32_t ncap = (g_session_cap == 0U) ? 128U : (g_session_cap * 2U);
    nbz_session_file_t *narr = (nbz_session_file_t *)realloc(
      g_session_files, (size_t)ncap * sizeof(nbz_session_file_t));
    if (!narr) {
      pthread_mutex_unlock(&g_session_mutex);
      return 0U;
    }
    g_session_files = narr;
    g_session_cap   = ncap;
  }
  uint32_t idx = g_session_count++;
  nbz_session_file_t *sf = &g_session_files[idx];
  memset(sf, 0, sizeof(*sf));
  sf->seq_no = idx + 1U;
  snprintf(sf->fs_path,  sizeof(sf->fs_path),  "%s", fs_path  ? fs_path  : "");
  snprintf(sf->arc_path, sizeof(sf->arc_path), "%s", arc_path ? arc_path : "");
  sf->size_bytes = size_bytes;
  sf->typeflag   = typeflag;
  sf->state      = NBZ_SF_QUEUED;
  pthread_mutex_unlock(&g_session_mutex);
  return idx + 1U;
}

static void nbz_restore_tty(void) {
  if (g_termios_saved && g_tty_fd >= 0) {
    (void)tcsetattr(g_tty_fd, TCSANOW, &g_orig_termios);
    g_termios_saved = 0;
  }
  if (g_tty_fd >= 0) {
    close(g_tty_fd);
    g_tty_fd = -1;
  }
}

static void nbz_signal_handler(int sig) {
  g_abort_signal = sig;
  if (g_termios_saved && g_tty_fd >= 0) {
    (void)tcsetattr(g_tty_fd, TCSANOW, &g_orig_termios);
    g_termios_saved = 0;
  }
  if (g_temp_unlink_path[0] != '\0') {
    (void)unlink(g_temp_unlink_path);
  }
  static const char msg[] = "\r\033[2K[neobyter] interrupted; cleaned up temporary state.\n";
  if (isatty(STDERR_FILENO)) {
    ssize_t w = write(STDERR_FILENO, msg, sizeof(msg) - 1U);
    (void)w;
  }
  _exit(128 + sig);
}

static void nbz_setup_signals_and_tty(int enable_hotkeys) {
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = nbz_signal_handler;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = 0;
  (void)sigaction(SIGINT,  &sa, NULL);
  (void)sigaction(SIGTERM, &sa, NULL);
  (void)sigaction(SIGHUP,  &sa, NULL);
  (void)sigaction(SIGQUIT, &sa, NULL);

  if (enable_hotkeys && !g_opt_quiet && isatty(STDERR_FILENO) && isatty(STDIN_FILENO)) {
    g_tty_fd = open("/dev/tty", O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (g_tty_fd >= 0 && tcgetattr(g_tty_fd, &g_orig_termios) == 0) {
      struct termios raw = g_orig_termios;
      raw.c_lflag &= (tcflag_t)~(ICANON | ECHO);
      raw.c_cc[VMIN]  = 0;
      raw.c_cc[VTIME] = 0;
      if (tcsetattr(g_tty_fd, TCSANOW, &raw) == 0) {
        g_termios_saved = 1;
        atexit(nbz_restore_tty);
      } else {
        close(g_tty_fd);
        g_tty_fd = -1;
      }
    } else if (g_tty_fd >= 0) {
      close(g_tty_fd);
      g_tty_fd = -1;
    }
  }
}

static void nbz_handle_hotkey_char(unsigned char ch) {
  if (ch >= '0' && ch <= '9') {
    if (g_hotkey_digit_len + 1U < sizeof(g_hotkey_digits)) {
      g_hotkey_digits[g_hotkey_digit_len++] = (char)ch;
      g_hotkey_digits[g_hotkey_digit_len]   = '\0';
    }
    return;
  }
  if (ch == 0x7FU || ch == 0x08U) {
    if (g_hotkey_digit_len > 0U) g_hotkey_digits[--g_hotkey_digit_len] = '\0';
    return;
  }
  if (ch == 0x1BU) {
    g_hotkey_digit_len = 0U;
    g_hotkey_digits[0] = '\0';
    return;
  }

  uint32_t target_seq = 0U;
  if (g_hotkey_digit_len > 0U) {
    unsigned long v = strtoul(g_hotkey_digits, NULL, 10);
    if (v >= 1UL && v <= 0xFFFFFFFFUL) target_seq = (uint32_t)v;
    g_hotkey_digit_len = 0U;
    g_hotkey_digits[0] = '\0';
  }

  if (ch == 'f' || ch == 'F') {
    pthread_mutex_lock(&g_session_mutex);
    uint32_t seq = (target_seq > 0U) ? target_seq : g_active_seq_no;
    if (seq == 0U && g_session_count == 0U) {
      g_global_fast_req = 1;
      fprintf(stderr, "\r\033[2K[hotkey f] fast-finishing remaining compression rounds.\n");
    } else if (seq == 0U || seq > g_session_count) {
      fprintf(stderr, "\r\033[2K[hotkey f] invalid session file #%u (recorded files: #1..#%u).\n",
              seq, g_session_count);
    } else {
      nbz_session_file_t *sf = &g_session_files[seq - 1U];
      if (sf->state == NBZ_SF_DONE || sf->state == NBZ_SF_FAST || sf->state == NBZ_SF_SKIPPED) {
        fprintf(stderr, "\r\033[2K[hotkey f] [#%u] '%s' is already %s — no changes made.\n",
                sf->seq_no, sf->arc_path[0] ? sf->arc_path : sf->fs_path, nbz_sf_state_str(sf->state));
      } else {
        sf->req_fast = 1;
        if (seq == g_active_seq_no) g_global_fast_req = 1;
        fprintf(stderr, "\r\033[2K[hotkey f] [#%u] '%s' set to fast single-round finish.\n",
                sf->seq_no, sf->arc_path[0] ? sf->arc_path : sf->fs_path);
      }
    }
    pthread_mutex_unlock(&g_session_mutex);
  } else if (ch == 'k' || ch == 'K') {
    pthread_mutex_lock(&g_session_mutex);
    uint32_t seq = target_seq;
    if (seq == 0U) {
      for (uint32_t i = 0U; i < g_session_count; ++i) {
        if (g_session_files[i].state == NBZ_SF_QUEUED) { seq = i + 1U; break; }
      }
    }
    if (seq == 0U || seq > g_session_count) {
      fprintf(stderr, "\r\033[2K[hotkey k] no queued file matching #%u (recorded: #1..#%u).\n",
              target_seq, g_session_count);
    } else {
      nbz_session_file_t *sf = &g_session_files[seq - 1U];
      if (sf->state == NBZ_SF_QUEUED) {
        sf->req_skip = 1;
        sf->state    = NBZ_SF_SKIPPED;
        fprintf(stderr, "\r\033[2K[hotkey k] [#%u] '%s' skipped before archiving.\n",
                sf->seq_no, sf->arc_path);
      } else {
        fprintf(stderr, "\r\033[2K[hotkey k] [#%u] '%s' is %s and cannot be skipped.\n",
                sf->seq_no, sf->arc_path, nbz_sf_state_str(sf->state));
      }
    }
    pthread_mutex_unlock(&g_session_mutex);
  } else if (ch == 'l' || ch == 'L') {
    pthread_mutex_lock(&g_session_mutex);
    fprintf(stderr, "\r\033[2K[session files: %u sequential entries]\n", g_session_count);
    uint32_t start = (g_session_count > 16U) ? (g_session_count - 16U) : 0U;
    for (uint32_t i = start; i < g_session_count; ++i) {
      nbz_session_file_t *sf = &g_session_files[i];
      fprintf(stderr, "  [#%-4u] %-9s %10" PRIu64 " B  %s\n",
              sf->seq_no, nbz_sf_state_str(sf->state), sf->size_bytes,
              sf->arc_path[0] ? sf->arc_path : sf->fs_path);
    }
    pthread_mutex_unlock(&g_session_mutex);
  } else if (ch == 'p' || ch == 'P') {
    g_paused = !g_paused;
    fprintf(stderr, "\r\033[2K[hotkey p] %s.\n", g_paused ? "paused (press p to resume)" : "resumed");
  } else if (ch == 's' || ch == 'S') {
    g_stop_and_save   = 1;
    g_global_fast_req = 1;
    fprintf(stderr, "\r\033[2K[hotkey s] stopping after active blocks and saving valid archive...\n");
  } else if (ch == 'h' || ch == 'H' || ch == '?') {
    fprintf(stderr,
            "\r\033[2K[neobyter interactive hotkeys — session file IDs #1..#N never shift]\n"
            "  [0-9] + f : fast-finish extra rounds on file #<N> (or current file if no digits)\n"
            "  [0-9] + k : skip queued file #<N> before archiving\n"
            "  l         : list sequential session files [#1..#N] and their states\n"
            "  p         : pause / resume workers\n"
            "  s         : stop after active items and save a valid archive\n"
            "  Ctrl+C    : abort immediately and clean up temporary output\n");
  }
}

static void nbz_poll_hotkeys(void) {
  if (g_tty_fd < 0) return;
  unsigned char ch = 0U;
  while (read(g_tty_fd, &ch, 1U) == 1) {
    nbz_handle_hotkey_char(ch);
  }
  while (g_paused && !g_abort_signal && !g_stop_and_save) {
    struct timespec ts = { 0, 50000000L };
    nanosleep(&ts, NULL);
    while (read(g_tty_fd, &ch, 1U) == 1) {
      nbz_handle_hotkey_char(ch);
    }
  }
}

static void nbz_print_stream_progress(const char *phase, uint64_t done_bytes, uint64_t expected_total,
                                      uint64_t out_bytes, uint32_t blocks_done) {
  if (g_opt_quiet || !isatty(STDERR_FILENO)) return;
  char in_s[32], out_s[32];
  format_bytes(done_bytes, in_s,  sizeof(in_s));
  format_bytes(out_bytes,  out_s, sizeof(out_s));
  double ratio = (done_bytes > 0ULL) ? (100.0 * (double)out_bytes / (double)done_bytes) : 100.0;
  if (expected_total > 0ULL) {
    double pct = (done_bytes >= expected_total) ? 100.0 : (100.0 * (double)done_bytes / (double)expected_total);
    if (g_hotkey_digit_len > 0U) {
      fprintf(stderr, "\r\033[2K[%5.1f%%] %s (blk %u) | %s -> %s (%.1f%%) [target #%s]",
              pct, phase, blocks_done, in_s, out_s, ratio, g_hotkey_digits);
    } else {
      fprintf(stderr, "\r\033[2K[%5.1f%%] %s (blk %u) | %s -> %s (%.1f%%)",
              pct, phase, blocks_done, in_s, out_s, ratio);
    }
  } else {
    fprintf(stderr, "\r\033[2K[blk %u] %s | %s -> %s (%.1f%%)",
            blocks_done, phase, in_s, out_s, ratio);
  }
  fflush(stderr);
}

/* ============================================================================
 * 8. Streaming POSIX USTAR/PAX Tar Formatter, Sink Extractor & Index (NBZI)
 * ============================================================================ */

typedef struct {
  uint32_t seq_no;
  char     typeflag;
  uint32_t mode;
  uint32_t uid;
  uint32_t gid;
  int64_t  mtime;
  uint64_t size;
  uint64_t tar_offset;
  char     path[512];
  char     linkname[512];
} nbz_tar_entry_meta_t;

typedef struct {
  char **items;
  size_t count;
} nbz_str_list_t;

static void nbz_str_list_push(nbz_str_list_t *lst, const char *s) {
  if (!s || !*s) return;
  const char *p = s;
  while (*p) {
    const char *comma = strchr(p, ',');
    size_t len = comma ? (size_t)(comma - p) : strlen(p);
    if (len > 0U) {
      char **narr = (char **)realloc(lst->items, (lst->count + 1U) * sizeof(char *));
      if (narr) {
        lst->items = narr;
        char *copy = (char *)malloc(len + 1U);
        if (copy) {
          memcpy(copy, p, len);
          copy[len] = '\0';
          lst->items[lst->count++] = copy;
        }
      }
    }
    if (!comma) break;
    p = comma + 1;
  }
}

static void nbz_str_list_free(nbz_str_list_t *lst) {
  for (size_t i = 0U; i < lst->count; ++i) free(lst->items[i]);
  free(lst->items);
  lst->items = NULL;
  lst->count = 0U;
}

static int nbz_matches_any_glob(const nbz_str_list_t *lst, const char *path) {
  const char *base = strrchr(path, '/');
  base = base ? (base + 1) : path;
  for (size_t i = 0U; i < lst->count; ++i) {
    if (fnmatch(lst->items[i], path, 0) == 0 || fnmatch(lst->items[i], base, 0) == 0) {
      return 1;
    }
  }
  return 0;
}

static int nbz_path_passes_filters(const char *rel_path, int is_dir, int no_hidden,
                                    const nbz_str_list_t *inc, const nbz_str_list_t *exc) {
  const char *base = strrchr(rel_path, '/');
  base = base ? (base + 1) : rel_path;
  if (no_hidden && base[0] == '.' && strcmp(base, ".") != 0 && strcmp(base, "..") != 0) {
    return 0;
  }
  if (exc->count > 0U && nbz_matches_any_glob(exc, rel_path)) {
    return 0;
  }
  if (!is_dir && inc->count > 0U && !nbz_matches_any_glob(inc, rel_path)) {
    return 0;
  }
  return 1;
}

static int nbz_sanitize_arc_path(const char *raw_path, char *clean_out, size_t cap) {
  if (!raw_path || cap < 2U) return 0;
  const char *p = raw_path;
  while (*p == '/' || (p[0] == '.' && p[1] == '/')) {
    if (*p == '/') p++;
    else p += 2;
  }
  if (*p == '\0') {
    snprintf(clean_out, cap, ".");
    return 1;
  }
  const char *seg = p;
  while (*seg) {
    const char *sl = strchr(seg, '/');
    size_t slen = sl ? (size_t)(sl - seg) : strlen(seg);
    if (slen == 2U && seg[0] == '.' && seg[1] == '.') return 0;
    if (!sl) break;
    seg = sl + 1;
  }
  if (strlen(p) >= cap) return 0;
  snprintf(clean_out, cap, "%s", p);
  return 1;
}

static void nbz_write_octal(char *dst, size_t width, uint64_t val) {
  memset(dst, '0', width - 1U);
  dst[width - 1U] = '\0';
  size_t idx = width - 1U;
  while (val > 0ULL && idx > 0U) {
    dst[--idx] = (char)('0' + (val & 7ULL));
    val >>= 3U;
  }
}

static uint64_t nbz_parse_octal(const uint8_t *src, size_t width) {
  if ((src[0] & 0x80U) != 0U) {
    uint64_t v = (uint64_t)(src[0] & 0x7FU);
    for (size_t i = 1U; i < width; ++i) v = (v << 8U) | (uint64_t)src[i];
    return v;
  }
  uint64_t v = 0ULL;
  size_t i = 0U;
  while (i < width && (src[i] == ' ' || src[i] == '\0')) i++;
  for (; i < width && src[i] >= '0' && src[i] <= '7'; ++i) {
    v = (v << 3U) | (uint64_t)(src[i] - '0');
  }
  return v;
}

static void nbz_finalize_ustar_hdr(uint8_t hdr[512]) {
  memcpy(hdr + 257U, "ustar", 6U);
  memcpy(hdr + 263U, "00", 2U);
  memset(hdr + 148U, ' ', 8U);
  uint32_t sum = 0U;
  for (size_t i = 0U; i < 512U; ++i) sum += (uint32_t)hdr[i];
  nbz_write_octal((char *)(hdr + 148U), 7U, sum);
  hdr[155U] = ' ';
}

static int nbz_verify_ustar_hdr(const uint8_t hdr[512]) {
  if (memcmp(hdr + 257U, "ustar", 5U) != 0) return 0;
  uint32_t expected = (uint32_t)nbz_parse_octal(hdr + 148U, 8U);
  uint32_t usum = 0U;
  int32_t  ssum = 0;
  for (size_t i = 0U; i < 512U; ++i) {
    uint8_t b = (i >= 148U && i < 156U) ? (uint8_t)' ' : hdr[i];
    usum += (uint32_t)b;
    ssum += (int32_t)(int8_t)b;
  }
  return (usum == expected || (ssum > 0 && (uint32_t)ssum == expected)) ? 1 : 0;
}

static size_t nbz_format_pax_kv(char *dst, size_t cap, const char *key, const char *val) {
  size_t body_len = 1U + strlen(key) + 1U + strlen(val) + 1U;
  size_t digits = 1U;
  size_t tmp = body_len + digits;
  if (tmp >= 10U) {
    size_t check_d = 1U, v = tmp;
    while (v >= 10U) { v /= 10U; check_d++; }
    digits = check_d;
  }
  size_t total = body_len + digits;
  char num_s[32];
  snprintf(num_s, sizeof(num_s), "%zu", total);
  if (strlen(num_s) + body_len != total) {
    total = body_len + strlen(num_s);
    snprintf(num_s, sizeof(num_s), "%zu", total);
    if (strlen(num_s) + body_len != total) total = body_len + strlen(num_s);
  }
  int n = snprintf(dst, cap, "%zu %s=%s\n", total, key, val);
  return (n > 0 && (size_t)n < cap) ? (size_t)n : 0U;
}

/* Format PAX (if needed) + USTAR 512-byte header blocks into a bounded stack buffer (<= 3072 B) */
static size_t nbz_build_tar_member_headers(const nbz_tar_entry_meta_t *m, int no_meta,
                                           uint8_t out_hdrs[3072]) {
  size_t off = 0U;
  int need_pax = (strlen(m->path) > 99U || strlen(m->linkname) > 99U || m->size > 077777777777ULL);

  if (need_pax) {
    char pax_body[1536];
    size_t plen = 0U;
    if (strlen(m->path) > 99U) {
      plen += nbz_format_pax_kv(pax_body + plen, sizeof(pax_body) - plen, "path", m->path);
    }
    if (m->typeflag == '2' && strlen(m->linkname) > 99U) {
      plen += nbz_format_pax_kv(pax_body + plen, sizeof(pax_body) - plen, "linkpath", m->linkname);
    }
    if (m->size > 077777777777ULL) {
      char sz_s[32];
      snprintf(sz_s, sizeof(sz_s), "%" PRIu64, m->size);
      plen += nbz_format_pax_kv(pax_body + plen, sizeof(pax_body) - plen, "size", sz_s);
    }
    uint8_t *phdr = out_hdrs + off;
    memset(phdr, 0, 512U);
    snprintf((char *)phdr, 100U, "PaxHeader/%.85s", m->path);
    nbz_write_octal((char *)(phdr + 100U), 8U, 0644U);
    nbz_write_octal((char *)(phdr + 124U), 12U, plen);
    nbz_write_octal((char *)(phdr + 136U), 12U, no_meta ? 0ULL : (uint64_t)m->mtime);
    phdr[156U] = 'x';
    nbz_finalize_ustar_hdr(phdr);
    off += 512U;

    size_t padded_p = (plen + 511U) & ~511U;
    memset(out_hdrs + off, 0, padded_p);
    memcpy(out_hdrs + off, pax_body, plen);
    off += padded_p;
  }

  uint8_t *hdr = out_hdrs + off;
  memset(hdr, 0, 512U);
  snprintf((char *)hdr, 100U, "%.99s", m->path);
  uint32_t eff_mode = no_meta ? ((m->typeflag == '5') ? 0755U : 0644U) : (m->mode & 07777U);
  nbz_write_octal((char *)(hdr + 100U), 8U, eff_mode);
  nbz_write_octal((char *)(hdr + 108U), 8U, no_meta ? 0U : m->uid);
  nbz_write_octal((char *)(hdr + 116U), 8U, no_meta ? 0U : m->gid);
  nbz_write_octal((char *)(hdr + 124U), 12U, (m->typeflag == '0') ? (m->size & 077777777777ULL) : 0ULL);
  nbz_write_octal((char *)(hdr + 136U), 12U, no_meta ? 0ULL : (uint64_t)m->mtime);
  hdr[156U] = (uint8_t)m->typeflag;
  if (m->typeflag == '2') {
    snprintf((char *)(hdr + 157U), 100U, "%.99s", m->linkname);
  }
  nbz_finalize_ustar_hdr(hdr);
  off += 512U;
  return off;
}

typedef struct {
  nbz_tar_entry_meta_t *items;
  uint32_t              count;
  uint32_t              cap;
} nbz_tar_index_list_t;

static int nbz_tar_index_push(nbz_tar_index_list_t *lst, const nbz_tar_entry_meta_t *m) {
  if (lst->count >= lst->cap) {
    uint32_t nc = (lst->cap == 0U) ? 64U : (lst->cap * 2U);
    nbz_tar_entry_meta_t *ni = (nbz_tar_entry_meta_t *)realloc(
      lst->items, (size_t)nc * sizeof(nbz_tar_entry_meta_t));
    if (!ni) return 0;
    lst->items = ni;
    lst->cap   = nc;
  }
  lst->items[lst->count++] = *m;
  return 1;
}

typedef struct {
  dev_t dev;
  ino_t ino;
} nbz_dev_ino_t;

typedef struct {
  int            recursive;
  int            deref_symlinks;
  int            no_hidden;
  int            no_meta;
  int            dry_run;
  int            has_out_id;
  dev_t          out_dev;
  ino_t          out_ino;
  const char    *out_abs_path;
  nbz_str_list_t include_globs;
  nbz_str_list_t exclude_globs;
  nbz_dev_ino_t  ancestors[64];
  size_t         anc_depth;
} nbz_walk_ctx_t;

static int cmp_str_ptr(const void *a, const void *b) {
  return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static int nbz_collect_path_for_session(const char *fs_path, const char *arc_rel,
                                        nbz_walk_ctx_t *wctx) {
  struct stat st;
  int rc = wctx->deref_symlinks ? stat(fs_path, &st) : lstat(fs_path, &st);
  if (rc != 0) {
    fprintf(stderr, "[neobyter] error: cannot stat '%s': %s\n", fs_path, strerror(errno));
    return 0;
  }

  if (wctx->has_out_id && st.st_dev == wctx->out_dev && st.st_ino == wctx->out_ino) {
    if (!g_opt_quiet) fprintf(stderr, "[neobyter] note: skipping active output archive '%s'.\n", fs_path);
    return 1;
  }
  if (wctx->out_abs_path && wctx->out_abs_path[0] != '\0') {
    char resolved[PATH_MAX];
    if (realpath(fs_path, resolved) && strcmp(resolved, wctx->out_abs_path) == 0) {
      if (!g_opt_quiet) fprintf(stderr, "[neobyter] note: skipping output archive target '%s'.\n", fs_path);
      return 1;
    }
  }

  char clean_arc[512];
  if (!nbz_sanitize_arc_path(arc_rel, clean_arc, sizeof(clean_arc))) {
    fprintf(stderr, "[neobyter] error: unsafe or overly long path '%s'.\n", arc_rel);
    return 0;
  }

  int is_dir = S_ISDIR(st.st_mode) ? 1 : 0;
  if (!nbz_path_passes_filters(clean_arc, is_dir, wctx->no_hidden, &wctx->include_globs, &wctx->exclude_globs)) {
    return 1;
  }

  if (is_dir) {
    for (size_t a = 0U; a < wctx->anc_depth; ++a) {
      if (wctx->ancestors[a].dev == st.st_dev && wctx->ancestors[a].ino == st.st_ino) {
        fprintf(stderr, "[neobyter] warning: skipping directory symlink loop at '%s'.\n", fs_path);
        return 1;
      }
    }
    char dir_arc[516];
    size_t cl = strlen(clean_arc);
    if (cl > 0U && clean_arc[cl - 1U] != '/') snprintf(dir_arc, sizeof(dir_arc), "%s/", clean_arc);
    else snprintf(dir_arc, sizeof(dir_arc), "%s", clean_arc);

    if (strcmp(clean_arc, ".") != 0) {
      (void)nbz_session_register_file(fs_path, dir_arc, 0ULL, '5');
    }
    if (!wctx->recursive || wctx->anc_depth >= 64U) return 1;

    DIR *dp = opendir(fs_path);
    if (!dp) {
      fprintf(stderr, "[neobyter] error: cannot open directory '%s': %s\n", fs_path, strerror(errno));
      return 0;
    }
    char **names = NULL;
    size_t n_names = 0U, cap_names = 0U;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
      if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
      if (n_names >= cap_names) {
        size_t nc = (cap_names == 0U) ? 32U : (cap_names * 2U);
        char **nn = (char **)realloc(names, nc * sizeof(char *));
        if (!nn) { closedir(dp); for (size_t k = 0U; k < n_names; ++k) free(names[k]); free(names); return 0; }
        names = nn; cap_names = nc;
      }
      names[n_names++] = strdup(de->d_name);
    }
    closedir(dp);
    if (n_names > 1U) qsort(names, n_names, sizeof(char *), cmp_str_ptr);

    wctx->ancestors[wctx->anc_depth].dev = st.st_dev;
    wctx->ancestors[wctx->anc_depth].ino = st.st_ino;
    wctx->anc_depth++;

    int all_ok = 1;
    for (size_t k = 0U; k < n_names; ++k) {
      char child_fs[1024], child_arc[1024];
      snprintf(child_fs, sizeof(child_fs), "%s/%s", fs_path, names[k]);
      if (strcmp(clean_arc, ".") == 0) snprintf(child_arc, sizeof(child_arc), "%s", names[k]);
      else snprintf(child_arc, sizeof(child_arc), "%s/%s", clean_arc, names[k]);
      if (!nbz_collect_path_for_session(child_fs, child_arc, wctx)) {
        all_ok = 0;
        free(names[k]);
        for (size_t r = k + 1U; r < n_names; ++r) free(names[r]);
        break;
      }
      free(names[k]);
    }
    free(names);
    wctx->anc_depth--;
    return all_ok;
  } else if (S_ISLNK(st.st_mode)) {
    (void)nbz_session_register_file(fs_path, clean_arc, 0ULL, '2');
    return 1;
  } else if (S_ISREG(st.st_mode)) {
    (void)nbz_session_register_file(fs_path, clean_arc, (uint64_t)st.st_size, '0');
    return 1;
  }
  return 1;
}

static int mkdir_parents(const char *file_path, mode_t dmode) {
  char tmp[1024];
  snprintf(tmp, sizeof(tmp), "%s", file_path);
  for (char *p = tmp + 1; *p; ++p) {
    if (*p == '/') {
      *p = '\0';
      if (mkdir(tmp, dmode) != 0 && errno != EEXIST) {
        struct stat st;
        if (stat(tmp, &st) != 0 || !S_ISDIR(st.st_mode)) return 0;
      }
      *p = '/';
    }
  }
  return 1;
}

static void nbz_apply_entry_times_and_mode(const char *dst_path, uint32_t mode, int64_t mtime, int is_symlink) {
  if (!is_symlink) {
    (void)chmod(dst_path, (mode_t)(mode & 07777U));
  }
  struct timespec ts[2];
  ts[0].tv_sec  = (time_t)mtime;
  ts[0].tv_nsec = 0L;
  ts[1].tv_sec  = (time_t)mtime;
  ts[1].tv_nsec = 0L;
  (void)utimensat(AT_FDCWD, dst_path, ts, is_symlink ? AT_SYMLINK_NOFOLLOW : 0);
}

/* ============================================================================
 * 9. Push-Style Parallel Multi-Block Streaming NBZ3 Encoder & Decoder
 * ============================================================================ */

typedef struct {
  uint32_t mode;
  uint32_t uid;
  uint32_t gid;
  int64_t  mtime;
  char     name[256];
  int      present;
} nbz_single_meta_t;

typedef struct {
  uint32_t       block_idx;
  uint8_t       *raw_slice;      /* Raw slice <= block_size */
  size_t         raw_slice_len;
  uint8_t       *canon_buf;      /* Non-NULL if CDC dedup shrank this slice */
  size_t         canon_len;
  uint8_t       *cdc_rcp_pkt;
  size_t         cdc_rcp_len;
  uint8_t       *comp_buf;
  size_t         comp_len;
  uint16_t       rounds;
  uint8_t        top_codec;
  uint8_t        blk_flags;
  uint8_t        sha256_16[16];
  int            ok;
} nbz_comp_blk_t;

typedef struct {
  nbz_comp_blk_t   *blocks;
  uint32_t          count;
  volatile uint32_t next_idx;
  int               level;
  int               ultra_mode;
} nbz_comp_batch_pool_t;

static void *nbz_comp_batch_worker_fn(void *arg) {
  nbz_comp_batch_pool_t *pool = (nbz_comp_batch_pool_t *)arg;
  for (;;) {
    if (g_abort_signal) break;
    uint32_t idx = __sync_fetch_and_add(&pool->next_idx, 1U);
    if (idx >= pool->count) break;
    nbz_poll_hotkeys();

    nbz_comp_blk_t *blk = &pool->blocks[idx];
    const uint8_t *enc_in = blk->canon_buf ? blk->canon_buf : blk->raw_slice;
    size_t enc_len        = blk->canon_buf ? blk->canon_len : blk->raw_slice_len;

    uint8_t full_sha[32];
    nbz_sha256_buf(enc_in, enc_len, full_sha);
    memcpy(blk->sha256_16, full_sha, 16U);

    blk->comp_buf = nbz_compress_block_multiround(
      enc_in, enc_len, pool->level, pool->ultra_mode,
      &g_global_fast_req, &blk->rounds, &blk->top_codec, &blk->comp_len);
    blk->ok = (blk->comp_buf != NULL) ? 1 : 0;

    /* Immediately release uncompressed input slice inside the worker as soon as block finishes! */
    free(blk->raw_slice); blk->raw_slice = NULL;
    free(blk->canon_buf); blk->canon_buf = NULL;
  }
  return NULL;
}

static uint8_t *nbz_serialize_nbzi(const nbz_tar_entry_meta_t *entries, uint32_t count,
                                   size_t *raw_len_out, size_t *comp_len_out) {
  *raw_len_out = 0U; *comp_len_out = 0U;
  if (!entries || count == 0U) return NULL;
  size_t cap = (size_t)count * 1200U + 64U;
  uint8_t *raw = (uint8_t *)malloc(cap);
  if (!raw) return NULL;
  size_t op = 0U;
  for (uint32_t i = 0U; i < count; ++i) {
    const nbz_tar_entry_meta_t *e = &entries[i];
    size_t plen = strlen(e->path);
    size_t llen = strlen(e->linkname);
    if (op + 64U + plen + llen > cap) { free(raw); return NULL; }
    op += put_uvarint(raw + op, (uint64_t)e->seq_no);
    raw[op++] = (uint8_t)e->typeflag;
    op += put_uvarint(raw + op, (uint64_t)e->mode);
    op += put_uvarint(raw + op, (uint64_t)e->uid);
    op += put_uvarint(raw + op, (uint64_t)e->gid);
    op += put_uvarint(raw + op, (uint64_t)e->mtime);
    op += put_uvarint(raw + op, e->size);
    op += put_uvarint(raw + op, e->tar_offset);
    op += put_uvarint(raw + op, (uint64_t)plen);
    memcpy(raw + op, e->path, plen); op += plen;
    op += put_uvarint(raw + op, (uint64_t)llen);
    memcpy(raw + op, e->linkname, llen); op += llen;
  }
  uint8_t *comp = (uint8_t *)malloc(op + 64U);
  if (!comp) { free(raw); return NULL; }
  size_t clen = nbz_pack_subplane(raw, op, comp, op + 64U);
  free(raw);
  if (clen == 0U) { free(comp); return NULL; }
  *raw_len_out  = op;
  *comp_len_out = clen;
  return comp;
}

static int nbz_deserialize_nbzi_safe(const uint8_t *comp, size_t clen, size_t raw_len,
                                     uint32_t num_entries, nbz_tar_entry_meta_t **entries_out) {
  *entries_out = NULL;
  if (num_entries == 0U) return 1;
  if (!comp || raw_len == 0U || raw_len > 268435456U || num_entries > 4194304U) return 0;
  uint8_t *raw = (uint8_t *)malloc(raw_len);
  if (!raw) return 0;
  size_t cip = 0U;
  if (!nbz_unpack_subplane_safe(comp, clen, &cip, raw, raw_len) || cip != clen) {
    free(raw);
    return 0;
  }
  nbz_tar_entry_meta_t *arr = (nbz_tar_entry_meta_t *)calloc(num_entries, sizeof(nbz_tar_entry_meta_t));
  if (!arr) { free(raw); return 0; }
  size_t ip = 0U;
  for (uint32_t i = 0U; i < num_entries; ++i) {
    uint64_t seq = 0, mode = 0, uid = 0, gid = 0, mt = 0, sz = 0, toff = 0, plen = 0, llen = 0;
    if (!get_uvarint(raw, raw_len, &ip, &seq) || ip >= raw_len) { free(arr); free(raw); return 0; }
    arr[i].seq_no   = (uint32_t)seq;
    arr[i].typeflag = (char)raw[ip++];
    if (!get_uvarint(raw, raw_len, &ip, &mode) ||
        !get_uvarint(raw, raw_len, &ip, &uid)  ||
        !get_uvarint(raw, raw_len, &ip, &gid)  ||
        !get_uvarint(raw, raw_len, &ip, &mt)   ||
        !get_uvarint(raw, raw_len, &ip, &sz)   ||
        !get_uvarint(raw, raw_len, &ip, &toff) ||
        !get_uvarint(raw, raw_len, &ip, &plen) || plen >= sizeof(arr[i].path) || plen > raw_len - ip) {
      free(arr); free(raw); return 0;
    }
    memcpy(arr[i].path, raw + ip, (size_t)plen);
    arr[i].path[plen] = '\0';
    ip += (size_t)plen;
    if (!get_uvarint(raw, raw_len, &ip, &llen) || llen >= sizeof(arr[i].linkname) || llen > raw_len - ip) {
      free(arr); free(raw); return 0;
    }
    memcpy(arr[i].linkname, raw + ip, (size_t)llen);
    arr[i].linkname[llen] = '\0';
    ip += (size_t)llen;

    arr[i].mode       = (uint32_t)mode;
    arr[i].uid        = (uint32_t)uid;
    arr[i].gid        = (uint32_t)gid;
    arr[i].mtime      = (int64_t)mt;
    arr[i].size       = sz;
    arr[i].tar_offset = toff;
  }
  free(raw);
  if (ip != raw_len) { free(arr); return 0; }
  *entries_out = arr;
  return 1;
}

typedef struct {
  FILE              *out_fp;
  int                is_seekable;
  off_t              hdr_file_pos;
  size_t             block_size;
  int                level;
  int                ultra_mode;
  uint32_t           batch_workers;
  int                is_tar;
  int                no_meta;
  uint8_t            hdr_flags;
  uint64_t           expected_total;
  uint64_t           total_in_bytes;
  uint64_t           bytes_written;
  uint32_t           total_blocks;
  int                any_cdc_hit;
  nbz_sha256_ctx_t   stream_sha;
  nbz_cdc_ring_t     cdc_ring;
  uint8_t           *cur_slice;
  size_t             cur_slice_len;
  nbz_comp_blk_t    *batch;
  uint32_t           batch_count;
  int                failed;
} nbz_stream_encoder_t;

static void nbz_write_nbz3_hdr_buf(uint8_t ghdr[32], uint8_t flags, int level,
                                   uint64_t orig_total_bytes, uint32_t block_size, uint32_t num_blocks) {
  memset(ghdr, 0, 32U);
  write_be32(ghdr + 0U,  NBZ_MAGIC_HDR);
  ghdr[4] = (uint8_t)NBZ_FORMAT_VERSION;
  ghdr[5] = flags;
  ghdr[6] = (uint8_t)level;
  ghdr[7] = 0U;
  write_be64(ghdr + 8U,  orig_total_bytes);
  write_be32(ghdr + 16U, block_size);
  write_be32(ghdr + 20U, num_blocks);
  uint8_t hdig[32];
  nbz_sha256_buf(ghdr, 24U, hdig);
  memcpy(ghdr + 24U, hdig, 8U);
}

static int nbz_enc_init(nbz_stream_encoder_t *enc, FILE *out_fp,
                        size_t block_size, int level, int ultra_mode, int requested_threads,
                        int is_tar, int no_meta, const nbz_single_meta_t *smeta,
                        uint64_t expected_total) {
  memset(enc, 0, sizeof(*enc));
  enc->out_fp         = out_fp;
  enc->block_size     = block_size;
  enc->level          = level;
  enc->ultra_mode     = ultra_mode;
  enc->is_tar         = is_tar;
  enc->no_meta        = no_meta;
  enc->expected_total = expected_total;
  nbz_sha256_init(&enc->stream_sha);

  size_t cdc_cap = nbz_default_cdc_ring_bytes();
  if (!nbz_cdc_ring_init(&enc->cdc_ring, cdc_cap, 1)) return 0;

  enc->batch_workers = nbz_compute_batch_workers(block_size, requested_threads, 0, cdc_cap);
  if (g_opt_verbose && !g_opt_quiet && requested_threads > 1 &&
      enc->batch_workers < (uint32_t)requested_threads) {
    char bs_s[32];
    format_bytes((uint64_t)block_size, bs_s, sizeof(bs_s));
    fprintf(stderr, "[neobyter] RAM guard: throttling to %u concurrent %s block worker(s) to prevent OOM.\n",
            enc->batch_workers, bs_s);
  }

  enc->batch = (nbz_comp_blk_t *)calloc(enc->batch_workers, sizeof(nbz_comp_blk_t));
  if (!enc->batch) {
    nbz_cdc_ring_free(&enc->cdc_ring);
    return 0;
  }

  enc->hdr_flags = (uint8_t)(NBZ_FLAG_HAS_CHECKSUM | NBZ_FLAG_HAS_CDC |
                             (is_tar     ? NBZ_FLAG_IS_TAR      : 0U) |
                             (ultra_mode ? NBZ_FLAG_ULTRA_MODE  : 0U) |
                             (no_meta    ? NBZ_FLAG_NO_METADATA : 0U));

  off_t pos = ftello(out_fp);
  if (pos >= 0 && fseeko(out_fp, pos, SEEK_SET) == 0) {
    enc->is_seekable  = 1;
    enc->hdr_file_pos = pos;
  }

  /* Write streaming NBZ3 header immediately (UINT64_MAX/0xFFFFFFFFU until finalized) */
  uint8_t ghdr[32];
  nbz_write_nbz3_hdr_buf(ghdr, enc->hdr_flags, level, UINT64_MAX, (uint32_t)block_size, 0xFFFFFFFFU);
  if (!fwrite_full(ghdr, 32U, out_fp)) {
    free(enc->batch);
    nbz_cdc_ring_free(&enc->cdc_ring);
    return 0;
  }
  enc->bytes_written += 32ULL;

  if (!is_tar && !no_meta && smeta && smeta->present) {
    size_t nlen = strlen(smeta->name);
    if (nlen > 255U) nlen = 255U;
    uint32_t mlen = (uint32_t)(22U + nlen);
    uint8_t mframe[320];
    write_be32(mframe + 0U, NBZ_MAGIC_META);
    write_be32(mframe + 4U, mlen);
    write_be32(mframe + 8U, smeta->mode);
    write_be32(mframe + 12U, smeta->uid);
    write_be32(mframe + 16U, smeta->gid);
    write_be64(mframe + 20U, (uint64_t)smeta->mtime);
    write_be16(mframe + 28U, (uint16_t)nlen);
    memcpy(mframe + 30U, smeta->name, nlen);
    uint8_t mdig[32];
    nbz_sha256_buf(mframe, 8U + mlen, mdig);
    memcpy(mframe + 8U + mlen, mdig, 8U);
    if (!fwrite_full(mframe, 16U + mlen, out_fp)) {
      free(enc->batch);
      nbz_cdc_ring_free(&enc->cdc_ring);
      return 0;
    }
    enc->bytes_written += 16ULL + mlen;
  }
  return 1;
}

static void nbz_enc_free_batch_items(nbz_stream_encoder_t *enc) {
  if (!enc->batch) return;
  for (uint32_t i = 0U; i < enc->batch_count; ++i) {
    free(enc->batch[i].raw_slice);   enc->batch[i].raw_slice   = NULL;
    free(enc->batch[i].canon_buf);   enc->batch[i].canon_buf   = NULL;
    free(enc->batch[i].cdc_rcp_pkt); enc->batch[i].cdc_rcp_pkt = NULL;
    free(enc->batch[i].comp_buf);    enc->batch[i].comp_buf    = NULL;
  }
  enc->batch_count = 0U;
}

static int nbz_enc_flush_batch(nbz_stream_encoder_t *enc) {
  if (enc->failed) return 0;
  if (enc->batch_count == 0U) return 1;

  nbz_comp_batch_pool_t pool;
  memset(&pool, 0, sizeof(pool));
  pool.blocks     = enc->batch;
  pool.count      = enc->batch_count;
  pool.level      = enc->level;
  pool.ultra_mode = enc->ultra_mode;

  uint32_t nw = (enc->batch_workers < enc->batch_count) ? enc->batch_workers : enc->batch_count;
  if (nw <= 1U) {
    nbz_comp_batch_worker_fn(&pool);
  } else {
    pthread_t *tids = (pthread_t *)calloc(nw, sizeof(pthread_t));
    if (!tids) {
      enc->failed = 1;
      nbz_enc_free_batch_items(enc);
      return 0;
    }
    for (uint32_t t = 0U; t < nw; ++t) pthread_create(&tids[t], NULL, nbz_comp_batch_worker_fn, &pool);
    for (uint32_t t = 0U; t < nw; ++t) pthread_join(tids[t], NULL);
    free(tids);
  }

  for (uint32_t i = 0U; i < enc->batch_count; ++i) {
    nbz_comp_blk_t *blk = &enc->batch[i];
    if (!blk->ok) {
      enc->failed = 1;
      nbz_enc_free_batch_items(enc);
      return 0;
    }
    size_t enc_orig_len = (blk->blk_flags & NBZ_BLK_FLAG_CDC) ? blk->canon_len : blk->raw_slice_len;
    uint8_t bhdr[36];
    write_be32(bhdr + 0U,  NBZ_MAGIC_BLK3);
    write_be32(bhdr + 4U,  blk->block_idx);
    write_be32(bhdr + 8U,  (uint32_t)enc_orig_len);
    write_be32(bhdr + 12U, (uint32_t)blk->comp_len);
    write_be16(bhdr + 16U, blk->rounds);
    bhdr[18] = blk->top_codec;
    bhdr[19] = blk->blk_flags;
    memcpy(bhdr + 20U, blk->sha256_16, 16U);

    if (!fwrite_full(bhdr, 36U, enc->out_fp)) {
      enc->failed = 1;
      nbz_enc_free_batch_items(enc);
      return 0;
    }
    enc->bytes_written += 36ULL;

    if (blk->blk_flags & NBZ_BLK_FLAG_CDC) {
      uint8_t csub[12];
      uint8_t rdig[32];
      nbz_sha256_buf(blk->cdc_rcp_pkt, blk->cdc_rcp_len, rdig);
      write_be32(csub + 0U, (uint32_t)blk->raw_slice_len);
      write_be32(csub + 4U, (uint32_t)blk->cdc_rcp_len);
      memcpy(csub + 8U, rdig, 4U);
      if (!fwrite_full(csub, 12U, enc->out_fp) ||
          !fwrite_full(blk->cdc_rcp_pkt, blk->cdc_rcp_len, enc->out_fp)) {
        enc->failed = 1;
        nbz_enc_free_batch_items(enc);
        return 0;
      }
      enc->bytes_written += 12ULL + (uint64_t)blk->cdc_rcp_len;
    }

    if (blk->comp_len > 0U && !fwrite_full(blk->comp_buf, blk->comp_len, enc->out_fp)) {
      enc->failed = 1;
      nbz_enc_free_batch_items(enc);
      return 0;
    }
    enc->bytes_written += (uint64_t)blk->comp_len;

    if (g_opt_verbose && !g_opt_quiet) {
      char r_s[32], c_s[32];
      format_bytes((uint64_t)blk->raw_slice_len, r_s, sizeof(r_s));
      format_bytes((uint64_t)blk->comp_len + ((blk->blk_flags & NBZ_BLK_FLAG_CDC) ? (12ULL + blk->cdc_rcp_len) : 0ULL),
                   c_s, sizeof(c_s));
      double bpct = (blk->raw_slice_len > 0U)
                    ? (100.0 * (double)blk->comp_len / (double)blk->raw_slice_len)
                    : 100.0;
      fprintf(stderr, "\r\033[2K  [block %-4u] %s -> %s (%.1f%%) | rounds=%u | codec=%s%s\n",
              blk->block_idx, r_s, c_s, bpct, blk->rounds,
              (blk->rounds == 0U) ? "raw-stored" : nbz_codec_name(blk->top_codec),
              (blk->blk_flags & NBZ_BLK_FLAG_CDC) ? "+cdc" : "");
    }

    free(blk->cdc_rcp_pkt); blk->cdc_rcp_pkt = NULL;
    free(blk->comp_buf);    blk->comp_buf    = NULL;
  }

  enc->batch_count = 0U;
  nbz_print_stream_progress(enc->ultra_mode ? "compressing (ultra)" : "compressing (sha256)",
                            enc->total_in_bytes, enc->expected_total,
                            enc->bytes_written, enc->total_blocks);
  return 1;
}

static int nbz_enc_stage_current_slice(nbz_stream_encoder_t *enc) {
  if (enc->cur_slice_len == 0U) return 1;

  nbz_comp_blk_t *blk = &enc->batch[enc->batch_count];
  memset(blk, 0, sizeof(*blk));
  blk->block_idx     = enc->total_blocks++;
  blk->raw_slice     = enc->cur_slice;
  blk->raw_slice_len = enc->cur_slice_len;
  enc->cur_slice     = NULL;
  enc->cur_slice_len = 0U;

  uint8_t *canon = NULL, *rcp = NULL;
  size_t canon_len = 0U, rcp_len = 0U;
  if (nbz_cdc_dedup_slice(&enc->cdc_ring, blk->raw_slice, blk->raw_slice_len,
                          &canon, &canon_len, &rcp, &rcp_len)) {
    /* Free raw_slice right now since canon replaces it before worker compression! */
    free(blk->raw_slice);
    blk->raw_slice   = NULL;
    blk->canon_buf   = canon;
    blk->canon_len   = canon_len;
    blk->cdc_rcp_pkt = rcp;
    blk->cdc_rcp_len = rcp_len;
    blk->blk_flags   = NBZ_BLK_FLAG_CDC;
    enc->any_cdc_hit = 1;
  }

  enc->batch_count++;
  if (enc->batch_count >= enc->batch_workers) {
    return nbz_enc_flush_batch(enc);
  }
  return 1;
}

static int nbz_enc_write(nbz_stream_encoder_t *enc, const void *data, size_t len) {
  if (enc->failed) return 0;
  if (len == 0U) return 1;
  const uint8_t *src = (const uint8_t *)data;
  nbz_sha256_update(&enc->stream_sha, src, len);
  enc->total_in_bytes += (uint64_t)len;

  size_t off = 0U;
  while (off < len) {
    if (!enc->cur_slice) {
      enc->cur_slice = (uint8_t *)malloc(enc->block_size);
      if (!enc->cur_slice) { enc->failed = 1; return 0; }
      enc->cur_slice_len = 0U;
    }
    size_t space = enc->block_size - enc->cur_slice_len;
    size_t take  = (len - off < space) ? (len - off) : space;
    memcpy(enc->cur_slice + enc->cur_slice_len, src + off, take);
    enc->cur_slice_len += take;
    off += take;

    if (enc->cur_slice_len == enc->block_size) {
      /* Cut slice at the last natural Gear CDC boundary so chunks never Tear across blocks! */
      size_t cut = 0U;
      while (cut < enc->cur_slice_len) {
        size_t cl = nbz_cdc_next_chunk_len(enc->cur_slice + cut, enc->cur_slice_len - cut);
        if (cut + cl == enc->cur_slice_len && cut >= (enc->block_size / 2U)) break;
        cut += cl;
      }
      if (cut > 0U && cut < enc->cur_slice_len) {
        size_t rem_tail = enc->cur_slice_len - cut;
        uint8_t *next_sl = (uint8_t *)malloc(enc->block_size);
        if (next_sl) {
          memcpy(next_sl, enc->cur_slice + cut, rem_tail);
          enc->cur_slice_len = cut;
          if (!nbz_enc_stage_current_slice(enc)) { free(next_sl); return 0; }
          enc->cur_slice     = next_sl;
          enc->cur_slice_len = rem_tail;
          continue;
        }
      }
      if (!nbz_enc_stage_current_slice(enc)) return 0;
    }
  }
  return 1;
}

static void nbz_enc_abort(nbz_stream_encoder_t *enc) {
  free(enc->cur_slice); enc->cur_slice = NULL;
  nbz_enc_free_batch_items(enc);
  free(enc->batch); enc->batch = NULL;
  nbz_cdc_ring_free(&enc->cdc_ring);
}

static int nbz_enc_finish(nbz_stream_encoder_t *enc,
                          const nbz_tar_entry_meta_t *tar_idx, uint32_t tar_idx_cnt,
                          uint64_t *bytes_written_out) {
  if (enc->cur_slice_len > 0U) {
    if (!nbz_enc_stage_current_slice(enc)) { nbz_enc_abort(enc); return 0; }
  } else {
    free(enc->cur_slice); enc->cur_slice = NULL;
  }
  if (!nbz_enc_flush_batch(enc)) { nbz_enc_abort(enc); return 0; }

  if (enc->is_tar && tar_idx && tar_idx_cnt > 0U) {
    size_t idx_raw_len = 0U, idx_comp_len = 0U;
    uint8_t *idx_comp = nbz_serialize_nbzi(tar_idx, tar_idx_cnt, &idx_raw_len, &idx_comp_len);
    if (idx_comp) {
      uint8_t ihdr[32];
      write_be32(ihdr + 0U,  NBZ_MAGIC_NBZI);
      write_be32(ihdr + 4U,  (uint32_t)idx_comp_len);
      write_be32(ihdr + 8U,  (uint32_t)idx_raw_len);
      write_be32(ihdr + 12U, tar_idx_cnt);
      uint8_t idig[32];
      nbz_sha256_buf(idx_comp, idx_comp_len, idig);
      memcpy(ihdr + 16U, idig, 16U);
      int ok = fwrite_full(ihdr, 32U, enc->out_fp) && fwrite_full(idx_comp, idx_comp_len, enc->out_fp);
      free(idx_comp);
      if (!ok) { nbz_enc_abort(enc); return 0; }
      enc->bytes_written += 32ULL + (uint64_t)idx_comp_len;
    }
  }

  uint8_t sdig[32];
  nbz_sha256_final(&enc->stream_sha, sdig);
  uint8_t endf[24];
  write_be32(endf + 0U, NBZ_MAGIC_END3);
  write_be32(endf + 4U, enc->total_blocks);
  write_be64(endf + 8U, enc->total_in_bytes);
  memcpy(endf + 16U, sdig, 8U);
  if (!fwrite_full(endf, 24U, enc->out_fp)) { nbz_enc_abort(enc); return 0; }
  enc->bytes_written += 24ULL;

  /* Patch exact finalized orig_total_bytes & num_blocks into 32-byte NBZ3 header on seekable files */
  if (enc->is_seekable) {
    if (fseeko(enc->out_fp, enc->hdr_file_pos, SEEK_SET) == 0) {
      uint8_t ghdr[32];
      nbz_write_nbz3_hdr_buf(ghdr, enc->hdr_flags, enc->level,
                             enc->total_in_bytes, (uint32_t)enc->block_size, enc->total_blocks);
      (void)fwrite_full(ghdr, 32U, enc->out_fp);
      (void)fseeko(enc->out_fp, 0, SEEK_END);
    }
  }

  if (!g_opt_quiet && isatty(STDERR_FILENO)) {
    char in_s[32], out_s[32];
    format_bytes(enc->total_in_bytes, in_s,  sizeof(in_s));
    format_bytes(enc->bytes_written,  out_s, sizeof(out_s));
    double pct = (enc->total_in_bytes > 0ULL)
                 ? (100.0 * (double)enc->bytes_written / (double)enc->total_in_bytes)
                 : 100.0;
    fprintf(stderr, "\r\033[2K[100.0%%] done | %s -> %s (%.2f%%)%s\n",
            in_s, out_s, pct, enc->any_cdc_hit ? " [CDC dedup active]" : "");
  }

  if (bytes_written_out) *bytes_written_out = enc->bytes_written;
  nbz_enc_abort(enc);
  return 1;
}

/* ---------------- Parallel Bounded-Memory Streaming NBZ3 Decoder ---------------- */

typedef struct {
  uint32_t  block_idx;
  uint32_t  canon_orig_len;
  uint32_t  raw_slice_len;
  uint32_t  comp_len;
  uint16_t  rounds;
  uint8_t   top_codec;
  uint8_t   blk_flags;
  uint8_t   sha256_16[16];
  uint8_t  *cdc_rcp_pkt;
  uint32_t  cdc_rcp_len;
  uint8_t  *comp_buf;
  uint8_t  *dec_canon_buf;
  int       verify_checksum;
  int       ok;
} nbz_dec_blk_t;

typedef struct {
  nbz_dec_blk_t    *blocks;
  uint32_t          count;
  volatile uint32_t next_idx;
  volatile int      any_failed;
} nbz_dec_batch_pool_t;

static void *nbz_dec_batch_worker_fn(void *arg) {
  nbz_dec_batch_pool_t *pool = (nbz_dec_batch_pool_t *)arg;
  for (;;) {
    if (g_abort_signal || pool->any_failed) break;
    uint32_t idx = __sync_fetch_and_add(&pool->next_idx, 1U);
    if (idx >= pool->count) break;

    nbz_dec_blk_t *blk = &pool->blocks[idx];
    uint8_t *dec = nbz_decompress_block_multiround_safe(
      blk->comp_buf, blk->comp_len, blk->canon_orig_len, blk->rounds);
    free(blk->comp_buf);
    blk->comp_buf = NULL;
    if (!dec) {
      blk->ok = 0;
      pool->any_failed = 1;
      break;
    }
    if (blk->verify_checksum) {
      uint8_t dig[32];
      nbz_sha256_buf(dec, blk->canon_orig_len, dig);
      if (memcmp(dig, blk->sha256_16, 16U) != 0) {
        free(dec);
        blk->ok = 0;
        pool->any_failed = 1;
        break;
      }
    }
    blk->dec_canon_buf = dec;
    blk->ok = 1;
  }
  return NULL;
}

typedef struct {
  uint8_t               flags;
  uint8_t               level;
  uint64_t              orig_total_bytes;
  uint32_t              block_size;
  uint32_t              num_blocks;
  nbz_single_meta_t     smeta;
  nbz_tar_entry_meta_t *tar_index;
  uint32_t              tar_index_cnt;
  nbz_dec_blk_t        *blk_meta_list; /* Populated only when decode_payload == 0 (-l -v) */
} nbz_archive_info_t;

static void nbz_free_archive_info(nbz_archive_info_t *info) {
  if (!info) return;
  free(info->tar_index);     info->tar_index     = NULL;
  free(info->blk_meta_list); info->blk_meta_list = NULL;
}

typedef int (*nbz_stream_sink_fn)(const uint8_t *data, size_t len, void *ctx);

static void nbz_free_dec_batch(nbz_dec_blk_t *batch, uint32_t cnt) {
  if (!batch) return;
  for (uint32_t i = 0U; i < cnt; ++i) {
    free(batch[i].cdc_rcp_pkt);   batch[i].cdc_rcp_pkt   = NULL;
    free(batch[i].comp_buf);      batch[i].comp_buf      = NULL;
    free(batch[i].dec_canon_buf); batch[i].dec_canon_buf = NULL;
  }
}

static int nbz_flush_dec_batch(nbz_dec_blk_t *batch, uint32_t cnt, uint32_t nw,
                               int archive_has_cdc, nbz_cdc_ring_t *cdc_ring,
                               nbz_sha256_ctx_t *stream_sha, uint64_t *decoded_bytes_io,
                               nbz_stream_sink_fn sink_cb, void *sink_ctx,
                               const char *in_label) {
  if (cnt == 0U) return 1;
  nbz_dec_batch_pool_t dpool;
  memset(&dpool, 0, sizeof(dpool));
  dpool.blocks = batch;
  dpool.count  = cnt;

  uint32_t use_w = (nw < cnt) ? nw : cnt;
  if (use_w <= 1U) {
    nbz_dec_batch_worker_fn(&dpool);
  } else {
    pthread_t *tids = (pthread_t *)calloc(use_w, sizeof(pthread_t));
    if (!tids) return 0;
    for (uint32_t t = 0U; t < use_w; ++t) pthread_create(&tids[t], NULL, nbz_dec_batch_worker_fn, &dpool);
    for (uint32_t t = 0U; t < use_w; ++t) pthread_join(tids[t], NULL);
    free(tids);
  }

  for (uint32_t i = 0U; i < cnt; ++i) {
    nbz_dec_blk_t *blk = &batch[i];
    if (!blk->ok || !blk->dec_canon_buf) {
      if (g_opt_quiet < 2) {
        fprintf(stderr, "[neobyter] error: block %u decompression or SHA-256 checksum failed in '%s'.\n",
                blk->block_idx, in_label);
      }
      return 0;
    }

    uint8_t *restored = NULL;
    const uint8_t *emit_ptr = blk->dec_canon_buf;
    size_t emit_len = blk->canon_orig_len;

    if (blk->blk_flags & NBZ_BLK_FLAG_CDC) {
      restored = nbz_cdc_restore_slice_safe(cdc_ring, blk->dec_canon_buf, blk->canon_orig_len,
                                            blk->cdc_rcp_pkt, blk->cdc_rcp_len, blk->raw_slice_len);
      free(blk->dec_canon_buf); blk->dec_canon_buf = NULL;
      free(blk->cdc_rcp_pkt);   blk->cdc_rcp_pkt   = NULL;
      if (!restored) {
        fprintf(stderr, "[neobyter] error: corrupted CDC recipe in block %u of '%s'.\n",
                blk->block_idx, in_label);
        return 0;
      }
      emit_ptr = restored;
      emit_len = blk->raw_slice_len;
    } else if (archive_has_cdc && emit_len > 0U) {
      nbz_cdc_ring_ingest_span(cdc_ring, emit_ptr, emit_len);
    }

    if (emit_len > 0U) {
      nbz_sha256_update(stream_sha, emit_ptr, emit_len);
      *decoded_bytes_io += (uint64_t)emit_len;
      if (sink_cb && !sink_cb(emit_ptr, emit_len, sink_ctx)) {
        free(restored);
        free(blk->dec_canon_buf); blk->dec_canon_buf = NULL;
        return 0;
      }
    }

    free(restored);
    free(blk->dec_canon_buf); blk->dec_canon_buf = NULL;
  }
  return 1;
}

static int nbz_stream_decode_nbz3_ex(FILE *in_fp, const char *in_label,
                                     const uint8_t *opt_pre_hdr32,
                                     int decode_payload, int verify_checksum,
                                     int requested_threads,
                                     nbz_stream_sink_fn sink_cb, void *sink_ctx,
                                     nbz_archive_info_t *info_out) {
  memset(info_out, 0, sizeof(*info_out));
  uint8_t ghdr[32];
  if (opt_pre_hdr32) {
    memcpy(ghdr, opt_pre_hdr32, 32U);
  } else if (fread_full(ghdr, 32U, in_fp) != 32U) {
    if (g_opt_quiet < 2) {
      fprintf(stderr, "[neobyter] error: '%s' is empty or truncated (< 32-byte NBZ3 header).\n", in_label);
    }
    return 0;
  }
  if (read_be32(ghdr) != NBZ_MAGIC_HDR || ghdr[4] != NBZ_FORMAT_VERSION) {
    fprintf(stderr, "[neobyter] error: '%s' is not a valid NBZ3 v%u archive.\n", in_label, NBZ_FORMAT_VERSION);
    return 0;
  }
  uint8_t hdig[32];
  nbz_sha256_buf(ghdr, 24U, hdig);
  if (memcmp(hdig, ghdr + 24U, 8U) != 0) {
    fprintf(stderr, "[neobyter] error: '%s' has a corrupted NBZ3 header checksum.\n", in_label);
    return 0;
  }

  info_out->flags            = ghdr[5];
  info_out->level            = ghdr[6];
  info_out->orig_total_bytes = read_be64(ghdr + 8U);
  info_out->block_size       = read_be32(ghdr + 16U);
  info_out->num_blocks       = read_be32(ghdr + 20U);

  int hdr_streamed = (info_out->orig_total_bytes == UINT64_MAX && info_out->num_blocks == 0xFFFFFFFFU) ? 1 : 0;
  if (info_out->block_size < 1024U || info_out->block_size > NBZ_MAX_BLOCK_SIZE ||
      (!hdr_streamed && info_out->num_blocks > (1U << 24U))) {
    fprintf(stderr, "[neobyter] error: '%s' header parameters out of valid range.\n", in_label);
    return 0;
  }

  int archive_has_cdc = ((info_out->flags & NBZ_FLAG_HAS_CDC) != 0U) ? 1 : 0;
  nbz_cdc_ring_t cdc_ring;
  memset(&cdc_ring, 0, sizeof(cdc_ring));
  size_t cdc_cap = 0U;
  if (decode_payload && archive_has_cdc) {
    /* Decoder uses 32 MiB max ring cap so any archive created on any machine decodes cleanly */
    cdc_cap = 32U * 1024U * 1024U;
    if (!nbz_cdc_ring_init(&cdc_ring, cdc_cap, 0)) return 0;
  }

  uint32_t batch_workers = decode_payload
                           ? nbz_compute_batch_workers(info_out->block_size, requested_threads, 1, cdc_cap)
                           : 1U;
  nbz_dec_blk_t *batch = decode_payload
                         ? (nbz_dec_blk_t *)calloc(batch_workers, sizeof(nbz_dec_blk_t))
                         : NULL;
  if (decode_payload && !batch) {
    nbz_cdc_ring_free(&cdc_ring);
    return 0;
  }

  uint32_t batch_cnt = 0U;
  uint32_t meta_cap  = 0U;
  uint32_t blocks_seen = 0U;
  uint64_t decoded_bytes = 0ULL;
  uint64_t listed_bytes  = 0ULL;
  int      saw_end3 = 0;
  uint8_t  end_sha8[8] = {0};
  nbz_sha256_ctx_t stream_sha;
  nbz_sha256_init(&stream_sha);

  while (!saw_end3) {
    uint8_t tag_buf[4];
    if (fread_full(tag_buf, 4U, in_fp) != 4U) {
      fprintf(stderr, "[neobyter] error: unexpected EOF in '%s' (missing END3 trailer — archive is truncated).\n", in_label);
      goto fail_clean;
    }
    uint32_t tag = read_be32(tag_buf);

    if (tag == NBZ_MAGIC_META) {
      uint8_t ml_b[4];
      if (fread_full(ml_b, 4U, in_fp) != 4U) goto trunc_err;
      uint32_t mlen = read_be32(ml_b);
      if (mlen < 22U || mlen > 300U) goto corrupt_err;
      uint8_t mframe[320];
      write_be32(mframe, tag);
      write_be32(mframe + 4U, mlen);
      if (fread_full(mframe + 8U, mlen + 8U, in_fp) != mlen + 8U) goto trunc_err;
      uint8_t mdig[32];
      nbz_sha256_buf(mframe, 8U + mlen, mdig);
      if (verify_checksum && memcmp(mdig, mframe + 8U + mlen, 8U) != 0) goto corrupt_err;
      uint16_t nlen = read_be16(mframe + 28U);
      if (22U + (uint32_t)nlen != mlen) goto corrupt_err;
      info_out->smeta.mode  = read_be32(mframe + 8U);
      info_out->smeta.uid   = read_be32(mframe + 12U);
      info_out->smeta.gid   = read_be32(mframe + 16U);
      info_out->smeta.mtime = (int64_t)read_be64(mframe + 20U);
      memcpy(info_out->smeta.name, mframe + 30U, nlen);
      info_out->smeta.name[nlen] = '\0';
      info_out->smeta.present = 1;
    } else if (tag == NBZ_MAGIC_BLK3) {
      uint8_t rest[32];
      if (fread_full(rest, 32U, in_fp) != 32U) goto trunc_err;
      uint32_t bidx   = read_be32(rest + 0U);
      uint32_t olen   = read_be32(rest + 4U);
      uint32_t clen   = read_be32(rest + 8U);
      uint16_t rounds = read_be16(rest + 12U);
      uint8_t  tcodec = rest[14];
      uint8_t  bflags = rest[15];
      if (bidx != blocks_seen || (!hdr_streamed && bidx >= info_out->num_blocks) ||
          olen > info_out->block_size || clen > info_out->block_size + 4096U) {
        goto corrupt_err;
      }

      uint32_t raw_slen = olen;
      uint32_t rcp_len  = 0U;
      uint8_t *rcp_pkt  = NULL;
      if (bflags & NBZ_BLK_FLAG_CDC) {
        if (!archive_has_cdc) goto corrupt_err;
        uint8_t csub[12];
        if (fread_full(csub, 12U, in_fp) != 12U) goto trunc_err;
        raw_slen = read_be32(csub + 0U);
        rcp_len  = read_be32(csub + 4U);
        if (raw_slen > info_out->block_size || rcp_len == 0U || rcp_len > info_out->block_size) {
          goto corrupt_err;
        }
        if (decode_payload) {
          rcp_pkt = (uint8_t *)malloc(rcp_len);
          if (!rcp_pkt) goto trunc_err;
          if (fread_full(rcp_pkt, rcp_len, in_fp) != rcp_len) { free(rcp_pkt); goto trunc_err; }
          if (verify_checksum) {
            uint8_t rdig[32];
            nbz_sha256_buf(rcp_pkt, rcp_len, rdig);
            if (memcmp(rdig, csub + 8U, 4U) != 0) { free(rcp_pkt); goto corrupt_err; }
          }
        } else {
          if (!fskip_bytes(in_fp, rcp_len)) goto trunc_err;
        }
      }

      if (decode_payload) {
        nbz_dec_blk_t *bi = &batch[batch_cnt];
        memset(bi, 0, sizeof(*bi));
        bi->block_idx       = bidx;
        bi->canon_orig_len  = olen;
        bi->raw_slice_len   = raw_slen;
        bi->comp_len        = clen;
        bi->rounds          = rounds;
        bi->top_codec       = tcodec;
        bi->blk_flags       = bflags;
        memcpy(bi->sha256_16, rest + 16U, 16U);
        bi->cdc_rcp_pkt     = rcp_pkt;
        bi->cdc_rcp_len     = rcp_len;
        bi->verify_checksum = (verify_checksum && (info_out->flags & NBZ_FLAG_HAS_CHECKSUM)) ? 1 : 0;
        bi->comp_buf        = (uint8_t *)malloc(clen > 0U ? clen : 1U);
        if (!bi->comp_buf) { free(rcp_pkt); goto trunc_err; }
        if (clen > 0U && fread_full(bi->comp_buf, clen, in_fp) != clen) {
          free(rcp_pkt); free(bi->comp_buf); bi->comp_buf = NULL;
          goto trunc_err;
        }
        batch_cnt++;
        if (batch_cnt >= batch_workers) {
          if (!nbz_flush_dec_batch(batch, batch_cnt, batch_workers, archive_has_cdc, &cdc_ring,
                                   &stream_sha, &decoded_bytes, sink_cb, sink_ctx, in_label)) {
            goto fail_clean;
          }
          batch_cnt = 0U;
        }
      } else {
        if (!fskip_bytes(in_fp, clen)) goto trunc_err;
        if (g_opt_verbose) {
          if (blocks_seen >= meta_cap) {
            uint32_t nc = (meta_cap == 0U) ? 64U : (meta_cap * 2U);
            nbz_dec_blk_t *nm = (nbz_dec_blk_t *)realloc(info_out->blk_meta_list, (size_t)nc * sizeof(nbz_dec_blk_t));
            if (nm) { info_out->blk_meta_list = nm; meta_cap = nc; }
          }
          if (blocks_seen < meta_cap) {
            nbz_dec_blk_t *m = &info_out->blk_meta_list[blocks_seen];
            memset(m, 0, sizeof(*m));
            m->block_idx     = bidx;
            m->raw_slice_len = raw_slen;
            m->comp_len      = clen;
            m->rounds        = rounds;
            m->top_codec     = tcodec;
            m->blk_flags     = bflags;
          }
        }
      }
      listed_bytes += (uint64_t)raw_slen;
      blocks_seen++;
    } else if (tag == NBZ_MAGIC_NBZI) {
      if (decode_payload && batch_cnt > 0U) {
        if (!nbz_flush_dec_batch(batch, batch_cnt, batch_workers, archive_has_cdc, &cdc_ring,
                                 &stream_sha, &decoded_bytes, sink_cb, sink_ctx, in_label)) {
          goto fail_clean;
        }
        batch_cnt = 0U;
      }
      uint8_t rest[28];
      if (fread_full(rest, 28U, in_fp) != 28U) goto trunc_err;
      uint32_t iclen = read_be32(rest + 0U);
      uint32_t irlen = read_be32(rest + 4U);
      uint32_t icnt  = read_be32(rest + 8U);
      if (iclen == 0U || iclen > 67108864U) goto corrupt_err;
      uint8_t *icbuf = (uint8_t *)malloc(iclen);
      if (!icbuf) goto trunc_err;
      if (fread_full(icbuf, iclen, in_fp) != iclen) { free(icbuf); goto trunc_err; }
      uint8_t idig[32];
      nbz_sha256_buf(icbuf, iclen, idig);
      if (verify_checksum && memcmp(idig, rest + 12U, 16U) != 0) { free(icbuf); goto corrupt_err; }
      free(info_out->tar_index);
      if (!nbz_deserialize_nbzi_safe(icbuf, iclen, irlen, icnt, &info_out->tar_index)) {
        free(icbuf);
        goto corrupt_err;
      }
      info_out->tar_index_cnt = icnt;
      free(icbuf);
    } else if (tag == NBZ_MAGIC_END3) {
      if (decode_payload && batch_cnt > 0U) {
        if (!nbz_flush_dec_batch(batch, batch_cnt, batch_workers, archive_has_cdc, &cdc_ring,
                                 &stream_sha, &decoded_bytes, sink_cb, sink_ctx, in_label)) {
          goto fail_clean;
        }
        batch_cnt = 0U;
      }
      uint8_t rest[20];
      if (fread_full(rest, 20U, in_fp) != 20U) goto trunc_err;
      uint32_t end_blks  = read_be32(rest + 0U);
      uint64_t end_bytes = read_be64(rest + 4U);
      memcpy(end_sha8, rest + 12U, 8U);
      if (end_blks != blocks_seen || end_bytes != listed_bytes) goto corrupt_err;
      if (!hdr_streamed && (end_blks != info_out->num_blocks || end_bytes != info_out->orig_total_bytes)) {
        goto corrupt_err;
      }
      info_out->num_blocks       = end_blks;
      info_out->orig_total_bytes = end_bytes;
      saw_end3 = 1;
    } else {
      goto corrupt_err;
    }
  }

  if (decode_payload) {
    if (decoded_bytes != info_out->orig_total_bytes) goto corrupt_err;
    if (verify_checksum) {
      uint8_t sdig[32];
      nbz_sha256_final(&stream_sha, sdig);
      if (memcmp(sdig, end_sha8, 8U) != 0) {
        fprintf(stderr, "[neobyter] error: end-to-end stream SHA-256 mismatch in '%s'.\n", in_label);
        goto fail_clean;
      }
    }
  }

  nbz_free_dec_batch(batch, batch_cnt);
  free(batch);
  nbz_cdc_ring_free(&cdc_ring);
  return 1;

trunc_err:
  fprintf(stderr, "[neobyter] error: truncated or unreadable archive '%s'.\n", in_label);
  goto fail_clean;

corrupt_err:
  if (g_opt_quiet < 2) {
    fprintf(stderr, "[neobyter] error: corrupted frame or checksum mismatch in '%s'.\n", in_label);
  }

fail_clean:
  nbz_free_dec_batch(batch, batch_cnt);
  free(batch);
  nbz_cdc_ring_free(&cdc_ring);
  nbz_free_archive_info(info_out);
  return 0;
}

static int nbz_stream_decode_nbz3(FILE *in_fp, const char *in_label,
                                  int decode_payload, int verify_checksum,
                                  int requested_threads,
                                  nbz_stream_sink_fn sink_cb, void *sink_ctx,
                                  nbz_archive_info_t *info_out) {
  return nbz_stream_decode_nbz3_ex(in_fp, in_label, NULL, decode_payload,
                                   verify_checksum, requested_threads,
                                   sink_cb, sink_ctx, info_out);
}

/* ============================================================================
 * 10. Streaming Sinks (Single-File, USTAR/PAX Tar Extractor/Filter) & Self-Test
 * ============================================================================ */

typedef struct {
  FILE    *ofp;
  int      dry_run;
  int      has_range;
  uint64_t range_off;
  uint64_t range_len;
  uint64_t cur_off;
} nbz_single_extract_sink_t;

static int nbz_single_extract_sink_cb(const uint8_t *data, size_t len, void *ctx) {
  nbz_single_extract_sink_t *s = (nbz_single_extract_sink_t *)ctx;
  if (s->dry_run || !s->ofp || len == 0U) {
    s->cur_off += (uint64_t)len;
    return 1;
  }
  const uint8_t *wptr = data;
  size_t wlen = len;
  if (s->has_range) {
    uint64_t r_start = s->range_off;
    uint64_t r_end   = (UINT64_MAX - s->range_len < s->range_off) ? UINT64_MAX : (s->range_off + s->range_len);
    uint64_t b_start = s->cur_off;
    uint64_t b_end   = s->cur_off + (uint64_t)len;
    s->cur_off = b_end;
    if (b_end <= r_start || b_start >= r_end) return 1;
    uint64_t lo = (r_start > b_start) ? (r_start - b_start) : 0ULL;
    uint64_t hi = (r_end < b_end) ? (r_end - b_start) : (uint64_t)len;
    wptr = data + (size_t)lo;
    wlen = (size_t)(hi - lo);
  } else {
    s->cur_off += (uint64_t)len;
  }
  return (wlen == 0U) ? 1 : fwrite_full(wptr, wlen, s->ofp);
}

/* Streaming USTAR/PAX Tar State Machine (handles Extract, Test Validation, Append-Copy & --remove!) */
typedef enum {
  NBZ_TS_HEADER = 0,
  NBZ_TS_META_DATA,
  NBZ_TS_FILE_DATA,
  NBZ_TS_PAD,
  NBZ_TS_EOF_DRAIN
} nbz_tar_sink_state_t;

typedef struct {
  char     path[1024];
  uint32_t mode;
  int64_t  mtime;
} nbz_dir_fixup_t;

typedef struct {
  nbz_tar_sink_state_t  st;
  uint8_t               hdr_buf[512];
  size_t                hdr_fill;
  char                  cur_meta_tf;
  uint8_t              *meta_buf;
  size_t                meta_cap;
  size_t                meta_fill;
  uint64_t              rem_data;
  size_t                rem_pad;
  int                   has_pax;
  char                  pax_path[512];
  char                  pax_link[512];
  uint64_t              pax_size;
  uint32_t              seq_counter;
  uint32_t              matched_cnt;

  /* Mode configuration */
  int                   verify_only;  /* -t mode: validate TAR structure in O(1) memory */
  int                   repack_mode;  /* -a / --remove: forward retained TAR members to repacker */
  nbz_stream_encoder_t *repack_enc;
  nbz_tar_index_list_t *repack_idx;
  const nbz_str_list_t *remove_globs;
  int                   register_kept_in_session;

  /* Extract mode configuration */
  const char           *base_dir;
  int                   to_stdout;
  int                   dry_run;
  int                   no_clobber;
  int                   no_meta;
  int                   no_hidden;
  int                   has_range;
  uint64_t              range_off;
  uint64_t              range_len;
  const nbz_str_list_t *extract_globs;
  const nbz_str_list_t *include_globs;
  const nbz_str_list_t *exclude_globs;

  /* Active member streaming state */
  int                   cur_active_write;
  FILE                 *cur_fp;
  char                  cur_dst_path[1024];
  uint32_t              cur_mode;
  int64_t               cur_mtime;
  uint64_t              cur_file_off;

  nbz_dir_fixup_t      *dir_fixups;
  size_t                dir_fixup_cnt;
  size_t                dir_fixup_cap;
} nbz_tar_sink_t;

static void nbz_tar_sink_cleanup(nbz_tar_sink_t *ts) {
  if (ts->cur_fp && ts->cur_fp != stdout) {
    fclose(ts->cur_fp);
    ts->cur_fp = NULL;
  }
  free(ts->meta_buf);   ts->meta_buf   = NULL;
  free(ts->dir_fixups); ts->dir_fixups = NULL;
}

static void nbz_parse_pax_buffer(nbz_tar_sink_t *ts, const char *pb, size_t sz) {
  size_t p = 0U;
  while (p < sz) {
    size_t le = p;
    while (le < sz && pb[le] != '\n') le++;
    const char *sp = (const char *)memchr(pb + p, ' ', le - p);
    if (sp && sp + 1 < pb + le) {
      const char *kv = sp + 1;
      size_t kv_len = (size_t)((pb + le) - kv);
      if (kv_len > 5U && memcmp(kv, "path=", 5U) == 0) {
        size_t vl = kv_len - 5U;
        if (vl >= sizeof(ts->pax_path)) vl = sizeof(ts->pax_path) - 1U;
        memcpy(ts->pax_path, kv + 5U, vl);
        ts->pax_path[vl] = '\0';
        ts->has_pax = 1;
      } else if (kv_len > 9U && memcmp(kv, "linkpath=", 9U) == 0) {
        size_t vl = kv_len - 9U;
        if (vl >= sizeof(ts->pax_link)) vl = sizeof(ts->pax_link) - 1U;
        memcpy(ts->pax_link, kv + 9U, vl);
        ts->pax_link[vl] = '\0';
        ts->has_pax = 1;
      } else if (kv_len > 5U && memcmp(kv, "size=", 5U) == 0) {
        char tmp_s[32];
        size_t vl = kv_len - 5U;
        if (vl < sizeof(tmp_s)) {
          memcpy(tmp_s, kv + 5U, vl);
          tmp_s[vl] = '\0';
          ts->pax_size = (uint64_t)strtoull(tmp_s, NULL, 10);
          ts->has_pax  = 1;
        }
      }
    }
    p = le + 1U;
  }
}

static int nbz_tar_sink_finish_cur_file(nbz_tar_sink_t *ts) {
  if (ts->repack_mode && ts->cur_active_write) {
    if (ts->rem_pad > 0U) {
      uint8_t z[512];
      memset(z, 0, ts->rem_pad);
      if (!nbz_enc_write(ts->repack_enc, z, ts->rem_pad)) return 0;
    }
    ts->cur_active_write = 0;
    return 1;
  }
  if (ts->cur_fp && ts->cur_fp != stdout) {
    if (fclose(ts->cur_fp) != 0) { ts->cur_fp = NULL; return 0; }
    ts->cur_fp = NULL;
    if (!ts->no_meta && !ts->has_range && ts->cur_dst_path[0] != '\0') {
      nbz_apply_entry_times_and_mode(ts->cur_dst_path, ts->cur_mode, ts->cur_mtime, 0);
    }
  }
  ts->cur_fp = NULL;
  ts->cur_active_write = 0;
  return 1;
}

static int nbz_tar_sink_on_header(nbz_tar_sink_t *ts) {
  const uint8_t *hdr = ts->hdr_buf;
  int all_z = 1;
  for (size_t i = 0U; i < 512U; ++i) {
    if (hdr[i] != 0U) { all_z = 0; break; }
  }
  if (all_z) {
    ts->st = NBZ_TS_EOF_DRAIN;
    return 1;
  }
  if (!nbz_verify_ustar_hdr(hdr)) return 0;

  char tf = (hdr[156U] == '\0') ? '0' : (char)hdr[156U];
  uint64_t sz = nbz_parse_octal(hdr + 124U, 12U);
  uint64_t padded = (sz + 511ULL) & ~511ULL;
  size_t pad = (size_t)(padded - sz);

  if (tf == 'x' || tf == 'g' || tf == 'L') {
    if (sz > 1048576ULL) return 0;
    size_t msz = (size_t)sz;
    if (msz + 1U > ts->meta_cap) {
      uint8_t *nm = (uint8_t *)realloc(ts->meta_buf, msz + 1U);
      if (!nm) return 0;
      ts->meta_buf = nm;
      ts->meta_cap = msz + 1U;
    }
    ts->cur_meta_tf = tf;
    ts->meta_fill   = 0U;
    ts->rem_data    = sz;
    ts->rem_pad     = pad;
    if (sz == 0ULL) {
      ts->st = (pad > 0U) ? NBZ_TS_PAD : NBZ_TS_HEADER;
    } else {
      ts->st = NBZ_TS_META_DATA;
    }
    return 1;
  }

  nbz_tar_entry_meta_t e;
  memset(&e, 0, sizeof(e));
  e.seq_no   = ++ts->seq_counter;
  e.typeflag = tf;
  e.mode     = (uint32_t)nbz_parse_octal(hdr + 100U, 8U);
  e.uid      = (uint32_t)nbz_parse_octal(hdr + 108U, 8U);
  e.gid      = (uint32_t)nbz_parse_octal(hdr + 116U, 8U);
  e.mtime    = (int64_t)nbz_parse_octal(hdr + 136U, 12U);
  e.size     = (ts->has_pax && ts->pax_size != UINT64_MAX) ? ts->pax_size : sz;
  if (tf != '0') e.size = 0ULL;

  if (ts->has_pax && ts->pax_path[0] != '\0') {
    snprintf(e.path, sizeof(e.path), "%s", ts->pax_path);
  } else if (hdr[345U] != '\0') {
    snprintf(e.path, sizeof(e.path), "%.155s/%.100s", (const char *)(hdr + 345U), (const char *)hdr);
  } else {
    snprintf(e.path, sizeof(e.path), "%.100s", (const char *)hdr);
  }
  if (ts->has_pax && ts->pax_link[0] != '\0') {
    snprintf(e.linkname, sizeof(e.linkname), "%s", ts->pax_link);
  } else {
    snprintf(e.linkname, sizeof(e.linkname), "%.100s", (const char *)(hdr + 157U));
  }

  ts->pax_path[0] = '\0';
  ts->pax_link[0] = '\0';
  ts->pax_size    = UINT64_MAX;
  ts->has_pax     = 0;

  uint64_t eff_padded = (e.size + 511ULL) & ~511ULL;
  ts->rem_data = e.size;
  ts->rem_pad  = (size_t)(eff_padded - e.size);
  ts->cur_active_write = 0;

  char clean_rel[512];
  if (!nbz_sanitize_arc_path(e.path, clean_rel, sizeof(clean_rel))) {
    fprintf(stderr, "[neobyter] error: blocked unsafe path traversal entry '%s'.\n", e.path);
    return 0;
  }

  if (ts->verify_only) {
    ts->matched_cnt++;
    ts->st = (ts->rem_data > 0ULL) ? NBZ_TS_FILE_DATA : ((ts->rem_pad > 0U) ? NBZ_TS_PAD : NBZ_TS_HEADER);
    return 1;
  }

  /* Repack mode (-a append existing members or --remove filter) */
  if (ts->repack_mode) {
    if (ts->remove_globs && ts->remove_globs->count > 0U && nbz_matches_any_glob(ts->remove_globs, e.path)) {
      ts->matched_cnt++;
      if (ts->dry_run || g_opt_verbose) {
        printf("[remove] [#%u] %s\n", e.seq_no, e.path);
      }
      ts->st = (ts->rem_data > 0ULL) ? NBZ_TS_FILE_DATA : ((ts->rem_pad > 0U) ? NBZ_TS_PAD : NBZ_TS_HEADER);
      return 1;
    }
    uint32_t new_seq = ts->repack_idx ? (ts->repack_idx->count + 1U) : e.seq_no;
    if (ts->register_kept_in_session) {
      new_seq = nbz_session_register_file(e.path, e.path, e.size, e.typeflag);
      if (new_seq > 0U) g_session_files[new_seq - 1U].state = NBZ_SF_DONE;
    }
    e.seq_no = new_seq;
    if (!ts->dry_run) {
      uint64_t member_off = ts->repack_enc->total_in_bytes;
      uint8_t hdrs[3072];
      size_t hlen = nbz_build_tar_member_headers(&e, ts->no_meta, hdrs);
      if (!nbz_enc_write(ts->repack_enc, hdrs, hlen)) return 0;
      e.tar_offset = (e.typeflag == '0') ? ts->repack_enc->total_in_bytes : member_off;
      if (ts->repack_idx && !nbz_tar_index_push(ts->repack_idx, &e)) return 0;
      if (e.typeflag == '0' && e.size > 0ULL) {
        ts->cur_active_write = 1;
      }
    }
    ts->st = (ts->rem_data > 0ULL) ? NBZ_TS_FILE_DATA : ((ts->rem_pad > 0U) ? NBZ_TS_PAD : NBZ_TS_HEADER);
    return 1;
  }

  /* Extract mode (-x) */
  if (ts->extract_globs && ts->extract_globs->count > 0U && !nbz_matches_any_glob(ts->extract_globs, e.path)) {
    ts->st = (ts->rem_data > 0ULL) ? NBZ_TS_FILE_DATA : ((ts->rem_pad > 0U) ? NBZ_TS_PAD : NBZ_TS_HEADER);
    return 1;
  }
  if (!nbz_path_passes_filters(e.path, e.typeflag == '5', ts->no_hidden, ts->include_globs, ts->exclude_globs)) {
    ts->st = (ts->rem_data > 0ULL) ? NBZ_TS_FILE_DATA : ((ts->rem_pad > 0U) ? NBZ_TS_PAD : NBZ_TS_HEADER);
    return 1;
  }

  ts->matched_cnt++;
  if (ts->dry_run) {
    uint64_t show_len = e.size;
    if (ts->has_range && e.typeflag == '0') {
      if (ts->range_off >= show_len) show_len = 0ULL;
      else if (ts->range_len < show_len - ts->range_off) show_len = ts->range_len;
      else show_len -= ts->range_off;
    }
    printf("[dry-run extract] [#%u] %s (%" PRIu64 " B)\n", e.seq_no, clean_rel, show_len);
    ts->st = (ts->rem_data > 0ULL) ? NBZ_TS_FILE_DATA : ((ts->rem_pad > 0U) ? NBZ_TS_PAD : NBZ_TS_HEADER);
    return 1;
  }

  if (ts->to_stdout) {
    if (e.typeflag == '0') {
      ts->cur_active_write = 1;
      ts->cur_fp           = stdout;
      ts->cur_file_off     = 0ULL;
      ts->cur_dst_path[0]  = '\0';
    }
    ts->st = (ts->rem_data > 0ULL) ? NBZ_TS_FILE_DATA : ((ts->rem_pad > 0U) ? NBZ_TS_PAD : NBZ_TS_HEADER);
    return 1;
  }

  char full_dst[1024];
  if (strcmp(ts->base_dir, ".") == 0) snprintf(full_dst, sizeof(full_dst), "%s", clean_rel);
  else snprintf(full_dst, sizeof(full_dst), "%s/%s", ts->base_dir, clean_rel);

  struct stat st_dst;
  int dst_exists = (lstat(full_dst, &st_dst) == 0);
  if (dst_exists && ts->no_clobber && e.typeflag != '5') {
    ts->st = (ts->rem_data > 0ULL) ? NBZ_TS_FILE_DATA : ((ts->rem_pad > 0U) ? NBZ_TS_PAD : NBZ_TS_HEADER);
    return 1;
  }

  if (e.typeflag == '5') {
    if (!mkdir_parents(full_dst, 0755U)) return 0;
    (void)mkdir(full_dst, 0755U);
    if (!ts->no_meta) {
      if (ts->dir_fixup_cnt >= ts->dir_fixup_cap) {
        size_t nc = (ts->dir_fixup_cap == 0U) ? 32U : (ts->dir_fixup_cap * 2U);
        nbz_dir_fixup_t *nd = (nbz_dir_fixup_t *)realloc(ts->dir_fixups, nc * sizeof(nbz_dir_fixup_t));
        if (nd) { ts->dir_fixups = nd; ts->dir_fixup_cap = nc; }
      }
      if (ts->dir_fixup_cnt < ts->dir_fixup_cap) {
        nbz_dir_fixup_t *df = &ts->dir_fixups[ts->dir_fixup_cnt++];
        snprintf(df->path, sizeof(df->path), "%s", full_dst);
        df->mode  = e.mode;
        df->mtime = e.mtime;
      }
    }
  } else if (e.typeflag == '2') {
    if (!mkdir_parents(full_dst, 0755U)) return 0;
    if (dst_exists) (void)unlink(full_dst);
    if (symlink(e.linkname, full_dst) != 0) {
      fprintf(stderr, "[neobyter] error: cannot create symlink '%s': %s\n", full_dst, strerror(errno));
      return 0;
    }
  } else if (e.typeflag == '0') {
    if (!mkdir_parents(full_dst, 0755U)) return 0;
    if (dst_exists && S_ISLNK(st_dst.st_mode)) (void)unlink(full_dst);
    FILE *ofp = fopen(full_dst, "wb");
    if (!ofp) {
      fprintf(stderr, "[neobyter] error: cannot create '%s': %s\n", full_dst, strerror(errno));
      return 0;
    }
    snprintf(ts->cur_dst_path, sizeof(ts->cur_dst_path), "%s", full_dst);
    ts->cur_mode         = e.mode;
    ts->cur_mtime        = e.mtime;
    ts->cur_file_off     = 0ULL;
    ts->cur_fp           = ofp;
    ts->cur_active_write = 1;
    if (ts->rem_data == 0ULL) {
      if (!nbz_tar_sink_finish_cur_file(ts)) return 0;
    }
  }

  if (g_opt_verbose && !g_opt_quiet) {
    fprintf(stderr, "  extracted [#%-4u] %s\n", e.seq_no, full_dst);
  }
  ts->st = (ts->rem_data > 0ULL) ? NBZ_TS_FILE_DATA : ((ts->rem_pad > 0U) ? NBZ_TS_PAD : NBZ_TS_HEADER);
  return 1;
}

static int nbz_tar_sink_cb(const uint8_t *data, size_t len, void *ctx) {
  nbz_tar_sink_t *ts = (nbz_tar_sink_t *)ctx;
  size_t off = 0U;
  while (off < len) {
    if (ts->st == NBZ_TS_EOF_DRAIN) {
      return 1;
    }
    if (ts->st == NBZ_TS_HEADER) {
      size_t need = 512U - ts->hdr_fill;
      size_t take = (len - off < need) ? (len - off) : need;
      memcpy(ts->hdr_buf + ts->hdr_fill, data + off, take);
      ts->hdr_fill += take;
      off += take;
      if (ts->hdr_fill == 512U) {
        ts->hdr_fill = 0U;
        if (!nbz_tar_sink_on_header(ts)) return 0;
      }
    } else if (ts->st == NBZ_TS_META_DATA) {
      size_t take = ((uint64_t)(len - off) < ts->rem_data) ? (len - off) : (size_t)ts->rem_data;
      memcpy(ts->meta_buf + ts->meta_fill, data + off, take);
      ts->meta_fill += take;
      ts->rem_data  -= (uint64_t)take;
      off += take;
      if (ts->rem_data == 0ULL) {
        ts->meta_buf[ts->meta_fill] = '\0';
        if (ts->cur_meta_tf == 'x' || ts->cur_meta_tf == 'g') {
          nbz_parse_pax_buffer(ts, (const char *)ts->meta_buf, ts->meta_fill);
        } else if (ts->cur_meta_tf == 'L') {
          snprintf(ts->pax_path, sizeof(ts->pax_path), "%s", (const char *)ts->meta_buf);
          ts->has_pax = 1;
        }
        ts->st = (ts->rem_pad > 0U) ? NBZ_TS_PAD : NBZ_TS_HEADER;
      }
    } else if (ts->st == NBZ_TS_FILE_DATA) {
      size_t take = ((uint64_t)(len - off) < ts->rem_data) ? (len - off) : (size_t)ts->rem_data;
      if (ts->cur_active_write) {
        if (ts->repack_mode) {
          if (!nbz_enc_write(ts->repack_enc, data + off, take)) return 0;
        } else if (ts->cur_fp) {
          const uint8_t *wptr = data + off;
          size_t wlen = take;
          if (ts->has_range) {
            uint64_t r_start = ts->range_off;
            uint64_t r_end   = (UINT64_MAX - ts->range_len < ts->range_off) ? UINT64_MAX : (ts->range_off + ts->range_len);
            uint64_t b_start = ts->cur_file_off;
            uint64_t b_end   = b_start + (uint64_t)take;
            if (b_end <= r_start || b_start >= r_end) {
              wlen = 0U;
            } else {
              uint64_t lo = (r_start > b_start) ? (r_start - b_start) : 0ULL;
              uint64_t hi = (r_end < b_end) ? (r_end - b_start) : (uint64_t)take;
              wptr = data + off + (size_t)lo;
              wlen = (size_t)(hi - lo);
            }
          }
          if (wlen > 0U && !fwrite_full(wptr, wlen, ts->cur_fp)) return 0;
          ts->cur_file_off += (uint64_t)take;
        }
      }
      ts->rem_data -= (uint64_t)take;
      off += take;
      if (ts->rem_data == 0ULL) {
        if (!nbz_tar_sink_finish_cur_file(ts)) return 0;
        ts->st = (ts->rem_pad > 0U) ? NBZ_TS_PAD : NBZ_TS_HEADER;
      }
    } else if (ts->st == NBZ_TS_PAD) {
      size_t take = (len - off < ts->rem_pad) ? (len - off) : ts->rem_pad;
      ts->rem_pad -= take;
      off += take;
      if (ts->rem_pad == 0U) ts->st = NBZ_TS_HEADER;
    }
  }
  return 1;
}

static int nbz_tar_sink_finalize(nbz_tar_sink_t *ts) {
  /* Reject truncated inner TAR stream that ended mid-header or mid-member! */
  if (ts->st == NBZ_TS_META_DATA || ts->st == NBZ_TS_FILE_DATA || ts->hdr_fill != 0U) {
    return 0;
  }
  if (!ts->verify_only && !ts->repack_mode && !ts->dry_run && !ts->to_stdout && !ts->no_meta) {
    for (size_t idx = ts->dir_fixup_cnt; idx > 0U; --idx) {
      nbz_dir_fixup_t *df = &ts->dir_fixups[idx - 1U];
      nbz_apply_entry_times_and_mode(df->path, df->mode, df->mtime, 0);
    }
  }
  return 1;
}

/* Stream session files [start_idx .. g_session_count) directly into `enc` in 256 KiB chunks */
static int nbz_stream_session_files_to_tar(nbz_stream_encoder_t *enc, nbz_tar_index_list_t *tlist,
                                           uint32_t start_idx, int deref_symlinks, int no_meta) {
  const size_t io_cap = 262144U;
  uint8_t *io_buf = (uint8_t *)malloc(io_cap);
  if (!io_buf) return 0;

  for (uint32_t i = start_idx; i < g_session_count; ++i) {
    nbz_poll_hotkeys();
    if (g_abort_signal) { free(io_buf); return 0; }
    if (g_stop_and_save) break;

    pthread_mutex_lock(&g_session_mutex);
    if (g_session_files[i].req_skip || g_session_files[i].state == NBZ_SF_SKIPPED) {
      g_session_files[i].state = NBZ_SF_SKIPPED;
      pthread_mutex_unlock(&g_session_mutex);
      continue;
    }
    g_session_files[i].state = NBZ_SF_ACTIVE;
    g_active_seq_no          = g_session_files[i].seq_no;
    g_global_fast_req        = g_session_files[i].req_fast ? 1 : 0;
    char fs_path[512], arc_path[512];
    snprintf(fs_path,  sizeof(fs_path),  "%s", g_session_files[i].fs_path);
    snprintf(arc_path, sizeof(arc_path), "%s", g_session_files[i].arc_path);
    uint32_t seq_no = g_session_files[i].seq_no;
    pthread_mutex_unlock(&g_session_mutex);

    struct stat st;
    if ((deref_symlinks ? stat(fs_path, &st) : lstat(fs_path, &st)) != 0) {
      fprintf(stderr, "[neobyter] error: cannot stat [#%u] '%s': %s\n", seq_no, fs_path, strerror(errno));
      free(io_buf);
      return 0;
    }

    nbz_tar_entry_meta_t m;
    memset(&m, 0, sizeof(m));
    m.seq_no = seq_no;
    m.mode   = no_meta ? (S_ISDIR(st.st_mode) ? 0755U : 0644U) : (uint32_t)(st.st_mode & 07777U);
    m.uid    = no_meta ? 0U : (uint32_t)st.st_uid;
    m.gid    = no_meta ? 0U : (uint32_t)st.st_gid;
    m.mtime  = no_meta ? 0  : (int64_t)st.st_mtime;
    snprintf(m.path, sizeof(m.path), "%s", arc_path);

    FILE *fp = NULL;
    if (S_ISDIR(st.st_mode)) {
      m.typeflag = '5';
      m.size     = 0ULL;
    } else if (S_ISLNK(st.st_mode)) {
      m.typeflag = '2';
      m.size     = 0ULL;
      ssize_t rl = readlink(fs_path, m.linkname, sizeof(m.linkname) - 1U);
      if (rl < 0) {
        fprintf(stderr, "[neobyter] error: cannot readlink [#%u] '%s': %s\n", seq_no, fs_path, strerror(errno));
        free(io_buf);
        return 0;
      }
      m.linkname[rl] = '\0';
    } else if (S_ISREG(st.st_mode)) {
      m.typeflag = '0';
      m.size     = (uint64_t)st.st_size;
      fp = fopen(fs_path, "rb");
      if (!fp) {
        fprintf(stderr, "[neobyter] error: cannot open [#%u] '%s': %s\n", seq_no, fs_path, strerror(errno));
        free(io_buf);
        return 0;
      }
    } else {
      continue;
    }

    uint64_t member_off = enc->total_in_bytes;
    uint8_t hdrs[3072];
    size_t hlen = nbz_build_tar_member_headers(&m, no_meta, hdrs);
    if (!nbz_enc_write(enc, hdrs, hlen)) {
      if (fp) fclose(fp);
      free(io_buf);
      return 0;
    }
    m.tar_offset = (m.typeflag == '0') ? enc->total_in_bytes : member_off;

    if (fp) {
      uint64_t rem = m.size;
      while (rem > 0ULL) {
        nbz_poll_hotkeys();
        if (g_abort_signal) { fclose(fp); free(io_buf); return 0; }
        size_t want = (rem > (uint64_t)io_cap) ? io_cap : (size_t)rem;
        size_t got  = fread_full(io_buf, want, fp);
        if (got > 0U) {
          if (!nbz_enc_write(enc, io_buf, got)) { fclose(fp); free(io_buf); return 0; }
          rem -= (uint64_t)got;
        }
        if (got < want) {
          if (ferror(fp)) {
            fprintf(stderr, "[neobyter] error: read error on [#%u] '%s'\n", seq_no, fs_path);
            fclose(fp); free(io_buf);
            return 0;
          }
          /* File truncated concurrently on disk: zero-pad to preserve USTAR alignment */
          memset(io_buf, 0, want - got);
          if (!nbz_enc_write(enc, io_buf, want - got)) { fclose(fp); free(io_buf); return 0; }
          rem -= (uint64_t)(want - got);
          break;
        }
      }
      fclose(fp);
      size_t pad = (size_t)(((m.size + 511ULL) & ~511ULL) - m.size);
      if (pad > 0U) {
        uint8_t z[512];
        memset(z, 0, pad);
        if (!nbz_enc_write(enc, z, pad)) { free(io_buf); return 0; }
      }
    }

    if (!nbz_tar_index_push(tlist, &m)) { free(io_buf); return 0; }

    pthread_mutex_lock(&g_session_mutex);
    int was_fast = g_session_files[i].req_fast || g_global_fast_req;
    g_session_files[i].state = was_fast ? NBZ_SF_FAST : NBZ_SF_DONE;
    g_global_fast_req        = 0;
    pthread_mutex_unlock(&g_session_mutex);

    if (g_opt_verbose && !g_opt_quiet) {
      fprintf(stderr, "\r\033[2K  added [#%-4u] %s (%" PRIu64 " B)\n", seq_no, m.path, m.size);
    }
  }

  free(io_buf);
  uint8_t z1024[1024];
  memset(z1024, 0, sizeof(z1024));
  return nbz_enc_write(enc, z1024, sizeof(z1024));
}

/* ---------------- Built-in Fast Self-Test (`./neobyter --test` with no archive) ---------------- */

static int nbz_selftest_mem_sink(const uint8_t *data, size_t len, void *ctx) {
  nbz_lz_planes_t *acc = (nbz_lz_planes_t *)ctx;
  if (acc->cmd_len + len > acc->cmd_cap) return 0;
  memcpy(acc->cmd + acc->cmd_len, data, len);
  acc->cmd_len += len;
  return 1;
}

static int nbz_run_builtin_selftest(int num_threads) {
  printf("neobyter %s — running built-in codec & streaming container self-test...\n", NBZ_VERSION_STR);
  fflush(stdout);

  /* 1. FIPS 180-4 SHA-256 vector ("abc") + 65,536-word Rainbow Dictionary bijection */
  printf("  [1/5] FIPS 180-4 SHA-256 & 16-bit Rainbow Dictionary bijection... ");
  fflush(stdout);
  {
    static const uint8_t k_abc[3] = { 'a', 'b', 'c' };
    static const uint8_t k_exp[32] = {
      0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
      0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
    };
    uint8_t dig[32];
    nbz_sha256_buf(k_abc, 3U, dig);
    if (memcmp(dig, k_exp, 32U) != 0) { printf("FAIL (SHA-256 vector)\n"); return 1; }
    const nbz_sha256_dict_t *d = nbz_get_sha256_dict();
    if (d->occupied_buckets < 40000U || d->occupied_buckets > 43000U || d->num_singletons < 20000U) { printf("FAIL (dict stats %u)\n", d->occupied_buckets); return 1; }
    for (uint32_t w = 0U; w < 65536U; ++w) {
      uint16_t r = d->input_to_rank[w];
      uint16_t b = d->rank_to_bucket[r];
      uint8_t  o = d->input_to_ord[w];
      if (b != d->input_to_bucket[w] || d->colliding_inputs[d->bucket_head[b] + o] != (uint16_t)w) {
        printf("FAIL (word %u)\n", w);
        return 1;
      }
    }
  }
  printf("PASS\n");

  /* 2. Default SHA-256 Multi-Round + Lookahead + 16 Sequences (including BF16 .safetensors pattern) */
  printf("  [2/5] Default SHA-256 multi-round + lookahead + BF16 tensor split... ");
  fflush(stdout);
  {
    const size_t n = 196608U;
    uint8_t *bf16 = (uint8_t *)malloc(n);
    if (!bf16) return 1;
    uint32_t rng = 0x12345678U;
    for (size_t i = 0U; i < n / 2U; ++i) {
      rng = rng * 1664525U + 1013904223U;
      uint8_t exp_b = (uint8_t)(122U + (rng & 3U)); /* Realistic narrow BF16 weight exponent */
      uint8_t man_b = (uint8_t)((rng >> 16U) & 0xFFU);
      bf16[2U * i]      = (uint8_t)(((exp_b & 1U) << 7U) | (man_b & 0x7FU));
      bf16[2U * i + 1U] = (uint8_t)((man_b & 0x80U) | (exp_b >> 1U));
    }
    uint16_t rounds = 0U;
    uint8_t top_c = 0U;
    size_t clen = 0U;
    uint8_t *comp = nbz_compress_block_multiround(bf16, n, 6, 0, NULL, &rounds, &top_c, &clen);
    if (!comp || rounds == 0U || clen >= (n * 78U) / 100U) {
      free(comp); free(bf16);
      printf("FAIL (ratio %zu/%zu)\n", clen, n);
      return 1;
    }
    uint8_t *dec = nbz_decompress_block_multiround_safe(comp, clen, (uint32_t)n, rounds);
    int eq = (dec && memcmp(dec, bf16, n) == 0);
    free(dec); free(comp); free(bf16);
    if (!eq) { printf("FAIL (round-trip)\n"); return 1; }
  }
  printf("PASS\n");

  /* 3. Bounded-Memory Streaming Gear + 256-Bit SHA-256 CDC Ring Deduplication */
  printf("  [3/5] Streaming Gear + 256-bit SHA-256 CDC ring deduplication... ");
  fflush(stdout);
  {
    const size_t n = 131072U;
    uint8_t *dup_in = (uint8_t *)malloc(n);
    if (!dup_in) return 1;
    uint32_t s = 0xCAFEBABEU;
    for (size_t i = 0U; i < 32768U; ++i) {
      s ^= s << 13U; s ^= s >> 17U; s ^= s << 5U;
      dup_in[i] = (uint8_t)(s & 0xFFU);
    }
    memcpy(dup_in + 32768U, dup_in, 32768U);
    memcpy(dup_in + 65536U, dup_in, 65536U);

    nbz_cdc_ring_t enc_r, dec_r;
    if (!nbz_cdc_ring_init(&enc_r, 4U * 1024U * 1024U, 1) ||
        !nbz_cdc_ring_init(&dec_r, 4U * 1024U * 1024U, 0)) {
      free(dup_in); return 1;
    }
    uint8_t *canon = NULL, *rcp = NULL;
    size_t canon_len = 0U, rcp_len = 0U;
    int hit = nbz_cdc_dedup_slice(&enc_r, dup_in, n, &canon, &canon_len, &rcp, &rcp_len);
    uint8_t *rest = hit ? nbz_cdc_restore_slice_safe(&dec_r, canon, canon_len, rcp, rcp_len, n) : NULL;
    int ok = (hit && canon_len < (n / 2U) && rest && memcmp(rest, dup_in, n) == 0);
    free(canon); free(rcp); free(rest); free(dup_in);
    nbz_cdc_ring_free(&enc_r); nbz_cdc_ring_free(&dec_r);
    if (!ok) { printf("FAIL\n"); return 1; }
  }
  printf("PASS\n");

  /* 4. Ultra (-u) 8-Codec Tournament Round-Trip */
  printf("  [4/5] Ultra (-u) 8-codec tournament & sub-block split... ");
  fflush(stdout);
  {
    const size_t n = 140000U;
    uint8_t *mix = (uint8_t *)malloc(n);
    if (!mix) return 1;
    for (size_t i = 0U; i < n / 2U; ++i) {
      mix[i] = (uint8_t)("const int sha256_round = 16; /* structured text */\n"[i % 51U]);
    }
    for (size_t i = n / 2U; i < n; ++i) {
      mix[i] = (uint8_t)((i * 7U + (i >> 5U)) & 0xFFU);
    }
    uint16_t rounds = 0U;
    uint8_t top_c = 0U;
    size_t clen = 0U;
    uint8_t *comp = nbz_compress_block_multiround(mix, n, 6, 1, NULL, &rounds, &top_c, &clen);
    uint8_t *dec  = comp ? nbz_decompress_block_multiround_safe(comp, clen, (uint32_t)n, rounds) : NULL;
    int ok = (comp && dec && clen < n / 3U && memcmp(dec, mix, n) == 0);
    free(comp); free(dec); free(mix);
    if (!ok) { printf("FAIL\n"); return 1; }
  }
  printf("PASS\n");

  /* 5. Streaming NBZ3 Container + Parallel Decode + Bit-Rot Detection */
  printf("  [5/5] Streaming NBZ3 container & SHA-256 bit-rot detection... ");
  fflush(stdout);
  {
    FILE *tfp = tmpfile();
    if (!tfp) { printf("FAIL (tmpfile)\n"); return 1; }
    const size_t n = 300000U;
    uint8_t *src = (uint8_t *)malloc(n);
    uint8_t *dst = (uint8_t *)malloc(n);
    if (!src || !dst) { fclose(tfp); free(src); free(dst); return 1; }
    for (size_t i = 0U; i < n; ++i) src[i] = (uint8_t)((i % 97U) ^ ((i >> 8U) & 0x3FU));

    nbz_stream_encoder_t enc;
    uint64_t written = 0ULL;
    int eok = nbz_enc_init(&enc, tfp, 65536U, 5, 0, num_threads, 0, 1, NULL, n) &&
              nbz_enc_write(&enc, src, 111111U) &&
              nbz_enc_write(&enc, src + 111111U, n - 111111U) &&
              nbz_enc_finish(&enc, NULL, 0U, &written);
    if (!eok) { fclose(tfp); free(src); free(dst); printf("FAIL (encode)\n"); return 1; }

    rewind(tfp);
    nbz_lz_planes_t sink_acc;
    memset(&sink_acc, 0, sizeof(sink_acc));
    sink_acc.cmd     = dst;
    sink_acc.cmd_cap = n;
    nbz_archive_info_t info;
    int dok = nbz_stream_decode_nbz3(tfp, "<selftest>", 1, 1, num_threads,
                                     nbz_selftest_mem_sink, &sink_acc, &info);
    nbz_free_archive_info(&info);
    if (!dok || sink_acc.cmd_len != n || memcmp(src, dst, n) != 0) {
      fclose(tfp); free(src); free(dst);
      printf("FAIL (decode)\n");
      return 1;
    }

    /* Flip 1 bit inside first BLK3 payload and confirm checksum rejection */
    if (fseeko(tfp, 72, SEEK_SET) == 0) {
      uint8_t b = 0U;
      if (fread(&b, 1U, 1U, tfp) == 1U && fseeko(tfp, 72, SEEK_SET) == 0) {
        b ^= 0x01U;
        (void)fwrite(&b, 1U, 1U, tfp);
      }
    }
    rewind(tfp);
    sink_acc.cmd_len = 0U;
    int saved_q = g_opt_quiet;
    g_opt_quiet = 2;
    int rot_ok = nbz_stream_decode_nbz3(tfp, "<selftest-corrupt>", 1, 1, 1,
                                        nbz_selftest_mem_sink, &sink_acc, &info);
    g_opt_quiet = saved_q;
    nbz_free_archive_info(&info);
    fclose(tfp);
    free(src);
    free(dst);
    if (rot_ok != 0) { printf("FAIL (bit-rot undetected)\n"); return 1; }
  }
  printf("PASS\n");
  printf("All 5 built-in self-tests PASSED. (Tip: pass a file path — 'neobyter -t <archive.nbz>' — to verify an archive.)\n");
  return 0;
}

/* ============================================================================
 * 11. High-Level CLI Parser & Streaming Operations
 * ============================================================================ */

static int is_dir_path(const char *p) {
  struct stat st;
  return (p && stat(p, &st) == 0 && S_ISDIR(st.st_mode)) ? 1 : 0;
}

static int has_tar_nbz_ext(const char *p) {
  if (!p) return 0;
  size_t l = strlen(p);
  return ((l > 8U && strcasecmp(p + l - 8U, ".tar.nbz") == 0) ||
          (l > 5U && strcasecmp(p + l - 5U, ".tnbz") == 0)) ? 1 : 0;
}

static int has_any_nbz_ext(const char *p) {
  if (!p) return 0;
  size_t l = strlen(p);
  return (has_tar_nbz_ext(p) || (l > 4U && strcasecmp(p + l - 4U, ".nbz") == 0)) ? 1 : 0;
}

static int same_file_on_disk(const char *a, const char *b) {
  if (!a || !b || strcmp(a, "-") == 0 || strcmp(b, "-") == 0) return 0;
  struct stat sa, sb;
  if (stat(a, &sa) == 0 && stat(b, &sb) == 0) {
    return (sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino) ? 1 : 0;
  }
  return (strcmp(a, b) == 0) ? 1 : 0;
}

static int parse_byte_size_arg(const char *s, size_t *out_bytes) {
  if (!s || !*s) return 0;
  errno = 0;
  char *endp = NULL;
  unsigned long long v = strtoull(s, &endp, 10);
  if (errno != 0 || endp == s || v == 0ULL) return 0;
  uint64_t mult = 1024ULL * 1024ULL;
  if (*endp != '\0') {
    if (strcasecmp(endp, "b") == 0) mult = 1ULL;
    else if (strcasecmp(endp, "k") == 0 || strcasecmp(endp, "kb") == 0 || strcasecmp(endp, "kib") == 0) mult = 1024ULL;
    else if (strcasecmp(endp, "m") == 0 || strcasecmp(endp, "mb") == 0 || strcasecmp(endp, "mib") == 0) mult = 1024ULL * 1024ULL;
    else return 0;
  }
  uint64_t bytes = v * mult;
  if (bytes < NBZ_MIN_BLOCK_SIZE || bytes > NBZ_MAX_BLOCK_SIZE) return 0;
  *out_bytes = (size_t)bytes;
  return 1;
}

static int parse_byte_range_spec(const char *s, uint64_t *off_out, uint64_t *len_out) {
  const char *col = strchr(s, ':');
  if (!col || col == s || col[1] == '\0') return 0;
  char *e1 = NULL, *e2 = NULL;
  errno = 0;
  unsigned long long o = strtoull(s, &e1, 10);
  unsigned long long l = strtoull(col + 1, &e2, 10);
  if (errno != 0 || e1 != col || *e2 != '\0') return 0;
  *off_out = (uint64_t)o;
  *len_out = (uint64_t)l;
  return 1;
}

static void print_usage(const char *prog) {
  printf("neobyter v%s — Streaming SHA-256 Multi-Round & Ultra-Tournament Archiver (.nbz / .tar.nbz)\n\n", NBZ_VERSION_STR);
  printf("Usage:\n");
  printf("  %s -c [options] <inputs...> [-o <archive.nbz|archive.tar.nbz>]\n", prog);
  printf("  %s -a [options] <inputs...> [<archive.tar.nbz>]\n", prog);
  printf("  %s -x [options] <archive> [-o <dest> | -C <dir>]\n", prog);
  printf("  %s -l [options] <archive>\n", prog);
  printf("  %s -t [options] [<archive>...]   (no <archive> runs built-in codec self-test)\n", prog);
  printf("  %s --remove <glob> <archive.tar.nbz>\n\n", prog);
  printf("Modes:\n");
  printf("  -c, --create               Create a new .nbz or .tar.nbz archive\n");
  printf("  -a, --add, --append        Create archive or append inputs to an existing .tar.nbz\n");
  printf("  -x, --extract              Extract files from an archive\n");
  printf("  -l, --list                 List archive metadata and indexed member contents\n");
  printf("  -t, --test                 Verify archive SHA-256 integrity (or run self-test if no archive given)\n");
  printf("      --remove <glob>        Remove matching member(s) from an existing .tar.nbz archive\n\n");
  printf("Compression & Performance:\n");
  printf("      (default)              Streaming SHA-256 multi-round engine + lookahead + 16 sequences + CDC dedup\n");
  printf("  -u, --ultra                Race all 8 distinct compression algorithms across rounds until convergence\n");
  printf("  -1 .. -9, --fast, --best   Compression effort / lookahead depth (default: -6)\n");
  printf("  -j, --threads <N>          Max worker threads for compression & decompression (0 = auto cores)\n");
  printf("  -b, --block-size <SIZE>    Block size: 64K..64M (bare integer = MiB; default: 4M)\n\n");
  printf("Input / Output & Filtering:\n");
  printf("  -o, --output <PATH>        Explicit output archive or extraction target path\n");
  printf("  -C, --directory <DIR>      Change to <DIR> before archiving or extracting\n");
  printf("      --stdout               Write compressed or extracted stream to standard output\n");
  printf("  -f, --force                Overwrite existing output files without prompting\n");
  printf("  -n, --no-clobber           Do not overwrite existing files during extraction\n");
  printf("      --extract-file <GLOB>  Extract only matching member(s) from a .tar.nbz archive\n");
  printf("      --byte-range <OFF:LEN> Extract only byte range [OFF, OFF+LEN) of matched data\n");
  printf("  -r, --recursive            Recurse into directories (default; --no-recursive to disable)\n");
  printf("  -P, --no-dereference       Store symbolic links as links (default)\n");
  printf("  -L, --dereference          Follow symbolic links (with cycle protection)\n");
  printf("      --include <GLOB>       Include only matching paths (comma-separated or repeatable)\n");
  printf("      --exclude <GLOB>       Exclude matching paths (comma-separated or repeatable)\n");
  printf("      --no-hidden            Exclude hidden dot-files and dot-directories\n");
  printf("      --no-metadata          Omit uid/gid/permissions/timestamps on create or extract\n");
  printf("      --no-checksum          Skip SHA-256 verification during extraction\n");
  printf("      --dry-run              Show sequential [#1..#N] plan without modifying disk\n");
  printf("  -q, --quiet                Suppress progress and non-error messages\n");
  printf("  -v, --verbose              Verbose per-file [#seq] and per-block codec diagnostics\n");
  printf("  -h, --help                 Display this help message and exit\n");
  printf("  -V, --version              Display version information and exit\n");
}

enum {
  OPT_NO_RECURSIVE = 1000,
  OPT_STDOUT,
  OPT_REMOVE,
  OPT_EXTRACT_FILE,
  OPT_BYTE_RANGE,
  OPT_INCLUDE,
  OPT_EXCLUDE,
  OPT_NO_HIDDEN,
  OPT_NO_METADATA,
  OPT_NO_CHECKSUM,
  OPT_DRY_RUN
};

typedef struct {
  const nbz_archive_info_t *info;
  nbz_tar_sink_t           *ts;
} nbz_test_sink_ctx_t;

static int nbz_test_sink_cb(const uint8_t *data, size_t len, void *ctx) {
  nbz_test_sink_ctx_t *tc = (nbz_test_sink_ctx_t *)ctx;
  if (tc->info && (tc->info->flags & NBZ_FLAG_IS_TAR)) {
    return nbz_tar_sink_cb(data, len, tc->ts);
  }
  return 1;
}

int main(int argc, char **argv) {
#ifdef __GLIBC__
  /* Return >= 128 KiB block scratch directly to Linux via munmap; cap thread arenas */
  (void)mallopt(M_ARENA_MAX, 2);
  (void)mallopt(M_MMAP_THRESHOLD, 131072);
#endif
  if (argc < 2) {
    print_usage(argv[0]);
    return 1;
  }

  int mode_create = 0, mode_append = 0, mode_extract = 0, mode_list = 0, mode_test = 0;
  int ultra_mode  = 0;
  int level       = 6;
  long hw_cores   = sysconf(_SC_NPROCESSORS_ONLN);
  int num_threads = (hw_cores > 0 && hw_cores <= 64) ? (int)hw_cores : 4;
  size_t block_size = NBZ_DEFAULT_BLOCK_SIZE;

  const char *opt_output    = NULL;
  const char *opt_chdir     = NULL;
  int opt_to_stdout         = 0;
  int opt_force             = 0;
  int opt_no_clobber        = 0;
  int opt_recursive         = 1;
  int opt_deref             = 0;
  int opt_no_hidden         = 0;
  int opt_no_metadata       = 0;
  int opt_verify_checksum   = 1;
  int opt_dry_run           = 0;
  int has_byte_range        = 0;
  uint64_t range_off        = 0ULL;
  uint64_t range_len        = 0ULL;

  nbz_str_list_t remove_globs       = { NULL, 0U };
  nbz_str_list_t extract_file_globs = { NULL, 0U };
  nbz_str_list_t include_globs      = { NULL, 0U };
  nbz_str_list_t exclude_globs      = { NULL, 0U };

  static const struct option long_opts[] = {
    { "create",         no_argument,       NULL, 'c' },
    { "add",            no_argument,       NULL, 'a' },
    { "append",         no_argument,       NULL, 'a' },
    { "extract",        no_argument,       NULL, 'x' },
    { "list",           no_argument,       NULL, 'l' },
    { "test",           no_argument,       NULL, 't' },
    { "self-test",      no_argument,       NULL, 't' },
    { "ultra",          no_argument,       NULL, 'u' },
    { "fast",           no_argument,       NULL, '1' },
    { "best",           no_argument,       NULL, '9' },
    { "threads",        required_argument, NULL, 'j' },
    { "block-size",     required_argument, NULL, 'b' },
    { "output",         required_argument, NULL, 'o' },
    { "directory",      required_argument, NULL, 'C' },
    { "stdout",         no_argument,       NULL, OPT_STDOUT },
    { "force",          no_argument,       NULL, 'f' },
    { "no-clobber",     no_argument,       NULL, 'n' },
    { "remove",         required_argument, NULL, OPT_REMOVE },
    { "extract-file",   required_argument, NULL, OPT_EXTRACT_FILE },
    { "byte-range",     required_argument, NULL, OPT_BYTE_RANGE },
    { "recursive",      no_argument,       NULL, 'r' },
    { "no-recursive",   no_argument,       NULL, OPT_NO_RECURSIVE },
    { "no-dereference", no_argument,       NULL, 'P' },
    { "dereference",    no_argument,       NULL, 'L' },
    { "include",        required_argument, NULL, OPT_INCLUDE },
    { "exclude",        required_argument, NULL, OPT_EXCLUDE },
    { "no-hidden",      no_argument,       NULL, OPT_NO_HIDDEN },
    { "no-metadata",    no_argument,       NULL, OPT_NO_METADATA },
    { "no-checksum",    no_argument,       NULL, OPT_NO_CHECKSUM },
    { "dry-run",        no_argument,       NULL, OPT_DRY_RUN },
    { "quiet",          no_argument,       NULL, 'q' },
    { "verbose",        no_argument,       NULL, 'v' },
    { "help",           no_argument,       NULL, 'h' },
    { "version",        no_argument,       NULL, 'V' },
    { NULL,             0,                 NULL, 0   }
  };

  int opt;
  while ((opt = getopt_long(argc, argv, "caxltu123456789j:b:o:C:fnrPLqvhV", long_opts, NULL)) != -1) {
    switch (opt) {
      case 'c': mode_create = 1; break;
      case 'a': mode_append = 1; break;
      case 'x': mode_extract = 1; break;
      case 'l': mode_list = 1; break;
      case 't': mode_test = 1; break;
      case 'u': ultra_mode = 1; break;
      case '1': case '2': case '3': case '4': case '5':
      case '6': case '7': case '8': case '9':
        level = opt - '0';
        break;
      case 'j': {
        char *ep = NULL;
        errno = 0;
        long v = strtol(optarg, &ep, 10);
        if (errno != 0 || ep == optarg || *ep != '\0' || v < 0L || v > 256L) {
          fprintf(stderr, "[neobyter] error: invalid thread count '%s' (expected 0..256).\n", optarg);
          goto cleanup_fail;
        }
        num_threads = (v == 0L) ? ((hw_cores > 0 && hw_cores <= 64) ? (int)hw_cores : 4) : (int)v;
        break;
      }
      case 'b':
        if (!parse_byte_size_arg(optarg, &block_size)) {
          fprintf(stderr, "[neobyter] error: invalid block size '%s' (expected 64K..64M, e.g. 4M or 16).\n", optarg);
          goto cleanup_fail;
        }
        break;
      case 'o': opt_output = optarg; break;
      case 'C': opt_chdir = optarg; break;
      case OPT_STDOUT: opt_to_stdout = 1; break;
      case 'f': opt_force = 1; opt_no_clobber = 0; break;
      case 'n': opt_no_clobber = 1; opt_force = 0; break;
      case OPT_REMOVE:
        nbz_str_list_push(&remove_globs, optarg);
        break;
      case OPT_EXTRACT_FILE:
        mode_extract = 1;
        nbz_str_list_push(&extract_file_globs, optarg);
        break;
      case OPT_BYTE_RANGE:
        if (!parse_byte_range_spec(optarg, &range_off, &range_len)) {
          fprintf(stderr, "[neobyter] error: invalid --byte-range '%s' (expected OFFSET:LENGTH).\n", optarg);
          goto cleanup_fail;
        }
        has_byte_range = 1;
        break;
      case 'r': opt_recursive = 1; break;
      case OPT_NO_RECURSIVE: opt_recursive = 0; break;
      case 'P': opt_deref = 0; break;
      case 'L': opt_deref = 1; break;
      case OPT_INCLUDE: nbz_str_list_push(&include_globs, optarg); break;
      case OPT_EXCLUDE: nbz_str_list_push(&exclude_globs, optarg); break;
      case OPT_NO_HIDDEN: opt_no_hidden = 1; break;
      case OPT_NO_METADATA: opt_no_metadata = 1; break;
      case OPT_NO_CHECKSUM: opt_verify_checksum = 0; break;
      case OPT_DRY_RUN: opt_dry_run = 1; break;
      case 'q': g_opt_quiet = 1; break;
      case 'v': g_opt_verbose = 1; break;
      case 'h':
        print_usage(argv[0]);
        goto cleanup_ok;
      case 'V':
        printf("neobyter %s (NBZ3 streaming format v%u, FIPS 180-4 SHA-256 multi-round + 8-codec ultra)\n",
               NBZ_VERSION_STR, NBZ_FORMAT_VERSION);
        goto cleanup_ok;
      default:
        fprintf(stderr, "Run '%s --help' for usage.\n", argv[0]);
        goto cleanup_fail;
    }
  }

  int mode_remove = (remove_globs.count > 0U && !mode_create && !mode_append) ? 1 : 0;
  int mode_sum = (mode_create || mode_append ? 1 : 0) + mode_extract + mode_list + mode_test + mode_remove;
  if (mode_sum == 0) {
    fprintf(stderr, "[neobyter] error: specify an operation mode (-c, -a, -x, -l, -t, or --remove).\n");
    goto cleanup_fail;
  }
  if (mode_sum > 1) {
    fprintf(stderr, "[neobyter] error: conflicting operation modes specified.\n");
    goto cleanup_fail;
  }

  int n_pos = argc - optind;
  char **pos_args = argv + optind;

  /* --------------------------------------------------------------------------
   * MODE 1: LIST (-l) or TEST (-t / --test)
   * -------------------------------------------------------------------------- */
  if (mode_list || mode_test) {
    /* `./neobyter --test` with no archive argument unconditionally runs the built-in self-test!
     * (Use `./neobyter -t -` to verify an archive piped from standard input.) */
    if (mode_test && n_pos == 0) {
      nbz_setup_signals_and_tty(0);
      int rc = nbz_run_builtin_selftest(num_threads);
      if (rc != 0) goto cleanup_fail;
      goto cleanup_ok;
    }
    if (mode_list && n_pos == 0 && isatty(STDIN_FILENO)) {
      fprintf(stderr, "[neobyter] error: missing archive path for -l (pass '-' to read from standard input).\n");
      goto cleanup_fail;
    }

    if (opt_chdir && chdir(opt_chdir) != 0) {
      fprintf(stderr, "[neobyter] error: cannot chdir to '%s': %s\n", opt_chdir, strerror(errno));
      goto cleanup_fail;
    }
    nbz_setup_signals_and_tty(0);

    int count_targets = (n_pos > 0) ? n_pos : 1;
    for (int ti = 0; ti < count_targets; ++ti) {
      const char *in_p = (n_pos > 0) ? pos_args[ti] : "-";
      FILE *fp = (strcmp(in_p, "-") == 0) ? stdin : fopen(in_p, "rb");
      if (!fp) {
        fprintf(stderr, "[neobyter] error: cannot open '%s': %s\n", in_p, strerror(errno));
        goto cleanup_fail;
      }

      nbz_archive_info_t info;
      nbz_tar_sink_t ts_val;
      memset(&ts_val, 0, sizeof(ts_val));
      ts_val.verify_only = 1;
      ts_val.pax_size    = UINT64_MAX;

      if (mode_test) {
        nbz_test_sink_ctx_t tctx = { &info, &ts_val };
        int ok = nbz_stream_decode_nbz3(fp, in_p, 1, opt_verify_checksum, num_threads,
                                        nbz_test_sink_cb, &tctx, &info);
        if (fp != stdin) fclose(fp);
        if (!ok) {
          nbz_tar_sink_cleanup(&ts_val);
          goto cleanup_fail;
        }
        if ((info.flags & NBZ_FLAG_IS_TAR) && !nbz_tar_sink_finalize(&ts_val)) {
          nbz_tar_sink_cleanup(&ts_val);
          nbz_free_archive_info(&info);
          fprintf(stderr, "[neobyter] error: corrupted inner TAR structure in '%s'.\n", in_p);
          goto cleanup_fail;
        }
        nbz_tar_sink_cleanup(&ts_val);
        if (!g_opt_quiet) {
          char orig_s[32];
          format_bytes(info.orig_total_bytes, orig_s, sizeof(orig_s));
          printf("OK: %s (%u block%s, %s uncompressed, SHA-256 verified)\n",
                 in_p, info.num_blocks, (info.num_blocks == 1U) ? "" : "s", orig_s);
        }
        nbz_free_archive_info(&info);
        continue;
      }

      /* List mode (-l): O(1) memory metadata & NBZI read */
      int ok = nbz_stream_decode_nbz3(fp, in_p, 0, opt_verify_checksum, 1, NULL, NULL, &info);
      if (fp != stdin) fclose(fp);
      if (!ok) goto cleanup_fail;

      char orig_s[32], bsz_s[32];
      format_bytes(info.orig_total_bytes, orig_s, sizeof(orig_s));
      format_bytes(info.block_size,       bsz_s,  sizeof(bsz_s));
      printf("Archive: %s | format=NBZ3 v%u | type=%s | mode=%s (-%u) | blocks=%u (%s) | orig=%s%s\n",
             in_p, NBZ_FORMAT_VERSION,
             (info.flags & NBZ_FLAG_IS_TAR) ? "tar.nbz" : "single-file",
             (info.flags & NBZ_FLAG_ULTRA_MODE) ? "ultra-8algo" : "sha256-multiround",
             info.level, info.num_blocks, bsz_s, orig_s,
             (info.flags & NBZ_FLAG_HAS_CDC) ? " | CDC-dedup" : "");

      if (g_opt_verbose && info.blk_meta_list) {
        for (uint32_t b = 0U; b < info.num_blocks; ++b) {
          nbz_dec_blk_t *bi = &info.blk_meta_list[b];
          printf("  [block %u] %u B -> %u B | rounds=%u | codec=%s%s\n",
                 b, bi->raw_slice_len, bi->comp_len, bi->rounds,
                 (bi->rounds == 0U) ? "raw-stored" : nbz_codec_name(bi->top_codec),
                 (bi->blk_flags & NBZ_BLK_FLAG_CDC) ? "+cdc" : "");
        }
      }
      if (info.flags & NBZ_FLAG_IS_TAR) {
        for (uint32_t i = 0U; i < info.tar_index_cnt; ++i) {
          nbz_tar_entry_meta_t *e = &info.tar_index[i];
          char tc = (e->typeflag == '5') ? 'd' : ((e->typeflag == '2') ? 'l' : '-');
          printf("  [#%-4u] %c%04o  %10" PRIu64 " B  %s%s%s\n",
                 e->seq_no, tc, e->mode & 07777U, e->size, e->path,
                 (e->typeflag == '2') ? " -> " : "",
                 (e->typeflag == '2') ? e->linkname : "");
        }
      } else if (info.smeta.present) {
        printf("  [#1   ] -%04o  %10" PRIu64 " B  %s\n",
               info.smeta.mode & 07777U, info.orig_total_bytes, info.smeta.name);
      }
      nbz_free_archive_info(&info);
    }
    goto cleanup_ok;
  }

  /* --------------------------------------------------------------------------
   * MODE 2: STREAMING REMOVE (--remove <glob> <archive.tar.nbz>)
   * -------------------------------------------------------------------------- */
  if (mode_remove) {
    const char *arch_p = opt_output ? opt_output : ((n_pos >= 1) ? pos_args[0] : NULL);
    if (!arch_p || strcmp(arch_p, "-") == 0) {
      fprintf(stderr, "[neobyter] error: --remove requires a .tar.nbz archive file path.\n");
      goto cleanup_fail;
    }
    if (opt_chdir && chdir(opt_chdir) != 0) {
      fprintf(stderr, "[neobyter] error: cannot chdir to '%s': %s\n", opt_chdir, strerror(errno));
      goto cleanup_fail;
    }
    nbz_setup_signals_and_tty(1);

    /* Quick header/NBZI pass to verify archive is IS_TAR and inspect block_size/flags */
    FILE *ifp = fopen(arch_p, "rb");
    if (!ifp) {
      fprintf(stderr, "[neobyter] error: cannot open '%s': %s\n", arch_p, strerror(errno));
      goto cleanup_fail;
    }
    nbz_archive_info_t hinfo;
    if (!nbz_stream_decode_nbz3(ifp, arch_p, 0, opt_verify_checksum, 1, NULL, NULL, &hinfo)) {
      fclose(ifp);
      goto cleanup_fail;
    }
    if (!(hinfo.flags & NBZ_FLAG_IS_TAR)) {
      fclose(ifp);
      nbz_free_archive_info(&hinfo);
      fprintf(stderr, "[neobyter] error: '%s' is a single-file archive, not a .tar.nbz archive.\n", arch_p);
      goto cleanup_fail;
    }
    rewind(ifp);

    if (opt_dry_run) {
      nbz_tar_sink_t ts;
      memset(&ts, 0, sizeof(ts));
      ts.repack_mode  = 1;
      ts.dry_run      = 1;
      ts.remove_globs = &remove_globs;
      ts.pax_size     = UINT64_MAX;
      nbz_archive_info_t dinfo;
      int dok = nbz_stream_decode_nbz3(ifp, arch_p, 1, opt_verify_checksum, num_threads,
                                       nbz_tar_sink_cb, &ts, &dinfo);
      fclose(ifp);
      nbz_free_archive_info(&hinfo);
      nbz_free_archive_info(&dinfo);
      uint32_t removed = ts.matched_cnt;
      nbz_tar_sink_cleanup(&ts);
      if (!dok) goto cleanup_fail;
      if (removed == 0U) {
        fprintf(stderr, "[neobyter] error: no archive members matched --remove pattern.\n");
        goto cleanup_fail;
      }
      goto cleanup_ok;
    }

    char tmp_p[PATH_MAX + 32];
    snprintf(tmp_p, sizeof(tmp_p), "%.4000s.nbztmp.%d", arch_p, (int)getpid());
    snprintf(g_temp_unlink_path, sizeof(g_temp_unlink_path), "%s", tmp_p);
    FILE *ofp = fopen(tmp_p, "wb");
    if (!ofp) {
      fclose(ifp);
      nbz_free_archive_info(&hinfo);
      fprintf(stderr, "[neobyter] error: cannot create temporary file '%s': %s\n", tmp_p, strerror(errno));
      goto cleanup_fail;
    }

    nbz_stream_encoder_t enc;
    nbz_tar_index_list_t tlist = { NULL, 0U, 0U };
    int use_ultra = ultra_mode || ((hinfo.flags & NBZ_FLAG_ULTRA_MODE) != 0U);
    int use_nometa = opt_no_metadata || ((hinfo.flags & NBZ_FLAG_NO_METADATA) != 0U);
    if (!nbz_enc_init(&enc, ofp, hinfo.block_size, level, use_ultra, num_threads, 1, use_nometa, NULL, 0ULL)) {
      fclose(ifp); fclose(ofp); (void)unlink(tmp_p); g_temp_unlink_path[0] = '\0';
      nbz_free_archive_info(&hinfo);
      goto cleanup_fail;
    }

    nbz_tar_sink_t ts;
    memset(&ts, 0, sizeof(ts));
    ts.repack_mode  = 1;
    ts.repack_enc   = &enc;
    ts.repack_idx   = &tlist;
    ts.remove_globs = &remove_globs;
    ts.no_meta      = use_nometa;
    ts.pax_size     = UINT64_MAX;

    nbz_archive_info_t dinfo;
    int ok = nbz_stream_decode_nbz3(ifp, arch_p, 1, opt_verify_checksum, num_threads,
                                    nbz_tar_sink_cb, &ts, &dinfo) &&
             nbz_tar_sink_finalize(&ts);
    fclose(ifp);
    nbz_free_archive_info(&hinfo);
    nbz_free_archive_info(&dinfo);
    uint32_t removed = ts.matched_cnt;
    nbz_tar_sink_cleanup(&ts);

    if (!ok || removed == 0U) {
      nbz_enc_abort(&enc);
      free(tlist.items);
      fclose(ofp);
      (void)unlink(tmp_p);
      g_temp_unlink_path[0] = '\0';
      if (ok && removed == 0U) {
        fprintf(stderr, "[neobyter] error: no archive members matched --remove pattern.\n");
      }
      goto cleanup_fail;
    }

    uint8_t z1024[1024];
    memset(z1024, 0, sizeof(z1024));
    uint64_t written = 0ULL;
    ok = nbz_enc_write(&enc, z1024, sizeof(z1024)) &&
         nbz_enc_finish(&enc, tlist.items, tlist.count, &written);
    free(tlist.items);
    if (fclose(ofp) != 0) ok = 0;
    if (!ok || rename(tmp_p, arch_p) != 0) {
      (void)unlink(tmp_p);
      g_temp_unlink_path[0] = '\0';
      fprintf(stderr, "[neobyter] error: failed updating archive '%s'.\n", arch_p);
      goto cleanup_fail;
    }
    g_temp_unlink_path[0] = '\0';
    goto cleanup_ok;
  }

  /* --------------------------------------------------------------------------
   * MODE 3: STREAMING EXTRACT (-x)
   * -------------------------------------------------------------------------- */
  if (mode_extract) {
    if (n_pos == 0 && isatty(STDIN_FILENO)) {
      fprintf(stderr, "[neobyter] error: missing archive operand for -x (pass '-' to read from standard input).\n");
      goto cleanup_fail;
    }
    const char *in_p = (n_pos >= 1) ? pos_args[0] : "-";
    const char *dest_p = opt_output ? opt_output : (opt_to_stdout ? "-" : ((n_pos >= 2) ? pos_args[1] : NULL));

    FILE *in_fp = NULL;
    if (strcmp(in_p, "-") == 0) {
      in_fp = stdin;
    } else {
      in_fp = fopen(in_p, "rb");
      if (!in_fp) {
        fprintf(stderr, "[neobyter] error: cannot open '%s': %s\n", in_p, strerror(errno));
        goto cleanup_fail;
      }
    }
    if (dest_p && same_file_on_disk(in_p, dest_p)) {
      if (in_fp != stdin) fclose(in_fp);
      fprintf(stderr, "[neobyter] error: input and output refer to the same file ('%s').\n", in_p);
      goto cleanup_fail;
    }

    nbz_setup_signals_and_tty(0);

    /* Peek first 32+META bytes on seekable files OR detect IS_TAR from header */
    uint8_t peek_hdr[32];
    if (fread_full(peek_hdr, 32U, in_fp) != 32U) {
      if (in_fp != stdin) fclose(in_fp);
      fprintf(stderr, "[neobyter] error: '%s' is empty or truncated.\n", in_p);
      goto cleanup_fail;
    }
    if (read_be32(peek_hdr) != NBZ_MAGIC_HDR || peek_hdr[4] != NBZ_FORMAT_VERSION) {
      if (in_fp != stdin) fclose(in_fp);
      fprintf(stderr, "[neobyter] error: '%s' is not a valid NBZ3 v%u archive.\n", in_p, NBZ_FORMAT_VERSION);
      goto cleanup_fail;
    }
    uint8_t hdig[32];
    nbz_sha256_buf(peek_hdr, 24U, hdig);
    if (memcmp(hdig, peek_hdr + 24U, 8U) != 0) {
      if (in_fp != stdin) fclose(in_fp);
      fprintf(stderr, "[neobyter] error: '%s' has a corrupted NBZ3 header checksum.\n", in_p);
      goto cleanup_fail;
    }
    uint8_t peek_flags = peek_hdr[5];

    nbz_single_meta_t peek_smeta;
    memset(&peek_smeta, 0, sizeof(peek_smeta));
    const uint8_t *pre_hdr_ptr = peek_hdr;

    if (fseeko(in_fp, 0, SEEK_SET) == 0) {
      pre_hdr_ptr = NULL;
      if (!(peek_flags & NBZ_FLAG_IS_TAR)) {
        (void)fskip_bytes(in_fp, 32ULL);
        uint8_t tag_b[8];
        if (fread_full(tag_b, 8U, in_fp) == 8U && read_be32(tag_b) == NBZ_MAGIC_META) {
          uint32_t mlen = read_be32(tag_b + 4U);
          uint8_t mf[320];
          if (mlen >= 22U && mlen <= 300U && fread_full(mf + 8U, mlen + 8U, in_fp) == mlen + 8U) {
            uint16_t nl = read_be16(mf + 28U);
            if (22U + (uint32_t)nl == mlen) {
              peek_smeta.mode  = read_be32(mf + 8U);
              peek_smeta.mtime = (int64_t)read_be64(mf + 20U);
              memcpy(peek_smeta.name, mf + 30U, nl);
              peek_smeta.name[nl] = '\0';
              peek_smeta.present = 1;
            }
          }
        }
        (void)fseeko(in_fp, 0, SEEK_SET);
      }
    }

    if (opt_chdir) {
      (void)mkdir_parents(opt_chdir, 0755U);
      (void)mkdir(opt_chdir, 0755U);
      if (chdir(opt_chdir) != 0) {
        if (in_fp != stdin) fclose(in_fp);
        fprintf(stderr, "[neobyter] error: cannot chdir to '%s': %s\n", opt_chdir, strerror(errno));
        goto cleanup_fail;
      }
    }

    if (!(peek_flags & NBZ_FLAG_IS_TAR)) {
      char auto_dest[1024];
      if (!dest_p) {
        if (strcmp(in_p, "-") == 0) {
          dest_p = "-";
        } else if (peek_smeta.present && peek_smeta.name[0] != '\0') {
          if (!nbz_sanitize_arc_path(peek_smeta.name, auto_dest, sizeof(auto_dest))) {
            snprintf(auto_dest, sizeof(auto_dest), "extracted.out");
          }
          dest_p = auto_dest;
        } else {
          const char *b = strrchr(in_p, '/');
          b = b ? (b + 1) : in_p;
          snprintf(auto_dest, sizeof(auto_dest), "%s", b);
          size_t l = strlen(auto_dest);
          if (l > 4U && strcasecmp(auto_dest + l - 4U, ".nbz") == 0) auto_dest[l - 4U] = '\0';
          else snprintf(auto_dest, sizeof(auto_dest), "%s.out", b);
          dest_p = auto_dest;
        }
      } else if (strcmp(dest_p, "-") != 0 && is_dir_path(dest_p)) {
        const char *fname = (peek_smeta.present && peek_smeta.name[0] != '\0') ? peek_smeta.name : "extracted.out";
        char clean_n[512];
        if (!nbz_sanitize_arc_path(fname, clean_n, sizeof(clean_n))) snprintf(clean_n, sizeof(clean_n), "extracted.out");
        snprintf(auto_dest, sizeof(auto_dest), "%s/%s", dest_p, clean_n);
        dest_p = auto_dest;
      }

      FILE *ofp = NULL;
      char tmp_dst[1060];
      tmp_dst[0] = '\0';
      if (!opt_dry_run) {
        if (strcmp(dest_p, "-") == 0) {
          ofp = stdout;
        } else {
          struct stat st_ex;
          if (lstat(dest_p, &st_ex) == 0) {
            if (opt_no_clobber) {
              if (!g_opt_quiet) fprintf(stderr, "[neobyter] skipping existing '%s' (--no-clobber).\n", dest_p);
              if (in_fp != stdin) fclose(in_fp);
              goto cleanup_ok;
            }
            if (!opt_force && S_ISREG(st_ex.st_mode) && same_file_on_disk(in_p, dest_p)) {
              if (in_fp != stdin) fclose(in_fp);
              fprintf(stderr, "[neobyter] error: refusing to overwrite source '%s'.\n", dest_p);
              goto cleanup_fail;
            }
          }
          (void)mkdir_parents(dest_p, 0755U);
          snprintf(tmp_dst, sizeof(tmp_dst), "%.1020s.nbzext.%d", dest_p, (int)getpid());
          snprintf(g_temp_unlink_path, sizeof(g_temp_unlink_path), "%s", tmp_dst);
          ofp = fopen(tmp_dst, "wb");
          if (!ofp) {
            if (in_fp != stdin) fclose(in_fp);
            g_temp_unlink_path[0] = '\0';
            fprintf(stderr, "[neobyter] error: cannot write '%s': %s\n", dest_p, strerror(errno));
            goto cleanup_fail;
          }
        }
      }

      /* Re-feed peek_hdr if stream was non-seekable by rewinding or passing via custom wrapper */
      nbz_single_extract_sink_t ssink;
      memset(&ssink, 0, sizeof(ssink));
      ssink.ofp       = ofp;
      ssink.dry_run   = opt_dry_run;
      ssink.has_range = has_byte_range;
      ssink.range_off = range_off;
      ssink.range_len = range_len;

      nbz_archive_info_t info;
      int ok = nbz_stream_decode_nbz3_ex(in_fp, in_p, pre_hdr_ptr, 1, opt_verify_checksum, num_threads,
                                         nbz_single_extract_sink_cb, &ssink, &info);
      if (in_fp != stdin) fclose(in_fp);

      if (opt_dry_run) {
        if (ok) printf("[dry-run extract] [#1] -> %s (%" PRIu64 " B)\n", dest_p, info.orig_total_bytes);
        nbz_free_archive_info(&info);
        if (!ok) goto cleanup_fail;
        goto cleanup_ok;
      }

      if (ofp == stdout) {
        fflush(stdout);
      } else if (ofp) {
        if (fclose(ofp) != 0) ok = 0;
        if (!ok || rename(tmp_dst, dest_p) != 0) {
          (void)unlink(tmp_dst);
          g_temp_unlink_path[0] = '\0';
          nbz_free_archive_info(&info);
          goto cleanup_fail;
        }
        g_temp_unlink_path[0] = '\0';
        if (!opt_no_metadata && info.smeta.present && !has_byte_range) {
          nbz_apply_entry_times_and_mode(dest_p, info.smeta.mode, info.smeta.mtime, 0);
        }
      }
      nbz_free_archive_info(&info);
      if (!ok) goto cleanup_fail;
      goto cleanup_ok;
    }

    /* Multi-file .tar.nbz streaming extraction */
    nbz_tar_sink_t ts;
    memset(&ts, 0, sizeof(ts));
    ts.base_dir      = (dest_p && strcmp(dest_p, "-") != 0) ? dest_p : ".";
    ts.to_stdout     = (opt_to_stdout || (dest_p && strcmp(dest_p, "-") == 0)) ? 1 : 0;
    ts.dry_run       = opt_dry_run;
    ts.no_clobber    = opt_no_clobber;
    ts.no_meta       = opt_no_metadata || ((peek_flags & NBZ_FLAG_NO_METADATA) != 0U);
    ts.no_hidden     = opt_no_hidden;
    ts.has_range     = has_byte_range;
    ts.range_off     = range_off;
    ts.range_len     = range_len;
    ts.extract_globs = &extract_file_globs;
    ts.include_globs = &include_globs;
    ts.exclude_globs = &exclude_globs;
    ts.pax_size      = UINT64_MAX;

    nbz_archive_info_t info;
    int ok = nbz_stream_decode_nbz3_ex(in_fp, in_p, pre_hdr_ptr, 1, opt_verify_checksum, num_threads,
                                       nbz_tar_sink_cb, &ts, &info) &&
             nbz_tar_sink_finalize(&ts);
    if (in_fp != stdin) fclose(in_fp);
    if (ts.to_stdout) fflush(stdout);

    uint32_t extracted_cnt = ts.matched_cnt;
    nbz_tar_sink_cleanup(&ts);
    nbz_free_archive_info(&info);

    if (!ok) goto cleanup_fail;
    if (extract_file_globs.count > 0U && extracted_cnt == 0U) {
      fprintf(stderr, "[neobyter] error: no archive member matched --extract-file pattern.\n");
      goto cleanup_fail;
    }
    goto cleanup_ok;
  }

  /* --------------------------------------------------------------------------
   * MODE 4: STREAMING CREATE (-c) or ADD/APPEND (-a)
   * -------------------------------------------------------------------------- */
  {
    if (n_pos == 0 && isatty(STDIN_FILENO)) {
      fprintf(stderr, "[neobyter] error: missing input file operand (pass '-' to read from standard input).\n");
      goto cleanup_fail;
    }

    const char *out_path = opt_output;
    int n_inputs = n_pos;
    char auto_out[1024];

    if (opt_to_stdout && !out_path) {
      out_path = "-";
    }
    if (!out_path) {
      if (n_pos == 0) {
        out_path = "-";
      } else if (n_pos == 1) {
        if (strcmp(pos_args[0], "-") == 0) {
          out_path = "-";
        } else {
          snprintf(auto_out, sizeof(auto_out), "%.1000s%s",
                   pos_args[0], is_dir_path(pos_args[0]) ? ".tar.nbz" : ".nbz");
          out_path = auto_out;
        }
      } else {
        out_path = pos_args[n_pos - 1];
        n_inputs = n_pos - 1;
        struct stat st_last;
        if (strcmp(out_path, "-") != 0 && stat(out_path, &st_last) == 0 &&
            !has_any_nbz_ext(out_path) && !opt_force) {
          fprintf(stderr,
                  "[neobyter] error: '%s' exists and does not end in .nbz/.tar.nbz; "
                  "use -o <archive> to specify an output path or -f to overwrite.\n",
                  out_path);
          goto cleanup_fail;
        }
      }
    }

    char resolved_out[PATH_MAX];
    resolved_out[0] = '\0';
    if (strcmp(out_path, "-") != 0) {
      if (out_path[0] == '/') {
        snprintf(resolved_out, sizeof(resolved_out), "%s", out_path);
      } else {
        char cwd[PATH_MAX];
        if (getcwd(cwd, sizeof(cwd)) && strlen(cwd) + 1U + strlen(out_path) < sizeof(resolved_out)) {
          memcpy(resolved_out, cwd, strlen(cwd));
          resolved_out[strlen(cwd)] = '/';
          strcpy(resolved_out + strlen(cwd) + 1U, out_path);
        } else {
          snprintf(resolved_out, sizeof(resolved_out), "%s", out_path);
        }
      }
      out_path = resolved_out;
    }

    if (opt_chdir && chdir(opt_chdir) != 0) {
      fprintf(stderr, "[neobyter] error: cannot chdir to '%s': %s\n", opt_chdir, strerror(errno));
      goto cleanup_fail;
    }

    for (int i = 0; i < n_inputs; ++i) {
      if (same_file_on_disk(pos_args[i], out_path)) {
        fprintf(stderr, "[neobyter] error: input and output refer to the same file ('%s').\n", pos_args[i]);
        goto cleanup_fail;
      }
    }

    struct stat st_out;
    int out_exists = (strcmp(out_path, "-") != 0 && stat(out_path, &st_out) == 0 && st_out.st_size > 0);
    int is_tar_mode = (n_inputs > 1 || has_tar_nbz_ext(out_path) ||
                       (n_inputs == 1 && strcmp(pos_args[0], "-") != 0 && is_dir_path(pos_args[0])));

    if (out_exists && (mode_create || (!is_tar_mode && mode_append)) && !opt_force && !opt_dry_run) {
      if (opt_no_clobber) {
        if (!g_opt_quiet) fprintf(stderr, "[neobyter] skipping existing '%s' (--no-clobber).\n", out_path);
        goto cleanup_ok;
      }
      fprintf(stderr, "[neobyter] error: '%s' already exists (use -f to overwrite, or use a .tar.nbz archive to append).\n", out_path);
      goto cleanup_fail;
    }

    /* Streaming Stdin or Single-File .nbz Mode (O(1) bounded memory on multi-GB files!) */
    if (!is_tar_mode) {
      const char *in_p = (n_inputs >= 1) ? pos_args[0] : "-";
      nbz_single_meta_t smeta;
      memset(&smeta, 0, sizeof(smeta));
      uint64_t expected_sz = 0ULL;
      FILE *ifp = NULL;

      if (strcmp(in_p, "-") == 0) {
        (void)nbz_session_register_file("<stdin>", "<stdin>", 0ULL, '0');
        if (opt_dry_run) {
          printf("[dry-run create] [#1] <stdin> -> %s\n", out_path);
          goto cleanup_ok;
        }
        nbz_setup_signals_and_tty(0);
        ifp = stdin;
      } else {
        struct stat st_in;
        if ((opt_deref ? stat(in_p, &st_in) : lstat(in_p, &st_in)) != 0) {
          fprintf(stderr, "[neobyter] error: cannot stat '%s': %s\n", in_p, strerror(errno));
          goto cleanup_fail;
        }
        if (!S_ISREG(st_in.st_mode)) {
          is_tar_mode = 1;
        } else {
          expected_sz = (uint64_t)st_in.st_size;
          (void)nbz_session_register_file(in_p, in_p, expected_sz, '0');
          if (opt_dry_run) {
            printf("[dry-run create] [#1] %s (%" PRIu64 " B) -> %s\n", in_p, expected_sz, out_path);
            goto cleanup_ok;
          }
          nbz_setup_signals_and_tty(1);
          g_session_files[0].state = NBZ_SF_ACTIVE;
          g_active_seq_no = 1U;

          const char *bname = strrchr(in_p, '/');
          bname = bname ? (bname + 1) : in_p;
          smeta.mode    = (uint32_t)(st_in.st_mode & 07777U);
          smeta.uid     = (uint32_t)st_in.st_uid;
          smeta.gid     = (uint32_t)st_in.st_gid;
          smeta.mtime   = (int64_t)st_in.st_mtime;
          snprintf(smeta.name, sizeof(smeta.name), "%s", bname);
          smeta.present = 1;

          ifp = fopen(in_p, "rb");
          if (!ifp) {
            fprintf(stderr, "[neobyter] error: cannot open '%s': %s\n", in_p, strerror(errno));
            goto cleanup_fail;
          }
        }
      }

      if (!is_tar_mode) {
        char tmp_p[PATH_MAX + 32];
        tmp_p[0] = '\0';
        FILE *ofp = NULL;
        if (strcmp(out_path, "-") == 0) {
          ofp = stdout;
        } else {
          (void)mkdir_parents(out_path, 0755U);
          snprintf(tmp_p, sizeof(tmp_p), "%.4000s.nbztmp.%d", out_path, (int)getpid());
          snprintf(g_temp_unlink_path, sizeof(g_temp_unlink_path), "%s", tmp_p);
          ofp = fopen(tmp_p, "wb");
          if (!ofp) {
            if (ifp != stdin) fclose(ifp);
            g_temp_unlink_path[0] = '\0';
            fprintf(stderr, "[neobyter] error: cannot write '%s': %s\n", out_path, strerror(errno));
            goto cleanup_fail;
          }
        }

        if (g_opt_verbose && !g_opt_quiet) {
          char sz_s[32], bs_s[32];
          format_bytes(expected_sz, sz_s, sizeof(sz_s));
          format_bytes((uint64_t)block_size, bs_s, sizeof(bs_s));
          fprintf(stderr, "[neobyter] archiving [#1] %s (%s) | mode=%s (-%d) | block=%s\n",
                  in_p, (ifp == stdin) ? "stream" : sz_s,
                  ultra_mode ? "ultra-8algo" : "sha256-multiround", level, bs_s);
        }

        nbz_stream_encoder_t enc;
        if (!nbz_enc_init(&enc, ofp, block_size, level, ultra_mode, num_threads,
                          0, opt_no_metadata, &smeta, expected_sz)) {
          if (ifp != stdin) fclose(ifp);
          if (ofp != stdout) { fclose(ofp); (void)unlink(tmp_p); g_temp_unlink_path[0] = '\0'; }
          goto cleanup_fail;
        }

        const size_t io_cap = 262144U;
        uint8_t *io_buf = (uint8_t *)malloc(io_cap);
        int wok = (io_buf != NULL);
        while (wok && !g_stop_and_save) {
          nbz_poll_hotkeys();
          if (g_abort_signal) { wok = 0; break; }
          size_t r = fread(io_buf, 1U, io_cap, ifp);
          if (r > 0U) {
            if (!nbz_enc_write(&enc, io_buf, r)) { wok = 0; break; }
          }
          if (r < io_cap) {
            if (ferror(ifp)) {
              if (errno == EINTR) { clearerr(ifp); continue; }
              wok = 0;
            }
            break;
          }
        }
        free(io_buf);
        if (ifp != stdin) fclose(ifp);

        uint64_t written = 0ULL;
        if (wok) {
          wok = nbz_enc_finish(&enc, NULL, 0U, &written);
        } else {
          nbz_enc_abort(&enc);
        }

        if (ofp == stdout) {
          fflush(stdout);
        } else {
          if (fclose(ofp) != 0) wok = 0;
          if (!wok || rename(tmp_p, out_path) != 0) {
            (void)unlink(tmp_p);
            g_temp_unlink_path[0] = '\0';
            fprintf(stderr, "[neobyter] error: failed writing '%s'.\n", out_path);
            goto cleanup_fail;
          }
          g_temp_unlink_path[0] = '\0';
        }
        if (g_session_count > 0U) g_session_files[0].state = NBZ_SF_DONE;
        if (!wok) goto cleanup_fail;
        goto cleanup_ok;
      }
    }

    /* Streaming Multi-File / Directory .tar.nbz Mode (supports new create & -a append in O(1) RAM!) */
    if (n_inputs == 0) {
      fprintf(stderr, "[neobyter] error: no input paths specified for .tar.nbz archive.\n");
      goto cleanup_fail;
    }

    int append_existing = (mode_append && out_exists && !opt_force) ? 1 : 0;
    nbz_archive_info_t old_info;
    memset(&old_info, 0, sizeof(old_info));
    if (append_existing) {
      FILE *efp = fopen(out_path, "rb");
      if (!efp) {
        fprintf(stderr, "[neobyter] error: cannot open existing archive '%s': %s\n", out_path, strerror(errno));
        goto cleanup_fail;
      }
      if (!nbz_stream_decode_nbz3(efp, out_path, 0, opt_verify_checksum, 1, NULL, NULL, &old_info)) {
        fclose(efp);
        goto cleanup_fail;
      }
      fclose(efp);
      if (!(old_info.flags & NBZ_FLAG_IS_TAR)) {
        nbz_free_archive_info(&old_info);
        fprintf(stderr, "[neobyter] error: cannot append multiple files to single-file archive '%s' (use -f to replace).\n", out_path);
        goto cleanup_fail;
      }
      for (uint32_t i = 0U; i < old_info.tar_index_cnt; ++i) {
        nbz_tar_entry_meta_t *e = &old_info.tar_index[i];
        if (remove_globs.count > 0U && nbz_matches_any_glob(&remove_globs, e->path)) continue;
        uint32_t sid = nbz_session_register_file(e->path, e->path, e->size, e->typeflag);
        if (sid > 0U) g_session_files[sid - 1U].state = NBZ_SF_DONE;
      }
    }

    uint32_t new_files_start = g_session_count;

    nbz_walk_ctx_t wctx;
    memset(&wctx, 0, sizeof(wctx));
    wctx.recursive      = opt_recursive;
    wctx.deref_symlinks = opt_deref;
    wctx.no_hidden      = opt_no_hidden;
    wctx.no_meta        = opt_no_metadata;
    wctx.dry_run        = opt_dry_run;
    wctx.include_globs  = include_globs;
    wctx.exclude_globs  = exclude_globs;
    wctx.out_abs_path   = (strcmp(out_path, "-") != 0) ? out_path : NULL;
    if (out_exists) {
      wctx.has_out_id = 1;
      wctx.out_dev    = st_out.st_dev;
      wctx.out_ino    = st_out.st_ino;
    }

    for (int i = 0; i < n_inputs; ++i) {
      if (!nbz_collect_path_for_session(pos_args[i], pos_args[i], &wctx)) {
        nbz_free_archive_info(&old_info);
        goto cleanup_fail;
      }
    }

    if (opt_dry_run) {
      for (uint32_t i = new_files_start; i < g_session_count; ++i) {
        nbz_session_file_t *sf = &g_session_files[i];
        printf("[dry-run archive] [#%-4u] %c  %10" PRIu64 " B  %s\n",
               sf->seq_no, sf->typeflag, sf->size_bytes, sf->arc_path);
      }
      nbz_free_archive_info(&old_info);
      goto cleanup_ok;
    }

    uint64_t est_total = append_existing ? old_info.orig_total_bytes : 1024ULL;
    for (uint32_t i = new_files_start; i < g_session_count; ++i) {
      est_total += 512ULL + ((g_session_files[i].size_bytes + 511ULL) & ~511ULL);
    }

    char tmp_p[PATH_MAX + 32];
    tmp_p[0] = '\0';
    FILE *ofp = NULL;
    if (strcmp(out_path, "-") == 0) {
      ofp = stdout;
    } else {
      (void)mkdir_parents(out_path, 0755U);
      snprintf(tmp_p, sizeof(tmp_p), "%.4000s.nbztmp.%d", out_path, (int)getpid());
      snprintf(g_temp_unlink_path, sizeof(g_temp_unlink_path), "%s", tmp_p);
      ofp = fopen(tmp_p, "wb");
      if (!ofp) {
        nbz_free_archive_info(&old_info);
        g_temp_unlink_path[0] = '\0';
        fprintf(stderr, "[neobyter] error: cannot create '%s': %s\n", out_path, strerror(errno));
        goto cleanup_fail;
      }
    }

    nbz_setup_signals_and_tty(1);

    nbz_stream_encoder_t enc;
    nbz_tar_index_list_t tlist = { NULL, 0U, 0U };
    if (!nbz_enc_init(&enc, ofp, block_size, level, ultra_mode, num_threads,
                      1, opt_no_metadata, NULL, est_total)) {
      nbz_free_archive_info(&old_info);
      if (ofp != stdout) { fclose(ofp); (void)unlink(tmp_p); g_temp_unlink_path[0] = '\0'; }
      goto cleanup_fail;
    }

    int wok = 1;
    if (append_existing) {
      FILE *efp = fopen(out_path, "rb");
      if (!efp) {
        wok = 0;
      } else {
        nbz_tar_sink_t ts;
        memset(&ts, 0, sizeof(ts));
        ts.repack_mode  = 1;
        ts.repack_enc   = &enc;
        ts.repack_idx   = &tlist;
        ts.remove_globs = &remove_globs;
        ts.no_meta      = opt_no_metadata;
        ts.pax_size     = UINT64_MAX;
        nbz_archive_info_t dinfo;
        wok = nbz_stream_decode_nbz3(efp, out_path, 1, opt_verify_checksum, num_threads,
                                     nbz_tar_sink_cb, &ts, &dinfo) &&
              nbz_tar_sink_finalize(&ts);
        fclose(efp);
        nbz_free_archive_info(&dinfo);
        nbz_tar_sink_cleanup(&ts);
      }
    }
    nbz_free_archive_info(&old_info);

    if (wok) {
      wok = nbz_stream_session_files_to_tar(&enc, &tlist, new_files_start, opt_deref, opt_no_metadata);
    }

    uint64_t written = 0ULL;
    if (wok) {
      wok = nbz_enc_finish(&enc, tlist.items, tlist.count, &written);
    } else {
      nbz_enc_abort(&enc);
    }
    free(tlist.items);

    if (ofp == stdout) {
      fflush(stdout);
    } else {
      if (fclose(ofp) != 0) wok = 0;
      if (!wok || rename(tmp_p, out_path) != 0) {
        (void)unlink(tmp_p);
        g_temp_unlink_path[0] = '\0';
        fprintf(stderr, "[neobyter] error: failed finalizing archive '%s'.\n", out_path);
        goto cleanup_fail;
      }
      g_temp_unlink_path[0] = '\0';
    }
    if (!wok) goto cleanup_fail;
  }

cleanup_ok:
  nbz_restore_tty();
  nbz_str_list_free(&remove_globs);
  nbz_str_list_free(&extract_file_globs);
  nbz_str_list_free(&include_globs);
  nbz_str_list_free(&exclude_globs);
  free(g_session_files);
  return 0;

cleanup_fail:
  nbz_restore_tty();
  nbz_str_list_free(&remove_globs);
  nbz_str_list_free(&extract_file_globs);
  nbz_str_list_free(&include_globs);
  nbz_str_list_free(&exclude_globs);
  free(g_session_files);
  return 1;
}