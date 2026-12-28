/* neobyterx.c -- standalone ultra-compact .nbz archive & nbxp self-extracting binary extractor
 * pure c11, zero third-party dependencies, 100% deterministic integer decoding & fips 180-4 sha-256 */
#if !defined(_WIN32)
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _FILE_OFFSET_BITS
#define _FILE_OFFSET_BITS 64
#endif
#endif

#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>

#if defined(_WIN32)
#include <direct.h>
#include <io.h>
#include <process.h>
#include <windows.h>
#ifndef PATH_MAX
#define PATH_MAX 4096
#endif
#define nbx_mkdir(p, m) _mkdir(p)
#define nbx_chmod(p, m) _chmod((p), (m))
#define nbx_getpid()    ((int)_getpid())
#define nbx_fseek64     _fseeki64
#define nbx_ftell64     _ftelli64
#else
#include <fcntl.h>
#include <unistd.h>
#ifndef PATH_MAX
#define PATH_MAX 4096
#endif
#define nbx_mkdir(p, m) mkdir((p), (m))
#define nbx_chmod(p, m) chmod((p), (m))
#define nbx_getpid()    ((int)getpid())
#define nbx_fseek64     fseeko
#define nbx_ftell64     ftello
#endif

#define NBX_VERSION_STR        "1.0.0"
#define NBZ_MAGIC_HDR          0x4E425A33U /* "nbz3" */
#define NBZ_MAGIC_META         0x4D455441U /* "meta" */
#define NBZ_MAGIC_BLK3         0x424C4B33U /* "blk3" */
#define NBZ_MAGIC_NBZI         0x4E425A49U /* "nbzi" */
#define NBZ_MAGIC_NBZC         0x4E425A43U /* "nbzc" */
#define NBZ_MAGIC_END3         0x454E4433U /* "end3" */
#define NBZ_FORMAT_VERSION     3U
#define NBZ_FLAG_IS_TAR        0x01U
#define NBZ_FLAG_HAS_CDC       0x02U
#define NBZ_FLAG_HAS_CHECKSUM  0x04U
#define NBZ_MAX_BLOCK_SIZE     (64U * 1024U * 1024U)

/* 72-byte nbxp self-extracting executable overlay trailer */
#define NBXP_TRAILER_LEN       72U
static const uint8_t k_nbxp_magic[8] = { 'N', 'B', 'X', 'P', 1U, 0U, 0U, 1U };

/* ============================================================================
 * 1. big-endian helpers, varints, & fips 180-4 sha-256
 * ============================================================================ */

static inline uint16_t read_be16(const uint8_t *p) {
  return (uint16_t)(((uint16_t)p[0] << 8U) | (uint16_t)p[1]);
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
  write_be32(p, (uint32_t)(v >> 32U));
  write_be32(p + 4U, (uint32_t)(v & 0xFFFFFFFFULL));
}

static size_t put_uvarint(uint8_t *dst, uint64_t v) {
  size_t n = 0U;
  while (v >= 0x80ULL) {
    dst[n++] = (uint8_t)((v & 0x7FULL) | 0x80ULL);
    v >>= 7U;
  }
  dst[n++] = (uint8_t)v;
  return n;
}

static int get_uvarint(const uint8_t *src, size_t len, size_t *pos, uint64_t *out) {
  uint64_t val = 0ULL;
  unsigned int sh = 0U;
  size_t p = *pos;
  while (p < len) {
    uint8_t b = src[p++];
    if (sh == 63U && b > 1U) return 0;
    val |= ((uint64_t)(b & 0x7FU)) << sh;
    if ((b & 0x80U) == 0U) {
      *pos = p;
      *out = val;
      return 1;
    }
    sh += 7U;
    if (sh > 63U) return 0;
  }
  return 0;
}

static inline int64_t nbz_zz_dec64(uint64_t u) {
  return (int64_t)((u >> 1U) ^ (~(u & 1ULL) + 1ULL));
}

static size_t fread_full(void *dst, size_t n, FILE *fp) {
  uint8_t *p = (uint8_t *)dst;
  size_t got = 0U;
  while (got < n) {
    size_t r = fread(p + got, 1U, n - got, fp);
    if (r == 0U) break;
    got += r;
  }
  return got;
}

typedef struct {
  uint32_t h[8];
  uint64_t total_len;
  uint8_t  buf[64];
  size_t   buf_used;
} nbx_sha256_t;

static const uint32_t k_sha256_k[64] = {
  0x428a2f98U,0x71374491U,0xb5c0fbcfU,0xe9b5dba5U,0x3956c25bU,0x59f111f1U,0x923f82a4U,0xab1c5ed5U,
  0xd807aa98U,0x12835b01U,0x243185beU,0x550c7dc3U,0x72be5d74U,0x80deb1feU,0x9bdc06a7U,0xc19bf174U,
  0xe49b69c1U,0xefbe4786U,0x0fc19dc6U,0x240ca1ccU,0x2de92c6fU,0x4a7484aaU,0x5cb0a9dcU,0x76f988daU,
  0x983e5152U,0xa831c66dU,0xb00327c8U,0xbf597fc7U,0xc6e00bf3U,0xd5a79147U,0x06ca6351U,0x14292967U,
  0x27b70a85U,0x2e1b2138U,0x4d2c6dfcU,0x53380d13U,0x650a7354U,0x766a0abbU,0x81c2c92eU,0x92722c85U,
  0xa2bfe8a1U,0xa81a664bU,0xc24b8b70U,0xc76c51a3U,0xd192e819U,0xd6990624U,0xf40e3585U,0x106aa070U,
  0x19a4c116U,0x1e376c08U,0x2748774cU,0x34b0bcb5U,0x391c0cb3U,0x4ed8aa4aU,0x5b9cca4fU,0x682e6ff3U,
  0x748f82eeU,0x78a5636fU,0x84c87814U,0x8cc70208U,0x90befffaU,0xa4506cebU,0xbef9a3f7U,0xc67178f2U
};

static inline uint32_t rotr32(uint32_t x, unsigned int n) {
  return (x >> n) | (x << (32U - n));
}

static void nbx_sha256_block(uint32_t h[8], const uint8_t blk[64]) {
  uint32_t w[64];
  for (int i = 0; i < 16; ++i) w[i] = read_be32(blk + (size_t)i * 4U);
  for (int i = 16; i < 64; ++i) {
    uint32_t s0 = rotr32(w[i - 15], 7U) ^ rotr32(w[i - 15], 18U) ^ (w[i - 15] >> 3U);
    uint32_t s1 = rotr32(w[i - 2], 17U) ^ rotr32(w[i - 2], 19U) ^ (w[i - 2] >> 10U);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }
  uint32_t a=h[0], b=h[1], c=h[2], d=h[3], e=h[4], f=h[5], g=h[6], hh=h[7];
  for (int i = 0; i < 64; ++i) {
    uint32_t S1 = rotr32(e, 6U) ^ rotr32(e, 11U) ^ rotr32(e, 25U);
    uint32_t ch = (e & f) ^ ((~e) & g);
    uint32_t t1 = hh + S1 + ch + k_sha256_k[i] + w[i];
    uint32_t S0 = rotr32(a, 2U) ^ rotr32(a, 13U) ^ rotr32(a, 22U);
    uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
    uint32_t t2 = S0 + mj;
    hh = g; g = f; f = e; e = d + t1;
    d = c; c = b; b = a; a = t1 + t2;
  }
  h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
}

static void nbx_sha256_init(nbx_sha256_t *c) {
  c->h[0]=0x6a09e667U; c->h[1]=0xbb67ae85U; c->h[2]=0x3c6ef372U; c->h[3]=0xa54ff53aU;
  c->h[4]=0x510e527fU; c->h[5]=0x9b05688cU; c->h[6]=0x1f83d9abU; c->h[7]=0x5be0cd19U;
  c->total_len = 0ULL;
  c->buf_used  = 0U;
}

static void nbx_sha256_update(nbx_sha256_t *c, const void *data, size_t len) {
  const uint8_t *p = (const uint8_t *)data;
  c->total_len += (uint64_t)len;
  if (c->buf_used > 0U) {
    size_t take = 64U - c->buf_used;
    if (take > len) take = len;
    memcpy(c->buf + c->buf_used, p, take);
    c->buf_used += take;
    p += take; len -= take;
    if (c->buf_used == 64U) {
      nbx_sha256_block(c->h, c->buf);
      c->buf_used = 0U;
    }
  }
  while (len >= 64U) {
    nbx_sha256_block(c->h, p);
    p += 64U; len -= 64U;
  }
  if (len > 0U) {
    memcpy(c->buf, p, len);
    c->buf_used = len;
  }
}

static void nbx_sha256_final(nbx_sha256_t *c, uint8_t out[32]) {
  uint64_t bits = c->total_len * 8ULL;
  c->buf[c->buf_used++] = 0x80U;
  if (c->buf_used > 56U) {
    memset(c->buf + c->buf_used, 0, 64U - c->buf_used);
    nbx_sha256_block(c->h, c->buf);
    c->buf_used = 0U;
  }
  memset(c->buf + c->buf_used, 0, 56U - c->buf_used);
  write_be64(c->buf + 56U, bits);
  nbx_sha256_block(c->h, c->buf);
  for (int i = 0; i < 8; ++i) write_be32(out + (size_t)i * 4U, c->h[i]);
}

static void nbx_sha256_buf(const void *data, size_t len, uint8_t out[32]) {
  nbx_sha256_t c;
  nbx_sha256_init(&c);
  nbx_sha256_update(&c, data, len);
  nbx_sha256_final(&c, out);
}

/* ============================================================================
 * 2. nbz3 core entropy, lz77, lzp, ustar-512, & 536.87m visual vec2d decoders
 * ============================================================================ */

#define RANS_SCALE_BITS 12U
#define RANS_SCALE      (1U << RANS_SCALE_BITS)
#define RANS_BYTE_L     (1U << 23U)

static int nbz_rle0_decode_safe(const uint8_t *in_buf, size_t in_len, uint8_t *out_buf, size_t orig_len) {
  size_t ip = 0U, op = 0U;
  while (ip < in_len) {
    if (in_buf[ip] <= 1U) {
      size_t run = 0U, mult = 1U;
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

static int nbz_rans0_decode_raw_safe(const uint8_t *in_buf, size_t in_len, uint8_t *out_buf, size_t orig_len) {
  if (orig_len == 0U) return (in_len == 0U) ? 1 : 0;
  if (!in_buf || in_len < 2U || !out_buf) return 0;
  if (in_buf[0] == 0x01U) {
    if (in_len != 2U) return 0;
    memset(out_buf, in_buf[1], orig_len);
    return 1;
  }
  if (in_buf[0] != 0x02U || in_len < 49U) return 0;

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

  uint8_t *slot2sym = (uint8_t *)malloc(RANS_SCALE);
  if (!slot2sym) return 0;
  cum[0] = 0U;
  for (int s = 0; s < 256; ++s) {
    cum[s + 1] = (uint16_t)(cum[s] + freq[s]);
    for (uint16_t j = cum[s]; j < cum[s + 1]; ++j) slot2sym[j] = (uint8_t)s;
  }

  uint32_t st[4];
  for (int lane = 0; lane < 4; ++lane) {
    st[lane] = read_be32(in_buf + ip);
    ip += 4U;
    if (st[lane] < RANS_BYTE_L) { free(slot2sym); return 0; }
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
      if (ip >= in_len) { free(slot2sym); return 0; }
      x = (x << 8U) | (uint32_t)in_buf[ip++];
    }
    st[lane] = x;
  }
  free(slot2sym);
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

static int nbz_unpack_small_alphabet_safe(const uint8_t *in_buf, size_t clen,
                                          uint8_t *plane_out, size_t expected_plen) {
  if (clen < 2U || expected_plen == 0U) return 0;
  uint8_t hdr   = in_buf[0];
  uint32_t ucnt = (uint32_t)(hdr & 0x7FU) + 1U;
  if (ucnt > 64U) return 0;
  uint8_t sym_lut[64];
  size_t ip = 1U;
  if ((hdr & 0x80U) == 0U) {
    if (ucnt > 31U || ip + ucnt > clen) return 0;
    for (uint32_t i = 0U; i < ucnt; ++i) {
      uint8_t v = in_buf[ip++];
      if (i > 0U && v <= sym_lut[i - 1U]) return 0;
      sym_lut[i] = v;
    }
  } else {
    if (ip + 32U > clen) return 0;
    uint32_t found = 0U;
    for (uint32_t v = 0U; v < 256U; ++v) {
      if (in_buf[ip + (v >> 3U)] & (uint8_t)(1U << (v & 7U))) {
        if (found >= ucnt) return 0;
        sym_lut[found++] = (uint8_t)v;
      }
    }
    if (found != ucnt) return 0;
    ip += 32U;
  }
  uint32_t bits = (ucnt <= 1U) ? 0U : ((ucnt <= 2U) ? 1U : ((ucnt <= 4U) ? 2U :
                  ((ucnt <= 8U) ? 3U : ((ucnt <= 16U) ? 4U : ((ucnt <= 32U) ? 5U : 6U)))));
  uint64_t packed_sz = ((uint64_t)expected_plen * (uint64_t)bits + 7ULL) / 8ULL;
  if ((uint64_t)(clen - ip) != packed_sz) return 0;
  if (bits == 0U) {
    memset(plane_out, sym_lut[0], expected_plen);
    return 1;
  }
  const uint8_t *p = in_buf + ip;
  uint32_t mask = (1U << bits) - 1U;
  uint64_t bit_pos = 0ULL;
  for (size_t i = 0U; i < expected_plen; ++i) {
    size_t byte_i = (size_t)(bit_pos >> 3U);
    uint32_t sh   = (uint32_t)(bit_pos & 7ULL);
    uint32_t w    = (uint32_t)p[byte_i];
    if (sh + bits > 8U) w |= ((uint32_t)p[byte_i + 1U] << 8U);
    uint32_t idx = (w >> sh) & mask;
    if (idx >= ucnt) return 0;
    plane_out[i] = sym_lut[idx];
    bit_pos += (uint64_t)bits;
  }
  return 1;
}

static int nbz_bighash_lz_decode_raw_safe(const uint8_t *in_buf, size_t in_len, uint8_t *out_buf, size_t orig_len);
static int nbz_ctx_rans_decompress_safe(const uint8_t *in_buf, size_t in_len, uint8_t *out_buf, size_t orig_len);

static int nbz_unpack_subplane_safe(const uint8_t *src, size_t src_len, size_t *ip_io,
                                    uint8_t *plane_out, size_t expected_plen) {
  size_t ip = *ip_io;
  if (ip >= src_len) return 0;
  uint8_t mode = src[ip++];
  uint64_t clen64 = 0ULL;
  if (!get_uvarint(src, src_len, &ip, &clen64) || clen64 > (uint64_t)(src_len - ip)) return 0;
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
  } else if (mode == 2U) {
    if (!nbz_bighash_lz_decode_raw_safe(src + ip, clen, plane_out, expected_plen)) return 0;
  } else if (mode == 3U) {
    if (!nbz_unpack_small_alphabet_safe(src + ip, clen, plane_out, expected_plen)) return 0;
  } else if (mode == 4U) {
    if (!nbz_ctx_rans_decompress_safe(src + ip, clen, plane_out, expected_plen)) return 0;
  } else {
    return 0;
  }
  *ip_io = ip + clen;
  return 1;
}

static inline uint32_t nbz_ctx_hash2(uint8_t c2, uint8_t c1) {
  return (((uint32_t)c2 * 16777619U) ^ ((uint32_t)c1 * 2166136261U)) >> 22U;
}

static int nbz_ctx_rans_decompress_safe(const uint8_t *in_buf, size_t in_len, uint8_t *out_buf, size_t orig_len) {
  if (!in_buf || in_len < 4U || !out_buf || orig_len == 0U) return 0;
  size_t ip = 0U;
  uint8_t hdr = in_buf[ip++];
  int use_order2  = (hdr & 0x80U) ? 1 : 0;
  uint32_t n_grps = (uint32_t)(hdr & 0x7FU);
  if (n_grps < 2U || n_grps > 16U) return 0;

  uint32_t n_ctxs = use_order2 ? 1024U : 256U;
  size_t map_bytes = n_ctxs / 2U;
  uint8_t *packed_map = (uint8_t *)malloc(1536U);
  if (!packed_map) return 0;
  uint8_t *cmap = packed_map + 512U;
  if (!nbz_unpack_subplane_safe(in_buf, in_len, &ip, packed_map, map_bytes)) {
    free(packed_map);
    return 0;
  }
  for (size_t k = 0U; k < map_bytes; ++k) {
    cmap[2U * k]      = (uint8_t)((packed_map[k] >> 4U) & 0x0FU);
    cmap[2U * k + 1U] = (uint8_t)(packed_map[k] & 0x0FU);
    if (cmap[2U * k] >= n_grps || cmap[2U * k + 1U] >= n_grps) { free(packed_map); return 0; }
  }

  size_t grp_lens[16], grp_offs[16], grp_ends[16];
  size_t sum_len = 0U;
  for (uint32_t g = 0U; g < n_grps; ++g) {
    uint64_t gl64 = 0ULL;
    if (!get_uvarint(in_buf, in_len, &ip, &gl64) || gl64 > orig_len - sum_len) { free(packed_map); return 0; }
    grp_offs[g] = sum_len;
    grp_lens[g] = (size_t)gl64;
    sum_len    += (size_t)gl64;
    grp_ends[g] = sum_len;
  }
  if (sum_len != orig_len) { free(packed_map); return 0; }

  uint8_t *demux = (uint8_t *)malloc(orig_len);
  if (!demux) { free(packed_map); return 0; }
  for (uint32_t g = 0U; g < n_grps; ++g) {
    if (grp_lens[g] == 0U) continue;
    if (!nbz_unpack_subplane_safe(in_buf, in_len, &ip, demux + grp_offs[g], grp_lens[g])) {
      free(demux); free(packed_map);
      return 0;
    }
  }
  if (ip != in_len) { free(demux); free(packed_map); return 0; }

  size_t cur_p[16];
  memcpy(cur_p, grp_offs, sizeof(cur_p));
  uint8_t c1 = 0U, c2 = 0U;
  for (size_t i = 0U; i < orig_len; ++i) {
    uint32_t cx = use_order2 ? nbz_ctx_hash2(c2, c1) : (uint32_t)c1;
    uint8_t g = cmap[cx];
    if (cur_p[g] >= grp_ends[g]) { free(demux); free(packed_map); return 0; }
    uint8_t v = demux[cur_p[g]++];
    out_buf[i] = v;
    c2 = c1; c1 = v;
  }
  free(demux);
  free(packed_map);
  return 1;
}

static int nbz_bighash_lz_decode_raw_safe(const uint8_t *in_buf, size_t in_len,
                                          uint8_t *out_buf, size_t orig_len) {
  if (!in_buf || in_len < 8U || !out_buf || orig_len == 0U) return 0;
  size_t ip = 0U;
  uint8_t lit_mode = in_buf[ip++];
  uint64_t nm64 = 0ULL, lex64 = 0ULL, mex64 = 0ULL, eb64 = 0ULL, lit64 = 0ULL;
  if (!get_uvarint(in_buf, in_len, &ip, &nm64)  ||
      !get_uvarint(in_buf, in_len, &ip, &lex64) ||
      !get_uvarint(in_buf, in_len, &ip, &mex64) ||
      !get_uvarint(in_buf, in_len, &ip, &eb64)  ||
      !get_uvarint(in_buf, in_len, &ip, &lit64)) return 0;
  if (nm64 == 0ULL || nm64 > orig_len || lex64 > orig_len || mex64 > orig_len ||
      eb64 > orig_len * 4ULL + 64ULL || lit64 > orig_len) return 0;

  size_t n_matches = (size_t)nm64, l_ex_len = (size_t)lex64, m_ex_len = (size_t)mex64;
  size_t eb_len = (size_t)eb64, lit_len = (size_t)lit64;

  uint8_t *cmds     = (uint8_t *)malloc(n_matches);
  uint8_t *off_syms = (uint8_t *)malloc(n_matches);
  uint8_t *l_exs    = (uint8_t *)malloc(l_ex_len > 0U ? l_ex_len : 1U);
  uint8_t *m_exs    = (uint8_t *)malloc(m_ex_len > 0U ? m_ex_len : 1U);
  uint8_t *lits     = (uint8_t *)malloc(lit_len  > 0U ? lit_len  : 1U);
  if (!cmds || !off_syms || !l_exs || !m_exs || !lits) {
    free(cmds); free(off_syms); free(l_exs); free(m_exs); free(lits);
    return 0;
  }

  if (!nbz_unpack_subplane_safe(in_buf, in_len, &ip, cmds,     n_matches) ||
      !nbz_unpack_subplane_safe(in_buf, in_len, &ip, off_syms, n_matches) ||
      !nbz_unpack_subplane_safe(in_buf, in_len, &ip, l_exs,    l_ex_len)  ||
      !nbz_unpack_subplane_safe(in_buf, in_len, &ip, m_exs,    m_ex_len)  ||
      eb_len > in_len - ip) {
    free(cmds); free(off_syms); free(l_exs); free(m_exs); free(lits);
    return 0;
  }
  const uint8_t *eb_buf = in_buf + ip;
  ip += eb_len;

  int lit_ok = 0;
  if (lit_mode == 0U) {
    lit_ok = nbz_unpack_subplane_safe(in_buf, in_len, &ip, lits, lit_len) && (ip == in_len);
  } else if (lit_mode == 1U) {
    uint64_t cl64 = 0ULL;
    if (get_uvarint(in_buf, in_len, &ip, &cl64) && cl64 == (uint64_t)(in_len - ip)) {
      lit_ok = nbz_ctx_rans_decompress_safe(in_buf + ip, (size_t)cl64, lits, lit_len);
      ip += (size_t)cl64;
    }
  }
  if (!lit_ok || ip != in_len) {
    free(cmds); free(off_syms); free(l_exs); free(m_exs); free(lits);
    return 0;
  }

  size_t lx_ip = 0U, mx_ip = 0U, eb_ip = 0U, l_ip = 0U, op = 0U;
  uint64_t eb_acc = 0ULL;
  unsigned int eb_bits = 0U;
  size_t rep[4] = { 1U, 4U, 8U, 16U };

  for (size_t m = 0U; m < n_matches; ++m) {
    uint8_t tok = cmds[m];
    size_t l_cnt = (size_t)(tok >> 4U);
    size_t m_cnt = (size_t)(tok & 0x0FU);
    if (l_cnt == 15U) {
      uint64_t ex = 0ULL;
      if (!get_uvarint(l_exs, l_ex_len, &lx_ip, &ex) || ex > orig_len) {
        free(cmds); free(off_syms); free(l_exs); free(m_exs); free(lits); return 0;
      }
      l_cnt += (size_t)ex;
    }
    if (m_cnt == 15U) {
      uint64_t ex = 0ULL;
      if (!get_uvarint(m_exs, m_ex_len, &mx_ip, &ex) || ex > orig_len) {
        free(cmds); free(off_syms); free(l_exs); free(m_exs); free(lits); return 0;
      }
      m_cnt += (size_t)ex;
    }
    m_cnt += 3U;
    if (l_cnt > lit_len - l_ip || l_cnt > orig_len - op) {
      free(cmds); free(off_syms); free(l_exs); free(m_exs); free(lits); return 0;
    }
    if (l_cnt > 0U) {
      memcpy(out_buf + op, lits + l_ip, l_cnt);
      l_ip += l_cnt; op += l_cnt;
    }

    uint8_t os = off_syms[m];
    size_t dist = 0U;
    if (os < 4U) {
      dist = rep[os];
      for (int r = (int)os; r > 0; --r) rep[r] = rep[r - 1];
      rep[0] = dist;
    } else {
      unsigned int lg = (unsigned int)(os >> 1U);
      if (lg < 2U || lg > 27U) { free(cmds); free(off_syms); free(l_exs); free(m_exs); free(lits); return 0; }
      unsigned int eb = lg - 1U;
      while (eb_bits < eb && eb_ip < eb_len) {
        eb_acc = (eb_acc << 8U) | (uint64_t)eb_buf[eb_ip++];
        eb_bits += 8U;
      }
      if (eb_bits < eb) { free(cmds); free(off_syms); free(l_exs); free(m_exs); free(lits); return 0; }
      eb_bits -= eb;
      uint32_t extra = (uint32_t)((eb_acc >> eb_bits) & ((1ULL << eb) - 1ULL));
      uint32_t u = (1U << lg) | ((uint32_t)(os & 1U) << eb) | extra;
      if (u < 4U) { free(cmds); free(off_syms); free(l_exs); free(m_exs); free(lits); return 0; }
      dist = (size_t)(u - 3U);
      rep[3] = rep[2]; rep[2] = rep[1]; rep[1] = rep[0]; rep[0] = dist;
    }
    if (dist == 0U || dist > op || m_cnt > orig_len - op) {
      free(cmds); free(off_syms); free(l_exs); free(m_exs); free(lits); return 0;
    }
    size_t ref = op - dist;
    for (size_t k = 0U; k < m_cnt; ++k) out_buf[op + k] = out_buf[ref + k];
    op += m_cnt;
  }

  size_t rem_lit = lit_len - l_ip;
  int ok = (lx_ip == l_ex_len && mx_ip == m_ex_len && eb_ip == eb_len && rem_lit == orig_len - op);
  if (ok && rem_lit > 0U) {
    memcpy(out_buf + op, lits + l_ip, rem_lit);
    op += rem_lit;
  }
  free(cmds); free(off_syms); free(l_exs); free(m_exs); free(lits);
  return (ok && op == orig_len) ? 1 : 0;
}

static inline uint32_t nbz_hash4(const uint8_t *p, unsigned int hbits) {
  return (read_be32(p) * 2654435761U) >> (32U - hbits);
}
static inline uint32_t nbz_lzp_hash8(const uint8_t *p, unsigned int hbits) {
  uint64_t v = read_be64(p);
  return (uint32_t)(((v ^ (v >> 31U)) * 0x9E3779B97F4A7C15ULL) >> (64U - hbits));
}

static int nbz_bighash_ctx_lzp_decode_safe(const uint8_t *in_buf, size_t in_len,
                                           uint8_t *out_buf, size_t orig_len) {
  if (!in_buf || in_len < 4U || !out_buf || orig_len == 0U) return 0;
  uint8_t sub = in_buf[0];
  if (sub == 0U) return nbz_ctx_rans_decompress_safe(in_buf + 1U, in_len - 1U, out_buf, orig_len);
  if (sub != 1U || in_len < 6U) return 0;

  size_t ip = 1U;
  uint8_t lm = in_buf[ip++];
  uint64_t tl64 = 0ULL, ll64 = 0ULL;
  if (!get_uvarint(in_buf, in_len, &ip, &tl64) ||
      !get_uvarint(in_buf, in_len, &ip, &ll64) ||
      tl64 == 0ULL || tl64 > orig_len * 2ULL + 64ULL || ll64 > orig_len) return 0;
  size_t tok_len = (size_t)tl64, lit_len = (size_t)ll64;

  const unsigned int hbits = 18U;
  const uint32_t h_sz = 1U << hbits;
  int32_t *ht_slab = (int32_t *)calloc((size_t)h_sz * 2U, sizeof(int32_t));
  uint8_t *tok = (uint8_t *)malloc(tok_len);
  uint8_t *lit = (uint8_t *)malloc(lit_len > 0U ? lit_len : 1U);
  if (!ht_slab || !tok || !lit) { free(ht_slab); free(tok); free(lit); return 0; }
  int32_t *ht8 = ht_slab, *ht4 = ht_slab + h_sz;

  if (!nbz_unpack_subplane_safe(in_buf, in_len, &ip, tok, tok_len)) {
    free(ht_slab); free(tok); free(lit); return 0;
  }
  int lok = 0;
  if (lm == 0U) {
    lok = nbz_unpack_subplane_safe(in_buf, in_len, &ip, lit, lit_len) && (ip == in_len);
  } else if (lm == 1U) {
    uint64_t cl64 = 0ULL;
    if (get_uvarint(in_buf, in_len, &ip, &cl64) && cl64 == (uint64_t)(in_len - ip)) {
      lok = nbz_ctx_rans_decompress_safe(in_buf + ip, (size_t)cl64, lit, lit_len);
      ip += (size_t)cl64;
    }
  }
  if (!lok || ip != in_len) { free(ht_slab); free(tok); free(lit); return 0; }

  size_t tip = 0U, lip = 0U, op = 0U;
  while (op < orig_len && op < 8U) {
    if (tip >= tok_len || tok[tip++] != 0U || lip >= lit_len) { free(ht_slab); free(tok); free(lit); return 0; }
    out_buf[op++] = lit[lip++];
  }
  while (tip < tok_len) {
    if (op >= orig_len) { free(ht_slab); free(tok); free(lit); return 0; }
    uint32_t h8 = nbz_lzp_hash8(out_buf + op - 8U, hbits);
    uint32_t h4 = nbz_hash4(out_buf + op - 4U, hbits);
    int32_t p8 = ht8[h8], p4 = ht4[h4];
    ht8[h8] = (int32_t)op; ht4[h4] = (int32_t)op;

    uint8_t t = tok[tip++];
    if (t == 0U) {
      if (lip >= lit_len) { free(ht_slab); free(tok); free(lit); return 0; }
      out_buf[op++] = lit[lip++];
    } else if (t <= 127U) {
      size_t ml = (size_t)(t - 1U) + 2U;
      if (t == 127U) {
        uint64_t ex = 0ULL;
        if (!get_uvarint(tok, tok_len, &tip, &ex) || ex > orig_len) { free(ht_slab); free(tok); free(lit); return 0; }
        ml += (size_t)ex;
      }
      if (p8 < 8 || (size_t)p8 >= op || ml > orig_len - op) { free(ht_slab); free(tok); free(lit); return 0; }
      for (size_t k = 0U; k < ml; ++k) out_buf[op + k] = out_buf[(size_t)p8 + k];
      for (size_t k = 1U; k < ml; ++k) {
        ht8[nbz_lzp_hash8(out_buf + op + k - 8U, hbits)] = (int32_t)(op + k);
        ht4[nbz_hash4(out_buf + op + k - 4U, hbits)]     = (int32_t)(op + k);
      }
      op += ml;
    } else {
      size_t ml = (size_t)(t - 128U) + 3U;
      if (t == 254U) {
        uint64_t ex = 0ULL;
        if (!get_uvarint(tok, tok_len, &tip, &ex) || ex > orig_len) { free(ht_slab); free(tok); free(lit); return 0; }
        ml += (size_t)ex;
      } else if (t == 255U) {
        free(ht_slab); free(tok); free(lit); return 0;
      }
      if (p4 < 8 || (size_t)p4 >= op || ml > orig_len - op) { free(ht_slab); free(tok); free(lit); return 0; }
      for (size_t k = 0U; k < ml; ++k) out_buf[op + k] = out_buf[(size_t)p4 + k];
      for (size_t k = 1U; k < ml; ++k) {
        ht8[nbz_lzp_hash8(out_buf + op + k - 8U, hbits)] = (int32_t)(op + k);
        ht4[nbz_hash4(out_buf + op + k - 4U, hbits)]     = (int32_t)(op + k);
      }
      op += ml;
    }
  }
  int ok = (op == orig_len && lip == lit_len && tip == tok_len);
  free(ht_slab); free(tok); free(lit);
  return ok ? 1 : 0;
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

static const uint16_t k_primes16[32] = {
  2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53,
  59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131
};
static const uint8_t k_lucas_mod[32] = {
  2, 1, 3, 4, 7, 11, 18, 29, 47, 76, 123, 199, 66, 9, 75, 84,
  159, 243, 146, 133, 23, 156, 179, 79, 2, 81, 83, 164, 247, 155, 146, 45
};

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
    case 0U: if (in_buf != out_buf) memcpy(out_buf, in_buf, len); break;
    case 1U:
      for (size_t i = 0U; i < len; ++i) {
        size_t lag = k_primes16[i & 31U];
        uint8_t pred = (i >= lag) ? out_buf[i - lag] : ((i > 0U) ? out_buf[i - 1U] : 0U);
        out_buf[i] = (uint8_t)(in_buf[i] + pred);
      }
      break;
    case 2U:
      for (size_t i = 0U; i < len; ++i) {
        size_t p1 = k_primes16[i & 15U], p2 = p1 + 2U;
        uint8_t a = (i >= p1) ? out_buf[i - p1] : 0U;
        uint8_t b = (i >= p2) ? out_buf[i - p2] : 0U;
        out_buf[i] = (uint8_t)(in_buf[i] ^ (uint8_t)((a + b) >> 1U));
      }
      break;
    case 3U: {
      static const size_t fib_lags[8] = { 1U, 2U, 3U, 5U, 8U, 13U, 21U, 34U };
      for (size_t i = 0U; i < len; ++i) {
        size_t lag = fib_lags[i & 7U];
        out_buf[i] = (uint8_t)(in_buf[i] + ((i >= lag) ? out_buf[i - lag] : 0U));
      }
      break;
    }
    case 4U: {
      uint8_t ctx[256]; memset(ctx, 0, sizeof(ctx)); uint8_t p1 = 0U;
      for (size_t i = 0U; i < len; ++i) {
        uint8_t h = (uint8_t)(p1 ^ k_lucas_mod[i & 31U]);
        uint8_t v = (uint8_t)(in_buf[i] + ctx[h]);
        out_buf[i] = v; ctx[h] = v; p1 = v;
      }
      break;
    }
    case 5U: {
      uint8_t p1 = 0U, p2 = 0U;
      for (size_t i = 0U; i < len; ++i) {
        uint8_t v = (uint8_t)(in_buf[i] + (uint8_t)(2U * p1 - p2));
        out_buf[i] = v; p2 = p1; p1 = v;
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
        uint8_t g = (uint8_t)(in_buf[i] ^ prev); prev = g;
        uint8_t v = g; v ^= (uint8_t)(v >> 4U); v ^= (uint8_t)(v >> 2U); v ^= (uint8_t)(v >> 1U);
        out_buf[i] = v;
      }
      break;
    }
    case 8U: {
      uint8_t prev = 0U;
      for (size_t i = 0U; i < len; ++i) {
        uint8_t zz = in_buf[i];
        int8_t d = (int8_t)((zz >> 1U) ^ (uint8_t)(-(int8_t)(zz & 1U)));
        prev = (uint8_t)(prev + (uint8_t)d); out_buf[i] = prev;
      }
      break;
    }
    case 9U: {
      size_t half = len / 2U; uint8_t ph = 0U, pl = 0U;
      for (size_t i = 0U; i < half; ++i) {
        ph ^= in_buf[i]; pl ^= in_buf[half + i];
        out_buf[2U * i] = ph; out_buf[2U * i + 1U] = pl;
      }
      if (len & 1U) out_buf[len - 1U] = in_buf[len - 1U];
      break;
    }
    case 10U: {
      size_t q = len / 4U; uint8_t p0 = 0U, p1 = 0U, p2 = 0U, p3 = 0U;
      for (size_t i = 0U; i < q; ++i) {
        p0 = (uint8_t)(p0 + in_buf[i]);          p1 = (uint8_t)(p1 + in_buf[q + i]);
        p2 = (uint8_t)(p2 + in_buf[2U * q + i]); p3 = (uint8_t)(p3 + in_buf[3U * q + i]);
        out_buf[4U*i] = p0; out_buf[4U*i+1U] = p1; out_buf[4U*i+2U] = p2; out_buf[4U*i+3U] = p3;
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
        uint8_t e = in_buf[i], ms = in_buf[q + i], b1 = in_buf[2U * q + i], b0 = in_buf[3U * q + i];
        out_buf[4U*i] = b0; out_buf[4U*i+1U] = b1;
        out_buf[4U*i+2U] = (uint8_t)(((e & 1U) << 7U) | (ms & 0x7FU));
        out_buf[4U*i+3U] = (uint8_t)((ms & 0x80U) | (e >> 1U));
      }
      for (size_t r = 4U * q; r < len; ++r) out_buf[r] = in_buf[r];
      break;
    }
    case 13U:
      if (in_buf != out_buf) memcpy(out_buf, in_buf, len);
      for (size_t i = 0U; i + 5U <= len; ++i) {
        if (out_buf[i] == 0xE8U || out_buf[i] == 0xE9U) {
          write_be32(out_buf + i + 1U, read_be32(out_buf + i + 1U) - (uint32_t)i);
          i += 4U;
        }
      }
      break;
    case 14U: {
      size_t groups = len / 8U;
      for (size_t g = 0U; g < groups; ++g) {
        uint8_t *d = out_buf + g * 8U;
        for (unsigned int b = 0U; b < 8U; ++b) {
          uint8_t acc = 0U;
          for (unsigned int bit = 0U; bit < 8U; ++bit) {
            uint8_t sb = in_buf[bit * groups + g];
            acc |= (uint8_t)((((unsigned int)sb >> (7U - b)) & 1U) << (7U - bit));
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
        for (size_t c = 0U; c < 8U; ++c) out_buf[r * 8U + c] = in_buf[c * rows + r];
      }
      for (size_t r = rows * 8U; r < len; ++r) out_buf[r] = in_buf[r];
      break;
    }
  }
  free(src_copy);
}

static inline void nbz_arm64_bl_inv(uint8_t *buf, size_t len) {
  for (size_t i = 0U; i + 4U <= len; i += 4U) {
    uint32_t insn = (uint32_t)buf[i] | ((uint32_t)buf[i + 1U] << 8U) |
                    ((uint32_t)buf[i + 2U] << 16U) | ((uint32_t)buf[i + 3U] << 24U);
    if ((insn & 0xFC000000U) == 0x94000000U) {
      uint32_t orig = ((insn - (uint32_t)(i >> 2U)) & 0x03FFFFFFU) | 0x94000000U;
      buf[i] = (uint8_t)(orig & 0xFFU); buf[i+1U] = (uint8_t)((orig >> 8U) & 0xFFU);
      buf[i+2U] = (uint8_t)((orig >> 16U) & 0xFFU); buf[i+3U] = (uint8_t)((orig >> 24U) & 0xFFU);
    }
  }
}

static inline void nbz_arm64_bl_adrp_inv(uint8_t *buf, size_t len) {
  for (size_t i = 0U; i + 4U <= len; i += 4U) {
    uint32_t insn = (uint32_t)buf[i] | ((uint32_t)buf[i + 1U] << 8U) |
                    ((uint32_t)buf[i + 2U] << 16U) | ((uint32_t)buf[i + 3U] << 24U);
    if ((insn & 0xFC000000U) == 0x94000000U) {
      uint32_t orig = ((insn - (uint32_t)(i >> 2U)) & 0x03FFFFFFU) | 0x94000000U;
      buf[i] = (uint8_t)(orig & 0xFFU); buf[i+1U] = (uint8_t)((orig >> 8U) & 0xFFU);
      buf[i+2U] = (uint8_t)((orig >> 16U) & 0xFFU); buf[i+3U] = (uint8_t)((orig >> 24U) & 0xFFU);
    } else if ((insn & 0x9F000000U) == 0x90000000U) {
      uint32_t immlo = (insn >> 29U) & 3U, immhi = (insn >> 5U) & 0x7FFFFU;
      uint32_t imm21 = (((immhi << 2U) | immlo) - (uint32_t)(i >> 12U)) & 0x1FFFFFU;
      uint32_t orig  = (insn & 0x9F00001FU) | ((imm21 & 3U) << 29U) | ((imm21 >> 2U) << 5U);
      buf[i] = (uint8_t)(orig & 0xFFU); buf[i+1U] = (uint8_t)((orig >> 8U) & 0xFFU);
      buf[i+2U] = (uint8_t)((orig >> 16U) & 0xFFU); buf[i+3U] = (uint8_t)((orig >> 24U) & 0xFFU);
    }
  }
}

static inline void nbz_arm64_bl_adrp_fwd(uint8_t *buf, size_t len) {
  for (size_t i = 0U; i + 4U <= len; i += 4U) {
    uint32_t insn = (uint32_t)buf[i] | ((uint32_t)buf[i + 1U] << 8U) |
                    ((uint32_t)buf[i + 2U] << 16U) | ((uint32_t)buf[i + 3U] << 24U);
    if ((insn & 0xFC000000U) == 0x94000000U) {
      uint32_t conv = ((insn + (uint32_t)(i >> 2U)) & 0x03FFFFFFU) | 0x94000000U;
      buf[i] = (uint8_t)(conv & 0xFFU); buf[i+1U] = (uint8_t)((conv >> 8U) & 0xFFU);
      buf[i+2U] = (uint8_t)((conv >> 16U) & 0xFFU); buf[i+3U] = (uint8_t)((conv >> 24U) & 0xFFU);
    } else if ((insn & 0x9F000000U) == 0x90000000U) {
      uint32_t immlo = (insn >> 29U) & 3U, immhi = (insn >> 5U) & 0x7FFFFU;
      uint32_t imm21 = (((immhi << 2U) | immlo) + (uint32_t)(i >> 12U)) & 0x1FFFFFU;
      uint32_t conv  = (insn & 0x9F00001FU) | ((imm21 & 3U) << 29U) | ((imm21 >> 2U) << 5U);
      buf[i] = (uint8_t)(conv & 0xFFU); buf[i+1U] = (uint8_t)((conv >> 8U) & 0xFFU);
      buf[i+2U] = (uint8_t)((conv >> 16U) & 0xFFU); buf[i+3U] = (uint8_t)((conv >> 24U) & 0xFFU);
    }
  }
}

static inline void nbz_x86_e8e9_fwd(uint8_t *buf, size_t len) {
  for (size_t i = 0U; i + 5U <= len; ++i) {
    if (buf[i] == 0xE8U || buf[i] == 0xE9U) {
      write_be32(buf + i + 1U, read_be32(buf + i + 1U) + (uint32_t)i);
      i += 4U;
    }
  }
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
  for (; i < width && src[i] >= '0' && src[i] <= '7'; ++i) v = (v << 3U) | (uint64_t)(src[i] - '0');
  return v;
}

static const char k_nbzi_path5_lut[30] = "abcdefghijklmnopqrstuvwxyz/._-";
static const char k_nbzi_path9_lut[16] = "0123456789ABCDEF";

static int nbz_unpack_path6_stream_safe(const uint8_t *in_b, size_t in_blen,
                                        uint8_t *out_s, size_t expected_slen) {
  uint64_t bit_pos = 0ULL, max_bits = (uint64_t)in_blen * 8ULL;
  for (size_t i = 0U; i < expected_slen; ++i) {
    if (bit_pos + 5ULL > max_bits) return 0;
    size_t bi = (size_t)(bit_pos >> 3U);
    uint32_t sh = (uint32_t)(bit_pos & 7ULL);
    uint32_t w = (uint32_t)in_b[bi] |
                 ((bi + 1U < in_blen) ? ((uint32_t)in_b[bi + 1U] << 8U) : 0U) |
                 ((bi + 2U < in_blen) ? ((uint32_t)in_b[bi + 2U] << 16U) : 0U);
    uint32_t c5 = (w >> sh) & 0x1FU;
    if (c5 < 30U) {
      out_s[i] = (uint8_t)k_nbzi_path5_lut[c5];
      bit_pos += 5ULL;
    } else if (c5 == 30U) {
      if (bit_pos + 9ULL > max_bits) return 0;
      out_s[i] = (uint8_t)k_nbzi_path9_lut[(w >> (sh + 5U)) & 0x0FU];
      bit_pos += 9ULL;
    } else {
      if (bit_pos + 13ULL > max_bits) return 0;
      out_s[i] = (uint8_t)((w >> (sh + 5U)) & 0xFFU);
      bit_pos += 13ULL;
    }
  }
  return (((bit_pos + 7ULL) >> 3U) == (uint64_t)in_blen) ? 1 : 0;
}

static void nbz_ustar512_rebuild_hdr(uint8_t hdr[512], const char *name, size_t nlen,
                                     uint32_t mode, uint32_t uid, uint32_t gid,
                                     uint64_t size, int64_t mtime, char tf,
                                     const char *linkname, size_t llen) {
  memset(hdr, 0, 512U);
  if (nlen > 99U) nlen = 99U;
  if (nlen > 0U) memcpy(hdr, name, nlen);
  nbz_write_octal((char *)(hdr + 100U), 8U,  (uint64_t)mode);
  nbz_write_octal((char *)(hdr + 108U), 8U,  (uint64_t)uid);
  nbz_write_octal((char *)(hdr + 116U), 8U,  (uint64_t)gid);
  nbz_write_octal((char *)(hdr + 124U), 12U, size);
  nbz_write_octal((char *)(hdr + 136U), 12U, (uint64_t)mtime);
  hdr[156U] = (uint8_t)tf;
  if (llen > 99U) llen = 99U;
  if (llen > 0U) memcpy(hdr + 157U, linkname, llen);
  memcpy(hdr + 257U, "ustar", 6U);
  memcpy(hdr + 263U, "00", 2U);
  memset(hdr + 148U, ' ', 8U);
  uint32_t sum = 0U;
  for (size_t i = 0U; i < 512U; ++i) sum += (uint32_t)hdr[i];
  nbz_write_octal((char *)(hdr + 148U), 7U, sum);
  hdr[155U] = ' ';
}

static int nbz_ustar512_decode_safe(const uint8_t *in_buf, size_t in_len,
                                    uint8_t *out_buf, size_t expected_orig_len) {
  if (!in_buf || in_len < 3U || !out_buf || expected_orig_len == 0U) return 0;
  size_t ip = 0U;
  uint8_t oflags = in_buf[ip++];
  if ((oflags & ~0x03U) != 0U) return 0;
  uint64_t mop64 = 0ULL, sop64 = 0ULL, p6len64 = 0ULL;
  if (!get_uvarint(in_buf, in_len, &ip, &mop64) ||
      !get_uvarint(in_buf, in_len, &ip, &sop64) ||
      mop64 == 0ULL || mop64 > 67108864ULL || sop64 > 67108864ULL) return 0;
  if (oflags != 0U) {
    if (!get_uvarint(in_buf, in_len, &ip, &p6len64) || p6len64 > 67108864ULL) return 0;
  } else {
    if ((uint64_t)(in_len - ip) < mop64) return 0;
    p6len64 = (uint64_t)(in_len - ip) - mop64;
  }
  size_t mop = (size_t)mop64, sop = (size_t)sop64, p6_len = (size_t)p6len64;
  size_t mp_len = mop + p6_len;
  uint8_t *mp_buf = (uint8_t *)malloc(mp_len > 0U ? mp_len : 1U);
  if (!mp_buf) return 0;
  if (oflags & 0x01U) {
    if (!nbz_unpack_subplane_safe(in_buf, in_len, &ip, mp_buf, mp_len)) { free(mp_buf); return 0; }
  } else {
    if (mp_len > in_len - ip) { free(mp_buf); return 0; }
    memcpy(mp_buf, in_buf + ip, mp_len); ip += mp_len;
  }

  uint8_t *strs = (uint8_t *)malloc(sop > 0U ? sop : 1U);
  if (!strs) { free(mp_buf); return 0; }
  if (sop > 0U && !nbz_unpack_path6_stream_safe(mp_buf + mop, p6_len, strs, sop)) {
    free(strs); free(mp_buf); return 0;
  }
  if (sop == 0U && p6_len != 0U) { free(strs); free(mp_buf); return 0; }

  uint8_t *rawb = NULL;
  size_t rop_tot = 0U;
  if (oflags & 0x02U) {
    uint64_t rop64 = 0ULL;
    if (!get_uvarint(in_buf, in_len, &ip, &rop64) || rop64 == 0ULL || rop64 > expected_orig_len) {
      free(strs); free(mp_buf); return 0;
    }
    rop_tot = (size_t)rop64;
    rawb = (uint8_t *)malloc(rop_tot);
    if (!rawb || !nbz_unpack_subplane_safe(in_buf, in_len, &ip, rawb, rop_tot)) {
      free(rawb); free(strs); free(mp_buf); return 0;
    }
  }
  if (ip != in_len) { free(rawb); free(strs); free(mp_buf); return 0; }

  size_t mip = 0U, sip = 0U, rip = 0U, op = 0U;
  uint32_t prev_mode = 0644U, prev_uid = 0U, prev_gid = 0U;
  uint64_t prev_sz = 0ULL;
  int64_t  prev_mt = 1700000000LL;
  char     prev_name[100], cur_name[100], cur_link[100];
  size_t   prev_nlen = 0U;
  int      first_u = 1;
  prev_name[0] = '\0';

  while (op < expected_orig_len) {
    uint64_t tok = 0ULL;
    if (!get_uvarint(mp_buf, mop, &mip, &tok)) { free(rawb); free(strs); free(mp_buf); return 0; }
    uint8_t kd = (uint8_t)(tok & 3ULL);
    uint64_t run64 = tok >> 2U;
    if (kd == 0U) {
      if (run64 == 0ULL || run64 > expected_orig_len - op) { free(rawb); free(strs); free(mp_buf); return 0; }
      memset(out_buf + op, 0, (size_t)run64); op += (size_t)run64;
    } else if (kd == 2U) {
      if (run64 == 0ULL || run64 > expected_orig_len - op || run64 > rop_tot - rip) { free(rawb); free(strs); free(mp_buf); return 0; }
      memcpy(out_buf + op, rawb + rip, (size_t)run64); rip += (size_t)run64; op += (size_t)run64;
    } else if (kd == 1U) {
      if (run64 == 0ULL || run64 > (expected_orig_len - op) / 512U) { free(rawb); free(strs); free(mp_buf); return 0; }
      for (size_t j = 0U; j < (size_t)run64; ++j) {
        if (mip + 2U > mop) { free(rawb); free(strs); free(mp_buf); return 0; }
        uint8_t uf = mp_buf[mip++];
        char tf = (char)mp_buf[mip++];
        uint64_t u = 0ULL;
        uint32_t mode = prev_mode, uid = prev_uid, gid = prev_gid;
        uint64_t sz = prev_sz; int64_t mt = prev_mt;
        if (!(uf & 0x01U)) { if (!get_uvarint(mp_buf, mop, &mip, &u)) { free(rawb); free(strs); free(mp_buf); return 0; } mode = (uint32_t)u; }
        if (uf & 0x02U) { if (first_u) { uid = 0U; gid = 0U; } }
        else {
          if (!get_uvarint(mp_buf, mop, &mip, &u)) { free(rawb); free(strs); free(mp_buf); return 0; }
          uid = (uint32_t)(u >> 1U);
          if (u & 1ULL) { uint64_t g = 0ULL; if (!get_uvarint(mp_buf, mop, &mip, &g)) { free(rawb); free(strs); free(mp_buf); return 0; } gid = (uint32_t)g; }
          else gid = uid;
        }
        if (!(uf & 0x04U)) { if (!get_uvarint(mp_buf, mop, &mip, &sz)) { free(rawb); free(strs); free(mp_buf); return 0; } }
        if (!(uf & 0x08U)) { if (!get_uvarint(mp_buf, mop, &mip, &u)) { free(rawb); free(strs); free(mp_buf); return 0; } mt = prev_mt + nbz_zz_dec64(u); }

        uint64_t pfx = 0ULL, sfx = 0ULL;
        if (!get_uvarint(mp_buf, mop, &mip, &pfx) || !get_uvarint(mp_buf, mop, &mip, &sfx) ||
            pfx > prev_nlen || pfx + sfx > 99ULL || sfx > (uint64_t)(sop - sip)) {
          free(rawb); free(strs); free(mp_buf); return 0;
        }
        if (pfx > 0U) memcpy(cur_name, prev_name, (size_t)pfx);
        if (sfx > 0U) { memcpy(cur_name + pfx, strs + sip, (size_t)sfx); sip += (size_t)sfx; }
        size_t nlen = (size_t)(pfx + sfx); cur_name[nlen] = '\0';

        size_t llen = 0U;
        uint8_t lmode = (uint8_t)(uf & 0xC0U);
        if (lmode == 0x00U) cur_link[0] = '\0';
        else if (lmode == 0x40U) {
          if (first_u) { free(rawb); free(strs); free(mp_buf); return 0; }
          memcpy(cur_link, prev_name, prev_nlen + 1U); llen = prev_nlen;
        } else if (lmode == 0x80U) {
          uint64_t lpfx = 0ULL, lsfx = 0ULL;
          if (!get_uvarint(mp_buf, mop, &mip, &lpfx) || !get_uvarint(mp_buf, mop, &mip, &lsfx) ||
              lpfx > nlen || lpfx + lsfx > 99ULL || lsfx > (uint64_t)(sop - sip)) {
            free(rawb); free(strs); free(mp_buf); return 0;
          }
          if (lpfx > 0U) memcpy(cur_link, cur_name, (size_t)lpfx);
          if (lsfx > 0U) { memcpy(cur_link + lpfx, strs + sip, (size_t)lsfx); sip += (size_t)lsfx; }
          llen = (size_t)(lpfx + lsfx); cur_link[llen] = '\0';
        } else { free(rawb); free(strs); free(mp_buf); return 0; }

        nbz_ustar512_rebuild_hdr(out_buf + op, cur_name, nlen, mode, uid, gid, sz, mt, tf, cur_link, llen);
        op += 512U;
        memcpy(prev_name, cur_name, nlen + 1U);
        prev_nlen = nlen; prev_mode = mode; prev_uid = uid; prev_gid = gid; prev_sz = sz; prev_mt = mt;
        first_u = 0;
      }
    } else { free(rawb); free(strs); free(mp_buf); return 0; }
  }
  free(rawb); free(strs); free(mp_buf);
  return (mip == mop && sip == sop && rip == rop_tot && op == expected_orig_len) ? 1 : 0;
}

/* 536,870,912-equation x 16-window visual vector-image decoder (nbz_codec_vec2d = 16) */
static const int16_t k_nbx_icos256[256] = {
   127,  127,  127,  127,  126,  126,  126,  125,  125,  124,  123,  122,  121,  120,  119,  118,
   117,  116,  115,  113,  112,  110,  109,  107,  105,  104,  102,  100,   98,   96,   94,   92,
    90,   88,   85,   83,   81,   78,   76,   73,   71,   68,   66,   63,   61,   58,   55,   53,
    50,   47,   44,   41,   39,   36,   33,   30,   27,   24,   21,   18,   15,   12,    9,    6,
     3,    0,   -3,   -6,   -9,  -12,  -15,  -18,  -21,  -24,  -27,  -30,  -33,  -36,  -39,  -41,
   -44,  -47,  -50,  -53,  -55,  -58,  -61,  -63,  -66,  -68,  -71,  -73,  -76,  -78,  -81,  -83,
   -85,  -88,  -90,  -92,  -94,  -96,  -98, -100, -102, -104, -105, -107, -109, -110, -112, -113,
  -115, -116, -117, -118, -119, -120, -121, -122, -123, -124, -125, -125, -126, -126, -126, -127,
  -127, -127, -127, -127, -126, -126, -126, -125, -125, -124, -123, -122, -121, -120, -119, -118,
  -117, -116, -115, -113, -112, -110, -109, -107, -105, -104, -102, -100,  -98,  -96,  -94,  -92,
   -90,  -88,  -85,  -83,  -81,  -78,  -76,  -73,  -71,  -68,  -66,  -63,  -61,  -58,  -55,  -53,
   -50,  -47,  -44,  -41,  -39,  -36,  -33,  -30,  -27,  -24,  -21,  -18,  -15,  -12,   -9,   -6,
    -3,    0,    3,    6,    9,   12,   15,   18,   21,   24,   27,   30,   33,   36,   39,   41,
    44,   47,   50,   53,   55,   58,   61,   63,   66,   68,   71,   73,   76,   78,   81,   83,
    85,   88,   90,   92,   94,   96,   98,  100,  102,  104,  105,  107,  109,  110,  112,  113,
   115,  116,  117,  118,  119,  120,  121,  122,  123,  124,  125,  125,  126,  126,  126,  127
};

static inline int32_t nbx_ashr32(int32_t v, uint32_t sh) {
  if (sh == 0U) return v;
  return (v >= 0) ? (int32_t)((uint32_t)v >> sh) : (int32_t)(~((~(uint32_t)v) >> sh));
}
static inline int32_t nbx_clamp_i32(int32_t v, int32_t lo, int32_t hi) {
  return (v < lo) ? lo : ((v > hi) ? hi : v);
}
static inline uint32_t nbx_isqrt32(uint32_t n) {
  uint32_t x = n, y = (x + 1U) >> 1U;
  while (y < x) { x = y; y = (x + n / x) >> 1U; }
  return x;
}
static inline int8_t nbx_zz_dec8(uint8_t z) {
  return (int8_t)((z >> 1U) ^ (uint8_t)(-(int8_t)(z & 1U)));
}
static inline int32_t nbx_med3(int32_t a, int32_t b, int32_t c) {
  int32_t mn = (a < b) ? a : b, mx = (a > b) ? a : b;
  return (c >= mx) ? mn : ((c <= mn) ? mx : (a + b - c));
}

static uint32_t nbx_atan2_64(int32_t dy, int32_t dx) {
  if (dx == 0 && dy == 0) return 0U;
  int32_t ax = (dx < 0) ? -dx : dx, ay = (dy < 0) ? -dy : dy;
  uint32_t op = (ax >= ay) ? (uint32_t)((ay * 8) / (ax + 1)) : (uint32_t)(16 - (ax * 8) / (ay + 1));
  if (dx >= 0 && dy >= 0) return op & 63U;
  if (dx <  0 && dy >= 0) return (32U - op) & 63U;
  if (dx <  0 && dy <  0) return (32U + op) & 63U;
  return (64U - op) & 63U;
}

static void nbx_warp16_coord64(uint32_t warp4, uint32_t gx, uint32_t gy, uint32_t *uo, uint32_t *vo) {
  int32_t x = (int32_t)gx, y = (int32_t)gy, cx = x - 32, cy = y - 32, u = x, v = y;
  switch (warp4 & 15U) {
    case 0U:  u = x; v = y; break;
    case 1U:  { uint32_t r = nbx_isqrt32((uint32_t)(cx*cx + cy*cy) * 2U); u = (int32_t)(r > 63U ? 63U : r); v = (int32_t)nbx_atan2_64(cy, cx); break; }
    case 2U:  u = (x + y) >> 1; v = (x + 63 - y) >> 1; break;
    case 3U:  u = (x * 2 + y) / 3; v = (y * 2 + 63 - x) / 3; break;
    case 4U:  u = (x * 2 + 63 - y) / 3; v = (x + y * 2) / 3; break;
    case 5U:  u = 32 + (cx * 48) / (32 + y); v = (y * y) >> 6; break;
    case 6U:  u = 32 + nbx_ashr32(cx*cx - cy*cy, 5U); v = 32 + nbx_ashr32(2*cx*cy, 5U); break;
    case 7U:  u = x; v = (y + nbx_ashr32(cx*cx, 5U)) & 63; break;
    case 8U:  u = (x + nbx_ashr32(cy*cy, 5U)) & 63; v = y; break;
    case 9U:  { uint32_t r2 = (uint32_t)(cx*cx + cy*cy + 1), lr = 0U, t = r2 << 6U; while (t > 1U && lr < 63U) { t >>= 1U; lr += 4U; } u = (int32_t)(lr > 63U ? 63U : lr); v = (int32_t)nbx_atan2_64(cy, cx); break; }
    case 10U: u = 32 + (cx * 44) / (32 + (cy < 0 ? -cy : cy)); v = 32 + (cy * 44) / (32 + (cx < 0 ? -cx : cx)); break;
    case 11U: u = x ^ (y >> 1); v = y ^ (x >> 1); break;
    case 12U: u = x + (k_nbx_icos256[(gy * 8U) & 255U] >> 4); v = y + (k_nbx_icos256[(gx * 8U + 64U) & 255U] >> 4); break;
    case 13U: { uint32_t r = nbx_isqrt32((uint32_t)(cx*cx + cy*cy)); u = (int32_t)(r > 63U ? 63U : r); v = (int32_t)((nbx_atan2_64(cy, cx) + (r >> 1U)) & 63U); break; }
    case 14U: u = (x < 32) ? (63 - x * 2) : ((x - 32) * 2); v = (y < 32) ? (63 - y * 2) : ((y - 32) * 2); break;
    default:  { int32_t r2 = (cx*cx + cy*cy) >> 5; u = 32 + (cx * (32 + (r2 >> 1))) / 48; v = 32 + (cy * (32 + (r2 >> 1))) / 48; break; }
  }
  *uo = (uint32_t)nbx_clamp_i32(u, 0, 63);
  *vo = (uint32_t)nbx_clamp_i32(v, 0, 63);
}

static uint32_t nbx_nonsep_bin64(uint32_t field16, uint32_t gx, uint32_t gy) {
  int32_t X = (int32_t)(gx * 4U) - 126, Y = (int32_t)(gy * 4U) - 126;
  if ((field16 & 0x8000U) == 0U) {
    uint32_t a256 = field16 & 255U, sc = ((field16 >> 8U) & 7U) + 2U;
    int32_t sh = ((int32_t)((field16 >> 11U) & 15U) - 8) * 3;
    int32_t p = nbx_ashr32((k_nbx_icos256[a256] * X + k_nbx_icos256[(a256 + 192U) & 255U] * Y) * (int32_t)sc, 10U) + 32 + sh;
    return (uint32_t)nbx_clamp_i32(p, 0, 63);
  } else {
    int32_t cx = ((int32_t)(field16 & 15U) - 8) * 14, cy = ((int32_t)((field16 >> 4U) & 15U) - 8) * 14;
    uint32_t rot = ((field16 >> 8U) & 15U) * 8U, asp = ((field16 >> 12U) & 3U) + 1U;
    int hyp = ((field16 >> 14U) & 1U) != 0U;
    int32_t nx = k_nbx_icos256[rot & 255U], ny = k_nbx_icos256[(rot + 192U) & 255U];
    int32_t u = nbx_ashr32(nx * (X - cx) + ny * (Y - cy), 7U);
    int32_t v = nbx_ashr32(-ny * (X - cx) + nx * (Y - cy), 7U);
    int32_t q = hyp ? ((u * u * (int32_t)asp) / 2 - (v * v) + 8192) : ((u * u * (int32_t)asp) / 2 + (v * v));
    uint32_t d = nbx_isqrt32((uint32_t)(q < 0 ? 0 : q)) >> 1U;
    return (d > 63U) ? 63U : d;
  }
}

static uint32_t nbx_win_weight_q8(uint8_t win_id, uint32_t x, uint32_t y, uint32_t w, uint32_t h) {
  if (win_id == 0U || w == 0U || h == 0U) return 256U;
  uint32_t gx = (x * 64U) / w; if (gx > 63U) gx = 63U;
  uint32_t gy = (y * 64U) / h; if (gy > 63U) gy = 63U;
  int32_t ux = (int32_t)(gx * 4U + 2U), uy = (int32_t)(gy * 4U + 2U);
  switch (win_id) {
    case 1U:  return (ux <= 96) ? 256U : ((ux >= 160) ? 0U : (uint32_t)((160 - ux) * 4));
    case 2U:  return (ux <= 96) ? 0U : ((ux >= 160) ? 256U : (uint32_t)((ux - 96) * 4));
    case 3U:  return (uy <= 96) ? 256U : ((uy >= 160) ? 0U : (uint32_t)((160 - uy) * 4));
    case 4U:  { int32_t dx = ux - 128, dy = uy - 128, r2 = (dx*dx + dy*dy) >> 6; return (r2 >= 256) ? 0U : (uint32_t)(256 - r2); }
    case 5U:  { uint32_t wx = (ux <= 96) ? 256U : ((ux >= 160) ? 0U : (uint32_t)((160 - ux) * 4)); uint32_t wy = (uy <= 96) ? 256U : ((uy >= 160) ? 0U : (uint32_t)((160 - uy) * 4)); return (wx * wy) >> 8U; }
    case 6U:  { uint32_t wx = (ux <= 96) ? 0U : ((ux >= 160) ? 256U : (uint32_t)((ux - 96) * 4)); uint32_t wy = (uy <= 96) ? 256U : ((uy >= 160) ? 0U : (uint32_t)((160 - uy) * 4)); return (wx * wy) >> 8U; }
    case 7U:  { uint32_t wx = (ux <= 96) ? 256U : ((ux >= 160) ? 0U : (uint32_t)((160 - ux) * 4)); uint32_t wy = (uy <= 96) ? 0U : ((uy >= 160) ? 256U : (uint32_t)((uy - 96) * 4)); return (wx * wy) >> 8U; }
    case 8U:  { uint32_t wx = (ux <= 96) ? 0U : ((ux >= 160) ? 256U : (uint32_t)((ux - 96) * 4)); uint32_t wy = (uy <= 96) ? 0U : ((uy >= 160) ? 256U : (uint32_t)((uy - 96) * 4)); return (wx * wy) >> 8U; }
    case 9U:  return (uy <= 96) ? 0U : ((uy >= 160) ? 256U : (uint32_t)((uy - 96) * 4));
    case 10U: { int32_t d = (ux > 128) ? (ux - 128) : (128 - ux); return (d >= 96) ? 0U : (uint32_t)(((96 - d) * 256) / 96); }
    case 11U: { int32_t d = (uy > 128) ? (uy - 128) : (128 - uy); return (d >= 96) ? 0U : (uint32_t)(((96 - d) * 256) / 96); }
    case 12U: { int32_t dx = ux - 128, dy = uy - 128, r2 = (dx*dx + dy*dy) >> 6; return (r2 >= 256) ? 256U : (uint32_t)r2; }
    case 13U: { int32_t d = ux + uy; return (d <= 192) ? 256U : ((d >= 320) ? 0U : (uint32_t)((320 - d) * 2)); }
    case 14U: { int32_t d = ux + uy; return (d <= 192) ? 0U : ((d >= 320) ? 256U : (uint32_t)((d - 192) * 2)); }
    default:  { int32_t d = ux + (256 - uy); return (d <= 192) ? 256U : ((d >= 320) ? 0U : (uint32_t)((320 - d) * 2)); }
  }
}

static int8_t (*g_nbx_b1d)[64] = NULL;

static int nbx_vec2d_ensure_b1d(void) {
  if (g_nbx_b1d) return 1;
  int8_t (*b1d)[64] = (int8_t (*)[64])calloc(4096U, 64U);
  if (!b1d) return 0;
  uint32_t idx = 0U;
  for (uint32_t a = 0U; a < 64U && idx < 2048U; ++a) {
    for (uint32_t b = a + 1U; b < 64U && idx < 2048U; ++b) {
      if (a == 0U && b == 63U) continue;
      for (uint32_t u = a; u <= b; ++u) b1d[idx][u] = 120;
      idx++;
    }
  }
  while (idx < 2048U) {
    uint32_t p = idx - 2015U, a = (p * 2U) & 63U, b = (a + 8U > 63U) ? 63U : (a + 8U);
    for (uint32_t u = a; u <= b; ++u) b1d[idx][u] = 120;
    idx++;
  }
  for (uint32_t k = 0U; k < 1024U; ++k) {
    uint32_t id = 2048U + k, c = k & 63U, hw = (((k >> 6U) & 7U) + 1U) * 4U;
    int rm = ((k >> 9U) & 1U) != 0U;
    for (uint32_t u = 0U; u < 64U; ++u) {
      int32_t d = (int32_t)u - (int32_t)c, v;
      if (!rm) { int32_t ad = (d < 0) ? -d : d; v = (ad >= (int32_t)hw) ? 0 : (((int32_t)hw - ad) * 124) / (int32_t)hw; }
      else v = (d <= -(int32_t)hw) ? -124 : ((d >= (int32_t)hw) ? 124 : (d * 124) / (int32_t)hw);
      b1d[id][u] = (int8_t)nbx_clamp_i32(v, -127, 127);
    }
  }
  for (uint32_t k = 0U; k < 64U; ++k) {
    for (uint32_t u = 0U; u < 64U; ++u) {
      uint32_t m = u & k, pc = 0U;
      while (m) { pc ^= (m & 1U); m >>= 1U; }
      b1d[3072U + k][u] = pc ? -112 : 112;
    }
  }
  uint32_t wp = 0U;
  for (uint32_t k1 = 1U; k1 < 32U && wp < 448U; ++k1) {
    for (uint32_t k2 = k1 + 1U; k2 < 64U && wp < 448U; ++k2) {
      for (int s = 0; s < 2 && wp < 448U; ++s) {
        int32_t sg = (s == 0) ? 1 : -1;
        for (uint32_t u = 0U; u < 64U; ++u) {
          b1d[3072U + 64U + wp][u] = (int8_t)nbx_clamp_i32(((int32_t)b1d[3072U + k1][u] + sg * (int32_t)b1d[3072U + k2][u]) / 2, -127, 127);
        }
        wp++;
      }
    }
  }
  for (uint32_t m = 0U; m < 512U; ++m) {
    uint32_t id = 3584U + m;
    if (m < 256U) {
      uint32_t fq_q = (m >> 1U) + 1U, ph = (m & 1U) ? 192U : 0U;
      for (uint32_t u = 0U; u < 64U; ++u) b1d[id][u] = (int8_t)k_nbx_icos256[((u * fq_q) + ph) & 255U];
    } else if (m < 320U) {
      uint32_t sub = m - 256U, deg = (sub & 7U) + 1U;
      int32_t sh = ((int32_t)((sub >> 3U) & 7U) - 4) * 12;
      for (uint32_t u = 0U; u < 64U; ++u) {
        int32_t x = nbx_clamp_i32((int32_t)(u * 4U) - 126 - sh, -127, 127), t0 = 127, t1 = x;
        for (uint32_t d = 2U; d <= deg; ++d) { int32_t tn = nbx_clamp_i32(nbx_ashr32(2 * x * t1, 7U) - t0, -127, 127); t0 = t1; t1 = tn; }
        b1d[id][u] = (int8_t)t1;
      }
    } else if (m < 448U) {
      uint32_t sub = m - 320U, fq = (((sub >> 3U) & 3U) + 1U) * 8U, wid = (((sub >> 5U) & 3U) + 1U) * 10U;
      int32_t cen = (int32_t)((sub & 7U) * 8U + 4U);
      for (uint32_t u = 0U; u < 64U; ++u) {
        int32_t d = (int32_t)u - cen, ad = (d < 0) ? -d : d;
        int32_t env = (ad >= (int32_t)wid) ? 0 : (((int32_t)wid - ad) * 127) / (int32_t)wid;
        b1d[id][u] = (int8_t)nbx_ashr32(env * k_nbx_icos256[(u * fq) & 255U], 7U);
      }
    } else {
      uint32_t sub = m - 448U, cr = (sub & 15U) + 1U, ph = ((sub >> 4U) & 3U) * 64U;
      for (uint32_t u = 0U; u < 64U; ++u) b1d[id][u] = (int8_t)k_nbx_icos256[(((u * u * cr) >> 3U) + ph) & 255U];
    }
  }
  g_nbx_b1d = b1d;
  return 1;
}

static int16_t nbx_vec2d_eval_eq_q7(uint32_t eq_id, uint32_t x, uint32_t y, uint32_t w, uint32_t h) {
  eq_id &= 0x1FFFFFFFU;
  uint32_t gx = (w > 0U) ? ((x * 64U) / w) : 0U; if (gx > 63U) gx = 63U;
  uint32_t gy = (h > 0U) ? ((y * 64U) / h) : 0U; if (gy > 63U) gy = 63U;
  if ((eq_id & 0x08000000U) == 0U) {
    uint32_t warp4 = (((eq_id >> 28U) & 1U) << 3U) | ((eq_id >> 24U) & 7U);
    uint32_t u64 = 0U, v64 = 0U;
    nbx_warp16_coord64(warp4, gx, gy, &u64, &v64);
    int32_t bx = g_nbx_b1d[(eq_id >> 12U) & 0x0FFFU][u64];
    int32_t by = g_nbx_b1d[eq_id & 0x0FFFU][v64];
    return (int16_t)nbx_clamp_i32(nbx_ashr32(bx * by, 7U), -127, 127);
  }
  uint32_t field16 = (((eq_id >> 28U) & 1U) << 15U) | ((eq_id >> 12U) & 0x7FFFU);
  return (int16_t)g_nbx_b1d[eq_id & 0x0FFFU][nbx_nonsep_bin64(field16, gx, gy)];
}

static int nbx_v2d_unpack_sub(uint8_t mode, const uint8_t *src, size_t comp_len, uint8_t *dst, size_t raw_len) {
  if (raw_len == 0U) return (comp_len == 0U) ? 1 : 0;
  if (mode == 0U) { if (comp_len != raw_len) return 0; memcpy(dst, src, raw_len); return 1; }
  if (mode == 1U) return nbz_bighash_ctx_lzp_decode_safe(src, comp_len, dst, raw_len);
  if (mode == 2U) return nbz_order1_rans_decode_safe(src, comp_len, dst, raw_len);
  if (mode == 3U) return nbz_bighash_lz_decode_raw_safe(src, comp_len, dst, raw_len);
  return 0;
}

static int nbz_vec2d_decode_safe(const uint8_t *in_buf, size_t in_len, uint8_t *out_buf, size_t expected_orig_len) {
  if (!in_buf || in_len < 8U || !out_buf || expected_orig_len == 0U || in_buf[0] != 0x56U) return 0;
  if (!nbx_vec2d_ensure_b1d()) return 0;

  uint8_t flags = in_buf[1];
  uint32_t C = flags & 7U;
  uint8_t tile_ec = (flags >> 3U) & 3U, res_ec = (flags >> 5U) & 3U;
  if (C < 1U || C > 4U || (flags & 0x80U) != 0U) return 0;

  size_t ip = 2U;
  uint64_t w64 = 0ULL, h64 = 0ULL, tail64 = 0ULL;
  if (!get_uvarint(in_buf, in_len, &ip, &w64) ||
      !get_uvarint(in_buf, in_len, &ip, &h64) ||
      !get_uvarint(in_buf, in_len, &ip, &tail64)) return 0;
  if (w64 < 16ULL || w64 > 16384ULL || h64 < 16ULL || h64 > 16384ULL) return 0;
  uint64_t np64 = w64 * h64;
  if (np64 > expected_orig_len || np64 * (uint64_t)C > expected_orig_len ||
      np64 * (uint64_t)C + tail64 != (uint64_t)expected_orig_len) return 0;

  uint32_t W = (uint32_t)w64, H = (uint32_t)h64;
  size_t np = (size_t)np64, covered = (size_t)C * np, tail_len = (size_t)tail64;

  uint8_t dc_base[4], pred_m[4], n_lay[4];
  uint8_t l_wid[4][12];
  uint32_t l_eq[4][12];
  int16_t l_amp[4][12];
  for (uint32_t ch = 0U; ch < C; ++ch) {
    if (ip + 3U > in_len) return 0;
    dc_base[ch] = in_buf[ip++]; pred_m[ch] = in_buf[ip++]; n_lay[ch] = in_buf[ip++];
    if (pred_m[ch] > 1U || n_lay[ch] > 12U || ip + (size_t)n_lay[ch] * 7U > in_len) return 0;
    for (uint8_t l = 0U; l < n_lay[ch]; ++l) {
      l_wid[ch][l] = in_buf[ip++];
      l_eq[ch][l]  = read_be32(in_buf + ip); ip += 4U;
      l_amp[ch][l] = (int16_t)read_be16(in_buf + ip); ip += 2U;
      if (l_wid[ch][l] >= 16U || (l_eq[ch][l] & 0xE0000000U) != 0U ||
          l_amp[ch][l] < -256 || l_amp[ch][l] > 256) return 0;
    }
  }

  uint64_t tile_raw64 = 0ULL, tile_cmp64 = 0ULL;
  if (!get_uvarint(in_buf, in_len, &ip, &tile_raw64) ||
      !get_uvarint(in_buf, in_len, &ip, &tile_cmp64)) return 0;
  size_t max_tr = (size_t)C * (((size_t)W + 15U) / 16U) * (((size_t)H + 15U) / 16U) * 4U;
  if (tile_raw64 > max_tr || tile_cmp64 > in_len - ip) return 0;

  uint8_t *tile_buf = (uint8_t *)malloc((size_t)tile_raw64 + 8U);
  if (!tile_buf) return 0;
  if (!nbx_v2d_unpack_sub(tile_ec, in_buf + ip, (size_t)tile_cmp64, tile_buf, (size_t)tile_raw64)) {
    free(tile_buf); return 0;
  }
  ip += (size_t)tile_cmp64;

  uint64_t res_cmp64 = 0ULL;
  if (!get_uvarint(in_buf, in_len, &ip, &res_cmp64) || ip + res_cmp64 != in_len) {
    free(tile_buf); return 0;
  }

  uint8_t *res_all  = (uint8_t *)malloc(expected_orig_len + 8U);
  uint8_t *plane_v  = (uint8_t *)malloc(np);
  int32_t *acc      = (int32_t *)malloc(np * sizeof(int32_t));
  int8_t  *err_grid = (int8_t *)malloc(np);
  if (!res_all || !plane_v || !acc || !err_grid ||
      !nbx_v2d_unpack_sub(res_ec, in_buf + ip, (size_t)res_cmp64, res_all, expected_orig_len)) {
    free(tile_buf); free(res_all); free(plane_v); free(acc); free(err_grid);
    return 0;
  }

  size_t tp = 0U, rp = 0U;
  for (uint32_t ch = 0U; ch < C; ++ch) {
    int32_t bq7 = (int32_t)dc_base[ch] * 128;
    for (size_t i = 0U; i < np; ++i) acc[i] = bq7;
    for (uint8_t l = 0U; l < n_lay[ch]; ++l) {
      uint32_t eq = l_eq[ch][l]; uint8_t wid = l_wid[ch][l]; int32_t amp = (int32_t)l_amp[ch][l];
      for (uint32_t y = 0U; y < H; ++y) {
        int32_t *ar = acc + (size_t)y * W;
        for (uint32_t x = 0U; x < W; ++x) {
          int32_t bv = nbx_vec2d_eval_eq_q7(eq, x, y, W, H);
          if (wid == 0U) ar[x] += bv * amp;
          else ar[x] += nbx_ashr32(bv * amp * (int32_t)nbx_win_weight_q8(wid, x, y, W, H), 8U);
        }
      }
    }
    for (size_t i = 0U; i < np; ++i) plane_v[i] = (uint8_t)nbx_clamp_i32(nbx_ashr32(acc[i] + 64, 7U), 0, 255);

    for (uint32_t ty = 0U; ty < H; ty += 16U) {
      uint32_t th = (ty + 16U <= H) ? 16U : (H - ty);
      for (uint32_t tx = 0U; tx < W; tx += 16U) {
        uint32_t tw = (tx + 16U <= W) ? 16U : (W - tx);
        if (tp >= (size_t)tile_raw64) { free(tile_buf); free(res_all); free(plane_v); free(acc); free(err_grid); return 0; }
        uint8_t op = tile_buf[tp++];
        if (op == 1U) {
          if (tp + 1U > (size_t)tile_raw64) { free(tile_buf); free(res_all); free(plane_v); free(acc); free(err_grid); return 0; }
          int32_t dc = (int32_t)(int8_t)tile_buf[tp++];
          for (uint32_t v = 0U; v < th; ++v) {
            uint8_t *row = plane_v + (size_t)(ty + v) * W + tx;
            for (uint32_t u = 0U; u < tw; ++u) row[u] = (uint8_t)nbx_clamp_i32((int32_t)row[u] + dc, 0, 255);
          }
        } else if (op == 2U) {
          if (tp + 3U > (size_t)tile_raw64) { free(tile_buf); free(res_all); free(plane_v); free(acc); free(err_grid); return 0; }
          int32_t dc = (int32_t)(int8_t)tile_buf[tp++], gx = (int32_t)(int8_t)tile_buf[tp++], gy = (int32_t)(int8_t)tile_buf[tp++];
          int32_t hx = (int32_t)(tw >> 1U), hy = (int32_t)(th >> 1U);
          for (uint32_t v = 0U; v < th; ++v) {
            uint8_t *row = plane_v + (size_t)(ty + v) * W + tx;
            for (uint32_t u = 0U; u < tw; ++u) {
              row[u] = (uint8_t)nbx_clamp_i32((int32_t)row[u] + dc + nbx_ashr32(gx * ((int32_t)u - hx) + gy * ((int32_t)v - hy), 3U), 0, 255);
            }
          }
        } else if (op != 0U) { free(tile_buf); free(res_all); free(plane_v); free(acc); free(err_grid); return 0; }
      }
    }

    const uint8_t *rplane = res_all + rp; rp += np;
    if (pred_m[ch] == 0U) {
      for (size_t i = 0U; i < np; ++i) out_buf[i * C + ch] = (uint8_t)(plane_v[i] + (uint8_t)nbx_zz_dec8(rplane[i]));
    } else {
      for (uint32_t y = 0U; y < H; ++y) {
        for (uint32_t x = 0U; x < W; ++x) {
          size_t idx = (size_t)y * W + x;
          int32_t ew = (x > 0U) ? (int32_t)err_grid[idx - 1U] : 0;
          int32_t en = (y > 0U) ? (int32_t)err_grid[idx - W]  : 0;
          int32_t enw = (x > 0U && y > 0U) ? (int32_t)err_grid[idx - W - 1U] : 0;
          int8_t e = (int8_t)(uint8_t)((uint8_t)(int8_t)nbx_med3(ew, en, enw) + (uint8_t)nbx_zz_dec8(rplane[idx]));
          err_grid[idx] = e;
          out_buf[idx * C + ch] = (uint8_t)(plane_v[idx] + (uint8_t)e);
        }
      }
    }
  }
  if (tp != (size_t)tile_raw64) { free(tile_buf); free(res_all); free(plane_v); free(acc); free(err_grid); return 0; }
  if (tail_len > 0U) memcpy(out_buf + covered, res_all + rp, tail_len);
  free(tile_buf); free(res_all); free(plane_v); free(acc); free(err_grid);
  return 1;
}

static int nbx_single_round_decode_safe(const uint8_t *in_buf, size_t in_len,
                                        uint8_t *out_buf, size_t expected_orig_len) {
  if (!in_buf || in_len < 2U || !out_buf || expected_orig_len == 0U) return 0;
  uint8_t codec = in_buf[0];
  switch (codec) {
    case 6U: /* nbz_codec_order1_rans */
      return nbz_order1_rans_decode_safe(in_buf + 1U, in_len - 1U, out_buf, expected_orig_len);
    case 7U: { /* nbz_codec_bittuple_sieve */
      if (in_len < 3U || (in_buf[1] != 6U && in_buf[1] != 14U)) return 0;
      uint8_t *xb = (uint8_t *)malloc(expected_orig_len);
      if (!xb) return 0;
      size_t ip = 2U;
      if (!nbz_unpack_subplane_safe(in_buf, in_len, &ip, xb, expected_orig_len) || ip != in_len) { free(xb); return 0; }
      nbz_seq_transform_inv(in_buf[1], xb, out_buf, expected_orig_len);
      free(xb);
      return 1;
    }
    case 8U: { /* nbz_codec_subblock_split */
      if (in_len < 4U) return 0;
      uint8_t flags_seq = in_buf[1], pre_seq = flags_seq & 0x0FU;
      size_t ip = 2U, op = 0U;
      uint64_t n_subs64 = 0ULL;
      if (!get_uvarint(in_buf, in_len, &ip, &n_subs64) || n_subs64 == 0ULL || n_subs64 > 16384ULL) return 0;
      if (flags_seq & 0x80U) {
        uint64_t tot_comp64 = 0ULL, cat_clen64 = 0ULL;
        if (!get_uvarint(in_buf, in_len, &ip, &tot_comp64) ||
            !get_uvarint(in_buf, in_len, &ip, &cat_clen64) ||
            tot_comp64 == 0ULL || tot_comp64 > expected_orig_len ||
            cat_clen64 == 0ULL || cat_clen64 > (uint64_t)(in_len - ip)) return 0;
        size_t tot_comp = (size_t)tot_comp64, cat_clen = (size_t)cat_clen64;
        uint8_t *comp_cat = (uint8_t *)malloc(tot_comp);
        if (!comp_cat) return 0;
        if (!nbx_single_round_decode_safe(in_buf + ip, cat_clen, comp_cat, tot_comp)) { free(comp_cat); return 0; }
        ip += cat_clen;
        size_t comp_cur = 0U;
        for (uint64_t s = 0ULL; s < n_subs64; ++s) {
          uint64_t slen64 = 0ULL;
          if (!get_uvarint(in_buf, in_len, &ip, &slen64) || slen64 == 0ULL || slen64 > expected_orig_len - op || ip >= in_len) {
            free(comp_cat); return 0;
          }
          size_t slen = (size_t)slen64;
          uint8_t cflag = in_buf[ip++];
          if (cflag == 0U) {
            if (slen > in_len - ip) { free(comp_cat); return 0; }
            memcpy(out_buf + op, in_buf + ip, slen); ip += slen;
          } else if (cflag == 1U) {
            if (slen > tot_comp - comp_cur) { free(comp_cat); return 0; }
            memcpy(out_buf + op, comp_cat + comp_cur, slen); comp_cur += slen;
          } else { free(comp_cat); return 0; }
          op += slen;
        }
        free(comp_cat);
        if (op != expected_orig_len || comp_cur != tot_comp || ip != in_len) return 0;
        if (pre_seq != 0U) nbz_seq_transform_inv(pre_seq, out_buf, out_buf, expected_orig_len);
        return 1;
      }
      for (uint64_t s = 0ULL; s < n_subs64; ++s) {
        uint64_t slen64 = 0ULL;
        if (!get_uvarint(in_buf, in_len, &ip, &slen64) || slen64 == 0ULL || slen64 > expected_orig_len - op || ip >= in_len) return 0;
        size_t slen = (size_t)slen64;
        uint8_t cf = in_buf[ip++];
        if (cf == 0U) {
          if (slen > in_len - ip) return 0;
          memcpy(out_buf + op, in_buf + ip, slen); ip += slen;
        } else if (cf == 1U) {
          uint64_t cl64 = 0ULL;
          if (!get_uvarint(in_buf, in_len, &ip, &cl64) || cl64 == 0ULL || cl64 > (uint64_t)(in_len - ip)) return 0;
          if (!nbx_single_round_decode_safe(in_buf + ip, (size_t)cl64, out_buf + op, slen)) return 0;
          ip += (size_t)cl64;
        } else return 0;
        op += slen;
      }
      if (op != expected_orig_len || ip != in_len) return 0;
      if (pre_seq != 0U) nbz_seq_transform_inv(pre_seq, out_buf, out_buf, expected_orig_len);
      return 1;
    }
    case 10U: { /* nbz_codec_bighash_lz */
      if (in_len < 3U) return 0;
      uint8_t filt_id = in_buf[1];
      if (filt_id == 18U) return nbz_ustar512_decode_safe(in_buf + 2U, in_len - 2U, out_buf, expected_orig_len);
      if (!nbz_bighash_lz_decode_raw_safe(in_buf + 2U, in_len - 2U, out_buf, expected_orig_len)) return 0;
      if (filt_id == 16U) nbz_arm64_bl_inv(out_buf, expected_orig_len);
      else if (filt_id == 17U) nbz_arm64_bl_adrp_inv(out_buf, expected_orig_len);
      else if ((filt_id & 0x0FU) != 0U) nbz_seq_transform_inv(filt_id & 0x0FU, out_buf, out_buf, expected_orig_len);
      return 1;
    }
    case 11U: /* nbz_codec_bighash_ctx */
      return nbz_bighash_ctx_lzp_decode_safe(in_buf + 1U, in_len - 1U, out_buf, expected_orig_len);
    case 16U: /* nbz_codec_vec2d */
      return nbz_vec2d_decode_safe(in_buf + 1U, in_len - 1U, out_buf, expected_orig_len);
    default:
      return 0;
  }
}

static uint8_t *nbx_decompress_multiround_safe(const uint8_t *comp_buf, size_t comp_len,
                                               uint32_t orig_len, uint16_t rounds) {
  if (orig_len > NBZ_MAX_BLOCK_SIZE) return NULL;
  if (rounds == 0U) {
    if (comp_len != (size_t)orig_len) return NULL;
    uint8_t *out = (uint8_t *)malloc(orig_len > 0U ? orig_len : 1U);
    if (!out) return NULL;
    if (orig_len > 0U) memcpy(out, comp_buf, orig_len);
    return out;
  }
  if (rounds > 32U || comp_len < 2U) return NULL;

  uint8_t *cur = (uint8_t *)malloc(comp_len);
  if (!cur) return NULL;
  memcpy(cur, comp_buf, comp_len);
  size_t cur_len = comp_len;

  for (uint16_t r = 0U; r < rounds; ++r) {
    size_t target_len = 0U;
    size_t hdr_off = 0U;
    if (r + 1U == rounds) {
      target_len = (size_t)orig_len;
    } else {
      uint64_t tl64 = 0ULL;
      if (!get_uvarint(cur, cur_len, &hdr_off, &tl64) || tl64 == 0ULL || tl64 > NBZ_MAX_BLOCK_SIZE) {
        free(cur); return NULL;
      }
      target_len = (size_t)tl64;
    }
    uint8_t *nxt = (uint8_t *)malloc(target_len);
    if (!nxt) { free(cur); return NULL; }
    if (!nbx_single_round_decode_safe(cur + hdr_off, cur_len - hdr_off, nxt, target_len)) {
      free(nxt); free(cur); return NULL;
    }
    free(cur);
    cur = nxt;
    cur_len = target_len;
  }
  return cur;
}

/* ============================================================================
 * 3. safe ustar directory & single-file .nbz archive extractor / verifier
 * ============================================================================ */

static int nbx_path_is_safe_rel(const char *p) {
  if (!p || p[0] == '\0' || p[0] == '/' || p[0] == '\\') return 0;
  if (((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':') return 0;
  const char *s = p;
  while (*s) {
    if (s[0] == '.' && s[1] == '.' && (s[2] == '/' || s[2] == '\\' || s[2] == '\0')) return 0;
    while (*s && *s != '/' && *s != '\\') s++;
    while (*s == '/' || *s == '\\') s++;
  }
  return 1;
}

static int nbx_join_path(char *dst, size_t cap, const char *a, const char *b) {
  size_t la = strlen(a), lb = strlen(b);
  while (la > 1U && (a[la - 1U] == '/' || a[la - 1U] == '\\')) la--;
  if (la + 1U + lb + 1U > cap) return 0;
  memcpy(dst, a, la);
  dst[la] = '/';
  memcpy(dst + la + 1U, b, lb + 1U);
  return 1;
}

static void nbx_mkdirs_parent(const char *full_path) {
  char tmp[PATH_MAX];
  size_t n = strlen(full_path);
  if (n >= sizeof(tmp)) return;
  memcpy(tmp, full_path, n + 1U);
  for (size_t i = 1U; i < n; ++i) {
    if (tmp[i] == '/' || tmp[i] == '\\') {
      char sv = tmp[i];
      tmp[i] = '\0';
      (void)nbx_mkdir(tmp, 0755);
      tmp[i] = sv;
    }
  }
}

static int nbx_extract_ustar_stream(const uint8_t *tar, size_t tar_len, const char *dest_root, int list_only) {
  size_t pos = 0U;
  char pax_path[PATH_MAX];
  pax_path[0] = '\0';
  while (pos + 512U <= tar_len) {
    const uint8_t *h = tar + pos;
    int all_zero = 1;
    for (size_t k = 0U; k < 512U; ++k) { if (h[k] != 0U) { all_zero = 0; break; } }
    if (all_zero) { pos += 512U; continue; }
    if (memcmp(h + 257U, "ustar", 5U) != 0) return 0;

    uint64_t fsz  = nbz_parse_octal(h + 124U, 12U);
    uint32_t mode = (uint32_t)nbz_parse_octal(h + 100U, 8U);
    char tf = (char)h[156U];
    pos += 512U;
    if (fsz > tar_len - pos) return 0;
    uint64_t pad = (fsz + 511ULL) & ~511ULL;
    if (pad > tar_len - pos) return 0;

    if (tf == 'L' && fsz > 0U && fsz < sizeof(pax_path)) {
      memcpy(pax_path, tar + pos, (size_t)fsz);
      pax_path[fsz] = '\0';
      pos += (size_t)pad;
      continue;
    }
    if (tf == 'x' || tf == 'g') {
      /* parse optional pax 'path=' record */
      size_t q = 0U;
      while (q < (size_t)fsz) {
        size_t len_v = 0U, s = q;
        while (q < (size_t)fsz && tar[pos + q] >= '0' && tar[pos + q] <= '9') {
          len_v = len_v * 10U + (size_t)(tar[pos + q] - '0'); q++;
        }
        if (len_v <= (q - s + 2U) || s + len_v > (size_t)fsz || tar[pos + q] != ' ') break;
        q++;
        if (s + len_v > q + 6U && memcmp(tar + pos + q, "path=", 5U) == 0 && tf == 'x') {
          size_t plen = (s + len_v - 1U) - (q + 5U);
          if (plen > 0U && plen < sizeof(pax_path)) {
            memcpy(pax_path, tar + pos + q + 5U, plen);
            pax_path[plen] = '\0';
          }
        }
        q = s + len_v;
      }
      pos += (size_t)pad;
      continue;
    }

    char rel[PATH_MAX];
    if (pax_path[0] != '\0') {
      strcpy(rel, pax_path);
      pax_path[0] = '\0';
    } else {
      size_t rl = 0U;
      if (h[345] != 0U) {
        size_t pl = 0U;
        while (pl < 155U && h[345U + pl] != 0U) { rel[rl++] = (char)h[345U + pl]; pl++; }
        rel[rl++] = '/';
      }
      size_t nl = 0U;
      while (nl < 100U && h[nl] != 0U && rl + 1U < sizeof(rel)) { rel[rl++] = (char)h[nl]; nl++; }
      rel[rl] = '\0';
    }
    size_t rl = strlen(rel);
    while (rl > 1U && rel[rl - 1U] == '/') rel[--rl] = '\0';

    if (!nbx_path_is_safe_rel(rel)) return 0;

    if (list_only) {
      printf("%12llu  %s\n", (unsigned long long)fsz, rel);
    } else {
      char out_p[PATH_MAX];
      if (!nbx_join_path(out_p, sizeof(out_p), dest_root, rel)) return 0;
      nbx_mkdirs_parent(out_p);
      if (tf == '5' || tf == 'D') {
        (void)nbx_mkdir(out_p, 0755);
      } else if (tf == '0' || tf == '\0' || tf == 'F') {
        FILE *ofp = fopen(out_p, "wb");
        if (!ofp) return 0;
        if (fsz > 0U && fwrite(tar + pos, 1U, (size_t)fsz, ofp) != (size_t)fsz) {
          fclose(ofp); return 0;
        }
        fclose(ofp);
        (void)nbx_chmod(out_p, (int)((mode & 0777U) ? (mode & 0777U) : 0644U));
      }
#if !defined(_WIN32)
      else if (tf == '2' || tf == 'S') {
        char lnk[104];
        size_t ll = 0U;
        while (ll < 100U && h[157U + ll] != 0U) { lnk[ll] = (char)h[157U + ll]; ll++; }
        lnk[ll] = '\0';
        if (nbx_path_is_safe_rel(lnk)) {
          (void)unlink(out_p);
          (void)symlink(lnk, out_p);
        }
      }
#endif
    }
    pos += (size_t)pad;
  }
  return 1;
}

static int nbx_process_nbz_archive(const char *arc_path, int mode_ch,
                                   const char *opt_out, const char *opt_chdir,
                                   int to_stdout, int quiet) {
  FILE *fp = fopen(arc_path, "rb");
  if (!fp) {
    if (!quiet) fprintf(stderr, "[neobyterx] error: cannot open '%s'.\n", arc_path);
    return 1;
  }
  uint8_t ghdr[32];
  if (fread_full(ghdr, 32U, fp) != 32U || read_be32(ghdr) != NBZ_MAGIC_HDR || ghdr[4] != NBZ_FORMAT_VERSION) {
    fclose(fp);
    if (!quiet) fprintf(stderr, "[neobyterx] error: '%s' is not a valid NBZ3 archive.\n", arc_path);
    return 1;
  }
  uint8_t hdig[32];
  nbx_sha256_buf(ghdr, 24U, hdig);
  if (memcmp(hdig, ghdr + 24U, 8U) != 0) {
    fclose(fp);
    if (!quiet) fprintf(stderr, "[neobyterx] error: corrupted NBZ3 header checksum in '%s'.\n", arc_path);
    return 1;
  }

  uint8_t flags = ghdr[5];
  uint64_t orig_total = read_be64(ghdr + 8U);
  uint32_t block_size = read_be32(ghdr + 16U);
  uint32_t num_blocks = read_be32(ghdr + 20U);
  int hdr_streamed = (orig_total == UINT64_MAX && num_blocks == 0xFFFFFFFFU) ? 1 : 0;
  if (block_size < 1024U || block_size > NBZ_MAX_BLOCK_SIZE) {
    fclose(fp);
    if (!quiet) fprintf(stderr, "[neobyterx] error: unsupported block parameters in '%s'.\n", arc_path);
    return 1;
  }

  char meta_name[264];
  meta_name[0] = '\0';
  uint32_t meta_mode = 0644U;

  int is_tar = (flags & NBZ_FLAG_IS_TAR) != 0U;
  uint8_t *tar_accum = NULL;
  size_t   tar_used  = 0U, tar_cap = 0U;
  FILE    *single_fp = NULL;
  char     single_path[PATH_MAX];
  single_path[0] = '\0';

  uint32_t blocks_seen = 0U;
  uint64_t decoded_bytes = 0ULL;
  int saw_end3 = 0;
  uint8_t end_sha8[8];
  memset(end_sha8, 0, sizeof(end_sha8));
  nbx_sha256_t stream_sha;
  nbx_sha256_init(&stream_sha);

  while (!saw_end3) {
    uint8_t tag_b[4];
    if (fread_full(tag_b, 4U, fp) != 4U) goto fail;
    uint32_t tag = read_be32(tag_b);

    if (tag == NBZ_MAGIC_META) {
      uint8_t ml_b[4];
      if (fread_full(ml_b, 4U, fp) != 4U) goto fail;
      uint32_t mlen = read_be32(ml_b);
      if (mlen < 22U || mlen > 300U) goto fail;
      uint8_t mf[320];
      write_be32(mf, tag); write_be32(mf + 4U, mlen);
      if (fread_full(mf + 8U, mlen + 8U, fp) != mlen + 8U) goto fail;
      uint8_t md[32];
      nbx_sha256_buf(mf, 8U + mlen, md);
      if (memcmp(md, mf + 8U + mlen, 8U) != 0) goto fail;
      uint16_t nlen = read_be16(mf + 28U);
      if (22U + (uint32_t)nlen != mlen || nlen >= sizeof(meta_name)) goto fail;
      meta_mode = read_be32(mf + 8U);
      memcpy(meta_name, mf + 30U, nlen);
      meta_name[nlen] = '\0';
    } else if (tag == NBZ_MAGIC_BLK3) {
      uint8_t rest[32];
      if (fread_full(rest, 32U, fp) != 32U) goto fail;
      uint32_t bidx   = read_be32(rest + 0U);
      uint32_t olen   = read_be32(rest + 4U);
      uint32_t clen   = read_be32(rest + 8U);
      uint16_t rounds = read_be16(rest + 12U);
      uint8_t  bflags = rest[15];
      if (bidx != blocks_seen || olen > block_size || clen > block_size + 4096U || (bflags & 3U) != 0U) goto fail;

      uint8_t *cbuf = (uint8_t *)malloc(clen > 0U ? clen : 1U);
      if (!cbuf) goto fail;
      if (clen > 0U && fread_full(cbuf, clen, fp) != clen) { free(cbuf); goto fail; }

      if (mode_ch == 'l' && !is_tar) {
        free(cbuf);
      } else {
        uint8_t *dec = nbx_decompress_multiround_safe(cbuf, clen, olen, rounds);
        free(cbuf);
        if (!dec) goto fail;
        if (flags & NBZ_FLAG_HAS_CHECKSUM) {
          uint8_t bdig[32];
          nbx_sha256_buf(dec, olen, bdig);
          if (memcmp(bdig, rest + 16U, 16U) != 0) { free(dec); goto fail; }
        }
        nbx_sha256_update(&stream_sha, dec, olen);

        if (mode_ch == 'x' || (mode_ch == 'l' && is_tar)) {
          if (is_tar) {
            if (tar_used + olen > tar_cap) {
              size_t nc = (tar_cap == 0U) ? (olen + 65536U) : (tar_cap * 2U + olen);
              uint8_t *nb = (uint8_t *)realloc(tar_accum, nc);
              if (!nb) { free(dec); goto fail; }
              tar_accum = nb; tar_cap = nc;
            }
            memcpy(tar_accum + tar_used, dec, olen);
            tar_used += olen;
          } else if (mode_ch == 'x') {
            if (to_stdout) {
              if (olen > 0U && fwrite(dec, 1U, olen, stdout) != olen) { free(dec); goto fail; }
            } else {
              if (!single_fp) {
                if (opt_out) {
                  if (strlen(opt_out) >= sizeof(single_path)) { free(dec); goto fail; }
                  strcpy(single_path, opt_out);
                } else {
                  const char *base = meta_name[0] ? meta_name : arc_path;
                  const char *sl = strrchr(base, '/');
                  if (sl) base = sl + 1;
                  char clean[264];
                  size_t bl = strlen(base);
                  if (bl > 4U && strcmp(base + bl - 4U, ".nbz") == 0 && meta_name[0] == '\0') bl -= 4U;
                  if (bl >= sizeof(clean)) bl = sizeof(clean) - 1U;
                  memcpy(clean, base, bl); clean[bl] = '\0';
                  if (opt_chdir) {
                    if (!nbx_join_path(single_path, sizeof(single_path), opt_chdir, clean)) { free(dec); goto fail; }
                  } else {
                    strcpy(single_path, clean);
                  }
                }
                nbx_mkdirs_parent(single_path);
                single_fp = fopen(single_path, "wb");
                if (!single_fp) { free(dec); goto fail; }
              }
              if (olen > 0U && fwrite(dec, 1U, olen, single_fp) != olen) { free(dec); goto fail; }
            }
          }
        }
        free(dec);
      }
      decoded_bytes += (uint64_t)olen;
      blocks_seen++;
    } else if (tag == NBZ_MAGIC_NBZI || tag == NBZ_MAGIC_NBZC) {
      uint8_t rest[28];
      if (fread_full(rest, 28U, fp) != 28U) goto fail;
      uint32_t plen = read_be32(rest + 0U);
      if (plen > 67108864U || nbx_fseek64(fp, (off_t)plen, SEEK_CUR) != 0) goto fail;
    } else if (tag == NBZ_MAGIC_END3) {
      uint8_t rest[20];
      if (fread_full(rest, 20U, fp) != 20U) goto fail;
      uint32_t eb = read_be32(rest + 0U);
      uint64_t el = read_be64(rest + 4U);
      memcpy(end_sha8, rest + 12U, 8U);
      if (eb != blocks_seen || el != decoded_bytes) goto fail;
      if (!hdr_streamed && (eb != num_blocks || el != orig_total)) goto fail;
      orig_total = el;
      saw_end3 = 1;
    } else {
      goto fail;
    }
  }
  fclose(fp); fp = NULL;

  if (mode_ch != 'l' || is_tar) {
    uint8_t sdig[32];
    nbx_sha256_final(&stream_sha, sdig);
    if ((flags & NBZ_FLAG_HAS_CHECKSUM) && memcmp(sdig, end_sha8, 8U) != 0) goto fail;
  }

  if (single_fp) {
    fclose(single_fp); single_fp = NULL;
    (void)nbx_chmod(single_path, (int)((meta_mode & 0777U) ? (meta_mode & 0777U) : 0644U));
  }
  if (mode_ch == 'l') {
    if (is_tar) {
      if (!nbx_extract_ustar_stream(tar_accum, tar_used, ".", 1)) goto fail;
    } else {
      printf("%12llu  %s\n", (unsigned long long)orig_total, meta_name[0] ? meta_name : arc_path);
    }
  } else if (mode_ch == 'x' && is_tar) {
    const char *root = opt_chdir ? opt_chdir : (opt_out ? opt_out : ".");
    (void)nbx_mkdir(root, 0755);
    if (!nbx_extract_ustar_stream(tar_accum, tar_used, root, 0)) goto fail;
  } else if (mode_ch == 'x' && !is_tar && !to_stdout && orig_total == 0ULL && !single_fp && single_path[0] == '\0') {
    const char *out0 = opt_out ? opt_out : (meta_name[0] ? meta_name : "out.bin");
    FILE *zfp = fopen(out0, "wb");
    if (!zfp) goto fail;
    fclose(zfp);
  }
  free(tar_accum);
  return 0;

fail:
  if (fp) fclose(fp);
  if (single_fp) { fclose(single_fp); (void)unlink(single_path); }
  free(tar_accum);
  if (!quiet) fprintf(stderr, "[neobyterx] error: integrity or format check failed on '%s'.\n", arc_path);
  return 1;
}

/* ============================================================================
 * 4. nbxp self-extracting executable packer & sha-256 verified unpacker
 *    compresses machine-code executables (elf, pe, mach-o) via reversible
 *    arm64 bl+adrp / x86 e8+e9 branch filtering + 256 kib hash-chain lz77 +
 *    4-lane order-0 rans so shipped executables stay compact on disk!
 * ============================================================================ */

static uint32_t nbx_detect_exe_filter(const uint8_t *buf, size_t len) {
  if (len >= 20U && buf[0] == 0x7FU && buf[1] == 'E' && buf[2] == 'L' && buf[3] == 'F') {
    uint16_t em = (uint16_t)((uint16_t)buf[18] | ((uint16_t)buf[19] << 8U));
    if (em == 183U) return 2U;               /* arm64 bl + adrp */
    if (em == 62U || em == 3U) return 1U;    /* x86_64 / i386 e8/e9 */
  }
  if (len >= 0x100U && buf[0] == 'M' && buf[1] == 'Z') {
    uint32_t pe = (uint32_t)buf[0x3C] | ((uint32_t)buf[0x3D] << 8U) |
                  ((uint32_t)buf[0x3E] << 16U) | ((uint32_t)buf[0x3F] << 24U);
    if (pe + 6U <= len && memcmp(buf + pe, "PE\0\0", 4U) == 0) {
      uint16_t m = (uint16_t)((uint16_t)buf[pe + 4U] | ((uint16_t)buf[pe + 5U] << 8U));
      if (m == 0xAA64U) return 2U;
      if (m == 0x8664U || m == 0x014CU) return 1U;
    }
  }
  if (len >= 16U) {
    uint32_t mg = read_be32(buf);
    if (mg == 0xCFFAEDFEU) { /* little-endian 64-bit mach-o */
      uint32_t cpu = (uint32_t)buf[4] | ((uint32_t)buf[5] << 8U) | ((uint32_t)buf[6] << 16U) | ((uint32_t)buf[7] << 24U);
      if (cpu == 0x0100000CU) return 2U;
      if (cpu == 0x01000007U) return 1U;
    }
  }
  return 0U;
}

static void nbx_rans_norm_counts(const uint32_t raw_cnt[256], size_t total, uint16_t norm[256]) {
  memset(norm, 0, 256U * sizeof(uint16_t));
  if (total == 0U) return;
  uint32_t active = 0U, max_c = 0U;
  int max_sym = 0;
  for (int s = 0; s < 256; ++s) {
    if (raw_cnt[s] > 0U) {
      active++;
      if (raw_cnt[s] > max_c) { max_c = raw_cnt[s]; max_sym = s; }
    }
  }
  if (active == 1U) { norm[max_sym] = (uint16_t)RANS_SCALE; return; }
  uint32_t sum = 0U;
  for (int s = 0; s < 256; ++s) {
    if (raw_cnt[s] > 0U) {
      uint64_t sc = ((uint64_t)raw_cnt[s] * RANS_SCALE + (uint64_t)(total / 2U)) / (uint64_t)total;
      if (sc < 1ULL) sc = 1ULL;
      if (sc > (uint64_t)(RANS_SCALE - active + 1U)) sc = (uint64_t)(RANS_SCALE - active + 1U);
      norm[s] = (uint16_t)sc; sum += (uint32_t)sc;
    }
  }
  while (sum > RANS_SCALE) {
    int best = -1; uint16_t bv = 1U;
    for (int s = 0; s < 256; ++s) { if (norm[s] > bv) { bv = norm[s]; best = s; } }
    if (best < 0) break;
    norm[best]--; sum--;
  }
  if (sum < RANS_SCALE) norm[max_sym] = (uint16_t)(norm[max_sym] + (uint16_t)(RANS_SCALE - sum));
}

static size_t nbx_rans0_encode(const uint8_t *in_buf, size_t in_len, uint8_t *out_buf, size_t out_cap) {
  if (in_len == 0U || out_cap < 64U) return 0U;
  uint32_t cnt[256]; memset(cnt, 0, sizeof(cnt));
  for (size_t i = 0U; i < in_len; ++i) cnt[in_buf[i]]++;
  uint32_t n_act = 0U; uint8_t single = 0U;
  for (int s = 0; s < 256; ++s) { if (cnt[s] > 0U) { n_act++; single = (uint8_t)s; } }
  if (n_act == 1U) { out_buf[0] = 0x01U; out_buf[1] = single; return 2U; }
  if (in_len < 16U) return 0U;

  uint16_t freq[256], cum[257];
  nbx_rans_norm_counts(cnt, in_len, freq);
  cum[0] = 0U;
  for (int s = 0; s < 256; ++s) cum[s + 1] = (uint16_t)(cum[s] + freq[s]);

  uint8_t *rev = (uint8_t *)malloc(in_len + 64U);
  if (!rev) return 0U;
  size_t rp = 0U;
  uint32_t st[4] = { RANS_BYTE_L, RANS_BYTE_L, RANS_BYTE_L, RANS_BYTE_L };
  for (size_t idx = in_len; idx > 0U; --idx) {
    size_t i = idx - 1U, lane = i & 3U;
    uint8_t sym = in_buf[i];
    uint32_t f = freq[sym], x = st[lane];
    uint32_t x_max = ((RANS_BYTE_L >> RANS_SCALE_BITS) << 8U) * f;
    while (x >= x_max) {
      if (rp >= in_len + 32U) { free(rev); return 0U; }
      rev[rp++] = (uint8_t)(x & 0xFFU);
      x >>= 8U;
    }
    st[lane] = ((x / f) << RANS_SCALE_BITS) + (x % f) + cum[sym];
  }

  size_t op = 1U;
  out_buf[0] = 0x02U;
  memset(out_buf + op, 0, 32U);
  for (uint32_t s = 0U; s < 256U; ++s) { if (freq[s] > 0U) out_buf[op + (s >> 3U)] |= (uint8_t)(1U << (s & 7U)); }
  op += 32U;
  for (int s = 0; s < 256; ++s) {
    if (freq[s] > 0U) op += put_uvarint(out_buf + op, (uint64_t)(freq[s] - 1U));
  }
  if (op + 16U + rp >= out_cap) { free(rev); return 0U; }
  for (int lane = 0; lane < 4; ++lane) { write_be32(out_buf + op, st[lane]); op += 4U; }
  for (size_t k = 0U; k < rp; ++k) out_buf[op++] = rev[rp - 1U - k];
  free(rev);
  return (op < in_len) ? op : 0U;
}

static size_t nbx_pack_raw_or_rans(const uint8_t *src, size_t len, uint8_t *dst, size_t cap) {
  if (len == 0U) { if (cap < 2U) return 0U; dst[0] = 0U; dst[1] = 0U; return 2U; }
  if (cap > len + 32U && len >= 16U) {
    size_t rl = nbx_rans0_encode(src, len, dst + 12U, cap - 12U);
    if (rl > 0U && rl < len) {
      uint8_t h[12]; size_t hl = 1U; h[0] = 1U;
      hl += put_uvarint(h + 1U, (uint64_t)rl);
      memmove(dst + hl, dst + 12U, rl);
      memcpy(dst, h, hl);
      return hl + rl;
    }
  }
  if (12U + len > cap) return 0U;
  size_t op = 0U; dst[op++] = 0U;
  op += put_uvarint(dst + op, (uint64_t)len);
  memcpy(dst + op, src, len);
  return op + len;
}

/* 16-cluster order-1 context-rans encoder matching existing mode=4 nbz_ctx_rans_decompress_safe! */
static size_t nbx_ctx16_encode(const uint8_t *src, size_t len, uint8_t *dst, size_t cap) {
  if (len < 512U || cap < len + 256U) return 0U;
  uint8_t packed_map[128];
  for (uint32_t k = 0U; k < 128U; ++k) {
    uint8_t g0 = (uint8_t)((2U * k) >> 4U);
    uint8_t g1 = (uint8_t)((2U * k + 1U) >> 4U);
    packed_map[k] = (uint8_t)((g0 << 4U) | g1);
  }
  size_t glens[16], goffs[16], cur[16];
  memset(glens, 0, sizeof(glens));
  uint8_t c1 = 0U;
  for (size_t i = 0U; i < len; ++i) {
    glens[c1 >> 4U]++;
    c1 = src[i];
  }
  size_t sum = 0U;
  for (int g = 0; g < 16; ++g) { goffs[g] = sum; cur[g] = sum; sum += glens[g]; }
  uint8_t *demux = (uint8_t *)malloc(len);
  uint8_t *pay   = (uint8_t *)malloc(len + 512U);
  if (!demux || !pay) { free(demux); free(pay); return 0U; }
  c1 = 0U;
  for (size_t i = 0U; i < len; ++i) {
    uint8_t v = src[i];
    demux[cur[c1 >> 4U]++] = v;
    c1 = v;
  }
  size_t pp = 0U;
  pay[pp++] = 16U; /* order-1, 16 groups */
  size_t ms = nbx_pack_raw_or_rans(packed_map, 128U, pay + pp, len + 512U - pp);
  if (!ms) { free(demux); free(pay); return 0U; }
  pp += ms;
  for (int g = 0; g < 16; ++g) pp += put_uvarint(pay + pp, (uint64_t)glens[g]);
  for (int g = 0; g < 16; ++g) {
    if (glens[g] == 0U) continue;
    size_t gs = nbx_pack_raw_or_rans(demux + goffs[g], glens[g], pay + pp, len + 512U - pp);
    if (!gs) { free(demux); free(pay); return 0U; }
    pp += gs;
  }
  free(demux);
  if (pp + 12U >= len || pp + 12U > cap) { free(pay); return 0U; }
  size_t op = 0U;
  dst[op++] = 4U; /* subplane mode 4 = nbz_ctx_rans_decompress_safe */
  op += put_uvarint(dst + op, (uint64_t)pp);
  memcpy(dst + op, pay, pp);
  free(pay);
  return op + pp;
}

static size_t nbx_pack_plane(const uint8_t *src, size_t len, uint8_t *dst, size_t cap) {
  size_t b0 = nbx_pack_raw_or_rans(src, len, dst, cap);
  if (len >= 1024U) {
    uint8_t *tmp = (uint8_t *)malloc(cap);
    if (tmp) {
      size_t b4 = nbx_ctx16_encode(src, len, tmp, cap);
      if (b4 > 0U && (b0 == 0U || b4 < b0)) {
        memcpy(dst, tmp, b4);
        free(tmp);
        return b4;
      }
      free(tmp);
    }
  }
  return b0;
}

static int nbx_unpack_plane(const uint8_t *src, size_t len, size_t *ip_io, uint8_t *dst, size_t orig_len) {
  return nbz_unpack_subplane_safe(src, len, ip_io, dst, orig_len);
}

/* fast 1 mib window hash-chain lz77 (with 4 repeat-offsets + log2 extra bits + 4-phase aligned literal lanes) */
static inline uint8_t nbx_dist_to_osym(uint32_t dist, uint32_t *eb_val, unsigned int *eb_cnt) {
  uint32_t u = dist + 3U;
  unsigned int lg = 2U;
  while ((u >> (lg + 1U)) != 0U) lg++;
  unsigned int eb = lg - 1U;
  uint8_t mid = (uint8_t)((u >> eb) & 1U);
  *eb_val = u & ((1U << eb) - 1U);
  *eb_cnt = eb;
  return (uint8_t)((lg << 1U) | mid);
}

static size_t nbx_lz_rans_compress_chunk(const uint8_t *in_buf, size_t in_len, uint8_t *out_buf, size_t out_cap) {
  if (in_len < 32U || out_cap < in_len + 128U) return 0U;
  enum { H_BITS = 18, H_SZ = 1 << H_BITS, WIN_MASK = 0xFFFFF, MAX_CHAIN = 64 };
  size_t w_alloc = (in_len < (size_t)(WIN_MASK + 1)) ? in_len : (size_t)(WIN_MASK + 1);
  int32_t *head   = (int32_t *)malloc((size_t)H_SZ * sizeof(int32_t));
  int32_t *chain  = (int32_t *)malloc(w_alloc * sizeof(int32_t));
  uint8_t *toks   = (uint8_t *)malloc(in_len + 16U);
  uint8_t *osym   = (uint8_t *)malloc(in_len / 2U + 16U);
  uint8_t *lits   = (uint8_t *)malloc(in_len + 16U);
  uint8_t *l_pos2 = (uint8_t *)malloc(in_len + 16U);
  uint8_t *eb_buf = (uint8_t *)malloc(in_len + 16U);
  uint8_t *ext_b  = (uint8_t *)malloc(in_len + 16U);
  if (!head || !chain || !toks || !osym || !lits || !l_pos2 || !eb_buf || !ext_b) {
    free(head); free(chain); free(toks); free(osym); free(lits); free(l_pos2); free(eb_buf); free(ext_b);
    return 0U;
  }
  for (size_t i = 0U; i < (size_t)H_SZ; ++i) head[i] = -1;

  size_t n_tok = 0U, n_lit = 0U, n_eb = 0U, n_ext = 0U;
  uint64_t eb_acc = 0ULL;
  unsigned int eb_bits = 0U;
  size_t rep[4] = { 4U, 8U, 12U, 16U };
  size_t pos = 0U, anchor = 0U;

  while (pos + 4U <= in_len) {
    uint32_t w4 = read_be32(in_buf + pos);
    uint32_t h  = (w4 * 2654435761U) >> (32U - H_BITS);

    size_t best_ml = 0U, best_dist = 0U;
    int best_rep = -1;
    size_t max_l = in_len - pos;
    if (max_l > 65535U) max_l = 65535U;

    /* check 4 repeat distances first (minimum 3-byte match!) */
    for (int r = 0; r < 4; ++r) {
      size_t rd = rep[r];
      if (rd <= pos && in_buf[pos - rd] == in_buf[pos] &&
          in_buf[pos - rd + 1U] == in_buf[pos + 1U] &&
          in_buf[pos - rd + 2U] == in_buf[pos + 2U]) {
        size_t ml = 3U;
        while (ml < max_l && in_buf[pos - rd + ml] == in_buf[pos + ml]) ml++;
        if (ml > best_ml) { best_ml = ml; best_dist = rd; best_rep = r; }
      }
    }

    int32_t cand = head[h];
    chain[pos % w_alloc] = cand;
    head[h] = (int32_t)pos;

    int steps = 0;
    while (cand >= 0 && steps++ < MAX_CHAIN && best_ml < 256U) {
      size_t dist = pos - (size_t)cand;
      if (dist == 0U || dist > (size_t)WIN_MASK) break;
      size_t chk = (best_ml >= 4U) ? best_ml : 3U;
      if (chk < max_l && in_buf[(size_t)cand + chk] == in_buf[pos + chk] &&
          read_be32(in_buf + (size_t)cand) == w4) {
        size_t ml = 4U;
        while (ml < max_l && in_buf[(size_t)cand + ml] == in_buf[pos + ml]) ml++;
        int ok_gain = (ml >= 5U) || (ml == 4U && dist < 32768U);
        if (ok_gain && (ml > best_ml + (best_rep >= 0 ? 1U : 0U))) {
          best_ml = ml; best_dist = dist; best_rep = -1;
        }
      }
      cand = chain[(size_t)cand % w_alloc];
    }

    if (best_ml >= 3U) {
      size_t lc = pos - anchor;
      size_t mc = best_ml - 3U;
      toks[n_tok] = (uint8_t)(((lc >= 15U ? 15U : lc) << 4U) | (mc >= 15U ? 15U : mc));
      if (lc >= 15U) n_ext += put_uvarint(ext_b + n_ext, (uint64_t)(lc - 15U));
      if (mc >= 15U) n_ext += put_uvarint(ext_b + n_ext, (uint64_t)(mc - 15U));
      for (size_t k = 0U; k < lc; ++k) {
        lits[n_lit]   = in_buf[anchor + k];
        l_pos2[n_lit] = (uint8_t)((anchor + k) & 3U);
        n_lit++;
      }
      if (best_rep >= 0) {
        osym[n_tok] = (uint8_t)best_rep;
        size_t d = rep[best_rep];
        for (int r = best_rep; r > 0; --r) rep[r] = rep[r - 1];
        rep[0] = d;
      } else {
        uint32_t ev = 0U; unsigned int ec = 0U;
        osym[n_tok] = nbx_dist_to_osym((uint32_t)best_dist, &ev, &ec);
        eb_acc = (eb_acc << ec) | (uint64_t)ev;
        eb_bits += ec;
        while (eb_bits >= 8U) {
          eb_bits -= 8U;
          eb_buf[n_eb++] = (uint8_t)((eb_acc >> eb_bits) & 0xFFU);
        }
        rep[3] = rep[2]; rep[2] = rep[1]; rep[1] = rep[0]; rep[0] = best_dist;
      }
      n_tok++;

      for (size_t k = 1U; k < best_ml && pos + k + 4U <= in_len; ++k) {
        uint32_t hk = (read_be32(in_buf + pos + k) * 2654435761U) >> (32U - H_BITS);
        chain[(pos + k) % w_alloc] = head[hk];
        head[hk] = (int32_t)(pos + k);
      }
      pos += best_ml;
      anchor = pos;
    } else {
      pos++;
    }
  }
  while (anchor < in_len) {
    lits[n_lit]   = in_buf[anchor];
    l_pos2[n_lit] = (uint8_t)(anchor & 3U);
    n_lit++; anchor++;
  }
  if (eb_bits > 0U) {
    eb_buf[n_eb++] = (uint8_t)((eb_acc << (8U - eb_bits)) & 0xFFU);
  }

  /* race flat 1-lane literal packing vs 4-phase aligned instruction-lane literal packing! */
  uint8_t *lit_p0 = (uint8_t *)malloc(n_lit + 256U);
  uint8_t *lit_p4 = (uint8_t *)malloc(n_lit + 512U);
  size_t sz_p0 = 0U, sz_p4 = 0U;
  if (lit_p0) sz_p0 = nbx_pack_plane(lits, n_lit, lit_p0, n_lit + 256U);
  if (lit_p4 && n_lit >= 64U) {
    size_t lcnt[4] = { 0U, 0U, 0U, 0U };
    for (size_t i = 0U; i < n_lit; ++i) lcnt[l_pos2[i] & 3U]++;
    uint8_t *lanes = (uint8_t *)malloc(n_lit + 16U);
    if (lanes) {
      size_t loff[4], cur[4];
      loff[0] = 0U; loff[1] = lcnt[0]; loff[2] = loff[1] + lcnt[1]; loff[3] = loff[2] + lcnt[2];
      memcpy(cur, loff, sizeof(cur));
      for (size_t i = 0U; i < n_lit; ++i) lanes[cur[l_pos2[i] & 3U]++] = lits[i];
      size_t p = 0U;
      int ok4 = 1;
      for (int ln = 0; ln < 4; ++ln) {
        size_t s = nbx_pack_plane(lanes + loff[ln], lcnt[ln], lit_p4 + p, (n_lit + 512U) - p);
        if (!s) { ok4 = 0; break; }
        p += s;
      }
      if (ok4) sz_p4 = p;
      free(lanes);
    }
  }
  uint8_t use_4lane = (sz_p4 > 0U && (sz_p0 == 0U || sz_p4 + 2U < sz_p0)) ? 1U : 0U;

  size_t op = 0U;
  out_buf[op++] = (uint8_t)(1U + use_4lane); /* 1 = flat lits, 2 = 4-phase aligned lits */
  op += put_uvarint(out_buf + op, (uint64_t)n_tok);
  op += put_uvarint(out_buf + op, (uint64_t)n_lit);
  op += put_uvarint(out_buf + op, (uint64_t)n_ext);
  op += put_uvarint(out_buf + op, (uint64_t)n_eb);

  size_t s1 = nbx_pack_plane(toks,  n_tok, out_buf + op, out_cap - op); if (!s1) op = 0U; else op += s1;
  size_t s2 = op ? nbx_pack_plane(osym,  n_tok, out_buf + op, out_cap - op) : 0U; if (!s2) op = 0U; else op += s2;
  size_t s3 = op ? nbx_pack_plane(ext_b, n_ext, out_buf + op, out_cap - op) : 0U; if (!s3) op = 0U; else op += s3;
  if (op) {
    if (n_eb > out_cap - op) op = 0U;
    else { memcpy(out_buf + op, eb_buf, n_eb); op += n_eb; }
  }
  if (op) {
    const uint8_t *lp = use_4lane ? lit_p4 : lit_p0;
    size_t lsz        = use_4lane ? sz_p4  : sz_p0;
    if (lsz == 0U || lsz > out_cap - op) op = 0U;
    else { memcpy(out_buf + op, lp, lsz); op += lsz; }
  }

  free(lit_p0); free(lit_p4);
  free(head); free(chain); free(toks); free(osym); free(lits); free(l_pos2); free(eb_buf); free(ext_b);

  if (op == 0U || op >= in_len) {
    out_buf[0] = 0U;
    memcpy(out_buf + 1U, in_buf, in_len);
    return 1U + in_len;
  }
  return op;
}

static int nbx_lz_rans_decompress_chunk(const uint8_t *in_buf, size_t in_len, uint8_t *out_buf, size_t orig_len) {
  if (!in_buf || in_len < 1U || !out_buf) return 0;
  if (in_buf[0] == 0U) {
    if (in_len != 1U + orig_len) return 0;
    memcpy(out_buf, in_buf + 1U, orig_len);
    return 1;
  }
  if (in_buf[0] != 1U && in_buf[0] != 2U) return 0;
  uint8_t mode = in_buf[0];

  size_t ip = 1U;
  uint64_t nt64 = 0ULL, nl64 = 0ULL, ne64 = 0ULL, nb64 = 0ULL;
  if (!get_uvarint(in_buf, in_len, &ip, &nt64) ||
      !get_uvarint(in_buf, in_len, &ip, &nl64) ||
      !get_uvarint(in_buf, in_len, &ip, &ne64) ||
      !get_uvarint(in_buf, in_len, &ip, &nb64)) return 0;
  if (nt64 > orig_len || nl64 > orig_len || ne64 > orig_len * 2ULL + 16ULL || nb64 > orig_len * 4ULL + 16ULL) return 0;
  size_t n_tok = (size_t)nt64, n_lit = (size_t)nl64, n_ext = (size_t)ne64, n_eb = (size_t)nb64;

  uint8_t *toks  = (uint8_t *)malloc(n_tok > 0U ? n_tok : 1U);
  uint8_t *osym  = (uint8_t *)malloc(n_tok > 0U ? n_tok : 1U);
  uint8_t *ext_b = (uint8_t *)malloc(n_ext > 0U ? n_ext : 1U);
  uint8_t *lits  = (uint8_t *)malloc(n_lit > 0U ? n_lit : 1U);
  if (!toks || !osym || !ext_b || !lits) {
    free(toks); free(osym); free(ext_b); free(lits);
    return 0;
  }

  if (!nbx_unpack_plane(in_buf, in_len, &ip, toks,  n_tok) ||
      !nbx_unpack_plane(in_buf, in_len, &ip, osym,  n_tok) ||
      !nbx_unpack_plane(in_buf, in_len, &ip, ext_b, n_ext) ||
      n_eb > in_len - ip) {
    free(toks); free(osym); free(ext_b); free(lits);
    return 0;
  }
  const uint8_t *eb_buf = in_buf + ip;
  ip += n_eb;

  /* first pass over toks/ext_b to compute exact literal count per (op & 3) phase if mode == 2 */
  if (mode == 1U) {
    if (!nbx_unpack_plane(in_buf, in_len, &ip, lits, n_lit) || ip != in_len) {
      free(toks); free(osym); free(ext_b); free(lits); return 0;
    }
  } else {
    size_t lcnt[4] = { 0U, 0U, 0U, 0U };
    size_t eip0 = 0U, op0 = 0U, lit_seen = 0U;
    for (size_t i = 0U; i < n_tok; ++i) {
      uint8_t t = toks[i];
      size_t lc = (size_t)(t >> 4U), mc = (size_t)(t & 0x0FU);
      if (lc == 15U) { uint64_t ex = 0ULL; if (!get_uvarint(ext_b, n_ext, &eip0, &ex) || ex > orig_len) { free(toks); free(osym); free(ext_b); free(lits); return 0; } lc += (size_t)ex; }
      if (mc == 15U) { uint64_t ex = 0ULL; if (!get_uvarint(ext_b, n_ext, &eip0, &ex) || ex > orig_len) { free(toks); free(osym); free(ext_b); free(lits); return 0; } mc += (size_t)ex; }
      mc += 3U;
      if (lc > n_lit - lit_seen || lc + mc > orig_len - op0) { free(toks); free(osym); free(ext_b); free(lits); return 0; }
      for (size_t k = 0U; k < lc; ++k) lcnt[(op0 + k) & 3U]++;
      lit_seen += lc;
      op0 += lc + mc;
    }
    if (orig_len - op0 != n_lit - lit_seen) { free(toks); free(osym); free(ext_b); free(lits); return 0; }
    for (size_t k = op0; k < orig_len; ++k) lcnt[k & 3U]++;

    uint8_t *lanes = (uint8_t *)malloc(n_lit > 0U ? n_lit : 1U);
    if (!lanes) { free(toks); free(osym); free(ext_b); free(lits); return 0; }
    size_t loff[4], cur[4];
    loff[0] = 0U; loff[1] = lcnt[0]; loff[2] = loff[1] + lcnt[1]; loff[3] = loff[2] + lcnt[2];
    for (int ln = 0; ln < 4; ++ln) {
      if (!nbx_unpack_plane(in_buf, in_len, &ip, lanes + loff[ln], lcnt[ln])) {
        free(lanes); free(toks); free(osym); free(ext_b); free(lits); return 0;
      }
    }
    if (ip != in_len) { free(lanes); free(toks); free(osym); free(ext_b); free(lits); return 0; }

    memcpy(cur, loff, sizeof(cur));
    eip0 = 0U; op0 = 0U;
    size_t lw = 0U;
    for (size_t i = 0U; i < n_tok; ++i) {
      uint8_t t = toks[i];
      size_t lc = (size_t)(t >> 4U), mc = (size_t)(t & 0x0FU);
      if (lc == 15U) { uint64_t ex = 0ULL; (void)get_uvarint(ext_b, n_ext, &eip0, &ex); lc += (size_t)ex; }
      if (mc == 15U) { uint64_t ex = 0ULL; (void)get_uvarint(ext_b, n_ext, &eip0, &ex); mc += (size_t)ex; }
      mc += 3U;
      for (size_t k = 0U; k < lc; ++k) lits[lw++] = lanes[cur[(op0 + k) & 3U]++];
      op0 += lc + mc;
    }
    for (size_t k = op0; k < orig_len; ++k) lits[lw++] = lanes[cur[k & 3U]++];
    free(lanes);
  }

  size_t lip = 0U, eip = 0U, eb_ip = 0U, op = 0U;
  uint64_t eb_acc = 0ULL;
  unsigned int eb_bits = 0U;
  size_t rep[4] = { 4U, 8U, 12U, 16U };

  for (size_t i = 0U; i < n_tok; ++i) {
    uint8_t t = toks[i];
    size_t lc = (size_t)(t >> 4U), mc = (size_t)(t & 0x0FU);
    if (lc == 15U) {
      uint64_t ex = 0ULL;
      if (!get_uvarint(ext_b, n_ext, &eip, &ex) || ex > orig_len) {
        free(toks); free(osym); free(ext_b); free(lits); return 0;
      }
      lc += (size_t)ex;
    }
    if (mc == 15U) {
      uint64_t ex = 0ULL;
      if (!get_uvarint(ext_b, n_ext, &eip, &ex) || ex > orig_len) {
        free(toks); free(osym); free(ext_b); free(lits); return 0;
      }
      mc += (size_t)ex;
    }
    mc += 3U;
    if (lc > n_lit - lip || lc > orig_len - op) {
      free(toks); free(osym); free(ext_b); free(lits); return 0;
    }
    if (lc > 0U) { memcpy(out_buf + op, lits + lip, lc); lip += lc; op += lc; }

    uint8_t os = osym[i];
    size_t dist = 0U;
    if (os < 4U) {
      dist = rep[os];
      for (int r = (int)os; r > 0; --r) rep[r] = rep[r - 1];
      rep[0] = dist;
    } else {
      unsigned int lg = (unsigned int)(os >> 1U);
      if (lg < 2U || lg > 22U) { free(toks); free(osym); free(ext_b); free(lits); return 0; }
      unsigned int eb = lg - 1U;
      while (eb_bits < eb && eb_ip < n_eb) {
        eb_acc = (eb_acc << 8U) | (uint64_t)eb_buf[eb_ip++];
        eb_bits += 8U;
      }
      if (eb_bits < eb) { free(toks); free(osym); free(ext_b); free(lits); return 0; }
      eb_bits -= eb;
      uint32_t extra = (uint32_t)((eb_acc >> eb_bits) & ((1ULL << eb) - 1ULL));
      uint32_t u = (1U << lg) | ((uint32_t)(os & 1U) << eb) | extra;
      if (u < 4U) { free(toks); free(osym); free(ext_b); free(lits); return 0; }
      dist = (size_t)(u - 3U);
      rep[3] = rep[2]; rep[2] = rep[1]; rep[1] = rep[0]; rep[0] = dist;
    }
    if (dist == 0U || dist > op || mc > orig_len - op) {
      free(toks); free(osym); free(ext_b); free(lits); return 0;
    }
    size_t ref = op - dist;
    for (size_t k = 0U; k < mc; ++k) out_buf[op + k] = out_buf[ref + k];
    op += mc;
  }
  size_t rem = n_lit - lip;
  int ok = (eip == n_ext && eb_ip == n_eb && rem == orig_len - op);
  if (ok && rem > 0U) { memcpy(out_buf + op, lits + lip, rem); op += rem; }
  free(toks); free(osym); free(ext_b); free(lits);
  return (ok && op == orig_len) ? 1 : 0;
}

static int nbx_pack_executable(const char *raw_exe_path, const char *stub_exe_path, const char *out_exe_path) {
  FILE *rfp = fopen(raw_exe_path, "rb");
  if (!rfp) { fprintf(stderr, "[neobyterx] error: cannot open '%s'.\n", raw_exe_path); return 1; }
  if (nbx_fseek64(rfp, 0, SEEK_END) != 0) { fclose(rfp); return 1; }
  int64_t rsz64 = (int64_t)nbx_ftell64(rfp);
  if (rsz64 <= 0 || rsz64 > 268435456LL || nbx_fseek64(rfp, 0, SEEK_SET) != 0) { fclose(rfp); return 1; }
  size_t raw_len = (size_t)rsz64;
  uint8_t *raw_buf = (uint8_t *)malloc(raw_len);
  if (!raw_buf || fread_full(raw_buf, raw_len, rfp) != raw_len) { free(raw_buf); fclose(rfp); return 1; }
  fclose(rfp);

  FILE *sfp = fopen(stub_exe_path, "rb");
  if (!sfp) { free(raw_buf); fprintf(stderr, "[neobyterx] error: cannot open stub '%s'.\n", stub_exe_path); return 1; }
  if (nbx_fseek64(sfp, 0, SEEK_END) != 0) { free(raw_buf); fclose(sfp); return 1; }
  int64_t ssz64 = (int64_t)nbx_ftell64(sfp);
  if (ssz64 <= 0 || ssz64 > 16777216LL || nbx_fseek64(sfp, 0, SEEK_SET) != 0) { free(raw_buf); fclose(sfp); return 1; }
  size_t stub_len = (size_t)ssz64;
  uint8_t *stub_buf = (uint8_t *)malloc(stub_len);
  if (!stub_buf || fread_full(stub_buf, stub_len, sfp) != stub_len) { free(stub_buf); free(raw_buf); fclose(sfp); return 1; }
  fclose(sfp);

  uint8_t raw_sha[32];
  nbx_sha256_buf(raw_buf, raw_len, raw_sha);

  uint32_t filt = nbx_detect_exe_filter(raw_buf, raw_len);
  if (filt == 2U) nbz_arm64_bl_adrp_fwd(raw_buf, raw_len);
  else if (filt == 1U) nbz_x86_e8e9_fwd(raw_buf, raw_len);

  enum { CHUNK_SZ = 524288U };
  uint32_t n_chunks = (uint32_t)((raw_len + CHUNK_SZ - 1U) / CHUNK_SZ);
  size_t pay_cap = raw_len + (size_t)n_chunks * 128U + 1024U;
  uint8_t *pay_buf = (uint8_t *)malloc(pay_cap);
  uint8_t *chk_tmp = (uint8_t *)malloc(CHUNK_SZ + 4096U);
  if (!pay_buf || !chk_tmp) {
    free(pay_buf); free(chk_tmp); free(stub_buf); free(raw_buf);
    return 1;
  }

  size_t pp = 0U;
  write_be32(pay_buf + pp, n_chunks); pp += 4U;
  for (uint32_t c = 0U; c < n_chunks; ++c) {
    size_t off = (size_t)c * CHUNK_SZ;
    size_t cl  = (off + CHUNK_SZ <= raw_len) ? CHUNK_SZ : (raw_len - off);
    size_t csz = nbx_lz_rans_compress_chunk(raw_buf + off, cl, chk_tmp, CHUNK_SZ + 4096U);
    if (csz == 0U || pp + 8U + csz > pay_cap) {
      free(pay_buf); free(chk_tmp); free(stub_buf); free(raw_buf);
      return 1;
    }
    write_be32(pay_buf + pp, (uint32_t)cl);  pp += 4U;
    write_be32(pay_buf + pp, (uint32_t)csz); pp += 4U;
    memcpy(pay_buf + pp, chk_tmp, csz);      pp += csz;
  }
  free(chk_tmp);
  free(raw_buf);

  uint8_t trailer[NBXP_TRAILER_LEN];
  memcpy(trailer + 0U, k_nbxp_magic, 8U);
  write_be64(trailer + 8U,  (uint64_t)stub_len);
  write_be64(trailer + 16U, (uint64_t)pp);
  write_be64(trailer + 24U, (uint64_t)raw_len);
  write_be32(trailer + 32U, filt);
  memcpy(trailer + 36U, raw_sha, 32U);
  uint8_t tdig[32];
  nbx_sha256_buf(trailer, 68U, tdig);
  memcpy(trailer + 68U, tdig, 4U);

  char tmp_out[PATH_MAX];
  if (snprintf(tmp_out, sizeof(tmp_out), "%s.tmp.%d", out_exe_path, nbx_getpid()) >= (int)sizeof(tmp_out)) {
    free(pay_buf); free(stub_buf); return 1;
  }
  nbx_mkdirs_parent(out_exe_path);
  FILE *ofp = fopen(tmp_out, "wb");
  if (!ofp) { free(pay_buf); free(stub_buf); return 1; }
  int wok = (fwrite(stub_buf, 1U, stub_len, ofp) == stub_len) &&
            (fwrite(pay_buf,  1U, pp,       ofp) == pp) &&
            (fwrite(trailer,  1U, NBXP_TRAILER_LEN, ofp) == NBXP_TRAILER_LEN);
  if (fclose(ofp) != 0) wok = 0;
  free(pay_buf);
  free(stub_buf);
  if (!wok) { (void)unlink(tmp_out); return 1; }
  (void)nbx_chmod(tmp_out, 0755);
#if defined(_WIN32)
  (void)unlink(out_exe_path);
#endif
  if (rename(tmp_out, out_exe_path) != 0) { (void)unlink(tmp_out); return 1; }
  return 0;
}

static int nbx_unpack_sfx_executable(const char *packed_exe_path, const char *dest_raw_path, int verify_only) {
  FILE *fp = fopen(packed_exe_path, "rb");
  if (!fp) return 1;
  if (nbx_fseek64(fp, 0, SEEK_END) != 0) { fclose(fp); return 1; }
  int64_t fsz64 = (int64_t)nbx_ftell64(fp);
  if (fsz64 < (int64_t)NBXP_TRAILER_LEN + 16LL ||
      nbx_fseek64(fp, fsz64 - (int64_t)NBXP_TRAILER_LEN, SEEK_SET) != 0) {
    fclose(fp); return 1;
  }
  uint8_t trailer[NBXP_TRAILER_LEN];
  if (fread_full(trailer, NBXP_TRAILER_LEN, fp) != NBXP_TRAILER_LEN ||
      memcmp(trailer, k_nbxp_magic, 8U) != 0) {
    fclose(fp); return 1;
  }
  uint8_t tdig[32];
  nbx_sha256_buf(trailer, 68U, tdig);
  if (memcmp(tdig, trailer + 68U, 4U) != 0) { fclose(fp); return 1; }

  uint64_t pay_off  = read_be64(trailer + 8U);
  uint64_t comp_len = read_be64(trailer + 16U);
  uint64_t raw_len  = read_be64(trailer + 24U);
  uint32_t filt     = read_be32(trailer + 32U);
  if (raw_len == 0ULL || raw_len > 268435456ULL || comp_len < 4ULL ||
      pay_off + comp_len + NBXP_TRAILER_LEN != (uint64_t)fsz64) {
    fclose(fp); return 1;
  }
  if (nbx_fseek64(fp, (off_t)pay_off, SEEK_SET) != 0) { fclose(fp); return 1; }

  uint8_t *pay_buf = (uint8_t *)malloc((size_t)comp_len);
  uint8_t *raw_buf = (uint8_t *)malloc((size_t)raw_len);
  if (!pay_buf || !raw_buf) { free(pay_buf); free(raw_buf); fclose(fp); return 1; }
  if (fread_full(pay_buf, (size_t)comp_len, fp) != (size_t)comp_len) {
    free(pay_buf); free(raw_buf); fclose(fp); return 1;
  }
  fclose(fp);

  uint32_t n_chunks = read_be32(pay_buf);
  size_t pp = 4U, rop = 0U;
  for (uint32_t c = 0U; c < n_chunks; ++c) {
    if (pp + 8U > (size_t)comp_len) { free(pay_buf); free(raw_buf); return 1; }
    uint32_t orig_c = read_be32(pay_buf + pp);     pp += 4U;
    uint32_t comp_c = read_be32(pay_buf + pp);     pp += 4U;
    if (orig_c == 0U || orig_c > (size_t)raw_len - rop || comp_c > (size_t)comp_len - pp) {
      free(pay_buf); free(raw_buf); return 1;
    }
    if (!nbx_lz_rans_decompress_chunk(pay_buf + pp, comp_c, raw_buf + rop, orig_c)) {
      free(pay_buf); free(raw_buf); return 1;
    }
    pp  += comp_c;
    rop += orig_c;
  }
  free(pay_buf);
  if (pp != (size_t)comp_len || rop != (size_t)raw_len) { free(raw_buf); return 1; }

  if (filt == 2U) nbz_arm64_bl_adrp_inv(raw_buf, (size_t)raw_len);
  else if (filt == 1U) nbz_seq_transform_inv(13U, raw_buf, raw_buf, (size_t)raw_len);

  uint8_t got_sha[32];
  nbx_sha256_buf(raw_buf, (size_t)raw_len, got_sha);
  if (memcmp(got_sha, trailer + 36U, 32U) != 0) {
    free(raw_buf);
    fprintf(stderr, "[neobyterx] error: sha-256 verification failed on packed binary '%s'!\n", packed_exe_path);
    return 1;
  }
  if (verify_only) { free(raw_buf); return 0; }

  char tmp_dst[PATH_MAX];
  if (snprintf(tmp_dst, sizeof(tmp_dst), "%s.tmp.%d", dest_raw_path, nbx_getpid()) >= (int)sizeof(tmp_dst)) {
    free(raw_buf); return 1;
  }
  nbx_mkdirs_parent(dest_raw_path);
  FILE *ofp = fopen(tmp_dst, "wb");
  if (!ofp) { free(raw_buf); return 1; }
  int wok = (fwrite(raw_buf, 1U, (size_t)raw_len, ofp) == (size_t)raw_len);
  if (fclose(ofp) != 0) wok = 0;
  free(raw_buf);
  if (!wok) { (void)unlink(tmp_dst); return 1; }
  (void)nbx_chmod(tmp_dst, 0755);
#if defined(_WIN32)
  (void)unlink(dest_raw_path);
#endif
  if (rename(tmp_dst, dest_raw_path) != 0) {
    /* if a sibling process concurrently materialized the identical sha-256 cache file, accept existing! */
    struct stat st;
    if (stat(dest_raw_path, &st) == 0 && (uint64_t)st.st_size == raw_len) {
      (void)unlink(tmp_dst);
      return 0;
    }
    (void)unlink(tmp_dst);
    return 1;
  }
  return 0;
}

/* ============================================================================
 * 5. built-in self-test (--test) & cli entry point
 * ============================================================================ */

static int nbx_run_self_test(void) {
  /* 1. fips 180-4 sha-256 "abc" known-answer test */
  static const uint8_t k_abc_sha[32] = {
    0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
    0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
  };
  uint8_t dig[32];
  nbx_sha256_buf("abc", 3U, dig);
  if (memcmp(dig, k_abc_sha, 32U) != 0) return 1;

  /* 2. arm64 + x86 branch filter + lz77 + rans round-trip */
  size_t n = 16384U;
  uint8_t *src = (uint8_t *)malloc(n);
  uint8_t *flt = (uint8_t *)malloc(n);
  uint8_t *cmp = (uint8_t *)malloc(n + 1024U);
  uint8_t *dec = (uint8_t *)malloc(n);
  if (!src || !flt || !cmp || !dec) { free(src); free(flt); free(cmp); free(dec); return 1; }
  for (size_t i = 0U; i < n; ++i) src[i] = (uint8_t)(((i & 3U) == 3U) ? 0x94U : ((i * 29U + (i >> 4U)) & 0xFFU));
  memcpy(flt, src, n);
  nbz_arm64_bl_adrp_fwd(flt, n);
  size_t cl = nbx_lz_rans_compress_chunk(flt, n, cmp, n + 1024U);
  if (cl == 0U || cl >= n || !nbx_lz_rans_decompress_chunk(cmp, cl, dec, n)) {
    free(src); free(flt); free(cmp); free(dec); return 1;
  }
  nbz_arm64_bl_adrp_inv(dec, n);
  int ok = (memcmp(src, dec, n) == 0);
  free(src); free(flt); free(cmp); free(dec);
  if (!ok || !nbx_vec2d_ensure_b1d()) return 1;
  printf("[neobyterx] all built-in self-tests passed.\n");
  return 0;
}

static void nbx_print_help(void) {
  printf(
    "neobyterx v" NBX_VERSION_STR " -- ultra-compact .nbz & self-extracting binary extractor\n"
    "usage:\n"
    "  neobyterx -x <archive.nbz> [-o <out> | -C <dir> | --stdout] [-q]\n"
    "  neobyterx -l <archive.nbz>\n"
    "  neobyterx -t <archive.nbz>\n"
    "  neobyterx --unpack-sfx <packed_exe> <dest_raw_exe>\n"
    "  neobyterx --verify-sfx <packed_exe>\n"
    "  neobyterx --pack-exe <raw_exe> <stub_exe> <out_packed_exe>\n"
    "  neobyterx --test | --version | --help\n"
  );
}

int main(int argc, char **argv) {
  if (argc < 2) { nbx_print_help(); return 1; }

  for (int i = 1; i < argc; ++i) {
    if (strcmp(argv[i], "--version") == 0 || strcmp(argv[i], "-V") == 0) {
      printf("neobyterx v" NBX_VERSION_STR "\n");
      return 0;
    }
    if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
      nbx_print_help();
      return 0;
    }
    if (strcmp(argv[i], "--test") == 0) {
      return nbx_run_self_test();
    }
  }

  if (strcmp(argv[1], "--pack-exe") == 0) {
    if (argc != 5) { fprintf(stderr, "[neobyterx] usage: neobyterx --pack-exe <raw> <stub> <out>\n"); return 1; }
    return nbx_pack_executable(argv[2], argv[3], argv[4]);
  }
  if (strcmp(argv[1], "--unpack-sfx") == 0) {
    if (argc != 4) { fprintf(stderr, "[neobyterx] usage: neobyterx --unpack-sfx <packed> <dest>\n"); return 1; }
    return nbx_unpack_sfx_executable(argv[2], argv[3], 0);
  }
  if (strcmp(argv[1], "--verify-sfx") == 0) {
    if (argc != 3) { fprintf(stderr, "[neobyterx] usage: neobyterx --verify-sfx <packed>\n"); return 1; }
    return nbx_unpack_sfx_executable(argv[2], NULL, 1);
  }

  int mode_ch = 'x';
  const char *arc_path = NULL;
  const char *opt_out = NULL;
  const char *opt_chdir = NULL;
  int to_stdout = 0, quiet = 0;

  for (int i = 1; i < argc; ++i) {
    const char *a = argv[i];
    if (strcmp(a, "-x") == 0 || strcmp(a, "--extract") == 0) mode_ch = 'x';
    else if (strcmp(a, "-l") == 0 || strcmp(a, "--list") == 0) mode_ch = 'l';
    else if (strcmp(a, "-t") == 0 || strcmp(a, "--test-archive") == 0) mode_ch = 't';
    else if (strcmp(a, "-q") == 0 || strcmp(a, "--quiet") == 0) quiet = 1;
    else if (strcmp(a, "-f") == 0 || strcmp(a, "--force") == 0) { }
    else if (strcmp(a, "--stdout") == 0) to_stdout = 1;
    else if (strcmp(a, "-o") == 0 && i + 1 < argc) opt_out = argv[++i];
    else if (strcmp(a, "-C") == 0 && i + 1 < argc) opt_chdir = argv[++i];
    else if (a[0] != '-' && !arc_path) arc_path = a;
    else if (a[0] != '-' && !opt_out && !opt_chdir) opt_out = a;
  }
  if (!arc_path) { nbx_print_help(); return 1; }
  return nbx_process_nbz_archive(arc_path, mode_ch, opt_out, opt_chdir, to_stdout, quiet);
}
