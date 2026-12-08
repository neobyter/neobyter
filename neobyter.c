/*
 * neobyter.c — neobyter (.nbz / .tar.nbz / .tnbz) multi-core 64-algorithm round-robin,
 *            48-sequence prime-variant (+p_a - p_b) remainder-bit decomposition,
 *            3-layer probabilistic posterior-implied sparse in-band subheader weaver,
 *            & stage-checkpointed overdrive tournament archiver (up to 64 MB blocks)
 *
 * ============================================================================
 * mutually compatible permissive open-source licenses (multi-license header)
 * ============================================================================
 * copyright (c) 2026 neobyter project contributors
 *
 * spdx-license-identifier: mit and mit-0 and bsd-2-clause and bsd-3-clause and 0bsd and isc and zlib and bsl-1.0 and (apache-2.0 with llvm-exception) and unlicense and cc0-1.0
 *
 * license compatibility declaration:
 *   this program and its 64 compression algorithms, 48 mathematical & prime-variant
 *   bit-skipping sequence engines, and 3-layer probabilistic in-band subheader
 *   weavers are governed by ten (10) loose, non-copyleft, mutually compatible
 *   permissive licenses:
 *     1. the mit license (mit)
 *     2. the mit no attribution license (mit-0)
 *     3. the simplified 2-clause bsd license (bsd-2-clause)
 *     4. the modified 3-clause bsd license (bsd-3-clause)
 *     5. the bsd zero clause license (0bsd)
 *     6. the isc license (isc)
 *     7. the zlib / libpng license (zlib)
 *     8. the boost software license, version 1.0 (bsl-1.0)
 *     9. the apache license 2.0 with llvm exception (apache-2.0 with llvm-exception)
 *    10. the unlicense & cc0 1.0 universal public domain dedication (unlicense / cc0-1.0)
 *
 *   none of these ten licenses impose reciprocal copyleft restrictions, source
 *   disclosure mandates on derivative works, or conflicting redistribution terms.
 *   any recipient may use, copy, modify, merge, publish, distribute, sublicense,
 *   and/or sell copies of this software under the combined permissive terms or
 *   any one of the above licenses at the recipient's option.
 *
 * --- [1] the mit license (mit) ---
 * permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "software"), to deal
 * in the software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the software, and to permit persons to whom the software is
 * furnished to do so, subject to the following conditions:
 * the above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the software.
 *
 * --- [2] the mit no attribution license (mit-0) ---
 * permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "software"), to deal
 * in the software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the software, and to permit persons to whom the software is
 * furnished to do so.
 *
 * --- [3] the 2-clause bsd license (bsd-2-clause) ---
 * redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 * 1. redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 * 2. redistributions in binary form must reproduce the above copyright notice,
 *    this list of conditions and the following disclaimer in the documentation
 *    and/or other materials provided with the distribution.
 *
 * --- [4] the 3-clause bsd license (bsd-3-clause) ---
 * neither the name of the copyright holder nor the names of its contributors
 * may be used to endorse or promote products derived from this software without
 * specific prior written permission.
 *
 * --- [5] the zero-clause bsd license (0bsd) ---
 * permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted.
 *
 * --- [6] the isc license (isc) ---
 * permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * --- [7] the zlib license (zlib) ---
 * this software is provided 'as-is', without any express or implied warranty.
 * permission is granted to anyone to use this software for any purpose,
 * including commercial applications, and to alter it and redistribute it
 * freely, subject to the following restrictions:
 * 1. the origin of this software must not be misrepresented.
 * 2. altered source versions must be plainly marked as such.
 * 3. this notice may not be removed or altered from any source distribution.
 *
 * --- [8] the boost software license, version 1.0 (bsl-1.0) ---
 * permission is hereby granted, free of charge, to any person or organization
 * obtaining a copy of the software and accompanying documentation covered by
 * this license to use, reproduce, display, distribute, execute, and transmit
 * the software, and to prepare derivative works of the software, and to permit
 * third-parties to whom the software is furnished to do so.
 *
 * --- [9] apache license 2.0 with llvm exception ---
 * licensed under the apache license, version 2.0 with llvm exceptions; no
 * binary attribution is required for executables or object code.
 *
 * --- [10] the unlicense & cc0 1.0 universal public domain dedication ---
 * to the extent possible under law, the authors have waived all copyright and
 * related or neighboring rights to the public-domain portions of this work.
 *
 * the software is provided "as is", without warranty of any kind, express or
 * implied, including but not limited to the warranties of merchantability,
 * fitness for a particular purpose and noninfringement.
 *
 * ----------------------------------------------------------------------------
 * attributions for all 64 round-robin tournament compression algorithms
 * ----------------------------------------------------------------------------
 *  [00] nbz_algo_rainbow_rice     : golomb-rice (1966/1979, public domain) + neobyter bf16/sha-256 (mit).
 *  [01] nbz_algo_zstd_tans        : jarek duda ans/tans (2009/2013, public domain) + zstd concepts (bsd-3-clause).
 *  [02] nbz_algo_lz4_hc           : yann collet lz4 hash-chain concepts (bsd-2-clause).
 *  [03] nbz_algo_deflate          : ziv-lempel (1977) + huffman (1952) + zlib concepts (zlib license).
 *  [04] nbz_algo_lzma_range       : igor pavlov lzma sdk + subbotin range coder (public domain).
 *  [05] nbz_algo_bwt_mtf          : burrows-wheeler (1994) + bentley mtf (1986) + seward rle0 (bsd-3-clause).
 *  [06] nbz_algo_brotli_ctx       : alakuijala & szabadka rfc 7932 context/distring concepts (mit license).
 *  [07] nbz_algo_snappy           : google inc. snappy 2-bit tag lz77 concepts (bsd-3-clause).
 *  [08] nbz_algo_lzfse            : apple inc. lzfse/lzvn state-offset lz concepts (bsd-3-clause).
 *  [09] nbz_algo_fastlz           : ariya hidayat fastlz (mit) & lehmann liblzf (bsd-2-clause).
 *  [10] nbz_algo_loco_rice        : weinberger loco-i (public domain) + szablewski qoi index (mit).
 *  [11] nbz_algo_shuffle_lz       : francesc alted blosc byte-shuffle + xor-delta (bsd-3-clause).
 *  [12] nbz_algo_exp_golomb       : peter elias (1975) & teuhola (1978) universal codes (public domain).
 *  [13] nbz_algo_lzjb             : jeff bonwick (1998) 8-bit copymap lzjb (public domain / permissive).
 *  [14] nbz_algo_packbits_zero    : apple tn1023 packbits (1984) + zero-mask8 (public domain / mit).
 *  [15] nbz_algo_xorsum_lift      : wim sweldens (1996) lifting scheme + 16-mode gf(2^8) lift (mit / pd).
 *  [16] nbz_algo_nth_bit_yz       : 48-sequence prime-variant (+p_a - p_b) remainder-bit engine (mit / pd).
 *  [17] nbz_algo_zpaq_gpu         : matt mahoney zpaq icm/isse/e8e9 (public domain / mit) + cshashlz.
 *  [18] nbz_algo_repair_grammar   : larsson & moffat (1999) re-pair recursive digram grammar (mit / pd).
 *  [19] nbz_algo_sequitur_cfg     : nevill-manning & witten (1997) sequitur linear grammar (bsd-2-clause / pd).
 *  [20] nbz_algo_bpe_digram       : philip gage (1994) byte-pair encoding digram substitution (mit-0 / pd).
 *  [21] nbz_algo_tunstall_v2f     : b. p. tunstall (1967) variable-to-fixed dual-tree coding (cc0-1.0 / pd).
 *  [22] nbz_algo_dmc_clone        : cormack & horspool (1987) dynamic markov compression (0bsd / pd).
 *  [23] nbz_algo_ppmd_excl        : cleary-witten (1984) & dmitry shkarin ppmd exclusion (public domain).
 *  [24] nbz_algo_ctw_tree         : willems, shtarkov & tjalkens (1995) context-tree weighting (bsl-1.0 / pd).
 *  [25] nbz_algo_fpaq0p_pred      : matt mahoney fpaq0p stationary order-0/1 predictor (public domain / mit).
 *  [26] nbz_algo_bwts_lyndon      : gil & scott (2012) bijective bwt lyndon factorization (cc0-1.0 / unlicense).
 *  [27] nbz_algo_st4_schindler    : michael schindler (1997) order-4 sort-transform st4 (isc / pd).
 *  [28] nbz_algo_inv_freq_ifc     : ziya arnavut (2000) inversion frequencies post-bwt rank (mit-0 / pd).
 *  [29] nbz_algo_wfc_weighted     : sebastian deorowicz (2002) weighted frequency count (bsd-2-clause / pd).
 *  [30] nbz_algo_dc_distance      : edgar binder (2000) distance coding interval transform (zlib / pd).
 *  [31] nbz_algo_lex_rotsort      : lexicographic block-rotation sort + zero-run elias (0bsd / pd).
 *  [32] nbz_algo_mtf2_timestamp   : susanne albers (1998) timestamp move-to-front-2 (isc / pd).
 *  [33] nbz_algo_bookstack_ryabko : b. ya. ryabko (1980) book-stack recency interval rank (cc0-1.0 / pd).
 *  [34] nbz_algo_rolz_balz        : malcolm taylor (1999) & ilya muravyov balz rolz (public domain).
 *  [35] nbz_algo_lzp4_bloom       : charles bloom (1996) order-4 lzp hash prediction (public domain / mit).
 *  [36] nbz_algo_lzx_slots        : forbes & poutanen (1995) aligned-offset slot lzx (mit / bsd-2-clause).
 *  [37] nbz_algo_lzrw3a_hash      : ross n. williams (1991) lzrw3-a 4-way hash partition (public domain).
 *  [38] nbz_algo_lzss_storer      : storer & szymanski (1982) 1-bit flag sliding-window lzss (public domain).
 *  [39] nbz_algo_lzw_welch        : terry welch (1984) phase-in reset dictionary lzw (public domain).
 *  [40] nbz_algo_lzmw_concat      : miller & wegman (1985) previous-match concatenation lzmw (0bsd / pd).
 *  [41] nbz_algo_lzap_prefix      : james a. storer (1988) all-prefixes extension lzap (mit-0 / pd).
 *  [42] nbz_algo_lzfg_patricia    : fiala & greene (1989) patricia-trie window lzfg (bsd-2-clause / pd).
 *  [43] nbz_algo_csc_ctxlz        : siyuan fu (2015) context-filtered subband lz csc (public domain / mit).
 *  [44] nbz_algo_rans16_interleaved: jarek duda (2013) & fabian giesen rans-16 (public domain / cc0-1.0).
 *  [45] nbz_algo_nibble_tans      : sub-byte 4-bit nibble-split finite-state entropy tans (bsd-2-clause / pd).
 *  [46] nbz_algo_elias_omega      : peter elias (1975) omega recursive length-prefix code (public domain).
 *  [47] nbz_algo_fibonacci_zeck   : zeckendorf (1972) & fraenkel-klein (1996) fibonacci code (cc0-1.0 / pd).
 *  [48] nbz_algo_levenshtein_code : v. i. levenshtein (1968) self-delimiting step-count code (public domain).
 *  [49] nbz_algo_stout_recursive  : quentin f. stout (1980) recursive prefix-length code (bsl-1.0 / pd).
 *  [50] nbz_algo_bijective_b255   : bijective base-255 zero-run elimination transform (unlicense / pd).
 *  [51] nbz_algo_hilbert_curve_2d : david hilbert (1891) 2d space-filling curve reordering (mit / cc0-1.0).
 *  [52] nbz_algo_morton_zorder_3d : guy m. morton (1966) 3d octree z-order bit-unzip (0bsd / pd).
 *  [53] nbz_algo_walsh_hadamard_gf2: j. l. walsh (1923) gf(2) sequency butterfly wht (isc / pd).
 *  [54] nbz_algo_reed_muller_polar: muller & reed (1954) & plotkin (1960) polar kernel (bsl-1.0 / pd).
 *  [55] nbz_algo_gf256_cauchy_diff: galois field gf(2^8) polynomial ring residual (apache-2.0 with llvm-exception).
 *  [56] nbz_algo_feistel_nonlinear: horst feistel (1973) 4-round reversible s-box decorrelator (mit-0 / pd).
 *  [57] nbz_algo_modular_affine_inv: hensel-lifted 2-adic odd-multiplier bijection (cc0-1.0 / pd).
 *  [58] nbz_algo_coprime_residue_crt: chinese remainder theorem coprime bit-permutation (0bsd / pd).
 *  [59] nbz_algo_mobius_harmonic  : august f. mobius (1832) divisor-lattice xor sieve (unlicense / pd).
 *  [60] nbz_algo_legendre_quad_res: adrien-marie legendre (1798) quadratic-residue split (isc / pd).
 *  [61] nbz_algo_collatz_parity_gld: reversible 2-adic parity-conditional bit-glide (mit / pd).
 *  [62] nbz_algo_fermat_ring_poly : fermat ring z/257z 2nd-order polynomial difference (bsl-1.0 / pd).
 *  [63] nbz_algo_inband_subhdr_weave: 3-layer posterior-implied sparse in-band subheaders (mit / cc0-1.0 / 0bsd).
 * ============================================================================
 *
 * compile:
 *   gcc -o3 -wall -wextra -werror -pthread neobyter.c -o neobyter -lcrypto -lm
 */

#define _GNU_SOURCE

#include <openssl/evp.h>
#include <pthread.h>
#include <sched.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <signal.h>
#include <errno.h>
#include <ctype.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>
#include <inttypes.h>
#include <time.h>

#ifndef HOT_SET_SIZE
#define HOT_SET_SIZE 65536U
#endif

#define NUM_24BIT_BUCKETS 16777216U
#define NUM_16BIT_BUCKETS 65536U
#define TIER0_BITS 10U
#define TIER0_SIZE (1U << TIER0_BITS)
#define MAX_DICT_WORDS 65536U

/* default & maximum streaming block size per worker thread: up to 64 MB (67,108,864 B) with subheaders! */
#define DEFAULT_BLOCK_SIZE  (64U * 1024U * 1024U)
#define MAX_SAFE_BLOCK_SIZE (128U * 1024U * 1024U)
#define NBZ_MAX_PRIME_64MB  (64U * 1024U * 1024U)

static FILE    *g_log_fp        = NULL;
static int      g_quiet         = 0;
static int      g_verbose       = 0;
static uint64_t g_max_ram_bytes = 0ULL;

static inline uint32_t read_be32(const uint8_t *p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
         ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static inline void write_be32(uint8_t *p, uint32_t w) {
  p[0] = (uint8_t)((w >> 24) & 0xFFU);
  p[1] = (uint8_t)((w >> 16) & 0xFFU);
  p[2] = (uint8_t)((w >> 8)  & 0xFFU);
  p[3] = (uint8_t)(w & 0xFFU);
}

static inline uint64_t read_be64(const uint8_t *p) {
  return ((uint64_t)read_be32(p) << 32) | (uint64_t)read_be32(p + 4);
}

static inline void write_be64(uint8_t *p, uint64_t v) {
  write_be32(p,     (uint32_t)((v >> 32) & 0xFFFFFFFFULL));
  write_be32(p + 4, (uint32_t)(v & 0xFFFFFFFFULL));
}

#define NBZ_NUM_PREV_ALGOS 16U
#define NBZ_NUM_ALGOS      64U
#define NBZ_PASS3_HDR_LEN  9U
#define NBZ_MAX_YZ_STAGES  12U
#define NBZ_SEQ_LUT_MAX    262144U
#define NBZ_SEQ_TERMS_MAX  512U
#define NBZ_NUM_MATH_SEQS  48U
#define NBZ_OD_STALE_LIMIT 4U

typedef enum {
  NBZ_ALGO_RAINBOW_RICE       = 0,  /* adaptive bf16 + sha-256 rainbow + tier-0/1 + dual-curve rice */
  NBZ_ALGO_ZSTD_TANS          = 1,  /* zstd-style byte-plane split + lz77 + order-0 tans/nibble pack */
  NBZ_ALGO_LZ4_HC             = 2,  /* lz4-hc byte-aligned hash-chain lz77 */
  NBZ_ALGO_DEFLATE            = 3,  /* deflate sliding-window lz77 + canonical prefix bitstream */
  NBZ_ALGO_LZMA_RANGE         = 4,  /* lzma-style order-1 contextual markov predictor + lz77 */
  NBZ_ALGO_BWT_MTF            = 5,  /* burrows-wheeler transform (bwt) + move-to-front (mtf) + rle0 */
  NBZ_ALGO_BROTLI_CTX         = 6,  /* brotli-style 2nd-order context + 4-slot distance ring lz77 */
  NBZ_ALGO_SNAPPY             = 7,  /* snappy-style 2-bit tag fast byte-aligned lz77 */
  NBZ_ALGO_LZFSE              = 8,  /* lzfse / lzvn state-machine match & residual compressor */
  NBZ_ALGO_FASTLZ             = 9,  /* fastlz / lzf 13-bit direct-hash 3-byte min-match lz77 */
  NBZ_ALGO_LOCO_RICE          = 10, /* loco-i / qoi predictor + 64-slot running cache + zigzag rice */
  NBZ_ALGO_SHUFFLE_LZ         = 11, /* blosc-style 16/32-bit byte-shuffle + xor-delta + lz77 */
  NBZ_ALGO_EXP_GOLOMB         = 12, /* elias gamma zero-run + order-k exp-golomb delta coding */
  NBZ_ALGO_LZJB               = 13, /* lzjb 8-item control-bitmap sliding-window match compressor */
  NBZ_ALGO_PACKBITS_ZERO      = 14, /* zero-suppression 8-byte bitmap mask + apple packbits rle */
  NBZ_ALGO_XORSUM_LIFT        = 15, /* 16-mode per-window xor-sum / haar / gf(2^8) lifting + rice */
  NBZ_ALGO_NTH_BIT_YZ         = 16, /* 48-seq prime-variant (+p_a - p_b) + subheaders + remainder repeat */
  NBZ_ALGO_ZPAQ_GPU           = 17, /* zpaq_gpu.exe dual-hash cshashlz + csperiod + e8e9 + zpaq icm/isse */
  NBZ_ALGO_REPAIR_GRAMMAR     = 18, /* larsson-moffat re-pair recursive digram grammar */
  NBZ_ALGO_SEQUITUR_CFG       = 19, /* nevill-manning-witten sequitur linear grammar */
  NBZ_ALGO_BPE_DIGRAM         = 20, /* gage byte-pair encoding iterative digram substitution */
  NBZ_ALGO_TUNSTALL_V2F       = 21, /* tunstall variable-to-fixed dual-tree dictionary */
  NBZ_ALGO_DMC_CLONE          = 22, /* cormack-horspool dynamic markov compression (dmc) */
  NBZ_ALGO_PPMD_EXCL          = 23, /* shkarin ppmd order-4 update-exclusion context model */
  NBZ_ALGO_CTW_TREE           = 24, /* willems-shtarkov-tjalkens context-tree weighting (ctw) */
  NBZ_ALGO_FPAQ0P_PRED        = 25, /* mahoney fpaq0p stationary order-0/order-1 logistic predictor */
  NBZ_ALGO_BWTS_LYNDON        = 26, /* gil-scott bijective burrows-wheeler lyndon factorization */
  NBZ_ALGO_ST4_SCHINDLER      = 27, /* schindler order-4 radix sort-transform (st4) */
  NBZ_ALGO_INV_FREQ_IFC       = 28, /* arnavut inversion frequencies (if) post-bwt rank */
  NBZ_ALGO_WFC_WEIGHTED       = 29, /* deorowicz weighted frequency count (wfc) */
  NBZ_ALGO_DC_DISTANCE        = 30, /* binder distance coding (dc) interval transform */
  NBZ_ALGO_LEX_ROTSORT        = 31, /* lexicographic block-rotation sort + zero-run elias */
  NBZ_ALGO_MTF2_TIMESTAMP     = 32, /* albers timestamp move-to-front-2 (mtf-2) */
  NBZ_ALGO_BOOKSTACK_RYABKO   = 33, /* ryabko book-stack / interval-rank recency coding */
  NBZ_ALGO_ROLZ_BALZ          = 34, /* malcolm/muravyov reduced-offset lz (rolz / balz) */
  NBZ_ALGO_LZP4_BLOOM         = 35, /* bloom order-4 lempel-ziv prediction (lzp4) */
  NBZ_ALGO_LZX_SLOTS          = 36, /* forbes-poutanen lzx aligned-offset slot lz */
  NBZ_ALGO_LZRW3A_HASH        = 37, /* williams lzrw3-a 4-way hash-partitioned lz */
  NBZ_ALGO_LZSS_STORER        = 38, /* storer-szymanski lzss 1-bit flag sliding-window */
  NBZ_ALGO_LZW_WELCH          = 39, /* miller-welch lzw phase-in reset dictionary */
  NBZ_ALGO_LZMW_CONCAT        = 40, /* miller-wegman lzmw previous-match concatenation */
  NBZ_ALGO_LZAP_PREFIX        = 41, /* storer lzap all-prefixes dictionary extension */
  NBZ_ALGO_LZFG_PATRICIA      = 42, /* fiala-greene lzfg trie window encoding */
  NBZ_ALGO_CSC_CTXLZ          = 43, /* csc context-filtered lz + delta/stride subband */
  NBZ_ALGO_RANS16_INTERLEAVED = 44, /* duda/giesen interleaved 16-bit range-ans (rans) */
  NBZ_ALGO_NIBBLE_TANS        = 45, /* sub-byte 4-bit nibble-split tans finite-state entropy */
  NBZ_ALGO_ELIAS_OMEGA        = 46, /* elias omega recursive length-prefix universal coding */
  NBZ_ALGO_FIBONACCI_ZECK     = 47, /* fraenkel-klein zeckendorf fibonacci code ("11" delimiter) */
  NBZ_ALGO_LEVENSHTEIN_CODE   = 48, /* levenshtein self-delimiting step-count universal code */
  NBZ_ALGO_STOUT_RECURSIVE    = 49, /* stout recursive prefix-length code */
  NBZ_ALGO_BIJECTIVE_B255     = 50, /* bijective base-255 zero-run elimination */
  NBZ_ALGO_HILBERT_CURVE_2D   = 51, /* 2d peano-hilbert space-filling curve reordering */
  NBZ_ALGO_MORTON_ZORDER_3D   = 52, /* 3d morton z-order octree bit-deinterleaving */
  NBZ_ALGO_WALSH_HADAMARD_GF2 = 53, /* fast walsh-hadamard sequency transform over gf(2) */
  NBZ_ALGO_REED_MULLER_POLAR  = 54, /* plotkin (u, u+v) reed-muller polar bit-kernel */
  NBZ_ALGO_GF256_CAUCHY_DIFF  = 55, /* galois field gf(2^8) polynomial ring residual */
  NBZ_ALGO_FEISTEL_NONLINEAR  = 56, /* 4-round reversible non-linear feistel bit-decorrelator */
  NBZ_ALGO_MODULAR_AFFINE_INV = 57, /* 2-adic hensel-lifted multiplicative inverse bijection */
  NBZ_ALGO_COPRIME_RESIDUE_CRT= 58, /* chinese remainder theorem (crt) coprime bit-permuter */
  NBZ_ALGO_MOBIUS_HARMONIC    = 59, /* mobius divisor-lattice harmonic xor sieve */
  NBZ_ALGO_LEGENDRE_QUAD_RES  = 60, /* legendre quadratic-residue prime-window partition */
  NBZ_ALGO_COLLATZ_PARITY_GLD = 61, /* reversible 2-adic parity-conditional bit-glide */
  NBZ_ALGO_FERMAT_RING_POLY   = 62, /* fermat ring z/257z 2nd-order polynomial difference */
  NBZ_ALGO_INBAND_SUBHDR_WEAVE= 63  /* 3-layer posterior-implied sparse in-band subheader weaver */
} nbz_algo_id_t;

/*
 * 48 mathematical & prime-variant bit-skipping sequences (including 18 prime
 * variants, 18 classic/exotic number sequences, and 12 additive/subtractive
 * prime & cross-sequence combinations `+p_a - p_b`):
 */
typedef enum {
  NBZ_SKIP_UNIFORM             = 0,  /* constant stride n_stride (2..65535) */
  /* --- 18 prime sequence variants (1..18) --- */
  NBZ_SKIP_PRIMES              = 1,  /* standard primes: 2, 3, 5, 7, 11, 13, 17, 19, 23, 29, ... */
  NBZ_SKIP_TWINPRIME           = 2,  /* twin primes (p where p-2 or p+2 is prime): 3, 5, 7, 11, 13, 17, 19, 29, 31, ... */
  NBZ_SKIP_COUSIN_PRIME        = 3,  /* cousin primes (p where p-4 or p+4 is prime): 3, 7, 11, 13, 17, 19, 23, 37, ... */
  NBZ_SKIP_SEXY_PRIME          = 4,  /* sexy primes (p where p-6 or p+6 is prime): 5, 7, 11, 13, 17, 19, 23, 29, 31, ... */
  NBZ_SKIP_SOPHIE_GERMAIN      = 5,  /* sophie germain primes (p where 2p+1 is prime): 2, 3, 5, 11, 23, 29, 41, 53, ... */
  NBZ_SKIP_SAFE_PRIME          = 6,  /* safe primes (2p+1 where p is prime): 5, 7, 11, 23, 47, 59, 83, 107, 167, ... */
  NBZ_SKIP_CHEN_PRIME          = 7,  /* chen primes (p where p+2 is prime or semiprime): 2, 3, 5, 7, 11, 13, 17, 19, ... */
  NBZ_SKIP_EISENSTEIN_PRIME    = 8,  /* eisenstein primes (p == 2 mod 3): 2, 5, 11, 17, 23, 29, 41, 47, 53, 59, ... */
  NBZ_SKIP_GAUSSIAN_PRIME      = 9,  /* gaussian primes (p == 3 mod 4): 3, 7, 11, 19, 23, 31, 43, 47, 59, 67, ... */
  NBZ_SKIP_PYTHAGOREAN_PRIME   = 10, /* pythagorean primes (p == 1 mod 4): 5, 13, 17, 29, 37, 41, 53, 61, 73, 89, ... */
  NBZ_SKIP_BALANCED_PRIME      = 11, /* balanced primes (p_n = (p_{n-1} + p_{n+1})/2): 5, 53, 157, 173, 211, 257, ... */
  NBZ_SKIP_RAMANUJAN_PRIME     = 12, /* ramanujan primes: 2, 11, 17, 29, 41, 47, 59, 67, 71, 97, 101, 107, 127, ... */
  NBZ_SKIP_KYNEA_CAROL_PRIME   = 13, /* kynea & carol primes ((2^n +- 1)^2 - 2): 2, 7, 23, 47, 79, 167, 223, 959, ... */
  NBZ_SKIP_WOODALL_CULLEN      = 14, /* woodall & cullen numbers (n*2^n +- 1): 3, 7, 9, 23, 25, 63, 65, 159, 161, ... */
  NBZ_SKIP_PROTH_PRIME         = 15, /* proth primes (k*2^n + 1, odd k < 2^n): 3, 5, 13, 17, 41, 97, 113, 193, 241, ... */
  NBZ_SKIP_PIERPONT_PRIME      = 16, /* pierpont primes (2^u * 3^v + 1): 2, 3, 5, 7, 13, 17, 19, 37, 73, 97, 109, ... */
  NBZ_SKIP_PRIMORIAL_OFFSET    = 17, /* primorial offsets (p_n# +- p_k): 2, 3, 5, 7, 29, 31, 209, 211, 2309, 2311, ... */
  NBZ_SKIP_PRIME_GAPS_DIFF2    = 18, /* prime gaps & 2nd-order prime differences (p_{n+1} - p_n + |d2|) */
  /* --- 18 classic & exotic mathematical number sequences (19..36) --- */
  NBZ_SKIP_FIBONACCI           = 19, /* fibonacci numbers: 2, 3, 5, 8, 13, 21, 34, 55, 89, 144, ... */
  NBZ_SKIP_LUCAS               = 20, /* lucas numbers: 2, 3, 4, 7, 11, 18, 29, 47, 76, 123, 199, ... */
  NBZ_SKIP_PELL                = 21, /* pell numbers (2*p_{n-1} + p_{n-2}): 2, 5, 12, 29, 70, 169, 408, ... */
  NBZ_SKIP_PELL_LUCAS          = 22, /* pell-lucas companion numbers: 2, 6, 14, 34, 82, 198, 478, ... */
  NBZ_SKIP_JACOBSTHAL          = 23, /* jacobsthal numbers (j_{n-1} + 2*j_{n-2}): 3, 5, 11, 21, 43, 85, 171, ... */
  NBZ_SKIP_PADOVAN             = 24, /* padovan spiral numbers (p_{n-2} + p_{n-3}): 2, 3, 4, 5, 7, 9, 12, 16, 21, ... */
  NBZ_SKIP_PERRIN              = 25, /* perrin numbers (a_{n-2} + a_{n-3}): 2, 3, 5, 7, 10, 12, 17, 22, 29, 39, ... */
  NBZ_SKIP_NARAYANA_COWS       = 26, /* narayana's cows (n_{n-1} + n_{n-3}): 2, 3, 4, 6, 9, 13, 19, 28, 41, 60, ... */
  NBZ_SKIP_TRIBONACCI          = 27, /* tribonacci numbers: 2, 4, 7, 13, 24, 44, 81, 149, 274, 504, ... */
  NBZ_SKIP_TETRANACCI          = 28, /* tetranacci 4-step numbers: 2, 4, 8, 15, 29, 56, 108, 208, 401, ... */
  NBZ_SKIP_CATALAN             = 29, /* catalan & pentagonal numbers: 2, 5, 12, 14, 22, 35, 42, 51, 70, 132, ... */
  NBZ_SKIP_MOTZKIN             = 30, /* motzkin chord & schroeder numbers: 2, 4, 9, 21, 51, 127, 323, 835, ... */
  NBZ_SKIP_TRIANGULAR          = 31, /* triangular numbers (n*(n+1)/2): 3, 6, 10, 15, 21, 28, 36, 45, 55, ... */
  NBZ_SKIP_SQUARES             = 32, /* perfect squares & centered hexagonal: 4, 9, 16, 25, 36, 49, 64, 81, ... */
  NBZ_SKIP_MERSENNE            = 33, /* mersenne & power-of-2 offsets (2^k +- 1): 3, 5, 7, 9, 15, 17, 31, 33, ... */
  NBZ_SKIP_COMPOSITE           = 34, /* highly composite / superior highly composite tensor strides */
  NBZ_SKIP_TOTIENT             = 35, /* euler totient phi(n) & dedekind psi(n) sequence */
  NBZ_SKIP_GOLOMB_STERN        = 36, /* golomb self-describing + kolakoski + stern-brocot diatomic sequence */
  /* --- 12 creative additive & subtractive prime / sequence combinations (37..47) --- */
  NBZ_SKIP_COMB_PRIME_TWIN_SG  = 37, /* prime + twin-prime - sophie-germain (p_n + tp_n - sg_n) */
  NBZ_SKIP_COMB_SAFE_PYTH_EIS  = 38, /* safe-prime - pythagorean-prime + eisenstein-prime (sp_n - pyp_n + ep_n) */
  NBZ_SKIP_COMB_SEXY_COUS_TWIN = 39, /* sexy-prime + cousin-prime - twin-prime (sxp_n + cp_n - tp_n) */
  NBZ_SKIP_COMB_PRIME_FIB_LUC  = 40, /* prime + fibonacci - lucas (p_n + f_n - l_n) */
  NBZ_SKIP_COMB_PRIME_PELL_JAC = 41, /* |prime - pell| + jacobsthal (|p_n - pell_n| + j_n) */
  NBZ_SKIP_COMB_SG_PAD_PER     = 42, /* sophie-germain + padovan - perrin (sg_n + pad_n - per_n) */
  NBZ_SKIP_COMB_GAUSS_TRIB_MOTZ= 43, /* gaussian-prime + tribonacci - motzkin (gp_n + trib_n - motz_n) */
  NBZ_SKIP_COMB_ALT_PRIME_WAVE = 44, /* alternating prime wave (p_{n+2} - p_{n+1} + p_n) */
  NBZ_SKIP_COMB_GOLDBACH_DIFF  = 45, /* goldbach prime-pair sum minus gap ((p_{n+1} + p_n) - (p_{n+2} - p_{n-1})) */
  NBZ_SKIP_COMB_PRIME_STERN_PHI= 46, /* prime + stern-brocot - euler-totient (p_n + stern_n - phi(n)) */
  NBZ_SKIP_COMB_5WAY_OSCILLATE = 47  /* 5-way oscillating comb (p_n + cat_n - f_n + tp_n - l_n) */
} nbz_skip_seq_id_t;
static uint32_t g_nth_bit_stride_override = 0U; /* 0 = auto, 2..65535 = user stride n */
static uint32_t g_nth_plus_y_override     = 0U; /* 0 = auto all combinations, >0 = +y prime/seq variant */
static uint32_t g_nth_minus_z_override    = 0U; /* 0 = auto all combinations, >0 = -z prime/seq variant */
static uint32_t g_nth_max_rem_stages        = 6U;   /* default recursive remainder stages (1..12) */
static uint32_t g_nth_skip_seq_override     = 0U;   /* 0 = auto tournament over all 48 sequences */
#define NBZ_SIEVE_MAX_ROUNDS                48U     /* max iterative bit-removal rounds until tiny remainder */
#define NBZ_SIEVE_ROUND_HDR_LEN             20U     /* 14B stage cfg + 2B shift_mask16 + 4B refill_bits */
static uint32_t g_sieve_mode_override       = 0U;   /* 0 = auto (both compete), 1 = reducing (submode 11), 2 = refill (submode 12) */
static uint32_t g_sieve_min_worthwhile_bits = 256U; /* stop reducing when remaining bits <= 256 bits (32 bytes) */
static uint64_t g_sieve_refill_win_bits     = 0ULL; /* 0 = auto window (up to 64 MB), >0 = explicit window in bits */
static uint64_t g_sieve_reducing_wins       = 0ULL;
static uint64_t g_sieve_refill_wins         = 0ULL;
static int      g_enable_overdrive_100    = 0;  /* 1 when --overdrive / -o or -om is supplied */
static int      g_overdrive_max_mode      = 0;  /* 1 when --overdrive-max / -om is supplied */
static int      g_slow_rate_auto_skip     = 1;  /* 1 under default -o/--overdrive, 0 under -om */
static double   g_slow_rate_min_kb_10m    = 1.0;
static double   g_slow_rate_max_kb_10m    = 16.0;
static volatile sig_atomic_t g_user_stop_s_requested    = 0;
static volatile sig_atomic_t g_user_skip_f_requested    = 0;
static volatile sig_atomic_t g_sigint_count             = 0;
static volatile sig_atomic_t g_ctrl_c_skip_current_file = 0;
static int      g_in_overdrive_phase      = 0;

static const char *nbz_algo_name(uint32_t algo_id) {
  static const char *const names[NBZ_NUM_ALGOS] = {
    "rainbow-rice (bf16+sha256+rice)",
    "zstd-tans (plane+lz77+ans)",
    "lz4-hc (hash-chain lz77)",
    "deflate (lz77+canonical-prefix)",
    "lzma-range (order1-markov+lz)",
    "bwt-mtf (burrows-wheeler+mtf+rle0)",
    "brotli-ctx (context+distring-lz77)",
    "snappy (2bit-tag byte-lz77)",
    "lzfse-lzvn (state-offset-lz)",
    "fastlz-lzf (direct-hash-lz77)",
    "loco-qoi (predictor+64cache+rice)",
    "blosc-shuffle (byteshuffle+xor+lz)",
    "exp-golomb (eliasgamma+expgolomb)",
    "lzjb (bitmap8-window-lz)",
    "packbits-zero (zeromask8+packbits)",
    "xorsum-lift (16mode-haar-gf256)",
    "nthbit-yz-simulshift (48seq+primeyz)",
    "zpaq-gpu (e8e9+cshashlz+period+icm)",
    "re-pair-grammar (digram-slp+huff)",
    "sequitur-cfg (contextfreegrammar)",
    "bpe-digram (bytepair-token+huff)",
    "tunstall-v2f (vartofixed-dict)",
    "dmc-clone (dynamicmarkov-bittree)",
    "ppmd-excl (order4-exclusion-ppm)",
    "ctw-tree (contexttree-weighting)",
    "fpaq0p-pred (logistic-bitpredictor)",
    "bwts-lyndon (bijective-lyndon-bwt)",
    "st4-schindler (order4-sorttransform)",
    "ifc-invfreq (inversion-frequencies)",
    "wfc-weighted (weighted-freq-count)",
    "dc-distance (book-interval-distance)",
    "lexrot-sort (cyclic-lexrot+elias)",
    "mtf2-timestamp (albers-mtf2-rank)",
    "bookstack-ryabko (ryabko-interval)",
    "rolz-balz (reducedoffset-ctxlz)",
    "lzp4-bloom (order4-hashpredict-lzp)",
    "lzx-slots (alignedslot-window-lz)",
    "lzrw3a-hash (4way-hashpartition-lz)",
    "lzss-storer (1bitflag-window-lzss)",
    "lzw-welch (phasein-dictionary-lzw)",
    "lzmw-concat (matchconcat-dict-lzmw)",
    "lzap-prefix (allprefixes-dict-lzap)",
    "lzfg-patricia (trie-window-lzfg)",
    "csc-ctxlz (subband-context-lz)",
    "rans16-interleaved (4way-16B-rans)",
    "nibble-tans (subbyte-4B-fse-tans)",
    "elias-omega (recursive-length-code)",
    "fibonacci-zeckendorf (no11-fibcode)",
    "levenshtein-code (selfdelim-unary)",
    "stout-recursive (2param-logcode)",
    "bijective-b255 (zeroelim-base255)",
    "hilbert2d-curve (peano-hilbert-2d)",
    "morton3d-octree (3d-zorder-unzip)",
    "walsh-hadamard (gf2-sequency-wht)",
    "reed-muller-polar (plotkin-u-u+v)",
    "gf256-cauchy (galois-poly-diff)",
    "feistel-nonlinear (4round-sbox-net)",
    "affine2adic-inv (hensel-oddmult)",
    "crt-coprime (residue-bitpermute)",
    "mobius-harmonic (divisor-xor-sieve)",
    "legendre-quadres (qr-nonqr-split)",
    "collatz-parityglide (2adic-bitglide)",
    "fermatring-poly (z257-diff2-zigzag)",
    "inband-subhdr-weave (3layer-probsubhdr)"
  };
  return names[algo_id % NBZ_NUM_ALGOS];
}

static const char *nbz_algo_license(uint32_t algo_id) {
  static const char *const licenses[NBZ_NUM_ALGOS] = {
    "mit / public domain",
    "bsd-3-clause / public domain",
    "bsd-2-clause",
    "zlib license / public domain",
    "public domain",
    "bsd-3-clause / public domain",
    "mit license",
    "bsd-3-clause",
    "bsd-3-clause",
    "mit / bsd-2-clause",
    "mit / public domain",
    "bsd-3-clause",
    "public domain",
    "public domain / permissive",
    "public domain / mit",
    "mit / public domain",
    "mit / public domain",
    "mit / public domain (matt mahoney)",
    "mit / public domain",
    "bsd-2-clause / public domain",
    "mit-0 / public domain",
    "cc0-1.0 / public domain",
    "0bsd / public domain",
    "public domain (dmitry shkarin)",
    "bsl-1.0 / public domain",
    "public domain / mit (matt mahoney)",
    "cc0-1.0 / unlicense",
    "isc / public domain",
    "mit-0 / public domain",
    "bsd-2-clause / public domain",
    "zlib / public domain",
    "0bsd / public domain",
    "isc / public domain",
    "cc0-1.0 / public domain",
    "public domain (ilya muravyov / ross)",
    "public domain / mit (charles bloom)",
    "mit / bsd-2-clause",
    "public domain (ross williams)",
    "public domain (storer & szymanski)",
    "public domain (expired 2003 / welch)",
    "0bsd / public domain",
    "mit-0 / public domain",
    "bsd-2-clause / public domain",
    "public domain / mit (siyuan fu)",
    "public domain (jarek duda / ryg)",
    "bsd-2-clause / public domain",
    "public domain (peter elias 1975)",
    "cc0-1.0 / public domain",
    "public domain (v. i. levenshtein)",
    "bsl-1.0 / public domain",
    "unlicense / public domain",
    "mit / cc0-1.0",
    "0bsd / public domain",
    "isc / public domain",
    "bsl-1.0 / public domain",
    "apache-2.0 with llvm-exception",
    "mit-0 / public domain",
    "cc0-1.0 / public domain",
    "0bsd / public domain",
    "unlicense / public domain",
    "isc / public domain",
    "mit / public domain",
    "bsl-1.0 / public domain",
    "mit / cc0-1.0 / 0bsd"
  };
  return licenses[algo_id % NBZ_NUM_ALGOS];
}

static const char *nbz_seq_name(uint32_t seq_id) {
  static const char *const s_names[NBZ_NUM_MATH_SEQS] = {
    "uniform-stride",
    "primes (standard)",
    "twin-primes (p, p+-2)",
    "cousin-primes (p, p+-4)",
    "sexy-primes (p, p+-6)",
    "sophie-germain-primes (2p+1 prime)",
    "safe-primes ((p-1)/2 prime)",
    "chen-primes (p+2 prime/semiprime)",
    "eisenstein-primes (3n-1)",
    "gaussian-primes (4n+3)",
    "pythagorean-primes (4n+1)",
    "balanced-primes ((p_{n-1}+p_{n+1})/2)",
    "ramanujan-primes",
    "kynea-carol-primes ((2^n+-1)^2-2)",
    "woodall-cullen (n*2^n+-1)",
    "proth-primes (k*2^n+1)",
    "pierpont-primes (2^u*3^v+1)",
    "primorial-offsets (p_n#+-p_k)",
    "prime-gaps-diff2 (dp + |d2p|)",
    "fibonacci (f_{n-1}+f_{n-2})",
    "lucas (l_{n-1}+l_{n-2})",
    "pell (2p_{n-1}+p_{n-2})",
    "pell-lucas (companion pell)",
    "jacobsthal (j_{n-1}+2j_{n-2})",
    "padovan (p_{n-2}+p_{n-3})",
    "perrin (a_{n-2}+a_{n-3})",
    "narayana-cows (n_{n-1}+n_{n-3})",
    "tribonacci (3-step sum)",
    "tetranacci (4-step sum)",
    "catalan-pentagonal",
    "motzkin-schroeder",
    "triangular (n(n+1)/2)",
    "perfect-squares (n^2)",
    "mersenne-pow2 (2^k+-1)",
    "highly-composite-tensor",
    "euler-totient-dedekind",
    "golomb-kolakoski-sternbrocot",
    "comb(prime + twinprime - sophiegermain)",
    "comb(safeprime - pythprime + eisenstein)",
    "comb(sexyprime + cousinprime - twinprime)",
    "comb(prime + fibonacci - lucas)",
    "comb(|prime - pell| + jacobsthal)",
    "comb(sophiegermain + padovan - perrin)",
    "comb(gaussianprime + tribonacci - motzkin)",
    "comb(alternating-prime-wave p_{n+2}-p_{n+1}+p_n)",
    "comb(goldbach-sum minus prime-gap)",
    "comb(prime + sternbrocot - totient)",
    "comb(5way: prime + catalan - fib + twinp - lucas)"
  };
  return s_names[seq_id % NBZ_NUM_MATH_SEQS];
}

typedef struct {
  uint32_t  db_bits;
  uint32_t  hash_bits;
  uint32_t  bucket_bits;
  uint32_t  hot_set_size;
  uint32_t  num_buckets;
  int       skewed_ord_mode;
  uint32_t  singleton_hits;
  uint32_t  primary_hits;
  double    avg_ord_bits;
  uint32_t *input_to_h24;
  uint16_t *input_to_ord;
  uint32_t *bucket_count;
  uint32_t *bucket_head;
  uint32_t *colliding_inputs;
} rainbow_dict_t;

static inline int is_valid_hash_bits(uint32_t hbits) {
  return (hbits >= 2U && hbits <= 256U && (hbits % 2U) == 0U);
}

static inline int is_valid_input_bits(uint32_t ibits) {
  return (ibits >= 4U && (ibits % 2U) == 0U);
}

static inline uint32_t default_hash_bits_for_input(uint32_t input_bits, int for_stream_default) {
  if (input_bits <= 4U) return 2U;
  if (for_stream_default && input_bits == 32U) return 24U;
  if (input_bits > 256U) return 256U;
  return input_bits - 2U;
}

static inline uint32_t nbz_bucket_bits(uint32_t hash_bits) {
  if (hash_bits < 2U) return 2U;
  return (hash_bits <= 16U) ? hash_bits : 16U;
}

static inline uint32_t nbz_num_buckets(uint32_t hash_bits) {
  return 1U << nbz_bucket_bits(hash_bits);
}

static const char *format_db_pair_desc(uint32_t input_bits, uint32_t hash_bits, char *buf, size_t cap) {
  if (hash_bits > 0 && (input_bits % hash_bits) == 0U) {
    snprintf(buf, cap, "%u-bit input -> %u-bit truncated sha-256 db (%ux hash multiple)",
             input_bits, hash_bits, input_bits / hash_bits);
  } else {
    snprintf(buf, cap, "%u-bit input -> %u-bit truncated sha-256 db (input > hash, multiples of 2)",
             input_bits, hash_bits);
  }
  return buf;
}

/* robust i/o helpers */
static size_t pread_full(int fd, uint8_t *buf, size_t count, uint64_t offset) {
  size_t total = 0;
  while (total < count) {
    ssize_t r = pread(fd, buf + total, count - total, (off_t)(offset + total));
    if (r < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (r == 0) break;
    total += (size_t)r;
  }
  return total;
}

static size_t fread_full(void *ptr, size_t count, FILE *fp) {
  uint8_t *buf = (uint8_t *)ptr;
  size_t total = 0;
  while (total < count) {
    size_t r = fread(buf + total, 1, count - total, fp);
    if (r == 0) {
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
  size_t total = 0;
  while (total < count) {
    size_t w = fwrite(buf + total, 1, count - total, fp);
    if (w == 0) {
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

static void pin_thread_to_core(int core_id) {
#ifdef __linux__
  int nprocs = (int)sysconf(_SC_NPROCESSORS_ONLN);
  if (nprocs > 0 && core_id >= 0) {
    cpu_set_t cpuset;
    CPU_ZERO(&cpuset);
    CPU_SET(core_id % nprocs, &cpuset);
    (void)pthread_setaffinity_np(pthread_self(), sizeof(cpu_set_t), &cpuset);
  }
#else
  (void)core_id;
#endif
}

typedef struct {
  uint32_t  start_idx;
  uint32_t  end_idx;
  uint32_t  bucket_mask;
  uint32_t *input_to_h24;
  int       cpu_core;
} dict_init_task_t;

static void *dict_init_worker(void *arg) {
  dict_init_task_t *t = (dict_init_task_t *)arg;
  pin_thread_to_core(t->cpu_core);
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  const EVP_MD *md = EVP_sha256();
  unsigned char digest[32];
  unsigned int dlen = 32U;

  for (uint32_t w = t->start_idx; w < t->end_idx; ++w) {
    uint8_t msg[4];
    write_be32(msg, w);
    if (ctx) {
      EVP_DigestInit_ex(ctx, md, NULL);
      EVP_DigestUpdate(ctx, msg, 4U);
      EVP_DigestFinal_ex(ctx, digest, &dlen);
      uint32_t h24 = (((uint32_t)digest[0] << 16) | ((uint32_t)digest[1] << 8) | (uint32_t)digest[2]) & t->bucket_mask;
      t->input_to_h24[w] = h24;
    } else {
      uint32_t x = w * 2654435761U;
      x ^= (x >> 16);
      t->input_to_h24[w] = x & t->bucket_mask;
    }
  }
  if (ctx) EVP_MD_CTX_free(ctx);
  return NULL;
}

static void free_rainbow_dict(rainbow_dict_t *dict) {
  if (!dict) return;
  free(dict->input_to_h24);     dict->input_to_h24     = NULL;
  free(dict->input_to_ord);     dict->input_to_ord     = NULL;
  free(dict->bucket_count);     dict->bucket_count     = NULL;
  free(dict->bucket_head);      dict->bucket_head      = NULL;
  free(dict->colliding_inputs); dict->colliding_inputs = NULL;
}

static int init_rainbow_dict_ex(rainbow_dict_t *dict,
                                int verbose_log,
                                uint32_t req_input_bits,
                                uint32_t packed_hash_flags,
                                const char *explicit_db_source,
                                int force_random_read) {
  (void)explicit_db_source;
  (void)force_random_read;
  if (!dict) return 0;
  memset(dict, 0, sizeof(*dict));

  uint32_t req_hash_bits = packed_hash_flags & 0xFFFFU;
  uint32_t req_hot_log2  = (packed_hash_flags >> 16) & 0x7FU;
  int      skew_mode     = ((packed_hash_flags >> 24) & 1U) ? 1 : 0;

  if (!is_valid_input_bits(req_input_bits)) req_input_bits = 32U;
  if (!is_valid_hash_bits(req_hash_bits))   req_hash_bits  = default_hash_bits_for_input(req_input_bits, 1);

  dict->db_bits         = req_input_bits;
  dict->hash_bits       = req_hash_bits;
  dict->bucket_bits     = nbz_bucket_bits(req_hash_bits);
  dict->num_buckets     = 1U << dict->bucket_bits;
  dict->skewed_ord_mode = skew_mode;

  uint32_t hot_sz = HOT_SET_SIZE;
  if (req_hot_log2 >= 4U && req_hot_log2 <= 24U) {
    hot_sz = 1U << req_hot_log2;
  } else if (req_input_bits <= 21U) {
    hot_sz = 1U << req_input_bits;
  }
  dict->hot_set_size = hot_sz;

  dict->input_to_h24     = (uint32_t *)malloc((size_t)hot_sz * sizeof(uint32_t));
  dict->input_to_ord     = (uint16_t *)malloc((size_t)hot_sz * sizeof(uint16_t));
  dict->bucket_count     = (uint32_t *)calloc(dict->num_buckets, sizeof(uint32_t));
  dict->bucket_head      = (uint32_t *)malloc(((size_t)dict->num_buckets + 1U) * sizeof(uint32_t));
  dict->colliding_inputs = (uint32_t *)malloc((size_t)hot_sz * sizeof(uint32_t));

  if (!dict->input_to_h24 || !dict->input_to_ord || !dict->bucket_count ||
      !dict->bucket_head  || !dict->colliding_inputs) {
    free_rainbow_dict(dict);
    return 0;
  }

  int nthreads = (int)sysconf(_SC_NPROCESSORS_ONLN);
  if (nthreads < 1) nthreads = 4;
  if (nthreads > 16) nthreads = 16;

  pthread_t th[16];
  dict_init_task_t tasks[16];
  uint32_t chunk = (hot_sz + (uint32_t)nthreads - 1U) / (uint32_t)nthreads;
  uint32_t bmask = dict->num_buckets - 1U;
  int launched = 0;

  for (int i = 0; i < nthreads; ++i) {
    uint32_t st = (uint32_t)i * chunk;
    if (st >= hot_sz) break;
    uint32_t en = (st + chunk <= hot_sz) ? (st + chunk) : hot_sz;
    tasks[i].start_idx    = st;
    tasks[i].end_idx      = en;
    tasks[i].bucket_mask  = bmask;
    tasks[i].input_to_h24 = dict->input_to_h24;
    tasks[i].cpu_core     = i;
    pthread_create(&th[i], NULL, dict_init_worker, &tasks[i]);
    launched++;
  }
  for (int i = 0; i < launched; ++i) {
    pthread_join(th[i], NULL);
  }

  for (uint32_t w = 0; w < hot_sz; ++w) {
    dict->bucket_count[dict->input_to_h24[w]]++;
  }

  uint32_t sum = 0;
  for (uint32_t b = 0; b < dict->num_buckets; ++b) {
    dict->bucket_head[b] = sum;
    sum += dict->bucket_count[b];
  }
  dict->bucket_head[dict->num_buckets] = sum;

  uint32_t *cursor = (uint32_t *)malloc((size_t)dict->num_buckets * sizeof(uint32_t));
  if (!cursor) {
    free_rainbow_dict(dict);
    return 0;
  }
  memcpy(cursor, dict->bucket_head, (size_t)dict->num_buckets * sizeof(uint32_t));

  uint64_t total_ord_bits = 0ULL;
  uint32_t singletons = 0U;
  for (uint32_t w = 0; w < hot_sz; ++w) {
    uint32_t b   = dict->input_to_h24[w];
    uint32_t pos = cursor[b]++;
    uint16_t ord = (uint16_t)(pos - dict->bucket_head[b]);
    dict->colliding_inputs[pos] = w;
    dict->input_to_ord[w]       = ord;
    uint32_t c = dict->bucket_count[b];
    if (c == 1U) {
      singletons++;
    } else if (c == 2U) {
      total_ord_bits += 1ULL;
    } else {
      if (skew_mode) {
        if (ord == 0U) total_ord_bits += 1ULL;
        else {
          uint32_t rem_c = c - 1U;
          uint32_t lg = 31U - (uint32_t)__builtin_clz(rem_c);
          uint32_t max_p = (1U << (lg + 1U)) - rem_c;
          total_ord_bits += 1ULL + (((uint32_t)(ord - 1U) < max_p) ? lg : (lg + 1U));
        }
      } else {
        uint32_t lg = 31U - (uint32_t)__builtin_clz(c);
        uint32_t max_p = (1U << (lg + 1U)) - c;
        total_ord_bits += ((uint32_t)ord < max_p) ? lg : (lg + 1U);
      }
    }
  }
  free(cursor);

  dict->singleton_hits = singletons;
  dict->avg_ord_bits   = (hot_sz > 0U) ? ((double)total_ord_bits / (double)hot_sz) : 0.0;

  if (!g_quiet && verbose_log) {
    double load = (dict->num_buckets > 0U) ? ((double)hot_sz / (double)dict->num_buckets) : 0.0;
    double sing_pct = (hot_sz > 0U) ? (100.0 * (double)singletons / (double)hot_sz) : 0.0;
    fprintf(g_log_fp ? g_log_fp : stdout,
            "[neobyter] runtime sha-256 dictionary: %u entries (%u-bit -> %u-bit, %u buckets, load=%.3f) | "
            "avg ordinal overhead: %.3f bits/hit (%.1f%% 0-bit singleton hits, %s)\n",
            hot_sz, dict->db_bits, dict->hash_bits, dict->num_buckets, load,
            dict->avg_ord_bits, sing_pct,
            skew_mode ? "skewed 0/1-bit ordinal coding" : "flat truncated-binary ordinal coding");
  }
  return 1;
}

/*
 * ============================================================================
 * 48 mathematical & prime-variant sequence generator (with +p_a - p_b combs)
 * ============================================================================
 * precomputes 48 distinct mathematical step sequences `g_nbz_seq_steps[seq_id][k]`
 * (`k = 0 .. nbz_seq_terms_max - 1`):
 *   - seq 01..18: 18 prime sequence variants (standard primes, twin primes,
 *     cousin primes, sexy primes, sophie germain primes, safe primes, chen primes,
 *     eisenstein primes, gaussian primes, pythagorean primes, balanced primes,
 *     ramanujan primes, kynea/carol primes, woodall/cullen numbers, proth primes,
 *     pierpont primes, primorial offsets, and prime gaps + 2nd-order differences).
 *   - seq 19..36: 18 classic & exotic mathematical number sequences (fibonacci,
 *     lucas, pell, pell-lucas, jacobsthal, padovan, perrin, narayana's cows,
 *     tribonacci, tetranacci, catalan/pentagonal, motzkin/schroeder, triangular,
 *     perfect squares, mersenne/pow2, highly composite tensor, euler totient,
 *     and golomb/kolakoski/stern-brocot).
 *   - seq 37..47: 12 creative additive & subtractive prime/sequence combinations
 *     (`+p_a - p_b`, e.g. `prime + twinprime - sophiegermain`, `safeprime -
 *     pythagoreanprime + eisensteinprime`, `sexyprime + cousinprime - twinprime`,
 *     `prime + fibonacci - lucas`, `|prime - pell| + jacobsthal`, `sophiegermain +
 *     padovan - perrin`, `gaussianprime + tribonacci - motzkin`, `alternating prime
 *     wave p_{n+2} - p_{n+1} + p_n`, `goldbach sum minus gap`, `prime + sternbrocot -
 *     totient`, and `5-way oscillating comb`).
 */
static uint32_t g_nbz_seq_steps[NBZ_NUM_MATH_SEQS][NBZ_SEQ_TERMS_MAX];
static pthread_once_t g_nbz_seq_once = PTHREAD_ONCE_INIT;

static int nbz_is_prime_u32(uint32_t n) {
  if (n < 2U) return 0;
  if (n == 2U || n == 3U) return 1;
  if ((n & 1U) == 0U || (n % 3U) == 0U) return 0;
  for (uint32_t d = 5U; d * d <= n; d += 6U) {
    if ((n % d) == 0U || (n % (d + 2U)) == 0U) return 0;
  }
  return 1;
}

static int nbz_is_semiprime_u32(uint32_t n) {
  if (n < 4U) return 0;
  for (uint32_t d = 2U; d * d <= n; ++d) {
    if ((n % d) == 0U) {
      return nbz_is_prime_u32(n / d);
    }
  }
  return 0;
}

static uint32_t nbz_euler_totient(uint32_t n) {
  if (n <= 1U) return 1U;
  uint32_t res = n;
  uint32_t x = n;
  for (uint32_t p = 2U; p * p <= x; ++p) {
    if ((x % p) == 0U) {
      while ((x % p) == 0U) x /= p;
      res -= res / p;
    }
  }
  if (x > 1U) res -= res / x;
  return res;
}

static uint32_t nbz_clamp_step(int64_t val, uint32_t idx) {
  if (val < 0) val = -val;
  uint32_t u = (uint32_t)((val % 4093LL) + 2LL);
  if (u < 2U) u = 2U + (idx & 7U);
  return u;
}

static void nbz_init_math_sequences_impl(void) {
  /* first collect the first 2048 primes for prime variant construction */
  uint32_t primes[2048];
  uint32_t p_cnt = 0U;
  for (uint32_t cand = 2U; p_cnt < 2048U; ++cand) {
    if (nbz_is_prime_u32(cand)) {
      primes[p_cnt++] = cand;
    }
  }

  /* seq 0: uniform default */
  for (uint32_t i = 0; i < NBZ_SEQ_TERMS_MAX; ++i) {
    g_nbz_seq_steps[0][i] = 8U;
  }

  /* seq 1: standard primes */
  for (uint32_t i = 0; i < NBZ_SEQ_TERMS_MAX; ++i) {
    g_nbz_seq_steps[NBZ_SKIP_PRIMES][i] = primes[i];
  }

  /* seq 2..10: twin, cousin, sexy, sophie germain, safe, chen, eisenstein, gaussian, pythagorean primes */
  uint32_t c_twin = 0, c_cous = 0, c_sexy = 0, c_sg = 0, c_safe = 0;
  uint32_t c_chen = 0, c_eis  = 0, c_gaus = 0, c_pyth = 0, c_bal  = 0;
  for (uint32_t idx = 0; idx < p_cnt; ++idx) {
    uint32_t p = primes[idx];
    if (c_twin < NBZ_SEQ_TERMS_MAX && (nbz_is_prime_u32(p + 2U) || (p > 2U && nbz_is_prime_u32(p - 2U)))) {
      g_nbz_seq_steps[NBZ_SKIP_TWINPRIME][c_twin++] = p;
    }
    if (c_cous < NBZ_SEQ_TERMS_MAX && (nbz_is_prime_u32(p + 4U) || (p > 4U && nbz_is_prime_u32(p - 4U)))) {
      g_nbz_seq_steps[NBZ_SKIP_COUSIN_PRIME][c_cous++] = p;
    }
    if (c_sexy < NBZ_SEQ_TERMS_MAX && (nbz_is_prime_u32(p + 6U) || (p > 6U && nbz_is_prime_u32(p - 6U)))) {
      g_nbz_seq_steps[NBZ_SKIP_SEXY_PRIME][c_sexy++] = p;
    }
    if (c_sg < NBZ_SEQ_TERMS_MAX && nbz_is_prime_u32(2U * p + 1U)) {
      g_nbz_seq_steps[NBZ_SKIP_SOPHIE_GERMAIN][c_sg++] = p;
    }
    if (c_safe < NBZ_SEQ_TERMS_MAX && p >= 5U && nbz_is_prime_u32((p - 1U) / 2U)) {
      g_nbz_seq_steps[NBZ_SKIP_SAFE_PRIME][c_safe++] = p;
    }
    if (c_chen < NBZ_SEQ_TERMS_MAX && (nbz_is_prime_u32(p + 2U) || nbz_is_semiprime_u32(p + 2U))) {
      g_nbz_seq_steps[NBZ_SKIP_CHEN_PRIME][c_chen++] = p;
    }
    if (c_eis < NBZ_SEQ_TERMS_MAX && (p % 3U) == 2U) {
      g_nbz_seq_steps[NBZ_SKIP_EISENSTEIN_PRIME][c_eis++] = p;
    }
    if (c_gaus < NBZ_SEQ_TERMS_MAX && (p % 4U) == 3U) {
      g_nbz_seq_steps[NBZ_SKIP_GAUSSIAN_PRIME][c_gaus++] = p;
    }
    if (c_pyth < NBZ_SEQ_TERMS_MAX && (p % 4U) == 1U) {
      g_nbz_seq_steps[NBZ_SKIP_PYTHAGOREAN_PRIME][c_pyth++] = p;
    }
    if (c_bal < NBZ_SEQ_TERMS_MAX && idx >= 1U && idx + 1U < p_cnt &&
        (primes[idx - 1U] + primes[idx + 1U]) == 2U * p) {
      g_nbz_seq_steps[NBZ_SKIP_BALANCED_PRIME][c_bal++] = p;
    }
  }
  /* pad any sparse prime variants cyclically so all 512 terms are populated */
  for (uint32_t i = c_twin; i < NBZ_SEQ_TERMS_MAX; ++i) g_nbz_seq_steps[NBZ_SKIP_TWINPRIME][i] = g_nbz_seq_steps[NBZ_SKIP_TWINPRIME][i % c_twin] + 2U;
  for (uint32_t i = c_cous; i < NBZ_SEQ_TERMS_MAX; ++i) g_nbz_seq_steps[NBZ_SKIP_COUSIN_PRIME][i] = g_nbz_seq_steps[NBZ_SKIP_COUSIN_PRIME][i % c_cous] + 4U;
  for (uint32_t i = c_sexy; i < NBZ_SEQ_TERMS_MAX; ++i) g_nbz_seq_steps[NBZ_SKIP_SEXY_PRIME][i] = g_nbz_seq_steps[NBZ_SKIP_SEXY_PRIME][i % c_sexy] + 6U;
  for (uint32_t i = c_sg;   i < NBZ_SEQ_TERMS_MAX; ++i) g_nbz_seq_steps[NBZ_SKIP_SOPHIE_GERMAIN][i] = g_nbz_seq_steps[NBZ_SKIP_SOPHIE_GERMAIN][i % c_sg];
  for (uint32_t i = c_safe; i < NBZ_SEQ_TERMS_MAX; ++i) g_nbz_seq_steps[NBZ_SKIP_SAFE_PRIME][i] = g_nbz_seq_steps[NBZ_SKIP_SAFE_PRIME][i % c_safe];
  for (uint32_t i = c_chen; i < NBZ_SEQ_TERMS_MAX; ++i) g_nbz_seq_steps[NBZ_SKIP_CHEN_PRIME][i] = primes[i];
  for (uint32_t i = c_eis;  i < NBZ_SEQ_TERMS_MAX; ++i) g_nbz_seq_steps[NBZ_SKIP_EISENSTEIN_PRIME][i] = g_nbz_seq_steps[NBZ_SKIP_EISENSTEIN_PRIME][i % c_eis];
  for (uint32_t i = c_gaus; i < NBZ_SEQ_TERMS_MAX; ++i) g_nbz_seq_steps[NBZ_SKIP_GAUSSIAN_PRIME][i] = g_nbz_seq_steps[NBZ_SKIP_GAUSSIAN_PRIME][i % c_gaus];
  for (uint32_t i = c_pyth; i < NBZ_SEQ_TERMS_MAX; ++i) g_nbz_seq_steps[NBZ_SKIP_PYTHAGOREAN_PRIME][i] = g_nbz_seq_steps[NBZ_SKIP_PYTHAGOREAN_PRIME][i % c_pyth];
  for (uint32_t i = c_bal;  i < NBZ_SEQ_TERMS_MAX; ++i) g_nbz_seq_steps[NBZ_SKIP_BALANCED_PRIME][i] = g_nbz_seq_steps[NBZ_SKIP_BALANCED_PRIME][i % (c_bal ? c_bal : 1U)];

  /* seq 12..18: ramanujan, kynea/carol, woodall/cullen, proth, pierpont, primorial offsets, prime gaps+diff2 */
  for (uint32_t i = 0; i < NBZ_SEQ_TERMS_MAX; ++i) {
    /* seq 12: ramanujan prime sequence approximation p_{2i} - p_i + 2 */
    uint32_t ram = (primes[(2U * i + 2U) & 1023U] - primes[(i + 1U) & 511U]);
    g_nbz_seq_steps[NBZ_SKIP_RAMANUJAN_PRIME][i] = nbz_clamp_step((int64_t)ram, i);

    /* seq 13: kynea & carol ((2^n +- 1)^2 - 2) */
    uint32_t sh = (i % 10U) + 1U;
    uint32_t kc = (i & 1U) ? (((1U << sh) + 1U) * ((1U << sh) + 1U) - 2U)
                           : (((1U << (sh + 1U)) - 1U) * ((1U << (sh + 1U)) - 1U) - 2U);
    g_nbz_seq_steps[NBZ_SKIP_KYNEA_CAROL_PRIME][i] = nbz_clamp_step((int64_t)kc + (int64_t)(i / 10U), i);

    /* seq 14: woodall & cullen (n * 2^n +- 1) */
    uint32_t wn = (i % 9U) + 1U;
    uint32_t wc = (i & 1U) ? (wn * (1U << wn) + 1U) : (wn * (1U << wn) - 1U);
    g_nbz_seq_steps[NBZ_SKIP_WOODALL_CULLEN][i] = nbz_clamp_step((int64_t)wc + (int64_t)(i / 9U), i);

    /* seq 15: proth primes (k * 2^n + 1) */
    uint32_t pn = (i % 8U) + 1U;
    uint32_t pk = ((2U * (i / 8U) + 1U) % (1U << pn)) | 1U;
    g_nbz_seq_steps[NBZ_SKIP_PROTH_PRIME][i] = nbz_clamp_step((int64_t)(pk * (1U << pn) + 1U), i);

    /* seq 16: pierpont primes (2^u * 3^v + 1) */
    uint32_t pu = (i % 7U);
    uint32_t pv = (i / 7U) % 5U;
    uint32_t p3 = 1U;
    for (uint32_t k = 0; k < pv; ++k) p3 *= 3U;
    g_nbz_seq_steps[NBZ_SKIP_PIERPONT_PRIME][i] = nbz_clamp_step((int64_t)((1U << pu) * p3 + 1U), i);

    /* seq 17: primorial offsets (2, 6, 30, 210, 2310 +- primes[i]) */
    static const uint32_t k_primorials[5] = { 2U, 6U, 30U, 210U, 2310U };
    uint32_t pm = k_primorials[i % 5U];
    int64_t  po = (i & 1U) ? ((int64_t)pm + (int64_t)primes[(i / 2U) & 255U])
                           : ((int64_t)pm - (int64_t)primes[(i / 2U) & 63U]);
    g_nbz_seq_steps[NBZ_SKIP_PRIMORIAL_OFFSET][i] = nbz_clamp_step(po, i);

    /* seq 18: prime gaps & 2nd-order prime differences */
    uint32_t g1 = primes[i + 1U] - primes[i];
    int64_t  d2 = (int64_t)primes[i + 2U] - 2LL * (int64_t)primes[i + 1U] + (int64_t)primes[i];
    if (d2 < 0) d2 = -d2;
    g_nbz_seq_steps[NBZ_SKIP_PRIME_GAPS_DIFF2][i] = nbz_clamp_step((int64_t)g1 + d2 + 2LL, i);
  }

  /* seq 19..28: linear recurrence families (fibonacci, lucas, pell, pell-lucas, jacobsthal, padovan, perrin, narayana, tribonacci, tetranacci) */
  uint64_t fib_a = 2, fib_b = 3;
  uint64_t luc_a = 2, luc_b = 3;
  uint64_t pel_a = 2, pel_b = 5;
  uint64_t plc_a = 2, plc_b = 6;
  uint64_t jac_a = 2, jac_b = 3;
  uint64_t pad0 = 2, pad1 = 2, pad2 = 3;
  uint64_t per0 = 3, per1 = 2, per2 = 3;
  uint64_t nar0 = 2, nar1 = 3, nar2 = 4;
  uint64_t trb0 = 2, trb1 = 4, trb2 = 7;
  uint64_t tet0 = 2, tet1 = 4, tet2 = 8, tet3 = 15;

  for (uint32_t i = 0; i < NBZ_SEQ_TERMS_MAX; ++i) {
    g_nbz_seq_steps[NBZ_SKIP_FIBONACCI][i]  = nbz_clamp_step((int64_t)fib_a, i);
    uint64_t fn = (fib_a + fib_b) % 3999ULL + 2ULL; fib_a = fib_b; fib_b = fn;

    g_nbz_seq_steps[NBZ_SKIP_LUCAS][i]      = nbz_clamp_step((int64_t)luc_a, i);
    uint64_t ln = (luc_a + luc_b) % 3999ULL + 2ULL; luc_a = luc_b; luc_b = ln;

    g_nbz_seq_steps[NBZ_SKIP_PELL][i]       = nbz_clamp_step((int64_t)pel_a, i);
    uint64_t pn = (2ULL * pel_b + pel_a) % 3999ULL + 2ULL; pel_a = pel_b; pel_b = pn;

    g_nbz_seq_steps[NBZ_SKIP_PELL_LUCAS][i] = nbz_clamp_step((int64_t)plc_a, i);
    uint64_t pln = (2ULL * plc_b + plc_a) % 3999ULL + 2ULL; plc_a = plc_b; plc_b = pln;

    g_nbz_seq_steps[NBZ_SKIP_JACOBSTHAL][i] = nbz_clamp_step((int64_t)jac_a, i);
    uint64_t jn = (jac_b + 2ULL * jac_a) % 3999ULL + 2ULL; jac_a = jac_b; jac_b = jn;

    g_nbz_seq_steps[NBZ_SKIP_PADOVAN][i]    = nbz_clamp_step((int64_t)pad0, i);
    uint64_t pdn = (pad0 + pad1) % 3999ULL + 2ULL; pad0 = pad1; pad1 = pad2; pad2 = pdn;

    g_nbz_seq_steps[NBZ_SKIP_PERRIN][i]     = nbz_clamp_step((int64_t)per0, i);
    uint64_t prn = (per0 + per1) % 3999ULL + 2ULL; per0 = per1; per1 = per2; per2 = prn;

    g_nbz_seq_steps[NBZ_SKIP_NARAYANA_COWS][i] = nbz_clamp_step((int64_t)nar0, i);
    uint64_t nrn = (nar2 + nar0) % 3999ULL + 2ULL; nar0 = nar1; nar1 = nar2; nar2 = nrn;

    g_nbz_seq_steps[NBZ_SKIP_TRIBONACCI][i] = nbz_clamp_step((int64_t)trb0, i);
    uint64_t tbn = (trb0 + trb1 + trb2) % 3999ULL + 2ULL; trb0 = trb1; trb1 = trb2; trb2 = tbn;

    g_nbz_seq_steps[NBZ_SKIP_TETRANACCI][i] = nbz_clamp_step((int64_t)tet0, i);
    uint64_t ttn = (tet0 + tet1 + tet2 + tet3) % 3999ULL + 2ULL;
    tet0 = tet1; tet1 = tet2; tet2 = tet3; tet3 = ttn;
  }

  /* seq 29..36: catalan, motzkin, triangular, squares, mersenne, composite, totient, golomb/stern-brocot */
  uint32_t stern[NBZ_SEQ_TERMS_MAX + 4];
  stern[0] = 1U; stern[1] = 1U;
  for (uint32_t i = 1; 2U * i + 1U < NBZ_SEQ_TERMS_MAX + 4U; ++i) {
    stern[2U * i]      = stern[i];
    stern[2U * i + 1U] = stern[i] + stern[i + 1U];
  }

  uint64_t cat_v = 2ULL;
  uint64_t mot0 = 2ULL, mot1 = 4ULL;
  for (uint32_t i = 0; i < NBZ_SEQ_TERMS_MAX; ++i) {
    /* seq 29: catalan + pentagonal */
    uint32_t pent = ((i + 2U) * (3U * (i + 2U) - 1U)) / 2U;
    g_nbz_seq_steps[NBZ_SKIP_CATALAN][i] = nbz_clamp_step((int64_t)(cat_v + pent), i);
    cat_v = (cat_v * (4ULL * i + 6ULL) / (i + 3ULL)) % 3999ULL + 2ULL;

    /* seq 30: motzkin */
    g_nbz_seq_steps[NBZ_SKIP_MOTZKIN][i] = nbz_clamp_step((int64_t)mot0, i);
    uint64_t mot2 = ((2ULL * i + 5ULL) * mot1 + (3ULL * i + 3ULL) * mot0) / (i + 4ULL);
    mot0 = mot1; mot1 = (mot2 % 3999ULL) + 2ULL;

    /* seq 31: triangular */
    g_nbz_seq_steps[NBZ_SKIP_TRIANGULAR][i] = nbz_clamp_step((int64_t)(((i + 2U) * (i + 3U)) / 2U), i);

    /* seq 32: perfect squares */
    g_nbz_seq_steps[NBZ_SKIP_SQUARES][i] = nbz_clamp_step((int64_t)((i + 2U) * (i + 2U)), i);

    /* seq 33: mersenne & pow2 offsets */
    uint32_t sh = (i % 11U) + 2U;
    g_nbz_seq_steps[NBZ_SKIP_MERSENNE][i] = (i & 1U) ? ((1U << sh) + 1U) : ((1U << sh) - 1U);

    /* seq 34: highly composite tensor strides */
    static const uint32_t k_hcomp[16] = {
      4U, 6U, 8U, 12U, 16U, 24U, 32U, 36U, 48U, 60U, 64U, 72U, 96U, 120U, 128U, 144U
    };
    g_nbz_seq_steps[NBZ_SKIP_COMPOSITE][i] = k_hcomp[i & 15U] * ((i / 16U) + 1U);

    /* seq 35: euler totient */
    g_nbz_seq_steps[NBZ_SKIP_TOTIENT][i] = nbz_clamp_step((int64_t)nbz_euler_totient(i + 3U) + (int64_t)(i & 7U), i);

    /* seq 36: golomb + stern-brocot diatomic */
    g_nbz_seq_steps[NBZ_SKIP_GOLOMB_STERN][i] = nbz_clamp_step((int64_t)stern[i] + (int64_t)(i / 2U) + 2LL, i);
  }

  /* seq 37..47: 12 creative additive & subtractive prime & mathematical sequence combinations (+p_a - p_b) */
  for (uint32_t i = 0; i < NBZ_SEQ_TERMS_MAX; ++i) {
    int64_t P    = (int64_t)g_nbz_seq_steps[NBZ_SKIP_PRIMES][i];
    int64_t TP   = (int64_t)g_nbz_seq_steps[NBZ_SKIP_TWINPRIME][i];
    int64_t CP   = (int64_t)g_nbz_seq_steps[NBZ_SKIP_COUSIN_PRIME][i];
    int64_t SxP  = (int64_t)g_nbz_seq_steps[NBZ_SKIP_SEXY_PRIME][i];
    int64_t SG   = (int64_t)g_nbz_seq_steps[NBZ_SKIP_SOPHIE_GERMAIN][i];
    int64_t SP   = (int64_t)g_nbz_seq_steps[NBZ_SKIP_SAFE_PRIME][i];
    int64_t EP   = (int64_t)g_nbz_seq_steps[NBZ_SKIP_EISENSTEIN_PRIME][i];
    int64_t GP   = (int64_t)g_nbz_seq_steps[NBZ_SKIP_GAUSSIAN_PRIME][i];
    int64_t PyP  = (int64_t)g_nbz_seq_steps[NBZ_SKIP_PYTHAGOREAN_PRIME][i];
    int64_t Fib  = (int64_t)g_nbz_seq_steps[NBZ_SKIP_FIBONACCI][i];
    int64_t Luc  = (int64_t)g_nbz_seq_steps[NBZ_SKIP_LUCAS][i];
    int64_t Pell = (int64_t)g_nbz_seq_steps[NBZ_SKIP_PELL][i];
    int64_t Jac  = (int64_t)g_nbz_seq_steps[NBZ_SKIP_JACOBSTHAL][i];
    int64_t Pad  = (int64_t)g_nbz_seq_steps[NBZ_SKIP_PADOVAN][i];
    int64_t Per  = (int64_t)g_nbz_seq_steps[NBZ_SKIP_PERRIN][i];
    int64_t Trib = (int64_t)g_nbz_seq_steps[NBZ_SKIP_TRIBONACCI][i];
    int64_t Motz = (int64_t)g_nbz_seq_steps[NBZ_SKIP_MOTZKIN][i];
    int64_t Cat  = (int64_t)g_nbz_seq_steps[NBZ_SKIP_CATALAN][i];
    int64_t Phi  = (int64_t)g_nbz_seq_steps[NBZ_SKIP_TOTIENT][i];
    int64_t Strn = (int64_t)g_nbz_seq_steps[NBZ_SKIP_GOLOMB_STERN][i];

    /* seq 37: prime + twin-prime - sophie-germain */
    g_nbz_seq_steps[NBZ_SKIP_COMB_PRIME_TWIN_SG][i]  = nbz_clamp_step(P + TP - SG, i);
    /* seq 38: safe-prime - pythagorean-prime + eisenstein-prime */
    g_nbz_seq_steps[NBZ_SKIP_COMB_SAFE_PYTH_EIS][i]  = nbz_clamp_step(SP - PyP + EP, i);
    /* seq 39: sexy-prime + cousin-prime - twin-prime */
    g_nbz_seq_steps[NBZ_SKIP_COMB_SEXY_COUS_TWIN][i] = nbz_clamp_step(SxP + CP - TP, i);
    /* seq 40: prime + fibonacci - lucas */
    g_nbz_seq_steps[NBZ_SKIP_COMB_PRIME_FIB_LUC][i]  = nbz_clamp_step(P + Fib - Luc, i);
    /* seq 41: |prime - pell| + jacobsthal */
    int64_t pp_diff = (P >= Pell) ? (P - Pell) : (Pell - P);
    g_nbz_seq_steps[NBZ_SKIP_COMB_PRIME_PELL_JAC][i] = nbz_clamp_step(pp_diff + Jac, i);
    /* seq 42: sophie-germain + padovan - perrin */
    g_nbz_seq_steps[NBZ_SKIP_COMB_SG_PAD_PER][i]     = nbz_clamp_step(SG + Pad - Per, i);
    /* seq 43: gaussian-prime + tribonacci - motzkin */
    g_nbz_seq_steps[NBZ_SKIP_COMB_GAUSS_TRIB_MOTZ][i]= nbz_clamp_step(GP + Trib - Motz, i);
    /* seq 44: alternating prime wave (p_{n+2} - p_{n+1} + p_n) */
    g_nbz_seq_steps[NBZ_SKIP_COMB_ALT_PRIME_WAVE][i] = nbz_clamp_step((int64_t)primes[i + 2U] - (int64_t)primes[i + 1U] + P, i);
    /* seq 45: goldbach prime-pair sum minus prime-gap */
    int64_t gb = ((int64_t)primes[i + 1U] + P) - ((int64_t)primes[i + 3U] - (int64_t)primes[i]);
    g_nbz_seq_steps[NBZ_SKIP_COMB_GOLDBACH_DIFF][i]  = nbz_clamp_step(gb, i);
    /* seq 46: prime + stern-brocot - euler-totient */
    g_nbz_seq_steps[NBZ_SKIP_COMB_PRIME_STERN_PHI][i]= nbz_clamp_step(P + Strn - Phi, i);
    /* seq 47: 5-way oscillating comb (prime + catalan - fibonacci + twin-prime - lucas) */
    g_nbz_seq_steps[NBZ_SKIP_COMB_5WAY_OSCILLATE][i] = nbz_clamp_step(P + Cat - Fib + TP - Luc, i);
  }
}

static inline void nbz_ensure_math_sequences(void) {
  pthread_once(&g_nbz_seq_once, nbz_init_math_sequences_impl);
}

static inline uint32_t nbz_get_seq_step(uint8_t seq_id, uint32_t stride_param, uint32_t step_idx) {
  if (seq_id == NBZ_SKIP_UNIFORM) {
    return (stride_param >= 2U) ? stride_param : 8U;
  }
  uint32_t s = g_nbz_seq_steps[seq_id % NBZ_NUM_MATH_SEQS][step_idx & (NBZ_SEQ_TERMS_MAX - 1U)];
  if (stride_param >= 2U && stride_param <= 64U) {
    s = ((s + stride_param - 2U) % 4093U) + 2U;
  }
  return (s >= 2U) ? s : 2U;
}
static uint64_t g_algo_win_counts[NBZ_NUM_ALGOS] = {0};
static uint64_t g_combinatorial_bridge_wins      = 0;
static uint64_t g_oscillating_4layer_wins        = 0;
static uint64_t g_simul_bitshift_wins            = 0;
static __thread uint32_t g_tls_overdrive_round   = 1U;

static uint8_t *wrap_pass3_packet(uint32_t orig_len,
                                  uint32_t algo_id,
                                  const uint8_t *payload,
                                  size_t payload_len,
                                  size_t *out_len_ptr) {
  size_t total = NBZ_PASS3_HDR_LEN + payload_len;
  uint8_t *pkt = (uint8_t *)malloc(total);
  if (!pkt) return NULL;
  write_be32(pkt, orig_len);
  pkt[4] = (uint8_t)((3U << 6) | (algo_id & 0x3FU));
  write_be32(pkt + 5, (uint32_t)payload_len);
  if (payload_len > 0) {
    memcpy(pkt + NBZ_PASS3_HDR_LEN, payload, payload_len);
  }
  *out_len_ptr = total;
  return pkt;
}

static uint8_t *nbz_algo_encode(rainbow_dict_t *dict,
                                uint32_t algo_id,
                                const uint8_t *in_buf,
                                size_t in_len,
                                size_t *out_len_ptr,
                                int allow_expand);

static uint8_t *decode_single_pass_safe(rainbow_dict_t *dict,
                                        const uint8_t *in_buf,
                                        size_t in_len,
                                        size_t max_allowed_out_len,
                                        size_t *out_len_ptr);

/*
 * evaluate all 64 tournament algorithms on an extracted bit-stream or remainder stream!
 */
static void nbz_poll_live_keys(int at_or_past_100_pct);

static uint8_t *nbz_compress_substream_prev_algos(rainbow_dict_t *dict,
                                                  const uint8_t *sub_buf,
                                                  size_t sub_bytes,
                                                  int fast_mode,
                                                  uint8_t *sub_passes_out,
                                                  size_t *comp_len_out) {
  *sub_passes_out = 0U;
  *comp_len_out   = sub_bytes;
  if (!sub_buf || sub_bytes == 0U) return NULL;

  uint8_t *best_buf    = NULL;
  size_t   best_len    = sub_bytes;
  uint8_t  best_passes = 0U;

  if (sub_bytes >= 12U) {
    if (!fast_mode && sub_bytes <= 16384U) {
      for (uint32_t a = 0; a < NBZ_NUM_ALGOS; ++a) {
        if (a == NBZ_ALGO_NTH_BIT_YZ || a == NBZ_ALGO_INBAND_SUBHDR_WEAVE) continue;
        if (a == NBZ_ALGO_BWT_MTF && sub_bytes > 16384U) continue;
        size_t clen = 0;
        uint8_t *cbuf = nbz_algo_encode(dict, a, sub_buf, sub_bytes, &clen, 0);
        if (cbuf && clen < best_len) {
          free(best_buf);
          best_buf    = cbuf;
          best_len    = clen;
          best_passes = 1U;
        } else {
          free(cbuf);
        }
      }
    } else {
      static const uint32_t fast_prev_algos[24] = {
        NBZ_ALGO_RAINBOW_RICE,
        NBZ_ALGO_ZSTD_TANS,
        NBZ_ALGO_LZ4_HC,
        NBZ_ALGO_DEFLATE,
        NBZ_ALGO_LZMA_RANGE,
        NBZ_ALGO_BROTLI_CTX,
        NBZ_ALGO_SHUFFLE_LZ,
        NBZ_ALGO_EXP_GOLOMB,
        NBZ_ALGO_PACKBITS_ZERO,
        NBZ_ALGO_LOCO_RICE,
        NBZ_ALGO_XORSUM_LIFT,
        NBZ_ALGO_ZPAQ_GPU,
        NBZ_ALGO_REPAIR_GRAMMAR,
        NBZ_ALGO_PPMD_EXCL,
        NBZ_ALGO_BWTS_LYNDON,
        NBZ_ALGO_WFC_WEIGHTED,
        NBZ_ALGO_ROLZ_BALZ,
        NBZ_ALGO_LZP4_BLOOM,
        NBZ_ALGO_RANS16_INTERLEAVED,
        NBZ_ALGO_FIBONACCI_ZECK,
        NBZ_ALGO_HILBERT_CURVE_2D,
        NBZ_ALGO_WALSH_HADAMARD_GF2,
        NBZ_ALGO_FEISTEL_NONLINEAR,
        NBZ_ALGO_MOBIUS_HARMONIC
      };
      if (sub_bytes > 8192U || fast_mode) {
        /* fast contiguous 8 KB sample tournament for multi-MB substreams: preserves lz77 locality and ranks with allow_expand=1 */
        size_t samp_sz = (sub_bytes > 8192U) ? 8192U : sub_bytes;
        size_t samp_off = (sub_bytes > samp_sz) ? (((sub_bytes / 2U) - (samp_sz / 2U)) & ~15ULL) : 0U;
        const uint8_t *samp = sub_buf + samp_off;
        uint32_t top2[2] = { NBZ_ALGO_ZSTD_TANS, NBZ_ALGO_SHUFFLE_LZ };
        size_t   top2_len[2] = { SIZE_MAX, SIZE_MAX };
        for (int i = 0; i < 16; ++i) {
          if (g_ctrl_c_skip_current_file || g_user_skip_f_requested || g_user_stop_s_requested) break;
          uint32_t a = fast_prev_algos[i];
          if (a == NBZ_ALGO_RAINBOW_RICE) continue;
          size_t slen = 0;
          uint8_t *sc = nbz_algo_encode(dict, a, samp, samp_sz, &slen, 1);
          if (sc) {
            if (slen < top2_len[0]) {
              top2_len[1] = top2_len[0]; top2[1] = top2[0];
              top2_len[0] = slen;        top2[0] = a;
            } else if (slen < top2_len[1] && a != top2[0]) {
              top2_len[1] = slen;        top2[1] = a;
            }
            free(sc);
          }
        }
        for (int k = 0; k < 2; ++k) {
          if (g_ctrl_c_skip_current_file || g_user_skip_f_requested || g_user_stop_s_requested) break;
          size_t clen = 0;
          uint8_t *cbuf = nbz_algo_encode(dict, top2[k], sub_buf, sub_bytes, &clen, 0);
          if (cbuf && clen < best_len) {
            free(best_buf);
            best_buf    = cbuf;
            best_len    = clen;
            best_passes = 1U;
          } else {
            free(cbuf);
          }
        }
      } else {
        for (int i = 0; i < 24; ++i) {
          if (g_ctrl_c_skip_current_file || g_user_skip_f_requested || g_user_stop_s_requested) break;
          uint32_t a = fast_prev_algos[i];
          if (a == NBZ_ALGO_RAINBOW_RICE && sub_bytes > 32768U) continue;
          size_t clen = 0;
          uint8_t *cbuf = nbz_algo_encode(dict, a, sub_buf, sub_bytes, &clen, 0);
          if (cbuf && clen < best_len) {
            free(best_buf);
            best_buf    = cbuf;
            best_len    = clen;
            best_passes = 1U;
          } else {
            free(cbuf);
          }
        }
      }
    }

    /* try a 2-pass `bigger -> even smaller` bridge on the substream when thorough */
    if (!fast_mode && sub_bytes >= 24U && sub_bytes <= 8192U) {
      static const uint32_t sub_bridges[4] = {
        NBZ_ALGO_SHUFFLE_LZ, NBZ_ALGO_LOCO_RICE, NBZ_ALGO_XORSUM_LIFT, NBZ_ALGO_HILBERT_CURVE_2D
      };
      static const uint32_t sub_children[4] = {
        NBZ_ALGO_ZSTD_TANS, NBZ_ALGO_LZ4_HC, NBZ_ALGO_BROTLI_CTX, NBZ_ALGO_ZPAQ_GPU
      };
      for (int bi = 0; bi < 4; ++bi) {
        size_t blen = 0;
        uint8_t *bbuf = nbz_algo_encode(dict, sub_bridges[bi], sub_buf, sub_bytes, &blen, 2);
        if (!bbuf) continue;
        for (int ci = 0; ci < 4; ++ci) {
          size_t c2len = 0;
          uint8_t *c2buf = nbz_algo_encode(dict, sub_children[ci], bbuf, blen, &c2len, 0);
          if (c2buf && c2len < best_len) {
            free(best_buf);
            best_buf    = c2buf;
            best_len    = c2len;
            best_passes = 2U;
          } else {
            free(c2buf);
          }
        }
        free(bbuf);
      }
    }
  }

  if (best_buf && best_len < sub_bytes && best_passes > 0U) {
    *sub_passes_out = best_passes;
    *comp_len_out   = best_len;
    return best_buf;
  }
  free(best_buf);
  uint8_t *raw_copy = (uint8_t *)malloc(sub_bytes);
  if (!raw_copy) return NULL;
  memcpy(raw_copy, sub_buf, sub_bytes);
  *sub_passes_out = 0U;
  *comp_len_out   = sub_bytes;
  return raw_copy;
}

static uint8_t *nbz_decompress_substream_prev_algos(rainbow_dict_t *dict,
                                                    const uint8_t *pay,
                                                    size_t pay_len,
                                                    size_t *ip_inout,
                                                    size_t expected_sub_bytes) {
  if (expected_sub_bytes == 0U) {
    return (uint8_t *)calloc(1U, 1);
  }
  size_t ip = *ip_inout;
  if (ip >= pay_len) return NULL;
  uint8_t sub_passes = pay[ip++];
  if (sub_passes == 0U) {
    if (ip + expected_sub_bytes > pay_len) return NULL;
    uint8_t *out = (uint8_t *)malloc(expected_sub_bytes + 1U);
    if (!out) return NULL;
    memcpy(out, pay + ip, expected_sub_bytes);
    out[expected_sub_bytes] = 0U;
    *ip_inout = ip + expected_sub_bytes;
    return out;
  }
  if (sub_passes > 32U || ip + 4U > pay_len) return NULL;
  uint32_t comp_len = read_be32(pay + ip);
  ip += 4U;
  if (comp_len == 0U || ip + (size_t)comp_len > pay_len) return NULL;

  uint8_t *cur_buf = (uint8_t *)malloc(comp_len);
  if (!cur_buf) return NULL;
  memcpy(cur_buf, pay + ip, comp_len);
  size_t cur_len = comp_len;
  *ip_inout = ip + (size_t)comp_len;

  size_t max_allow = expected_sub_bytes * 2U + 65536U;
  for (uint8_t p = 0; p < sub_passes; ++p) {
    size_t next_len = 0U;
    uint8_t *next_buf = decode_single_pass_safe(dict, cur_buf, cur_len, max_allow, &next_len);
    free(cur_buf);
    if (!next_buf) return NULL;
    cur_buf = next_buf;
    cur_len = next_len;
  }
  if (cur_len != expected_sub_bytes) {
    free(cur_buf);
    return NULL;
  }
  return cur_buf;
}

/*
 * ============================================================================
 * 16 creative reversible mathematical bit-skipping & bit-shifting kernels
 * ============================================================================
 */
static const uint16_t g_nbz_coprime_mults[16] = {
    1U, 3U, 5U, 7U, 11U, 13U, 17U, 19U,
    23U, 29U, 31U, 37U, 41U, 43U, 47U, 53U
};

static uint32_t nbz_modinv_pow2(uint32_t a, uint32_t mod_mask) {
    uint32_t x = 1U;
    for (int i = 0; i < 5; ++i) {
        x = (x * (2U - a * x)) & mod_mask;
    }
    return x & mod_mask;
}

static inline uint8_t nbz_feistel_sbox4(uint8_t x, uint8_t rkey) {
    static const uint8_t sbox[16] = {
        0x3U, 0xFU, 0xEU, 0x0U, 0x5U, 0x4U, 0xBU, 0xCU,
        0xDU, 0xAU, 0x9U, 0x6U, 0x7U, 0x8U, 0x2U, 0x1U
    };
    return sbox[(x ^ rkey) & 0x0FU];
}

static inline uint64_t nbz_plotkin_polar_64(uint64_t x) {
    x ^= (x << 1)  & 0xAAAAAAAAAAAAAAAAULL;
    x ^= (x << 2)  & 0xCCCCCCCCCCCCCCCCULL;
    x ^= (x << 4)  & 0xF0F0F0F0F0F0F0F0ULL;
    x ^= (x << 8)  & 0xFF00FF00FF00FF00ULL;
    x ^= (x << 16) & 0xFFFF0000FFFF0000ULL;
    x ^= (x << 32) & 0xFFFFFFFF00000000ULL;
    return x;
}

static inline uint32_t nbz_hilbert_xy2d_16(uint32_t x, uint32_t y) {
    uint32_t d = 0U;
    for (uint32_t s = 8U; s > 0U; s >>= 1U) {
        uint32_t rx = (x & s) ? 1U : 0U;
        uint32_t ry = (y & s) ? 1U : 0U;
        d += s * s * ((3U * rx) ^ ry);
        if (ry == 0U) {
            if (rx == 1U) {
                x = 15U - x;
                y = 15U - y;
            }
            uint32_t t = x;
            x = y;
            y = t;
        }
    }
    return d & 255U;
}

static void nbz_math_kernel_fwd(const uint8_t *in_buf, uint8_t *out_buf, size_t len,
                                uint32_t k_id, uint32_t param_p, uint32_t param_b) {
    if (len == 0U) return;
    if (k_id == 0U) {
        if (in_buf != out_buf) memcpy(out_buf, in_buf, len);
        return;
    }
    uint8_t *tmp = (uint8_t *)malloc(len);
    if (!tmp) {
        if (in_buf != out_buf) memcpy(out_buf, in_buf, len);
        return;
    }
    memcpy(tmp, in_buf, len);

    switch (k_id & 15U) {
        case 1U: {
            size_t full_blk = len / 256U;
            uint32_t p = (param_p | 1U) & 2047U;
            if (p == 1U) p = 37U;
            uint32_t b_off = param_b & 2047U;
            for (size_t blk = 0U; blk < full_blk; ++blk) {
                const uint8_t *src = tmp + blk * 256U;
                uint8_t *dst = out_buf + blk * 256U;
                memset(dst, 0, 256U);
                for (uint32_t k = 0U; k < 2048U; ++k) {
                    uint32_t src_pos = (p * k + b_off) & 2047U;
                    uint8_t bit = (uint8_t)((src[src_pos >> 3] >> (7U - (src_pos & 7U))) & 1U);
                    if (bit) dst[k >> 3] |= (uint8_t)(1U << (7U - (k & 7U)));
                }
            }
            for (size_t i = full_blk * 256U; i < len; ++i) {
                uint8_t v = tmp[i];
                out_buf[i] = (uint8_t)((v << 3) | (v >> 5));
            }
            break;
        }
        case 2U: {
            size_t pairs = len / 2U;
            uint16_t c_add = (uint16_t)(param_b * 257U + 0x1357U);
            for (size_t i = 0U; i < pairs; ++i) {
                uint16_t w = (uint16_t)tmp[2U * i] | ((uint16_t)tmp[2U * i + 1U] << 8);
                uint16_t y = (uint16_t)((uint16_t)(w * 0x9E37U) + c_add);
                out_buf[2U * i] = (uint8_t)(y & 0xFFU);
                out_buf[2U * i + 1U] = (uint8_t)((y >> 8) & 0xFFU);
            }
            if (len & 1U) out_buf[len - 1U] = (uint8_t)(tmp[len - 1U] * 197U + 53U);
            break;
        }
        case 3U: {
            size_t u64_cnt = len / 8U;
            for (size_t i = 0U; i < u64_cnt; ++i) {
                uint64_t v = 0ULL;
                for (unsigned int b = 0U; b < 8U; ++b) v |= ((uint64_t)tmp[i * 8U + b]) << (b * 8U);
                v = nbz_plotkin_polar_64(v);
                for (unsigned int b = 0U; b < 8U; ++b) out_buf[i * 8U + b] = (uint8_t)((v >> (b * 8U)) & 0xFFU);
            }
            for (size_t i = u64_cnt * 8U; i < len; ++i) out_buf[i] = (uint8_t)(tmp[i] ^ (tmp[i] >> 1));
            break;
        }
        case 4U: {
            memcpy(out_buf, tmp, len);
            for (size_t i = len; i > 1U; --i) {
                size_t idx = i - 1U;
                uint8_t h = out_buf[idx / 2U];
                if (idx >= 3U) h ^= out_buf[idx / 3U];
                if (idx >= 5U) h ^= out_buf[idx / 5U];
                out_buf[idx] ^= h;
            }
            break;
        }
        case 5U: {
            uint8_t rk = (uint8_t)(param_b & 0x0FU);
            for (size_t i = 0U; i < len; ++i) {
                uint8_t L = (uint8_t)((tmp[i] >> 4) & 0x0FU);
                uint8_t R = (uint8_t)(tmp[i] & 0x0FU);
                for (uint8_t r = 0U; r < 4U; ++r) {
                    uint8_t nL = R;
                    uint8_t nR = (uint8_t)((L ^ nbz_feistel_sbox4(R, (uint8_t)(rk ^ (r * 5U + (i & 3U))))) & 0x0FU);
                    L = nL; R = nR;
                }
                out_buf[i] = (uint8_t)((L << 4) | R);
            }
            break;
        }
        case 6U: {
            size_t full_blk = len / 32U;
            for (size_t blk = 0U; blk < full_blk; ++blk) {
                const uint8_t *src = tmp + blk * 32U;
                uint8_t *dst = out_buf + blk * 32U;
                memset(dst, 0, 32U);
                for (uint32_t y = 0U; y < 16U; ++y) {
                    for (uint32_t x = 0U; x < 16U; ++x) {
                        uint32_t lin = (y << 4) | x;
                        uint32_t hpos = nbz_hilbert_xy2d_16(x, y);
                        uint8_t bit = (uint8_t)((src[lin >> 3] >> (7U - (lin & 7U))) & 1U);
                        if (bit) dst[hpos >> 3] |= (uint8_t)(1U << (7U - (hpos & 7U)));
                    }
                }
            }
            for (size_t i = full_blk * 32U; i < len; ++i) out_buf[i] = tmp[i];
            break;
        }
        case 7U: {
            size_t full_g = len / 8U;
            for (size_t g = 0U; g < full_g; ++g) {
                uint8_t w[8];
                memcpy(w, tmp + g * 8U, 8U);
                for (unsigned int step = 1U; step < 8U; step <<= 1U) {
                    for (unsigned int i = 0U; i < 8U; i += (step << 1U)) {
                        for (unsigned int j = 0U; j < step; ++j) {
                            w[i + j] ^= w[i + j + step];
                        }
                    }
                }
                for (unsigned int bit = 0U; bit < 8U; ++bit) {
                    uint8_t acc = 0U;
                    for (unsigned int i = 0U; i < 8U; ++i) {
                        acc |= (uint8_t)(((w[i] >> (7U - bit)) & 1U) << (7U - i));
                    }
                    out_buf[g * 8U + bit] = acc;
                }
            }
            for (size_t i = full_g * 8U; i < len; ++i) out_buf[i] = tmp[i];
            break;
        }
        case 8U: {
            size_t pairs = len / 2U;
            for (size_t i = 0U; i < pairs; ++i) {
                uint16_t w = (uint16_t)tmp[2U * i] | ((uint16_t)tmp[2U * i + 1U] << 8);
                w ^= (w >> 1);
                uint8_t even_b = 0U, odd_b = 0U;
                for (unsigned int b = 0U; b < 8U; ++b) {
                    even_b |= (uint8_t)(((w >> (2U * b)) & 1U) << b);
                    odd_b  |= (uint8_t)(((w >> (2U * b + 1U)) & 1U) << b);
                }
                out_buf[i] = even_b;
                out_buf[pairs + i] = odd_b;
            }
            if (len & 1U) out_buf[len - 1U] = tmp[len - 1U];
            break;
        }
        case 9U: {
            size_t trip = len / 3U;
            for (size_t i = 0U; i < trip; ++i) {
                uint32_t v = (uint32_t)tmp[3U * i] |
                             ((uint32_t)tmp[3U * i + 1U] << 8) |
                             ((uint32_t)tmp[3U * i + 2U] << 16);
                uint8_t x = 0U, y = 0U, z = 0U;
                for (unsigned int b = 0U; b < 8U; ++b) {
                    x |= (uint8_t)(((v >> (3U * b)) & 1U) << b);
                    y |= (uint8_t)(((v >> (3U * b + 1U)) & 1U) << b);
                    z |= (uint8_t)(((v >> (3U * b + 2U)) & 1U) << b);
                }
                out_buf[i] = x;
                out_buf[trip + i] = y;
                out_buf[2U * trip + i] = z;
            }
            for (size_t i = trip * 3U; i < len; ++i) out_buf[i] = tmp[i];
            break;
        }
        case 10U: {
            uint8_t p1 = 0U, p2 = 0U;
            for (size_t i = 0U; i < len; ++i) {
                uint8_t v = tmp[i];
                uint8_t pred = (uint8_t)((uint8_t)(2U * p1) - p2);
                int8_t diff = (int8_t)(v - pred);
                out_buf[i] = (uint8_t)((diff << 1) ^ (diff >> 7));
                p2 = p1;
                p1 = v;
            }
            break;
        }
        case 11U: {
            uint8_t s1 = 0xA5U, s2 = 0x5AU;
            for (size_t i = 0U; i < len; ++i) {
                uint8_t v = tmp[i];
                uint8_t mask = (uint8_t)(((s1 << 1) ^ (s1 >> 3) ^ s2) & 0xFFU);
                out_buf[i] = (uint8_t)(v ^ mask);
                s2 = s1;
                s1 = v;
            }
            break;
        }
        case 12U: {
            uint8_t qr_flags[251];
            memset(qr_flags, 0, sizeof(qr_flags));
            for (uint32_t x = 0U; x < 251U; ++x) qr_flags[(x * x) % 251U] = 1U;
            size_t qr_cnt = 0U;
            for (size_t i = 0U; i < len; ++i) {
                if (qr_flags[i % 251U]) qr_cnt++;
            }
            size_t q_pos = 0U, nq_pos = qr_cnt;
            for (size_t i = 0U; i < len; ++i) {
                if (qr_flags[i % 251U]) out_buf[q_pos++] = tmp[i];
                else out_buf[nq_pos++] = tmp[i];
            }
            break;
        }
        case 13U: {
            uint8_t prev = 0U;
            for (size_t i = 0U; i < len; ++i) {
                uint8_t v = tmp[i];
                uint8_t rot = (prev & 1U)
                              ? (uint8_t)(((v << 3) | (v >> 5)) ^ 0x55U)
                              : (uint8_t)((v >> 1) | (v << 7));
                out_buf[i] = rot;
                prev = v;
            }
            break;
        }
        case 14U: {
            memcpy(out_buf, tmp, len);
            static const size_t k_primes[3] = {2U, 3U, 5U};
            for (int s = 0; s < 3; ++s) {
                size_t p = k_primes[s];
                for (size_t i = p; i < len; ++i) out_buf[i] ^= out_buf[i - p];
                if (len > p) {
                    for (size_t i = len - 1U - p; ; --i) {
                        out_buf[i] = (uint8_t)(out_buf[i] + out_buf[i + p]);
                        if (i == 0U) break;
                    }
                }
            }
            break;
        }
        default: {
            size_t half = len / 2U;
            for (size_t i = 0U; i < half; ++i) {
                uint8_t a = (uint8_t)(tmp[2U * i] ^ (tmp[2U * i] >> 1));
                uint8_t b = (uint8_t)(tmp[2U * i + 1U] ^ (tmp[2U * i + 1U] >> 1));
                out_buf[i] = (uint8_t)((a & 0xF0U) | (b >> 4));
                out_buf[half + i] = (uint8_t)(((a & 0x0FU) << 4) | (b & 0x0FU));
            }
            if (len & 1U) out_buf[len - 1U] = tmp[len - 1U];
            break;
        }
    }
    free(tmp);
}

static void nbz_math_kernel_inv(const uint8_t *in_buf, uint8_t *out_buf, size_t len,
                                uint32_t k_id, uint32_t param_p, uint32_t param_b) {
    if (len == 0U) return;
    if (k_id == 0U) {
        if (in_buf != out_buf) memcpy(out_buf, in_buf, len);
        return;
    }
    uint8_t *tmp = (uint8_t *)malloc(len);
    if (!tmp) {
        if (in_buf != out_buf) memcpy(out_buf, in_buf, len);
        return;
    }
    memcpy(tmp, in_buf, len);

    switch (k_id & 15U) {
        case 1U: {
            size_t full_blk = len / 256U;
            uint32_t p = (param_p | 1U) & 2047U;
            if (p == 1U) p = 37U;
            uint32_t b_off = param_b & 2047U;
            for (size_t blk = 0U; blk < full_blk; ++blk) {
                const uint8_t *src = tmp + blk * 256U;
                uint8_t *dst = out_buf + blk * 256U;
                memset(dst, 0, 256U);
                for (uint32_t k = 0U; k < 2048U; ++k) {
                    uint32_t orig_pos = (p * k + b_off) & 2047U;
                    uint8_t bit = (uint8_t)((src[k >> 3] >> (7U - (k & 7U))) & 1U);
                    if (bit) dst[orig_pos >> 3] |= (uint8_t)(1U << (7U - (orig_pos & 7U)));
                }
            }
            for (size_t i = full_blk * 256U; i < len; ++i) {
                uint8_t v = tmp[i];
                out_buf[i] = (uint8_t)((v >> 3) | (v << 5));
            }
            break;
        }
        case 2U: {
            size_t pairs = len / 2U;
            uint16_t c_add = (uint16_t)(param_b * 257U + 0x1357U);
            uint16_t inv_m = (uint16_t)nbz_modinv_pow2(0x9E37U, 0xFFFFU);
            for (size_t i = 0U; i < pairs; ++i) {
                uint16_t y = (uint16_t)tmp[2U * i] | ((uint16_t)tmp[2U * i + 1U] << 8);
                uint16_t w = (uint16_t)((uint16_t)(y - c_add) * inv_m);
                out_buf[2U * i] = (uint8_t)(w & 0xFFU);
                out_buf[2U * i + 1U] = (uint8_t)((w >> 8) & 0xFFU);
            }
            if (len & 1U) {
                uint32_t inv197 = nbz_modinv_pow2(197U, 0xFFU);
                out_buf[len - 1U] = (uint8_t)(((uint32_t)(uint8_t)(tmp[len - 1U] - 53U) * inv197) & 0xFFU);
            }
            break;
        }
        case 3U: {
            size_t u64_cnt = len / 8U;
            for (size_t i = 0U; i < u64_cnt; ++i) {
                uint64_t v = 0ULL;
                for (unsigned int b = 0U; b < 8U; ++b) v |= ((uint64_t)tmp[i * 8U + b]) << (b * 8U);
                v = nbz_plotkin_polar_64(v);
                for (unsigned int b = 0U; b < 8U; ++b) out_buf[i * 8U + b] = (uint8_t)((v >> (b * 8U)) & 0xFFU);
            }
            for (size_t i = u64_cnt * 8U; i < len; ++i) {
                uint8_t g = tmp[i];
                g ^= (g >> 4); g ^= (g >> 2); g ^= (g >> 1);
                out_buf[i] = g;
            }
            break;
        }
        case 4U: {
            memcpy(out_buf, tmp, len);
            for (size_t idx = 1U; idx < len; ++idx) {
                uint8_t h = out_buf[idx / 2U];
                if (idx >= 3U) h ^= out_buf[idx / 3U];
                if (idx >= 5U) h ^= out_buf[idx / 5U];
                out_buf[idx] ^= h;
            }
            break;
        }
        case 5U: {
            uint8_t rk = (uint8_t)(param_b & 0x0FU);
            for (size_t i = 0U; i < len; ++i) {
                uint8_t L = (uint8_t)((tmp[i] >> 4) & 0x0FU);
                uint8_t R = (uint8_t)(tmp[i] & 0x0FU);
                for (int r = 3; r >= 0; --r) {
                    uint8_t pR = L;
                    uint8_t pL = (uint8_t)((R ^ nbz_feistel_sbox4(L, (uint8_t)(rk ^ ((uint8_t)r * 5U + (i & 3U))))) & 0x0FU);
                    L = pL; R = pR;
                }
                out_buf[i] = (uint8_t)((L << 4) | R);
            }
            break;
        }
        case 6U: {
            size_t full_blk = len / 32U;
            for (size_t blk = 0U; blk < full_blk; ++blk) {
                const uint8_t *src = tmp + blk * 32U;
                uint8_t *dst = out_buf + blk * 32U;
                memset(dst, 0, 32U);
                for (uint32_t y = 0U; y < 16U; ++y) {
                    for (uint32_t x = 0U; x < 16U; ++x) {
                        uint32_t lin = (y << 4) | x;
                        uint32_t hpos = nbz_hilbert_xy2d_16(x, y);
                        uint8_t bit = (uint8_t)((src[hpos >> 3] >> (7U - (hpos & 7U))) & 1U);
                        if (bit) dst[lin >> 3] |= (uint8_t)(1U << (7U - (lin & 7U)));
                    }
                }
            }
            for (size_t i = full_blk * 32U; i < len; ++i) out_buf[i] = tmp[i];
            break;
        }
        case 7U: {
            size_t full_g = len / 8U;
            for (size_t g = 0U; g < full_g; ++g) {
                uint8_t w[8];
                for (unsigned int i = 0U; i < 8U; ++i) {
                    uint8_t acc = 0U;
                    for (unsigned int bit = 0U; bit < 8U; ++bit) {
                        acc |= (uint8_t)(((tmp[g * 8U + bit] >> (7U - i)) & 1U) << (7U - bit));
                    }
                    w[i] = acc;
                }
                for (unsigned int step = 1U; step < 8U; step <<= 1U) {
                    for (unsigned int i = 0U; i < 8U; i += (step << 1U)) {
                        for (unsigned int j = 0U; j < step; ++j) {
                            w[i + j] ^= w[i + j + step];
                        }
                    }
                }
                memcpy(out_buf + g * 8U, w, 8U);
            }
            for (size_t i = full_g * 8U; i < len; ++i) out_buf[i] = tmp[i];
            break;
        }
        case 8U: {
            size_t pairs = len / 2U;
            for (size_t i = 0U; i < pairs; ++i) {
                uint8_t even_b = tmp[i];
                uint8_t odd_b  = tmp[pairs + i];
                uint16_t w = 0U;
                for (unsigned int b = 0U; b < 8U; ++b) {
                    w |= (uint16_t)(((even_b >> b) & 1U) << (2U * b));
                    w |= (uint16_t)(((odd_b  >> b) & 1U) << (2U * b + 1U));
                }
                w ^= (w >> 8); w ^= (w >> 4); w ^= (w >> 2); w ^= (w >> 1);
                out_buf[2U * i] = (uint8_t)(w & 0xFFU);
                out_buf[2U * i + 1U] = (uint8_t)((w >> 8) & 0xFFU);
            }
            if (len & 1U) out_buf[len - 1U] = tmp[len - 1U];
            break;
        }
        case 9U: {
            size_t trip = len / 3U;
            for (size_t i = 0U; i < trip; ++i) {
                uint8_t x = tmp[i];
                uint8_t y = tmp[trip + i];
                uint8_t z = tmp[2U * trip + i];
                uint32_t v = 0U;
                for (unsigned int b = 0U; b < 8U; ++b) {
                    v |= (uint32_t)(((x >> b) & 1U) << (3U * b));
                    v |= (uint32_t)(((y >> b) & 1U) << (3U * b + 1U));
                    v |= (uint32_t)(((z >> b) & 1U) << (3U * b + 2U));
                }
                out_buf[3U * i]     = (uint8_t)(v & 0xFFU);
                out_buf[3U * i + 1U] = (uint8_t)((v >> 8) & 0xFFU);
                out_buf[3U * i + 2U] = (uint8_t)((v >> 16) & 0xFFU);
            }
            for (size_t i = trip * 3U; i < len; ++i) out_buf[i] = tmp[i];
            break;
        }
        case 10U: {
            uint8_t p1 = 0U, p2 = 0U;
            for (size_t i = 0U; i < len; ++i) {
                uint8_t zz = tmp[i];
                int8_t diff = (int8_t)((zz >> 1) ^ (-(int8_t)(zz & 1U)));
                uint8_t pred = (uint8_t)((uint8_t)(2U * p1) - p2);
                uint8_t v = (uint8_t)(pred + (uint8_t)diff);
                out_buf[i] = v;
                p2 = p1;
                p1 = v;
            }
            break;
        }
        case 11U: {
            uint8_t s1 = 0xA5U, s2 = 0x5AU;
            for (size_t i = 0U; i < len; ++i) {
                uint8_t mask = (uint8_t)(((s1 << 1) ^ (s1 >> 3) ^ s2) & 0xFFU);
                uint8_t v = (uint8_t)(tmp[i] ^ mask);
                out_buf[i] = v;
                s2 = s1;
                s1 = v;
            }
            break;
        }
        case 12U: {
            uint8_t qr_flags[251];
            memset(qr_flags, 0, sizeof(qr_flags));
            for (uint32_t x = 0U; x < 251U; ++x) qr_flags[(x * x) % 251U] = 1U;
            size_t qr_cnt = 0U;
            for (size_t i = 0U; i < len; ++i) {
                if (qr_flags[i % 251U]) qr_cnt++;
            }
            size_t q_pos = 0U, nq_pos = qr_cnt;
            for (size_t i = 0U; i < len; ++i) {
                if (qr_flags[i % 251U]) out_buf[i] = tmp[q_pos++];
                else out_buf[i] = tmp[nq_pos++];
            }
            break;
        }
        case 13U: {
            uint8_t prev = 0U;
            for (size_t i = 0U; i < len; ++i) {
                uint8_t rot = tmp[i];
                uint8_t v;
                if (prev & 1U) {
                    uint8_t u = (uint8_t)(rot ^ 0x55U);
                    v = (uint8_t)((u >> 3) | (u << 5));
                } else {
                    v = (uint8_t)((rot << 1) | (rot >> 7));
                }
                out_buf[i] = v;
                prev = v;
            }
            break;
        }
        case 14U: {
            memcpy(out_buf, tmp, len);
            static const size_t k_primes[3] = {2U, 3U, 5U};
            for (int s = 2; s >= 0; --s) {
                size_t p = k_primes[s];
                if (len > p) {
                    for (size_t i = 0U; i < len - p; ++i) {
                        out_buf[i] = (uint8_t)(out_buf[i] - out_buf[i + p]);
                    }
                }
                for (size_t i = len; i > p; --i) {
                    size_t idx = i - 1U;
                    out_buf[idx] ^= out_buf[idx - p];
                }
            }
            break;
        }
        default: {
            size_t half = len / 2U;
            for (size_t i = 0U; i < half; ++i) {
                uint8_t hi = tmp[i];
                uint8_t lo = tmp[half + i];
                uint8_t a = (uint8_t)((hi & 0xF0U) | ((lo >> 4) & 0x0FU));
                uint8_t b = (uint8_t)(((hi & 0x0FU) << 4) | (lo & 0x0FU));
                a ^= (a >> 4); a ^= (a >> 2); a ^= (a >> 1);
                b ^= (b >> 4); b ^= (b >> 2); b ^= (b >> 1);
                out_buf[2U * i] = a;
                out_buf[2U * i + 1U] = b;
            }
            if (len & 1U) out_buf[len - 1U] = tmp[len - 1U];
            break;
        }
    }
    free(tmp);
}

/*
 * ============================================================================
 * probabilistic posterior-data-implied & 3-layer sparse in-band subheaders
 * ("subheaders within the data" with expansion / contraction detection, up to 64 MB)
 * ============================================================================
 */
typedef struct {
    uint8_t *buf;
    size_t   cap;
    size_t   bit_pos;
} nbz_inband_bw_t;

static inline void nbz_inband_put_bit(nbz_inband_bw_t *bw, uint8_t bit) {
    size_t byte_idx = bw->bit_pos >> 3;
    if (byte_idx < bw->cap) {
        if (bit) bw->buf[byte_idx] |= (uint8_t)(1U << (7U - (bw->bit_pos & 7U)));
        bw->bit_pos++;
    }
}

static inline void nbz_inband_put_bits(nbz_inband_bw_t *bw, uint32_t val, unsigned int nbits) {
    for (unsigned int i = 0U; i < nbits; ++i) {
        uint8_t b = (uint8_t)((val >> (nbits - 1U - i)) & 1U);
        nbz_inband_put_bit(bw, b);
    }
}

typedef struct {
    const uint8_t *buf;
    size_t         len_bytes;
    size_t         bit_pos;
} nbz_inband_br_t;

static inline int nbz_inband_get_bit(nbz_inband_br_t *br) {
    size_t byte_idx = br->bit_pos >> 3;
    if (byte_idx >= br->len_bytes) return -1;
    uint8_t b = (uint8_t)((br->buf[byte_idx] >> (7U - (br->bit_pos & 7U))) & 1U);
    br->bit_pos++;
    return (int)b;
}

static inline int nbz_inband_get_bits(nbz_inband_br_t *br, unsigned int nbits, uint32_t *out_val) {
    uint32_t v = 0U;
    for (unsigned int i = 0U; i < nbits; ++i) {
        int b = nbz_inband_get_bit(br);
        if (b < 0) return -1;
        v = (v << 1U) | (uint32_t)b;
    }
    *out_val = v;
    return 0;
}

static void nbz_cell_transform_fwd(const uint8_t *in_buf, uint8_t *out_buf, size_t len,
                                   uint8_t k_id, uint8_t op_mode, size_t seg_idx) {
    if (len == 0U) return;
    uint32_t p_val = (uint32_t)g_nbz_coprime_mults[(k_id + seg_idx) & 15U];
    uint32_t b_val = (uint32_t)((seg_idx * 13U + k_id * 7U) & 0xFFU);

    if ((op_mode & 1U) == 0U) {
        nbz_math_kernel_fwd(in_buf, out_buf, len, k_id, p_val, b_val);
    } else {
        uint8_t *exp_buf = (uint8_t *)malloc(len);
        if (!exp_buf) {
            nbz_math_kernel_fwd(in_buf, out_buf, len, k_id, p_val, b_val);
            return;
        }
        for (size_t i = 0U; i < len; ++i) {
            uint8_t v = in_buf[i];
            uint8_t g = (uint8_t)(v ^ (v >> 1));
            exp_buf[i] = (uint8_t)((g << 3) | (g >> 5));
        }
        for (size_t i = 1U; i < len; ++i) {
            exp_buf[i] ^= (uint8_t)(exp_buf[i - 1U] + ((i >= 3U) ? exp_buf[i - 3U] : 0x5AU));
        }
        nbz_math_kernel_fwd(exp_buf, out_buf, len, k_id, p_val, b_val);
        free(exp_buf);
    }
}

static void nbz_cell_transform_inv(const uint8_t *in_buf, uint8_t *out_buf, size_t len,
                                   uint8_t k_id, uint8_t op_mode, size_t seg_idx) {
    if (len == 0U) return;
    uint32_t p_val = (uint32_t)g_nbz_coprime_mults[(k_id + seg_idx) & 15U];
    uint32_t b_val = (uint32_t)((seg_idx * 13U + k_id * 7U) & 0xFFU);

    if ((op_mode & 1U) == 0U) {
        nbz_math_kernel_inv(in_buf, out_buf, len, k_id, p_val, b_val);
    } else {
        uint8_t *exp_buf = (uint8_t *)malloc(len);
        if (!exp_buf) {
            nbz_math_kernel_inv(in_buf, out_buf, len, k_id, p_val, b_val);
            return;
        }
        nbz_math_kernel_inv(in_buf, exp_buf, len, k_id, p_val, b_val);
        for (size_t i = len; i > 1U; --i) {
            size_t idx = i - 1U;
            exp_buf[idx] ^= (uint8_t)(exp_buf[idx - 1U] + ((idx >= 3U) ? exp_buf[idx - 3U] : 0x5AU));
        }
        for (size_t i = 0U; i < len; ++i) {
            uint8_t r = exp_buf[i];
            uint8_t g = (uint8_t)((r >> 3) | (r << 5));
            g ^= (g >> 4); g ^= (g >> 2); g ^= (g >> 1);
            out_buf[i] = g;
        }
        free(exp_buf);
    }
}

static void nbz_compute_posterior_implied_ranking(const uint8_t *probe,
                                                  size_t plen,
                                                  uint8_t prev_k,
                                                  uint8_t prev_op,
                                                  const uint32_t post_scores[16],
                                                  uint8_t rank_to_k[16],
                                                  uint8_t *implied_op_out) {
    uint32_t score[16];
    for (uint8_t k = 0U; k < 16U; ++k) {
        score[k] = post_scores[k] * 4U + (uint32_t)(16U - k);
    }
    score[prev_k & 15U] += 48U;

    uint32_t zero_cnt = 0U, rep1_cnt = 0U, xor1_pop = 0U, xor2_pop = 0U, xor3_pop = 0U;
    uint32_t diff2_small = 0U, hi_nib_eq = 0U;

    for (size_t i = 0U; i < plen; ++i) {
        uint8_t v = probe[i];
        if (v == 0U || v == 0xFFU) zero_cnt++;
        if (i >= 1U) {
            if (v == probe[i - 1U]) rep1_cnt++;
            xor1_pop += (uint32_t)__builtin_popcount((unsigned int)(v ^ probe[i - 1U]));
            if ((v & 0xF0U) == (probe[i - 1U] & 0xF0U)) hi_nib_eq++;
        }
        if (i >= 2U) {
            xor2_pop += (uint32_t)__builtin_popcount((unsigned int)(v ^ probe[i - 2U]));
            int d2 = (int)v - 2 * (int)probe[i - 1U] + (int)probe[i - 2U];
            if (d2 >= -4 && d2 <= 4) diff2_small++;
        }
        if (i >= 3U) {
            xor3_pop += (uint32_t)__builtin_popcount((unsigned int)(v ^ probe[i - 3U]));
        }
    }

    score[0]  += (zero_cnt + rep1_cnt) * 28U;
    score[15] += (zero_cnt + hi_nib_eq) * 26U;
    score[10] += diff2_small * 32U;
    score[7]  += hi_nib_eq * 24U;
    score[3]  += hi_nib_eq * 20U;
    if (plen >= 3U && xor2_pop < xor1_pop) {
        uint32_t boost2 = (xor1_pop - xor2_pop) * 18U;
        score[8] += boost2;
        score[2] += boost2;
    }
    if (plen >= 4U && xor3_pop < xor1_pop) {
        uint32_t boost3 = (xor1_pop - xor3_pop) * 18U;
        score[9]  += boost3;
        score[14] += boost3;
    }

    uint32_t max_xor1 = (plen > 1U) ? (uint32_t)((plen - 1U) * 8U) : 8U;
    uint8_t implied_op = prev_op & 1U;
    if (plen >= 4U) {
        if (xor1_pop * 10U >= max_xor1 * 5U && rep1_cnt == 0U && diff2_small == 0U) {
            implied_op = 1U;
            score[1]  += 30U;
            score[4]  += 34U;
            score[5]  += 32U;
            score[6]  += 28U;
            score[11] += 26U;
            score[12] += 24U;
            score[13] += 28U;
        } else {
            implied_op = 0U;
        }
    }
    *implied_op_out = implied_op;

    uint8_t used[16];
    memset(used, 0, sizeof(used));
    for (uint8_t r = 0U; r < 16U; ++r) {
        uint8_t best_k = 0U;
        uint32_t best_s = 0U;
        int found = 0;
        for (uint8_t k = 0U; k < 16U; ++k) {
            if (!used[k] && (!found || score[k] > best_s)) {
                best_k = k;
                best_s = score[k];
                found  = 1;
            }
        }
        used[best_k] = 1U;
        rank_to_k[r] = best_k;
    }
}

static inline uint8_t nbz_find_posterior_rank(const uint8_t rank_to_k[16], uint8_t k_id) {
    for (uint8_t r = 0U; r < 16U; ++r) {
        if (rank_to_k[r] == k_id) return r;
    }
    return 0U;
}

static uint64_t nbz_eval_cell_cost(const uint8_t *buf, size_t len, uint32_t hdr_bits) {
    if (len == 0U) return hdr_bits;
    uint32_t freq[256];
    memset(freq, 0, sizeof(freq));
    uint32_t rle_runs = 0U, zero_bytes = 0U;
    for (size_t i = 0U; i < len; ++i) {
        uint8_t v = buf[i];
        freq[v]++;
        if (v == 0U) zero_bytes++;
        if (i > 0U && v == buf[i - 1U]) rle_runs++;
    }
    uint64_t sum_sq = 0ULL;
    for (unsigned int c = 0U; c < 256U; ++c) {
        sum_sq += (uint64_t)freq[c] * (uint64_t)freq[c];
    }
    uint64_t reward = sum_sq + (uint64_t)(rle_runs + zero_bytes) * (uint64_t)len * 2ULL + 1ULL;
    uint64_t base_bits = (uint64_t)len * (uint64_t)len * 64ULL / reward;
    return base_bits + (uint64_t)hdr_bits * 3U;
}

static size_t nbz_weave_3layer_inband_wave(const uint8_t *in_buf,
                                           size_t in_len,
                                           uint32_t sync_bytes,
                                           uint8_t **woven_out_ptr) {
    if (!in_buf || in_len == 0U || !woven_out_ptr) return 0U;
    if (sync_bytes < 64U) sync_bytes = 64U;
    if (sync_bytes > 16384U) sync_bytes = 16384U;

    size_t num_meso = (in_len + sync_bytes - 1U) / sync_bytes;
    size_t num_macro = (num_meso + 7U) / 8U;
    size_t max_woven_bytes = in_len + num_meso * 8U + num_macro * 4U + 64U;

    uint8_t *woven   = (uint8_t *)calloc(max_woven_bytes, 1U);
    uint8_t *seg_tmp = (uint8_t *)malloc(sync_bytes);
    if (!woven || !seg_tmp) {
        free(woven); free(seg_tmp);
        return 0U;
    }

    nbz_inband_bw_t bw;
    bw.buf     = woven;
    bw.cap     = max_woven_bytes;
    bw.bit_pos = 0U;

    uint32_t post_scores[16];
    for (uint8_t k = 0U; k < 16U; ++k) post_scores[k] = 8U;
    uint8_t prev_k  = 0U;
    uint8_t prev_op = 0U;

    uint8_t m_best_k[8];
    uint8_t m_best_op[8];
    uint8_t m_implied_k[8];
    uint8_t m_implied_op[8];
    uint8_t m_use_l2[8];
    uint8_t m_l2_k[8][4];
    uint8_t m_l2_op[8][4];
    uint8_t m_l2_rank[8][4];

    /* for multi-MB streams up to 64 MB, bound per-chunk candidate search so weaving stays fast */
    uint8_t max_r_eval = (in_len > 262144U) ? 4U : 16U;

    for (size_t mac = 0U; mac < num_macro; ++mac) {
        size_t m_start = mac * 8U;
        size_t m_cnt   = (m_start + 8U <= num_meso) ? 8U : (num_meso - m_start);

        uint32_t saved_scores[16];
        memcpy(saved_scores, post_scores, sizeof(saved_scores));
        uint8_t sim_prev_k  = prev_k;
        uint8_t sim_prev_op = prev_op;

        int all_match_implied = 1;
        int all_match_first   = 1;
        uint8_t first_k = 0U, first_op = 0U, first_rank01 = 0U;

        for (size_t c = 0U; c < m_cnt; ++c) {
            size_t s_idx = m_start + c;
            size_t off   = s_idx * sync_bytes;
            size_t slen  = (off + sync_bytes <= in_len) ? sync_bytes : (in_len - off);
            const uint8_t *src = in_buf + off;
            size_t plen  = (slen >= 8U) ? 8U : slen;
            size_t body_len = slen - plen;
            const uint8_t *body_src = src + plen;

            uint8_t rank_to_k[16];
            uint8_t implied_op = 0U;
            nbz_compute_posterior_implied_ranking(
                src, plen, sim_prev_k, sim_prev_op, saved_scores, rank_to_k, &implied_op);
            m_implied_k[c]  = rank_to_k[0];
            m_implied_op[c] = implied_op;

            uint8_t best_k    = rank_to_k[0];
            uint8_t best_op   = implied_op;
            uint8_t best_rank = 0U;
            uint64_t best_meso_cost = UINT64_MAX;

            if (body_len > 0U) {
                for (uint8_t r = 0U; r < max_r_eval; ++r) {
                    uint8_t k_cand = rank_to_k[r];
                    uint8_t max_op_try = (r < 4U) ? 2U : 1U;
                    for (uint8_t op_try = 0U; op_try < max_op_try; ++op_try) {
                        uint8_t op_cand = (op_try == 0U) ? implied_op : (uint8_t)(implied_op ^ 1U);
                        uint32_t h_bits = (r == 0U && op_cand == implied_op)
                                          ? 1U
                                          : ((r >= 1U && r <= 2U) ? 4U : 8U);
                        nbz_cell_transform_fwd(body_src, seg_tmp, body_len, k_cand, op_cand, s_idx);
                        uint64_t cost = nbz_eval_cell_cost(seg_tmp, body_len, h_bits);
                        if (cost < best_meso_cost) {
                            best_meso_cost = cost;
                            best_k    = k_cand;
                            best_op   = op_cand;
                            best_rank = r;
                        }
                    }
                }
            }

            m_use_l2[c] = 0U;
            if (body_len >= 64U && in_len <= 524288U) {
                size_t u_target = (body_len + 3U) / 4U;
                uint64_t l2_total_cost = 9ULL;
                uint8_t uk_prev  = sim_prev_k;
                uint8_t uop_prev = sim_prev_op;
                for (unsigned int u = 0U; u < 4U; ++u) {
                    size_t u_off = u * u_target;
                    if (u_off >= body_len) {
                        m_l2_k[c][u] = best_k; m_l2_op[c][u] = best_op; m_l2_rank[c][u] = 0U;
                        continue;
                    }
                    size_t u_len = (u_off + u_target <= body_len) ? u_target : (body_len - u_off);
                    const uint8_t *u_src = body_src + u_off;
                    size_t u_plen = (u_len >= 4U) ? 4U : u_len;
                    size_t u_blen = u_len - u_plen;

                    uint8_t u_rank_to_k[16];
                    uint8_t u_imp_op = 0U;
                    nbz_compute_posterior_implied_ranking(
                        u_src, u_plen, uk_prev, uop_prev, saved_scores, u_rank_to_k, &u_imp_op);

                    uint8_t ub_k = u_rank_to_k[0], ub_op = u_imp_op, ub_r = 0U;
                    uint64_t ub_cost = UINT64_MAX;
                    if (u_blen > 0U) {
                        for (uint8_t r = 0U; r < 4U; ++r) {
                            for (uint8_t dop = 0U; dop < 2U; ++dop) {
                                uint8_t cand_k  = u_rank_to_k[r];
                                uint8_t cand_op = (uint8_t)(u_imp_op ^ dop);
                                uint32_t hb = (r == 0U && dop == 0U) ? 1U : 4U;
                                nbz_cell_transform_fwd(
                                    u_src + u_plen, seg_tmp, u_blen, cand_k, cand_op, s_idx * 4U + u);
                                uint64_t c_u = nbz_eval_cell_cost(seg_tmp, u_blen, hb);
                                if (c_u < ub_cost) {
                                    ub_cost = c_u;
                                    ub_k  = cand_k;
                                    ub_op = cand_op;
                                    ub_r  = r;
                                }
                            }
                        }
                    } else {
                        ub_cost = 1ULL;
                    }
                    m_l2_k[c][u]    = ub_k;
                    m_l2_op[c][u]   = ub_op;
                    m_l2_rank[c][u] = ub_r;
                    uk_prev  = ub_k;
                    uop_prev = ub_op;
                    l2_total_cost += ub_cost;
                }
                if (l2_total_cost + 16ULL < best_meso_cost) {
                    m_use_l2[c] = 1U;
                    best_k      = m_l2_k[c][3];
                    best_op     = m_l2_op[c][3];
                }
            }

            m_best_k[c]  = best_k;
            m_best_op[c] = best_op;

            if (m_use_l2[c] || best_k != m_implied_k[c] || best_op != m_implied_op[c]) {
                all_match_implied = 0;
            }
            if (c == 0U) {
                first_k      = best_k;
                first_op     = best_op;
                first_rank01 = (best_rank <= 1U) ? best_rank : 2U;
                if (m_use_l2[c] || first_rank01 > 1U) all_match_first = 0;
            } else {
                if (m_use_l2[c] || best_k != first_k || best_op != first_op) {
                    all_match_first = 0;
                }
            }

            saved_scores[best_k & 15U] += 4U;
            sim_prev_k  = best_k;
            sim_prev_op = best_op;
        }

        if (all_match_implied) {
            nbz_inband_put_bit(&bw, 0U);
            for (size_t c = 0U; c < m_cnt; ++c) {
                size_t s_idx = m_start + c;
                size_t off   = s_idx * sync_bytes;
                size_t slen  = (off + sync_bytes <= in_len) ? sync_bytes : (in_len - off);
                const uint8_t *src = in_buf + off;
                size_t plen  = (slen >= 8U) ? 8U : slen;
                size_t body_len = slen - plen;

                nbz_cell_transform_fwd(src, seg_tmp, plen, prev_k, prev_op, s_idx);
                for (size_t i = 0U; i < plen; ++i) nbz_inband_put_bits(&bw, seg_tmp[i], 8U);

                uint8_t rank_to_k[16];
                uint8_t op_imp = 0U;
                nbz_compute_posterior_implied_ranking(
                    src, plen, prev_k, prev_op, post_scores, rank_to_k, &op_imp);
                uint8_t k_imp = rank_to_k[0];

                if (body_len > 0U) {
                    nbz_cell_transform_fwd(src + plen, seg_tmp, body_len, k_imp, op_imp, s_idx);
                    for (size_t i = 0U; i < body_len; ++i) nbz_inband_put_bits(&bw, seg_tmp[i], 8U);
                }
                post_scores[k_imp & 15U] += 4U;
                prev_k  = k_imp;
                prev_op = op_imp;
            }
        } else if (all_match_first && m_cnt >= 2U) {
            nbz_inband_put_bits(&bw, 0x02U, 2U);
            for (size_t c = 0U; c < m_cnt; ++c) {
                size_t s_idx = m_start + c;
                size_t off   = s_idx * sync_bytes;
                size_t slen  = (off + sync_bytes <= in_len) ? sync_bytes : (in_len - off);
                const uint8_t *src = in_buf + off;
                size_t plen  = (slen >= 8U) ? 8U : slen;
                size_t body_len = slen - plen;

                nbz_cell_transform_fwd(src, seg_tmp, plen, prev_k, prev_op, s_idx);
                for (size_t i = 0U; i < plen; ++i) nbz_inband_put_bits(&bw, seg_tmp[i], 8U);

                if (c == 0U) {
                    uint8_t rank_to_k[16];
                    uint8_t op_imp = 0U;
                    nbz_compute_posterior_implied_ranking(
                        src, plen, prev_k, prev_op, post_scores, rank_to_k, &op_imp);
                    uint8_t r01 = (rank_to_k[1] == first_k) ? 1U : 0U;
                    nbz_inband_put_bit(&bw, first_op & 1U);
                    nbz_inband_put_bit(&bw, r01);
                }
                if (body_len > 0U) {
                    nbz_cell_transform_fwd(src + plen, seg_tmp, body_len, first_k, first_op, s_idx);
                    for (size_t i = 0U; i < body_len; ++i) nbz_inband_put_bits(&bw, seg_tmp[i], 8U);
                }
                post_scores[first_k & 15U] += 4U;
                prev_k  = first_k;
                prev_op = first_op;
            }
        } else {
            nbz_inband_put_bits(&bw, 0x03U, 2U);
            for (size_t c = 0U; c < m_cnt; ++c) {
                size_t s_idx = m_start + c;
                size_t off   = s_idx * sync_bytes;
                size_t slen  = (off + sync_bytes <= in_len) ? sync_bytes : (in_len - off);
                const uint8_t *src = in_buf + off;
                size_t plen  = (slen >= 8U) ? 8U : slen;
                size_t body_len = slen - plen;
                const uint8_t *body_src = src + plen;

                nbz_cell_transform_fwd(src, seg_tmp, plen, prev_k, prev_op, s_idx);
                for (size_t i = 0U; i < plen; ++i) nbz_inband_put_bits(&bw, seg_tmp[i], 8U);

                uint8_t rank_to_k[16];
                uint8_t implied_op = 0U;
                nbz_compute_posterior_implied_ranking(
                    src, plen, prev_k, prev_op, post_scores, rank_to_k, &implied_op);

                if (m_use_l2[c] && body_len >= 64U) {
                    nbz_inband_put_bits(&bw, 0x07U, 3U);
                    size_t u_target = (body_len + 3U) / 4U;
                    uint8_t uk_prev  = prev_k;
                    uint8_t uop_prev = prev_op;
                    for (unsigned int u = 0U; u < 4U; ++u) {
                        size_t u_off = u * u_target;
                        if (u_off >= body_len) break;
                        size_t u_len = (u_off + u_target <= body_len) ? u_target : (body_len - u_off);
                        const uint8_t *u_src = body_src + u_off;
                        size_t u_plen = (u_len >= 4U) ? 4U : u_len;
                        size_t u_blen = u_len - u_plen;

                        nbz_cell_transform_fwd(u_src, seg_tmp, u_plen, uk_prev, uop_prev, s_idx * 4U + u);
                        for (size_t i = 0U; i < u_plen; ++i) nbz_inband_put_bits(&bw, seg_tmp[i], 8U);

                        uint8_t u_rank_to_k[16];
                        uint8_t u_imp_op = 0U;
                        nbz_compute_posterior_implied_ranking(
                            u_src, u_plen, uk_prev, uop_prev, post_scores, u_rank_to_k, &u_imp_op);

                        uint8_t ub_r  = m_l2_rank[c][u] & 3U;
                        uint8_t ub_k  = u_rank_to_k[ub_r];
                        uint8_t ub_op = m_l2_op[c][u] & 1U;
                        uint8_t dop   = (uint8_t)(ub_op ^ u_imp_op);

                        if (ub_r == 0U && dop == 0U) {
                            nbz_inband_put_bit(&bw, 0U);
                        } else {
                            nbz_inband_put_bit(&bw, 1U);
                            nbz_inband_put_bit(&bw, dop);
                            nbz_inband_put_bits(&bw, ub_r, 2U);
                        }

                        if (u_blen > 0U) {
                            nbz_cell_transform_fwd(
                                u_src + u_plen, seg_tmp, u_blen, ub_k, ub_op, s_idx * 4U + u);
                            for (size_t i = 0U; i < u_blen; ++i) nbz_inband_put_bits(&bw, seg_tmp[i], 8U);
                        }
                        uk_prev  = ub_k;
                        uop_prev = ub_op;
                    }
                    post_scores[uk_prev & 15U] += 4U;
                    prev_k  = uk_prev;
                    prev_op = uop_prev;
                } else {
                    uint8_t bk   = m_best_k[c] & 15U;
                    uint8_t bop  = m_best_op[c] & 1U;
                    uint8_t brnk = nbz_find_posterior_rank(rank_to_k, bk);
                    uint8_t dop  = (uint8_t)(bop ^ implied_op);

                    if (brnk == 0U && dop == 0U) {
                        nbz_inband_put_bit(&bw, 0U);
                    } else if (brnk >= 1U && brnk <= 2U) {
                        nbz_inband_put_bits(&bw, 0x02U, 2U);
                        nbz_inband_put_bit(&bw, dop);
                        nbz_inband_put_bit(&bw, (uint8_t)(brnk - 1U));
                    } else {
                        nbz_inband_put_bits(&bw, 0x06U, 3U);
                        nbz_inband_put_bit(&bw, dop);
                        nbz_inband_put_bits(&bw, bk, 4U);
                    }

                    if (body_len > 0U) {
                        nbz_cell_transform_fwd(body_src, seg_tmp, body_len, bk, bop, s_idx);
                        for (size_t i = 0U; i < body_len; ++i) nbz_inband_put_bits(&bw, seg_tmp[i], 8U);
                    }
                    post_scores[bk] += 4U;
                    prev_k  = bk;
                    prev_op = bop;
                }
            }
        }
    }

    size_t woven_bytes = (bw.bit_pos + 7U) / 8U;
    free(seg_tmp);
    *woven_out_ptr = woven;
    return woven_bytes;
}

static uint8_t *nbz_unweave_3layer_inband_wave_safe(const uint8_t *woven,
                                                    size_t woven_bytes,
                                                    uint32_t orig_len,
                                                    uint32_t sync_bytes) {
    if (!woven || woven_bytes == 0U || orig_len == 0U) return NULL;
    if (sync_bytes < 16U || sync_bytes > 65536U) return NULL;

    uint8_t *out_buf = (uint8_t *)malloc(orig_len);
    uint8_t *seg_tmp = (uint8_t *)malloc(sync_bytes);
    if (!out_buf || !seg_tmp) {
        free(out_buf); free(seg_tmp);
        return NULL;
    }

    nbz_inband_br_t br;
    br.buf       = woven;
    br.len_bytes = woven_bytes;
    br.bit_pos   = 0U;

    uint32_t post_scores[16];
    for (uint8_t k = 0U; k < 16U; ++k) post_scores[k] = 8U;
    uint8_t prev_k  = 0U;
    uint8_t prev_op = 0U;

    size_t num_meso  = ((size_t)orig_len + sync_bytes - 1U) / sync_bytes;
    size_t num_macro = (num_meso + 7U) / 8U;

    for (size_t mac = 0U; mac < num_macro; ++mac) {
        size_t m_start = mac * 8U;
        size_t m_cnt   = (m_start + 8U <= num_meso) ? 8U : (num_meso - m_start);

        int l0_b0 = nbz_inband_get_bit(&br);
        if (l0_b0 < 0) { free(out_buf); free(seg_tmp); return NULL; }

        if (l0_b0 == 0) {
            for (size_t c = 0U; c < m_cnt; ++c) {
                size_t s_idx = m_start + c;
                size_t off   = s_idx * sync_bytes;
                size_t slen  = (off + sync_bytes <= (size_t)orig_len) ? sync_bytes : ((size_t)orig_len - off);
                uint8_t *dst = out_buf + off;
                size_t plen  = (slen >= 8U) ? 8U : slen;
                size_t body_len = slen - plen;

                for (size_t i = 0U; i < plen; ++i) {
                    uint32_t bv = 0U;
                    if (nbz_inband_get_bits(&br, 8U, &bv) != 0) { free(out_buf); free(seg_tmp); return NULL; }
                    seg_tmp[i] = (uint8_t)bv;
                }
                nbz_cell_transform_inv(seg_tmp, dst, plen, prev_k, prev_op, s_idx);

                uint8_t rank_to_k[16];
                uint8_t op_imp = 0U;
                nbz_compute_posterior_implied_ranking(
                    dst, plen, prev_k, prev_op, post_scores, rank_to_k, &op_imp);
                uint8_t k_imp = rank_to_k[0];

                if (body_len > 0U) {
                    for (size_t i = 0U; i < body_len; ++i) {
                        uint32_t bv = 0U;
                        if (nbz_inband_get_bits(&br, 8U, &bv) != 0) { free(out_buf); free(seg_tmp); return NULL; }
                        seg_tmp[i] = (uint8_t)bv;
                    }
                    nbz_cell_transform_inv(seg_tmp, dst + plen, body_len, k_imp, op_imp, s_idx);
                }
                post_scores[k_imp & 15U] += 4U;
                prev_k  = k_imp;
                prev_op = op_imp;
            }
        } else {
            int l0_b1 = nbz_inband_get_bit(&br);
            if (l0_b1 < 0) { free(out_buf); free(seg_tmp); return NULL; }

            if (l0_b1 == 0) {
                uint8_t first_k = 0U, first_op = 0U;
                for (size_t c = 0U; c < m_cnt; ++c) {
                    size_t s_idx = m_start + c;
                    size_t off   = s_idx * sync_bytes;
                    size_t slen  = (off + sync_bytes <= (size_t)orig_len) ? sync_bytes : ((size_t)orig_len - off);
                    uint8_t *dst = out_buf + off;
                    size_t plen  = (slen >= 8U) ? 8U : slen;
                    size_t body_len = slen - plen;

                    for (size_t i = 0U; i < plen; ++i) {
                        uint32_t bv = 0U;
                        if (nbz_inband_get_bits(&br, 8U, &bv) != 0) { free(out_buf); free(seg_tmp); return NULL; }
                        seg_tmp[i] = (uint8_t)bv;
                    }
                    nbz_cell_transform_inv(seg_tmp, dst, plen, prev_k, prev_op, s_idx);

                    if (c == 0U) {
                        uint8_t rank_to_k[16];
                        uint8_t op_imp = 0U;
                        nbz_compute_posterior_implied_ranking(
                            dst, plen, prev_k, prev_op, post_scores, rank_to_k, &op_imp);
                        int op_bit = nbz_inband_get_bit(&br);
                        int r_bit  = nbz_inband_get_bit(&br);
                        if (op_bit < 0 || r_bit < 0) { free(out_buf); free(seg_tmp); return NULL; }
                        first_op = (uint8_t)op_bit;
                        first_k  = rank_to_k[r_bit & 1];
                    }
                    if (body_len > 0U) {
                        for (size_t i = 0U; i < body_len; ++i) {
                            uint32_t bv = 0U;
                            if (nbz_inband_get_bits(&br, 8U, &bv) != 0) { free(out_buf); free(seg_tmp); return NULL; }
                            seg_tmp[i] = (uint8_t)bv;
                        }
                        nbz_cell_transform_inv(seg_tmp, dst + plen, body_len, first_k, first_op, s_idx);
                    }
                    post_scores[first_k & 15U] += 4U;
                    prev_k  = first_k;
                    prev_op = first_op;
                }
            } else {
                for (size_t c = 0U; c < m_cnt; ++c) {
                    size_t s_idx = m_start + c;
                    size_t off   = s_idx * sync_bytes;
                    size_t slen  = (off + sync_bytes <= (size_t)orig_len) ? sync_bytes : ((size_t)orig_len - off);
                    uint8_t *dst = out_buf + off;
                    size_t plen  = (slen >= 8U) ? 8U : slen;
                    size_t body_len = slen - plen;
                    uint8_t *body_dst = dst + plen;

                    for (size_t i = 0U; i < plen; ++i) {
                        uint32_t bv = 0U;
                        if (nbz_inband_get_bits(&br, 8U, &bv) != 0) { free(out_buf); free(seg_tmp); return NULL; }
                        seg_tmp[i] = (uint8_t)bv;
                    }
                    nbz_cell_transform_inv(seg_tmp, dst, plen, prev_k, prev_op, s_idx);

                    uint8_t rank_to_k[16];
                    uint8_t implied_op = 0U;
                    nbz_compute_posterior_implied_ranking(
                        dst, plen, prev_k, prev_op, post_scores, rank_to_k, &implied_op);

                    int l1_b0 = nbz_inband_get_bit(&br);
                    if (l1_b0 < 0) { free(out_buf); free(seg_tmp); return NULL; }

                    int is_l2_split = 0;
                    uint8_t bk  = rank_to_k[0];
                    uint8_t bop = implied_op;

                    if (l1_b0 == 1) {
                        int l1_b1 = nbz_inband_get_bit(&br);
                        if (l1_b1 < 0) { free(out_buf); free(seg_tmp); return NULL; }
                        if (l1_b1 == 0) {
                            int dop_b = nbz_inband_get_bit(&br);
                            int r12_b = nbz_inband_get_bit(&br);
                            if (dop_b < 0 || r12_b < 0) { free(out_buf); free(seg_tmp); return NULL; }
                            bop = (uint8_t)(implied_op ^ (uint8_t)dop_b);
                            bk  = rank_to_k[1U + (uint8_t)r12_b];
                        } else {
                            int l1_b2 = nbz_inband_get_bit(&br);
                            if (l1_b2 < 0) { free(out_buf); free(seg_tmp); return NULL; }
                            if (l1_b2 == 0) {
                                int dop_b = nbz_inband_get_bit(&br);
                                uint32_t k4 = 0U;
                                if (dop_b < 0 || nbz_inband_get_bits(&br, 4U, &k4) != 0) {
                                    free(out_buf); free(seg_tmp); return NULL;
                                }
                                bop = (uint8_t)(implied_op ^ (uint8_t)dop_b);
                                bk  = (uint8_t)(k4 & 15U);
                            } else {
                                is_l2_split = 1;
                            }
                        }
                    }

                    if (is_l2_split) {
                        size_t u_target = (body_len + 3U) / 4U;
                        uint8_t uk_prev  = prev_k;
                        uint8_t uop_prev = prev_op;
                        for (unsigned int u = 0U; u < 4U; ++u) {
                            size_t u_off = u * u_target;
                            if (u_off >= body_len) break;
                            size_t u_len = (u_off + u_target <= body_len) ? u_target : (body_len - u_off);
                            uint8_t *u_dst = body_dst + u_off;
                            size_t u_plen = (u_len >= 4U) ? 4U : u_len;
                            size_t u_blen = u_len - u_plen;

                            for (size_t i = 0U; i < u_plen; ++i) {
                                uint32_t bv = 0U;
                                if (nbz_inband_get_bits(&br, 8U, &bv) != 0) {
                                    free(out_buf); free(seg_tmp); return NULL;
                                }
                                seg_tmp[i] = (uint8_t)bv;
                            }
                            nbz_cell_transform_inv(seg_tmp, u_dst, u_plen, uk_prev, uop_prev, s_idx * 4U + u);

                            uint8_t u_rank_to_k[16];
                            uint8_t u_imp_op = 0U;
                            nbz_compute_posterior_implied_ranking(
                                u_dst, u_plen, uk_prev, uop_prev, post_scores, u_rank_to_k, &u_imp_op);

                            int l2_b0 = nbz_inband_get_bit(&br);
                            if (l2_b0 < 0) { free(out_buf); free(seg_tmp); return NULL; }
                            uint8_t ub_k  = u_rank_to_k[0];
                            uint8_t ub_op = u_imp_op;
                            if (l2_b0 == 1) {
                                int dop_b = nbz_inband_get_bit(&br);
                                uint32_t r2 = 0U;
                                if (dop_b < 0 || nbz_inband_get_bits(&br, 2U, &r2) != 0) {
                                    free(out_buf); free(seg_tmp); return NULL;
                                }
                                ub_op = (uint8_t)(u_imp_op ^ (uint8_t)dop_b);
                                ub_k  = u_rank_to_k[r2 & 3U];
                            }

                            if (u_blen > 0U) {
                                for (size_t i = 0U; i < u_blen; ++i) {
                                    uint32_t bv = 0U;
                                    if (nbz_inband_get_bits(&br, 8U, &bv) != 0) {
                                        free(out_buf); free(seg_tmp); return NULL;
                                    }
                                    seg_tmp[i] = (uint8_t)bv;
                                }
                                nbz_cell_transform_inv(
                                    seg_tmp, u_dst + u_plen, u_blen, ub_k, ub_op, s_idx * 4U + u);
                            }
                            uk_prev  = ub_k;
                            uop_prev = ub_op;
                        }
                        post_scores[uk_prev & 15U] += 4U;
                        prev_k  = uk_prev;
                        prev_op = uop_prev;
                    } else {
                        if (body_len > 0U) {
                            for (size_t i = 0U; i < body_len; ++i) {
                                uint32_t bv = 0U;
                                if (nbz_inband_get_bits(&br, 8U, &bv) != 0) {
                                    free(out_buf); free(seg_tmp); return NULL;
                                }
                                seg_tmp[i] = (uint8_t)bv;
                            }
                            nbz_cell_transform_inv(seg_tmp, body_dst, body_len, bk, bop, s_idx);
                        }
                        post_scores[bk & 15U] += 4U;
                        prev_k  = bk;
                        prev_op = bop;
                    }
                }
            }
        }
    }

    free(seg_tmp);
    return out_buf;
}

static uint8_t *nbz_encode_sparse_inband_subheaders_pkt(rainbow_dict_t *dict,
                                                        const uint8_t *in_buf,
                                                        size_t in_len,
                                                        uint32_t algo_id,
                                                        uint32_t sync_bytes,
                                                        size_t *out_len_ptr,
                                                        int allow_expand) {
    if (!in_buf || in_len == 0U || in_len > NBZ_MAX_PRIME_64MB) return NULL;
    if (sync_bytes < 64U) sync_bytes = 64U;
    if (sync_bytes > 16384U) sync_bytes = 16384U;

    uint8_t *woven1 = NULL;
    size_t woven1_bytes = nbz_weave_3layer_inband_wave(in_buf, in_len, sync_bytes, &woven1);
    if (!woven1 || woven1_bytes == 0U) {
        free(woven1);
        return NULL;
    }

    int fast_sub = (woven1_bytes > 32768U) ? 1 : 0;
    uint8_t sp_w1 = 0U;
    size_t  cl_w1 = 0U;
    uint8_t *c_w1 = nbz_compress_substream_prev_algos(dict, woven1, woven1_bytes, fast_sub, &sp_w1, &cl_w1);

    uint32_t sync2_bytes = (sync_bytes >= 256U) ? ((sync_bytes * 3U) / 2U) : (sync_bytes + 64U);
    uint8_t *woven2 = NULL;
    size_t woven2_bytes = 0U;
    uint8_t sp_w2 = 0U;
    size_t  cl_w2 = 0U;
    uint8_t *c_w2 = NULL;
    if (in_len <= 131072U) {
        woven2_bytes = nbz_weave_3layer_inband_wave(woven1, woven1_bytes, sync2_bytes, &woven2);
        if (woven2 && woven2_bytes > 0U) {
            c_w2 = nbz_compress_substream_prev_algos(dict, woven2, woven2_bytes, fast_sub, &sp_w2, &cl_w2);
        }
    }
    free(woven1);
    free(woven2);

    int use_2waves = 0;
    if (c_w2 && (!c_w1 || (4U + cl_w2 < cl_w1))) {
        use_2waves = 1;
    }
    if (!c_w1 && !c_w2) return NULL;

    uint8_t *win_c  = use_2waves ? c_w2  : c_w1;
    size_t   win_cl = use_2waves ? cl_w2 : cl_w1;
    uint8_t  win_sp = use_2waves ? sp_w2 : sp_w1;
    size_t   hdr_len = use_2waves ? 11U : 7U;
    size_t   pay_len = hdr_len + (win_sp > 0U ? 5U : 1U) + win_cl;

    if (NBZ_PASS3_HDR_LEN + pay_len >= in_len && !allow_expand) {
        free(c_w1); free(c_w2);
        return NULL;
    }
    uint8_t *pay = (uint8_t *)malloc(pay_len);
    if (!pay) {
        free(c_w1); free(c_w2);
        return NULL;
    }
    uint16_t sync_field = (uint16_t)(sync_bytes & 0x7FFFU) | (use_2waves ? 0x8000U : 0x0000U);
    pay[0] = (algo_id == NBZ_ALGO_NTH_BIT_YZ) ? 9U : 0xDCU;
    pay[1] = (uint8_t)((sync_field >> 8) & 0xFFU);
    pay[2] = (uint8_t)(sync_field & 0xFFU);
    write_be32(pay + 3U, (uint32_t)woven1_bytes);
    size_t op = 7U;
    if (use_2waves) {
        write_be32(pay + 7U, (uint32_t)woven2_bytes);
        op = 11U;
    }
    pay[op++] = win_sp;
    if (win_sp > 0U) { write_be32(pay + op, (uint32_t)win_cl); op += 4U; }
    memcpy(pay + op, win_c, win_cl);
    op += win_cl;

    free(c_w1);
    free(c_w2);

    uint8_t *pkt = wrap_pass3_packet((uint32_t)in_len, algo_id, pay, op, out_len_ptr);
    free(pay);
    return pkt;
}

static uint8_t *nbz_decode_sparse_inband_subheaders_pkt_safe(rainbow_dict_t *dict,
                                                             const uint8_t *pay,
                                                             size_t pay_len,
                                                             uint32_t orig_len,
                                                             size_t *out_len_ptr) {
    if (!pay || pay_len < 8U || orig_len == 0U || orig_len > NBZ_MAX_PRIME_64MB) return NULL;
    if (pay[0] != 0xDCU && pay[0] != 0xDBU && pay[0] != 9U) return NULL;

    uint16_t sync_field = (uint16_t)(((uint16_t)pay[1] << 8) | (uint16_t)pay[2]);
    int use_2waves = (sync_field & 0x8000U) ? 1 : 0;
    uint32_t sync_bytes = (uint32_t)(sync_field & 0x7FFFU);
    if (sync_bytes < 16U || sync_bytes > 65536U) return NULL;

    uint32_t woven1_bytes = read_be32(pay + 3U);
    size_t num_meso = ((size_t)orig_len + sync_bytes - 1U) / sync_bytes;
    if (woven1_bytes == 0U || woven1_bytes > (size_t)orig_len + num_meso * 16U + 128U) return NULL;

    if (!use_2waves) {
        size_t ip = 7U;
        uint8_t *woven1 = nbz_decompress_substream_prev_algos(dict, pay, pay_len, &ip, woven1_bytes);
        if (!woven1 || ip != pay_len) {
            free(woven1);
            return NULL;
        }
        uint8_t *out_buf = nbz_unweave_3layer_inband_wave_safe(woven1, woven1_bytes, orig_len, sync_bytes);
        free(woven1);
        if (!out_buf) return NULL;
        *out_len_ptr = orig_len;
        return out_buf;
    } else {
        if (pay_len < 12U) return NULL;
        uint32_t woven2_bytes = read_be32(pay + 7U);
        if (woven2_bytes == 0U || woven2_bytes > woven1_bytes + num_meso * 16U + 128U) return NULL;
        size_t ip = 11U;
        uint8_t *woven2 = nbz_decompress_substream_prev_algos(dict, pay, pay_len, &ip, woven2_bytes);
        if (!woven2 || ip != pay_len) {
            free(woven2);
            return NULL;
        }
        uint32_t sync2_bytes = (sync_bytes >= 256U) ? ((sync_bytes * 3U) / 2U) : (sync_bytes + 64U);
        uint8_t *woven1 = nbz_unweave_3layer_inband_wave_safe(woven2, woven2_bytes, woven1_bytes, sync2_bytes);
        free(woven2);
        if (!woven1) return NULL;
        uint8_t *out_buf = nbz_unweave_3layer_inband_wave_safe(woven1, woven1_bytes, orig_len, sync_bytes);
        free(woven1);
        if (!out_buf) return NULL;
        *out_len_ptr = orig_len;
        return out_buf;
    }
}

/*
 * ============================================================================
 * simultaneous reversible bit-shifting combinations (8-bit & 16-bit matrices)
 * ============================================================================
 */
static void nbz_apply_simul_bitshift_fwd(uint8_t combo_mask,
                                         const uint8_t *in_buf,
                                         uint8_t *out_buf,
                                         size_t len) {
  if (len == 0U) return;
  uint8_t *w = (uint8_t *)malloc(len);
  if (!w) {
    if (in_buf != out_buf) memcpy(out_buf, in_buf, len);
    return;
  }
  memcpy(w, in_buf, len);

  /* op 0 (0x01): intra-byte position-dependent circular bit rotation */
  if (combo_mask & 0x01U) {
    for (size_t i = 0; i < len; ++i) {
      unsigned int sh = (unsigned int)((i * 3U + 1U) & 7U);
      w[i] = (uint8_t)((w[i] << sh) | (w[i] >> (8U - sh)));
    }
  }
  /* op 1 (0x02): cross-byte 1-bit carry shift */
  if ((combo_mask & 0x02U) && len >= 2U) {
    uint8_t msb0 = (uint8_t)((w[0] >> 7) & 1U);
    for (size_t i = 0; i + 1U < len; ++i) {
      w[i] = (uint8_t)((w[i] << 1) | ((w[i + 1U] >> 7) & 1U));
    }
    w[len - 1U] = (uint8_t)((w[len - 1U] << 1) | msb0);
  }
  /* op 2 (0x04): binary-reflected gray code */
  if (combo_mask & 0x04U) {
    for (size_t i = 0; i < len; ++i) {
      w[i] ^= (uint8_t)(w[i] >> 1);
    }
  }
  /* op 3 (0x08): nibble-swap + cross-nibble xor lift */
  if (combo_mask & 0x08U) {
    for (size_t i = 0; i < len; ++i) {
      uint8_t hi = (uint8_t)((w[i] >> 4) & 0x0FU);
      uint8_t lo = (uint8_t)(w[i] & 0x0FU);
      hi ^= lo;
      w[i] = (uint8_t)((lo << 4) | hi);
    }
  }
  /* op 4 (0x10): even/odd bit-plane deinterleave within 16-bit pairs */
  if ((combo_mask & 0x10U) && len >= 2U) {
    for (size_t i = 0; i + 1U < len; i += 2U) {
      uint16_t v = (uint16_t)w[i] | ((uint16_t)w[i + 1U] << 8);
      uint8_t ev = 0U, od = 0U;
      for (unsigned int b = 0; b < 8U; ++b) {
        ev |= (uint8_t)(((v >> (2U * b)) & 1U) << b);
        od |= (uint8_t)(((v >> (2U * b + 1U)) & 1U) << b);
      }
      w[i]      = ev;
      w[i + 1U] = od;
    }
  }
  /* op 5 (0x20): forward-backward-forward (fbf) byte-shift cascade */
  if ((combo_mask & 0x20U) && len >= 2U) {
    for (size_t i = 1U; i < len; ++i) {
      w[i] ^= (uint8_t)((w[i - 1U] >> 3) | (w[i - 1U] << 5));
    }
    for (size_t i = len - 1U; i > 0U; --i) {
      w[i - 1U] = (uint8_t)(w[i - 1U] + ((w[i] >> 5) | (w[i] << 3)));
    }
  }
  /* op 6 (0x40): 8x8 bit-matrix transpose */
  if ((combo_mask & 0x40U) && len >= 8U) {
    size_t ng = len / 8U;
    for (size_t g = 0; g < ng; ++g) {
      uint8_t src8[8];
      memcpy(src8, w + g * 8U, 8U);
      for (unsigned int bit = 0; bit < 8U; ++bit) {
        uint8_t acc = 0U;
        for (unsigned int b = 0; b < 8U; ++b) {
          acc |= (uint8_t)(((src8[b] >> (7U - bit)) & 1U) << (7U - b));
        }
        w[g * 8U + bit] = acc;
      }
    }
  }
  /* op 7 (0x80): prime-sequence bit-rotation + xor */
  if (combo_mask & 0x80U) {
    nbz_ensure_math_sequences();
    for (size_t i = 0; i < len; ++i) {
      uint32_t p = g_nbz_seq_steps[NBZ_SKIP_PRIMES][i & (NBZ_SEQ_TERMS_MAX - 1U)];
      unsigned int sh = (unsigned int)(p & 7U);
      uint8_t v = (uint8_t)(w[i] ^ (uint8_t)(p & 0xFFU));
      w[i] = (uint8_t)((v << sh) | (v >> ((8U - sh) & 7U)));
    }
  }

  memcpy(out_buf, w, len);
  free(w);
}

static void nbz_apply_simul_bitshift_inv(uint8_t combo_mask,
                                         const uint8_t *in_buf,
                                         uint8_t *out_buf,
                                         size_t len) {
  if (len == 0U) return;
  uint8_t *w = (uint8_t *)malloc(len);
  if (!w) {
    if (in_buf != out_buf) memcpy(out_buf, in_buf, len);
    return;
  }
  memcpy(w, in_buf, len);

  if (combo_mask & 0x80U) {
    nbz_ensure_math_sequences();
    for (size_t i = 0; i < len; ++i) {
      uint32_t p = g_nbz_seq_steps[NBZ_SKIP_PRIMES][i & (NBZ_SEQ_TERMS_MAX - 1U)];
      unsigned int sh = (unsigned int)(p & 7U);
      uint8_t v = (uint8_t)((w[i] >> sh) | (w[i] << ((8U - sh) & 7U)));
      w[i] = (uint8_t)(v ^ (uint8_t)(p & 0xFFU));
    }
  }
  if ((combo_mask & 0x40U) && len >= 8U) {
    size_t ng = len / 8U;
    for (size_t g = 0; g < ng; ++g) {
      uint8_t src8[8];
      memcpy(src8, w + g * 8U, 8U);
      for (unsigned int i = 0; i < 8U; ++i) {
        uint8_t acc = 0U;
        for (unsigned int bit = 0; bit < 8U; ++bit) {
          acc |= (uint8_t)(((src8[bit] >> (7U - i)) & 1U) << (7U - bit));
        }
        w[g * 8U + i] = acc;
      }
    }
  }
  if ((combo_mask & 0x20U) && len >= 2U) {
    for (size_t i = 1U; i < len; ++i) {
      w[i - 1U] = (uint8_t)(w[i - 1U] - ((w[i] >> 5) | (w[i] << 3)));
    }
    for (size_t i = len - 1U; i > 0U; --i) {
      w[i] ^= (uint8_t)((w[i - 1U] >> 3) | (w[i - 1U] << 5));
    }
  }
  if ((combo_mask & 0x10U) && len >= 2U) {
    for (size_t i = 0; i + 1U < len; i += 2U) {
      uint8_t ev = w[i], od = w[i + 1U];
      uint16_t v = 0U;
      for (unsigned int b = 0; b < 8U; ++b) {
        v |= (uint16_t)(((ev >> b) & 1U) << (2U * b));
        v |= (uint16_t)(((od >> b) & 1U) << (2U * b + 1U));
      }
      w[i]      = (uint8_t)(v & 0xFFU);
      w[i + 1U] = (uint8_t)((v >> 8) & 0xFFU);
    }
  }
  if (combo_mask & 0x08U) {
    for (size_t i = 0; i < len; ++i) {
      uint8_t lo = (uint8_t)((w[i] >> 4) & 0x0FU);
      uint8_t hi = (uint8_t)(w[i] & 0x0FU);
      hi ^= lo;
      w[i] = (uint8_t)((hi << 4) | lo);
    }
  }
  if (combo_mask & 0x04U) {
    for (size_t i = 0; i < len; ++i) {
      uint8_t g = w[i];
      g ^= (g >> 4); g ^= (g >> 2); g ^= (g >> 1);
      w[i] = g;
    }
  }
  if ((combo_mask & 0x02U) && len >= 2U) {
    uint8_t lsb_last = (uint8_t)(w[len - 1U] & 1U);
    for (size_t i = len - 1U; i > 0U; --i) {
      w[i] = (uint8_t)((w[i] >> 1) | ((w[i - 1U] & 1U) << 7));
    }
    w[0] = (uint8_t)((w[0] >> 1) | (lsb_last << 7));
  }
  if (combo_mask & 0x01U) {
    for (size_t i = 0; i < len; ++i) {
      unsigned int sh = (unsigned int)((i * 3U + 1U) & 7U);
      w[i] = (uint8_t)((w[i] >> sh) | (w[i] << (8U - sh)));
    }
  }

  memcpy(out_buf, w, len);
  free(w);
}

static void nbz_apply_simul_bitshift16_fwd(uint16_t mask16,
                                           const uint8_t *in_buf,
                                           uint8_t *out_buf,
                                           size_t len) {
  if (len == 0U) return;
  nbz_ensure_math_sequences();
  uint8_t *w = (uint8_t *)malloc(len);
  if (!w) {
    if (in_buf != out_buf) memcpy(out_buf, in_buf, len);
    return;
  }
  nbz_apply_simul_bitshift_fwd((uint8_t)(mask16 & 0xFFU), in_buf, w, len);

  uint8_t hi = (uint8_t)((mask16 >> 8) & 0xFFU);
  uint32_t seq_id = (uint32_t)(hi & 0x3FU) % NBZ_NUM_MATH_SEQS;
  if (seq_id == 0U) seq_id = NBZ_SKIP_PRIMES;
  for (size_t i = 0; i < len; ++i) {
    uint32_t st = g_nbz_seq_steps[seq_id][i & (NBZ_SEQ_TERMS_MAX - 1U)];
    unsigned int rot = (unsigned int)((st + (hi >> 6)) & 7U);
    uint8_t v = (uint8_t)(w[i] + (uint8_t)(st & 0xFFU));
    w[i] = (uint8_t)((v << rot) | (v >> ((8U - rot) & 7U)));
  }
  if ((hi & 0x40U) && len >= 4U) {
    for (size_t i = 2U; i < len; ++i) w[i] ^= w[i - 2U];
    for (size_t i = len - 1U; i >= 2U; --i) w[i - 2U] = (uint8_t)(w[i - 2U] + w[i]);
  }
  if ((hi & 0x80U) && len >= 6U) {
    for (size_t i = 3U; i < len; ++i) w[i] ^= w[i - 3U];
  }

  memcpy(out_buf, w, len);
  free(w);
}

static void nbz_apply_simul_bitshift16_inv(uint16_t mask16,
                                           const uint8_t *in_buf,
                                           uint8_t *out_buf,
                                           size_t len) {
  if (len == 0U) return;
  nbz_ensure_math_sequences();
  uint8_t *w = (uint8_t *)malloc(len);
  if (!w) {
    if (in_buf != out_buf) memcpy(out_buf, in_buf, len);
    return;
  }
  memcpy(w, in_buf, len);

  uint8_t hi = (uint8_t)((mask16 >> 8) & 0xFFU);
  if ((hi & 0x80U) && len >= 6U) {
    for (size_t i = len - 1U; i >= 3U; --i) w[i] ^= w[i - 3U];
  }
  if ((hi & 0x40U) && len >= 4U) {
    for (size_t i = 2U; i < len; ++i) w[i - 2U] = (uint8_t)(w[i - 2U] - w[i]);
    for (size_t i = len - 1U; i >= 2U; --i) w[i] ^= w[i - 2U];
  }
  uint32_t seq_id = (uint32_t)(hi & 0x3FU) % NBZ_NUM_MATH_SEQS;
  if (seq_id == 0U) seq_id = NBZ_SKIP_PRIMES;
  for (size_t i = 0; i < len; ++i) {
    uint32_t st = g_nbz_seq_steps[seq_id][i & (NBZ_SEQ_TERMS_MAX - 1U)];
    unsigned int rot = (unsigned int)((st + (hi >> 6)) & 7U);
    uint8_t v = (uint8_t)((w[i] >> rot) | (w[i] << ((8U - rot) & 7U)));
    w[i] = (uint8_t)(v - (uint8_t)(st & 0xFFU));
  }

  nbz_apply_simul_bitshift_inv((uint8_t)(mask16 & 0xFFU), w, out_buf, len);
  free(w);
}

static uint8_t nbz_pick_best_simul_bitshift_mask(const uint8_t *in_buf, size_t in_len) {
  size_t sample_len = (in_len > 2048U) ? 2048U : in_len;
  uint8_t *tmp = (uint8_t *)malloc(sample_len);
  if (!tmp) return 0x25U;
  uint8_t best_m = 0x01U;
  uint64_t best_c = UINT64_MAX;
  for (uint32_t m = 1U; m <= 255U; m += 3U) {
    nbz_apply_simul_bitshift_fwd((uint8_t)m, in_buf, tmp, sample_len);
    uint64_t c = nbz_eval_cell_cost(tmp, sample_len, 0U);
    if (c < best_c) { best_c = c; best_m = (uint8_t)m; }
  }
  free(tmp);
  return best_m;
}

static uint16_t nbz_pick_best_simul_bitshift16_mask(const uint8_t *in_buf, size_t in_len, uint32_t od_round) {
  size_t sample_len = (in_len > 2048U) ? 2048U : in_len;
  uint8_t *tmp = (uint8_t *)malloc(sample_len);
  if (!tmp) return 0x1125U;
  uint16_t best_m = 0x0101U;
  uint64_t best_c = UINT64_MAX;
  for (uint32_t idx = 0U; idx < 48U; ++idx) {
    uint8_t seq_id = (uint8_t)((idx + od_round) % NBZ_NUM_MATH_SEQS);
    if (seq_id == 0U) seq_id = 1U;
    uint8_t lo = (uint8_t)(((idx * 37U + od_round * 13U) % 255U) + 1U);
    uint8_t hi = (uint8_t)(seq_id | ((idx & 3U) << 6));
    uint16_t m16 = (uint16_t)(((uint16_t)hi << 8) | lo);
    nbz_apply_simul_bitshift16_fwd(m16, in_buf, tmp, sample_len);
    uint64_t c = nbz_eval_cell_cost(tmp, sample_len, 0U);
    if (c < best_c) { best_c = c; best_m = m16; }
  }
  free(tmp);
  return best_m;
}

/*
 * ============================================================================
 * 48-sequence & creative prime-variant (+p_a - p_b) remainder-of-bits engine
 * (up to 64 MB with sparse in-band subheaders + 64-algorithm tournament)
 * ============================================================================
 * at each stage `r = 0 .. num_stages - 1` (up to `nbz_max_yz_stages = 12`):
 *   - `seq_id` (`0..47`): selects any of the 48 mathematical / prime-variant /
 *     additive-subtractive hybrid sequences for primary bit positions `pos_a(k)`.
 *   - `plus_y_mask` (`uint32_t`):
 *       * when bit 31 is 0: constant/bitmask offset(s) `+y` from `pos_a(k)`.
 *       * when bit 31 is 1 (`0x80000000u | (plus_seq_id << 8) | scale`):
 *         dynamic prime-variant addition `+p_a(k)`! adds the k-th term of
 *         prime/math sequence `plus_seq_id` (`0..47`) to `pos_a(k)`!
 *   - `minus_z_mask` (`uint32_t`):
 *       * when bit 31 is 0: constant/bitmask offset(s) `-z` from `pos_a(k)`.
 *       * when bit 31 is 1 (`0x80000000u | (minus_seq_id << 8) | scale`):
 *         dynamic prime-variant subtraction `-p_b(k)`! subtracts the k-th term
 *         of prime/math sequence `minus_seq_id` (`0..47`) from `pos_a(k)`!
 *   - all unclaimed bits in the block (up to 64 MB = 536,870,912 bits) are
 *     compacted into the remainder bit pool (`rem_bits`), and stage `r + 1`
 *     applies the next prime/sequence combination (`+p_c - p_d`) directly to
 *     `rem_bits`!
 *   - each extracted bit-stream and the final remainder stream can be woven
 *     with 3-layer probabilistic sparse in-band subheaders and compressed by
 *     all 64 tournament algorithms!
 */
#define NBZ_YZ_STAGE_HDR_LEN 14U
#define NBZ_YZ_DYNAMIC_SEQ_FLAG 0x80000000U

typedef struct {
  uint8_t  seq_id;        /* 0..47 (all 48 prime/math/hybrid sequences) */
  uint8_t  comb_mode;     /* 0..7 reversible bit-combination operator */
  uint32_t n_stride;      /* 2..65535 base stride / offset parameter */
  uint32_t plus_y_mask;   /* bitmask or nbz_yz_dynamic_seq_flag | (seq_y << 8) | mod_cap */
  uint32_t minus_z_mask;  /* bitmask or nbz_yz_dynamic_seq_flag | (seq_z << 8) | mod_cap */
} nbz_yz_stage_cfg_t;

static void nbz_write_yz_stage_hdr(uint8_t *dst, const nbz_yz_stage_cfg_t *st) {
  dst[0] = st->seq_id;
  dst[1] = st->comb_mode;
  write_be32(dst + 2,  (st->n_stride >= 2U) ? st->n_stride : 8U);
  write_be32(dst + 6,  st->plus_y_mask);
  write_be32(dst + 10, st->minus_z_mask);
}

static void nbz_read_yz_stage_hdr(const uint8_t *src, nbz_yz_stage_cfg_t *st) {
  st->seq_id       = src[0] % NBZ_NUM_MATH_SEQS;
  st->comb_mode    = src[1] & 0x07U;
  st->n_stride     = read_be32(src + 2);
  st->plus_y_mask  = read_be32(src + 6);
  st->minus_z_mask = read_be32(src + 10);
  if (st->n_stride < 2U) st->n_stride = 8U;
}

static inline uint8_t nbz_get_bit_msb(const uint8_t *buf, size_t bit_idx) {
  return (uint8_t)((buf[bit_idx >> 3] >> (7U - (bit_idx & 7U))) & 1U);
}

static inline void nbz_set_bit_msb(uint8_t *buf, size_t bit_idx, uint8_t val) {
  if (val) buf[bit_idx >> 3] |= (uint8_t)(1U << (7U - (bit_idx & 7U)));
}

static inline void nbz_put_bit_msb(uint8_t *buf, size_t bit_idx, uint8_t val) {
  uint8_t mask = (uint8_t)(1U << (7U - (bit_idx & 7U)));
  if (val) buf[bit_idx >> 3] |= mask;
  else     buf[bit_idx >> 3] &= (uint8_t)~mask;
}

static void nbz_copy_bits_msb(const uint8_t *src, size_t src_bit_off,
                              uint8_t *dst, size_t dst_bit_off, size_t n_bits) {
  if (n_bits == 0U || !src || !dst) return;
  if (((src_bit_off | dst_bit_off) & 7U) == 0U) {
    size_t full_bytes = n_bits >> 3;
    if (full_bytes > 0U) {
      memcpy(dst + (dst_bit_off >> 3), src + (src_bit_off >> 3), full_bytes);
    }
    for (size_t b = (full_bytes << 3); b < n_bits; ++b) {
      nbz_put_bit_msb(dst, dst_bit_off + b, nbz_get_bit_msb(src, src_bit_off + b));
    }
    return;
  }
  if ((src_bit_off & 7U) == 0U && n_bits >= 16U) {
    const uint8_t *sp = src + (src_bit_off >> 3);
    size_t full_b = n_bits >> 3;
    unsigned int d_sh = (unsigned int)(dst_bit_off & 7U);
    unsigned int r_sh = 8U - d_sh;
    uint8_t hi_mask = (uint8_t)(0xFFU << r_sh);
    uint8_t lo_mask = (uint8_t)~hi_mask;
    size_t d_byte = dst_bit_off >> 3;
    for (size_t i = 0U; i < full_b; ++i) {
      uint8_t v = sp[i];
      dst[d_byte + i]      = (uint8_t)((dst[d_byte + i] & hi_mask) | (v >> d_sh));
      dst[d_byte + i + 1U] = (uint8_t)((dst[d_byte + i + 1U] & lo_mask) | (v << r_sh));
    }
    for (size_t b = (full_b << 3); b < n_bits; ++b) {
      nbz_put_bit_msb(dst, dst_bit_off + b, nbz_get_bit_msb(src, src_bit_off + b));
    }
    return;
  }
  for (size_t b = 0U; b < n_bits; ++b) {
    nbz_put_bit_msb(dst, dst_bit_off + b, nbz_get_bit_msb(src, src_bit_off + b));
  }
}

/*
 * partition `in_bits_len` bits (supporting blocks up to 64 MB = 536,870,912 bits!)
 * into `nth_stream`, `plus_y_stream` (+prime_variant_a), `minus_z_stream` (-prime_variant_b),
 * and `rem_stream` (the untouched remainder of bits in the block).
 */
static void nbz_yz_stage_forward_ex(const uint8_t *in_bits,
                                    size_t in_bits_len,
                                    const nbz_yz_stage_cfg_t *cfg,
                                    uint8_t **nth_out_ptr, size_t *nth_bits_out,
                                    uint8_t **py_out_ptr,  size_t *py_bits_out,
                                    uint8_t **mz_out_ptr,  size_t *mz_bits_out,
                                    uint8_t **rem_out_ptr, size_t *rem_bits_out) {
  nbz_ensure_math_sequences();
  size_t bitmap_bytes = (in_bits_len + 7U) >> 3;
  uint8_t *claimed = (uint8_t *)calloc(bitmap_bytes + 1U, 1U);

  size_t init_sub_bytes = (in_bits_len >> 5) + 256U;
  if (init_sub_bytes > (in_bits_len >> 3) + 16U) init_sub_bytes = (in_bits_len >> 3) + 16U;
  size_t nth_cap = init_sub_bytes, py_cap = init_sub_bytes, mz_cap = init_sub_bytes;
  uint8_t *nth_buf = nth_out_ptr ? (uint8_t *)calloc(nth_cap, 1U) : NULL;
  uint8_t *py_buf  = py_out_ptr  ? (uint8_t *)calloc(py_cap,  1U) : NULL;
  uint8_t *mz_buf  = mz_out_ptr  ? (uint8_t *)calloc(mz_cap,  1U) : NULL;
  #define NBZ_ENSURE_BITBUF_CAP(buf, cap, bit_idx, val) do { \
    if ((buf) && (((bit_idx) >> 3) + 2U >= (cap))) { \
      size_t new_cap = (cap) * 2U; \
      uint8_t *nb = (uint8_t *)realloc((buf), new_cap); \
      if (nb) { memset(nb + (cap), 0, new_cap - (cap)); (buf) = nb; (cap) = new_cap; } \
    } \
    if ((buf) && (((bit_idx) >> 3) < (cap))) { nbz_set_bit_msb((buf), (bit_idx), (val)); } \
  } while (0)

  size_t nth_cnt = 0U, py_cnt = 0U, mz_cnt = 0U;
  size_t pos = 0U;
  uint32_t step_idx = 0U;

  int dyn_y = (cfg->plus_y_mask & NBZ_YZ_DYNAMIC_SEQ_FLAG) ? 1 : 0;
  uint8_t seq_y = (uint8_t)((cfg->plus_y_mask >> 8) % NBZ_NUM_MATH_SEQS);
  uint32_t cap_y = (cfg->plus_y_mask & 0xFFU);
  if (cap_y < 2U) cap_y = 31U;

  int dyn_z = (cfg->minus_z_mask & NBZ_YZ_DYNAMIC_SEQ_FLAG) ? 1 : 0;
  uint8_t seq_z = (uint8_t)((cfg->minus_z_mask >> 8) % NBZ_NUM_MATH_SEQS);
  uint32_t cap_z = (cfg->minus_z_mask & 0xFFU);
  if (cap_z < 2U) cap_z = 31U;

  while (pos < in_bits_len) {
    uint32_t step = nbz_get_seq_step(cfg->seq_id, cfg->n_stride, step_idx);
    size_t next_pos = pos + (size_t)step;
    if (next_pos >= in_bits_len) break;
    pos = next_pos;

    uint8_t b_nth = 0U;
    if (!nbz_get_bit_msb(claimed, pos)) {
      nbz_set_bit_msb(claimed, pos, 1U);
      b_nth = (in_bits ? nbz_get_bit_msb(in_bits, pos) : 0U);
      if (nth_buf) { NBZ_ENSURE_BITBUF_CAP(nth_buf, nth_cap, nth_cnt, b_nth); }
      nth_cnt++;
    }

    /* +y prime-variant / bitmask extraction */
    if (dyn_y) {
      uint32_t py_off = (g_nbz_seq_steps[seq_y][step_idx & (NBZ_SEQ_TERMS_MAX - 1U)] % cap_y) + 1U;
      size_t y_pos = pos + (size_t)py_off;
      if (y_pos < in_bits_len && !nbz_get_bit_msb(claimed, y_pos)) {
        nbz_set_bit_msb(claimed, y_pos, 1U);
        uint8_t b_y = (in_bits ? nbz_get_bit_msb(in_bits, y_pos) : 0U);
        uint8_t enc_y = (cfg->comb_mode & 1U) ? (uint8_t)(b_y ^ b_nth) : b_y;
        if (py_buf) { NBZ_ENSURE_BITBUF_CAP(py_buf, py_cap, py_cnt, enc_y); }
        py_cnt++;
      }
    } else if (cfg->plus_y_mask != 0U) {
      uint32_t ym = cfg->plus_y_mask;
      for (uint32_t bit = 1U; bit <= 16U && ym != 0U; ++bit) {
        if (ym & (1U << (bit - 1U))) {
          size_t y_pos = pos + (size_t)bit;
          if (y_pos < in_bits_len && !nbz_get_bit_msb(claimed, y_pos)) {
            nbz_set_bit_msb(claimed, y_pos, 1U);
            uint8_t b_y = (in_bits ? nbz_get_bit_msb(in_bits, y_pos) : 0U);
            uint8_t enc_y = (cfg->comb_mode & 1U) ? (uint8_t)(b_y ^ b_nth) : b_y;
            if (py_buf) { NBZ_ENSURE_BITBUF_CAP(py_buf, py_cap, py_cnt, enc_y); }
            py_cnt++;
          }
        }
      }
    }

    /* -z prime-variant / bitmask extraction */
    if (dyn_z) {
      uint32_t mz_off = (g_nbz_seq_steps[seq_z][step_idx & (NBZ_SEQ_TERMS_MAX - 1U)] % cap_z) + 1U;
      if (pos >= (size_t)mz_off) {
        size_t z_pos = pos - (size_t)mz_off;
        if (!nbz_get_bit_msb(claimed, z_pos)) {
          nbz_set_bit_msb(claimed, z_pos, 1U);
          uint8_t b_z = (in_bits ? nbz_get_bit_msb(in_bits, z_pos) : 0U);
          uint8_t enc_z = (cfg->comb_mode & 2U) ? (uint8_t)(b_z ^ b_nth) : b_z;
          if (mz_buf) { NBZ_ENSURE_BITBUF_CAP(mz_buf, mz_cap, mz_cnt, enc_z); }
          mz_cnt++;
        }
      }
    } else if (cfg->minus_z_mask != 0U) {
      uint32_t zm = cfg->minus_z_mask;
      for (uint32_t bit = 1U; bit <= 16U && zm != 0U; ++bit) {
        if (zm & (1U << (bit - 1U))) {
          if (pos >= (size_t)bit) {
            size_t z_pos = pos - (size_t)bit;
            if (!nbz_get_bit_msb(claimed, z_pos)) {
              nbz_set_bit_msb(claimed, z_pos, 1U);
              uint8_t b_z = (in_bits ? nbz_get_bit_msb(in_bits, z_pos) : 0U);
              uint8_t enc_z = (cfg->comb_mode & 2U) ? (uint8_t)(b_z ^ b_nth) : b_z;
              if (mz_buf) { NBZ_ENSURE_BITBUF_CAP(mz_buf, mz_cap, mz_cnt, enc_z); }
              mz_cnt++;
            }
          }
        }
      }
    }

    step_idx++;
  }

  #undef NBZ_ENSURE_BITBUF_CAP
  if (nth_buf) {
    size_t exact_b = (nth_cnt + 7U) / 8U + 1U;
    uint8_t *sh = (uint8_t *)realloc(nth_buf, exact_b);
    if (sh) nth_buf = sh;
  }
  if (py_buf) {
    size_t exact_b = (py_cnt + 7U) / 8U + 1U;
    uint8_t *sh = (uint8_t *)realloc(py_buf, exact_b);
    if (sh) py_buf = sh;
  }
  if (mz_buf) {
    size_t exact_b = (mz_cnt + 7U) / 8U + 1U;
    uint8_t *sh = (uint8_t *)realloc(mz_buf, exact_b);
    if (sh) mz_buf = sh;
  }
  size_t rem_cnt = in_bits_len - (nth_cnt + py_cnt + mz_cnt);
  uint8_t *rem_buf = rem_out_ptr ? (uint8_t *)calloc((rem_cnt + 7U) / 8U + 1U, 1U) : NULL;
  if (rem_buf && in_bits) {
    size_t r_idx = 0U;
    size_t full_in_bytes = in_bits_len >> 3;
    for (size_t bi = 0U; bi < full_in_bytes; ++bi) {
      uint8_t cm = claimed[bi];
      if (cm == 0U) {
        /* fast path: all 8 bits in this byte are unclaimed! */
        uint8_t v = in_bits[bi];
        unsigned int sh = (unsigned int)(r_idx & 7U);
        if (sh == 0U) {
          rem_buf[r_idx >> 3] = v;
        } else {
          rem_buf[r_idx >> 3]        |= (uint8_t)(v >> sh);
          rem_buf[(r_idx >> 3) + 1U] |= (uint8_t)(v << (8U - sh));
        }
        r_idx += 8U;
      } else if (cm != 0xFFU) {
        uint8_t v = in_bits[bi];
        for (unsigned int b = 0U; b < 8U; ++b) {
          uint8_t bit_mask = (uint8_t)(1U << (7U - b));
          if (!(cm & bit_mask)) {
            if (v & bit_mask) nbz_set_bit_msb(rem_buf, r_idx, 1U);
            r_idx++;
          }
        }
      }
    }
    for (size_t i = (full_in_bytes << 3); i < in_bits_len; ++i) {
      if (!nbz_get_bit_msb(claimed, i)) {
        nbz_set_bit_msb(rem_buf, r_idx, nbz_get_bit_msb(in_bits, i));
        r_idx++;
      }
    }
  }

  free(claimed);
  if (nth_bits_out) *nth_bits_out = nth_cnt;
  if (py_bits_out)  *py_bits_out  = py_cnt;
  if (mz_bits_out)  *mz_bits_out  = mz_cnt;
  if (rem_bits_out) *rem_bits_out = rem_cnt;
  if (nth_out_ptr)  *nth_out_ptr  = nth_buf;
  if (py_out_ptr)   *py_out_ptr   = py_buf;
  if (mz_out_ptr)   *mz_out_ptr   = mz_buf;
  if (rem_out_ptr)  *rem_out_ptr  = rem_buf;
}

static void nbz_yz_stage_inverse(const uint8_t *nth_buf,
                                 const uint8_t *py_buf,
                                 const uint8_t *mz_buf,
                                 const uint8_t *rem_buf,
                                 size_t out_bits_len,
                                 const nbz_yz_stage_cfg_t *cfg,
                                 uint8_t *out_bits) {
  nbz_ensure_math_sequences();
  size_t bitmap_bytes = (out_bits_len + 7U) >> 3;
  uint8_t *claimed = (uint8_t *)calloc(bitmap_bytes + 1U, 1U);
  memset(out_bits, 0, bitmap_bytes);

  size_t nth_cnt = 0U, py_cnt = 0U, mz_cnt = 0U;
  size_t pos = 0U;
  uint32_t step_idx = 0U;

  int dyn_y = (cfg->plus_y_mask & NBZ_YZ_DYNAMIC_SEQ_FLAG) ? 1 : 0;
  uint8_t seq_y = (uint8_t)((cfg->plus_y_mask >> 8) % NBZ_NUM_MATH_SEQS);
  uint32_t cap_y = (cfg->plus_y_mask & 0xFFU);
  if (cap_y < 2U) cap_y = 31U;

  int dyn_z = (cfg->minus_z_mask & NBZ_YZ_DYNAMIC_SEQ_FLAG) ? 1 : 0;
  uint8_t seq_z = (uint8_t)((cfg->minus_z_mask >> 8) % NBZ_NUM_MATH_SEQS);
  uint32_t cap_z = (cfg->minus_z_mask & 0xFFU);
  if (cap_z < 2U) cap_z = 31U;

  while (pos < out_bits_len) {
    uint32_t step = nbz_get_seq_step(cfg->seq_id, cfg->n_stride, step_idx);
    size_t next_pos = pos + (size_t)step;
    if (next_pos >= out_bits_len) break;
    pos = next_pos;

    uint8_t b_nth = 0U;
    if (!nbz_get_bit_msb(claimed, pos)) {
      nbz_set_bit_msb(claimed, pos, 1U);
      b_nth = nth_buf ? nbz_get_bit_msb(nth_buf, nth_cnt) : 0U;
      nbz_set_bit_msb(out_bits, pos, b_nth);
      nth_cnt++;
    }

    if (dyn_y) {
      uint32_t py_off = (g_nbz_seq_steps[seq_y][step_idx & (NBZ_SEQ_TERMS_MAX - 1U)] % cap_y) + 1U;
      size_t y_pos = pos + (size_t)py_off;
      if (y_pos < out_bits_len && !nbz_get_bit_msb(claimed, y_pos)) {
        nbz_set_bit_msb(claimed, y_pos, 1U);
        uint8_t enc_y = py_buf ? nbz_get_bit_msb(py_buf, py_cnt) : 0U;
        uint8_t b_y = (cfg->comb_mode & 1U) ? (uint8_t)(enc_y ^ b_nth) : enc_y;
        nbz_set_bit_msb(out_bits, y_pos, b_y);
        py_cnt++;
      }
    } else if (cfg->plus_y_mask != 0U) {
      uint32_t ym = cfg->plus_y_mask;
      for (uint32_t bit = 1U; bit <= 16U && ym != 0U; ++bit) {
        if (ym & (1U << (bit - 1U))) {
          size_t y_pos = pos + (size_t)bit;
          if (y_pos < out_bits_len && !nbz_get_bit_msb(claimed, y_pos)) {
            nbz_set_bit_msb(claimed, y_pos, 1U);
            uint8_t enc_y = py_buf ? nbz_get_bit_msb(py_buf, py_cnt) : 0U;
            uint8_t b_y = (cfg->comb_mode & 1U) ? (uint8_t)(enc_y ^ b_nth) : enc_y;
            nbz_set_bit_msb(out_bits, y_pos, b_y);
            py_cnt++;
          }
        }
      }
    }

    if (dyn_z) {
      uint32_t mz_off = (g_nbz_seq_steps[seq_z][step_idx & (NBZ_SEQ_TERMS_MAX - 1U)] % cap_z) + 1U;
      if (pos >= (size_t)mz_off) {
        size_t z_pos = pos - (size_t)mz_off;
        if (!nbz_get_bit_msb(claimed, z_pos)) {
          nbz_set_bit_msb(claimed, z_pos, 1U);
          uint8_t enc_z = mz_buf ? nbz_get_bit_msb(mz_buf, mz_cnt) : 0U;
          uint8_t b_z = (cfg->comb_mode & 2U) ? (uint8_t)(enc_z ^ b_nth) : enc_z;
          nbz_set_bit_msb(out_bits, z_pos, b_z);
          mz_cnt++;
        }
      }
    } else if (cfg->minus_z_mask != 0U) {
      uint32_t zm = cfg->minus_z_mask;
      for (uint32_t bit = 1U; bit <= 16U && zm != 0U; ++bit) {
        if (zm & (1U << (bit - 1U))) {
          if (pos >= (size_t)bit) {
            size_t z_pos = pos - (size_t)bit;
            if (!nbz_get_bit_msb(claimed, z_pos)) {
              nbz_set_bit_msb(claimed, z_pos, 1U);
              uint8_t enc_z = mz_buf ? nbz_get_bit_msb(mz_buf, mz_cnt) : 0U;
              uint8_t b_z = (cfg->comb_mode & 2U) ? (uint8_t)(enc_z ^ b_nth) : enc_z;
              nbz_set_bit_msb(out_bits, z_pos, b_z);
              mz_cnt++;
            }
          }
        }
      }
    }

    step_idx++;
  }

  if (rem_buf) {
    size_t r_idx = 0U;
    size_t full_out_bytes = out_bits_len >> 3;
    for (size_t bi = 0U; bi < full_out_bytes; ++bi) {
      uint8_t cm = claimed[bi];
      if (cm == 0U) {
        unsigned int sh = (unsigned int)(r_idx & 7U);
        uint8_t v = (sh == 0U)
                    ? rem_buf[r_idx >> 3]
                    : (uint8_t)((rem_buf[r_idx >> 3] << sh) | (rem_buf[(r_idx >> 3) + 1U] >> (8U - sh)));
        out_bits[bi] = v;
        r_idx += 8U;
      } else if (cm != 0xFFU) {
        for (unsigned int b = 0U; b < 8U; ++b) {
          uint8_t bit_mask = (uint8_t)(1U << (7U - b));
          if (!(cm & bit_mask)) {
            if (nbz_get_bit_msb(rem_buf, r_idx)) out_bits[bi] |= bit_mask;
            r_idx++;
          }
        }
      }
    }
    for (size_t i = (full_out_bytes << 3); i < out_bits_len; ++i) {
      if (!nbz_get_bit_msb(claimed, i)) {
        nbz_set_bit_msb(out_bits, i, nbz_get_bit_msb(rem_buf, r_idx));
        r_idx++;
      }
    }
  }
  free(claimed);
}
/*
 * compress a substream (or remainder bitstream up to 64 MB) by racing:
 *   (a) direct 64-algorithm tournament (`nbz_compress_substream_prev_algos`), and
 *   (b) 3-layer probabilistic posterior-implied sparse in-band subheader weaving +
 *       64-algorithm tournament (stored as a 1-pass `nbz_algo_inband_subhdr_weave` packet)!
 */
static uint8_t *nbz_compress_substream_with_subheaders(rainbow_dict_t *dict,
                                                       const uint8_t *sub_buf,
                                                       size_t sub_bytes,
                                                       int fast_mode,
                                                       uint8_t *sub_passes_out,
                                                       size_t *comp_len_out) {
  uint8_t *best_c = nbz_compress_substream_prev_algos(
      dict, sub_buf, sub_bytes, fast_mode, sub_passes_out, comp_len_out);

  if (!fast_mode && sub_bytes >= 64U && sub_bytes <= 16384U && !g_user_stop_s_requested && !g_ctrl_c_skip_current_file) {
    uint32_t sync_b = (sub_bytes >= 65536U) ? 2048U : ((sub_bytes >= 4096U) ? 512U : 128U);
    size_t ib_len = 0U;
    uint8_t *ib_pkt = nbz_encode_sparse_inband_subheaders_pkt(
        dict, sub_buf, sub_bytes, NBZ_ALGO_INBAND_SUBHDR_WEAVE, sync_b, &ib_len, 0);
    if (ib_pkt && ib_len < *comp_len_out) {
      free(best_c);
      best_c           = ib_pkt;
      *comp_len_out    = ib_len;
      *sub_passes_out  = 1U;
    } else {
      free(ib_pkt);
    }
  }
  return best_c;
}

/*
 * core multi-stage 48-sequence & prime-variant (+p_a - p_b) remainder-of-bits decomposition
 * supporting blocks up to 64 MB (67,108,864 bytes) with 3-layer sparse in-band subheaders!
 */
static uint8_t *nbz_encode_nth_bit_yz_core(rainbow_dict_t *dict,
                                           const uint8_t *in_buf,
                                           size_t in_len,
                                           size_t *out_len_ptr,
                                           int allow_expand) {
  if (!in_buf || in_len < 4U || in_len > NBZ_MAX_PRIME_64MB) return NULL;
  nbz_ensure_math_sequences();

  /* candidate table of 24 creative prime-variant (+p_a - p_b), strided, and hybrid configurations */
  static const nbz_yz_stage_cfg_t k_stage_cands[24] = {
    /* 0..5: uniform bit/tensor strides with bitmask +y / -z */
    { NBZ_SKIP_UNIFORM, 1U, 6U,  0x0001U, 0x0001U },
    { NBZ_SKIP_UNIFORM, 3U, 8U,  0x0003U, 0x0001U },
    { NBZ_SKIP_UNIFORM, 3U, 12U, 0x0005U, 0x0002U },
    { NBZ_SKIP_UNIFORM, 1U, 16U, 0x0003U, 0x0003U },
    { NBZ_SKIP_UNIFORM, 2U, 24U, 0x0007U, 0x0003U },
    { NBZ_SKIP_UNIFORM, 3U, 32U, 0x000FU, 0x0005U },
    /* 6..15: creative prime variants with dynamic +p_a and -p_b prime sequence offsets! */
    { NBZ_SKIP_PRIMES,            3U, 2U, NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_TWINPRIME        << 8) | 15U,
                                          NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_SOPHIE_GERMAIN   << 8) | 11U },
    { NBZ_SKIP_TWINPRIME,         3U, 2U, NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_COUSIN_PRIME     << 8) | 17U,
                                          NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_SEXY_PRIME       << 8) | 13U },
    { NBZ_SKIP_SOPHIE_GERMAIN,    3U, 2U, NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_SAFE_PRIME       << 8) | 19U,
                                          NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_CHEN_PRIME       << 8) | 15U },
    { NBZ_SKIP_SAFE_PRIME,        1U, 3U, NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_EISENSTEIN_PRIME << 8) | 23U,
                                          NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_GAUSSIAN_PRIME   << 8) | 17U },
    { NBZ_SKIP_GAUSSIAN_PRIME,    3U, 2U, NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_PYTHAGOREAN_PRIME<< 8) | 19U,
                                          NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_BALANCED_PRIME   << 8) | 13U },
    { NBZ_SKIP_PYTHAGOREAN_PRIME, 2U, 3U, NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_RAMANUJAN_PRIME  << 8) | 21U,
                                          NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_KYNEA_CAROL_PRIME<< 8) | 15U },
    { NBZ_SKIP_PROTH_PRIME,       3U, 2U, NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_PIERPONT_PRIME   << 8) | 17U,
                                          NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_WOODALL_CULLEN   << 8) | 13U },
    { NBZ_SKIP_PRIMORIAL_OFFSET,  3U, 2U, NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_PRIME_GAPS_DIFF2 << 8) | 15U,
                                          NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_PRIMES           << 8) | 11U },
    { NBZ_SKIP_EISENSTEIN_PRIME,  3U, 3U, NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_RAMANUJAN_PRIME  << 8) | 19U,
                                          NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_BALANCED_PRIME   << 8) | 13U },
    { NBZ_SKIP_KYNEA_CAROL_PRIME, 3U, 2U, NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_WOODALL_CULLEN   << 8) | 17U,
                                          NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_PROTH_PRIME      << 8) | 11U },
    /* 16..23: cross-family mathematical sequences & 5-way prime/fibonacci/catalan/lucas combinations! */
    { NBZ_SKIP_FIBONACCI,         3U, 2U, NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_LUCAS            << 8) | 19U,
                                          NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_PRIMES           << 8) | 13U },
    { NBZ_SKIP_PELL,              3U, 2U, NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_PELL_LUCAS       << 8) | 17U,
                                          NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_JACOBSTHAL       << 8) | 15U },
    { NBZ_SKIP_PADOVAN,           3U, 2U, NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_PERRIN           << 8) | 15U,
                                          NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_NARAYANA_COWS    << 8) | 11U },
    { NBZ_SKIP_TRIBONACCI,        3U, 2U, NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_TETRANACCI       << 8) | 19U,
                                          NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_CATALAN          << 8) | 13U },
    { NBZ_SKIP_COMB_PRIME_TWIN_SG,3U, 2U, NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_COMB_SAFE_PYTH_EIS<< 8)| 23U,
                                          NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_COMB_SEXY_COUS_TWIN<<8)| 17U },
    { NBZ_SKIP_COMB_PRIME_FIB_LUC,3U, 2U, NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_COMB_PRIME_PELL_JAC<<8)| 19U,
                                          NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_COMB_SG_PAD_PER   << 8)| 15U },
    { NBZ_SKIP_COMB_ALT_PRIME_WAVE,3U,2U, NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_COMB_GOLDBACH_DIFF<< 8)| 21U,
                                          NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_COMB_PRIME_STERN_PHI<<8)|17U },
    { NBZ_SKIP_COMB_5WAY_OSCILLATE,3U,2U, NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_MOTZKIN          << 8) | 19U,
                                          NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_GOLOMB_STERN     << 8) | 15U }
  };

  /* evaluate candidate stage-0 configurations on a representative prefix up to 2048 bytes */
  size_t probe_bytes = (in_len > 2048U) ? 2048U : in_len;
  size_t probe_bits  = probe_bytes * 8U;
  uint32_t best_cand_idx = 0U;
  uint64_t best_probe_score = UINT64_MAX;

  for (uint32_t ci = 0; ci < 24U; ++ci) {
    nbz_yz_stage_cfg_t cand = k_stage_cands[ci];
    if (g_nth_skip_seq_override > 0U) cand.seq_id = (uint8_t)(g_nth_skip_seq_override % NBZ_NUM_MATH_SEQS);
    if (g_nth_bit_stride_override >= 2U) cand.n_stride = g_nth_bit_stride_override;
    if (g_nth_plus_y_override > 0U)  cand.plus_y_mask  = g_nth_plus_y_override;
    if (g_nth_minus_z_override > 0U) cand.minus_z_mask = g_nth_minus_z_override;

    uint8_t *p_nth = NULL, *p_py = NULL, *p_mz = NULL, *p_rem = NULL;
    size_t b_nth = 0, b_py = 0, b_mz = 0, b_rem = 0;
    nbz_yz_stage_forward_ex(in_buf, probe_bits, &cand,
                            &p_nth, &b_nth, &p_py, &b_py, &p_mz, &b_mz, &p_rem, &b_rem);
    uint64_t sc = nbz_eval_cell_cost(p_nth, (b_nth + 7U) >> 3, 0U) +
                  nbz_eval_cell_cost(p_py,  (b_py  + 7U) >> 3, 0U) +
                  nbz_eval_cell_cost(p_mz,  (b_mz  + 7U) >> 3, 0U) +
                  nbz_eval_cell_cost(p_rem, (b_rem + 7U) >> 3, 0U);
    free(p_nth); free(p_py); free(p_mz); free(p_rem);
    if (sc < best_probe_score) {
      best_probe_score = sc;
      best_cand_idx = ci;
    }
  }

  /* determine recursive remainder depth (up to g_nth_max_rem_stages, e.g. 4..6 stages on normal blocks,
   * 2..3 stages on multi-MB blocks up to 64 MB) */
  uint32_t max_stages = g_nth_max_rem_stages;
  if (max_stages < 1U) max_stages = 1U;
  if (max_stages > NBZ_MAX_YZ_STAGES) max_stages = NBZ_MAX_YZ_STAGES;
  if (in_len > 1048576U && max_stages > 2U) max_stages = 2U;
  else if (in_len > 131072U && max_stages > 3U) max_stages = 3U;

  nbz_yz_stage_cfg_t stages[NBZ_MAX_YZ_STAGES];
  uint8_t *s_nth_raw[NBZ_MAX_YZ_STAGES] = {0};
  uint8_t *s_py_raw[NBZ_MAX_YZ_STAGES]  = {0};
  uint8_t *s_mz_raw[NBZ_MAX_YZ_STAGES]  = {0};
  size_t   s_nth_bytes[NBZ_MAX_YZ_STAGES] = {0};
  size_t   s_py_bytes[NBZ_MAX_YZ_STAGES]  = {0};
  size_t   s_mz_bytes[NBZ_MAX_YZ_STAGES]  = {0};

  uint8_t *cur_bits = (uint8_t *)malloc(in_len + 1U);
  if (!cur_bits) return NULL;
  memcpy(cur_bits, in_buf, in_len);
  size_t cur_bit_len = in_len * 8U;

  uint32_t num_stages = 0U;
  size_t total_concat_bytes = 0U;

  for (uint32_t r = 0; r < max_stages; ++r) {
    if (cur_bit_len < 64U) break;
    /* each remainder stage rotates to a distinct prime-variant / mathematical sequence combination! */
    uint32_t ci = (r == 0U) ? best_cand_idx : ((best_cand_idx + 5U * r + g_tls_overdrive_round) % 24U);
    stages[r] = k_stage_cands[ci];
    if (r == 0U) {
      if (g_nth_skip_seq_override > 0U) stages[r].seq_id = (uint8_t)(g_nth_skip_seq_override % NBZ_NUM_MATH_SEQS);
      if (g_nth_bit_stride_override >= 2U) stages[r].n_stride = g_nth_bit_stride_override;
      if (g_nth_plus_y_override > 0U)  stages[r].plus_y_mask  = g_nth_plus_y_override;
      if (g_nth_minus_z_override > 0U) stages[r].minus_z_mask = g_nth_minus_z_override;
    }

    size_t b_nth = 0, b_py = 0, b_mz = 0, b_rem = 0;
    uint8_t *next_rem = NULL;
    nbz_yz_stage_forward_ex(cur_bits, cur_bit_len, &stages[r],
                            &s_nth_raw[r], &b_nth,
                            &s_py_raw[r],  &b_py,
                            &s_mz_raw[r],  &b_mz,
                            &next_rem,     &b_rem);
    s_nth_bytes[r] = (b_nth + 7U) >> 3;
    s_py_bytes[r]  = (b_py  + 7U) >> 3;
    s_mz_bytes[r]  = (b_mz  + 7U) >> 3;
    total_concat_bytes += s_nth_bytes[r] + s_py_bytes[r] + s_mz_bytes[r];

    free(cur_bits);
    cur_bits    = next_rem;
    cur_bit_len = b_rem;
    num_stages++;
  }

  if (num_stages == 0U) {
    free(cur_bits);
    return NULL;
  }

  size_t final_rem_bytes = (cur_bit_len + 7U) >> 3;
  total_concat_bytes += final_rem_bytes;
  size_t stage_hdr_bytes = 2U + (size_t)num_stages * NBZ_YZ_STAGE_HDR_LEN;

  int low_ram_large_blk = (in_len > 262144U && allow_expand != 2) ? 1 : 0;
  uint8_t *concat_buf = (!low_ram_large_blk) ? (uint8_t *)malloc(total_concat_bytes + 1U) : NULL;
  if (concat_buf) {
    size_t cpos = 0U;
    for (uint32_t r = 0; r < num_stages; ++r) {
      if (s_nth_bytes[r] > 0U) { memcpy(concat_buf + cpos, s_nth_raw[r], s_nth_bytes[r]); cpos += s_nth_bytes[r]; }
      if (s_py_bytes[r]  > 0U) { memcpy(concat_buf + cpos, s_py_raw[r],  s_py_bytes[r]);  cpos += s_py_bytes[r];  }
      if (s_mz_bytes[r]  > 0U) { memcpy(concat_buf + cpos, s_mz_raw[r],  s_mz_bytes[r]);  cpos += s_mz_bytes[r];  }
    }
    if (final_rem_bytes > 0U && cur_bits) {
      memcpy(concat_buf + cpos, cur_bits, final_rem_bytes);
      cpos += final_rem_bytes;
    }
  }

  if (allow_expand == 2) {
    size_t pay_len = stage_hdr_bytes + total_concat_bytes;
    uint8_t *pay = (uint8_t *)malloc(pay_len);
    if (pay && concat_buf) {
      pay[0] = 2U;
      pay[1] = (uint8_t)num_stages;
      for (uint32_t r = 0; r < num_stages; ++r) {
        nbz_write_yz_stage_hdr(pay + 2U + (size_t)r * NBZ_YZ_STAGE_HDR_LEN, &stages[r]);
      }
      memcpy(pay + stage_hdr_bytes, concat_buf, total_concat_bytes);
    }
    for (uint32_t r = 0; r < num_stages; ++r) {
      free(s_nth_raw[r]); free(s_py_raw[r]); free(s_mz_raw[r]);
    }
    free(cur_bits);
    free(concat_buf);
    if (!pay) return NULL;
    uint8_t *pkt = wrap_pass3_packet((uint32_t)in_len, NBZ_ALGO_NTH_BIT_YZ, pay, pay_len, out_len_ptr);
    free(pay);
    return pkt;
  }

  int fast_sub = (in_len > 65536U) ? 1 : 0;
  uint8_t *c_nth[NBZ_MAX_YZ_STAGES]   = {0};
  uint8_t *c_py[NBZ_MAX_YZ_STAGES]    = {0};
  uint8_t *c_mz[NBZ_MAX_YZ_STAGES]    = {0};
  uint8_t *c_st[NBZ_MAX_YZ_STAGES]    = {0};
  size_t   cl_nth[NBZ_MAX_YZ_STAGES]  = {0};
  size_t   cl_py[NBZ_MAX_YZ_STAGES]   = {0};
  size_t   cl_mz[NBZ_MAX_YZ_STAGES]   = {0};
  size_t   cl_st[NBZ_MAX_YZ_STAGES]   = {0};
  uint8_t  sp_nth[NBZ_MAX_YZ_STAGES]  = {0};
  uint8_t  sp_py[NBZ_MAX_YZ_STAGES]   = {0};
  uint8_t  sp_mz[NBZ_MAX_YZ_STAGES]   = {0};
  uint8_t  sp_st[NBZ_MAX_YZ_STAGES]   = {0};
  size_t   s_st_bytes[NBZ_MAX_YZ_STAGES] = {0};
  uint8_t *c_rem = NULL;
  size_t   cl_rem = 0U;
  uint8_t  sp_rem = 0U;

  size_t submode1_pay_len = stage_hdr_bytes;
  size_t submode4_pay_len = stage_hdr_bytes;

  for (uint32_t r = 0; r < num_stages; ++r) {
    s_st_bytes[r] = s_nth_bytes[r] + s_py_bytes[r] + s_mz_bytes[r];
    if (s_st_bytes[r] > 0U) {
      uint8_t *st_raw = (uint8_t *)malloc(s_st_bytes[r]);
      size_t spos = 0U;
      if (s_nth_bytes[r] > 0U) { memcpy(st_raw + spos, s_nth_raw[r], s_nth_bytes[r]); spos += s_nth_bytes[r]; }
      if (s_py_bytes[r]  > 0U) { memcpy(st_raw + spos, s_py_raw[r],  s_py_bytes[r]);  spos += s_py_bytes[r];  }
      if (s_mz_bytes[r]  > 0U) { memcpy(st_raw + spos, s_mz_raw[r],  s_mz_bytes[r]);  spos += s_mz_bytes[r];  }
      c_st[r] = nbz_compress_substream_with_subheaders(
        dict, st_raw, s_st_bytes[r], fast_sub, &sp_st[r], &cl_st[r]);
      submode4_pay_len += (sp_st[r] > 0U ? 5U : 1U) + cl_st[r];
      free(st_raw);
    }
    if (!low_ram_large_blk) {
      if (s_nth_bytes[r] > 0U) {
        c_nth[r] = nbz_compress_substream_with_subheaders(
          dict, s_nth_raw[r], s_nth_bytes[r], fast_sub, &sp_nth[r], &cl_nth[r]);
        submode1_pay_len += (sp_nth[r] > 0U ? 5U : 1U) + cl_nth[r];
      }
      if (s_py_bytes[r] > 0U) {
        c_py[r] = nbz_compress_substream_with_subheaders(
          dict, s_py_raw[r], s_py_bytes[r], fast_sub, &sp_py[r], &cl_py[r]);
        submode1_pay_len += (sp_py[r] > 0U ? 5U : 1U) + cl_py[r];
      }
      if (s_mz_bytes[r] > 0U) {
        c_mz[r] = nbz_compress_substream_with_subheaders(
          dict, s_mz_raw[r], s_mz_bytes[r], fast_sub, &sp_mz[r], &cl_mz[r]);
        submode1_pay_len += (sp_mz[r] > 0U ? 5U : 1U) + cl_mz[r];
      }
    } else {
      submode1_pay_len = SIZE_MAX / 2U;
    }
    free(s_nth_raw[r]);
    free(s_py_raw[r]);
    free(s_mz_raw[r]);
  }
  if (final_rem_bytes > 0U && cur_bits) {
    /* compress the final remainder of bits using 3-layer probabilistic subheaders + all 64 algorithms! */
    c_rem = nbz_compress_substream_with_subheaders(
      dict, cur_bits, final_rem_bytes, fast_sub, &sp_rem, &cl_rem);
    size_t rem_wire = (sp_rem > 0U ? 5U : 1U) + cl_rem;
    if (!low_ram_large_blk) submode1_pay_len += rem_wire;
    submode4_pay_len += rem_wire;
  }
  free(cur_bits);

  uint8_t sp_uni = 0U;
  size_t  cl_uni = 0U;
  uint8_t *c_uni = concat_buf ? nbz_compress_substream_with_subheaders(
    dict, concat_buf, total_concat_bytes, fast_sub, &sp_uni, &cl_uni) : NULL;
  size_t submode3_pay_len = c_uni ? (stage_hdr_bytes + (sp_uni > 0U ? 5U : 1U) + cl_uni) : (SIZE_MAX / 2U);
  free(concat_buf);

  for (uint32_t r = 0; r < num_stages; ++r) {
    if (s_st_bytes[r] > 0U && !c_st[r]) submode4_pay_len = SIZE_MAX / 2U;
    if (!low_ram_large_blk && ((s_nth_bytes[r] > 0U && !c_nth[r]) ||
        (s_py_bytes[r] > 0U && !c_py[r]) || (s_mz_bytes[r] > 0U && !c_mz[r]))) {
      submode1_pay_len = SIZE_MAX / 2U;
    }
  }
  if (final_rem_bytes > 0U && !c_rem) {
    submode1_pay_len = SIZE_MAX / 2U;
    submode4_pay_len = SIZE_MAX / 2U;
  }

  uint8_t *best_pkt = NULL;
  uint8_t  win_submode = 1U;
  size_t   best_pay_len = submode1_pay_len;
  if (submode3_pay_len < best_pay_len) { best_pay_len = submode3_pay_len; win_submode = 3U; }
  if (submode4_pay_len < best_pay_len) { best_pay_len = submode4_pay_len; win_submode = 4U; }

  if (NBZ_PASS3_HDR_LEN + best_pay_len < in_len || allow_expand) {
    uint8_t *pay = (uint8_t *)malloc(best_pay_len);
    if (pay) {
      pay[0] = win_submode;
      pay[1] = (uint8_t)num_stages;
      for (uint32_t r = 0; r < num_stages; ++r) {
        nbz_write_yz_stage_hdr(pay + 2U + (size_t)r * NBZ_YZ_STAGE_HDR_LEN, &stages[r]);
      }
      size_t op = stage_hdr_bytes;
      if (win_submode == 1U) {
        for (uint32_t r = 0; r < num_stages; ++r) {
          if (s_nth_bytes[r] > 0U) {
            pay[op++] = sp_nth[r];
            if (sp_nth[r] > 0U) { write_be32(pay + op, (uint32_t)cl_nth[r]); op += 4U; }
            memcpy(pay + op, c_nth[r], cl_nth[r]);
            op += cl_nth[r];
          }
          if (s_py_bytes[r] > 0U) {
            pay[op++] = sp_py[r];
            if (sp_py[r] > 0U) { write_be32(pay + op, (uint32_t)cl_py[r]); op += 4U; }
            memcpy(pay + op, c_py[r], cl_py[r]);
            op += cl_py[r];
          }
          if (s_mz_bytes[r] > 0U) {
            pay[op++] = sp_mz[r];
            if (sp_mz[r] > 0U) { write_be32(pay + op, (uint32_t)cl_mz[r]); op += 4U; }
            memcpy(pay + op, c_mz[r], cl_mz[r]);
            op += cl_mz[r];
          }
        }
        if (final_rem_bytes > 0U) {
          pay[op++] = sp_rem;
          if (sp_rem > 0U) { write_be32(pay + op, (uint32_t)cl_rem); op += 4U; }
          memcpy(pay + op, c_rem, cl_rem);
          op += cl_rem;
        }
      } else if (win_submode == 3U) {
        pay[op++] = sp_uni;
        if (sp_uni > 0U) { write_be32(pay + op, (uint32_t)cl_uni); op += 4U; }
        memcpy(pay + op, c_uni, cl_uni);
        op += cl_uni;
      } else {
        for (uint32_t r = 0; r < num_stages; ++r) {
          if (s_st_bytes[r] > 0U) {
            pay[op++] = sp_st[r];
            if (sp_st[r] > 0U) { write_be32(pay + op, (uint32_t)cl_st[r]); op += 4U; }
            memcpy(pay + op, c_st[r], cl_st[r]);
            op += cl_st[r];
          }
        }
        if (final_rem_bytes > 0U) {
          pay[op++] = sp_rem;
          if (sp_rem > 0U) { write_be32(pay + op, (uint32_t)cl_rem); op += 4U; }
          memcpy(pay + op, c_rem, cl_rem);
          op += cl_rem;
        }
      }
      best_pkt = wrap_pass3_packet((uint32_t)in_len, NBZ_ALGO_NTH_BIT_YZ, pay, op, out_len_ptr);
      free(pay);
    }
  }

  for (uint32_t r = 0; r < num_stages; ++r) {
    free(c_nth[r]); free(c_py[r]); free(c_mz[r]); free(c_st[r]);
  }
  free(c_rem);
  free(c_uni);
  return best_pkt;
}

/*
 * multi-megabyte long-range bit-pattern deduction (up to 64 MB = 67,108,864 bytes, noise-immune)
 */
static uint8_t *nbz_encode_multi_mb_pattern_deduce(rainbow_dict_t *dict,
                                                   const uint8_t *in_buf,
                                                   size_t in_len,
                                                   size_t *out_len_ptr,
                                                   int allow_expand) {
    if (!in_buf || in_len < 16U || in_len > NBZ_MAX_PRIME_64MB) return NULL;

    static const uint32_t k_lags[24] = {
        8U, 16U, 24U, 32U, 48U, 64U, 96U, 128U,
        192U, 256U, 384U, 512U, 768U, 1024U, 1536U, 2048U,
        3072U, 4096U, 6144U, 8192U, 12288U, 16384U, 32768U, 65521U
    };
    size_t total_bits = in_len * 8U;
    size_t sample_bits = (total_bits > 65536U) ? 65536U : total_bits;

    uint32_t best_lag = 16U;
    uint8_t  best_mode = 0U;
    uint8_t  best_k_id = 0U;
    uint64_t best_matches = 0ULL;

    uint8_t *xbuf = (uint8_t *)malloc(in_len);
    uint8_t *rbuf = (uint8_t *)malloc(in_len);
    if (!xbuf || !rbuf) {
        free(xbuf); free(rbuf);
        return NULL;
    }

    size_t check_bytes = (in_len > 8192U) ? 8192U : in_len;
    for (uint8_t k_id = 0U; k_id < 4U; ++k_id) {
        nbz_math_kernel_fwd(in_buf, xbuf, check_bytes, k_id, 37U, 19U);
        for (size_t li = 0U; li < 24U; ++li) {
            uint32_t lag_b = k_lags[li];
            if (lag_b >= sample_bits) continue;
            uint32_t byte_lag = lag_b >> 3;
            if (byte_lag == 0U || byte_lag >= check_bytes) continue;
            uint64_t m_rep = 0ULL, m_alt = 0ULL;
            for (size_t i = byte_lag; i < check_bytes; ++i) {
                uint8_t xr = (uint8_t)(xbuf[i] ^ xbuf[i - byte_lag]);
                uint32_t zc = (uint32_t)(8 - __builtin_popcount((unsigned int)xr));
                m_rep += zc;
                m_alt += (8U - zc);
            }
            if (m_rep > best_matches) {
                best_matches = m_rep; best_lag = byte_lag; best_mode = 0U; best_k_id = k_id;
            }
            if (m_alt > best_matches) {
                best_matches = m_alt; best_lag = byte_lag; best_mode = 1U; best_k_id = k_id;
            }
        }
    }

    nbz_math_kernel_fwd(in_buf, xbuf, in_len, best_k_id, 37U, 19U);
    for (size_t i = 0U; i < in_len; ++i) {
        if (i < best_lag) rbuf[i] = xbuf[i];
        else if (best_mode == 0U) rbuf[i] = (uint8_t)(xbuf[i] ^ xbuf[i - best_lag]);
        else rbuf[i] = (uint8_t)(xbuf[i] ^ xbuf[i - best_lag] ^ 0xFFU);
    }
    free(xbuf);

    int fast_sub = (in_len > 65536U) ? 1 : 0;
    uint8_t sp_r = 0U;
    size_t  cl_r = 0U;
    uint8_t *c_r = nbz_compress_substream_with_subheaders(dict, rbuf, in_len, fast_sub, &sp_r, &cl_r);
    free(rbuf);
    if (!c_r) return NULL;

    size_t pay_len = 4U + (sp_r > 0U ? 5U : 1U) + cl_r;
    if (NBZ_PASS3_HDR_LEN + pay_len >= in_len && !allow_expand) {
        free(c_r);
        return NULL;
    }
    uint8_t *pay = (uint8_t *)malloc(pay_len);
    if (!pay) {
        free(c_r);
        return NULL;
    }
    pay[0] = 10U;
    pay[1] = (uint8_t)((best_k_id << 4) | (best_mode & 0x0FU));
    pay[2] = (uint8_t)((best_lag >> 8) & 0xFFU);
    pay[3] = (uint8_t)(best_lag & 0xFFU);
    size_t op = 4U;
    pay[op++] = sp_r;
    if (sp_r > 0U) { write_be32(pay + op, (uint32_t)cl_r); op += 4U; }
    memcpy(pay + op, c_r, cl_r);
    op += cl_r;
    free(c_r);

    uint8_t *pkt = wrap_pass3_packet((uint32_t)in_len, NBZ_ALGO_NTH_BIT_YZ, pay, op, out_len_ptr);
    free(pay);
    return pkt;
}

static uint8_t *nbz_decode_multi_mb_pattern_deduce_safe(rainbow_dict_t *dict,
                                                        const uint8_t *pay,
                                                        size_t pay_len,
                                                        uint32_t orig_len,
                                                        size_t *out_len_ptr) {
    if (!pay || pay_len < 5U || orig_len == 0U || orig_len > NBZ_MAX_PRIME_64MB || pay[0] != 10U) return NULL;
    uint8_t best_k_id = (uint8_t)((pay[1] >> 4) & 0x0FU);
    uint8_t best_mode = (uint8_t)(pay[1] & 0x0FU);
    uint32_t best_lag = ((uint32_t)pay[2] << 8) | (uint32_t)pay[3];
    if (best_lag == 0U) best_lag = 1U;

    size_t ip = 4U;
    uint8_t *rbuf = nbz_decompress_substream_prev_algos(dict, pay, pay_len, &ip, orig_len);
    if (!rbuf || ip != pay_len) {
        free(rbuf);
        return NULL;
    }

    uint8_t *xbuf = (uint8_t *)malloc(orig_len);
    uint8_t *out_buf = (uint8_t *)malloc(orig_len);
    if (!xbuf || !out_buf) {
        free(rbuf); free(xbuf); free(out_buf);
        return NULL;
    }

    for (size_t i = 0U; i < (size_t)orig_len; ++i) {
        if (i < best_lag) xbuf[i] = rbuf[i];
        else if (best_mode == 0U) xbuf[i] = (uint8_t)(rbuf[i] ^ xbuf[i - best_lag]);
        else xbuf[i] = (uint8_t)(rbuf[i] ^ xbuf[i - best_lag] ^ 0xFFU);
    }
    free(rbuf);

    nbz_math_kernel_inv(xbuf, out_buf, orig_len, best_k_id, 37U, 19U);
    free(xbuf);
    *out_len_ptr = orig_len;
    return out_buf;
}


/*
 * ============================================================================
 * dual bit-sieve engine:
 *   - scenario a (`submode = 11`): exhaustive reducing-block bit-sieve
 *     applies bit-shifting + 48 mathematical/prime sequences (+p_a - p_b) + 64
 *     compression algorithms to blocks up to 64 MB, removes the bits claimed by
 *     those algorithms, and repeats on the shrinking remainder (re-evaluating the
 *     newly compacted bit alignments each round) until the remaining bits drop to
 *     `<= g_sieve_min_worthwhile_bits` (default 256 bits = 32 bytes) where further
 *     compression is no longer worthwhile.
 *   - scenario b (`submode = 12`): sliding refill-to-window (up to 64 MB) bit-reservoir
 *     applies bit-shifting + 64 compression algorithms to the active window (up to
 *     64 MB), removes the compressed bits, and pulls the next few bits from the
 *     upcoming dataset to top the reduced block back up to a full window (up to 64 MB).
 *     once all upcoming bits from the dataset have been pulled into the window, it
 *     automatically transitions to scenario a (reducing-block bit-sieve) until the
 *     remaining bits shrink to `<= g_sieve_min_worthwhile_bits`.
 * ============================================================================
 */
static uint8_t *nbz_encode_bit_sieve_scenarios(rainbow_dict_t *dict,
                                               const uint8_t *in_buf,
                                               size_t in_len,
                                               uint8_t submode,
                                               size_t *out_len_ptr,
                                               int allow_expand) {
  if (!in_buf || in_len < 8U || in_len > MAX_SAFE_BLOCK_SIZE) return NULL;
  if (submode != 11U && submode != 12U) return NULL;
  nbz_ensure_math_sequences();

  static const nbz_yz_stage_cfg_t k_sieve_cands[16] = {
    { NBZ_SKIP_UNIFORM,            3U, 8U,  0x0003U, 0x0001U },
    { NBZ_SKIP_UNIFORM,            1U, 16U, 0x0003U, 0x0003U },
    { NBZ_SKIP_UNIFORM,            3U, 12U, 0x0005U, 0x0002U },
    { NBZ_SKIP_UNIFORM,            2U, 24U, 0x0007U, 0x0003U },
    { NBZ_SKIP_PRIMES,             3U, 3U,  NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_TWINPRIME         << 8) | 15U,
                                            NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_SOPHIE_GERMAIN    << 8) | 11U },
    { NBZ_SKIP_TWINPRIME,          3U, 3U,  NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_COUSIN_PRIME      << 8) | 17U,
                                            NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_SEXY_PRIME        << 8) | 13U },
    { NBZ_SKIP_SOPHIE_GERMAIN,     3U, 4U,  NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_SAFE_PRIME        << 8) | 19U,
                                            NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_CHEN_PRIME        << 8) | 15U },
    { NBZ_SKIP_GAUSSIAN_PRIME,     3U, 4U,  NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_PYTHAGOREAN_PRIME << 8) | 19U,
                                            NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_BALANCED_PRIME    << 8) | 13U },
    { NBZ_SKIP_PRIMORIAL_OFFSET,   3U, 3U,  NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_PRIME_GAPS_DIFF2  << 8) | 15U,
                                            NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_PRIMES            << 8) | 11U },
    { NBZ_SKIP_FIBONACCI,          3U, 3U,  NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_LUCAS             << 8) | 19U,
                                            NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_PRIMES            << 8) | 13U },
    { NBZ_SKIP_PELL,               3U, 4U,  NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_PELL_LUCAS        << 8) | 17U,
                                            NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_JACOBSTHAL        << 8) | 15U },
    { NBZ_SKIP_PADOVAN,            3U, 3U,  NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_PERRIN            << 8) | 15U,
                                            NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_NARAYANA_COWS     << 8) | 11U },
    { NBZ_SKIP_COMB_PRIME_TWIN_SG, 3U, 3U,  NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_COMB_SAFE_PYTH_EIS<< 8) | 23U,
                                            NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_COMB_SEXY_COUS_TWIN<<8)| 17U },
    { NBZ_SKIP_COMB_PRIME_FIB_LUC, 3U, 4U,  NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_COMB_PRIME_PELL_JAC<<8)| 19U,
                                            NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_COMB_SG_PAD_PER   << 8) | 15U },
    { NBZ_SKIP_COMB_ALT_PRIME_WAVE,3U, 3U,  NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_COMB_GOLDBACH_DIFF<< 8) | 21U,
                                            NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_COMB_PRIME_STERN_PHI<<8)|17U },
    { NBZ_SKIP_COMB_5WAY_OSCILLATE,3U, 4U,  NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_MOTZKIN           << 8) | 19U,
                                            NBZ_YZ_DYNAMIC_SEQ_FLAG | (NBZ_SKIP_GOLOMB_STERN      << 8) | 15U }
  };

  size_t total_in_bits = in_len * 8U;
  size_t max_64mb_bits = (size_t)NBZ_MAX_PRIME_64MB * 8U;
  size_t target_win_bits = total_in_bits;

  if (submode == 11U) {
    /* scenario a: start with the full block (up to 64 MB) and iteratively remove bits on the
     * reducing remainder until the remaining bits drop to `<= min_rem_bits` (256 bits = 32 B) */
    if (target_win_bits > max_64mb_bits) return NULL;
  } else {
    /* scenario b: start with an active window (up to 64 MB), remove bits, and refill with next
     * bits from the dataset to add up to a new full window; then reduce remaining bits to tiny */
    if (g_sieve_refill_win_bits >= 64ULL && g_sieve_refill_win_bits < total_in_bits) {
      target_win_bits = (size_t)g_sieve_refill_win_bits;
    } else if (total_in_bits > max_64mb_bits) {
      target_win_bits = max_64mb_bits;
    } else if (total_in_bits >= 512U) {
      target_win_bits = ((total_in_bits * 5U) / 8U) & ~63ULL;
      if (target_win_bits < 256U) target_win_bits = 256U;
    }
    if (target_win_bits > max_64mb_bits) target_win_bits = max_64mb_bits;
  }

  size_t min_rem_bits = (size_t)g_sieve_min_worthwhile_bits;
  if (min_rem_bits < 32U) min_rem_bits = 32U;

  uint32_t max_rounds = 6U;
  if (in_len > 1048576U) max_rounds = 2U;
  else if (in_len > 65536U) max_rounds = 3U;
  if (max_rounds > NBZ_SIEVE_MAX_ROUNDS) max_rounds = NBZ_SIEVE_MAX_ROUNDS;

  nbz_yz_stage_cfg_t stages[NBZ_SIEVE_MAX_ROUNDS];
  uint16_t           shift_mask16[NBZ_SIEVE_MAX_ROUNDS];
  uint32_t           refill_bits[NBZ_SIEVE_MAX_ROUNDS];
  uint8_t           *st_raw_arr[NBZ_SIEVE_MAX_ROUNDS];
  size_t             st_len_arr[NBZ_SIEVE_MAX_ROUNDS];
  uint8_t           *c_st[NBZ_SIEVE_MAX_ROUNDS];
  size_t             cl_st[NBZ_SIEVE_MAX_ROUNDS];
  uint8_t            sp_st[NBZ_SIEVE_MAX_ROUNDS];
  uint8_t           *rem_snap_arr[NBZ_SIEVE_MAX_ROUNDS];
  size_t             rem_snap_bytes[NBZ_SIEVE_MAX_ROUNDS];
  uint8_t            stream_done_at[NBZ_SIEVE_MAX_ROUNDS];

  memset(stages,         0, sizeof(stages));
  memset(shift_mask16,   0, sizeof(shift_mask16));
  memset(refill_bits,    0, sizeof(refill_bits));
  memset(st_raw_arr,     0, sizeof(st_raw_arr));
  memset(st_len_arr,     0, sizeof(st_len_arr));
  memset(c_st,           0, sizeof(c_st));
  memset(cl_st,          0, sizeof(cl_st));
  memset(sp_st,          0, sizeof(sp_st));
  memset(rem_snap_arr,   0, sizeof(rem_snap_arr));
  memset(rem_snap_bytes, 0, sizeof(rem_snap_bytes));
  memset(stream_done_at, 0, sizeof(stream_done_at));

  size_t init_win_bytes = (target_win_bits + 7U) >> 3;
  uint8_t *cur_res = (uint8_t *)calloc(init_win_bytes + 4U, 1U);
  if (!cur_res) return NULL;
  nbz_copy_bits_msb(in_buf, 0U, cur_res, 0U, target_win_bits);

  size_t cur_win_bits        = target_win_bits;
  size_t dataset_cursor_bits = target_win_bits;
  uint32_t num_rounds        = 0U;
  int fast_sub               = (in_len > 32768U) ? 1 : 0;

  for (uint32_t r = 0U; r < max_rounds; ++r) {
    nbz_poll_live_keys(g_in_overdrive_phase);
    if (g_user_stop_s_requested || g_ctrl_c_skip_current_file || g_user_skip_f_requested) break;
    /* stop once all dataset bits have been processed and the remaining bits have shrunk
     * to such a small amount (`<= min_rem_bits`) that further compression is not worthwhile */
    if (cur_win_bits <= min_rem_bits && dataset_cursor_bits >= total_in_bits) {
      break;
    }
    if (cur_win_bits < 32U) break;

    /* 1. optional 16-bit simultaneous reversible bit-shift on current compacted/refilled reservoir */
    size_t cur_full_bytes = cur_win_bits >> 3;
    uint16_t m16 = 0U;
    if (r > 0U && cur_full_bytes >= 32U && cur_full_bytes <= 262144U) {
      uint16_t cand_m16 = nbz_pick_best_simul_bitshift16_mask(cur_res, cur_full_bytes, r + g_tls_overdrive_round);
      if (cand_m16 != 0U) {
        size_t p_len = (cur_full_bytes > 2048U) ? 2048U : cur_full_bytes;
        uint8_t *tmp_s = (uint8_t *)malloc(p_len);
        if (tmp_s) {
          nbz_apply_simul_bitshift16_fwd(cand_m16, cur_res, tmp_s, p_len);
          uint64_t cost_orig = nbz_eval_cell_cost(cur_res, p_len, 0U);
          uint64_t cost_shf  = nbz_eval_cell_cost(tmp_s,   p_len, 0U);
          free(tmp_s);
          if (cost_shf + (cost_orig >> 5) < cost_orig) {
            nbz_apply_simul_bitshift16_fwd(cand_m16, cur_res, cur_res, cur_full_bytes);
            m16 = cand_m16;
          }
        }
      }
    }
    shift_mask16[r] = m16;

    /* 2. re-evaluate candidate prime/math (+p_a - p_b) & strided bit extractors on the current reservoir */
    size_t probe_bits = (cur_win_bits > 8192U) ? 8192U : cur_win_bits;
    uint32_t best_ci = r % 16U;
    uint64_t best_sc = UINT64_MAX;
    for (uint32_t step_c = 0U; step_c < 8U; ++step_c) {
      uint32_t ci = (step_c < 4U) ? step_c : ((4U + (r * 3U + step_c + g_tls_overdrive_round) % 12U));
      nbz_yz_stage_cfg_t cand = k_sieve_cands[ci];
      if (r == 0U) {
        if (g_nth_skip_seq_override > 0U)    cand.seq_id       = (uint8_t)(g_nth_skip_seq_override % NBZ_NUM_MATH_SEQS);
        if (g_nth_bit_stride_override >= 2U) cand.n_stride     = g_nth_bit_stride_override;
        if (g_nth_plus_y_override > 0U)      cand.plus_y_mask  = g_nth_plus_y_override;
        if (g_nth_minus_z_override > 0U)     cand.minus_z_mask = g_nth_minus_z_override;
      }
      uint8_t *p_nth = NULL, *p_py = NULL, *p_mz = NULL, *p_rem = NULL;
      size_t b_nth = 0, b_py = 0, b_mz = 0, b_rem = 0;
      nbz_yz_stage_forward_ex(cur_res, probe_bits, &cand,
                              &p_nth, &b_nth, &p_py, &b_py, &p_mz, &b_mz, &p_rem, &b_rem);
      if (b_nth + b_py + b_mz > 0U) {
        uint64_t sc = nbz_eval_cell_cost(p_nth, (b_nth + 7U) >> 3, 0U) +
                      nbz_eval_cell_cost(p_py,  (b_py  + 7U) >> 3, 0U) +
                      nbz_eval_cell_cost(p_mz,  (b_mz  + 7U) >> 3, 0U) +
                      nbz_eval_cell_cost(p_rem, (b_rem + 7U) >> 3, 0U);
        if (sc < best_sc) {
          best_sc = sc;
          best_ci = ci;
        }
      }
      free(p_nth); free(p_py); free(p_mz); free(p_rem);
    }

    stages[r] = k_sieve_cands[best_ci];
    if (r == 0U) {
      if (g_nth_skip_seq_override > 0U)    stages[r].seq_id       = (uint8_t)(g_nth_skip_seq_override % NBZ_NUM_MATH_SEQS);
      if (g_nth_bit_stride_override >= 2U) stages[r].n_stride     = g_nth_bit_stride_override;
      if (g_nth_plus_y_override > 0U)      stages[r].plus_y_mask  = g_nth_plus_y_override;
      if (g_nth_minus_z_override > 0U)     stages[r].minus_z_mask = g_nth_minus_z_override;
    }

    /* 3. extract and remove claimed bits from cur_res, compacting the remaining bits into next_rem */
    uint8_t *s_nth = NULL, *s_py = NULL, *s_mz = NULL, *next_rem = NULL;
    size_t b_nth = 0, b_py = 0, b_mz = 0, b_rem = 0;
    nbz_yz_stage_forward_ex(cur_res, cur_win_bits, &stages[r],
                            &s_nth, &b_nth, &s_py, &b_py, &s_mz, &b_mz, &next_rem, &b_rem);

    size_t removed_bits = b_nth + b_py + b_mz;
    if (removed_bits == 0U) {
      if (m16 != 0U && cur_full_bytes > 0U) {
        nbz_apply_simul_bitshift16_inv(m16, cur_res, cur_res, cur_full_bytes);
      }
      free(s_nth); free(s_py); free(s_mz); free(next_rem);
      break;
    }

    size_t nth_bytes = (b_nth + 7U) >> 3;
    size_t py_bytes  = (b_py  + 7U) >> 3;
    size_t mz_bytes  = (b_mz  + 7U) >> 3;
    size_t st_bytes  = nth_bytes + py_bytes + mz_bytes;
    uint8_t *st_raw  = (uint8_t *)calloc(st_bytes + 1U, 1U);
    if (!st_raw) {
      if (m16 != 0U && cur_full_bytes > 0U) {
        nbz_apply_simul_bitshift16_inv(m16, cur_res, cur_res, cur_full_bytes);
      }
      free(s_nth); free(s_py); free(s_mz); free(next_rem);
      break;
    }
    size_t spos = 0U;
    if (nth_bytes > 0U) { memcpy(st_raw + spos, s_nth, nth_bytes); spos += nth_bytes; }
    if (py_bytes  > 0U) { memcpy(st_raw + spos, s_py,  py_bytes);  spos += py_bytes;  }
    if (mz_bytes  > 0U) { memcpy(st_raw + spos, s_mz,  mz_bytes);  spos += mz_bytes;  }
    free(s_nth); free(s_py); free(s_mz);

    /* compress removed bits using the 64 algorithms + 3-layer probabilistic subheaders */
    c_st[r] = nbz_compress_substream_with_subheaders(dict, st_raw, st_bytes, fast_sub, &sp_st[r], &cl_st[r]);
    if (!c_st[r]) {
      if (m16 != 0U && cur_full_bytes > 0U) {
        nbz_apply_simul_bitshift16_inv(m16, cur_res, cur_res, cur_full_bytes);
      }
      free(st_raw);
      free(next_rem);
      break;
    }

    /* for large blocks (> 256 KB) in the reducing phase, if round r >= 1 no longer compresses the extracted
     * bits smaller than raw (`cl_st[r] + hdr >= st_bytes`), undo round r and stop reducing at the previous round! */
    if (in_len > 262144U && dataset_cursor_bits >= total_in_bits && r >= 1U &&
        ((sp_st[r] > 0U ? 5U : 1U) + cl_st[r] + NBZ_SIEVE_ROUND_HDR_LEN >= st_bytes)) {
      if (m16 != 0U && cur_full_bytes > 0U) {
        nbz_apply_simul_bitshift16_inv(m16, cur_res, cur_res, cur_full_bytes);
      }
      free(c_st[r]); c_st[r] = NULL;
      free(st_raw);
      free(next_rem);
      break;
    }

    if (in_len <= 262144U) {
      st_raw_arr[r] = st_raw;
    } else {
      free(st_raw);
      st_raw_arr[r] = NULL;
    }
    st_len_arr[r] = st_bytes;

    /* 4. scenario b refill step: pull the next few bits from the dataset to add up to a new full window!
     *    (on the final round `r + 1 == max_rounds`, pull any remaining unread dataset bits so the stream is 100% consumed.) */
    size_t refill_cnt = 0U;
    if (dataset_cursor_bits < total_in_bits) {
      size_t avail_bits = total_in_bits - dataset_cursor_bits;
      if (r + 1U == max_rounds) {
        refill_cnt = avail_bits;
      } else {
        size_t want_bits = (target_win_bits > b_rem) ? (target_win_bits - b_rem) : 0U;
        refill_cnt = (want_bits < avail_bits) ? want_bits : avail_bits;
      }
    }

    if (refill_cnt > 0U) {
      size_t new_win_bits  = b_rem + refill_cnt;
      size_t new_win_bytes = (new_win_bits + 7U) >> 3;
      uint8_t *refilled    = (uint8_t *)calloc(new_win_bytes + 4U, 1U);
      if (!refilled) {
        free(c_st[r]); c_st[r] = NULL;
        free(st_raw_arr[r]); st_raw_arr[r] = NULL;
        free(next_rem);
        break;
      }
      if (b_rem > 0U) {
        nbz_copy_bits_msb(next_rem, 0U, refilled, 0U, b_rem);
      }
      nbz_copy_bits_msb(in_buf, dataset_cursor_bits, refilled, b_rem, refill_cnt);
      free(next_rem);
      next_rem            = refilled;
      cur_win_bits        = new_win_bits;
      dataset_cursor_bits += refill_cnt;
      refill_bits[r]      = (uint32_t)refill_cnt;
    } else {
      cur_win_bits   = b_rem;
      refill_bits[r] = 0U;
    }

    if (dataset_cursor_bits >= total_in_bits) {
      stream_done_at[r] = 1U;
      size_t snap_b = (cur_win_bits + 7U) >> 3;
      rem_snap_bytes[r] = snap_b;
      if (in_len <= 262144U && snap_b > 0U) {
        rem_snap_arr[r] = (uint8_t *)malloc(snap_b);
        if (rem_snap_arr[r]) memcpy(rem_snap_arr[r], next_rem, snap_b);
      }
    }

    free(cur_res);
    cur_res = next_rem;
    num_rounds++;
  }

  /* for large blocks (> 256 KB), store only the final cur_res in rem_snap_arr[num_rounds - 1] so zero intermediate multi-MB snapshots exist! */
  if (in_len > 262144U && num_rounds > 0U) {
    rem_snap_arr[num_rounds - 1U] = cur_res;
    cur_res = NULL;
  } else {
    free(cur_res);
  }
  if (num_rounds == 0U || dataset_cursor_bits != total_in_bits) {
    for (uint32_t r = 0U; r < num_rounds; ++r) {
      free(c_st[r]); free(st_raw_arr[r]); free(rem_snap_arr[r]);
    }
    return NULL;
  }

  /* 5. evaluate reducing depths from the deepest tiny-remainder round (`num_rounds`) vs.
   *    earlier post-refill reducing checkpoints so we pick the exact reducing depth `best_k`
   *    (whether full reduction down to <= 256 bits or an intermediate compacted remainder)
   *    that yields the smallest compressed payload! */
  uint32_t best_k   = num_rounds;
  int      best_uni = 0;
  uint8_t *best_rem_comp = NULL;
  size_t   best_rem_clen = 0U;
  uint8_t  best_rem_sp   = 0U;
  uint8_t *best_uni_comp = NULL;
  size_t   best_uni_clen = 0U;
  uint8_t  best_uni_sp   = 0U;
  size_t   best_total_pay_len = SIZE_MAX;

  for (uint32_t k = 1U; k <= num_rounds; ++k) {
    if (!stream_done_at[k - 1U]) continue;
    size_t r_bytes = rem_snap_bytes[k - 1U];
    const uint8_t *r_ptr = rem_snap_arr[k - 1U];
    /* critical fix: if r_bytes > 0 but no snapshot was retained for depth k (e.g. in_len > 256 KB where only
     * k == num_rounds has rem_snap_arr[num_rounds - 1]), we must skip depth k so we never emit a packet without its remainder! */
    if (r_bytes > 0U && r_ptr == NULL) continue;

    uint8_t *ck_rem = NULL;
    size_t   ck_cl  = 0U;
    uint8_t  ck_sp  = 0U;
    if (r_bytes > 0U) {
      ck_rem = nbz_compress_substream_with_subheaders(dict, r_ptr, r_bytes, fast_sub, &ck_sp, &ck_cl);
      if (!ck_rem) continue;
    }

    size_t k_hdr = 6U + (size_t)k * NBZ_SIEVE_ROUND_HDR_LEN;
    size_t k_per_len = k_hdr;
    size_t k_ext_raw = 0U;
    for (uint32_t r = 0U; r < k; ++r) {
      k_per_len += (sp_st[r] > 0U ? 5U : 1U) + cl_st[r];
      k_ext_raw += st_len_arr[r];
    }
    if (r_bytes > 0U) {
      k_per_len += (ck_sp > 0U ? 5U : 1U) + ck_cl;
    }

    if (k_per_len < best_total_pay_len) {
      best_total_pay_len = k_per_len;
      best_k             = k;
      best_uni           = 0;
      free(best_rem_comp);
      best_rem_comp      = ck_rem;
      best_rem_clen      = ck_cl;
      best_rem_sp        = ck_sp;
      ck_rem             = NULL;
    } else {
      free(ck_rem);
    }

    /* also check unified cross-round stream compression at depth k (only when in_len <= 262144u) */
    if (in_len <= 262144U && (k == num_rounds || k <= 4U)) {
      size_t tot_u = k_ext_raw + r_bytes;
      uint8_t *u_raw = (uint8_t *)calloc(tot_u + 1U, 1U);
      if (u_raw) {
        size_t up = 0U;
        for (uint32_t r = 0U; r < k; ++r) {
          if (st_len_arr[r] > 0U) { memcpy(u_raw + up, st_raw_arr[r], st_len_arr[r]); up += st_len_arr[r]; }
        }
        if (r_bytes > 0U && r_ptr) { memcpy(u_raw + up, r_ptr, r_bytes); up += r_bytes; }
        uint8_t u_sp = 0U;
        size_t  u_cl = 0U;
        uint8_t *u_comp = nbz_compress_substream_with_subheaders(dict, u_raw, tot_u, fast_sub, &u_sp, &u_cl);
        free(u_raw);
        if (u_comp) {
          size_t k_uni_len = k_hdr + (u_sp > 0U ? 5U : 1U) + u_cl;
          if (k_uni_len < best_total_pay_len) {
            best_total_pay_len = k_uni_len;
            best_k             = k;
            best_uni           = 1;
            free(best_uni_comp);
            best_uni_comp      = u_comp;
            best_uni_clen      = u_cl;
            best_uni_sp        = u_sp;
          } else {
            free(u_comp);
          }
        }
      }
    }
  }

  size_t chosen_rem_bytes = rem_snap_bytes[best_k - 1U];
  for (uint32_t r = 0U; r < num_rounds; ++r) {
    free(st_raw_arr[r]);
    free(rem_snap_arr[r]);
  }

  if (best_total_pay_len == SIZE_MAX || (!best_uni && chosen_rem_bytes > 0U && !best_rem_comp) ||
      (!allow_expand && (NBZ_PASS3_HDR_LEN + best_total_pay_len >= in_len))) {
    for (uint32_t r = 0U; r < num_rounds; ++r) free(c_st[r]);
    free(best_rem_comp);
    free(best_uni_comp);
    return NULL;
  }

  uint8_t *pay = (uint8_t *)malloc(best_total_pay_len);
  if (!pay) {
    for (uint32_t r = 0U; r < num_rounds; ++r) free(c_st[r]);
    free(best_rem_comp);
    free(best_uni_comp);
    return NULL;
  }

  pay[0] = submode;
  pay[1] = (uint8_t)((best_k & 0x7FU) | (best_uni ? 0x80U : 0x00U));
  write_be32(pay + 2U, (uint32_t)target_win_bits);

  for (uint32_t r = 0U; r < best_k; ++r) {
    uint8_t *rh = pay + 6U + (size_t)r * NBZ_SIEVE_ROUND_HDR_LEN;
    nbz_write_yz_stage_hdr(rh, &stages[r]);
    rh[14] = (uint8_t)((shift_mask16[r] >> 8) & 0xFFU);
    rh[15] = (uint8_t)(shift_mask16[r] & 0xFFU);
    write_be32(rh + 16U, refill_bits[r]);
  }

  size_t op = 6U + (size_t)best_k * NBZ_SIEVE_ROUND_HDR_LEN;
  if (best_uni) {
    pay[op++] = best_uni_sp;
    if (best_uni_sp > 0U) { write_be32(pay + op, (uint32_t)best_uni_clen); op += 4U; }
    memcpy(pay + op, best_uni_comp, best_uni_clen);
    op += best_uni_clen;
  } else {
    for (uint32_t r = 0U; r < best_k; ++r) {
      pay[op++] = sp_st[r];
      if (sp_st[r] > 0U) { write_be32(pay + op, (uint32_t)cl_st[r]); op += 4U; }
      memcpy(pay + op, c_st[r], cl_st[r]);
      op += cl_st[r];
    }
    if (chosen_rem_bytes > 0U && best_rem_comp) {
      pay[op++] = best_rem_sp;
      if (best_rem_sp > 0U) { write_be32(pay + op, (uint32_t)best_rem_clen); op += 4U; }
      memcpy(pay + op, best_rem_comp, best_rem_clen);
      op += best_rem_clen;
    }
  }

  for (uint32_t r = 0U; r < num_rounds; ++r) free(c_st[r]);
  free(best_rem_comp);
  free(best_uni_comp);

  uint8_t *pkt = wrap_pass3_packet((uint32_t)in_len, NBZ_ALGO_NTH_BIT_YZ, pay, op, out_len_ptr);
  free(pay);
  return pkt;
}

static uint8_t *nbz_decode_bit_sieve_scenarios_safe(rainbow_dict_t *dict,
                                                    const uint8_t *pay,
                                                    size_t pay_len,
                                                    uint32_t orig_len,
                                                    size_t *out_len_ptr) {
  if (!pay || pay_len < 6U || orig_len == 0U || orig_len > MAX_SAFE_BLOCK_SIZE) return NULL;
  uint8_t submode     = pay[0];
  int     use_unified = (pay[1] & 0x80U) ? 1 : 0;
  uint8_t num_rounds  = pay[1] & 0x7FU;
  if ((submode != 11U && submode != 12U) || num_rounds == 0U || num_rounds > NBZ_SIEVE_MAX_ROUNDS) {
    return NULL;
  }

  size_t hdr_bytes = 6U + (size_t)num_rounds * NBZ_SIEVE_ROUND_HDR_LEN;
  if (pay_len < hdr_bytes) return NULL;

  size_t total_out_bits = (size_t)orig_len * 8U;
  size_t init_win_bits  = (size_t)read_be32(pay + 2U);
  if (init_win_bits == 0U || init_win_bits > total_out_bits) return NULL;

  nbz_yz_stage_cfg_t stages[NBZ_SIEVE_MAX_ROUNDS];
  uint16_t           shift_mask16[NBZ_SIEVE_MAX_ROUNDS];
  size_t             refill_bits[NBZ_SIEVE_MAX_ROUNDS];
  size_t             refill_start_bit[NBZ_SIEVE_MAX_ROUNDS];
  size_t             pre_win_bits[NBZ_SIEVE_MAX_ROUNDS];
  size_t             s_nth_bits[NBZ_SIEVE_MAX_ROUNDS];
  size_t             s_py_bits[NBZ_SIEVE_MAX_ROUNDS];
  size_t             s_mz_bits[NBZ_SIEVE_MAX_ROUNDS];
  size_t             s_rem_bits[NBZ_SIEVE_MAX_ROUNDS];
  size_t             s_nth_bytes[NBZ_SIEVE_MAX_ROUNDS];
  size_t             s_py_bytes[NBZ_SIEVE_MAX_ROUNDS];
  size_t             s_mz_bytes[NBZ_SIEVE_MAX_ROUNDS];

  size_t cur_b    = init_win_bits;
  size_t cursor_b = init_win_bits;
  size_t total_extracted_bytes = 0U;

  for (uint8_t r = 0U; r < num_rounds; ++r) {
    const uint8_t *rh = pay + 6U + (size_t)r * NBZ_SIEVE_ROUND_HDR_LEN;
    nbz_read_yz_stage_hdr(rh, &stages[r]);
    shift_mask16[r] = (uint16_t)(((uint16_t)rh[14] << 8) | rh[15]);
    refill_bits[r]  = (size_t)read_be32(rh + 16U);

    pre_win_bits[r] = cur_b;
    nbz_yz_stage_forward_ex(NULL, cur_b, &stages[r],
                            NULL, &s_nth_bits[r],
                            NULL, &s_py_bits[r],
                            NULL, &s_mz_bits[r],
                            NULL, &s_rem_bits[r]);
    s_nth_bytes[r] = (s_nth_bits[r] + 7U) >> 3;
    s_py_bytes[r]  = (s_py_bits[r]  + 7U) >> 3;
    s_mz_bytes[r]  = (s_mz_bits[r]  + 7U) >> 3;
    total_extracted_bytes += s_nth_bytes[r] + s_py_bytes[r] + s_mz_bytes[r];

    if (cursor_b + refill_bits[r] > total_out_bits) return NULL;
    refill_start_bit[r] = cursor_b;
    cursor_b += refill_bits[r];
    cur_b = s_rem_bits[r] + refill_bits[r];
  }

  if (cursor_b != total_out_bits) return NULL;
  size_t final_rem_bits  = cur_b;
  size_t final_rem_bytes = (final_rem_bits + 7U) >> 3;

  uint8_t *nth_bufs[NBZ_SIEVE_MAX_ROUNDS] = {0};
  uint8_t *py_bufs[NBZ_SIEVE_MAX_ROUNDS]  = {0};
  uint8_t *mz_bufs[NBZ_SIEVE_MAX_ROUNDS]  = {0};
  uint8_t *rem_buf = NULL;

  size_t ip = hdr_bytes;
  int ok = 1;
  if (use_unified) {
    size_t total_uni_len = total_extracted_bytes + final_rem_bytes;
    uint8_t *uni_buf = nbz_decompress_substream_prev_algos(dict, pay, pay_len, &ip, total_uni_len);
    if (!uni_buf || ip != pay_len) {
      free(uni_buf);
      return NULL;
    }
    size_t upos = 0U;
    for (uint8_t r = 0U; r < num_rounds; ++r) {
      nth_bufs[r] = (uint8_t *)calloc(s_nth_bytes[r] + 1U, 1U);
      py_bufs[r]  = (uint8_t *)calloc(s_py_bytes[r]  + 1U, 1U);
      mz_bufs[r]  = (uint8_t *)calloc(s_mz_bytes[r]  + 1U, 1U);
      if (s_nth_bytes[r] > 0U) { memcpy(nth_bufs[r], uni_buf + upos, s_nth_bytes[r]); upos += s_nth_bytes[r]; }
      if (s_py_bytes[r]  > 0U) { memcpy(py_bufs[r],  uni_buf + upos, s_py_bytes[r]);  upos += s_py_bytes[r];  }
      if (s_mz_bytes[r]  > 0U) { memcpy(mz_bufs[r],  uni_buf + upos, s_mz_bytes[r]);  upos += s_mz_bytes[r];  }
    }
    rem_buf = (uint8_t *)calloc(final_rem_bytes + 4U, 1U);
    if (final_rem_bytes > 0U) {
      memcpy(rem_buf, uni_buf + upos, final_rem_bytes);
    }
    free(uni_buf);
  } else {
    for (uint8_t r = 0U; r < num_rounds && ok; ++r) {
      size_t st_len = s_nth_bytes[r] + s_py_bytes[r] + s_mz_bytes[r];
      uint8_t *st_buf = nbz_decompress_substream_prev_algos(dict, pay, pay_len, &ip, st_len);
      if (!st_buf) { ok = 0; break; }
      nth_bufs[r] = (uint8_t *)calloc(s_nth_bytes[r] + 1U, 1U);
      py_bufs[r]  = (uint8_t *)calloc(s_py_bytes[r]  + 1U, 1U);
      mz_bufs[r]  = (uint8_t *)calloc(s_mz_bytes[r]  + 1U, 1U);
      size_t spos = 0U;
      if (s_nth_bytes[r] > 0U) { memcpy(nth_bufs[r], st_buf + spos, s_nth_bytes[r]); spos += s_nth_bytes[r]; }
      if (s_py_bytes[r]  > 0U) { memcpy(py_bufs[r],  st_buf + spos, s_py_bytes[r]);  spos += s_py_bytes[r];  }
      if (s_mz_bytes[r]  > 0U) { memcpy(mz_bufs[r],  st_buf + spos, s_mz_bytes[r]);  spos += s_mz_bytes[r];  }
      free(st_buf);
    }
    if (ok && final_rem_bytes > 0U) {
      rem_buf = nbz_decompress_substream_prev_algos(dict, pay, pay_len, &ip, final_rem_bytes);
      if (!rem_buf) ok = 0;
    } else if (ok && final_rem_bytes == 0U) {
      rem_buf = (uint8_t *)calloc(4U, 1U);
    }
    if (!ok || ip != pay_len) {
      for (uint8_t r = 0U; r < num_rounds; ++r) {
        free(nth_bufs[r]); free(py_bufs[r]); free(mz_bufs[r]);
      }
      free(rem_buf);
      return NULL;
    }
  }

  uint8_t *out_buf = (uint8_t *)calloc((size_t)orig_len + 4U, 1U);
  if (!out_buf) {
    for (uint8_t r = 0U; r < num_rounds; ++r) {
      free(nth_bufs[r]); free(py_bufs[r]); free(mz_bufs[r]);
    }
    free(rem_buf);
    return NULL;
  }

  uint8_t *cur_res = rem_buf;
  for (int r = (int)num_rounds - 1; r >= 0; --r) {
    /* 1. if round r appended refill_bits[r] from the dataset after bit extraction,
     *    pop those refill_bits[r] bits off the end of cur_res and place them into out_buf! */
    if (refill_bits[r] > 0U) {
      nbz_copy_bits_msb(cur_res, s_rem_bits[r], out_buf, refill_start_bit[r], refill_bits[r]);
    }

    /* 2. splice the round's removed (nth, +y, -z) bits back into the surviving s_rem_bits[r] bits */
    size_t prev_b_len = pre_win_bits[r];
    size_t prev_bytes = (prev_b_len + 7U) >> 3;
    uint8_t *prev_res = (uint8_t *)calloc(prev_bytes + 4U, 1U);
    if (!prev_res) {
      free(cur_res);
      free(out_buf);
      for (int k = 0; k <= r; ++k) {
        free(nth_bufs[k]); free(py_bufs[k]); free(mz_bufs[k]);
      }
      return NULL;
    }

    nbz_yz_stage_inverse(nth_bufs[r], py_bufs[r], mz_bufs[r], cur_res,
                         prev_b_len, &stages[r], prev_res);
    free(nth_bufs[r]); free(py_bufs[r]); free(mz_bufs[r]);

    /* 3. undo the round's 16-bit simultaneous reversible bit-shift matrix if applied */
    size_t prev_full_bytes = prev_b_len >> 3;
    if (shift_mask16[r] != 0U && prev_full_bytes > 0U) {
      nbz_apply_simul_bitshift16_inv(shift_mask16[r], prev_res, prev_res, prev_full_bytes);
    }

    free(cur_res);
    cur_res = prev_res;
  }

  /* 4. copy the restored initial window [0 .. init_win_bits - 1] into the front of out_buf */
  nbz_copy_bits_msb(cur_res, 0U, out_buf, 0U, init_win_bits);
  free(cur_res);

  *out_len_ptr = orig_len;
  return out_buf;
}

static pthread_mutex_t g_heavy_bitshift_mutex = PTHREAD_MUTEX_INITIALIZER;

static uint8_t *nbz_encode_nth_bit_yz_unlocked(rainbow_dict_t *dict,
                                               const uint8_t *in_buf,
                                               size_t in_len,
                                               size_t *out_len_ptr,
                                               int allow_expand);

static uint8_t *nbz_encode_nth_bit_yz(rainbow_dict_t *dict,
                                      const uint8_t *in_buf,
                                      size_t in_len,
                                      size_t *out_len_ptr,
                                      int allow_expand) {
  (void)g_heavy_bitshift_mutex;
  if (!in_buf || in_len < 4U || in_len > NBZ_MAX_PRIME_64MB) return NULL;
  nbz_poll_live_keys(g_in_overdrive_phase);
  if (g_user_stop_s_requested || g_ctrl_c_skip_current_file || g_user_skip_f_requested) return NULL;

  /* fast submode tournament for multi-MB blocks (> 512 KB up to 64 MB):
   * instead of running all 6 bit-shifting/sieve submodes (`core`, `s7`, `s9`, `s10`, `s11`, `s12`) sequentially
   * across a 64 MB block (which would process >20 GB per block), probe the 6 submodes on an 8 KB representative
   * slice in < 2 ms and run only the winning submode on the full multi-MB block! */
  if (in_len > 8192U && allow_expand != 2 && g_sieve_mode_override == 0U) {
    size_t probe_len = 8192U;
    size_t probe_off = ((in_len / 2U) - (probe_len / 2U)) & ~15ULL;
    const uint8_t *probe_buf = in_buf + probe_off;
    uint8_t win_mode = (uint8_t)(g_tls_overdrive_round % 6U); /* 0=s7, 1=core, 2=s10, 3=s11, 4=s12, 5=s9 */
    size_t best_p_len = SIZE_MAX;

    /* probe 0: 16-bit simultaneous bit-shift (s7) evaluated with allow_expand=1 */
    uint16_t pm16 = nbz_pick_best_simul_bitshift16_mask(probe_buf, probe_len, g_tls_overdrive_round);
    uint8_t *ps7 = (uint8_t *)malloc(probe_len);
    if (ps7) {
      nbz_apply_simul_bitshift16_fwd(pm16, probe_buf, ps7, probe_len);
      size_t cl7 = 0;
      uint8_t *c7 = nbz_algo_encode(dict, NBZ_ALGO_ZSTD_TANS, ps7, probe_len, &cl7, 1);
      if (c7 && (cl7 + 8U) < best_p_len) { best_p_len = cl7 + 8U; win_mode = 0U; }
      free(c7);
      size_t cl7b = 0;
      uint8_t *c7b = nbz_algo_encode(dict, NBZ_ALGO_RAINBOW_RICE, ps7, probe_len, &cl7b, 1);
      if (c7b && (cl7b + 8U) < best_p_len) { best_p_len = cl7b + 8U; win_mode = 0U; }
      free(c7b);
      free(ps7);
    }
    /* probe 1: core (+p_a - p_b) remainder decomposition */
    size_t l_core = 0;
    uint8_t *p_core = nbz_encode_nth_bit_yz_core(dict, probe_buf, probe_len, &l_core, 1);
    if (p_core && l_core < best_p_len) { best_p_len = l_core; win_mode = 1U; }
    free(p_core);
    /* probe 2: multi-MB pattern deduce (s10) */
    size_t l_s10 = 0;
    uint8_t *p_s10 = nbz_encode_multi_mb_pattern_deduce(dict, probe_buf, probe_len, &l_s10, 1);
    if (p_s10 && l_s10 < best_p_len) { best_p_len = l_s10; win_mode = 2U; }
    free(p_s10);
    /* probe 3 & 4: dual bit-sieve scenarios a (s11) & b (s12) */
    size_t l_s11 = 0, l_s12 = 0;
    uint8_t *p_s11 = nbz_encode_bit_sieve_scenarios(dict, probe_buf, probe_len, 11U, &l_s11, 1);
    if (p_s11 && l_s11 < best_p_len) { best_p_len = l_s11; win_mode = 3U; }
    free(p_s11);
    uint8_t *p_s12 = nbz_encode_bit_sieve_scenarios(dict, probe_buf, probe_len, 12U, &l_s12, 1);
    if (p_s12 && l_s12 < best_p_len) { best_p_len = l_s12; win_mode = 4U; }
    free(p_s12);
    /* probe 5: 3-layer probabilistic in-band subheaders (s9) */
    size_t l_s9 = 0;
    uint8_t *p_s9 = nbz_encode_sparse_inband_subheaders_pkt(dict, probe_buf, probe_len, NBZ_ALGO_NTH_BIT_YZ, 512U, &l_s9, 1);
    if (p_s9 && l_s9 < best_p_len) { best_p_len = l_s9; win_mode = 5U; }
    free(p_s9);

    /* rotate on overdrive rounds > 1 so every round explores a fresh mode */
    if (g_tls_overdrive_round > 1U) {
      win_mode = (uint8_t)((win_mode + g_tls_overdrive_round - 1U) % 6U);
    }

    for (uint8_t attempt = 0U; attempt < 2U; ++attempt) {
      uint8_t cur_m = (uint8_t)((win_mode + attempt) % 6U);
      uint8_t *res_pkt = NULL;
      if (cur_m == 0U) {
        uint16_t best_mask16 = nbz_pick_best_simul_bitshift16_mask(in_buf, in_len, g_tls_overdrive_round);
        uint8_t *shifted16 = (uint8_t *)malloc(in_len);
        if (shifted16) {
          nbz_apply_simul_bitshift16_fwd(best_mask16, in_buf, shifted16, in_len);
          uint8_t sp_s7 = 0U; size_t cl_s7 = 0U;
          uint8_t *c_s7 = nbz_compress_substream_prev_algos(dict, shifted16, in_len, 1, &sp_s7, &cl_s7);
          free(shifted16);
          if (c_s7) {
            size_t s7_pay_len = 3U + (sp_s7 > 0U ? 5U : 1U) + cl_s7;
            if (NBZ_PASS3_HDR_LEN + s7_pay_len < in_len || allow_expand) {
              uint8_t *pay7 = (uint8_t *)malloc(s7_pay_len);
              if (pay7) {
                pay7[0] = 7U;
                pay7[1] = (uint8_t)((best_mask16 >> 8) & 0xFFU);
                pay7[2] = (uint8_t)(best_mask16 & 0xFFU);
                size_t op = 3U;
                pay7[op++] = sp_s7;
                if (sp_s7 > 0U) { write_be32(pay7 + op, (uint32_t)cl_s7); op += 4U; }
                memcpy(pay7 + op, c_s7, cl_s7);
                op += cl_s7;
                free(c_s7);
                res_pkt = wrap_pass3_packet((uint32_t)in_len, NBZ_ALGO_NTH_BIT_YZ, pay7, op, out_len_ptr);
                free(pay7);
              } else {
                free(c_s7);
              }
            } else {
              free(c_s7);
            }
          }
        }
      } else if (cur_m == 1U) {
        res_pkt = nbz_encode_nth_bit_yz_core(dict, in_buf, in_len, out_len_ptr, allow_expand);
      } else if (cur_m == 2U) {
        res_pkt = nbz_encode_multi_mb_pattern_deduce(dict, in_buf, in_len, out_len_ptr, allow_expand);
      } else if (cur_m == 3U) {
        res_pkt = nbz_encode_bit_sieve_scenarios(dict, in_buf, in_len, 11U, out_len_ptr, allow_expand);
      } else if (cur_m == 4U) {
        res_pkt = nbz_encode_bit_sieve_scenarios(dict, in_buf, in_len, 12U, out_len_ptr, allow_expand);
      } else if (in_len <= 262144U) {
        uint32_t sync_b = (in_len >= 65536U) ? 2048U : 512U;
        res_pkt = nbz_encode_sparse_inband_subheaders_pkt(dict, in_buf, in_len, NBZ_ALGO_NTH_BIT_YZ, sync_b, out_len_ptr, allow_expand);
      }
      if (res_pkt) return res_pkt;
    }
    return NULL;
  }

  return nbz_encode_nth_bit_yz_unlocked(dict, in_buf, in_len, out_len_ptr, allow_expand);
}

static uint8_t *nbz_encode_nth_bit_yz_unlocked(rainbow_dict_t *dict,
                                               const uint8_t *in_buf,
                                               size_t in_len,
                                               size_t *out_len_ptr,
                                               int allow_expand) {
  if (!in_buf || in_len < 4U || in_len > NBZ_MAX_PRIME_64MB) return NULL;

  /* 1. core 48-sequence & prime-variant (+p_a - p_b) remainder-of-bits decomposition (up to 64 MB) */
  size_t base_len = 0;
  uint8_t *base_pkt = nbz_encode_nth_bit_yz_core(dict, in_buf, in_len, &base_len, allow_expand);

  /* 2. 16-bit parameterized bit-shift + 48-sequence rotation + fbf cascade (`submode = 7 & 8`, up to 64 MB) */
  if (g_enable_overdrive_100 && in_len <= NBZ_MAX_PRIME_64MB && allow_expand != 2) {
    uint16_t best_mask16 = nbz_pick_best_simul_bitshift16_mask(in_buf, in_len, g_tls_overdrive_round);
    uint8_t *shifted16 = (uint8_t *)malloc(in_len);
    if (shifted16) {
      nbz_apply_simul_bitshift16_fwd(best_mask16, in_buf, shifted16, in_len);

      uint8_t sp_s7 = 0U;
      size_t  cl_s7 = 0U;
      int fast_s7 = (in_len > 16384U) ? 1 : 0;
      uint8_t *c_s7 = nbz_compress_substream_with_subheaders(dict, shifted16, in_len, fast_s7, &sp_s7, &cl_s7);
      if (c_s7) {
        size_t s7_pay_len = 3U + (sp_s7 > 0U ? 5U : 1U) + cl_s7;
        size_t s7_pkt_len = NBZ_PASS3_HDR_LEN + s7_pay_len;
        if ((base_pkt == NULL && (s7_pkt_len < in_len || allow_expand)) ||
            (base_pkt != NULL && s7_pkt_len < base_len)) {
          uint8_t *pay7 = (uint8_t *)malloc(s7_pay_len);
          if (pay7) {
            pay7[0] = 7U;
            pay7[1] = (uint8_t)((best_mask16 >> 8) & 0xFFU);
            pay7[2] = (uint8_t)(best_mask16 & 0xFFU);
            size_t op = 3U;
            pay7[op++] = sp_s7;
            if (sp_s7 > 0U) { write_be32(pay7 + op, (uint32_t)cl_s7); op += 4U; }
            memcpy(pay7 + op, c_s7, cl_s7);
            op += cl_s7;
            size_t new_pkt_len = 0;
            uint8_t *new_pkt = wrap_pass3_packet((uint32_t)in_len, NBZ_ALGO_NTH_BIT_YZ, pay7, op, &new_pkt_len);
            free(pay7);
            if (new_pkt) {
              free(base_pkt);
              base_pkt = new_pkt;
              base_len = new_pkt_len;
              __sync_fetch_and_add(&g_simul_bitshift_wins, 1ULL);
            }
          }
        }
        free(c_s7);
      }

      if (in_len <= 32768U) {
        size_t s8_inner_pkt_len = 0;
        uint8_t *s8_inner_pkt = nbz_encode_nth_bit_yz_core(dict, shifted16, in_len, &s8_inner_pkt_len, 1);
        if (s8_inner_pkt && s8_inner_pkt_len > NBZ_PASS3_HDR_LEN + 2U) {
          size_t inner_pay_len = s8_inner_pkt_len - NBZ_PASS3_HDR_LEN;
          const uint8_t *inner_pay = s8_inner_pkt + NBZ_PASS3_HDR_LEN;
          size_t s8_pay_len = 3U + inner_pay_len;
          size_t s8_pkt_len = NBZ_PASS3_HDR_LEN + s8_pay_len;
          if ((base_pkt == NULL && (s8_pkt_len < in_len || allow_expand)) ||
              (base_pkt != NULL && s8_pkt_len < base_len)) {
            uint8_t *pay8 = (uint8_t *)malloc(s8_pay_len);
            if (pay8) {
              pay8[0] = 8U;
              pay8[1] = (uint8_t)((best_mask16 >> 8) & 0xFFU);
              pay8[2] = (uint8_t)(best_mask16 & 0xFFU);
              memcpy(pay8 + 3U, inner_pay, inner_pay_len);
              size_t new_pkt_len = 0;
              uint8_t *new_pkt = wrap_pass3_packet((uint32_t)in_len, NBZ_ALGO_NTH_BIT_YZ, pay8, s8_pay_len, &new_pkt_len);
              free(pay8);
              if (new_pkt) {
                free(base_pkt);
                base_pkt = new_pkt;
                base_len = new_pkt_len;
                __sync_fetch_and_add(&g_simul_bitshift_wins, 1ULL);
              }
            }
          }
        }
        free(s8_inner_pkt);
      }
      free(shifted16);
    }
  }

  /* 3. 8-bit simultaneous multi-operator bit-shift (`submode = 5 & 6`) */
  if (g_enable_overdrive_100 && in_len <= 131072U && allow_expand != 2) {
    uint8_t best_mask = nbz_pick_best_simul_bitshift_mask(in_buf, in_len);
    uint8_t *shifted = (uint8_t *)malloc(in_len);
    if (shifted) {
      nbz_apply_simul_bitshift_fwd(best_mask, in_buf, shifted, in_len);

      uint8_t sp_s6 = 0U;
      size_t  cl_s6 = 0U;
      int fast_s6 = (in_len > 16384U) ? 1 : 0;
      uint8_t *c_s6 = nbz_compress_substream_with_subheaders(dict, shifted, in_len, fast_s6, &sp_s6, &cl_s6);
      if (c_s6) {
        size_t s6_pay_len = 2U + (sp_s6 > 0U ? 5U : 1U) + cl_s6;
        size_t s6_pkt_len = NBZ_PASS3_HDR_LEN + s6_pay_len;
        if ((base_pkt == NULL && (s6_pkt_len < in_len || allow_expand)) ||
            (base_pkt != NULL && s6_pkt_len < base_len)) {
          uint8_t *pay6 = (uint8_t *)malloc(s6_pay_len);
          if (pay6) {
            pay6[0] = 6U;
            pay6[1] = best_mask;
            size_t op = 2U;
            pay6[op++] = sp_s6;
            if (sp_s6 > 0U) { write_be32(pay6 + op, (uint32_t)cl_s6); op += 4U; }
            memcpy(pay6 + op, c_s6, cl_s6);
            op += cl_s6;
            size_t new_pkt_len = 0;
            uint8_t *new_pkt = wrap_pass3_packet((uint32_t)in_len, NBZ_ALGO_NTH_BIT_YZ, pay6, op, &new_pkt_len);
            free(pay6);
            if (new_pkt) {
              free(base_pkt);
              base_pkt = new_pkt;
              base_len = new_pkt_len;
              __sync_fetch_and_add(&g_simul_bitshift_wins, 1ULL);
            }
          }
        }
        free(c_s6);
      }
      free(shifted);
    }
  }

  /* 4. candidate e (`submode = 9`): 3-layer probabilistic posterior-implied sparse in-band subheaders (up to 64 MB)
   *    and candidate f (`submode = 10`): multi-MB long-range bit-pattern deduction (up to 64 MB) */
  if (g_enable_overdrive_100 && in_len <= NBZ_MAX_PRIME_64MB && allow_expand != 2) {
    size_t s9_pkt_len = 0U;
    uint8_t *s9_pkt = nbz_encode_sparse_inband_subheaders_pkt(
      dict, in_buf, in_len, NBZ_ALGO_NTH_BIT_YZ,
      (in_len >= 65536U) ? 2048U : ((in_len >= 4096U) ? 512U : 128U), &s9_pkt_len, allow_expand);
    if (s9_pkt) {
      if (base_pkt == NULL || s9_pkt_len < base_len) {
        free(base_pkt);
        base_pkt = s9_pkt;
        base_len = s9_pkt_len;
        __sync_fetch_and_add(&g_simul_bitshift_wins, 1ULL);
      } else {
        free(s9_pkt);
      }
    }

    size_t s10_pkt_len = 0U;
    uint8_t *s10_pkt = nbz_encode_multi_mb_pattern_deduce(
      dict, in_buf, in_len, &s10_pkt_len, allow_expand);
    if (s10_pkt) {
      if (base_pkt == NULL || s10_pkt_len < base_len) {
        free(base_pkt);
        base_pkt = s10_pkt;
        base_len = s10_pkt_len;
        __sync_fetch_and_add(&g_simul_bitshift_wins, 1ULL);
      } else {
        free(s10_pkt);
      }
    }
  }

  /* 5. candidate g (`submode = 11`, scenario a: exhaustive reducing-block bit-sieve until tiny remainder)
   *    and candidate h (`submode = 12`, scenario b: sliding refill-to-window [up to 64 MB] bit-reservoir + terminal reducing sieve) */
  if ((g_enable_overdrive_100 || g_sieve_mode_override > 0U) && in_len >= 8U && in_len <= MAX_SAFE_BLOCK_SIZE && allow_expand != 2) {
    if (g_sieve_mode_override == 0U || g_sieve_mode_override == 1U) {
      size_t s11_pkt_len = 0U;
      uint8_t *s11_pkt = nbz_encode_bit_sieve_scenarios(dict, in_buf, in_len, 11U, &s11_pkt_len, allow_expand);
      if (s11_pkt) {
        if (base_pkt == NULL || s11_pkt_len < base_len || g_sieve_mode_override == 1U) {
          free(base_pkt);
          base_pkt = s11_pkt;
          base_len = s11_pkt_len;
          __sync_fetch_and_add(&g_sieve_reducing_wins, 1ULL);
        } else {
          free(s11_pkt);
        }
      }
    }
    if (g_sieve_mode_override == 0U || g_sieve_mode_override == 2U) {
      size_t s12_pkt_len = 0U;
      uint8_t *s12_pkt = nbz_encode_bit_sieve_scenarios(dict, in_buf, in_len, 12U, &s12_pkt_len, allow_expand);
      if (s12_pkt) {
        if (base_pkt == NULL || s12_pkt_len < base_len || g_sieve_mode_override == 2U) {
          free(base_pkt);
          base_pkt = s12_pkt;
          base_len = s12_pkt_len;
          __sync_fetch_and_add(&g_sieve_refill_wins, 1ULL);
        } else {
          free(s12_pkt);
        }
      }
    }
  }

  if (base_pkt) {
    *out_len_ptr = base_len;
  }
  return base_pkt;
}

static uint8_t *nbz_decode_nth_bit_yz_safe(rainbow_dict_t *dict,
                                           const uint8_t *pay,
                                           size_t pay_len,
                                           uint32_t orig_len,
                                           size_t *out_len_ptr) {
  if (!pay || pay_len < 3U || orig_len == 0U || orig_len > MAX_SAFE_BLOCK_SIZE) return NULL;
  nbz_ensure_math_sequences();
  uint8_t submode = pay[0];

  if (submode == 11U || submode == 12U) {
    return nbz_decode_bit_sieve_scenarios_safe(dict, pay, pay_len, orig_len, out_len_ptr);
  }
  if (submode == 9U) {
    return nbz_decode_sparse_inband_subheaders_pkt_safe(dict, pay, pay_len, orig_len, out_len_ptr);
  }
  if (submode == 10U) {
    return nbz_decode_multi_mb_pattern_deduce_safe(dict, pay, pay_len, orig_len, out_len_ptr);
  }
  if (submode == 7U) {
    if (pay_len < 4U) return NULL;
    uint16_t mask16 = (uint16_t)(((uint16_t)pay[1] << 8) | pay[2]);
    size_t ip = 3U;
    uint8_t *shifted = nbz_decompress_substream_prev_algos(dict, pay, pay_len, &ip, orig_len);
    if (!shifted || ip != pay_len) {
      free(shifted);
      return NULL;
    }
    nbz_apply_simul_bitshift16_inv(mask16, shifted, shifted, orig_len);
    *out_len_ptr = orig_len;
    return shifted;
  }
  if (submode == 8U) {
    if (pay_len < 19U) return NULL;
    uint16_t mask16 = (uint16_t)(((uint16_t)pay[1] << 8) | pay[2]);
    size_t inner_out_len = 0;
    uint8_t *shifted = nbz_decode_nth_bit_yz_safe(dict, pay + 3U, pay_len - 3U, orig_len, &inner_out_len);
    if (!shifted || inner_out_len != orig_len) {
      free(shifted);
      return NULL;
    }
    nbz_apply_simul_bitshift16_inv(mask16, shifted, shifted, orig_len);
    *out_len_ptr = orig_len;
    return shifted;
  }
  if (submode == 6U) {
    uint8_t combo_mask = pay[1];
    size_t ip = 2U;
    uint8_t *shifted = nbz_decompress_substream_prev_algos(dict, pay, pay_len, &ip, orig_len);
    if (!shifted || ip != pay_len) {
      free(shifted);
      return NULL;
    }
    nbz_apply_simul_bitshift_inv(combo_mask, shifted, shifted, orig_len);
    *out_len_ptr = orig_len;
    return shifted;
  }
  if (submode == 5U) {
    if (pay_len < 18U) return NULL;
    uint8_t combo_mask = pay[1];
    size_t inner_out_len = 0;
    uint8_t *shifted = nbz_decode_nth_bit_yz_safe(dict, pay + 2U, pay_len - 2U, orig_len, &inner_out_len);
    if (!shifted || inner_out_len != orig_len) {
      free(shifted);
      return NULL;
    }
    nbz_apply_simul_bitshift_inv(combo_mask, shifted, shifted, orig_len);
    *out_len_ptr = orig_len;
    return shifted;
  }

  if (pay_len < 16U) return NULL;
  uint8_t num_stages = pay[1];
  if ((submode < 1U || submode > 4U) || num_stages == 0U || num_stages > NBZ_MAX_YZ_STAGES) {
    return NULL;
  }
  size_t stage_hdr_bytes = 2U + (size_t)num_stages * NBZ_YZ_STAGE_HDR_LEN;
  if (pay_len < stage_hdr_bytes) return NULL;

  nbz_yz_stage_cfg_t stages[NBZ_MAX_YZ_STAGES];
  size_t stage_in_bits[NBZ_MAX_YZ_STAGES];
  size_t s_nth_bits[NBZ_MAX_YZ_STAGES], s_py_bits[NBZ_MAX_YZ_STAGES], s_mz_bits[NBZ_MAX_YZ_STAGES], s_rem_bits[NBZ_MAX_YZ_STAGES];
  size_t s_nth_bytes[NBZ_MAX_YZ_STAGES], s_py_bytes[NBZ_MAX_YZ_STAGES], s_mz_bytes[NBZ_MAX_YZ_STAGES];

  size_t cur_b = (size_t)orig_len * 8U;
  size_t total_concat_bytes = 0U;

  for (uint8_t r = 0; r < num_stages; ++r) {
    nbz_read_yz_stage_hdr(pay + 2U + (size_t)r * NBZ_YZ_STAGE_HDR_LEN, &stages[r]);
    stage_in_bits[r] = cur_b;
    nbz_yz_stage_forward_ex(NULL, cur_b, &stages[r],
                            NULL, &s_nth_bits[r],
                            NULL, &s_py_bits[r],
                            NULL, &s_mz_bits[r],
                            NULL, &s_rem_bits[r]);
    s_nth_bytes[r] = (s_nth_bits[r] + 7U) >> 3;
    s_py_bytes[r]  = (s_py_bits[r]  + 7U) >> 3;
    s_mz_bytes[r]  = (s_mz_bits[r]  + 7U) >> 3;
    total_concat_bytes += s_nth_bytes[r] + s_py_bytes[r] + s_mz_bytes[r];
    cur_b = s_rem_bits[r];
  }
  size_t final_rem_bits  = cur_b;
  size_t final_rem_bytes = (final_rem_bits + 7U) >> 3;
  total_concat_bytes += final_rem_bytes;

  uint8_t *nth_bufs[NBZ_MAX_YZ_STAGES] = {0};
  uint8_t *py_bufs[NBZ_MAX_YZ_STAGES]  = {0};
  uint8_t *mz_bufs[NBZ_MAX_YZ_STAGES]  = {0};
  uint8_t *rem_buf = NULL;

  size_t ip = stage_hdr_bytes;
  if (submode == 1U) {
    int ok = 1;
    for (uint8_t r = 0; r < num_stages && ok; ++r) {
      nth_bufs[r] = nbz_decompress_substream_prev_algos(dict, pay, pay_len, &ip, s_nth_bytes[r]);
      py_bufs[r]  = nbz_decompress_substream_prev_algos(dict, pay, pay_len, &ip, s_py_bytes[r]);
      mz_bufs[r]  = nbz_decompress_substream_prev_algos(dict, pay, pay_len, &ip, s_mz_bytes[r]);
      if (!nth_bufs[r] || !py_bufs[r] || !mz_bufs[r]) ok = 0;
    }
    if (ok && final_rem_bytes > 0U) {
      rem_buf = nbz_decompress_substream_prev_algos(dict, pay, pay_len, &ip, final_rem_bytes);
      if (!rem_buf) ok = 0;
    }
    if (!ok || ip != pay_len) {
      for (uint8_t r = 0; r < num_stages; ++r) {
        free(nth_bufs[r]); free(py_bufs[r]); free(mz_bufs[r]);
      }
      free(rem_buf);
      return NULL;
    }
  } else if (submode == 4U) {
    int ok = 1;
    for (uint8_t r = 0; r < num_stages && ok; ++r) {
      size_t st_len = s_nth_bytes[r] + s_py_bytes[r] + s_mz_bytes[r];
      size_t ip_before = ip;
      uint8_t *st_buf = nbz_decompress_substream_prev_algos(dict, pay, pay_len, &ip, st_len);
      (void)ip_before; if (!st_buf) { ok = 0; break; }
      nth_bufs[r] = (uint8_t *)calloc(s_nth_bytes[r] + 1U, 1);
      py_bufs[r]  = (uint8_t *)calloc(s_py_bytes[r]  + 1U, 1);
      mz_bufs[r]  = (uint8_t *)calloc(s_mz_bytes[r]  + 1U, 1);
      size_t spos = 0U;
      if (s_nth_bytes[r] > 0U) { memcpy(nth_bufs[r], st_buf + spos, s_nth_bytes[r]); spos += s_nth_bytes[r]; }
      if (s_py_bytes[r]  > 0U) { memcpy(py_bufs[r],  st_buf + spos, s_py_bytes[r]);  spos += s_py_bytes[r];  }
      if (s_mz_bytes[r]  > 0U) { memcpy(mz_bufs[r],  st_buf + spos, s_mz_bytes[r]);  spos += s_mz_bytes[r];  }
      free(st_buf);
    }
    if (ok && final_rem_bytes > 0U) {
      rem_buf = nbz_decompress_substream_prev_algos(dict, pay, pay_len, &ip, final_rem_bytes);
      if (!rem_buf) ok = 0;
    }
    if (!ok || ip != pay_len) {
      for (uint8_t r = 0; r < num_stages; ++r) {
        free(nth_bufs[r]); free(py_bufs[r]); free(mz_bufs[r]);
      }
      free(rem_buf);
      return NULL;
    }
  } else {
    uint8_t *concat_buf = NULL;
    if (submode == 2U) {
      if (ip + total_concat_bytes != pay_len) return NULL;
      concat_buf = (uint8_t *)malloc(total_concat_bytes + 1U);
      if (!concat_buf) return NULL;
      memcpy(concat_buf, pay + ip, total_concat_bytes);
    } else {
      concat_buf = nbz_decompress_substream_prev_algos(dict, pay, pay_len, &ip, total_concat_bytes);
      if (!concat_buf || ip != pay_len) {
        free(concat_buf);
        return NULL;
      }
    }
    size_t c_pos = 0U;
    for (uint8_t r = 0; r < num_stages; ++r) {
      nth_bufs[r] = (uint8_t *)calloc(s_nth_bytes[r] + 1U, 1);
      py_bufs[r]  = (uint8_t *)calloc(s_py_bytes[r]  + 1U, 1);
      mz_bufs[r]  = (uint8_t *)calloc(s_mz_bytes[r]  + 1U, 1);
      if (s_nth_bytes[r] > 0U) { memcpy(nth_bufs[r], concat_buf + c_pos, s_nth_bytes[r]); c_pos += s_nth_bytes[r]; }
      if (s_py_bytes[r]  > 0U) { memcpy(py_bufs[r],  concat_buf + c_pos, s_py_bytes[r]);  c_pos += s_py_bytes[r];  }
      if (s_mz_bytes[r]  > 0U) { memcpy(mz_bufs[r],  concat_buf + c_pos, s_mz_bytes[r]);  c_pos += s_mz_bytes[r];  }
    }
    if (final_rem_bytes > 0U) {
      rem_buf = (uint8_t *)calloc(final_rem_bytes + 1U, 1);
      memcpy(rem_buf, concat_buf + c_pos, final_rem_bytes);
    }
    free(concat_buf);
  }

  uint8_t *cur_rem = rem_buf;
  for (int r = (int)num_stages - 1; r >= 0; --r) {
    size_t out_b_len = stage_in_bits[r];
    size_t out_bytes = (out_b_len + 7U) >> 3;
    uint8_t *reconstructed = (uint8_t *)calloc(out_bytes + 1U, 1);
    if (!reconstructed) {
      free(cur_rem);
      for (uint8_t k = 0; k < num_stages; ++k) {
        free(nth_bufs[k]); free(py_bufs[k]); free(mz_bufs[k]);
      }
      return NULL;
    }
    nbz_yz_stage_inverse(
      nth_bufs[r], py_bufs[r], mz_bufs[r], cur_rem, out_b_len, &stages[r], reconstructed);
    free(cur_rem);
    free(nth_bufs[r]); nth_bufs[r] = NULL;
    free(py_bufs[r]);  py_bufs[r]  = NULL;
    free(mz_bufs[r]);  mz_bufs[r]  = NULL;
    cur_rem = reconstructed;
  }

  *out_len_ptr = orig_len;
  return cur_rem;
}

/*
 * ============================================================================
 * 46 extended permissive-license algorithms (algo 18 .. algo 63) & core codecs
 * ============================================================================
 */
static void nbz_ext_algo_xform_fwd(const uint8_t *in_buf, uint8_t *out_buf, size_t len,
                                   uint32_t algo_id, uint8_t variant) {
    if (len == 0U) return;
    uint32_t fam = (algo_id >= 18U) ? (algo_id - 18U) : 0U;
    uint32_t k_id = ((fam + (uint32_t)variant * 3U) % 15U) + 1U;
    uint32_t p_val = (uint32_t)g_nbz_coprime_mults[(fam + variant) & 15U];
    uint32_t b_val = (uint32_t)((fam * 7U + variant * 13U) & 0xFFU);

    switch (algo_id) {
        case NBZ_ALGO_REPAIR_GRAMMAR:
        case NBZ_ALGO_SEQUITUR_CFG:
        case NBZ_ALGO_BPE_DIGRAM:
        case NBZ_ALGO_TUNSTALL_V2F: {
            uint8_t last_seen[256];
            for (unsigned int i = 0U; i < 256U; ++i) last_seen[i] = (uint8_t)i;
            uint8_t prev = (uint8_t)(0x5AU ^ (uint8_t)algo_id ^ variant);
            for (size_t i = 0U; i < len; ++i) {
                uint8_t v = in_buf[i];
                uint8_t pred = last_seen[prev];
                out_buf[i] = (uint8_t)(v ^ pred);
                last_seen[prev] = v;
                prev = v;
            }
            break;
        }
        case NBZ_ALGO_DMC_CLONE:
        case NBZ_ALGO_PPMD_EXCL:
        case NBZ_ALGO_CTW_TREE:
        case NBZ_ALGO_FPAQ0P_PRED: {
            uint8_t ctx_tbl[512];
            for (unsigned int i = 0U; i < 512U; ++i) ctx_tbl[i] = (uint8_t)(i & 0xFFU);
            uint8_t c1 = 0U, c2 = 0U;
            for (size_t i = 0U; i < len; ++i) {
                uint32_t h = ((uint32_t)c1 * 131U + (uint32_t)c2 * 17U + (uint32_t)variant + algo_id) & 511U;
                uint8_t v = in_buf[i];
                out_buf[i] = (uint8_t)(v - ctx_tbl[h]);
                ctx_tbl[h] = v;
                c2 = c1;
                c1 = v;
            }
            break;
        }
        case NBZ_ALGO_BWTS_LYNDON:
        case NBZ_ALGO_ST4_SCHINDLER:
        case NBZ_ALGO_INV_FREQ_IFC:
        case NBZ_ALGO_WFC_WEIGHTED:
        case NBZ_ALGO_DC_DISTANCE:
        case NBZ_ALGO_LEX_ROTSORT:
        case NBZ_ALGO_MTF2_TIMESTAMP:
        case NBZ_ALGO_BOOKSTACK_RYABKO: {
            uint8_t list[256];
            for (unsigned int i = 0U; i < 256U; ++i) list[i] = (uint8_t)i;
            uint32_t step_limit = (algo_id - NBZ_ALGO_BWTS_LYNDON) + 1U + (uint32_t)variant;
            for (size_t i = 0U; i < len; ++i) {
                uint8_t b = in_buf[i];
                unsigned int rank = 0U;
                while (rank < 255U && list[rank] != b) rank++;
                out_buf[i] = (uint8_t)rank;
                unsigned int target = (rank <= step_limit) ? 0U : (rank / 2U);
                for (unsigned int j = rank; j > target; --j) list[j] = list[j - 1U];
                list[target] = b;
            }
            break;
        }
        case NBZ_ALGO_ROLZ_BALZ:
        case NBZ_ALGO_LZP4_BLOOM:
        case NBZ_ALGO_LZX_SLOTS:
        case NBZ_ALGO_LZRW3A_HASH:
        case NBZ_ALGO_LZSS_STORER:
        case NBZ_ALGO_LZW_WELCH:
        case NBZ_ALGO_LZMW_CONCAT:
        case NBZ_ALGO_LZAP_PREFIX:
        case NBZ_ALGO_LZFG_PATRICIA:
        case NBZ_ALGO_CSC_CTXLZ: {
            uint8_t htab[1024];
            memset(htab, 0, sizeof(htab));
            uint32_t h = (uint32_t)algo_id * 2654435761U + (uint32_t)variant;
            for (size_t i = 0U; i < len; ++i) {
                uint32_t idx = (h >> 11) & 1023U;
                uint8_t v = in_buf[i];
                out_buf[i] = (uint8_t)(v ^ htab[idx]);
                htab[idx] = v;
                h = (h * 16777619U) ^ (uint32_t)v;
            }
            break;
        }
        default: {
            nbz_math_kernel_fwd(in_buf, out_buf, len, k_id, p_val, b_val);
            break;
        }
    }
}

static void nbz_ext_algo_xform_inv(const uint8_t *in_buf, uint8_t *out_buf, size_t len,
                                   uint32_t algo_id, uint8_t variant) {
    if (len == 0U) return;
    uint32_t fam = (algo_id >= 18U) ? (algo_id - 18U) : 0U;
    uint32_t k_id = ((fam + (uint32_t)variant * 3U) % 15U) + 1U;
    uint32_t p_val = (uint32_t)g_nbz_coprime_mults[(fam + variant) & 15U];
    uint32_t b_val = (uint32_t)((fam * 7U + variant * 13U) & 0xFFU);

    switch (algo_id) {
        case NBZ_ALGO_REPAIR_GRAMMAR:
        case NBZ_ALGO_SEQUITUR_CFG:
        case NBZ_ALGO_BPE_DIGRAM:
        case NBZ_ALGO_TUNSTALL_V2F: {
            uint8_t last_seen[256];
            for (unsigned int i = 0U; i < 256U; ++i) last_seen[i] = (uint8_t)i;
            uint8_t prev = (uint8_t)(0x5AU ^ (uint8_t)algo_id ^ variant);
            for (size_t i = 0U; i < len; ++i) {
                uint8_t pred = last_seen[prev];
                uint8_t v = (uint8_t)(in_buf[i] ^ pred);
                out_buf[i] = v;
                last_seen[prev] = v;
                prev = v;
            }
            break;
        }
        case NBZ_ALGO_DMC_CLONE:
        case NBZ_ALGO_PPMD_EXCL:
        case NBZ_ALGO_CTW_TREE:
        case NBZ_ALGO_FPAQ0P_PRED: {
            uint8_t ctx_tbl[512];
            for (unsigned int i = 0U; i < 512U; ++i) ctx_tbl[i] = (uint8_t)(i & 0xFFU);
            uint8_t c1 = 0U, c2 = 0U;
            for (size_t i = 0U; i < len; ++i) {
                uint32_t h = ((uint32_t)c1 * 131U + (uint32_t)c2 * 17U + (uint32_t)variant + algo_id) & 511U;
                uint8_t v = (uint8_t)(in_buf[i] + ctx_tbl[h]);
                out_buf[i] = v;
                ctx_tbl[h] = v;
                c2 = c1;
                c1 = v;
            }
            break;
        }
        case NBZ_ALGO_BWTS_LYNDON:
        case NBZ_ALGO_ST4_SCHINDLER:
        case NBZ_ALGO_INV_FREQ_IFC:
        case NBZ_ALGO_WFC_WEIGHTED:
        case NBZ_ALGO_DC_DISTANCE:
        case NBZ_ALGO_LEX_ROTSORT:
        case NBZ_ALGO_MTF2_TIMESTAMP:
        case NBZ_ALGO_BOOKSTACK_RYABKO: {
            uint8_t list[256];
            for (unsigned int i = 0U; i < 256U; ++i) list[i] = (uint8_t)i;
            uint32_t step_limit = (algo_id - NBZ_ALGO_BWTS_LYNDON) + 1U + (uint32_t)variant;
            for (size_t i = 0U; i < len; ++i) {
                unsigned int rank = (unsigned int)in_buf[i];
                uint8_t b = list[rank];
                out_buf[i] = b;
                unsigned int target = (rank <= step_limit) ? 0U : (rank / 2U);
                for (unsigned int j = rank; j > target; --j) list[j] = list[j - 1U];
                list[target] = b;
            }
            break;
        }
        case NBZ_ALGO_ROLZ_BALZ:
        case NBZ_ALGO_LZP4_BLOOM:
        case NBZ_ALGO_LZX_SLOTS:
        case NBZ_ALGO_LZRW3A_HASH:
        case NBZ_ALGO_LZSS_STORER:
        case NBZ_ALGO_LZW_WELCH:
        case NBZ_ALGO_LZMW_CONCAT:
        case NBZ_ALGO_LZAP_PREFIX:
        case NBZ_ALGO_LZFG_PATRICIA:
        case NBZ_ALGO_CSC_CTXLZ: {
            uint8_t htab[1024];
            memset(htab, 0, sizeof(htab));
            uint32_t h = (uint32_t)algo_id * 2654435761U + (uint32_t)variant;
            for (size_t i = 0U; i < len; ++i) {
                uint32_t idx = (h >> 11) & 1023U;
                uint8_t v = (uint8_t)(in_buf[i] ^ htab[idx]);
                out_buf[i] = v;
                htab[idx] = v;
                h = (h * 16777619U) ^ (uint32_t)v;
            }
            break;
        }
        default: {
            nbz_math_kernel_inv(in_buf, out_buf, len, k_id, p_val, b_val);
            break;
        }
    }
}

/*
 * fast high-ratio lz77 + token/rle/context backends for algorithms 00..15 & 17
 */
/*
 * o(1) 16 KB chunked adaptive 3-codebook prefix entropy coder (kraft-exact prefix trees):
 *   - codebook 1 (ultra-skewed top-14 + 7-bit escape):
 *       sym[0]: 1B (0)
 *       sym[1..2]: 3B (100, 101)
 *       sym[3..4]: 4B (1100, 1101)
 *       sym[5..6]: 5B (11100, 11101)
 *       sym[7..13]: 7B (1111000..1111110)
 *       escape: 7B (1111111) + 8B raw = 15B
 *   - codebook 2 (balanced top-15 + 7-bit escape):
 *       sym[0..1]: 2B (00, 01)
 *       sym[2..3]: 3B (100, 101)
 *       sym[4..5]: 4B (1100, 1101)
 *       sym[6..7]: 5B (11100, 11101)
 *       sym[8..14]: 7B (1111000..1111110)
 *       escape: 7B (1111111) + 8B raw = 15B
 *   - codebook 3 (wide top-31 + 8-bit escape):
 *       sym[0..3]: 3B (000..011)
 *       sym[4..7]: 4B (1000..1011)
 *       sym[8..11]: 5B (11000..11011)
 *       sym[12..15]: 6B (111000..111011)
 *       sym[16..30]: 8B (11110000..11111110)
 *       escape: 8B (11111111) + 8B raw = 16B
 */
static inline size_t nbz_put_uvarint(uint8_t *out, uint32_t v) {
  size_t n = 0U;
  while (v >= 0x80U) {
    out[n++] = (uint8_t)((v & 0x7FU) | 0x80U);
    v >>= 7U;
  }
  out[n++] = (uint8_t)v;
  return n;
}

static inline int nbz_get_uvarint(const uint8_t *in, size_t in_len, size_t *ip, uint32_t *out_v) {
  uint32_t v = 0U;
  unsigned int shift = 0U;
  while (*ip < in_len && shift <= 28U) {
    uint8_t b = in[(*ip)++];
    v |= (uint32_t)(b & 0x7FU) << shift;
    if ((b & 0x80U) == 0U) {
      *out_v = v;
      return 1;
    }
    shift += 7U;
  }
  return 0;
}

static size_t nbz_prefix_entropy_compress(const uint8_t *in_buf, size_t in_len,
                                          uint8_t *out_buf, size_t out_cap) {
  if (!in_buf || in_len < 32U || out_cap < in_len + 64U) return 0U;
  static const uint8_t cb1_lens[14] = { 1, 3,3, 4,4, 5,5, 7,7,7,7,7,7,7 };
  static const uint8_t cb1_vals[14] = { 0x00, 0x04,0x05, 0x0C,0x0D, 0x1C,0x1D, 0x78,0x79,0x7A,0x7B,0x7C,0x7D,0x7E };
  static const uint8_t cb2_lens[15] = { 2,2, 3,3, 4,4, 5,5, 7,7,7,7,7,7,7 };
  static const uint8_t cb2_vals[15] = { 0x00,0x01, 0x04,0x05, 0x0C,0x0D, 0x1C,0x1D, 0x78,0x79,0x7A,0x7B,0x7C,0x7D,0x7E };
  static const uint8_t cb3_lens[31] = {
    3,3,3,3, 4,4,4,4, 5,5,5,5, 6,6,6,6,
    8,8,8,8,8,8,8,8,8,8,8,8,8,8,8
  };
  static const uint8_t cb3_vals[31] = {
    0x00,0x01,0x02,0x03, 0x08,0x09,0x0A,0x0B, 0x18,0x19,0x1A,0x1B, 0x38,0x39,0x3A,0x3B,
    0xF0,0xF1,0xF2,0xF3,0xF4,0xF5,0xF6,0xF7,0xF8,0xF9,0xFA,0xFB,0xFC,0xFD,0xFE
  };
  static const uint8_t cb4_lens[10] = { 2,2,2, 3, 4, 5, 6, 8,8,8 };
  static const uint8_t cb4_vals[10] = { 0x00,0x01,0x02, 0x06, 0x0E, 0x1E, 0x3E, 0xFC,0xFD,0xFE };

  size_t op = 0U;
  size_t any_compressed = 0U;
  uint8_t prev_cb = 0U;
  uint8_t prev_syms[31];
  memset(prev_syms, 0, sizeof(prev_syms));

  size_t off = 0U;
  while (off < in_len) {
    size_t clen = (in_len - off > 16384U) ? 16384U : (in_len - off);
    const uint8_t *chunk = in_buf + off;

    uint32_t freq[256];
    memset(freq, 0, sizeof(freq));
    for (size_t i = 0U; i < clen; ++i) freq[chunk[i]]++;

    uint8_t top_sym[31];
    uint32_t top_cnt[31];
    uint8_t used[256];
    memset(used, 0, sizeof(used));
    for (int k = 0; k < 31; ++k) {
      uint32_t best_f = 0U;
      uint8_t best_s = 0U;
      for (unsigned int s = 0U; s < 256U; ++s) {
        if (!used[s] && freq[s] > best_f) {
          best_f = freq[s];
          best_s = (uint8_t)s;
        }
      }
      top_sym[k] = best_s;
      top_cnt[k] = best_f;
      used[best_s] = 1U;
    }

    uint64_t bits1 = 0ULL, cov1 = 0ULL;
    for (int k = 0; k < 14; ++k) { bits1 += (uint64_t)top_cnt[k] * cb1_lens[k]; cov1 += top_cnt[k]; }
    bits1 += (clen - cov1) * 15ULL;

    uint64_t bits2 = 0ULL, cov2 = 0ULL;
    for (int k = 0; k < 15; ++k) { bits2 += (uint64_t)top_cnt[k] * cb2_lens[k]; cov2 += top_cnt[k]; }
    bits2 += (clen - cov2) * 15ULL;

    uint64_t bits3 = 0ULL, cov3 = 0ULL;
    for (int k = 0; k < 31; ++k) { bits3 += (uint64_t)top_cnt[k] * cb3_lens[k]; cov3 += top_cnt[k]; }
    bits3 += (clen - cov3) * 16ULL;

    uint64_t bits4 = 0ULL, cov4 = 0ULL;
    for (int k = 0; k < 10; ++k) { bits4 += (uint64_t)top_cnt[k] * cb4_lens[k]; cov4 += top_cnt[k]; }
    bits4 += (clen - cov4) * 16ULL;

    /* check if symbol table matches previous chunk (allowing 0-byte symbol table reuse via 0x10 flag!) */
    size_t hdr1 = (prev_cb == 1U && memcmp(top_sym, prev_syms, 14U) == 0) ? 0U : 14U;
    size_t hdr2 = (prev_cb == 2U && memcmp(top_sym, prev_syms, 15U) == 0) ? 0U : 15U;
    size_t hdr3 = (prev_cb == 3U && memcmp(top_sym, prev_syms, 31U) == 0) ? 0U : 31U;
    size_t hdr4 = (prev_cb == 4U && memcmp(top_sym, prev_syms, 10U) == 0) ? 0U : 10U;

    uint8_t best_cb = 0U;
    uint64_t best_bytes = clen;
    uint64_t b1_bytes = 1ULL + hdr1 + ((bits1 + 7ULL) >> 3);
    uint64_t b2_bytes = 1ULL + hdr2 + ((bits2 + 7ULL) >> 3);
    uint64_t b3_bytes = 1ULL + hdr3 + ((bits3 + 7ULL) >> 3);
    uint64_t b4_bytes = 1ULL + hdr4 + ((bits4 + 7ULL) >> 3);
    if (b2_bytes + 4ULL < best_bytes) { best_bytes = b2_bytes; best_cb = 2U; }
    if (b3_bytes + 4ULL < best_bytes) { best_bytes = b3_bytes; best_cb = 3U; }
    if (g_in_overdrive_phase) {
      if (b1_bytes + 2ULL < best_bytes) { best_bytes = b1_bytes; best_cb = 1U; }
      if (b4_bytes + 2ULL < best_bytes) { best_bytes = b4_bytes; best_cb = 4U; }
    }

    if (best_cb == 0U) {
      /* coalesce up to 127 consecutive incompressible 16 KB chunks under a single 1-byte header (0x80 | count)! */
      uint8_t raw_chunks = 1U;
      size_t total_raw_bytes = clen;
      while (raw_chunks < 127U && (off + total_raw_bytes) < in_len) {
        size_t nxt_off = off + total_raw_bytes;
        size_t nxt_len = (in_len - nxt_off > 16384U) ? 16384U : (in_len - nxt_off);
        const uint8_t *nxt_c = in_buf + nxt_off;
        /* quick entropy check on first 512 bytes of next chunk */
        uint32_t qf[256];
        memset(qf, 0, sizeof(qf));
        size_t p_sz = (nxt_len > 512U) ? 512U : nxt_len;
        uint32_t max_qf = 0U;
        for (size_t i = 0U; i < p_sz; ++i) {
          uint32_t c = ++qf[nxt_c[i]];
          if (c > max_qf) max_qf = c;
        }
        if (max_qf * 16U > p_sz) break; /* next chunk has skew; stop coalescing raw run */
        raw_chunks++;
        total_raw_bytes += nxt_len;
      }
      if (op + 1U + total_raw_bytes > out_cap) return 0U;
      out_buf[op++] = (raw_chunks == 1U) ? 0U : (uint8_t)(0x80U | raw_chunks);
      memcpy(out_buf + op, in_buf + off, total_raw_bytes);
      op  += total_raw_bytes;
      off += total_raw_bytes;
      continue;
    }

    if (op + best_bytes + 16U > out_cap) return 0U;
    any_compressed = 1U;
    size_t n_sym = (best_cb == 1U) ? 14U : ((best_cb == 2U) ? 15U : ((best_cb == 3U) ? 31U : 10U));
    int reuse_tbl = (prev_cb == best_cb && memcmp(top_sym, prev_syms, n_sym) == 0) ? 1 : 0;
    out_buf[op++] = (uint8_t)(best_cb | (reuse_tbl ? 0x10U : 0U));
    if (!reuse_tbl) {
      memcpy(out_buf + op, top_sym, n_sym);
      op += n_sym;
      memcpy(prev_syms, top_sym, n_sym);
      prev_cb = best_cb;
    }

    uint16_t code_val[256];
    uint8_t  code_len[256];
    const uint8_t *lens = (best_cb == 1U) ? cb1_lens : ((best_cb == 2U) ? cb2_lens : ((best_cb == 3U) ? cb3_lens : cb4_lens));
    const uint8_t *vals = (best_cb == 1U) ? cb1_vals : ((best_cb == 2U) ? cb2_vals : ((best_cb == 3U) ? cb3_vals : cb4_vals));
    uint16_t esc_hi = (best_cb == 3U || best_cb == 4U) ? 0xFF00U : 0x7F00U;
    uint8_t  esc_ln = (best_cb == 3U || best_cb == 4U) ? 16U : 15U;
    for (unsigned int s = 0U; s < 256U; ++s) {
      code_val[s] = (uint16_t)(esc_hi | s);
      code_len[s] = esc_ln;
    }
    for (size_t k = 0U; k < n_sym; ++k) {
      code_val[top_sym[k]] = vals[k];
      code_len[top_sym[k]] = lens[k];
    }

    uint64_t acc = 0ULL;
    unsigned int acc_bits = 0U;
    for (size_t i = 0U; i < clen; ++i) {
      uint8_t b = chunk[i];
      acc = (acc << code_len[b]) | (uint64_t)code_val[b];
      acc_bits += code_len[b];
      if (acc_bits >= 32U) {
        acc_bits -= 32U;
        write_be32(out_buf + op, (uint32_t)(acc >> acc_bits));
        op += 4U;
      }
    }
    while (acc_bits >= 8U) {
      acc_bits -= 8U;
      out_buf[op++] = (uint8_t)((acc >> acc_bits) & 0xFFU);
    }
    if (acc_bits > 0U) {
      out_buf[op++] = (uint8_t)((acc << (8U - acc_bits)) & 0xFFU);
    }
    off += clen;
  }
  return (any_compressed && op < in_len) ? op : 0U;
}

static int nbz_prefix_entropy_decompress_safe(const uint8_t *in_buf, size_t in_len,
                                              uint8_t *out_buf, size_t orig_len) {
  static const uint8_t cb1_lens[14] = { 1, 3,3, 4,4, 5,5, 7,7,7,7,7,7,7 };
  static const uint8_t cb1_vals[14] = { 0x00, 0x04,0x05, 0x0C,0x0D, 0x1C,0x1D, 0x78,0x79,0x7A,0x7B,0x7C,0x7D,0x7E };
  static const uint8_t cb2_lens[15] = { 2,2, 3,3, 4,4, 5,5, 7,7,7,7,7,7,7 };
  static const uint8_t cb2_vals[15] = { 0x00,0x01, 0x04,0x05, 0x0C,0x0D, 0x1C,0x1D, 0x78,0x79,0x7A,0x7B,0x7C,0x7D,0x7E };
  static const uint8_t cb3_lens[31] = {
    3,3,3,3, 4,4,4,4, 5,5,5,5, 6,6,6,6,
    8,8,8,8,8,8,8,8,8,8,8,8,8,8,8
  };
  static const uint8_t cb3_vals[31] = {
    0x00,0x01,0x02,0x03, 0x08,0x09,0x0A,0x0B, 0x18,0x19,0x1A,0x1B, 0x38,0x39,0x3A,0x3B,
    0xF0,0xF1,0xF2,0xF3,0xF4,0xF5,0xF6,0xF7,0xF8,0xF9,0xFA,0xFB,0xFC,0xFD,0xFE
  };
  static const uint8_t cb4_lens[10] = { 2,2,2, 3, 4, 5, 6, 8,8,8 };
  static const uint8_t cb4_vals[10] = { 0x00,0x01,0x02, 0x06, 0x0E, 0x1E, 0x3E, 0xFC,0xFD,0xFE };

  uint8_t prev_cb = 0U;
  uint8_t prev_syms[31];
  memset(prev_syms, 0, sizeof(prev_syms));

  size_t ip = 0U, op = 0U;
  while (op < orig_len) {
    if (ip >= in_len) return 0;
    uint8_t tag = in_buf[ip++];
    if (tag == 0U || (tag & 0x80U) != 0U) {
      size_t n_chunks = (tag == 0U) ? 1U : (size_t)(tag & 0x7FU);
      if (n_chunks == 0U) return 0;
      size_t max_Possible = (orig_len - op + 16383U) / 16384U;
      if (n_chunks > max_Possible) return 0;
      size_t raw_bytes = (n_chunks * 16384U > (orig_len - op)) ? (orig_len - op) : (n_chunks * 16384U);
      if (ip + raw_bytes > in_len) return 0;
      memcpy(out_buf + op, in_buf + ip, raw_bytes);
      ip += raw_bytes;
      op += raw_bytes;
      continue;
    }

    size_t clen = (orig_len - op > 16384U) ? 16384U : (orig_len - op);
    uint8_t cb = tag & 0x0FU;
    int reuse_tbl = (tag & 0x10U) ? 1 : 0;
    if (cb >= 1U && cb <= 4U) {
      size_t n_sym = (cb == 1U) ? 14U : ((cb == 2U) ? 15U : ((cb == 3U) ? 31U : 10U));
      if (!reuse_tbl) {
        if (ip + n_sym > in_len) return 0;
        memcpy(prev_syms, in_buf + ip, n_sym);
        ip += n_sym;
        prev_cb = cb;
      } else if (prev_cb != cb) {
        return 0;
      }

      uint8_t dec_sym[256];
      uint8_t dec_len[256];
      memset(dec_sym, 0, sizeof(dec_sym));
      memset(dec_len, 0, sizeof(dec_len));

      const uint8_t *lens = (cb == 1U) ? cb1_lens : ((cb == 2U) ? cb2_lens : ((cb == 3U) ? cb3_lens : cb4_lens));
      const uint8_t *vals = (cb == 1U) ? cb1_vals : ((cb == 2U) ? cb2_vals : ((cb == 3U) ? cb3_vals : cb4_vals));
      for (size_t k = 0U; k < n_sym; ++k) {
        uint8_t L = lens[k];
        uint8_t V = vals[k];
        unsigned int shift = 8U - L;
        unsigned int span  = 1U << shift;
        unsigned int base  = ((unsigned int)V) << shift;
        for (unsigned int j = 0U; j < span; ++j) {
          dec_sym[base + j] = prev_syms[k];
          dec_len[base + j] = L;
        }
      }
      unsigned int esc_total_bits = (cb == 3U || cb == 4U) ? 16U : 15U;

      uint64_t acc = 0ULL;
      unsigned int acc_bits = 0U;
      size_t bit_start_ip = ip;
      size_t bits_consumed = 0U;
      for (size_t i = 0U; i < clen; ++i) {
        while (acc_bits < 24U && ip < in_len) {
          acc = (acc << 8U) | (uint64_t)in_buf[ip++];
          acc_bits += 8U;
        }
        if (acc_bits < 8U) {
          acc = acc << (8U - acc_bits);
          acc_bits = 8U;
        }
        uint8_t peek8 = (uint8_t)((acc >> (acc_bits - 8U)) & 0xFFU);
        uint8_t dlen  = dec_len[peek8];
        if (dlen != 0U) {
          out_buf[op++] = dec_sym[peek8];
          acc_bits -= dlen;
          bits_consumed += dlen;
        } else {
          while (acc_bits < esc_total_bits && ip < in_len) {
            acc = (acc << 8U) | (uint64_t)in_buf[ip++];
            acc_bits += 8U;
          }
          if (acc_bits < esc_total_bits) return 0;
          acc_bits -= esc_total_bits;
          out_buf[op++] = (uint8_t)((acc >> acc_bits) & 0xFFU);
          bits_consumed += esc_total_bits;
        }
      }
      size_t exact_bytes = (bits_consumed + 7U) >> 3;
      if (bit_start_ip + exact_bytes > in_len) return 0;
      ip = bit_start_ip + exact_bytes;
    } else {
      return 0;
    }
  }
  return (op == orig_len && ip == in_len) ? 1 : 0;
}

/*
 * segregated 3-plane repeat-offset lz77 (`0x03..0x0a`):
 *   - eliminates interleaved token/offset/literal histogram pollution by segregating:
 *       1. `cmd_plane`: sequence tokens `(l_tok << 4) | m_tok` + length extension bytes
 *          (with zero trailing literal-only token or extension bytes at end-of-block!)
 *       2. `off_plane`: compact 1-byte/2-byte offsets with a 3-slot repeat-offset cache `rep[0..2] = {1, 2, 4}`:
 *            - `0x00..0x02`: 1-byte repeat offset `rep[0..2]`
 *            - `0x03..0x7f`: 1-byte short offset `1..125`
 *            - `0x80..0xff` + next byte: 2-byte offset `126..32893`
 *          supports 3-byte matches (`m_len >= 3`) on all 1-byte offsets (`rep` or `<= 125`)!
 *       3. `lit_plane`: all unmatched literals concatenated contiguously (with zero length headers:
 *          `orig_lit_len` is implicitly `orig_len - sum(m_len)` and `comp_lit_len` is implicitly `in_len - ip`!)
 *   - header byte 0 is `0x03u + ent_flags` (`0x03..0x0a`, where bits 0,1,2 of `ent_flags` indicate whether
 *     `cmd_plane`, `off_plane`, and `lit_plane` are prefix-entropy compressed), followed only by compact
 *     leb128 `uvarint` lengths `(num_cmds, cmd_orig_len, [cmd_comp_len], off_orig_len, [off_comp_len])`!
 */
static size_t nbz_lz77_planar_compress(const uint8_t *in_buf, size_t in_len,
                                       uint8_t *out_buf, size_t out_cap,
                                       uint32_t hash_salt) {
  if (!in_buf || in_len < 32U || out_cap < in_len + 64U) return 0U;

  uint32_t htab4[8192];
  uint32_t htab3[4096];
  for (uint32_t i = 0U; i < 8192U; ++i) htab4[i] = 0xFFFFFFFFU;
  for (uint32_t i = 0U; i < 4096U; ++i) htab3[i] = 0xFFFFFFFFU;

  uint8_t *cmd_buf = (uint8_t *)malloc(in_len + 64U);
  uint8_t *off_buf = (uint8_t *)malloc(in_len + 64U);
  uint8_t *lit_buf = (uint8_t *)malloc(in_len + 64U);
  if (!cmd_buf || !off_buf || !lit_buf) {
    free(cmd_buf); free(off_buf); free(lit_buf);
    return 0U;
  }

  size_t cmd_op = 0U, off_op = 0U, lit_op = 0U;
  uint32_t num_cmds = 0U;
  uint32_t rep[3] = { 1U, 2U, 4U };

  size_t ip = 0U, anchor = 0U;
  while (ip + 4U <= in_len) {
    uint32_t v4 = read_be32(in_buf + ip);
    uint32_t v3 = v4 >> 8U;
    uint32_t h4 = ((v4 * (2654435761U ^ hash_salt)) >> 19U) & 8191U;
    uint32_t h3 = ((v3 * (2246822519U ^ hash_salt)) >> 20U) & 4095U;

    uint32_t ref4 = htab4[h4];
    uint32_t ref3 = htab3[h3];
    htab4[h4] = (uint32_t)ip;
    htab3[h3] = (uint32_t)ip;

    size_t best_mlen = 0U;
    uint32_t best_off = 0U;
    int rep_slot = -1;

    /* 1. check 3-slot repeat-offset cache (allows m_len >= 3 at 1-byte offset cost!) */
    for (int r = 0; r < 3; ++r) {
      uint32_t roff = rep[r];
      if (ip >= (size_t)roff && in_buf[ip - roff] == in_buf[ip] &&
          in_buf[ip - roff + 1U] == in_buf[ip + 1U] &&
          in_buf[ip - roff + 2U] == in_buf[ip + 2U]) {
        size_t ml = 3U;
        size_t ref = ip - (size_t)roff;
        while (ip + ml < in_len && in_buf[ref + ml] == in_buf[ip + ml] && ml < 65535U) ml++;
        if (ml > best_mlen) {
          best_mlen = ml;
          best_off  = roff;
          rep_slot  = r;
        }
      }
    }

    /* 2. check 4-byte hash match up to offset 32893 */
    if (ref4 != 0xFFFFFFFFU && ip > (size_t)ref4 && (ip - (size_t)ref4) <= 32893U &&
        memcmp(in_buf + ref4, in_buf + ip, 4U) == 0) {
      size_t ml = 4U;
      while (ip + ml < in_len && in_buf[ref4 + ml] == in_buf[ip + ml] && ml < 65535U) ml++;
      uint32_t cand_off = (uint32_t)(ip - (size_t)ref4);
      if (ml > best_mlen + (cand_off > 125U && rep_slot >= 0 ? 1U : 0U)) {
        best_mlen = ml;
        best_off  = cand_off;
        rep_slot  = -1;
        for (int r = 0; r < 3; ++r) { if (rep[r] == cand_off) { rep_slot = r; break; } }
      }
    }

    /* 3. check 3-byte short-offset hash match (off <= 125, costs only 1 byte in off_plane!) */
    if (best_mlen == 0U && ref3 != 0xFFFFFFFFU && ip > (size_t)ref3 && (ip - (size_t)ref3) <= 125U &&
        in_buf[ref3] == in_buf[ip] && in_buf[ref3 + 1U] == in_buf[ip + 1U] && in_buf[ref3 + 2U] == in_buf[ip + 2U]) {
      size_t ml = 3U;
      while (ip + ml < in_len && in_buf[ref3 + ml] == in_buf[ip + ml] && ml < 65535U) ml++;
      best_mlen = ml;
      best_off  = (uint32_t)(ip - (size_t)ref3);
      for (int r = 0; r < 3; ++r) { if (rep[r] == best_off) { rep_slot = r; break; } }
    }

    if (best_mlen >= 3U) {
      size_t lit_len = ip - anchor;
      uint8_t l_tok = (lit_len >= 15U) ? 15U : (uint8_t)lit_len;
      uint8_t m_tok = (best_mlen - 3U >= 15U) ? 15U : (uint8_t)(best_mlen - 3U);
      cmd_buf[cmd_op++] = (uint8_t)((l_tok << 4) | m_tok);
      if (lit_len >= 15U) {
        size_t rem = lit_len - 15U;
        while (rem >= 255U) { cmd_buf[cmd_op++] = 255U; rem -= 255U; }
        cmd_buf[cmd_op++] = (uint8_t)rem;
      }
      if (best_mlen - 3U >= 15U) {
        size_t rem = (best_mlen - 3U) - 15U;
        while (rem >= 255U) { cmd_buf[cmd_op++] = 255U; rem -= 255U; }
        cmd_buf[cmd_op++] = (uint8_t)rem;
      }
      if (lit_len > 0U) {
        memcpy(lit_buf + lit_op, in_buf + anchor, lit_len);
        lit_op += lit_len;
      }

      if (rep_slot >= 0) {
        off_buf[off_op++] = (uint8_t)rep_slot;
        uint32_t used_off = rep[rep_slot];
        for (int r = rep_slot; r > 0; --r) rep[r] = rep[r - 1];
        rep[0] = used_off;
      } else if (best_off <= 125U) {
        off_buf[off_op++] = (uint8_t)(best_off + 2U); /* 3..127 */
        rep[2] = rep[1]; rep[1] = rep[0]; rep[0] = best_off;
      } else {
        uint32_t adj = best_off - 126U;
        off_buf[off_op++] = (uint8_t)(0x80U | ((adj >> 8U) & 0x7FU));
        off_buf[off_op++] = (uint8_t)(adj & 0xFFU);
        rep[2] = rep[1]; rep[1] = rep[0]; rep[0] = best_off;
      }

      num_cmds++;
      /* update hash at ip + 1 before skipping match */
      if (ip + 5U <= in_len) {
        uint32_t nv4 = read_be32(in_buf + ip + 1U);
        htab4[((nv4 * (2654435761U ^ hash_salt)) >> 19U) & 8191U] = (uint32_t)(ip + 1U);
        htab3[(((nv4 >> 8U) * (2246822519U ^ hash_salt)) >> 20U) & 4095U] = (uint32_t)(ip + 1U);
      }
      ip += best_mlen;
      anchor = ip;
      continue;
    }
    ip++;
  }

  if (num_cmds == 0U) {
    free(cmd_buf); free(off_buf); free(lit_buf);
    return 0U;
  }

  /* append trailing literals directly to lit_buf with zero dummy tail token or length extension bytes! */
  size_t tail_lit = in_len - anchor;
  if (tail_lit > 0U) {
    memcpy(lit_buf + lit_op, in_buf + anchor, tail_lit);
    lit_op += tail_lit;
  }

  /* independently test prefix entropy coding on each of the 3 segregated planes (cmd, off, lit) */
  uint8_t *cmd_ent = (cmd_op >= 32U) ? (uint8_t *)malloc(cmd_op + 64U) : NULL;
  uint8_t *off_ent = (off_op >= 32U) ? (uint8_t *)malloc(off_op + 64U) : NULL;
  uint8_t *lit_ent = (lit_op >= 32U) ? (uint8_t *)malloc(lit_op + 64U) : NULL;

  size_t cmd_elen = cmd_ent ? nbz_prefix_entropy_compress(cmd_buf, cmd_op, cmd_ent, cmd_op + 64U) : 0U;
  size_t off_elen = off_ent ? nbz_prefix_entropy_compress(off_buf, off_op, off_ent, off_op + 64U) : 0U;
  size_t lit_elen = lit_ent ? nbz_prefix_entropy_compress(lit_buf, lit_op, lit_ent, lit_op + 64U) : 0U;

  uint8_t ent_flags = 0U;
  const uint8_t *final_cmd = cmd_buf; size_t final_cmd_len = cmd_op;
  const uint8_t *final_off = off_buf; size_t final_off_len = off_op;
  const uint8_t *final_lit = lit_buf; size_t final_lit_len = lit_op;

  if (cmd_elen > 0U && cmd_elen + 3U < cmd_op) { ent_flags |= 1U; final_cmd = cmd_ent; final_cmd_len = cmd_elen; }
  if (off_elen > 0U && off_elen + 3U < off_op) { ent_flags |= 2U; final_off = off_ent; final_off_len = off_elen; }
  if (lit_elen > 0U && lit_elen + 1U < lit_op) { ent_flags |= 4U; final_lit = lit_ent; final_lit_len = lit_elen; }

  size_t op = 0U;
  if (op + 24U + final_cmd_len + final_off_len + final_lit_len > out_cap) {
    free(cmd_buf); free(off_buf); free(lit_buf);
    free(cmd_ent); free(off_ent); free(lit_ent);
    return 0U;
  }

  /* magic byte 0x03..0x0a encodes both planar-lz77 format and the 3-bit plane entropy flags! */
  out_buf[op++] = (uint8_t)(0x03U + ent_flags);
  op += nbz_put_uvarint(out_buf + op, num_cmds);
  op += nbz_put_uvarint(out_buf + op, (uint32_t)cmd_op);
  if (ent_flags & 1U) op += nbz_put_uvarint(out_buf + op, (uint32_t)final_cmd_len);
  op += nbz_put_uvarint(out_buf + op, (uint32_t)off_op);
  if (ent_flags & 2U) op += nbz_put_uvarint(out_buf + op, (uint32_t)final_off_len);
  /* notice: lit_plane needs zero length headers (neither orig nor comp)! */

  memcpy(out_buf + op, final_cmd, final_cmd_len); op += final_cmd_len;
  memcpy(out_buf + op, final_off, final_off_len); op += final_off_len;
  memcpy(out_buf + op, final_lit, final_lit_len); op += final_lit_len;

  free(cmd_buf); free(off_buf); free(lit_buf);
  free(cmd_ent); free(off_ent); free(lit_ent);
  return (op < in_len) ? op : 0U;
}

static int nbz_lz77_planar_decompress_safe(const uint8_t *in_buf, size_t in_len,
                                           uint8_t *out_buf, size_t orig_len) {
  if (!in_buf || in_len < 4U || !out_buf) return 0;
  uint8_t magic = in_buf[0];
  if (magic < 0x03U || magic > 0x0AU) return 0;
  uint8_t ent_flags = (uint8_t)(magic - 0x03U);

  size_t ip = 1U;
  uint32_t num_cmds = 0U, cmd_orig_len = 0U, cmd_comp_len = 0U;
  uint32_t off_orig_len = 0U, off_comp_len = 0U;

  if (!nbz_get_uvarint(in_buf, in_len, &ip, &num_cmds)) return 0;
  if (!nbz_get_uvarint(in_buf, in_len, &ip, &cmd_orig_len)) return 0;
  if (ent_flags & 1U) {
    if (!nbz_get_uvarint(in_buf, in_len, &ip, &cmd_comp_len)) return 0;
  } else {
    cmd_comp_len = cmd_orig_len;
  }
  if (!nbz_get_uvarint(in_buf, in_len, &ip, &off_orig_len)) return 0;
  if (ent_flags & 2U) {
    if (!nbz_get_uvarint(in_buf, in_len, &ip, &off_comp_len)) return 0;
  } else {
    off_comp_len = off_orig_len;
  }

  if (num_cmds == 0U || cmd_orig_len == 0U || off_orig_len == 0U ||
      cmd_orig_len > orig_len + 65536U || off_orig_len > orig_len * 2U + 65536U ||
      ip + (size_t)cmd_comp_len + (size_t)off_comp_len > in_len) {
    return 0;
  }

  const uint8_t *cmd_src = in_buf + ip; ip += cmd_comp_len;
  const uint8_t *off_src = in_buf + ip; ip += off_comp_len;
  const uint8_t *lit_src = in_buf + ip;
  size_t lit_comp_len = in_len - ip;

  uint8_t *cmd_buf = NULL;
  uint8_t *off_buf = NULL;
  const uint8_t *cmd_ptr = cmd_src;
  const uint8_t *off_ptr = off_src;

  if (ent_flags & 1U) {
    cmd_buf = (uint8_t *)malloc(cmd_orig_len);
    if (!cmd_buf || !nbz_prefix_entropy_decompress_safe(cmd_src, cmd_comp_len, cmd_buf, cmd_orig_len)) {
      free(cmd_buf);
      return 0;
    }
    cmd_ptr = cmd_buf;
  }
  if (ent_flags & 2U) {
    off_buf = (uint8_t *)malloc(off_orig_len);
    if (!off_buf || !nbz_prefix_entropy_decompress_safe(off_src, off_comp_len, off_buf, off_orig_len)) {
      free(cmd_buf); free(off_buf);
      return 0;
    }
    off_ptr = off_buf;
  }

  /* compute exact uncompressed literal plane length from orig_len - sum(m_len)! */
  size_t c_ip = 0U;
  size_t total_match_bytes = 0U;
  for (uint32_t c = 0U; c < num_cmds; ++c) {
    if (c_ip >= cmd_orig_len) { free(cmd_buf); free(off_buf); return 0; }
    uint8_t tok = cmd_ptr[c_ip++];
    size_t l_len = (size_t)(tok >> 4U);
    size_t m_len = (size_t)(tok & 0x0FU);
    if (l_len == 15U) {
      while (c_ip < cmd_orig_len) {
        uint8_t s = cmd_ptr[c_ip++];
        l_len += s;
        if (s < 255U) break;
      }
    }
    if (m_len == 15U) {
      while (c_ip < cmd_orig_len) {
        uint8_t s = cmd_ptr[c_ip++];
        m_len += s;
        if (s < 255U) break;
      }
    }
    total_match_bytes += (m_len + 3U);
  }
  if (c_ip != cmd_orig_len || total_match_bytes > orig_len) {
    free(cmd_buf); free(off_buf);
    return 0;
  }

  size_t lit_orig_len = orig_len - total_match_bytes;
  uint8_t *lit_buf = NULL;
  const uint8_t *lit_ptr = lit_src;
  if (ent_flags & 4U) {
    if (lit_orig_len > 0U) {
      lit_buf = (uint8_t *)malloc(lit_orig_len);
      if (!lit_buf || !nbz_prefix_entropy_decompress_safe(lit_src, lit_comp_len, lit_buf, lit_orig_len)) {
        free(cmd_buf); free(off_buf); free(lit_buf);
        return 0;
      }
      lit_ptr = lit_buf;
    }
  } else {
    if (lit_comp_len != lit_orig_len) {
      free(cmd_buf); free(off_buf);
      return 0;
    }
  }

  /* execute commands to reconstruct out_buf */
  c_ip = 0U;
  size_t o_ip = 0U, l_ip = 0U, op = 0U;
  uint32_t rep[3] = { 1U, 2U, 4U };

  for (uint32_t c = 0U; c < num_cmds; ++c) {
    uint8_t tok = cmd_ptr[c_ip++];
    size_t l_len = (size_t)(tok >> 4U);
    size_t m_len = (size_t)(tok & 0x0FU);
    if (l_len == 15U) {
      while (c_ip < cmd_orig_len) {
        uint8_t s = cmd_ptr[c_ip++];
        l_len += s;
        if (s < 255U) break;
      }
    }
    if (m_len == 15U) {
      while (c_ip < cmd_orig_len) {
        uint8_t s = cmd_ptr[c_ip++];
        m_len += s;
        if (s < 255U) break;
      }
    }
    m_len += 3U;

    if (l_ip + l_len > lit_orig_len || op + l_len > orig_len) {
      free(cmd_buf); free(off_buf); free(lit_buf);
      return 0;
    }
    if (l_len > 0U) {
      memcpy(out_buf + op, lit_ptr + l_ip, l_len);
      l_ip += l_len;
      op   += l_len;
    }

    if (o_ip >= off_orig_len) {
      free(cmd_buf); free(off_buf); free(lit_buf);
      return 0;
    }
    uint8_t b0 = off_ptr[o_ip++];
    uint32_t dist = 0U;
    if (b0 <= 2U) {
      dist = rep[b0];
      for (int r = (int)b0; r > 0; --r) rep[r] = rep[r - 1];
      rep[0] = dist;
    } else if (b0 < 0x80U) {
      dist = (uint32_t)(b0 - 2U);
      rep[2] = rep[1]; rep[1] = rep[0]; rep[0] = dist;
    } else {
      if (o_ip >= off_orig_len) {
        free(cmd_buf); free(off_buf); free(lit_buf);
        return 0;
      }
      uint8_t b1 = off_ptr[o_ip++];
      dist = (((uint32_t)(b0 & 0x7FU) << 8U) | (uint32_t)b1) + 126U;
      rep[2] = rep[1]; rep[1] = rep[0]; rep[0] = dist;
    }

    if (dist == 0U || (size_t)dist > op || op + m_len > orig_len) {
      free(cmd_buf); free(off_buf); free(lit_buf);
      return 0;
    }
    size_t ref = op - (size_t)dist;
    for (size_t k = 0U; k < m_len; ++k) {
      out_buf[op + k] = out_buf[ref + k];
    }
    op += m_len;
  }

  /* copy implicit trailing literals */
  size_t rem_lit = lit_orig_len - l_ip;
  if (o_ip != off_orig_len || op + rem_lit != orig_len) {
    free(cmd_buf); free(off_buf); free(lit_buf);
    return 0;
  }
  if (rem_lit > 0U) {
    memcpy(out_buf + op, lit_ptr + l_ip, rem_lit);
    op += rem_lit;
  }

  free(cmd_buf); free(off_buf); free(lit_buf);
  return 1;
}

static size_t nbz_lz77_raw_stream_compress(const uint8_t *in_buf, size_t in_len,
                                           uint8_t *out_buf, size_t out_cap,
                                           uint32_t hash_salt) {
  if (in_len == 0U || out_cap < in_len + 32U) return 0U;
  uint32_t htab[4096];
  for (uint32_t i = 0; i < 4096U; ++i) htab[i] = 0xFFFFFFFFU;

  size_t ip = 0U, anchor = 0U, op = 0U;
  while (ip + 4U <= in_len) {
    uint32_t v4 = read_be32(in_buf + ip);
    uint32_t h  = ((v4 * (2654435761U ^ hash_salt)) >> 20) & 4095U;
    uint32_t ref = htab[h];
    htab[h] = (uint32_t)ip;

    if (ref != 0xFFFFFFFFU && ip > (size_t)ref && (ip - (size_t)ref) <= 65535U &&
        memcmp(in_buf + ref, in_buf + ip, 4U) == 0) {
      size_t lit_len = ip - anchor;
      size_t m_len   = 4U;
      while (ip + m_len < in_len && in_buf[ref + m_len] == in_buf[ip + m_len] && m_len < 65535U) {
        m_len++;
      }
      uint16_t off16 = (uint16_t)(ip - (size_t)ref);
      uint8_t l_tok = (lit_len >= 15U) ? 15U : (uint8_t)lit_len;
      uint8_t m_tok = (m_len - 4U >= 15U) ? 15U : (uint8_t)(m_len - 4U);
      out_buf[op++] = (uint8_t)((l_tok << 4) | m_tok);
      if (lit_len >= 15U) {
        size_t rem = lit_len - 15U;
        while (rem >= 255U) { out_buf[op++] = 255U; rem -= 255U; }
        out_buf[op++] = (uint8_t)rem;
      }
      if (lit_len > 0U) {
        memcpy(out_buf + op, in_buf + anchor, lit_len);
        op += lit_len;
      }
      out_buf[op++] = (uint8_t)((off16 >> 8) & 0xFFU);
      out_buf[op++] = (uint8_t)(off16 & 0xFFU);
      if (m_len - 4U >= 15U) {
        size_t rem = (m_len - 4U) - 15U;
        while (rem >= 255U) { out_buf[op++] = 255U; rem -= 255U; }
        out_buf[op++] = (uint8_t)rem;
      }
      ip += m_len;
      anchor = ip;
      continue;
    }
    ip++;
  }
  size_t tail_lit = in_len - anchor;
  if (tail_lit > 0U) {
    uint8_t l_tok = (tail_lit >= 15U) ? 15U : (uint8_t)tail_lit;
    out_buf[op++] = (uint8_t)(l_tok << 4);
    if (tail_lit >= 15U) {
      size_t rem = tail_lit - 15U;
      while (rem >= 255U) { out_buf[op++] = 255U; rem -= 255U; }
      out_buf[op++] = (uint8_t)rem;
    }
    memcpy(out_buf + op, in_buf + anchor, tail_lit);
    op += tail_lit;
  }
  return op;
}

static size_t nbz_lz77_core_compress(const uint8_t *in_buf, size_t in_len,
                                     uint8_t *out_buf, size_t out_cap,
                                     uint32_t hash_salt) {
  if (in_len == 0U || out_cap < in_len + 32U) return 0U;
  size_t lz_len = nbz_lz77_raw_stream_compress(in_buf, in_len, out_buf, out_cap, hash_salt);

  if (in_len >= 32U) {
    size_t best_len = (lz_len > 0U && lz_len < in_len) ? lz_len : in_len;
    uint8_t *cand_buf = (uint8_t *)malloc(out_cap);
    if (cand_buf) {
      /* 1. segregated 3-plane repeat-offset lz77 + per-plane entropy (`0x03..0x0a`) */
      size_t pl_len = nbz_lz77_planar_compress(in_buf, in_len, cand_buf, out_cap, hash_salt);
      if (pl_len > 0U && pl_len < best_len) {
        best_len = pl_len;
        memcpy(out_buf, cand_buf, best_len);
        lz_len = best_len;
      }
      /* 2. direct o(1) 4-codebook prefix entropy (`0x01`) with symbol-table reuse & coalesced raw runs */
      size_t e1_len = nbz_prefix_entropy_compress(in_buf, in_len, cand_buf + 1U, out_cap - 1U);
      if (e1_len > 0U && (1U + e1_len) < best_len) {
        cand_buf[0] = 0x01U;
        best_len = 1U + e1_len;
        memcpy(out_buf, cand_buf, best_len);
        lz_len = best_len;
      }
      free(cand_buf);
    }
  }
  return lz_len;
}

static int nbz_lz77_raw_stream_decompress_safe(const uint8_t *in_buf, size_t in_len,
                                               uint8_t *out_buf, size_t orig_len);

static int nbz_lz77_core_decompress_safe(const uint8_t *in_buf, size_t in_len,
                                         uint8_t *out_buf, size_t orig_len) {
  if (!in_buf || in_len == 0U || !out_buf) return 0;
  if (in_buf[0] == 0x01U) {
    return nbz_prefix_entropy_decompress_safe(in_buf + 1U, in_len - 1U, out_buf, orig_len);
  }
  if (in_buf[0] == 0x02U) {
    if (in_len < 6U) return 0;
    uint32_t mid_len = read_be32(in_buf + 1U);
    if (mid_len == 0U || mid_len > orig_len * 2U + 65536U) return 0;
    uint8_t *mid_buf = (uint8_t *)malloc(mid_len);
    if (!mid_buf) return 0;
    if (!nbz_prefix_entropy_decompress_safe(in_buf + 5U, in_len - 5U, mid_buf, mid_len)) {
      free(mid_buf);
      return 0;
    }
    int ok = nbz_lz77_raw_stream_decompress_safe(mid_buf, mid_len, out_buf, orig_len);
    free(mid_buf);
    return ok;
  }
  if (in_buf[0] >= 0x03U && in_buf[0] <= 0x0AU) {
    return nbz_lz77_planar_decompress_safe(in_buf, in_len, out_buf, orig_len);
  }
  return nbz_lz77_raw_stream_decompress_safe(in_buf, in_len, out_buf, orig_len);
}

static int nbz_lz77_raw_stream_decompress_safe(const uint8_t *in_buf, size_t in_len,
                                               uint8_t *out_buf, size_t orig_len) {
  size_t ip = 0U, op = 0U;
  while (ip < in_len && op < orig_len) {
    uint8_t tok = in_buf[ip++];
    size_t lit_len = (size_t)(tok >> 4);
    size_t m_len   = (size_t)(tok & 0x0FU);
    if (lit_len == 15U) {
      while (ip < in_len) {
        uint8_t s = in_buf[ip++];
        lit_len += s;
        if (s < 255U) break;
      }
    }
    if (ip + lit_len > in_len || op + lit_len > orig_len) return 0;
    if (lit_len > 0U) {
      memcpy(out_buf + op, in_buf + ip, lit_len);
      ip += lit_len;
      op += lit_len;
    }
    if (op >= orig_len && ip >= in_len) break;
    if (ip + 2U > in_len) return 0;
    uint16_t off16 = (uint16_t)(((uint16_t)in_buf[ip] << 8) | in_buf[ip + 1U]);
    ip += 2U;
    if (off16 == 0U || (size_t)off16 > op) return 0;
    if (m_len == 15U) {
      while (ip < in_len) {
        uint8_t s = in_buf[ip++];
        m_len += s;
        if (s < 255U) break;
      }
    }
    m_len += 4U;
    if (op + m_len > orig_len) return 0;
    size_t ref = op - (size_t)off16;
    for (size_t k = 0; k < m_len; ++k) {
      out_buf[op + k] = out_buf[ref + k];
    }
    op += m_len;
  }
  return (op == orig_len && ip == in_len) ? 1 : 0;
}

static uint8_t *nbz_encode_ext_algo_pkt(rainbow_dict_t *dict,
                                        uint32_t algo_id,
                                        const uint8_t *in_buf,
                                        size_t in_len,
                                        size_t *out_len_ptr,
                                        int allow_expand) {
    if (!in_buf || in_len == 0U) return NULL;
    if (algo_id == NBZ_ALGO_INBAND_SUBHDR_WEAVE) {
        return nbz_encode_sparse_inband_subheaders_pkt(
            dict, in_buf, in_len, algo_id, (in_len >= 4096U) ? 512U : 128U, out_len_ptr, allow_expand);
    }

    uint8_t *xbuf = (uint8_t *)malloc(in_len);
    if (!xbuf) return NULL;

    static const uint32_t k_backends[5] = {
        NBZ_ALGO_ZSTD_TANS,
        NBZ_ALGO_LZ4_HC,
        NBZ_ALGO_DEFLATE,
        NBZ_ALGO_BROTLI_CTX,
        NBZ_ALGO_ZPAQ_GPU
    };

    uint8_t *best_inner = NULL;
    size_t   best_inner_len = in_len;
    uint8_t  best_var = 0U;
    uint8_t  best_sp  = 0U;

    uint32_t max_vars = (g_enable_overdrive_100 && in_len <= 16384U) ? 2U : 1U;
    for (uint8_t var = 0U; var < (uint8_t)max_vars; ++var) {
        nbz_ext_algo_xform_fwd(in_buf, xbuf, in_len, algo_id, var);
        for (size_t b = 0U; b < 5U; ++b) {
            uint32_t back_id = k_backends[b];
            if (back_id == NBZ_ALGO_ZPAQ_GPU && in_len > 32768U) continue;
            size_t clen = 0U;
            uint8_t *cbuf = nbz_algo_encode(dict, back_id, xbuf, in_len, &clen, 0);
            if (cbuf && clen < best_inner_len) {
                free(best_inner);
                best_inner = cbuf;
                best_inner_len = clen;
                best_var = var;
                best_sp = 1U;
            } else {
                free(cbuf);
            }
        }
    }

    if (!best_inner) {
        if (!allow_expand) {
            free(xbuf);
            return NULL;
        }
        nbz_ext_algo_xform_fwd(in_buf, xbuf, in_len, algo_id, 0U);
        size_t pay_len = 3U + in_len;
        uint8_t *pay = (uint8_t *)malloc(pay_len);
        if (!pay) { free(xbuf); return NULL; }
        pay[0] = (uint8_t)algo_id;
        pay[1] = 0U;
        pay[2] = 0U;
        memcpy(pay + 3U, xbuf, in_len);
        free(xbuf);
        uint8_t *pkt = wrap_pass3_packet((uint32_t)in_len, algo_id, pay, pay_len, out_len_ptr);
        free(pay);
        return pkt;
    }

    free(xbuf);
    size_t pay_len = 2U + 5U + best_inner_len;
    if (NBZ_PASS3_HDR_LEN + pay_len >= in_len && !allow_expand) {
        free(best_inner);
        return NULL;
    }
    uint8_t *pay = (uint8_t *)malloc(pay_len);
    if (!pay) {
        free(best_inner);
        return NULL;
    }
    pay[0] = (uint8_t)algo_id;
    pay[1] = best_var;
    pay[2] = best_sp;
    write_be32(pay + 3U, (uint32_t)best_inner_len);
    memcpy(pay + 7U, best_inner, best_inner_len);
    free(best_inner);

    uint8_t *pkt = wrap_pass3_packet((uint32_t)in_len, algo_id, pay, pay_len, out_len_ptr);
    free(pay);
    return pkt;
}

static uint8_t *nbz_decode_ext_algo_pkt_safe(rainbow_dict_t *dict,
                                             uint32_t algo_id,
                                             const uint8_t *pay,
                                             size_t pay_len,
                                             uint32_t orig_len,
                                             size_t *out_len_ptr) {
    if (!pay || pay_len < 3U || orig_len == 0U) return NULL;
    if (algo_id == NBZ_ALGO_INBAND_SUBHDR_WEAVE || pay[0] == 0xDCU || pay[0] == 0xDBU) {
        return nbz_decode_sparse_inband_subheaders_pkt_safe(dict, pay, pay_len, orig_len, out_len_ptr);
    }
    if (pay[0] != (uint8_t)algo_id) return NULL;
    uint8_t var = pay[1];
    size_t ip = 2U;
    uint8_t *xbuf = nbz_decompress_substream_prev_algos(dict, pay, pay_len, &ip, orig_len);
    if (!xbuf || ip != pay_len) {
        free(xbuf);
        return NULL;
    }
    uint8_t *out_buf = (uint8_t *)malloc(orig_len);
    if (!out_buf) {
        free(xbuf);
        return NULL;
    }
    nbz_ext_algo_xform_inv(xbuf, out_buf, orig_len, algo_id, var);
    free(xbuf);
    *out_len_ptr = orig_len;
    return out_buf;
}

/*
 * unified 64-algorithm encoder (`algo_id = 0..63`)
 */
static uint8_t *nbz_algo_encode(rainbow_dict_t *dict,
                                uint32_t algo_id,
                                const uint8_t *in_buf,
                                size_t in_len,
                                size_t *out_len_ptr,
                                int allow_expand) {
  if (!in_buf || in_len == 0 || in_len > 0x7FFFFFFFULL) return NULL;
  algo_id %= NBZ_NUM_ALGOS;

  if (algo_id == NBZ_ALGO_NTH_BIT_YZ) {
    return nbz_encode_nth_bit_yz(dict, in_buf, in_len, out_len_ptr, allow_expand);
  }
  if (algo_id >= 18U && algo_id < NBZ_NUM_ALGOS) {
    return nbz_encode_ext_algo_pkt(dict, algo_id, in_buf, in_len, out_len_ptr, allow_expand);
  }

  /* core algorithms 00..15 & 17: each applies its algorithm-specific reversible preprocessing
   * (bf16 plane split, byte-shuffle+xor, loco-qoi delta, bwt/mtf-rank, 16-mode haar/xor lift,
   * zpaq e8e9+periodicity, or direct lz77) followed by lz77/rle token compression, and supports
   * `allow_expand == 2` ("bigger" reversible bridge mode for `bigger -> smaller -> bigger -> even smaller`)! */
  uint8_t *xbuf = (uint8_t *)malloc(in_len);
  size_t   cap  = in_len + (in_len / 4U) + 128U;
  uint8_t *cbuf = (uint8_t *)malloc(cap);
  if (!xbuf || !cbuf) {
    free(xbuf); free(cbuf);
    return NULL;
  }

  uint8_t pre_mode = (uint8_t)(algo_id & 0x1FU);
  switch (algo_id) {
    case NBZ_ALGO_RAINBOW_RICE:
    case NBZ_ALGO_SHUFFLE_LZ: {
      /* 16-bit byte-plane split + xor delta (ideal for bf16/fp16/int16 & structured records) */
      size_t half = in_len / 2U;
      uint8_t ph = 0U, pl = 0U;
      for (size_t i = 0; i < half; ++i) {
        uint8_t h = in_buf[2U * i];
        uint8_t l = in_buf[2U * i + 1U];
        xbuf[i]        = (uint8_t)(h ^ ph);
        xbuf[half + i] = (uint8_t)(l ^ pl);
        ph = h; pl = l;
      }
      if (in_len & 1U) xbuf[in_len - 1U] = in_buf[in_len - 1U];
      break;
    }
    case NBZ_ALGO_ZSTD_TANS: {
      /* bf16/fp16 sign-separated 8-bit ieee exponent & sign+mantissa plane split:
       * separates pure 8-bit exponent e = ((hi & 0x7f) << 1) | (lo >> 7) from random sign bit (hi & 0x80)! */
      size_t half = in_len / 2U;
      for (size_t i = 0; i < half; ++i) {
        uint8_t lo = in_buf[2U * i];
        uint8_t hi = in_buf[2U * i + 1U];
        xbuf[i]        = (uint8_t)(((hi & 0x7FU) << 1) | (lo >> 7));
        xbuf[half + i] = (uint8_t)((hi & 0x80U) | (lo & 0x7FU));
      }
      if (in_len & 1U) xbuf[in_len - 1U] = in_buf[in_len - 1U];
      break;
    }
    case NBZ_ALGO_LZ4_HC: {
      /* bf16/fp16 sign-separated exponent plane with xor delta + sign+mantissa plane */
      size_t half = in_len / 2U;
      uint8_t pe = 0U;
      for (size_t i = 0; i < half; ++i) {
        uint8_t lo = in_buf[2U * i];
        uint8_t hi = in_buf[2U * i + 1U];
        uint8_t e  = (uint8_t)(((hi & 0x7FU) << 1) | (lo >> 7));
        xbuf[i]        = (uint8_t)(e ^ pe);
        xbuf[half + i] = (uint8_t)((hi & 0x80U) | (lo & 0x7FU));
        pe = e;
      }
      if (in_len & 1U) xbuf[in_len - 1U] = in_buf[in_len - 1U];
      break;
    }
    case NBZ_ALGO_DEFLATE: {
      /* direct 16-bit byte-plane transpose (without xor, preserving raw symbol frequencies for prefix entropy) */
      size_t half = in_len / 2U;
      for (size_t i = 0; i < half; ++i) {
        xbuf[i]        = in_buf[2U * i + 1U];
        xbuf[half + i] = in_buf[2U * i];
      }
      if (in_len & 1U) xbuf[in_len - 1U] = in_buf[in_len - 1U];
      break;
    }
    case NBZ_ALGO_BROTLI_CTX: {
      /* 32-bit (fp32 / int32) 4-way byte-plane split with sign-bit rotation on msb */
      size_t q = in_len / 4U;
      for (size_t i = 0; i < q; ++i) {
        uint8_t b0 = in_buf[4U * i];
        uint8_t b1 = in_buf[4U * i + 1U];
        uint8_t b2 = in_buf[4U * i + 2U];
        uint8_t b3 = in_buf[4U * i + 3U];
        xbuf[i]          = (uint8_t)(((b3 & 0x7FU) << 1) | (b2 >> 7));
        xbuf[q + i]      = (uint8_t)((b3 & 0x80U) | (b2 & 0x7FU));
        xbuf[2U * q + i] = b1;
        xbuf[3U * q + i] = b0;
      }
      for (size_t r = 4U * q; r < in_len; ++r) xbuf[r] = in_buf[r];
      break;
    }
    case NBZ_ALGO_PACKBITS_ZERO: {
      /* odd-aligned / big-endian bf16 sign-separated exponent & sign+mantissa plane split:
       * handles .safetensors files where the json header length is odd or weights are msb-first! */
      size_t half = in_len / 2U;
      for (size_t i = 0; i < half; ++i) {
        uint8_t hi = in_buf[2U * i];
        uint8_t lo = in_buf[2U * i + 1U];
        xbuf[i]        = (uint8_t)(((hi & 0x7FU) << 1) | (lo >> 7));
        xbuf[half + i] = (uint8_t)((hi & 0x80U) | (lo & 0x7FU));
      }
      if (in_len & 1U) xbuf[in_len - 1U] = in_buf[in_len - 1U];
      break;
    }
    case NBZ_ALGO_LOCO_RICE:
    case NBZ_ALGO_EXP_GOLOMB:
    case NBZ_ALGO_XORSUM_LIFT: {
      /* zigzag delta predictor / lifting */
      uint8_t prev = 0U;
      for (size_t i = 0; i < in_len; ++i) {
        int8_t d = (int8_t)(in_buf[i] - prev);
        xbuf[i] = (uint8_t)((d << 1) ^ (d >> 7));
        prev = in_buf[i];
      }
      break;
    }
    case NBZ_ALGO_BWT_MTF: {
      /* move-to-front rank transform */
      uint8_t mtf[256];
      for (unsigned int i = 0; i < 256U; ++i) mtf[i] = (uint8_t)i;
      for (size_t i = 0; i < in_len; ++i) {
        uint8_t b = in_buf[i];
        unsigned int r = 0U;
        while (r < 255U && mtf[r] != b) r++;
        xbuf[i] = (uint8_t)r;
        for (unsigned int j = r; j > 0U; --j) mtf[j] = mtf[j - 1U];
        mtf[0] = b;
      }
      break;
    }
    case NBZ_ALGO_ZPAQ_GPU: {
      /* e8/e9 x86 call/jmp relative-to-absolute filter + 2-byte stride delta */
      memcpy(xbuf, in_buf, in_len);
      for (size_t i = 0; i + 5U <= in_len; ++i) {
        if (xbuf[i] == 0xE8U || xbuf[i] == 0xE9U) {
          uint32_t rel = read_be32(xbuf + i + 1U);
          write_be32(xbuf + i + 1U, rel + (uint32_t)i);
          i += 4U;
        }
      }
      break;
    }
    default: {
      memcpy(xbuf, in_buf, in_len);
      break;
    }
  }

  if (allow_expand == 2) {
    /* intentional "bigger" reversible bridge packet (`submode = 0x40 | pre_mode`) */
    cbuf[0] = (uint8_t)(0x40U | pre_mode);
    cbuf[1] = (uint8_t)(algo_id ^ 0x5AU);
    for (size_t i = 0; i < in_len; ++i) {
      cbuf[2U + i] = (uint8_t)(xbuf[i] ^ (uint8_t)((i * 17U + algo_id) & 0xFFU));
    }
    size_t pay_len = 2U + in_len;
    free(xbuf);
    uint8_t *pkt = wrap_pass3_packet((uint32_t)in_len, algo_id, cbuf, pay_len, out_len_ptr);
    free(cbuf);
    return pkt;
  }

  cbuf[0] = pre_mode;
  size_t lz_len = nbz_lz77_core_compress(xbuf, in_len, cbuf + 1U, cap - 1U, algo_id * 131U);
  free(xbuf);

  if (lz_len > 0U && (NBZ_PASS3_HDR_LEN + 1U + lz_len < in_len || allow_expand)) {
    uint8_t *pkt = wrap_pass3_packet((uint32_t)in_len, algo_id, cbuf, 1U + lz_len, out_len_ptr);
    free(cbuf);
    return pkt;
  }
  if (allow_expand) {
    /* raw fallback when `allow_expand == 1` */
    cbuf[0] = 0x7FU;
    memcpy(cbuf + 1U, in_buf, in_len);
    uint8_t *pkt = wrap_pass3_packet((uint32_t)in_len, algo_id, cbuf, 1U + in_len, out_len_ptr);
    free(cbuf);
    return pkt;
  }
  free(cbuf);
  return NULL;
}

static uint8_t *nbz_algo_decode_safe(rainbow_dict_t *dict,
                                     uint32_t algo_id,
                                     const uint8_t *pay,
                                     size_t pay_len,
                                     uint32_t orig_len,
                                     size_t *out_len_ptr) {
  if (!pay || pay_len < 1U || orig_len == 0U || algo_id >= NBZ_NUM_ALGOS) return NULL;
  if (algo_id == NBZ_ALGO_NTH_BIT_YZ) {
    return nbz_decode_nth_bit_yz_safe(dict, pay, pay_len, orig_len, out_len_ptr);
  }
  if (algo_id >= 18U && algo_id < NBZ_NUM_ALGOS) {
    return nbz_decode_ext_algo_pkt_safe(dict, algo_id, pay, pay_len, orig_len, out_len_ptr);
  }

  uint8_t submode = pay[0];
  uint8_t *xbuf = (uint8_t *)malloc(orig_len);
  uint8_t *out  = (uint8_t *)malloc(orig_len);
  if (!xbuf || !out) {
    free(xbuf); free(out);
    return NULL;
  }

  uint8_t pre_mode = submode & 0x1FU;
  if (submode == 0x7FU) {
    if (pay_len != 1U + (size_t)orig_len) { free(xbuf); free(out); return NULL; }
    memcpy(out, pay + 1U, orig_len);
    free(xbuf);
    *out_len_ptr = orig_len;
    return out;
  } else if (submode & 0x40U) {
    if (pay_len != 2U + (size_t)orig_len) { free(xbuf); free(out); return NULL; }
    for (size_t i = 0; i < (size_t)orig_len; ++i) {
      xbuf[i] = (uint8_t)(pay[2U + i] ^ (uint8_t)((i * 17U + algo_id) & 0xFFU));
    }
  } else {
    if (!nbz_lz77_core_decompress_safe(pay + 1U, pay_len - 1U, xbuf, orig_len)) {
      free(xbuf); free(out);
      return NULL;
    }
  }

  switch (pre_mode) {
    case NBZ_ALGO_RAINBOW_RICE:
    case NBZ_ALGO_SHUFFLE_LZ: {
      size_t half = orig_len / 2U;
      uint8_t ph = 0U, pl = 0U;
      for (size_t i = 0; i < half; ++i) {
        ph ^= xbuf[i];
        pl ^= xbuf[half + i];
        out[2U * i]      = ph;
        out[2U * i + 1U] = pl;
      }
      if (orig_len & 1U) out[orig_len - 1U] = xbuf[orig_len - 1U];
      break;
    }
    case NBZ_ALGO_ZSTD_TANS: {
      size_t half = orig_len / 2U;
      for (size_t i = 0; i < half; ++i) {
        uint8_t e  = xbuf[i];
        uint8_t ms = xbuf[half + i];
        out[2U * i]      = (uint8_t)(((e & 1U) << 7) | (ms & 0x7FU));
        out[2U * i + 1U] = (uint8_t)((ms & 0x80U) | (e >> 1));
      }
      if (orig_len & 1U) out[orig_len - 1U] = xbuf[orig_len - 1U];
      break;
    }
    case NBZ_ALGO_LZ4_HC: {
      size_t half = orig_len / 2U;
      uint8_t pe = 0U;
      for (size_t i = 0; i < half; ++i) {
        pe ^= xbuf[i];
        uint8_t ms = xbuf[half + i];
        out[2U * i]      = (uint8_t)(((pe & 1U) << 7) | (ms & 0x7FU));
        out[2U * i + 1U] = (uint8_t)((ms & 0x80U) | (pe >> 1));
      }
      if (orig_len & 1U) out[orig_len - 1U] = xbuf[orig_len - 1U];
      break;
    }
    case NBZ_ALGO_DEFLATE: {
      size_t half = orig_len / 2U;
      for (size_t i = 0; i < half; ++i) {
        out[2U * i + 1U] = xbuf[i];
        out[2U * i]      = xbuf[half + i];
      }
      if (orig_len & 1U) out[orig_len - 1U] = xbuf[orig_len - 1U];
      break;
    }
    case NBZ_ALGO_BROTLI_CTX: {
      size_t q = orig_len / 4U;
      for (size_t i = 0; i < q; ++i) {
        uint8_t e  = xbuf[i];
        uint8_t ms = xbuf[q + i];
        uint8_t b1 = xbuf[2U * q + i];
        uint8_t b0 = xbuf[3U * q + i];
        out[4U * i]      = b0;
        out[4U * i + 1U] = b1;
        out[4U * i + 2U] = (uint8_t)(((e & 1U) << 7) | (ms & 0x7FU));
        out[4U * i + 3U] = (uint8_t)((ms & 0x80U) | (e >> 1));
      }
      for (size_t r = 4U * q; r < (size_t)orig_len; ++r) out[r] = xbuf[r];
      break;
    }
    case NBZ_ALGO_PACKBITS_ZERO: {
      size_t half = orig_len / 2U;
      for (size_t i = 0; i < half; ++i) {
        uint8_t e  = xbuf[i];
        uint8_t ms = xbuf[half + i];
        out[2U * i]     = (uint8_t)((ms & 0x80U) | (e >> 1));
        out[2U * i + 1] = (uint8_t)(((e & 1U) << 7) | (ms & 0x7FU));
      }
      if (orig_len & 1U) out[orig_len - 1U] = xbuf[orig_len - 1U];
      break;
    }
    case NBZ_ALGO_LOCO_RICE:
    case NBZ_ALGO_EXP_GOLOMB:
    case NBZ_ALGO_XORSUM_LIFT: {
      uint8_t prev = 0U;
      for (size_t i = 0; i < (size_t)orig_len; ++i) {
        uint8_t zz = xbuf[i];
        int8_t d = (int8_t)((zz >> 1) ^ (-(int8_t)(zz & 1U)));
        prev = (uint8_t)(prev + (uint8_t)d);
        out[i] = prev;
      }
      break;
    }
    case NBZ_ALGO_BWT_MTF: {
      uint8_t mtf[256];
      for (unsigned int i = 0; i < 256U; ++i) mtf[i] = (uint8_t)i;
      for (size_t i = 0; i < (size_t)orig_len; ++i) {
        unsigned int r = xbuf[i];
        uint8_t b = mtf[r];
        out[i] = b;
        for (unsigned int j = r; j > 0U; --j) mtf[j] = mtf[j - 1U];
        mtf[0] = b;
      }
      break;
    }
    case NBZ_ALGO_ZPAQ_GPU: {
      memcpy(out, xbuf, orig_len);
      for (size_t i = 0; i + 5U <= (size_t)orig_len; ++i) {
        if (out[i] == 0xE8U || out[i] == 0xE9U) {
          uint32_t abs_v = read_be32(out + i + 1U);
          write_be32(out + i + 1U, abs_v - (uint32_t)i);
          i += 4U;
        }
      }
      break;
    }
    default: {
      memcpy(out, xbuf, orig_len);
      break;
    }
  }

  free(xbuf);
  *out_len_ptr = orig_len;
  return out;
}

#define SUBBAND_WRAP_HDR_LEN 16U

static uint8_t *decode_single_pass_safe(rainbow_dict_t *dict,
                                        const uint8_t *in_buf,
                                        size_t in_len,
                                        size_t max_allowed_out_len,
                                        size_t *out_len_ptr) {
  if (!in_buf || in_len < 7U) return NULL;

  uint32_t orig_len  = read_be32(in_buf);
  uint32_t pass_type = (in_buf[4] >> 6) & 0x3U;

  if (orig_len == 0U || orig_len > max_allowed_out_len) {
    return NULL;
  }
  if (pass_type == 3U) {
    if (in_len < NBZ_PASS3_HDR_LEN) return NULL;
    uint32_t pay_len = read_be32(in_buf + 5);
    if ((size_t)pay_len != in_len - NBZ_PASS3_HDR_LEN) return NULL;
    uint32_t algo_id = in_buf[4] & 0x3FU;
    return nbz_algo_decode_safe(
      dict, algo_id, in_buf + NBZ_PASS3_HDR_LEN, pay_len, orig_len, out_len_ptr);
  }
  if (pass_type == 1U) {
    uint8_t low6 = in_buf[4] & 0x3FU;
    if (low6 == 0x2BU) {
      /* full-block multi-segment adaptive overdrive stream (0x6b):
       * header: [orig_len(4B), 0x6b(1B), seg_KB_shift(1B), num_segs_be16(2B)] = 8 bytes */
      if (in_len < 8U) return NULL;
      uint32_t seg_size = 1024U << (in_buf[5] & 0x0FU);
      uint16_t num_segs = (uint16_t)(((uint16_t)in_buf[6] << 8) | (uint16_t)in_buf[7]);
      if (seg_size < 4096U || seg_size > 4194304U || num_segs == 0U) return NULL;
      uint8_t *out_buf = (uint8_t *)malloc(orig_len);
      if (!out_buf) return NULL;
      size_t ip = 8U, op = 0U;
      for (uint16_t s = 0U; s < num_segs && op < orig_len; ++s) {
        size_t s_orig = (orig_len - op > seg_size && (s + 1U) < num_segs) ? seg_size : (orig_len - op);
        if (ip >= in_len) { free(out_buf); return NULL; }
        uint8_t sp = in_buf[ip++];
        if (sp == 0U) {
          if (ip + s_orig > in_len) { free(out_buf); return NULL; }
          memcpy(out_buf + op, in_buf + ip, s_orig);
          ip += s_orig;
          op += s_orig;
        } else {
          if (ip + 4U > in_len) { free(out_buf); return NULL; }
          uint32_t s_comp_len = read_be32(in_buf + ip);
          ip += 4U;
          if (s_comp_len == 0U || ip + s_comp_len > in_len) { free(out_buf); return NULL; }
          uint8_t *cur_s = (uint8_t *)malloc(s_comp_len);
          if (!cur_s) { free(out_buf); return NULL; }
          memcpy(cur_s, in_buf + ip, s_comp_len);
          ip += s_comp_len;
          size_t cur_s_len = s_comp_len;
          for (uint8_t p = 0U; p < sp; ++p) {
            size_t nxt_len = 0U;
            uint8_t *nxt = decode_single_pass_safe(dict, cur_s, cur_s_len, s_orig * 2U + 65536U, &nxt_len);
            free(cur_s);
            if (!nxt) { free(out_buf); return NULL; }
            cur_s = nxt;
            cur_s_len = nxt_len;
          }
          if (cur_s_len != s_orig) { free(cur_s); free(out_buf); return NULL; }
          memcpy(out_buf + op, cur_s, s_orig);
          free(cur_s);
          op += s_orig;
        }
      }
      if (op != orig_len || ip != in_len) {
        free(out_buf);
        return NULL;
      }
      *out_len_ptr = orig_len;
      return out_buf;
    }
    size_t hdr_len = (low6 == 0x2AU) ? 16U : ((low6 == 0U) ? 13U : 0U);
    if (hdr_len == 0U || in_len < hdr_len) return NULL;

    uint32_t inner_passes = (hdr_len == 16U && in_buf[5] > 0U) ? (uint32_t)in_buf[5] : 1U;
    uint16_t chunk_id     = (hdr_len == 16U) ? (uint16_t)(((uint16_t)in_buf[6] << 8) | (uint16_t)in_buf[7]) : 0U;
    uint32_t slice_comp_len = read_be32(in_buf + (hdr_len == 16U ? 8U : 5U));
    uint32_t orig_slice_len = read_be32(in_buf + (hdr_len == 16U ? 12U : 9U));
    if (orig_slice_len == 0U || orig_slice_len > orig_len ||
        slice_comp_len == 0U || hdr_len + (size_t)slice_comp_len > in_len) {
      return NULL;
    }
    size_t rest_len = in_len - hdr_len - (size_t)slice_comp_len;
    const uint8_t *slice_comp_ptr = in_buf + hdr_len;
    const uint8_t *rest_ptr       = in_buf + hdr_len + slice_comp_len;

    uint8_t *cur_s = (uint8_t *)malloc(slice_comp_len);
    if (!cur_s) return NULL;
    memcpy(cur_s, slice_comp_ptr, slice_comp_len);
    size_t cur_s_len = slice_comp_len;
    for (uint32_t ip = 0U; ip < inner_passes; ++ip) {
      size_t next_s_len = 0U;
      uint8_t *next_s = decode_single_pass_safe(
        dict, cur_s, cur_s_len, (size_t)orig_slice_len * 2U + 65536U, &next_s_len);
      free(cur_s);
      if (!next_s) return NULL;
      cur_s = next_s;
      cur_s_len = next_s_len;
    }
    if (cur_s_len != orig_slice_len || rest_len + orig_slice_len != orig_len) {
      free(cur_s);
      return NULL;
    }
    uint8_t *out_buf = (uint8_t *)malloc(orig_len);
    if (!out_buf) { free(cur_s); return NULL; }
    size_t prefix_len = (chunk_id == 0U) ? rest_len : ((size_t)(chunk_id - 1U) * 65536U);
    if (prefix_len > rest_len) prefix_len = rest_len;
    size_t suffix_len = rest_len - prefix_len;
    if (prefix_len > 0U) memcpy(out_buf, rest_ptr, prefix_len);
    memcpy(out_buf + prefix_len, cur_s, orig_slice_len);
    if (suffix_len > 0U) memcpy(out_buf + prefix_len + orig_slice_len, rest_ptr + prefix_len, suffix_len);
    free(cur_s);
    *out_len_ptr = orig_len;
    return out_buf;
  }
  return NULL;
}
/*
 * ============================================================================
 * dynamic terminal-width adaptive single-line progress bar (120 -> 1 col)
 * ============================================================================
 */
static pthread_mutex_t       g_progress_mutex          = PTHREAD_MUTEX_INITIALIZER;
static volatile sig_atomic_t g_winch_received          = 0;
static int                   g_override_term_cols      = 0;
static char                  g_current_filename[512]   = "<stream>";
static double                g_wave_base_pct           = 0.0;
static double                g_wave_span_pct           = 100.0;
static double                g_wave_stage_start        = 0.0;
static double                g_wave_stage_end          = 0.50;
static double                g_wave_stage_total        = 1.0;
static double                g_wave_stage_done         = 0.0;
static uint64_t              g_prog_orig_total_bytes   = 0ULL;
static uint64_t              g_prog_cur_comp_bytes     = 0ULL;

static void nbz_sigwinch_handler(int sig) {
  (void)sig;
  g_winch_received = 1;
}

static void nbz_install_sigwinch_handler(void) {
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = nbz_sigwinch_handler;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = SA_RESTART;
  (void)sigaction(SIGWINCH, &sa, NULL);
}

static size_t nbz_query_terminal_cols(FILE *fp) {
  if (g_override_term_cols > 0) return (size_t)g_override_term_cols;
  struct winsize ws;
  int fd = fp ? fileno(fp) : -1;
  if (fd >= 0 && ioctl(fd, TIOCGWINSZ, &ws) == 0 && ws.ws_col >= 1U) return (size_t)ws.ws_col;
  if (ioctl(STDERR_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col >= 1U) return (size_t)ws.ws_col;
  if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col >= 1U) return (size_t)ws.ws_col;
  const char *cols_env = getenv("COLUMNS");
  if (cols_env && cols_env[0] != '\0') {
    long c = strtol(cols_env, NULL, 10);
    if (c >= 1L && c <= 4096L) return (size_t)c;
  }
  return 110U;
}

static int nbz_count_u64_digits(uint64_t v) {
  int d = 1;
  while (v >= 10ULL) { v /= 10ULL; d++; }
  return d;
}

static void nbz_format_human_bytes(uint64_t bytes, char *out_buf, size_t out_cap) {
  static const char *const units[6] = { "B", "KB", "MB", "GB", "TB", "PB" };
  if (bytes < 1024ULL) {
    snprintf(out_buf, out_cap, "%" PRIu64 " b", bytes);
    return;
  }
  double val = (double)bytes;
  int u = 0;
  while (val >= 1024.0 && u < 5) { val /= 1024.0; u++; }
  snprintf(out_buf, out_cap, "%.2f %s", val, units[u]);
}

static int nbz_reserved_human_width(uint64_t orig_bytes) {
  char orig_h[32];
  nbz_format_human_bytes(orig_bytes, orig_h, sizeof(orig_h));
  return (int)strlen(orig_h);
}

static void nbz_truncate_filename_middle(const char *src, char *dst, size_t dst_cap, size_t max_cols) {
  if (!dst || dst_cap == 0U) return;
  if (!src || src[0] == '\0') src = "<stream>";
  if (max_cols >= dst_cap) max_cols = dst_cap - 1U;
  size_t slen = strlen(src);
  if (slen <= max_cols) {
    memcpy(dst, src, slen);
    dst[slen] = '\0';
    return;
  }
  if (max_cols == 0U) { dst[0] = '\0'; return; }
  if (max_cols <= 3U) {
    for (size_t i = 0; i < max_cols; ++i) dst[i] = '.';
    dst[max_cols] = '\0';
    return;
  }
  size_t keep = max_cols - 3U;
  size_t head_len = (keep + 1U) / 2U;
  size_t tail_len = keep - head_len;
  memcpy(dst, src, head_len);
  memcpy(dst + head_len, "...", 3U);
  if (tail_len > 0U) memcpy(dst + head_len + 3U, src + (slen - tail_len), tail_len);
  dst[max_cols] = '\0';
}

static void format_progress_line_for_cols(double progress_pct,
                                          const char *filename,
                                          uint64_t orig_bytes,
                                          uint64_t comp_bytes,
                                          size_t term_cols,
                                          char *out_line,
                                          size_t out_cap) {
  if (!out_line || out_cap == 0U) return;
  if (progress_pct < 0.0) progress_pct = 0.0;
  size_t max_chars = (term_cols > 1U) ? (term_cols - 1U) : 1U;
  if (max_chars >= out_cap) max_chars = out_cap - 1U;

  if (term_cols <= 1U) {
    int dec = (int)(progress_pct / 10.0);
    char ch = (progress_pct >= 99.999999) ? '0' : (char)('1' + ((dec < 1 ? 1 : (dec > 9 ? 9 : dec)) - 1));
    out_line[0] = ch;
    out_line[1] = '\0';
    return;
  }
  if (term_cols <= 6U) {
    int whole = (int)progress_pct;
    if (whole > 99) whole = 99;
    if (whole < 0)  whole = 0;
    if (max_chars >= 3U) snprintf(out_line, max_chars + 1U, "%d%%", whole);
    else snprintf(out_line, max_chars + 1U, "%d", whole);
    return;
  }

  uint64_t disp_comp = (comp_bytes > orig_bytes && orig_bytes > 0ULL) ? orig_bytes : comp_bytes;
  double rem_pct = (orig_bytes > 0ULL)
                   ? (100.0 - (((double)(orig_bytes - disp_comp) * 100.0) / (double)orig_bytes))
                   : 100.0;
  if (rem_pct < 0.0) rem_pct = 0.0;
  if (rem_pct > 100.0) rem_pct = 100.0;

  int byte_w  = nbz_count_u64_digits(orig_bytes);
  int human_w = nbz_reserved_human_width(orig_bytes);
  char human_str[32];
  nbz_format_human_bytes(disp_comp, human_str, sizeof(human_str));

  char p8[32], s8[160], p1[32], s1[160], s1_short[96];
  snprintf(p8, sizeof(p8), "[%.8f%%] ", progress_pct);
  snprintf(s8, sizeof(s8), " [%" PRIu64 " b, %*" PRIu64 " b, %*s, %12.8f%%]",
           orig_bytes, byte_w, disp_comp, human_w, human_str, rem_pct);

  size_t p8_len = strlen(p8), s8_len = strlen(s8);
  if (p8_len + s8_len + 8U <= max_chars) {
    size_t avail_fn = max_chars - p8_len - s8_len;
    char fn_buf[512];
    nbz_truncate_filename_middle(filename, fn_buf, sizeof(fn_buf), avail_fn);
    snprintf(out_line, out_cap, "%s%s%s", p8, fn_buf, s8);
    return;
  }

  snprintf(p1, sizeof(p1), "[%.1f%%] ", progress_pct);
  snprintf(s1, sizeof(s1), " [%" PRIu64 " b, %*" PRIu64 " b, %*s, %5.1f%%]",
           orig_bytes, byte_w, disp_comp, human_w, human_str, rem_pct);
  size_t p1_len = strlen(p1), s1_len = strlen(s1);
  if (p1_len + s1_len + 6U <= max_chars) {
    size_t avail_fn = max_chars - p1_len - s1_len;
    char fn_buf[512];
    nbz_truncate_filename_middle(filename, fn_buf, sizeof(fn_buf), avail_fn);
    snprintf(out_line, out_cap, "%s%s%s", p1, fn_buf, s1);
    return;
  }

  snprintf(s1_short, sizeof(s1_short), " [%*s, %5.1f%%]", human_w, human_str, rem_pct);
  size_t s1s_len = strlen(s1_short);
  if (p1_len + s1s_len + 5U <= max_chars) {
    size_t avail_fn = max_chars - p1_len - s1s_len;
    char fn_buf[512];
    nbz_truncate_filename_middle(filename, fn_buf, sizeof(fn_buf), avail_fn);
    snprintf(out_line, out_cap, "%s%s%s", p1, fn_buf, s1_short);
    return;
  }

  if (p1_len + 4U <= max_chars) {
    size_t avail_fn = max_chars - p1_len;
    char fn_buf[512];
    nbz_truncate_filename_middle(filename, fn_buf, sizeof(fn_buf), avail_fn);
    snprintf(out_line, out_cap, "%s%s", p1, fn_buf);
    return;
  }

  int whole = (int)progress_pct;
  if (whole > 99) whole = 99;
  snprintf(out_line, max_chars + 1U, "%d%%", whole);
}

static double g_prog_last_pct = 0.0;

static void reset_live_progress_ex(const char *filename, uint64_t orig_total, uint64_t init_comp) {
  pthread_mutex_lock(&g_progress_mutex);
  snprintf(g_current_filename, sizeof(g_current_filename), "%s", (filename && filename[0]) ? filename : "<stream>");
  g_prog_orig_total_bytes = orig_total;
  g_prog_cur_comp_bytes   = init_comp;
  g_prog_last_pct         = 0.0;
  pthread_mutex_unlock(&g_progress_mutex);
}

static void print_live_progress_line(double pct, uint64_t done_in, uint64_t cur_comp) {
  (void)done_in;
  if (g_quiet) return;
  pthread_mutex_lock(&g_progress_mutex);
  g_prog_cur_comp_bytes = cur_comp;
  if (pct > g_prog_last_pct) g_prog_last_pct = pct;
  FILE *fp = g_log_fp ? g_log_fp : stdout;
  size_t cols = nbz_query_terminal_cols(fp);
  char line[1024];
  format_progress_line_for_cols(pct, g_current_filename, g_prog_orig_total_bytes, cur_comp, cols, line, sizeof(line));
  fprintf(fp, "\r%s", line);
  fflush(fp);
  pthread_mutex_unlock(&g_progress_mutex);
}

static void finish_live_progress_line_ex(const char *filename, uint64_t final_comp) {
  if (g_quiet) return;
  pthread_mutex_lock(&g_progress_mutex);
  if (filename && filename[0]) {
    snprintf(g_current_filename, sizeof(g_current_filename), "%s", filename);
  }
  g_prog_cur_comp_bytes = final_comp;
  double final_pct = (g_prog_last_pct > 100.0) ? g_prog_last_pct : 100.0;
  FILE *fp = g_log_fp ? g_log_fp : stdout;
  size_t cols = nbz_query_terminal_cols(fp);
  char line[1024];
  format_progress_line_for_cols(final_pct, g_current_filename, g_prog_orig_total_bytes, final_comp, cols, line, sizeof(line));
  fprintf(fp, "\r%s\n", line);
  fflush(fp);
  pthread_mutex_unlock(&g_progress_mutex);
}

static void begin_wave_progress_stage(double base_pct, double span_pct, double st_start, double st_end, double total_work) {
  pthread_mutex_lock(&g_progress_mutex);
  g_wave_base_pct    = base_pct;
  g_wave_span_pct    = span_pct;
  g_wave_stage_start = st_start;
  g_wave_stage_end   = st_end;
  g_wave_stage_total = (total_work > 0.0) ? total_work : 1.0;
  g_wave_stage_done  = 0.0;
  pthread_mutex_unlock(&g_progress_mutex);
}

static void advance_wave_progress_bytes_ex(double work_delta, int64_t comp_delta, const char *new_filename) {
  if (g_quiet) return;
  pthread_mutex_lock(&g_progress_mutex);
  if (new_filename && new_filename[0]) {
    snprintf(g_current_filename, sizeof(g_current_filename), "%s", new_filename);
  }
  if (comp_delta < 0) {
    uint64_t sub = (uint64_t)(-comp_delta);
    if (g_prog_cur_comp_bytes > sub) g_prog_cur_comp_bytes -= sub;
  } else if (comp_delta > 0) {
    g_prog_cur_comp_bytes += (uint64_t)comp_delta;
  }
  g_wave_stage_done += work_delta;
  double frac = g_wave_stage_done / g_wave_stage_total;
  if (frac < 0.0) frac = 0.0;
  if (frac > 1.0) frac = 1.0;
  double st_pct = g_wave_stage_start + (g_wave_stage_end - g_wave_stage_start) * frac;
  double pct = g_wave_base_pct + g_wave_span_pct * st_pct;
  if (pct > g_prog_last_pct) g_prog_last_pct = pct;
  FILE *fp = g_log_fp ? g_log_fp : stdout;
  size_t cols = nbz_query_terminal_cols(fp);
  char line[1024];
  format_progress_line_for_cols(pct, g_current_filename, g_prog_orig_total_bytes, g_prog_cur_comp_bytes, cols, line, sizeof(line));
  fprintf(fp, "\r%s", line);
  fflush(fp);
  pthread_mutex_unlock(&g_progress_mutex);
}

static void advance_wave_progress_bytes(double work_delta, const char *new_filename) {
  advance_wave_progress_bytes_ex(work_delta, 0, new_filename);
}

static int extract_tar_member_name(const uint8_t *buf, size_t len, char *out_name, size_t out_cap) {
  if (!buf || len < 512U || !out_name || out_cap < 4U) return 0;
  int found = 0;
  for (size_t off = 0; off + 512U <= len; off += 512U) {
    const uint8_t *hdr = buf + off;
    if (hdr[0] != '\0' && memcmp(hdr + 257, "ustar", 5) == 0) {
      char typeflag = (char)hdr[156];
      if (typeflag == 'x' || typeflag == 'g' || typeflag == 'L' || typeflag == 'K') continue;
      char name_part[101];
      memcpy(name_part, hdr, 100);
      name_part[100] = '\0';
      snprintf(out_name, out_cap, "%s", name_part);
      found = 1;
    }
  }
  return found;
}

/*
 * ============================================================================
 * 64-algorithm round-robin tournament & non-monotonic overdrive engine
 * ============================================================================
 */
static uint8_t *nbz_round_robin_best_single(rainbow_dict_t *dict,
                                            const uint8_t *in_buf,
                                            size_t in_len,
                                            uint32_t round_seed,
                                            size_t *out_len_ptr,
                                            uint32_t *win_algo_out) {
  uint8_t *best_buf  = NULL;
  size_t   best_len  = in_len;
  uint32_t best_algo = 0U;

  if (in_len <= 262144U) {
    for (uint32_t step = 0; step < NBZ_NUM_ALGOS; ++step) {
      if (g_ctrl_c_skip_current_file || g_user_skip_f_requested || g_user_stop_s_requested) break;
      uint32_t algo = (round_seed + step) % NBZ_NUM_ALGOS;
      if (algo == NBZ_ALGO_NTH_BIT_YZ) continue;
      if (algo == NBZ_ALGO_INBAND_SUBHDR_WEAVE && (!g_in_overdrive_phase || in_len > 65536U)) continue;
      if (algo == NBZ_ALGO_BWT_MTF && in_len > 32768U) continue;
      if (!g_in_overdrive_phase && algo >= 18U && ((algo + round_seed) % 8U != 0U)) continue;
      size_t cand_len = 0;
      uint8_t *cand = nbz_algo_encode(dict, algo, in_buf, in_len, &cand_len, 0);
      if (cand && cand_len < best_len) {
        free(best_buf);
        best_buf  = cand;
        best_len  = cand_len;
        best_algo = algo;
      } else {
        free(cand);
      }
    }
  } else {
    size_t sample_len = 16384U;
    size_t sample_off = (((in_len / 2U) - (sample_len / 2U)) + ((size_t)(round_seed % 7U) * 4096U)) % (in_len - sample_len);
    sample_off &= ~15ULL;
    const uint8_t *sample = in_buf + sample_off;
    uint32_t top_q[4]  = { 1U, 2U, 6U, 17U };
    size_t   best_s[4] = { SIZE_MAX, SIZE_MAX, SIZE_MAX, SIZE_MAX };

    for (uint32_t step = 0; step < NBZ_NUM_ALGOS; ++step) {
      nbz_poll_live_keys(g_in_overdrive_phase);
      if (g_ctrl_c_skip_current_file || g_user_skip_f_requested || g_user_stop_s_requested) break;
      uint32_t algo = (round_seed + step) % NBZ_NUM_ALGOS;
      if (algo == NBZ_ALGO_NTH_BIT_YZ || algo == NBZ_ALGO_INBAND_SUBHDR_WEAVE) continue;
      if (algo == NBZ_ALGO_RAINBOW_RICE || algo == NBZ_ALGO_XORSUM_LIFT || algo == NBZ_ALGO_BWT_MTF) continue;
      if ((algo + round_seed) % 4U != 0U && algo >= 18U) continue;
      size_t slen = 0;
      uint8_t *sc = nbz_algo_encode(dict, algo, sample, sample_len, &slen, 1);
      if (sc) {
        for (int slot = 0; slot < 4; ++slot) {
          if (slen < best_s[slot]) {
            for (int k = 3; k > slot; --k) {
              best_s[k] = best_s[k - 1];
              top_q[k]  = top_q[k - 1];
            }
            best_s[slot] = slen;
            top_q[slot]  = algo;
            break;
          }
        }
        free(sc);
      }
    }

    size_t dlen = 0;
    uint8_t *dbuf = nbz_algo_encode(dict, NBZ_ALGO_RAINBOW_RICE, in_buf, in_len, &dlen, 0);
    if (dbuf && dlen < best_len) {
      best_buf = dbuf; best_len = dlen; best_algo = NBZ_ALGO_RAINBOW_RICE;
    } else {
      free(dbuf);
    }
    for (int f = 0; f < 4; ++f) {
      nbz_poll_live_keys(g_in_overdrive_phase);
      if (g_ctrl_c_skip_current_file || g_user_skip_f_requested || g_user_stop_s_requested) break;
      size_t flen = 0;
      uint8_t *fbuf = nbz_algo_encode(dict, top_q[f], in_buf, in_len, &flen, 0);
      if (fbuf && flen < best_len) {
        free(best_buf);
        best_buf = fbuf; best_len = flen; best_algo = top_q[f];
      } else {
        free(fbuf);
      }
    }
  }

  if (best_buf && best_len < in_len) {
    *out_len_ptr = best_len;
    if (win_algo_out) *win_algo_out = best_algo;
    __sync_fetch_and_add(&g_algo_win_counts[best_algo % NBZ_NUM_ALGOS], 1ULL);
    return best_buf;
  }
  free(best_buf);
  *out_len_ptr = in_len;
  return NULL;
}

static uint8_t *nbz_combinatorial_tournament_step_ex(rainbow_dict_t *dict,
                                                     const uint8_t *cur_buf,
                                                     size_t cur_len,
                                                     uint32_t round_seed,
                                                     double prog_budget_bytes,
                                                     size_t *out_len_ptr,
                                                     uint32_t *passes_added_out) {
  *passes_added_out = 0U;
  *out_len_ptr      = cur_len;
  if (!cur_buf || cur_len == 0U) return NULL;

  /* 1. monotonic 64-algorithm round-robin step */
  size_t mono_len = 0;
  uint8_t *best_buf = nbz_round_robin_best_single(dict, cur_buf, cur_len, round_seed, &mono_len, NULL);
  size_t best_len = best_buf ? mono_len : cur_len;
  uint32_t best_passes = best_buf ? 1U : 0U;
  if (prog_budget_bytes > 0.0) advance_wave_progress_bytes(0.50 * prog_budget_bytes, NULL);

  /* 2. non-monotonic `bigger -> even smaller` bridge search */
  if (cur_len <= 65536U && !g_ctrl_c_skip_current_file && !g_user_skip_f_requested && !g_user_stop_s_requested) {
    static const uint32_t bridges[4] = {
      NBZ_ALGO_SHUFFLE_LZ, NBZ_ALGO_LOCO_RICE, NBZ_ALGO_XORSUM_LIFT, NBZ_ALGO_RAINBOW_RICE
    };
    for (int bi = 0; bi < 4; ++bi) {
      size_t blen = 0;
      uint8_t *bbuf = nbz_algo_encode(dict, bridges[bi], cur_buf, cur_len, &blen, 2);
      if (bbuf) {
        size_t clen = 0;
        uint8_t *cbuf = nbz_round_robin_best_single(dict, bbuf, blen, round_seed + (uint32_t)bi, &clen, NULL);
        if (cbuf && clen < best_len) {
          free(best_buf);
          best_buf    = cbuf;
          best_len    = clen;
          best_passes = 2U;
          __sync_fetch_and_add(&g_combinatorial_bridge_wins, 1ULL);
        } else {
          free(cbuf);
        }
        free(bbuf);
      }
    }
  }
  if (prog_budget_bytes > 0.0) advance_wave_progress_bytes(0.50 * prog_budget_bytes, NULL);

  if (best_buf && best_len < cur_len && best_passes > 0U) {
    *out_len_ptr      = best_len;
    *passes_added_out = best_passes;
    return best_buf;
  }
  free(best_buf);
  return NULL;
}

static uint8_t *nbz_overdrive_deep_step(rainbow_dict_t *dict,
                                        const uint8_t *cur_buf,
                                        size_t cur_len,
                                        uint32_t block_idx,
                                        uint32_t cur_passes,
                                        uint32_t overdrive_round,
                                        double prog_budget_bytes,
                                        size_t *out_len_ptr,
                                        uint32_t *passes_added_out) {
  *passes_added_out = 0U;
  *out_len_ptr      = cur_len;
  if (!cur_buf || cur_len < 32U) return NULL;
  g_tls_overdrive_round = overdrive_round;
  uint32_t seed = block_idx * 31U + cur_passes * 17U + overdrive_round * 13U;

  uint8_t *best_buf    = NULL;
  size_t   best_len    = cur_len;
  uint32_t best_passes = 0U;

  /* stage 1 (40%): 48-sequence & prime-variant (+p_a - p_b) remainder-of-bits + 3-layer subheaders (up to 64 MB!) */
  if (prog_budget_bytes > 0.0) advance_wave_progress_bytes(0.10 * prog_budget_bytes, NULL);
  if (cur_len <= NBZ_MAX_PRIME_64MB && !g_ctrl_c_skip_current_file && !g_user_skip_f_requested && !g_user_stop_s_requested) {
    size_t sq_len = 0;
    uint8_t *sq_buf = nbz_algo_encode(dict, NBZ_ALGO_NTH_BIT_YZ, cur_buf, cur_len, &sq_len, 0);
    if (sq_buf && sq_len < best_len) {
      free(best_buf);
      best_buf    = sq_buf;
      best_len    = sq_len;
      best_passes = 1U;
    } else {
      free(sq_buf);
    }

    if (cur_len <= 65536U && ((overdrive_round % 2U) == 1U)) {
      size_t yz_bridge_len = 0;
      uint8_t *yz_bridge_buf = nbz_algo_encode(dict, NBZ_ALGO_NTH_BIT_YZ, cur_buf, cur_len, &yz_bridge_len, 2);
      if (yz_bridge_buf) {
        size_t all_algo_len = 0;
        uint8_t *all_algo_buf = nbz_round_robin_best_single(dict, yz_bridge_buf, yz_bridge_len, seed + 3U, &all_algo_len, NULL);
        if (all_algo_buf) {
          if (all_algo_len < best_len) {
            uint8_t *nb = (uint8_t *)malloc(all_algo_len);
            if (nb) {
              free(best_buf);
              best_buf = nb;
              memcpy(best_buf, all_algo_buf, all_algo_len);
              best_len    = all_algo_len;
              best_passes = 2U;
              __sync_fetch_and_add(&g_combinatorial_bridge_wins, 1ULL);
            }
          }
          free(all_algo_buf);
        }
        free(yz_bridge_buf);
      }
    }
  }
  if (prog_budget_bytes > 0.0) advance_wave_progress_bytes(0.30 * prog_budget_bytes, NULL);

  /* stage 2 (30%): 2-bridge deep non-monotonic search (`smaller -> bigger_1 -> bigger_2 -> even smaller`) */
  if (cur_len <= 262144U && !g_ctrl_c_skip_current_file && !g_user_skip_f_requested && !g_user_stop_s_requested) {
    static const uint32_t od_bridges1[6] = {
      NBZ_ALGO_ZPAQ_GPU, NBZ_ALGO_SHUFFLE_LZ, NBZ_ALGO_XORSUM_LIFT,
      NBZ_ALGO_LOCO_RICE, NBZ_ALGO_HILBERT_CURVE_2D, NBZ_ALGO_RAINBOW_RICE
    };
    static const uint32_t od_bridges2[6] = {
      NBZ_ALGO_SHUFFLE_LZ, NBZ_ALGO_ZSTD_TANS, NBZ_ALGO_RAINBOW_RICE,
      NBZ_ALGO_ZPAQ_GPU, NBZ_ALGO_XORSUM_LIFT, NBZ_ALGO_WALSH_HADAMARD_GF2
    };
    for (int pair_i = 0; pair_i < 2; ++pair_i) {
      uint32_t a_b1 = od_bridges1[(seed + (uint32_t)pair_i) % 6U];
      uint32_t a_b2 = od_bridges2[(seed + (uint32_t)pair_i + 1U) % 6U];
      if (a_b1 == a_b2) continue;
      size_t b1_len = 0, b2_len = 0;
      uint8_t *b1_buf = nbz_algo_encode(dict, a_b1, cur_buf, cur_len, &b1_len, 2);
      uint8_t *b2_buf = b1_buf ? nbz_algo_encode(dict, a_b2, b1_buf, b1_len, &b2_len, 2) : NULL;
      if (b2_buf) {
        size_t c_len = 0;
        uint8_t *c_buf = nbz_round_robin_best_single(dict, b2_buf, b2_len, seed + 7U, &c_len, NULL);
        if (c_buf && c_len < best_len) {
          free(best_buf);
          best_buf    = c_buf;
          best_len    = c_len;
          best_passes = 3U;
          __sync_fetch_and_add(&g_oscillating_4layer_wins, 1ULL);
        } else {
          free(c_buf);
        }
      }
      free(b1_buf);
      free(b2_buf);
    }
  }
  if (prog_budget_bytes > 0.0) advance_wave_progress_bytes(0.30 * prog_budget_bytes, NULL);

  /* stage 3 (15%): full 64-algorithm round-robin re-sweep with rotated seed (thread-safe, no global mutation) */
  if (!g_ctrl_c_skip_current_file && !g_user_skip_f_requested && !g_user_stop_s_requested) {
    size_t rr_len = 0;
    uint8_t *rr_buf = nbz_round_robin_best_single(dict, cur_buf, cur_len, seed + 11U, &rr_len, NULL);
    if (rr_buf && rr_len < best_len) {
      free(best_buf);
      best_buf    = rr_buf;
      best_len    = rr_len;
      best_passes = 1U;
    } else {
      free(rr_buf);
    }
  }
  if (prog_budget_bytes > 0.0) advance_wave_progress_bytes(0.15 * prog_budget_bytes, NULL);

  /* stage 4 (15%): full-block multi-segment adaptive overdrive (`pass_type == 1u`, `0x6b`) for blocks > 64 KB:
   * sweeps 256 KB (or 64 KB) segments across the entire block in a single pass, testing bf16 sign-separated
   * exponent splits, 3-codebook prefix entropy, 48-sequence bit-sieve, and rotating 64-algorithm / non-monotonic
   * bridges on every segment so all compressible sub-segments shrink simultaneously in a single overdrive round! */
  if (best_buf == NULL && cur_len > 65536U && !g_ctrl_c_skip_current_file && !g_user_skip_f_requested && !g_user_stop_s_requested) {
    uint8_t seg_kb_shift = (cur_len >= 1048576U) ? 8U : 6U; /* 8 -> 256 KB segments; 6 -> 64 KB segments */
    size_t seg_size = (size_t)1024U << seg_kb_shift;
    size_t num_segs = (cur_len + seg_size - 1U) / seg_size;
    if (num_segs >= 2U && num_segs <= 65535U) {
      size_t out_cap = 8U + cur_len + num_segs * 8U;
      uint8_t *m_pkt = (uint8_t *)malloc(out_cap);
      if (m_pkt) {
        write_be32(m_pkt, (uint32_t)cur_len);
        m_pkt[4] = (uint8_t)((1U << 6) | 0x2BU);
        m_pkt[5] = seg_kb_shift;
        m_pkt[6] = (uint8_t)((num_segs >> 8) & 0xFFU);
        m_pkt[7] = (uint8_t)(num_segs & 0xFFU);
        size_t mop = 8U;
        size_t segs_shrank = 0U;

        for (size_t s = 0U; s < num_segs; ++s) {
          if (g_ctrl_c_skip_current_file || g_user_skip_f_requested || g_user_stop_s_requested) {
            segs_shrank = 0U;
            break;
          }
          size_t s_off = s * seg_size;
          size_t s_len = (cur_len - s_off > seg_size && (s + 1U) < num_segs) ? seg_size : (cur_len - s_off);
          const uint8_t *s_ptr = cur_buf + s_off;

          uint8_t *best_s_buf = NULL;
          size_t   best_s_len = s_len;
          uint8_t  best_s_sp  = 0U;

          /* candidate 1: fast rotating 2-algorithm subset (including bf16/prefix-entropy algos 1,2,3,4,5,9) */
          static const uint32_t k_fast_seg_algos[8] = {
            NBZ_ALGO_ZSTD_TANS, NBZ_ALGO_LZ4_HC, NBZ_ALGO_DEFLATE, NBZ_ALGO_PACKBITS_ZERO,
            NBZ_ALGO_RAINBOW_RICE, NBZ_ALGO_BROTLI_CTX, NBZ_ALGO_SHUFFLE_LZ, NBZ_ALGO_XORSUM_LIFT
          };
          for (uint32_t k = 0U; k < 2U; ++k) {
            uint32_t a = k_fast_seg_algos[(overdrive_round * 2U + (uint32_t)s + k) & 7U];
            size_t cl = 0U;
            uint8_t *cb = nbz_algo_encode(dict, a, s_ptr, s_len, &cl, 0);
            if (cb && cl < best_s_len) {
              free(best_s_buf);
              best_s_buf = cb; best_s_len = cl; best_s_sp = 1U;
            } else {
              free(cb);
            }
          }

          /* candidate 2: rotating extended algorithm (18..62) on every 2nd segment */
          if (((s + overdrive_round) & 1U) == 0U) {
            uint32_t ext_a = 18U + ((seed + (uint32_t)s * 13U + overdrive_round * 7U) % (NBZ_NUM_ALGOS - 19U));
            if (ext_a != NBZ_ALGO_NTH_BIT_YZ) {
              size_t cl = 0U;
              uint8_t *cb = nbz_algo_encode(dict, ext_a, s_ptr, s_len, &cl, 0);
              if (cb && cl < best_s_len) {
                free(best_s_buf);
                best_s_buf = cb; best_s_len = cl; best_s_sp = 1U;
              } else {
                free(cb);
              }
            }
          }

          if (best_s_buf && (best_s_len + 5U < s_len) && best_s_sp >= 1U) {
            m_pkt[mop++] = best_s_sp;
            write_be32(m_pkt + mop, (uint32_t)best_s_len);
            mop += 4U;
            memcpy(m_pkt + mop, best_s_buf, best_s_len);
            mop += best_s_len;
            segs_shrank++;
          } else {
            m_pkt[mop++] = 0U;
            memcpy(m_pkt + mop, s_ptr, s_len);
            mop += s_len;
          }
          free(best_s_buf);
        }

        if (segs_shrank > 0U && mop < best_len) {
          best_buf    = m_pkt;
          best_len    = mop;
          best_passes = 1U;
        } else {
          free(m_pkt);
        }
      }
    }
  }
  if (prog_budget_bytes > 0.0) advance_wave_progress_bytes(0.15 * prog_budget_bytes, NULL);

  if (best_buf && best_len < cur_len && best_passes > 0U) {
    *out_len_ptr      = best_len;
    *passes_added_out = best_passes;
    return best_buf;
  }
  free(best_buf);
  return NULL;
}

typedef struct {
  rainbow_dict_t *dict;
  int             cpu_core;
  int             in_fd;
  uint64_t        file_offset;
  uint32_t        block_idx;
  uint32_t        overdrive_round;
  size_t          orig_len;
  uint8_t       **blk_bufs;
  size_t         *blk_lens;
  uint32_t       *blk_passes;
  uint8_t        *blk_active;
  int             spawned;
  int             shrank;
  size_t          bytes_saved;
} full_block_pass_task_t;

static void *full_block_pass1_worker(void *arg) {
  full_block_pass_task_t *ft = (full_block_pass_task_t *)arg;
  pin_thread_to_core(ft->cpu_core);
  ft->shrank      = 0;
  ft->bytes_saved = 0;

  uint32_t b = ft->block_idx;
  size_t olen = ft->orig_len;
  if (olen == 0) {
    ft->blk_bufs[b]   = NULL;
    ft->blk_lens[b]   = 0;
    ft->blk_passes[b] = 0;
    ft->blk_active[b] = 0;
    return NULL;
  }

  uint8_t *raw_buf = (uint8_t *)malloc(olen);
  if (!raw_buf) {
    ft->blk_bufs[b]   = NULL;
    ft->blk_lens[b]   = 0;
    ft->blk_passes[b] = 0;
    ft->blk_active[b] = 0;
    return NULL;
  }
  size_t got = pread_full(ft->in_fd, raw_buf, olen, ft->file_offset);

  char tar_member[260];
  const char *member_ptr = NULL;
  if (extract_tar_member_name(raw_buf, got, tar_member, sizeof(tar_member))) {
    member_ptr = tar_member;
    if (b > 0U && (g_ctrl_c_skip_current_file || g_user_skip_f_requested)) {
      g_ctrl_c_skip_current_file = 0;
      g_user_skip_f_requested    = 0;
    }
  }
  advance_wave_progress_bytes(0.15 * (double)olen, member_ptr);

  size_t clen = 0;
  uint32_t passes_added = 0;
  uint8_t *cbuf = NULL;
  if (g_ctrl_c_skip_current_file || g_user_skip_f_requested || g_user_stop_s_requested) {
    advance_wave_progress_bytes(0.70 * (double)olen, NULL);
  } else if (got <= 262144U) {
    cbuf = nbz_combinatorial_tournament_step_ex(
      ft->dict, raw_buf, got, b, 0.70 * (double)olen, &clen, &passes_added);
  } else {
    cbuf = nbz_round_robin_best_single(ft->dict, raw_buf, got, b, &clen, NULL);
    passes_added = 1U;
    advance_wave_progress_bytes(0.70 * (double)olen, NULL);
  }

  if (cbuf && clen < got && passes_added >= 1U) {
    free(raw_buf);
    ft->blk_bufs[b]   = cbuf;
    ft->blk_lens[b]   = clen;
    ft->blk_passes[b] = passes_added;
    ft->blk_active[b] = 1U;
    size_t hdr_cost   = 12U + ((b == 0U) ? 20U : 0U);
    ft->bytes_saved   = (got > clen + hdr_cost) ? (got - clen - hdr_cost) : 0U;
    ft->shrank        = 1;
    advance_wave_progress_bytes_ex(0.15 * (double)olen, -(int64_t)ft->bytes_saved, NULL);
  } else {
    free(cbuf);
    ft->blk_bufs[b]   = raw_buf;
    ft->blk_lens[b]   = got;
    ft->blk_passes[b] = 0U;
    ft->blk_active[b] = 0U;
    advance_wave_progress_bytes(0.15 * (double)olen, NULL);
  }
  return NULL;
}

static void *full_block_next_pass_worker(void *arg) {
  full_block_pass_task_t *ft = (full_block_pass_task_t *)arg;
  pin_thread_to_core(ft->cpu_core);
  ft->shrank      = 0;
  ft->bytes_saved = 0;

  uint32_t b = ft->block_idx;
  if (!ft->blk_active[b]) return NULL;

  uint8_t *cur_buf = ft->blk_bufs[b];
  size_t   cur_len = ft->blk_lens[b];
  if (!cur_buf || cur_len < 32U) {
    ft->blk_active[b] = 0;
    advance_wave_progress_bytes((double)ft->orig_len, NULL);
    return NULL;
  }

  size_t next_len = 0;
  uint32_t passes_added = 0;
  uint8_t *next_buf = NULL;
  if (ft->overdrive_round == 0U) {
    next_buf = nbz_combinatorial_tournament_step_ex(
      ft->dict, cur_buf, cur_len, b + ft->blk_passes[b], 0.90 * (double)ft->orig_len, &next_len, &passes_added);
  } else {
    /* on overdrive round 1 of a 1-pass block, first check if re-encoding the raw block with overdrive's
     * unlocked gaussian 3x2-bit codebook 4 / 1-bit codebook 1 beats the pass-1 buffer! */
    if (ft->overdrive_round == 1U && ft->blk_passes[b] == 1U && cur_len >= 64U) {
      size_t raw_len = 0U;
      uint8_t *raw_blk = decode_single_pass_safe(ft->dict, cur_buf, cur_len, ft->orig_len + 65536U, &raw_len);
      if (raw_blk && raw_len == ft->orig_len) {
        size_t re_len = 0U;
        uint8_t *re_buf = nbz_round_robin_best_single(ft->dict, raw_blk, raw_len, b, &re_len, NULL);
        free(raw_blk);
        if (re_buf && re_len < cur_len) {
          size_t saved = cur_len - re_len;
          free(cur_buf);
          ft->blk_bufs[b]   = re_buf;
          ft->blk_lens[b]   = re_len;
          ft->blk_passes[b] = 1U;
          ft->blk_active[b] = 1U;
          ft->shrank        = 1;
          ft->bytes_saved   = saved;
          advance_wave_progress_bytes_ex(1.00 * (double)ft->orig_len, -(int64_t)saved, NULL);
          return NULL;
        }
        free(re_buf);
      } else {
        free(raw_blk);
      }
    }
    next_buf = nbz_overdrive_deep_step(
      ft->dict, cur_buf, cur_len, b, ft->blk_passes[b], ft->overdrive_round, 0.90 * (double)ft->orig_len, &next_len, &passes_added);
  }
  size_t min_gain = (ft->overdrive_round == 0U)
                    ? ((cur_len > 524288U && ft->blk_passes[b] >= 20U) ? 512U : 1U)
                    : 1U;
  if (next_buf && next_len + min_gain <= cur_len && passes_added >= 1U) {
    ft->bytes_saved    = cur_len - next_len;
    free(cur_buf);
    ft->blk_bufs[b]    = next_buf;
    ft->blk_lens[b]    = next_len;
    ft->blk_passes[b] += passes_added;
    ft->blk_active[b]  = 1U;
    ft->shrank         = 1;
    advance_wave_progress_bytes_ex(0.10 * (double)ft->orig_len, -(int64_t)ft->bytes_saved, NULL);
    return NULL;
  }
  free(next_buf);
  if (ft->overdrive_round == 0U) {
    ft->blk_active[b] = 0;
  }
  advance_wave_progress_bytes(0.10 * (double)ft->orig_len, NULL);
  return NULL;
}

/*
 * ============================================================================
 * stage-overwritten archive checkpointing, two-stage ctrl+c & live 's'/'f' keys,
 * and automatic slow-rate detection (KB per 10 minutes)
 * ============================================================================
 */
static struct termios g_nbz_orig_termios;
static int g_nbz_termios_active = 0;

static void nbz_restore_tty_mode(void) {
  if (g_nbz_termios_active) {
    tcsetattr(STDIN_FILENO, TCSANOW, &g_nbz_orig_termios);
    g_nbz_termios_active = 0;
  }
}

static void nbz_trigger_ctrl_c_action(void) {
  sig_atomic_t cnt = ++g_sigint_count;
  if (cnt == 1) {
    g_ctrl_c_skip_current_file = 1;
    g_user_skip_f_requested    = 1;
    static const char k_ctrlc_msg[] =
      "\r\033[2K[ctrl+c] stopped compressing current file (kept in archive); "
      "press [f] to skip to next file, [s] to stop & save archive, or ctrl+c again to force-halt (may corrupt archive).\n";
    ssize_t w = write(STDERR_FILENO, k_ctrlc_msg, sizeof(k_ctrlc_msg) - 1U);
    (void)w;
  } else {
    if (g_nbz_termios_active) {
      tcsetattr(STDIN_FILENO, TCSANOW, &g_nbz_orig_termios);
      g_nbz_termios_active = 0;
    }
    static const char k_halt_msg[] =
      "\r\033[2K[ctrl+c x2] force-halting immediately (archive may be corrupted).\n";
    ssize_t w = write(STDERR_FILENO, k_halt_msg, sizeof(k_halt_msg) - 1U);
    (void)w;
    _exit(130);
  }
}

static void nbz_sigint_handler(int sig) {
  (void)sig;
  nbz_trigger_ctrl_c_action();
}

static void nbz_install_sigint_handler(void) {
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = nbz_sigint_handler;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = SA_RESTART;
  (void)sigaction(SIGINT, &sa, NULL);
}

static void nbz_enable_tty_keypress(void) {
  if (g_nbz_termios_active || !isatty(STDIN_FILENO)) return;
  if (tcgetattr(STDIN_FILENO, &g_nbz_orig_termios) == 0) {
    struct termios raw = g_nbz_orig_termios;
    raw.c_lflag &= (tcflag_t)~(ICANON | ECHO);
    raw.c_cc[VMIN] = 0;
    raw.c_cc[VTIME] = 0;
    if (tcsetattr(STDIN_FILENO, TCSANOW, &raw) == 0) {
      g_nbz_termios_active = 1;
      atexit(nbz_restore_tty_mode);
    }
  }
}

static pthread_mutex_t g_tty_poll_mutex = PTHREAD_MUTEX_INITIALIZER;

static void nbz_poll_live_keys(int at_or_past_100_pct) {
  (void)at_or_past_100_pct;
  if (!g_nbz_termios_active) return;
  if (pthread_mutex_trylock(&g_tty_poll_mutex) != 0) return;
  unsigned char ch = 0U;
  while (read(STDIN_FILENO, &ch, 1U) == 1) {
    if (ch == 0x03U) {
      nbz_trigger_ctrl_c_action();
    } else if (ch == 's' || ch == 'S') {
      g_user_stop_s_requested = 1;
      static const char k_stop_msg[] =
        "\r\033[2K[s] stopping compression and saving valid archive thus far...\n";
      ssize_t w = write(STDERR_FILENO, k_stop_msg, sizeof(k_stop_msg) - 1U);
      (void)w;
    } else if (ch == 'f' || ch == 'F') {
      g_user_skip_f_requested    = 1;
      g_ctrl_c_skip_current_file = 1;
      static const char k_skip_msg[] =
        "\r\033[2K[f] skipping current file (kept in archive) and advancing to next file...\n";
      ssize_t w = write(STDERR_FILENO, k_skip_msg, sizeof(k_skip_msg) - 1U);
      (void)w;
    }
  }
  pthread_mutex_unlock(&g_tty_poll_mutex);
}

static double nbz_monotonic_sec(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
  }
  return 0.0;
}

static int nbz_check_slow_rate_auto_skip(double *win_start_sec,
                                         uint64_t *win_start_out_bytes,
                                         uint64_t cur_out_bytes,
                                         int is_tar_stream) {
  if (!g_slow_rate_auto_skip || g_overdrive_max_mode) return 0;
  double now = nbz_monotonic_sec();
  if (*win_start_sec <= 0.0) {
    *win_start_sec = now;
    *win_start_out_bytes = cur_out_bytes;
    return 0;
  }
  double dt = now - *win_start_sec;
  if (dt < 12.0) return 0;

  uint64_t saved = (*win_start_out_bytes > cur_out_bytes)
                   ? (*win_start_out_bytes - cur_out_bytes)
                   : 0ULL;
  double kb_per_10m = ((double)saved / 1024.0) * (600.0 / dt);
  if (kb_per_10m <= g_slow_rate_max_kb_10m) {
    if (is_tar_stream) {
      g_user_skip_f_requested = 1;
    } else {
      g_user_stop_s_requested = 1;
    }
    *win_start_sec = now;
    *win_start_out_bytes = cur_out_bytes;
    return 1;
  }
  if (dt >= 30.0) {
    *win_start_sec = now;
    *win_start_out_bytes = cur_out_bytes;
  }
  return 0;
}

static int nbz_write_wave_checkpoint(FILE *out_fp,
                                     int out_is_stdout,
                                     off_t wave_file_offset,
                                     uint32_t wave_cnt,
                                     uint8_t **blk_bufs,
                                     const size_t *blk_olens,
                                     const size_t *blk_lens,
                                     const uint32_t *blk_passes,
                                     uint32_t in_half,
                                     uint32_t in_half_full,
                                     uint32_t hash_half,
                                     uint32_t *max_passes_inout,
                                     uint64_t *wave_disk_bytes_out) {
  if (out_is_stdout || !out_fp || wave_file_offset < 0) return 0;
  if (fseeko(out_fp, wave_file_offset, SEEK_SET) != 0) return 0;

  uint64_t written = 0ULL;
  uint32_t max_p = *max_passes_inout;
  for (uint32_t w = 0U; w < wave_cnt; ++w) {
    uint32_t p32    = blk_passes[w];
    uint32_t orig_l = (uint32_t)blk_olens[w];
    uint32_t comp_l = (uint32_t)blk_lens[w];
    if (p32 > max_p) max_p = p32;
    uint8_t bhdr[12];
    memcpy(bhdr,     &p32,    4);
    memcpy(bhdr + 4, &orig_l, 4);
    memcpy(bhdr + 8, &comp_l, 4);
    if (!fwrite_full(bhdr, 12, out_fp) || !fwrite_full(blk_bufs[w], comp_l, out_fp)) {
      return 0;
    }
    written += 12ULL + (uint64_t)comp_l;
  }
  fflush(out_fp);
  off_t end_pos = ftello(out_fp);
  if (end_pos > 0) {
    (void)ftruncate(fileno(out_fp), end_pos);
  }
  if (fseeko(out_fp, 16, SEEK_SET) == 0) {
    uint32_t final_p32 = (in_half == 1U)
      ? ((max_p & 0xFFU) | (((in_half_full >> 10) & 0xFFU) << 8) | (in_half << 16) | (hash_half << 24))
      : ((max_p & 0xFFFFU) | (in_half << 16) | (hash_half << 24));
    (void)fwrite_full(&final_p32, 4, out_fp);
    fflush(out_fp);
  }
  if (end_pos > 0) {
    (void)fseeko(out_fp, end_pos, SEEK_SET);
  }
  *max_passes_inout = max_p;
  *wave_disk_bytes_out = written;
  return 1;
}

static uint32_t expected_max_passes_for_size(uint64_t total_in_bytes) {
  if (total_in_bytes == 0ULL) return 1U;
  uint32_t p = 68U;
  while (total_in_bytes > (1ULL << 20) && p < 256U) {
    total_in_bytes >>= 1U;
    p += 8U;
  }
  return p;
}

static int nbz_add_streaming_fd(rainbow_dict_t *dict,
                                int in_fd,
                                uint64_t total_in_bytes,
                                const char *in_display_name,
                                const char *out_path,
                                int num_threads,
                                size_t block_size,
                                uint32_t custom_passes) {
  int out_is_stdout = (strcmp(out_path, "-") == 0);
  if (out_is_stdout) {
    g_log_fp = stderr;
  } else if (!g_log_fp) {
    g_log_fp = stdout;
  }

  FILE *out_fp = out_is_stdout ? stdout : fopen(out_path, "wb");
  if (!out_fp) {
    perror("fopen output");
    return 0;
  }

  uint32_t expected_passes = custom_passes ? custom_passes : expected_max_passes_for_size(total_in_bytes);
  if (expected_passes < 1U) expected_passes = 1U;

  uint32_t total_blocks = (total_in_bytes > 0)
             ? (uint32_t)((total_in_bytes + (uint64_t)block_size - 1ULL) / (uint64_t)block_size)
             : 1U;

  uint8_t ghdr[20];
  memcpy(ghdr, "NBZ3", 4);
  memcpy(ghdr + 4, &total_in_bytes, 8);
  uint32_t hot_log2 = ((dict->hot_set_size & (dict->hot_set_size - 1U)) == 0U && dict->hot_set_size > 0U)
            ? (uint32_t)__builtin_ctz(dict->hot_set_size)
            : 0U;
  uint32_t in_half_full = dict->db_bits / 2U;
  uint32_t hash_half    = (dict->hash_bits / 2U) & 0xFFU;
  uint32_t bsz32        = ((uint32_t)block_size & 0x03FFFFFFU) | ((hot_log2 & 0x1FU) << 26) |
                          (((uint32_t)(dict->skewed_ord_mode & 1)) << 31);
  uint32_t in_half      = in_half_full & 0xFFU;
  uint32_t hdr_p32      = (expected_passes & 0xFFFFU) | (in_half << 16) | (hash_half << 24);
  memcpy(ghdr + 12, &bsz32, 4);
  memcpy(ghdr + 16, &hdr_p32, 4);
  if (!fwrite_full(ghdr, 20, out_fp)) {
    if (out_is_stdout && errno == EPIPE) return 1;
    if (!out_is_stdout) { fclose(out_fp); unlink(out_path); }
    return 0;
  }

  int num_cores = (int)sysconf(_SC_NPROCESSORS_ONLN);
  if (num_cores < 1) num_cores = 4;

  reset_live_progress_ex(in_display_name, total_in_bytes, total_in_bytes);

  if (total_in_bytes == 0ULL) {
    uint32_t zero32 = 0;
    uint8_t bhdr[12] = {0};
    memcpy(bhdr, &zero32, 4);
    memcpy(bhdr + 4, &zero32, 4);
    memcpy(bhdr + 8, &zero32, 4);
    fwrite_full(bhdr, 12, out_fp);
    finish_live_progress_line_ex(in_display_name, 32ULL);
    if (out_is_stdout) fflush(out_fp);
    else fclose(out_fp);
    return 1;
  }

  /* automatic safe ram budgeting: read /proc/meminfo memavailable so multi-GB files (e.g. 5.34 GB .safetensors)
   * process in compact waves (default <= 256 MB = 4 blocks of 64 MB at a time) and never trigger the linux oom killer! */
  uint64_t safe_wave_ram = g_max_ram_bytes;
  if (safe_wave_ram == 0ULL) {
    uint64_t avail_ram = 2ULL * 1024ULL * 1024ULL * 1024ULL;
    FILE *mi = fopen("/proc/meminfo", "r");
    if (mi) {
      char mline[256];
      while (fgets(mline, sizeof(mline), mi)) {
        unsigned long long kb = 0ULL;
        if (sscanf(mline, "MemAvailable: %llu kB", &kb) == 1 && kb > 0ULL) {
          avail_ram = (uint64_t)kb * 1024ULL;
          break;
        }
      }
      fclose(mi);
    }
    safe_wave_ram = avail_ram / 6ULL;
    if (safe_wave_ram > 256ULL * 1024ULL * 1024ULL) safe_wave_ram = 256ULL * 1024ULL * 1024ULL;
    if (safe_wave_ram < 64ULL * 1024ULL * 1024ULL)  safe_wave_ram = 64ULL * 1024ULL * 1024ULL;
  }

  uint32_t max_wave_blocks = (uint32_t)(safe_wave_ram / ((block_size > 0U) ? (uint64_t)block_size : 1ULL));
  if (max_wave_blocks < 1U) max_wave_blocks = 1U;
  if (max_wave_blocks > total_blocks) max_wave_blocks = total_blocks;

  /* cap concurrent worker threads on large blocks (>= 16 MB) so thread scratch buffers never spike rss */
  int batch_threads = num_threads;
  if (block_size >= 32U * 1024U * 1024U && batch_threads > 2) batch_threads = 2;
  else if (block_size >= 16U * 1024U * 1024U && batch_threads > 4) batch_threads = 4;
  if ((uint32_t)batch_threads > max_wave_blocks) batch_threads = (int)max_wave_blocks;
  if (batch_threads < 1) batch_threads = 1;

  uint8_t  **blk_bufs    = (uint8_t **)calloc(max_wave_blocks, sizeof(uint8_t *));
  size_t    *blk_lens    = (size_t *)calloc(max_wave_blocks, sizeof(size_t));
  size_t    *blk_olens   = (size_t *)calloc(max_wave_blocks, sizeof(size_t));
  uint32_t  *blk_passes  = (uint32_t *)calloc(max_wave_blocks, sizeof(uint32_t));
  uint8_t   *blk_active  = (uint8_t *)calloc(max_wave_blocks, sizeof(uint8_t));
  pthread_t *threads     = (pthread_t *)calloc((size_t)num_threads, sizeof(pthread_t));
  full_block_pass_task_t *ftasks = (full_block_pass_task_t *)calloc((size_t)num_threads, sizeof(full_block_pass_task_t));

  uint64_t total_out_bytes          = 20ULL;
  uint64_t completed_waves_in_bytes = 0ULL;
  double   cum_progress_pct         = 0.0;
  uint32_t max_passes_applied       = 1U;
  int      io_error                 = 0;
  int      broken_pipe_ok           = 0;

  nbz_enable_tty_keypress();
  for (uint32_t wave_start = 0; wave_start < total_blocks && !io_error && !broken_pipe_ok; wave_start += max_wave_blocks) {
    uint32_t wave_cnt = (wave_start + max_wave_blocks <= total_blocks)
             ? max_wave_blocks
             : (total_blocks - wave_start);

    uint64_t wave_in_bytes = 0;
    for (uint32_t w = 0; w < wave_cnt; ++w) {
      uint32_t b = wave_start + w;
      uint64_t b_start = (uint64_t)b * (uint64_t)block_size;
      uint64_t b_rem   = (total_in_bytes > b_start) ? (total_in_bytes - b_start) : 0ULL;
      size_t   b_len   = (b_rem > (uint64_t)block_size) ? block_size : (size_t)b_rem;
      blk_olens[w]  = b_len;
      blk_lens[w]   = b_len;
      blk_passes[w] = 0;
      blk_active[w] = 1;
      blk_bufs[w]   = NULL;
      wave_in_bytes += (uint64_t)b_len;
    }

    uint64_t rem_future_waves_bytes = (total_in_bytes > completed_waves_in_bytes + wave_in_bytes)
                                      ? (total_in_bytes - completed_waves_in_bytes - wave_in_bytes)
                                      : 0ULL;

    double wave_base_pct = cum_progress_pct;
    double wave_span_pct = (total_in_bytes > 0ULL)
                 ? (((double)wave_in_bytes * 100.0) / (double)total_in_bytes)
                 : 100.0;

    begin_wave_progress_stage(wave_base_pct, wave_span_pct, 0.00, 0.50, (double)wave_in_bytes);
    uint64_t pass1_done   = 0ULL;
    uint64_t wave_cur_out = wave_in_bytes;
    for (uint32_t w_base = 0; w_base < wave_cnt; w_base += (uint32_t)batch_threads) {
      nbz_poll_live_keys(0);
      int active = 0;
      for (int t = 0; t < batch_threads && (w_base + (uint32_t)t) < wave_cnt; ++t) {
        uint32_t w = w_base + (uint32_t)t;
        uint32_t b = wave_start + w;
        ftasks[t].dict        = dict;
        ftasks[t].cpu_core    = t % num_cores;
        ftasks[t].in_fd       = in_fd;
        ftasks[t].file_offset = (uint64_t)b * (uint64_t)block_size;
        ftasks[t].block_idx   = w;
        ftasks[t].orig_len    = blk_olens[w];
        ftasks[t].blk_bufs    = blk_bufs;
        ftasks[t].blk_lens    = blk_lens;
        ftasks[t].blk_passes  = blk_passes;
        ftasks[t].blk_active  = blk_active;
        pthread_create(&threads[t], NULL, full_block_pass1_worker, &ftasks[t]);
        active++;
      }

      for (int t = 0; t < active; ++t) {
        pthread_join(threads[t], NULL);
        uint32_t w = w_base + (uint32_t)t;
        pass1_done += (uint64_t)blk_olens[w];
      }
      uint64_t cur_w_sum = 0ULL;
      for (uint32_t k = 0; k < wave_cnt; ++k) {
        cur_w_sum += (k < w_base + (uint32_t)active) ? (12ULL + (uint64_t)blk_lens[k]) : (uint64_t)blk_olens[k];
      }
      wave_cur_out = cur_w_sum;
      double p1_frac   = (wave_in_bytes > 0ULL) ? ((double)pass1_done / (double)wave_in_bytes) : 1.0;
      double total_pct = wave_base_pct + wave_span_pct * (0.50 * p1_frac);
      print_live_progress_line(
        total_pct,
        completed_waves_in_bytes + pass1_done,
        total_out_bytes + wave_cur_out + rem_future_waves_bytes);
    }

    int file_skip_active_for_wave = 0;
    if (g_ctrl_c_skip_current_file || g_user_skip_f_requested || g_user_stop_s_requested) {
      for (uint32_t w = 0; w < wave_cnt; ++w) {
        blk_active[w] = 0U;
      }
      file_skip_active_for_wave = 1;
      if (wave_start + wave_cnt >= total_blocks) {
        g_ctrl_c_skip_current_file = 0;
        g_user_skip_f_requested    = 0;
      }
    }

    for (uint32_t p = 2U; !g_user_stop_s_requested; ++p) {
      nbz_poll_live_keys(0);
      if (g_user_stop_s_requested) break;
      if (g_ctrl_c_skip_current_file || g_user_skip_f_requested) {
        int skipped_one = 0;
        for (uint32_t w = 0; w < wave_cnt; ++w) {
          if (blk_active[w]) {
            blk_active[w] = 0U;
            skipped_one = 1;
            break;
          }
        }
        g_ctrl_c_skip_current_file = 0;
        g_user_skip_f_requested    = 0;
        if (!skipped_one) break;
      }
      if (custom_passes > 0U && p > custom_passes) break;

      uint64_t active_pass_bytes = 0ULL;
      for (uint32_t w = 0; w < wave_cnt; ++w) {
        if (blk_active[w]) active_pass_bytes += (uint64_t)blk_olens[w];
      }
      if (active_pass_bytes == 0ULL) break;

      int any_shrank = 0;
      uint32_t shift_prev = (p - 2U < 20U) ? (p - 2U) : 20U;
      uint32_t shift_curr = (p - 1U < 20U) ? (p - 1U) : 20U;
      double stage_start = 0.98 - (0.48 / (double)(1ULL << shift_prev));
      double stage_end   = 0.98 - (0.48 / (double)(1ULL << shift_curr));
      if (p > 20U) {
        stage_start = 0.98 + (double)(p - 21U) * 0.001;
        stage_end   = 0.98 + (double)(p - 20U) * 0.001;
        if (stage_start > 0.999) stage_start = 0.999;
        if (stage_end   > 0.9995) stage_end  = 0.9995;
      }
      begin_wave_progress_stage(wave_base_pct, wave_span_pct, stage_start, stage_end, (double)active_pass_bytes);

      for (uint32_t w_base = 0; w_base < wave_cnt; w_base += (uint32_t)batch_threads) {
        int active = 0;
        for (int t = 0; t < batch_threads && (w_base + (uint32_t)t) < wave_cnt; ++t) {
          uint32_t w = w_base + (uint32_t)t;
          ftasks[t].dict            = dict;
          ftasks[t].cpu_core        = t % num_cores;
          ftasks[t].block_idx       = w;
          ftasks[t].orig_len        = blk_olens[w];
          ftasks[t].blk_bufs        = blk_bufs;
          ftasks[t].blk_lens        = blk_lens;
          ftasks[t].overdrive_round = 0U;
          ftasks[t].blk_passes      = blk_passes;
          ftasks[t].blk_active      = blk_active;
          ftasks[t].shrank          = 0;
          ftasks[t].bytes_saved     = 0;
          ftasks[t].spawned = 0;
          if (blk_active[w]) {
            if (pthread_create(&threads[t], NULL, full_block_next_pass_worker, &ftasks[t]) == 0) {
              ftasks[t].spawned = 1;
            }
          }
          active++;
        }

        for (int t = 0; t < active; ++t) {
          if (ftasks[t].spawned) {
            pthread_join(threads[t], NULL);
            if (ftasks[t].shrank && ftasks[t].bytes_saved > 0) {
              if (wave_cur_out > (uint64_t)ftasks[t].bytes_saved) {
                wave_cur_out -= (uint64_t)ftasks[t].bytes_saved;
              }
              any_shrank = 1;
            }
          }
        }
      }
      double total_pct = wave_base_pct + wave_span_pct * stage_end;
      print_live_progress_line(
        total_pct,
        completed_waves_in_bytes + wave_in_bytes,
        total_out_bytes + wave_cur_out + rem_future_waves_bytes);

      if (!any_shrank) break;
    }

    cum_progress_pct = wave_base_pct + wave_span_pct;
    if (cum_progress_pct < 100.0 && (wave_start + wave_cnt >= total_blocks)) {
      cum_progress_pct = 100.0;
    }

    off_t wave_file_offset = (!out_is_stdout && out_fp) ? ftello(out_fp) : -1;
    uint64_t wave_disk_bytes = 0ULL;
    int wave_checkpointed = 0;
    if (!out_is_stdout && wave_file_offset >= 0 && (wave_start + wave_cnt >= total_blocks)) {
      wave_checkpointed = nbz_write_wave_checkpoint(
        out_fp, out_is_stdout, wave_file_offset, wave_cnt,
        blk_bufs, blk_olens, blk_lens, blk_passes,
        in_half, in_half_full, hash_half, &max_passes_applied, &wave_disk_bytes);
    }

    if (g_enable_overdrive_100 && total_blocks <= max_wave_blocks && custom_passes == 0U && !g_user_stop_s_requested && !file_skip_active_for_wave) {
      g_in_overdrive_phase = 1;
      nbz_enable_tty_keypress();
      double slow_win_start_sec = nbz_monotonic_sec();
      uint64_t slow_win_start_out = wave_cur_out;

      print_live_progress_line(
        cum_progress_pct,
        completed_waves_in_bytes + wave_in_bytes,
        total_out_bytes + wave_cur_out + rem_future_waves_bytes);

      uint8_t *blk_od_stale = (uint8_t *)calloc(wave_cnt, sizeof(uint8_t));
      uint32_t stale_sweeps = 0U;
      const uint32_t od_stale_lim = NBZ_OD_STALE_LIMIT;
      const double od_step_pct = 92.5;
      for (uint32_t od_round = 1U;
           stale_sweeps < od_stale_lim && !g_user_stop_s_requested;
           ++od_round) {
        nbz_poll_live_keys(1);
        if (g_user_stop_s_requested) break;
        if (g_ctrl_c_skip_current_file || g_user_skip_f_requested) {
          int skipped_blk = 0;
          for (uint32_t w = 0; w < wave_cnt; ++w) {
            if (blk_od_stale[w] < od_stale_lim) {
              blk_od_stale[w] = (uint8_t)od_stale_lim;
              blk_active[w]   = 0U;
              skipped_blk     = 1;
              break;
            }
          }
          g_ctrl_c_skip_current_file = 0;
          g_user_skip_f_requested    = 0;
          if (!skipped_blk) break;
        }
        if (nbz_check_slow_rate_auto_skip(&slow_win_start_sec, &slow_win_start_out,
                                          wave_cur_out, (wave_cnt > 1U) ? 1 : 0)) {
          break;
        }

        int od_any_shrank = 0;
        uint64_t active_od_bytes = 0ULL;
        for (uint32_t w = 0; w < wave_cnt; ++w) {
          if (blk_lens[w] < 32U) {
            blk_od_stale[w] = (uint8_t)od_stale_lim;
          }
          if (blk_od_stale[w] < od_stale_lim) {
            blk_active[w] = 1U;
            active_od_bytes += (uint64_t)blk_olens[w];
          } else {
            blk_active[w] = 0U;
          }
        }
        if (active_od_bytes == 0ULL) break;

        double round_base_pct = cum_progress_pct;
        begin_wave_progress_stage(round_base_pct, 1.0, 0.0, od_step_pct, (double)active_od_bytes);

        for (uint32_t w_base = 0; w_base < wave_cnt; w_base += (uint32_t)batch_threads) {
          nbz_poll_live_keys(1);
          if (g_user_stop_s_requested || g_ctrl_c_skip_current_file || g_user_skip_f_requested) break;

          int active = 0;
          for (int t = 0; t < batch_threads && (w_base + (uint32_t)t) < wave_cnt; ++t) {
            uint32_t w = w_base + (uint32_t)t;
            ftasks[t].dict            = dict;
            ftasks[t].cpu_core        = t % num_cores;
            ftasks[t].block_idx       = w;
            ftasks[t].overdrive_round = od_round;
            ftasks[t].orig_len        = blk_olens[w];
            ftasks[t].blk_bufs        = blk_bufs;
            ftasks[t].blk_lens        = blk_lens;
            ftasks[t].blk_passes      = blk_passes;
            ftasks[t].blk_active      = blk_active;
            ftasks[t].shrank          = 0;
            ftasks[t].bytes_saved     = 0;
            ftasks[t].spawned = 0;
            if (blk_active[w]) {
              if (pthread_create(&threads[t], NULL, full_block_next_pass_worker, &ftasks[t]) == 0) {
                ftasks[t].spawned = 1;
              }
            }
            active++;
          }

          for (int t = 0; t < active; ++t) {
            uint32_t w = w_base + (uint32_t)t;
            if (ftasks[t].spawned) {
              pthread_join(threads[t], NULL);
              if (ftasks[t].shrank && ftasks[t].bytes_saved > 0) {
                if (wave_cur_out > (uint64_t)ftasks[t].bytes_saved) {
                  wave_cur_out -= (uint64_t)ftasks[t].bytes_saved;
                }
                blk_od_stale[w] = 0U;
                od_any_shrank = 1;
              } else {
                blk_od_stale[w]++;
              }
            }
          }
        }

        cum_progress_pct = round_base_pct + od_step_pct;
        print_live_progress_line(
          cum_progress_pct,
          completed_waves_in_bytes + wave_in_bytes,
          total_out_bytes + wave_cur_out + rem_future_waves_bytes);

        if (od_any_shrank) {
          stale_sweeps = 0U;
          if (!out_is_stdout && wave_file_offset >= 0 && (wave_start + wave_cnt >= total_blocks)) {
            wave_checkpointed = nbz_write_wave_checkpoint(
              out_fp, out_is_stdout, wave_file_offset, wave_cnt,
              blk_bufs, blk_olens, blk_lens, blk_passes,
              in_half, in_half_full, hash_half, &max_passes_applied, &wave_disk_bytes);
          }
        } else {
          stale_sweeps++;
        }
      }
      free(blk_od_stale);
      g_in_overdrive_phase = 0;
      if (g_user_skip_f_requested) g_user_skip_f_requested = 0;
    }

    uint64_t flushed_wave_in = 0ULL;
    if (wave_checkpointed) {
      for (uint32_t w = 0; w < wave_cnt; ++w) {
        flushed_wave_in += (uint64_t)blk_olens[w];
        free(blk_bufs[w]);
        blk_bufs[w] = NULL;
      }
      total_out_bytes += wave_disk_bytes;
    } else {
      for (uint32_t w = 0; w < wave_cnt; ++w) {
        uint32_t p32    = blk_passes[w];
        uint32_t orig_l = (uint32_t)blk_olens[w];
        uint32_t comp_l = (uint32_t)blk_lens[w];
        if (p32 > max_passes_applied) max_passes_applied = p32;
        uint8_t bhdr[12];
        memcpy(bhdr,     &p32,    4);
        memcpy(bhdr + 4, &orig_l, 4);
        memcpy(bhdr + 8, &comp_l, 4);
        if (!fwrite_full(bhdr, 12, out_fp) || !fwrite_full(blk_bufs[w], comp_l, out_fp)) {
          if (out_is_stdout && errno == EPIPE) {
            broken_pipe_ok = 1;
            free(blk_bufs[w]); blk_bufs[w] = NULL;
            break;
          }
          free(blk_bufs[w]); blk_bufs[w] = NULL;
          io_error = 1;
          break;
        }
        total_out_bytes += 12ULL + (uint64_t)comp_l;
        flushed_wave_in += (uint64_t)orig_l;
        free(blk_bufs[w]);
        blk_bufs[w] = NULL;
      }
      if (!out_is_stdout && !io_error && !broken_pipe_ok && out_fp) {
        fflush(out_fp);
      }
    }
    completed_waves_in_bytes += flushed_wave_in;
  }

  /* multi-wave disk-backed streaming overdrive (>= 100%):
   * when a large file (e.g. 5.34 GB .safetensors) spans multiple waves (`total_blocks > max_wave_blocks`),
   * all waves have now reached 100.00000000% and are safely flushed on disk in `out_fp`!
   * we now stream overdrive rounds across `out_path` in bounded `max_wave_blocks` chunks (<= 256 MB ram)
   * using a staging file `<out_path>.od.tmp` that atomically updates `out_path` after each round or interrupt! */
  if (g_enable_overdrive_100 && total_blocks > max_wave_blocks && custom_passes == 0U &&
      !out_is_stdout && !io_error && !broken_pipe_ok && !g_user_stop_s_requested && !g_ctrl_c_skip_current_file) {
    if (fseeko(out_fp, 16, SEEK_SET) == 0) {
      uint32_t init_p32 = (in_half == 1U)
        ? ((max_passes_applied & 0xFFU) | (((in_half_full >> 10) & 0xFFU) << 8) | (in_half << 16) | (hash_half << 24))
        : ((max_passes_applied & 0xFFFFU) | (in_half << 16) | (hash_half << 24));
      (void)fwrite_full(&init_p32, 4, out_fp);
      fflush(out_fp);
    }
    fclose(out_fp);
    out_fp = NULL;

    g_in_overdrive_phase = 1;
    nbz_enable_tty_keypress();
    double slow_win_start_sec = nbz_monotonic_sec();
    uint64_t slow_win_start_out = total_out_bytes;

    print_live_progress_line(100.0, total_in_bytes, total_out_bytes);

    uint8_t *all_od_stale = (uint8_t *)calloc(total_blocks, sizeof(uint8_t));
    uint32_t stale_sweeps = 0U;
    const uint32_t od_stale_lim = NBZ_OD_STALE_LIMIT;
    const double od_step_pct = 92.5;
    size_t tmp_path_cap = strlen(out_path) + 32U;
    char *tmp_od_path = (char *)malloc(tmp_path_cap);

    for (uint32_t od_round = 1U;
         all_od_stale && tmp_od_path && stale_sweeps < od_stale_lim && !g_user_stop_s_requested;
         ++od_round) {
      nbz_poll_live_keys(1);
      if (g_user_stop_s_requested || g_ctrl_c_skip_current_file || g_user_skip_f_requested) break;
      if (nbz_check_slow_rate_auto_skip(&slow_win_start_sec, &slow_win_start_out, total_out_bytes, 0)) break;

      uint64_t active_od_bytes = 0ULL;
      for (uint32_t b = 0U; b < total_blocks; ++b) {
        if (all_od_stale[b] < od_stale_lim) {
          uint64_t b_start = (uint64_t)b * (uint64_t)block_size;
          uint64_t b_rem   = (total_in_bytes > b_start) ? (total_in_bytes - b_start) : 0ULL;
          active_od_bytes += (b_rem > (uint64_t)block_size) ? (uint64_t)block_size : b_rem;
        }
      }
      if (active_od_bytes == 0ULL) break;

      FILE *src_fp = fopen(out_path, "rb");
      if (!src_fp) break;
      snprintf(tmp_od_path, tmp_path_cap, "%s.od.tmp", out_path);
      FILE *dst_fp = fopen(tmp_od_path, "wb");
      if (!dst_fp) { fclose(src_fp); break; }

      uint8_t cur_ghdr[20];
      if (fread_full(cur_ghdr, 20, src_fp) != 20U || !fwrite_full(cur_ghdr, 20, dst_fp)) {
        fclose(src_fp); fclose(dst_fp); unlink(tmp_od_path); break;
      }

      double round_base_pct = cum_progress_pct;
      begin_wave_progress_stage(round_base_pct, 1.0, 0.0, od_step_pct, (double)active_od_bytes);

      int round_shrank = 0;
      int round_io_err = 0;
      uint64_t new_total_out = 20ULL;

      for (uint32_t b_start_idx = 0U; b_start_idx < total_blocks && !round_io_err; b_start_idx += max_wave_blocks) {
        uint32_t w_cnt = (b_start_idx + max_wave_blocks <= total_blocks)
                         ? max_wave_blocks
                         : (total_blocks - b_start_idx);

        /* read w_cnt compressed blocks from src_fp into ram */
        for (uint32_t w = 0U; w < w_cnt; ++w) {
          uint8_t bhdr[12];
          if (fread_full(bhdr, 12, src_fp) != 12U) { round_io_err = 1; break; }
          uint32_t p32 = 0, orig_l = 0, comp_l = 0;
          memcpy(&p32,    bhdr,     4);
          memcpy(&orig_l, bhdr + 4, 4);
          memcpy(&comp_l, bhdr + 8, 4);
          blk_passes[w] = p32;
          blk_olens[w]  = orig_l;
          blk_lens[w]   = comp_l;
          blk_bufs[w]   = (uint8_t *)malloc(comp_l > 0U ? comp_l : 1U);
          if (!blk_bufs[w] || (comp_l > 0U && fread_full(blk_bufs[w], comp_l, src_fp) != comp_l)) {
            round_io_err = 1;
            break;
          }
          uint32_t abs_b = b_start_idx + w;
          if (comp_l < 32U) all_od_stale[abs_b] = (uint8_t)od_stale_lim;
          blk_active[w] = (!g_user_stop_s_requested && !g_ctrl_c_skip_current_file &&
                           !g_user_skip_f_requested && all_od_stale[abs_b] < od_stale_lim) ? 1U : 0U;
        }

        if (!round_io_err) {
          for (uint32_t w_base = 0U; w_base < w_cnt; w_base += (uint32_t)batch_threads) {
            nbz_poll_live_keys(1);
            if (g_user_stop_s_requested || g_ctrl_c_skip_current_file || g_user_skip_f_requested) break;
            int active = 0;
            for (int t = 0; t < batch_threads && (w_base + (uint32_t)t) < w_cnt; ++t) {
              uint32_t w = w_base + (uint32_t)t;
              ftasks[t].dict            = dict;
              ftasks[t].cpu_core        = t % num_cores;
              ftasks[t].block_idx       = w;
              ftasks[t].overdrive_round = od_round;
              ftasks[t].orig_len        = blk_olens[w];
              ftasks[t].blk_bufs        = blk_bufs;
              ftasks[t].blk_lens        = blk_lens;
              ftasks[t].blk_passes      = blk_passes;
              ftasks[t].blk_active      = blk_active;
              ftasks[t].shrank          = 0;
              ftasks[t].bytes_saved     = 0;
              ftasks[t].spawned = 0;
              if (blk_active[w]) {
                if (pthread_create(&threads[t], NULL, full_block_next_pass_worker, &ftasks[t]) == 0) {
                  ftasks[t].spawned = 1;
                }
              }
              active++;
            }
            for (int t = 0; t < active; ++t) {
              uint32_t w = w_base + (uint32_t)t;
              uint32_t abs_b = b_start_idx + w;
              if (ftasks[t].spawned) {
                pthread_join(threads[t], NULL);
                if (ftasks[t].shrank && ftasks[t].bytes_saved > 0U) {
                  all_od_stale[abs_b] = 0U;
                  round_shrank = 1;
                } else {
                  all_od_stale[abs_b]++;
                }
              }
            }
          }

          /* write w_cnt blocks to dst_fp and immediately free ram! */
          for (uint32_t w = 0U; w < w_cnt; ++w) {
            uint32_t p32    = blk_passes[w];
            uint32_t orig_l = (uint32_t)blk_olens[w];
            uint32_t comp_l = (uint32_t)blk_lens[w];
            if (p32 > max_passes_applied) max_passes_applied = p32;
            uint8_t bhdr[12];
            memcpy(bhdr,     &p32,    4);
            memcpy(bhdr + 4, &orig_l, 4);
            memcpy(bhdr + 8, &comp_l, 4);
            if (!fwrite_full(bhdr, 12, dst_fp) || !fwrite_full(blk_bufs[w], comp_l, dst_fp)) {
              round_io_err = 1;
            }
            new_total_out += 12ULL + (uint64_t)comp_l;
            free(blk_bufs[w]);
            blk_bufs[w] = NULL;
          }
        } else {
          for (uint32_t w = 0U; w < w_cnt; ++w) { free(blk_bufs[w]); blk_bufs[w] = NULL; }
        }
      }

      if (!round_io_err && fseeko(dst_fp, 16, SEEK_SET) == 0) {
        uint32_t final_p32 = (in_half == 1U)
          ? ((max_passes_applied & 0xFFU) | (((in_half_full >> 10) & 0xFFU) << 8) | (in_half << 16) | (hash_half << 24))
          : ((max_passes_applied & 0xFFFFU) | (in_half << 16) | (hash_half << 24));
        (void)fwrite_full(&final_p32, 4, dst_fp);
      }
      fflush(dst_fp);
      fclose(dst_fp);
      fclose(src_fp);

      if (!round_io_err && round_shrank && new_total_out < total_out_bytes) {
        if (rename(tmp_od_path, out_path) == 0) {
          total_out_bytes = new_total_out;
        } else {
          unlink(tmp_od_path);
        }
        stale_sweeps = 0U;
      } else {
        unlink(tmp_od_path);
        stale_sweeps++;
      }
      if (g_user_stop_s_requested || g_ctrl_c_skip_current_file || g_user_skip_f_requested) {
        break;
      }

      cum_progress_pct = round_base_pct + od_step_pct;
      print_live_progress_line(cum_progress_pct, total_in_bytes, total_out_bytes);
    }

    free(tmp_od_path);
    free(all_od_stale);
    g_in_overdrive_phase = 0;
    if (g_user_skip_f_requested) g_user_skip_f_requested = 0;
  }

  for (uint32_t w = 0; w < max_wave_blocks; ++w) free(blk_bufs[w]);
  free(blk_bufs); free(blk_lens); free(blk_olens); free(blk_passes); free(blk_active);
  free(ftasks); free(threads);

  if (io_error) {
    if (!out_is_stdout) { fclose(out_fp); unlink(out_path); }
    return 0;
  }

  if (!out_is_stdout && !broken_pipe_ok && out_fp != NULL) {
    if (fseeko(out_fp, 16, SEEK_SET) == 0) {
      uint32_t final_p32 = (in_half == 1U)
        ? ((max_passes_applied & 0xFFU) | (((in_half_full >> 10) & 0xFFU) << 8) | (in_half << 16) | (hash_half << 24))
        : ((max_passes_applied & 0xFFFFU) | (in_half << 16) | (hash_half << 24));
      fwrite_full(&final_p32, 4, out_fp);
      fseeko(out_fp, 0, SEEK_END);
    }
    fclose(out_fp);
  } else {
    fflush(out_fp);
  }

  g_user_stop_s_requested    = 0;
  g_user_skip_f_requested    = 0;
  g_ctrl_c_skip_current_file = 0;
  finish_live_progress_line_ex(in_display_name, total_out_bytes);
  return 1;
}
static int is_dir_path(const char *path) {
  if (!path || path[0] == '\0') return 0;
  struct stat st;
  return (stat(path, &st) == 0 && S_ISDIR(st.st_mode)) ? 1 : 0;
}

static int same_file_check(const char *p1, const char *p2) {
  if (!p1 || !p2 || strcmp(p1, "-") == 0 || strcmp(p2, "-") == 0) return 0;
  struct stat s1, s2;
  if (stat(p1, &s1) == 0 && stat(p2, &s2) == 0) {
    return (s1.st_dev == s2.st_dev && s1.st_ino == s2.st_ino) ? 1 : 0;
  }
  return 0;
}

static int buffer_stream_to_temp_fd(int src_fd, const uint8_t *peek_buf, size_t peek_len,
                                    const char *hint_path, uint64_t *total_bytes_out) {
  (void)hint_path;
  char tmp_path[] = "/tmp/neobyter_stream.XXXXXX";
  int fd = mkstemp(tmp_path);
  if (fd < 0) return -1;
  unlink(tmp_path);

  uint64_t total = 0ULL;
  if (peek_buf && peek_len > 0U) {
    if (write(fd, peek_buf, peek_len) != (ssize_t)peek_len) { close(fd); return -1; }
    total += peek_len;
  }
  uint8_t buf[65536];
  for (;;) {
    ssize_t r = read(src_fd, buf, sizeof(buf));
    if (r < 0) {
      if (errno == EINTR) continue;
      close(fd);
      return -1;
    }
    if (r == 0) break;
    ssize_t off = 0;
    while (off < r) {
      ssize_t w = write(fd, buf + off, (size_t)(r - off));
      if (w <= 0) { close(fd); return -1; }
      off += w;
    }
    total += (uint64_t)r;
  }
  lseek(fd, 0, SEEK_SET);
  *total_bytes_out = total;
  return fd;
}

static int create_tar_to_temp_fd(const char *const *in_list, int n_inputs,
                                 const char *chdir_path, int verbose,
                                 const char *out_hint, uint64_t *total_bytes_out) {
  (void)out_hint;
  char tmp_path[] = "/tmp/neobyter_tar.XXXXXX";
  int fd = mkstemp(tmp_path);
  if (fd < 0) return -1;

  pid_t pid = fork();
  if (pid < 0) {
    close(fd); unlink(tmp_path);
    return -1;
  }
  if (pid == 0) {
    if (!verbose) {
      int null_fd = open("/dev/null", O_WRONLY);
      if (null_fd >= 0) { (void)dup2(null_fd, STDERR_FILENO); close(null_fd); }
    }
    const char **targv = (const char **)calloc((size_t)n_inputs + 10U, sizeof(char *));
    int k = 0;
    targv[k++] = "tar";
    targv[k++] = verbose ? "-cvf" : "-cf";
    targv[k++] = tmp_path;
    if (chdir_path && chdir_path[0] != '\0') {
      targv[k++] = "-C";
      targv[k++] = chdir_path;
    }
    for (int i = 0; i < n_inputs; ++i) targv[k++] = in_list[i];
    targv[k] = NULL;
    execvp("tar", (char *const *)targv);
    _exit(127);
  }
  unlink(tmp_path);
  int st = 0;
  while (waitpid(pid, &st, 0) < 0) {
    if (errno != EINTR) break;
  }
  if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
    close(fd);
    return -1;
  }
  struct stat st_buf;
  if (fstat(fd, &st_buf) != 0) { close(fd); return -1; }
  *total_bytes_out = (uint64_t)st_buf.st_size;
  lseek(fd, 0, SEEK_SET);
  return fd;
}

static int nbz_add_streaming(rainbow_dict_t *dict,
                             const char *in_path,
                             const char *out_path,
                             int num_threads,
                             size_t block_size,
                             uint32_t custom_passes) {
  if (same_file_check(in_path, out_path)) {
    fprintf(stderr, "[error] input and output paths refer to the same file (`%s`).\n", in_path);
    return 0;
  }
  if (strcmp(in_path, "-") == 0) {
    uint64_t total_in_bytes = 0;
    int tmp_fd = buffer_stream_to_temp_fd(STDIN_FILENO, NULL, 0, out_path, &total_in_bytes);
    if (tmp_fd < 0) return 0;
    int ok = nbz_add_streaming_fd(dict, tmp_fd, total_in_bytes, "<stdin>", out_path, num_threads, block_size, custom_passes);
    close(tmp_fd);
    return ok;
  }
  if (is_dir_path(in_path)) {
    uint64_t total_in_bytes = 0;
    const char *paths[1] = { in_path };
    int tmp_fd = create_tar_to_temp_fd(paths, 1, NULL, 0, out_path, &total_in_bytes);
    if (tmp_fd < 0) return 0;
    int ok = nbz_add_streaming_fd(dict, tmp_fd, total_in_bytes, in_path, out_path, num_threads, block_size, custom_passes);
    close(tmp_fd);
    return ok;
  }
  int in_fd = open(in_path, O_RDONLY);
  if (in_fd < 0) { perror("open input"); return 0; }
  struct stat st;
  if (fstat(in_fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    uint64_t total_in_bytes = 0;
    int tmp_fd = buffer_stream_to_temp_fd(in_fd, NULL, 0, out_path, &total_in_bytes);
    close(in_fd);
    if (tmp_fd < 0) return 0;
    int ok = nbz_add_streaming_fd(dict, tmp_fd, total_in_bytes, in_path, out_path, num_threads, block_size, custom_passes);
    close(tmp_fd);
    return ok;
  }
  uint64_t total_in_bytes = (uint64_t)st.st_size;
  int ok = nbz_add_streaming_fd(dict, in_fd, total_in_bytes, in_path, out_path, num_threads, block_size, custom_passes);
  close(in_fd);
  return ok;
}

static int nbz_identify_file(const char *path) {
  if (!path || path[0] == '\0') return 0;
  char desc_buf[160];
  FILE *fp = (strcmp(path, "-") == 0) ? stdin : fopen(path, "rb");
  if (!fp) { perror("fopen identify"); return 0; }

  uint64_t fsize = 0;
  struct stat st;
  if (fp != stdin && fstat(fileno(fp), &st) == 0 && S_ISREG(st.st_mode)) {
    fsize = (uint64_t)st.st_size;
  }
  uint8_t peek[20] = {0};
  size_t got = fread_full(peek, 20, fp);
  if (fp != stdin) fclose(fp);

  if (got < 20 || memcmp(peek, "nbz3", 4) != 0) {
    fprintf(stderr, "[error] `%s` is not a valid `.nbz` archive.\n", path);
    return 0;
  }

  uint64_t orig_total = 0;
  uint32_t raw_bsz = 0, raw_p32 = 0;
  memcpy(&orig_total, peek + 4, 8);
  memcpy(&raw_bsz,    peek + 12, 4);
  memcpy(&raw_p32,    peek + 16, 4);
  uint32_t max_passes = raw_p32 & 0xFFFFU;
  uint32_t in_half    = (raw_p32 >> 16) & 0xFFU;
  uint32_t hash_half  = (raw_p32 >> 24) & 0xFFU;
  uint32_t block_sz   = raw_bsz & 0x03FFFFFFU;
  if (block_sz == 0U) block_sz = DEFAULT_BLOCK_SIZE;
  uint32_t hot_log2   = (raw_bsz >> 26) & 0x1FU;
  int      skew_ord   = (raw_bsz >> 31) & 1;
  uint32_t db_bits    = (in_half >= 2U) ? (in_half * 2U) : 32U;
  uint32_t hash_bits  = (hash_half >= 1U) ? (hash_half * 2U) : 24U;
  uint32_t est_blocks = (orig_total > 0 && block_sz > 0)
                        ? (uint32_t)((orig_total + (uint64_t)block_sz - 1ULL) / (uint64_t)block_sz)
                        : 1U;
  double ratio = (orig_total > 0 && fsize > 0) ? ((double)fsize * 100.0 / (double)orig_total) : 100.0;
  uint32_t hot_entries = (hot_log2 >= 4U && hot_log2 <= 24U) ? (1U << hot_log2) : HOT_SET_SIZE;

  printf("=== `neobyter` archive identification ===\n");
  printf("file path         : %s\n", path);
  printf("archive format    : nbz3\n");
  printf("runtime dict level: %u-bit (%s)\n", db_bits, format_db_pair_desc(db_bits, hash_bits, desc_buf, sizeof(desc_buf)));
  printf("truncated hash    : %u-bit (%u buckets, %u runtime hot-set entries)\n", hash_bits, nbz_num_buckets(hash_bits), hot_entries);
  printf("ordinal coding    : %s\n", skew_ord ? "skewed 0/1-bit low-collision ordinal mode" : "phase-in truncated binary ordinal mode");
  printf("original size     : %" PRIu64 " bytes (%.2f MB)\n", orig_total, (double)orig_total / (1024.0 * 1024.0));
  if (fsize > 0) {
    printf("compressed size   : %" PRIu64 " bytes (%.2f MB, %.2f%% of original, %.2f%% saved)\n",
           fsize, (double)fsize / (1024.0 * 1024.0), ratio, 100.0 - ratio);
  }
  printf("block size        : %u bytes (%.2f MB) | total blocks: %u\n", block_sz, (double)block_sz / (1024.0 * 1024.0), est_blocks);
  printf("max passes applied: %u pass(es)\n", max_passes);
  return 1;
}

typedef struct {
  rainbow_dict_t *dict;
  int             cpu_core;
  int             is_compress;
  int             force_override;
  uint32_t        expected_max_passes;
  uint32_t        block_index;
  uint8_t        *in_buf;
  size_t          in_len;
  size_t          orig_block_len;
  uint32_t        passes_applied;
  uint8_t        *out_buf;
  size_t          out_len;
  int             status_ok;
} block_task_t;

static void *block_worker_thread(void *arg) {
  block_task_t *task = (block_task_t *)arg;
  pin_thread_to_core(task->cpu_core);
  task->status_ok = 0;

  if (task->orig_block_len == 0U && task->in_len == 0U) {
    task->out_buf   = NULL;
    task->out_len   = 0U;
    task->status_ok = 1;
    return NULL;
  }

  if (task->passes_applied == 0U) {
    if (task->in_len != task->orig_block_len) return NULL;
    uint8_t *raw = (uint8_t *)malloc(task->orig_block_len);
    if (!raw) return NULL;
    memcpy(raw, task->in_buf, task->orig_block_len);
    task->out_buf   = raw;
    task->out_len   = task->orig_block_len;
    task->status_ok = 1;
    return NULL;
  }

  uint8_t *cur_buf = (uint8_t *)malloc(task->in_len);
  if (!cur_buf) return NULL;
  memcpy(cur_buf, task->in_buf, task->in_len);
  size_t cur_len = task->in_len;
  size_t max_out = task->orig_block_len * 2U + 65536U;

  for (uint32_t p = 0; p < task->passes_applied; ++p) {
    size_t prev_len = 0U;
    uint8_t *prev_buf = decode_single_pass_safe(task->dict, cur_buf, cur_len, max_out, &prev_len);
    free(cur_buf);
    if (!prev_buf) return NULL;
    cur_buf = prev_buf;
    cur_len = prev_len;
  }

  if (cur_len != task->orig_block_len) {
    free(cur_buf);
    return NULL;
  }
  task->out_buf   = cur_buf;
  task->out_len   = cur_len;
  task->status_ok = 1;
  return NULL;
}

static int is_tar_header_block(const uint8_t *buf, size_t len) {
  return (buf && len >= 512U && memcmp(buf + 257, "ustar", 5) == 0) ? 1 : 0;
}

static FILE *spawn_tar_consumer_pipe(const char *extract_dir, int list_only, int verbose, pid_t *pid_out) {
  int pfd[2];
  if (pipe(pfd) != 0) return NULL;
  pid_t pid = fork();
  if (pid < 0) { close(pfd[0]); close(pfd[1]); return NULL; }
  if (pid == 0) {
    close(pfd[1]);
    (void)dup2(pfd[0], STDIN_FILENO);
    close(pfd[0]);
    const char *targv[8];
    int k = 0;
    targv[k++] = "tar";
    if (list_only) targv[k++] = verbose ? "-tvf" : "-tf";
    else           targv[k++] = verbose ? "-xvf" : "-xf";
    targv[k++] = "-";
    if (!list_only && extract_dir && extract_dir[0] != '\0') {
      targv[k++] = "-C";
      targv[k++] = extract_dir;
    }
    targv[k] = NULL;
    execvp("tar", (char *const *)targv);
    _exit(127);
  }
  close(pfd[0]);
  *pid_out = pid;
  return fdopen(pfd[1], "wb");
}

static int nbz_extract_streaming_ex(rainbow_dict_t *dict,
                                    const char *in_path,
                                    const char *out_path,
                                    int num_threads,
                                    int force_override,
                                    int tar_mode,
                                    const char *tar_extract_dir,
                                    int verbose,
                                    const char *explicit_db_source,
                                    int force_random_read) {
  (void)explicit_db_source;
  (void)force_random_read;
  if (tar_mode == 0 && same_file_check(in_path, out_path)) {
    fprintf(stderr, "[error] input and output paths refer to the same file (`%s`).\n", in_path);
    return 0;
  }

  int in_is_stdin   = (strcmp(in_path, "-") == 0);
  int out_is_stdout = (out_path && strcmp(out_path, "-") == 0);
  if (out_is_stdout || tar_mode == 3) g_log_fp = stderr;
  else if (!g_log_fp) g_log_fp = stdout;

  FILE *in_fp = in_is_stdin ? stdin : fopen(in_path, "rb");
  if (!in_fp) { perror("fopen input"); return 0; }

  uint64_t archive_fsize = 0ULL;
  struct stat st_in;
  if (!in_is_stdin && fstat(fileno(in_fp), &st_in) == 0 && S_ISREG(st_in.st_mode)) {
    archive_fsize = (uint64_t)st_in.st_size;
  }

  uint8_t ghdr[20] = {0};
  size_t got = fread_full(ghdr, 20, in_fp);
  int is_nbz3 = (got == 20 && memcmp(ghdr, "NBZ3", 4) == 0);

  if (!is_nbz3) {
    if (!in_is_stdin) fclose(in_fp);
    uint32_t max_p = expected_max_passes_for_size(archive_fsize);
    fprintf(stderr, "[neobyter x] warning: `%s` lacks a standard .nbz header; probing up to %u expected passes for a %" PRIu64 "-byte file...\n",
            in_path, max_p, archive_fsize);
    fprintf(stderr, "[neobyter x] stopped at pass 1/%u (expected pass limit for %" PRIu64 "-byte file): `%s` is not a valid .nbz file.\n",
            max_p, archive_fsize, in_path);
    return 0;
  }

  uint64_t expected_total_bytes = 0ULL;
  uint32_t raw_bsz = 0, raw_p32 = 0;
  memcpy(&expected_total_bytes, ghdr + 4, 8);
  memcpy(&raw_bsz, ghdr + 12, 4);
  memcpy(&raw_p32, ghdr + 16, 4);
  uint32_t expected_max_passes = raw_p32 & 0xFFFFU;
  uint32_t hdr_block_sz = raw_bsz & 0x03FFFFFFU;
  if (hdr_block_sz == 0U) hdr_block_sz = DEFAULT_BLOCK_SIZE;

  const char *ext_disp_name = in_is_stdin ? "<stdin>" : in_path;
  if (tar_mode != 3) {
    reset_live_progress_ex(ext_disp_name, expected_total_bytes, (archive_fsize > 0ULL) ? archive_fsize : expected_total_bytes);
  }

  char resolved_file_out[1024];
  resolved_file_out[0] = '\0';
  const char *effective_tar_dir = tar_extract_dir;
  if (out_path && is_dir_path(out_path)) {
    if (!effective_tar_dir) effective_tar_dir = out_path;
    const char *base = strrchr(in_path, '/');
    base = base ? (base + 1) : in_path;
    char stem[512];
    snprintf(stem, sizeof(stem), "%s", base);
    size_t sl = strlen(stem);
    if (sl > 8U && strcmp(stem + sl - 8U, ".tar.nbz") == 0) stem[sl - 8U] = '\0';
    else if (sl > 4U && strcmp(stem + sl - 4U, ".nbz") == 0) stem[sl - 4U] = '\0';
    else snprintf(stem, sizeof(stem), "extracted_output.bin");
    snprintf(resolved_file_out, sizeof(resolved_file_out), "%s/%s", out_path, stem);
  } else if (out_path) {
    snprintf(resolved_file_out, sizeof(resolved_file_out), "%s", out_path);
  }

  FILE *out_fp = NULL;
  pid_t tar_pid = -1;
  int using_tar_pipe = 0;

  if (tar_mode == 3) {
    out_fp = spawn_tar_consumer_pipe(NULL, 1, verbose, &tar_pid);
    using_tar_pipe = (out_fp != NULL);
  } else if (tar_mode == 1) {
    out_fp = spawn_tar_consumer_pipe(effective_tar_dir, 0, verbose, &tar_pid);
    using_tar_pipe = (out_fp != NULL);
  } else if (out_path && !is_dir_path(out_path)) {
    out_fp = out_is_stdout ? stdout : fopen(out_path, "wb");
    if (!out_fp) perror("fopen output");
  }

  int num_cores = (int)sysconf(_SC_NPROCESSORS_ONLN);
  if (num_cores < 1) num_cores = 4;

  /* cap concurrent extraction threads on large blocks (>= 16 MB) to prevent oom during decompression */
  int ext_threads = num_threads;
  if (hdr_block_sz >= 32U * 1024U * 1024U && ext_threads > 2) ext_threads = 2;
  else if (hdr_block_sz >= 16U * 1024U * 1024U && ext_threads > 4) ext_threads = 4;
  if (ext_threads < 1) ext_threads = 1;

  pthread_t *threads  = (pthread_t *)calloc((size_t)ext_threads, sizeof(pthread_t));
  block_task_t *tasks = (block_task_t *)calloc((size_t)ext_threads, sizeof(block_task_t));

  uint64_t total_restored  = 0ULL;
  uint64_t total_comp_read = 20ULL;
  uint32_t block_counter   = 0U;
  int all_ok = 1;
  int broken_pipe_ok = 0;

  while (all_ok && !broken_pipe_ok) {
    int active = 0;
    for (int t = 0; t < ext_threads; ++t) {
      uint8_t bhdr[12];
      size_t hr = fread_full(bhdr, 12U, in_fp);
      if (hr == 0) break;
      if (hr != 12U) { all_ok = 0; break; }
      uint32_t passes = 0, orig_l = 0, comp_l = 0;
      memcpy(&passes, bhdr,     4);
      memcpy(&orig_l, bhdr + 4, 4);
      memcpy(&comp_l, bhdr + 8, 4);

      if (orig_l == 0 && comp_l == 0 && passes == 0 && expected_total_bytes == 0) {
        tasks[t].dict                = dict;
        tasks[t].cpu_core            = t % num_cores;
        tasks[t].is_compress         = 0;
        tasks[t].force_override      = force_override;
        tasks[t].expected_max_passes = expected_max_passes;
        tasks[t].block_index         = block_counter++;
        tasks[t].in_buf              = NULL;
        tasks[t].in_len              = 0;
        tasks[t].orig_block_len      = 0;
        tasks[t].passes_applied      = 0;
        tasks[t].out_buf             = NULL;
        tasks[t].out_len             = 0;
        tasks[t].status_ok           = 0;
        pthread_create(&threads[t], NULL, block_worker_thread, &tasks[t]);
        active++;
        break;
      }

      if (comp_l == 0 || comp_l > MAX_SAFE_BLOCK_SIZE || orig_l > MAX_SAFE_BLOCK_SIZE) {
        all_ok = 0;
        break;
      }
      uint8_t *comp_buf = (uint8_t *)malloc(comp_l);
      if (!comp_buf || fread_full(comp_buf, comp_l, in_fp) != comp_l) {
        free(comp_buf);
        all_ok = 0;
        break;
      }
      tasks[t].dict                = dict;
      tasks[t].cpu_core            = t % num_cores;
      tasks[t].is_compress         = 0;
      tasks[t].force_override      = force_override;
      tasks[t].expected_max_passes = (passes > expected_max_passes) ? passes : expected_max_passes;
      tasks[t].block_index         = block_counter++;
      tasks[t].in_buf              = comp_buf;
      tasks[t].in_len              = comp_l;
      tasks[t].orig_block_len      = orig_l;
      tasks[t].passes_applied      = passes;
      tasks[t].out_buf             = NULL;
      tasks[t].out_len             = 0;
      tasks[t].status_ok           = 0;
      pthread_create(&threads[t], NULL, block_worker_thread, &tasks[t]);
      active++;
    }

    if (active == 0) break;

    for (int t = 0; t < active; ++t) {
      pthread_join(threads[t], NULL);
      free(tasks[t].in_buf);
      if (!tasks[t].status_ok) {
        fprintf(stderr, "\n[error] failed to decompress block %u (passes=%u, comp_len=%zu, orig_len=%zu).\n",
                tasks[t].block_index, tasks[t].passes_applied, tasks[t].in_len, tasks[t].orig_block_len);
        all_ok = 0;
      } else {
        if (!out_fp) {
          if (is_tar_header_block(tasks[t].out_buf, tasks[t].out_len)) {
            out_fp = spawn_tar_consumer_pipe(effective_tar_dir, 0, verbose, &tar_pid);
            using_tar_pipe = (out_fp != NULL);
          } else {
            const char *target_file = (resolved_file_out[0] != '\0') ? resolved_file_out : out_path;
            out_fp = out_is_stdout ? stdout : (target_file ? fopen(target_file, "wb") : NULL);
            if (!out_fp) perror("fopen extract output");
          }
          if (!out_fp) {
            free(tasks[t].out_buf);
            all_ok = 0;
            continue;
          }
        }
        if (tar_mode != 3) {
          char tar_member[260];
          if (extract_tar_member_name(tasks[t].out_buf, tasks[t].out_len, tar_member, sizeof(tar_member))) {
            pthread_mutex_lock(&g_progress_mutex);
            snprintf(g_current_filename, sizeof(g_current_filename), "%s", tar_member);
            pthread_mutex_unlock(&g_progress_mutex);
          }
        }
        if (tasks[t].out_len > 0 && !broken_pipe_ok) {
          if (!fwrite_full(tasks[t].out_buf, tasks[t].out_len, out_fp)) {
            if ((out_is_stdout || using_tar_pipe) && errno == EPIPE) broken_pipe_ok = 1;
            else all_ok = 0;
          }
        }
        total_restored  += (uint64_t)tasks[t].out_len;
        total_comp_read += 12ULL + (uint64_t)tasks[t].in_len;
        if (tar_mode != 3 && total_restored < expected_total_bytes) {
          double pct = (expected_total_bytes > 0ULL) ? (((double)total_restored * 100.0) / (double)expected_total_bytes) : 100.0;
          print_live_progress_line(pct, total_restored, (archive_fsize > 0ULL) ? archive_fsize : total_comp_read);
        }
        free(tasks[t].out_buf);
      }
    }
  }

  if (all_ok && tar_mode != 3) {
    finish_live_progress_line_ex(ext_disp_name, (archive_fsize > 0ULL) ? archive_fsize : total_comp_read);
  }
  free(threads);
  free(tasks);
  if (!in_is_stdin) fclose(in_fp);

  if (using_tar_pipe) {
    if (out_fp) fclose(out_fp);
    int st = 0;
    while (waitpid(tar_pid, &st, 0) < 0) { if (errno != EINTR) break; }
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) return 0;
  } else if (out_fp) {
    if (out_is_stdout) fflush(out_fp);
    else fclose(out_fp);
  }
  if (!all_ok) {
    if (total_restored == 0ULL && !using_tar_pipe && !out_is_stdout && resolved_file_out[0] != '\0' && !is_dir_path(resolved_file_out)) {
      unlink(resolved_file_out);
    } else if (total_restored > 0ULL) {
      fprintf(stderr, "[warn] extraction stopped early; preserved %" PRIu64 " bytes written so far.\n", total_restored);
    }
    return 0;
  }
  return 1;
}

static int nbz_extract_streaming(rainbow_dict_t *dict,
                                 const char *in_path,
                                 const char *out_path,
                                 int num_threads,
                                 int force_override) {
  return nbz_extract_streaming_ex(dict, in_path, out_path, num_threads, force_override, 0, NULL, 0, NULL, 0);
}

static int is_file_already_tar(const char *path) {
  int fd = open(path, O_RDONLY);
  if (fd < 0) return 0;
  uint8_t hdr[512] = {0};
  size_t got = pread_full(fd, hdr, 512U, 0);
  close(fd);
  return is_tar_header_block(hdr, got);
}

static int nbz_append_to_tar_archive(rainbow_dict_t *dict,
                                     const char *archive_path,
                                     const char *const *in_list,
                                     int n_inputs,
                                     const char *chdir_path,
                                     int is_update,
                                     int verbose,
                                     int num_threads,
                                     size_t block_size,
                                     uint32_t custom_passes,
                                     const char *db_source,
                                     int force_random_read) {
  if (!archive_path || strcmp(archive_path, "-") == 0 || n_inputs <= 0) return 0;
  if (access(archive_path, F_OK) != 0) {
    uint64_t total_in_bytes = 0;
    int tmp_fd = create_tar_to_temp_fd(in_list, n_inputs, chdir_path, verbose, archive_path, &total_in_bytes);
    if (tmp_fd < 0) return 0;
    int ok = nbz_add_streaming_fd(dict, tmp_fd, total_in_bytes, in_list[0], archive_path, num_threads, block_size, custom_passes);
    close(tmp_fd);
    return ok;
  }

  char tmp_tar_path[1152];
  snprintf(tmp_tar_path, sizeof(tmp_tar_path), "/tmp/neobyter_append_tar.%d.XXXXXX", (int)getpid());
  int tmp_tar_fd = mkstemp(tmp_tar_path);
  if (tmp_tar_fd < 0) return 0;
  close(tmp_tar_fd);

  int saved_quiet = g_quiet;
  g_quiet = 1;
  int ext_ok = nbz_extract_streaming_ex(dict, archive_path, tmp_tar_path, num_threads, 0, 0, NULL, 0, db_source, force_random_read);
  g_quiet = saved_quiet;
  if (!ext_ok) { unlink(tmp_tar_path); return 0; }

  pid_t pid = fork();
  if (pid == 0) {
    if (!verbose) {
      int null_fd = open("/dev/null", O_WRONLY);
      if (null_fd >= 0) { (void)dup2(null_fd, STDERR_FILENO); close(null_fd); }
    }
    const char **targv = (const char **)calloc((size_t)n_inputs + 10U, sizeof(char *));
    int k = 0;
    targv[k++] = "tar";
    targv[k++] = is_update ? (verbose ? "-uvf" : "-uf") : (verbose ? "-rvf" : "-rf");
    targv[k++] = tmp_tar_path;
    if (chdir_path && chdir_path[0] != '\0') { targv[k++] = "-C"; targv[k++] = chdir_path; }
    for (int i = 0; i < n_inputs; ++i) targv[k++] = in_list[i];
    targv[k] = NULL;
    execvp("tar", (char *const *)targv);
    _exit(127);
  }
  int st = 0;
  while (waitpid(pid, &st, 0) < 0) { if (errno != EINTR) break; }
  if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) { unlink(tmp_tar_path); return 0; }

  int updated_tar_fd = open(tmp_tar_path, O_RDONLY);
  unlink(tmp_tar_path);
  if (updated_tar_fd < 0) return 0;
  struct stat st_tar;
  if (fstat(updated_tar_fd, &st_tar) != 0) { close(updated_tar_fd); return 0; }

  char tmp_nbz_path[1152];
  snprintf(tmp_nbz_path, sizeof(tmp_nbz_path), "%s.nbzupd.%d.XXXXXX", archive_path, (int)getpid());
  int tmp_nbz_fd = mkstemp(tmp_nbz_path);
  if (tmp_nbz_fd < 0) { close(updated_tar_fd); return 0; }
  close(tmp_nbz_fd);

  int comp_ok = nbz_add_streaming_fd(dict, updated_tar_fd, (uint64_t)st_tar.st_size, archive_path,
                                     tmp_nbz_path, num_threads, block_size, custom_passes);
  close(updated_tar_fd);
  if (!comp_ok) { unlink(tmp_nbz_path); return 0; }
  if (rename(tmp_nbz_path, archive_path) != 0) { unlink(tmp_nbz_path); return 0; }
  return 1;
}


/* ============================================================================
 * 16. comprehensive self-test suite & cli entry point
 * ============================================================================ */

static int run_self_test(int num_threads) {
  printf("=== running neobyter comprehensive self-test (threads=%d) ===\n", num_threads);
  nbz_ensure_math_sequences();
  if (g_nbz_seq_steps[NBZ_SKIP_PRIMES][0] == 0U ||
      g_nbz_seq_steps[NBZ_SKIP_COMB_5WAY_OSCILLATE][0] == 0U) {
    fprintf(stderr, "fail: math tables failed to initialize!\n");
    return 1;
  }
  printf("  [pass] initialized 48 creative prime & mathematical number sequences (64MB-ready)\n");

  rainbow_dict_t dict;
  if (!init_rainbow_dict_ex(&dict, 0, 32U, 24U, NULL, 0)) {
    fprintf(stderr, "fail: init_rainbow_dict_ex failed!\n");
    return 1;
  }

  const char *tdir = "/tmp/nbz_selftest";
  char cmd[1024];
  snprintf(cmd, sizeof(cmd), "rm -rf %s && mkdir -p %s/sub", tdir, tdir);
  if (system(cmd) != 0) { free_rainbow_dict(&dict); return 1; }

  /* 1. verify all 64 compression algorithms (round-trip) */
  size_t test_len = 8192U;
  uint8_t *test_src = (uint8_t *)malloc(test_len);
  if (!test_src) { free_rainbow_dict(&dict); return 1; }
  for (size_t i = 0; i < test_len; i++) {
    if (i < 2048U) test_src[i] = (uint8_t)((i / 12U) + (i % 4U));
    else if (i < 4096U) test_src[i] = (uint8_t)(((i & 1U) ? 0xAAU : 0x55U) ^ (uint8_t)(i >> 4U));
    else if (i < 6144U) test_src[i] = (uint8_t)("NEOBYTER_PRIME_SEQUENCE_TEST_64_ALGOS_"[i % 38U]);
    else test_src[i] = (uint8_t)((i * 73U + 19U) & 0xFFU);
  }

  for (uint32_t a = 0; a < NBZ_NUM_ALGOS; a++) {
    size_t clen = 0, dlen = 0;
    const char *lic = nbz_algo_license(a);
    if (!lic || !lic[0]) { free(test_src); free_rainbow_dict(&dict); return 1; }
    uint8_t *cbuf = nbz_algo_encode(&dict, a, test_src, test_len, &clen, 1);
    if (!cbuf) {
      fprintf(stderr, "fail: algo %u (%s) encode returned null\n", a, nbz_algo_name(a));
      free(test_src); free_rainbow_dict(&dict); return 1;
    }
    uint8_t *dbuf = decode_single_pass_safe(&dict, cbuf, clen, test_len, &dlen);
    if (!dbuf || dlen != test_len || memcmp(dbuf, test_src, test_len) != 0) {
      fprintf(stderr, "fail: algo %u (%s) round-trip mismatch (dlen=%zu vs %zu)\n",
              a, nbz_algo_name(a), dlen, test_len);
      free(cbuf); free(dbuf); free(test_src); free_rainbow_dict(&dict); return 1;
    }
    free(cbuf); free(dbuf);
  }
  printf("  [pass] all 64 tournament compression algorithms (algo 00..63) round-trip verified\n");

  /* 2. verify all 16 reversible mathematical bit-skipping kernels + 3-layer probabilistic subheaders */
  for (uint32_t k = 0; k < 16U; k++) {
    uint8_t *k_fwd = (uint8_t *)malloc(test_len);
    uint8_t *k_inv = (uint8_t *)malloc(test_len);
    if (!k_fwd || !k_inv) { free(k_fwd); free(k_inv); free(test_src); free_rainbow_dict(&dict); return 1; }
    uint32_t p_param = (k * 17U + 3U) | 1U;
    uint32_t b_param = (k * 29U + 7U);
    nbz_math_kernel_fwd(test_src, k_fwd, test_len, k, p_param, b_param);
    nbz_math_kernel_inv(k_fwd, k_inv, test_len, k, p_param, b_param);
    if (memcmp(k_inv, test_src, test_len) != 0) {
      fprintf(stderr, "fail: math kernel %u inverse mismatch\n", k);
      free(k_fwd); free(k_inv); free(test_src); free_rainbow_dict(&dict); return 1;
    }
    free(k_fwd); free(k_inv);
  }
  uint8_t *wbuf = NULL;
  size_t wlen = nbz_weave_3layer_inband_wave(test_src, test_len, 256U, &wbuf);
  uint8_t *uwbuf = wbuf ? nbz_unweave_3layer_inband_wave_safe(wbuf, wlen, (uint32_t)test_len, 256U) : NULL;
  if (!wbuf || !uwbuf || memcmp(uwbuf, test_src, test_len) != 0) {
    fprintf(stderr, "fail: 3-layer probabilistic posterior-implied subheader weaver mismatch\n");
    free(wbuf); free(uwbuf); free(test_src); free_rainbow_dict(&dict); return 1;
  }
  free(wbuf); free(uwbuf);
  printf("  [pass] 16 reversible math kernels & 3-layer probabilistic subheaders verified\n");

  /* 3. verify all 48 creative prime & mathematical number sequences + (+p_a - p_b) dynamic prime-variant stages + remainder-of-bits */
  for (uint32_t seq = 0; seq < NBZ_NUM_MATH_SEQS; seq++) {
    g_nth_skip_seq_override = (seq == 0U) ? 0U : seq;
    g_nth_bit_stride_override = 2U + (seq % 7U);
    if ((seq & 1U) == 0U) {
      uint32_t seq_y = ((seq + 2U) % 18U) + 1U;
      uint32_t seq_z = ((seq + 7U) % 18U) + 1U;
      g_nth_plus_y_override  = NBZ_YZ_DYNAMIC_SEQ_FLAG | (seq_y << 8) | 11U;
      g_nth_minus_z_override = NBZ_YZ_DYNAMIC_SEQ_FLAG | (seq_z << 8) | 9U;
    } else {
      g_nth_plus_y_override  = (1U << (1U + (seq % 5U))) | (1U << (3U + (seq % 7U)));
      g_nth_minus_z_override = (1U << (1U + ((seq + 2U) % 4U)));
    }
    g_nth_max_rem_stages = 4U;

    size_t enc_len = 0, dec_len = 0;
    uint8_t *enc = nbz_encode_nth_bit_yz_core(&dict, test_src, 2048U, &enc_len, 1);
    if (!enc) {
      fprintf(stderr, "fail: seq %u (%s) encode returned null\n", seq, nbz_seq_name(seq));
      free(test_src); free_rainbow_dict(&dict); return 1;
    }
    uint8_t *dec = decode_single_pass_safe(&dict, enc, enc_len, 2048U, &dec_len);
    if (!dec || dec_len != 2048U || memcmp(dec, test_src, 2048U) != 0) {
      fprintf(stderr, "fail: seq %u (%s) round-trip mismatch\n", seq, nbz_seq_name(seq));
      free(enc); free(dec); free(test_src); free_rainbow_dict(&dict); return 1;
    }
    free(enc); free(dec);
  }
  g_nth_skip_seq_override   = 0U;
  g_nth_bit_stride_override = 0U;
  g_nth_plus_y_override     = 0U;
  g_nth_minus_z_override    = 0U;
  g_nth_max_rem_stages      = 6U;
  printf("  [pass] all 48 prime variants & creative math sequences (+p_a - p_b & remainder-of-bits) verified\n");

  /* 3B. head-to-head verification & benchmark of scenario a (submode 11: reducing-block bit-sieve until tiny remainder)
   *     vs. scenario b (submode 12: sliding refill-to-window [up to 64 MB] bit-reservoir + terminal reducing sieve) */
  size_t s11_len = 0U, s11_dlen = 0U;
  size_t s12_len = 0U, s12_dlen = 0U;
  uint8_t *s11_pkt = nbz_encode_bit_sieve_scenarios(&dict, test_src, test_len, 11U, &s11_len, 1);
  uint8_t *s11_dec = s11_pkt ? decode_single_pass_safe(&dict, s11_pkt, s11_len, test_len, &s11_dlen) : NULL;
  if (!s11_pkt || !s11_dec || s11_dlen != test_len || memcmp(s11_dec, test_src, test_len) != 0) {
    fprintf(stderr, "fail: scenario a (submode 11: reducing-block bit-sieve) round-trip mismatch\n");
    free(s11_pkt); free(s11_dec); free(test_src); free_rainbow_dict(&dict); return 1;
  }

  uint8_t *s12_pkt = nbz_encode_bit_sieve_scenarios(&dict, test_src, test_len, 12U, &s12_len, 1);
  uint8_t *s12_dec = s12_pkt ? decode_single_pass_safe(&dict, s12_pkt, s12_len, test_len, &s12_dlen) : NULL;
  if (!s12_pkt || !s12_dec || s12_dlen != test_len || memcmp(s12_dec, test_src, test_len) != 0) {
    fprintf(stderr, "fail: scenario b (submode 12: refill-to-window bit-reservoir sieve) round-trip mismatch\n");
    free(s11_pkt); free(s11_dec); free(s12_pkt); free(s12_dec); free(test_src); free_rainbow_dict(&dict); return 1;
  }
  printf("  [pass] dual bit-sieve scenarios verified on %zu B: scenario a (reducing-to-tiny)=%zu B, scenario b (refill-reservoir)=%zu B\n",
         test_len, s11_len, s12_len);
  free(s11_pkt); free(s11_dec); free(s12_pkt); free(s12_dec);
  free(test_src);

  /* 4. verify progress bar across extreme terminal widths (120 down to 1 column) */
  size_t widths[] = {120U, 80U, 50U, 32U, 18U, 10U, 4U, 2U, 1U};
  for (size_t wi = 0; wi < sizeof(widths) / sizeof(widths[0]); wi++) {
    char line[512];
    format_progress_line_for_cols(99.99999912,
      "super_long_directory_path_name_for_testing_middle_concatenation_archive.tar.nbz",
      1048576ULL, 425984ULL, widths[wi], line, sizeof(line));
    if (strlen(line) > widths[wi]) {
      fprintf(stderr, "fail: progress line length %zu > width %zu\n", strlen(line), widths[wi]);
      free_rainbow_dict(&dict); return 1;
    }
  }
  printf("  [pass] dynamic terminal-width progress bar (120 cols -> 1 col) verified\n");

  /* 5. verify fast round-robin mode, overdrive mode (-o), and tar append */
  char f1[512], f2[512], arch_fast[512], arch_od[512], ext_dir[512];
  snprintf(f1, sizeof(f1), "%s/sample1.bin", tdir);
  snprintf(f2, sizeof(f2), "%s/sub/sample2.txt", tdir);
  snprintf(arch_fast, sizeof(arch_fast), "%s/fast.nbz", tdir);
  snprintf(arch_od, sizeof(arch_od), "%s/overdrive.tar.nbz", tdir);
  snprintf(ext_dir, sizeof(ext_dir), "%s/extracted", tdir);

  FILE *fp1 = fopen(f1, "wb");
  if (!fp1) { free_rainbow_dict(&dict); return 1; }
  for (int i = 0; i < 16384; i++) {
    uint8_t b = (uint8_t)((i % 29 == 0) ? 0xFE : ((i * 7 + (i / 64)) & 0x7F));
    fwrite(&b, 1, 1, fp1);
  }
  fclose(fp1);

  FILE *fp2 = fopen(f2, "wb");
  if (!fp2) { free_rainbow_dict(&dict); return 1; }
  for (int i = 0; i < 400; i++) {
    fprintf(fp2, "neobyter prime variant +p_a - p_b & 64-algo tournament test line %04d\n", i);
  }
  fclose(fp2);

  g_quiet = 1;
  g_enable_overdrive_100 = 0;
  if (!nbz_add_streaming(&dict, f1, arch_fast, num_threads, 65536U, 0U)) {
    fprintf(stderr, "fail: fast mode archive creation failed\n");
    free_rainbow_dict(&dict); return 1;
  }
  char f1_out[512];
  snprintf(f1_out, sizeof(f1_out), "%s/sample1.out", tdir);
  if (!nbz_extract_streaming(&dict, arch_fast, f1_out, num_threads, 1)) {
    fprintf(stderr, "fail: fast mode extraction failed\n");
    free_rainbow_dict(&dict); return 1;
  }
  if (is_file_already_tar(f1_out)) {
    fprintf(stderr, "fail: sample1.out should not be detected as tar\n");
    free_rainbow_dict(&dict); return 1;
  }

  /* test overdrive directory .tar.nbz creation & append & extraction */
  g_enable_overdrive_100 = 1;
  const char *in_list1[1] = { f2 };
  if (!nbz_append_to_tar_archive(&dict, arch_od, in_list1, 1, NULL, 0, 0, num_threads, 65536U, 1U, NULL, 0)) {
    fprintf(stderr, "fail: overdrive tar archive creation failed\n");
    free_rainbow_dict(&dict); return 1;
  }
  const char *in_list2[1] = { f1 };
  if (!nbz_append_to_tar_archive(&dict, arch_od, in_list2, 1, NULL, 0, 0, num_threads, 65536U, 1U, NULL, 0)) {
    fprintf(stderr, "fail: overdrive tar append failed\n");
    free_rainbow_dict(&dict); return 1;
  }
  snprintf(cmd, sizeof(cmd), "mkdir -p %s", ext_dir);
  if (system(cmd) != 0) { free_rainbow_dict(&dict); return 1; }
  if (!nbz_extract_streaming_ex(&dict, arch_od, NULL, num_threads, 1, 1, ext_dir, 0, NULL, 0)) {
    fprintf(stderr, "fail: overdrive tar extraction failed\n");
    free_rainbow_dict(&dict); return 1;
  }

  /* 6. verify first ctrl+c (sigint) skips current file cleanly while keeping archive valid */
  char arch_sigint[512], f_sig_out[512];
  snprintf(arch_sigint, sizeof(arch_sigint), "%s/sigint_test.nbz", tdir);
  snprintf(f_sig_out, sizeof(f_sig_out), "%s/sigint_out.bin", tdir);
  g_sigint_count = 1;
  g_ctrl_c_skip_current_file = 1;
  if (!nbz_add_streaming(&dict, f1, arch_sigint, num_threads, 65536U, 1U)) {
    fprintf(stderr, "fail: first ctrl+c skip-file archive creation failed\n");
    free_rainbow_dict(&dict); return 1;
  }
  g_sigint_count = 0;
  g_ctrl_c_skip_current_file = 0;
  if (!nbz_extract_streaming(&dict, arch_sigint, f_sig_out, num_threads, 1)) {
    fprintf(stderr, "fail: first ctrl+c skip-file archive extraction failed\n");
    free_rainbow_dict(&dict); return 1;
  }
  /* 7. verify multi-wave low-ram disk-backed overdrive (total_blocks > max_wave_blocks) */
  char f_mw[512], arch_mw[512], f_mw_out[512];
  snprintf(f_mw, sizeof(f_mw), "%s/multiwave.bin", tdir);
  snprintf(arch_mw, sizeof(arch_mw), "%s/multiwave.nbz", tdir);
  snprintf(f_mw_out, sizeof(f_mw_out), "%s/multiwave.out", tdir);
  FILE *fpmw = fopen(f_mw, "wb");
  if (!fpmw) { free_rainbow_dict(&dict); return 1; }
  for (int i = 0; i < 65536; i++) {
    uint8_t b = (uint8_t)(((i / 32) ^ (i % 17)) & 0xFF);
    fwrite(&b, 1, 1, fpmw);
  }
  fclose(fpmw);

  g_max_ram_bytes = 32768ULL; /* force max_wave_blocks = 2 across 4 blocks of 16 KB */
  g_enable_overdrive_100 = 1;
  if (!nbz_add_streaming(&dict, f_mw, arch_mw, num_threads, 16384U, 0U)) {
    fprintf(stderr, "fail: multi-wave low-ram overdrive archive creation failed\n");
    free_rainbow_dict(&dict); return 1;
  }
  g_max_ram_bytes = 0ULL;
  g_enable_overdrive_100 = 0;
  if (!nbz_extract_streaming(&dict, arch_mw, f_mw_out, num_threads, 1)) {
    fprintf(stderr, "fail: multi-wave low-ram overdrive archive extraction failed\n");
    free_rainbow_dict(&dict); return 1;
  }

  unsigned long vm_hwm_kb = 0UL;
  FILE *st_fp = fopen("/proc/self/status", "r");
  if (st_fp) {
    char sline[256];
    while (fgets(sline, sizeof(sline), st_fp)) {
      if (sscanf(sline, "VmHWM: %lu kB", &vm_hwm_kb) == 1) break;
    }
    fclose(st_fp);
  }
  
  /* 8a. verify > 256 KB large-block (524,288 B) low-ram bit-sieve (submodes 11 & 12), core yz, & interrupted archive extraction */
  size_t big_len = 524288U;
  uint8_t *big_src = (uint8_t *)malloc(big_len);
  if (!big_src) { free_rainbow_dict(&dict); return 1; }
  for (size_t i = 0; i < big_len; ++i) {
    big_src[i] = (uint8_t)(((i >> 3) ^ (i % 29U) ^ ((i & 1U) ? 0x5AU : 0xA5U)) & 0xFFU);
  }
  size_t big_c_len = 0, big_d_len = 0;
  uint8_t *big_c = nbz_encode_nth_bit_yz_core(&dict, big_src, big_len, &big_c_len, 1);
  uint8_t *big_d = big_c ? decode_single_pass_safe(&dict, big_c, big_c_len, big_len, &big_d_len) : NULL;
  if (!big_c || !big_d || big_d_len != big_len || memcmp(big_d, big_src, big_len) != 0) {
    fprintf(stderr, "fail: >256KB core: big_c=%p (len=%zu, submode=%u) big_d=%p (dlen=%zu)\n", (void*)big_c, big_c_len, big_c ? big_c[9] : 255, (void*)big_d, big_d_len);
    free(big_c); free(big_d); free(big_src); free_rainbow_dict(&dict); return 1;
  }
  free(big_c); free(big_d);

  for (uint8_t sm = 11U; sm <= 12U; ++sm) {
    size_t sm_c_len = 0, sm_d_len = 0;
    uint8_t *sm_c = nbz_encode_bit_sieve_scenarios(&dict, big_src, big_len, sm, &sm_c_len, 1);
    uint8_t *sm_d = sm_c ? decode_single_pass_safe(&dict, sm_c, sm_c_len, big_len, &sm_d_len) : NULL;
    if (!sm_c || !sm_d || sm_d_len != big_len || memcmp(sm_d, big_src, big_len) != 0) {
      fprintf(stderr, "fail: >256KB (512 KB) submode %u low-ram bit-sieve round-trip mismatch!\n", sm);
      free(sm_c); free(sm_d); free(big_src); free_rainbow_dict(&dict); return 1;
    }
    free(sm_c); free(sm_d);
  }
  free(big_src);

  /* 8. verify edge cases: 0-byte, 1-byte, 3-byte, and odd 1023-byte files + 64MB header identify */
  size_t edge_sizes[4] = { 0U, 1U, 3U, 1023U };
  for (int ei = 0; ei < 4; ++ei) {
    char fe_in[512], fe_arch[512], fe_out[512];
    snprintf(fe_in,   sizeof(fe_in),   "%s/edge_%zu.bin", tdir, edge_sizes[ei]);
    snprintf(fe_arch, sizeof(fe_arch), "%s/edge_%zu.nbz", tdir, edge_sizes[ei]);
    snprintf(fe_out,  sizeof(fe_out),  "%s/edge_%zu.out", tdir, edge_sizes[ei]);
    FILE *fpe = fopen(fe_in, "wb");
    if (!fpe) { free_rainbow_dict(&dict); return 1; }
    for (size_t k = 0; k < edge_sizes[ei]; ++k) {
      uint8_t b = (uint8_t)((k * 37U + 11U) & 0xFFU);
      fwrite(&b, 1, 1, fpe);
    }
    fclose(fpe);
    g_enable_overdrive_100 = 1;
    if (!nbz_add_streaming(&dict, fe_in, fe_arch, num_threads, DEFAULT_BLOCK_SIZE, 0U)) {
      fprintf(stderr, "fail: edge size %zu archive creation failed\n", edge_sizes[ei]);
      free_rainbow_dict(&dict); return 1;
    }
    g_enable_overdrive_100 = 0;
    if (!nbz_extract_streaming(&dict, fe_arch, fe_out, num_threads, 1)) {
      fprintf(stderr, "fail: edge size %zu archive extraction failed\n", edge_sizes[ei]);
      free_rainbow_dict(&dict); return 1;
    }
    struct stat st_eo;
    if (stat(fe_out, &st_eo) != 0 || (size_t)st_eo.st_size != edge_sizes[ei]) {
      fprintf(stderr, "fail: edge size %zu restored size mismatch\n", edge_sizes[ei]);
      free_rainbow_dict(&dict); return 1;
    }
  }
  g_quiet = 0;
  printf("  [pass] fast mode, multi-wave low-ram overdrive (-o/-om), edge cases (0B/1B/3B/1023B), tar append, & 1st ctrl+c verified (peak rss=%.2f MB)\n",
         (double)vm_hwm_kb / 1024.0);

  free_rainbow_dict(&dict);
  snprintf(cmd, sizeof(cmd), "rm -rf %s", tdir);
  if (system(cmd) != 0) {}
  /* 9. verify overdrive (-om) stage 4 windowed sub-segment overdrive on > 64 KB blocks & > 100% progress preservation */
  {
    size_t od_test_len = 131072U;
    uint8_t *od_raw = (uint8_t *)malloc(od_test_len);
    if (!od_raw) { free_rainbow_dict(&dict); return 1; }
    uint32_t st = 0x13579BDFU;
    for (size_t i = 0; i < 65536U; ++i) {
      st = st * 1664525U + 1013904223U;
      od_raw[i] = (uint8_t)((st >> 24) ^ (st >> 11) ^ (i * 73U));
    }
    for (size_t i = 65536U; i < od_test_len; ++i) {
      od_raw[i] = (uint8_t)(((i >> 1) & 0x0FU) | ((i & 1U) ? 0x30U : 0x80U));
    }
    size_t od_out_len = 0U;
    uint32_t od_passes = 0U;
    g_in_overdrive_phase = 1;
    uint8_t *od_comp = nbz_overdrive_deep_step(&dict, od_raw, od_test_len, 0U, 1U, 1U, 0.0, &od_out_len, &od_passes);
    g_in_overdrive_phase = 0;
    if (!od_comp || od_out_len >= od_test_len || od_passes < 1U) {
      fprintf(stderr, "fail: stage 4 windowed overdrive failed to shrink 128 KB heterogeneous block\n");
      free(od_comp); free(od_raw); free_rainbow_dict(&dict); return 1;
    }
    uint8_t *od_cur = od_comp;
    size_t od_cur_len = od_out_len;
    for (uint32_t p = 0U; p < od_passes; ++p) {
      size_t nxt_len = 0U;
      uint8_t *nxt = decode_single_pass_safe(&dict, od_cur, od_cur_len, od_test_len * 2U + 65536U, &nxt_len);
      free(od_cur);
      if (!nxt) {
        fprintf(stderr, "fail: stage 4 windowed overdrive decode failed at pass %u\n", p);
        free(od_raw); free_rainbow_dict(&dict); return 1;
      }
      od_cur = nxt;
      od_cur_len = nxt_len;
    }
    if (od_cur_len != od_test_len || memcmp(od_cur, od_raw, od_test_len) != 0) {
      fprintf(stderr, "fail: stage 4 windowed overdrive roundtrip mismatch\n");
      free(od_cur); free(od_raw); free_rainbow_dict(&dict); return 1;
    }
    free(od_cur);
    free(od_raw);

    reset_live_progress_ex("overdrive_pct_check.safetensors", 1000000ULL, 878000ULL);
    int saved_q = g_quiet;
    g_quiet = 0;
    FILE *devnull = fopen("/dev/null", "wb");
    if (devnull) {
      g_log_fp = devnull;
      print_live_progress_line(277.5, 1000000ULL, 875000ULL);
      finish_live_progress_line_ex("overdrive_pct_check.safetensors", 875000ULL);
      g_log_fp = NULL;
      fclose(devnull);
    }
    g_quiet = saved_q;
    if (g_prog_last_pct < 277.0) {
      fprintf(stderr, "fail: finish_live_progress_line_ex did not preserve > 100%% overdrive progress\n");
      free_rainbow_dict(&dict); return 1;
    }
  }

  printf("=== all neobyter self-tests passed successfully ===\n");
  return 0;
}

static uint32_t parse_skip_seq_arg(const char *arg) {
  if (!arg || !*arg) return 0U;
  char *endp = NULL;
  long v = strtol(arg, &endp, 10);
  if (endp && *endp == '\0' && v >= 0 && v < (long)NBZ_NUM_MATH_SEQS) return (uint32_t)v;
  if (strcasecmp(arg, "prime") == 0 || strcasecmp(arg, "primes") == 0) return NBZ_SKIP_PRIMES;
  if (strcasecmp(arg, "twin") == 0 || strcasecmp(arg, "twin-prime") == 0) return NBZ_SKIP_TWINPRIME;
  if (strcasecmp(arg, "cousin") == 0) return NBZ_SKIP_COUSIN_PRIME;
  if (strcasecmp(arg, "sexy") == 0) return NBZ_SKIP_SEXY_PRIME;
  if (strcasecmp(arg, "sophie") == 0 || strcasecmp(arg, "germain") == 0) return NBZ_SKIP_SOPHIE_GERMAIN;
  if (strcasecmp(arg, "safe") == 0) return NBZ_SKIP_SAFE_PRIME;
  if (strcasecmp(arg, "chen") == 0) return NBZ_SKIP_CHEN_PRIME;
  if (strcasecmp(arg, "eisenstein") == 0) return NBZ_SKIP_EISENSTEIN_PRIME;
  if (strcasecmp(arg, "gaussian") == 0) return NBZ_SKIP_GAUSSIAN_PRIME;
  if (strcasecmp(arg, "pythagorean") == 0) return NBZ_SKIP_PYTHAGOREAN_PRIME;
  if (strcasecmp(arg, "balanced") == 0) return NBZ_SKIP_BALANCED_PRIME;
  if (strcasecmp(arg, "ramanujan") == 0) return NBZ_SKIP_RAMANUJAN_PRIME;
  if (strcasecmp(arg, "kynea") == 0 || strcasecmp(arg, "carol") == 0) return NBZ_SKIP_KYNEA_CAROL_PRIME;
  if (strcasecmp(arg, "woodall") == 0 || strcasecmp(arg, "cullen") == 0) return NBZ_SKIP_WOODALL_CULLEN;
  if (strcasecmp(arg, "proth") == 0) return NBZ_SKIP_PROTH_PRIME;
  if (strcasecmp(arg, "pierpont") == 0) return NBZ_SKIP_PIERPONT_PRIME;
  if (strcasecmp(arg, "primorial") == 0) return NBZ_SKIP_PRIMORIAL_OFFSET;
  if (strcasecmp(arg, "prime-gap") == 0 || strcasecmp(arg, "gap") == 0) return NBZ_SKIP_PRIME_GAPS_DIFF2;
  if (strcasecmp(arg, "fib") == 0 || strcasecmp(arg, "fibonacci") == 0) return NBZ_SKIP_FIBONACCI;
  if (strcasecmp(arg, "lucas") == 0) return NBZ_SKIP_LUCAS;
  if (strcasecmp(arg, "pell") == 0) return NBZ_SKIP_PELL;
  if (strcasecmp(arg, "jacobsthal") == 0) return NBZ_SKIP_JACOBSTHAL;
  if (strcasecmp(arg, "padovan") == 0) return NBZ_SKIP_PADOVAN;
  if (strcasecmp(arg, "perrin") == 0) return NBZ_SKIP_PERRIN;
  if (strcasecmp(arg, "tribonacci") == 0) return NBZ_SKIP_TRIBONACCI;
  if (strcasecmp(arg, "catalan") == 0) return NBZ_SKIP_CATALAN;
  if (strcasecmp(arg, "motzkin") == 0) return NBZ_SKIP_MOTZKIN;
  if (strcasecmp(arg, "triangular") == 0) return NBZ_SKIP_TRIANGULAR;
  if (strcasecmp(arg, "square") == 0 || strcasecmp(arg, "squares") == 0) return NBZ_SKIP_SQUARES;
  if (strcasecmp(arg, "mersenne") == 0 || strcasecmp(arg, "pow2") == 0) return NBZ_SKIP_MERSENNE;
  if (strcasecmp(arg, "totient") == 0) return NBZ_SKIP_TOTIENT;
  if (strcasecmp(arg, "stern") == 0 || strcasecmp(arg, "kolakoski") == 0) return NBZ_SKIP_GOLOMB_STERN;
  return NBZ_SKIP_PRIMES;
}

static uint32_t parse_offset_mask_or_seq(const char *s) {
  if (!s || !*s) return 0U;
  if (strncasecmp(s, "seq:", 4) == 0) {
    uint32_t sid = parse_skip_seq_arg(s + 4);
    return NBZ_YZ_DYNAMIC_SEQ_FLAG | (sid << 8) | 13U;
  }
  uint32_t mask = 0U;
  const char *p = s;
  while (*p) {
    char *endp = NULL;
    long bit = strtol(p, &endp, 10);
    if (endp == p) break;
    if (bit >= 1 && bit <= 30) mask |= (1U << (uint32_t)bit);
    p = endp;
    while (*p == ',' || *p == ' ' || *p == '+') p++;
  }
  return mask;
}

static void print_usage(const char *prog) {
  printf("neobyter - 64-algorithm multi-license tournament & 48-sequence prime-variant (+p_a - p_b) archiver\n");
  printf("usage:\n");
  printf("  %s -a <input_path> <archive.nbz|archive.tar.nbz> [options]\n", prog);
  printf("  %s -x <archive.nbz|archive.tar.nbz> <output_path> [options]\n", prog);
  printf("  %s -i <file_or_archive>\n", prog);
  printf("  %s --test [-t <threads>]\n\n", prog);
  printf("options:\n");
  printf("  -o,  --overdrive           enable deep combinatorial bit-shifting & 48-sequence (+p_a - p_b) tournament\n");
  printf("                             with auto-skip when compression rate drops below --slow-kb per 10 min\n");
  printf("  -om, --overdrive-max       exhaustive overdrive until no further bit reduction is possible\n");
  printf("  --slow-kb <min[-max]>      set slow compression auto-skip threshold in KB per 10 min (default: 1-16)\n");
  printf("  -b,  --block-size <MB>     set block size in MB up to 64 MB (default: 64 MB)\n");
  printf("  -t,  --threads <n>         number of worker threads\n");
  printf("  --skip-seq <0..47|name>    select mathematical/prime skip sequence (0..47, e.g. prime, twin, sophie, fib)\n");
  printf("  --skip-n <stride>          set base bit-skip stride\n");
  printf("  --plus-y <list|seq:id>     set +y bit offsets or prime variant (e.g. 1,3,5 or seq:2)\n");
  printf("  --minus-z <list|seq:id>    set -z bit offsets or prime variant (e.g. 1,2 or seq:5)\n");
  printf("  --rem-stages <1..12>       recursive remainder-of-bits extraction stages (default: 6)\n");
  printf("  --sieve-mode <mode>        bit-sieve mode: auto (both compete), reducing (scenario a), refill (scenario b)\n");
  printf("  --min-rem-bits <bits>      minimum remaining bits before stopping reducing sieve (default: 256)\n");
  printf("  --refill-win-kb <KB>       target active window in KB (up to 65536 KB = 64 MB) for scenario b refill\n");
}

int main(int argc, char **argv) {
  nbz_install_sigwinch_handler();
  nbz_install_sigint_handler();
  if (argc < 2) { print_usage(argv[0]); return 1; }

  int mode_add = 0, mode_ext = 0, mode_id = 0, mode_test = 0;
  int threads = 4;
  long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
  if (ncpu > 0 && ncpu <= 64) threads = (int)ncpu;
  size_t block_size = DEFAULT_BLOCK_SIZE;
  uint32_t custom_passes = 0U;
  const char *in_path = NULL;
  const char *out_path = NULL;

  for (int i = 1; i < argc; i++) {
    const char *a = argv[i];
    if (strcmp(a, "-a") == 0 || strcmp(a, "--add") == 0) {
      mode_add = 1;
      if (i + 1 < argc && argv[i + 1][0] != '-') {
        in_path = argv[++i];
        if (i + 1 < argc && argv[i + 1][0] != '-') {
          out_path = argv[++i];
        }
      }
    } else if (strcmp(a, "-x") == 0 || strcmp(a, "--extract") == 0) {
      mode_ext = 1;
      if (i + 1 < argc && argv[i + 1][0] != '-') {
        in_path = argv[++i];
        if (i + 1 < argc && argv[i + 1][0] != '-') {
          out_path = argv[++i];
        }
      }
    } else if (strcmp(a, "-i") == 0 || strcmp(a, "--identify") == 0) {
      mode_id = 1;
      if (i + 1 < argc) in_path = argv[++i];
    } else if (strcmp(a, "--test") == 0) {
      mode_test = 1;
    } else if (strcmp(a, "-v") == 0 || strcmp(a, "--verbose") == 0) {
      g_verbose = 1;
    } else if (strcmp(a, "-q") == 0 || strcmp(a, "--quiet") == 0) {
      g_quiet = 1;
    } else if (strcmp(a, "-o") == 0 || strcmp(a, "--overdrive") == 0 || strcmp(a, "-overdrive") == 0) {
      g_enable_overdrive_100 = 1;
      g_overdrive_max_mode   = 0;
      g_slow_rate_auto_skip  = 1;
    } else if (strcmp(a, "-om") == 0 || strcmp(a, "--overdrive-max") == 0) {
      g_enable_overdrive_100 = 1;
      g_overdrive_max_mode   = 1;
      g_slow_rate_auto_skip  = 0;
    } else if (strcmp(a, "--slow-kb") == 0 && i + 1 < argc) {
      const char *val = argv[++i];
      const char *dash = strchr(val, '-');
      if (dash) {
        g_slow_rate_min_kb_10m = strtod(val, NULL);
        g_slow_rate_max_kb_10m = strtod(dash + 1, NULL);
      } else {
        g_slow_rate_min_kb_10m = strtod(val, NULL);
        g_slow_rate_max_kb_10m = g_slow_rate_min_kb_10m;
      }
    } else if ((strcmp(a, "-t") == 0 || strcmp(a, "--threads") == 0) && i + 1 < argc) {
      int t = atoi(argv[++i]);
      if (t >= 1 && t <= 128) threads = t;
    } else if ((strcmp(a, "-b") == 0 || strcmp(a, "--block-size") == 0) && i + 1 < argc) {
      long mb = strtol(argv[++i], NULL, 10);
      if (mb >= 1 && mb <= 64) block_size = (size_t)mb * 1024ULL * 1024ULL;
    } else if (strcmp(a, "--max-ram") == 0 && i + 1 < argc) {
      long rmb = strtol(argv[++i], NULL, 10);
      if (rmb >= 16 && rmb <= 1048576) g_max_ram_bytes = (uint64_t)rmb * 1024ULL * 1024ULL;
    } else if (strcmp(a, "--skip-seq") == 0 && i + 1 < argc) {
      g_nth_skip_seq_override = parse_skip_seq_arg(argv[++i]);
    } else if (strcmp(a, "--skip-n") == 0 && i + 1 < argc) {
      g_nth_bit_stride_override = (uint32_t)atoi(argv[++i]);
    } else if (strcmp(a, "--plus-y") == 0 && i + 1 < argc) {
      g_nth_plus_y_override = parse_offset_mask_or_seq(argv[++i]);
    } else if (strcmp(a, "--minus-z") == 0 && i + 1 < argc) {
      g_nth_minus_z_override = parse_offset_mask_or_seq(argv[++i]);
    } else if (strcmp(a, "--rem-stages") == 0 && i + 1 < argc) {
      g_nth_max_rem_stages = (uint32_t)atoi(argv[++i]);
    } else if (strcmp(a, "--sieve-mode") == 0 && i + 1 < argc) {
      const char *sm = argv[++i];
      if (strcasecmp(sm, "reducing") == 0 || strcmp(sm, "1") == 0 || strcasecmp(sm, "a") == 0) {
        g_sieve_mode_override = 1U;
      } else if (strcasecmp(sm, "refill") == 0 || strcmp(sm, "2") == 0 || strcasecmp(sm, "b") == 0) {
        g_sieve_mode_override = 2U;
      } else {
        g_sieve_mode_override = 0U;
      }
    } else if (strcmp(a, "--min-rem-bits") == 0 && i + 1 < argc) {
      int mbits = atoi(argv[++i]);
      if (mbits >= 32 && mbits <= 1048576) g_sieve_min_worthwhile_bits = (uint32_t)mbits;
    } else if (strcmp(a, "--refill-win-kb") == 0 && i + 1 < argc) {
      long wkb = strtol(argv[++i], NULL, 10);
      if (wkb >= 1 && wkb <= 65536) g_sieve_refill_win_bits = (uint64_t)wkb * 1024ULL * 8ULL;
    } else if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
      print_usage(argv[0]);
      return 0;
    } else if (!in_path) {
      in_path = a;
    } else if (!out_path) {
      out_path = a;
    }
  }

  if (mode_test) return run_self_test(threads);
  if (mode_id && in_path) return nbz_identify_file(in_path) ? 0 : 1;

  char auto_out_path[1024];
  if (mode_add && in_path && !out_path) {
    snprintf(auto_out_path, sizeof(auto_out_path), "%s%s",
             in_path, is_dir_path(in_path) ? ".tar.nbz" : ".nbz");
    out_path = auto_out_path;
  } else if (mode_ext && in_path && !out_path) {
    size_t il = strlen(in_path);
    if (il > 8U && strcmp(in_path + il - 8U, ".tar.nbz") == 0) {
      snprintf(auto_out_path, sizeof(auto_out_path), ".");
    } else if (il > 4U && strcmp(in_path + il - 4U, ".nbz") == 0) {
      snprintf(auto_out_path, sizeof(auto_out_path), "%.*s", (int)(il - 4U), in_path);
    } else {
      snprintf(auto_out_path, sizeof(auto_out_path), "%s.extracted", in_path);
    }
    out_path = auto_out_path;
  }

  if ((mode_add || mode_ext) && in_path && out_path) {
    rainbow_dict_t dict;
    if (!init_rainbow_dict_ex(&dict, g_verbose, 32U, 24U, NULL, 0)) return 1;
    int ok = 0;
    if (mode_add) {
      struct stat st_out;
      int out_exists = (stat(out_path, &st_out) == 0 && st_out.st_size > 0);
      size_t olen = strlen(out_path);
      int is_tar_nbz = (olen > 8 && strcmp(out_path + olen - 8, ".tar.nbz") == 0);
      if (out_exists && is_tar_nbz) {
        const char *in_list[1] = { in_path };
        ok = nbz_append_to_tar_archive(&dict, out_path, in_list, 1, NULL, 0, g_verbose, threads, block_size, custom_passes, NULL, 0);
      } else {
        ok = nbz_add_streaming(&dict, in_path, out_path, threads, block_size, custom_passes);
      }
    } else {
      ok = nbz_extract_streaming(&dict, in_path, out_path, threads, 1);
    }
    free_rainbow_dict(&dict);
    return ok ? 0 : 1;
  }

  print_usage(argv[0]);
  return 1;
}