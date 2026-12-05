/* Hardware-accelerated SHA-256 with runtime ISA dispatch and scalar fallback. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE 1
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif

#include "sha256-fast.h"
#include <limits.h>
#include <string.h>

#if defined(__APPLE__)
#include <CommonCrypto/CommonDigest.h>
#endif

#if defined(__aarch64__)
#include <arm_neon.h>
#if defined(__linux__)
#include <sys/auxv.h>
#ifndef HWCAP_SHA2
#define HWCAP_SHA2 (1UL << 6)
#endif
#endif
#endif

#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#else
#include <cpuid.h>
#endif
#endif

static int cxsha256_span_ok(const void *data, int64_t count, size_t width) {
  if (count < 0 || (uint64_t)count > SIZE_MAX / width) return 0;
  size_t bytes = (size_t)count * width;
  if (bytes == 0) return 1;
  return data != NULL && (uintptr_t)data <= UINTPTR_MAX - (bytes - 1);
}

static const uint32_t CXSHA256_K[64] = {
  0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
  0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
  0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
  0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
  0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
  0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
  0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
  0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
  0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
  0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
  0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
  0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
  0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
  0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
  0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
  0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static inline uint32_t cx_rotr32(uint32_t x, unsigned int n) {
  return (x >> n) | (x << (32u - n));
}

static inline uint32_t cx_load_be32(const uint8_t *p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline void cx_store_be32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v >> 24);
  p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);
  p[3] = (uint8_t)v;
}

static void cxsha256_init_state(uint32_t h[8]) {
  h[0] = 0x6a09e667u; h[1] = 0xbb67ae85u; h[2] = 0x3c6ef372u; h[3] = 0xa54ff53au;
  h[4] = 0x510e527fu; h[5] = 0x9b05688cu; h[6] = 0x1f83d9abu; h[7] = 0x5be0cd19u;
}

static void cxsha256_emit_state(const uint32_t h[8], uint8_t out[32]) {
  for (int i = 0; i < 8; i++) cx_store_be32(out + i * 4, h[i]);
}

static void cxsha256_compress_scalar(uint32_t state[8], const uint8_t *blocks, size_t nblocks) {
  uint32_t w[64];
  for (size_t b = 0; b < nblocks; b++) {
    const uint8_t *blk = blocks + b * 64;
    for (int i = 0; i < 16; i++) w[i] = cx_load_be32(blk + i * 4);
    for (int i = 16; i < 64; i++) {
      uint32_t s0 = cx_rotr32(w[i - 15], 7) ^ cx_rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
      uint32_t s1 = cx_rotr32(w[i - 2], 17) ^ cx_rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = state[0], bb = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], hh = state[7];
    for (int i = 0; i < 64; i++) {
      uint32_t s1 = cx_rotr32(e, 6) ^ cx_rotr32(e, 11) ^ cx_rotr32(e, 25);
      uint32_t ch = (e & f) ^ ((~e) & g);
      uint32_t t1 = hh + s1 + ch + CXSHA256_K[i] + w[i];
      uint32_t s0 = cx_rotr32(a, 2) ^ cx_rotr32(a, 13) ^ cx_rotr32(a, 22);
      uint32_t maj = (a & bb) ^ (a & c) ^ (bb & c);
      uint32_t t2 = s0 + maj;
      hh = g; g = f; f = e; e = d + t1;
      d = c; c = bb; bb = a; a = t1 + t2;
    }
    state[0] += a; state[1] += bb; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += hh;
  }
}

typedef void (*cxsha256_compress_fn)(uint32_t state[8], const uint8_t *blocks, size_t nblocks);

static void cxsha256_run_with(cxsha256_compress_fn compress, const uint8_t *data, size_t len, uint8_t out32[32]) {
  uint32_t h[8];
  cxsha256_init_state(h);
  size_t full = len / 64;
  if (full > 0) compress(h, data, full);

  uint8_t tail[128];
  memset(tail, 0, sizeof tail);
  size_t rem = len % 64;
  if (rem > 0) memcpy(tail, data + full * 64, rem);
  tail[rem] = 0x80u;
  size_t tail_blocks = (rem >= 56) ? 2u : 1u;
  uint64_t bit_len = (uint64_t)len * 8u;
  size_t len_off = tail_blocks * 64 - 8;
  for (int i = 0; i < 8; i++) {
    tail[len_off + i] = (uint8_t)(bit_len >> ((7 - i) * 8));
  }
  compress(h, tail, tail_blocks);
  cxsha256_emit_state(h, out32);
}

void cxsha256_hash_scalar(const uint8_t *data, size_t len, uint8_t out32[32]) {
  cxsha256_run_with(cxsha256_compress_scalar, data, len, out32);
}

#if defined(__aarch64__)
#if defined(__clang__)
__attribute__((target("sha2")))
#elif defined(__GNUC__)
__attribute__((target("+crypto")))
#endif
static void cxsha256_compress_arm64(uint32_t state[8], const uint8_t *blocks, size_t nblocks) {
  uint32x4_t abcd = vld1q_u32(&state[0]);
  uint32x4_t efgh = vld1q_u32(&state[4]);

  for (size_t b = 0; b < nblocks; b++) {
    const uint8_t *blk = blocks + b * 64;
    uint32x4_t abcd_save = abcd;
    uint32x4_t efgh_save = efgh;

    uint32x4_t m0 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(blk + 0)));
    uint32x4_t m1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(blk + 16)));
    uint32x4_t m2 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(blk + 32)));
    uint32x4_t m3 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(blk + 48)));

    uint32x4_t wk, tmp;

    wk = vaddq_u32(m0, vld1q_u32(&CXSHA256_K[0]));
    tmp = abcd; abcd = vsha256hq_u32(abcd, efgh, wk); efgh = vsha256h2q_u32(efgh, tmp, wk);
    m0 = vsha256su1q_u32(vsha256su0q_u32(m0, m1), m2, m3);

    wk = vaddq_u32(m1, vld1q_u32(&CXSHA256_K[4]));
    tmp = abcd; abcd = vsha256hq_u32(abcd, efgh, wk); efgh = vsha256h2q_u32(efgh, tmp, wk);
    m1 = vsha256su1q_u32(vsha256su0q_u32(m1, m2), m3, m0);

    wk = vaddq_u32(m2, vld1q_u32(&CXSHA256_K[8]));
    tmp = abcd; abcd = vsha256hq_u32(abcd, efgh, wk); efgh = vsha256h2q_u32(efgh, tmp, wk);
    m2 = vsha256su1q_u32(vsha256su0q_u32(m2, m3), m0, m1);

    wk = vaddq_u32(m3, vld1q_u32(&CXSHA256_K[12]));
    tmp = abcd; abcd = vsha256hq_u32(abcd, efgh, wk); efgh = vsha256h2q_u32(efgh, tmp, wk);
    m3 = vsha256su1q_u32(vsha256su0q_u32(m3, m0), m1, m2);

    wk = vaddq_u32(m0, vld1q_u32(&CXSHA256_K[16]));
    tmp = abcd; abcd = vsha256hq_u32(abcd, efgh, wk); efgh = vsha256h2q_u32(efgh, tmp, wk);
    m0 = vsha256su1q_u32(vsha256su0q_u32(m0, m1), m2, m3);

    wk = vaddq_u32(m1, vld1q_u32(&CXSHA256_K[20]));
    tmp = abcd; abcd = vsha256hq_u32(abcd, efgh, wk); efgh = vsha256h2q_u32(efgh, tmp, wk);
    m1 = vsha256su1q_u32(vsha256su0q_u32(m1, m2), m3, m0);

    wk = vaddq_u32(m2, vld1q_u32(&CXSHA256_K[24]));
    tmp = abcd; abcd = vsha256hq_u32(abcd, efgh, wk); efgh = vsha256h2q_u32(efgh, tmp, wk);
    m2 = vsha256su1q_u32(vsha256su0q_u32(m2, m3), m0, m1);

    wk = vaddq_u32(m3, vld1q_u32(&CXSHA256_K[28]));
    tmp = abcd; abcd = vsha256hq_u32(abcd, efgh, wk); efgh = vsha256h2q_u32(efgh, tmp, wk);
    m3 = vsha256su1q_u32(vsha256su0q_u32(m3, m0), m1, m2);

    wk = vaddq_u32(m0, vld1q_u32(&CXSHA256_K[32]));
    tmp = abcd; abcd = vsha256hq_u32(abcd, efgh, wk); efgh = vsha256h2q_u32(efgh, tmp, wk);
    m0 = vsha256su1q_u32(vsha256su0q_u32(m0, m1), m2, m3);

    wk = vaddq_u32(m1, vld1q_u32(&CXSHA256_K[36]));
    tmp = abcd; abcd = vsha256hq_u32(abcd, efgh, wk); efgh = vsha256h2q_u32(efgh, tmp, wk);
    m1 = vsha256su1q_u32(vsha256su0q_u32(m1, m2), m3, m0);

    wk = vaddq_u32(m2, vld1q_u32(&CXSHA256_K[40]));
    tmp = abcd; abcd = vsha256hq_u32(abcd, efgh, wk); efgh = vsha256h2q_u32(efgh, tmp, wk);
    m2 = vsha256su1q_u32(vsha256su0q_u32(m2, m3), m0, m1);

    wk = vaddq_u32(m3, vld1q_u32(&CXSHA256_K[44]));
    tmp = abcd; abcd = vsha256hq_u32(abcd, efgh, wk); efgh = vsha256h2q_u32(efgh, tmp, wk);
    m3 = vsha256su1q_u32(vsha256su0q_u32(m3, m0), m1, m2);

    wk = vaddq_u32(m0, vld1q_u32(&CXSHA256_K[48]));
    tmp = abcd; abcd = vsha256hq_u32(abcd, efgh, wk); efgh = vsha256h2q_u32(efgh, tmp, wk);

    wk = vaddq_u32(m1, vld1q_u32(&CXSHA256_K[52]));
    tmp = abcd; abcd = vsha256hq_u32(abcd, efgh, wk); efgh = vsha256h2q_u32(efgh, tmp, wk);

    wk = vaddq_u32(m2, vld1q_u32(&CXSHA256_K[56]));
    tmp = abcd; abcd = vsha256hq_u32(abcd, efgh, wk); efgh = vsha256h2q_u32(efgh, tmp, wk);

    wk = vaddq_u32(m3, vld1q_u32(&CXSHA256_K[60]));
    tmp = abcd; abcd = vsha256hq_u32(abcd, efgh, wk); efgh = vsha256h2q_u32(efgh, tmp, wk);

    abcd = vaddq_u32(abcd, abcd_save);
    efgh = vaddq_u32(efgh, efgh_save);
  }

  vst1q_u32(&state[0], abcd);
  vst1q_u32(&state[4], efgh);
}

void cxsha256_hash_arm64_crypto(const uint8_t *data, size_t len, uint8_t out32[32]) {
  cxsha256_run_with(cxsha256_compress_arm64, data, len, out32);
}

/* 4-way interleaved ARMv8 FEAT_SHA256 kernel for 4 independent 16,384-byte BEP 52 blocks.
   Breaks the single-stream sha256h->sha256h2 latency chain across 4 NEON/Crypto pipes. */
#if defined(__clang__)
__attribute__((target("sha2")))
#elif defined(__GNUC__)
__attribute__((target("+crypto")))
#endif
static void cxsha256_arm64_4x_16k(const uint8_t *b0, const uint8_t *b1, const uint8_t *b2, const uint8_t *b3,
                                  uint8_t *o0, uint8_t *o1, uint8_t *o2, uint8_t *o3) {
  static const uint32_t iv[8] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
  };
  /* Final 64-byte padding block for an exact 16,384-byte (131,072-bit = 0x20000) message. */
  static const uint8_t pad16k[64] = {
    0x80u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02u, 0, 0
  };

  uint32x4_t abcd0 = vld1q_u32(iv), efgh0 = vld1q_u32(iv + 4);
  uint32x4_t abcd1 = abcd0, efgh1 = efgh0;
  uint32x4_t abcd2 = abcd0, efgh2 = efgh0;
  uint32x4_t abcd3 = abcd0, efgh3 = efgh0;

  for (int blk = 0; blk < 257; blk++) {
    const uint8_t *p0 = blk < 256 ? b0 + (size_t)blk * 64u : pad16k;
    const uint8_t *p1 = blk < 256 ? b1 + (size_t)blk * 64u : pad16k;
    const uint8_t *p2 = blk < 256 ? b2 + (size_t)blk * 64u : pad16k;
    const uint8_t *p3 = blk < 256 ? b3 + (size_t)blk * 64u : pad16k;

    uint32x4_t sa0 = abcd0, se0 = efgh0, sa1 = abcd1, se1 = efgh1;
    uint32x4_t sa2 = abcd2, se2 = efgh2, sa3 = abcd3, se3 = efgh3;

    uint32x4_t m0_0 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p0 + 0)));
    uint32x4_t m1_0 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p0 + 16)));
    uint32x4_t m2_0 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p0 + 32)));
    uint32x4_t m3_0 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p0 + 48)));

    uint32x4_t m0_1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p1 + 0)));
    uint32x4_t m1_1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p1 + 16)));
    uint32x4_t m2_1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p1 + 32)));
    uint32x4_t m3_1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p1 + 48)));

    uint32x4_t m0_2 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p2 + 0)));
    uint32x4_t m1_2 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p2 + 16)));
    uint32x4_t m2_2 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p2 + 32)));
    uint32x4_t m3_2 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p2 + 48)));

    uint32x4_t m0_3 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p3 + 0)));
    uint32x4_t m1_3 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p3 + 16)));
    uint32x4_t m2_3 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p3 + 32)));
    uint32x4_t m3_3 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p3 + 48)));

#define CX_ARM64_4X_STEP(w0, w1, w2, w3, k_off, do_sched) do { \
      uint32x4_t kv = vld1q_u32(&CXSHA256_K[(k_off)]); \
      uint32x4_t wk0 = vaddq_u32(w0##_0, kv), wk1 = vaddq_u32(w0##_1, kv); \
      uint32x4_t wk2 = vaddq_u32(w0##_2, kv), wk3 = vaddq_u32(w0##_3, kv); \
      uint32x4_t t0 = abcd0, t1 = abcd1, t2 = abcd2, t3 = abcd3; \
      abcd0 = vsha256hq_u32(abcd0, efgh0, wk0); efgh0 = vsha256h2q_u32(efgh0, t0, wk0); \
      abcd1 = vsha256hq_u32(abcd1, efgh1, wk1); efgh1 = vsha256h2q_u32(efgh1, t1, wk1); \
      abcd2 = vsha256hq_u32(abcd2, efgh2, wk2); efgh2 = vsha256h2q_u32(efgh2, t2, wk2); \
      abcd3 = vsha256hq_u32(abcd3, efgh3, wk3); efgh3 = vsha256h2q_u32(efgh3, t3, wk3); \
      if (do_sched) { \
        w0##_0 = vsha256su1q_u32(vsha256su0q_u32(w0##_0, w1##_0), w2##_0, w3##_0); \
        w0##_1 = vsha256su1q_u32(vsha256su0q_u32(w0##_1, w1##_1), w2##_1, w3##_1); \
        w0##_2 = vsha256su1q_u32(vsha256su0q_u32(w0##_2, w1##_2), w2##_2, w3##_2); \
        w0##_3 = vsha256su1q_u32(vsha256su0q_u32(w0##_3, w1##_3), w2##_3, w3##_3); \
      } \
    } while (0)

    CX_ARM64_4X_STEP(m0, m1, m2, m3,  0, 1);
    CX_ARM64_4X_STEP(m1, m2, m3, m0,  4, 1);
    CX_ARM64_4X_STEP(m2, m3, m0, m1,  8, 1);
    CX_ARM64_4X_STEP(m3, m0, m1, m2, 12, 1);
    CX_ARM64_4X_STEP(m0, m1, m2, m3, 16, 1);
    CX_ARM64_4X_STEP(m1, m2, m3, m0, 20, 1);
    CX_ARM64_4X_STEP(m2, m3, m0, m1, 24, 1);
    CX_ARM64_4X_STEP(m3, m0, m1, m2, 28, 1);
    CX_ARM64_4X_STEP(m0, m1, m2, m3, 32, 1);
    CX_ARM64_4X_STEP(m1, m2, m3, m0, 36, 1);
    CX_ARM64_4X_STEP(m2, m3, m0, m1, 40, 1);
    CX_ARM64_4X_STEP(m3, m0, m1, m2, 44, 1);
    CX_ARM64_4X_STEP(m0, m1, m2, m3, 48, 0);
    CX_ARM64_4X_STEP(m1, m2, m3, m0, 52, 0);
    CX_ARM64_4X_STEP(m2, m3, m0, m1, 56, 0);
    CX_ARM64_4X_STEP(m3, m0, m1, m2, 60, 0);

#undef CX_ARM64_4X_STEP

    abcd0 = vaddq_u32(abcd0, sa0); efgh0 = vaddq_u32(efgh0, se0);
    abcd1 = vaddq_u32(abcd1, sa1); efgh1 = vaddq_u32(efgh1, se1);
    abcd2 = vaddq_u32(abcd2, sa2); efgh2 = vaddq_u32(efgh2, se2);
    abcd3 = vaddq_u32(abcd3, sa3); efgh3 = vaddq_u32(efgh3, se3);
  }

  uint8_t d0[32], d1[32], d2[32], d3[32];
  vst1q_u8(d0, vrev32q_u8(vreinterpretq_u8_u32(abcd0)));
  vst1q_u8(d0 + 16, vrev32q_u8(vreinterpretq_u8_u32(efgh0)));
  vst1q_u8(d1, vrev32q_u8(vreinterpretq_u8_u32(abcd1)));
  vst1q_u8(d1 + 16, vrev32q_u8(vreinterpretq_u8_u32(efgh1)));
  vst1q_u8(d2, vrev32q_u8(vreinterpretq_u8_u32(abcd2)));
  vst1q_u8(d2 + 16, vrev32q_u8(vreinterpretq_u8_u32(efgh2)));
  vst1q_u8(d3, vrev32q_u8(vreinterpretq_u8_u32(abcd3)));
  vst1q_u8(d3 + 16, vrev32q_u8(vreinterpretq_u8_u32(efgh3)));
  memcpy(o0, d0, 32);
  memcpy(o1, d1, 32);
  memcpy(o2, d2, 32);
  memcpy(o3, d3, 32);
}
#endif

#if defined(__x86_64__) || defined(_M_X64)
static int cxsha256_x86_has_shani(void) {
  static int cached = -1;
  int v = cached;
  if (v >= 0) return v;
#if defined(_MSC_VER) && !defined(__clang__)
  int info[4] = {0, 0, 0, 0};
  __cpuid(info, 0);
  if (info[0] < 7) { cached = 0; return 0; }
  __cpuid(info, 1);
  int ssse3 = (info[2] & (1 << 9)) != 0;
  int sse41 = (info[2] & (1 << 19)) != 0;
  __cpuidex(info, 7, 0);
  int shani = (info[1] & (1 << 29)) != 0;
  v = (ssse3 && sse41 && shani) ? 1 : 0;
#else
  unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
  if (!__get_cpuid(0, &eax, &ebx, &ecx, &edx) || eax < 7) { cached = 0; return 0; }
  if (!__get_cpuid(1, &eax, &ebx, &ecx, &edx)) { cached = 0; return 0; }
  int ssse3 = (ecx & (1u << 9)) != 0;
  int sse41 = (ecx & (1u << 19)) != 0;
  if (!__get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx)) { cached = 0; return 0; }
  int shani = (ebx & (1u << 29)) != 0;
  v = (ssse3 && sse41 && shani) ? 1 : 0;
#endif
  cached = v;
  return v;
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("sha,sse4.1,ssse3")))
#endif
static void cxsha256_compress_x86_shani(uint32_t s[8], const uint8_t *blocks, size_t nblocks) {
  const __m128i shuf_mask = _mm_set_epi64x(0x0c0d0e0f08090a0bull, 0x0405060700010203ull);
  __m128i state0 = _mm_set_epi32((int)s[0], (int)s[1], (int)s[4], (int)s[5]);
  __m128i state1 = _mm_set_epi32((int)s[2], (int)s[3], (int)s[6], (int)s[7]);

  for (size_t b = 0; b < nblocks; b++) {
    const uint8_t *blk = blocks + b * 64;
    __m128i abef_save = state0;
    __m128i cdgh_save = state1;

    __m128i m0 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(blk + 0)), shuf_mask);
    __m128i m1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(blk + 16)), shuf_mask);
    __m128i m2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(blk + 32)), shuf_mask);
    __m128i m3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(blk + 48)), shuf_mask);
    __m128i msg;

#define CX_SHANI_4ROUNDS_SCHED(w0, w1, w2, w3, k_off) do { \
    msg = _mm_add_epi32((w0), _mm_loadu_si128((const __m128i *)&CXSHA256_K[(k_off)])); \
    state1 = _mm_sha256rnds2_epu32(state1, state0, msg); \
    msg = _mm_shuffle_epi32(msg, 0x0E); \
    state0 = _mm_sha256rnds2_epu32(state0, state1, msg); \
    (w0) = _mm_sha256msg1_epu32((w0), (w1)); \
    (w0) = _mm_add_epi32((w0), _mm_alignr_epi8((w3), (w2), 4)); \
    (w0) = _mm_sha256msg2_epu32((w0), (w3)); \
  } while (0)

#define CX_SHANI_4ROUNDS_FINAL(w0, k_off) do { \
    msg = _mm_add_epi32((w0), _mm_loadu_si128((const __m128i *)&CXSHA256_K[(k_off)])); \
    state1 = _mm_sha256rnds2_epu32(state1, state0, msg); \
    msg = _mm_shuffle_epi32(msg, 0x0E); \
    state0 = _mm_sha256rnds2_epu32(state0, state1, msg); \
  } while (0)

    CX_SHANI_4ROUNDS_SCHED(m0, m1, m2, m3, 0);
    CX_SHANI_4ROUNDS_SCHED(m1, m2, m3, m0, 4);
    CX_SHANI_4ROUNDS_SCHED(m2, m3, m0, m1, 8);
    CX_SHANI_4ROUNDS_SCHED(m3, m0, m1, m2, 12);
    CX_SHANI_4ROUNDS_SCHED(m0, m1, m2, m3, 16);
    CX_SHANI_4ROUNDS_SCHED(m1, m2, m3, m0, 20);
    CX_SHANI_4ROUNDS_SCHED(m2, m3, m0, m1, 24);
    CX_SHANI_4ROUNDS_SCHED(m3, m0, m1, m2, 28);
    CX_SHANI_4ROUNDS_SCHED(m0, m1, m2, m3, 32);
    CX_SHANI_4ROUNDS_SCHED(m1, m2, m3, m0, 36);
    CX_SHANI_4ROUNDS_SCHED(m2, m3, m0, m1, 40);
    CX_SHANI_4ROUNDS_SCHED(m3, m0, m1, m2, 44);
    CX_SHANI_4ROUNDS_FINAL(m0, 48);
    CX_SHANI_4ROUNDS_FINAL(m1, 52);
    CX_SHANI_4ROUNDS_FINAL(m2, 56);
    CX_SHANI_4ROUNDS_FINAL(m3, 60);

#undef CX_SHANI_4ROUNDS_SCHED
#undef CX_SHANI_4ROUNDS_FINAL

    state0 = _mm_add_epi32(state0, abef_save);
    state1 = _mm_add_epi32(state1, cdgh_save);
  }

  uint32_t t0[4], t1[4];
  _mm_storeu_si128((__m128i *)t0, state0);
  _mm_storeu_si128((__m128i *)t1, state1);
  s[0] = t0[3]; s[1] = t0[2];
  s[2] = t1[3]; s[3] = t1[2];
  s[4] = t0[1]; s[5] = t0[0];
  s[6] = t1[1]; s[7] = t1[0];
}

void cxsha256_hash_x86_auto(const uint8_t *data, size_t len, uint8_t out32[32]) {
  if (cxsha256_x86_has_shani()) {
    cxsha256_run_with(cxsha256_compress_x86_shani, data, len, out32);
  } else {
    cxsha256_run_with(cxsha256_compress_scalar, data, len, out32);
  }
}
#endif

static void cxsha256_compute(const uint8_t *data, size_t len, uint8_t out32[32]) {
  static const uint8_t empty_byte = 0;
  const uint8_t *ptr = (len > 0) ? data : &empty_byte;

#if defined(__APPLE__)
  if (len <= 0xFFFFFFFFu) {
    CC_SHA256(ptr, (CC_LONG)len, out32);
    return;
  }
#if defined(__aarch64__)
  cxsha256_run_with(cxsha256_compress_arm64, ptr, len, out32);
  return;
#elif defined(__x86_64__) || defined(_M_X64)
  cxsha256_hash_x86_auto(ptr, len, out32);
  return;
#else
  cxsha256_run_with(cxsha256_compress_scalar, ptr, len, out32);
  return;
#endif
#elif defined(__linux__) && defined(__aarch64__)
  static int has_sha2 = -1;
  if (has_sha2 < 0) {
    has_sha2 = ((getauxval(AT_HWCAP) & HWCAP_SHA2) != 0) ? 1 : 0;
  }
  if (has_sha2) {
    cxsha256_run_with(cxsha256_compress_arm64, ptr, len, out32);
    return;
  }
  cxsha256_run_with(cxsha256_compress_scalar, ptr, len, out32);
#elif defined(__x86_64__) || defined(_M_X64)
  if (cxsha256_x86_has_shani()) {
    cxsha256_run_with(cxsha256_compress_x86_shani, ptr, len, out32);
    return;
  }
  cxsha256_run_with(cxsha256_compress_scalar, ptr, len, out32);
#else
  cxsha256_run_with(cxsha256_compress_scalar, ptr, len, out32);
#endif
}

int64_t cxsha256_fast(coax_v_u8 data, coax_v_u8 out32) {
  if (!cxsha256_span_ok(data.data, data.count, 1) || !cxsha256_span_ok(out32.data, out32.count, 1) || out32.count < 32) {
    return -1;
  }
  uint8_t digest[32];
  cxsha256_compute(data.data, (size_t)data.count, digest);
  memcpy(out32.data, digest, 32);
  return 0;
}

int64_t cxsha256_blocks_16k(coax_v_u8 data, coax_v_u8 out_hashes) {
  if (!cxsha256_span_ok(data.data, data.count, 1) || !cxsha256_span_ok(out_hashes.data, out_hashes.count, 1)) {
    return -1;
  }
  if (data.count == 0) return 0;
  int64_t n_blocks = (data.count - 1) / CXSHA256_BLOCK_16K + 1;
  if (out_hashes.count / 32 < n_blocks) return -1;

  int64_t b = 0;
#if defined(__aarch64__)
  int use_arm64_4x = 0;
#if defined(__APPLE__)
  use_arm64_4x = 1;
#elif defined(__linux__)
  static int arm64_hw = -1;
  if (arm64_hw < 0) arm64_hw = ((getauxval(AT_HWCAP) & HWCAP_SHA2) != 0) ? 1 : 0;
  use_arm64_4x = arm64_hw;
#endif
  int64_t full_blocks = data.count / CXSHA256_BLOCK_16K;
  if (use_arm64_4x) {
    while (b + 4 <= full_blocks) {
      const uint8_t *base = data.data + b * CXSHA256_BLOCK_16K;
      uint8_t *obase = out_hashes.data + b * 32;
      cxsha256_arm64_4x_16k(base,
                            base + CXSHA256_BLOCK_16K,
                            base + 2 * CXSHA256_BLOCK_16K,
                            base + 3 * CXSHA256_BLOCK_16K,
                            obase, obase + 32, obase + 64, obase + 96);
      b += 4;
    }
  }
#endif

  for (; b < n_blocks; b++) {
    int64_t off = b * CXSHA256_BLOCK_16K;
    int64_t rem = data.count - off;
    size_t chunk = rem > CXSHA256_BLOCK_16K ? (size_t)CXSHA256_BLOCK_16K : (size_t)rem;
    uint8_t digest[32];
    cxsha256_compute(data.data + off, chunk, digest);
    memcpy(out_hashes.data + b * 32, digest, 32);
  }
  return n_blocks;
}
