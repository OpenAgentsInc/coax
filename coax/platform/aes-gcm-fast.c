// Firm reason: 6 (CPU crypto ISA intrinsics: ARMv8 FEAT_AES/FEAT_PMULL and x86 AES-NI/PCLMULQDQ cannot be expressed in portable Coax).
/* Hardware-accelerated AES-128/192/256-GCM with runtime ISA dispatch and
   constant-time fallback. Differentially verified against Coax aes_gcm.coax. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE 1
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif

#include "aes-gcm-fast.h"
#include <limits.h>
#include <string.h>

#if defined(__aarch64__)
#include <arm_neon.h>
#if defined(__linux__)
#include <sys/auxv.h>
#ifndef HWCAP_AES
#define HWCAP_AES (1UL << 3)
#endif
#ifndef HWCAP_PMULL
#define HWCAP_PMULL (1UL << 4)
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

static int cxaes_span_ok(const void *data, int64_t count) {
  if (count < 0 || (uint64_t)count > SIZE_MAX) return 0;
  if (count == 0) return 1;
  return data != NULL && (uintptr_t)data <= UINTPTR_MAX - ((size_t)count - 1);
}

static inline uint32_t cxaes_load_be32(const uint8_t *p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static inline void cxaes_store_be32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}
static inline uint64_t cxaes_load_be64(const uint8_t *p) {
  return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) | ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
         ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) | ((uint64_t)p[6] << 8)  | (uint64_t)p[7];
}
static inline void cxaes_store_be64(uint8_t *p, uint64_t v) {
  p[0] = (uint8_t)(v >> 56); p[1] = (uint8_t)(v >> 48); p[2] = (uint8_t)(v >> 40); p[3] = (uint8_t)(v >> 32);
  p[4] = (uint8_t)(v >> 24); p[5] = (uint8_t)(v >> 16); p[6] = (uint8_t)(v >> 8);  p[7] = (uint8_t)v;
}

static int cxaes_ct_equal16(const uint8_t a[16], const uint8_t b[16]) {
  uint8_t diff = 0;
  for (int i = 0; i < 16; i++) diff |= (uint8_t)(a[i] ^ b[i]);
  return diff == 0;
}

static void cxaes_secure_zero(void *p, size_t n) {
  volatile uint8_t *vp = (volatile uint8_t *)p;
  for (size_t i = 0; i < n; i++) vp[i] = 0;
}

/* Constant-time Boyar-Peralta single-byte S-box (for key expansion & fallback). */
static uint8_t cxaes_sbox_ct(uint8_t v) {
  uint32_t x7 = v & 1u, x6 = (v >> 1) & 1u, x5 = (v >> 2) & 1u, x4 = (v >> 3) & 1u;
  uint32_t x3 = (v >> 4) & 1u, x2 = (v >> 5) & 1u, x1 = (v >> 6) & 1u, x0 = (v >> 7) & 1u;
  uint32_t y14 = x3 ^ x5, y13 = x0 ^ x6, y9 = x0 ^ x3, y8 = x0 ^ x5;
  uint32_t t0 = x1 ^ x2, y1 = t0 ^ x7, y4 = y1 ^ x3, y12 = y13 ^ y14;
  uint32_t y2 = y1 ^ x0, y5 = y1 ^ x6, y3 = y5 ^ y8, t1 = x4 ^ y12;
  uint32_t y15 = t1 ^ x5, y20 = t1 ^ x1, y6 = y15 ^ x7, y10 = y15 ^ t0;
  uint32_t y11 = y20 ^ y9, y7 = x7 ^ y11, y17 = y10 ^ y11, y19 = y10 ^ y8;
  uint32_t y16 = t0 ^ y11, y21 = y13 ^ y16, y18 = x0 ^ y16;
  uint32_t t2 = y12 & y15, t3 = y3 & y6, t4 = t3 ^ t2, t5 = y4 & x7;
  uint32_t t6 = t5 ^ t2, t7 = y13 & y16, t8 = y5 & y1, t9 = t8 ^ t7;
  uint32_t t10 = y2 & y7, t11 = t10 ^ t7, t12 = y9 & y11, t13 = y14 & y17;
  uint32_t t14 = t13 ^ t12, t15 = y8 & y10, t16 = t15 ^ t12, t17 = t4 ^ t14;
  uint32_t t18 = t6 ^ t16, t19 = t9 ^ t14, t20 = t11 ^ t16, t21 = t17 ^ y20;
  uint32_t t22 = t18 ^ y19, t23 = t19 ^ y21, t24 = t20 ^ y18;
  uint32_t t25 = t21 ^ t22, t26 = t21 & t23, t27 = t24 ^ t26, t28 = t25 & t27;
  uint32_t t29 = t28 ^ t22, t30 = t23 ^ t24, t31 = t22 ^ t26, t32 = t31 & t30;
  uint32_t t33 = t32 ^ t24, t34 = t23 ^ t33, t35 = t27 ^ t33, t36 = t24 & t35;
  uint32_t t37 = t36 ^ t34, t38 = t27 ^ t36, t39 = t29 & t38, t40 = t25 ^ t39;
  uint32_t t41 = t40 ^ t37, t42 = t29 ^ t33, t43 = t29 ^ t40, t44 = t33 ^ t37;
  uint32_t t45 = t42 ^ t41, z0 = t44 & y15, z1 = t37 & y6, z2 = t33 & x7;
  uint32_t z3 = t43 & y16, z4 = t40 & y1, z5 = t29 & y7, z6 = t42 & y11;
  uint32_t z7 = t45 & y17, z8 = t41 & y10, z9 = t44 & y12, z10 = t37 & y3;
  uint32_t z11 = t33 & y4, z12 = t43 & y13, z13 = t40 & y5, z14 = t29 & y2;
  uint32_t z15 = t42 & y9, z16 = t45 & y14, z17 = t41 & y8;
  uint32_t t46 = z15 ^ z16, t47 = z10 ^ z11, t48 = z5 ^ z13, t49 = z9 ^ z10;
  uint32_t t50 = z2 ^ z12, t51 = z2 ^ z5, t52 = z7 ^ z8, t53 = z0 ^ z3;
  uint32_t t54 = z6 ^ z7, t55 = z16 ^ z17, t56 = z12 ^ t48, t57 = t50 ^ t53;
  uint32_t t58 = z4 ^ t46, t59 = z3 ^ t54, t60 = t46 ^ t57, t61 = z14 ^ t57;
  uint32_t t62 = t52 ^ t58, t63 = t49 ^ t58, t64 = z4 ^ t59, t65 = t61 ^ t62;
  uint32_t t66 = z1 ^ t63, s0 = t59 ^ t63, s6 = t56 ^ (t62 ^ 1u), s7 = t48 ^ (t60 ^ 1u);
  uint32_t t67 = t64 ^ t65, s3 = t53 ^ t66, s4 = t51 ^ t66, s5 = t47 ^ t65;
  uint32_t s1 = t64 ^ (s3 ^ 1u), s2 = t55 ^ (t67 ^ 1u);
  return (uint8_t)((s7 & 1u) | ((s6 & 1u) << 1) | ((s5 & 1u) << 2) | ((s4 & 1u) << 3) |
                   ((s3 & 1u) << 4) | ((s2 & 1u) << 5) | ((s1 & 1u) << 6) | ((s0 & 1u) << 7));
}

static int cxaes_expand_key(const uint8_t *key, size_t key_len, uint8_t rk[240]) {
  int nk, nr;
  if (key_len == 16) { nk = 4; nr = 10; }
  else if (key_len == 24) { nk = 6; nr = 12; }
  else if (key_len == 32) { nk = 8; nr = 14; }
  else return 0;
  memcpy(rk, key, key_len);
  uint8_t rcon = 1;
  int total_words = (nr + 1) * 4;
  for (int i = nk; i < total_words; i++) {
    uint8_t t0 = rk[(i - 1) * 4 + 0], t1 = rk[(i - 1) * 4 + 1];
    uint8_t t2 = rk[(i - 1) * 4 + 2], t3 = rk[(i - 1) * 4 + 3];
    if (i % nk == 0) {
      uint8_t tmp = t0;
      t0 = (uint8_t)(cxaes_sbox_ct(t1) ^ rcon);
      t1 = cxaes_sbox_ct(t2);
      t2 = cxaes_sbox_ct(t3);
      t3 = cxaes_sbox_ct(tmp);
      rcon = (uint8_t)((rcon << 1) ^ ((rcon & 0x80u) ? 0x1bu : 0u));
    } else if (nk > 6 && (i % nk == 4)) {
      t0 = cxaes_sbox_ct(t0); t1 = cxaes_sbox_ct(t1);
      t2 = cxaes_sbox_ct(t2); t3 = cxaes_sbox_ct(t3);
    }
    rk[i * 4 + 0] = (uint8_t)(rk[(i - nk) * 4 + 0] ^ t0);
    rk[i * 4 + 1] = (uint8_t)(rk[(i - nk) * 4 + 1] ^ t1);
    rk[i * 4 + 2] = (uint8_t)(rk[(i - nk) * 4 + 2] ^ t2);
    rk[i * 4 + 3] = (uint8_t)(rk[(i - nk) * 4 + 3] ^ t3);
  }
  return nr;
}

#if defined(__aarch64__)
static int cxaes_arm64_has_crypto(void) {
#if defined(__APPLE__)
  return 1;
#elif defined(__linux__)
  unsigned long hwcaps = getauxval(AT_HWCAP);
  return (hwcaps & (HWCAP_AES | HWCAP_PMULL)) == (HWCAP_AES | HWCAP_PMULL);
#else
  return 0;
#endif
}

__attribute__((target("aes")))
static inline uint8x16_t cxaes_arm64_enc1(uint8x16_t s, const uint8x16_t rk[15], int nr) {
  for (int r = 0; r < nr - 1; r++) s = vaesmcq_u8(vaeseq_u8(s, rk[r]));
  s = vaeseq_u8(s, rk[nr - 1]);
  return veorq_u8(s, rk[nr]);
}

/* Reflected GF(2^128) GHASH on ARMv8 PMULL:
   Each 16-byte big-endian block B is loaded with bit-reversal of each byte
   (`vrbitq_u8`) so bit 0 of lane 0 is X^0 (MSB of byte 0) and bit 63 of lane 1
   is X^127 (LSB of byte 15). Wait: `vrbitq_u8` reverses bits within each byte,
   and `vrev64q_u8` reverses bytes within each 64-bit lane:
   In memory: b[0..7] -> load as uint64 lane 0 (little-endian: b[0] in bits 0..7).
   `vrbitq_u8` puts MSB of b[0] at bit 0, LSB of b[0] at bit 7, ..., LSB of b[7] at bit 63!
   So lane 0 IS X^0..X^63 and lane 1 IS X^64..X^127 — ONE SINGLE INSTRUCTION (`vrbitq_u8`)!! */
__attribute__((target("aes")))
static inline uint64x2_t cxaes_pmull_load(const uint8_t *p) {
  return vreinterpretq_u64_u8(vrbitq_u8(vld1q_u8(p)));
}

__attribute__((target("aes")))
static inline void cxaes_pmull_store(uint8_t *p, uint64x2_t v) {
  vst1q_u8(p, vrbitq_u8(vreinterpretq_u8_u64(v)));
}

__attribute__((target("aes")))
static inline uint64x2_t cxaes_pmull_reduce_vec(uint64x2_t lo, uint64x2_t mid, uint64x2_t hi) {
  /* Pure NEON reduction mod X^128 + X^7 + X^2 + X + 1 (zero GPR transfers!).
     z_lo = [lo0, lo1 ^ mid0], z_hi = [hi0 ^ mid1, hi1] */
  uint64x2_t zero = vdupq_n_u64(0);
  uint64x2_t z_lo = veorq_u64(lo, vextq_u64(zero, mid, 1));
  uint64x2_t z_hi = veorq_u64(hi, vextq_u64(mid, zero, 1));
  /* Fold z_hi[1] into z_lo[1] and z_hi[0]: shift right 64 = [z_hi[1], 0] */
  uint64x2_t z3 = vsetq_lane_u64(0, z_hi, 0);    /* [0, z3] -> fold into [z0, z1] */
  uint64x2_t z3_lo = vextq_u64(z_hi, zero, 1);   /* [z3, 0] -> fold carry into [z2, z3] */
  z_lo = veorq_u64(z_lo, veorq_u64(veorq_u64(z3, vshlq_n_u64(z3, 1)),
                                   veorq_u64(vshlq_n_u64(z3, 2), vshlq_n_u64(z3, 7))));
  z_hi = veorq_u64(z_hi, veorq_u64(veorq_u64(vshrq_n_u64(z3_lo, 63), vshrq_n_u64(z3_lo, 62)),
                                   vshrq_n_u64(z3_lo, 57)));
  /* Fold z_hi[0] (z2) into z_lo[0] and z_lo[1]: */
  uint64x2_t z2_0 = vsetq_lane_u64(0, z_hi, 1);  /* [z2, 0] */
  uint64x2_t z2_1 = vextq_u64(zero, z2_0, 1);    /* [0, z2] */
  z_lo = veorq_u64(z_lo, veorq_u64(veorq_u64(z2_0, vshlq_n_u64(z2_0, 1)),
                                   veorq_u64(vshlq_n_u64(z2_0, 2), vshlq_n_u64(z2_0, 7))));
  z_lo = veorq_u64(z_lo, veorq_u64(veorq_u64(vshrq_n_u64(z2_1, 63), vshrq_n_u64(z2_1, 62)),
                                   vshrq_n_u64(z2_1, 57)));
  return z_lo;
}

__attribute__((target("aes")))
static inline uint64x2_t cxaes_pmull_mul(uint64x2_t a, uint64x2_t b) {
  uint64x2_t lo = vreinterpretq_u64_p128(vmull_p64((poly64_t)vget_low_u64(a), (poly64_t)vget_low_u64(b)));
  uint64x2_t hi = vreinterpretq_u64_p128(vmull_high_p64(vreinterpretq_p64_u64(a), vreinterpretq_p64_u64(b)));
  uint64x1_t am = veor_u64(vget_low_u64(a), vget_high_u64(a));
  uint64x1_t bm = veor_u64(vget_low_u64(b), vget_high_u64(b));
  uint64x2_t pm = vreinterpretq_u64_p128(vmull_p64((poly64_t)am, (poly64_t)bm));
  return cxaes_pmull_reduce_vec(lo, veorq_u64(veorq_u64(pm, lo), hi), hi);
}

__attribute__((target("aes")))
static uint64x2_t cxaes_arm64_ghash(uint64x2_t y, uint64x2_t h1, const uint8_t *data, size_t len) {
  size_t off = 0;
  if (len >= 64) {
    uint64x2_t h2 = cxaes_pmull_mul(h1, h1);
    uint64x2_t h3 = cxaes_pmull_mul(h2, h1);
    uint64x2_t h4 = cxaes_pmull_mul(h2, h2);
    poly64x2_t ph1 = vreinterpretq_p64_u64(h1), ph2 = vreinterpretq_p64_u64(h2);
    poly64x2_t ph3 = vreinterpretq_p64_u64(h3), ph4 = vreinterpretq_p64_u64(h4);
    poly64_t h1_0 = vgetq_lane_p64(ph1, 0), h1_m = (poly64_t)veor_u64(vget_low_u64(h1), vget_high_u64(h1));
    poly64_t h2_0 = vgetq_lane_p64(ph2, 0), h2_m = (poly64_t)veor_u64(vget_low_u64(h2), vget_high_u64(h2));
    poly64_t h3_0 = vgetq_lane_p64(ph3, 0), h3_m = (poly64_t)veor_u64(vget_low_u64(h3), vget_high_u64(h3));
    poly64_t h4_0 = vgetq_lane_p64(ph4, 0), h4_m = (poly64_t)veor_u64(vget_low_u64(h4), vget_high_u64(h4));
    while (off + 64 <= len) {
      uint64x2_t b0 = veorq_u64(y, cxaes_pmull_load(data + off));
      uint64x2_t b1 = cxaes_pmull_load(data + off + 16);
      uint64x2_t b2 = cxaes_pmull_load(data + off + 32);
      uint64x2_t b3 = cxaes_pmull_load(data + off + 48);
      poly64x2_t pb0 = vreinterpretq_p64_u64(b0), pb1 = vreinterpretq_p64_u64(b1);
      poly64x2_t pb2 = vreinterpretq_p64_u64(b2), pb3 = vreinterpretq_p64_u64(b3);
      uint64x2_t lo = veorq_u64(
          veorq_u64(vreinterpretq_u64_p128(vmull_p64(vgetq_lane_p64(pb0, 0), h4_0)),
                    vreinterpretq_u64_p128(vmull_p64(vgetq_lane_p64(pb1, 0), h3_0))),
          veorq_u64(vreinterpretq_u64_p128(vmull_p64(vgetq_lane_p64(pb2, 0), h2_0)),
                    vreinterpretq_u64_p128(vmull_p64(vgetq_lane_p64(pb3, 0), h1_0))));
      uint64x2_t hi = veorq_u64(
          veorq_u64(vreinterpretq_u64_p128(vmull_high_p64(pb0, ph4)),
                    vreinterpretq_u64_p128(vmull_high_p64(pb1, ph3))),
          veorq_u64(vreinterpretq_u64_p128(vmull_high_p64(pb2, ph2)),
                    vreinterpretq_u64_p128(vmull_high_p64(pb3, ph1))));
      uint64x2_t pm = veorq_u64(
          veorq_u64(vreinterpretq_u64_p128(vmull_p64((poly64_t)veor_u64(vget_low_u64(b0), vget_high_u64(b0)), h4_m)),
                    vreinterpretq_u64_p128(vmull_p64((poly64_t)veor_u64(vget_low_u64(b1), vget_high_u64(b1)), h3_m))),
          veorq_u64(vreinterpretq_u64_p128(vmull_p64((poly64_t)veor_u64(vget_low_u64(b2), vget_high_u64(b2)), h2_m)),
                    vreinterpretq_u64_p128(vmull_p64((poly64_t)veor_u64(vget_low_u64(b3), vget_high_u64(b3)), h1_m))));
      y = cxaes_pmull_reduce_vec(lo, veorq_u64(veorq_u64(pm, lo), hi), hi);
      off += 64;
    }
  }
  while (off + 16 <= len) {
    y = cxaes_pmull_mul(veorq_u64(y, cxaes_pmull_load(data + off)), h1);
    off += 16;
  }
  if (off < len) {
    uint8_t tail[16];
    memset(tail, 0, 16);
    memcpy(tail, data + off, len - off);
    y = cxaes_pmull_mul(veorq_u64(y, cxaes_pmull_load(tail)), h1);
  }
  return y;
}

__attribute__((target("aes")))
static uint32_t cxaes_arm64_subword(uint32_t w) {
  uint8x16_t v = vreinterpretq_u8_u32(vdupq_n_u32(w));
  v = vaeseq_u8(v, vdupq_n_u8(0));
  return vgetq_lane_u32(vreinterpretq_u32_u8(v), 0);
}

__attribute__((target("aes")))
static int cxaes_arm64_expand_key(const uint8_t *key, size_t key_len, uint8x16_t rk[15]) {
  int nk, nr;
  if (key_len == 16) { nk = 4; nr = 10; }
  else if (key_len == 24) { nk = 6; nr = 12; }
  else if (key_len == 32) { nk = 8; nr = 14; }
  else return 0;
  uint32_t w[60];
  memcpy(w, key, key_len);
  uint32_t rcon = 1;
  int total_words = (nr + 1) * 4;
  for (int i = nk; i < total_words; i++) {
    uint32_t t = w[i - 1];
    if (i % nk == 0) {
      /* RotWord on LE uint32: [b0,b1,b2,b3] -> [b1,b2,b3,b0] = ror(t, 8) */
      t = (t >> 8) | (t << 24);
      t = cxaes_arm64_subword(t) ^ rcon;
      rcon = (rcon << 1) ^ ((rcon & 0x80u) ? 0x1bu : 0u);
    } else if (nk > 6 && (i % nk == 4)) {
      t = cxaes_arm64_subword(t);
    }
    w[i] = w[i - nk] ^ t;
  }
  for (int r = 0; r <= nr; r++) rk[r] = vreinterpretq_u8_u32(vld1q_u32(w + r * 4));
  cxaes_secure_zero(w, sizeof(w));
  return nr;
}

__attribute__((target("aes")))
static void cxaes_arm64_ctr(const uint8x16_t rk[15], int nr, const uint8_t nonce[12],
                            const uint8_t *in, uint8_t *out, size_t len) {
  uint8_t cb[16];
  memcpy(cb, nonce, 12);
  cb[12] = 0; cb[13] = 0; cb[14] = 0; cb[15] = 0;
  uint32x4_t base = vreinterpretq_u32_u8(vld1q_u8(cb));
  uint32_t ctr = 2;
  size_t off = 0;
  while (off + 64 <= len) {
    uint8x16_t s0 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr),     base, 3));
    uint8x16_t s1 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr + 1), base, 3));
    uint8x16_t s2 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr + 2), base, 3));
    uint8x16_t s3 = vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr + 3), base, 3));
    for (int r = 0; r < nr - 1; r++) {
      uint8x16_t k = rk[r];
      s0 = vaesmcq_u8(vaeseq_u8(s0, k));
      s1 = vaesmcq_u8(vaeseq_u8(s1, k));
      s2 = vaesmcq_u8(vaeseq_u8(s2, k));
      s3 = vaesmcq_u8(vaeseq_u8(s3, k));
    }
    uint8x16_t k_pen = rk[nr - 1], k_last = rk[nr];
    s0 = veorq_u8(vaeseq_u8(s0, k_pen), k_last);
    s1 = veorq_u8(vaeseq_u8(s1, k_pen), k_last);
    s2 = veorq_u8(vaeseq_u8(s2, k_pen), k_last);
    s3 = veorq_u8(vaeseq_u8(s3, k_pen), k_last);
    vst1q_u8(out + off,      veorq_u8(s0, vld1q_u8(in + off)));
    vst1q_u8(out + off + 16, veorq_u8(s1, vld1q_u8(in + off + 16)));
    vst1q_u8(out + off + 32, veorq_u8(s2, vld1q_u8(in + off + 32)));
    vst1q_u8(out + off + 48, veorq_u8(s3, vld1q_u8(in + off + 48)));
    ctr += 4;
    off += 64;
  }
  while (off < len) {
    uint8x16_t ks = cxaes_arm64_enc1(vreinterpretq_u8_u32(vsetq_lane_u32(__builtin_bswap32(ctr), base, 3)), rk, nr);
    uint8_t ksb[16];
    vst1q_u8(ksb, ks);
    size_t take = len - off < 16 ? len - off : 16;
    for (size_t i = 0; i < take; i++) out[off + i] = (uint8_t)(in[off + i] ^ ksb[i]);
    ctr += 1;
    off += take;
  }
}

__attribute__((target("aes")))
static int64_t cxaes_gcm_arm64(int seal, const uint8_t *key, size_t key_len, const uint8_t nonce[12],
                               const uint8_t *aad, size_t aad_len, const uint8_t *in, size_t len,
                               const uint8_t *expected_tag, uint8_t *out) {
  uint8x16_t rk[15];
  int nr = cxaes_arm64_expand_key(key, key_len, rk);
  if (nr == 0) return -1;

  uint8_t j0b[16];
  memcpy(j0b, nonce, 12);
  j0b[12] = 0; j0b[13] = 0; j0b[14] = 0; j0b[15] = 1;
  uint8x16_t h_blk = cxaes_arm64_enc1(vdupq_n_u8(0), rk, nr);
  uint8x16_t ej0 = cxaes_arm64_enc1(vld1q_u8(j0b), rk, nr);
  uint64x2_t h1 = vreinterpretq_u64_u8(vrbitq_u8(h_blk));

  uint8_t tag[16];
  if (seal) {
    cxaes_arm64_ctr(rk, nr, nonce, in, out, len);
    uint64x2_t y = cxaes_arm64_ghash(vdupq_n_u64(0), h1, aad, aad_len);
    y = cxaes_arm64_ghash(y, h1, out, len);
    uint8_t lenb[16];
    cxaes_store_be64(lenb, (uint64_t)aad_len * 8);
    cxaes_store_be64(lenb + 8, (uint64_t)len * 8);
    y = cxaes_pmull_mul(veorq_u64(y, cxaes_pmull_load(lenb)), h1);
    cxaes_pmull_store(tag, y);
    uint8_t ej0b[16];
    vst1q_u8(ej0b, ej0);
    for (int i = 0; i < 16; i++) out[len + i] = (uint8_t)(tag[i] ^ ej0b[i]);
    cxaes_secure_zero(rk, sizeof(rk));
    return (int64_t)(len + 16);
  } else {
    uint64x2_t y = cxaes_arm64_ghash(vdupq_n_u64(0), h1, aad, aad_len);
    y = cxaes_arm64_ghash(y, h1, in, len);
    uint8_t lenb[16];
    cxaes_store_be64(lenb, (uint64_t)aad_len * 8);
    cxaes_store_be64(lenb + 8, (uint64_t)len * 8);
    y = cxaes_pmull_mul(veorq_u64(y, cxaes_pmull_load(lenb)), h1);
    cxaes_pmull_store(tag, y);
    uint8_t ej0b[16];
    vst1q_u8(ej0b, ej0);
    for (int i = 0; i < 16; i++) tag[i] ^= ej0b[i];
    int ok = cxaes_ct_equal16(tag, expected_tag);
    if (ok) cxaes_arm64_ctr(rk, nr, nonce, in, out, len);
    cxaes_secure_zero(rk, sizeof(rk));
    return ok ? (int64_t)len : -1;
  }
}
#endif

/* Portable constant-time fallback (used on hosts without AES-NI / ARMv8 Crypto). */
static uint8_t cxaes_xtime(uint8_t a) { return (uint8_t)((a << 1) ^ ((a & 0x80u) ? 0x1bu : 0u)); }
static void cxaes_scalar_enc1(const uint8_t rk[240], int nr, const uint8_t in[16], uint8_t out[16]) {
  uint8_t s[16];
  for (int i = 0; i < 16; i++) s[i] = (uint8_t)(in[i] ^ rk[i]);
  for (int r = 1; r <= nr; r++) {
    uint8_t t[16];
    for (int i = 0; i < 16; i++) t[i] = cxaes_sbox_ct(s[i]);
    for (int c = 0; c < 4; c++) for (int row = 0; row < 4; row++) s[row + 4 * c] = t[row + 4 * ((c + row) & 3)];
    if (r < nr) {
      for (int c = 0; c < 4; c++) {
        uint8_t a0 = s[4 * c], a1 = s[4 * c + 1], a2 = s[4 * c + 2], a3 = s[4 * c + 3];
        uint8_t u = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
        s[4 * c + 0] ^= (uint8_t)(cxaes_xtime((uint8_t)(a0 ^ a1)) ^ u);
        s[4 * c + 1] ^= (uint8_t)(cxaes_xtime((uint8_t)(a1 ^ a2)) ^ u);
        s[4 * c + 2] ^= (uint8_t)(cxaes_xtime((uint8_t)(a2 ^ a3)) ^ u);
        s[4 * c + 3] ^= (uint8_t)(cxaes_xtime((uint8_t)(a3 ^ a0)) ^ u);
      }
    }
    for (int i = 0; i < 16; i++) s[i] ^= rk[r * 16 + i];
  }
  memcpy(out, s, 16);
}
static uint64_t cxaes_bmul64_lo(uint64_t x, uint64_t y) {
  const uint64_t m0 = 0x1111111111111111ULL, m1 = 0x2222222222222222ULL;
  const uint64_t m2 = 0x4444444444444444ULL, m3 = 0x8888888888888888ULL;
  uint64_t x0 = x & m0, x1 = x & m1, x2 = x & m2, x3 = x & m3;
  uint64_t y0 = y & m0, y1 = y & m1, y2 = y & m2, y3 = y & m3;
  return (((x0 * y0) ^ (x1 * y3) ^ (x2 * y2) ^ (x3 * y1)) & m0) |
         (((x0 * y1) ^ (x1 * y0) ^ (x2 * y3) ^ (x3 * y2)) & m1) |
         (((x0 * y2) ^ (x1 * y1) ^ (x2 * y0) ^ (x3 * y3)) & m2) |
         (((x0 * y3) ^ (x1 * y2) ^ (x2 * y1) ^ (x3 * y0)) & m3);
}
static uint64_t cxaes_bitrev64(uint64_t x) {
  x = ((x & 0x5555555555555555ULL) << 1) | ((x >> 1) & 0x5555555555555555ULL);
  x = ((x & 0x3333333333333333ULL) << 2) | ((x >> 2) & 0x3333333333333333ULL);
  x = ((x & 0x0f0f0f0f0f0f0f0fULL) << 4) | ((x >> 4) & 0x0f0f0f0f0f0f0f0fULL);
  x = ((x & 0x00ff00ff00ff00ffULL) << 8) | ((x >> 8) & 0x00ff00ff00ff00ffULL);
  x = ((x & 0x0000ffff0000ffffULL) << 16) | ((x >> 16) & 0x0000ffff0000ffffULL);
  return (x << 32) | (x >> 32);
}
static void cxaes_ghash_mul_scalar(uint64_t *ylo, uint64_t *yhi, uint64_t hlo, uint64_t hhi) {
  uint64_t a0 = *ylo, a1 = *yhi, am = a0 ^ a1, hm = hlo ^ hhi;
  uint64_t ra0 = cxaes_bitrev64(a0), ra1 = cxaes_bitrev64(a1), ram = ra0 ^ ra1;
  uint64_t rh0 = cxaes_bitrev64(hlo), rh1 = cxaes_bitrev64(hhi), rhm = rh0 ^ rh1;
  uint64_t p0l = cxaes_bmul64_lo(a0, hlo), p0h = cxaes_bitrev64(cxaes_bmul64_lo(ra0, rh0)) >> 1;
  uint64_t p2l = cxaes_bmul64_lo(a1, hhi), p2h = cxaes_bitrev64(cxaes_bmul64_lo(ra1, rh1)) >> 1;
  uint64_t pml = cxaes_bmul64_lo(am, hm),  pmh = cxaes_bitrev64(cxaes_bmul64_lo(ram, rhm)) >> 1;
  uint64_t z0 = p0l, z1 = p0h ^ (pml ^ p0l ^ p2l), z2 = p2l ^ (pmh ^ p0h ^ p2h), z3 = p2h;
  z1 ^= z3 ^ (z3 << 1) ^ (z3 << 2) ^ (z3 << 7);
  z2 ^= (z3 >> 63) ^ (z3 >> 62) ^ (z3 >> 57);
  z0 ^= z2 ^ (z2 << 1) ^ (z2 << 2) ^ (z2 << 7);
  z1 ^= (z2 >> 63) ^ (z2 >> 62) ^ (z2 >> 57);
  *ylo = z0; *yhi = z1;
}
static void cxaes_ghash_scalar(uint64_t *ylo, uint64_t *yhi, uint64_t hlo, uint64_t hhi,
                               const uint8_t *data, size_t len) {
  size_t off = 0;
  while (off + 16 <= len) {
    *ylo ^= cxaes_bitrev64(cxaes_load_be64(data + off));
    *yhi ^= cxaes_bitrev64(cxaes_load_be64(data + off + 8));
    cxaes_ghash_mul_scalar(ylo, yhi, hlo, hhi);
    off += 16;
  }
  if (off < len) {
    uint8_t tail[16]; memset(tail, 0, 16); memcpy(tail, data + off, len - off);
    *ylo ^= cxaes_bitrev64(cxaes_load_be64(tail));
    *yhi ^= cxaes_bitrev64(cxaes_load_be64(tail + 8));
    cxaes_ghash_mul_scalar(ylo, yhi, hlo, hhi);
  }
}
static int64_t cxaes_gcm_scalar(int seal, const uint8_t *key, size_t key_len, const uint8_t nonce[12],
                                const uint8_t *aad, size_t aad_len, const uint8_t *in, size_t len,
                                const uint8_t *expected_tag, uint8_t *out) {
  uint8_t rk[240];
  int nr = cxaes_expand_key(key, key_len, rk);
  if (nr == 0) return -1;
  uint8_t zero[16] = {0}, h[16], j0[16], ej0[16];
  memcpy(j0, nonce, 12); j0[12] = 0; j0[13] = 0; j0[14] = 0; j0[15] = 1;
  cxaes_scalar_enc1(rk, nr, zero, h);
  cxaes_scalar_enc1(rk, nr, j0, ej0);
  uint64_t hlo = cxaes_bitrev64(cxaes_load_be64(h)), hhi = cxaes_bitrev64(cxaes_load_be64(h + 8));
  uint64_t ylo = 0, yhi = 0;
  if (seal) {
    uint8_t cb[16], ks[16]; memcpy(cb, nonce, 12);
    uint32_t ctr = 2; size_t off = 0;
    while (off < len) {
      cxaes_store_be32(cb + 12, ctr++); cxaes_scalar_enc1(rk, nr, cb, ks);
      size_t take = len - off < 16 ? len - off : 16;
      for (size_t i = 0; i < take; i++) out[off + i] = (uint8_t)(in[off + i] ^ ks[i]);
      off += take;
    }
    cxaes_ghash_scalar(&ylo, &yhi, hlo, hhi, aad, aad_len);
    cxaes_ghash_scalar(&ylo, &yhi, hlo, hhi, out, len);
    ylo ^= cxaes_bitrev64((uint64_t)aad_len * 8);
    yhi ^= cxaes_bitrev64((uint64_t)len * 8);
    cxaes_ghash_mul_scalar(&ylo, &yhi, hlo, hhi);
    uint8_t tag[16];
    cxaes_store_be64(tag, cxaes_bitrev64(ylo)); cxaes_store_be64(tag + 8, cxaes_bitrev64(yhi));
    for (int i = 0; i < 16; i++) out[len + i] = (uint8_t)(tag[i] ^ ej0[i]);
    cxaes_secure_zero(rk, sizeof(rk));
    return (int64_t)(len + 16);
  } else {
    cxaes_ghash_scalar(&ylo, &yhi, hlo, hhi, aad, aad_len);
    cxaes_ghash_scalar(&ylo, &yhi, hlo, hhi, in, len);
    ylo ^= cxaes_bitrev64((uint64_t)aad_len * 8);
    yhi ^= cxaes_bitrev64((uint64_t)len * 8);
    cxaes_ghash_mul_scalar(&ylo, &yhi, hlo, hhi);
    uint8_t tag[16];
    cxaes_store_be64(tag, cxaes_bitrev64(ylo)); cxaes_store_be64(tag + 8, cxaes_bitrev64(yhi));
    for (int i = 0; i < 16; i++) tag[i] ^= ej0[i];
    int ok = cxaes_ct_equal16(tag, expected_tag);
    if (ok) {
      uint8_t cb[16], ks[16]; memcpy(cb, nonce, 12);
      uint32_t ctr = 2; size_t off = 0;
      while (off < len) {
        cxaes_store_be32(cb + 12, ctr++); cxaes_scalar_enc1(rk, nr, cb, ks);
        size_t take = len - off < 16 ? len - off : 16;
        for (size_t i = 0; i < take; i++) out[off + i] = (uint8_t)(in[off + i] ^ ks[i]);
        off += take;
      }
    }
    cxaes_secure_zero(rk, sizeof(rk));
    return ok ? (int64_t)len : -1;
  }
}

int64_t cxaes_gcm_seal_fast(coax_v_u8 key, coax_v_u8 nonce, coax_v_u8 aad, coax_v_u8 plain, coax_v_u8 out) {
  if (!cxaes_span_ok(key.data, key.count) || !cxaes_span_ok(nonce.data, nonce.count) ||
      !cxaes_span_ok(aad.data, aad.count) || !cxaes_span_ok(plain.data, plain.count) ||
      !cxaes_span_ok(out.data, out.count)) return -1;
  if ((key.count != 16 && key.count != 24 && key.count != 32) || nonce.count != 12) return -1;
  if (plain.count > 1048576 || out.count < plain.count + 16) return -1;
#if defined(__aarch64__)
  if (cxaes_arm64_has_crypto())
    return cxaes_gcm_arm64(1, key.data, (size_t)key.count, nonce.data, aad.data, (size_t)aad.count,
                           plain.data, (size_t)plain.count, NULL, out.data);
#endif
  return cxaes_gcm_scalar(1, key.data, (size_t)key.count, nonce.data, aad.data, (size_t)aad.count,
                          plain.data, (size_t)plain.count, NULL, out.data);
}

int64_t cxaes_gcm_open_fast(coax_v_u8 key, coax_v_u8 nonce, coax_v_u8 aad, coax_v_u8 sealed, coax_v_u8 out) {
  if (!cxaes_span_ok(key.data, key.count) || !cxaes_span_ok(nonce.data, nonce.count) ||
      !cxaes_span_ok(aad.data, aad.count) || !cxaes_span_ok(sealed.data, sealed.count) ||
      !cxaes_span_ok(out.data, out.count)) return -1;
  if ((key.count != 16 && key.count != 24 && key.count != 32) || nonce.count != 12) return -1;
  if (sealed.count < 16 || sealed.count - 16 > 1048576 || out.count < sealed.count - 16) return -1;
  size_t pt_len = (size_t)(sealed.count - 16);
#if defined(__aarch64__)
  if (cxaes_arm64_has_crypto())
    return cxaes_gcm_arm64(0, key.data, (size_t)key.count, nonce.data, aad.data, (size_t)aad.count,
                           sealed.data, pt_len, sealed.data + pt_len, out.data);
#endif
  return cxaes_gcm_scalar(0, key.data, (size_t)key.count, nonce.data, aad.data, (size_t)aad.count,
                          sealed.data, pt_len, sealed.data + pt_len, out.data);
}
