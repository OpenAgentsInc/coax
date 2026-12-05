/* Native C11 (ASan/UBSan + -O3) end-to-end driver & empirical verification benchmark
   for the Coax Post-Quantum Bitcoin stack (SHRINCS, SLH-DSA-128s, ML-DSA-44, BIP-360 P2MR). */
#include <stdbool.h>
#include "pq_bitcoin_e2e.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double now_us(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec * 1e-3;
}

static coax_v_u8 v_u8(uint8_t *p, size_t n) {
  coax_v_u8 v = { p, (int64_t)n };
  return v;
}

int main(void) {
  int64_t rc = pq_e2e_selftest();
  if (rc != 0) {
    fprintf(stderr, "FAIL pq_e2e_selftest rc=%lld\n", (long long)rc);
    return 1;
  }
  printf("PASS pq_e2e_selftest (BIP-39 -> SHRINCS stateful/stateless + SLH-DSA-128s + ML-DSA-44 + BIP-360 P2MR + Hybrid BIP-324)\n");

  /* Empirical verification & signing latency benchmark for validation-weight calibration */
  coax_t_SlhDsaWork *slh_mem = calloc(1, sizeof(coax_t_SlhDsaWork));
  coax_t_MlDsaWork *ml_mem = calloc(1, sizeof(coax_t_MlDsaWork));
  assert(slh_mem && ml_mem);
  coax_v_t_SlhDsaWork slh_ws = { slh_mem, 1 };
  coax_v_t_MlDsaWork ml_ws = { ml_mem, 1 };

  uint8_t seed48[48], msg32[32], ctx22[22] = "BIP360-PQ-Tapscript-v1";
  for (int i = 0; i < 48; i++) seed48[i] = (uint8_t)(i * 7 + 3);
  for (int i = 0; i < 32; i++) msg32[i] = (uint8_t)(i * 11 + 5);

  /* 1. Schnorr BIP-340 verify baseline */
  uint8_t secp_sk[32], schnorr_pk[32], schnorr_sig[64];
  for (int i = 0; i < 32; i++) secp_sk[i] = (uint8_t)(i + 1);
  assert(pq_bench_schnorr_sign(v_u8(secp_sk, 32), v_u8(msg32, 32), v_u8(schnorr_pk, 32), v_u8(schnorr_sig, 64)));
  assert(pq_bench_schnorr_verify(v_u8(msg32, 32), v_u8(schnorr_pk, 32), v_u8(schnorr_sig, 64)));

  int N_FAST = 200;
  double t0 = now_us();
  for (int i = 0; i < N_FAST; i++) {
    assert(pq_bench_schnorr_verify(v_u8(msg32, 32), v_u8(schnorr_pk, 32), v_u8(schnorr_sig, 64)));
  }
  double us_schnorr_ver = (now_us() - t0) / N_FAST;

  /* 2. SHRINCS stateful (659 B) & stateless (4,321 B) */
  uint8_t shr_pk[32], shr_sk[80], shr_sf[659], shr_sl[4321];
  coax_t_ShrincsState st_mem = {0};
  coax_v_t_ShrincsState st = { &st_mem, 1 };
  assert(shrincs_keygen(slh_ws, v_u8(seed48, 48), v_u8(shr_pk, 32), v_u8(shr_sk, 80)));
  assert(shrincs_state_init_fresh(st));

  t0 = now_us();
  assert(shrincs_sign_stateful(slh_ws, st, v_u8(shr_sk, 80), v_u8(msg32, 32), v_u8(ctx22, 22), v_u8(shr_sf, 659)));
  double us_shr_sf_sign = now_us() - t0;

  t0 = now_us();
  for (int i = 0; i < N_FAST; i++) {
    assert(shrincs_verify(slh_ws, v_u8(shr_pk, 32), v_u8(msg32, 32), v_u8(ctx22, 22), v_u8(shr_sf, 659)));
  }
  double us_shr_sf_ver = (now_us() - t0) / N_FAST;

  t0 = now_us();
  assert(shrincs_sign_stateless(slh_ws, v_u8(shr_sk, 80), v_u8(msg32, 32), v_u8(ctx22, 22), v_u8(shr_sl, 4321)));
  double us_shr_sl_sign = now_us() - t0;

  t0 = now_us();
  for (int i = 0; i < N_FAST; i++) {
    assert(shrincs_verify(slh_ws, v_u8(shr_pk, 32), v_u8(msg32, 32), v_u8(ctx22, 22), v_u8(shr_sl, 4321)));
  }
  double us_shr_sl_ver = (now_us() - t0) / N_FAST;

  /* 3. NIST FIPS 205 SLH-DSA-SHA2-128s (7,856 B) */
  uint8_t slh_pk[32], slh_sk[64], slh_sig[7856];
  assert(slh_keygen(0, slh_ws, v_u8(seed48, 48), v_u8(slh_pk, 32), v_u8(slh_sk, 64)));
  t0 = now_us();
  assert(slh_sign_det(0, slh_ws, v_u8(slh_sk, 64), v_u8(msg32, 32), v_u8(ctx22, 22), v_u8(slh_sig, 7856)));
  double us_slh128s_sign = now_us() - t0;

  t0 = now_us();
  for (int i = 0; i < N_FAST; i++) {
    assert(slh_verify(0, slh_ws, v_u8(slh_pk, 32), v_u8(msg32, 32), v_u8(ctx22, 22), v_u8(slh_sig, 7856)));
  }
  double us_slh128s_ver = (now_us() - t0) / N_FAST;

  /* 4. NIST FIPS 204 ML-DSA-44 (2,420 B) */
  uint8_t ml_pk[1312], ml_sk[2560], ml_sig[2420];
  assert(mldsa44_keygen(ml_ws, v_u8(seed48, 32), v_u8(ml_pk, 1312), v_u8(ml_sk, 2560)));
  t0 = now_us();
  assert(mldsa44_sign_det(ml_ws, v_u8(ml_sk, 2560), v_u8(msg32, 32), v_u8(ctx22, 22), v_u8(ml_sig, 2420)));
  double us_ml44_sign = now_us() - t0;

  t0 = now_us();
  for (int i = 0; i < N_FAST; i++) {
    assert(mldsa44_verify(ml_ws, v_u8(ml_pk, 1312), v_u8(msg32, 32), v_u8(ctx22, 22), v_u8(ml_sig, 2420)));
  }
  double us_ml44_ver = (now_us() - t0) / N_FAST;

  printf("BENCHMARK_US schnorr_ver=%.2f shrincs_sf_sign=%.1f shrincs_sf_ver=%.2f shrincs_sl_sign=%.1f shrincs_sl_ver=%.2f slh128s_sign=%.1f slh128s_ver=%.2f mldsa44_sign=%.1f mldsa44_ver=%.2f\n",
         us_schnorr_ver, us_shr_sf_sign, us_shr_sf_ver, us_shr_sl_sign, us_shr_sl_ver,
         us_slh128s_sign, us_slh128s_ver, us_ml44_sign, us_ml44_ver);

  free(slh_mem);
  free(ml_mem);
  return 0;
}
