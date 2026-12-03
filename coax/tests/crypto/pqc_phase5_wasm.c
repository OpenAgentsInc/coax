/* Wasm32 reactor selftest for FIPS 205 SLH-DSA resumable stepping & verification (OpenAgentsInc/coax#3). */
#include <stdbool.h>
#include "slh_wasm_gen.c"

static coax_t_SlhDsaWork g_ws;
static uint8_t g_pk[32];
static uint8_t g_sk[64];
static uint8_t g_sig[7856];

__attribute__((export_name("slh_wasm_selftest")))
int slh_wasm_selftest(void) {
  uint8_t seed[48];
  for (int i = 0; i < 48; i++) seed[i] = (uint8_t)(i * 7 + 11);
  uint8_t msg[8] = { 'w', 'a', 's', 'm', '-', 's', 'l', 'h' };
  uint8_t ctx[4] = { 'r', 'o', 'o', 't' };
  uint8_t dummy = 0;

  coax_v_t_SlhDsaWork ws = { &g_ws, 1 };
  coax_v_u8 sv = { seed, 48 };
  coax_v_u8 pkv = { g_pk, 32 };
  coax_v_u8 skv = { g_sk, 64 };
  coax_v_u8 mv = { msg, 8 };
  coax_v_u8 cv = { ctx, 4 };
  coax_v_u8 empty = { &dummy, 0 };
  coax_v_u8 sigv = { g_sig, 7856 };

  if (!slh_keygen(1, ws, sv, pkv, skv)) return 1;
  if (!slh_sign_init(1, ws, skv, mv, cv, false, empty, sigv)) return 2;
  int steps = 0;
  for (;;) {
    int64_t rc = slh_sign_step(ws, sigv);
    steps++;
    if (rc == 0) break;
    if (rc != 1 || steps > 32) return 3;
  }
  if (steps != 21) return 4;
  if (!slh_verify(1, ws, pkv, mv, cv, sigv)) return 5;
  g_sig[123] ^= 1;
  if (slh_verify(1, ws, pkv, mv, cv, sigv)) return 6;
  return 0;
}
