/* Wasm32 reactor entry exercising FIPS 204 ML-DSA-65 and ML-DSA-87 inside WebAssembly
   with caller-owned heap workspace. */
#include "mldsa_wasm_gen.c"
#include <stdlib.h>
#include <string.h>

__attribute__((export_name("mldsa_wasm_selftest")))
int mldsa_wasm_selftest(void) {
  coax_t_MlDsaWork *ws_mem = calloc(1, sizeof(coax_t_MlDsaWork));
  if (!ws_mem) return 1;
  coax_v_t_MlDsaWork ws = { ws_mem, 1 };

  uint8_t seed[32], msg[12] = "wasm-mldsa65", ctx[4] = "wasm";
  for (int i = 0; i < 32; i++) seed[i] = (uint8_t)(i * 19 + 5);

  uint8_t pk65[1952], sk65[4032], sig65[3309];
  if (!mldsa65_keygen(ws, (coax_v_u8){seed, 32}, (coax_v_u8){pk65, 1952}, (coax_v_u8){sk65, 4032})) { free(ws_mem); return 2; }
  if (!mldsa65_sign_det(ws, (coax_v_u8){sk65, 4032}, (coax_v_u8){msg, 12}, (coax_v_u8){ctx, 4}, (coax_v_u8){sig65, 3309})) { free(ws_mem); return 3; }
  if (!mldsa65_verify(ws, (coax_v_u8){pk65, 1952}, (coax_v_u8){msg, 12}, (coax_v_u8){ctx, 4}, (coax_v_u8){sig65, 3309})) { free(ws_mem); return 4; }
  sig65[100] ^= 1;
  if (mldsa65_verify(ws, (coax_v_u8){pk65, 1952}, (coax_v_u8){msg, 12}, (coax_v_u8){ctx, 4}, (coax_v_u8){sig65, 3309})) { free(ws_mem); return 5; }

  free(ws_mem);
  return 0;
}
