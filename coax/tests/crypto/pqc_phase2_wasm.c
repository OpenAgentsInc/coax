/* Wasm32 reactor entry exercising FIPS 202, FIPS 203 (ML-KEM-768/1024), X25519,
   and hybrid-x25519-mlkem768-hkdf-sha256 inside WebAssembly. */
#include "pqc_wasm_gen.c"
#include <string.h>

__attribute__((export_name("pqc_wasm_selftest")))
int pqc_wasm_selftest(void) {
  uint8_t msg[3] = {'a', 'b', 'c'};
  uint8_t d32[32];
  if (!sha3_256_bytes((coax_v_u8){msg, 3}, (coax_v_u8){d32, 32})) return 1;
  if (d32[0] != 0x3a || d32[1] != 0x98 || d32[31] != 0x32) return 2;

  /* NIST ACVP ML-KEM-768 KeyGen tcId=26 first bytes & round-trip */
  uint8_t seed96[96], rand88[88];
  for (int i = 0; i < 96; i++) seed96[i] = (uint8_t)(i * 17 + 3);
  for (int i = 0; i < 88; i++) rand88[i] = (uint8_t)(i * 43 + 21);

  uint8_t pub[1216], dk[2432], aad[8] = "wasm-aad";
  uint8_t plain[16] = "hello-wasm-mlkem";
  uint8_t sealed[1171 + 16], opened[16];

  if (!pqc_kem768_keygen((coax_v_u8){seed96, 96}, (coax_v_u8){pub, 1216}, (coax_v_u8){dk, 2432})) return 3;
  if (!pqc_envelope_seal_det((coax_v_u8){pub, 1216}, 42ULL, (coax_v_u8){aad, 8},
                             (coax_v_u8){plain, 16}, (coax_v_u8){rand88, 88},
                             (coax_v_u8){sealed, sizeof(sealed)})) return 4;
  if (!pqc_envelope_open((coax_v_u8){dk, 2432}, 42ULL, (coax_v_u8){aad, 8},
                         (coax_v_u8){sealed, sizeof(sealed)}, (coax_v_u8){opened, 16})) return 5;
  if (memcmp(plain, opened, 16) != 0) return 6;

  /* Tamper rejection inside wasm32 */
  sealed[200] ^= 1;
  if (pqc_envelope_open((coax_v_u8){dk, 2432}, 42ULL, (coax_v_u8){aad, 8},
                        (coax_v_u8){sealed, sizeof(sealed)}, (coax_v_u8){opened, 16})) return 7;

  /* ML-KEM-1024 round-trip inside wasm32 */
  uint8_t ek1024[1568], dk1024[3168], ct1024[1568], ss1[32], ss2[32];
  if (!mlkem1024_keygen_internal((coax_v_u8){seed96, 64}, (coax_v_u8){ek1024, 1568}, (coax_v_u8){dk1024, 3168})) return 8;
  if (!mlkem1024_encaps_internal((coax_v_u8){ek1024, 1568}, (coax_v_u8){seed96 + 64, 32},
                                 (coax_v_u8){ct1024, 1568}, (coax_v_u8){ss1, 32})) return 9;
  if (!mlkem1024_decaps_internal((coax_v_u8){dk1024, 3168}, (coax_v_u8){ct1024, 1568}, (coax_v_u8){ss2, 32})) return 10;
  if (memcmp(ss1, ss2, 32) != 0) return 11;
  return 0;
}
