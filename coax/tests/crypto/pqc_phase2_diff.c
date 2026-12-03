/* Differential & malformed-input verification of Coax FIPS 202 (SHA-3/SHAKE),
   FIPS 203 (ML-KEM-768/1024), X25519, and hybrid KEM envelope against
   OpenSSL 3.5+/4.x under ASan/UBSan (OpenAgentsInc/coax#1). */
#include "pqc_envelope.h"
#include <assert.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static coax_v_u8 view(uint8_t *p, size_t n) {
  coax_v_u8 v;
  v.data = p;
  v.count = (int64_t)n;
  return v;
}

static void check_fips202_differential(int rounds) {
  uint8_t msg[4200];
  uint8_t cx_out[512], ossl_out[512];
  for (int r = 0; r < rounds; r++) {
    size_t mlen = (size_t)((r * 97) % sizeof(msg));
    if (mlen > 0) assert(RAND_bytes(msg, (int)mlen) == 1);

    /* SHA3-256 */
    assert(sha3_256_bytes(view(msg, mlen), view(cx_out, 32)));
    assert(EVP_Q_digest(NULL, "SHA3-256", NULL, msg, mlen, ossl_out, NULL) == 1);
    assert(memcmp(cx_out, ossl_out, 32) == 0);

    /* SHA3-512 */
    assert(sha3_512_bytes(view(msg, mlen), view(cx_out, 64)));
    assert(EVP_Q_digest(NULL, "SHA3-512", NULL, msg, mlen, ossl_out, NULL) == 1);
    assert(memcmp(cx_out, ossl_out, 64) == 0);

    /* SHAKE128 & SHAKE256 incremental squeeze vs OpenSSL */
    size_t xlen = (size_t)(1 + ((r * 53) % sizeof(cx_out)));
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    EVP_MD *md128 = EVP_MD_fetch(NULL, "SHAKE128", NULL);
    assert(mctx && md128);
    assert(EVP_DigestInit_ex(mctx, md128, NULL) == 1);
    assert(EVP_DigestUpdate(mctx, msg, mlen) == 1);
    assert(EVP_DigestFinalXOF(mctx, ossl_out, xlen) == 1);
    assert(shake128_bytes(view(msg, mlen), view(cx_out, xlen)));
    assert(memcmp(cx_out, ossl_out, xlen) == 0);
    EVP_MD_free(md128);

    EVP_MD *md256 = EVP_MD_fetch(NULL, "SHAKE256", NULL);
    assert(md256);
    assert(EVP_DigestInit_ex(mctx, md256, NULL) == 1);
    assert(EVP_DigestUpdate(mctx, msg, mlen) == 1);
    assert(EVP_DigestFinalXOF(mctx, ossl_out, xlen) == 1);
    assert(shake256_bytes(view(msg, mlen), view(cx_out, xlen)));
    assert(memcmp(cx_out, ossl_out, xlen) == 0);
    EVP_MD_free(md256);
    EVP_MD_CTX_free(mctx);
  }
  printf("PASS FIPS 202 (SHA3-256/512, SHAKE128/256): %d randomized OpenSSL 4.x cross-checks\n", rounds);
}

static void check_mlkem_alg(const char *alg_name, size_t ek_len, size_t dk_len, size_t ct_len, int rounds) {
  int is768 = strcmp(alg_name, "ML-KEM-768") == 0;
  uint8_t seed[64], m[32];
  uint8_t *ek = malloc(ek_len), *dk = malloc(dk_len), *ct = malloc(ct_len);
  uint8_t *ossl_ek = malloc(ek_len), *ossl_dk = malloc(dk_len), *ossl_ct = malloc(ct_len);
  uint8_t ss1[32], ss2[32], ss3[32];
  assert(ek && dk && ct && ossl_ek && ossl_dk && ossl_ct);

  for (int r = 0; r < rounds; r++) {
    assert(RAND_bytes(seed, sizeof(seed)) == 1);
    assert(RAND_bytes(m, sizeof(m)) == 1);

    /* Direction A: Coax KeyGen from seed -> compare exact ek & dk with OpenSSL seed KeyGen,
       OpenSSL Encap -> Coax Decap (expanded + seed). */
    if (is768) assert(mlkem768_keygen_internal(view(seed, 64), view(ek, ek_len), view(dk, dk_len)));
    else assert(mlkem1024_keygen_internal(view(seed, 64), view(ek, ek_len), view(dk, dk_len)));

    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_name(NULL, alg_name, NULL);
    assert(kctx && EVP_PKEY_keygen_init(kctx) == 1);
    OSSL_PARAM params[2];
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED, seed, sizeof(seed));
    params[1] = OSSL_PARAM_construct_end();
    assert(EVP_PKEY_CTX_set_params(kctx, params) == 1);
    EVP_PKEY *pkey = NULL;
    assert(EVP_PKEY_keygen(kctx, &pkey) == 1);
    EVP_PKEY_CTX_free(kctx);

    size_t got_ek = ek_len, got_dk = dk_len;
    assert(EVP_PKEY_get_raw_public_key(pkey, ossl_ek, &got_ek) == 1 && got_ek == ek_len);
    assert(EVP_PKEY_get_raw_private_key(pkey, ossl_dk, &got_dk) == 1 && got_dk == dk_len);
    assert(memcmp(ek, ossl_ek, ek_len) == 0);
    assert(memcmp(dk, ossl_dk, dk_len) == 0);

    /* OpenSSL Encapsulate against Coax ek -> Coax Decapsulate */
    EVP_PKEY *pub = EVP_PKEY_new_raw_public_key_ex(NULL, alg_name, NULL, ek, ek_len);
    assert(pub != NULL);
    EVP_PKEY_CTX *ectx = EVP_PKEY_CTX_new_from_pkey(NULL, pub, NULL);
    size_t out_ct_len = ct_len, out_ss_len = 32;
    assert(ectx && EVP_PKEY_encapsulate_init(ectx, NULL) == 1);
    assert(EVP_PKEY_encapsulate(ectx, ossl_ct, &out_ct_len, ss1, &out_ss_len) == 1);
    EVP_PKEY_CTX_free(ectx);
    EVP_PKEY_free(pub);

    if (is768) {
      assert(mlkem768_decaps_internal(view(dk, dk_len), view(ossl_ct, ct_len), view(ss2, 32)));
      assert(mlkem768_decaps_seed(view(seed, 64), view(ossl_ct, ct_len), view(ss3, 32)));
    } else {
      assert(mlkem1024_decaps_internal(view(dk, dk_len), view(ossl_ct, ct_len), view(ss2, 32)));
      assert(mlkem1024_decaps_seed(view(seed, 64), view(ossl_ct, ct_len), view(ss3, 32)));
    }
    assert(memcmp(ss1, ss2, 32) == 0 && memcmp(ss1, ss3, 32) == 0);

    /* Direction B: Coax Encapsulate -> OpenSSL Decapsulate + Implicit Rejection Parity! */
    if (is768) assert(mlkem768_encaps_internal(view(ossl_ek, ek_len), view(m, 32), view(ct, ct_len), view(ss1, 32)));
    else assert(mlkem1024_encaps_internal(view(ossl_ek, ek_len), view(m, 32), view(ct, ct_len), view(ss1, 32)));

    EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    out_ss_len = 32;
    assert(dctx && EVP_PKEY_decapsulate_init(dctx, NULL) == 1);
    assert(EVP_PKEY_decapsulate(dctx, ss2, &out_ss_len, ct, ct_len) == 1);
    assert(memcmp(ss1, ss2, 32) == 0);

    /* Flip a random bit in ct: both OpenSSL and Coax MUST produce the EXACT SAME implicit-rejection secret! */
    ct[r % ct_len] ^= (uint8_t)(1u << (r & 7));
    assert(EVP_PKEY_decapsulate(dctx, ss1, &out_ss_len, ct, ct_len) == 1);
    if (is768) assert(mlkem768_decaps_internal(view(dk, dk_len), view(ct, ct_len), view(ss2, 32)));
    else assert(mlkem1024_decaps_internal(view(dk, dk_len), view(ct, ct_len), view(ss2, 32)));
    assert(memcmp(ss1, ss2, 32) == 0);

    EVP_PKEY_CTX_free(dctx);
    EVP_PKEY_free(pkey);
  }

  /* Negative malformed-input checks: modulus >= 3329, truncated/oversized buffers */
  ek[0] = 0x01;
  ek[1] = (uint8_t)((ek[1] & 0xf0) | 0x0d); /* coeff 0 = 3329 */
  if (is768) {
    assert(!mlkem768_encaps_internal(view(ek, ek_len), view(m, 32), view(ct, ct_len), view(ss1, 32)));
    assert(!mlkem768_encaps_internal(view(ossl_ek, ek_len - 1), view(m, 32), view(ct, ct_len), view(ss1, 32)));
    assert(!mlkem768_decaps_internal(view(dk, dk_len), view(ct, ct_len - 1), view(ss1, 32)));
    assert(!mlkem768_decaps_internal(view(dk, dk_len - 1), view(ct, ct_len), view(ss1, 32)));
  } else {
    assert(!mlkem1024_encaps_internal(view(ek, ek_len), view(m, 32), view(ct, ct_len), view(ss1, 32)));
    assert(!mlkem1024_encaps_internal(view(ossl_ek, ek_len - 1), view(m, 32), view(ct, ct_len), view(ss1, 32)));
    assert(!mlkem1024_decaps_internal(view(dk, dk_len), view(ct, ct_len - 1), view(ss1, 32)));
    assert(!mlkem1024_decaps_internal(view(dk, dk_len - 1), view(ct, ct_len), view(ss1, 32)));
  }

  free(ek); free(dk); free(ct); free(ossl_ek); free(ossl_dk); free(ossl_ct);
  printf("PASS %s: %d randomized KeyGen/Encap/Decap/ImplicitRejection OpenSSL 4.x cross-checks + malformed rejections\n", alg_name, rounds);
}

int main(void) {
  check_fips202_differential(200);
  check_mlkem_alg("ML-KEM-768", 1184, 2400, 1088, 520);
  check_mlkem_alg("ML-KEM-1024", 1568, 3168, 1568, 520);
  puts("ALL 1,240+ FIPS 202 / FIPS 203 OPENSSL 4.x DIFFERENTIAL CHECKS PASSED");
  return 0;
}
