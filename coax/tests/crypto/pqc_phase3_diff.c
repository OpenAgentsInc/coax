/* Differential & negative verification of Coax FIPS 204 (ML-DSA-65 and ML-DSA-87)
   against OpenSSL 3.5+/4.x under ASan/UBSan (OpenAgentsInc/coax#2). */
#include "ml_dsa.h"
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

static void check_mldsa_alg(const char *alg_name, size_t pk_len, size_t sk_len, size_t sig_len, int rounds) {
  int is65 = strcmp(alg_name, "ML-DSA-65") == 0;
  coax_t_MlDsaWork *ws_mem = calloc(1, sizeof(coax_t_MlDsaWork));
  assert(ws_mem != NULL);
  coax_v_t_MlDsaWork ws = { ws_mem, 1 };

  uint8_t seed[32], rnd[32], msg[512], ctx[64];
  uint8_t *pk = malloc(pk_len), *sk = malloc(sk_len), *sig = malloc(sig_len);
  uint8_t *ossl_pk = malloc(pk_len), *ossl_sk = malloc(sk_len), *ossl_sig = malloc(sig_len);
  assert(pk && sk && sig && ossl_pk && ossl_sk && ossl_sig);

  for (int r = 0; r < rounds; r++) {
    assert(RAND_bytes(seed, sizeof(seed)) == 1);
    assert(RAND_bytes(rnd, sizeof(rnd)) == 1);
    size_t mlen = (size_t)((r * 37) % sizeof(msg));
    size_t clen = (size_t)(r % 33);
    if (mlen > 0) assert(RAND_bytes(msg, (int)mlen) == 1);
    if (clen > 0) assert(RAND_bytes(ctx, (int)clen) == 1);

    /* 1. Seed KeyGen parity: Coax vs OpenSSL 4.x */
    if (is65) assert(mldsa65_keygen(ws, view(seed, 32), view(pk, pk_len), view(sk, sk_len)));
    else assert(mldsa87_keygen(ws, view(seed, 32), view(pk, pk_len), view(sk, sk_len)));

    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_name(NULL, alg_name, NULL);
    assert(kctx && EVP_PKEY_keygen_init(kctx) == 1);
    OSSL_PARAM kparams[2];
    kparams[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED, seed, sizeof(seed));
    kparams[1] = OSSL_PARAM_construct_end();
    assert(EVP_PKEY_CTX_set_params(kctx, kparams) == 1);
    EVP_PKEY *pkey = NULL;
    assert(EVP_PKEY_keygen(kctx, &pkey) == 1);
    EVP_PKEY_CTX_free(kctx);

    size_t got_pk = pk_len, got_sk = sk_len;
    assert(EVP_PKEY_get_raw_public_key(pkey, ossl_pk, &got_pk) == 1 && got_pk == pk_len);
    assert(EVP_PKEY_get_raw_private_key(pkey, ossl_sk, &got_sk) == 1 && got_sk == sk_len);
    assert(memcmp(pk, ossl_pk, pk_len) == 0);
    assert(memcmp(sk, ossl_sk, sk_len) == 0);

    /* 2. Deterministic Sign parity (with context string!) + cross-Verify */
    if (is65) assert(mldsa65_sign_det(ws, view(sk, sk_len), view(msg, mlen), view(ctx, clen), view(sig, sig_len)));
    else assert(mldsa87_sign_det(ws, view(sk, sk_len), view(msg, mlen), view(ctx, clen), view(sig, sig_len)));

    EVP_SIGNATURE *sig_alg = EVP_SIGNATURE_fetch(NULL, alg_name, NULL);
    assert(sig_alg != NULL);
    int det_one = 1;
    OSSL_PARAM sparams[3];
    sparams[0] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &det_one);
    sparams[1] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, ctx, clen);
    sparams[2] = OSSL_PARAM_construct_end();

    EVP_PKEY_CTX *sctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    size_t out_sig_len = sig_len;
    assert(sctx && EVP_PKEY_sign_message_init(sctx, sig_alg, sparams) == 1);
    assert(EVP_PKEY_sign(sctx, ossl_sig, &out_sig_len, msg, mlen) == 1 && out_sig_len == sig_len);
    EVP_PKEY_CTX_free(sctx);
    assert(memcmp(sig, ossl_sig, sig_len) == 0);

    /* 3. Hedged Sign in Coax -> Verify in OpenSSL 4.x! */
    if (is65) assert(mldsa65_sign_hedged(ws, view(sk, sk_len), view(msg, mlen), view(ctx, clen), view(rnd, 32), view(sig, sig_len)));
    else assert(mldsa87_sign_hedged(ws, view(sk, sk_len), view(msg, mlen), view(ctx, clen), view(rnd, 32), view(sig, sig_len)));

    OSSL_PARAM vparams[2];
    vparams[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, ctx, clen);
    vparams[1] = OSSL_PARAM_construct_end();
    EVP_PKEY_CTX *vctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    assert(vctx && EVP_PKEY_verify_message_init(vctx, sig_alg, vparams) == 1);
    assert(EVP_PKEY_verify(vctx, sig, sig_len, msg, mlen) == 1);

    /* 4. Hedged Sign in OpenSSL 4.x -> Verify in Coax (+ bit-flip rejection)! */
    EVP_PKEY_CTX *hsctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    assert(hsctx && EVP_PKEY_sign_message_init(hsctx, sig_alg, vparams) == 1);
    out_sig_len = sig_len;
    assert(EVP_PKEY_sign(hsctx, ossl_sig, &out_sig_len, msg, mlen) == 1);
    EVP_PKEY_CTX_free(hsctx);

    if (is65) assert(mldsa65_verify(ws, view(pk, pk_len), view(msg, mlen), view(ctx, clen), view(ossl_sig, sig_len)));
    else assert(mldsa87_verify(ws, view(pk, pk_len), view(msg, mlen), view(ctx, clen), view(ossl_sig, sig_len)));

    ossl_sig[r % sig_len] ^= 0x01;
    if (is65) assert(!mldsa65_verify(ws, view(pk, pk_len), view(msg, mlen), view(ctx, clen), view(ossl_sig, sig_len)));
    else assert(!mldsa87_verify(ws, view(pk, pk_len), view(msg, mlen), view(ctx, clen), view(ossl_sig, sig_len)));

    EVP_PKEY_CTX_free(vctx);
    EVP_SIGNATURE_free(sig_alg);
    EVP_PKEY_free(pkey);
  }

  free(pk); free(sk); free(sig); free(ossl_pk); free(ossl_sk); free(ossl_sig); free(ws_mem);
  printf("PASS %s: %d randomized KeyGen/DetSign/HedgedSign/Verify/Context OpenSSL 4.x cross-checks\n", alg_name, rounds);
}

int main(void) {
  check_mldsa_alg("ML-DSA-65", 1952, 4032, 3309, 120);
  check_mldsa_alg("ML-DSA-87", 2592, 4896, 4627, 120);
  puts("ALL FIPS 204 ML-DSA-65/87 OPENSSL 4.x DIFFERENTIAL CHECKS PASSED");
  return 0;
}
