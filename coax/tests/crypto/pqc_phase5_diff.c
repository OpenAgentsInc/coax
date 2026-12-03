/* Differential & negative verification of Coax FIPS 205 SLH-DSA
   (SLH-DSA-SHA2-128s, SLH-DSA-SHAKE-128s, SLH-DSA-SHA2-256s, SLH-DSA-SHAKE-256s)
   against OpenSSL 3.5+/4.x under ASan/UBSan (OpenAgentsInc/coax#3). */
#include <stdbool.h>
#include "slh_dsa.h"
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

static void check_slh_alg(
    const char *alg_name, int64_t alg_id, size_t n_bytes, size_t pk_len, size_t sk_len, size_t sig_len, int rounds) {
  coax_t_SlhDsaWork *ws_mem = calloc(1, sizeof(coax_t_SlhDsaWork));
  assert(ws_mem != NULL);
  coax_v_t_SlhDsaWork ws = { ws_mem, 1 };

  size_t seed_len = 3 * n_bytes;
  uint8_t seed[96], rnd[32], msg[256], ctx[32];
  uint8_t *pk = malloc(pk_len), *sk = malloc(sk_len), *sig = malloc(sig_len);
  uint8_t *ossl_pk = malloc(pk_len), *ossl_sk = malloc(sk_len), *ossl_sig = malloc(sig_len);
  assert(pk && sk && sig && ossl_pk && ossl_sk && ossl_sig);

  for (int r = 0; r < rounds; r++) {
    assert(RAND_bytes(seed, (int)seed_len) == 1);
    assert(RAND_bytes(rnd, (int)n_bytes) == 1);
    size_t mlen = (size_t)((r * 53) % sizeof(msg));
    size_t clen = (size_t)(r % 17);
    if (mlen > 0) assert(RAND_bytes(msg, (int)mlen) == 1);
    if (clen > 0) assert(RAND_bytes(ctx, (int)clen) == 1);

    /* 1. Seed KeyGen parity: Coax vs OpenSSL 4.x */
    assert(slh_keygen(alg_id, ws, view(seed, seed_len), view(pk, pk_len), view(sk, sk_len)));

    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_name(NULL, alg_name, NULL);
    assert(kctx && EVP_PKEY_keygen_init(kctx) == 1);
    OSSL_PARAM kparams[2];
    kparams[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_SLH_DSA_SEED, seed, seed_len);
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

    /* 2. Deterministic Sign parity (byte-for-byte identical!) + cross-Verify */
    assert(slh_sign_det(alg_id, ws, view(sk, sk_len), view(msg, mlen), view(ctx, clen), view(sig, sig_len)));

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

    /* 3. Hedged Sign in Coax -> Verify in OpenSSL 4.x */
    assert(slh_sign_hedged(alg_id, ws, view(sk, sk_len), view(msg, mlen), view(ctx, clen), view(rnd, n_bytes), view(sig, sig_len)));
    OSSL_PARAM vparams[2];
    vparams[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, ctx, clen);
    vparams[1] = OSSL_PARAM_construct_end();
    EVP_PKEY_CTX *vctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    assert(vctx && EVP_PKEY_verify_message_init(vctx, sig_alg, vparams) == 1);
    assert(EVP_PKEY_verify(vctx, sig, sig_len, msg, mlen) == 1);
    EVP_PKEY_CTX_free(vctx);

    /* 4. Hedged Sign in OpenSSL 4.x -> Verify in Coax (+ bit-flip rejection) */
    EVP_PKEY_CTX *hsctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    assert(hsctx && EVP_PKEY_sign_message_init(hsctx, sig_alg, vparams) == 1);
    out_sig_len = sig_len;
    assert(EVP_PKEY_sign(hsctx, ossl_sig, &out_sig_len, msg, mlen) == 1 && out_sig_len == sig_len);
    EVP_PKEY_CTX_free(hsctx);
    assert(slh_verify(alg_id, ws, view(pk, pk_len), view(msg, mlen), view(ctx, clen), view(ossl_sig, sig_len)));
    ossl_sig[sig_len / 2] ^= 0x01;
    assert(!slh_verify(alg_id, ws, view(pk, pk_len), view(msg, mlen), view(ctx, clen), view(ossl_sig, sig_len)));

    EVP_SIGNATURE_free(sig_alg);
    EVP_PKEY_free(pkey);
  }

  free(pk); free(sk); free(sig);
  free(ossl_pk); free(ossl_sk); free(ossl_sig);
  free(ws_mem);
}

int main(void) {
  check_slh_alg("SLH-DSA-SHA2-128s", 0, 16, 32, 64, 7856, 2);
  check_slh_alg("SLH-DSA-SHAKE-128s", 1, 16, 32, 64, 7856, 2);
  check_slh_alg("SLH-DSA-SHA2-256s", 2, 32, 64, 128, 29792, 1);
  check_slh_alg("SLH-DSA-SHAKE-256s", 3, 32, 64, 128, 29792, 1);
  check_slh_alg("SLH-DSA-SHA2-128f", 4, 16, 32, 64, 17088, 2);
  check_slh_alg("SLH-DSA-SHAKE-128f", 5, 16, 32, 64, 17088, 2);
  printf("PASS OpenSSL 4.x ASan/UBSan differential FIPS 205 SLH-DSA (SHA2-128s/f, SHAKE-128s/f, SHA2-256s, SHAKE-256s)\n");
  return 0;
}
