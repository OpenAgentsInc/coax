// Firm reason: 6 (C header for #foreign hardware AES-GCM ISA bridge in aes-gcm-fast.c).
#ifndef COAX_AES_GCM_FAST_H
#define COAX_AES_GCM_FAST_H
#include <stddef.h>
#include <stdint.h>
#ifdef COAX_coax_v_u8_DEFINED
#ifndef COAX_SCHEMA_coax_v_u8_31343a636f61782d632d747970652d7631343a76696577393a636f61785f765f7538323a3136313a38373a75696e74385f74
#error "incompatible Coax C type coax_v_u8"
#endif
#else
#define COAX_coax_v_u8_DEFINED
#define COAX_SCHEMA_coax_v_u8_31343a636f61782d632d747970652d7631343a76696577393a636f61785f765f7538323a3136313a38373a75696e74385f74
typedef struct {uint8_t *data;int64_t count;} coax_v_u8;
#endif
#ifdef __cplusplus
extern "C" {
#endif
/* Hardware-accelerated AES-128/192/256-GCM (coax/lib/crypto/aes_gcm_fast.coax),
   differentially verified against #authority aes_gcm.coax / aes_modes.coax:
   - ARMv8 aarch64 (macOS Apple Silicon / Linux HWCAP_AES + HWCAP_PMULL):
     4-block interleaved FEAT_AES + 4-way Karatsuba FEAT_PMULL GHASH.
   - x86_64: runtime CPUID AES-NI + PCLMULQDQ + SSSE3.
   - Portable constant-time fallback on platforms without crypto extensions.
   cxaes_gcm_seal_fast: returns plain.count + 16 on success, -1 on refusal.
   cxaes_gcm_open_fast: returns sealed.count - 16 on success, -1 on auth/size failure. */
int64_t cxaes_gcm_seal_fast(coax_v_u8 key, coax_v_u8 nonce, coax_v_u8 aad, coax_v_u8 plain, coax_v_u8 out);
int64_t cxaes_gcm_open_fast(coax_v_u8 key, coax_v_u8 nonce, coax_v_u8 aad, coax_v_u8 sealed, coax_v_u8 out);
#ifdef __cplusplus
}
#endif
#endif
