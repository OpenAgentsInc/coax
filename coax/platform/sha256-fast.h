#ifndef COAX_SHA256_FAST_H
#define COAX_SHA256_FAST_H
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
/* Hardware-accelerated SHA-256 (coax/lib/crypto/sha256_fast.coax),
   differentially verified against #authority coax/lib/crypto/sha256-kernel.coax:
   - macOS (__APPLE__): CommonCrypto CC_SHA256 (Apple Silicon hardware SHA2).
   - Linux aarch64: runtime AT_HWCAP HWCAP_SHA2 -> ARMv8 Crypto intrinsics, scalar fallback.
   - x86_64 (Linux/Windows): runtime CPUID SHA-NI + SSE4.1 + SSSE3 -> _mm_sha256rnds2_epu32, scalar fallback.
   cxsha256_fast: returns 0 on success, -1 on invalid spans / out32.count < 32.
   cxsha256_blocks_16k: hashes N contiguous 16,384-byte BEP 52 blocks + optional
   tail block into out_hashes (32 bytes per block), returning block count >= 0 or -1. */
#define CXSHA256_BLOCK_16K (16384)

int64_t cxsha256_fast(coax_v_u8 data, coax_v_u8 out32);
int64_t cxsha256_blocks_16k(coax_v_u8 data, coax_v_u8 out_hashes);

/* Direct C entry points used by differential / multi-backend test harnesses. */
void cxsha256_hash_scalar(const uint8_t *data, size_t len, uint8_t out32[32]);
#if defined(__aarch64__)
void cxsha256_hash_arm64_crypto(const uint8_t *data, size_t len, uint8_t out32[32]);
#endif
#if defined(__x86_64__) || defined(_M_X64)
void cxsha256_hash_x86_auto(const uint8_t *data, size_t len, uint8_t out32[32]);
#endif
#ifdef __cplusplus
}
#endif
#endif
