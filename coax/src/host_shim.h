// Minimal C11 OS host shim for Coax self-hosting (R25, #34).
// Pure C11 (-std=c11, zero C++ STL), audited by coax/lib/compiler/host-shim.coax
// under coax.trust.v1 and coax.stack.v1.
#ifndef COAX_HOST_SHIM_H
#define COAX_HOST_SHIM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
  CXHOST_SLOTS    = 4,
  CXHOST_PATH_MAX = 4096,
  CXHOST_ARGV_MAX = 64
};

// Direct C11 buffer primitives used by both native host bridges and slot adapters.
uint64_t cxhost_clock_monotonic(void);
int64_t  cxhost_read_path(const char *path, uint8_t *out_buf, int64_t cap);
int32_t  cxhost_write_rename_atomic_path(const char *dest_path, const char *tmp_path,
                                         const uint8_t *data, int64_t byte_len);
int32_t  cxhost_flock_fd(int32_t fd, int32_t exclusive, int32_t nonblocking, int32_t unlock);
int32_t  cxhost_spawn_argv(char *const argv[], int32_t timeout_ms);

// Slot configuration + Coax #foreign ABI entrypoints (matching host-shim.coax).
int32_t  cxhost_bind_slot(int32_t slot, const char *path, uint8_t *buf, int64_t cap);
int32_t  cxhost_bind_argv(int32_t slot, char *const argv[]);
int64_t  cxhost_read_file(int32_t slot, int64_t cap);
int32_t  cxhost_write_rename_atomic(int32_t dest_slot, int32_t tmp_slot, int64_t byte_len);
int32_t  cxhost_flock(int32_t slot, int32_t op);
int32_t  cxhost_spawn_cc(int32_t slot, int32_t timeout_ms);

#ifdef __cplusplus
}
#endif

#endif // COAX_HOST_SHIM_H
