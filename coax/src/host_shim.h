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
  CXHOST_ARGV_MAX = 64,
  CXHOST_POLL_MAX = 4096
};

// Direct C11 buffer & OS primitives used by native host bridges and slot adapters.
uint64_t cxhost_clock_monotonic(void);
int64_t  cxhost_read_path(const char *path, uint8_t *out_buf, int64_t cap);
int32_t  cxhost_write_rename_atomic_path(const char *dest_path, const char *tmp_path,
                                         const uint8_t *data, int64_t byte_len);
int32_t  cxhost_flock_fd(int32_t fd, int32_t exclusive, int32_t nonblocking, int32_t unlock);
int32_t  cxhost_spawn_argv(char *const argv[], int32_t timeout_ms);

// Build-worker pool & resident daemon OS primitives (jobs.coax / serve.coax).
uint64_t cxhost_available_cores(void);
uint64_t cxhost_performance_cores(void);
uint64_t cxhost_loadavg_milli(void);
void     cxhost_die_with_parent(int32_t parent_pid);
int32_t  cxhost_mkdir_p(const char *path, int32_t mode);
int32_t  cxhost_dir_usable(const char *path);
int32_t  cxhost_dir_nonempty(const char *path);
int32_t  cxhost_token_try_lock(const char *path, const uint8_t *line, int64_t len);
int64_t  cxhost_token_read_locked(const char *path, uint8_t *out, int64_t cap);
int32_t  cxhost_stat_file(const char *path, uint64_t *dev, uint64_t *ino, uint64_t *size,
                          int64_t *mtime_ns, int64_t *ctime_ns);

int32_t  cxhost_unix_path_cap(void);
int32_t  cxhost_write_all(int32_t fd, const uint8_t *data, int64_t count);
int32_t  cxhost_read_all(int32_t fd, uint8_t *data, int64_t count);
int32_t  cxhost_unix_listen(const char *sock_path);
int32_t  cxhost_unix_connect(const char *sock_path);
int32_t  cxhost_unix_accept(int32_t listener_fd, int32_t rcv_timeout_sec);
int32_t  cxhost_set_sock_timeout(int32_t fd, int32_t is_send, int32_t sec);
int32_t  cxhost_send_head(int32_t fd, const uint8_t *head16, int32_t pass_stdio);
int32_t  cxhost_recv_head(int32_t fd, uint8_t *head16, int32_t streams_out[3]);
int32_t  cxhost_report_pair(int32_t pair_out[2]);
int64_t  cxhost_recv_nonblock(int32_t fd, uint8_t *buf, int64_t cap);
int32_t  cxhost_peek_state(int32_t fd);
int32_t  cxhost_poll_in(const int32_t *fds, uint8_t *ready_out, int32_t count, int32_t timeout_ms);
int32_t  cxhost_spawn_daemon(const char *exe, const char *dir);
int32_t  cxhost_log_line(int32_t log_fd, const char *msg);
int32_t  cxhost_resident_signals_init(void);
void     cxhost_resident_signals_close_child(void);
int32_t  cxhost_resident_wake_drain(void);
int32_t  cxhost_reap_any(int32_t *exited_out, int32_t *code_out, int32_t *signaled_out, int32_t *sig_out);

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
