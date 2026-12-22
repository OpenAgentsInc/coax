// Minimal C11 OS host shim for Coax self-hosting (R25, #34).
// Pure C11 (-std=c11, zero C++ STL), audited by coax/lib/compiler/host-shim.coax
// under coax.trust.v1 and coax.stack.v1.
#ifndef COAX_HOST_SHIM_H
#define COAX_HOST_SHIM_H

#include <stddef.h>
#include <stdint.h>

#ifndef COAX_coax_rv_u8_DEFINED
#define COAX_coax_rv_u8_DEFINED
typedef struct { const uint8_t *data; int64_t count; } coax_rv_u8;
#endif
#ifndef COAX_coax_v_u8_DEFINED
#define COAX_coax_v_u8_DEFINED
typedef struct { uint8_t *data; int64_t count; } coax_v_u8;
#endif
#ifndef COAX_coax_rv_s32_DEFINED
#define COAX_coax_rv_s32_DEFINED
typedef struct { const int32_t *data; int64_t count; } coax_rv_s32;
#endif
#ifndef COAX_coax_v_s32_DEFINED
#define COAX_coax_v_s32_DEFINED
typedef struct { int32_t *data; int64_t count; } coax_v_s32;
#endif
#ifndef COAX_coax_rv_s64_DEFINED
#define COAX_coax_rv_s64_DEFINED
typedef struct { const int64_t *data; int64_t count; } coax_rv_s64;
#endif
#ifndef COAX_coax_v_s64_DEFINED
#define COAX_coax_v_s64_DEFINED
typedef struct { int64_t *data; int64_t count; } coax_v_s64;
#endif
#ifndef COAX_coax_v_u64_DEFINED
#define COAX_coax_v_u64_DEFINED
typedef struct { uint64_t *data; int64_t count; } coax_v_u64;
#endif

#ifdef __cplusplus
extern "C" {
#endif

enum {
  CXHOST_SLOTS    = 4,
  CXHOST_SHM_MAX  = 4,
  CXHOST_PATH_MAX = 4096,
  CXHOST_ARGV_MAX = 128,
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

// Pure-Coax CLI driver slice-based #foreign OS primitives (coax-driver.coax).
void     cxhost_set_process_args(int argc, char **argv);
int32_t  cxhost_argc(void);
int64_t  cxhost_argv_at(int32_t idx, coax_v_u8 out);
int32_t  cxhost_env_count(void);
int64_t  cxhost_env_at(int32_t idx, coax_v_u8 out);
int64_t  cxhost_getenv_bytes(coax_rv_u8 name, coax_v_u8 out);
int64_t  cxhost_getcwd_bytes(coax_v_u8 out);
int64_t  cxhost_exe_path(coax_v_u8 out);
int32_t  cxhost_getpid_self(void);
int32_t  cxhost_getppid_self(void);
int64_t  cxhost_time_sec(void);
void     cxhost_close_above(int32_t min_fd);
int32_t  cxhost_pwrite_trunc_fd(int32_t fd, coax_rv_u8 data);
int32_t  cxhost_isatty_fd(int32_t fd);
int32_t  cxhost_umask_op(int32_t mask, int32_t set_only);
int32_t  cxhost_chdir_bytes(coax_rv_u8 path);
int32_t  cxhost_adopt_serve_env(coax_rv_u8 exe, coax_rv_u8 cwd, int32_t mask,
                                coax_rv_u8 args_blob, int32_t argc,
                                coax_rv_u8 env_blob, int32_t envc, coax_rv_s32 stdio_fds);
void     cxhost_sleep_ms(int32_t ms);
int64_t  cxhost_write_fd(int32_t fd, coax_rv_u8 data);
int64_t  cxhost_read_fd_exact(int32_t fd, coax_v_u8 out);
int64_t  cxhost_read_fd_some(int32_t fd, coax_v_u8 out, int32_t nonblock);
int64_t  cxhost_read_fd_all(int32_t fd, coax_v_u8 out);
int64_t  cxhost_pread_fd_all(int32_t fd, coax_v_u8 out);
int32_t  cxhost_dup2_fd(int32_t oldfd, int32_t newfd);
int32_t  cxhost_close_fd(int32_t fd);
int64_t  cxhost_embedded_blob(int32_t kind, coax_v_u8 out);

int64_t  cxhost_realpath_bytes(coax_rv_u8 path, int32_t weak, coax_v_u8 out);
int32_t  cxhost_file_meta(coax_rv_u8 path, int32_t follow_links, coax_v_s64 meta_out);
int32_t  cxhost_access_mode(coax_rv_u8 path, int32_t mode);
int64_t  cxhost_read_bytes(coax_rv_u8 path, coax_v_u8 out);
int32_t  cxhost_write_bytes(coax_rv_u8 path, coax_rv_u8 data, int32_t mode);
int32_t  cxhost_append_bytes(coax_rv_u8 path, coax_rv_u8 data);
int32_t  cxhost_write_atomic_bytes(coax_rv_u8 dest, coax_rv_u8 tmp, coax_rv_u8 data);
int32_t  cxhost_unlink_bytes(coax_rv_u8 path);
int32_t  cxhost_rename_bytes(coax_rv_u8 src, coax_rv_u8 dst);
int32_t  cxhost_touch_now(coax_rv_u8 path);
int32_t  cxhost_mkdir_p_bytes(coax_rv_u8 path, int32_t mode);
int32_t  cxhost_dir_usable_bytes(coax_rv_u8 path);
int32_t  cxhost_dir_nonempty_bytes(coax_rv_u8 path);
int64_t  cxhost_mkdtemp_bytes(coax_rv_u8 prefix, coax_v_u8 out);
int32_t  cxhost_mkstemp_anon(void);
int32_t  cxhost_rm_rf_bytes(coax_rv_u8 path);
int64_t  cxhost_list_dir_bytes(coax_rv_u8 dir, int32_t recursive, coax_v_u8 names_out, coax_v_s64 meta_out);
int32_t  cxhost_token_try_lock_bytes(coax_rv_u8 path, coax_rv_u8 line);
int64_t  cxhost_token_read_locked_bytes(coax_rv_u8 path, coax_v_u8 out);
int32_t  cxhost_open_lock_bytes(coax_rv_u8 path, int32_t exclusive, int32_t nonblock);

int32_t  cxhost_unix_listen_bytes(coax_rv_u8 sock_path);
int32_t  cxhost_unix_connect_bytes(coax_rv_u8 sock_path);
int32_t  cxhost_send_head_bytes(int32_t fd, coax_rv_u8 head16, int32_t pass_stdio);
int32_t  cxhost_recv_head_bytes(int32_t fd, coax_v_u8 head16, coax_v_s32 streams_out);
int32_t  cxhost_report_pair_bytes(coax_v_s32 pair_out);
int32_t  cxhost_poll_in_bytes(coax_rv_s32 fds, coax_v_u8 ready_out, int32_t timeout_ms);
int32_t  cxhost_spawn_daemon_bytes(coax_rv_u8 exe, coax_rv_u8 dir);
int32_t  cxhost_log_line_bytes(int32_t log_fd, coax_rv_u8 msg);
int32_t  cxhost_reap_any_bytes(coax_v_s32 status4_out);
int32_t  cxhost_open_append_fd(coax_rv_u8 path, int32_t mode);

int32_t  cxhost_spawn_sync(coax_rv_u8 argv_blob, int32_t argc, coax_rv_u8 cwd,
                           int32_t flags, int32_t timeout_ms,
                           coax_v_u8 out_buf, coax_v_u8 err_buf, coax_v_s64 status_out);
int32_t  cxhost_spawn_bg_detached(coax_rv_u8 argv_blob, int32_t argc);
int32_t  cxhost_execv_replace(coax_rv_u8 argv_blob, int32_t argc);
int32_t  cxhost_run_batch_procs(coax_rv_u8 exe, coax_rv_u8 args_blob, coax_rv_s64 arg_spans,
                                int32_t max_jobs, int32_t timeout_ms, int32_t stop_on_fail,
                                coax_v_u8 out_blob, coax_v_s64 results_out);
int32_t  cxhost_pipe_open(coax_v_s32 fds_out);
int32_t  cxhost_fork_child(void);
void     cxhost_exit_now(int32_t code);
int32_t  cxhost_kill_pid(int32_t pid, int32_t sig);
int32_t  cxhost_waitpid_one(int32_t pid, int32_t nohang, coax_v_s32 status4_out);
int32_t  cxhost_shm_open(int64_t byte_len);
int32_t  cxhost_shm_close(int32_t shm_id);
int64_t  cxhost_shm_atomic_next(int32_t shm_id, int64_t slot_idx);
void     cxhost_shm_u8_set(int32_t shm_id, int64_t byte_off, uint8_t val);
uint8_t  cxhost_shm_u8_get(int32_t shm_id, int64_t byte_off);
void     cxhost_shm_s64_set(int32_t shm_id, int64_t slot_idx, int64_t val);
int64_t  cxhost_shm_s64_get(int32_t shm_id, int64_t slot_idx);

#ifdef __cplusplus
}
#endif

#endif // COAX_HOST_SHIM_H
