// Minimal C11 OS host shim for Coax compiler I/O, locking, process spawn, and clock (R25, #34).
// Zero C++ STL; statically bounded stack frames verified via -fstack-usage and coax.stack.v1.
#ifdef __APPLE__
#define _DARWIN_C_SOURCE 1
#else
#define _DEFAULT_SOURCE 1
#define _POSIX_C_SOURCE 200809L
#endif
#include "host_shim.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

typedef struct {
  char         path[CXHOST_PATH_MAX];
  uint8_t     *buf;
  int64_t      cap;
  int32_t      lock_fd;
  char *const *argv;
} CxHostSlot;

static CxHostSlot g_cxhost_slots[CXHOST_SLOTS] = {
  {"", NULL, 0, -1, NULL},
  {"", NULL, 0, -1, NULL},
  {"", NULL, 0, -1, NULL},
  {"", NULL, 0, -1, NULL},
};

static int cxhost_valid_cpath(const char *p) {
  if (!p || p[0] == '\0') return 0;
  size_t n = strnlen(p, (size_t)CXHOST_PATH_MAX);
  return n > 0 && n < (size_t)CXHOST_PATH_MAX;
}

uint64_t cxhost_clock_monotonic(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
  if (ts.tv_sec < 0 || ts.tv_nsec < 0) return 0;
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

int64_t cxhost_read_path(const char *path, uint8_t *out_buf, int64_t cap) {
  if (!cxhost_valid_cpath(path) || cap < 0 || (cap > 0 && !out_buf)) return -1;
  int flags = O_RDONLY;
#ifdef O_CLOEXEC
  flags |= O_CLOEXEC;
#endif
  int fd = open(path, flags);
  if (fd < 0) return -1;
  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
    close(fd);
    return -1;
  }
  if ((int64_t)st.st_size > cap) {
    close(fd);
    return (int64_t)st.st_size;
  }
  int64_t total = 0;
  while (total < (int64_t)st.st_size) {
    size_t want = (size_t)((int64_t)st.st_size - total);
    if (want > 65536u) want = 65536u;
    ssize_t got = read(fd, out_buf + total, want);
    if (got < 0) {
      if (errno == EINTR) continue;
      close(fd);
      return -1;
    }
    if (got == 0) break;
    total += (int64_t)got;
  }
  close(fd);
  return total;
}

int32_t cxhost_write_rename_atomic_path(const char *dest_path, const char *tmp_path,
                                        const uint8_t *data, int64_t byte_len) {
  if (!cxhost_valid_cpath(dest_path) || !cxhost_valid_cpath(tmp_path)) return -1;
  if (strcmp(dest_path, tmp_path) == 0 || byte_len < 0 || (byte_len > 0 && !data)) return -1;
  int flags = O_WRONLY | O_CREAT | O_TRUNC;
#ifdef O_CLOEXEC
  flags |= O_CLOEXEC;
#endif
  int fd = open(tmp_path, flags, 0600);
  if (fd < 0) return -1;
  int64_t off = 0;
  while (off < byte_len) {
    size_t chunk = (size_t)(byte_len - off);
    if (chunk > 65536u) chunk = 65536u;
    ssize_t nw = write(fd, data + off, chunk);
    if (nw < 0) {
      if (errno == EINTR) continue;
      close(fd);
      unlink(tmp_path);
      return -1;
    }
    off += (int64_t)nw;
  }
  if (close(fd) != 0) {
    unlink(tmp_path);
    return -1;
  }
  if (rename(tmp_path, dest_path) != 0) {
    unlink(tmp_path);
    return -1;
  }
  return 0;
}

int32_t cxhost_flock_fd(int32_t fd, int32_t exclusive, int32_t nonblocking, int32_t unlock) {
  if (fd < 0) return -1;
  int op = unlock ? LOCK_UN : (exclusive ? LOCK_EX : LOCK_SH);
  if (nonblocking && !unlock) op |= LOCK_NB;
  for (;;) {
    if (flock(fd, op) == 0) return 0;
    if (errno == EINTR) continue;
    return -1;
  }
}

int32_t cxhost_spawn_argv(char *const argv[], int32_t timeout_ms) {
  if (!argv || !argv[0] || argv[0][0] == '\0') return -1;
  pid_t pid = 0;
  int rc = posix_spawnp(&pid, argv[0], NULL, NULL, argv, environ);
  if (rc != 0) return -1;
  uint64_t start_ns = cxhost_clock_monotonic();
  uint64_t limit_ns = timeout_ms > 0 ? (uint64_t)timeout_ms * 1000000ULL : 0ULL;
  for (;;) {
    int status = 0;
    pid_t w = waitpid(pid, &status, limit_ns > 0 ? WNOHANG : 0);
    if (w == pid) {
      if (WIFEXITED(status)) return (int32_t)WEXITSTATUS(status);
      if (WIFSIGNALED(status)) return 128 + (int32_t)WTERMSIG(status);
      return 1;
    }
    if (w < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    uint64_t now_ns = cxhost_clock_monotonic();
    if (limit_ns > 0 && now_ns > start_ns && (now_ns - start_ns) >= limit_ns) {
      kill(pid, SIGKILL);
      int status2 = 0;
      (void)waitpid(pid, &status2, 0);
      return -2;
    }
    struct timespec nap = {0, 1000000L}; // 1 ms
    nanosleep(&nap, NULL);
  }
}

int32_t cxhost_bind_slot(int32_t slot, const char *path, uint8_t *buf, int64_t cap) {
  if (slot < 0 || slot >= CXHOST_SLOTS || !cxhost_valid_cpath(path) || cap < 0) return -1;
  size_t n = strlen(path);
  memcpy(g_cxhost_slots[slot].path, path, n + 1);
  g_cxhost_slots[slot].buf = buf;
  g_cxhost_slots[slot].cap = cap;
  return 0;
}

int32_t cxhost_bind_argv(int32_t slot, char *const argv[]) {
  if (slot < 0 || slot >= CXHOST_SLOTS || !argv) return -1;
  g_cxhost_slots[slot].argv = argv;
  return 0;
}

int64_t cxhost_read_file(int32_t slot, int64_t cap) {
  if (slot < 0 || slot >= CXHOST_SLOTS) return -1;
  int64_t use_cap = cap < g_cxhost_slots[slot].cap ? cap : g_cxhost_slots[slot].cap;
  return cxhost_read_path(g_cxhost_slots[slot].path, g_cxhost_slots[slot].buf, use_cap);
}

int32_t cxhost_write_rename_atomic(int32_t dest_slot, int32_t tmp_slot, int64_t byte_len) {
  if (dest_slot < 0 || dest_slot >= CXHOST_SLOTS || tmp_slot < 0 || tmp_slot >= CXHOST_SLOTS) return -1;
  if (byte_len < 0 || byte_len > g_cxhost_slots[tmp_slot].cap) return -1;
  return cxhost_write_rename_atomic_path(g_cxhost_slots[dest_slot].path,
                                         g_cxhost_slots[tmp_slot].path,
                                         g_cxhost_slots[tmp_slot].buf, byte_len);
}

int32_t cxhost_flock(int32_t slot, int32_t op) {
  if (slot < 0 || slot >= CXHOST_SLOTS) return -1;
  CxHostSlot *s = &g_cxhost_slots[slot];
  if (op == 0) {
    if (s->lock_fd < 0) return 0;
    int32_t r = cxhost_flock_fd(s->lock_fd, 0, 0, 1);
    close(s->lock_fd);
    s->lock_fd = -1;
    return r;
  }
  if (s->lock_fd < 0) {
    int flags = O_CREAT | O_RDWR;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    s->lock_fd = open(s->path, flags, 0600);
    if (s->lock_fd < 0) return -1;
  }
  int32_t excl = (op == 2 || op == 3) ? 1 : 0;
  int32_t nb   = (op == 3) ? 1 : 0;
  return cxhost_flock_fd(s->lock_fd, excl, nb, 0);
}

int32_t cxhost_spawn_cc(int32_t slot, int32_t timeout_ms) {
  if (slot < 0 || slot >= CXHOST_SLOTS || !g_cxhost_slots[slot].argv) return -1;
  return cxhost_spawn_argv(g_cxhost_slots[slot].argv, timeout_ms);
}
