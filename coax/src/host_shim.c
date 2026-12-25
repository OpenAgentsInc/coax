// Minimal C11 OS host shim for Coax compiler I/O, locking, process spawn, and clock (R25, #34).
// Zero C++ STL; statically bounded stack frames verified via -fstack-usage and coax.stack.v1.
#ifdef __APPLE__
#define _DARWIN_C_SOURCE 1
#else
#define _GNU_SOURCE 1
#define _DEFAULT_SOURCE 1
#define _POSIX_C_SOURCE 200809L
#endif
#ifdef COAX_PURE_C11_DRIVER
#include "coax-driver.h"
#endif
#include "host_shim.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#include <sys/event.h>
#include <sys/sysctl.h>
#endif
#ifdef __linux__
#include <sched.h>
#include <sys/prctl.h>
#endif
#ifndef MAP_ANONYMOUS
#define MAP_ANONYMOUS MAP_ANON
#endif

#include "release.h"
static const char g_cxhost_strict_math_seed[] =
#include "../bootstrap/strict-math.inc"
;
static const char g_cxhost_transaction_seed[] =
#include "../bootstrap/transaction-runtime.inc"
;
#ifdef COAX_HAS_PROTO_RUNTIME
#include "proto_runtime.inc"
#else
static const char PROTO_CORE_SOURCE[] = "";
static const char PROTO_MEMORY_SOURCE[] = "";
static const char PROTO_IMPORTER_SOURCE[] = "";
static const char PROTO_FINGERPRINT_SOURCE[] = "";
#endif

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

uint64_t cxhost_available_cores(void) {
#ifdef __linux__
  cpu_set_t set; CPU_ZERO(&set);
  if (sched_getaffinity(0, sizeof(set), &set) == 0 && CPU_COUNT(&set) > 0) return (uint64_t)CPU_COUNT(&set);
#endif
  long n = sysconf(_SC_NPROCESSORS_ONLN);
  return n > 0 ? (uint64_t)n : 1ULL;
}

uint64_t cxhost_performance_cores(void) {
  uint64_t cores = 0;
#ifdef __APPLE__
  int levels = 0; size_t size = sizeof(levels);
  if (sysctlbyname("hw.nperflevels", &levels, &size, NULL, 0) == 0) {
    for (int i = 0; i < levels && i < 16; i++) {
      char key[64], name[64] = {0}; size = sizeof(name) - 1;
      snprintf(key, sizeof(key), "hw.perflevel%d.name", i);
      if (sysctlbyname(key, name, &size, NULL, 0) == 0 && strcmp(name, "Efficiency") == 0) continue;
      int count = 0; size = sizeof(count);
      snprintf(key, sizeof(key), "hw.perflevel%d.logicalcpu", i);
      if (sysctlbyname(key, &count, &size, NULL, 0) == 0 && count > 0) cores += (uint64_t)count;
    }
  }
#endif
  uint64_t avail = cxhost_available_cores();
  return (cores == 0 || cores > avail) ? avail : cores;
}

uint64_t cxhost_loadavg_milli(void) {
  double load[1] = {0.0};
  if (getloadavg(load, 1) != 1 || load[0] <= 0.0) return 0ULL;
  return load[0] > 100000000.0 ? 100000000000ULL : (uint64_t)(load[0] * 1000.0 + 0.5);
}

#ifndef __linux__
static struct { int32_t kq, parent; } g_cxhost_pwatch = {-1, -1};
static void *cxhost_parent_watch_thread(void *arg) {
  (void)arg;
#ifdef __APPLE__
  int kq = g_cxhost_pwatch.kq;
  if (kq >= 0) { struct kevent f; while (kevent(kq, NULL, 0, &f, 1, NULL) < 0 && errno == EINTR) {} _exit(1); }
#endif
  pid_t want = (pid_t)g_cxhost_pwatch.parent; struct timespec nap = {0, 100000000L};
  while (getppid() == want) nanosleep(&nap, NULL);
  _exit(1); return NULL;
}
#endif

void cxhost_die_with_parent(int32_t parent_pid) {
#ifdef __linux__
  (void)prctl(PR_SET_PDEATHSIG, SIGKILL);
#else
  if (g_cxhost_pwatch.kq >= 0) { close(g_cxhost_pwatch.kq); g_cxhost_pwatch.kq = -1; }
  g_cxhost_pwatch.parent = parent_pid;
#ifdef __APPLE__
  int kq = kqueue();
  if (kq >= 0) {
    (void)fcntl(kq, F_SETFD, FD_CLOEXEC);
    struct kevent w; EV_SET(&w, (uintptr_t)parent_pid, EVFILT_PROC, EV_ADD | EV_ONESHOT, NOTE_EXIT, 0, NULL);
    if (kevent(kq, &w, 1, NULL, 0, NULL) == 0) g_cxhost_pwatch.kq = kq;
    else if (errno == ESRCH) _exit(1);
    else close(kq);
  }
#endif
  pthread_t th; if (pthread_create(&th, NULL, cxhost_parent_watch_thread, NULL) == 0) pthread_detach(th);
#endif
  if ((int32_t)getppid() != parent_pid) _exit(1);
}

int32_t cxhost_mkdir_p(const char *path, int32_t mode) {
  if (!cxhost_valid_cpath(path)) return -1;
  char tmp[CXHOST_PATH_MAX]; size_t len = strlen(path); memcpy(tmp, path, len + 1);
  for (size_t at = 1; at <= len; at++) if (at == len || tmp[at] == '/') {
    char c = tmp[at]; tmp[at] = '\0'; (void)mkdir(tmp, (mode_t)(mode > 0 ? mode : 0755)); tmp[at] = c;
  }
  if (mode == 0700) (void)chmod(path, 0700);
  struct stat st; return (stat(path, &st) == 0 && S_ISDIR(st.st_mode)) ? 0 : -1;
}

int32_t cxhost_dir_usable(const char *path) {
  struct stat st;
  return (cxhost_valid_cpath(path) && stat(path, &st) == 0 && S_ISDIR(st.st_mode) && access(path, W_OK | X_OK) == 0) ? 1 : 0;
}

int32_t cxhost_dir_nonempty(const char *path) {
  if (!cxhost_valid_cpath(path)) return 0;
  DIR *dp = opendir(path); if (!dp) return 0;
  int32_t any = 0; struct dirent *de;
  while ((de = readdir(dp)) != NULL) if (strcmp(de->d_name, ".") != 0 && strcmp(de->d_name, "..") != 0) { any = 1; break; }
  closedir(dp); return any;
}

int32_t cxhost_token_try_lock(const char *path, const uint8_t *line, int64_t len) {
  if (!cxhost_valid_cpath(path) || len < 0 || (len > 0 && !line)) return -1;
  int flags = O_RDWR | O_CREAT;
#ifdef O_CLOEXEC
  flags |= O_CLOEXEC;
#endif
  int fd = open(path, flags, 0644); if (fd < 0) return -1;
  if (flock(fd, LOCK_EX | LOCK_NB) != 0) { close(fd); return -1; }
  if (ftruncate(fd, 0) == 0 && len > 0) { ssize_t w = pwrite(fd, line, (size_t)len, 0); if (w < 0) {} }
  return (int32_t)fd;
}

int64_t cxhost_token_read_locked(const char *path, uint8_t *out, int64_t cap) {
  if (!cxhost_valid_cpath(path) || cap <= 0 || !out) return -1;
  int flags = O_RDONLY;
#ifdef O_CLOEXEC
  flags |= O_CLOEXEC;
#endif
  int fd = open(path, flags); if (fd < 0) return -1;
  if (flock(fd, LOCK_SH | LOCK_NB) == 0) { (void)flock(fd, LOCK_UN); close(fd); return -1; }
  ssize_t n = pread(fd, out, (size_t)cap, 0); close(fd);
  return n > 0 ? (int64_t)n : 0;
}

int32_t cxhost_stat_file(const char *path, uint64_t *dev, uint64_t *ino, uint64_t *size, int64_t *mtime_ns, int64_t *ctime_ns) {
  struct stat st;
  if (!cxhost_valid_cpath(path) || stat(path, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) return -1;
  if (dev) *dev = (uint64_t)st.st_dev;
  if (ino) *ino = (uint64_t)st.st_ino;
  if (size) *size = (uint64_t)st.st_size;
#ifdef __APPLE__
  if (mtime_ns) *mtime_ns = (int64_t)st.st_mtimespec.tv_sec * 1000000000LL + (int64_t)st.st_mtimespec.tv_nsec;
  if (ctime_ns) *ctime_ns = (int64_t)st.st_ctimespec.tv_sec * 1000000000LL + (int64_t)st.st_ctimespec.tv_nsec;
#else
  if (mtime_ns) *mtime_ns = (int64_t)st.st_mtim.tv_sec * 1000000000LL + (int64_t)st.st_mtim.tv_nsec;
  if (ctime_ns) *ctime_ns = (int64_t)st.st_ctim.tv_sec * 1000000000LL + (int64_t)st.st_ctim.tv_nsec;
#endif
  return 0;
}

static void cxhost_no_sigpipe(int fd) {
#ifdef SO_NOSIGPIPE
  int on = 1; (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on));
#else
  (void)fd;
#endif
}

int32_t cxhost_unix_path_cap(void) { struct sockaddr_un a; return (int32_t)sizeof(a.sun_path); }

int32_t cxhost_write_all(int32_t fd, const uint8_t *data, int64_t count) {
  if (fd < 0 || count < 0 || (count > 0 && !data)) return 0;
  for (int64_t off = 0; off < count;) {
    size_t left = (size_t)(count - off);
#ifdef MSG_NOSIGNAL
    ssize_t n = send(fd, data + off, left, MSG_NOSIGNAL);
    if (n < 0 && errno == ENOTSOCK) n = write(fd, data + off, left);
#else
    ssize_t n = write(fd, data + off, left);
#endif
    if (n < 0) { if (errno == EINTR) continue; return 0; }
    off += (int64_t)n;
  }
  return 1;
}

int32_t cxhost_read_all(int32_t fd, uint8_t *data, int64_t count) {
  if (fd < 0 || count < 0 || (count > 0 && !data)) return 0;
  for (int64_t off = 0; off < count;) {
    ssize_t n = read(fd, data + off, (size_t)(count - off));
    if (n < 0) { if (errno == EINTR) continue; return 0; }
    if (n == 0) return 0;
    off += (int64_t)n;
  }
  return 1;
}

static int cxhost_fill_un(const char *p, struct sockaddr_un *a) {
  if (!p) return 0;
  size_t n = strnlen(p, sizeof(a->sun_path));
  if (n == 0 || n >= sizeof(a->sun_path)) return 0;
  memset(a, 0, sizeof(*a)); a->sun_family = AF_UNIX; memcpy(a->sun_path, p, n + 1);
  return 1;
}

int32_t cxhost_unix_listen(const char *sock_path) {
  struct sockaddr_un addr; if (!cxhost_fill_un(sock_path, &addr)) return -1;
  (void)unlink(sock_path);
  int fd = socket(AF_UNIX, SOCK_STREAM, 0); if (fd < 0) return -1;
  (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
  mode_t old_mask = umask(0177);
  int ok = bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0 && listen(fd, 64) == 0;
  umask(old_mask);
  if (!ok) { close(fd); return -1; }
  return (int32_t)fd;
}

int32_t cxhost_unix_connect(const char *sock_path) {
  struct sockaddr_un addr; if (!cxhost_fill_un(sock_path, &addr)) return -1;
  int fd = socket(AF_UNIX, SOCK_STREAM, 0); if (fd < 0) return -1;
  (void)fcntl(fd, F_SETFD, FD_CLOEXEC); cxhost_no_sigpipe(fd);
  if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) { close(fd); return -1; }
  return (int32_t)fd;
}

int32_t cxhost_set_sock_timeout(int32_t fd, int32_t is_send, int32_t sec) {
  if (fd < 0 || sec < 0) return -1;
  struct timeval tv = {(time_t)sec, 0};
  return setsockopt(fd, SOL_SOCKET, is_send ? SO_SNDTIMEO : SO_RCVTIMEO, &tv, sizeof(tv)) == 0 ? 0 : -1;
}

int32_t cxhost_unix_accept(int32_t listener_fd, int32_t rcv_timeout_sec) {
  if (listener_fd < 0) return -1;
  int fd = accept(listener_fd, NULL, NULL); if (fd < 0) return -1;
  (void)fcntl(fd, F_SETFD, FD_CLOEXEC); cxhost_no_sigpipe(fd);
  if (rcv_timeout_sec > 0) (void)cxhost_set_sock_timeout(fd, 0, rcv_timeout_sec);
  return (int32_t)fd;
}

static off_t g_cxhost_stdout_saved_off = -1;

int32_t cxhost_send_head(int32_t fd, const uint8_t *head16, int32_t pass_stdio) {
  if (fd < 0 || !head16) return 0;
  union { struct cmsghdr hdr; uint8_t buf[64]; } ctrl;
  if (CMSG_SPACE(3 * sizeof(int)) > sizeof(ctrl.buf)) return 0;
  memset(&ctrl, 0, sizeof(ctrl));
  uint8_t lh[16]; memcpy(lh, head16, 16);
  struct iovec io = {lh, 16}; struct msghdr msg; memset(&msg, 0, sizeof(msg));
  msg.msg_iov = &io; msg.msg_iovlen = 1;
  if (pass_stdio) {
    for (int i = 0; i < 3; i++) if (fcntl(i, F_GETFD) < 0) return 0;
    fflush(stdout); fflush(stderr);
    struct stat ost;
    g_cxhost_stdout_saved_off = (fstat(1, &ost) == 0 && S_ISREG(ost.st_mode)) ? lseek(1, 0, SEEK_CUR) : -1;
    msg.msg_control = ctrl.buf; msg.msg_controllen = CMSG_SPACE(3 * sizeof(int));
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET; c->cmsg_type = SCM_RIGHTS; c->cmsg_len = CMSG_LEN(3 * sizeof(int));
    const int fds[3] = {0, 1, 2}; memcpy(CMSG_DATA(c), fds, sizeof(fds));
  }
  ssize_t n; int fl = 0;
#ifdef MSG_NOSIGNAL
  fl = MSG_NOSIGNAL;
#endif
  do { n = sendmsg(fd, &msg, fl); } while (n < 0 && errno == EINTR);
  return n == 16 ? 1 : 0;
}

int32_t cxhost_recv_head(int32_t fd, uint8_t *head16, int32_t streams_out[3]) {
  if (!head16 || !streams_out) return 0;
  streams_out[0] = streams_out[1] = streams_out[2] = -1;
  if (fd < 0) return 0;
  union { struct cmsghdr hdr; uint8_t buf[64]; } ctrl;
  if (CMSG_SPACE(3 * sizeof(int)) > sizeof(ctrl.buf)) return 0;
  memset(&ctrl, 0, sizeof(ctrl));
  struct iovec io = {head16, 16}; struct msghdr msg; memset(&msg, 0, sizeof(msg));
  msg.msg_iov = &io; msg.msg_iovlen = 1; msg.msg_control = ctrl.buf; msg.msg_controllen = CMSG_SPACE(3 * sizeof(int));
  ssize_t n; do { n = recvmsg(fd, &msg, MSG_WAITALL); } while (n < 0 && errno == EINTR);
  for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c != NULL; c = CMSG_NXTHDR(&msg, c))
    if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS && c->cmsg_len == CMSG_LEN(3 * sizeof(int)))
      memcpy(streams_out, CMSG_DATA(c), 3 * sizeof(int32_t));
  return n == 16 ? 1 : 0;
}

int32_t cxhost_report_pair(int32_t pair_out[2]) {
  int p[2] = {-1, -1};
  if (!pair_out || socketpair(AF_UNIX, SOCK_STREAM, 0, p) != 0) return -1;
  for (int i = 0; i < 2; i++) {
    cxhost_no_sigpipe(p[i]); int sz = 4 << 20;
    (void)setsockopt(p[i], SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz));
    (void)setsockopt(p[i], SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz));
  }
  pair_out[0] = p[0]; pair_out[1] = p[1]; return 0;
}

int64_t cxhost_recv_nonblock(int32_t fd, uint8_t *buf, int64_t cap) {
  if (fd < 0 || cap <= 0 || !buf) return -1;
  for (;;) {
    ssize_t n = recv(fd, buf, (size_t)cap, MSG_DONTWAIT);
    if (n < 0 && errno == EINTR) continue;
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
    return n > 0 ? (int64_t)n : -1;
  }
}

int32_t cxhost_peek_state(int32_t fd) {
  uint8_t b = 0; ssize_t n = fd >= 0 ? recv(fd, &b, 1, MSG_PEEK | MSG_DONTWAIT) : -1;
  if (n > 0) return 1;
  return (fd >= 0 && n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) ? 0 : -1;
}

static struct pollfd g_cxhost_pfds[CXHOST_POLL_MAX];
int32_t cxhost_poll_in(const int32_t *fds, uint8_t *ready_out, int32_t count, int32_t timeout_ms) {
  if (count < 0 || count > CXHOST_POLL_MAX || (count > 0 && (!fds || !ready_out))) return -2;
  for (int32_t i = 0; i < count; i++) { g_cxhost_pfds[i] = (struct pollfd){fds[i], (short)(fds[i] >= 0 ? POLLIN : 0), 0}; ready_out[i] = 0; }
  int rc = poll(g_cxhost_pfds, (nfds_t)count, timeout_ms);
  if (rc < 0) return errno == EINTR ? 0 : -2;
  for (int32_t i = 0; rc > 0 && i < count; i++) if (g_cxhost_pfds[i].revents & (POLLIN | POLLHUP | POLLERR)) ready_out[i] = 1;
  return (int32_t)rc;
}

int32_t cxhost_spawn_daemon(const char *exe, const char *dir) {
  if (!cxhost_valid_cpath(exe) || !cxhost_valid_cpath(dir)) return -1;
  fflush(stdout); fflush(stderr);
  pid_t pid = fork(); if (pid < 0) return -1;
  if (pid == 0) {
    (void)setsid(); if (fork() != 0) _exit(0);
    int dn = open("/dev/null", O_RDWR); if (dn >= 0) { (void)dup2(dn, 0); (void)dup2(dn, 1); (void)dup2(dn, 2); }
    for (int fd = 3; fd < 256; fd++) close(fd);
    execl(exe, exe, "serve", "--resident", dir, (char *)NULL); _exit(127);
  }
  int st = 0; while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
  return 0;
}

int32_t cxhost_log_line(int32_t log_fd, const char *msg) {
  if (log_fd < 0 || !msg) return -1;
  char line[1024]; time_t now = time(NULL); struct tm tm_val; localtime_r(&now, &tm_val);
  size_t n = strftime(line, sizeof(line), "%Y-%m-%d %H:%M:%S ", &tm_val);
  size_t m = strnlen(msg, sizeof(line) - n - 2); memcpy(line + n, msg, m); n += m; line[n++] = '\n';
  ssize_t w = write(log_fd, line, n); return w >= 0 ? 0 : -1;
}

static int g_cxhost_wake[2] = {-1, -1};
static void cxhost_resident_sig_handler(int sig) {
  char b = sig == SIGCHLD ? 'c' : 't';
  if (g_cxhost_wake[1] >= 0) { ssize_t w = write(g_cxhost_wake[1], &b, 1); if (w < 0) {} }
}

int32_t cxhost_resident_signals_init(void) {
  if (pipe(g_cxhost_wake) != 0) return -1;
  for (int i = 0; i < 2; i++) {
    (void)fcntl(g_cxhost_wake[i], F_SETFD, FD_CLOEXEC);
    int fl = fcntl(g_cxhost_wake[i], F_GETFL, 0); if (fl >= 0) (void)fcntl(g_cxhost_wake[i], F_SETFL, fl | O_NONBLOCK);
  }
  signal(SIGPIPE, SIG_IGN); signal(SIGHUP, SIG_IGN);
  signal(SIGCHLD, cxhost_resident_sig_handler); signal(SIGTERM, cxhost_resident_sig_handler); signal(SIGINT, cxhost_resident_sig_handler);
  return g_cxhost_wake[0];
}

void cxhost_resident_signals_close_child(void) {
  for (int i = 0; i < 2; i++) { if (g_cxhost_wake[i] >= 0) close(g_cxhost_wake[i]); g_cxhost_wake[i] = -1; }
}

int32_t cxhost_resident_wake_drain(void) {
  if (g_cxhost_wake[0] < 0) return 0;
  int32_t stop = 0; char buf[64]; ssize_t n;
  while ((n = read(g_cxhost_wake[0], buf, sizeof(buf))) > 0) for (ssize_t i = 0; i < n; i++) if (buf[i] == 't') stop = 1;
  return stop;
}

int32_t cxhost_reap_any(int32_t *exited_out, int32_t *code_out, int32_t *signaled_out, int32_t *sig_out) {
  int st = 0; pid_t pid = waitpid(-1, &st, WNOHANG); if (pid <= 0) return 0;
  if (exited_out) *exited_out = WIFEXITED(st) ? 1 : 0;
  if (code_out) *code_out = WIFEXITED(st) ? (int32_t)WEXITSTATUS(st) : 0;
  if (signaled_out) *signaled_out = WIFSIGNALED(st) ? 1 : 0;
  if (sig_out) *sig_out = WIFSIGNALED(st) ? (int32_t)WTERMSIG(st) : 0;
  return (int32_t)pid;
}

static int   g_cxhost_argc = 0;
static char **g_cxhost_argv = NULL;
static char  g_cxhost_serve_exe[CXHOST_PATH_MAX] = "";
static char *g_cxhost_serve_args_owned = NULL;
static char **g_cxhost_serve_argv_owned = NULL;
static char *g_cxhost_serve_env_owned = NULL;
static char **g_cxhost_serve_envp_owned = NULL;

static int cxhost_rv_to_cstr(coax_rv_u8 s, char out[CXHOST_PATH_MAX]) {
  if (s.count <= 0 || s.count >= CXHOST_PATH_MAX || !s.data) return 0;
  if (memchr(s.data, '\0', (size_t)s.count) != NULL) return 0;
  memcpy(out, s.data, (size_t)s.count);
  out[s.count] = '\0';
  return 1;
}

static int64_t cxhost_copy_out(const void *src, int64_t len, coax_v_u8 out) {
  if (len < 0) return -1;
  if (len == 0) return 0;
  if (out.count < len || !out.data) return len;
  memcpy(out.data, src, (size_t)len);
  return len;
}

void cxhost_set_process_args(int argc, char **argv) {
  g_cxhost_argc = argc > 0 ? argc : 0;
  g_cxhost_argv = argv;
}

int32_t cxhost_argc(void) { return (int32_t)g_cxhost_argc; }

int64_t cxhost_argv_at(int32_t idx, coax_v_u8 out) {
  if (idx < 0 || idx >= g_cxhost_argc || !g_cxhost_argv || !g_cxhost_argv[idx]) return -1;
  return cxhost_copy_out(g_cxhost_argv[idx], (int64_t)strlen(g_cxhost_argv[idx]), out);
}

int32_t cxhost_env_count(void) {
  if (!environ) return 0;
  int32_t n = 0;
  while (environ[n] != NULL && n < 65536) n++;
  return n;
}

int64_t cxhost_env_at(int32_t idx, coax_v_u8 out) {
  int32_t n = cxhost_env_count();
  if (idx < 0 || idx >= n || !environ[idx]) return -1;
  return cxhost_copy_out(environ[idx], (int64_t)strlen(environ[idx]), out);
}

int64_t cxhost_getenv_bytes(coax_rv_u8 name, coax_v_u8 out) {
  char k[512];
  if (name.count <= 0 || name.count >= (int64_t)sizeof(k) || !name.data) return -1;
  if (memchr(name.data, '\0', (size_t)name.count) != NULL || memchr(name.data, '=', (size_t)name.count) != NULL) return -1;
  memcpy(k, name.data, (size_t)name.count);
  k[name.count] = '\0';
  const char *v = getenv(k);
  if (!v) return -1;
  return cxhost_copy_out(v, (int64_t)strlen(v), out);
}

int64_t cxhost_getcwd_bytes(coax_v_u8 out) {
  char buf[CXHOST_PATH_MAX];
  if (!getcwd(buf, sizeof(buf))) return -1;
  return cxhost_copy_out(buf, (int64_t)strlen(buf), out);
}

int64_t cxhost_exe_path(coax_v_u8 out) {
  if (g_cxhost_serve_exe[0] != '\0')
    return cxhost_copy_out(g_cxhost_serve_exe, (int64_t)strlen(g_cxhost_serve_exe), out);
  char raw[CXHOST_PATH_MAX];
#ifdef __APPLE__
  uint32_t sz = (uint32_t)sizeof(raw);
  if (_NSGetExecutablePath(raw, &sz) != 0) return -1;
#else
  ssize_t n = readlink("/proc/self/exe", raw, sizeof(raw) - 1);
  if (n <= 0 || (size_t)n >= sizeof(raw)) return -1;
  raw[n] = '\0';
#endif
  char resolved[CXHOST_PATH_MAX];
  const char *use = realpath(raw, resolved) ? resolved : raw;
  return cxhost_copy_out(use, (int64_t)strlen(use), out);
}

int32_t cxhost_getpid_self(void) { return (int32_t)getpid(); }
int32_t cxhost_getppid_self(void) { return (int32_t)getppid(); }
int64_t cxhost_time_sec(void) { return (int64_t)time(NULL); }

void cxhost_close_above(int32_t min_fd) {
  int start = min_fd < 3 ? 3 : min_fd;
  long lim = sysconf(_SC_OPEN_MAX);
  int top = (lim > 0 && lim < 65536) ? (int)lim : 4096;
  for (int fd = start; fd < top; fd++) (void)close(fd);
}

int32_t cxhost_pwrite_trunc_fd(int32_t fd, coax_rv_u8 data) {
  struct stat st;
  if (fd == -2) {
    if (g_cxhost_stdout_saved_off < 0 || ftruncate(1, g_cxhost_stdout_saved_off) != 0) return -1;
    return lseek(1, g_cxhost_stdout_saved_off, SEEK_SET) == g_cxhost_stdout_saved_off ? 0 : -1;
  }
  if (fd < 0 || data.count < 0 || (data.count > 0 && !data.data) || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) return -1;
  ssize_t w = data.count > 0 ? pwrite(fd, data.data, (size_t)data.count, 0) : 0;
  if (w != (ssize_t)data.count || ftruncate(fd, (off_t)data.count) != 0) return -1;
  (void)lseek(fd, (off_t)data.count, SEEK_SET);
  return 0;
}

int32_t cxhost_isatty_fd(int32_t fd) { return fd >= 0 && isatty(fd) ? 1 : 0; }

int32_t cxhost_umask_op(int32_t mask, int32_t set_only) {
  mode_t prev = umask((mode_t)(mask & 0777));
  if (!set_only) (void)umask(prev);
  return (int32_t)prev;
}

int32_t cxhost_chdir_bytes(coax_rv_u8 path) {
  char cpath[CXHOST_PATH_MAX];
  return cxhost_rv_to_cstr(path, cpath) && chdir(cpath) == 0 ? 0 : -1;
}

static int cxhost_unpack_nul_vec(coax_rv_u8 blob, int32_t count, char **buf_out, char ***vec_out) {
  if (count < 0 || blob.count < 0 || (blob.count > 0 && !blob.data)) return -1;
  char *copy = (char *)calloc((size_t)(blob.count + 1), 1);
  char **vec = (char **)calloc((size_t)(count + 1), sizeof(char *));
  if (!copy || !vec) { free(copy); free(vec); return -1; }
  if (blob.count > 0) memcpy(copy, blob.data, (size_t)blob.count);
  int64_t pos = 0;
  for (int32_t i = 0; i < count; i++) {
    if (pos > blob.count) { free(copy); free(vec); return -1; }
    vec[i] = copy + pos;
    const void *z = memchr(copy + pos, '\0', (size_t)(blob.count - pos));
    if (!z) { free(copy); free(vec); return -1; }
    pos = (int64_t)((const char *)z - copy) + 1;
  }
  vec[count] = NULL;
  *buf_out = copy;
  *vec_out = vec;
  return 0;
}

int32_t cxhost_adopt_serve_env(coax_rv_u8 exe, coax_rv_u8 cwd, int32_t mask,
                               coax_rv_u8 args_blob, int32_t argc,
                               coax_rv_u8 env_blob, int32_t envc, coax_rv_s32 stdio_fds) {
  (void)setpgid(0, 0);
  signal(SIGPIPE, SIG_DFL); signal(SIGCHLD, SIG_DFL);
  signal(SIGTERM, SIG_DFL); signal(SIGINT, SIG_DFL); signal(SIGHUP, SIG_DFL);
  if (exe.count > 0) {
    if (!cxhost_rv_to_cstr(exe, g_cxhost_serve_exe)) return -1;
  } else {
    g_cxhost_serve_exe[0] = '\0';
  }
  if (cwd.count > 0 && cxhost_chdir_bytes(cwd) != 0) return -1;
  (void)umask((mode_t)(mask & 0777));
  if (stdio_fds.count >= 3 && stdio_fds.data) {
    for (int i = 0; i < 3; i++) if (stdio_fds.data[i] < 0 || dup2(stdio_fds.data[i], i) != i) return -1;
    for (int i = 0; i < 3; i++) if (stdio_fds.data[i] > 2) (void)close(stdio_fds.data[i]);
  }
  free(g_cxhost_serve_args_owned); free(g_cxhost_serve_argv_owned);
  g_cxhost_serve_args_owned = NULL; g_cxhost_serve_argv_owned = NULL;
  if (cxhost_unpack_nul_vec(args_blob, argc, &g_cxhost_serve_args_owned, &g_cxhost_serve_argv_owned) != 0) return -1;
  g_cxhost_argc = argc;
  g_cxhost_argv = g_cxhost_serve_argv_owned;
  free(g_cxhost_serve_env_owned); free(g_cxhost_serve_envp_owned);
  g_cxhost_serve_env_owned = NULL; g_cxhost_serve_envp_owned = NULL;
  if (cxhost_unpack_nul_vec(env_blob, envc, &g_cxhost_serve_env_owned, &g_cxhost_serve_envp_owned) != 0) return -1;
  environ = g_cxhost_serve_envp_owned;
  return 0;
}

void cxhost_sleep_ms(int32_t ms) {
  if (ms <= 0) return;
  struct timespec ts = {(time_t)(ms / 1000), (long)(ms % 1000) * 1000000L};
  while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {}
}

int64_t cxhost_write_fd(int32_t fd, coax_rv_u8 data) {
  if (fd < 0 || data.count < 0 || (data.count > 0 && !data.data)) return -1;
  return cxhost_write_all(fd, data.data, data.count) ? data.count : -1;
}

int64_t cxhost_read_fd_exact(int32_t fd, coax_v_u8 out) {
  if (fd < 0 || out.count < 0 || (out.count > 0 && !out.data)) return -1;
  return cxhost_read_all(fd, out.data, out.count) ? out.count : -1;
}

int64_t cxhost_read_fd_some(int32_t fd, coax_v_u8 out, int32_t nonblock) {
  if (fd < 0 || out.count <= 0 || !out.data) return -1;
  if (nonblock) return cxhost_recv_nonblock(fd, out.data, out.count);
  for (;;) {
    ssize_t n = read(fd, out.data, (size_t)out.count);
    if (n < 0) {
      if (errno == EINTR) continue;
      if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
      return -1;
    }
    return (int64_t)n;
  }
}

int64_t cxhost_read_fd_all(int32_t fd, coax_v_u8 out) {
  if (fd < 0 || out.count < 0 || (out.count > 0 && !out.data)) return -1;
  int64_t off = 0;
  for (;;) {
    uint8_t probe = 0;
    uint8_t *dst = off < out.count ? out.data + off : &probe;
    size_t want = off < out.count ? (size_t)(out.count - off) : 1u;
    if (want > 65536u) want = 65536u;
    ssize_t n = read(fd, dst, want);
    if (n < 0) { if (errno == EINTR) continue; return -1; }
    if (n == 0) return off;
    if (off >= out.count) return out.count + 1;
    off += (int64_t)n;
  }
}

int64_t cxhost_pread_fd_all(int32_t fd, coax_v_u8 out) {
  if (fd < 0 || lseek(fd, 0, SEEK_SET) < 0) return -1;
  return out.count == 0 ? 0 : cxhost_read_fd_all(fd, out);
}

int32_t cxhost_dup2_fd(int32_t oldfd, int32_t newfd) {
  if (newfd < 0) {
#ifdef F_DUPFD_CLOEXEC
    return fcntl(oldfd, F_DUPFD_CLOEXEC, 3);
#else
    int d = dup(oldfd); if (d >= 0) (void)fcntl(d, F_SETFD, FD_CLOEXEC); return d;
#endif
  }
  return dup2(oldfd, newfd) >= 0 ? 0 : -1;
}
int32_t cxhost_close_fd(int32_t fd) { return fd >= 0 && close(fd) == 0 ? 0 : -1; }

int64_t cxhost_embedded_blob(int32_t kind, coax_v_u8 out) {
  const char *s = NULL;
  int64_t n = 0;
  switch (kind) {
    case 0: s = COAX_RELEASE_VERSION;         n = (int64_t)sizeof(COAX_RELEASE_VERSION) - 1; break;
    case 1: s = COAX_RELEASE_STATUS_JSON;     n = (int64_t)sizeof(COAX_RELEASE_STATUS_JSON) - 1; break;
    case 2: s = COAX_RELEASE_STATUS_MARKDOWN; n = (int64_t)sizeof(COAX_RELEASE_STATUS_MARKDOWN) - 1; break;
    case 3: s = g_cxhost_strict_math_seed;    n = (int64_t)sizeof(g_cxhost_strict_math_seed) - 1; break;
    case 4: s = g_cxhost_transaction_seed;    n = (int64_t)sizeof(g_cxhost_transaction_seed) - 1; break;
    case 5: s = PROTO_CORE_SOURCE;            n = (int64_t)sizeof(PROTO_CORE_SOURCE) - 1; break;
    case 6: s = PROTO_MEMORY_SOURCE;          n = (int64_t)sizeof(PROTO_MEMORY_SOURCE) - 1; break;
    case 7: s = PROTO_IMPORTER_SOURCE;        n = (int64_t)sizeof(PROTO_IMPORTER_SOURCE) - 1; break;
    case 8: s = PROTO_FINGERPRINT_SOURCE;     n = (int64_t)sizeof(PROTO_FINGERPRINT_SOURCE) - 1; break;
    case 9:
#if defined(__linux__) && defined(__x86_64__)
      s = "1"; n = 1; break;
#elif defined(__linux__) && defined(__aarch64__)
      s = "2"; n = 1; break;
#elif defined(__APPLE__) && defined(__aarch64__)
      s = "3"; n = 1; break;
#else
      s = "0"; n = 1; break;
#endif
    default: return -1;
  }
  return cxhost_copy_out(s, n, out);
}

static int64_t cxhost_norm_lex(const char *in, char out[CXHOST_PATH_MAX]) {
  int seg_off[512];
  int nseg = 0, abs = (in[0] == '/');
  size_t pos = 0, len = strlen(in), w = 0;
  if (abs) out[w++] = '/';
  while (pos < len) {
    while (pos < len && in[pos] == '/') pos++;
    if (pos >= len) break;
    size_t s = pos;
    while (pos < len && in[pos] != '/') pos++;
    size_t slen = pos - s;
    if (slen == 1 && in[s] == '.') continue;
    if (slen == 2 && in[s] == '.' && in[s + 1] == '.') {
      if (nseg > 0 && !(seg_off[nseg - 1] < 0)) {
        int prev = seg_off[--nseg];
        w = (size_t)prev;
      } else if (!abs && nseg < 512) {
        if (w + 3 >= CXHOST_PATH_MAX) return -1;
        if (w > 0 && out[w - 1] != '/') out[w++] = '/';
        seg_off[nseg++] = -1;
        out[w++] = '.'; out[w++] = '.';
      }
      continue;
    }
    if (nseg >= 512 || w + slen + 2 >= CXHOST_PATH_MAX) return -1;
    int mark = (int)w;
    if (w > (abs ? 1u : 0u)) out[w++] = '/';
    memcpy(out + w, in + s, slen);
    w += slen;
    seg_off[nseg++] = mark;
  }
  if (w == 0) out[w++] = '.';
  out[w] = '\0';
  return (int64_t)w;
}

int64_t cxhost_realpath_bytes(coax_rv_u8 path, int32_t weak, coax_v_u8 out) {
  char cpath[CXHOST_PATH_MAX], resolved[CXHOST_PATH_MAX];
  if (!cxhost_rv_to_cstr(path, cpath)) return -1;
  if (realpath(cpath, resolved))
    return cxhost_copy_out(resolved, (int64_t)strlen(resolved), out);
  if (!weak) return -1;
  char *work = (char *)malloc(CXHOST_PATH_MAX * 2);
  if (!work) return -1;
  char *full = work, *norm = work + CXHOST_PATH_MAX;
  if (cpath[0] == '/') {
    memcpy(full, cpath, strlen(cpath) + 1);
  } else {
    if (!getcwd(full, CXHOST_PATH_MAX)) { free(work); return -1; }
    size_t gl = strlen(full), cl = strlen(cpath);
    if (gl + 1 + cl >= CXHOST_PATH_MAX) { free(work); return -1; }
    full[gl] = '/'; memcpy(full + gl + 1, cpath, cl + 1);
  }
  size_t flen = strlen(full), cut = flen;
  while (cut > 1) {
    while (cut > 1 && full[cut - 1] == '/') cut--;
    char save = full[cut]; full[cut] = '\0';
    int ok = realpath(full, resolved) != NULL;
    full[cut] = save;
    if (ok) {
      size_t rl = strlen(resolved), tl = flen - cut;
      if (rl + tl >= CXHOST_PATH_MAX) { free(work); return -1; }
      memcpy(resolved + rl, full + cut, tl + 1);
      int64_t nl = cxhost_norm_lex(resolved, norm);
      int64_t rc = nl >= 0 ? cxhost_copy_out(norm, nl, out) : -1;
      free(work);
      return rc;
    }
    while (cut > 1 && full[cut - 1] != '/') cut--;
  }
  int64_t nl = cxhost_norm_lex(full, norm);
  int64_t rc = nl >= 0 ? cxhost_copy_out(norm, nl, out) : -1;
  free(work);
  return rc;
}

int32_t cxhost_file_meta(coax_rv_u8 path, int32_t follow_links, coax_v_s64 meta_out) {
  char cpath[CXHOST_PATH_MAX];
  if (!cxhost_rv_to_cstr(path, cpath)) return -1;
  struct stat st;
  if ((follow_links ? stat(cpath, &st) : lstat(cpath, &st)) != 0) return -1;
  int64_t kind = S_ISREG(st.st_mode) ? 1 : (S_ISDIR(st.st_mode) ? 2 : (S_ISLNK(st.st_mode) ? 3 : 4));
#ifdef __APPLE__
  int64_t mt = (int64_t)st.st_mtimespec.tv_sec * 1000000000LL + (int64_t)st.st_mtimespec.tv_nsec;
  int64_t ct = (int64_t)st.st_ctimespec.tv_sec * 1000000000LL + (int64_t)st.st_ctimespec.tv_nsec;
#else
  int64_t mt = (int64_t)st.st_mtim.tv_sec * 1000000000LL + (int64_t)st.st_mtim.tv_nsec;
  int64_t ct = (int64_t)st.st_ctim.tv_sec * 1000000000LL + (int64_t)st.st_ctim.tv_nsec;
#endif
  if (meta_out.data && meta_out.count >= 7) {
    meta_out.data[0] = kind;
    meta_out.data[1] = (int64_t)st.st_size;
    meta_out.data[2] = mt;
    meta_out.data[3] = ct;
    meta_out.data[4] = (int64_t)st.st_dev;
    meta_out.data[5] = (int64_t)st.st_ino;
    meta_out.data[6] = (int64_t)st.st_mtime;
  }
  return 0;
}

int32_t cxhost_access_mode(coax_rv_u8 path, int32_t mode) {
  char cpath[CXHOST_PATH_MAX];
  if (!cxhost_rv_to_cstr(path, cpath)) return -1;
  int m = F_OK;
  if (mode & 1) m |= R_OK;
  if (mode & 2) m |= W_OK;
  if (mode & 4) m |= X_OK;
  return access(cpath, m) == 0 ? 0 : -1;
}

int64_t cxhost_read_bytes(coax_rv_u8 path, coax_v_u8 out) {
  char cpath[CXHOST_PATH_MAX];
  if (!cxhost_rv_to_cstr(path, cpath)) return -1;
  return cxhost_read_path(cpath, out.data, out.count);
}

static int32_t cxhost_write_flags(coax_rv_u8 path, coax_rv_u8 data, int flags, int mode) {
  char cpath[CXHOST_PATH_MAX];
  if (!cxhost_rv_to_cstr(path, cpath) || data.count < 0 || (data.count > 0 && !data.data)) return -1;
#ifdef O_CLOEXEC
  flags |= O_CLOEXEC;
#endif
  int fd = open(cpath, flags, (mode_t)(mode > 0 ? mode : 0644));
  if (fd < 0) return -1;
  int ok = cxhost_write_all(fd, data.data, data.count);
  if (close(fd) != 0) ok = 0;
  return ok ? 0 : -1;
}

int32_t cxhost_write_bytes(coax_rv_u8 path, coax_rv_u8 data, int32_t mode) {
  return cxhost_write_flags(path, data, O_WRONLY | O_CREAT | O_TRUNC, mode);
}

int32_t cxhost_append_bytes(coax_rv_u8 path, coax_rv_u8 data) {
  return cxhost_write_flags(path, data, O_WRONLY | O_CREAT | O_APPEND, 0644);
}

int32_t cxhost_write_atomic_bytes(coax_rv_u8 dest, coax_rv_u8 tmp, coax_rv_u8 data) {
  char *p = (char *)malloc(CXHOST_PATH_MAX * 2);
  if (!p) return -1;
  int32_t rc = -1;
  if (cxhost_rv_to_cstr(dest, p) && cxhost_rv_to_cstr(tmp, p + CXHOST_PATH_MAX))
    rc = cxhost_write_rename_atomic_path(p, p + CXHOST_PATH_MAX, data.data, data.count);
  free(p);
  return rc;
}

int32_t cxhost_unlink_bytes(coax_rv_u8 path) {
  char cpath[CXHOST_PATH_MAX];
  if (!cxhost_rv_to_cstr(path, cpath)) return -1;
  return (unlink(cpath) == 0 || errno == ENOENT) ? 0 : -1;
}

int32_t cxhost_rename_bytes(coax_rv_u8 src, coax_rv_u8 dst) {
  char *p = (char *)malloc(CXHOST_PATH_MAX * 2);
  if (!p) return -1;
  int32_t rc = (cxhost_rv_to_cstr(src, p) && cxhost_rv_to_cstr(dst, p + CXHOST_PATH_MAX) && rename(p, p + CXHOST_PATH_MAX) == 0) ? 0 : -1;
  free(p);
  return rc;
}

int32_t cxhost_touch_now(coax_rv_u8 path) {
  char cpath[CXHOST_PATH_MAX];
  return cxhost_rv_to_cstr(path, cpath) && utimensat(AT_FDCWD, cpath, NULL, 0) == 0 ? 0 : -1;
}

int32_t cxhost_mkdir_p_bytes(coax_rv_u8 path, int32_t mode) {
  char cpath[CXHOST_PATH_MAX];
  return cxhost_rv_to_cstr(path, cpath) ? cxhost_mkdir_p(cpath, mode) : -1;
}

int32_t cxhost_dir_usable_bytes(coax_rv_u8 path) {
  char cpath[CXHOST_PATH_MAX];
  return cxhost_rv_to_cstr(path, cpath) ? cxhost_dir_usable(cpath) : 0;
}

int32_t cxhost_dir_nonempty_bytes(coax_rv_u8 path) {
  char cpath[CXHOST_PATH_MAX];
  return cxhost_rv_to_cstr(path, cpath) ? cxhost_dir_nonempty(cpath) : 0;
}

int64_t cxhost_mkdtemp_bytes(coax_rv_u8 prefix, coax_v_u8 out) {
  char tpl[CXHOST_PATH_MAX];
  if (!cxhost_rv_to_cstr(prefix, tpl)) return -1;
  size_t n = strlen(tpl);
  if (n + 7 >= sizeof(tpl)) return -1;
  memcpy(tpl + n, "XXXXXX", 7);
  if (!mkdtemp(tpl)) return -1;
  return cxhost_copy_out(tpl, (int64_t)(n + 6), out);
}

int32_t cxhost_mkstemp_anon(void) {
  char tpl[] = "/tmp/coax-sc-XXXXXX";
  int fd = mkstemp(tpl);
  if (fd >= 0) { (void)unlink(tpl); (void)fcntl(fd, F_SETFD, FD_CLOEXEC); }
  return (int32_t)fd;
}

int32_t cxhost_rm_rf_bytes(coax_rv_u8 path) {
  char root[CXHOST_PATH_MAX];
  if (!cxhost_rv_to_cstr(path, root)) return -1;
  struct stat rst;
  if (lstat(root, &rst) != 0) return errno == ENOENT ? 0 : -1;
  if (!S_ISDIR(rst.st_mode)) return unlink(root) == 0 ? 0 : -1;
  size_t cap = 64, n = 1;
  char (*dirs)[CXHOST_PATH_MAX] = (char (*)[CXHOST_PATH_MAX])calloc(cap, CXHOST_PATH_MAX);
  if (!dirs) return -1;
  memcpy(dirs[0], root, strlen(root) + 1);
  for (size_t i = 0; i < n; i++) {
    DIR *dp = opendir(dirs[i]);
    if (!dp) continue;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
      if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
      char child[CXHOST_PATH_MAX];
      int cl = snprintf(child, sizeof(child), "%s/%s", dirs[i], de->d_name);
      if (cl <= 0 || cl >= (int)sizeof(child)) continue;
      struct stat st;
      if (lstat(child, &st) != 0) continue;
      if (S_ISDIR(st.st_mode)) {
        if (n == cap) {
          char (*grown)[CXHOST_PATH_MAX] = (char (*)[CXHOST_PATH_MAX])realloc(dirs, cap * 2 * CXHOST_PATH_MAX);
          if (!grown) break;
          dirs = grown; cap *= 2;
        }
        memcpy(dirs[n++], child, (size_t)cl + 1);
      } else {
        (void)unlink(child);
      }
    }
    closedir(dp);
  }
  int32_t rc = 0;
  for (size_t i = n; i > 0; i--) if (rmdir(dirs[i - 1]) != 0 && errno != ENOENT) rc = -1;
  free(dirs);
  return rc;
}

int64_t cxhost_list_dir_bytes(coax_rv_u8 dir, int32_t recursive, coax_v_u8 names_out, coax_v_s64 meta_out) {
  char root[CXHOST_PATH_MAX];
  if (!cxhost_rv_to_cstr(dir, root)) return -1;
  size_t qcap = 32, qn = 1;
  char (*q)[CXHOST_PATH_MAX] = (char (*)[CXHOST_PATH_MAX])calloc(qcap, CXHOST_PATH_MAX);
  if (!q) return -1;
  memcpy(q[0], root, strlen(root) + 1);
  size_t rlen = strlen(root);
  int64_t count = 0, byte_off = 0, overflow = 0;
  for (size_t qi = 0; qi < qn; qi++) {
    DIR *dp = opendir(q[qi]);
    if (!dp) { if (qi == 0) { free(q); return -1; } continue; }
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
      if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
      if (recursive && (strcmp(de->d_name, ".git") == 0 || strcmp(de->d_name, ".coax-store") == 0 ||
                        strcmp(de->d_name, "node_modules") == 0 || strcmp(de->d_name, "target") == 0)) continue;
      if (recursive == 2 && (de->d_name[0] == '.' || strcmp(de->d_name, "tests") == 0 ||
                             strcmp(de->d_name, "bootstrap") == 0 || strcmp(de->d_name, "books") == 0 ||
                             strcmp(de->d_name, "bin") == 0 || strcmp(de->d_name, "dist") == 0)) continue;
#ifdef DT_REG
      if (recursive == 2 && de->d_type == DT_REG) {
        size_t dl = strlen(de->d_name);
        if (dl < 6 || memcmp(de->d_name + dl - 5, ".coax", 5) != 0) continue;
      }
#endif
      char full[CXHOST_PATH_MAX];
      int fl = snprintf(full, sizeof(full), "%s/%s", q[qi], de->d_name);
      if (fl <= 0 || fl >= (int)sizeof(full)) continue;
      struct stat st;
      if (lstat(full, &st) != 0) continue;
      if (recursive && S_ISDIR(st.st_mode)) {
        if (qn == qcap) {
          char (*gq)[CXHOST_PATH_MAX] = (char (*)[CXHOST_PATH_MAX])realloc(q, qcap * 2 * CXHOST_PATH_MAX);
          if (gq) { q = gq; qcap *= 2; }
        }
        if (qn < qcap) memcpy(q[qn++], full, (size_t)fl + 1);
      }
      const char *rel = recursive ? (full + rlen + (full[rlen] == '/' ? 1 : 0)) : de->d_name;
      int64_t nlen = (int64_t)strlen(rel);
      if (byte_off + nlen <= names_out.count && (count + 1) * 5 <= meta_out.count && names_out.data && meta_out.data) {
        memcpy(names_out.data + byte_off, rel, (size_t)nlen);
        int64_t *m = meta_out.data + count * 5;
        m[0] = byte_off;
        m[1] = nlen;
        m[2] = S_ISREG(st.st_mode) ? 1 : (S_ISDIR(st.st_mode) ? 2 : 3);
        m[3] = (int64_t)st.st_size;
#ifdef __APPLE__
        m[4] = (int64_t)st.st_mtimespec.tv_sec * 1000000000LL + (int64_t)st.st_mtimespec.tv_nsec;
#else
        m[4] = (int64_t)st.st_mtim.tv_sec * 1000000000LL + (int64_t)st.st_mtim.tv_nsec;
#endif
      } else {
        overflow = 1;
      }
      byte_off += nlen;
      count++;
    }
    closedir(dp);
  }
  free(q);
  return overflow ? -2 : count;
}

int32_t cxhost_token_try_lock_bytes(coax_rv_u8 path, coax_rv_u8 line) {
  char cpath[CXHOST_PATH_MAX];
  return cxhost_rv_to_cstr(path, cpath) ? cxhost_token_try_lock(cpath, line.data, line.count) : -1;
}

int64_t cxhost_token_read_locked_bytes(coax_rv_u8 path, coax_v_u8 out) {
  char cpath[CXHOST_PATH_MAX];
  return cxhost_rv_to_cstr(path, cpath) ? cxhost_token_read_locked(cpath, out.data, out.count) : -1;
}

int32_t cxhost_open_lock_bytes(coax_rv_u8 path, int32_t exclusive, int32_t nonblock) {
  char cpath[CXHOST_PATH_MAX];
  if (!cxhost_rv_to_cstr(path, cpath)) return -1;
  int flags = O_CREAT | O_RDWR;
#ifdef O_CLOEXEC
  flags |= O_CLOEXEC;
#endif
  int fd = open(cpath, flags, 0600);
  if (fd < 0) return -1;
  if (cxhost_flock_fd(fd, exclusive, nonblock, 0) != 0) { close(fd); return -1; }
  return (int32_t)fd;
}

int32_t cxhost_unix_listen_bytes(coax_rv_u8 sock_path) {
  char cpath[CXHOST_PATH_MAX];
  return cxhost_rv_to_cstr(sock_path, cpath) ? cxhost_unix_listen(cpath) : -1;
}

int32_t cxhost_unix_connect_bytes(coax_rv_u8 sock_path) {
  char cpath[CXHOST_PATH_MAX];
  return cxhost_rv_to_cstr(sock_path, cpath) ? cxhost_unix_connect(cpath) : -1;
}

int32_t cxhost_send_head_bytes(int32_t fd, coax_rv_u8 head16, int32_t pass_stdio) {
  if (head16.count != 16 || !head16.data) return 0;
  return cxhost_send_head(fd, head16.data, pass_stdio);
}

int32_t cxhost_recv_head_bytes(int32_t fd, coax_v_u8 head16, coax_v_s32 streams_out) {
  if (head16.count < 16 || !head16.data || streams_out.count < 3 || !streams_out.data) return 0;
  return cxhost_recv_head(fd, head16.data, streams_out.data);
}

int32_t cxhost_report_pair_bytes(coax_v_s32 pair_out) {
  if (pair_out.count < 2 || !pair_out.data) return -1;
  return cxhost_report_pair(pair_out.data);
}

int32_t cxhost_poll_in_bytes(coax_rv_s32 fds, coax_v_u8 ready_out, int32_t timeout_ms) {
  if (fds.count < 0 || fds.count > CXHOST_POLL_MAX || ready_out.count < fds.count) return -2;
  return cxhost_poll_in(fds.data, ready_out.data, (int32_t)fds.count, timeout_ms);
}

int32_t cxhost_spawn_daemon_bytes(coax_rv_u8 exe, coax_rv_u8 dir) {
  char *p = (char *)malloc(CXHOST_PATH_MAX * 2);
  if (!p) return -1;
  int32_t rc = (cxhost_rv_to_cstr(exe, p) && cxhost_rv_to_cstr(dir, p + CXHOST_PATH_MAX))
                   ? cxhost_spawn_daemon(p, p + CXHOST_PATH_MAX) : -1;
  free(p);
  return rc;
}

int32_t cxhost_log_line_bytes(int32_t log_fd, coax_rv_u8 msg) {
  char cmsg[1024];
  int64_t n = msg.count < (int64_t)sizeof(cmsg) - 1 ? msg.count : (int64_t)sizeof(cmsg) - 1;
  if (n < 0 || (n > 0 && !msg.data)) return -1;
  if (n > 0) memcpy(cmsg, msg.data, (size_t)n);
  cmsg[n] = '\0';
  return cxhost_log_line(log_fd, cmsg);
}

int32_t cxhost_reap_any_bytes(coax_v_s32 status4_out) {
  if (status4_out.count < 4 || !status4_out.data) return 0;
  return cxhost_reap_any(&status4_out.data[0], &status4_out.data[1], &status4_out.data[2], &status4_out.data[3]);
}

int32_t cxhost_open_append_fd(coax_rv_u8 path, int32_t mode) {
  char cpath[CXHOST_PATH_MAX];
  if (!cxhost_rv_to_cstr(path, cpath)) return -1;
  int flags = O_WRONLY | O_CREAT | O_APPEND;
#ifdef O_CLOEXEC
  flags |= O_CLOEXEC;
#endif
  return (int32_t)open(cpath, flags, (mode_t)(mode > 0 ? mode : 0600));
}

int32_t cxhost_spawn_sync(coax_rv_u8 argv_blob, int32_t argc, coax_rv_u8 cwd,
                          int32_t flags, int32_t timeout_ms,
                          coax_v_u8 out_buf, coax_v_u8 err_buf, coax_v_s64 status_out) {
  if (status_out.data && status_out.count >= 5) memset(status_out.data, 0, 5 * sizeof(int64_t));
  if (argc <= 0 || argc > CXHOST_ARGV_MAX) return -1;
  char *abuf = NULL, **avec = NULL, ccwd[CXHOST_PATH_MAX];
  if (cwd.count > 0 && !cxhost_rv_to_cstr(cwd, ccwd)) return -1;
  if (cxhost_unpack_nul_vec(argv_blob, argc, &abuf, &avec) != 0) return -1;
  int capture = (flags & 1) != 0, quiet_err = (flags & 2) != 0;
  int op[2] = {-1, -1}, ep[2] = {-1, -1}, xp[2] = {-1, -1};
  if (pipe(xp) != 0) { free(abuf); free(avec); return -1; }
  (void)fcntl(xp[1], F_SETFD, FD_CLOEXEC);
  if (capture && (pipe(op) != 0 || (!quiet_err && pipe(ep) != 0))) {
    close(xp[0]); close(xp[1]);
    if (op[0] >= 0) { close(op[0]); close(op[1]); }
    free(abuf); free(avec); return -1;
  }
  fflush(stdout); fflush(stderr);
  pid_t pid = fork();
  if (pid < 0) {
    close(xp[0]); close(xp[1]);
    if (op[0] >= 0) { close(op[0]); close(op[1]); }
    if (ep[0] >= 0) { close(ep[0]); close(ep[1]); }
    free(abuf); free(avec); return -1;
  }
  if (pid == 0) {
    close(xp[0]);
    if (cwd.count > 0 && chdir(ccwd) != 0) { int e = errno ? errno : 2; (void)write(xp[1], &e, sizeof(e)); _exit(127); }
    if (capture) {
      (void)dup2(op[1], STDOUT_FILENO); close(op[0]); close(op[1]);
      if (quiet_err) {
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) { (void)dup2(dn, STDERR_FILENO); close(dn); }
      } else {
        (void)dup2(ep[1], STDERR_FILENO); close(ep[0]); close(ep[1]);
      }
    } else if (quiet_err) {
      int dn = open("/dev/null", O_WRONLY);
      if (dn >= 0) { (void)dup2(dn, STDERR_FILENO); close(dn); }
    }
    execvp(avec[0], avec);
    int e = errno ? errno : 2;
    (void)write(xp[1], &e, sizeof(e));
    _exit(127);
  }
  free(abuf); free(avec);
  close(xp[1]);
  int xerr = 0;
  ssize_t xn = 0;
  do { xn = read(xp[0], &xerr, sizeof(xerr)); } while (xn < 0 && errno == EINTR);
  close(xp[0]);
  if (op[1] >= 0) close(op[1]);
  if (ep[1] >= 0) close(ep[1]);
  if (op[0] >= 0) (void)fcntl(op[0], F_SETFL, O_NONBLOCK);
  if (ep[0] >= 0) (void)fcntl(ep[0], F_SETFL, O_NONBLOCK);
  uint64_t start_ns = cxhost_clock_monotonic();
  uint64_t limit_ns = timeout_ms > 0 ? (uint64_t)timeout_ms * 1000000ULL : 0ULL;
  int64_t olen = 0, elen = 0;
  int timed_out = 0, st = 0, reaped = 0;
  while (op[0] >= 0 || ep[0] >= 0 || !reaped) {
    struct pollfd pfds[2] = {{op[0], POLLIN, 0}, {ep[0], POLLIN, 0}};
    if (op[0] >= 0 || ep[0] >= 0) (void)poll(pfds, 2, reaped ? 10 : 5);
    else if (!reaped && limit_ns > 0) cxhost_sleep_ms(1);
    uint8_t scratch[4096];
    for (int k = 0; k < 2; k++) {
      int *fdp = (k == 0) ? &op[0] : &ep[0];
      coax_v_u8 dst = (k == 0) ? out_buf : err_buf;
      int64_t *lenp = (k == 0) ? &olen : &elen;
      while (*fdp >= 0) {
        ssize_t n = read(*fdp, scratch, sizeof(scratch));
        if (n > 0) {
          if (*lenp < dst.count && dst.data) {
            int64_t take = (dst.count - *lenp) < (int64_t)n ? (dst.count - *lenp) : (int64_t)n;
            memcpy(dst.data + *lenp, scratch, (size_t)take);
          }
          *lenp += (int64_t)n;
        } else if (n == 0) { close(*fdp); *fdp = -1; break; }
        else if (errno == EINTR) continue;
        else break;
      }
    }
    if (!reaped) {
      pid_t w = waitpid(pid, &st, (op[0] >= 0 || ep[0] >= 0 || limit_ns > 0) ? WNOHANG : 0);
      if (w == pid) reaped = 1;
      else if (limit_ns > 0) {
        uint64_t now_ns = cxhost_clock_monotonic();
        if (now_ns > start_ns && (now_ns - start_ns) >= limit_ns) {
          kill(pid, SIGKILL);
          while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
          reaped = 1; timed_out = 1;
        }
      }
    }
  }
  if (status_out.data && status_out.count >= 5) {
    status_out.data[0] = olen;
    status_out.data[1] = elen;
    status_out.data[2] = WIFEXITED(st) ? (int64_t)WEXITSTATUS(st) : 0;
    status_out.data[3] = WIFSIGNALED(st) ? (int64_t)WTERMSIG(st) : 0;
    status_out.data[4] = timed_out ? 1 : 0;
  }
  if (xerr != 0) return -1;
  if (timed_out) return -2;
  if (WIFEXITED(st)) return (int32_t)WEXITSTATUS(st);
  if (WIFSIGNALED(st)) return 128 + (int32_t)WTERMSIG(st);
  return 1;
}

int32_t cxhost_spawn_bg_detached(coax_rv_u8 argv_blob, int32_t argc) {
  char *abuf = NULL, **avec = NULL;
  if (argc <= 0 || argc > CXHOST_ARGV_MAX || cxhost_unpack_nul_vec(argv_blob, argc, &abuf, &avec) != 0) return -1;
  posix_spawn_file_actions_t fa; posix_spawnattr_t attr;
  posix_spawn_file_actions_init(&fa); posix_spawnattr_init(&attr);
  posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0);
  posix_spawn_file_actions_addopen(&fa, 1, "/dev/null", O_WRONLY, 0);
  posix_spawn_file_actions_addopen(&fa, 2, "/dev/null", O_WRONLY, 0);
  posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETPGROUP);
  posix_spawnattr_setpgroup(&attr, 0);
  pid_t pid = 0;
  int rc = posix_spawnp(&pid, avec[0], &fa, &attr, avec, environ);
  posix_spawn_file_actions_destroy(&fa); posix_spawnattr_destroy(&attr);
  free(abuf); free(avec);
  return rc == 0 ? 0 : -1;
}

int32_t cxhost_execv_replace(coax_rv_u8 argv_blob, int32_t argc) {
  char *abuf = NULL, **avec = NULL;
  if (argc <= 0 || argc > CXHOST_ARGV_MAX || cxhost_unpack_nul_vec(argv_blob, argc, &abuf, &avec) != 0) return -1;
  execv(avec[0], avec);
  free(abuf); free(avec);
  return -1;
}

typedef struct {
  pid_t    pid;
  int      fd;
  int32_t  item;
  uint64_t start_ns;
  uint8_t *buf;
  size_t   len, cap;
} CxBatchSlot;

int32_t cxhost_run_batch_procs(coax_rv_u8 exe, coax_rv_u8 args_blob, coax_rv_s64 arg_spans,
                               int32_t max_jobs, int32_t timeout_ms, int32_t stop_on_fail,
                               coax_v_u8 out_blob, coax_v_s64 results_out) {
  char cexe[CXHOST_PATH_MAX];
  if (!cxhost_rv_to_cstr(exe, cexe) || arg_spans.count < 0 || (arg_spans.count % 2) != 0) return -1;
  int32_t total = (int32_t)(arg_spans.count / 2);
  if (total == 0) return 0;
  if (!results_out.data || results_out.count < (int64_t)total * 5) return -1;
  memset(results_out.data, 0, (size_t)total * 5 * sizeof(int64_t));
  int32_t jobs = max_jobs < 1 ? 1 : (max_jobs > 64 ? 64 : max_jobs);
  CxBatchSlot slots[64];
  memset(slots, 0, sizeof(slots));
  for (int i = 0; i < 64; i++) { slots[i].pid = -1; slots[i].fd = -1; }
  uint64_t limit_ns = timeout_ms > 0 ? (uint64_t)timeout_ms * 1000000ULL : 0ULL;
  int32_t next_item = 0, live = 0, halted = 0, overflow = 0;
  int64_t out_used = 0;
  while ((next_item < total && !halted) || live > 0) {
    while (next_item < total && !halted && live < jobs) {
      int si = -1;
      for (int i = 0; i < jobs; i++) if (slots[i].pid < 0 && slots[i].fd < 0) { si = i; break; }
      if (si < 0) break;
      int64_t boff = arg_spans.data[next_item * 2], acnt = arg_spans.data[next_item * 2 + 1];
      int32_t idx = next_item++;
      if (boff < 0 || acnt < 0 || acnt > 16 || (acnt > 0 && (!args_blob.data || boff >= args_blob.count))) {
        results_out.data[idx * 5] = -1; halted = stop_on_fail ? 1 : halted; continue;
      }
      char *av[20]; av[0] = cexe;
      int64_t p = boff; int bad = 0;
      for (int64_t a = 0; a < acnt; a++) {
        if (p >= args_blob.count) { bad = 1; break; }
        av[1 + a] = (char *)(uintptr_t)(args_blob.data + p);
        const void *z = memchr(args_blob.data + p, '\0', (size_t)(args_blob.count - p));
        if (!z) { bad = 1; break; }
        p = (int64_t)((const uint8_t *)z - args_blob.data) + 1;
      }
      av[1 + acnt] = NULL;
      int pfd[2] = {-1, -1};
      if (bad || pipe(pfd) != 0) { results_out.data[idx * 5] = -1; if (stop_on_fail) halted = 1; continue; }
      posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
      posix_spawn_file_actions_adddup2(&fa, pfd[1], STDOUT_FILENO);
      posix_spawn_file_actions_addopen(&fa, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
      posix_spawn_file_actions_addclose(&fa, pfd[0]);
      posix_spawn_file_actions_addclose(&fa, pfd[1]);
      pid_t cpid = 0;
      int err = posix_spawnp(&cpid, cexe, &fa, NULL, av, environ);
      posix_spawn_file_actions_destroy(&fa);
      close(pfd[1]);
      if (err != 0) { close(pfd[0]); results_out.data[idx * 5] = -1; if (stop_on_fail) halted = 1; continue; }
      (void)fcntl(pfd[0], F_SETFL, O_NONBLOCK);
      slots[si].pid = cpid; slots[si].fd = pfd[0]; slots[si].item = idx;
      slots[si].start_ns = cxhost_clock_monotonic(); slots[si].len = 0;
      if (slots[si].buf) memset(slots[si].buf, 0, 8u);
      live++;
    }
    if (live == 0) break;
    struct pollfd pfds[64]; int nf = 0;
    for (int i = 0; i < jobs; i++) if (slots[i].fd >= 0) pfds[nf++] = (struct pollfd){slots[i].fd, POLLIN, 0};
    if (nf > 0) (void)poll(pfds, (nfds_t)nf, 5);
    else cxhost_sleep_ms(1);
    uint8_t tmp[4096];
    for (int i = 0; i < jobs; i++) {
      CxBatchSlot *s = &slots[i];
      while (s->fd >= 0) {
        ssize_t n = read(s->fd, tmp, sizeof(tmp));
        if (n > 0) {
          if (s->len + (size_t)n > s->cap) {
            size_t nc = s->cap ? s->cap * 2 : 256;
            while (nc < s->len + (size_t)n) nc *= 2;
            uint8_t *nb = (uint8_t *)realloc(s->buf, nc + 8u);
            if (nb) { memset(nb + s->len, 0, (nc - s->len) + 8u); s->buf = nb; s->cap = nc; }
          }
          if (s->buf && s->len + (size_t)n <= s->cap) { memcpy(s->buf + s->len, tmp, (size_t)n); s->len += (size_t)n; memset(s->buf + s->len, 0, 8u); }
        } else if (n == 0) { close(s->fd); s->fd = -1; break; }
        else if (errno == EINTR) continue;
        else break;
      }
      if (s->pid > 0) {
        int st = 0, tout = 0;
        pid_t w = waitpid(s->pid, &st, WNOHANG);
        if (w == 0 && limit_ns > 0) {
          uint64_t now_ns = cxhost_clock_monotonic();
          if (now_ns > s->start_ns && (now_ns - s->start_ns) >= limit_ns) {
            kill(s->pid, SIGKILL);
            while (waitpid(s->pid, &st, 0) < 0 && errno == EINTR) {}
            w = s->pid; tout = 1;
          }
        }
        if (w == s->pid) {
          while (s->fd >= 0) {
            ssize_t n = read(s->fd, tmp, sizeof(tmp));
            if (n > 0 && s->buf && s->len + (size_t)n <= s->cap) { memcpy(s->buf + s->len, tmp, (size_t)n); s->len += (size_t)n; memset(s->buf + s->len, 0, 8u); }
            else { close(s->fd); s->fd = -1; break; }
          }
          int64_t *r = results_out.data + s->item * 5;
          r[0] = tout ? -2 : (WIFEXITED(st) ? 1 : (WIFSIGNALED(st) ? 2 : -1));
          r[1] = WIFEXITED(st) ? (int64_t)WEXITSTATUS(st) : 0;
          r[2] = WIFSIGNALED(st) ? (int64_t)WTERMSIG(st) : 0;
          r[3] = out_used;
          r[4] = (int64_t)s->len;
          if (s->len > 0) {
            if (out_used + (int64_t)s->len <= out_blob.count && out_blob.data)
              memcpy(out_blob.data + out_used, s->buf, s->len);
            else overflow = 1;
            out_used += (int64_t)s->len;
          }
          if (stop_on_fail && (r[0] != 1 || r[1] != 0)) halted = 1;
          s->pid = -1; live--;
        }
      }
    }
  }
  for (int i = 0; i < 64; i++) free(slots[i].buf);
  return overflow ? -2 : next_item;
}

int32_t cxhost_pipe_open(coax_v_s32 fds_out) {
  int p[2] = {-1, -1};
  if (!fds_out.data || fds_out.count < 2 || pipe(p) != 0) return -1;
  (void)fcntl(p[0], F_SETFD, FD_CLOEXEC); (void)fcntl(p[1], F_SETFD, FD_CLOEXEC);
  fds_out.data[0] = p[0]; fds_out.data[1] = p[1];
  return 0;
}

int32_t cxhost_fork_child(void) { fflush(stdout); fflush(stderr); return (int32_t)fork(); }
void    cxhost_exit_now(int32_t code) { fflush(stdout); fflush(stderr); _exit(code); }
int32_t cxhost_kill_pid(int32_t pid, int32_t sig) { return (pid > 0 || pid < -1) && kill((pid_t)pid, sig) == 0 ? 0 : -1; }

int32_t cxhost_waitpid_one(int32_t pid, int32_t nohang, coax_v_s32 status4_out) {
  int st = 0; pid_t w;
  do { w = waitpid((pid_t)pid, &st, nohang ? WNOHANG : 0); } while (w < 0 && errno == EINTR);
  if (w <= 0) return (int32_t)w;
  if (status4_out.data && status4_out.count >= 4) {
    status4_out.data[0] = WIFEXITED(st) ? 1 : 0;
    status4_out.data[1] = WIFEXITED(st) ? (int32_t)WEXITSTATUS(st) : 0;
    status4_out.data[2] = WIFSIGNALED(st) ? 1 : 0;
    status4_out.data[3] = WIFSIGNALED(st) ? (int32_t)WTERMSIG(st) : 0;
  }
  return (int32_t)w;
}

static struct { uint8_t *ptr; int64_t len; } g_cxhost_shm[CXHOST_SHM_MAX];

int32_t cxhost_shm_open(int64_t byte_len) {
  if (byte_len <= 0) return -1;
  int slot = -1;
  for (int i = 0; i < CXHOST_SHM_MAX; i++) if (!g_cxhost_shm[i].ptr) { slot = i; break; }
  if (slot < 0) return -1;
  size_t aligned = ((size_t)byte_len + 4095u) & ~(size_t)4095u;
  void *m = mmap(NULL, aligned, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  if (m == MAP_FAILED) return -1;
  g_cxhost_shm[slot].ptr = (uint8_t *)m;
  g_cxhost_shm[slot].len = (int64_t)aligned;
  return (int32_t)slot;
}

int32_t cxhost_shm_close(int32_t shm_id) {
  if (shm_id < 0 || shm_id >= CXHOST_SHM_MAX || !g_cxhost_shm[shm_id].ptr) return -1;
  (void)munmap(g_cxhost_shm[shm_id].ptr, (size_t)g_cxhost_shm[shm_id].len);
  g_cxhost_shm[shm_id].ptr = NULL; g_cxhost_shm[shm_id].len = 0;
  return 0;
}

int64_t cxhost_shm_atomic_next(int32_t shm_id, int64_t slot_idx) {
  if (shm_id < 0 || shm_id >= CXHOST_SHM_MAX || !g_cxhost_shm[shm_id].ptr || slot_idx < 0 || (slot_idx + 1) * 8 > g_cxhost_shm[shm_id].len) return -1;
  int64_t *p = (int64_t *)(void *)(g_cxhost_shm[shm_id].ptr + slot_idx * 8);
  return __atomic_fetch_add(p, 1, __ATOMIC_SEQ_CST);
}

void cxhost_shm_u8_set(int32_t shm_id, int64_t byte_off, uint8_t val) {
  if (shm_id >= 0 && shm_id < CXHOST_SHM_MAX && g_cxhost_shm[shm_id].ptr && byte_off >= 0 && byte_off < g_cxhost_shm[shm_id].len)
    __atomic_store_n(g_cxhost_shm[shm_id].ptr + byte_off, val, __ATOMIC_RELEASE);
}

uint8_t cxhost_shm_u8_get(int32_t shm_id, int64_t byte_off) {
  if (shm_id < 0 || shm_id >= CXHOST_SHM_MAX || !g_cxhost_shm[shm_id].ptr || byte_off < 0 || byte_off >= g_cxhost_shm[shm_id].len) return 0;
  return __atomic_load_n(g_cxhost_shm[shm_id].ptr + byte_off, __ATOMIC_ACQUIRE);
}

void cxhost_shm_s64_set(int32_t shm_id, int64_t slot_idx, int64_t val) {
  if (shm_id >= 0 && shm_id < CXHOST_SHM_MAX && g_cxhost_shm[shm_id].ptr && slot_idx >= 0 && (slot_idx + 1) * 8 <= g_cxhost_shm[shm_id].len)
    __atomic_store_n((int64_t *)(void *)(g_cxhost_shm[shm_id].ptr + slot_idx * 8), val, __ATOMIC_RELEASE);
}

int64_t cxhost_shm_s64_get(int32_t shm_id, int64_t slot_idx) {
  if (shm_id < 0 || shm_id >= CXHOST_SHM_MAX || !g_cxhost_shm[shm_id].ptr || slot_idx < 0 || (slot_idx + 1) * 8 > g_cxhost_shm[shm_id].len) return 0;
  return __atomic_load_n((int64_t *)(void *)(g_cxhost_shm[shm_id].ptr + slot_idx * 8), __ATOMIC_ACQUIRE);
}

#ifdef COAX_PURE_C11_DRIVER
#define CX_ESZ(f) sizeof(*((coax_t_CDRV_HostMem *)0)->f.data)
static const size_t k_cdrv_esz[] = {
  CX_ESZ(bytes), CX_ESZ(ints), CX_ESZ(u64s), CX_ESZ(u32s), CX_ESZ(s32s), CX_ESZ(bools), CX_ESZ(strs), CX_ESZ(lx_tokens),
  CX_ESZ(unit_tokens), CX_ESZ(su_tokens), CX_ESZ(su_loads), CX_ESZ(su_exports), CX_ESZ(ps_tokens), CX_ESZ(ps_nodes), CX_ESZ(ck_nodes), CX_ESZ(ck_types),
  CX_ESZ(ck_locals), CX_ESZ(ck_errors), CX_ESZ(ck_aliases), CX_ESZ(ck_exports), CX_ESZ(ck_loads), CX_ESZ(ck_bqueries), CX_ESZ(bs_origins), CX_ESZ(ck_reffects),
  CX_ESZ(ck_rreports), CX_ESZ(ag_nodes), CX_ESZ(ag_types), CX_ESZ(ag_units), CX_ESZ(ag_diags), CX_ESZ(ag_locs), CX_ESZ(evm_storages), CX_ESZ(evm_vals),
  CX_ESZ(evm_strs), CX_ESZ(evm_holders), CX_ESZ(eve_locals), CX_ESZ(eve_decvals), CX_ESZ(eve_opencost), CX_ESZ(eve_costrows), CX_ESZ(eve_profrows), CX_ESZ(eve_notes),
  CX_ESZ(eve_txlogs), CX_ESZ(eve_txseen), CX_ESZ(eve_txwork), CX_ESZ(eve_lent), CX_ESZ(ety_ctvals), CX_ESZ(ert_spans), CX_ESZ(ert_uranges), CX_ESZ(ert_granges),
  CX_ESZ(ecb_notes), CX_ESZ(ecb_txlocs), CX_ESZ(ecb_scopes), CX_ESZ(ecb_retained), CX_ESZ(ety_txitems), CX_ESZ(tep_syms), CX_ESZ(tep_doms), CX_ESZ(pva_dags),
  CX_ESZ(pva_ctxs), CX_ESZ(eff_procs), CX_ESZ(ef_edges), CX_ESZ(ef_sites), CX_ESZ(ec_procs), CX_ESZ(ec_edges), CX_ESZ(ec_sites), CX_ESZ(kc_rows),
  CX_ESZ(drc_defs), CX_ESZ(drc_vals), CX_ESZ(drq_units), CX_ESZ(drq_descs), CX_ESZ(drq_decls), CX_ESZ(drq_refs), CX_ESZ(drq_gens), CX_ESZ(d_types),
  CX_ESZ(d_fields), CX_ESZ(d_values), CX_ESZ(ddg_units), CX_ESZ(ddg_gens), CX_ESZ(dmf_pkgs), CX_ESZ(dab_blanks), CX_ESZ(ps_imports), CX_ESZ(su_edges),
  CX_ESZ(dsc_spans), CX_ESZ(dsc_owners), CX_ESZ(dsc_ledges), CX_ESZ(dsc_aliases), CX_ESZ(hsl_units), CX_ESZ(hsl_aliases), CX_ESZ(hsl_exports), CX_ESZ(hsl_gens),
  CX_ESZ(tep_retained), CX_ESZ(cnp_diags), CX_ESZ(cnp_gens), CX_ESZ(cnp_sums), CX_ESZ(cnp_callees), CX_ESZ(cnp_intervals), CX_ESZ(sp_edges), CX_ESZ(efr_grants),
  CX_ESZ(efr_spans), CX_ESZ(efr_eqs), CX_ESZ(ssu_recs), CX_ESZ(ssu_frames), CX_ESZ(ssu_cinfos), CX_ESZ(ssu_hedges), CX_ESZ(ssu_gnodes), CX_ESZ(ssu_wsteps),
  CX_ESZ(sb_nodes), CX_ESZ(sb_edges), CX_ESZ(ecd_sprocs), CX_ESZ(ert_hedges), CX_ESZ(ecd_centries), CX_ESZ(ecd_cdoms), CX_ESZ(ecb_msites), CX_ESZ(lsp_gens),
  CX_ESZ(lsp_sums), CX_ESZ(lsp_syms), CX_ESZ(lsp_slots), CX_ESZ(glp_units), CX_ESZ(glp_gens), CX_ESZ(glp_goals), CX_ESZ(glp_vars), CX_ESZ(glp_spans),
  CX_ESZ(pva_preps), CX_ESZ(pva_cones), CX_ESZ(pva_models), CX_ESZ(pva_states), CX_ESZ(pva_rets), CX_ESZ(pva_reports), CX_ESZ(sht_tslots), CX_ESZ(sht_entries),
  CX_ESZ(sht_pnames), CX_ESZ(sht_scopes), CX_ESZ(svt_scopes), CX_ESZ(cma_facts), CX_ESZ(cma_diags), CX_ESZ(cma_arrays), CX_ESZ(cma_ranges), CX_ESZ(cma_gidxs),
  CX_ESZ(egn_nivs), CX_ESZ(egn_notes), CX_ESZ(nc_procs), CX_ESZ(nc_checks), CX_ESZ(nc_edges), CX_ESZ(vrp_sites), CX_ESZ(vrp_notes), CX_ESZ(vrm_mutants),
  CX_ESZ(vrm_slots), CX_ESZ(vrm_dspans), CX_ESZ(vrr_ritems), CX_ESZ(vrr_preps), CX_ESZ(vrr_surv), CX_ESZ(evl_doms), CX_ESZ(drr_units), CX_ESZ(drr_gens),
  CX_ESZ(drr_mods), CX_ESZ(drr_defers), CX_ESZ(drr_tlites), CX_ESZ(cch_rawtoks), CX_ESZ(cch_gens), CX_ESZ(cch_ulex), CX_ESZ(cch_decls), CX_ESZ(ccr_umetas),
  CX_ESZ(ccr_ledges), CX_ESZ(ccr_aedges), CX_ESZ(ccr_deps), CX_ESZ(ccr_spans), CX_ESZ(ccr_punits), CX_ESZ(ccr_pbinds), CX_ESZ(ccr_preads), CX_ESZ(ccr_pdecls),
  CX_ESZ(ccr_devstats), CX_ESZ(drs_toks), CX_ESZ(drs_decls), CX_ESZ(drs_ranges), CX_ESZ(drs_items), CX_ESZ(drs_uspans), CX_ESZ(drs_umetas), CX_ESZ(drs_errs),
  CX_ESZ(drs_caps), CX_ESZ(ddg_dcosts), CX_ESZ(ddg_tphases), CX_ESZ(ddg_tworks), CX_ESZ(ddg_tchecks), CX_ESZ(ddg_tcaps), CX_ESZ(ddg_cons), CX_ESZ(ddg_tlibs),
  CX_ESZ(ctir_procs), CX_ESZ(ctir_insts), CX_ESZ(ctir_tags), CX_ESZ(ctir_mslots), CX_ESZ(drv_watched), CX_ESZ(drv_tspans), CX_ESZ(drj_rholders), CX_ESZ(drj_hrows),
  CX_ESZ(dca_pkgs), CX_ESZ(dcr_rentries), CX_ESZ(dcr_nrows), CX_ESZ(dcr_nrcons), CX_ESZ(dcr_nicons), CX_ESZ(dcr_ctimes), CX_ESZ(dcr_hrows), CX_ESZ(dcr_eclaims),
  CX_ESZ(dpl_mchunks), CX_ESZ(dpl_cslots), CX_ESZ(dpl_mresults), CX_ESZ(dsc_htoks), CX_ESZ(ctp_owrites)
};
_Static_assert(sizeof(k_cdrv_esz) / sizeof(k_cdrv_esz[0]) == 205 && sizeof(coax_t_CDRV_HostMem) == 205 * sizeof(coax_v_u8), "CDRV_HostMem ABI");

#ifndef MAP_ANON
#define MAP_ANON MAP_ANONYMOUS
#endif
#ifdef __SANITIZE_ADDRESS__
#define CX_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define CX_ASAN 1
#else
#define CX_ASAN 0
#endif
#else
#define CX_ASAN 0
#endif
static struct { void *data; int64_t count; } g_cxhost_raw[2][205];
static uint8_t g_cxhost_dirty[2][205];
static coax_t_CDRV_HostMem g_cxhost_active_mem[2];

#ifndef MAP_NORESERVE
#define MAP_NORESERVE 0
#endif
#define CXHOST_BUF_GUARD_BYTES 8u
static void *cx_valloc(size_t n, size_t esz) {
  size_t len = ((n * esz) + CXHOST_BUF_GUARD_BYTES + 4095u) & ~(size_t)4095u;
  void *p = mmap(NULL, len ? len : 4096u, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_NORESERVE, -1, 0);
  return p == MAP_FAILED ? NULL : p;
}
static void cx_vfree(void *p, size_t n, size_t esz) {
  if (!p) return;
  size_t len = ((n * esz) + CXHOST_BUF_GUARD_BYTES + 4095u) & ~(size_t)4095u;
  (void)munmap(p, len ? len : 4096u);
}

void cxhost_zero_field(int32_t idx, int32_t fld) {
  int m = (idx == 0) ? 0 : 1;
  if (fld < 0 || fld >= 205 || !g_cxhost_raw[m][fld].data) return;
  if (!g_cxhost_dirty[m][fld]) { g_cxhost_dirty[m][fld] = 1; return; }
  size_t raw_len = (size_t)g_cxhost_raw[m][fld].count * k_cdrv_esz[fld] + CXHOST_BUF_GUARD_BYTES;
  size_t len = (raw_len + 4095u) & ~(size_t)4095u;
  (void)mmap(g_cxhost_raw[m][fld].data, len ? len : 4096u, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_FIXED | MAP_NORESERVE, -1, 0);
}

void cxhost_exec_lib_child(int32_t idx, coax_rv_s64 args, coax_rv_u8 target_b, coax_rv_u8 jdir_b) {
  int m = (idx == 0) ? 0 : 1;
  memset(g_cxhost_dirty[m], 1, sizeof(g_cxhost_dirty[m]));
  HEV_lib_child_entry(g_cxhost_active_mem[m], args, target_b, jdir_b);
}

int main(int argc, char **argv) {
  (void)cxhost_clock_monotonic();
  cxhost_set_process_args(argc, argv);
  const _Bool is_res = (argc >= 3 && argv[1] && argv[2] && strcmp(argv[1], "serve") == 0 && strcmp(argv[2], "--resident") == 0);
  _Bool big = 0;
  for (int i = 1; i < argc; i++) if (argv[i] && (strstr(argv[i], "coax-driver") || strstr(argv[i], "compiler.coax"))) big = 1;
  for (int m = 0; m < 2; m++) {
    if (m == 0 && !is_res) continue;
    for (int f = 0; f < 205; f++) {
      int64_t bcap = (f == 0) ? 8589934592LL : (f == 1) ? 1073741824LL : (f == 5 || f == 6) ? 134217728 : (f == 31) ? 67108864
                   : (f <= 4 || (f >= 12 && f <= 15) || f == 17 || f == 22 || f == 25 || f == 29 || f == 30 || f == 32 || f == 45 || (f >= 48 && f <= 62) || f == 94 || f == 113 || f == 114 || f == 154 || f == 155) ? 33554432
                   : 8388608;
      int64_t cap = big ? bcap : ((bcap / 2 > 2097152) ? bcap / 2 : 2097152);
      if (k_cdrv_esz[f] > 2048) {
        int64_t mcap = (k_cdrv_esz[f] > 65536) ? 64 : 2048;
        if (cap > mcap) cap = mcap;
      }
      g_cxhost_raw[m][f].data = cx_valloc((size_t)cap, k_cdrv_esz[f]);
      if (!g_cxhost_raw[m][f].data) { fprintf(stderr, "coax: out of host memory\n"); return 1; }
      g_cxhost_raw[m][f].count = cap;
    }
  }
  for (;;) {
    coax_t_CDRV_HostMem mem0, mem1;
    memcpy(&mem0, g_cxhost_raw[0], sizeof(mem0));
    memcpy(&mem1, g_cxhost_raw[1], sizeof(mem1));
    g_cxhost_active_mem[0] = mem0;
    g_cxhost_active_mem[1] = mem1;
    int64_t grow[3] = {0, 0, 0};
    int64_t rc = CDRV_run(mem0, mem1, (coax_v_s64){grow, 3});
    if (rc == -101) rc = CDRV_run_mutate(mem0, mem1, (coax_v_s64){grow, 3});
    else if (rc == -102) rc = CDRV_run_query_tv(mem0, mem1, (coax_v_s64){grow, 3});
    else if (rc == -103) rc = CDRV_run_frontend(mem0, mem1, (coax_v_s64){grow, 3});
    else if (rc == -104) rc = CDRV_run_check_test(mem0, mem1, (coax_v_s64){grow, 3});
    else if (rc == -105) rc = CDRV_run_build(mem0, mem1, (coax_v_s64){grow, 3});
    else if (rc == -106) rc = CDRV_run_inspect(mem0, mem1, (coax_v_s64){grow, 3});
    if (rc != -99) return (int)rc;
    int m = (grow[0] == 0) ? 0 : 1, f = (int)grow[1];
    if (f < 0 || f >= 205) return 1;
    int64_t cur = g_cxhost_raw[m][f].count, nxt = cur * 2 > grow[2] + 1024 ? cur * 2 : grow[2] + 1024;
    void *np = cx_valloc((size_t)nxt, k_cdrv_esz[f]);
    if (!np) { fprintf(stderr, "coax: out of host memory\n"); return 1; }
    if (m == 0 && g_cxhost_raw[m][f].data && cur > 0 && (CX_ASAN || g_cxhost_dirty[m][f])) memcpy(np, g_cxhost_raw[m][f].data, (size_t)cur * k_cdrv_esz[f]);
    cx_vfree(g_cxhost_raw[m][f].data, (size_t)cur, k_cdrv_esz[f]);
    g_cxhost_raw[m][f].data = np;
    g_cxhost_raw[m][f].count = nxt;
    memset(g_cxhost_dirty[m], 1, sizeof(g_cxhost_dirty[m]));
    if (m != 0) g_cxhost_dirty[m][f] = 0;
  }
}
#endif
