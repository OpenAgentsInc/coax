// Minimal C11 OS host shim for Coax compiler I/O, locking, process spawn, and clock (R25, #34).
// Zero C++ STL; statically bounded stack frames verified via -fstack-usage and coax.stack.v1.
#ifdef __APPLE__
#define _DARWIN_C_SOURCE 1
#else
#define _GNU_SOURCE 1
#define _DEFAULT_SOURCE 1
#define _POSIX_C_SOURCE 200809L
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
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifdef __APPLE__
#include <sys/event.h>
#include <sys/sysctl.h>
#endif
#ifdef __linux__
#include <sched.h>
#include <sys/prctl.h>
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

int32_t cxhost_send_head(int32_t fd, const uint8_t *head16, int32_t pass_stdio) {
  if (fd < 0 || !head16) return 0;
  union { struct cmsghdr hdr; uint8_t buf[64]; } ctrl;
  if (CMSG_SPACE(3 * sizeof(int)) > sizeof(ctrl.buf)) return 0;
  memset(&ctrl, 0, sizeof(ctrl));
  uint8_t lh[16]; memcpy(lh, head16, 16);
  struct iovec io = {lh, 16}; struct msghdr msg; memset(&msg, 0, sizeof(msg));
  msg.msg_iov = &io; msg.msg_iovlen = 1;
  if (pass_stdio) {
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
