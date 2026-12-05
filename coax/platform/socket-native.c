/* TCP client sockets for Coax; see socket-native.h for the contract. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define _POSIX_C_SOURCE 200809L
#define _DARWIN_C_SOURCE 1
#include "socket-native.h"
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <limits.h>
#include <sys/un.h>
#include <sys/stat.h>

#ifndef IPV6_JOIN_GROUP
#define IPV6_JOIN_GROUP IPV6_ADD_MEMBERSHIP
#endif

static int cxsock_span_ok(const void *data, int64_t count, size_t width) {
  if (count < 0 || (uint64_t)count > SIZE_MAX / width) return 0;
  size_t bytes = (size_t)count * width;
  if (bytes == 0) return 1;
  return data != NULL && (uintptr_t)data <= UINTPTR_MAX - (bytes - 1);
}

typedef struct {
  int fd;                 /* -1 when the slot is free */
  int64_t in_count;
  unsigned char in[CXSOCK_MAX_IN];
  int64_t out_count;
  unsigned char *out;     /* CXSOCK_MAX_OUT bytes, allocated on connect */
  int port;               /* a listener's bound port; 0 for a connection */
  int connecting;         /* 1 while non-blocking connect handshake is pending */
  char peer_ip[64];
  int64_t peer_len;
} cxsock_slot;

static cxsock_slot cxsock_slots[CXSOCK_MAX];
static int cxsock_ready = 0;
static pthread_mutex_t cxsock_mu = PTHREAD_MUTEX_INITIALIZER;
static _Thread_local char cxsock_host[CXSOCK_MAX_HOST + 1];
static _Thread_local int cxsock_host_len = 0;
static _Thread_local int cxsock_host_bad = 0;

static void cxsock_init(void) {
  pthread_mutex_lock(&cxsock_mu);
  if (!cxsock_ready) {
    for (int i = 0; i < CXSOCK_MAX; i++) { cxsock_slots[i].fd = -1; cxsock_slots[i].out = NULL; }
    signal(SIGPIPE, SIG_IGN);
    cxsock_ready = 1;
  }
  pthread_mutex_unlock(&cxsock_mu);
}

static int64_t cxsock_take(int fd, int port);

static cxsock_slot *cxsock_get(int64_t h) {
  cxsock_init();
  if (h < 0 || h >= CXSOCK_MAX || cxsock_slots[h].fd < 0) return NULL;
  return &cxsock_slots[h];
}

int64_t cxsock_now_ms(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

int64_t cxsock_host_push(int64_t byte) {
  if (byte <= 0 || byte > 255 || cxsock_host_len >= CXSOCK_MAX_HOST) { cxsock_host_bad = 1; return CXSOCK_FULL; }
  cxsock_host[cxsock_host_len++] = (char)byte;
  return 0;
}

static int cxsock_wait(int fd, short events, int64_t deadline) {
  for (;;) {
    int64_t left = deadline < 0 ? -1 : deadline - cxsock_now_ms();
    if (deadline >= 0 && left < 0) left = 0;
    struct pollfd p = { fd, events, 0 };
    int r = poll(&p, 1, left > 2147483647 ? 2147483647 : (int)left);
    if (r < 0 && errno == EINTR) continue;
    if (r < 0) return CXSOCK_ERROR;
    if (r == 0) return CXSOCK_TIMEOUT;
    return 0;
  }
}

int64_t cxsock_connect(int64_t port, int64_t timeout_ms) {
  cxsock_init();
  int bad = cxsock_host_bad || cxsock_host_len == 0 || port < 1 || port > 65535 || timeout_ms < 0;
  cxsock_host[cxsock_host_len] = 0;
  char host[CXSOCK_MAX_HOST + 1];
  memcpy(host, cxsock_host, sizeof host);
  cxsock_host_len = 0; cxsock_host_bad = 0;
  if (bad) return CXSOCK_ERROR;
  return cxsock_connect_host(host, port, timeout_ms);
}

int64_t cxsock_connect_unix(int64_t timeout_ms) {
  cxsock_init();
  struct sockaddr_un addr;
  int bad = cxsock_host_bad || cxsock_host_len == 0 || cxsock_host_len >= (int)sizeof addr.sun_path || timeout_ms < 0;
  cxsock_host[cxsock_host_len] = 0;
  memset(&addr, 0, sizeof addr);
  addr.sun_family = AF_UNIX;
  if (!bad) memcpy(addr.sun_path, cxsock_host, (size_t)cxsock_host_len);
  cxsock_host_len = 0; cxsock_host_bad = 0;
  if (bad) return CXSOCK_ERROR;
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) return CXSOCK_ERROR;
  fcntl(fd, F_SETFD, FD_CLOEXEC);
  int flags = fcntl(fd, F_GETFL, 0);
  if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) { close(fd); return CXSOCK_ERROR; }
#ifdef SO_NOSIGPIPE
  int one = 1; setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#endif
  if (connect(fd, (struct sockaddr *)&addr, sizeof addr) != 0) {
    if (errno != EINPROGRESS && errno != EAGAIN) { close(fd); return CXSOCK_REFUSED; }
    int w = cxsock_wait(fd, POLLOUT, cxsock_now_ms() + timeout_ms);
    int err = 0; socklen_t len = sizeof err;
    if (w != 0) { close(fd); return w; }
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0 || err != 0) { close(fd); return CXSOCK_REFUSED; }
  }
  return cxsock_take(fd, 0);
}

int64_t cxsock_connect_host(const char *host, int64_t port, int64_t timeout_ms) {
  cxsock_init();
  if (!host || !*host || strlen(host) > CXSOCK_MAX_HOST || port < 1 || port > 65535 || timeout_ms < 0) return CXSOCK_ERROR;
  char service[8];
  snprintf(service, sizeof service, "%d", (int)port);
  struct addrinfo hints, *list = NULL;
  memset(&hints, 0, sizeof hints);
  hints.ai_family = AF_UNSPEC; hints.ai_socktype = SOCK_STREAM; hints.ai_flags = AI_NUMERICSERV;
  if (getaddrinfo(host, service, &hints, &list) != 0 || list == NULL) return CXSOCK_RESOLVE;
  int64_t deadline = cxsock_now_ms() + timeout_ms;
  int64_t result = CXSOCK_REFUSED;
  int fd = -1;
  for (struct addrinfo *a = list; a != NULL; a = a->ai_next) {
    fd = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
    if (fd < 0) { result = CXSOCK_ERROR; continue; }
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) { close(fd); fd = -1; result = CXSOCK_ERROR; continue; }
#ifdef SO_NOSIGPIPE
    int one = 1; setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#endif
    int nodelay = 1; setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof nodelay);
    if (connect(fd, a->ai_addr, a->ai_addrlen) == 0) break;
    if (errno != EINPROGRESS) { close(fd); fd = -1; result = CXSOCK_REFUSED; continue; }
    int w = cxsock_wait(fd, POLLOUT, deadline);
    if (w != 0) { close(fd); fd = -1; result = w; if (w == CXSOCK_TIMEOUT) break; continue; }
    int err = 0; socklen_t len = sizeof err;
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) == 0 && err == 0) break;
    close(fd); fd = -1; result = CXSOCK_REFUSED;
  }
  freeaddrinfo(list);
  if (fd < 0) return result;
  return cxsock_take(fd, 0);
}

static int64_t cxsock_take(int fd, int port) {
  pthread_mutex_lock(&cxsock_mu);
  int slot = -1;
  for (int i = 0; i < CXSOCK_MAX; i++) if (cxsock_slots[i].fd < 0) { slot = i; break; }
  if (slot < 0) { pthread_mutex_unlock(&cxsock_mu); close(fd); return CXSOCK_FULL; }
  cxsock_slot *s = &cxsock_slots[slot];
  if (port == 0 && s->out == NULL) s->out = (unsigned char *)malloc(CXSOCK_MAX_OUT);
  if (port == 0 && s->out == NULL) { pthread_mutex_unlock(&cxsock_mu); close(fd); return CXSOCK_ERROR; }
  s->fd = fd; s->in_count = 0; s->out_count = 0; s->port = port; s->connecting = 0; s->peer_len = 0; s->peer_ip[0] = 0;
  pthread_mutex_unlock(&cxsock_mu);
  return slot;
}

int64_t cxsock_listen(int64_t port) {
  cxsock_init();
  if (port < 0 || port > 65535) return CXSOCK_ERROR;
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return CXSOCK_ERROR;
  fcntl(fd, F_SETFD, FD_CLOEXEC);
  int one = 1; setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  int flags = fcntl(fd, F_GETFL, 0);
  if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) { close(fd); return CXSOCK_ERROR; }
  struct sockaddr_in a; memset(&a, 0, sizeof a);
  a.sin_family = AF_INET; a.sin_port = htons((unsigned short)port); a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0 || listen(fd, 16) != 0) { close(fd); return CXSOCK_REFUSED; }
  socklen_t len = sizeof a;
  if (getsockname(fd, (struct sockaddr *)&a, &len) != 0) { close(fd); return CXSOCK_ERROR; }
  return cxsock_take(fd, ntohs(a.sin_port));
}

int64_t cxsock_listen_ip(int64_t port) {
  cxsock_init();
  int bad = cxsock_host_bad || cxsock_host_len == 0 || cxsock_host_len >= 64 || port < 0 || port > 65535;
  char ip[64];
  if (!bad) { memcpy(ip, cxsock_host, (size_t)cxsock_host_len); ip[cxsock_host_len] = 0; }
  cxsock_host_len = 0; cxsock_host_bad = 0;
  if (bad) return CXSOCK_ERROR;
  struct sockaddr_in a; memset(&a, 0, sizeof a);
  a.sin_family = AF_INET; a.sin_port = htons((unsigned short)port);
  if (inet_pton(AF_INET, ip, &a.sin_addr) != 1) return CXSOCK_ERROR;
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return CXSOCK_ERROR;
  fcntl(fd, F_SETFD, FD_CLOEXEC);
  int one = 1; setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  int flags = fcntl(fd, F_GETFL, 0);
  if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) { close(fd); return CXSOCK_ERROR; }
  if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0 || listen(fd, 16) != 0) { close(fd); return CXSOCK_REFUSED; }
  socklen_t len = sizeof a;
  if (getsockname(fd, (struct sockaddr *)&a, &len) != 0) { close(fd); return CXSOCK_ERROR; }
  return cxsock_take(fd, ntohs(a.sin_port));
}

int64_t cxsock_port(int64_t h) {
  cxsock_slot *s = cxsock_get(h);
  return s == NULL || s->port == 0 ? CXSOCK_ERROR : s->port;
}

int64_t cxsock_listen_unix(void) {
  cxsock_init();
  struct sockaddr_un a;memset(&a,0,sizeof a);a.sun_family=AF_UNIX;
  int bad=cxsock_host_bad || cxsock_host_len<1 || cxsock_host_len>=(int)sizeof a.sun_path;
  if (!bad) memcpy(a.sun_path,cxsock_host,(size_t)cxsock_host_len);
  cxsock_host_len=0;cxsock_host_bad=0;if (bad) return CXSOCK_ERROR;
  struct stat st;
  if (lstat(a.sun_path,&st)==0) {
    if (!S_ISSOCK(st.st_mode) || st.st_uid!=geteuid() || unlink(a.sun_path)!=0) return CXSOCK_REFUSED;
  } else if (errno!=ENOENT) return CXSOCK_REFUSED;
  int fd=socket(AF_UNIX,SOCK_STREAM,0);if (fd<0) return CXSOCK_ERROR;
  fcntl(fd,F_SETFD,FD_CLOEXEC);
  int flags=fcntl(fd,F_GETFL,0);
  if (flags<0 || fcntl(fd,F_SETFL,flags|O_NONBLOCK)<0) {close(fd);return CXSOCK_ERROR;}
  mode_t old=umask(0077);int bound=bind(fd,(struct sockaddr *)&a,sizeof a);umask(old);
  if (bound!=0 || chmod(a.sun_path,0600)!=0 || listen(fd,16)!=0) {close(fd);return CXSOCK_REFUSED;}
  return cxsock_take(fd,-1);
}

int64_t cxsock_peer_self(int64_t h) {
  cxsock_slot *s=cxsock_get(h);if (!s) return 0;
#ifdef __APPLE__
  uid_t uid;gid_t gid;
  return getpeereid(s->fd,&uid,&gid)==0 && uid==geteuid();
#else
  struct {pid_t pid;uid_t uid;gid_t gid;} peer;socklen_t n=sizeof peer;
  return getsockopt(s->fd,SOL_SOCKET,SO_PEERCRED,&peer,&n)==0 && n==sizeof peer && peer.uid==geteuid();
#endif
}

int64_t cxsock_accept(int64_t h, int64_t timeout_ms) {
  cxsock_slot *s = cxsock_get(h);
  if (s == NULL || s->port == 0) return CXSOCK_ERROR;
  int64_t deadline = timeout_ms < 0 ? -1 : cxsock_now_ms() + timeout_ms;
  for (;;) {
    struct sockaddr_storage sa; socklen_t salen = sizeof sa;
    int fd = accept(s->fd, (struct sockaddr *)&sa, &salen);
    if (fd >= 0) {
      fcntl(fd, F_SETFD, FD_CLOEXEC);
      int flags = fcntl(fd, F_GETFL, 0);
      if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) { close(fd); return CXSOCK_ERROR; }
#ifdef SO_NOSIGPIPE
      int one = 1; setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#endif
      int64_t slot = cxsock_take(fd, 0);
      if (slot >= 0) {
        cxsock_slot *cs = &cxsock_slots[slot];
        char pbuf[64]; pbuf[0] = 0;
        if (sa.ss_family == AF_INET) {
          inet_ntop(AF_INET, &((struct sockaddr_in *)&sa)->sin_addr, pbuf, sizeof pbuf);
        } else if (sa.ss_family == AF_INET6) {
          inet_ntop(AF_INET6, &((struct sockaddr_in6 *)&sa)->sin6_addr, pbuf, sizeof pbuf);
        }
        size_t plen = strlen(pbuf);
        if (plen < sizeof cs->peer_ip) {
          memcpy(cs->peer_ip, pbuf, plen + 1);
          cs->peer_len = (int64_t)plen;
        }
      }
      return slot;
    }
    if (errno == EINTR) continue;
    if (errno != EAGAIN && errno != EWOULDBLOCK) return CXSOCK_ERROR;
    int w = cxsock_wait(s->fd, POLLIN, deadline);
    if (w != 0) return w;
  }
}

int64_t cxsock_peer_ip(int64_t h) {
  cxsock_slot *s = cxsock_get(h);
  return s == NULL ? 0 : s->peer_len;
}

int64_t cxsock_peer_byte(int64_t h, int64_t i) {
  cxsock_slot *s = cxsock_get(h);
  if (s == NULL || i < 0 || i >= s->peer_len) return 0;
  return (unsigned char)s->peer_ip[i];
}

int64_t cxsock_write(int64_t h, int64_t byte) {
  cxsock_slot *s = cxsock_get(h);
  if (s == NULL || s->out == NULL || byte < 0 || byte > 255) return CXSOCK_ERROR;
  if (s->out_count >= CXSOCK_MAX_OUT) return CXSOCK_FULL;
  s->out[s->out_count++] = (unsigned char)byte;
  return 0;
}

int64_t cxsock_flush(int64_t h, int64_t timeout_ms) {
  cxsock_slot *s = cxsock_get(h);
  if (s == NULL) return CXSOCK_ERROR;
  int64_t deadline = timeout_ms < 0 ? -1 : cxsock_now_ms() + timeout_ms;
  int64_t at = 0;
  while (at < s->out_count) {
#ifdef MSG_NOSIGNAL
    ssize_t n = send(s->fd, s->out + at, (size_t)(s->out_count - at), MSG_NOSIGNAL);
#else
    ssize_t n = send(s->fd, s->out + at, (size_t)(s->out_count - at), 0);
#endif
    if (n > 0) { at += n; continue; }
    if (n < 0 && errno == EINTR) continue;
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      int w = cxsock_wait(s->fd, POLLOUT, deadline);
      if (w != 0) { s->out_count = 0; return w; }
      continue;
    }
    s->out_count = 0;
    return CXSOCK_ERROR;
  }
  s->out_count = 0;
  return 0;
}

int64_t cxsock_read(int64_t h, int64_t timeout_ms) {
  cxsock_slot *s = cxsock_get(h);
  if (s == NULL) return CXSOCK_ERROR;
  s->in_count = 0;
  int64_t deadline = timeout_ms < 0 ? -1 : cxsock_now_ms() + timeout_ms;
  for (;;) {
    ssize_t n = recv(s->fd, s->in, CXSOCK_MAX_IN, 0);
    if (n > 0) { s->in_count = n; return n; }
    if (n == 0) return CXSOCK_EOF;
    if (errno == EINTR) continue;
    if (errno != EAGAIN && errno != EWOULDBLOCK) return CXSOCK_ERROR;
    int w = cxsock_wait(s->fd, POLLIN, deadline);
    if (w != 0) return w;
  }
}

int64_t cxsock_byte(int64_t h, int64_t i) {
  cxsock_slot *s = cxsock_get(h);
  if (s == NULL || i < 0 || i >= s->in_count) return CXSOCK_ERROR;
  return s->in[i];
}

int cxsock_fd(int64_t h) {
  cxsock_slot *s = cxsock_get(h);
  return s == NULL ? -1 : s->fd;
}

int64_t cxsock_close(int64_t h) {
  cxsock_slot *s = cxsock_get(h);
  if (s == NULL) return CXSOCK_ERROR;
  pthread_mutex_lock(&cxsock_mu);
  int fd = s->fd;
  s->fd = -1; s->in_count = 0; s->out_count = 0; s->port = 0; s->connecting = 0;
  pthread_mutex_unlock(&cxsock_mu);
  if (fd >= 0) close(fd);
  return 0;
}

/* UDP on the loopback; see socket-native.h. */
typedef struct {
  int used, fd, from;
  int64_t in_count, out_count;
  unsigned char in[CXUDP_MAX_BYTES], out[CXUDP_MAX_BYTES];
} cxudp_slot;
static cxudp_slot cxudp_slots[CXUDP_MAX];
static int cxudp_open(int64_t port);
static cxudp_slot *cxudp_get(int64_t h) {
  if (h < 0 || h >= CXUDP_MAX || !cxudp_slots[h].used) return NULL;
  return &cxudp_slots[h];
}
int64_t cxudp_bind(int64_t port) {
  if (port < 0 || port > 65535) return CXSOCK_ERROR;
  pthread_mutex_lock(&cxsock_mu);
  int h = -1;
  for (int i = 0; i < CXUDP_MAX; i++) if (!cxudp_slots[i].used) { h = i; break; }
  if (h >= 0) cxudp_slots[h].used = 1; /* held while the socket is made, so no other thread takes it */
  pthread_mutex_unlock(&cxsock_mu);
  if (h < 0) return CXSOCK_FULL;
  int fd = cxudp_open(port);
  if (fd < 0) { pthread_mutex_lock(&cxsock_mu); cxudp_slots[h].used = 0; pthread_mutex_unlock(&cxsock_mu); return fd; }
  cxudp_slot *s = &cxudp_slots[h];
  s->fd = fd; s->from = 0; s->in_count = 0; s->out_count = 0;
  return h;
}
static int cxudp_open(int64_t port) {
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) return CXSOCK_ERROR;
  struct sockaddr_in a; memset(&a, 0, sizeof a);
  a.sin_family = AF_INET; a.sin_port = htons((uint16_t)port); a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (bind(fd, (struct sockaddr *)&a, sizeof a)) { close(fd); return CXSOCK_REFUSED; }
  fcntl(fd, F_SETFL, O_NONBLOCK); fcntl(fd, F_SETFD, FD_CLOEXEC);
  int big = 4 << 20; setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &big, sizeof big); setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &big, sizeof big);
  return fd;
}
int64_t cxudp_port(int64_t h) {
  cxudp_slot *s = cxudp_get(h);
  if (!s) return CXSOCK_ERROR;
  struct sockaddr_in a; socklen_t n = sizeof a;
  if (getsockname(s->fd, (struct sockaddr *)&a, &n)) return CXSOCK_ERROR;
  return ntohs(a.sin_port);
}
int64_t cxudp_recv(int64_t h) {
  cxudp_slot *s = cxudp_get(h);
  if (!s) return CXSOCK_ERROR;
  struct sockaddr_in a; socklen_t n = sizeof a;
  ssize_t r = recvfrom(s->fd, s->in, sizeof s->in, 0, (struct sockaddr *)&a, &n);
  if (r < 0) return (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) ? CXSOCK_TIMEOUT : CXSOCK_ERROR;
  s->in_count = r; s->from = ntohs(a.sin_port);
  return r;
}
int64_t cxudp_byte(int64_t h, int64_t i) {
  cxudp_slot *s = cxudp_get(h);
  if (!s || i < 0 || i >= s->in_count) return -1;
  return s->in[i];
}
int64_t cxudp_from(int64_t h) { cxudp_slot *s = cxudp_get(h); return s ? s->from : CXSOCK_ERROR; }
int64_t cxudp_put(int64_t h, int64_t byte) {
  cxudp_slot *s = cxudp_get(h);
  if (!s) return CXSOCK_ERROR;
  if (s->out_count >= CXUDP_MAX_BYTES) return CXSOCK_FULL;
  s->out[s->out_count++] = (unsigned char)byte;
  return 0;
}
int64_t cxudp_send(int64_t h, int64_t port) {
  cxudp_slot *s = cxudp_get(h);
  if (!s) return CXSOCK_ERROR;
  struct sockaddr_in a; memset(&a, 0, sizeof a);
  a.sin_family = AF_INET; a.sin_port = htons((uint16_t)port); a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  ssize_t r = sendto(s->fd, s->out, (size_t)s->out_count, 0, (struct sockaddr *)&a, sizeof a);
  s->out_count = 0;
  return r < 0 ? CXSOCK_ERROR : 0;
}
int64_t cxudp_close(int64_t h) {
  cxudp_slot *s = cxudp_get(h);
  if (!s) return CXSOCK_ERROR;
  close(s->fd);
  pthread_mutex_lock(&cxsock_mu); s->used = 0; s->fd = -1; pthread_mutex_unlock(&cxsock_mu);
  return 0;
}

/* Dual-stack WAN & multicast UDP (cxudp2_*) + multi-FD slice TCP/UDP. */
typedef struct {
  int used;
  int fd;
  int family;
  int port;
} cxudp2_slot;

static cxudp2_slot cxudp2_slots[CXUDP2_MAX];

static cxudp2_slot *cxudp2_get(int64_t h) {
  cxsock_init();
  if (h < 0 || h >= CXUDP2_MAX) return NULL;
  pthread_mutex_lock(&cxsock_mu);
  cxudp2_slot *s = (cxudp2_slots[h].used && cxudp2_slots[h].fd >= 0) ? &cxudp2_slots[h] : NULL;
  pthread_mutex_unlock(&cxsock_mu);
  return s;
}

int64_t cxudp2_bind(int64_t family, int64_t port, int64_t reuse) {
  cxsock_init();
  if ((family != 4 && family != 6) || port < 0 || port > 65535) return CXSOCK_ERROR;
  pthread_mutex_lock(&cxsock_mu);
  int h = -1;
  for (int i = 0; i < CXUDP2_MAX; i++) {
    if (!cxudp2_slots[i].used) { h = i; cxudp2_slots[i].used = 1; cxudp2_slots[i].fd = -1; break; }
  }
  pthread_mutex_unlock(&cxsock_mu);
  if (h < 0) return CXSOCK_FULL;

  int af = (family == 4) ? AF_INET : AF_INET6;
  int fd = socket(af, SOCK_DGRAM, 0);
  if (fd < 0) {
    pthread_mutex_lock(&cxsock_mu); cxudp2_slots[h].used = 0; pthread_mutex_unlock(&cxsock_mu);
    return CXSOCK_ERROR;
  }
  fcntl(fd, F_SETFD, FD_CLOEXEC);
  int flags = fcntl(fd, F_GETFL, 0);
  if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
    close(fd);
    pthread_mutex_lock(&cxsock_mu); cxudp2_slots[h].used = 0; pthread_mutex_unlock(&cxsock_mu);
    return CXSOCK_ERROR;
  }
  if (family == 6) {
    int v6only = 1;
    setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof v6only);
  }
  if (reuse != 0) {
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
#ifdef SO_REUSEPORT
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
#endif
  }
  int big = 4 << 20;
  setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &big, sizeof big);
  setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &big, sizeof big);

  int bound_port = 0;
  if (family == 4) {
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0) {
      close(fd);
      pthread_mutex_lock(&cxsock_mu); cxudp2_slots[h].used = 0; pthread_mutex_unlock(&cxsock_mu);
      return CXSOCK_REFUSED;
    }
    socklen_t alen = sizeof a;
    if (getsockname(fd, (struct sockaddr *)&a, &alen) != 0) {
      close(fd);
      pthread_mutex_lock(&cxsock_mu); cxudp2_slots[h].used = 0; pthread_mutex_unlock(&cxsock_mu);
      return CXSOCK_ERROR;
    }
    bound_port = ntohs(a.sin_port);
  } else {
    struct sockaddr_in6 a6;
    memset(&a6, 0, sizeof a6);
    a6.sin6_family = AF_INET6;
    a6.sin6_port = htons((uint16_t)port);
    a6.sin6_addr = in6addr_any;
    if (bind(fd, (struct sockaddr *)&a6, sizeof a6) != 0) {
      close(fd);
      pthread_mutex_lock(&cxsock_mu); cxudp2_slots[h].used = 0; pthread_mutex_unlock(&cxsock_mu);
      return CXSOCK_REFUSED;
    }
    socklen_t alen = sizeof a6;
    if (getsockname(fd, (struct sockaddr *)&a6, &alen) != 0) {
      close(fd);
      pthread_mutex_lock(&cxsock_mu); cxudp2_slots[h].used = 0; pthread_mutex_unlock(&cxsock_mu);
      return CXSOCK_ERROR;
    }
    bound_port = ntohs(a6.sin6_port);
  }

  pthread_mutex_lock(&cxsock_mu);
  cxudp2_slots[h].fd = fd;
  cxudp2_slots[h].family = (int)family;
  cxudp2_slots[h].port = bound_port;
  pthread_mutex_unlock(&cxsock_mu);
  return h;
}

int64_t cxudp2_port(int64_t h) {
  cxudp2_slot *s = cxudp2_get(h);
  return s == NULL ? CXSOCK_ERROR : s->port;
}

int64_t cxudp2_join_mcast4(int64_t h, coax_v_u8 group4, int64_t loop_back) {
  cxudp2_slot *s = cxudp2_get(h);
  if (s == NULL || s->family != 4 || !cxsock_span_ok(group4.data, group4.count, 1) || group4.count != 4) return CXSOCK_ERROR;
  if ((group4.data[0] & 0xF0u) != 0xE0u) return CXSOCK_ERROR;
  unsigned char loop = loop_back ? 1u : 0u;
  setsockopt(s->fd, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof loop);
  unsigned char ttl = 1u;
  setsockopt(s->fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof ttl);
  struct ip_mreq mreq;
  memset(&mreq, 0, sizeof mreq);
  memcpy(&mreq.imr_multiaddr, group4.data, 4);
  mreq.imr_interface.s_addr = htonl(INADDR_ANY);
  if (setsockopt(s->fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof mreq) != 0) {
    if (!loop_back) return CXSOCK_ERROR;
    mreq.imr_interface.s_addr = htonl(INADDR_LOOPBACK);
    if (setsockopt(s->fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof mreq) != 0) return CXSOCK_ERROR;
    struct in_addr lo_if;
    lo_if.s_addr = htonl(INADDR_LOOPBACK);
    setsockopt(s->fd, IPPROTO_IP, IP_MULTICAST_IF, &lo_if, sizeof lo_if);
  }
  return 0;
}

int64_t cxudp2_join_mcast6(int64_t h, coax_v_u8 group16, int64_t loop_back) {
  cxudp2_slot *s = cxudp2_get(h);
  if (s == NULL || s->family != 6 || !cxsock_span_ok(group16.data, group16.count, 1) || group16.count != 16) return CXSOCK_ERROR;
  if (group16.data[0] != 0xFFu) return CXSOCK_ERROR;
  unsigned int loop = loop_back ? 1u : 0u;
  setsockopt(s->fd, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, &loop, sizeof loop);
  unsigned int hops = 1u;
  setsockopt(s->fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops, sizeof hops);
  struct ipv6_mreq mreq;
  memset(&mreq, 0, sizeof mreq);
  memcpy(&mreq.ipv6mr_multiaddr, group16.data, 16);
  mreq.ipv6mr_interface = 0;
  /* Link/interface-local groups (ff01::, ff02::) require an explicit interface on BSD/macOS. */
  int scope = group16.data[1] & 0x0Fu;
  int joined = 0;
  if (scope > 2 && setsockopt(s->fd, IPPROTO_IPV6, IPV6_JOIN_GROUP, &mreq, sizeof mreq) == 0) {
    joined = 1;
  }
  if (!joined) {
    const char *ifnames[4];
    if (loop_back) {
      ifnames[0] = "lo0"; ifnames[1] = "lo"; ifnames[2] = "en0"; ifnames[3] = "eth0";
    } else {
      ifnames[0] = "en0"; ifnames[1] = "eth0"; ifnames[2] = "lo0"; ifnames[3] = "lo";
    }
    for (int i = 0; i < 4; i++) {
      unsigned int idx = if_nametoindex(ifnames[i]);
      if (idx == 0) continue;
      mreq.ipv6mr_interface = idx;
      if (setsockopt(s->fd, IPPROTO_IPV6, IPV6_JOIN_GROUP, &mreq, sizeof mreq) == 0) {
        setsockopt(s->fd, IPPROTO_IPV6, IPV6_MULTICAST_IF, &idx, sizeof idx);
        joined = 1;
        break;
      }
    }
  }
  return joined ? 0 : CXSOCK_ERROR;
}

int64_t cxudp2_sendto(int64_t h, int64_t family, coax_v_u8 addr16, int64_t port, coax_v_u8 payload) {
  cxudp2_slot *s = cxudp2_get(h);
  if (s == NULL || s->family != family || port < 1 || port > 65535) return CXSOCK_ERROR;
  if (!cxsock_span_ok(addr16.data, addr16.count, 1) || !cxsock_span_ok(payload.data, payload.count, 1)) return CXSOCK_ERROR;
  if (payload.count > CXUDP_MAX_BYTES) return CXSOCK_ERROR;
  static const uint8_t empty_byte = 0;
  const void *buf = payload.count > 0 ? (const void *)payload.data : (const void *)&empty_byte;
  ssize_t r;
  if (family == 4) {
    if (addr16.count < 4) return CXSOCK_ERROR;
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    memcpy(&a.sin_addr, addr16.data, 4);
    do {
      r = sendto(s->fd, buf, (size_t)payload.count, 0, (struct sockaddr *)&a, sizeof a);
    } while (r < 0 && errno == EINTR);
  } else if (family == 6) {
    if (addr16.count < 16) return CXSOCK_ERROR;
    struct sockaddr_in6 a6;
    memset(&a6, 0, sizeof a6);
    a6.sin6_family = AF_INET6;
    a6.sin6_port = htons((uint16_t)port);
    memcpy(&a6.sin6_addr, addr16.data, 16);
    do {
      r = sendto(s->fd, buf, (size_t)payload.count, 0, (struct sockaddr *)&a6, sizeof a6);
    } while (r < 0 && errno == EINTR);
  } else {
    return CXSOCK_ERROR;
  }
  if (r < 0) return (errno == EAGAIN || errno == EWOULDBLOCK) ? CXSOCK_TIMEOUT : CXSOCK_ERROR;
  return (int64_t)r;
}

int64_t cxudp2_recvfrom(int64_t h, coax_v_u8 addr16_out, coax_v_s64 meta_out, coax_v_u8 payload_out) {
  cxudp2_slot *s = cxudp2_get(h);
  if (s == NULL) return CXSOCK_ERROR;
  if (!cxsock_span_ok(addr16_out.data, addr16_out.count, 1) || addr16_out.count < 16) return CXSOCK_ERROR;
  if (!cxsock_span_ok(meta_out.data, meta_out.count, sizeof(int64_t)) || meta_out.count < 2) return CXSOCK_ERROR;
  if (!cxsock_span_ok(payload_out.data, payload_out.count, 1)) return CXSOCK_ERROR;
  uint8_t scratch = 0;
  void *buf = payload_out.count > 0 ? (void *)payload_out.data : (void *)&scratch;
  size_t cap = payload_out.count > CXUDP_MAX_BYTES ? (size_t)CXUDP_MAX_BYTES : (size_t)payload_out.count;
  struct sockaddr_storage sa;
  socklen_t salen = sizeof sa;
  ssize_t r;
  do {
    salen = sizeof sa;
    r = recvfrom(s->fd, buf, cap, 0, (struct sockaddr *)&sa, &salen);
  } while (r < 0 && errno == EINTR);
  if (r < 0) return (errno == EAGAIN || errno == EWOULDBLOCK) ? CXSOCK_TIMEOUT : CXSOCK_ERROR;
  memset(addr16_out.data, 0, 16);
  if (sa.ss_family == AF_INET) {
    const struct sockaddr_in *sin = (const struct sockaddr_in *)&sa;
    memcpy(addr16_out.data, &sin->sin_addr, 4);
    meta_out.data[0] = 4;
    meta_out.data[1] = ntohs(sin->sin_port);
  } else if (sa.ss_family == AF_INET6) {
    const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)&sa;
    memcpy(addr16_out.data, &sin6->sin6_addr, 16);
    meta_out.data[0] = 6;
    meta_out.data[1] = ntohs(sin6->sin6_port);
  } else {
    return CXSOCK_ERROR;
  }
  return (int64_t)r;
}

int64_t cxudp2_close(int64_t h) {
  cxsock_init();
  if (h < 0 || h >= CXUDP2_MAX) return CXSOCK_ERROR;
  pthread_mutex_lock(&cxsock_mu);
  if (!cxudp2_slots[h].used) { pthread_mutex_unlock(&cxsock_mu); return CXSOCK_ERROR; }
  int fd = cxudp2_slots[h].fd;
  cxudp2_slots[h].used = 0;
  cxudp2_slots[h].fd = -1;
  cxudp2_slots[h].family = 0;
  cxudp2_slots[h].port = 0;
  pthread_mutex_unlock(&cxsock_mu);
  if (fd >= 0) close(fd);
  return 0;
}

int64_t cxsock_resolve(coax_v_u8 host, coax_v_u8 addrs_out, coax_v_s64 families_out, int64_t max_results) {
  cxsock_init();
  if (!cxsock_span_ok(host.data, host.count, 1) || host.count < 1 || host.count > CXSOCK_MAX_HOST) return CXSOCK_ERROR;
  if (max_results < 1) return CXSOCK_ERROR;
  if (!cxsock_span_ok(addrs_out.data, addrs_out.count, 1) || addrs_out.count / 16 < max_results) return CXSOCK_ERROR;
  if (!cxsock_span_ok(families_out.data, families_out.count, sizeof(int64_t)) || families_out.count < max_results) return CXSOCK_ERROR;
  char hbuf[CXSOCK_MAX_HOST + 1];
  for (int64_t i = 0; i < host.count; i++) {
    if (host.data[i] == 0) return CXSOCK_ERROR;
    hbuf[i] = (char)host.data[i];
  }
  hbuf[host.count] = 0;

  struct addrinfo hints, *list = NULL;
  memset(&hints, 0, sizeof hints);
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  if (getaddrinfo(hbuf, NULL, &hints, &list) != 0 || list == NULL) return CXSOCK_RESOLVE;

  int64_t count = 0;
  for (struct addrinfo *a = list; a != NULL && count < max_results; a = a->ai_next) {
    uint8_t candidate[16];
    int64_t fam = 0;
    memset(candidate, 0, sizeof candidate);
    if (a->ai_family == AF_INET && a->ai_addrlen >= sizeof(struct sockaddr_in)) {
      memcpy(candidate, &((const struct sockaddr_in *)a->ai_addr)->sin_addr, 4);
      fam = 4;
    } else if (a->ai_family == AF_INET6 && a->ai_addrlen >= sizeof(struct sockaddr_in6)) {
      memcpy(candidate, &((const struct sockaddr_in6 *)a->ai_addr)->sin6_addr, 16);
      fam = 6;
    } else {
      continue;
    }
    int dup = 0;
    for (int64_t j = 0; j < count; j++) {
      if (families_out.data[j] == fam && memcmp(addrs_out.data + j * 16, candidate, 16) == 0) {
        dup = 1;
        break;
      }
    }
    if (dup) continue;
    memcpy(addrs_out.data + count * 16, candidate, 16);
    families_out.data[count] = fam;
    count++;
  }
  freeaddrinfo(list);
  return count > 0 ? count : CXSOCK_RESOLVE;
}

int64_t cxsock_connect_addr(int64_t family, coax_v_u8 addr16, int64_t port, int64_t timeout_ms) {
  cxsock_init();
  if ((family != 4 && family != 6) || port < 1 || port > 65535 || timeout_ms < 0) return CXSOCK_ERROR;
  if (!cxsock_span_ok(addr16.data, addr16.count, 1)) return CXSOCK_ERROR;
  if ((family == 4 && addr16.count < 4) || (family == 6 && addr16.count < 16)) return CXSOCK_ERROR;

  struct sockaddr_storage ss;
  socklen_t sslen = 0;
  char pbuf[64];
  pbuf[0] = 0;
  memset(&ss, 0, sizeof ss);
  if (family == 4) {
    struct sockaddr_in *a = (struct sockaddr_in *)&ss;
    a->sin_family = AF_INET;
    a->sin_port = htons((uint16_t)port);
    memcpy(&a->sin_addr, addr16.data, 4);
    sslen = sizeof *a;
    inet_ntop(AF_INET, &a->sin_addr, pbuf, sizeof pbuf);
  } else {
    struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)&ss;
    a6->sin6_family = AF_INET6;
    a6->sin6_port = htons((uint16_t)port);
    memcpy(&a6->sin6_addr, addr16.data, 16);
    sslen = sizeof *a6;
    inet_ntop(AF_INET6, &a6->sin6_addr, pbuf, sizeof pbuf);
  }

  int fd = socket(family == 4 ? AF_INET : AF_INET6, SOCK_STREAM, 0);
  if (fd < 0) return CXSOCK_ERROR;
  fcntl(fd, F_SETFD, FD_CLOEXEC);
  int flags = fcntl(fd, F_GETFL, 0);
  if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) { close(fd); return CXSOCK_ERROR; }
#ifdef SO_NOSIGPIPE
  int one = 1;
  setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#endif
  int nodelay = 1;
  setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof nodelay);

  int pending = 0;
  if (connect(fd, (struct sockaddr *)&ss, sslen) != 0) {
    if (errno != EINPROGRESS && errno != EALREADY) { close(fd); return CXSOCK_REFUSED; }
    if (timeout_ms == 0) {
      pending = 1;
    } else {
      int w = cxsock_wait(fd, POLLOUT, cxsock_now_ms() + timeout_ms);
      if (w != 0) { close(fd); return w; }
      int err = 0;
      socklen_t len = sizeof err;
      if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0 || err != 0) { close(fd); return CXSOCK_REFUSED; }
      struct sockaddr_storage peer;
      socklen_t plen = sizeof peer;
      if (getpeername(fd, (struct sockaddr *)&peer, &plen) != 0) { close(fd); return CXSOCK_REFUSED; }
    }
  }

  int64_t slot = cxsock_take(fd, 0);
  if (slot >= 0) {
    cxsock_slot *cs = &cxsock_slots[slot];
    cs->connecting = pending;
    size_t k = strlen(pbuf);
    if (k < sizeof cs->peer_ip) {
      memcpy(cs->peer_ip, pbuf, k + 1);
      cs->peer_len = (int64_t)k;
    }
  }
  return slot;
}

int64_t cxsock_connect_finish(int64_t h) {
  cxsock_slot *s = cxsock_get(h);
  if (s == NULL || s->port != 0) return CXSOCK_ERROR;
  if (!s->connecting) return 0;
  struct pollfd p = { s->fd, POLLOUT, 0 };
  int r;
  do {
    r = poll(&p, 1, 0);
  } while (r < 0 && errno == EINTR);
  if (r < 0) return CXSOCK_ERROR;
  if (r == 0) return CXSOCK_TIMEOUT;
  int err = 0;
  socklen_t len = sizeof err;
  if (getsockopt(s->fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0) return CXSOCK_ERROR;
  if (err == EINPROGRESS || err == EALREADY) return CXSOCK_TIMEOUT;
  if (err != 0) return CXSOCK_REFUSED;
  struct sockaddr_storage peer;
  socklen_t plen = sizeof peer;
  if (getpeername(s->fd, (struct sockaddr *)&peer, &plen) != 0) return CXSOCK_REFUSED;
  s->connecting = 0;
  return 0;
}

int64_t cxsock_listen_any(int64_t family, int64_t port) {
  cxsock_init();
  if ((family != 4 && family != 6) || port < 0 || port > 65535) return CXSOCK_ERROR;
  int fd = socket(family == 4 ? AF_INET : AF_INET6, SOCK_STREAM, 0);
  if (fd < 0) return CXSOCK_ERROR;
  fcntl(fd, F_SETFD, FD_CLOEXEC);
  int one = 1;
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  if (family == 6) setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one);
  int flags = fcntl(fd, F_GETFL, 0);
  if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) { close(fd); return CXSOCK_ERROR; }

  int bound_port = 0;
  if (family == 4) {
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0 || listen(fd, 128) != 0) { close(fd); return CXSOCK_REFUSED; }
    socklen_t len = sizeof a;
    if (getsockname(fd, (struct sockaddr *)&a, &len) != 0) { close(fd); return CXSOCK_ERROR; }
    bound_port = ntohs(a.sin_port);
  } else {
    struct sockaddr_in6 a6;
    memset(&a6, 0, sizeof a6);
    a6.sin6_family = AF_INET6;
    a6.sin6_port = htons((uint16_t)port);
    a6.sin6_addr = in6addr_any;
    if (bind(fd, (struct sockaddr *)&a6, sizeof a6) != 0 || listen(fd, 128) != 0) { close(fd); return CXSOCK_REFUSED; }
    socklen_t len = sizeof a6;
    if (getsockname(fd, (struct sockaddr *)&a6, &len) != 0) { close(fd); return CXSOCK_ERROR; }
    bound_port = ntohs(a6.sin6_port);
  }
  return cxsock_take(fd, bound_port);
}

int64_t cxsock_read_into(int64_t h, coax_v_u8 out) {
  cxsock_slot *s = cxsock_get(h);
  if (s == NULL || s->port != 0 || !cxsock_span_ok(out.data, out.count, 1)) return CXSOCK_ERROR;
  if (out.count == 0) return 0;
  size_t ask = out.count > (1 << 30) ? (size_t)(1 << 30) : (size_t)out.count;
  for (;;) {
    ssize_t n = recv(s->fd, out.data, ask, 0);
    if (n > 0) return (int64_t)n;
    if (n == 0) return CXSOCK_EOF;
    if (errno == EINTR) continue;
    if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
    return CXSOCK_ERROR;
  }
}

int64_t cxsock_write_from(int64_t h, coax_v_u8 src) {
  cxsock_slot *s = cxsock_get(h);
  if (s == NULL || s->port != 0 || !cxsock_span_ok(src.data, src.count, 1)) return CXSOCK_ERROR;
  if (src.count == 0) return 0;
  size_t ask = src.count > (1 << 30) ? (size_t)(1 << 30) : (size_t)src.count;
  for (;;) {
#ifdef MSG_NOSIGNAL
    ssize_t n = send(s->fd, src.data, ask, MSG_NOSIGNAL);
#else
    ssize_t n = send(s->fd, src.data, ask, 0);
#endif
    if (n > 0) { s->connecting = 0; return (int64_t)n; }
    if (n == 0) return 0;
    if (errno == EINTR) continue;
    if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
    return CXSOCK_ERROR;
  }
}

int64_t cxnet_poll(coax_v_s64 tcp_h, coax_v_s64 tcp_want, coax_v_s64 tcp_got,
                   coax_v_s64 udp_h, coax_v_s64 udp_want, coax_v_s64 udp_got,
                   int64_t timeout_ms) {
  cxsock_init();
  if (timeout_ms < 0) return CXSOCK_ERROR;
  if (!cxsock_span_ok(tcp_h.data, tcp_h.count, sizeof(int64_t)) ||
      !cxsock_span_ok(tcp_want.data, tcp_want.count, sizeof(int64_t)) ||
      !cxsock_span_ok(tcp_got.data, tcp_got.count, sizeof(int64_t)) ||
      !cxsock_span_ok(udp_h.data, udp_h.count, sizeof(int64_t)) ||
      !cxsock_span_ok(udp_want.data, udp_want.count, sizeof(int64_t)) ||
      !cxsock_span_ok(udp_got.data, udp_got.count, sizeof(int64_t))) return CXSOCK_ERROR;
  int64_t n_tcp = tcp_h.count;
  int64_t n_udp = udp_h.count;
  if (tcp_want.count < n_tcp || tcp_got.count < n_tcp ||
      udp_want.count < n_udp || udp_got.count < n_udp) return CXSOCK_ERROR;
  if (n_tcp > CXNET_POLL_MAX || n_udp > CXNET_POLL_MAX || n_tcp + n_udp > CXNET_POLL_MAX) return CXSOCK_ERROR;

  for (int64_t i = 0; i < n_tcp; i++) tcp_got.data[i] = 0;
  for (int64_t i = 0; i < n_udp; i++) udp_got.data[i] = 0;

  struct pollfd pfds[CXNET_POLL_MAX];
  nfds_t total = (nfds_t)(n_tcp + n_udp);
  pthread_mutex_lock(&cxsock_mu);
  for (int64_t i = 0; i < n_tcp; i++) {
    int64_t h = tcp_h.data[i];
    if (h < 0 || h >= CXSOCK_MAX || cxsock_slots[h].fd < 0) {
      pthread_mutex_unlock(&cxsock_mu);
      return CXSOCK_ERROR;
    }
    short ev = 0;
    if (tcp_want.data[i] & CXNET_READ) ev |= POLLIN;
    if (tcp_want.data[i] & CXNET_WRITE) ev |= POLLOUT;
    pfds[i].fd = cxsock_slots[h].fd;
    pfds[i].events = ev;
    pfds[i].revents = 0;
  }
  for (int64_t i = 0; i < n_udp; i++) {
    int64_t h = udp_h.data[i];
    if (h < 0 || h >= CXUDP2_MAX || !cxudp2_slots[h].used || cxudp2_slots[h].fd < 0) {
      pthread_mutex_unlock(&cxsock_mu);
      return CXSOCK_ERROR;
    }
    short ev = 0;
    if (udp_want.data[i] & CXNET_READ) ev |= POLLIN;
    if (udp_want.data[i] & CXNET_WRITE) ev |= POLLOUT;
    pfds[n_tcp + i].fd = cxudp2_slots[h].fd;
    pfds[n_tcp + i].events = ev;
    pfds[n_tcp + i].revents = 0;
  }
  pthread_mutex_unlock(&cxsock_mu);

  int64_t deadline = cxsock_now_ms() + timeout_ms;
  int r;
  for (;;) {
    int64_t left = deadline - cxsock_now_ms();
    if (left < 0) left = 0;
    int wait_ms = left > 2147483647 ? 2147483647 : (int)left;
    r = poll(total > 0 ? pfds : NULL, total, wait_ms);
    if (r < 0 && errno == EINTR) continue;
    break;
  }
  if (r < 0) return CXSOCK_ERROR;

  int64_t ready = 0;
  for (int64_t i = 0; i < n_tcp; i++) {
    short rev = pfds[i].revents;
    int64_t g = 0;
    if (rev & POLLIN) g |= CXNET_READ;
    if (rev & POLLOUT) g |= CXNET_WRITE;
    if (rev & (POLLERR | POLLHUP | POLLNVAL)) g |= CXNET_ERR;
    tcp_got.data[i] = g;
    if (g != 0) ready++;
  }
  for (int64_t i = 0; i < n_udp; i++) {
    short rev = pfds[n_tcp + i].revents;
    int64_t g = 0;
    if (rev & POLLIN) g |= CXNET_READ;
    if (rev & POLLOUT) g |= CXNET_WRITE;
    if (rev & (POLLERR | POLLHUP | POLLNVAL)) g |= CXNET_ERR;
    udp_got.data[i] = g;
    if (g != 0) ready++;
  }
  return ready;
}
