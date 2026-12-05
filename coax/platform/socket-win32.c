/* Client sockets on Windows (GitHub #13782): socket-native.h's TCP and local stream half over
   Winsock, for coax/lib/net/socket_foreign.coax. Effects only, as socket-native.c on POSIX (which
   stays the POSIX build's). A local socket is Winsock's AF_UNIX (Windows 10 1803 and later),
   so the desktop core reaches the daemon at the same HOST/service.sock path as on a Mac or Linux.
   cxsock_peer_self asks Winsock for the peer's process (SIO_AF_UNIX_GETPEERPID) and compares
   that process's user with this one's, in place of POSIX's peer uid. Unix listeners and UDP are
   not provided here (nothing on Windows serves them yet). */
#include "win32-native.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <afunix.h>
#include "socket-native.h"
#include <limits.h>
#include <stdio.h>

#ifndef IPV6_JOIN_GROUP
#define IPV6_JOIN_GROUP IPV6_ADD_MEMBERSHIP
#endif
#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#endif

static int cxsock_span_ok(const void *data, int64_t count, size_t width) {
  if (count < 0 || (uint64_t)count > SIZE_MAX / width) return 0;
  size_t bytes = (size_t)count * width;
  if (bytes == 0) return 1;
  return data != NULL && (uintptr_t)data <= UINTPTR_MAX - (bytes - 1);
}

typedef struct {
  SOCKET fd;              /* INVALID_SOCKET when the slot is free */
  int64_t in_count;
  unsigned char in[CXSOCK_MAX_IN];
  int64_t out_count;
  unsigned char *out;
  int port;
  int connecting;
  char peer_ip[64];
  int64_t peer_len;
} cxsock_slot;

static cxsock_slot cxsock_slots[CXSOCK_MAX];
static int cxsock_ready;
static char cxsock_host[CXSOCK_MAX_HOST + 1];
static int cxsock_host_len, cxsock_host_bad;

static void cxsock_init(void) {
  if (cxsock_ready) return;
  WSADATA wsa;
  WSAStartup(MAKEWORD(2, 2), &wsa);
  for (int i = 0; i < CXSOCK_MAX; i++) { cxsock_slots[i].fd = INVALID_SOCKET; cxsock_slots[i].out = NULL; }
  cxsock_ready = 1;
}
static cxsock_slot *cxsock_get(int64_t h) {
  cxsock_init();
  if (h < 0 || h >= CXSOCK_MAX || cxsock_slots[h].fd == INVALID_SOCKET) return NULL;
  return &cxsock_slots[h];
}
int64_t cxsock_now_ms(void) { return (int64_t)GetTickCount64(); }
int64_t cxsock_host_push(int64_t byte) {
  if (byte <= 0 || byte > 255 || cxsock_host_len >= CXSOCK_MAX_HOST) { cxsock_host_bad = 1; return CXSOCK_FULL; }
  cxsock_host[cxsock_host_len++] = (char)byte;
  return 0;
}
/* Waits for fd to be readable (write 0) or writable (write 1) until deadline (-1 for ever). */
static int cxsock_wait(SOCKET fd, int write, int64_t deadline) {
  WSAPOLLFD p = {fd, write ? POLLWRNORM : POLLRDNORM, 0};
  int64_t left = deadline < 0 ? -1 : deadline - cxsock_now_ms();
  if (deadline >= 0 && left < 0) left = 0;
  int r = WSAPoll(&p, 1, left > 2147483647 ? 2147483647 : (int)left);
  if (r < 0) return CXSOCK_ERROR;
  if (r == 0) return CXSOCK_TIMEOUT;
  return 0;
}
static int64_t cxsock_take(SOCKET fd, int port) {
  for (int i = 0; i < CXSOCK_MAX; i++) if (cxsock_slots[i].fd == INVALID_SOCKET) {
    if (!cxsock_slots[i].out) cxsock_slots[i].out = malloc(CXSOCK_MAX_OUT);
    if (!cxsock_slots[i].out) { closesocket(fd); return CXSOCK_ERROR; }
    cxsock_slots[i].fd = fd; cxsock_slots[i].in_count = 0; cxsock_slots[i].out_count = 0; cxsock_slots[i].port = port; cxsock_slots[i].connecting = 0; cxsock_slots[i].peer_len = 0; cxsock_slots[i].peer_ip[0] = 0;
    return i;
  }
  closesocket(fd);
  return CXSOCK_FULL;
}
static int cxsock_nonblocking(SOCKET fd) { u_long on = 1; return ioctlsocket(fd, FIONBIO, &on) == 0; }
/* connect, bounded by deadline: 0, or a CXSOCK_ error. */
static int cxsock_dial(SOCKET fd, const struct sockaddr *a, int len, int64_t deadline) {
  if (connect(fd, a, len) == 0) return 0;
  if (WSAGetLastError() != WSAEWOULDBLOCK) return CXSOCK_REFUSED;
  int w = cxsock_wait(fd, 1, deadline);
  if (w) return w;
  int err = 0, n = sizeof err;
  if (getsockopt(fd, SOL_SOCKET, SO_ERROR, (char *)&err, &n) != 0 || err) return CXSOCK_REFUSED;
  return 0;
}

int64_t cxsock_connect_host(const char *host, int64_t port, int64_t timeout_ms) {
  cxsock_init();
  if (port <= 0 || port > 65535 || timeout_ms < 0) return CXSOCK_ERROR;
  char service[8];
  snprintf(service, sizeof service, "%d", (int)port);
  struct addrinfo hints, *found = NULL;
  memset(&hints, 0, sizeof hints);
  hints.ai_family = AF_UNSPEC; hints.ai_socktype = SOCK_STREAM;
  if (getaddrinfo(host, service, &hints, &found) != 0 || !found) return CXSOCK_RESOLVE;
  int64_t deadline = cxsock_now_ms() + timeout_ms, result = CXSOCK_REFUSED;
  for (struct addrinfo *a = found; a; a = a->ai_next) {
    SOCKET fd = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
    if (fd == INVALID_SOCKET) continue;
    if (!cxsock_nonblocking(fd)) { closesocket(fd); continue; }
    int r = cxsock_dial(fd, a->ai_addr, (int)a->ai_addrlen, deadline);
    if (r == 0) {
      int one = 1; setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof one);
      result = cxsock_take(fd, 0);
      break;
    }
    closesocket(fd);
    result = r;
    if (r == CXSOCK_TIMEOUT) break;
  }
  freeaddrinfo(found);
  return result;
}
int64_t cxsock_connect(int64_t port, int64_t timeout_ms) {
  int bad = cxsock_host_bad || cxsock_host_len == 0;
  cxsock_host[cxsock_host_len] = 0;
  cxsock_host_len = 0; cxsock_host_bad = 0;
  if (bad) return CXSOCK_ERROR;
  char host[CXSOCK_MAX_HOST + 1];
  memcpy(host, cxsock_host, sizeof host);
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
  SOCKET fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd == INVALID_SOCKET) return CXSOCK_REFUSED;   /* Windows before 1803: no local sockets */
  if (!cxsock_nonblocking(fd)) { closesocket(fd); return CXSOCK_ERROR; }
  int r = cxsock_dial(fd, (struct sockaddr *)&addr, (int)sizeof addr, cxsock_now_ms() + timeout_ms);
  if (r) { closesocket(fd); return r; }
  return cxsock_take(fd, 0);
}
int64_t cxsock_listen_unix(void) {
  cxsock_init();
  struct sockaddr_un addr;
  int bad = cxsock_host_bad || cxsock_host_len == 0 || cxsock_host_len >= (int)sizeof addr.sun_path;
  cxsock_host[cxsock_host_len] = 0;
  memset(&addr, 0, sizeof addr);
  addr.sun_family = AF_UNIX;
  if (!bad) memcpy(addr.sun_path, cxsock_host, (size_t)cxsock_host_len);
  cxsock_host_len = 0; cxsock_host_bad = 0;
  if (bad) return CXSOCK_ERROR;
  DeleteFileA(addr.sun_path);
  SOCKET fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd == INVALID_SOCKET) return CXSOCK_REFUSED;
  if (bind(fd, (struct sockaddr *)&addr, (int)sizeof addr) != 0 ||
      listen(fd, 16) != 0 || !cxsock_nonblocking(fd)) {
    closesocket(fd);
    return CXSOCK_REFUSED;
  }
  return cxsock_take(fd, 0);
}

/* The user a process runs as is this process's user. */
static int same_user(DWORD pid) {
  int same = 0;
  HANDLE them = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid), tt = NULL, mt = NULL;
  if (!them) return 0;
  unsigned char a[512], b[512];
  DWORD n = 0;
  if (OpenProcessToken(them, TOKEN_QUERY, &tt) && OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mt) &&
      GetTokenInformation(tt, TokenUser, a, sizeof a, &n) && GetTokenInformation(mt, TokenUser, b, sizeof b, &n))
    same = EqualSid(((TOKEN_USER *)a)->User.Sid, ((TOKEN_USER *)b)->User.Sid) != 0;
  if (tt) CloseHandle(tt);
  if (mt) CloseHandle(mt);
  CloseHandle(them);
  return same;
}
int64_t cxsock_peer_self(int64_t h) {
  cxsock_slot *s = cxsock_get(h);
  if (!s) return 0;
  ULONG pid = 0; DWORD got = 0;
  if (WSAIoctl(s->fd, SIO_AF_UNIX_GETPEERPID, NULL, 0, &pid, sizeof pid, &got, NULL, NULL) != 0 || got != sizeof pid || !pid) return 0;
  return same_user(pid);
}

int64_t cxsock_listen(int64_t port) {
  cxsock_init();
  if (port < 0 || port > 65535) return CXSOCK_ERROR;
  SOCKET fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd == INVALID_SOCKET) return CXSOCK_ERROR;
  int one = 1; setsockopt(fd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&one, sizeof one);
  struct sockaddr_in a; memset(&a, 0, sizeof a);
  a.sin_family = AF_INET; a.sin_port = htons((u_short)port); a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0 || listen(fd, 16) != 0 || !cxsock_nonblocking(fd)) { closesocket(fd); return CXSOCK_REFUSED; }
  int len = sizeof a;
  getsockname(fd, (struct sockaddr *)&a, &len);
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
  a.sin_family = AF_INET; a.sin_port = htons((u_short)port);
  if (InetPtonA(AF_INET, ip, &a.sin_addr) != 1) return CXSOCK_ERROR;
  SOCKET fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd == INVALID_SOCKET) return CXSOCK_ERROR;
  int one = 1; setsockopt(fd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&one, sizeof one);
  if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0 || listen(fd, 16) != 0 || !cxsock_nonblocking(fd)) { closesocket(fd); return CXSOCK_REFUSED; }
  int len = sizeof a;
  getsockname(fd, (struct sockaddr *)&a, &len);
  return cxsock_take(fd, ntohs(a.sin_port));
}
int64_t cxsock_port(int64_t h) { cxsock_slot *s = cxsock_get(h); return s ? s->port : CXSOCK_ERROR; }
int64_t cxsock_accept(int64_t h, int64_t timeout_ms) {
  cxsock_slot *s = cxsock_get(h);
  if (!s || !s->port) return CXSOCK_ERROR;
  int64_t deadline = timeout_ms < 0 ? -1 : cxsock_now_ms() + timeout_ms;
  for (;;) {
    struct sockaddr_storage sa; int salen = sizeof sa;
    SOCKET fd = accept(s->fd, (struct sockaddr *)&sa, &salen);
    if (fd != INVALID_SOCKET) {
      if (!cxsock_nonblocking(fd)) { closesocket(fd); return CXSOCK_ERROR; }
      int64_t slot = cxsock_take(fd, 0);
      if (slot >= 0) {
        cxsock_slot *cs = &cxsock_slots[slot];
        cs->peer_len = 0; cs->peer_ip[0] = 0;
        if (sa.ss_family == AF_INET) {
          InetNtopA(AF_INET, &((struct sockaddr_in *)&sa)->sin_addr, cs->peer_ip, sizeof cs->peer_ip);
          cs->peer_len = (int64_t)strlen(cs->peer_ip);
        } else if (sa.ss_family == AF_INET6) {
          InetNtopA(AF_INET6, &((struct sockaddr_in6 *)&sa)->sin6_addr, cs->peer_ip, sizeof cs->peer_ip);
          cs->peer_len = (int64_t)strlen(cs->peer_ip);
        }
      }
      return slot;
    }
    if (WSAGetLastError() != WSAEWOULDBLOCK) return CXSOCK_ERROR;
    int w = cxsock_wait(s->fd, 0, deadline);
    if (w) return w;
  }
}
int64_t cxsock_peer_ip(int64_t h) { cxsock_slot *s = cxsock_get(h); return s ? s->peer_len : 0; }
int64_t cxsock_peer_byte(int64_t h, int64_t i) { cxsock_slot *s = cxsock_get(h); return (!s || i < 0 || i >= s->peer_len) ? 0 : (unsigned char)s->peer_ip[i]; }
int64_t cxsock_write(int64_t h, int64_t byte) {
  cxsock_slot *s = cxsock_get(h);
  if (!s || !s->out || byte < 0 || byte > 255) return CXSOCK_ERROR;
  if (s->out_count >= CXSOCK_MAX_OUT) return CXSOCK_FULL;
  s->out[s->out_count++] = (unsigned char)byte;
  return 0;
}
int64_t cxsock_flush(int64_t h, int64_t timeout_ms) {
  cxsock_slot *s = cxsock_get(h);
  if (!s) return CXSOCK_ERROR;
  int64_t deadline = timeout_ms < 0 ? -1 : cxsock_now_ms() + timeout_ms, at = 0;
  while (at < s->out_count) {
    int n = send(s->fd, (const char *)s->out + at, (int)(s->out_count - at), 0);
    if (n > 0) { at += n; continue; }
    if (n < 0 && WSAGetLastError() == WSAEWOULDBLOCK) {
      int w = cxsock_wait(s->fd, 1, deadline);
      if (w) { s->out_count = 0; return w; }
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
  if (!s) return CXSOCK_ERROR;
  s->in_count = 0;
  int64_t deadline = timeout_ms < 0 ? -1 : cxsock_now_ms() + timeout_ms;
  for (;;) {
    int n = recv(s->fd, (char *)s->in, CXSOCK_MAX_IN, 0);
    if (n > 0) { s->in_count = n; return n; }
    if (n == 0) return CXSOCK_EOF;
    if (WSAGetLastError() != WSAEWOULDBLOCK) return CXSOCK_ERROR;
    int w = cxsock_wait(s->fd, 0, deadline);
    if (w) return w;
  }
}
int64_t cxsock_byte(int64_t h, int64_t i) {
  cxsock_slot *s = cxsock_get(h);
  if (!s || i < 0 || i >= s->in_count) return CXSOCK_ERROR;
  return s->in[i];
}
int cxsock_fd(int64_t h) { (void)h; return -1; }
int64_t cxsock_close(int64_t h) {
  cxsock_slot *s = cxsock_get(h);
  if (!s) return CXSOCK_ERROR;
  closesocket(s->fd);
  s->fd = INVALID_SOCKET; s->in_count = 0; s->out_count = 0; s->port = 0; s->connecting = 0;
  return 0;
}

typedef struct {
  int used;
  SOCKET fd;
  int family;
  int port;
} cxudp2_slot;

static cxudp2_slot cxudp2_slots[CXUDP2_MAX];

static cxudp2_slot *cxudp2_get(int64_t h) {
  cxsock_init();
  if (h < 0 || h >= CXUDP2_MAX || !cxudp2_slots[h].used || cxudp2_slots[h].fd == INVALID_SOCKET) return NULL;
  return &cxudp2_slots[h];
}

int64_t cxudp2_bind(int64_t family, int64_t port, int64_t reuse) {
  cxsock_init();
  if ((family != 4 && family != 6) || port < 0 || port > 65535) return CXSOCK_ERROR;
  int h = -1;
  for (int i = 0; i < CXUDP2_MAX; i++) {
    if (!cxudp2_slots[i].used) { h = i; break; }
  }
  if (h < 0) return CXSOCK_FULL;

  SOCKET fd = socket(family == 4 ? AF_INET : AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
  if (fd == INVALID_SOCKET) return CXSOCK_ERROR;
  if (!cxsock_nonblocking(fd)) { closesocket(fd); return CXSOCK_ERROR; }

  /* Prevent ICMP Port Unreachable from turning the next recvfrom into WSAECONNRESET. */
  BOOL new_behavior = FALSE;
  DWORD bytes_returned = 0;
  WSAIoctl(fd, SIO_UDP_CONNRESET, &new_behavior, sizeof new_behavior, NULL, 0, &bytes_returned, NULL, NULL);

  if (family == 6) {
    DWORD v6only = 1;
    setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&v6only, sizeof v6only);
  }
  int one = 1;
  if (reuse != 0) {
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof one);
  } else {
    setsockopt(fd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&one, sizeof one);
  }
  int big = 4 << 20;
  setsockopt(fd, SOL_SOCKET, SO_RCVBUF, (const char *)&big, sizeof big);
  setsockopt(fd, SOL_SOCKET, SO_SNDBUF, (const char *)&big, sizeof big);

  int bound_port = 0;
  if (family == 4) {
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons((u_short)port);
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0) { closesocket(fd); return CXSOCK_REFUSED; }
    int alen = sizeof a;
    if (getsockname(fd, (struct sockaddr *)&a, &alen) != 0) { closesocket(fd); return CXSOCK_ERROR; }
    bound_port = ntohs(a.sin_port);
  } else {
    struct sockaddr_in6 a6;
    memset(&a6, 0, sizeof a6);
    a6.sin6_family = AF_INET6;
    a6.sin6_port = htons((u_short)port);
    a6.sin6_addr = in6addr_any;
    if (bind(fd, (struct sockaddr *)&a6, sizeof a6) != 0) { closesocket(fd); return CXSOCK_REFUSED; }
    int alen = sizeof a6;
    if (getsockname(fd, (struct sockaddr *)&a6, &alen) != 0) { closesocket(fd); return CXSOCK_ERROR; }
    bound_port = ntohs(a6.sin6_port);
  }

  cxudp2_slots[h].used = 1;
  cxudp2_slots[h].fd = fd;
  cxudp2_slots[h].family = (int)family;
  cxudp2_slots[h].port = bound_port;
  return h;
}

int64_t cxudp2_port(int64_t h) {
  cxudp2_slot *s = cxudp2_get(h);
  return s ? s->port : CXSOCK_ERROR;
}

int64_t cxudp2_join_mcast4(int64_t h, coax_v_u8 group4, int64_t loop_back) {
  cxudp2_slot *s = cxudp2_get(h);
  if (!s || s->family != 4 || !cxsock_span_ok(group4.data, group4.count, 1) || group4.count != 4) return CXSOCK_ERROR;
  if ((group4.data[0] & 0xF0u) != 0xE0u) return CXSOCK_ERROR;
  DWORD loop = loop_back ? 1u : 0u;
  setsockopt(s->fd, IPPROTO_IP, IP_MULTICAST_LOOP, (const char *)&loop, sizeof loop);
  DWORD ttl = 1u;
  setsockopt(s->fd, IPPROTO_IP, IP_MULTICAST_TTL, (const char *)&ttl, sizeof ttl);
  struct ip_mreq mreq;
  memset(&mreq, 0, sizeof mreq);
  memcpy(&mreq.imr_multiaddr, group4.data, 4);
  mreq.imr_interface.s_addr = htonl(INADDR_ANY);
  if (setsockopt(s->fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, (const char *)&mreq, sizeof mreq) != 0) {
    if (!loop_back) return CXSOCK_ERROR;
    mreq.imr_interface.s_addr = htonl(INADDR_LOOPBACK);
    if (setsockopt(s->fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, (const char *)&mreq, sizeof mreq) != 0) return CXSOCK_ERROR;
  }
  return 0;
}

int64_t cxudp2_join_mcast6(int64_t h, coax_v_u8 group16, int64_t loop_back) {
  cxudp2_slot *s = cxudp2_get(h);
  if (!s || s->family != 6 || !cxsock_span_ok(group16.data, group16.count, 1) || group16.count != 16) return CXSOCK_ERROR;
  if (group16.data[0] != 0xFFu) return CXSOCK_ERROR;
  DWORD loop = loop_back ? 1u : 0u;
  setsockopt(s->fd, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, (const char *)&loop, sizeof loop);
  DWORD hops = 1u;
  setsockopt(s->fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, (const char *)&hops, sizeof hops);
  struct ipv6_mreq mreq;
  memset(&mreq, 0, sizeof mreq);
  memcpy(&mreq.ipv6mr_multiaddr, group16.data, 16);
  mreq.ipv6mr_interface = 0;
  if (setsockopt(s->fd, IPPROTO_IPV6, IPV6_JOIN_GROUP, (const char *)&mreq, sizeof mreq) != 0) return CXSOCK_ERROR;
  return 0;
}

int64_t cxudp2_sendto(int64_t h, int64_t family, coax_v_u8 addr16, int64_t port, coax_v_u8 payload) {
  cxudp2_slot *s = cxudp2_get(h);
  if (!s || s->family != family || port < 1 || port > 65535) return CXSOCK_ERROR;
  if (!cxsock_span_ok(addr16.data, addr16.count, 1) || !cxsock_span_ok(payload.data, payload.count, 1)) return CXSOCK_ERROR;
  if (payload.count > CXUDP_MAX_BYTES) return CXSOCK_ERROR;
  static const char empty_byte = 0;
  const char *buf = payload.count > 0 ? (const char *)payload.data : &empty_byte;
  int r;
  if (family == 4) {
    if (addr16.count < 4) return CXSOCK_ERROR;
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons((u_short)port);
    memcpy(&a.sin_addr, addr16.data, 4);
    r = sendto(s->fd, buf, (int)payload.count, 0, (struct sockaddr *)&a, sizeof a);
  } else if (family == 6) {
    if (addr16.count < 16) return CXSOCK_ERROR;
    struct sockaddr_in6 a6;
    memset(&a6, 0, sizeof a6);
    a6.sin6_family = AF_INET6;
    a6.sin6_port = htons((u_short)port);
    memcpy(&a6.sin6_addr, addr16.data, 16);
    r = sendto(s->fd, buf, (int)payload.count, 0, (struct sockaddr *)&a6, sizeof a6);
  } else {
    return CXSOCK_ERROR;
  }
  if (r == SOCKET_ERROR) return WSAGetLastError() == WSAEWOULDBLOCK ? CXSOCK_TIMEOUT : CXSOCK_ERROR;
  return (int64_t)r;
}

int64_t cxudp2_recvfrom(int64_t h, coax_v_u8 addr16_out, coax_v_s64 meta_out, coax_v_u8 payload_out) {
  cxudp2_slot *s = cxudp2_get(h);
  if (!s) return CXSOCK_ERROR;
  if (!cxsock_span_ok(addr16_out.data, addr16_out.count, 1) || addr16_out.count < 16) return CXSOCK_ERROR;
  if (!cxsock_span_ok(meta_out.data, meta_out.count, sizeof(int64_t)) || meta_out.count < 2) return CXSOCK_ERROR;
  if (!cxsock_span_ok(payload_out.data, payload_out.count, 1)) return CXSOCK_ERROR;
  char scratch = 0;
  char *buf = payload_out.count > 0 ? (char *)payload_out.data : &scratch;
  int cap = payload_out.count > CXUDP_MAX_BYTES ? CXUDP_MAX_BYTES : (int)payload_out.count;
  struct sockaddr_storage sa;
  int salen = sizeof sa;
  int r = recvfrom(s->fd, buf, cap, 0, (struct sockaddr *)&sa, &salen);
  if (r == SOCKET_ERROR) {
    int err = WSAGetLastError();
    return (err == WSAEWOULDBLOCK || err == WSAECONNRESET) ? CXSOCK_TIMEOUT : CXSOCK_ERROR;
  }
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
  cxudp2_slot *s = cxudp2_get(h);
  if (!s) return CXSOCK_ERROR;
  closesocket(s->fd);
  s->used = 0;
  s->fd = INVALID_SOCKET;
  s->family = 0;
  s->port = 0;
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
  if (getaddrinfo(hbuf, NULL, &hints, &list) != 0 || !list) return CXSOCK_RESOLVE;

  int64_t count = 0;
  for (struct addrinfo *a = list; a && count < max_results; a = a->ai_next) {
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
  int sslen = 0;
  char pbuf[64];
  pbuf[0] = 0;
  memset(&ss, 0, sizeof ss);
  if (family == 4) {
    struct sockaddr_in *a = (struct sockaddr_in *)&ss;
    a->sin_family = AF_INET;
    a->sin_port = htons((u_short)port);
    memcpy(&a->sin_addr, addr16.data, 4);
    sslen = sizeof *a;
    InetNtopA(AF_INET, &a->sin_addr, pbuf, sizeof pbuf);
  } else {
    struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)&ss;
    a6->sin6_family = AF_INET6;
    a6->sin6_port = htons((u_short)port);
    memcpy(&a6->sin6_addr, addr16.data, 16);
    sslen = sizeof *a6;
    InetNtopA(AF_INET6, &a6->sin6_addr, pbuf, sizeof pbuf);
  }

  SOCKET fd = socket(family == 4 ? AF_INET : AF_INET6, SOCK_STREAM, IPPROTO_TCP);
  if (fd == INVALID_SOCKET) return CXSOCK_ERROR;
  if (!cxsock_nonblocking(fd)) { closesocket(fd); return CXSOCK_ERROR; }
  int one = 1;
  setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof one);

  int pending = 0;
  if (connect(fd, (struct sockaddr *)&ss, sslen) != 0) {
    int err = WSAGetLastError();
    if (err != WSAEWOULDBLOCK && err != WSAEINPROGRESS) { closesocket(fd); return CXSOCK_REFUSED; }
    if (timeout_ms == 0) {
      pending = 1;
    } else {
      int w = cxsock_wait(fd, 1, cxsock_now_ms() + timeout_ms);
      if (w != 0) { closesocket(fd); return w; }
      int so_err = 0, n = sizeof so_err;
      if (getsockopt(fd, SOL_SOCKET, SO_ERROR, (char *)&so_err, &n) != 0 || so_err != 0) {
        closesocket(fd);
        return CXSOCK_REFUSED;
      }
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
  if (!s || s->port != 0) return CXSOCK_ERROR;
  if (!s->connecting) return 0;
  WSAPOLLFD p = { s->fd, POLLWRNORM, 0 };
  int r = WSAPoll(&p, 1, 0);
  if (r < 0) return CXSOCK_ERROR;
  if (r == 0) return CXSOCK_TIMEOUT;
  int err = 0, n = sizeof err;
  if (getsockopt(s->fd, SOL_SOCKET, SO_ERROR, (char *)&err, &n) != 0) return CXSOCK_ERROR;
  if (err == WSAEWOULDBLOCK || err == WSAEINPROGRESS) return CXSOCK_TIMEOUT;
  if (err != 0 || (p.revents & POLLERR)) return CXSOCK_REFUSED;
  s->connecting = 0;
  return 0;
}

int64_t cxsock_listen_any(int64_t family, int64_t port) {
  cxsock_init();
  if ((family != 4 && family != 6) || port < 0 || port > 65535) return CXSOCK_ERROR;
  SOCKET fd = socket(family == 4 ? AF_INET : AF_INET6, SOCK_STREAM, IPPROTO_TCP);
  if (fd == INVALID_SOCKET) return CXSOCK_ERROR;
  int one = 1;
  setsockopt(fd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&one, sizeof one);
  if (family == 6) {
    DWORD v6only = 1;
    setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&v6only, sizeof v6only);
  }
  int bound_port = 0;
  if (family == 4) {
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons((u_short)port);
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0 || listen(fd, 128) != 0 || !cxsock_nonblocking(fd)) {
      closesocket(fd);
      return CXSOCK_REFUSED;
    }
    int len = sizeof a;
    if (getsockname(fd, (struct sockaddr *)&a, &len) != 0) { closesocket(fd); return CXSOCK_ERROR; }
    bound_port = ntohs(a.sin_port);
  } else {
    struct sockaddr_in6 a6;
    memset(&a6, 0, sizeof a6);
    a6.sin6_family = AF_INET6;
    a6.sin6_port = htons((u_short)port);
    a6.sin6_addr = in6addr_any;
    if (bind(fd, (struct sockaddr *)&a6, sizeof a6) != 0 || listen(fd, 128) != 0 || !cxsock_nonblocking(fd)) {
      closesocket(fd);
      return CXSOCK_REFUSED;
    }
    int len = sizeof a6;
    if (getsockname(fd, (struct sockaddr *)&a6, &len) != 0) { closesocket(fd); return CXSOCK_ERROR; }
    bound_port = ntohs(a6.sin6_port);
  }
  return cxsock_take(fd, bound_port);
}

int64_t cxsock_read_into(int64_t h, coax_v_u8 out) {
  cxsock_slot *s = cxsock_get(h);
  if (!s || s->port != 0 || !cxsock_span_ok(out.data, out.count, 1)) return CXSOCK_ERROR;
  if (out.count == 0) return 0;
  int ask = out.count > (1 << 30) ? (1 << 30) : (int)out.count;
  int n = recv(s->fd, (char *)out.data, ask, 0);
  if (n > 0) return (int64_t)n;
  if (n == 0) return CXSOCK_EOF;
  if (WSAGetLastError() == WSAEWOULDBLOCK) return 0;
  return CXSOCK_ERROR;
}

int64_t cxsock_write_from(int64_t h, coax_v_u8 src) {
  cxsock_slot *s = cxsock_get(h);
  if (!s || s->port != 0 || !cxsock_span_ok(src.data, src.count, 1)) return CXSOCK_ERROR;
  if (src.count == 0) return 0;
  int ask = src.count > (1 << 30) ? (1 << 30) : (int)src.count;
  int n = send(s->fd, (const char *)src.data, ask, 0);
  if (n > 0) { s->connecting = 0; return (int64_t)n; }
  if (n == 0) return 0;
  if (WSAGetLastError() == WSAEWOULDBLOCK) return 0;
  return CXSOCK_ERROR;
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

  ULONG total = (ULONG)(n_tcp + n_udp);
  if (total == 0) {
    if (timeout_ms > 0) Sleep((DWORD)(timeout_ms > 60000 ? 60000 : timeout_ms));
    return 0;
  }

  WSAPOLLFD pfds[CXNET_POLL_MAX];
  for (int64_t i = 0; i < n_tcp; i++) {
    cxsock_slot *s = cxsock_get(tcp_h.data[i]);
    if (!s) return CXSOCK_ERROR;
    SHORT ev = 0;
    if (tcp_want.data[i] & CXNET_READ) ev |= POLLRDNORM;
    if (tcp_want.data[i] & CXNET_WRITE) ev |= POLLWRNORM;
    pfds[i].fd = s->fd;
    pfds[i].events = ev;
    pfds[i].revents = 0;
  }
  for (int64_t i = 0; i < n_udp; i++) {
    cxudp2_slot *s = cxudp2_get(udp_h.data[i]);
    if (!s) return CXSOCK_ERROR;
    SHORT ev = 0;
    if (udp_want.data[i] & CXNET_READ) ev |= POLLRDNORM;
    if (udp_want.data[i] & CXNET_WRITE) ev |= POLLWRNORM;
    pfds[n_tcp + i].fd = s->fd;
    pfds[n_tcp + i].events = ev;
    pfds[n_tcp + i].revents = 0;
  }

  int wait_ms = timeout_ms > 2147483647 ? 2147483647 : (int)timeout_ms;
  int r = WSAPoll(pfds, total, wait_ms);
  if (r < 0) return CXSOCK_ERROR;

  int64_t ready = 0;
  for (int64_t i = 0; i < n_tcp; i++) {
    SHORT rev = pfds[i].revents;
    int64_t g = 0;
    if (rev & (POLLRDNORM | POLLRDBAND | POLLIN)) g |= CXNET_READ;
    if (rev & (POLLWRNORM | POLLOUT)) g |= CXNET_WRITE;
    if (rev & (POLLERR | POLLHUP | POLLNVAL)) g |= CXNET_ERR;
    tcp_got.data[i] = g;
    if (g != 0) ready++;
  }
  for (int64_t i = 0; i < n_udp; i++) {
    SHORT rev = pfds[n_tcp + i].revents;
    int64_t g = 0;
    if (rev & (POLLRDNORM | POLLRDBAND | POLLIN)) g |= CXNET_READ;
    if (rev & (POLLWRNORM | POLLOUT)) g |= CXNET_WRITE;
    if (rev & (POLLERR | POLLHUP | POLLNVAL)) g |= CXNET_ERR;
    udp_got.data[i] = g;
    if (g != 0) ready++;
  }
  return ready;
}
