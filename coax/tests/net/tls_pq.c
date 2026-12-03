/* Hybrid Post-Quantum TLS 1.3 verification harness (X25519MLKEM768, 0x11ec).
   Modes:
     tls_pq apple <port>
       Connects via Apple Network.framework to an external PQ-only TLS 1.3
       listener (-groups X25519MLKEM768), proving Network.framework negotiates
       X25519MLKEM768 and reports honest telemetry/strict-mode codes.
     tls_pq openssl <cert.pem> <key.pem> <pq_only_port> <classic_only_port>
       Exercises OpenSSL 3.5+/4.x client + cxtls_server loopback (verifying
       cxtls_group == 0x11ec and cxtls_server_group == 0x11ec), plus strict PQ
       mode (cxtls_pq_strict(1)) succeeding against <pq_only_port> and refusing
       <classic_only_port> with CXTLS_PQ_REQUIRED. */
#define _POSIX_C_SOURCE 200809L
#include "tls-native.h"
#include "socket-native.h"
#include <assert.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static int64_t connect_localhost(int port, int timeout_ms) {
  const char *host = "localhost";
  for (const char *p = host; *p; p++) assert(cxtls_host_push(*p) == 0);
  return cxtls_connect(port, timeout_ms);
}

#if !defined(__APPLE__) || defined(CXTLS_USE_OPENSSL)
typedef struct {
  int listen_fd;
  int64_t negotiated_group;
  int ok;
} server_ctx;

static void *run_one_server(void *arg) {
  server_ctx *ctx = (server_ctx *)arg;
  int cfd = accept(ctx->listen_fd, NULL, NULL);
  if (cfd < 0) return NULL;
  int flags = fcntl(cfd, F_GETFL, 0);
  assert(flags >= 0 && fcntl(cfd, F_SETFL, flags | O_NONBLOCK) == 0);
  cxtls_server *srv = cxtls_server_new(cfd);
  assert(srv != NULL);
  for (;;) {
    int64_t hs = cxtls_server_handshake(srv);
    if (hs == 1) break;
    assert(hs == 0);
    struct pollfd p = { cfd, (short)cxtls_server_want(srv), 0 };
    assert(poll(&p, 1, 3000) > 0);
  }
  ctx->negotiated_group = cxtls_server_group(srv);
  unsigned char buf[64];
  int64_t got = 0;
  while (got < 4) {
    int64_t n = cxtls_server_read(srv, buf + got, (int64_t)sizeof(buf) - got);
    if (n > 0) { got += n; continue; }
    assert(n == 0);
    struct pollfd p = { cfd, (short)cxtls_server_want(srv), 0 };
    assert(poll(&p, 1, 3000) > 0);
  }
  assert(memcmp(buf, "ping", 4) == 0);
  assert(cxtls_server_write(srv, (const unsigned char *)"pong", 4, cxsock_now_ms() + 3000) == 0);
  cxtls_server_free(srv);
  close(cfd);
  ctx->ok = 1;
  return NULL;
}
#endif

int main(int argc, char **argv) {
  if (argc == 3 && strcmp(argv[1], "apple") == 0) {
    int port = atoi(argv[2]);
    assert(cxtls_pq_strict(0) == 0);
    assert(cxtls_pq_strict(1) == CXTLS_UNSUPPORTED);
    assert(cxtls_pq_strict(2) == CXTLS_ERROR);
    int64_t h = connect_localhost(port, 4000);
    assert(h >= 0);
    assert(cxtls_version(h) == 0x0304);
    assert(cxtls_group(h) == CXTLS_GROUP_UNKNOWN);
    assert(cxtls_group(-1) == CXTLS_ERROR);
    assert(cxtls_close(h) == 0);
    puts("PASS Apple Network.framework negotiates X25519MLKEM768 with PQ-only peer");
    return 0;
  }

#if !defined(__APPLE__) || defined(CXTLS_USE_OPENSSL)
  if (argc == 6 && strcmp(argv[1], "openssl") == 0) {
    const char *cert_path = argv[2];
    const char *key_path = argv[3];
    int pq_port = atoi(argv[4]);
    int classic_port = atoi(argv[5]);

    assert(chmod(key_path, 0600) == 0);
    assert(cxtls_server_load(cert_path, key_path) == 0);

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    assert(lfd >= 0);
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(0x7f000001u);
    addr.sin_port = 0;
    assert(bind(lfd, (struct sockaddr *)&addr, sizeof addr) == 0);
    assert(listen(lfd, 4) == 0);
    socklen_t alen = sizeof addr;
    assert(getsockname(lfd, (struct sockaddr *)&addr, &alen) == 0);
    int srv_port = ntohs(addr.sin_port);

    server_ctx ctx = { lfd, 0, 0 };
    pthread_t th;
    assert(pthread_create(&th, NULL, run_one_server, &ctx) == 0);

    int64_t h = connect_localhost(srv_port, 4000);
    assert(h >= 0);
    assert(cxtls_version(h) == 0x0304);
    assert(cxtls_group(h) == CXTLS_GROUP_X25519_MLKEM768);
    const char *msg = "ping";
    for (int i = 0; i < 4; i++) assert(cxtls_write(h, msg[i]) == 0);
    assert(cxtls_flush(h, 3000) == 0);
    char reply[4] = {0};
    int got = 0;
    while (got < 4) {
      int64_t n = cxtls_read(h, 3000);
      assert(n > 0);
      for (int64_t i = 0; i < n && got < 4; i++) reply[got++] = (char)cxtls_byte(h, i);
    }
    assert(memcmp(reply, "pong", 4) == 0);
    assert(cxtls_close(h) == 0);
    assert(pthread_join(th, NULL) == 0);
    close(lfd);
    assert(ctx.ok == 1);
    assert(ctx.negotiated_group == CXTLS_GROUP_X25519_MLKEM768);
    puts("PASS OpenSSL client + cxtls_server negotiate X25519MLKEM768 (0x11ec)");

    /* Default mode accepts classical fallback when peer only offers X25519. */
    assert(cxtls_pq_strict(0) == 0);
    h = connect_localhost(classic_port, 4000);
    assert(h >= 0);
    assert(cxtls_group(h) == CXTLS_GROUP_X25519);
    assert(cxtls_close(h) == 0);

    /* Strict PQ mode succeeds on X25519MLKEM768 and refuses classical X25519. */
    assert(cxtls_pq_strict(1) == 0);
    h = connect_localhost(pq_port, 4000);
    assert(h >= 0);
    assert(cxtls_group(h) == CXTLS_GROUP_X25519_MLKEM768);
    assert(cxtls_close(h) == 0);

    h = connect_localhost(classic_port, 4000);
    assert(h == CXTLS_PQ_REQUIRED);
    assert(cxtls_pq_strict(0) == 0);
    puts("PASS cxtls_pq_strict(1) admits X25519MLKEM768 and refuses classical X25519");
    return 0;
  }
#endif
  fprintf(stderr, "usage: tls_pq apple <port> | openssl <cert> <key> <pq_port> <classic_port>\n");
  return 2;
}
