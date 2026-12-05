#ifndef COAX_SOCKET_NATIVE_H
#define COAX_SOCKET_NATIVE_H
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
#ifdef COAX_coax_v_s64_DEFINED
#ifndef COAX_SCHEMA_coax_v_s64_31343a636f61782d632d747970652d7631343a7669657731303a636f61785f765f733634323a3136313a38373a696e7436345f74
#error "incompatible Coax C type coax_v_s64"
#endif
#else
#define COAX_coax_v_s64_DEFINED
#define COAX_SCHEMA_coax_v_s64_31343a636f61782d632d747970652d7631343a7669657731303a636f61785f765f733634323a3136313a38373a696e7436345f74
typedef struct {int64_t *data;int64_t count;} coax_v_s64;
#endif
#ifdef __cplusplus
extern "C" {
#endif
/* TCP and Unix-domain client sockets for Coax on Linux and macOS, through #foreign scalars
   only. A handle is a small index; bytes cross one at a time. This file does
   effects only: name resolution, connect, read, write, close and a monotonic
   clock. The WebSocket protocol, the relay policy and every limit beyond
   these buffers are Coax (coax/lib/net/ws.coax, coax/lib/nostr/relay.coax).
   TLS for wss:// is coax/platform/tls-native.c. Use cxtls_connect for portable
   TCP + TLS; Apple TLS owns a separate Network.framework connection.

   Connect: cxsock_host_push the host name's bytes (at most CXSOCK_MAX_HOST),
   then cxsock_connect(port, timeout_ms) resolves it (getaddrinfo, blocking),
   tries each address with a nonblocking connect bounded by timeout_ms, and
   returns a handle or CXSOCK_RESOLVE / CXSOCK_REFUSED / CXSOCK_TIMEOUT /
   CXSOCK_FULL / CXSOCK_ERROR. The pushed host is cleared either way.
   A local stream socket: push its path instead and call
   cxsock_connect_unix(timeout_ms) (CXSOCK_REFUSED when nothing listens there);
   the handle reads and writes the same way.

   Write: cxsock_write buffers a byte (CXSOCK_FULL past CXSOCK_MAX_OUT);
   cxsock_flush(h, timeout_ms) sends every buffered byte or fails.

   Read: cxsock_read(h, timeout_ms) waits at most timeout_ms (0: only what is
   ready, negative: for ever) and returns the count of bytes now readable
   through cxsock_byte (valid until the next read), CXSOCK_TIMEOUT, CXSOCK_EOF
   or CXSOCK_ERROR. cxsock_close releases the handle. SIGPIPE is not raised:
   a write to a closed peer reports CXSOCK_ERROR.

   Listen (loopback only): cxsock_listen(port) listens on 127.0.0.1:port (0
   picks a free port) and returns a listener handle, or CXSOCK_REFUSED when
   the port is taken; cxsock_port(h) is the port it bound;
   cxsock_accept(h, timeout_ms) returns a connection handle, used like a
   connected one, or CXSOCK_TIMEOUT / CXSOCK_FULL / CXSOCK_ERROR. */
#define CXSOCK_EOF (-1)
#define CXSOCK_TIMEOUT (-2)
#define CXSOCK_ERROR (-3)
#define CXSOCK_RESOLVE (-4)
#define CXSOCK_REFUSED (-5)
#define CXSOCK_FULL (-6)
#define CXSOCK_MAX (256)
#define CXSOCK_MAX_HOST (253)
#define CXSOCK_MAX_IN (65536)
#define CXSOCK_MAX_OUT (1048576)
int64_t cxsock_host_push(int64_t byte);
int64_t cxsock_connect(int64_t port, int64_t timeout_ms);
int64_t cxsock_connect_unix(int64_t timeout_ms);
/* Unix listener at the pushed path, mode0600. Refuses non-owned/non-socket
   existing paths. accept and client check the actual OS peer's effective UID. */
int64_t cxsock_listen_unix(void);
int64_t cxsock_peer_self(int64_t h);
int64_t cxsock_write(int64_t h, int64_t byte);
int64_t cxsock_flush(int64_t h, int64_t timeout_ms);
int64_t cxsock_read(int64_t h, int64_t timeout_ms);
int64_t cxsock_byte(int64_t h, int64_t i);
int64_t cxsock_close(int64_t h);
int64_t cxsock_listen(int64_t port);
/* Listen on the pushed IPv4 address (e.g. a Tailscale 100.x IP or 0.0.0.0) on port. */
int64_t cxsock_listen_ip(int64_t port);
int64_t cxsock_port(int64_t h);
int64_t cxsock_accept(int64_t h, int64_t timeout_ms);
/* Peer IPv4/IPv6 string length and byte readout for an accepted TCP socket. */
int64_t cxsock_peer_ip(int64_t h);
int64_t cxsock_peer_byte(int64_t h, int64_t i);
int64_t cxsock_now_ms(void);
/* UDP on the loopback (a test network's, coax/web/room/net-proxy.coax): cxudp_bind(port) binds
   127.0.0.1:port (0 picks one) and returns a handle (of CXUDP_MAX), or CXSOCK_REFUSED / CXSOCK_FULL;
   cxudp_port(h) the port it bound. cxudp_recv(h) takes one waiting datagram without waiting: its
   bytes (cxudp_byte, until the next recv) and the sender's port (cxudp_from), or CXSOCK_TIMEOUT.
   cxudp_put(h, byte) adds a byte to the datagram being built (CXSOCK_FULL past CXUDP_MAX_BYTES);
   cxudp_send(h, port) sends it to 127.0.0.1:port and starts the next (0, or CXSOCK_ERROR: dropped,
   as the network may). cxudp_close releases the handle. */
#define CXUDP_MAX (8)
#define CXUDP_MAX_BYTES (65536)
int64_t cxudp_bind(int64_t port);
int64_t cxudp_port(int64_t h);
int64_t cxudp_recv(int64_t h);
int64_t cxudp_byte(int64_t h, int64_t i);
int64_t cxudp_from(int64_t h);
int64_t cxudp_put(int64_t h, int64_t byte);
int64_t cxudp_send(int64_t h, int64_t port);
int64_t cxudp_close(int64_t h);
/* Dual-stack WAN & multicast UDP (coax/lib/net/udp_wan.coax) + multi-FD slice
   TCP/UDP readiness polling (coax/lib/net/socket_slice.coax).
   family: 4 (IPv4, 4-byte address in bytes 0..3 of a 16-byte slot) or 6 (IPv6,
   16-byte address). cxnet_poll want/got bitmask: 1 readable, 2 writable, 4 err/hup. */
#define CXUDP2_MAX (64)
#define CXNET_READ (1)
#define CXNET_WRITE (2)
#define CXNET_ERR (4)
#define CXNET_POLL_MAX (512)
int64_t cxudp2_bind(int64_t family, int64_t port, int64_t reuse);
int64_t cxudp2_port(int64_t h);
int64_t cxudp2_join_mcast4(int64_t h, coax_v_u8 group4, int64_t loop_back);
int64_t cxudp2_join_mcast6(int64_t h, coax_v_u8 group16, int64_t loop_back);
int64_t cxudp2_sendto(int64_t h, int64_t family, coax_v_u8 addr16, int64_t port, coax_v_u8 payload);
int64_t cxudp2_recvfrom(int64_t h, coax_v_u8 addr16_out, coax_v_s64 meta_out, coax_v_u8 payload_out);
int64_t cxudp2_close(int64_t h);
int64_t cxsock_resolve(coax_v_u8 host, coax_v_u8 addrs_out, coax_v_s64 families_out, int64_t max_results);
int64_t cxsock_connect_addr(int64_t family, coax_v_u8 addr16, int64_t port, int64_t timeout_ms);
int64_t cxsock_connect_finish(int64_t h);
int64_t cxsock_listen_any(int64_t family, int64_t port);
int64_t cxsock_read_into(int64_t h, coax_v_u8 out);
int64_t cxsock_write_from(int64_t h, coax_v_u8 src);
int64_t cxnet_poll(coax_v_s64 tcp_h, coax_v_s64 tcp_want, coax_v_s64 tcp_got,
                   coax_v_s64 udp_h, coax_v_s64 udp_want, coax_v_s64 udp_got,
                   int64_t timeout_ms);
/* For coax/platform/tls-native.c only (not a #foreign import): the handle's
   file descriptor, or -1. TLS reads and writes the descriptor directly and
   leaves these buffers unused; cxsock_close still releases it. */
int cxsock_fd(int64_t h);
/* TLS's portable connect uses its own name builder. This private C effect
   avoids appending a TLS name to a pending scalar TCP builder. */
int64_t cxsock_connect_host(const char *host, int64_t port, int64_t timeout_ms);
#ifdef __cplusplus
}
#endif
#endif
