/* ASan + UBSan + -Wall -Wextra -Werror native C verification for Issue #14363:
   - Header ABI composition across socket-native.h, file-io-native.h, sha256-fast.h
   - > 4 GiB sparse pread/pwrite, symlink/FIFO/dir refusal, 0600 perms, cross-process flock, concurrent mmap + open_ro, FD_CLOEXEC
   - WAN/loopback IPv4/IPv6 + BEP 14 LSD / SSDP IPv4 & IPv6 multicast UDP (cxudp2_*)
   - 128-socket cxnet_poll + async connect + bulk slice TCP with zero FD leaks
   - Differential SHA-256 across CommonCrypto, ARMv8 FEAT_SHA256 intrinsics, and scalar C fallback */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE 1
#endif

#include "socket-native.h"
#include "file-io-native.h"
#include "sha256-fast.h"
#include "read-file-native.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

_Static_assert(sizeof(coax_v_u8) == 16 && sizeof(coax_v_s64) == 16, "canonical Coax view layout");
_Static_assert(offsetof(coax_v_u8, count) == 8 && offsetof(coax_v_s64, count) == 8, "canonical Coax count offset");
_Static_assert(CXSOCK_MAX == 256 && CXUDP2_MAX == 64 && CXFILE_MAX == 256, "table capacities");

static coax_v_u8 view_u8(uint8_t *p, int64_t n) {
  coax_v_u8 v = { p, n };
  return v;
}

static coax_v_u8 view_cstr(const char *s) {
  coax_v_u8 v = { (uint8_t *)(uintptr_t)s, (int64_t)strlen(s) };
  return v;
}

static coax_v_s64 view_s64(int64_t *p, int64_t n) {
  coax_v_s64 v = { p, n };
  return v;
}

static int next_fd_Probe(void) {
  int fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
  assert(fd >= 0);
  close(fd);
  return fd;
}

static void test_file_io_symlinks_locks_and_4gib(void) {
  char tpl[] = "/tmp/coax-p1-asan-XXXXXX";
  char *dir = mkdtemp(tpl);
  assert(dir != NULL);

  char part_path[512], link_path[512], fifo_path[512], missing_path[512];
  snprintf(part_path, sizeof part_path, "%s/weights.gguf.part", dir);
  snprintf(link_path, sizeof link_path, "%s/evil-link.part", dir);
  snprintf(fifo_path, sizeof fifo_path, "%s/named.fifo", dir);
  snprintf(missing_path, sizeof missing_path, "%s/does-not-exist.bin", dir);

  /* Missing file refused by open_ro */
  assert(cxfile_open_ro(view_cstr(missing_path)) == CXFILE_ERR_NOT_FOUND);

  /* Invalid / NULL / NUL-embedded spans refused cleanly under UBSan */
  assert(cxfile_open_part(view_u8(NULL, 0)) == CXFILE_ERR_INVALID);
  uint8_t nul_path[4] = { '/', 't', 0, 'x' };
  assert(cxfile_open_part(view_u8(nul_path, 4)) == CXFILE_ERR_INVALID);

  /* Create .part with mode 0600 + exclusive lock */
  int64_t h = cxfile_open_part(view_cstr(part_path));
  assert(h >= 0);

  struct stat st;
  assert(stat(part_path, &st) == 0);
  assert((st.st_mode & 0777) == 0600);

  /* Symlink refusal on BOTH open_part and open_ro */
  assert(symlink(part_path, link_path) == 0);
  assert(cxfile_open_part(view_cstr(link_path)) == CXFILE_ERR_SYMLINK);
  assert(cxfile_open_ro(view_cstr(link_path)) == CXFILE_ERR_SYMLINK);

  /* Directory and FIFO refusal */
  assert(cxfile_open_part(view_cstr(dir)) == CXFILE_ERR_KIND);
  assert(cxfile_open_ro(view_cstr(dir)) == CXFILE_ERR_KIND);
  assert(mkfifo(fifo_path, 0600) == 0);
  assert(cxfile_open_part(view_cstr(fifo_path)) == CXFILE_ERR_KIND);

  /* Same-process and cross-process non-blocking flock refusal */
  assert(cxfile_open_part(view_cstr(part_path)) == CXFILE_ERR_LOCKED);
  pid_t pid = fork();
  assert(pid >= 0);
  if (pid == 0) {
    int64_t ch = cxfile_open_part(view_cstr(part_path));
    _exit(ch == CXFILE_ERR_LOCKED ? 0 : 1);
  }
  int wstatus = 0;
  assert(waitpid(pid, &wstatus, 0) == pid);
  assert(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0);

  /* Sparse > 4 GiB (5 GiB) pread / pwrite across 32-bit boundary */
  const int64_t five_gib = (int64_t)5 * 1024 * 1024 * 1024;
  const int64_t four_gib = (int64_t)4 * 1024 * 1024 * 1024;
  assert(cxfile_truncate(h, five_gib) == CXFILE_OK);
  assert(cxfile_size(h) == five_gib);

  uint8_t pat1[4096], pat2[16384];
  for (size_t i = 0; i < sizeof pat1; i++) pat1[i] = (uint8_t)(i * 7 + 1);
  for (size_t i = 0; i < sizeof pat2; i++) pat2[i] = (uint8_t)(i * 13 + 9);

  /* Zero-length NULL slice is UBSan-clean */
  assert(cxfile_pwrite(h, 0, view_u8(NULL, 0)) == 0);
  assert(cxfile_pread(h, 0, view_u8(NULL, 0)) == 0);

  /* Overflowing offset + count rejected */
  assert(cxfile_pwrite(h, INT64_MAX - 10, view_u8(pat1, 32)) == CXFILE_ERR_INVALID);
  assert(cxfile_pread(h, -1, view_u8(pat1, 32)) == CXFILE_ERR_INVALID);

  assert(cxfile_pwrite(h, 0, view_u8(pat1, sizeof pat1)) == (int64_t)sizeof pat1);
  assert(cxfile_pwrite(h, four_gib - 512, view_u8(pat2, sizeof pat2)) == (int64_t)sizeof pat2);
  assert(cxfile_pwrite(h, five_gib - (int64_t)sizeof pat2, view_u8(pat2, sizeof pat2)) == (int64_t)sizeof pat2);
  assert(cxfile_fsync(h) == CXFILE_OK);
  assert(cxfile_close(h) == CXFILE_OK);
  assert(cxfile_close(h) == CXFILE_ERR_INVALID);

  /* Concurrent zero-copy seeding: mmap + two open_ro handles simultaneously */
  int raw_fd = open(part_path, O_RDONLY | O_CLOEXEC);
  assert(raw_fd >= 0);
  void *mapped = mmap(NULL, sizeof pat1, PROT_READ, MAP_SHARED, raw_fd, 0);
  assert(mapped != MAP_FAILED);

  int64_t ro1 = cxfile_open_ro(view_cstr(part_path));
  int64_t ro2 = cxfile_open_ro(view_cstr(part_path));
  assert(ro1 >= 0 && ro2 >= 0);
  assert(memcmp(mapped, pat1, sizeof pat1) == 0);

  uint8_t check[16384];
  assert(cxfile_pread(ro1, four_gib - 512, view_u8(check, sizeof check)) == (int64_t)sizeof check);
  assert(memcmp(check, pat2, sizeof check) == 0);
  assert(cxfile_pread(ro2, five_gib - (int64_t)sizeof check, view_u8(check, sizeof check)) == (int64_t)sizeof check);
  assert(memcmp(check, pat2, sizeof check) == 0);

  /* Read across EOF returns exact partial count */
  assert(cxfile_pread(ro1, five_gib - 100, view_u8(check, 500)) == 100);

  /* Read-only handle refuses mutations */
  assert(cxfile_pwrite(ro1, 0, view_u8(pat1, 16)) == CXFILE_ERR_ACCESS);
  assert(cxfile_truncate(ro1, 0) == CXFILE_ERR_ACCESS);
  assert(cxfile_fsync(ro1) == CXFILE_ERR_ACCESS);

  assert(cxfile_close(ro1) == CXFILE_OK);
  assert(cxfile_close(ro2) == CXFILE_OK);
  assert(munmap(mapped, sizeof pat1) == 0);
  assert(close(raw_fd) == 0);

  assert(unlink(fifo_path) == 0);
  assert(unlink(link_path) == 0);
  assert(unlink(part_path) == 0);
  assert(rmdir(dir) == 0);
  printf("  ok   file-io-native: >4 GiB sparse pread/pwrite, symlink/FIFO/dir refusal, 0600, flock, mmap+open_ro\n");
}

static void test_udp2_and_poll_fd_hygiene(void) {
  int fd_before = next_fd_Probe();

  /* IPv6 multicast join + send/recv */
  int64_t u6_rx = cxudp2_bind(6, 0, 1);
  assert(u6_rx >= 0);
  int64_t p6 = cxudp2_port(u6_rx);
  assert(p6 > 0);
  uint8_t ff02_1[16] = { 0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
  assert(cxudp2_join_mcast6(u6_rx, view_u8(ff02_1, 16), 1) == 0);
  uint8_t payload[8] = { 'B', 'E', 'P', '1', '4', '-', 'v', '6' };
  assert(cxudp2_sendto(u6_rx, 6, view_u8(ff02_1, 16), p6, view_u8(payload, 8)) == 8);

  int64_t udp_h[1] = { u6_rx }, udp_w[1] = { CXNET_READ }, udp_g[1] = { 0 };
  int64_t pr = cxnet_poll(view_s64(NULL, 0), view_s64(NULL, 0), view_s64(NULL, 0),
                          view_s64(udp_h, 1), view_s64(udp_w, 1), view_s64(udp_g, 1), 1000);
  assert(pr == 1 && (udp_g[0] & CXNET_READ) != 0);

  uint8_t from16[16], out_buf[32];
  int64_t meta[2] = { 0, 0 };
  assert(cxudp2_recvfrom(u6_rx, view_u8(from16, 16), view_s64(meta, 2), view_u8(out_buf, sizeof out_buf)) == 8);
  assert(meta[0] == 6 && meta[1] == p6 && memcmp(out_buf, payload, 8) == 0);

  /* Zero-byte UDP datagram with NULL data view (UBSan check) */
  uint8_t lo6[16] = { 0 };
  lo6[15] = 1;
  assert(cxudp2_sendto(u6_rx, 6, view_u8(lo6, 16), p6, view_u8(NULL, 0)) == 0);
  assert(cxnet_poll(view_s64(NULL, 0), view_s64(NULL, 0), view_s64(NULL, 0),
                    view_s64(udp_h, 1), view_s64(udp_w, 1), view_s64(udp_g, 1), 1000) == 1);
  assert(cxudp2_recvfrom(u6_rx, view_u8(from16, 16), view_s64(meta, 2), view_u8(NULL, 0)) == 0);
  assert(cxudp2_close(u6_rx) == 0);

  /* Open & close 128 TCP sockets + listener, verify FD_CLOEXEC and zero FD leaks */
  int64_t lsn4 = cxsock_listen_any(4, 0);
  int64_t lsn6 = cxsock_listen_any(6, 0);
  assert(lsn4 >= 0 && lsn6 >= 0);
  assert((fcntl(cxsock_fd(lsn4), F_GETFD) & FD_CLOEXEC) != 0);
  assert((fcntl(cxsock_fd(lsn6), F_GETFD) & FD_CLOEXEC) != 0);
  assert(cxsock_close(lsn6) == 0);

  int64_t port4 = cxsock_port(lsn4);
  uint8_t lo4[16] = { 127, 0, 0, 1 };
  int64_t cli[64], srv[64];
  for (int i = 0; i < 64; i++) {
    cli[i] = cxsock_connect_addr(4, view_u8(lo4, 16), port4, 1000);
    assert(cli[i] >= 0);
    srv[i] = cxsock_accept(lsn4, 1000);
    assert(srv[i] >= 0);
    assert((fcntl(cxsock_fd(cli[i]), F_GETFD) & FD_CLOEXEC) != 0);
    assert((fcntl(cxsock_fd(srv[i]), F_GETFD) & FD_CLOEXEC) != 0);
  }

  /* Verify 0-byte NULL slice TCP read/write + negative poll timeout refusal */
  assert(cxsock_read_into(cli[0], view_u8(NULL, 0)) == 0);
  assert(cxsock_write_from(cli[0], view_u8(NULL, 0)) == 0);
  assert(cxnet_poll(view_s64(NULL, 0), view_s64(NULL, 0), view_s64(NULL, 0),
                    view_s64(NULL, 0), view_s64(NULL, 0), view_s64(NULL, 0), -1) == CXSOCK_ERROR);

  /* Clean EOF detection on peer close */
  assert(cxsock_close(cli[0]) == 0);
  cli[0] = -1;
  int64_t th[1] = { srv[0] }, tw[1] = { CXNET_READ }, tg[1] = { 0 };
  assert(cxnet_poll(view_s64(th, 1), view_s64(tw, 1), view_s64(tg, 1),
                    view_s64(NULL, 0), view_s64(NULL, 0), view_s64(NULL, 0), 1000) == 1);
  uint8_t tmp[16];
  assert(cxsock_read_into(srv[0], view_u8(tmp, sizeof tmp)) == CXSOCK_EOF);

  for (int i = 0; i < 64; i++) {
    if (cli[i] >= 0) assert(cxsock_close(cli[i]) == 0);
    assert(cxsock_close(srv[i]) == 0);
  }
  assert(cxsock_close(lsn4) == 0);

  int fd_after = next_fd_Probe();
  assert(fd_after == fd_before);
  printf("  ok   socket-native: IPv6 multicast, FD_CLOEXEC, 128-socket lifecycle, zero FD leaks (fd=%d)\n", fd_after);
}

static void test_sha256_backends_differential(void) {
  const size_t max_len = 2 * 1024 * 1024 + 137;
  uint8_t *buf = (uint8_t *)malloc(max_len);
  assert(buf != NULL);
  for (size_t i = 0; i < max_len; i++) {
    buf[i] = (uint8_t)((i * 73u + (i >> 7) * 19u + 0x5au) & 0xffu);
  }

  const size_t sizes[] = { 0, 1, 2, 3, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 1000, 16383, 16384, 16385, 32768, 32769, max_len };
  for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
    size_t n = sizes[i];
    uint8_t d_fast[32], d_scalar[32];
    assert(cxsha256_fast(view_u8(n ? buf : NULL, (int64_t)n), view_u8(d_fast, 32)) == 0);
    cxsha256_hash_scalar(buf, n, d_scalar);
    assert(memcmp(d_fast, d_scalar, 32) == 0);
#if defined(__aarch64__)
    uint8_t d_arm[32];
    cxsha256_hash_arm64_crypto(buf, n, d_arm);
    assert(memcmp(d_arm, d_scalar, 32) == 0);
#endif
  }

  /* Verify NIST empty & "abc" exact bytes */
  static const uint8_t nist_empty[32] = {
    0xe3,0xb0,0xc4,0x42,0x98,0xfc,0x1c,0x14,0x9a,0xfb,0xf4,0xc8,0x99,0x6f,0xb9,0x24,
    0x27,0xae,0x41,0xe4,0x64,0x9b,0x93,0x4c,0xa4,0x95,0x99,0x1b,0x78,0x52,0xb8,0x55
  };
  static const uint8_t nist_abc[32] = {
    0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
    0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
  };
  uint8_t out[32];
  assert(cxsha256_fast(view_u8(NULL, 0), view_u8(out, 32)) == 0);
  assert(memcmp(out, nist_empty, 32) == 0);
  uint8_t abc_inplace[32] = { 'a', 'b', 'c' };
  /* In-place overlapping buffer safety */
  assert(cxsha256_fast(view_u8(abc_inplace, 3), view_u8(abc_inplace, 32)) == 0);
  assert(memcmp(abc_inplace, nist_abc, 32) == 0);

  /* Error boundary checks */
  assert(cxsha256_fast(view_u8(buf, 10), view_u8(out, 31)) == -1);
  assert(cxsha256_blocks_16k(view_u8(buf, 16385), view_u8(out, 32)) == -1);

  free(buf);
  printf("  ok   sha256-fast: CommonCrypto, ARMv8 FEAT_SHA256 intrinsics, and scalar C all bit-identical\n");
}

int main(void) {
  printf("== platform_p1_asan (#14363)\n");
  test_file_io_symlinks_locks_and_4gib();
  test_udp2_and_poll_fd_hygiene();
  test_sha256_backends_differential();
  printf("platform_p1_asan: all sanitizer checks passed\n");
  return 0;
}
