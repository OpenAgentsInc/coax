/* Random-access 64-bit file handle effects (POSIX pread/pwrite/flock + Win32 OVERLAPPED/LockFileEx). */
#ifndef _FILE_OFFSET_BITS
#define _FILE_OFFSET_BITS 64
#endif
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE 1
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif

#ifdef _WIN32
#include "win32-native.h"
#include <winioctl.h>
#include "file-io-native.h"
#include <limits.h>

static int cxfile_span_ok(const void *data, int64_t count, size_t width) {
  if (count < 0 || (uint64_t)count > SIZE_MAX / width) return 0;
  size_t bytes = (size_t)count * width;
  if (bytes == 0) return 1;
  return data != NULL && (uintptr_t)data <= UINTPTR_MAX - (bytes - 1);
}

typedef struct {
  int used;
  int writable;
  HANDLE handle;
} cxfile_slot;

static SRWLOCK cxfile_lock = SRWLOCK_INIT;
static cxfile_slot cxfile_slots[CXFILE_MAX];

static int64_t cxfile_win_err(DWORD err) {
  switch (err) {
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
      return CXFILE_ERR_NOT_FOUND;
    case ERROR_ACCESS_DENIED:
    case ERROR_WRITE_PROTECT:
    case ERROR_PRIVILEGE_NOT_HELD:
      return CXFILE_ERR_ACCESS;
    case ERROR_LOCK_VIOLATION:
    case ERROR_SHARING_VIOLATION:
      return CXFILE_ERR_LOCKED;
    case ERROR_CANT_ACCESS_FILE:
    case ERROR_REPARSE_TAG_INVALID:
      return CXFILE_ERR_SYMLINK;
    default:
      return CXFILE_ERR_IO;
  }
}

static wchar_t *cxfile_win_path(coax_v_u8 path, int64_t *err_out) {
  if (!cxfile_span_ok(path.data, path.count, 1) || path.count < 1 || path.count > CXFILE_PATH_MAX) {
    *err_out = CXFILE_ERR_INVALID;
    return NULL;
  }
  char terminated[CXFILE_PATH_MAX + 1];
  for (int64_t i = 0; i < path.count; i++) {
    if (path.data[i] == 0) { *err_out = CXFILE_ERR_INVALID; return NULL; }
    terminated[i] = (char)path.data[i];
  }
  terminated[path.count] = 0;
  wchar_t *w = cxwin_wide(terminated);
  if (!w) { *err_out = CXFILE_ERR_INVALID; return NULL; }
  return w;
}

static int64_t cxfile_take_win(HANDLE f, int writable) {
  AcquireSRWLockExclusive(&cxfile_lock);
  int64_t slot = CXFILE_ERR_FULL;
  for (int i = 0; i < CXFILE_MAX; i++) {
    if (!cxfile_slots[i].used) {
      cxfile_slots[i].used = 1;
      cxfile_slots[i].writable = writable;
      cxfile_slots[i].handle = f;
      slot = i;
      break;
    }
  }
  ReleaseSRWLockExclusive(&cxfile_lock);
  if (slot < 0) CloseHandle(f);
  return slot;
}

static int cxfile_lookup_win(int64_t h, HANDLE *out_h, int *out_writable) {
  if (h < 0 || h >= CXFILE_MAX) return 0;
  AcquireSRWLockShared(&cxfile_lock);
  int ok = cxfile_slots[h].used && cxfile_slots[h].handle != INVALID_HANDLE_VALUE && cxfile_slots[h].handle != NULL;
  if (ok) {
    *out_h = cxfile_slots[h].handle;
    *out_writable = cxfile_slots[h].writable;
  }
  ReleaseSRWLockShared(&cxfile_lock);
  return ok;
}

int64_t cxfile_open_part(coax_v_u8 path) {
  int64_t perr = CXFILE_ERR_INVALID;
  wchar_t *w = cxfile_win_path(path, &perr);
  if (!w) return perr;

  DWORD pre_attr = GetFileAttributesW(w);
  if (pre_attr != INVALID_FILE_ATTRIBUTES) {
    if (pre_attr & FILE_ATTRIBUTE_REPARSE_POINT) { free(w); return CXFILE_ERR_SYMLINK; }
    if (pre_attr & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_DEVICE)) { free(w); return CXFILE_ERR_KIND; }
  }

  HANDLE f = CreateFileW(w, GENERIC_READ | GENERIC_WRITE,
                         FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS,
                         FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
  DWORD open_err = GetLastError();
  free(w);
  if (f == INVALID_HANDLE_VALUE) return cxfile_win_err(open_err);

  BY_HANDLE_FILE_INFORMATION info;
  if (GetFileType(f) != FILE_TYPE_DISK || !GetFileInformationByHandle(f, &info)) {
    CloseHandle(f);
    return CXFILE_ERR_KIND;
  }
  if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
    CloseHandle(f);
    return CXFILE_ERR_SYMLINK;
  }
  if (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_DEVICE)) {
    CloseHandle(f);
    return CXFILE_ERR_KIND;
  }

  OVERLAPPED ov;
  memset(&ov, 0, sizeof ov);
  if (!LockFileEx(f, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, MAXDWORD, MAXDWORD, &ov)) {
    DWORD lerr = GetLastError();
    CloseHandle(f);
    return lerr == ERROR_LOCK_VIOLATION ? CXFILE_ERR_LOCKED : cxfile_win_err(lerr);
  }
  return cxfile_take_win(f, 1);
}

int64_t cxfile_open_ro(coax_v_u8 path) {
  int64_t perr = CXFILE_ERR_INVALID;
  wchar_t *w = cxfile_win_path(path, &perr);
  if (!w) return perr;

  DWORD pre_attr = GetFileAttributesW(w);
  if (pre_attr != INVALID_FILE_ATTRIBUTES) {
    if (pre_attr & FILE_ATTRIBUTE_REPARSE_POINT) { free(w); return CXFILE_ERR_SYMLINK; }
    if (pre_attr & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_DEVICE)) { free(w); return CXFILE_ERR_KIND; }
  }

  HANDLE f = CreateFileW(w, GENERIC_READ,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                         FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
  DWORD open_err = GetLastError();
  free(w);
  if (f == INVALID_HANDLE_VALUE) return cxfile_win_err(open_err);

  BY_HANDLE_FILE_INFORMATION info;
  if (GetFileType(f) != FILE_TYPE_DISK || !GetFileInformationByHandle(f, &info)) {
    CloseHandle(f);
    return CXFILE_ERR_KIND;
  }
  if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
    CloseHandle(f);
    return CXFILE_ERR_SYMLINK;
  }
  if (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_DEVICE)) {
    CloseHandle(f);
    return CXFILE_ERR_KIND;
  }
  return cxfile_take_win(f, 0);
}

int64_t cxfile_pread(int64_t h, int64_t offset, coax_v_u8 out) {
  if (offset < 0 || !cxfile_span_ok(out.data, out.count, 1) || out.count > (1 << 30)) return CXFILE_ERR_INVALID;
  if (offset > INT64_MAX - out.count) return CXFILE_ERR_INVALID;
  HANDLE f = INVALID_HANDLE_VALUE;
  int writable = 0;
  if (!cxfile_lookup_win(h, &f, &writable)) return CXFILE_ERR_INVALID;
  if (out.count == 0) return 0;

  int64_t total = 0;
  while (total < out.count) {
    uint64_t pos = (uint64_t)(offset + total);
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    ov.Offset = (DWORD)(pos & 0xFFFFFFFFu);
    ov.OffsetHigh = (DWORD)(pos >> 32);
    DWORD ask = (DWORD)(out.count - total);
    DWORD got = 0;
    if (!ReadFile(f, out.data + total, ask, &got, &ov)) {
      DWORD err = GetLastError();
      if (err == ERROR_HANDLE_EOF) break;
      return cxfile_win_err(err);
    }
    if (got == 0) break;
    total += (int64_t)got;
  }
  return total;
}

int64_t cxfile_pwrite(int64_t h, int64_t offset, coax_v_u8 src) {
  if (offset < 0 || !cxfile_span_ok(src.data, src.count, 1) || src.count > (1 << 30)) return CXFILE_ERR_INVALID;
  if (offset > INT64_MAX - src.count) return CXFILE_ERR_INVALID;
  HANDLE f = INVALID_HANDLE_VALUE;
  int writable = 0;
  if (!cxfile_lookup_win(h, &f, &writable)) return CXFILE_ERR_INVALID;
  if (!writable) return CXFILE_ERR_ACCESS;
  if (src.count == 0) return 0;

  int64_t total = 0;
  while (total < src.count) {
    uint64_t pos = (uint64_t)(offset + total);
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    ov.Offset = (DWORD)(pos & 0xFFFFFFFFu);
    ov.OffsetHigh = (DWORD)(pos >> 32);
    DWORD ask = (DWORD)(src.count - total);
    DWORD put = 0;
    if (!WriteFile(f, src.data + total, ask, &put, &ov) || put == 0) {
      return cxfile_win_err(GetLastError());
    }
    total += (int64_t)put;
  }
  return total;
}

int64_t cxfile_truncate(int64_t h, int64_t size) {
  if (size < 0) return CXFILE_ERR_INVALID;
  HANDLE f = INVALID_HANDLE_VALUE;
  int writable = 0;
  if (!cxfile_lookup_win(h, &f, &writable)) return CXFILE_ERR_INVALID;
  if (!writable) return CXFILE_ERR_ACCESS;

  LARGE_INTEGER cur;
  if (GetFileSizeEx(f, &cur) && size > cur.QuadPart) {
    DWORD tmp = 0;
    DeviceIoControl(f, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &tmp, NULL);
  }
  LARGE_INTEGER to;
  to.QuadPart = size;
  if (!SetFilePointerEx(f, to, NULL, FILE_BEGIN) || !SetEndOfFile(f)) {
    return cxfile_win_err(GetLastError());
  }
  return CXFILE_OK;
}

int64_t cxfile_size(int64_t h) {
  HANDLE f = INVALID_HANDLE_VALUE;
  int writable = 0;
  if (!cxfile_lookup_win(h, &f, &writable)) return CXFILE_ERR_INVALID;
  LARGE_INTEGER sz;
  if (!GetFileSizeEx(f, &sz) || sz.QuadPart < 0) return cxfile_win_err(GetLastError());
  return (int64_t)sz.QuadPart;
}

int64_t cxfile_fsync(int64_t h) {
  HANDLE f = INVALID_HANDLE_VALUE;
  int writable = 0;
  if (!cxfile_lookup_win(h, &f, &writable)) return CXFILE_ERR_INVALID;
  if (!writable) return CXFILE_ERR_ACCESS;
  return FlushFileBuffers(f) ? CXFILE_OK : cxfile_win_err(GetLastError());
}

int64_t cxfile_close(int64_t h) {
  if (h < 0 || h >= CXFILE_MAX) return CXFILE_ERR_INVALID;
  AcquireSRWLockExclusive(&cxfile_lock);
  if (!cxfile_slots[h].used) {
    ReleaseSRWLockExclusive(&cxfile_lock);
    return CXFILE_ERR_INVALID;
  }
  HANDLE f = cxfile_slots[h].handle;
  int writable = cxfile_slots[h].writable;
  cxfile_slots[h].used = 0;
  cxfile_slots[h].writable = 0;
  cxfile_slots[h].handle = INVALID_HANDLE_VALUE;
  ReleaseSRWLockExclusive(&cxfile_lock);
  if (writable) {
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    UnlockFileEx(f, 0, MAXDWORD, MAXDWORD, &ov);
  }
  return CloseHandle(f) ? CXFILE_OK : cxfile_win_err(GetLastError());
}

#else /* POSIX (macOS, Linux) */

#include "file-io-native.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

_Static_assert(sizeof(off_t) == 8, "64-bit off_t required for > 4 GiB random-access file I/O");

static int cxfile_span_ok(const void *data, int64_t count, size_t width) {
  if (count < 0 || (uint64_t)count > SIZE_MAX / width) return 0;
  size_t bytes = (size_t)count * width;
  if (bytes == 0) return 1;
  return data != NULL && (uintptr_t)data <= UINTPTR_MAX - (bytes - 1);
}

typedef struct {
  int used;
  int writable;
  int fd;
} cxfile_slot;

static pthread_mutex_t cxfile_mu = PTHREAD_MUTEX_INITIALIZER;
static cxfile_slot cxfile_slots[CXFILE_MAX];

static int64_t cxfile_posix_err(int err) {
  switch (err) {
    case ENOENT:
    case ENOTDIR:
      return CXFILE_ERR_NOT_FOUND;
    case EACCES:
    case EPERM:
    case EROFS:
      return CXFILE_ERR_ACCESS;
    case EAGAIN:
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
    case EWOULDBLOCK:
#endif
      return CXFILE_ERR_LOCKED;
    case ELOOP:
#ifdef EFTYPE
    case EFTYPE:
#endif
      return CXFILE_ERR_SYMLINK;
    case EISDIR:
      return CXFILE_ERR_KIND;
    case EINVAL:
      return CXFILE_ERR_INVALID;
    default:
      return CXFILE_ERR_IO;
  }
}

static int cxfile_copy_path(coax_v_u8 path, char out[CXFILE_PATH_MAX + 1]) {
  if (!cxfile_span_ok(path.data, path.count, 1) || path.count < 1 || path.count > CXFILE_PATH_MAX) return 0;
  for (int64_t i = 0; i < path.count; i++) {
    if (path.data[i] == 0) return 0;
    out[i] = (char)path.data[i];
  }
  out[path.count] = 0;
  return 1;
}

static int64_t cxfile_take_fd(int fd, int writable) {
  pthread_mutex_lock(&cxfile_mu);
  int64_t slot = CXFILE_ERR_FULL;
  for (int i = 0; i < CXFILE_MAX; i++) {
    if (!cxfile_slots[i].used) {
      cxfile_slots[i].used = 1;
      cxfile_slots[i].writable = writable;
      cxfile_slots[i].fd = fd;
      slot = i;
      break;
    }
  }
  pthread_mutex_unlock(&cxfile_mu);
  if (slot < 0) close(fd);
  return slot;
}

static int cxfile_lookup_fd(int64_t h, int *out_fd, int *out_writable) {
  if (h < 0 || h >= CXFILE_MAX) return 0;
  pthread_mutex_lock(&cxfile_mu);
  int ok = cxfile_slots[h].used && cxfile_slots[h].fd >= 0;
  if (ok) {
    *out_fd = cxfile_slots[h].fd;
    *out_writable = cxfile_slots[h].writable;
  }
  pthread_mutex_unlock(&cxfile_mu);
  return ok;
}

int64_t cxfile_open_part(coax_v_u8 path) {
  char terminated[CXFILE_PATH_MAX + 1];
  if (!cxfile_copy_path(path, terminated)) return CXFILE_ERR_INVALID;

  int fd;
  do {
    fd = open(terminated, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
  } while (fd < 0 && errno == EINTR);
  if (fd < 0) return cxfile_posix_err(errno);

  struct stat st;
  if (fstat(fd, &st) != 0) {
    int err = errno;
    close(fd);
    return cxfile_posix_err(err);
  }
  if (!S_ISREG(st.st_mode)) {
    close(fd);
    return CXFILE_ERR_KIND;
  }
  if (st.st_uid != geteuid()) {
    close(fd);
    return CXFILE_ERR_ACCESS;
  }

  int lr;
  do {
    lr = flock(fd, LOCK_EX | LOCK_NB);
  } while (lr < 0 && errno == EINTR);
  if (lr != 0) {
    int err = errno;
    close(fd);
    return (err == EWOULDBLOCK || err == EAGAIN) ? CXFILE_ERR_LOCKED : cxfile_posix_err(err);
  }

  if ((st.st_mode & 0777) != 0600) {
    if (fchmod(fd, 0600) != 0) {
      int err = errno;
      close(fd);
      return cxfile_posix_err(err);
    }
  }
  return cxfile_take_fd(fd, 1);
}

int64_t cxfile_open_ro(coax_v_u8 path) {
  char terminated[CXFILE_PATH_MAX + 1];
  if (!cxfile_copy_path(path, terminated)) return CXFILE_ERR_INVALID;

  int fd;
  do {
    fd = open(terminated, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  } while (fd < 0 && errno == EINTR);
  if (fd < 0) return cxfile_posix_err(errno);

  struct stat st;
  if (fstat(fd, &st) != 0) {
    int err = errno;
    close(fd);
    return cxfile_posix_err(err);
  }
  if (!S_ISREG(st.st_mode)) {
    close(fd);
    return CXFILE_ERR_KIND;
  }
  return cxfile_take_fd(fd, 0);
}

int64_t cxfile_pread(int64_t h, int64_t offset, coax_v_u8 out) {
  if (offset < 0 || !cxfile_span_ok(out.data, out.count, 1) || out.count > (1 << 30)) return CXFILE_ERR_INVALID;
  if (offset > INT64_MAX - out.count) return CXFILE_ERR_INVALID;
  int fd = -1, writable = 0;
  if (!cxfile_lookup_fd(h, &fd, &writable)) return CXFILE_ERR_INVALID;
  if (out.count == 0) return 0;

  int64_t total = 0;
  while (total < out.count) {
    ssize_t n = pread(fd, out.data + total, (size_t)(out.count - total), (off_t)(offset + total));
    if (n > 0) { total += (int64_t)n; continue; }
    if (n == 0) break;
    if (errno == EINTR) continue;
    return cxfile_posix_err(errno);
  }
  return total;
}

int64_t cxfile_pwrite(int64_t h, int64_t offset, coax_v_u8 src) {
  if (offset < 0 || !cxfile_span_ok(src.data, src.count, 1) || src.count > (1 << 30)) return CXFILE_ERR_INVALID;
  if (offset > INT64_MAX - src.count) return CXFILE_ERR_INVALID;
  int fd = -1, writable = 0;
  if (!cxfile_lookup_fd(h, &fd, &writable)) return CXFILE_ERR_INVALID;
  if (!writable) return CXFILE_ERR_ACCESS;
  if (src.count == 0) return 0;

  int64_t total = 0;
  while (total < src.count) {
    ssize_t n = pwrite(fd, src.data + total, (size_t)(src.count - total), (off_t)(offset + total));
    if (n > 0) { total += (int64_t)n; continue; }
    if (n < 0 && errno == EINTR) continue;
    return n < 0 ? cxfile_posix_err(errno) : CXFILE_ERR_IO;
  }
  return total;
}

int64_t cxfile_truncate(int64_t h, int64_t size) {
  if (size < 0) return CXFILE_ERR_INVALID;
  int fd = -1, writable = 0;
  if (!cxfile_lookup_fd(h, &fd, &writable)) return CXFILE_ERR_INVALID;
  if (!writable) return CXFILE_ERR_ACCESS;

  int r;
  do {
    r = ftruncate(fd, (off_t)size);
  } while (r < 0 && errno == EINTR);
  return r == 0 ? CXFILE_OK : cxfile_posix_err(errno);
}

int64_t cxfile_size(int64_t h) {
  int fd = -1, writable = 0;
  if (!cxfile_lookup_fd(h, &fd, &writable)) return CXFILE_ERR_INVALID;
  struct stat st;
  if (fstat(fd, &st) != 0) return cxfile_posix_err(errno);
  if (st.st_size < 0) return CXFILE_ERR_IO;
  return (int64_t)st.st_size;
}

int64_t cxfile_fsync(int64_t h) {
  int fd = -1, writable = 0;
  if (!cxfile_lookup_fd(h, &fd, &writable)) return CXFILE_ERR_INVALID;
  if (!writable) return CXFILE_ERR_ACCESS;

  int r;
  do {
    r = fsync(fd);
  } while (r < 0 && errno == EINTR);
  return r == 0 ? CXFILE_OK : cxfile_posix_err(errno);
}

int64_t cxfile_close(int64_t h) {
  if (h < 0 || h >= CXFILE_MAX) return CXFILE_ERR_INVALID;
  pthread_mutex_lock(&cxfile_mu);
  if (!cxfile_slots[h].used) {
    pthread_mutex_unlock(&cxfile_mu);
    return CXFILE_ERR_INVALID;
  }
  int fd = cxfile_slots[h].fd;
  cxfile_slots[h].used = 0;
  cxfile_slots[h].writable = 0;
  cxfile_slots[h].fd = -1;
  pthread_mutex_unlock(&cxfile_mu);
  int r = close(fd);
  if (r < 0 && errno != EINTR) return cxfile_posix_err(errno);
  return CXFILE_OK;
}

#endif
