#ifndef COAX_FILE_IO_NATIVE_H
#define COAX_FILE_IO_NATIVE_H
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
#ifdef __cplusplus
extern "C" {
#endif
/* Random-access 64-bit file handle effects for Coax (coax/lib/sys/file_io.coax).
   - cxfile_open_part: O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC (mode 0600),
     verifies S_ISREG + owned by current euid, acquires non-blocking exclusive
     flock(LOCK_EX | LOCK_NB) (Win32: CreateFileW reparse refusal + LockFileEx).
   - cxfile_open_ro: O_RDONLY | O_NOFOLLOW | O_CLOEXEC, verifies S_ISREG,
     lock-free for concurrent seeding alongside mmap.
   - cxfile_pread / cxfile_pwrite: position-independent 64-bit offset slice I/O.
   - cxfile_truncate / cxfile_size / cxfile_fsync / cxfile_close. */
#define CXFILE_MAX (256)
#define CXFILE_PATH_MAX (4096)
#define CXFILE_OK (0)
#define CXFILE_ERR_INVALID (-1)
#define CXFILE_ERR_NOT_FOUND (-2)
#define CXFILE_ERR_ACCESS (-3)
#define CXFILE_ERR_LOCKED (-4)
#define CXFILE_ERR_SYMLINK (-5)
#define CXFILE_ERR_KIND (-6)
#define CXFILE_ERR_FULL (-7)
#define CXFILE_ERR_IO (-8)

int64_t cxfile_open_part(coax_v_u8 path);
int64_t cxfile_open_ro(coax_v_u8 path);
int64_t cxfile_pread(int64_t h, int64_t offset, coax_v_u8 out);
int64_t cxfile_pwrite(int64_t h, int64_t offset, coax_v_u8 src);
int64_t cxfile_truncate(int64_t h, int64_t size);
int64_t cxfile_size(int64_t h);
int64_t cxfile_fsync(int64_t h);
int64_t cxfile_close(int64_t h);
#ifdef __cplusplus
}
#endif
#endif
